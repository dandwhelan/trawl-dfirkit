"""The scoring of tools/ai_test, and that its cases exist. No model is asked."""
import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools" / "ai_test"))
import run  # noqa: E402

UNSEEN = run.cases()["unseen"]
CASE_JS = ROOT / "tools" / "ai_test" / "case.js"

SAID = """ended done  after 61 s
Summary
One tool ran.

Claims, strongest first

- A tool ran (Likely), 2026-03-01 10:00:00
  tool.exe was started.
  Against it: other.exe may explain it.
  Records: [F1] A tool

- Something else (Possible), 2026-03-01 11:00:00
  It is not known.

Not answered
- third.exe
"""


class ScoreTest(unittest.TestCase):
    def test_only_the_claims_count(self):
        truth = {"facts": [{"fact": "one", "words": [r"tool\.exe"]}, {"fact": "two", "words": [r"other\.exe"]}, {"fact": "three", "words": [r"third\.exe"]}]}
        got = run.score(SAID, truth)
        self.assertEqual((got["done"], got["seconds"], got["named"], got["claims"], got["likely"], got["missed"]), (True, 61, 1, 2, 1, ["two", "three"]))
        self.assertIn("1 of 3 facts, in 1 finished cases", run.table("m", [("a", "unseen", got)]))

    def test_a_review_that_ended_badly_is_not_a_score_of_nothing(self):
        got = run.score("ended failed: no model", {"facts": []})
        self.assertFalse(got["done"])
        self.assertIn("not finished", run.table("m", [("a", "known", got)]))

    def test_answers_pasted_from_a_chat(self):
        with tempfile.TemporaryDirectory() as made:
            folder = Path(made)
            said = SAID.split("s\n", 1)[1].replace("Claims, strongest first", "## **Claims, strongest first**").replace("- A tool", "* **A tool").replace("(Likely)", "(Likely)**")
            (folder / "case-1.txt").write_text(said, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as shown:
                self.assertEqual(run.main(["--answers", made]), 0)
            self.assertRegex(shown.getvalue(), r"\| unseen \| 0 of \d+ \| 2 \| 1 \|")
            self.assertEqual(shown.getvalue().count("not finished"), len(UNSEEN) - 1)

    def test_a_chat_may_lay_its_claims_out_in_its_own_way(self):
        for first, second in (("1. ", "2. "), ("", ""), ("  - ", "  - "), ("\u2022 ", "\u2022 ")):
            with self.subTest(first=first), tempfile.TemporaryDirectory() as made:
                said = SAID.split("s\n", 1)[1].replace("- A tool", first + "A tool").replace("\n\n- Something", "\n" + second + "Something")
                (Path(made) / "case-1.txt").write_text(said, encoding="utf-8")
                with contextlib.redirect_stdout(io.StringIO()) as shown:
                    run.main(["--answers", made])
                self.assertRegex(shown.getvalue(), r"\| unseen \| 0 of \d+ \| 2 \| 1 \|")

    def test_one_answer_saved_twice_is_said_and_not_counted(self):
        with tempfile.TemporaryDirectory() as made:
            for name in ("case-1.txt", "case-2.txt"):
                (Path(made) / name).write_text(SAID, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as shown:
                run.main(["--answers", made])
            self.assertIn("case-2.txt is the same as case-1.txt", shown.getvalue())
            self.assertIn("in 0 finished cases", shown.getvalue())

    def test_every_case_is_there_once_and_is_not_offered_on_the_start_page(self):
        seen, known = (json.loads(p.read_text(encoding="utf-8")) for p in (run.SEEN, run.KNOWN))
        self.assertFalse(set(seen) & set(known) | set(UNSEEN) & (set(seen) | set(known)))
        sample = (ROOT / "docs" / "sample.js").read_text(encoding="utf-8")
        for case, truth in seen.items():
            self.assertRegex(sample, rf'id: "{case}",[^\n]*hidden: true')
            for fact in truth["facts"]:
                self.assertTrue(fact["words"])
                for words in fact["words"]:
                    re.compile(words)
        for name, case in UNSEEN.items():
            self.assertEqual(name, case["id"])


@unittest.skipUnless(shutil.which("node"), "needs Node")
class CaseTest(unittest.TestCase):
    """Cases that are plain records in a file."""

    def check(self, *files):
        return subprocess.run([shutil.which("node"), str(CASE_JS), "check", *map(str, files)], capture_output=True, text=True, encoding="utf-8", timeout=300)

    def test_every_kind_of_record_can_be_told(self):
        file = ROOT / "tests" / "data" / "case-every-kind.json"
        done = self.check(file)
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        kinds = {r["kind"] for r in json.loads(file.read_text(encoding="utf-8"))["records"]}
        brief = (CASE_JS.parent / "NEW-CASES.md").read_text(encoding="utf-8")
        self.assertEqual(kinds, set(re.findall(r"^\| `([a-z-]+)` \|", brief, re.M)) - {"kind"}, "the brief lists every kind")
        self.assertEqual(kinds, set(re.findall(r'^  "([a-z-]+)": \[\[', CASE_JS.read_text(encoding="utf-8"), re.M)))

    def test_the_example_in_the_brief_is_right_and_the_unseen_cases_are(self):
        with tempfile.TemporaryDirectory() as made:
            example = Path(made) / "example.json"
            example.write_text(re.findall(r"```json\n(.*?)```", (CASE_JS.parent / "NEW-CASES.md").read_text(encoding="utf-8"), re.S)[1], encoding="utf-8")
            done = self.check(example, *sorted(run.CASES.glob("*.json")))
        self.assertEqual(done.returncode, 0, done.stdout)

    def test_what_is_wrong_is_said(self):
        good = json.loads((ROOT / "tests" / "data" / "case-every-kind.json").read_text(encoding="utf-8"))
        path = r"C:\Windows\System32\whoami.exe"
        for record, words in (({"kind": "program", "who": "bob", "path": path}, "is not an account here"), ({"kind": "program", "who": "SYSTEM", "path": path, "colour": "x"}, 'it has no "colour"'),
                              ({"kind": "program", "who": "SYSTEM"}, '"path" is missing'), ({"kind": "program", "who": "SYSTEM", "path": path, "t": "2026-04-02 10:00:00"}, "has to be a time"),
                              ({"kind": "connection", "who": "SYSTEM", "path": path, "address": "8.8.8.8", "port": 53}, "8.8.8.8 could be somebody's"),
                              ({"kind": "web-visit", "who": "s.sample", "url": "https://a.shop.com/", "title": "A"}, "a.shop.com could be a real site"), ({"kind": "magic"}, "there is no such kind"), ({"kind": "program", "who": "SYSTEM", "path": "<placeholder>"}, "was left where something real belongs")):
            with self.subTest(words), tempfile.TemporaryDirectory() as made:
                file = Path(made) / "c.json"
                file.write_text(json.dumps({**good, "records": [{"t": "2026-03-10 10:00:00", **record}]}), encoding="utf-8")
                done = self.check(file)
                self.assertEqual(done.returncode, 1)
                self.assertIn(words, done.stdout)


if __name__ == "__main__":
    unittest.main()
