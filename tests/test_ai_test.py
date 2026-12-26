"""The scoring of tools/ai_test, and that its cases exist. No model is asked."""
import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools" / "ai_test"))
import run  # noqa: E402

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
            self.assertEqual(shown.getvalue().count("not finished"), len(json.loads(run.UNSEEN.read_text(encoding="utf-8"))) - 1)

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

    def test_every_case_is_there_once_and_the_unseen_ones_are_hidden(self):
        unseen, known = (json.loads(p.read_text(encoding="utf-8")) for p in (run.UNSEEN, run.KNOWN))
        self.assertFalse(set(unseen) & set(known))
        sample = (ROOT / "docs" / "sample.js").read_text(encoding="utf-8")
        for case, truth in unseen.items():
            self.assertRegex(sample, rf'id: "{case}",[^\n]*hidden: true')
            for fact in truth["facts"]:
                self.assertTrue(fact["words"])
                for words in fact["words"]:
                    re.compile(words)


if __name__ == "__main__":
    unittest.main()
