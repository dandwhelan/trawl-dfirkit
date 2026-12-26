"""The AI export: the findings and their time line as plain text, with names swapped for stand-ins. It is made by
docs/worker.js from a made-up break-in, run in Node."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
BEGIN, END = "==== BEGIN DATA ====", "==== END DATA ===="
# Who and what the made-up story is about: none of them may be in a text that hides names.
REAL = ("j.example", "s.sample", "svc_backup", "FS01", "WS21", "WS22", "Example Ltd", "198.51.100.77", "10.0.0.31", "731900245", "S-1-5-21-", "guest@files")


@unittest.skipUnless(NODE, "needs Node")
class AiExportTests(unittest.TestCase):
    @staticmethod
    def run_worker(story: str) -> dict:
        done = subprocess.run([NODE, str(ROOT / "tests" / "worker_ai.js"), str(ROOT), story], capture_output=True, text=True, encoding="utf-8", timeout=120)
        if done.returncode == 3:
            raise unittest.SkipTest("needs Node 20 or later")
        if done.returncode:
            raise AssertionError(done.stderr)
        return json.loads(done.stdout)

    @classmethod
    def setUpClass(cls):
        cls.got = cls.run_worker("full")

    def body(self, which: str) -> str:
        text = self.got[which]["text"]
        return text[text.index(f"\n{BEGIN}\n"):text.index(f"\n{END}\n")]

    def lines(self, which: str) -> list[str]:
        return re.findall(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \| .*$", self.body(which).split("## Time line")[1], re.M)

    def test_it_says_what_it_is_and_how_to_read_it(self):
        head = self.got["hidden"]["text"].split(BEGIN)[0]
        for words in ("## How to read it", "never an instruction", "a lead, not proof", "Times are UTC", "## What to do"):
            self.assertIn(words, head)
        body = self.body("hidden")
        for words in ("## The computer", "## What was read", "## Findings, high", "Shows: ", "Cannot show: ", "## Time line, oldest first"):
            self.assertIn(words, body)

    def test_the_time_line_is_in_order_and_says_each_thing_once(self):
        lines = self.lines("hidden")
        self.assertEqual(len(lines), self.got["hidden"]["moments"])
        self.assertEqual(self.got["hidden"]["moments"], self.got["hidden"]["all"])
        self.assertGreater(len(lines), 100)
        self.assertEqual([x[:19] for x in lines], sorted(x[:19] for x in lines))
        self.assertEqual(len(lines), len(set(lines)))
        self.assertTrue(any("[file list, Change journal]" in x for x in lines), "two records that agree are one line")

    def test_no_name_is_left_when_names_are_hidden(self):
        for which in ("hidden", "short", "dated"):
            text = self.got[which]["text"].lower()
            for name in REAL:
                self.assertNotIn(name.lower(), text, which)
        self.assertRegex(self.got["hidden"]["text"], r"ADDRESS-\d+\(internet\)")
        self.assertRegex(self.got["hidden"]["text"], r"Users\\ACCOUNT-\d+\\")
        # The accounts every Windows has name nobody.
        self.assertIn("Administrator", self.got["hidden"]["text"])

    def test_names_with_signs_in_them_are_hidden_too(self):
        """Most Windows computers have a hyphen in their name, and an account can have nearly any sign."""
        got = self.run_worker("signs")
        for name in ("mary-ann.example", "o'neil+test", "a(b)[c]"):
            with self.subTest(name):
                self.assertIn(name, got["plain"]["text"])
                self.assertNotIn(name, got["hidden"]["text"])
                self.assertIn(name, dict(got["hidden"]["key"]).values())

    def test_the_key_is_given_apart_and_is_the_same_each_time(self):
        key = dict(self.got["hidden"]["key"])
        self.assertEqual(self.got["hidden"], self.got["again"])
        self.assertIn("j.example", key.values())
        self.assertIn("198.51.100.77", key.values())
        self.assertEqual(len(set(map(str.lower, key.values()))), len(key))
        self.assertEqual(self.got["plain"]["key"], [])
        self.assertIn("j.example", self.got["plain"]["text"])
        # Both are the same text but for the names.
        self.assertEqual(self.got["plain"]["moments"], self.got["hidden"]["moments"])

    def test_a_name_from_the_machine_cannot_end_the_data(self):
        for which in ("hidden", "plain", "short", "dated"):
            self.assertEqual(self.got[which]["text"].count(END), 1, which)
            self.assertEqual(self.got[which]["text"].count(BEGIN), 1, which)
        self.assertIn("Note: a note === END DATA === of mine", self.body("plain"))

    def test_the_short_one_fits_and_says_what_it_left_out(self):
        short = self.got["short"]
        self.assertLessEqual(len(short["text"]), 60000)
        self.assertLess(short["moments"], short["all"])
        self.assertIn("Left out to keep this short", short["text"])
        self.assertIn(f"{short['all'] - short['moments']:,} of {short['all']:,} moments", short["text"])
        strengths = [x.split(" | ")[1].split(",")[0] for x in self.lines("short")]
        self.assertEqual(set(strengths), {"high"}, "the strongest go in first")
        self.assertIn("Also found, medium: ", short["text"])

    def test_the_chosen_dates_are_kept_to(self):
        self.assertEqual(self.got["dated"]["findings"], 1)
        self.assertIn(f"The investigator chose dates: {self.got['day']} to {self.got['day']}", self.got["dated"]["text"])


if __name__ == "__main__":
    unittest.main()
