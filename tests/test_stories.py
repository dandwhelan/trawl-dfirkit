"""The made-up break-ins in docs/sample.js, and tests/stories.json, which says what each should be read as."""
import ipaddress
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEVEN = ["paste", "webshell", "rdp", "vpn", "teamviewer", "screenconnect", "full"]
TRUTH = json.loads((ROOT / "tests" / "stories.json").read_text(encoding="utf-8"))
# Four numbers with dots that are versions, not addresses.
VERSIONS = {"2.0.32.0", "1.22.0.0", "9.8.1.0", "4.0.30319"}
# The ranges kept for examples, and the ones for inside a network.
ALLOWED = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


def later_text():
    """The source of the stories after the first seven, and what stories.json says of them."""
    source = (ROOT / "docs" / "sample.js").read_text(encoding="utf-8")
    start = source.index("// ---- The stories below are modelled")
    return source[start:source.index("\n  ];\n", start)] + json.dumps({k: v for k, v in TRUTH.items() if k not in SEVEN})


class TextTests(unittest.TestCase):
    def test_no_real_address(self):
        for found in set(re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", later_text())) - VERSIONS:
            with self.subTest(found):
                self.assertTrue(any(ipaddress.ip_address(found) in net for net in ALLOWED))

    def test_no_real_domain(self):
        text = later_text().replace("\\\\.", ".").replace("\\.", ".")
        for found in set(re.findall(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|nz|sh|ru|cn|top|xyz|info)\b", text)):
            with self.subTest(found):
                self.assertRegex(found, r"(?:^|\.)example\.(?:com|net|org)$")

    def test_every_fact_is_well_formed(self):
        for story, told in TRUTH.items():
            with self.subTest(story):
                self.assertTrue(4 <= len(told["facts"]) <= 8)
                self.assertTrue(1 <= len(told["ordinary"]) <= 3)
            for one in told["facts"] + told["ordinary"]:
                with self.subTest(story, fact=one["fact"]):
                    self.assertEqual({"fact", "when", "words"}, set(one))
                    if one["when"] is not None:
                        self.assertRegex(one["when"], r"^\d{4}-\d\d-\d\d \d\d:\d\d$")
                    self.assertTrue(one["words"])
                    for word in one["words"]:
                        re.compile(word, re.I)


class LoadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("needs Node")
        run = subprocess.run(["node", str(ROOT / "tests" / "worker_stories.js"), str(ROOT)], capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            raise unittest.SkipTest("needs Node 20 or later")
        if run.returncode:
            raise AssertionError(run.stderr)
        cls.got = json.loads(run.stdout)

    def test_the_first_seven_stay_where_they_are_and_full_is_the_usual_one(self):
        self.assertEqual(SEVEN, [s["id"] for s in self.got["stories"]][:7])
        self.assertTrue(self.got["usual"])

    def test_every_story_has_its_truth(self):
        self.assertEqual(sorted(TRUTH), sorted(s["id"] for s in self.got["stories"]))

    def test_the_later_ones_tell_six_to_eight_steps(self):
        for story in self.got["stories"][7:]:
            with self.subTest(story["id"]):
                self.assertTrue(6 <= len(story["steps"]) <= 8)
                self.assertNotIn("\u2014", json.dumps(story, ensure_ascii=False))

    def test_every_story_loads_without_a_complaint(self):
        self.assertEqual([], self.got["warned"])
        for story, got in self.got["loaded"].items():
            with self.subTest(story):
                self.assertEqual(([], []), (got["warnings"], got["failed"]))

    def test_every_fact_is_on_a_day_with_a_finding(self):
        for story, told in TRUTH.items():
            for one in told["facts"]:
                if one["when"]:
                    with self.subTest(story, fact=one["fact"]):
                        self.assertIn(one["when"][:10], self.got["loaded"][story]["days"])

    def test_what_each_of_them_has_to_raise(self):
        """What the later stories showed was missing when they were first written."""
        rules = {story: set(got["rules"]) for story, got in self.got["loaded"].items()}
        for story, wanted in {"webshell": {"ev-server-command"}, "nemesiis": {"ev-server-command", "ev-machine-key", "ev-proxy", "ev-task", "ev-renamed-many", "encrypted-files"},
                              "installer": {"misplaced", "ev-renamed-many", "ransom-note"}, "backup": {"ev-renamed-many", "ransom-note", "ev-recovery"}}.items():
            with self.subTest(story):
                self.assertEqual(set(), wanted - rules[story])
        for story in set(rules) - {"nemesiis", "installer", "backup"}:
            with self.subTest(story):
                self.assertNotIn("ev-renamed-many", rules[story])


if __name__ == "__main__":
    unittest.main()
