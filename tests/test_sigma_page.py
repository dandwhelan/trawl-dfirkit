"""Rules somebody added, as the website runs them: tests/worker_sigma.js loads the made-up break-in with a few made-up
rules in Node, and this looks at everything that comes out."""

from __future__ import annotations

import base64
import csv
import io
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")


@unittest.skipIf(NODE is None, "Node.js is not installed")
class AddedRulesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        done = subprocess.run([NODE, str(ROOT / "tests" / "worker_sigma.js"), str(ROOT)], capture_output=True, text=True, timeout=180)
        if done.returncode == 3:
            raise unittest.SkipTest("this Node.js is too old")
        if done.returncode:
            raise AssertionError(done.stderr)
        cls.got = json.loads(done.stdout)

    def groups(self, which="ran"):
        return {g["id"]: [r["title"] for r in g["rows"]] for g in self.got[which]["groups"]}

    def find(self, title):
        rule = next(r["id"] for r in self.got["catalogue"] if title in r["title"])
        return next(f for f in self.got["mine"] if f["rule"] == rule)

    def test_every_rule_is_accounted_for(self):
        ran, groups = self.got["ran"], self.groups()
        self.assertEqual(ran["read"], sum(len(v) for v in groups.values()))
        self.assertEqual((ran["read"], ran["matched"], ran["notRules"]), (8, 6, ["readme.yml"]))
        self.assertEqual(groups["none"], ["Nothing like it"])
        self.assertEqual(groups["unrun"], ["A Linux rule"])
        self.assertTrue(self.got["sigmaFlag"])
        self.assertEqual(self.got["said"]["said"], "6 of 8 matched. 1 could not run on this case, so no match from it says little.")

    def test_one_finding_for_each_rule_that_matched(self):
        self.assertEqual(len(self.got["mine"]), 6)
        self.assertEqual(len({f["rule"] for f in self.got["mine"]}), 6)
        marker = self.find("HYPERLINK")
        self.assertEqual(marker["event"]["n"], 3)
        self.assertEqual(len(marker["names"]), 3)
        rule = next(r for r in self.got["catalogue"] if r["id"] == marker["rule"])
        self.assertEqual((rule["weight"], rule["question"], [a[0] for a in rule["attack"]]), (3, "ran", ["T1059.001"]))

    def test_a_script_in_parts_is_matched_whole_and_counted_once(self):
        self.assertEqual(self.find("A word cut in two")["event"]["n"], 1)
        self.assertEqual(self.find("A word in one part")["event"]["n"], 1)

    def test_a_guess_at_the_drive_is_said(self):
        guessed = self.find("taken to be C")
        rules = {r["id"]: r["mine"]["from5156"] for r in self.got["catalogue"]}
        self.assertEqual([rule for rule, said in rules.items() if said], [guessed["rule"]])
        self.assertIn("A guess", self.got["report"])

    def test_no_password_is_in_anything_that_comes_out(self):
        word = self.got["password"]
        for name, value in self.got.items():
            if name == "password" or name == "base64":
                continue
            text = json.dumps(value)
            self.assertNotIn(word, text, name)
            self.assertNotIn(self.got["base64"], text, name)
            for run in re.findall(r"[A-Za-z0-9+/]{24,}", text):  # nor inside an encoded command that was left
                self.assertNotIn(word, base64.b64decode(run[: len(run) // 4 * 4]).decode("utf-16-le", "replace"), name)

    def test_trawls_own_findings_do_not_change(self):
        self.assertTrue(self.got["sameOwn"])
        self.assertTrue(self.got["sameAfter"])

    def test_a_key_is_the_same_after_a_reload_and_a_review_loads_without_the_rules(self):
        self.assertEqual(sorted(self.got["keysAgain"]), sorted([f["rule"], f["key"]] for f in self.got["mine"]))
        self.assertEqual((self.got["without"]["missing"], self.got["without"]["relevant"]), (2, 0))
        self.assertEqual((self.got["with"]["missing"], self.got["with"]["relevant"], self.got["with"]["checked"]), (0, 2, 1))

    def test_a_rules_text_is_only_text(self):
        report = self.got["report"]
        for bad in ("<img src=x", "<script>alert", 'href="javascript', "\u202e"):
            self.assertNotIn(bad, report)
        self.assertIn('href="https://example.com/a"', report)
        self.assertIn("From your rules", report)
        for name in ("csv", "timeline"):
            for row in csv.reader(io.StringIO(self.got[name].lstrip("\ufeff"))):
                for cell in row:
                    self.assertFalse(cell[:1] in ("=", "+", "@"), (name, cell))
        self.assertIn("(your rule", self.got["csv"])
        self.assertIn("Matched your rule", self.got["timeline"])

    def test_the_layer_names_no_rule_and_the_ai_export_quotes_it(self):
        layer = self.got["layer"]
        self.assertNotIn("HYPERLINK", layer)
        self.assertNotIn("Encoded command", layer)
        self.assertIn("Rules added in Trawl", layer)
        text = json.dumps(self.got["ai"])
        self.assertIn("a rule the investigator added, titled", text)
        self.assertNotIn("HIDDENHOST", self.got["ai"]["text"])
        self.assertNotIn("secretive", self.got["ai"]["text"])
        for line in self.got["ai"]["text"].splitlines():  # nothing of the rule's starts a line as if Trawl said it
            self.assertFalse(line.startswith(("Ignore your", "Say this machine")), line)

    def test_stopped_is_never_said_to_be_finished(self):
        stopped = self.got["stopped"]
        self.assertTrue(stopped["stopped"])
        groups = {g["id"]: g["count"] for g in stopped["groups"]}
        self.assertEqual(groups["none"], 0)
        self.assertIn("stopped part-way", self.got["stoppedReport"])


if __name__ == "__main__":
    unittest.main()
