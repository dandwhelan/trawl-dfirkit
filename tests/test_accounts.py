"""Account numbers and names: which account a finding is about, whose number a number is, and that a finding made
before the event logs were asked for names still has the key it had, or a saved review would stop fitting."""

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from backend.listings import _finding_key

ROOT = Path(__file__).resolve().parent.parent
NUMBER = "S-1-5-21-1111111111-2222222222-3333333333-"
BY = "EXAMPLE\\j.example"


@unittest.skipUnless(shutil.which("node"), "needs Node")
class AccountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        done = subprocess.run(["node", str(ROOT / "tests" / "worker_accounts.js"), str(ROOT)], capture_output=True, text=True, encoding="utf-8", timeout=120)
        if done.returncode:
            raise AssertionError(done.stderr[-2000:])
        cls.got = json.loads(done.stdout)

    def test_a_finding_names_the_account_it_is_about_and_then_who_did_it(self):
        self.assertEqual([row[:3] for row in self.got["one"]["accounts"]], [
            ["Account created", "EXAMPLE\\svc_new", f"Done by {BY}. Account number {NUMBER}1202"],
            # A group of the domain has the same end in every domain.
            ["Added to a group", "Domain Admins", f"Added to Builtin\\Remote Desktop Users by {BY}. Account number {NUMBER}512"],
            # Nothing says whose number this one is, so it stays a number.
            ["Added to a group", NUMBER + "1299", f"Added to Builtin\\Remote Desktop Users by {BY}."],
            ["Added to a group", "Sample, Sam", f"Added to EXAMPLE\\Domain Admins by {BY}. Written there as CN=Sample\\, Sam,CN=Users,DC=example,DC=test"],
            # Windows writes only the number of a member of a local group. The log that made the account has its name.
            ["Added to a group", "svc_new", f"Added to Builtin\\Administrators by {BY}. Account number {NUMBER}1202"]])

    def test_the_logs_say_whose_number_it_is_when_the_registry_does_not(self):
        who = {name: account for name, account, _ in self.got["one"]["services"]}
        self.assertEqual(who, {
            "one.exe": "svc_new", "two.exe": "new.name",  # the newest of two names
            "three.exe": "from.registry",  # the registry goes first
            "four.exe": NUMBER + "1206"})  # a computer's own account is not a person's name

    def test_the_order_of_the_files_changes_nothing(self):
        self.assertEqual(self.got["one"], self.got["other"])

    def test_a_key_is_made_from_what_the_log_itself_says(self):
        self.assertEqual([row[3] for row in self.got["one"]["accounts"]], [_finding_key("ev-account", words) for words in (
            f"Account created {BY} EXAMPLE\\svc_new, {NUMBER}1202", f"Added to a group {BY} {NUMBER}512 added to Builtin\\Remote Desktop Users", f"Added to a group {BY} {NUMBER}1299 added to Builtin\\Remote Desktop Users",
            f"Added to a group {BY} CN=Sample\\, Sam,CN=Users,DC=example,DC=test added to EXAMPLE\\Domain Admins", f"Added to a group {BY} {NUMBER}1202 added to Builtin\\Administrators")])

    def test_none_of_the_names_is_in_what_an_ai_is_given(self):
        for name in ("svc_new", "new.name", "old.name", "from.registry", "from.log", "Sample", "Sam,", "j.example", NUMBER):
            self.assertNotIn(name, self.got["hidden"])


if __name__ == "__main__":
    unittest.main()
