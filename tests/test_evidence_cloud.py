"""Cloud log exports: docs/evidence/cloud.js and the files docs/evidence/cloud.make.js writes.

Everything in them is made up (tests/evidence_cloud.js has them all). Every sign has a case that must be told and an
ordinary one that must not be a warning, and a made-up ordinary month must stay quiet. Each layout of an export must
read the same, in pieces of any size, and no password, key or token may come out.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
T = int(datetime(2026, 3, 12, 9, 0, tzinfo=timezone.utc).timestamp())


def node(what: str):
    """Runs the harness. None when Node is older than 20."""
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_cloud.js"), str(ROOT), what], capture_output=True, text=True, encoding="utf-8", timeout=600)
    if done.returncode == 3:
        return None
    if done.returncode:
        raise AssertionError(done.stderr[:2000])
    return json.loads(done.stdout)


H, M, L = "high", "medium", "low"
# Every event of every case, as (level, sign).
EXPECTED = {
    "ual rule hides money mail": [(H, "rule-hide")],
    "ual rule deletes warnings": [(H, "rule-hide")],
    "ual rule forwards outside": [(H, "rule-forward")],
    "ual rule sorts mail": [(L, "rule")] * 3,
    "ual rule from webmail": [(H, "rule-hide")],
    "ual rule from webmail forwards": [(H, "rule-forward")],
    "ual rule from webmail ordinary": [(L, "rule"), (L, "rule-removed")],
    "ual forwarding set": [(H, "mailbox-forwarding")],
    "ual forwarding inside": [(L, "mailbox-forwarding")],
    "ual transport rule": [(H, "transport-rule")],
    "ual transport rule ordinary": [(L, "transport-rule")],
    "ual audit off": [(H, "audit-off"), (H, "audit-bypass")],
    "ual audit settings ordinary": [],
    "ual search exported": [(M, "search-export")] * 2,
    "ual search only": [(L, "search")],
    "ual downloads far above usual": [(M, "download-many")],
    "ual downloads by a new computer": [(L, "download-many")],
    "ual downloads ordinary": [],
    "ual many deleted": [(M, "delete-many")],
    "ual tidying": [],
    "ual mail burst": [(M, "mail-burst")],
    "ual mail ordinary": [],
    "ual mail read from a phishing kit's address": [(H, "program-sign-in"), (H, "mail-read-suspect"), (H, "rule-hide"), (H, "download-suspect"), (H, "mail-sent-suspect")],
    "ual mail read by a new phone": [(L, "mail-read-new-address")],
    "ual mail read by a new application": [(L, "mail-read-new-app")],
    "ual sign-ins in the audit log": [(H, "device-code"), (M, "old-mail-login")],
    "signin program": [(H, "program-sign-in")],
    "signin program only": [(H, "program-sign-in")],
    "signin office script": [(L, "program-sign-in")],
    "signin old protocol": [(L, "legacy-protocol")] * 2,
    "signin old way with a password only": [(M, "old-mail-login")],
    "signin device code": [(H, "device-code")],
    "signin device code at the office": [(L, "device-code")],
    "signin spray": [(H, "password-spray")],
    "signin spray that failed": [(M, "password-spray")],
    "signin spray over many addresses": [(M, "password-spray")],
    "signin monday at the office": [],
    "signin slow mistakes": [],
    "signin guessed": [(H, "password-guessed")],
    "signin old password on a phone": [(L, "password-guessed")],
    "signin mistyped": [],
    "signin second check pushed": [(H, "mfa-push")],
    "signin second check missed once": [],
    "signin risky": [(H, "risky-sign-in")],
    "signin risky dealt with": [(L, "risky-sign-in")],
    "signin two countries": [(L, "two-countries")],
    "signin a journey": [],
    "signin not a person": [],
    "audit consent": [(M, "consent")],
    "audit consent to a known tool": [(H, "consent-known-tool")],
    "audit consent ordinary": [(L, "consent")],
    "audit new administrator": [(L, "account-new"), (M, "new-account-admin")],
    "audit role for somebody long there": [(L, "role"), (L, "guest"), (L, "account-new")],
    "audit policy off": [(M, "policy-off")],
    "audit policy gone": [(M, "policy-removed")],
    "audit policy edited": [(L, "policy-changed")],
    "audit app password": [(M, "app-password")],
    "audit new phone": [(L, "mfa-removed"), (L, "mfa-added")],
    "audit second check off": [(M, "mfa-off")],
    "audit application secret": [(L, "app-credential")] * 2,
    "audit failed change": [],
    "rules list": [(H, "mail-rule-now")] * 2,
    "rules list as JSON": [(H, "mail-rule-now")] * 2,
    "trace burst": [(M, "mail-burst")],
    "trace ordinary": [],
    "aws logging stopped": [(H, "aws-logging-off")] * 2,
    "aws root used": [(M, "aws-no-mfa"), (L, "aws-key"), (M, "aws-root")],
    "aws administrator given": [(L, "account-new"), (L, "aws-key"), (M, "aws-admin")],
    "aws keys tried": [(H, "aws-probe"), (L, "aws-key")],
    "aws data opened": [(M, "aws-exposed")],
    "aws ordinary": [(L, "aws-no-mfa"), (L, "aws-logging-changed")],
    "google forwarding": [(H, "mailbox-forwarding"), (M, "google-suspicious")],
    "google ordinary": [(L, "mfa-changed")],
}


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class CloudEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("read")
        if cls.out is None:
            raise unittest.SkipTest("Node is older than 20")
        cls.results = cls.out["results"]

    def test_every_sign_is_told_and_ordinary_cases_are_quiet(self):
        for name, want in EXPECTED.items():
            with self.subTest(name):
                self.assertEqual(want, [(e["level"], e["sign"]) for e in self.results[name]["events"]])

    def test_every_case_is_checked(self):
        self.assertEqual(sorted(EXPECTED), sorted(k for k in self.results if not k.startswith("month ")))
        self.assertEqual({k: True for k in self.out["mine"]}, self.out["mine"])

    def test_an_ordinary_month_has_no_warning(self):
        for name in ("month sign-ins", "month audit log", "month directory"):
            with self.subTest(name):
                self.assertGreater(self.results[name]["records"], 5)
                self.assertEqual([], [(e["sign"], e["detail"]) for e in self.results[name]["events"] if e["level"] != "low"])

    def test_events_have_their_parts(self):
        for name, result in self.results.items():
            for e in result["events"]:
                with self.subTest(name, sign=e["sign"]):
                    self.assertTrue(e["t"] >= e["first"] > 0 and e["count"] >= 1)
                    for part in ("kind", "what", "detail", "sign", "from"):
                        self.assertTrue(e[part])
                    self.assertTrue(e["kind"].startswith("cloud-"))
                    self.assertNotIn(" - ", e["what"] + e["detail"])

    def test_the_spray_is_one_matter(self):
        e, = self.results["signin spray"]["events"]
        self.assertEqual((12, "203.0.113.66", "user3@example.com", T, T + 330), (e["count"], e["host"], e["who"], e["first"], e["t"]))

    def test_lists_and_addresses(self):
        spray = self.results["signin spray"]
        self.assertEqual(["Sign-ins by country", "Sign-ins by application", "Addresses for each account"], [x["title"] for x in spray["lists"]])
        self.assertEqual("203.0.113.66", spray["seen"][0]["ip"])
        self.assertIn("Behind a warning", spray["seen"][0]["note"])
        self.assertEqual(13, spray["seen"][0]["n"])
        rules = [x for x in self.results["rules list"]["lists"] if x["title"] == "Mailbox rules as they stand now"]
        self.assertEqual(4, len(rules[0]["rows"]))

    def test_every_layout_and_piece_size_reads_the_same(self):
        self.assertEqual([], self.out["pieces"])
        for kind, shapes in self.out["formats"].items():
            first = next(iter(shapes.values()))
            self.assertTrue(first["events"])
            for shape, got in shapes.items():
                with self.subTest(kind=kind, shape=shape):
                    self.assertEqual({"mine": True, "records": first["records"], "events": first["events"]}, got)

    def test_other_files_are_left_alone(self):
        self.assertEqual({k: [False, None] for k in self.out["other"]}, self.out["other"])

    def test_opening_an_export_hides_secrets(self):
        out = node("look")
        self.assertFalse(out["secrets"])
        self.assertFalse(out["keyid"])
        ual = out["out"]["ual"]
        self.assertEqual(["When", "What", "Account", "From", "Result", "App", "Details"], ual["columns"])
        self.assertEqual((3, 1, 0, T, 1), (ual["total"], ual["q"], ual["secret"], ual["oldest"], ual["page"]))
        self.assertEqual(13, out["out"]["signin"]["total"])
        self.assertEqual(out["out"]["signin"]["first"], out["out"]["signin"]["filtered"])

    def test_damaged_files(self):
        out = node("damaged")
        self.assertEqual([], out["bad"])
        self.assertGreater(out["tried"], 100)
        self.assertEqual(3, out["lines"]["records"])
        self.assertEqual(["audit-off", "rule-hide", "audit-bypass"], out["lines"]["signs"])
        self.assertEqual(3, out["quoted"]["records"])
        self.assertTrue(any("could not be read" in n for n in out["quoted"]["notes"]))

    def test_a_large_export_in_pieces(self):
        out = node("large")
        self.assertEqual(out["expected"], out["records"])
        self.assertLess(out["seconds"], 30)


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class OtherServices(unittest.TestCase):
    def test_each_service_in_its_own_layout(self):
        got = node("services")
        if got is None:
            self.skipTest("Node is older than 20")
        expected = {
            "okta ordinary": [["low", "mfa-added"]], "okta reported": [["high", "reported"], ["medium", "mfa-off"]],
            "github ordinary": [], "github protection off": [["medium", "made-public"], ["medium", "policy-off"]],
            "duo ordinary": [], "duo fraud": [["high", "reported"]], "duo admin wrapper": [["medium", "mfa-off"]],
            "auth0 ordinary": [], "auth0 leaked": [["medium", "leaked-password"]], "jumpcloud wipe": [["medium", "device-wiped"]],
            "box shield": [["medium", "box-shield"]], "box ordinary": [], "slack ordinary": [], "slack export": [["medium", "search-export"]],
            "gcp logging removed": [["high", "gcp-logging-off"]], "gcp ordinary": [], "azure role": [["low", "admin-role"]],
            "azure records wrapper": [], "defender alert": [["high", "defender"]], "guardduty": [["high", "guardduty"]],
            "exchange tracking": [], "okta token": [["medium", "app-credential"]],
        }
        for name, events in expected.items():
            with self.subTest(name):
                self.assertIsNotNone(got[name], "not recognised")
                self.assertEqual(got[name]["events"], events)
                self.assertGreater(got[name]["records"], 0)
                self.assertNotIn("leak", got[name])


if __name__ == "__main__":
    unittest.main()
