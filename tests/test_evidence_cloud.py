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
    "audit highest rights given": [(M, "admin-role")],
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
    "aws logging tried": [(M, "aws-logging-tried")] * 2,
    "aws logging cut down": [(M, "aws-logging-cut"), (M, "aws-logs-expire")],
    "aws logging set right": [(L, "aws-logging-changed")],
    "aws machines by the dozen": [(H, "machines-many")],
    "aws machines at work": [],
    "aws key tried on everything": [(M, "refused-many")],
    "aws a program without a right": [],
    "aws secrets read out": [(M, "secrets-many")],
    "aws one secret again and again": [],
    "aws machine passwords": [(M, "machine-passwords")],
    "aws ways in added": [(M, "aws-role-trust"), (M, "aws-trust-anchor"), (M, "mfa-off"), (M, "aws-function-open"), (M, "aws-port-open"), (M, "aws-exposed")],
    "aws ways in that are none": [],
    "aws changes beside something worse": [(H, "aws-logging-off"), (M, "account-new"), (L, "aws-key")],
    "aws commands from outside": [(M, "remote-command"), (M, "start-script")],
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
            "gcp logging removed": [["high", "gcp-logging-off"]], "gcp ordinary": [], "azure role": [["medium", "admin-role"]],
            "azure records wrapper": [], "defender alert": [["high", "defender"]], "guardduty": [["high", "guardduty"]],
            "exchange tracking": [], "okta token": [["medium", "app-credential"]],
        }
        for name, events in expected.items():
            with self.subTest(name):
                self.assertIsNotNone(got[name], "not recognised")
                self.assertEqual(got[name]["events"], events)
                self.assertGreater(got[name]["records"], 0)
                self.assertNotIn("leak", got[name])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class AuditLogs(unittest.TestCase):
    """Clusters, password vaults, identity services, work services and Azure's Graph logs, all made up."""

    @classmethod
    def setUpClass(cls):
        cls.out = node("audit")
        if cls.out is None:
            raise unittest.SkipTest("Node is older than 20")

    def test_what_each_case_is_told_as(self):
        expected = {
            "k8s exec by a person": [(L, "remote-command")], "k8s exec reading a token": [(M, "remote-command")],
            "k8s all secrets listed": [(M, "search")], "k8s secrets read without signing in": [(H, "search")],
            "k8s anonymous let in": [(M, "risky-sign-in")], "k8s cluster admin": [(M, "admin-role")],
            "k8s rights for everybody": [(H, "admin-role")], "k8s host pod": [(M, "remote-command")],
            "k8s token": [(M, "app-credential")], "k8s audit settings removed": [(H, "audit-off")],
            "k8s refused and then let in": [(M, "refused-then-in")], "k8s controllers": [],
            "1password refused then in": [(H, "password-guessed")], "1password export": [(M, "search-export")],
            "1password many reveals": [(M, "secrets-many")], "1password mfa off": [(M, "mfa-off")],
            "bitwarden export and second check off": [(M, "mfa-off"), (M, "search-export")], "bitwarden a few copies": [],
            "lastpass export": [(M, "search-export")], "vault audit device off": [(H, "audit-off")], "vault ordinary": [],
            "vault many secrets": [(M, "secrets-many")], "cyberark many passwords": [(M, "secrets-many")],
            "cyberark machine account": [], "cyberark new owner": [(L, "role")], "beyondinsight": [(L, "account-new")],
            "keycloak second check removed": [(L, "mfa-removed")], "keycloak admin role": [(M, "admin-role")],
            "keycloak events off": [(M, "audit-off")], "keycloak log": [(L, "mfa-removed")],
            "authentik": [(L, "account-new"), (L, "impersonation")], "auth0 single": [], "pingone": [(M, "policy-off")],
            "pingfederate": [], "teleport": [(L, "remote-command")], "delinea": [(M, "search-export")],
            "cyberark syslog": [(L, "role")], "gitlab": [(M, "made-public"), (M, "mfa-off")], "gitlab api ordinary": [],
            "atlassian": [(L, "app-credential")], "atlassian data center": [(H, "audit-off"), (M, "account-new")],
            "zoom": [(M, "mfa-off")], "salesforce": [(M, "mfa-off")], "zscaler": [(M, "policy-off")],
            "cloudflare": [(H, "audit-off")], "graph read through once": [(M, "search")],
            "graph every day": [(L, "search")], "graph ordinary": [], "graph attack tool": [(M, "search")],
        }
        self.assertEqual(sorted(expected), sorted(self.out["results"]))
        for name, want in expected.items():
            with self.subTest(name):
                self.assertIsNotNone(self.out["results"][name], "not recognised")
                self.assertEqual(want, [tuple(e) for e in self.out["results"][name]])

    def test_every_shape_and_wrapper(self):
        self.assertEqual([], self.out["shapes"])
        # A log system's export is left alone, so that the worker unwraps the lines in it.
        self.assertEqual([], self.out["wrapped"])
        self.assertEqual([["medium", "admin-role"]], self.out["eventlist"])
        self.assertEqual([["medium", "remote-command"]], self.out["aks"])
        for name, (read, written) in self.out["records"].items():
            with self.subTest(name):
                self.assertEqual(written, read)
        self.assertEqual(2, self.out["counted"])

    def test_an_ordinary_month_has_no_warning(self):
        self.assertEqual([[], [], []], self.out["month"])
        self.assertEqual(0, self.out["vaultDaily"])

    def test_secrets_are_hidden(self):
        self.assertEqual([False] * 4, self.out["secrets"])

    def test_azure_web_and_firewall_logs_are_left_to_their_readers(self):
        self.assertEqual([], self.out["azure"])
        self.assertTrue(self.out["azureMixed"])


class CloudMistakes(unittest.TestCase):
    """Each was once told wrongly. The ordinary case is beside the telling one."""

    @classmethod
    def setUpClass(cls):
        cls.out = node("fixes")
        if cls.out is None:
            raise unittest.SkipTest("Node is older than 20")

    def test_a_ping_is_not_every_port(self):
        self.assertEqual([], self.out["ping"])
        self.assertTrue(self.out["every"])

    def test_a_statement_that_refuses_opens_nothing(self):
        self.assertFalse(any("opened to everybody" in w for w in self.out["refuses"]))
        self.assertTrue(any("opened to everybody" in w for w in self.out["allows"]))

    def test_the_owner_signing_in_elsewhere_is_not_the_attacker_getting_in(self):
        owner, pushed = self.out["owner"][0], self.out["pushed"][0]
        self.assertEqual(("medium", "203.0.113.66"), (owner["level"], owner["host"]))
        self.assertIn("another address, 192.0.2.10", owner["detail"])
        self.assertEqual(("high", "203.0.113.66"), (pushed["level"], pushed["host"]))

    def test_staff_mistyping_in_one_office_is_no_spray(self):
        self.assertEqual([], self.out["monday"])
        self.assertEqual(["high"], [e["level"] for e in self.out["spray"]])

    def test_only_what_the_bad_address_did_is_counted(self):
        (e,) = self.out["files"]
        self.assertEqual((1, "203.0.113.66"), (e["count"], e["host"]))
        self.assertIn("1 of the 51 files", e["detail"])

    def test_slash_dates_are_read_one_way_for_the_file(self):
        day = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%m-%d")
        for name in ("dayFirst", "monthFirst"):
            self.assertEqual(["03-10", "03-13"], [day(t) for t in self.out[name]], name)


if __name__ == "__main__":
    unittest.main()
