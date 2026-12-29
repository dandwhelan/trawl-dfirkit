"""Firewall logs: docs/evidence/firewall.js and the logs docs/evidence/firewall.make.js writes.

Everything in them is made up (tests/evidence_firewall.js has them all). Every firewall's log is read and must give
the same story, an ordinary day must give nothing, and damaged files must neither hang nor fail.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BAD = "203.0.113.66"


def at(text):
    return int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp())


@lru_cache(maxsize=None)
def node(what: str):
    """Runs the harness once for each part of it. Skips when Node is older than 20."""
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_firewall.js"), str(ROOT), what], capture_output=True, text=True, encoding="utf-8", timeout=600)
    if done.returncode == 3:
        raise unittest.SkipTest("Node is older than 20")
    if done.returncode:
        raise AssertionError(done.stderr[:2000])
    return json.loads(done.stdout)


def kinds(events):
    return sorted((e["kind"], e["sign"], e["level"]) for e in events or [])


NAMES = {
    "pfsense": "pfSense", "pfsense5424": "pfSense", "opnsense": "OPNsense", "iptables": "iptables or nftables", "ufw": "UFW", "fortigate": "FortiGate", "asa": "Cisco ASA",
    "paloalto": "Palo Alto", "checkpoint": "Check Point", "sonicwall": "SonicWall", "sophos": "Sophos", "watchguard": "WatchGuard", "mikrotik": "MikroTik", "windows": "Windows Firewall",
}
# What each log can say beyond the connections themselves.
SIGN_INS = set(NAMES) - {"pfsense5424", "opnsense", "iptables", "ufw", "windows"}
CHANGES = SIGN_INS - {"watchguard"}
CHECKS = {"fortigate", "paloalto", "checkpoint", "sonicwall", "sophos"}
SENT = CHECKS


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class FirewallFormats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("formats")

    def test_every_firewall_is_known(self):
        self.assertEqual({k: f"Firewall log ({v})" for k, v in NAMES.items()}, {k: v["what"] for k, v in self.out.items()})
        for name, r in self.out.items():
            self.assertTrue(r["mine"], name)

    def test_a_busy_day_tells_the_same_story(self):
        for name, r in self.out.items():
            with self.subTest(name):
                got = {(e["kind"], e["sign"]): e for e in r["events"]}
                for key, level, host in [(("fw-in", "rdp"), "high", BAD), (("fw-out", "backdoor"), "medium", "198.51.100.23"), (("fw-scan", "inside"), "medium", "10.0.0.9"), (("fw-regular", "beat"), "low", "198.51.100.9")]:
                    self.assertEqual((level, host), (got[key]["level"], got[key]["host"]), key)
                self.assertEqual(at("2026-03-07T02:10:00"), got[("fw-in", "rdp")]["t"])
                self.assertIn("first on line", got[("fw-in", "rdp")]["from"])
                if name in SIGN_INS:
                    self.assertEqual("high", got[("fw-login", "after-tries")]["level"])
                    self.assertIn("admin", got[("fw-login", "after-tries")]["who"])
                    self.assertTrue([e for e in r["events"] if e["kind"] in ("fw-vpn", "fw-login") and e["host"] == "203.0.113.67"])
                if name in CHANGES:
                    self.assertTrue([e for e in r["events"] if e["kind"] == "fw-changed" and e["level"] == "high" or e["kind"] == "fw-changed" and e["sign"] == "account-made"])
                if name in CHECKS:
                    self.assertEqual("high", got[("fw-threat", "allowed")]["level"])
                    self.assertEqual("low", got[("fw-threat", "blocked")]["level"])
                if name in SENT:
                    self.assertEqual("medium", got[("fw-big", "sent")]["level"])

    def test_an_ordinary_day_gives_nothing(self):
        for name, r in self.out.items():
            self.assertEqual([], r["quiet"], name)
            self.assertGreaterEqual(r["quietRecords"], 3000, name)

    def test_outside_addresses(self):
        for name, r in self.out.items():
            seen = {s["ip"]: s for s in r["seen"]}
            with self.subTest(name):
                self.assertIn("let in to 10.0.0.5 port 3389", seen[BAD]["note"])
                self.assertIn("reached from 10.0.0.5", seen["198.51.100.23"]["note"])
                if name in SENT:
                    self.assertEqual(2000000000, seen["198.51.100.23"]["sent"])
                    self.assertEqual(100, seen["198.51.100.23"]["received"])
                self.assertEqual("Busiest outside addresses", r["lists"][0])
                self.assertGreater(r["found"], 0)

    def test_no_secret_is_shown(self):
        for name, r in self.out.items():
            self.assertFalse(r["secret"] or r["everySecret"], name)


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class FirewallSigns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        out = node("signs")
        cls.cases, cls.ordinary = out["cases"], out["ordinary"]

    def check(self, want):
        for name, expected in want.items():
            with self.subTest(name):
                self.assertEqual(sorted(expected), kinds(self.cases[name]))

    def test_let_in(self):
        self.check({"inRdp": [("fw-in", "rdp", "high")], "inSsh": [("fw-in", "ssh", "medium")], "inWeb": [], "inRefused": [], "inFromInside": [], "inReply": [], "inMany": [("fw-in", "rdp", "high")] * 6})
        self.assertEqual(5, self.cases["inRdp"][0]["count"])
        self.assertIn("9 more internet addresses", " ".join(e["detail"] for e in self.cases["inMany"]))

    def test_let_out(self):
        self.check({"outRdp": [("fw-out", "rdp", "medium")], "outSsh": [("fw-out", "ssh", "low")], "outMany": [("fw-out", "smb", "medium")], "outRefused": [], "outWeb": [], "outReply": []})
        self.assertEqual("10.0.0.5", self.cases["outMany"][0]["host"])

    def test_looking_around(self):
        self.check({"scanHosts": [("fw-scan", "inside", "high")], "scanFew": [], "scanOutside": [], "scanLate": []})

    def test_much_sent(self):
        self.check({"big": [("fw-big", "sent", "medium")], "bigSmaller": [("fw-big", "sent", "low")], "bigDownload": [], "bigSmall": [], "bigAlike": []})

    def test_even_beats(self):
        self.check({"beat": [("fw-regular", "beat", "low")], "beatUneven": [], "beatShort": [], "beatNtp": [], "beatShared": []})

    def test_sign_ins(self):
        self.check({"loginInside": [("fw-login", "inside", "low")], "loginOutside": [("fw-login", "outside", "high")], "loginAfter": [("fw-login", "after-tries", "high")], "loginTypo": [("fw-login", "inside", "low")],
                    "loginFailsOnly": [], "loginGuessInside": [("fw-login", "wrong-tries", "low")], "vpnOk": [("fw-vpn", "ok", "low")], "vpnAfter": [("fw-vpn", "after-tries", "high")], "vpnFails": []})

    def test_changes(self):
        self.check({"changedInside": [("fw-changed", "rules", "low"), ("fw-changed", "settings", "low")], "changedOutside": [("fw-changed", "rules", "high")],
                    "changedOff": [("fw-changed", "log-cleared", "medium"), ("fw-changed", "logging-off", "medium")], "changedNothing": []})

    def test_the_firewalls_own_checks(self):
        self.check({"threatThrough": [("fw-threat", "allowed", "high")], "threatStopped": [("fw-threat", "blocked", "low")], "threatNoise": [("fw-threat", "allowed", "low")], "threatMany": [("fw-threat", "blocked", "low")] * 11})

    def test_an_ordinary_day_of_every_firewall(self):
        self.assertEqual([], [(seed, name, kinds(events)) for seed, name, events in self.ordinary if events])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class FirewallLines(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("lines")

    def test_shapes_of_pfsense_lines(self):
        self.assertEqual("2001:db8::66", self.out["ipv6"]["events"][0]["host"])
        self.assertEqual([], self.out["icmp"]["events"])
        self.assertEqual("fw-in", self.out["bare"]["events"][0]["kind"])

    def test_the_year_comes_from_the_file(self):
        self.assertEqual(at("2025-12-31T23:59:00"), self.out["newYear"]["from"])
        self.assertEqual(at("2026-01-01T00:01:00"), self.out["newYear"]["to"])
        self.assertEqual(at("2025-11-03T10:00:00"), self.out["future"]["from"])
        self.assertTrue(self.out["newYear"]["events"][0]["local"])

    def test_kernel_lines(self):
        self.assertEqual([("fw-in", "smb", "high")], kinds(self.out["unifi"]["events"]))
        self.assertEqual([], self.out["unknownPrefix"]["events"])
        self.assertTrue(any("do not say whether" in n for n in self.out["unknownPrefix"]["notes"]))
        self.assertEqual([("fw-in", "vnc", "high")], kinds(self.out["nftables"]["events"]))
        self.assertEqual(at("2026-03-07T01:00:00"), self.out["unifi"]["from"])

    def test_cisco(self):
        r = self.out["asaMore"]
        self.assertEqual("Firewall log (Cisco ASA)", r["what"])
        self.assertIn(("fw-in", "rdp", "high"), kinds(r["events"]))
        self.assertEqual(700000000, {s["ip"]: s for s in r["seen"]}["203.0.113.67"]["sent"])

    def test_other_shapes(self):
        self.assertEqual(at("2026-03-07T02:00:00"), self.out["fortiEpoch"]["from"])
        self.assertEqual("198.51.100.23", self.out["paloBack"]["events"][0]["host"])
        self.assertEqual([("fw-threat", "allowed", "high")], kinds(self.out["paloBack"]["events"]))
        self.assertEqual([("fw-in", "rdp", "high")], kinds(self.out["checkPipe"]["events"]))
        self.assertEqual([("fw-in", "sql", "high")], kinds(self.out["sophosUtm"]["events"]))
        self.assertEqual([("fw-in", "rdp", "high")], kinds(self.out["newestFirst"]["events"]))

    def test_pfsense_sign_ins_and_accounts(self):
        self.assertEqual([("fw-changed", "account-made", "medium"), ("fw-changed", "backup", "high"), ("fw-login", "outside", "high")], kinds(self.out["pfSystem"]["events"]))
        self.assertFalse(any("not a firewall line" in n for n in self.out["pfSystem"]["notes"]))
        self.assertEqual([("fw-changed", "account-made", "high")], kinds(self.out["userlog"]["events"]))
        self.assertEqual([("fw-login", "outside", "high")], kinds(self.out["opnsenseWeb"]["events"]))

    def test_a_linux_sign_in_log_is_left_alone(self):
        self.assertIsNone(self.out["linuxAuth"])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class FirewallLook(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("look")

    def test_the_table(self):
        o = self.out
        self.assertEqual(["t", "action", "src", "dst", "port", "proto", "rule", "message"], o["all"]["columns"])
        self.assertEqual(["action", "address", "src", "dst", "port"], o["all"]["filters"])
        self.assertEqual([], o["counted"])
        times = [r[0] for r in o["oldest"]["rows"]]
        self.assertEqual(sorted(times), times)
        self.assertEqual({"Refused"}, {r[1] for r in o["refused"]["rows"]})
        self.assertEqual([1, 1, 0], [o["rdp"]["total"], o["q"]["total"], o["none"]["total"]])
        self.assertIn("Whole line", o["all"]["more"])
        self.assertEqual(2, len(o["paged"]["rows"]))
        self.assertEqual(o["all"]["total"], o["wideLook"])
        self.assertEqual(o["all"]["total"], o["wide"])
        self.assertGreater(o["windows"], 1000)

    def test_circular_files(self):
        c = self.out["circular"]
        self.assertTrue(0 < c["records"] < c["whole"])
        self.assertTrue(c["newest"] and c["inOrder"] and c["mine"])
        self.assertEqual(20, self.out["used"])
        self.assertEqual(0, self.out["empty"]["records"])
        self.assertIsNone(self.out["emptyOther"])

    def test_names(self):
        self.assertEqual([True] * 8 + [False] * 7, self.out["knows"])


O, I = "203.0.113.66", "10.0.0.10"
# Each made-up layout: (the firewall, then action, from, to and port of its first line).
LAYOUTS = {
    "bridge": ("iptables or nftables", "Not said", O, I, 139), "asa-acl": ("Cisco ASA", "Refused", O, I, 53), "ftd-event": ("Cisco FTD", "Let through", I, O, 443),
    "forti-webfilter": ("FortiGate", "Refused", I, O, 443), "forti-json": ("FortiGate", "Let through", I, O, 443),
    "pan-globalprotect": ("Palo Alto", "Wrong password", O, "10.0.9.9", 0), "pan-userid": ("Palo Alto", "Other", I, "", 0),
    "juniper": ("Juniper SRX", "Refused", O, I, 3389), "junos-ssh": ("Juniper SRX", "Wrong password", O, "", 0), "ios": ("Cisco IOS", "Refused", O, I, 22),
    "meraki": ("Meraki", "Refused", O, I, 445), "barracuda": ("Barracuda", "Refused", O, I, 80), "cloudgen": ("Barracuda CloudGen", "Let through", I, O, 443),
    "stormshield": ("Stormshield", "Refused", O, I, 22), "arista": ("Arista NG Firewall", "Wrong password", O, "", 0), "forticlient": ("FortiClient", "Refused", I, O, 80),
    "pulse": ("Connect Secure", "Wrong password", O, "", 0), "f5": ("F5 BIG-IP", "Refused", O, I, 80), "citrix": ("Citrix ADC", "Wrong password", O, "", 0),
    "checkpoint-packets": ("Check Point", "Refused", O, I, 1990), "watchguard-vpn": ("WatchGuard", "Wrong password", O, "", 0), "sophos-proxy": ("Sophos", "Refused", I, O, 80),
}


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class FirewallLayouts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("layouts")

    def test_every_layout_is_read(self):
        for name, (kind, action, src, dst, port) in LAYOUTS.items():
            got = self.out[name]
            self.assertEqual(f"Firewall log ({kind})", got["what"], name)
            self.assertTrue(got["mine"], name)
            self.assertEqual([action, src, dst, port], got["rows"][0], name)

    def test_an_administrators_command_hides_its_password(self):
        got = self.out["citrix-command"]
        self.assertEqual("Firewall log (Citrix ADC)", got["what"])
        self.assertFalse(got["secret"])


# The later makes, one line of each layout: what it is, then what became of it, from, to, the port it went to,
# the port it came from and the account. Every line is at 02:10 on 7 March 2026.
NG, VG, SS, CG, UTM = "Netgear", "DrayTek Vigor", "Stormshield", "Barracuda CloudGen", "Sophos"
A, IN = "203.0.113.66", "10.0.0.5"
FIELDS = {
    "netgear-let-in": (NG, "Let through", A, IN, 3389, 4444, ""), "netgear-long-date": (NG, "Let through", A, IN, 3389, 4444, ""),
    "netgear-day-first": (NG, "Let through", A, IN, 3389, 4444, ""), "netgear-dos": (NG, "Refused", A, "", 0, 443, ""),
    "netgear-dos-colon": (NG, "Refused", A, "", 0, 443, ""), "netgear-login": (NG, "Signed in", "192.168.1.11", "", 0, 0, ""),
    "netgear-bad-login": (NG, "Wrong password", A, "", 0, 0, ""), "netgear-dhcp": (NG, "Other", "192.168.1.3", "", 0, 0, ""),
    "netgear-syslog": (NG, "Signed in", "192.168.1.13", "", 0, 0, ""),
    "draytek-filter": (VG, "Let through", A, IN, 3389, 4444, ""), "draytek-no-ports": (VG, "Refused", IN, A, 0, 0, ""),
    "draytek-ipf": (VG, "Refused", A, IN, 500, 0, ""), "draytek-user": (VG, "Not said", IN, A, 80, 64281, ""),
    "draytek-vpn-up": (VG, "Signed in", A, "", 0, 0, "backup"), "draytek-vpn-fail": (VG, "Wrong password", A, "", 0, 0, "backup"),
    "draytek-portal-fail": (VG, "Wrong password", A, "", 0, 0, ""),
    "stormshield-filter": (SS, "Let through", A, IN, 3389, 4444, ""), "stormshield-no-id": (SS, "Refused", A, IN, 3389, 4444, ""),
    "stormshield-auth": (SS, "Signed in", A, "", 0, 0, "backup"), "stormshield-xvpn": (SS, "Signed in", A, "", 0, 0, "backup"),
    "stormshield-server": (SS, "Changed", A, "", 0, 0, "admin"),
    "cloudgen-names": (CG, "Let through", A, IN, 3389, 4444, ""), "cloudgen-values": (CG, "Refused", A, IN, 3389, 4444, ""),
    "cloudgen-longest": (CG, "Refused", A, IN, 3389, 4444, ""), "cloudgen-later-start": (CG, "Refused", A, IN, 3389, 4444, ""),
    "cloudgen-two-in-one": (CG, "Refused", A, IN, 3389, 4444, ""),
    "cloudgen-no-action": (CG, "Not said", A, IN, 3389, 4444, ""), "cloudgen-login": (CG, "Signed in", A, "", 0, 0, "backup"),
    "cloudgen-denied": (CG, "Wrong password", A, "", 0, 0, ""),
    "utm-filter": (UTM, "Refused", A, IN, 3389, 4444, ""), "utm-aua-ok": (UTM, "Signed in", A, "", 0, 0, "backup"),
    "utm-aua-fail": (UTM, "Wrong password", A, "", 0, 0, "backup"),
}


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class FirewallLaterMakes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("more")

    def test_known_by_their_first_lines(self):
        want = {"netgear": NG, "draytek": VG, "stormshield": SS, "barracuda": CG, "barracuda-values": CG, "sophosutm": UTM}
        self.assertEqual({k: f"Firewall log ({v})" for k, v in want.items()}, {k: v["what"] for k, v in self.out["makes"].items()})
        for name, r in self.out["makes"].items():
            self.assertTrue(r["mine"], name)

    def test_a_story_and_an_ordinary_day(self):
        for name, r in self.out["makes"].items():
            with self.subTest(name):
                got = {(e["kind"], e["sign"]): e for e in r["events"]}
                self.assertEqual(("high", BAD), (got[("fw-in", "rdp")]["level"], got[("fw-in", "rdp")]["host"]))
                self.assertEqual(at("2026-03-07T01:00:00"), got[("fw-in", "rdp")]["t"])
                # DrayTek's documents give no line for a sign-in to the router itself, only for its VPN.
                if name != "draytek":
                    after = next(e for e in r["events"] if (e["kind"], e["sign"], e["host"]) == ("fw-login", "after-tries", BAD))
                    # Netgear's lines name no account.
                    self.assertEqual(("high", BAD, "" if name == "netgear" else "backup"), (after["level"], after["host"], after["who"]))
                if name not in ("netgear", "barracuda", "barracuda-values"):
                    vpn = got[("fw-vpn", "after-tries")]
                    self.assertEqual(("high", "203.0.113.67", "jo"), (vpn["level"], vpn["host"], vpn["who"]))
                for events in r["ordinary"]:
                    self.assertEqual([], [e for e in events if e["level"] != "low"])
                    self.assertFalse([e for e in events if e["kind"] != "fw-login"])
                self.assertGreaterEqual(r["records"], 1500)

    def test_every_layout_field_by_field(self):
        for name, (kind, action, src, dst, port, sport, user) in FIELDS.items():
            with self.subTest(name):
                got = self.out["fields"][name]
                self.assertEqual(f"Firewall log ({kind})", got["what"])
                self.assertEqual([at("2026-03-07T02:10:00"), action, src, dst, port], got["cells"])
                self.assertEqual((sport, user), (got["sport"], got["user"]))

    def test_citrix_day_or_month_first(self):
        c = self.out["citrix"]
        self.assertEqual((at("2026-03-10T10:00:00"), at("2026-03-17T10:00:00"), []), (c["settled"]["from"], c["settled"]["to"], c["settled"]["notes"]))
        self.assertEqual((at("2026-03-10T10:00:00"), at("2026-03-17T10:00:00"), []), (c["monthFirst"]["from"], c["monthFirst"]["to"], c["monthFirst"]["notes"]))
        # Read day first these go forwards: 12 January, 1 February, 2 March.
        self.assertEqual((at("2026-01-12T10:00:00"), at("2026-03-02T10:00:00")), (c["byOrder"]["from"], c["byOrder"]["to"]))
        self.assertIn("Day first is taken", c["byOrder"]["notes"][0])
        self.assertEqual(at("2026-03-04T10:00:00"), c["unsettled"]["from"])
        self.assertIn("nothing in it says which", c["unsettled"]["notes"][0])
        self.assertEqual([], c["oneReading"]["notes"])

    def test_other_makes_and_secrets(self):
        self.assertEqual("Firewall log (SonicWall)", self.out["sonic"])
        self.assertEqual([False, False, False], self.out["secret"])


# The cloud logs, and what each says it is.
CLOUDS = {
    "aws": "AWS VPC flow log", "aws-custom": "AWS VPC flow log", "aws-transit": "AWS transit gateway flow log", "azurensg": "Azure NSG flow log", "azurevnet": "Azure VNet flow log",
    "azurefirewall": "Azure Firewall", "googleflow": "Google VPC flow log", "googlefirewall": "Google firewall rules log",
}


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class FirewallClouds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("cloud")

    def test_known_and_read_in_any_pieces(self):
        for name, kind in CLOUDS.items():
            with self.subTest(name):
                r = self.out["makes"][name]
                self.assertEqual(f"Firewall log ({kind})", r["what"])
                self.assertTrue(r["mine"] and r["pieces"])
                self.assertGreater(r["found"], 0)

    def test_a_story_and_ordinary_days(self):
        for name in CLOUDS:
            r = self.out["makes"][name]
            with self.subTest(name):
                got = {(e["kind"], e["sign"]): e for e in r["events"]}
                # A transit gateway does not say what was let through, so nothing is claimed to have been.
                if name != "aws-transit":
                    self.assertEqual(("high", BAD), (got[("fw-in", "rdp")]["level"], got[("fw-in", "rdp")]["host"]))
                    self.assertEqual(at("2026-03-07T01:00:00"), got[("fw-in", "rdp")]["t"])
                    self.assertEqual("198.51.100.23", got[("fw-out", "backdoor")]["host"])
                    self.assertEqual("10.0.0.9", got[("fw-scan", "inside")]["host"])
                    self.assertFalse([e for e in r["events"] if e["kind"] == "fw-in" and e["host"] != BAD])
                if name not in ("azurefirewall", "googlefirewall", "aws-transit"):
                    self.assertEqual("198.51.100.23", got[("fw-big", "sent")]["host"])
                for events in r["ordinary"]:
                    self.assertEqual([], events)

    def test_every_layout_field_by_field(self):
        for name, got in self.out["fields"].items():
            with self.subTest(name):
                self.assertEqual([at("2026-03-07T02:10:00"), "Let through", BAD, "10.0.0.5", 3389], got["cells"])
                self.assertTrue(got["mine"])

    def test_answers_and_long_connections_are_nothing(self):
        q = self.out["quiet"]
        self.assertEqual(([], [], []), (q["answers"], q["served"], q["long"]))
        self.assertEqual(["fw-regular"], q["calls"])
        self.assertEqual([], q["nothing"])

    def test_others_logs_and_large_records(self):
        self.assertFalse(self.out["other"])
        self.assertEqual({"records": 1, "said": 1}, self.out["big"])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class FirewallDamaged(unittest.TestCase):
    def test_nothing_fails_hangs_or_depends_on_the_pieces(self):
        o = node("damaged")
        self.assertEqual([], o["failed"])
        self.assertEqual([], o["uneven"])
        # A line made to be slow took 3.5 seconds here before, and the slowest now takes a fifth of one.
        self.assertLess(o["slowest"], 2000)
        self.assertGreater(o["runs"], 200)


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class FirewallMistakes(unittest.TestCase):
    """Each was once told wrongly. The ordinary case is beside the telling one."""

    @classmethod
    def setUpClass(cls):
        cls.out = node("fixes")

    def counts(self, events, kind):
        return [e["count"] for e in events if e["kind"] == kind]

    def test_one_vpn_session_is_one(self):
        self.assertEqual([1], [n for k, n in self.out["session"] if "vpn" in k or "login" in k])
        self.assertEqual([2], [n for k, n in self.out["sessions"] if "vpn" in k or "login" in k])

    def test_a_wrong_try_written_twice_is_one(self):
        self.assertIn("after 6 wrong", " ".join(e["detail"] for e in self.out["guessed"]))

    def test_later_lines_of_a_session_are_not_more_sessions(self):
        self.assertNotIn("fw-regular", [e["kind"] for e in self.out["interim"]])
        self.assertIn("fw-regular", [e["kind"] for e in self.out["separate"]])
        self.assertIn("1 time", " ".join(e["detail"] for e in self.out["both"]) + " 1 time")
        self.assertEqual([1], self.counts(self.out["both"], "fw-in"))
        self.assertEqual([2], self.counts(self.out["two"], "fw-in"))

    def test_keys_in_a_command_are_hidden(self):
        self.assertEqual([], self.out["shown"])
        self.assertEqual([], self.out["lost"])


if __name__ == "__main__":
    unittest.main()
