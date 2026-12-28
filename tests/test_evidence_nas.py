"""Logs of storage boxes: docs/evidence/nas.js and the files docs/evidence/nas.make.js writes.

Everything in them is made up (tests/evidence_nas.js has them all). Each box has files that tell of a break-in and
files of an ordinary month, which must give nothing above "low". No password or token may be in any result.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
T = int(datetime(2026, 3, 12, 2, 0, tzinfo=timezone.utc).timestamp())
FAR, SECRET = "203.0.113.7", "S3CR3T-NEVER-SHOWN"


def node(what: str):
    """Runs the harness. None when Node is older than 20."""
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_nas.js"), str(ROOT), what], capture_output=True, text=True, encoding="utf-8", timeout=600)
    if done.returncode == 3:
        return None
    if done.returncode:
        raise AssertionError(done.stderr[:2000])
    return json.loads(done.stdout)


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class NasEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("read")
        if cls.out is None:
            raise unittest.SkipTest("Node is older than 20")
        cls.results = cls.out["results"]

    def signs(self, name, levels=("medium", "high")):
        return {(e["kind"], e["sign"], e["level"]) for e in self.results[name]["events"] if e["level"] in levels}

    def one(self, name, sign):
        found = [e for e in self.results[name]["events"] if e["sign"] == sign]
        self.assertEqual(1, len(found), (name, sign, found))
        return found[0]

    def facts(self, name):
        return {f["label"]: f["value"] for f in self.results[name]["machine"]}

    def test_ordinary_months_are_quiet(self):
        for name in ("synoOrdinaryConn", "synoOrdinarySystem", "synoOrdinaryXfer", "qnapOrdinary", "autorunOrdinary", "crontabOrdinary", "netgearOrdinary", "ontapOrdinary", "truenasOrdinary"):
            with self.subTest(name):
                self.assertEqual(set(), self.signs(name))
                self.assertGreater(self.results[name]["records"], 0)
                self.assertEqual([], self.results[name]["seen"])

    def test_synology_sign_ins(self):
        guess = self.one("synoConn", "guessing")
        self.assertEqual((FAR, 30, "medium", T, T + 580), (guess["host"], guess["count"], guess["level"], guess["first"], guess["t"]))
        after = self.one("synoConn", "after-failures")
        self.assertEqual(("admin", FAR, "high", T + 700), (after["who"], after["host"], after["level"], after["t"]))
        plain = self.one("synoConn", "internet")
        self.assertEqual(("j.example", "198.51.100.9", "medium"), (plain["who"], plain["host"], plain["level"]))
        self.assertIn("SSH", plain["detail"])
        seen = {s["ip"]: s for s in self.results["synoConn"]["seen"]}
        self.assertEqual({FAR, "198.51.100.9"}, set(seen))
        self.assertEqual((31, T, T + 700), (seen[FAR]["n"], seen[FAR]["first"], seen[FAR]["last"]))

    def test_synology_system_log(self):
        self.assertEqual({
            ("nas-account", "made", "medium"), ("nas-account", "deleted", "medium"), ("nas-admin", "rights", "medium"), ("nas-guard-off", "ssh-on", "medium"),
            ("nas-guard-off", "protection-off", "medium"), ("nas-destroyed", "destroyed", "high"), ("nas-share", "guest", "medium"), ("nas-package", "by-hand", "medium"),
            ("nas-logs-cleared", "cleared", "high"), ("nas-malware", "found", "high")}, self.signs("synoSystem"))
        self.assertEqual({"backup2", "s.sample"}, {a["name"] for a in self.results["synoSystem"]["accounts"]})

    def test_synology_transfers(self):
        wave = self.one("synoXfer", "rename-wave")
        self.assertEqual(("admin", FAR, 400, "high"), (wave["who"], wave["host"], wave["count"], wave["level"]))
        self.assertIn(".deadbolt", wave["detail"])
        self.assertEqual("high", self.one("synoXfer", "ransom-note")["level"])
        self.assertEqual(60, self.one("synoXfer", "delete-wave")["count"])
        self.assertEqual(["Files given the ending .deadbolt"], [x["title"] for x in self.results["synoXfer"]["lists"]])

    def test_synology_machine(self):
        self.assertEqual("DSM 7.2.1 build 69057 update 3", self.facts("synoVersion")["System software"])
        self.assertEqual("DS920+", self.facts("synoInfo")["Model"])

    def test_exported_logs(self):
        self.assertIn(("nas-signin", "internet", "medium"), self.signs("csv"))
        self.assertIn(("nas-account", "made", "medium"), self.signs("csv"))
        self.assertTrue(all(e["local"] for e in self.results["csv"]["events"]))
        self.assertIn(("nas-signin", "internet", "medium"), self.signs("html"))
        self.assertEqual(T, self.one("html", "internet")["t"])

    def test_qnap(self):
        self.assertEqual(15, self.one("qnapConn", "guessing")["count"])
        self.assertEqual("high", self.one("qnapConn", "after-failures")["level"])
        wave = self.one("qnapConn", "delete-wave")
        self.assertEqual((350, "medium"), (wave["count"], wave["level"]))
        self.assertEqual({("nas-account", "made", "high"), ("nas-destroyed", "destroyed", "high"), ("nas-malware", "found", "high"), ("nas-guard-off", "telnet-on", "high")}, self.signs("qnapEvents"))
        self.assertEqual("", self.one("qnapEvents", "found")["host"])
        self.assertIn(("nas-signin", "internet", "medium"), self.signs("qnapCsv"))

    def test_qnap_start_up(self):
        self.assertEqual(2, len(self.results["autorun"]["events"]))
        self.assertTrue(all(e["level"] == "high" and e["command"] for e in self.results["autorun"]["events"]))
        self.assertEqual({("nas-task", "cron", "high")}, self.signs("crontab"))
        self.assertIn("kworker", self.results["crontab"]["events"][0]["command"])
        self.assertEqual(["low"], [e["level"] for e in self.results["autorunOrdinary"]["events"]])
        facts = self.facts("qnapSettings")
        self.assertEqual(("TS-453D", "NAS01", "QTS 5.1.0 build 20260101"), (facts["Model"], facts["Host name"], facts["System software"]))
        self.assertNotIn("Q000X00001", json.dumps(self.results["qnapSettings"]))

    def test_netgear(self):
        self.assertEqual({("nas-guess", "guessing", "medium"), ("nas-signin", "after-failures", "high"), ("nas-account", "deleted", "medium"),
                          ("nas-destroyed", "destroyed", "high"), ("nas-guard-off", "ssh-on", "medium")}, self.signs("netgear"))

    def test_netapp(self):
        self.assertEqual({("nas-signin", "internet", "medium"), ("nas-account", "made", "medium"), ("nas-destroyed", "destroyed", "high"), ("nas-logs-cleared", "cleared", "high")}, self.signs("ontap"))
        self.assertEqual({5, 1}, {e["count"] for e in self.results["ontap"]["events"] if e["sign"] == "destroyed"})
        self.assertEqual({("nas-malware", "found", "high")}, self.signs("ems"))

    def test_truenas(self):
        self.assertEqual({("nas-signin", "internet", "medium"), ("nas-destroyed", "destroyed", "high"), ("nas-account", "made", "medium"), ("nas-files", "rename-wave", "high")}, self.signs("truenas"))

    def test_line_ends_and_encodings(self):
        for name, both in self.out["variants"].items():
            for events in both:
                self.assertEqual([(e["t"], e["sign"], e["count"]) for e in self.results[name]["events"]], [(e["t"], e["sign"], e["count"]) for e in events], name)

    def test_which_files(self):
        knows = self.out["knows"]
        for path in ("var\\log\\messages", "var\\log\\auth.log", "etc\\crontab", "var\\log\\audit\\audit.log", "history", "windows\\system32\\winevt\\logs\\security.evtx", "system_log.csv", "var\\log\\syslog", "version"):
            self.assertFalse(knows.pop(path), path)
        self.assertEqual([], [p for p, yes in knows.items() if not yes])
        self.assertEqual(["Synology support file (debug.dat)", "QNAP diagnostic file", "Netgear ReadyNAS log bundle (Download Logs)", "TrueNAS debug file", "NetApp log collection", ""], self.out["bundles"])
        self.assertEqual([None] * len(self.out["notOurs"]), self.out["notOurs"])

    def test_other_layouts(self):
        out = node("formats")
        def got(name):
            return sorted((e["kind"], e["sign"], e["level"], e["who"], e["host"]) for e in out["formats"][name]["events"])
        self.assertEqual({k: True for k in out["mine"]}, out["mine"])
        self.assertEqual({k: False for k in out["others"]}, out["others"])
        # Two records on one line, and the box deleting its own old snapshot is no attack.
        self.assertEqual(5, out["formats"]["qnap"]["records"])
        self.assertEqual([("nas-account", "changed", "high", "admin", FAR), ("nas-destroyed", "destroyed", "high", "admin", FAR), ("nas-signin", "internet", "medium", "admin", FAR)], got("qnap"))
        self.assertEqual([("nas-account", "deleted", "medium", "admin", ""), ("nas-admin", "rights", "medium", "admin", ""), ("nas-files", "ransom-note", "high", "admin", FAR),
            ("nas-guess", "guessing", "low", "", FAR), ("nas-signin", "internet", "medium", "admin", "198.51.100.9")], got("synology"))
        person = "EXAMPLE\\j.example"
        self.assertEqual([("nas-destroyed", "destroyed", "high", person, ""), ("nas-destroyed", "destroyed", "high", person, ""), ("nas-destroyed", "destroyed", "medium", person, FAR),
            ("nas-guard-off", "protection-off", "high", person, "")], got("veeam"))
        self.assertEqual([("nas-signin", "internet", "medium", "S-1-5-21-1-2-3-1001", FAR)], got("onefs"))
        self.assertEqual([("nas-destroyed", "destroyed", "high", "j.example", FAR)], got("pure"))
        self.assertEqual([], got("truenas"))
        self.assertEqual(["before1", "after22", "before1"], out["wal"])

    def test_endings_dates_scans_locks_and_notes(self):
        got = node("fixes")
        self.assertNotIn("rename-wave", got["moved"] + got["source"] + got["unknown"] + got["kept"])
        self.assertIn("rename-wave", got["given"])
        self.assertEqual(got["dates"], {"over": [["2026-03-12", "2026-03-13"], 0], "american": [["2026-03-12", "2026-03-13"], 0],
                                        "newest": [["2026-03-11", "2026-03-12", "2026-04-02"], 1], "nothing": [["2026-03-04"], 1]})
        self.assertEqual(got["scans"], [0, 0, 0, 0, 0])
        self.assertEqual(got["finds"], [1, 1, 1])
        self.assertEqual(got["lock"], [0, 1])
        self.assertEqual(got["notes"], [0, 0, 1, 1])

    def test_no_password_of_a_command_line(self):
        got = node("fixes")
        self.assertEqual(got["passwords"], [])
        self.assertFalse(got["address"])

    def test_no_secret_is_shown(self):
        self.assertNotIn(SECRET, json.dumps(self.results))
        opened = node("look")
        self.assertNotIn(SECRET, json.dumps(opened))
        self.assertEqual(33, opened["synoConn"]["total"])
        self.assertEqual("(hidden)", opened["synoConn"]["rows"][0]["cells"][9])
        self.assertEqual(1, opened["searched"]["total"])
        self.assertTrue(all(v["title"] and v["total"] for v in opened.values()))

    def test_damaged_files(self):
        self.assertGreater(node("damaged")["tried"], 300)

    def test_large_log(self):
        got = node("large")
        self.assertGreater(got["size"], 16 * 1024 ** 2)
        self.assertEqual((200000, 1), (got["records"], len(got["events"])))
        self.assertLess(got["seconds"], 60)


if __name__ == "__main__":
    unittest.main()
