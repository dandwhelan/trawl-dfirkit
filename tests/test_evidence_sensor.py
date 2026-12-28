"""Sensor, proxy and name server logs: docs/evidence/sensor.js and the logs docs/evidence/sensor.make.js writes.

Everything in them is made up (tests/evidence_sensor.js has them all). Each format is read and must give the same story,
each kind of event is set beside what must give none, and damaged files must neither hang nor fail.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import time
import unittest
from functools import lru_cache
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BAD = "203.0.113.66"


@lru_cache(maxsize=None)
def node(what: str):
    """Runs the harness once for each part of it. Skips when Node is older than 20."""
    done = subprocess.run(["node", str(ROOT / "tests" / "evidence_sensor.js"), str(ROOT), what], capture_output=True, text=True, encoding="utf-8", timeout=600)
    if done.returncode == 3:
        raise unittest.SkipTest("Node is older than 20")
    if done.returncode:
        raise AssertionError(done.stderr[:2000])
    return json.loads(done.stdout)


def kinds(events):
    return sorted((e["kind"], e["sign"], e["level"]) for e in events or [])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class SensorFormats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("formats")

    def test_every_format_is_known(self):
        for name, r in self.out.items():
            self.assertTrue(r["mine"], name)
            self.assertTrue(r["what"].startswith("Network sensor"), name)

    def test_alerts_read_the_same(self):
        for name, r in self.out.items():
            if not name.startswith("alerts"):
                continue
            # Snort's full and CSV forms have nowhere to say that a packet was dropped, or they say it.
            web = "medium" if name.split()[1] in ("snortFull", "snortSyslog") else "low"
            self.assertEqual([("sensor-alert", "scan", "low"), ("sensor-alert", "trojan", "high"), ("sensor-alert", "web", web)], kinds(r["events"]), name)
            self.assertEqual(3, r["found"], name)
            self.assertFalse(r["secret"], name)

    def test_web_logs_find_the_download(self):
        for name, r in self.out.items():
            if not name.startswith("http"):
                continue
            self.assertEqual([("sensor-download", "program", "medium")], kinds(r["events"]), name)
            self.assertEqual(BAD, r["events"][0]["host"], name)
            self.assertNotIn("token", r["events"][0]["detail"], name)
            self.assertFalse(r["secret"], name)

    def test_name_logs_find_the_tunnel(self):
        for name, r in self.out.items():
            if not name.startswith("dns"):
                continue
            self.assertEqual([("sensor-dns", "tunnel", "medium")], kinds(r["events"]), name)
            self.assertEqual("example.com", r["events"][0]["host"], name)
            self.assertEqual(450, r["records"], name)

    def test_leases_are_listed(self):
        r = self.out["dhcp"]
        self.assertEqual([], r["events"])
        self.assertEqual(2, len(r["lists"][0]["rows"]))


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class SensorSigns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = node("signs")

    def only(self, name, kind, sign, level):
        self.assertEqual([(kind, sign, level)], kinds(self.out[name]), name)

    def test_alerts(self):
        self.only("success", "sensor-alert", "success", "high")
        self.only("won", "sensor-alert", "success", "high")
        self.only("callback", "sensor-alert", "trojan", "high")
        self.only("stopped", "sensor-alert", "trojan", "low")
        self.only("attempt", "sensor-alert", "exploit", "medium")
        self.only("scanIn", "sensor-alert", "scan", "low")
        self.only("policy", "sensor-alert", "policy", "low")
        self.assertEqual(500, self.out["scanIn"][0]["count"])

    def test_the_noise_of_the_internet_is_grouped(self):
        events = self.out["background"]
        self.assertLessEqual(len(events), 6)
        self.assertEqual({"low"}, {e["level"] for e in events})
        self.assertEqual(30, sum(e["count"] for e in events))

    def test_behaviour(self):
        self.only("beacon", "sensor-beacon", "beat", "low")
        self.only("big", "sensor-big", "sent", "medium")
        self.only("inside", "sensor-inside", "lateral", "medium")
        self.only("dns", "sensor-dns", "tunnel", "medium")
        self.only("download", "sensor-download", "program", "medium")
        self.only("ssh", "sensor-signin", "ssh", "medium")
        self.only("rdp", "sensor-signin", "rdp", "medium")
        self.only("sshGuessed", "sensor-signin", "after-tries", "high")

    def test_ordinary_things_give_nothing(self):
        for name in ("beaconShared", "beaconShort", "beaconUneven", "bigDown", "insideFew", "downloadNot", "sshNot", "rdpUnsure", "quiet"):
            self.assertEqual([], self.out[name], name)


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class SensorLook(unittest.TestCase):
    def test_table(self):
        out = node("look")
        self.assertEqual(5, out["total"])
        self.assertEqual(["t", "sort", "src", "dst", "port", "action", "what"], out["columns"])
        self.assertEqual((1, 2, 3), (out["q"], out["port"], out["src"]))
        self.assertFalse(out["secret"])
        self.assertTrue(out["hidden"])
        self.assertEqual(3, out["full"]["total"])


RADIUS = ("dts", "odbc", "ias", "ise", "radiuslog", "detail")
MAIL = ("esa", "cef", "forti", "amavis", "rspamd", "exim", "cuda", "tap", "pod", "mime", "mime2")
WEB = ("umbDns", "umbProxy", "umbIp", "forcepoint")


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class SensorServers(unittest.TestCase):
    """RADIUS servers, Cisco Umbrella, Forcepoint and mail gateways, each on made-up lines."""

    @classmethod
    def setUpClass(cls):
        cls.out = node("servers")

    def test_each_is_known_and_shows_no_secret(self):
        for name, both in self.out.items():
            for day in ("told", "ordinary"):
                if day not in both:
                    continue
                self.assertTrue(both[day]["mine"], (name, day))
                self.assertFalse(both[day]["secret"], (name, day))
                self.assertEqual(2026, time.gmtime(both[day]["from"]).tm_year, (name, day))

    def test_an_ordinary_day_tells_nothing(self):
        for name, both in self.out.items():
            self.assertEqual([], both["ordinary"]["events"], name)
            self.assertTrue(both["ordinary"]["records"], name)

    def test_a_sign_in_from_the_internet_after_refusals(self):
        for name in RADIUS:
            r = self.out[name]["told"]
            self.assertEqual([("sensor-signin", "after-tries", "high")], kinds(r["events"]), name)
            event = r["events"][0]
            self.assertEqual("198.51.100.7", event["host"], name)
            self.assertIn("backup", event["who"], name)
            self.assertIn("after 6 refused tries", event["detail"], name)
            self.assertEqual([["198.51.100.7", 1, 6]], r["seen"], name)
            self.assertTrue(r["what"].startswith("Sign-in server log"), name)
            # The first line read back.
            self.assertEqual(("Sign-in", "198.51.100.7", "Stopped or refused"), (r["row"]["sort"], r["row"]["src"], r["row"]["action"]), name)
            self.assertIn("backup", r["row"]["what"], name)
            # Six tries from a device with no address are not very many.
            self.assertEqual([], self.out[name]["inside"], name)

    def test_umbrella_and_forcepoint(self):
        level = {"umbDns": "medium", "umbProxy": "high", "umbIp": "high", "forcepoint": "high"}
        for name in WEB:
            r = self.out[name]["told"]
            self.assertEqual([("sensor-alert", "trojan", level[name])], kinds(r["events"]), name)
            self.assertEqual("10.0.0.50", r["row"]["src"], name)
        self.assertEqual("203.0.113.66", self.out["umbIp"]["told"]["row"]["dst"])
        self.assertEqual("Admin change", self.out["umbAudit"]["ordinary"]["row"]["sort"])
        self.assertEqual(2, self.out["umbAudit"]["ordinary"]["records"])

    def test_mail_with_a_threat(self):
        delivered = {"esa", "cef", "amavis", "tap", "pod", "mime"}
        for name in MAIL:
            r = self.out[name]["told"]
            self.assertEqual([("sensor-mail", "malware", "medium" if name in delivered else "low")], kinds(r["events"]), name)
            event = r["events"][0]
            self.assertEqual("bad@example.net", event["sender"], name)
            self.assertEqual("Mail", r["row"]["sort"], name)
            self.assertTrue(r["what"].startswith("Mail gateway log"), name)
            self.assertNotIn("\\", event["file"], name)
            if name != "exim":
                self.assertEqual("backup@example.com", event["to"][0], name)
            if name not in ("exim", "amavis", "rspamd"):
                self.assertEqual("Invoice", event["subject"], name)
        esa = self.out["esa"]["told"]["events"][0]
        self.assertEqual((2, "198.51.100.7"), (esa["count"], esa["host"]))
        self.assertEqual(("a.zip", "c" * 64), (self.out["tap"]["told"]["events"][0]["file"], self.out["tap"]["told"]["events"][0]["hash"]))


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class SensorDamaged(unittest.TestCase):
    def test_damaged_and_other_files(self):
        out = node("damaged")
        self.assertTrue(out["pieces"])
        self.assertEqual([], out["claimed"])
        self.assertEqual({"yes": [], "no": []}, out["knows"])


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class SensorMistakes(unittest.TestCase):
    """Each was once told wrongly. The ordinary case is beside the telling one."""

    @classmethod
    def setUpClass(cls):
        cls.out = node("fixes")

    def test_only_tries_that_failed_that_day_count(self):
        for name in ("unsaid", "old"):
            self.assertNotIn("failed tr", " ".join(e["detail"] for e in self.out[name]), name)
            self.assertNotIn("high", [e["level"] for e in self.out[name]], name)
        self.assertIn("after 5 failed tries", " ".join(e["detail"] for e in self.out["guessed"]))

    def test_a_machine_inside_is_not_lost_in_the_noise(self):
        (own,) = [e for e in self.out["inside"] if "10.0.0.66" in e["detail"] + e["host"]]
        self.assertNotEqual("low", own["level"])
        self.assertEqual({"low"}, {e["level"] for e in self.out["noise"]})

    def test_slash_dates_are_read_one_way_for_the_file(self):
        day = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%m-%d")
        for name in ("dayFirst", "monthFirst"):
            self.assertEqual(["03-01", "03-13"], [day(t) for t in self.out[name][:2]], name)
        self.assertEqual(["03-01", "03-02"], [day(t) for t in self.out["unsure"][:2]])
        self.assertEqual(1, self.out["unsure"][2])
        for name in ("radiusDay", "radiusMonth"):
            self.assertEqual(["03-01", "03-13"], [day(t) for t in self.out[name]], name)


if __name__ == "__main__":
    unittest.main()
