"""Sensor, proxy and name server logs: docs/evidence/sensor.js and the logs docs/evidence/sensor.make.js writes.

Everything in them is made up (tests/evidence_sensor.js has them all). Each format is read and must give the same story,
each kind of event is set beside what must give none, and damaged files must neither hang nor fail.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from functools import lru_cache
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


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class SensorDamaged(unittest.TestCase):
    def test_damaged_and_other_files(self):
        out = node("damaged")
        self.assertTrue(out["pieces"])
        self.assertEqual([], out["claimed"])
        self.assertEqual({"yes": [], "no": []}, out["knows"])


if __name__ == "__main__":
    unittest.main()
