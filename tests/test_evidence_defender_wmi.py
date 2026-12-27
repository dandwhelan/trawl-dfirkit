"""Defender's own detection records and the WMI store: docs/evidence/defender.js and docs/evidence/wmi.js, and what the page's
worker makes of them beside the event logs. Every file here is made up, by the .make.js beside each reader."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIRST, OTHER = "11111111-2222-3333-4444-555555555555", "99999999-2222-3333-4444-555555555555"
HISTORY = "C/ProgramData/Microsoft/Windows Defender/Scans/History/Service/DetectionHistory/0A/"
LOG = "C/Windows/System32/winevt/Logs/Microsoft-Windows-Windows Defender%4Operational.evtx"
STORE = "C/Windows/System32/wbem/Repository/OBJECTS.DATA"


@unittest.skipUnless(shutil.which("node"), "Node.js is not here")
class DefenderAndWmi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.work = Path(cls.folder.name)
        for name in ("defender", "wmi"):  # each checks its reader and stops at the first thing that is wrong
            cls.node(f"evidence_{name}.js", cls.work)

    @classmethod
    def node(cls, script, *given):
        done = subprocess.run(["node", str(ROOT / "tests" / script), str(ROOT), *map(str, given)], capture_output=True, text=True, encoding="utf-8", timeout=300)
        if done.returncode:
            raise AssertionError(done.stderr[-3000:])
        return done.stdout

    def case(self, **files):
        got = json.loads(self.node("worker_evidence.js", "files", *(f"{self.work / name}={at}" for name, at in files.items())))
        self.assertEqual(got["evidence"]["failed"], [])
        return got

    def found(self, got, rule):
        return [f for f in got["findings"] if f["rule"] == rule]

    def test_records_without_the_log(self):
        got = self.case(**{FIRST: HISTORY + FIRST, OTHER: HISTORY + OTHER})
        self.assertEqual(got["evidence"]["kinds"]["defender"]["read"], 2)
        events = [(e["what"], e["name"]) for e in got["events"]["rows"]]
        self.assertEqual(events, [("Defender found a threat", "madeup.exe"), ("Defender acted on a threat", "madeup.exe"), ("Defender found a threat", "other.exe"), ("Defender could not act on a threat", "other.exe")])
        first, other = sorted(self.found(got, "ev-defender-found"), key=lambda f: f["when"])
        self.assertIn("Defender acted on it: quarantine.", json.dumps(first))
        self.assertIn("Defender tried to act on it and could not.", json.dumps(other))

    def test_the_log_and_the_record_are_one(self):
        alone = self.case(**{"guard.evtx": LOG})
        both = self.case(**{"guard.evtx": LOG, FIRST: HISTORY + FIRST, OTHER: HISTORY + OTHER})
        self.assertEqual([e["what"] for e in both["events"]["rows"]], ["Defender found a threat", "Defender acted on a threat", "Defender found a threat", "Defender could not act on a threat"])
        self.assertEqual(len(self.found(alone, "ev-defender-found")), 1)
        self.assertEqual(len(self.found(both, "ev-defender-found")), 2)
        self.assertIn("SHA-256 " + "ab" * 32, both["events"]["rows"][0]["detail"])                 # which the log does not have
        keys = [{f["key"] for f in self.found(got, "ev-defender-found")} for got in (alone, both)]
        self.assertTrue(keys[0] <= keys[1], "the finding of the log keeps its number")

    def test_wmi_store(self):
        got = self.case(**{"OBJECTS.DATA": STORE})
        said = [f["event"]["detail"].split(",")[0] for f in self.found(got, "ev-wmi")]
        self.assertEqual(sorted(said), ["Example Backup", "Example Log", "Example Mail", "Example Script"])
        own = self.case(**{"own.DATA": STORE})
        self.assertEqual((self.found(own, "ev-wmi"), own["evidence"]["kinds"]["wmi"]["read"]), ([], 1))
        self.assertIn("Comes with Windows", json.dumps(own["evidence"]))


if __name__ == "__main__":
    unittest.main()
