"""WebCacheV01.dat: the web history Windows keeps itself, read by docs/evidence/browser.js with the database that
docs/evidence/srum.js opens. Every file here is made up, by docs/evidence/srum.make.js."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = "C:\\Users\\j.example\\"
CACHE = HOME + "AppData\\Local\\Microsoft\\Windows\\INetCache\\IE\\"
PLACE = "C/Users/j.example/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"
ASKED = {
    "user": "j.example",
    "history": [
        {"t": "2026-03-12 20:14:05", "url": "file:///C:/Users/j.example/Documents/plan%20b%20%231.docx", "count": 3},
        {"t": "2026-03-12 20:40:00", "url": "file://FS01/Finance/wages.xlsx"},
        {"t": "2026-03-12 20:41:00", "url": "file:///E:/copies/wages.zip"},
        # Windows wrote this row anew at an upgrade, ten days after the visit.
        {"t": "2026-03-01 09:00:00", "url": "https://www.bing.com/search?q=wipe+a+disk", "moved": "2026-03-11 02:00:00"},
        {"t": "2026-03-01 09:02:00", "url": "https://www.bing.com/search?q=wipe+a+disk&first=2"},
        {"t": "2026-03-02 10:00:00", "url": "https://id.example.com/cb?code=HUSH01&state=ok"},
    ],
    "day": [
        {"t": "2026-03-12 20:14:05", "url": "file:///C:/Users/j.example/Documents/plan%20b%20%231.docx", "zone": 60},      # the same opening again
        {"t": "2026-03-12 18:00:01", "url": "file:///C:/Users/j.example/Documents/plan%20b%20%231.docx", "zone": 60},      # an earlier one
        {"t": "2026-03-12 18:30:00", "url": "https://example.org/", "zone": 60, "sure": False},                             # goes by its neighbour
    ],
    "edge": [{"t": "2026-03-12 20:15:00", "url": "https://files.example.com/"}, {"t": "2026-03-12 20:15:01", "url": "ms-appx-web://microsoft.microsoftedge/assets/errorpages/dnserror.html"}],
    "saved": [{"t": "2026-03-12 20:16:00", "url": "https://files.example.com/setup.zip", "path": HOME + "Downloads\\setup.zip", "page": "https://files.example.com/", "mime": "application/zip"}],
    "cached": [
        {"t": "2026-03-12 20:17:00", "url": "http://203.0.113.9/update.exe", "name": "update[1].exe"},
        {"t": "2026-03-12 20:17:01", "url": "http://203.0.113.9/logo.png", "name": "logo[1].png"},
        {"t": "2026-03-12 20:16:00", "url": "https://files.example.com/setup.zip", "name": "setup[1].zip"},                 # it was saved, so it is told once
        {"t": "2026-03-12 20:18:00", "url": "https://download.microsoft.com/one.exe", "name": "one[1].exe"},
    ],
    "cookies": [{"t": "2026-03-12 20:17:00", "url": "example.com/", "name": "HUSH02"}],
}


def at(text: str) -> int:
    return int(datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class WebCacheTests(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.work = Path(folder.name)

    def node(self, script: str, *args, asked: dict | None = None) -> dict:
        given = self.work / "asked.json"
        given.write_text(json.dumps(asked if asked is not None else ASKED), encoding="utf-8")
        done = subprocess.run(["node", str(ROOT / "tests" / script), str(ROOT), *[str(given) if a == "asked" else str(a) for a in args]], capture_output=True, text=True, encoding="utf-8")
        if done.returncode == 3:
            self.skipTest("Node is older than 20")
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        return json.loads(done.stdout)

    def test_what_the_page_is_given(self):
        got = self.node("evidence_webcache.js", "read", "asked")["result"]
        plan = HOME + "Documents\\plan b #1.docx"
        self.assertEqual([(e["t"], e["kind"], e.get("path") or e.get("term") or e["host"]) for e in got["events"]], [
            (at("2026-03-01 09:00:00"), "visit", "www.bing.com"), (at("2026-03-01 09:00:00"), "search", "wipe a disk"), (at("2026-03-01 09:02:00"), "visit", "www.bing.com"),
            (at("2026-03-02 10:00:00"), "visit", "id.example.com"),
            (at("2026-03-12 18:00:01"), "opened", plan), (at("2026-03-12 18:30:00"), "visit", "example.org"),
            (at("2026-03-12 20:14:05"), "opened", plan), (at("2026-03-12 20:15:00"), "visit", "files.example.com"),
            (at("2026-03-12 20:16:00"), "download", HOME + "Downloads\\setup.zip"),
            (at("2026-03-12 20:17:00"), "download", CACHE + "K3QW7HTA\\update[1].exe"), (at("2026-03-12 20:18:00"), "download", CACHE + "T6YC1GUS\\one[1].exe"),
            (at("2026-03-12 20:40:00"), "opened", "\\\\FS01\\Finance\\wages.xlsx"), (at("2026-03-12 20:41:00"), "opened", "E:\\copies\\wages.zip")])
        by = {e.get("path"): e for e in got["events"]}
        self.assertEqual(by["\\\\FS01\\Finance\\wages.xlsx"]["detail"], "In the list Windows keeps of files and pages that were opened, on a network share")
        self.assertEqual(by[plan]["detail"], "In the list Windows keeps of files and pages that were opened, 3 times")
        saved = by[HOME + "Downloads\\setup.zip"]
        self.assertEqual((saved["url"], saved["page"], saved["mime"], saved["browser"]), ("https://files.example.com/setup.zip", "https://files.example.com/", "application/zip", "Internet Explorer"))
        self.assertEqual({e["browser"] for e in got["events"] if e["kind"] == "visit"}, {"Internet Explorer", "Edge Legacy"})
        self.assertEqual((got["from"], got["to"], len(got["notes"])), (at("2026-03-01 09:00:00"), at("2026-03-12 20:41:00"), 1))

    def test_no_cookie_and_nothing_secret_comes_out(self):
        got = self.node("evidence_webcache.js", "read", "asked")
        self.assertNotIn("HUSH", json.dumps(got))
        self.assertIn("(hidden)", json.dumps(got["result"]))
        self.assertEqual(got["lost"], "")                       # no way in to a table by its name
        self.assertIsNone(got["without"])                       # and with nothing to open the database, it is left alone

    def test_the_viewer(self):
        got = self.node("evidence_webcache.js", "read", "asked")
        self.assertEqual({k: v["total"] for k, v in got["views"].items()}, {"": 4, "files": 4, "pages": 5, "downloads": 1, "cached": 2})
        self.assertEqual([b["note"] for b in got["views"][""]["branches"]], ["4 files", "5 visits", "1 file", "2 files"])
        self.assertEqual([r["cells"][1] for r in got["found"]["rows"]], ["https://www.bing.com/search?q=wipe+a+disk", "https://www.bing.com/search?q=wipe+a+disk&first=2"])

    def test_a_time_nobody_can_place_is_left_out(self):
        got = self.node("evidence_webcache.js", "read", "asked", asked={"user": "j.example", "day": [{"t": "2026-03-12 18:30:00", "url": "https://example.org/", "zone": 60, "sure": False}], "dirty": True})["result"]
        self.assertEqual(got["events"], [])
        self.assertIn("1 row gives a time without saying how far it is from UTC, and is not shown.", got["notes"])
        self.assertTrue(any("not closed properly" in n and "V01*.log" in n for n in got["notes"]), got["notes"])

    def test_an_empty_one(self):
        got = self.node("evidence_webcache.js", "read", "asked", asked={})["result"]
        self.assertEqual((got["events"], got["records"]), ([], 0))
        self.assertNotIn("from", got)

    def test_damage_never_hangs(self):
        got = self.node("evidence_webcache.js", "damaged", "asked")
        self.assertEqual(got["bad"], [])
        self.assertGreater(got["read"], 60)
        self.assertLess(got["slowest"], 3000)

    def test_what_investigate_makes_of_it(self):
        note = {"t": "2026-03-12 21:00:00", "url": "file:///C:/Users/j.example/Desktop/HELP_DECRYPT.txt"}
        disk = self.work / "cache.dat"
        self.node("evidence_webcache.js", "read", "asked", disk, asked={**ASKED, "history": [*ASKED["history"], note]})
        got = self.node("worker_evidence.js", "files", f"{disk}={PLACE}")
        self.assertEqual((got["evidence"]["kinds"]["browser"]["files"], got["evidence"]["kinds"]["browser"]["read"], got["evidence"]["failed"]), (1, 1, []))
        found = {(f["rule"], f["name"]) for f in got["findings"]}
        self.assertIn(("ev-web-cached", "update[1].exe"), found)
        self.assertNotIn(("ev-web-cached", "one[1].exe"), found)         # Microsoft's own address
        self.assertIn(("ev-opened-away", "wages.xlsx"), found)
        self.assertNotIn(("ev-opened-away", "wages.zip"), found)         # another drive letter alone says nothing of what drive it is
        self.assertIn(("ev-note-opened", "HELP_DECRYPT.txt"), found)     # the file is long gone: only this record has its name
        self.assertEqual([f["name"] for f in got["findings"] if f["rule"] == "ev-download"], ["setup.zip"])
        self.assertNotIn("HUSH", json.dumps(got))

    @unittest.skipUnless(sys.platform == "win32", "Windows' own engine is only on Windows")
    def test_windows_opens_what_the_maker_writes(self):
        disk = self.work / "cache.dat"
        self.node("evidence_webcache.js", "read", "asked", disk)
        done = subprocess.run([sys.executable, str(ROOT / "tools" / "evidence" / "make_srum.py"), "--read", str(disk)], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        tables = json.loads(done.stdout)["tables"]
        rows = lambda name: [dict(zip([c[0] for c in tables[name]["columns"]], row)) for row in tables[name]["rows"]]
        self.assertEqual([r["Name"].rstrip("\0") for r in rows("Containers")], ["History", "MSHist012026031220260313", "iedownload", "Content", "History", "Cookies"])
        self.assertEqual([len(rows(f"Container_{n}")) for n in range(1, 7)], [6, 3, 1, 4, 2, 1])
        self.assertEqual(rows("Container_1")[1]["Url"].rstrip("\0"), "Visited: j.example@file://FS01/Finance/wages.xlsx")
        self.assertEqual(int(rows("Container_1")[1]["AccessedTime"]), (at("2026-03-12 20:40:00") + 11644473600) * 10_000_000)
        checked = subprocess.run(["esentutl", "/g", disk.name], cwd=disk.parent, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=300)
        self.assertEqual(checked.returncode, 0, checked.stdout[-800:])


if __name__ == "__main__":
    unittest.main()
