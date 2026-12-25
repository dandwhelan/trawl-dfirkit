"""The collector's list of what is still set to run, opened on the website by itself. Everything here is made up."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(case):
    done = subprocess.run(["node", str(ROOT / "tests" / "worker_still.js"), str(ROOT), case], capture_output=True, text=True, encoding="utf-8", timeout=60)
    if done.returncode == 3:
        raise unittest.SkipTest("needs Node 20 or later")
    if done.returncode:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout)


@unittest.skipUnless(shutil.which("node"), "needs Node")
class StillTests(unittest.TestCase):
    def test_the_file_beside_the_zip_opens_by_itself(self):
        got = run("alone")
        self.assertTrue(got["summary"]["still"])  # so the page opens on Evidence
        self.assertEqual(got["summary"]["warnings"], [])
        still = got["still"]
        self.assertEqual((still["total"], still["ordinary"], still["more"]), (6, 4, 0))
        self.assertEqual([r["rank"] for r in still["rows"]], ["first", "look"])
        self.assertEqual(next(k for k in still["kinds"] if k["kind"] == "Service"), {"kind": "Service", "n": 2, "out": 1})

    def test_the_toolkit_lists_every_entry_and_the_place_it_is_set_in(self):
        tool = run("alone")["tool"]
        self.assertEqual(tool["total"], 6)
        self.assertEqual([r["cells"][0] for r in tool["rows"]], ["Look at first", "Worth a look"] + ["Ordinary"] * 4)
        places = {r["cells"][2]: r["cells"][4] for r in tool["rows"]}
        services = r"HKLM\SYSTEM\CurrentControlSet\Services"
        self.assertEqual(places, {
            "Spooler": services, "=cmd|calc": services, "Helper": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"\Example\Nightly": r"C:\Windows\System32\Tasks",
            "Tool.lnk": r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
            "Themes": r"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components"})

    def test_what_was_guarded_for_a_spreadsheet_is_put_back(self):
        first = run("alone")["still"]["rows"][0]
        self.assertEqual((first["name"], first["runs"]), ("=cmd|calc", "-enc AAAA"))

    def test_passwords_stay_hidden(self):
        self.assertNotIn("Zx9-made-up-Q7", json.dumps(run("alone")))

    def test_it_is_known_by_its_first_line_whatever_it_is_called(self):
        self.assertEqual(run("renamed")["still"]["total"], 6)

    def test_with_the_collection_it_came_from(self):
        got = run("both")
        self.assertEqual((got["still"]["path"], got["failed"]), ("Live/persistence.csv", []))
        self.assertFalse(got["summary"]["still"])

    def test_a_second_machines_list_is_said_to_be_left_out(self):
        got = run("two")
        self.assertEqual(got["still"]["path"], "PC1_20260307-090000Z-still-running.csv")
        self.assertEqual([f["path"] for f in got["failed"]], ["PC2-still-running.csv"])

    def test_the_zips_of_two_drives_are_not_read_as_one(self):
        self.assertIn("different drives (C:, D:)", run("drives")["refused"])
        self.assertTrue(run("sameDrive")["summary"]["evidence"])  # the program's and the script's, of one drive
        self.assertEqual(run("copied")["still"]["total"], 6)  # one that was collected as a file says nothing

    def test_a_list_with_nothing_in_it(self):
        still = run("empty")["still"]
        self.assertEqual((still["total"], still["rows"]), (0, []))

    def test_an_ordinary_listing_with_the_same_name_is_a_listing(self):
        got = run("listing")
        self.assertFalse(got["summary"]["evidence"])
        self.assertEqual(got["summary"]["files"], 1)


if __name__ == "__main__":
    unittest.main()
