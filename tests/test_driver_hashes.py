"""Weak and harmful drivers known by their hash: the list (docs/hashes.js), how it is made from LOLDrivers, and what the
website makes of it. The worker is run in Node on made-up records."""
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools import threat_data

ROOT = Path(__file__).resolve().parent.parent
LIST = ROOT / "docs" / "hashes.js"
ROW = re.compile(r'^  ("(?:[^"\\]|\\.)*"): "([0-9a-f ]+)",?$')
A, B, C, D, E, F, G, H = (f"{n:x}" * 40 for n in range(1, 9))

# Three of the ways the files are laid out: a dash at the start of the line, further in, and with more space after it.
WEAK = f"""Id: a
Tags:
- Example.sys
Created: '2025-01-02'
Category: vulnerable driver
KnownVulnerableSamples:
- Authentihash:
    MD5: ''
    SHA1: {B}
  Filename: ''
  OriginalFilename: "example.sys"
  SHA1: {A.upper()}
  Signatures:
  - Certificates:
    - TBS:
        SHA1: {G}
  RichPEHeaderHash:
    SHA1: {H}
- Filename: Other Name.sys
  SHA1: {B}
- Filename: driver_1a2b3c4d.sys
  SHA1: {threat_data.EMPTY}
- Filename: nohash.sys
"""
HARMFUL = f"""Id: b
Category: malicious
Created: '2026-03-04'
Tags:
  - badly.sys
KnownVulnerableSamples:
  - Filename: badly141.sys
    InternalName: 'It''s badly.sys'
    SHA1: {C}
  - Company: Example
    SHA1: {D}
"""
WIDE = f"""Tags:
- both.sys
Category: vulnerable driver
KnownVulnerableSamples:
-   Filename: both.sys
    SHA1: {D}
    Authentihash:
        SHA1: {F}
-   SHA1: {E}
"""


def rows(text: str) -> dict[str, dict[str, list[str]]]:
    out, kind = {}, ""
    for line in text.splitlines():
        kind = line.strip()[:-3] if line in (" harmful: {", " weak: {") else kind
        if row := ROW.match(line):
            out.setdefault(kind, {})[json.loads(row[1])] = row[2].split()
    return out


class ListTests(unittest.TestCase):
    def make(self, folder: str, **files: str) -> str:
        where = Path(folder, "LOLDrivers", "yaml")
        where.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            (where / f"{name}.yaml").write_text(text, encoding="utf-8")
        out = Path(folder, "hashes.js")
        self.said = threat_data.write_hashes(Path(folder), out)
        return out.read_text(encoding="utf-8")

    def test_it_is_made_from_the_files_own_hashes_and_nothing_else(self):
        before = LIST.read_bytes()
        with tempfile.TemporaryDirectory() as folder:
            text = self.make(folder, a=WEAK, b=HARMFUL, c=WIDE)
            self.assertEqual(text, self.make(folder, a=WEAK, b=HARMFUL, c=WIDE))
        # B is an Authentihash filed as a file's hash, G a certificate's, H the header's, F an Authentihash. D is in both lists: harmful counts.
        self.assertEqual({"harmful": {"badly.sys": [C[:16]], "badly.sys|both.sys": [D[:16]]}, "weak": {"example.sys": [A[:16]], "both.sys": [E[:16]]}}, rows(text))
        self.assertIn('date: "2026-03-04"', text)
        self.assertIn("Apache-2.0", text)
        self.assertIn("4 drivers, 2 harmful and 2 weak", text)
        self.assertIn("Left out 1 that are not the hash of a whole file. The list gives no SHA-1 for 1.", self.said)
        self.assertEqual(before, LIST.read_bytes())

    def test_an_honest_network_driver_is_not_called_harmful(self):
        with tempfile.TemporaryDirectory() as folder:
            text = self.make(folder, a=HARMFUL, b=HARMFUL.replace("badly.sys", "windivert.sys").replace("badly141", "windivert64").replace(C, A).replace(D, B))
        self.assertEqual({"windivert.sys": [A[:16], B[:16]]}, rows(text)["weak"])

    def test_a_wrong_folder_or_a_new_layout_stops_it(self):
        with tempfile.TemporaryDirectory() as folder:
            for want, files in (("has the category \"new kind\"", {"a": WEAK.replace("vulnerable driver", "new kind")}), ("No drivers could be read", {"a": "Something: else\n"})):
                with self.subTest(want), self.assertRaisesRegex(threat_data.Problem, want):
                    self.make(folder, **files)
        with tempfile.TemporaryDirectory() as folder, self.assertRaisesRegex(threat_data.Problem, "LOLDrivers is not in"):
            threat_data.driver_hashes(Path(folder))

    def test_the_list_in_use(self):
        text = LIST.read_text(encoding="utf-8")
        got = rows(text)
        starts = [h for kind in got.values() for hashes in kind.values() for h in hashes]
        self.assertEqual({"harmful", "weak"}, set(got))
        self.assertGreater(len(starts), 2000)
        self.assertEqual(len(starts), len(set(starts)))
        self.assertEqual({threat_data.KEPT}, {len(h) for h in starts})
        self.assertIn(f"{len(starts):,} drivers", text)
        # The demo's renamed driver has to stay on the list, or its finding goes.
        demo = re.search(r'x\.driver\(.{0,120}?"([0-9a-f]{40})"', (ROOT / "docs" / "sample.js").read_text(encoding="utf-8"))[1]
        self.assertIn(demo[:threat_data.KEPT], got["weak"]["RTCore64.sys"])
        page = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<script src="hashes.js"></script>', page)


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class WorkerTests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.got, cls.without = (cls.run_worker(*more) for more in ((), ("without",)))
        cls.found = {}
        for f in cls.got["found"]:
            if f["rule"].startswith("ev-driver-"):
                cls.found.setdefault(f["path"].lower(), []).append(f)

    @staticmethod
    def run_worker(*more: str) -> dict:
        run = subprocess.run(["node", str(ROOT / "tests" / "worker_drivers.js"), str(ROOT), *more], capture_output=True, text=True, encoding="utf-8", timeout=60)
        if run.returncode:
            raise AssertionError(run.stderr)
        return json.loads(run.stdout)

    def one(self, path: str) -> dict:
        self.assertEqual(1, len(self.found.get(path, [])), path)
        return self.found[path][0]

    def test_a_renamed_driver_is_found_once_from_all_its_records(self):
        f = self.one("windows\\temp\\nvhlp64.sys")
        self.assertEqual(("ev-driver-weak", "", "Weak driver loaded, under another name", "logs"), (f["rule"], f["calm"], f["what"], f["src"]))
        self.assertEqual(("2026-03-13 23:41:05", "2026-03-15 00:41:00"), (f["first"], f["when"]))
        for said in ("The name here is not one the list has for it", "this is RTCore64.sys", "Sysmon saw Windows load it 3 times, first on 2026-03-13 23:41:05", "(Amcache) has it, set up as the service nvhlp64, signed",
                     "not when the driver was loaded", "SHA-1: " + self.got["hashes"]["WEAK"]):
            self.assertIn(said, f["detail"])

    def test_which_are_found_and_which_are_left_standing(self):
        self.assertEqual({
            "windows\\temp\\nvhlp64.sys", "windows\\temp\\tool.sys", "windows\\temp\\truesight.sys", "windows\\temp\\undated.sys", "windows\\temp\\seen.sys", "gdrv.sys", "users\\public\\run.exe", "users\\public\\gone.sys",
            "users\\public\\msi afterburner\\rtcore64.sys", "windows\\system32\\drivers\\rtcore64.sys", "windows\\system32\\drivers\\ksld.sys", "windows\\system32\\drivers\\mimidrv.sys", "windows\\system32\\drivers\\a1b2.sys",
            "program files (x86)\\msi afterburner\\rtcore32.sys", "program files (x86)\\msi afterburner\\rtcore64.sys",
        }, {path for path, all_ in self.found.items() if any(not f["calm"] for f in all_)})
        self.assertEqual({"ev-driver-harmful"}, {f["rule"] for path in ("windows\\temp\\seen.sys", "windows\\system32\\drivers\\mimidrv.sys", "windows\\system32\\drivers\\a1b2.sys") for f in self.found[path]})

    def test_only_its_own_name_in_its_own_folder_looks_ordinary(self):
        calm = {path: [f["what"] for f in all_ if f["calm"]] for path, all_ in self.found.items()}
        listed = ["Weak driver listed by Windows"]
        self.assertEqual({"program files (x86)\\msi afterburner\\rtcore64.sys": listed, "windows\\system32\\drivers\\wd\\ksld.sys": listed, "windows\\system32\\drivers\\afd.sys": listed}, {path: what for path, what in calm.items() if what})
        # The same path, with another weak driver put there under that name.
        put = [f for f in self.found["program files (x86)\\msi afterburner\\rtcore64.sys"] if not f["calm"]]
        self.assertEqual(["Weak driver file made, under another name"], [f["what"] for f in put])

    def test_what_is_not_a_whole_files_hash_is_not_compared(self):
        named = " ".join(self.found)
        for name in ("storahci", "tcpip", "cert.sys", "big.sys", "large.sys", "short.sys", "long.sys", "longer.sys", "no.sys", "bare.sys", "none.sys", "only256.sys", "notes.txt", "old.sys"):
            with self.subTest(name):
                self.assertNotIn(name, named)

    def test_a_match_without_a_time_is_a_finding_and_not_on_the_time_line(self):
        self.assertEqual("", self.one("windows\\temp\\undated.sys")["when"])
        self.assertFalse([line for line in self.got["lines"] if "undated.sys" in line or line.startswith("1970")])

    def test_the_rule_that_goes_by_name_keeps_its_findings(self):
        for got in (self.got, self.without):
            self.assertIn("windows\\temp\\truesight.sys", [f["path"] for f in got["found"] if f["rule"] == "driver-abuse"])
        # One that only the list of drivers names has one finding, not one by name and one by hash.
        both = "users\\public\\msi afterburner\\rtcore64.sys"
        self.assertEqual(["ev-driver-weak"], [f["rule"] for f in self.got["found"] if f["path"] == both])
        self.assertEqual(["driver-abuse"], [f["rule"] for f in self.without["found"] if f["path"] == both])

    def test_the_toolkit_lists_drivers_beside_programs(self):
        kinds = {o["value"]: o["n"] for f in self.got["table"]["filters"] if f["id"] == "kind" for o in f["options"]}
        self.assertEqual({"Driver", "Harmful driver, by its hash", "Weak driver, by its hash"}, set(kinds))
        row = next(r for r in self.got["table"]["rows"] if r["name"] == "nvhlp64.sys")
        self.assertIn(self.got["hashes"]["WEAK"], row["cells"])
        said = {m["label"]: m["value"] for m in row["more"]}
        self.assertEqual("RTCore64.sys, listed by LOLDrivers as one that attackers misuse", said["Known by its hash"])
        self.assertEqual("2026-03-13 23:40:02 UTC", said["File last changed"])
        big = next(r for r in self.got["table"]["rows"] if r["name"] == "large.sys")
        self.assertIn("SHA-1 of its first 30 MB", [m["label"] for m in big["more"]])

    def test_the_notes_say_what_an_amcache_leaves_out(self):
        self.assertEqual([["Amcache gives no folder for 2 drivers, because this version of Windows does not record it."], ["This Amcache is in the older layout (Root\\File), which is not read."]], self.got["amcache"])

    def test_without_the_list_nothing_is_said(self):
        """The offline page and the server have no list, so the rules are not in the catalogue either: nothing was looked for."""
        self.assertTrue({"ev-driver-harmful", "ev-driver-weak"} <= set(self.got["rules"]))
        self.assertFalse({r for r in self.without["rules"] if r.startswith("ev-driver-")})
        self.assertNotIn("LOLDrivers lists", json.dumps(self.without["found"]))
        self.assertEqual(len(self.got["table"]["rows"]), len(self.without["table"]["rows"]))

    def test_switched_off_in_settings_is_the_same_as_having_no_list(self):
        """The time line and the Toolkit too, and a driver that then is only known by its name has that finding again."""
        plain = lambda got: {k: got[k] for k in ("found", "rules", "lines", "table", "amcache")}
        for how, like in (("off", self.without), ("later", self.without), ("again", self.got)):
            with self.subTest(how):
                self.assertEqual(plain(like), plain(self.run_worker(how)))

    def test_the_demo_has_one_that_only_amcache_remembers(self):
        run = subprocess.run(["node", str(ROOT / "tests" / "worker_toolkit.js"), str(ROOT), "full"], capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(0, run.returncode, run.stderr)
        view = json.loads(run.stdout)["views"]["amcache"]
        self.assertEqual(["nvhlp64.sys"], [r["name"] for r in view["rows"] if any(m["label"] == "Known by its hash" for m in r["more"])])
        self.assertEqual({"Program", "Driver", "Weak driver, by its hash"}, {o["value"] for f in view["filters"] if f["id"] == "kind" for o in f["options"]})

    def test_the_report_says_it_and_the_ai_export_hides_names(self):
        self.assertIn("A harmful driver, known by its hash", self.got["report"])
        self.assertIn("this is RTCore64.sys", self.got["ai"])
        for name in ("j.example", "WKS7"):
            self.assertNotIn(name, self.got["ai"])


if __name__ == "__main__":
    unittest.main()
