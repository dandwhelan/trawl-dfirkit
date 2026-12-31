"""Programs with a hole that attackers are known to have used: the table (backend/holes.py), how docs/holes.js is made from
CISA's catalogue and the National Vulnerability Database, and what the website says of an installed version."""
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from backend import attack, holes, threat_lists
from tools import threat_data

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
LIST = ROOT / "docs" / "holes.js"


def written(text: str) -> dict:
    """What a file like docs/holes.js holds."""
    body = text[text.index("window.TRAWL_HOLES = {") + len("window.TRAWL_HOLES = "):].rstrip().rstrip(";")
    return json.loads(re.sub(r"\b(version|date|programs): ", r'"\1": ', body, count=3))


class TableTests(unittest.TestCase):
    def test_the_table_is_whole(self):
        ids = [p[0] for p in holes.PROGRAMS]
        self.assertEqual(len(ids), len(set(ids)))
        for ident, name, how, pattern, products, rows in holes.PROGRAMS:
            with self.subTest(ident):
                self.assertRegex(ident, r"^[a-z0-9]+$")
                self.assertIn(how, holes.HOW)
                self.assertTrue(re.compile(pattern, re.I) and rows)
                for number, what, *own in rows:
                    self.assertRegex(number, r"^CVE-\d{4}-\d{4,}$")
                    self.assertFalse(what[0].isupper() and not what.startswith("PDF") or what.endswith("."), "it stands in the middle of a sentence")
                    self.assertTrue(own or products, "nothing says which versions have it")

    def test_every_way_in_has_a_rule_a_technique_and_a_switch(self):
        rules = {f"ev-hole-{how}" for how in holes.HOW}
        self.assertEqual(rules, set(threat_lists.RULES["holes"]))
        for rule in rules:
            self.assertTrue(attack.RULES[rule])

    def test_the_list_in_use_is_made_from_the_table(self):
        got = written(LIST.read_text(encoding="utf-8"))
        self.assertEqual([[p[0], p[1], p[2], p[3], [[h[0], h[1]] for h in p[5]]] for p in holes.PROGRAMS], [[*p[:4], [h[:2] for h in p[4]]] for p in got["programs"]])
        for program in got["programs"]:
            for number, _, ranges, public, used, ransom in program[4]:
                with self.subTest(number):
                    self.assertTrue(ranges)
                    self.assertRegex(public + used, r"^\d{4}-\d\d-\d\d\d{4}-\d\d-\d\d$")
                    self.assertIn(ransom, (0, 1))

    def test_the_notice_of_the_database_is_with_it(self):
        self.assertIn("uses the\n// NVD API but is not endorsed or certified by the NVD", LIST.read_text(encoding="utf-8"))


def record(number: str, *matches: dict) -> dict:
    return {"vulnerabilities": [{"cve": {"id": number, "published": "2025-01-25T05:15:00.000", "configurations": [{"nodes": [{"cpeMatch": list(matches)}]}]}}]}


def match(product: str, part: str = "a", version: str = "*", update: str = "*", vulnerable: bool = True, **more) -> dict:
    return {"vulnerable": vulnerable, "criteria": f"cpe:2.3:{part}:maker:{product}:{version}:{update}:*:*:*:*:*:*", **more}


class MakingTests(unittest.TestCase):
    def test_versions_from_a_record(self):
        some = [match("tool", versionStartIncluding="2.0", versionEndExcluding="2.4"), match("tool", versionEndIncluding="1.9"), match("tool", version="3.1"), match("tool", version="3.2", update="beta1"),
                match("tool", vulnerable=False, versionEndExcluding="9"), match("other", versionEndExcluding="9"), match("tool", part="o", versionEndExcluding="9"), match("tool", versionStartIncluding="2.0", versionEndExcluding="2.4"),
                match("tool", versionStartIncluding="10.0", versionEndExcluding="10.2")]
        got = threat_data.hole_versions(record("CVE-2025-0001", *some)["vulnerabilities"][0]["cve"], ("tool",))
        self.assertEqual([["", "1.9", 1], ["2.0", "2.4"], ["3.1", "3.1", 1], ["10.0", "10.2"]], got)

    def test_a_name_with_a_backslash_is_one_name(self):
        got = threat_data.hole_versions(record("CVE-2025-0001", match(r"notepad\+\+", versionEndExcluding="8.8.9"), match(r"a\:b", versionEndExcluding="1"))["vulnerabilities"][0]["cve"], (r"notepad\+\+",))
        self.assertEqual([["", "8.8.9"]], got)

    def test_it_is_written_only_when_everything_is_there(self):
        products = {p[0]: p[4] for p in holes.PROGRAMS}
        catalogue = {"catalogVersion": "2026.12.30", "dateReleased": "2026-12-30T10:00:00Z", "vulnerabilities": [{"cveID": n, "dateAdded": "2025-02-06", "knownRansomwareCampaignUse": "Known"} for n in holes.used()]}
        with tempfile.TemporaryDirectory() as tmp:
            folder, kev, out = Path(tmp) / "nvd", Path(tmp) / "kev.json", Path(tmp) / "holes.js"
            folder.mkdir()
            kev.write_text(json.dumps(catalogue), encoding="utf-8")
            for program in holes.PROGRAMS:
                for row in program[5]:
                    (folder / f"{row[0]}.json").write_text(json.dumps(record(row[0], *(match(p, versionEndExcluding="9.1") for p in products[program[0]]))), encoding="utf-8")
            self.assertIn(f"{len(holes.used())} holes of {len(holes.PROGRAMS)} programs", threat_data.write_holes(kev, folder, out))
            got = written(out.read_text(encoding="utf-8"))
            self.assertEqual(["CVE-2025-0411", got["programs"][1][4][0][1], [["", "9.1"]], "2025-01-25", "2025-02-06", 1], got["programs"][1][4][0])
            before = out.read_text(encoding="utf-8")
            (folder / "CVE-2025-0411.json").unlink()
            with self.assertRaisesRegex(threat_data.Problem, "CVE-2025-0411.json is missing"):
                threat_data.write_holes(kev, folder, out)
            kev.write_text(json.dumps({**catalogue, "vulnerabilities": catalogue["vulnerabilities"][1:]}), encoding="utf-8")
            with self.assertRaisesRegex(threat_data.Problem, "is not in CISA's catalogue"):
                threat_data.write_holes(kev, folder, out)
            kev.write_text("[]", encoding="utf-8")
            with self.assertRaises((threat_data.Problem, AttributeError)):
                threat_data.write_holes(kev, folder, out)
            self.assertEqual(before, out.read_text(encoding="utf-8"), "a half list was written")


# Each program and version, with the holes it has to be told for. An ordinary one, mended or of another name, has none.
VERSIONS = (
    ("7-Zip 24.07 (x64)", "24.07", ["CVE-2025-0411"]), ("7-Zip 24.09 (x64)", "24.09", []), ("7-Zip 25.01", "25.01", []), ("7-Zip 9.20", "9.20", ["CVE-2025-0411"]),
    ("WinRAR 7.13 (64-bit)", "7.13.0", []), ("WinRAR 7.12 (64-bit)", "7.12.0", ["CVE-2025-8088"]), ("WinRAR 7.2 (64-bit)", "7.2.0", ["CVE-2025-8088", "CVE-2025-6218"]),
    ("WinRAR 5.61 (64-bit)", "5.61.0", ["CVE-2025-8088", "CVE-2025-6218", "CVE-2023-38831", "CVE-2018-20250"]), ("WinRAR 5.70 (64-bit)", "5.70.0", ["CVE-2025-8088", "CVE-2025-6218", "CVE-2023-38831"]),
    ("DAEMON Tools Lite", "12.5.0.2430", ["CVE-2026-8398"]), ("DAEMON Tools Lite", "12.4.0.2400", []), ("DAEMON Tools Lite", "12.6.0.2500", []),
    ("Veeam Backup & Replication Server", "11.0.0.837", ["CVE-2023-27532", "CVE-2022-26500", "CVE-2022-26501"]), ("Veeam Backup & Replication Console", "11.0.0.837", []), ("Veeam Agent for Microsoft Windows", "5.0.0.4301", []),
    ("MOVEit Transfer", "2022.1.4", ["CVE-2023-34362"]), ("MOVEit Transfer", "2022.1.5", []), ("MOVEit Freely", "5.0.0", []),
    ("ScreenConnect Client (a1b2c3d4e5f6a7b8)", "23.2.9.8466", []),
    ("PaperCut NG", "21", []), ("PaperCut NG Client", "20.0.1", []), ("Example Archiver", "1.0.2", []), ("My 7-Zip Skins", "1.0", []),
)


@unittest.skipUnless(NODE, "Node is not installed")
class WebsiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cases = [{"programs": [[name, version]]} for name, version, _ in VERSIONS]
        cases += [
            {"programs": [["7-Zip 24.07 (x64)", "24.07"]], "last": "2023-05-01"},
            {"programs": [["7-Zip 24.07 (x64)", "24.07"]], "last": "2024-09-01"},
            {"programs": [["7-Zip 24.07 (x64)", "24.07"]], "last": "2023-05-01", "more": ["2026-06-01"]},
            {"programs": [["7-Zip 24.07 (x64)", "24.07", "2026-01-10"], ["7-Zip 24.07 (x64)", "24.07.00.0", "2026-01-12", "Amcache"], ["WinRAR 7.12 (64-bit)", "7.12.0"]]},
            {"programs": [["7-Zip 24.07 (x64)", "24.07"]], "off": ["holes"]},
            {"programs": [["7-Zip 24.07 (x64)", "24.07"]], "without": True},
            {"programs": [["Wing FTP Server 7.4.0", "7.4.0"]]},
        ]
        done = subprocess.run([NODE, str(ROOT / "tests" / "worker_holes.js"), str(ROOT)], input=json.dumps(cases), capture_output=True, text=True, encoding="utf-8", timeout=120)
        if done.returncode:
            raise AssertionError(done.stderr[-2000:])
        got = json.loads(done.stdout)
        cls.each, (cls.early, cls.soon, cls.odd, cls.twice, cls.off, cls.without, cls.server) = got[:len(VERSIONS)], got[len(VERSIONS):]

    def test_which_versions_have_which_holes(self):
        for (name, version, want), got in zip(VERSIONS, self.each):
            with self.subTest(f"{name} {version}"):
                self.assertEqual(want, [h["cve"] for f in got["found"] for h in f["holes"]])

    def test_the_newest_is_said_first_with_the_version_that_mends_it(self):
        f = self.each[[v[:2] for v in VERSIONS].index(("WinRAR 5.70 (64-bit)", "5.70.0"))]["found"][0]
        self.assertEqual(("ev-hole-open", "WinRAR 5.70.0"), (f["rule"], f["what"]))
        self.assertTrue(f["detail"].startswith("3 known holes. CVE-2025-8088: an archive could put a file where Windows starts it. Mended in 7.13. Made public on 2025-08-08. Ransomware has used one of them."), f["detail"])
        self.assertIn("uninstall key last changed", f["detail"])

    def test_a_hole_nobody_knew_of_then_is_not_told(self):
        self.assertEqual([], self.early["found"])
        self.assertEqual(1, len(self.soon["found"]), "half a year later is near enough: attackers can be first")
        self.assertEqual([], self.odd["found"], "one record from years ahead is not the end of the case")

    def test_one_program_listed_twice_is_one_finding(self):
        self.assertEqual([("7-Zip 24.07.00.0", 2), ("WinRAR 7.12.0", 1)], sorted((f["what"], f["n"]) for f in self.twice["found"]))
        alone = self.each[0]["found"][0]
        self.assertIn(alone["key"], [f["key"] for f in self.twice["found"]], "the key moved with where it was found")

    def test_a_server_program_is_worth_more_than_an_archiver(self):
        self.assertEqual(["ev-hole-reach"], [f["rule"] for f in self.server["found"]])
        self.assertIn("CVE-2025-47812", self.server["report"])

    def test_switched_off_or_with_no_list_nothing_is_said(self):
        self.assertEqual(([], []), (self.off["found"], self.off["rules"]))
        self.assertTrue(self.off["off"])
        self.assertIn("Switched off in Settings: " + threat_lists.LISTS[threat_lists.IDS.index("holes")][1], self.off["report"])
        self.assertEqual(([], []), (self.without["found"], self.without["rules"]), "an offline copy must not say that it looked")
        self.assertEqual(3, len(self.each[1]["rules"]), "with the list the rules are in the catalogue also when nothing was found")

    def test_where_to_read_more(self):
        other = self.each[0]["about"]["other"]
        self.assertEqual("CVE-2025-0411", other[0]["what"])
        self.assertIn("Mended in 24.09. Known to be used since 2025-02-06", other[0]["note"])
        self.assertTrue(all("CVE-2025-0411" in s["href"] for s in other[0]["sites"]))


if __name__ == "__main__":
    unittest.main()
