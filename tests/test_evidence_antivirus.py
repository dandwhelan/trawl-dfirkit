"""The reader of antivirus and protection program logs, docs/evidence/antivirus.js, on made-up files."""

import functools
import json
import pathlib
import shutil
import subprocess
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent

# Writers whose format says in every record whether the threat was stopped.
ALWAYS_SAYS = {"symantecSecurity", "endpointSecurity"}
# Formats that never say: ClamAV's daemon log, ESET's binary log and Malwarebytes' results.
NEVER_SAYS = {"clamd", "virlog", "malwarebytes"}


@functools.lru_cache(maxsize=None)
def node(part):
    done = subprocess.run(
        ["node", str(REPO / "tests" / "evidence_antivirus.js"), str(REPO), part],
        capture_output=True, encoding="utf-8", timeout=600,
    )
    if done.returncode == 3:
        raise unittest.SkipTest("Node 20 or later is needed")
    if done.returncode:
        raise AssertionError(done.stderr[-4000:])
    return json.loads(done.stdout)


@unittest.skipUnless(shutil.which("node"), "Node is needed")
class AntivirusTests(unittest.TestCase):
    def test_every_format_gives_the_threat_and_what_was_done(self):
        for name, got in node("formats").items():
            for said in ("stopped", "left", "unsaid"):
                with self.subTest(writer=name, done=said):
                    events = got[said]
                    self.assertEqual(len(events), 1)
                    event = events[0]
                    self.assertEqual(event["kind"], "av-found")
                    self.assertTrue(event["name"])
                    if name in NEVER_SAYS:
                        self.assertEqual(event["done"], "")
                    elif said != "unsaid":
                        self.assertEqual(event["done"], said)
                    elif name not in ALWAYS_SAYS:
                        self.assertEqual(event["done"], "")

    def test_path_is_kept_as_written(self):
        for name, got in node("formats").items():
            if name == "symantecSecurity":
                continue
            with self.subTest(writer=name):
                expected = "/home/sam/sample.bin" if name.startswith("clam") else "C:\\Users\\sam\\Downloads\\sample.exe"
                # CrowdStrike names the volume, not the drive letter.
                self.assertEqual(got["stopped"][0]["file"], expected[2:] if name == "crowdstrike" else expected)

    def test_files_are_known_by_what_is_in_them(self):
        for name, got in node("formats").items():
            with self.subTest(writer=name):
                # ESET's binary log is known by its name alone.
                self.assertEqual(got["mine"], name != "virlog")

    def test_an_ordinary_day_gives_no_event(self):
        for name, got in node("formats").items():
            with self.subTest(writer=name):
                self.assertEqual(got["quiet"], 0)

    def test_one_matter_is_one_event(self):
        got = node("more")
        self.assertEqual([(f, n) for f, n, *_ in got["folders"]], [("/srv/a/one", 2), ("/srv/b/one", 1)])
        self.assertEqual(got["folders"][0][2:4], [3600, 3900])
        # One left in place makes the whole matter not stopped.
        self.assertEqual(got["mixed"], [["left", 2]])

    def test_levels(self):
        self.assertEqual(node("more")["levels"], ["high"] * 4 + ["medium"] + ["low"] * 4)

    def test_switched_off_signed_in_and_acted_on(self):
        got = node("more")
        for name, kinds in got["off"].items():
            with self.subTest(writer=name):
                self.assertEqual(kinds, ["av-off"])
        for name, events in got["signin"].items():
            with self.subTest(writer=name):
                self.assertEqual(len(events), 1)
                kind, what, who, _ = events[0]
                self.assertEqual((kind, who), ("av-signin", "admin"))
                self.assertIn("failed", what)
        self.assertEqual(got["action"], [["av-action", "PC-EXAMPLE"]])

    def test_addresses_facts_and_notes(self):
        got = node("more")
        self.assertEqual(got["attack"]["events"], [["av-found", "Web Attack: Example", "203.0.113.66", "stopped"]])
        self.assertEqual(got["attack"]["seen"], [["203.0.113.66", 1]])
        self.assertIn("Sophos Anti-Virus", got["facts"])
        self.assertIn("A threat that was never seen leaves no line.", got["notes"])
        self.assertTrue(any("local time" in n for n in got["notes"]))

    def test_day_or_month_first_is_what_the_whole_file_says(self):
        self.assertEqual(node("dates"), {"over": ["2026-03-04", 0], "american": ["2026-03-04", 0], "order": ["2026-04-01", 1],
                                         "american_order": ["2026-04-01", 1], "nothing": ["2026-03-04", 1], "dots": ["2026-04-03", 1]})

    def test_newest_first_is_read_the_right_way_round(self):
        days = ["2026-03-10", "2026-03-11", "2026-03-12", "2026-04-02"]
        self.assertEqual(node("newest"), {"day": days, "month": days})

    def test_no_secret_is_shown(self):
        for name, shown in node("secrets"):
            with self.subTest(writer=name):
                self.assertEqual(shown, [])

    def test_table(self):
        got = node("look")
        self.assertEqual(got["total"], 4)
        self.assertEqual(got["first"], ["Threat", "ESET", "Trojan.Two", "C:\\b\\two.exe", "Not stopped"])
        self.assertEqual(got["found"], 1)
        self.assertEqual(got["left"], ["Trojan.Two"])
        self.assertEqual(got["up"], ["Trojan.One", "Trojan.Two"])

    def test_damaged_hostile_and_other_files(self):
        got = node("damaged")
        self.assertEqual(got["threw"], [])
        self.assertEqual(got["slow"], [])
        self.assertEqual(got["pieces"], [])
        self.assertEqual(got["claimed"], [])
        self.assertEqual(got["knows"], [[], []])


if __name__ == "__main__":
    unittest.main()
