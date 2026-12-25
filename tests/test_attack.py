"""The MITRE ATT&CK numbers on each finding, the tool that keeps them right, and the refresh of the public lists."""

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend import artefacts, attack  # noqa: E402
from tools import threat_data  # noqa: E402

WORKER = (ROOT / "docs" / "worker.js").read_text(encoding="utf-8")


def bundle(**changes) -> dict:
    """A made-up copy of MITRE's file with two stages and three techniques, the last one replaced by the first."""
    def technique(number, name, stages, **more):
        return {"type": "attack-pattern", "id": "attack-pattern--" + number, "name": name, **more,
                "external_references": [{"source_name": "mitre-attack", "external_id": number}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": s} for s in stages]}
    return {"objects": [
        {"type": "x-mitre-collection", "x_mitre_version": "99.1"},
        {"type": "x-mitre-matrix", "tactic_refs": ["t--2", "t--1"]},
        {"type": "x-mitre-tactic", "id": "t--1", "x_mitre_shortname": "stealth", "name": "Stealth"},
        {"type": "x-mitre-tactic", "id": "t--2", "x_mitre_shortname": "execution", "name": "Execution"},
        technique("T1001", "First", ["execution"]), technique("T1001.002", "Second", ["execution", "stealth"]),
        technique("T1003", "Old", ["stealth"], revoked=True),
        {"type": "relationship", "relationship_type": "revoked-by", "source_ref": "attack-pattern--T1003", "target_ref": "attack-pattern--T1001"},
    ], **changes}


class AttackTests(unittest.TestCase):
    def test_every_rule_has_a_row(self):
        events = set(re.findall(r'\bid: "(ev-[a-z-]+)"', WORKER))
        self.assertGreater(len(events), 80)
        self.assertEqual({r["id"] for r in artefacts.RULES} | events, set(attack.RULES))

    def test_every_number_is_in_the_table_and_nothing_else_is(self):
        table = attack.table()
        self.assertEqual(attack.used(), sorted(table["techniques"]))
        self.assertIn("The MITRE Corporation", table["notice"])
        self.assertRegex(table["version"], r"^\d+\.\d+$")
        stages = {s for s, _ in table["stages"]}
        for number, (name, where) in table["techniques"].items():
            with self.subTest(number):
                self.assertRegex(number, r"^T\d{4}(?:\.\d{3})?$")
                self.assertTrue(name and where and set(where) <= stages)

    def test_the_server_gives_each_rule_its_techniques(self):
        rules = {r["id"]: r for r in artefacts.catalogue()["rules"]}
        self.assertEqual([["T1003.001", "OS Credential Dumping: LSASS Memory"]], rules["lsass-dump"]["attack"])
        self.assertEqual([], rules["prefetch"]["attack"])

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_the_website_gives_them_in_the_page_the_table_and_the_report(self):
        run = """
          const path = require("path"), root = process.argv[1]; global.window = {}; global.self = global;
          for (const n of ["patterns.js", "worker.js"]) require(path.join(root, "docs", n));
          const csv = "Folder,Name,Size,Modified,Created\\r\\nC:\\\\Windows\\\\Temp,lsass.dmp,5000,2024-03-13 10:00:00,2024-03-13 09:00:00\\r\\n";
          const ask = (type, more = {}) => new Promise((done, fail) => { global.postMessage = (d) => (d.error ? fail(new Error(d.error)) : d.type === "reply" && done(d.result)); global.onmessage({ data: { type, id: 1, ...more } }); });
          window.JEB_WORKER();
          global.postMessage = async (d) => {
            if (d.type === "error") { console.error(d.message); process.exit(1); }
            if (d.type !== "done") return;
            const found = await ask("findings"), table = await (await ask("csv", { kind: "findings" })).text(), report = await (await ask("report", { name: "A case" })).text(), ai = (await ask("aiExport", { size: "all", hide: true })).text;
            process.stdout.write(JSON.stringify({ rule: found.catalogue.rules.find((r) => r.id === "lsass-dump").attack, table, report, ai }), () => process.exit(0));
          };
          global.onmessage({ data: { type: "load", rules: window.JEB_RULES, includeDeleted: false, file: new File([csv], "list.csv") } });
        """
        got = subprocess.run(["node", "-e", run, str(ROOT)], capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(0, got.returncode, got.stderr)
        said = json.loads(got.stdout)
        self.assertEqual([["T1003.001", "OS Credential Dumping: LSASS Memory"]], said["rule"])
        head, row = said["table"].splitlines()[:2]
        self.assertTrue(head.endswith(",ATT&CK"))
        self.assertTrue(row.endswith(",T1003.001 OS Credential Dumping: LSASS Memory"))
        self.assertIn("By ATT&amp;CK technique", said["report"])
        self.assertIn('href="https://attack.mitre.org/techniques/T1003/001/"', said["report"])
        self.assertIn("The MITRE Corporation", said["report"])
        self.assertIn("ATT&CK, if an intruder did it: T1003.001", said["ai"])


class RefreshTests(unittest.TestCase):
    def test_the_table_is_made_from_mitres_file(self):
        self.assertEqual({"version": "99.1", "notice": threat_data.NOTICE, "stages": [["execution", "Execution"], ["stealth", "Stealth"]],
                          "techniques": {"T1001": ["First", ["execution"]], "T1001.002": ["First: Second", ["execution", "stealth"]]}},
                         threat_data.attack_table(bundle(), ["T1001", "T1001.002"]))

    def test_a_number_that_was_replaced_stops_it_and_says_which_to_use(self):
        with self.assertRaisesRegex(threat_data.Problem, r"T1003 \(Old\) was withdrawn; use T1001"):
            threat_data.attack_table(bundle(), ["T1001", "T1003"])
        with self.assertRaisesRegex(threat_data.Problem, "T9999 is not in it"):
            threat_data.attack_table(bundle(), ["T9999"])
        with self.assertRaisesRegex(threat_data.Problem, "not MITRE's"):
            threat_data.attack_table({"objects": []}, ["T1001"])

    def test_gaps_lists_names_and_changes_nothing(self):
        before = {p: p.read_bytes() for p in (attack.FILE, ROOT / "backend" / "artefacts.py")}
        with tempfile.TemporaryDirectory() as folder:
            tools, rmm = Path(folder, "Ransomware-Tool-Matrix"), Path(folder, "LOLRMM")
            for d in (tools, rmm):
                d.mkdir()
            (tools / "a.md").write_text("| NewTool.exe | mimikatz.exe | *half.exe | 0123456789abcdef.exe |", encoding="utf-8")
            (rmm / "a.yaml").write_text("PEMetadata:\n  Filename: newtool.exe\n  Other: C:\\Program Files\\onlyhere.exe", encoding="utf-8")
            found, named = threat_data.gaps(Path(folder))
        self.assertEqual(["LOLRMM", "Ransomware-Tool-Matrix"], found)
        self.assertEqual({"newtool.exe": {"LOLRMM", "Ransomware-Tool-Matrix"}, "onlyhere.exe": {"LOLRMM"}}, dict(named))
        self.assertEqual(before, {p: p.read_bytes() for p in before})


if __name__ == "__main__":
    unittest.main()
