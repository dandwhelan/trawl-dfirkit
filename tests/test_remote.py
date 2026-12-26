"""The quiet rules for ordinary remote access software: one list, and nothing taken from a louder rule."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from backend import artefacts, remote

ROOT = Path(__file__).resolve().parent.parent
QUIET = {"remote-other", "pf-remote-other", "ev-remote-other"}
STORIES = ("paste", "webshell", "rdp", "vpn", "teamviewer", "screenconnect", "full", "nemesiis", "installer", "helpdesk", "package", "backup", "sqli", "quiet")
# What has to be found, and the program it has to be called.
TELLING = {
    "Program Files (x86)\\Quest\\KACE\\konea.exe": "Quest KACE",
    "Users\\sam\\Downloads\\Alpemix.exe": "Alpemix",
    "Users\\sam\\Desktop\\ShowMyPC.exe": "ShowMyPC",
    "ProgramData\\helper\\devtunnel.exe": "Microsoft Dev Tunnels",
    "Windows\\rpcnet.exe": "Absolute (Computrace)",
    "Program Files\\Tanium\\Tanium Client\\TaniumClient.exe": "Tanium",
    "Program Files\\Bluetrait Agent\\Bluetrait MSP Agent.exe": "Bluetrait",
    "Program Files\\Symantec\\pcAnywhere\\awhost32.exe": "pcAnywhere",
    # Plain names, each in the folder that says whose it is.
    "Program Files (x86)\\N-able Technologies\\Windows Agent\\bin\\agent.exe": "N-able",
    "Program Files (x86)\\Advanced Monitoring Agent GP\\winagent.exe": "N-able",
    "Program Files\\Level\\level.exe": "Level",
    "Program Files\\NoMachine\\bin\\nxd.exe": "NoMachine",
    "Program Files (x86)\\Duet Display\\duet.exe": "Duet Display",
    # What only Prefetch remembers. It cuts a long name short.
    "Windows\\Prefetch\\SHOWMYPC.EXE-1A2B3C4D.pf": "ShowMyPC",
    "Windows\\Prefetch\\GORELO.REMOTEMANAGEMENT.AGENT-1A2B3C4D.pf": "Gorelo",
}
ORDINARY = [
    "Program Files\\Example Backup\\agent.exe", "agent.exe", "Program Files\\Example\\Windows Agent\\bin\\agent.exe", "Games\\Level\\level.exe",
    "Users\\sam\\Downloads\\rd.exe", "Windows\\System32\\mstsc.exe", "Windows\\System32\\OpenSSH\\sshd.exe", "Program Files\\PuTTY\\putty.exe",
    "Program Files\\mRemoteNG\\mRemoteNG.exe", "Program Files\\Zabbix Agent\\zabbix_agentd.exe", "Users\\sam\\Downloads\\setup.exe",
    "Program Files\\Example\\updater.exe", "Program Files\\Example\\service.exe", "Share\\IT\\Alpemix.pdf", "Share\\IT\\showmypc.exe.txt",
    "Program Files\\Google\\Chrome\\Application\\chrome.exe", "Windows\\Prefetch\\AGENT.EXE-1A2B3C4D.pf", "Windows\\Prefetch\\MSTSC.EXE-1A2B3C4D.pf",
]


def spotted(*paths: str) -> list[dict]:
    spotter = artefacts.Spotter()
    for path in paths:
        folder, _, name = path.rpartition("\\")
        spotter.see(folder, name, 5000, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
    return [{**f, "tool": artefacts.tools(f["rule"], f["folder"], f["name"], f["names"])} for f in spotter.findings()]


class ListTests(unittest.TestCase):
    def test_the_list_is_in_order_and_says_each_thing_once(self):
        tools = [tool for tool, _, _ in remote.TOOLS]
        self.assertEqual(tools, sorted(tools, key=str.lower))
        files = [f for _, files, _ in remote.TOOLS for f in files]
        words = [w for _, _, words in remote.TOOLS for w in words]
        for what in (tools, files, words):
            self.assertEqual(len(what), len(set(what)))
        self.assertFalse(set(remote.NAMES) & set(remote.PLACES), "a name is either plain or it is not")
        for tool, files, words in remote.TOOLS:
            with self.subTest(tool):
                self.assertTrue(files or words)
                for f in files:
                    self.assertRegex(f, r"^[a-z0-9][a-z0-9 ._/-]*\.exe$")
                for w in words:
                    self.assertRegex(w, r"^[a-z0-9]+(?: [a-z0-9]+)*$")
        cut = [n[:29] for n in remote.NAMES]
        self.assertEqual(len(cut), len(set(cut)), "Prefetch keeps 29 letters, and two programs must not become one")

    def test_no_name_is_in_a_louder_rule_too(self):
        for name in remote.NAMES:
            with self.subTest(name):
                self.assertEqual(["remote-other"], [f["rule"] for f in spotted("Program Files\\Example\\" + name)])
                rules = {f["rule"] for f in spotted(f"Windows\\Prefetch\\{name[:29].upper()}-1A2B3C4D.pf")}
                self.assertIn("pf-remote-other", rules)
                self.assertEqual([], [r["id"] for r in artefacts.RULES if r["id"] in rules and r["weight"] > 1])
        for places in remote.PLACES.values():
            for path in places:
                self.assertEqual(["remote-other"], [f["rule"] for f in spotted(path)], path)

    def test_no_words_that_the_loud_rule_knows(self):
        """``TOOLS`` in the worker is what ev-installed goes by, and such a program is only ever a finding there."""
        text = (ROOT / "docs" / "worker.js").read_text(encoding="utf-8")
        loud = re.compile(r"\b(?:" + re.search(r'const TOOLS = "([^"]+)";', text)[1].replace("\\\\", "\\") + r")\b", re.I)
        for _, _, words in remote.TOOLS:
            for w in words:
                self.assertIsNone(loud.search(w), w)

    def test_they_are_quiet(self):
        for r in artefacts.RULES:
            if r["id"] in QUIET:
                self.assertEqual(1, r["weight"])


class FileTests(unittest.TestCase):
    def test_telling_names_are_found_and_named(self):
        for path, tool in TELLING.items():
            with self.subTest(path):
                quiet = [f for f in spotted(path) if f["rule"] in QUIET]
                self.assertEqual([tool], [f["tool"] for f in quiet])

    def test_malware_sold_as_a_remote_tool_is_loud(self):
        for name in ("TrustConnectAgent.exe", "DocConnect.Agent.exe", "RodexAgent.exe", "RemoteAgentAgent.exe", "LightRmmAgentService.exe"):
            with self.subTest(name):
                self.assertEqual(["remote-tools"], [f["rule"] for f in spotted("Program Files\\Example\\" + name)])
                self.assertIn("pf-remote", {f["rule"] for f in spotted(f"Windows\\Prefetch\\{name[:29].upper()}-1A2B3C4D.pf")})

    def test_ordinary_names_are_not(self):
        for path in ORDINARY:
            with self.subTest(path):
                self.assertEqual(set(), {f["rule"] for f in spotted(path)} & QUIET)

    def test_one_finding_names_every_program_prefetch_has(self):
        found = [f for f in spotted("Windows\\Prefetch\\KONEA.EXE-1A2B3C4D.pf", "Windows\\Prefetch\\KONEA.EXE-2A2B3C4D.pf", "Windows\\Prefetch\\DOMOTZ.EXE-1A2B3C4D.pf")
                 if f["rule"] == "pf-remote-other"]
        self.assertEqual([3], [f["files"] for f in found])
        self.assertEqual({"Quest KACE", "Domotz"}, set(found[0]["tool"].split(", ")))

    def test_the_website_finds_the_same(self):
        if not shutil.which("node"):
            self.skipTest("needs Node")
        paths = [*TELLING, *(p for p in ORDINARY if "\\" in p)]
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "list.csv"
            source.write_text("Folder,Name,Size,Modified,Created\n" + "".join(
                "{},{},5000,2024-03-13 10:00:00,2024-03-13 09:00:00\n".format(*("C:\\" + p).rsplit("\\", 1)) for p in paths), encoding="utf-8")
            run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(source), "2024-03-13"],
                                 capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            self.skipTest("needs Node 20 or later")
        self.assertEqual(run.returncode, 0, run.stderr)
        short = lambda found: sorted((f["name"], f["tool"], f["files"]) for f in found if f["rule"] in QUIET)
        self.assertEqual(short(spotted(*("C:\\" + p for p in paths))), short(json.loads(run.stdout)["findings"]))


class EvidenceTests(unittest.TestCase):
    def worker(self, *asked):
        if not shutil.which("node"):
            self.skipTest("needs Node")
        run = subprocess.run(["node", str(ROOT / "tests" / "worker_remote.js"), str(ROOT), *asked], capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            self.skipTest("needs Node 20 or later")
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)

    def test_the_registry_and_the_logs(self):
        found = self.worker("made")
        first = lambda rule: sorted(f["detail"].split(",")[0].split(":")[0] for f in found if f["rule"] == rule)
        # The rest of the made-up list of installed programs is ordinary, and is in neither.
        self.assertEqual(["FixMe.IT Unattended 1.0", "I'm InTouch 1.0", "N-able Take Control 1.0", "pcvisit Host 1.0", "tanclient (Tanium Client)"], first("ev-remote-other"))
        self.assertEqual(["AnyDesk 1.0", "NoMachine 1.0"], first("ev-installed"))
        # What is said of a program whose file is known goes on the finding for the file, once.
        files = {f["name"]: f for f in found if f["rule"] == "remote-other"}
        self.assertEqual({"konea.exe": "Quest KACE", "veyon-service.exe": "Veyon"}, {name: f["tool"] for name, f in files.items()})
        self.assertEqual(["Program installed or updated", "Service set up or changed"], sorted(what for what, _ in files["konea.exe"]["said"]))
        self.assertEqual(["Service installed"], [what for what, _ in files["veyon-service.exe"]["said"]])
        # Its service is still counted with the others too.
        self.assertEqual(1, len([f for f in found if f["rule"] == "ev-service-usual"]))

    def test_nothing_is_taken_from_another_rule(self):
        """Every other finding of each made-up break-in, with its rule and key, is what it was without the quiet rules."""
        for story, got in self.worker(*STORIES).items():
            with self.subTest(story):
                self.assertEqual({"remote-other", "ev-remote-other"}, {f[0] for f in got["quiet"]})
                self.assertGreater(len(got["others"]), 50)
                self.assertEqual(got["before"], got["others"])


if __name__ == "__main__":
    unittest.main()
