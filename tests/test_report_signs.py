"""Signs taken from published incident reports, tried on made-up events. Each telling one has its ordinary use beside it."""

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import test_artefacts, test_containers

ROOT = Path(__file__).resolve().parent.parent


def findings(*cases, rule=""):
    """What the worker finds in each list of events, or what one rule does."""
    run = subprocess.run(["node", str(ROOT / "tests" / "worker_events.js"), str(ROOT)], input=json.dumps(cases), capture_output=True, text=True, encoding="utf-8", timeout=120)
    if run.returncode:
        raise AssertionError(run.stderr)
    return [[f for f in found if f["rule"] == rule or not rule] for found in json.loads(run.stdout)]


def ran(program, line, t=0):
    return {"t": t, "kind": "process", "what": "A program was started", "name": program, "command": line, "detail": "started by cmd.exe", "who": "EXAMPLE\\user1"}


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class DefenderTests(unittest.TestCase):
    """What Defender did about a threat has to be in the finding, and "nothing was done" only where the log would say."""

    @staticmethod
    def event(number, t=0, ref="{A}", action="Not Applicable", path="C:\\Users\\Public\\a.exe"):
        what = {1116: "Defender found a threat", 1117: "Defender acted on a threat", 1118: "Defender could not act on a threat"}[number]
        return {"t": t, "kind": "defender-found", "what": what, "path": path, "ref": ref, "detail": f"Trojan:Win32/Example.A, Severe, Trojan, action: {action}",
                "from": f"Microsoft-Windows-Windows Defender%4Operational.evtx, event {number}"}

    def test_the_finding_says_what_defender_did(self):
        found, acted, failed = (lambda **k: self.event(1116, **k)), (lambda **k: self.event(1117, **{"action": "Quarantine", **k})), (lambda **k: self.event(1118, **k))
        cases = {
            "same second": ([found(), acted()], "Defender acted on a threat", "Defender acted on it: quarantine."),
            "later": ([found(), acted(t=9)], "Defender acted on a threat", "Defender acted on it: quarantine."),
            "nothing done": ([found()], "Defender found a threat", "No record says Defender did anything about it."),
            "one of two": ([found(), acted(), found(ref="{B}", t=60, path="C:\\Users\\Public\\b.exe")], "Defender found a threat", "No record says Defender did anything about 1 of 2. Defender acted on 1 of 2: quarantine."),
            "allowed": ([found(), acted(action="Allow")], "Defender acted on a threat", "Defender was told to allow it, so nothing was stopped there."),
            "failed": ([found(), failed()], "Defender could not act on a threat", "Defender tried to act on it and could not."),
            "failed, then done": ([found(), failed(), acted(t=5)], "Defender acted on a threat", "Defender acted on it: quarantine."),
            "no number": ([found(ref=""), acted(ref="")], "Defender acted on a threat", "Defender acted on it: quarantine."),
        }
        got = findings(*(events for events, _, _ in cases.values()), rule="ev-defender-found")
        for (name, (_, what, ends)), found_ in zip(cases.items(), got):
            with self.subTest(name):
                self.assertEqual(1, len(found_))
                self.assertEqual(what, found_[0]["what"])
                self.assertTrue(found_[0]["detail"].endswith(ends), found_[0]["detail"])
        self.assertEqual(1, len({f[0]["key"] for f in got}), "the number of a finding must not change with what Defender did")

    def test_defenders_text_log_never_says_that_nothing_was_done(self):
        """MPLog has no record of what was done, so its silence means nothing."""
        [[one]] = findings([{**self.event(1116), "from": "MPLog-20260313.log, line 7"}], rule="ev-defender-found")
        self.assertNotIn("No record", one["detail"])


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class CommandTests(unittest.TestCase):
    """report_commands.json: the rule a command belongs to, or nothing for its ordinary use, the program and the command."""

    def test_each_sign_and_its_ordinary_use(self):
        commands = json.loads((ROOT / "tests" / "report_commands.json").read_text(encoding="utf-8"))
        [found] = findings([ran(program, line, day * 86400) for day, (_, program, line) in enumerate(commands)])
        by_line = {}
        for f in found:
            by_line.setdefault(f.get("command"), []).append(f)
        for want, _, line in commands:
            with self.subTest(line):
                self.assertEqual([want] if want else [], [f["rule"] for f in by_line.get(line, [])])
                if want.startswith("ev-") and want not in ("ev-mapped", "ev-machine-key"):
                    self.assertTrue(by_line[line][0]["detail"].rstrip().endswith("."), "it has to say what the command does")


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class FromElsewhereTests(unittest.TestCase):
    """Windows' own remote management (WMI) started something: only a script lying loose in a folder for data is told, and once."""

    def told(self, line, parent="C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"):
        [found] = findings([{**ran("cmd.exe", line), "path": "C:\\Windows\\System32\\cmd.exe", "detail": "started by " + parent}])
        return [f["rule"] for f in found if f["rule"] != "event-logs"]

    def test_a_loose_script_and_the_way_tools_ask(self):
        self.assertEqual(["ev-sent-here"], self.told("cmd /c c:\\programdata\\run.bat > c:\\programdata\\log.txt 2>&1"))
        self.assertEqual(["ev-odd-parent"], self.told("cmd.exe /Q /c cd 1> \\\\127.0.0.1\\ADMIN$\\__1700000000 2>&1"), "one finding, the older one")
        self.assertEqual(["ev-remote-output"], self.told("cmd.exe /Q /c quser 1> \\Windows\\Temp\\suLGnR 2>&1"))

    def test_management_tools_are_not_told(self):
        for line in ("cmd /c \"C:\\Program Files\\Example\\inventory.bat\"", "cmd /c C:\\ProgramData\\Example\\Agent\\inventory.bat", "cmd /c ver"):
            with self.subTest(line):
                self.assertEqual([], self.told(line))
        self.assertEqual([], self.told("cmd /c c:\\programdata\\run.bat", "C:\\Windows\\System32\\services.exe"))


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class MappedTests(unittest.TestCase):
    """Looking round a domain is only told when one account asked for several different things within an hour."""

    ADMINS, TRUSTS, DCS = "net group \"Domain Admins\" /domain", "nltest /domain_trusts /all_trusts", "nltest /dclist:"
    WHOAMI, SYSTEM, NET, WHO = "whoami /all", "systeminfo", "ipconfig /all", "quser"

    def mapped(self, *lines, apart=60, who=None):
        events = [{**ran(line.split()[0] + ".exe", line, i * apart), "who": who[i] if who else "EXAMPLE\\user1"} for i, line in enumerate(lines)]
        return findings(events, rule="ev-mapped")[0]

    def test_several_kinds_close_together(self):
        for lines in ((self.ADMINS, self.TRUSTS, self.DCS), (self.ADMINS, self.TRUSTS, self.WHOAMI), (self.WHOAMI, self.SYSTEM, self.NET, self.ADMINS),
                      (self.WHOAMI, self.SYSTEM, self.NET, self.WHO, self.DCS), (self.WHOAMI, self.SYSTEM, self.WHO, self.DCS), (self.WHOAMI, self.SYSTEM, self.NET, "powershell Get-ADComputer -Filter 'Name -like \"*\"'")):
            with self.subTest(lines):
                [one] = self.mapped(*lines)
                self.assertEqual(len(lines), one["n"])
                self.assertIn("Asked for: ", one["detail"])
                self.assertFalse(one["calm"])

    def test_ordinary_work_is_not_told(self):
        ordinary = {"one question": (self.TRUSTS,), "one thing asked often": (self.TRUSTS,) * 6, "a look at one machine": (self.WHOAMI, self.SYSTEM, self.NET, self.WHO),
                    "help with one account": ("net user jsmith /domain", self.WHOAMI, self.NET), "two things": (self.ADMINS, self.TRUSTS),
                    "a help desk's look at one machine": (self.WHOAMI, self.SYSTEM, self.NET, self.DCS),
                    "one computer's entry": (self.WHOAMI, self.SYSTEM, self.NET, "powershell Get-ADComputer PC01 -Properties * | Format-List", "powershell Get-ADComputer -Filter \"Name -eq 'PC01'\"")}
        for name, lines in ordinary.items():
            with self.subTest(name):
                self.assertEqual([], self.mapped(*lines))

    def test_the_hour_and_the_account_count(self):
        lines = (self.ADMINS, self.TRUSTS, self.DCS)
        self.assertEqual([], self.mapped(*lines, apart=7200))
        self.assertEqual([], self.mapped(*lines, who=("EXAMPLE\\a", "EXAMPLE\\b", "EXAMPLE\\c")))
        [one] = self.mapped(self.WHOAMI, self.WHOAMI, *lines, apart=1500)
        self.assertEqual(3, one["n"], "only what was asked within the hour")


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class MarkTests(unittest.TestCase):
    """The mark of the web says on a finding where its file came from, and nothing about any other file."""

    WEB = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://files.example/list\r\nHostUrl=https://sam:S3CR3T@files.example/a/mimikatz.exe?key=S3CR3T#S3CR3T\r\n"
    ZIP = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=C:\\Users\\sam\\Downloads\\tools.zip\r\n"
    HERE = "[ZoneTransfer]\r\nZoneId=1\r\nHostUrl=https://intranet.example/procdump.exe\r\n"

    def said(self, name, data):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / name
            source.write_bytes(data)
            run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(source), "2024-03-13"], capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertNotIn("S3CR3T", run.stdout)
        return {f["name"]: [(x["what"], x["detail"]) for x in f.get("said") or []] for f in json.loads(run.stdout)["findings"]}

    def check(self, got):
        mark = "the mark Windows puts on a download names "
        self.assertEqual([("Came from the internet", mark + "https://files.example/a/mimikatz.exe, reached from https://files.example/list")], got["mimikatz.exe"])
        self.assertEqual([("Unpacked from a file that came from the internet", mark + "C:\\Users\\sam\\Downloads\\tools.zip")], got["Rubeus.exe"])
        self.assertEqual([], got["procdump.exe"], "a file from the company's own network is not from the internet")
        self.assertEqual([], got["PsExec.exe"], "a file with no mark")

    def test_in_a_raw_mft(self):
        record = test_containers.record
        named = {5: record(5, 5, ".", folder=True), 6: record(6, 5, "Tools", folder=True), 7: record(7, 6, "mimikatz.exe", size=9, note=self.WEB), 8: record(8, 6, "Rubeus.exe", size=9),
                 9: record(9, 6, "PsExec.exe", size=9), 10: record(10, 6, "procdump.exe", size=9, note=self.HERE), 11: record(11, 6, "", note=self.ZIP, base=8)}
        self.check(self.said("$MFT", b"".join(named.get(n) or record(n, 5, f"$Made{n}", size=1) for n in range(12))))

    def test_in_an_mftecmd_csv(self):
        times = "2024-03-13 10:00:00.1234567,,2024-03-13 10:00:00.1234567,2024-03-13 10:00:00.1234567,"
        rows = ["100,1,True,5,1,.,Tools,,0,True,False," + times + ","]
        for i, (name, note) in enumerate((("mimikatz.exe", self.WEB), ("Rubeus.exe", self.ZIP), ("PsExec.exe", ""), ("procdump.exe", self.HERE))):
            rows.append(f"{200 + i},1,True,100,1,.\\Tools,{name},.exe,9,False,False,{times},")
            if note:
                rows.append(f'{200 + i},1,True,100,1,.\\Tools,{name}:Zone.Identifier,.Identifier,99,False,True,{times},"{note}"')
        self.check(self.said("mft.csv", (test_artefacts.HEADER.rstrip("\n") + ",ZoneIdContents\n" + "\n".join(rows) + "\n").encode()))

    def test_a_name_reads_as_it_is_written(self):
        """A character that turns the rest of a name round must not work on Trawl's own page either."""
        script = "global.window={};global.addEventListener=()=>{};global.document={addEventListener(){},createElement:()=>({getContext:()=>({})})};require(process.argv[1]);process.stdout.write(JSON.stringify(window.Visuals.readable('invoice_\\u202efdp.exe')))"
        run = subprocess.run(["node", "-e", script, str(ROOT / "web" / "visuals.js")], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual("invoice_\u2190fdp.exe", json.loads(run.stdout), run.stderr)


if __name__ == "__main__":
    unittest.main()
