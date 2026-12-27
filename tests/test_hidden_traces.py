"""Traces of somebody hiding what they did: Prefetch files wiped, the hosts file changed, a task kept among Windows' own.

Beside each is what an ordinary machine has that looks like it. Everything here is made up.
"""

import base64
import json
import shutil
import subprocess
import unittest
from datetime import datetime, timedelta

from backend import artefacts
from tests.test_evidence import usn
from tests.test_report_signs import ROOT, findings

GONE, MADE = 0x80000200, 0x80000100
START = datetime(2026, 3, 13, 9, 0, 0)


def held(**files):
    """A case with these files in it, by where they were."""
    return {"files": {path: base64.b64encode(data if isinstance(data, bytes) else data.encode("utf-8")).decode() for path, data in files.items()}}


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class HiddenTraces(unittest.TestCase):
    @staticmethod
    def journal(fresh, old, over=1, ending="pf", deleted=True):
        """``fresh`` programs run in the last minutes and ``old`` ones from before the journal, all deleted within ``over`` seconds."""
        def at(seconds):
            return (START + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")

        new = [f"TOOL{i}.EXE-{i:08X}.{ending}" for i in range(fresh)]
        names = new + [f"OLD{i}.EXE-{i + 99:08X}.{ending}" for i in range(old)]
        out = [usn(500 + i, 70, at(i), MADE, name) for i, name in enumerate(new)]
        if deleted:
            out += [usn(900 + i, 70, at(300 + i * over // max(1, len(names))), GONE, name) for i, name in enumerate(names)]
        return held(**{"C/$Extend/$J": b"".join(out)})

    def test_prefetch_files_deleted_all_at_once(self):
        cases = {
            "wiped": (self.journal(6, 60), "66 Prefetch files were deleted at once"),
            "only the oldest, as Windows does": (self.journal(0, 96), ""),
            "a few": (self.journal(6, 4), ""),
            "over an hour": (self.journal(6, 60, over=3600), ""),
            "other files": (self.journal(6, 60, ending="tmp"), ""),
            "still there": (self.journal(6, 60, deleted=False), ""),
        }
        # The clock put back ten days after it, when five more go, and then the same journal once more from a shadow copy.
        whole = base64.b64decode(cases["wiped"][0]["files"]["C/$Extend/$J"])
        before = [usn(700 + i, 70, f"2026-03-03 09:00:0{i}", GONE, f"PAST{i}.EXE-{i + 1:08X}.pf") for i in range(5)]
        cases["an older copy after it"] = held(**{"C/$Extend/$J": whole + b"".join(before), "C/ShadowCopy1/$Extend/$J": b"".join(before) + whole}), "66 Prefetch files were deleted at once"
        for (name, (_, what)), got in zip(cases.items(), findings(*(c for c, _ in cases.values()), rule="ev-prefetch-wiped")):
            with self.subTest(name):
                self.assertEqual([what] if what else [], [f["what"] for f in got])
                if what:
                    self.assertEqual("2026-03-13 09:05:00", got[0]["when"][:19])
                    self.assertIn("tool0.exe, tool1.exe", got[0]["detail"])
                    self.assertNotIn("old", got[0]["detail"])
                    self.assertEqual(1, got[0]["n"])
                    self.assertIn("From 2026-03-13 09:05:00 to 2026-03-13 09:05:0", got[0]["detail"])
                    self.assertEqual((".pf", "journal"), (got[0]["open"]["q"], got[0]["open"]["tool"]))

    def test_what_reports_say_intruders_leave_on_the_disk(self):
        """Each rule with a file it is about, and beside it what an ordinary machine has. Python and the worker have to agree."""
        user, SHARE = "C:\\Users\\user1\\", "C:\\Program Files\\Common Files\\microsoft shared\\Web Server Extensions\\"
        cases = [
            ("guard-misplaced", "C:\\Users\\Public\\MsMpEng.exe"), ("guard-misplaced", user + "AppData\\Local\\X\\MpCmdRun.exe"),
            ("", "C:\\Program Files\\Windows Defender\\MsMpEng.exe"), ("", "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26010.5-0\\MpCmdRun.exe"),
            ("", "C:\\Program Files\\Microsoft Security Client\\MsMpEng.exe"), ("", "C:\\Windows.old\\Program Files\\x\\NisSrv.exe"),
            ("misplaced", "C:\\ProgramData\\a\\osk.exe"), ("misplaced-inside", "C:\\Windows\\bitsadmin.exe"), ("", "C:\\Windows\\System32\\bitsadmin.exe"),
            ("sysvol-program", "C:\\Windows\\SYSVOL\\domain\\scripts\\run.exe"), ("sysvol-program", "C:\\Windows\\SYSVOL_DFSR\\domain\\scripts\\a.dll"),
            ("", "C:\\Windows\\SYSVOL\\domain\\scripts\\logon.bat"), ("", "C:\\Windows\\SYSVOL\\domain\\Policies\\PolicyDefinitions\\a.admx"),
            ("carried-runtime", "C:\\ProgramData\\maps\\node.exe"), ("carried-runtime", "C:\\Windows\\System32\\config\\systemprofile\\AppData\\Roaming\\node-v22\\node.exe"),
            ("", "C:\\ProgramData\\anaconda3\\python.exe"), ("", "C:\\Program Files\\nodejs\\node.exe"), ("", "C:\\ProgramData\\chocolatey\\lib\\python\\tools\\python.exe"),
            ("autoit-kept", user + "AppData\\Local\\Craft\\AutoIt3.exe"), ("autoit-kept", user + "AppData\\Local\\Craft\\V.a3x"), ("", "C:\\Program Files (x86)\\AutoIt3\\AutoIt3.exe"),
            ("netsupport-kept", user + "AppData\\Roaming\\a1\\client32.ini"), ("", "C:\\Program Files (x86)\\NetSupport\\NetSupport Manager\\client32.ini"),
            ("", "C:\\ProgramData\\NetSupport\\NetSupport School\\client32.ini"),
            ("memory-copy", user + "Downloads\\winpmem_mini_x64_rc2.exe"), ("code-tunnel", user + ".vscode\\cli\\tunnel-service.log"), ("", user + ".vscode\\argv.json"),
            ("hidden-vm", "C:\\Windows\\q\\qemu-system-x86_64.exe"), ("", "C:\\Program Files\\qemu\\qemu-system-x86_64.exe"),
            ("", user + "AppData\\Local\\Android\\Sdk\\emulator\\qemu\\windows-x86_64\\qemu-system-x86_64.exe"),
            ("made-up-folder", "C:\\ProgramData\\7b3St9HS\\27s7ihJc3.exe"), ("", "C:\\ProgramData\\Unity3D\\Unity3D.exe"), ("", user + "AppData\\Local\\x264vfw64\\x264vfw64.exe"),
            ("", user + "AppData\\Local\\Discord\\Update.exe"), ("made-up-folder", "C:\\ProgramData\\7b3St9HS\\setup.exe"), ("", user + "AppData\\Local\\Mp4ToMp3\\Mp4ToMp3.exe"),
            ("npm-worm", user + "project\\node_modules\\pkg\\bun_environment.js"), ("", user + "project\\environment.json"),
            ("fake-interview", user + ".n2\\pay"), ("fake-interview", user + ".pyp\\python.exe"), ("", user + ".npm\\pay"),
            ("lure-name", user + "Downloads\\SPCL_INVITE_RSVP_2025.exe"), ("lure-name", user + "Downloads\\reference_letter_sign.exe"), ("lure-name", user + "Downloads\\ContractAgreement-to-sign agreement.js"),
            ("lure-name", user + "Desktop\\Statement 14.scr"), ("", user + "Downloads\\Invoice Maker Setup.exe"), ("", user + "Downloads\\invoice-tool-2.10.4.msi"), ("", user + "Downloads\\Statement 14.pdf"),
            ("", user + "Downloads\\app\\node_modules\\icons\\voicemail.js"), ("", user + "Downloads\\contractor.exe"),
            ("", user + "Downloads\\Invoice-Generator.exe"), ("", user + "Downloads\\bank2csv-statement-converter.msi"),
            ("", user + "AppData\\Local\\Android\\android-sdk\\emulator\\qemu\\windows-x86_64\\qemu-system-x86_64.exe"),
            ("lookalike", "C:\\ProgramData\\a\\svvhost.exe"), ("borrowed-dll", user + "Downloads\\Tool\\winmm.dll"), ("", "C:\\Windows\\System32\\winmm.dll"),
            ("made-up-folder", "C:\\Program Files (x86)\\72q1o6\\XPSPLOG.dll"), ("made-up-folder", user + "AppData\\Roaming\\a1b2c3d4\\hypersnap.exe"),
            ("made-up-folder", user + "e079729711\\nudwee.exe"), ("made-up-folder", user + "AppData\\Local\\Temp\\e079729711\\nudwee.exe"),
            ("", "C:\\Program Files\\7z2409x64\\7z.exe"), ("", "C:\\Program Files (x86)\\x264vfw64\\a.exe"), ("", "C:\\Program Files\\3DMark11\\3dmark11.exe"),
            ("", user + "AppData\\Local\\Temp\\7zO8C1D2E3F\\setup.exe"), ("", user + "AppData\\Local\\Temp\\e079729711\\Setup-1.2.exe"), ("", "C:\\ProgramData\\mp3gain\\mp3gain.exe"),
            ("script-in-roaming", user + "AppData\\Roaming\\Nuance\\EMC ControlCenter.js"), ("", user + "AppData\\Roaming\\App\\config.js"), ("", user + "AppData\\Roaming\\Adobe\\Acrobat\\DC\\My Script.js"),
            ("odd-cache-file", user + "AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\Content\\msrt.dat"), ("", user + "AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\Content\\77EC63BDA74BD0D0E0426DC8F8008506"),
            ("public-list", "C:\\Users\\Public\\Music\\AllWindows.csv"), ("", "C:\\Users\\Public\\Music\\desktop.ini"), ("", "C:\\Users\\Public\\Documents\\report.csv"),
            ("note-like", user + "Documents\\readme_you_ws_hacked.txt"), ("note-like", "C:\\Data\\HOW TO RECOVER MY DATA NOW.txt"), ("note-like", "D:\\Data\\instructions-unlock-files.hta"),
            ("", user + "Documents\\readme.txt"), ("", user + "Documents\\how to restore a chair.txt"), ("", user + "Documents\\encrypted.txt"), ("", "C:\\Program Files\\X\\README-encryption.txt"),
            ("screenconnect-sent", user + "Documents\\ConnectWiseControl\\Files\\tool.exe"), ("", user + "Documents\\Files\\tool.exe"),
            ("sharepoint-shell", SHARE + "16\\TEMPLATE\\LAYOUTS\\spinstall0.aspx"), ("sharepoint-shell", SHARE + "15\\TEMPLATE\\LAYOUTS\\debug_dev.js"),
            ("", SHARE + "16\\TEMPLATE\\LAYOUTS\\start.aspx"), ("", user + "Documents\\debug_dev.js"),
            ("local-policy-script", "C:\\Windows\\System32\\GroupPolicy\\Machine\\Scripts\\Startup\\run.bat"), ("local-policy-script", "C:\\Windows\\System32\\GroupPolicy\\User\\Scripts\\Logon\\a.vbs"),
            ("", "C:\\Windows\\System32\\GroupPolicy\\Machine\\Scripts\\scripts.ini"), ("", "C:\\Windows\\System32\\GroupPolicy\\Machine\\Registry.pol"),
            ("odd-program", "C:\\Windows\\Fonts\\a.exe"), ("odd-program", "C:\\Users\\Public\\a.jar"), ("", "C:\\Windows\\Fonts\\arial.ttf"),
        ]
        ours = {"sharepoint-shell", "local-policy-script", "guard-misplaced", "misplaced", "misplaced-inside", "sysvol-program", "carried-runtime", "autoit-kept", "netsupport-kept", "memory-copy", "code-tunnel", "hidden-vm",
                "npm-worm", "fake-interview", "lure-name", "odd-program",
                "lookalike", "borrowed-dll", "made-up-folder", "script-in-roaming", "odd-cache-file", "public-list", "note-like", "screenconnect-sent"}
        head = "EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,IsDirectory,IsAds,Created0x10,Created0x30,LastModified0x10,LastRecordChange0x10,LastAccess0x10\n"
        when = ",".join(["2026-03-13 09:00:00"] * 5)
        listing = head + "".join(f"{100 + i},1,True,5,5,.\\{path[3:].rpartition(chr(92))[0]},{path.rpartition(chr(92))[2]},,5000,False,False,{when}\n" for i, (_, path) in enumerate(cases))
        [found] = findings(held(**{"mft.csv": listing}))
        worker = {}
        for f in found:
            if f["rule"] in ours:
                worker.setdefault((f["folder"] + "\\" + f["name"]).lower(), set()).add(f["rule"])
        for want, path in cases:
            with self.subTest(path):
                spotter = artefacts.Spotter()
                folder, name = path[3:].rsplit("\\", 1)
                spotter.see(folder, name, 5000, "2026-03-13 09:00:00", "2026-03-13 09:00:00")
                got = {f["rule"] for f in spotter.findings()} & ours
                self.assertEqual({want} if want else set(), got - ({"odd-program"} if want != "odd-program" else set()))
                if want not in ("netsupport-kept", "fake-interview", "note-like"):  # several under one folder are one finding
                    self.assertEqual(got, worker.get(path[3:].lower(), set()))

    def test_the_hosts_file(self):
        def hosts(*lines):
            return held(**{"C/Windows/System32/drivers/etc/hosts": "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\t127.0.0.1       localhost\r\n" + "\r\n".join(lines) + "\r\n"})

        blocked = [f"0.0.0.0 {n}" for n in ("www.virustotal.com", "www.kaspersky.com", "www.malwarebytes.com", "www.eset.com")]
        cases = {
            "sent elsewhere": (hosts("203.0.113.9 www.example.org", "203.0.113.9 downloads.example.org"), ["ev-hosts-sent"]),
            "a private address": (hosts("192.168.15.10 www.example.org"), ["ev-hosts-sent"]),
            "scanners blocked": (hosts(*blocked), ["ev-hosts-blocked"]),
            "as installed": (hosts(), []),
            "the machine's own": (hosts("127.0.0.1 localhost", "::1 localhost", "127.0.0.1 kubernetes.docker.internal", "192.168.1.20 host.docker.internal gateway.docker.internal"), []),
            "a company's own names": (hosts("10.0.0.5 fileserver", "10.0.0.6 intranet.corp", "10.0.0.7 printer.local", "10.0.0.8 build.test"), []),
            "advertising blocked": (hosts(*(f"0.0.0.0 ads{i}.example.com" for i in range(400)), "0.0.0.0 stats.kaspersky-labs.com", "0.0.0.0 telemetry.malwarebytes.com", "0.0.0.0 s.eset.com"), []),
            "one scanner blocked": (hosts(blocked[0]), []),
            "one maker's sites": (hosts(*(f"0.0.0.0 {n}malwarebytes.com" for n in ("", "www.", "downloads.", "support."))), []),
            "Windows Update blocked": (hosts("0.0.0.0 update.microsoft.com", "0.0.0.0 fe2.update.microsoft.com", "0.0.0.0 download.windowsupdate.com"), []),
            "turned off": (hosts("# 203.0.113.9 www.example.org"), []),
        }
        for (name, (_, want)), got in zip(cases.items(), findings(*(c for c, _ in cases.values()))):
            with self.subTest(name):
                self.assertEqual(want, [f["rule"] for f in got if f["rule"].startswith("ev-hosts")])
                for f in got:
                    if f["rule"] == "ev-hosts-sent":
                        self.assertIn("www.example.org", f["detail"])

    def test_a_ransom_message_and_a_company_notice(self):
        notices = {
            "All of your files have been encrypted.": True, "Your network has been hacked and your data was stolen. Pay within 72 hours.": True,
            "The servers have been encrypted. Payment in bitcoin only.": True, "Read this first: http://abcdefghij.onion": True,
            "Your computers have been encrypted with BitLocker. Send 3 BTC for the keys, or files have been leaked": True,
            "All data on this computer has been encrypted with BitLocker. If found, please return it to IT.": False,
            "This laptop and its data have been encrypted to protect our customers. Report loss at once.": False,
            "This system has been locked down by IT in line with company policy. Authorised users only.": False,
            "Do not attempt to publish the information held on this system.": False, "Your data has been encrypted by the company. Ask your administrator.": False,
            "This network is monitored. Authorised use only.": False,
        }
        run = subprocess.run(["node", str(ROOT / "tests" / "registry_notice.js"), str(ROOT)], input=json.dumps(list(notices)), capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual("", run.stderr)
        self.assertEqual(notices, dict(zip(notices, json.loads(run.stdout))))

    def test_what_setup_does_once_the_machine_has_its_name(self):
        """Ordinary only for setup's own work on the day itself: never for Guest, never later, and not when the clock was put back."""
        machine = [{"label": "Windows installed", "value": "2026-03-13 10:00:00"}, {"label": "Computer name", "value": "PC-7"}]
        sid, first = "S-1-5-21-1-2-3-", {"t": 0, "kind": "account", "what": "Account created", "who": "WORKGROUP\\MINWINPC$", "detail": "PC-7\\x, S-1-5-21-1-2-3-1000"}

        def account(what, number, name="x", t=60, who="WORKGROUP\\PC-7$"):
            return {"t": t, "kind": "account", "what": what, "who": who, "detail": f"PC-7\\{name}, {sid}{number}"}

        def group(number, name="x"):
            return {"t": 60, "kind": "group", "what": "Added to a group", "who": "WORKGROUP\\PC-7$", "detail": f"PC-7\\{name} ({sid}{number}) added to Builtin\\Administrators"}

        back = {"t": 61, "kind": "clock", "what": "Computer's clock changed by hand", "who": "PC-7\\sam", "detail": "From 2026-09-29 08:00:00 to 2026-03-13 10:00:30"}
        cases = {
            "the first person": ([account("Account enabled", 1000)], True), "made an administrator": ([group(1000)], True),
            "setup's own": ([account("Account created", 1001, "defaultuser0")], True), "the built-in one's password": ([account("Account password reset", 500, "Administrator")], True),
            "Guest switched on": ([account("Account enabled", 501, "Guest")], False), "Guest made an administrator": ([group(501, "Guest")], False),
            "the built-in one switched on": ([account("Account enabled", 500, "Administrator")], False), "another": ([account("Account created", 1001, "help")], False),
            "an hour later": ([account("Account enabled", 1000, t=3600)], False), "by a person": ([account("Account enabled", 1000, who="PC-7\\sam")], False),
            "the clock put back": ([account("Account password reset", 500, "Administrator"), back], False),
        }
        for (name, (_, want)), got in zip(cases.items(), findings(*({"events": [first, *c], "machine": machine} for c, _ in cases.values()), rule="ev-account")):
            with self.subTest(name):
                self.assertEqual([want], [bool(f["calm"]) for f in got if f["when"][11:16] != "10:00"])

    def test_the_lists_defender_makes_for_itself_are_no_exclusions(self):
        log = "\r\n".join(["2026-03-13T09:00:00.000Z [Exclusion] BEGIN: Starting to generate RTP exclusion list", "2026-03-13T09:00:00.100Z [Exclusion] END: Finished generating RTP exclusion list",
                           "2026-03-13T09:00:01.000Z [Exclusion] C:\\Users\\Public\\tool"])
        [got] = findings(held(**{"C/ProgramData/Microsoft/Windows Defender/Support/MPLog-20260313-090000.log": log.encode("utf-16")}), rule="ev-defender-off")
        self.assertEqual(["C:\\Users\\Public\\tool"], [f["detail"] for f in got])

    def test_a_task_kept_among_windows_own(self):
        own = "\\Microsoft\\Windows\\"

        def task(name, path, command=""):
            return [{"kind": "task", "what": "Scheduled task created", "who": "EXAMPLE\\user1", "path": path, "command": command or path, "detail": name, "from": "Security.evtx, event 4698"}]

        telling = {
            "Node in a data folder": task(own + "Maps\\Maps Performance Task", "C:\\ProgramData\\maps\\node.exe", "C:\\ProgramData\\maps\\node.exe aa.js"),
            "Python with no folder": task(own + "Servicing\\OOBETaskScheduler", "pythonw.exe", "pythonw.exe a.py"),
            "a program in a profile": task(own + "Shell\\Sync", "C:\\Users\\user1\\AppData\\Roaming\\sync\\sync.exe"),
            "the system's own profile": task(own + "Defrag\\ScheduledDefrags", "C:\\Windows\\system32\\config\\systemprofile\\AppData\\Roaming\\n\\n.exe"),
            "a DLL started by Windows": task(own + "Shell\\Themes", "C:\\Windows\\System32\\rundll32.exe", "C:\\Windows\\System32\\rundll32.exe C:\\ProgramData\\a.dll,Start"),
            "by its variable": task(own + "Shell\\Cache", "%LOCALAPPDATA%\\cache\\cache.exe"),
            "from the task's file": task("Task " + own + "Shell\\Cache; runs as SYSTEM", "C:\\Users\\Public\\cache.exe"),
        }
        ordinary = {
            "Windows' own": task(own + "Application Experience\\PcaPatchDbTask", "%windir%\\system32\\rundll32.exe", "%windir%\\system32\\rundll32.exe %windir%\\system32\\PcaSvc.dll,PcaPatchSdbTask"),
            "Defender's": task(own + "Windows Defender\\Windows Defender Cleanup", "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26010.5-0\\MpCmdRun.exe", "\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26010.5-0\\MpCmdRun.exe\" -IdleTask -TaskName WdCleanup"),
            "SMB 1": task(own + "SMB\\UninstallSMB1ClientTask", "%windir%\\system32\\WindowsPowerShell\\v1.0\\powershell.exe", "%windir%\\system32\\WindowsPowerShell\\v1.0\\powershell.exe -ExecutionPolicy Unrestricted -NonInteractive -NoProfile -WindowStyle Hidden \"& %windir%\\system32\\WindowsPowerShell\\v1.0\\Modules\\SmbShare\\DisableUnusedSmb1.ps1 -Scenario Client\""),
            "a job somebody made in PowerShell": task(own + "PowerShell\\ScheduledJobs\\Report", "powershell.exe", "powershell.exe -NoLogo -NonInteractive -WindowStyle Hidden -Command \"Import-Module PSScheduledJob; $j = [Microsoft.PowerShell.ScheduledJob.ScheduledJobDefinition]::LoadFromStore('Report', 'C:\\Users\\user1\\AppData\\Local\\Microsoft\\Windows\\PowerShell\\ScheduledJobs'); $j.Run()\""),
            "not among them": task("\\OneDrive Update", "C:\\Users\\user1\\AppData\\Local\\Microsoft\\OneDrive\\OneDriveStandaloneUpdater.exe"),
            "a part of Windows with no program": task(own + "Shell\\FamilySafetyMonitor", ""),
        }
        got = findings(*telling.values(), *ordinary.values(), rule="ev-task-hidden")
        for name, found in zip([*telling, *ordinary], got):
            with self.subTest(name):
                self.assertEqual(name in telling, bool(found), found)

    def test_the_accounts_setup_makes_once_the_machine_has_its_name(self):
        machine = [{"label": "Computer name", "value": "PC-7", "from": "SYSTEM"}, {"label": "Windows installed", "value": "2026-03-13 10:05:00", "from": "SOFTWARE"}]

        def account(what, name, number, by="WORKGROUP\\PC-7$", t=120):
            return {"t": t, "kind": "account", "what": what, "who": by, "detail": f"PC-7\\{name}, S-1-5-21-1-2-3-{number}", "from": "Security.evtx, event 4720"}

        first = account("Account disabled", "Guest", 501, by="MINWINPC$", t=0)
        cases = {
            "the first person": (account("Account created", "sam", 1000), True),
            "the built-in one's password": (account("Account password reset", "Administrator", 500), True),
            "setup's own": (account("Account created", "defaultuser0", 1001), True),
            "setup's own, switched off hours later": (account("Account disabled", "defaultuser0", 1001, t=9000), True),
            "a second account": (account("Account created", "sshd", 1002), False),
            "one that borrows the number": (account("Account created", "helper", 1001), False),
            "made by a person": (account("Account created", "sam", 1000, by="PC-7\\sam"), False),
            "an hour later": (account("Account password reset", "Administrator", 500, t=3600), False),
            "before setup named the machine": (account("Account created", "sam", 1000, t=-60), False),
        }
        got = findings(*({"machine": machine, "events": [first, e]} for e, _ in cases.values()), rule="ev-account")
        for (name, (e, calm)), found in zip(cases.items(), got):
            with self.subTest(name):
                mine = [f for f in found if not f["detail"].endswith("-501")]
                self.assertEqual([calm], [bool(f["calm"]) for f in mine], mine)
        # Without what setup did under the name from before, nothing says that this was setup.
        [alone] = findings({"machine": machine, "events": [cases["the first person"][0]]}, rule="ev-account")
        self.assertEqual([""], [f["calm"] for f in alone])


if __name__ == "__main__":
    unittest.main()
