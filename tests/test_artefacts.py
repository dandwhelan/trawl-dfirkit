"""Investigate: the catalogue of artefacts, what a listing gives it, and the website's copy. All names are made up."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from backend import artefacts, listings
from backend.db import get_db
from backend.readers import ListingError, read_listing
from tests.test_pii import _PiiTestBase

ROOT = Path(__file__).resolve().parent.parent
# The rules made from the public lists of attackers' tools and habits (THREAT-DATA.md): what each must find, and what
# looks like it and must not be found.
TELLING = {
    "ransom-note": ["Share\\HR\\akira_readme.txt", "Users\\sam\\Desktop\\How To Restore Your Files.txt"],
    "encrypted-files": ["Share\\HR\\pay 2024.xlsx.akira", "Share\\HR\\a.docx.LockBit"],
    "domain-map": ["Users\\Public\\20240313101010_BloodHound.zip", "PerfLogs\\ad_computers.txt"],
    "ticket-file": ["Users\\Public\\0-40e10000-admin@krbtgt.kirbi", "Temp\\administrator.ccache"],
    "double-ending": ["Users\\sam\\Downloads\\Invoice.pdf.exe"],
    "borrowed-dll": ["Users\\sam\\AppData\\Roaming\\Viewer\\version.dll", "ProgramData\\Updater\\WTSAPI32.dll"],
    "mock-windows": ["Windows \\System32\\printui.exe"],
    "misplaced-inside": ["Windows\\conhost.exe", "Windows\\Fonts\\svchost.exe"],
    "turned-ending": ["Users\\sam\\Downloads\\invoice_\u202efdp.exe", "Users\\sam\\Desktop\\list\u202exslx.lnk"],
    "password-log": ["Windows\\System32\\mimilsa.log", "Windows\\System32\\kiwissp.log"],
    "screenconnect-renamed": ["ProgramData\\Update Agent (0123456789abcdef)\\Update.ClientService.exe"],
    # Linux
    "nix-tool-attack": ["tmp\\linpeas.sh", "home\\sam\\pspy64", "opt\\x\\gs-netcat"],
    "nix-tool-scan": ["usr\\local\\bin\\masscan"],
    "nix-tunnel": ["usr\\local\\bin\\chisel", "root\\frpc.toml"],
    "nix-miner": ["var\\tmp\\kinsing", "home\\sam\\miner\\xmrig"],
    "nix-miner-copies": ["tmp\\kinsing_aB3dE5fG", "dev\\shm\\kdevtmpfsi324024279"],
    "nix-rootkit": ["root\\src\\diamorphine.ko", "usr\\lib\\libprocesshider.so", "run\\haldrund.pid"],
    "nix-loose-module": ["tmp\\b\\hide.ko"],
    "nix-posing": ["tmp\\kworker-0", "var\\tmp\\systemd-logind", "home\\sam\\sshd", "dev\\shm\\kswapd0", "run\\lock\\kworker-1"],
    "nix-hidden-start": ["home\\sam\\.config\\systemd\\user\\.update.service", "etc\\cron.d\\.sync"],
    "nix-hidden-tmp": ["tmp\\.x\\run", "var\\tmp\\.cache-1\\deep\\a"],
    "nix-shadow-copy": ["tmp\\shadow", "home\\sam\\unshadowed.txt"],
    "nix-upload-code": ["var\\www\\html\\wp-content\\uploads\\2024\\03\\a.php"],
    "nix-ssh-rc": ["home\\sam\\.ssh\\rc", "etc\\ssh\\sshrc"],
    "nix-all-shells": ["etc\\bash.bashrc"],
    "nix-init": ["etc\\init.d\\updater"],
    "nix-cron-daily": ["etc\\cron.hourly\\sync"],
    "nix-generators": ["etc\\systemd\\system-generators\\early"],
    "nix-drop-ins": ["etc\\systemd\\system\\ssh.service.d\\override.conf"],
    "nix-package-hooks": ["etc\\apt\\apt.conf.d\\99update"],
    "nix-network-hooks": ["etc\\NetworkManager\\dispatcher.d\\90-up"],
    "nix-git-hooks": ["srv\\app\\.git\\hooks\\post-merge"],
    # VMware ESXi. A disk with an ending that is known as well belongs to both rules, and has a test of its own.
    "esxi-shell": ["var\\log\\shell.log", "vmfs\\volumes\\5f1\\log\\shell.0.gz"],
    "esxi-logs": ["var\\log\\hostd.log", "scratch\\log\\vobd.log"],
    "esxi-auth": ["scratch\\log\\auth.log"],
    "esxi-startup": ["etc\\rc.local.d\\local.sh"],
    "esxi-backdoor": ["store\\packages\\vmtools.py", "bin\\hostd-probe.sh.1"],
    "esxi-config": ["etc\\vmware\\esx.conf", "etc\\vmware\\rhttpproxy\\endpoints.conf"],
    "esxi-packages": ["var\\db\\esximg\\vibs\\net-tools-1.xml"],
    "esxi-package-file": ["vmfs\\volumes\\ds1\\iso\\update.vib"],
    "esxi-datastore-program": ["vmfs\\volumes\\ds1\\a.sh", "vmfs\\volumes\\ds1\\web01\\run.elf"],
    "esxi-encryptor": ["tmp\\encrypt", "vmfs\\volumes\\ds1\\esxi_encryptor"],
    "esxi-disk-renamed": ["vmfs\\volumes\\ds1\\web01\\web01.vmdk.k3x9q", "vmfs\\volumes\\ds1\\web01\\web01-flat.vmdk.args",
                          "vmfs\\volumes\\ds1\\web01\\web01.vmx.[help@example.com].id-22"],
    "esxi-welcome": ["etc\\vmware\\welcome", "usr\\lib\\vmware\\hostd\\docroot\\ui\\index.html"],
}
# The same for rules that ask whether a file may be run, which only a bodyfile says.
RUNNABLE = {
    "nix-tmp-runs": ["tmp\\corn", "var\\tmp\\a1b2", "run\\lock\\dk86", "var\\lock\\a1"],
    "nix-odd-place": ["etc\\watchdog", "usr\\enc64", "[root]\\var\\run1", "etc\\.a"],
    "nix-hidden-program": ["home\\sam\\.config\\.monitor\\.sysmon", "usr\\bin\\.sh1"],
    "nix-hidden-place": ["usr\\share\\man\\.Xt\\fix", "usr\\lib\\.udevd\\a\\b", "[root]\\dev\\...\\sh2", "lib\\ \\run", "usr\\man\\.q\\scan\\x"],
}
ORDINARY = ["Share\\HR\\readme.txt", "Share\\HR\\How to restore a backup.docx", "Share\\HR\\akira.docx", "Share\\HR\\lockbit notes.pdf", "Share\\IT\\computers.txt",
            "Share\\IT\\bloodhound guide.pdf", "Users\\sam\\Downloads\\setup.exe", "Users\\sam\\Downloads\\report.v2.pdf", "Program Files\\Viewer\\version.dll",
            "Windows\\System32\\version.dll", "Windows\\WinSxS\\x\\wtsapi32.dll", "Windows\\System32\\printui.exe", "Share\\Windows notes\\a.txt",
            "Windows\\System32\\conhost.exe", "Windows\\WinSxS\\amd64_a\\svchost.exe", "Windows\\Prefetch\\CONHOST.EXE-1A2B3C4D.txt", "Users\\sam\\Documents\\\u202e2024 plan.docx",
            "Program Files (x86)\\Example\\Example.ClientService.exe", "Windows\\System32\\lsasrv.log",
            # Linux
            "usr\\share\\bash-completion\\completions\\nmap", "usr\\share\\bash-completion\\completions\\msfconsole", "tmp\\.X11-unix\\X0", "tmp\\.org.chromium.Chromium.a1\\x",
            "usr\\lib\\.build-id\\ab\\cdef01", "usr\\lib\\node_modules\\npm\\node_modules\\.x\\y", "usr\\share\\editor\\resources\\.github\\run.sh", "usr\\lib\\python3\\dist-packages\\.libs\\a.so",
            "usr\\src\\linux\\.tmp_x\\y", "usr\\local\\share\\.x\\y", "etc\\.git\\x\\y", "home\\sam\\lib\\.x\\y", "srv\\app\\dev\\.x\\y",
            "home\\sam\\project\\tmp\\.cache\\a", "Users\\sam\\project\\tmp\\.cache\\a", "lib\\modules\\6.1\\kernel\\fs\\ext4.ko", "home\\sam\\notes\\passwd",
            "var\\www\\html\\wp-content\\uploads\\2024\\03\\cat.jpg", "var\\www\\html\\wp-content\\uploads\\index.php", "home\\sam\\app\\environment",
            "srv\\app\\.git\\hooks\\pre-commit.sample", "usr\\lib\\systemd\\system-generators\\systemd-fstab-generator", "usr\\share\\doc\\hydra",
            "var\\lock\\subsys\\crond", "run\\lock\\subsys\\sshd", "run\\lock\\apache2\\a", "run\\lock\\asound.state.lock",
            "tmp\\notes.txt", "tmp\\build\\configure", "tmp\\pkg\\usr\\sbin\\sshd", "usr\\sbin\\sshd", "usr\\lib\\systemd\\systemd-logind", "home\\sam\\src\\systemd\\systemd-logind",
            "etc\\rc.local.bak", "etc\\bash.bashrc.old", "etc\\hosts", "etc\\firewall.sh", "usr\\local\\etc\\run", "opt\\app\\etc\\start", "home\\sam\\.xinitrc", "home\\sam\\.vimrc",
            "usr\\lib64\\.libssl.so.3.hmac", "usr\\bin\\.a.hmac", "home\\sam\\.config\\app\\.settings.json",
            # VMware ESXi
            "vmfs\\volumes\\ds1\\web01\\web01.vmdk", "vmfs\\volumes\\ds1\\web01\\web01-000001-delta.vmdk", "vmfs\\volumes\\ds1\\web01\\web01.vmx.bak",
            "vmfs\\volumes\\ds1\\web01\\web01.vmdk.2024-03-13", "vmfs\\volumes\\ds1\\web01\\web01.vmdk.old.gz", "vmfs\\volumes\\ds1\\web01\\vmware-1.log", "vmfs\\volumes\\ds1\\web01\\web01.vmx.lck",
            "vmfs\\volumes\\5f1\\packages\\tool.py", "home\\sam\\encrypt", "home\\sam\\web01.vmdk.k3x9q", "bin\\hostd-probe.sh"]


HEADER = ("EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,"
          "IsDirectory,IsAds,Created0x10,Created0x30,LastModified0x10,LastRecordChange0x10,LastAccess0x10\n")
# folder, name, size, created, name written, last changed, last opened, still there
FILES = [
    ("Windows\\System32\\sru", "SRUDB.dat", 9000, "2019-12-07 09:00:00.1234567", "", "2024-03-14 02:10:00.1234567", "2024-03-14 02:10:00.1234567", True),
    ("Windows\\System32\\sru\\old", "SRUDB.dat", 9000, "2019-12-07 09:00:00.1234567", "", "2020-01-01 10:00:00.1234567", "", True),
    ("Windows\\Prefetch", "RCLONE.EXE-1A2B3C4D.pf", 21000, "2024-03-13 23:39:10.5550000", "", "2024-03-13 23:41:00.1230000", "", True),
    ("Windows\\Prefetch", "NOTEPAD.EXE-0A0B0C0D.pf", 9000, "2023-05-01 08:00:00.5550000", "", "2023-06-01 08:00:00.1230000", "", True),
    ("Users\\j.example\\AppData\\Local\\Temp", "ct.exe", 16000, "2024-03-12 18:56:00.1111111", "", "2024-03-12 18:57:30.1111111", "", True),
    ("Users\\j.example\\AppData\\Local\\Temp", "helper.dll", 210000, "2019-01-01 00:00:00.0000000", "2024-03-13 22:00:00.4440000", "2019-01-01 00:00:00.0000000", "", True),
    ("Users\\j.example\\AppData\\Local\\Google\\Chrome\\User Data\\Default", "Login Data", 40000, "2023-01-05 10:00:00.1000000", "", "2024-03-10 09:00:00.1000000", "2024-03-13 22:09:17.1000000", True),
    ("ProgramData\\tools", "rclone.exe", 5000000, "2024-03-13 23:30:00.2000000", "", "2024-03-13 23:30:05.2000000", "", False),
    ("Share\\HR", "payslip jan.pdf", 100, "2024-01-31 09:00:00.3000000", "", "2024-01-31 09:00:00.3000000", "2024-03-13 22:15:00.3000000", True),
    ("Share\\HR", "payslip feb.pdf", 100, "2024-02-29 09:00:00.3000000", "", "2024-02-29 09:00:00.3000000", "2024-03-01 08:00:00.3000000", True),
    ("Share", "notes.txt", 5, "2024-02-01 09:00:00.3000000", "", "2024-02-01 09:00:00.3000000", "2024-03-13 08:00:00.3000000", True),
    ("home\\sam", ".bash_history", 300, "2023-02-01 09:00:00.3000000", "", "2024-03-13 21:00:00.3000000", "", True),
]


def mft_csv() -> str:
    """An MFTECmd listing of FILES, with a row for every folder as a real one has."""
    lines, numbers = [], {"": 5}
    def folder(path: str) -> int:
        if path not in numbers:
            parent, _, name = path.rpartition("\\")
            up = folder(parent)
            numbers[path] = 100 + len(numbers)
            lines.append(f'{numbers[path]},1,True,{up},1,.{chr(92) + parent if parent else ""},{name},,0,True,False,'
                         "2019-12-07 09:00:00.1234567,,2019-12-07 09:00:00.1234567,2019-12-07 09:00:00.1234567,")
        return numbers[path]
    for i, (where, name, size, created, born, changed, opened, there) in enumerate(FILES):
        up = folder(where)
        ext = name[name.rindex("."):] if "." in name[1:] else ""
        lines.append(f"{900 + i},1,{there},{up},1,.\\{where},{name},{ext},{size},False,False,{created},{born},{changed},{changed},{opened}")
    return HEADER + "\n".join(lines) + "\n"


class CatalogueTests(unittest.TestCase):
    def test_every_rule_is_complete(self):
        questions = {q["id"] for q in artefacts.catalogue()["questions"]}
        ids = [r["id"] for r in artefacts.RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for r in artefacts.catalogue()["rules"]:
            with self.subTest(r["id"]):
                self.assertIn(r["question"], questions)
                self.assertIn(r["weight"], (1, 2, 3))
                self.assertIn(r["clock"], ("created", "modified", "accessed", "born"))
                self.assertIn(r["system"], ("", "windows", "linux", "esxi"))
                self.assertEqual(len(r["times"]), 2)
                for field in ("title", "shows", "cannot", "next"):
                    self.assertTrue(r[field].strip(), field)
        self.assertEqual(questions, {r["question"] for r in artefacts.RULES})

    def found(self, *files, size=5000):
        spotter = artefacts.Spotter()
        for folder, name in files:
            spotter.see(folder, name, size, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
        return {(f["rule"], f["folder"], f["name"]) for f in spotter.findings()}

    def test_names_and_folders(self):
        got = self.found(("C:\\Windows\\System32\\sru", "srudb.DAT"), ("Windows\\System32\\sru\\old", "SRUDB.dat"),
                         ("D:\\anything", "RCLONE.EXE"), ("Windows\\Prefetch", "RCLONE.EXE-1A2B3C4D.pf"),
                         ("Share\\Prefetch", "RCLONE.EXE-1A2B3C4D.pf"), ("home\\sam", ".bash_history"),
                         ("Share\\HR", "payslip jan.pdf"), ("Share", "rclone notes.txt"))
        rules = {r for r, _, _ in got}
        self.assertIn(("srum", "C:\\Windows\\System32\\sru", "srudb.DAT"), got)  # any drive letter, any case
        self.assertNotIn("Windows\\System32\\sru\\old", {folder for r, folder, _ in got if r == "srum"})  # that folder only
        self.assertIn(("rclone", "D:\\anything", "RCLONE.EXE"), got)  # a name with no folder is found anywhere
        self.assertTrue({"pf-transfer", "prefetch", "sh-history"} <= rules)
        self.assertEqual({f for _, f, _ in got if f.startswith("Share")}, set())  # nothing from ordinary files

    def test_a_copy_of_a_drive_is_one_finding(self):
        """The files of another machine, kept in a folder here, are not this machine's own."""
        copy = "Users\\sam\\cases\\C\\Windows"
        got = self.found((copy + "\\System32\\config", "SYSTEM"), (copy + "\\Prefetch", "RCLONE.EXE-1A2B3C4D.pf"),
                         (copy + "\\System32\\winevt\\Logs", "Security.evtx"))
        self.assertEqual({r for r, _, _ in got}, {"drive-copy"})
        self.assertEqual(len(got), 1)  # one row for all of it
        # The machine's own, and Windows.old, are not a copy.
        own = self.found(("Windows\\System32\\config", "SYSTEM"), ("Windows.old\\Windows\\System32\\config", "SYSTEM"), ("Windows\\Prefetch", "RCLONE.EXE-1A2B3C4D.pf"))
        self.assertNotIn("drive-copy", {r for r, _, _ in own})
        self.assertIn("pf-transfer", {r for r, _, _ in own})

    def test_a_folder_named_like_a_drive_hides_nothing(self):
        """Only a copied registry file, event log or Prefetch file makes a folder a copy of a drive."""
        for folder in ("Users\\Public\\inetpub", "Users\\Public\\c\\windows", "Users\\Public\\Users\\x"):
            got = {r for r, _, _ in self.found((folder, "payload.exe"))}
            self.assertEqual(got, {r for r, _, _ in self.found(("Users\\Public\\stuff", "payload.exe"))}, folder)
            self.assertTrue(got, folder)
        spotter = artefacts.Spotter()
        spotter.see("Users\\Public\\inetpub", "anydesk.exe", 5000, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
        spotter.see("Users\\sam\\kape\\C\\Users\\bob", "NTUSER.DAT", 5000, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
        spotter.see("Users\\sam\\kape\\C\\inetpub", "anydesk.exe", 5000, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
        calm = {f["folder"]: bool(artefacts.calm(f["rule"], f["folder"], f["files"], f["flags"])) for f in spotter.findings() if f["name"] == "anydesk.exe"}
        self.assertEqual(calm, {"Users\\Public\\inetpub": False, "Users\\sam\\kape\\C\\inetpub": True})

    def test_things_a_rule_does_not_mean(self):
        temp = "Users\\sam\\AppData\\Local\\Temp"
        # PowerShell writes a script of its own to test the policy each time it starts.
        self.assertEqual(self.found((temp, "__PSScriptPolicyTest_ab12cd34.ef5.ps1"), size=60), set())
        # The name by itself is easy to copy.
        self.assertTrue(self.found((temp, "__PSScriptPolicyTest_ab12cd34.ef5.ps1"), size=5000))
        self.assertTrue(self.found((temp, "__PSScriptPolicyTest_stage2.ps1"), size=60))
        self.assertTrue(self.found((temp, "run.ps1")))
        self.assertIn("tool-scan", {r for r, _, _ in self.found(("Users\\sam\\Downloads", "netscan64.exe"))})

    def test_copies_of_a_miner(self):
        told = lambda folder, name: "nix-miner-copies" in {r for r, _, _ in self.found((folder, name))}
        self.assertTrue(told("var\\tmp\\x", "kinsing_0FObKuVv"))
        # The plain names have a rule of their own, and a report about it or a copy kept elsewhere is no such thing.
        for folder, name in (("tmp", "kinsing"), ("tmp", "kdevtmpfsi"), ("tmp", "kdevtmpfs"), ("tmp", "kinsing_report.txt"), ("tmp", "kinsing_iocs_from_the_report"), ("home\\sam\\samples", "kinsing_0FObKuVv")):
            self.assertFalse(told(folder, name), name)
        spotter = artefacts.Spotter()
        for i in range(40):
            spotter.see("tmp", f"kinsing_aB3dE5{i:02}", 5000, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
        self.assertEqual([40], [f["files"] for f in spotter.findings() if f["rule"] == "nix-miner-copies"], "one finding for a folder of them")

    def test_misplaced_ignores_unknown_path_only(self):
        # Ordinary: unresolved parent folder from an orphaned $MFT record
        self.assertEqual(self.found(("Unknown path", "svchost.exe")), set())
        self.assertEqual(self.found(("Unknown path\\System32", "lsass.exe")), set())
        # Hostile lookalikes: real paths outside Windows (including drive root) still fire
        self.assertIn("misplaced", {r for r, _, _ in self.found(("", "svchost.exe"))})
        self.assertIn("misplaced", {r for r, _, _ in self.found(("C:", "svchost.exe"))})
        self.assertIn("misplaced", {r for r, _, _ in self.found(("C:\\ProgramData", "svchost.exe"))})
        self.assertIn("misplaced", {r for r, _, _ in self.found(("C:\\Users\\Public\\Unknown path", "svchost.exe"))})
        if not shutil.which("node"):
            self.skipTest("the website's half needs Node")
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "list.csv"
            source.write_text(
                "Folder,Name,Size,Modified,Created\n"
                "Unknown path,svchost.exe,5000,2024-03-13 10:00:00,2024-03-13 09:00:00\n"
                "Unknown path\\System32,lsass.exe,5000,2024-03-13 10:00:00,2024-03-13 09:00:00\n"
                ",svchost.exe,5000,2024-03-13 10:00:00,2024-03-13 09:00:00\n"
                "C:,svchost.exe,5000,2024-03-13 10:00:00,2024-03-13 09:00:00\n"
                "C:\\ProgramData,svchost.exe,5000,2024-03-13 10:00:00,2024-03-13 09:00:00\n"
                "C:\\Users\\Public\\Unknown path,lsass.exe,5000,2024-03-13 10:00:00,2024-03-13 09:00:00\n",
                encoding="utf-8",
            )
            run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(source), "2024-03-13"],
                                 capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            self.skipTest("needs Node 20 or later")
        self.assertEqual(run.returncode, 0, run.stderr)
        misplaced = sorted((f["folder"], f["name"]) for f in json.loads(run.stdout)["findings"] if f["rule"] == "misplaced")
        self.assertEqual(misplaced, [("", "svchost.exe"), ("C:", "svchost.exe"), ("C:\\ProgramData", "svchost.exe"), ("C:\\Users\\Public\\Unknown path", "lsass.exe")])

    def test_odd_program_skips_tiny_ps_policy_test_in_temp_only(self):
        # Ordinary: exact __PSScriptPolicyTest pattern, < 200 bytes, directly in Windows\Temp
        self.assertEqual(self.found(("Windows\\Temp", "__PSScriptPolicyTest_ab12cd34.ef5.ps1"), size=0), set())
        self.assertEqual(self.found(("Windows\\Temp", "__PSScriptPolicyTest_ab12cd34.ef5.ps1"), size=199), set())
        self.assertEqual(self.found(("Windows\\Temp", "__PSScriptPolicyTest_ab12cd34.ef5.psm1"), size=60), set())
        # Hostile lookalikes: 200+ bytes, wrong name/ext, or outside Windows\Temp
        for folder, name, size in (
            ("Windows\\Temp", "__PSScriptPolicyTest_ab12cd34.ef5.ps1", 200),
            ("Windows\\Temp", "__PSScriptPolicyTest_ab12cd34.ef5.ps1", 500),
            ("Windows\\Temp", "__PSScriptPolicyTest_stage2.ps1", 60),
            ("Windows\\Temp", "__PSScriptPolicyTest_ab12cd34.ef5.exe", 60),
            ("Users\\Public", "__PSScriptPolicyTest_ab12cd34.ef5.ps1", 60),
            ("Users\\Public\\Temp", "__PSScriptPolicyTest_ab12cd34.ef5.ps1", 60),
            ("ProgramData", "__PSScriptPolicyTest_ab12cd34.ef5.ps1", 60),
        ):
            with self.subTest(folder=folder, name=name, size=size):
                self.assertIn("odd-program", {r for r, _, _ in self.found((folder, name), size=size)})
        # Subfolder of Windows\Temp is outside odd-program's in/windows/temp
        self.assertEqual(self.found(("Windows\\Temp\\sub", "__PSScriptPolicyTest_ab12cd34.ef5.ps1"), size=60), set())
        if not shutil.which("node"):
            self.skipTest("the website's half needs Node")
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "list.csv"
            source.write_text(
                "Folder,Name,Size,Modified,Created\n"
                "C:\\Windows\\Temp,__PSScriptPolicyTest_ab12cd34.ef5.ps1,0,2024-03-13 10:00:00,2024-03-13 09:00:00\n"
                "C:\\Windows\\Temp,__PSScriptPolicyTest_ab12cd34.ef5.ps1,199,2024-03-13 10:00:00,2024-03-13 09:00:00\n"
                "C:\\Windows\\Temp,__PSScriptPolicyTest_ab12cd34.ef5.ps1,200,2024-03-13 10:00:00,2024-03-13 09:00:00\n"
                "C:\\Users\\Public,__PSScriptPolicyTest_ab12cd34.ef5.ps1,60,2024-03-13 10:00:00,2024-03-13 09:00:00\n",
                encoding="utf-8",
            )
            run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(source), "2024-03-13"],
                                 capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            self.skipTest("needs Node 20 or later")
        self.assertEqual(run.returncode, 0, run.stderr)
        odd = sorted((f["folder"], f["size"]) for f in json.loads(run.stdout)["findings"] if f["rule"] == "odd-program")
        self.assertEqual(odd, [("C:\\Users\\Public", 60), ("C:\\Windows\\Temp", 200)])

    def test_ntds_system32_template_calm_only_when_matching_winsxs_and_live(self):
        winsxs = r"C:\Windows\WinSxS\amd64_microsoft-windows-d..rvices-domain-files_31bf3856ad364e35_10.0.20348.1_none_247a0bbe0c66a485"
        def eval_case(entries):
            sp = artefacts.Spotter()
            for folder, name, size, created in entries:
                sp.see(folder, name, size, created, created)
            return {(f["folder"], f["name"]): artefacts.calm(f["rule"], f["folder"], f["files"], f["flags"]) for f in sp.findings() if f["rule"] == "ntds-copy"}

        # Ordinary: matches WinSxS template size (12582912) and made before Windows\NTDS\ntds.dit
        ordinary = eval_case([
            (winsxs, "ntds.dit", 12582912, "2021-05-08 08:16:04"),
            (r"C:\Windows\System32", "ntds.dit", 12582912, "2023-09-24 14:36:26"),
            (r"C:\Windows\NTDS", "ntds.dit", 25165824, "2023-09-24 14:57:20"),
        ])
        self.assertTrue(ordinary[(r"C:\Windows\System32", "ntds.dit")])
        self.assertTrue(ordinary[(winsxs, "ntds.dit")])

        # Hostile lookalikes: all must stay strong (calm == "")
        # 1. Different size
        c1 = eval_case([(winsxs, "ntds.dit", 12582912, "2021-05-08 08:16:04"), (r"C:\Windows\System32", "ntds.dit", 25165824, "2023-09-24 14:36:26"), (r"C:\Windows\NTDS", "ntds.dit", 25165824, "2023-09-24 14:57:20")])
        self.assertEqual(c1[(r"C:\Windows\System32", "ntds.dit")], "")
        # 2. Made after Windows\NTDS\ntds.dit
        c2 = eval_case([(winsxs, "ntds.dit", 12582912, "2021-05-08 08:16:04"), (r"C:\Windows\System32", "ntds.dit", 12582912, "2024-02-05 10:00:00"), (r"C:\Windows\NTDS", "ntds.dit", 25165824, "2023-09-24 14:57:20")])
        self.assertEqual(c2[(r"C:\Windows\System32", "ntds.dit")], "")
        # 3. No WinSxS template in collection
        c3 = eval_case([(r"C:\Windows\System32", "ntds.dit", 12582912, "2023-09-24 14:36:26"), (r"C:\Windows\NTDS", "ntds.dit", 25165824, "2023-09-24 14:57:20")])
        self.assertEqual(c3[(r"C:\Windows\System32", "ntds.dit")], "")
        # 4. No Windows\NTDS\ntds.dit in collection
        c4 = eval_case([(winsxs, "ntds.dit", 12582912, "2021-05-08 08:16:04"), (r"C:\Windows\System32", "ntds.dit", 12582912, "2023-09-24 14:36:26")])
        self.assertEqual(c4[(r"C:\Windows\System32", "ntds.dit")], "")
        # 5. Same size & earlier time in Users\Public
        c5 = eval_case([(winsxs, "ntds.dit", 12582912, "2021-05-08 08:16:04"), (r"C:\Users\Public", "ntds.dit", 12582912, "2023-09-24 14:36:26"), (r"C:\Windows\NTDS", "ntds.dit", 25165824, "2023-09-24 14:57:20")])
        self.assertEqual(c5[(r"C:\Users\Public", "ntds.dit")], "")

        # Verify worker parity
        if not shutil.which("node"):
            self.skipTest("the website's half needs Node")
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "list.csv"
            source.write_text(
                "Folder,Name,Size,Modified,Created\n"
                f"{winsxs},ntds.dit,12582912,2021-05-08 08:16:04,2021-05-08 08:16:04\n"
                "C:\\Windows\\System32,ntds.dit,12582912,2023-09-24 14:36:26,2023-09-24 14:36:26\n"
                "C:\\Windows\\NTDS,ntds.dit,25165824,2023-09-24 14:57:20,2023-09-24 14:57:20\n"
                "C:\\Users\\Public,ntds.dit,12582912,2023-09-24 14:36:26,2023-09-24 14:36:26\n",
                encoding="utf-8",
            )
            run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(source), "2023-09-24"],
                                 capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            self.skipTest("needs Node 20 or later")
        self.assertEqual(run.returncode, 0, run.stderr)
        got = {f["folder"]: bool(f["calm"]) for f in json.loads(run.stdout)["findings"] if f["rule"] == "ntds-copy"}
        self.assertEqual(got, {winsxs: True, "C:\\Windows\\System32": True, "C:\\Users\\Public": False})

    def test_the_signs_from_public_lists(self):
        """On the server and on the website alike: every telling name gives its own finding, and nothing ordinary does."""
        files = [f for names in TELLING.values() for f in names] + ORDINARY
        wanted = {rule: len(names) for rule, names in TELLING.items()}
        def counted(findings):
            got = dict.fromkeys(TELLING, 0)
            for f in findings:
                if f["rule"] in got:
                    got[f["rule"]] += f["files"]
            return got
        for name in ORDINARY:
            with self.subTest(name):
                self.assertEqual(set(), self.found(tuple(name.rsplit("\\", 1))))
        spotter = artefacts.Spotter()
        for f in files:
            spotter.see(*f.rsplit("\\", 1), 5000, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
        self.assertEqual(wanted, counted(spotter.findings()))
        if not shutil.which("node"):
            self.skipTest("the website's half needs Node")
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "list.csv"
            source.write_text("Folder,Name,Size,Modified,Created\n" + "".join("{},{},5000,2024-03-13 10:00:00,2024-03-13 09:00:00\n".format(*("C:\\" + f).rsplit("\\", 1)) for f in files), encoding="utf-8")
            run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(source), "2024-03-13"],
                                 capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            self.skipTest("needs Node 20 or later")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(wanted, counted(json.loads(run.stdout)["findings"]))

    def test_a_file_that_may_be_run_where_none_should_be(self):
        """Only a bodyfile says who may run a file, as UAC writes it or as fls does."""
        telling = [f for names in RUNNABLE.values() for f in names]
        ordinary = ORDINARY[ORDINARY.index("usr\\share\\bash-completion\\completions\\nmap"):]
        line = "0|/{}|{}|{}|0|0|5000|1710324000|1710324000|1710324000|0\n"
        def body(names, mode):
            return "".join(line.format(f.replace("\\", "/"), 100 + i, mode) for i, f in enumerate(names))
        def counted(findings):
            got = dict.fromkeys(RUNNABLE, 0)
            for f in findings:
                if f["rule"] in got:
                    got[f["rule"]] += f["files"]
            return got
        none = dict.fromkeys(RUNNABLE, 0)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "bodyfile.txt"
            for what, text, wanted in (("told", body(telling, "-rwxr-xr-x"), {rule: len(names) for rule, names in RUNNABLE.items()}), ("fls", body(telling, "r/rrwxr-xr-x"), {rule: len(names) for rule, names in RUNNABLE.items()}),
                                       ("may not be run", body(telling, "-rw-r--r--"), none), ("a link", body(telling, "lrwxrwxrwx"), none), ("ordinary", body(ordinary, "-rwxrwxrwx"), none)):
                with self.subTest(what):
                    source.write_text(text, encoding="utf-8", newline="\n")
                    spotter = artefacts.Spotter()
                    for e in read_listing(source)[1]:
                        if e.name:
                            spotter.see(e.folder, e.name, e.size, e.modified, e.created, runs=e.runs)
                    self.assertEqual(wanted, counted(spotter.findings()))
                    if shutil.which("node"):
                        run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(source), "2024-03-13"], capture_output=True, text=True, encoding="utf-8", timeout=120)
                        if run.returncode != 3 and "Cannot read properties of undefined (reading 'rule')" not in run.stderr:  # nothing found at all
                            self.assertEqual(run.returncode, 0, run.stderr)
                            self.assertEqual(wanted, counted(json.loads(run.stdout)["findings"]))

    def test_what_only_the_type_of_a_file_tells(self):
        """A history that is a link to nothing, and an ordinary file among the devices. The website finds the same."""
        rows = [("/root/.bash_history' -> /dev/null", "lrwxrwxrwx", 9), ("/home/sam/.bash_history", "-rw-------", 900), ("/home/eve/.bash_history' -> /home/eve/notes", "lrwxrwxrwx", 9),
                ("/etc/systemd/system/x.service' -> /dev/null", "lrwxrwxrwx", 9), ("/dev/ptyq", "-rw-r--r--", 170), ("/dev/tty9", "crw--w----", 0), ("/dev/empty", "-rw-r--r--", 0), ("/dev/null", "-rw-r--r--", 12),
                ("/dev/stdin' -> /proc/self/fd/0", "lrwxrwxrwx", 15), ("/home/sam/dev/plan", "-rw-r--r--", 170), ("/dev/MAKEDEV", "-rwxr-xr-x", 900)]
        wanted = [("nix-dev-file", "dev", "ptyq"), ("nix-no-history", "root", ".bash_history")]
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "bodyfile.txt"
            source.write_text("".join(f"0|{name}|{100 + i}|{mode}|0|0|{size}|1710324000|1710324000|1710324000|0\n" for i, (name, mode, size) in enumerate(rows)), encoding="utf-8", newline="\n")
            spotter = artefacts.Spotter()
            for e in read_listing(source)[1]:
                if e.name:
                    spotter.see(e.folder, e.name, e.size, e.modified, e.created, runs=e.runs, link=e.link, void=e.void, plain=e.plain)
            mine = lambda found: sorted((f["rule"], f["folder"], f["name"]) for f in found if f["rule"] in ("nix-dev-file", "nix-no-history"))
            self.assertEqual(wanted, mine(spotter.findings()))
            if shutil.which("node"):
                run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(source), "2024-03-13"], capture_output=True, text=True, encoding="utf-8", timeout=120)
                if run.returncode != 3:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertEqual(wanted, mine(json.loads(run.stdout)["findings"]))

    def test_an_empty_file_named_like_a_miner_is_set_apart(self):
        """People make empty files with a miner's name so that the miner cannot be written. One byte is enough to stay a finding."""
        line = "0|/tmp/{}|{}|{}|0|0|{}|1710324000|1710324000|1710324000|0\n"
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "bodyfile.txt"
            for what, name, mode, size, calm in (("empty", "kinsing", "-rwxr-xr-x", 0, True), ("one byte", "kinsing", "-rwxr-xr-x", 1, False), ("a link", "kinsing", "lrwxrwxrwx", 0, False),
                                                 ("a folder's size is not known", "kinsing", "?", 0, False), ("deleted", "kinsing (deleted)", "r/rrwxr-xr-x", 0, False), ("fls", "kinsing", "r/rrwxr-xr-x", 0, True)):
                with self.subTest(what):
                    source.write_text(line.format("a", 9, "-rw-r--r--", 5) + line.format(name, 10, mode, size), encoding="utf-8", newline="\n")
                    spotter = artefacts.Spotter()
                    for e in read_listing(source, include_deleted=True)[1]:
                        if e.name:
                            spotter.see(e.folder, e.name, e.size, e.modified, e.created, gone=e.gone, runs=e.runs, empty=e.empty)
                    here = [f for f in spotter.findings() if f["rule"] == "nix-miner"]
                    self.assertEqual([calm], [bool(artefacts.calm(f["rule"], f["folder"], f["files"], f["flags"])) for f in here])
                    if shutil.which("node"):
                        run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(source), "2024-03-13"], capture_output=True, text=True, encoding="utf-8", timeout=120)
                        self.assertEqual(run.returncode, 0, run.stderr)
                        self.assertEqual([calm], [bool(f["calm"]) for f in json.loads(run.stdout)["findings"] if f["rule"] == "nix-miner"])
        spotter = artefacts.Spotter()
        spotter.see("tmp", "kinsing", 0, "2024-03-13 10:00:00", "2024-03-13 10:00:00")  # a list that has no sizes
        self.assertEqual([""], [artefacts.calm(f["rule"], f["folder"], f["files"], f["flags"]) for f in spotter.findings() if f["rule"] == "nix-miner"])

    def test_what_only_looks_like_a_job_or_an_encrypted_file(self):
        """Each beside one that is: a bodyfile, as UAC writes it, for the server and for the website."""
        line = "0|/{}|{}|{}|0|0|5000|1710324000|1710324000|1710324000|0\n"
        plain, link = "-rw-r--r--", "lrwxrwxrwx"
        cases = {
            "names no cron runs": ({"etc/cron.d/.placeholder": plain, "var/spool/cron/atjobs/.SEQ": plain, "var/spool/at/.SEQ": plain}, {}),
            "jobs": ({"etc/cron.d/placeholder": plain, "var/spool/cron/crontabs/root": plain, "var/spool/cron/atjobs/a00001018c5f2b": plain, "var/spool/at/.00001018c5f2b": plain}, {"cron": 3, "nix-at": 2}),
            "the browser Lynx": ({"usr/share/doc/w3m/keymap.lynx' -> 'keymap.default": link, "usr/share/doc/w3m/examples/keymap.lynx": plain}, {}),
            "links to encrypted files": ({"srv/a.docx.akira' -> 'b": link}, {}),
            "encrypted by Lynx": ({"srv/plan.docx.lynx": plain, "srv/Makefile.LYNX": plain}, {"encrypted-files": 2}),
            "encrypted, with no ending before": ({"srv/ledger.akira": plain, "usr/share/doc/w3m/keymap.lynx": plain}, {"encrypted-files": 2}),
        }
        counted = lambda findings: {rule: sum(f["files"] for f in findings if f["rule"] == rule) for rule in ("cron", "nix-at", "encrypted-files") if any(f["rule"] == rule for f in findings)}
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "bodyfile.txt"
            for what, (files, wanted) in cases.items():
                with self.subTest(what):
                    # One ordinary finding in each, so that the website's half always has something to answer with.
                    text = "".join(line.format(name, 100 + i, mode) for i, (name, mode) in enumerate({**files, "etc/rc.local": plain}.items()))
                    source.write_text(text, encoding="utf-8", newline="\n")
                    spotter = artefacts.Spotter()
                    for e in read_listing(source)[1]:
                        if e.name:
                            spotter.see(e.folder, e.name, e.size, e.modified, e.created, runs=e.runs, link=e.link)
                    self.assertEqual(wanted, counted(spotter.findings()))
                    if shutil.which("node"):
                        run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(source), "2024-03-13"], capture_output=True, text=True, encoding="utf-8", timeout=120)
                        if run.returncode != 3:
                            self.assertEqual(run.returncode, 0, run.stderr)
                            self.assertEqual(wanted, counted(json.loads(run.stdout)["findings"]))

    def test_the_rules_for_every_system_work_on_a_unix_path(self):
        """A note, a known ending and a key are looked for by name, so they are found on a Linux or an ESXi host too."""
        rules_of = lambda *files: {rule for rule, _, _ in self.found(*files)}
        self.assertEqual({"encrypted-files", "esxi-disk-renamed"}, rules_of(("vmfs\\volumes\\ds1\\web01", "web01-flat.vmdk.akira")))
        self.assertEqual({"encrypted-files"}, rules_of(("vmfs\\volumes\\ds1\\web01", "web01.babyk")))
        self.assertEqual({"ransom-note"}, rules_of(("vmfs\\volumes\\ds1", "akira_readme.txt")))
        self.assertEqual({"ransom-note"}, rules_of(("vmfs\\volumes\\ds1\\web01", "How to Restore Your Files.html")))
        self.assertEqual({"ssh-keys"}, rules_of(("etc\\ssh\\keys-root", "authorized_keys")))
        self.assertEqual({"nix-startup"}, rules_of(("etc\\rc.d", "rc.local")))

    def test_what_looks_ordinary_is_kept_with_a_reason(self):
        self.assertIn("developer", artefacts.calm("portable-python", "Users\\sam\\code\\.venv\\Scripts", 1))
        self.assertIn("Ollama", artefacts.calm("ssh-private", "C:\\Users\\sam\\.ollama", 1))
        self.assertEqual(artefacts.calm("ssh-private", "Users\\sam\\.ssh", 1), "")
        for folder in ("Users\\sam\\AppData\\Roaming\\uv", "Users\\Public\\venv\\Scripts", "ProgramData\\x\\node_modules", "Users\\sam\\AppData\\Local\\Programs\\x"):
            for rule in ("portable-python", "backdated"):
                self.assertEqual(artefacts.calm(rule, folder, 1), "", folder)
        self.assertEqual(artefacts.calm("driver-abuse", "Program Files\\x", 1), "")
        self.assertIn("installed program", artefacts.calm("driver-abuse", "Program Files (x86)\\MSI Afterburner", 1))
        self.assertEqual(artefacts.calm("driver-abuse", "Users\\Public", 1), "")
        self.assertIn("WinSxS", artefacts.calm("ntds-copy", r"C:\Windows\WinSxS\amd64_microsoft-windows-d..rvices-domain-files_31bf3856ad364e35_6.3.9600.16384_none_8bc96e4517571480", 1))
        self.assertIn("WinSxS", artefacts.calm("ntds-copy", r"Windows\WinSxS\amd64_microsoft-windows-directoryservices-domain-files_31bf3856ad364e35_10.0.20348.1_none_0123456789abcdef", 1))
        for bad in (r"C:\Windows\System32", r"C:\Windows\WinSxS",
                    r"C:\Windows\WinSxS\amd64_custom-pkg_0000000000000000_1.0.0.0_none_0123456789abcdef",
                    r"C:\Users\Public\Windows\WinSxS\amd64_microsoft-windows-d..rvices-domain-files_31bf3856ad364e35_6.3.9600.16384_none_8bc96e4517571480",
                    r"C:\Windows\WinSxS\amd64_microsoft-windows-d..rvices-domain-files_31bf3856ad364e35_6.3.9600.16384_none_8bc96e4517571480\sub"):
            self.assertEqual(artefacts.calm("ntds-copy", bad, 1), "", bad)
        self.assertEqual(artefacts.calm("backdated", "ProgramData\\tools", 5), "")  # five are five findings
        self.assertIn("unpacking", artefacts.calm("backdated", "ProgramData\\tools", 6))
        rules = {r["id"] for r in artefacts.RULES}
        for c in artefacts.CALM:
            self.assertLessEqual(set(c["rules"]), rules)  # no reason for a rule that is not there

    def test_things_unpacked_together_are_one_finding(self):
        spotter = artefacts.Spotter()
        def see(folder, name):
            spotter.see(folder, name, 5000, "2019-01-01 00:00:00", "2019-01-01 00:00:00", born="2024-03-13 22:00:00", zero=True)
        for i in range(8):
            see(f"ProgramData\\Example Tool\\lib\\part{i}", f"piece{i}.dll")
        see("ProgramData", "alone.exe")
        # One that came to the same folder on another day is not one of them.
        spotter.see("ProgramData\\Example Tool", "later.exe", 5000, "2019-01-01 00:00:00", "2019-01-01 00:00:00", born="2024-03-15 22:00:00", zero=True)
        got = [f for f in spotter.findings() if f["rule"] == "backdated"]
        self.assertEqual(sorted((f["name"] if f["files"] == 1 else "", f["files"]) for f in got), [("", 8), ("alone.exe", 1), ("later.exe", 1)])
        together = next(f for f in got if f["files"] == 8)
        self.assertEqual({together["folder"] + "\\" + together["name"], *together["names"]}, {f"ProgramData\\Example Tool\\lib\\part{i}\\piece{i}.dll" for i in range(8)})

    def test_the_wiper_tools_in_prefetch_are_found(self):
        wipers = ["ERASER.EXE-1234ABCD.pf", "CCLEANER.EXE-1234ABCD.pf", "CCLEANER64.EXE-1234ABCD.pf",
                  "BLEACHBIT.EXE-1234ABCD.pf", "BLEACHBIT_CONSOLE.EXE-1234ABCD.pf", "BCWIPE.EXE-1234ABCD.pf",
                  "BCWIPETM.EXE-1234ABCD.pf"]
        got = self.found(*(("Windows\\Prefetch", name) for name in wipers),
                         ("Windows\\Prefetch", "MYERASER.EXE-1234ABCD.pf"),
                         ("Users\\sam\\Downloads", "ERASER.EXE-1234ABCD.pf"))
        pf_cover = {name for rule, _, name in got if rule == "pf-cover"}
        self.assertEqual(pf_cover, set(wipers))

    def test_the_time_a_finding_sits_at(self):
        times = dict(created="2024-01-01 01:00:00", modified="2024-02-02 02:00:00", changed="2024-03-03 03:00:00", born="2024-04-04 04:00:00")
        self.assertEqual(artefacts.when({"clock": "created"}, **times), times["created"])
        self.assertEqual(artefacts.when({"clock": "modified"}, **times), times["modified"])
        self.assertEqual(artefacts.when({"clock": "accessed"}, accessed="2024-05-05 05:00:00", **times), "2024-05-05 05:00:00")
        self.assertEqual(artefacts.when({"clock": "accessed"}, **times), times["modified"])  # no last-opened time kept
        self.assertEqual(artefacts.when({"clock": "created"}, "", "", "", times["born"]), times["born"])


class ListingTests(_PiiTestBase):
    def setUp(self):
        super().setUp()
        self.src = Path(self._tmp.name) / "mft.csv"
        self.src.write_text(mft_csv(), encoding="utf-8")
        self.conn = get_db()
        self.addCleanup(self.conn.close)

    def tearDown(self):
        self.conn.close()
        super().tearDown()

    def load(self, **kw):
        lid = listings.import_listing(self.conn, self.src, "Made-up", **kw)["id"]
        return lid, listings.findings(self.conn, lid, {})

    def test_reader_gives_every_time_and_deleted_files_only_as_traces(self):
        rows = {e.name: e for e in read_listing(self.src, traces=True)[1] if e.name}
        self.assertEqual(len(rows), len({name for _, name, *_ in FILES}))
        dll, gone = rows["helper.dll"], rows["rclone.exe"]
        self.assertEqual((dll.created, dll.born, dll.zero, dll.gone), ("2019-01-01 00:00:00", "2024-03-13 22:00:00", True, False))
        self.assertEqual((rows["Login Data"].accessed, rows["ct.exe"].zero, gone.gone), ("2024-03-13 22:09:17", False, True))
        self.assertNotIn("rclone.exe", {e.name for e in read_listing(self.src)[1]})

    def test_findings(self):
        lid, got = self.load()
        by_rule = {}
        for f in got["findings"]:
            by_rule.setdefault(f["rule"], []).append(f)
        self.assertEqual((got["ready"], got["utc"], got["partial"], got["examined"], got["gone"]), (True, True, False, len(FILES), 1))
        self.assertEqual(len(listings.files(self.conn, lid, {})["files"]), len(FILES) - 1)  # the deleted file is not listed
        self.assertTrue({"srum", "prefetch", "pf-transfer", "finger-copy", "backdated", "browser-logins", "rclone", "sh-history"} <= set(by_rule))
        self.assertEqual([f["folder"] for f in by_rule["srum"]], ["Windows\\System32\\sru"])
        many = by_rule["prefetch"][0]  # one row stands for every Prefetch file
        self.assertEqual((len(by_rule["prefetch"]), many["files"], many["first"], many["when"]), (1, 2, "2023-06-01 08:00:00", "2024-03-13 23:41:00"))
        self.assertEqual((by_rule["rclone"][0]["gone"], by_rule["rclone"][0]["folder_seq"] >= 0), (1, True))
        late = by_rule["backdated"][0]  # it sits at the time its name was written, not the created time it shows
        self.assertEqual((late["name"], late["flags"], late["when"]), ("helper.dll", "bz", "2024-03-13 22:00:00"))
        self.assertEqual(by_rule["finger-copy"][0]["when"], "2024-03-12 18:56:00")  # when it arrived
        self.assertEqual(by_rule["browser-logins"][0]["when"], "2024-03-13 22:09:17")  # when it was last read
        self.assertEqual({f["folder"] for f in got["findings"] if f["folder"].startswith("Share")}, set())
        self.assertEqual(got["totals"]["prefetch"], 2)
        self.assertEqual(len(got["catalogue"]["rules"]), len(artefacts.RULES))

    def test_last_opened_counts_sensitive_files_and_filters_any(self):
        lid, got = self.load()
        opened = dict(got["opened"])
        self.assertEqual(opened.get("2024-03-01"), 1)  # payslip feb.pdf
        self.assertNotIn("2024-03-14", opened)  # SRUDB.dat matches no personal data rule
        names = lambda span: sorted(f["name"] for f in listings.files(self.conn, lid, {"opened": span})["files"])
        self.assertEqual(names("2024-03-13..2024-03-13"), ["Login Data", "notes.txt", "payslip jan.pdf"])
        self.assertEqual(names("2024-03-01..2024-03-12"), ["payslip feb.pdf"])
        self.assertEqual(len(names("")), len(FILES) - 1)

    def test_checks_are_kept_by_listing_name(self):
        lid, _ = self.load()
        self.assertEqual(list(listings.set_check(self.conn, lid, {"rule": "srum", "on": True})["checked"]), ["srum"])
        lid, got = self.load(replace=True)
        self.assertEqual(list(got["checked"]), ["srum"])
        self.assertEqual(listings.set_check(self.conn, lid, {"rule": "srum", "on": False})["checked"], {})
        with self.assertRaises(ListingError):
            listings.set_check(self.conn, lid, {"rule": "no-such-rule", "on": True})

    def test_a_marked_finding_is_kept_by_listing_name(self):
        lid, got = self.load()
        key = got["findings"][0]["key"]
        self.assertEqual((got["relevant"], got["aside"]), ({}, {}))
        self.assertEqual(len({f["key"] for f in got["findings"]}), len(got["findings"]))
        listings.set_mark(self.conn, lid, {"key": key, "as": "aside", "why": " Installed by IT "})
        lid, got = self.load(replace=True)
        self.assertEqual({k: v[1] for k, v in got["aside"].items()}, {str(key): "Installed by IT"})
        self.assertEqual(got["relevant"], {})
        got = listings.set_mark(self.conn, lid, {"key": key, "as": "relevant", "why": "Run at night"})  # one mark or none
        self.assertEqual(({k: v[1] for k, v in got["relevant"].items()}, got["aside"]), ({str(key): "Run at night"}, {}))
        self.assertEqual(listings.set_mark(self.conn, lid, {"key": str(key), "as": ""}), {"relevant": {}, "aside": {}})
        for bad in (12, "no", None, 2 ** 70, -1, float("inf")):
            with self.assertRaises(ListingError):
                listings.set_mark(self.conn, lid, {"key": bad, "as": "relevant"})

    def test_a_listing_from_before_investigate(self):
        lid, _ = self.load()
        self.conn.execute("DELETE FROM listing_forensics WHERE listing_id = ?", (lid,))
        self.assertFalse(listings.findings(self.conn, lid, {})["ready"])

    @unittest.skipUnless(shutil.which("node"), "needs Node")
    def test_website_finds_the_same(self):
        run = subprocess.run(["node", str(ROOT / "tests" / "worker_findings.js"), str(ROOT), str(self.src), "2024-03-13"],
                             capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode == 3:
            self.skipTest("needs Node 20 or later")
        self.assertEqual(run.returncode, 0, run.stderr)
        theirs = json.loads(run.stdout)
        lid, ours = self.load()
        keys = [k for k in ours["findings"][0] if k != "id"]
        rows = lambda data: sorted([f[k] for k in keys] for f in data["findings"])
        self.assertEqual(rows(theirs), json.loads(json.dumps(rows(ours))))
        for key in ("ready", "utc", "partial", "examined", "gone", "totals", "days", "opened"):
            self.assertEqual(theirs[key], json.loads(json.dumps(ours[key])), key)
        self.assertEqual(theirs["catalogue"], len(ours["catalogue"]["rules"]))
        self.assertEqual(theirs["opened_files"], sorted(f["name"] for f in listings.files(self.conn, lid, {"opened": "2024-03-13..2024-03-13"})["files"]))
        self.assertEqual(theirs["checked"], [theirs["findings"][0]["rule"]])


if __name__ == "__main__":
    unittest.main()
