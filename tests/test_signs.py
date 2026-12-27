"""The signs taken from the JWDFIR field notes, MITRE ATT&CK, Sigma and the LOLBAS project: made-up event logs and registry hives are written in the real
formats, read, and turned into findings. An ordinary record that looks like each one has to stay out."""

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The kind of event each telling record gives, and something its line has to say.
SAYS = {
    "dcsync": ("directory-copy", "password hashes included"),
    "clock": ("clock", "to 2024-01-01 10:00:00"),
    "task deleted": ("task-deleted", "\\Updater"),
    "audit off": ("audit-policy", "No longer records success of sign-ins"),
    "locked out": ("lockout", "Tries came from WKS-7"),
    "computer account": ("computer-account", "EXAMPLE\\WKS-99$"),
    "no password asked": ("ticket", "With old RC4 encryption, from 10.0.0.31"),
    "ticket for a certificate": ("ticket", "Certificate from EXAMPLE-CA"),
    "roast svc_sql": ("ticket", "For svc_sql, from 10.0.0.31"),
    "kerberos refused": ("logon-failed", "Wrong password, from 10.0.0.31"),
    "ntlm refused": ("logon-failed", "Wrong password, workstation KALI"),
    "renamed": ("account", "WKS-99$ became DC01"),
    "certificate for another": ("certificate", "for upn=administrator@example.test, template WebServer"),
    "policy changed": ("directory", "gPCMachineExtensionNames"),
    "act as anyone": ("directory", "who may act as anyone on this computer"),
    "admin share": ("share-file", "ADMIN$, from 10.0.0.31"),
    "control pipe": ("share-file", "(services), from 10.0.0.31"),
    "service off": ("service-stopped", "Volume Shadow Copy: was demand start, now disabled"),
    "ntds copy": ("database-copy", "The database engine wrote this down"),
    "sql shell": ("sql-setting", "xp_cmdshell turned on"),
    "sql refused": ("logon-failed", "Password did not match that for the login provided, from 203.0.113.7"),
    "screenconnect command": ("remote-session", "Executed command"),
    "wmi": ("wmi", "when Updater"),
    "winrm out": ("remote-shell", "To ws01.example.test"),
    "winrm in": ("remote-shell", "Microsoft.PowerShell"),
    "gateway": ("gateway", "From 203.0.113.7, to fs01.example.test"),
    "firewall": ("firewall", "Web Management, port 8443"),
    "backup catalogue": ("backup", ""),
    "dns plug-in": ("dns-server", "ServerLevelPluginDll"),
    "mailbox out": ("mail-command", "New-MailboxExportRequest"),
    "lsass read": ("memory-read", "0x1410"),
    "older time": ("time-changed", "to 2019-01-01"),
    "injected": ("injected", "notepad.exe"),
    "tool service": ("service-installed", "BTOBTO"),
    "tool service, renamed": ("service-installed", "abcdef"),
    "tool pipe": ("tool-pipe", "used by Cobalt Strike"),
    "driver stopped": ("driver-check", "By the policy"),
    "driver loaded": ("driver-check", ""),
    "behaviour stopped": ("defender-rule", "An Office program starting another program, by C:\\Program Files"),
    "behaviour noted": ("defender-rule", "A web shell written to a server"),
}
# How many findings each rule makes of all the records together.
FOUND = {
    "ev-dcsync": 1, "ev-ntds": 1, "ev-cred-command": 1, "ev-lsass": 1, "ev-kerberoast": 2, "ev-cert-logon": 1, "ev-cert-san": 2,
    "ev-directory": 1, "ev-gpo": 1, "ev-computer-account": 1, "ev-lockout": 1, "ev-wmi": 1, "ev-task-deleted": 1, "ev-port-forward": 1,
    "ev-remote-shell-in": 1, "ev-remote-shell-out": 1, "ev-gateway-outside": 1, "ev-admin-share": 1, "ev-control-pipe": 1, "ev-recovery": 3, "ev-defender-off": 0,
    "ev-cover-command": 1, "ev-audit-policy": 1, "ev-clock": 1, "ev-firewall": 1, "ev-backdated-log": 1, "ev-injected": 1, "ev-sql-shell": 1,
    "ev-mail-command": 1, "ev-dns-plugin": 1, "ev-com": 1, "ev-uac-handler": 1, "ev-macros": 1, "ev-linux-inside": 1, "ev-sysinternals": 1, "ev-remote-ran": 1,
    "ev-attack-service": 2, "ev-attack-pipe": 1, "ev-defender-rule": 2, "ev-driver": 2, "ev-load-point": 10, "ev-print-monitor": 1,
    "ev-hidden-account": 1, "ev-plain-passwords": 1, "ev-weakened": 5, "ev-ransom-message": 1, "ev-safe-remote": 1, "ev-records-off": 2, "ev-service": 0, "ev-service-usual": 1,
}


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class SignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run = subprocess.run(["node", str(ROOT / "tests" / "worker_signs.js"), str(ROOT)], capture_output=True, text=True, encoding="utf-8", timeout=120)
        if run.returncode:
            raise AssertionError(run.stderr)
        cls.got = json.loads(run.stdout)

    def test_each_telling_event_is_read(self):
        for name, (kind, words) in SAYS.items():
            with self.subTest(name):
                self.assertEqual(1, len(self.got["says"][name]))
                line = self.got["says"][name][0]
                self.assertEqual(kind, line[0])
                self.assertIn(words, line[5])

    def test_the_ordinary_event_beside_it_is_left_out(self):
        ordinary = [name for name in self.got["says"] if name.startswith("no ") and name not in SAYS]
        self.assertGreater(len(ordinary), 20)
        for name in ordinary:
            with self.subTest(name):
                self.assertEqual([], self.got["says"][name])

    def test_a_domain_is_not_said_twice(self):
        self.assertEqual("EXAMPLE.TEST\\j.example", self.got["says"]["roast svc_sql"][0][2])

    def test_the_registry(self):
        said = {(kind, path or detail.split(".")[0]) for kind, _what, path, detail, _host in self.got["registry"]}
        self.assertEqual({
            ("port-forward", "Port 8443 on every address is passed to 10"),
            ("cert-setting", "EXAMPLE-CA: EDITF_ATTRIBUTESUBJECTALTNAME2 is on"),
            ("autostart", "C:\\ProgramData\\a.exe"),
            ("macros-allowed", "C:\\Users\\j.example\\Downloads\\invoice.docm"),
            ("opened", "%USERPROFILE%\\Documents\\notes.docx"),
            ("wsl", "C:\\Users\\j.example\\AppData\\Local\\wsl\\{a0000001}"),
            ("tool-used", "PsExec"), ("tool-used", "ZoomIt"),
            ("com-server", "C:\\Users\\j.example\\AppData\\Roaming\\a.dll"),
            ("uac-handler", "%TEMP%\\r.bat"),
            ("load-point", "mimilib"), ("load-point", "C:\\ProgramData\\filter"), ("load-point", "C:\\ProgramData\\cert.dll"),
            ("load-point", "C:\\ProgramData\\mon.dll"), ("print-monitor", "exmon.dll"), ("load-point", "C:\\Windows\\System32\\clock.dll"),
            ("load-point", "%SystemRoot%\\System32\\spy.dll"), ("load-point", "C:\\ProgramData\\init.dll"),
            ("load-point", "C:\\Users\\Public\\setup.exe"), ("load-point", "C:\\ProgramData\\netsh.dll"),
            ("load-point", "C:\\ProgramData\\logon.bat"),
            ("weakened", "Network Level Authentication is off (UserAuthentication is 0)"), ("weakened", "DisableRestrictedAdmin is 0"), ("weakened", "LocalAccountTokenFilterPolicy is 1"),
            ("weakened", "EveryoneIncludesAnonymous is 1"), ("weakened", "NullSessionShares has Everything"), ("ransom-message", "Read this: All of your files have been encrypted"),
            ("safe-remote", "On the list of what starts in Safe Mode with networking"),
            ("plain-passwords", "WDigest's UseLogonCredential is 1"),
            ("hidden-account", "SpecialAccounts\\UserList has it as 0"),
            ("records-off", "The key MiniNt is there"), ("records-off", "AmsiEnable is 0"),
            ("cannot-start", "guard"), ("cannot-start", "backup"), ("installed", "AnyDesk"), ("installed", "TeamViewer Host"), ("installed", "Example Runtime"), ("installed", "ZeroTier One"),
            ("extension", "Kept up to date from updates"),  # and not the one from the browser's own store
        }, said)
        found = [rule for rule, *_ in self.got["found"]]
        # Only the remote control program is told as hidden, not the runtime a bigger installer brought or a tunnel whose own installer does this.
        self.assertEqual([2, 1, 1], [found.count(rule) for rule in ("ev-cannot-start", "ev-hidden-remote", "ev-extension")])

    def test_what_every_windows_has_gives_nothing(self):
        self.assertEqual([], self.got["quiet"])

    def test_a_command_is_known_by_what_it_does(self):
        """Each telling command gives its one finding; the ordinary use of the same program beside it gives none."""
        self.assertGreater(len(self.got["commands"]), 35)
        for want, line, rules in self.got["commands"]:
            with self.subTest(line):
                self.assertEqual([want] if want else [], rules)

    def test_what_a_server_program_started(self):
        """A shell started by a web server or a database is told, one finding for each server. Pages being compiled, and what
        such servers start in ordinary life, are not."""
        served = self.got["served"]
        self.assertEqual(["2 commands started by a server program"] * 2 + ["3 commands started by a server program"] + ["Program started"] * 3, sorted(what for what, _ in served["told"]))
        self.assertEqual(sorted(served["want"]), sorted(line for _, lines in served["told"] for line in lines))
        self.assertGreater(len(served["not"]), 6)

    def test_sql_server_says_a_thing_in_two_logs_and_it_counts_once(self):
        self.assertEqual([["ev-logon-failed", 25, "tools"], ["ev-sql-shell", 1, "logs"]], sorted(self.got["base"]))

    def test_the_collector_and_the_reader_know_the_same_password_packages(self):
        reader = (ROOT / "docs" / "evidence" / "registry.js").read_text(encoding="utf-8")
        listed = re.search(r"const PACKAGES = new Set\((\[.*?\])\)", reader).group(1)
        known = json.loads((ROOT / "collector" / "persist.json").read_text(encoding="utf-8"))["known"]["packages"]
        self.assertEqual(sorted(known), sorted(json.loads(listed)))

    def test_each_becomes_a_finding(self):
        # Every log is read from its real file name: the firewall's has "%4F" in it, which is not a code for "O".
        count = {}
        for rule, *_ in self.got["found"]:
            count[rule] = count.get(rule, 0) + 1
        self.assertEqual(FOUND, {rule: count.get(rule, 0) for rule in FOUND})


if __name__ == "__main__":
    unittest.main()
