"""The signs taken from the JWDFIR field notes: made-up event logs and registry hives are written in the real
formats, read, and turned into findings. An ordinary record that looks like each one has to stay out."""

import json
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
}
# How many findings each rule makes of all the records together.
FOUND = {
    "ev-dcsync": 1, "ev-ntds": 1, "ev-cred-command": 1, "ev-lsass": 1, "ev-kerberoast": 2, "ev-cert-logon": 1, "ev-cert-san": 2,
    "ev-directory": 1, "ev-gpo": 1, "ev-computer-account": 1, "ev-lockout": 1, "ev-wmi": 1, "ev-task-deleted": 1, "ev-port-forward": 1,
    "ev-remote-shell-in": 1, "ev-remote-shell-out": 1, "ev-gateway-outside": 1, "ev-admin-share": 1, "ev-control-pipe": 1, "ev-recovery": 3, "ev-defender-off": 0,
    "ev-cover-command": 1, "ev-audit-policy": 1, "ev-clock": 1, "ev-firewall": 1, "ev-backdated-log": 1, "ev-injected": 1, "ev-sql-shell": 1,
    "ev-mail-command": 1, "ev-dns-plugin": 1, "ev-com": 1, "ev-macros": 1, "ev-linux-inside": 1, "ev-sysinternals": 1, "ev-remote-ran": 1,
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
        }, said)

    def test_each_becomes_a_finding(self):
        # Every log is read from its real file name: the firewall's has "%4F" in it, which is not a code for "O".
        count = {}
        for rule, *_ in self.got["found"]:
            count[rule] = count.get(rule, 0) + 1
        self.assertEqual(FOUND, {rule: count.get(rule, 0) for rule in FOUND})


if __name__ == "__main__":
    unittest.main()
