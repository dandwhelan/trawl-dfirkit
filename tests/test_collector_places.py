"""The collector and Investigate know the same places: what a rule is about is collected, or left out on purpose."""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from backend import artefacts

ITEMS = [i for g in json.loads((Path(__file__).resolve().parent.parent / "collector" / "targets.json").read_text(encoding="ascii")) for i in g["items"]]
SAM = "C:\\Users\\sam\\"
SYSTEM = "C:\\Windows\\System32\\"
EXCHANGE = "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\"
SYSVOL = "C:\\Windows\\SYSVOL\\domain\\Policies\\{6AC1786C-016F-11D2-945F-00C04FB984F9}\\"

# A made-up file for each rule, the item that takes it and the switch that item needs.
TAKEN = [
    ("exchange-logs", EXCHANGE + "Logging\\HttpProxy\\Owa\\HttpProxy_1.LOG", "exchange-logs", ""),
    ("exchange-logs", EXCHANGE + "Logging\\CmdletInfra\\LocalPowerShell\\Cmdlet\\one.log", "exchange-commands", ""),
    ("sql-errorlog", "C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Log\\ERRORLOG.1", "sql-log", ""),
    ("gateway-logs", SYSTEM + "LogFiles\\IN2401.log", "gateway-log", ""),
    ("gateway-logs", SYSTEM + "winevt\\Logs\\Microsoft-Windows-TerminalServices-Gateway%4Operational.evtx", "event-logs", ""),
    ("dhcp-log", SYSTEM + "dhcp\\DhcpSrvLog-Mon.log", "dhcp-log", ""),
    ("dns-log", SYSTEM + "dns\\dns.log", "dns-log", ""),
    ("dns-log", SYSTEM + "winevt\\Logs\\Microsoft-Windows-DNSServer%4Analytical.etl", "dns-log", ""),
    ("gpo-tasks", SYSVOL + "Machine\\Scripts\\scripts.ini", "domain-scripts", ""),
    ("gpo-tasks", SYSVOL + "Machine\\Preferences\\ScheduledTasks\\ScheduledTasks.xml", "domain-tasks", "-tool-settings"),
    ("gpo-tasks", SYSVOL.replace("SYSVOL", "SYSVOL_DFSR") + "User\\Preferences\\ScheduledTasks\\ScheduledTasks.xml", "domain-tasks", "-tool-settings"),
    ("wer", "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\AppCrash_a\\Report.wer", "crash-reports", ""),
    ("hosts-file", SYSTEM + "drivers\\etc\\hosts", "hosts-file", ""),
    ("veeam-logs", "C:\\ProgramData\\Veeam\\Backup\\Svc.VeeamBackup.log", "veeam-logs", ""),
    ("ollama", SAM + "AppData\\Local\\Ollama\\server-1.log", "ollama", ""),
    ("search-db", "C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb", "search-index", "-content"),
    ("thumbcache", SAM + "AppData\\Local\\Microsoft\\Windows\\Explorer\\thumbcache_96.db", "small-pictures", "-content"),
    ("notepad-tabs", SAM + "AppData\\Local\\Packages\\Microsoft.WindowsNotepad_8wekyb3d8bbwe\\LocalState\\TabState\\a.bin", "notepad-tabs", "-content"),
    ("ai-agent", SAM + ".claude\\projects\\C--work\\one.jsonl", "ai-sessions", "-content"),
    ("ai-agent", SAM + ".copilot\\session-state\\one\\events.jsonl", "ai-sessions", "-content"),
    ("ai-connections", SAM + "AppData\\Roaming\\Claude\\claude_desktop_config.json", "ai-settings", "-tool-settings"),
    ("ai-connections", SAM + ".claude.json", "ai-settings", "-tool-settings"),
]
# Not collected on purpose. The collector's README says why.
LEFT = [
    ("psexec-key", "C:\\Windows\\PSEXEC-DESK01-1A2B3C4D.key"),
    ("remote-other", "C:\\Program Files (x86)\\Quest\\KACE\\konea.exe"),
    ("exchange-shell", EXCHANGE + "FrontEnd\\HttpProxy\\owa\\auth\\one.aspx"),
    ("cert-request-page", "C:\\inetpub\\wwwroot\\one.aspx.req"),
    ("outlook-opened", SAM + "AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\AB12CD34\\invoice.docx"),
    ("ransom-note", SAM + "Documents\\akira_readme.txt"),
    ("encrypted-files", SAM + "Documents\\budget.xlsx.akira"),
    ("domain-map", SAM + "Documents\\20260313_BloodHound.zip"),
    ("ticket-file", SAM + "admin.kirbi"),
    ("double-ending", SAM + "Downloads\\invoice.pdf.exe"),
    ("borrowed-dll", SAM + "AppData\\Roaming\\Example\\version.dll"),
    ("mock-windows", "C:\\Windows \\System32\\winsat.exe"),
    ("linux-inside", SAM + "AppData\\Local\\Packages\\Distro_x\\LocalState\\ext4.vhdx"),
]


def takers(path: str) -> dict[str, str]:
    """The items whose patterns match a path: * is one name or part of it, ** everything below."""
    out = {}
    for item in ITEMS:
        for where in item["where"]:
            parts = [".*" if p == "**" else re.escape(p).replace(r"\*", r"[^\\]*") for p in where.split("\\")]
            if re.fullmatch(r"\\".join(parts), path, re.IGNORECASE):
                out[item["id"]] = item["switch"]
    return out


class CollectorPlaces(unittest.TestCase):
    def test_every_example_is_what_its_rule_is_about(self):
        for rule, path in [t[:2] for t in TAKEN] + LEFT:
            spotter = artefacts.Spotter()
            folder, name = path.rsplit("\\", 1)
            spotter.see(folder, name, 5000, "2024-03-13 10:00:00", "2024-03-13 09:00:00")
            self.assertIn(rule, {f["rule"] for f in spotter.findings()}, path)

    def test_each_is_collected_and_what_is_private_only_when_asked(self):
        for _, path, item, switch in TAKEN:
            self.assertEqual({item: switch}, takers(path), path)

    def test_what_is_left_out_on_purpose(self):
        for _, path in LEFT:
            self.assertEqual({}, takers(path), path)

    def test_saved_sign_ins_are_in_no_pattern(self):
        for path in (SAM + ".claude\\.credentials.json", SAM + ".gemini\\oauth_creds.json", SYSVOL + "Machine\\Preferences\\Groups\\Groups.xml"):
            self.assertEqual({}, takers(path), path)


if __name__ == "__main__":
    unittest.main()
