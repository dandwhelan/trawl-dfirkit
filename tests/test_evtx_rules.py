"""Tests for EVTX event-log detection rules using synthetic, made-up records."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_evtx_worker(log_name: str, channel: str, events: list[dict]) -> list[dict]:
    """Build a synthetic .evtx file in memory, load it in docs/worker.js, and return standing non-log findings."""
    script = r'''
const path = require("path");
const root = process.argv[1], logName = process.argv[2], channel = process.argv[3], evList = JSON.parse(process.argv[4]);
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
  const out = got.findings.filter((f) => !f.calm && (f.event || !/\.evtx$/i.test(f.name || "")))
    .map((f) => ({ rule: f.rule, key: f.key, what: f.event ? f.event.what : "", detail: f.event ? f.event.detail : "", command: f.event ? f.event.command : "" }));
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
})().catch((e) => { console.error(e); process.exit(1); });
'''
    res = subprocess.run(["node", "-e", script, str(ROOT), log_name, channel, json.dumps(events)], capture_output=True, text=True, encoding="utf-8", timeout=60)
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
        self.assertIn("DC01$", by_rule["ev-anon-computer-password"]["detail"])


if __name__ == "__main__":
    unittest.main()
