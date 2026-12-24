// The signs taken from the JWDFIR field notes, tried on made-up event logs and registry hives written in the real
// formats: usage is node worker_signs.js <repo>. Prints what the readers say about each record, and the findings
// the worker makes of all of them together. Each record that tells something has an ordinary one beside it.
const path = require("path"), root = process.argv[2];
global.window = {}; global.self = global;
for (const n of ["patterns.js", "worker.js"]) require(path.join(root, "docs", n));
for (const kind of ["evtx", "registry"]) for (const n of [kind + ".js", kind + ".make.js"]) require(path.join(root, "docs", "evidence", n));
global.TRAWL_READ = {};
for (const [k, r] of Object.entries(window.TRAWL_READERS)) global.TRAWL_READ[k] = new Function("return (" + r.toString() + ")()")();
const make = (kind) => new Function("return (" + window.TRAWL_MAKERS[kind].toString() + ")()")(), evtx = make("evtx"), reg = make("registry");
const T = 1773445260, sid = (value) => ({ type: "sid", value }), ME = "S-1-5-21-1111111111-2222222222-3333333333-1001";
const by = { SubjectUserSid: sid(ME), SubjectUserName: "j.example", SubjectDomainName: "EXAMPLE" }, machine = { SubjectUserSid: sid("S-1-5-18"), SubjectUserName: "DC02$", SubjectDomainName: "EXAMPLE" };
const FIREWALL = "Microsoft-Windows-Windows Firewall With Advanced Security", SYSMON = "Microsoft-Windows-Sysmon", GATE = "Microsoft-Windows-TerminalServices-Gateway", WINRM = "Microsoft-Windows-WinRM";
const COPY = "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}", SPARE = "C:\\Windows\\Temp\\copy\\ntds.dit";
const ticket = { TargetUserName: "j.example@EXAMPLE.TEST", TargetDomainName: "EXAMPLE.TEST", Status: "0x0", IpAddress: "::ffff:10.0.0.31" };
const rule = { RuleName: "Web Management", Direction: 1, Action: 3, LocalPorts: "8443", ApplicationPath: "", ModifyingUser: sid(ME), ModifyingApplication: "C:\\Windows\\System32\\netsh.exe" };
const ran = (NewProcessName, CommandLine) => ({ ...by, TargetUserName: "-", TargetDomainName: "-", TargetUserSid: sid("S-1-0-0"), NewProcessName, CommandLine, ParentProcessName: "C:\\Windows\\System32\\cmd.exe" });
const SYS = "C:\\Windows\\System32\\";
// [name, channel, number, provider, values, sid]. A name that starts with "no " is an ordinary record.
const CASES = [
  ["dcsync", "Security", 4662, "", { ...by, Properties: "%%7688 " + COPY }], ["no dcsync", "Security", 4662, "", { ...machine, Properties: "%%7688 " + COPY }],
  ["clock", "Security", 4616, "", { ...by, PreviousTime: "2026-03-13T23:41:00Z", NewTime: "2024-01-01T10:00:00Z", ProcessName: SYS + "cmd.exe" }], ["no clock", "Security", 4616, "", { ...by, PreviousTime: "2026-03-13T23:41:00Z", NewTime: "2026-03-13T23:41:04Z" }],
  ["task deleted", "Security", 4699, "", { ...by, TaskName: "\\Updater" }], ["no task deleted", "Security", 4699, "", { ...by, TaskName: "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag" }],
  ["audit off", "Security", 4719, "", { ...by, SubcategoryGuid: "{0CCE9215-69AE-11D9-BED3-505054503030}", AuditPolicyChanges: "%%8448" }], ["no audit off", "Security", 4719, "", { ...by, SubcategoryGuid: "{0CCE9215-69AE-11D9-BED3-505054503030}", AuditPolicyChanges: "%%8449" }],
  ["locked out", "Security", 4740, "", { ...machine, TargetUserName: "j.example", TargetDomainName: "WKS-7" }],
  ["computer account", "Security", 4741, "", { ...by, TargetUserName: "WKS-99$", TargetDomainName: "EXAMPLE" }],
  ["no password asked", "Security", 4768, "", { ...ticket, TargetUserName: "svc_old", PreAuthType: "0", TicketEncryptionType: "0x17" }], ["no no password asked", "Security", 4768, "", { ...ticket, TargetUserName: "j.example", PreAuthType: "2", TicketEncryptionType: "0x12" }],
  ["ticket for a certificate", "Security", 4768, "", { ...ticket, TargetUserName: "administrator", PreAuthType: "16", CertIssuerName: "EXAMPLE-CA", CertSerialNumber: "6100", CertThumbprint: "AB" }],
  ...["svc_sql", "svc_web", "svc_backup", "svc_print", "svc_mail", "svc_scan"].map((ServiceName) => ["roast " + ServiceName, "Security", 4769, "", { ...ticket, ServiceName, TicketEncryptionType: "0x17" }]),
  ["no roast", "Security", 4769, "", { ...ticket, ServiceName: "svc_sql", TicketEncryptionType: "0x12" }], ["no roast of a computer", "Security", 4769, "", { ...ticket, ServiceName: "FS01$", TicketEncryptionType: "0x17" }],
  ["kerberos refused", "Security", 4771, "", { TargetUserName: "administrator", Status: "0x18", IpAddress: "::ffff:10.0.0.31" }], ["no kerberos refused", "Security", 4771, "", { TargetUserName: "FS01$", Status: "0x18", IpAddress: "::1" }],
  ["ntlm refused", "Security", 4776, "", { TargetUserName: "administrator", Workstation: "KALI", Status: "0xc000006a" }], ["no ntlm refused", "Security", 4776, "", { TargetUserName: "administrator", Workstation: "WKS-7", Status: "0x0" }],
  ["renamed", "Security", 4781, "", { ...by, OldTargetUserName: "WKS-99$", NewTargetUserName: "DC01" }],
  ["certificate for another", "Security", 4887, "", { Requester: "EXAMPLE\\j.example", RequestId: "41", Attributes: "CertificateTemplate:WebServer\r\nSAN:upn=administrator@example.test", Subject: "CN=j.example" }],
  ["policy changed", "Security", 5136, "", { ...by, ObjectDN: "CN={A0000001},CN=Policies,CN=System,DC=example,DC=test", ObjectClass: "groupPolicyContainer", AttributeLDAPDisplayName: "gPCMachineExtensionNames", OperationType: "%%14674", AttributeValue: "[{00}]" }],
  ["act as anyone", "Security", 5136, "", { ...by, ObjectDN: "CN=FS01,OU=Servers,DC=example,DC=test", ObjectClass: "computer", AttributeLDAPDisplayName: "msDS-AllowedToActOnBehalfOfOtherIdentity", OperationType: "%%14674", AttributeValue: "x" }],
  ["no directory change", "Security", 5136, "", { ...by, ObjectDN: "CN=J Example,DC=example,DC=test", ObjectClass: "user", AttributeLDAPDisplayName: "telephoneNumber", OperationType: "%%14674", AttributeValue: "x" }],
  ["admin share", "Security", 5145, "", { ...by, ShareName: "\\\\*\\ADMIN$", ShareLocalPath: "\\??\\C:\\Windows", RelativeTargetName: "abcd.exe", AccessMask: "0x2", IpAddress: "10.0.0.31" }], ["no admin share", "Security", 5145, "", { ...by, ShareName: "\\\\*\\HR", ShareLocalPath: "\\??\\C:\\HR", RelativeTargetName: "a.docx", AccessMask: "0x2", IpAddress: "10.0.0.31" }],
  ["control pipe", "Security", 5145, "", { ...by, ShareName: "\\\\*\\IPC$", RelativeTargetName: "svcctl", AccessMask: "0x3", IpAddress: "10.0.0.31" }], ["no control pipe", "Security", 5145, "", { ...by, ShareName: "\\\\*\\IPC$", RelativeTargetName: "srvsvc", AccessMask: "0x3", IpAddress: "10.0.0.31" }],
  ["hives saved", "Security", 4688, "", ran(SYS + "reg.exe", "reg save hklm\\sam C:\\Windows\\Temp\\s.hiv")], ["ordinary reg", "Security", 4688, "", ran(SYS + "reg.exe", "reg query hklm\\software\\Example")],
  ["shadows deleted", "Security", 4688, "", ran(SYS + "vssadmin.exe", "vssadmin delete shadows /all /quiet")], ["ordinary vssadmin", "Security", 4688, "", ran(SYS + "vssadmin.exe", "vssadmin list shadows")],
  ["logs cleared", "Security", 4688, "", ran(SYS + "wevtutil.exe", "wevtutil cl Security")], ["ordinary wevtutil", "Security", 4688, "", ran(SYS + "wevtutil.exe", "wevtutil qe System /c:5")],
  ["service off", "System", 7040, "Service Control Manager", { param1: "Volume Shadow Copy", param2: "demand start", param3: "disabled", param4: "VSS" }], ["no service off", "System", 7040, "Service Control Manager", { param1: "Background Intelligent Transfer Service", param2: "auto start", param3: "demand start", param4: "BITS" }],
  ["ntds copy", "Application", 326, "ESENT", { a: "ntdsutil", b: "1", c: "", d: "1", e: SPARE }], ["no ntds copy", "Application", 326, "ESENT", { a: "lsass", b: "1", c: "", d: "1", e: "C:\\Windows\\NTDS\\ntds.dit" }],
  ["sql shell", "Application", 15457, "MSSQLSERVER", { 0: "xp_cmdshell", 1: "0", 2: "1" }], ["no sql shell", "Application", 15457, "MSSQLSERVER", { 0: "max degree of parallelism", 1: "0", 2: "4" }],
  ["sql refused", "Application", 18456, "MSSQLSERVER", { 0: "sa", 1: "Reason: Password did not match that for the login provided.", 2: "[CLIENT: 203.0.113.7]" }],
  ["screenconnect command", "Application", 200, "ScreenConnect Client (a1b2c3d4e5f6a7b8)", { 0: "Executed command of length: 21" }], ["no screenconnect", "Application", 200, "Example Program", { 0: "Started" }],
  ["wmi", "Microsoft-Windows-WMI-Activity/Operational", 5861, "", { Namespace: "//./root/subscription", ESS: "Updater", CONSUMER: "CommandLineEventConsumer=\"Updater\"", PossibleCause: "CommandLineTemplate = \"powershell.exe -File C:\\\\ProgramData\\\\a.ps1\"" }],
  ["no wmi", "Microsoft-Windows-WMI-Activity/Operational", 5861, "", { Namespace: "//./root/subscription", ESS: "SCM Event Log Filter", CONSUMER: "NTEventLogEventConsumer=\"SCM Event Log Consumer\"", PossibleCause: "" }],
  ["winrm out", WINRM + "/Operational", 6, "", { connection: "ws01.example.test/wsman?PSVersion=5.1" }, ME], ["no winrm out", WINRM + "/Operational", 6, "", { connection: "localhost/wsman" }, ME],
  ["winrm in", WINRM + "/Operational", 91, "", { resourceUri: "http://schemas.microsoft.com/powershell/Microsoft.PowerShell" }, ME],
  ["gateway", GATE + "/Operational", 302, "", { Username: "EXAMPLE\\j.example", IpAddress: "203.0.113.7:51234", Resource: "fs01.example.test" }], ["gateway inside", GATE + "/Operational", 302, "", { Username: "EXAMPLE\\a.example", IpAddress: "10.0.0.15:51234", Resource: "fs01.example.test" }],
  ["firewall", FIREWALL + "/Firewall", 2004, "", rule], ["no firewall", FIREWALL + "/Firewall", 2004, "", { ...rule, RuleName: "Example App", ApplicationPath: "C:\\Program Files\\Example\\a.exe", ModifyingApplication: "C:\\Windows\\System32\\svchost.exe" }], ["no firewall block", FIREWALL + "/Firewall", 2004, "", { ...rule, Action: 2 }],
  ["backup catalogue", "Microsoft-Windows-Backup", 524, "", {}],
  ["dns plug-in", "Microsoft-Windows-DNSServer/Audit", 541, "", { Setting: "ServerLevelPluginDll", Scope: ".", NewValue: "\\\\10.0.0.31\\s\\a.dll" }, ME], ["no dns plug-in", "Microsoft-Windows-DNSServer/Audit", 541, "", { Setting: "Forwarders", NewValue: "10.0.0.1" }, ME],
  ["mailbox out", "MSExchange Management", 1, "", { 0: "New-MailboxExportRequest", 1: "-Mailbox \"j.example\" -FilePath \"\\\\127.0.0.1\\c$\\inetpub\\wwwroot\\a.aspx\"", 2: "EXAMPLE\\j.example" }], ["no mailbox out", "MSExchange Management", 1, "", { 0: "Get-Mailbox", 1: "", 2: "EXAMPLE\\a.example" }],
  ["lsass read", SYSMON + "/Operational", 10, "", { SourceImage: "C:\\ProgramData\\a.exe", TargetImage: SYS + "lsass.exe", GrantedAccess: "0x1410", SourceUser: "EXAMPLE\\j.example" }], ["no lsass read", SYSMON + "/Operational", 10, "", { SourceImage: "C:\\Program Files\\Example Antivirus\\scan.exe", TargetImage: SYS + "lsass.exe", GrantedAccess: "0x1410" }], ["no lsass peek", SYSMON + "/Operational", 10, "", { SourceImage: "C:\\ProgramData\\a.exe", TargetImage: SYS + "lsass.exe", GrantedAccess: "0x1000" }],
  ["older time", SYSMON + "/Operational", 2, "", { Image: "C:\\ProgramData\\a.exe", TargetFilename: "C:\\Windows\\b.exe", CreationUtcTime: "2019-01-01 10:00:00.000", PreviousCreationUtcTime: "2026-03-13 23:00:00.000" }], ["no older time", SYSMON + "/Operational", 2, "", { Image: "C:\\ProgramData\\a.exe", TargetFilename: "C:\\Windows\\b.exe", CreationUtcTime: "2026-03-13 22:59:00.000", PreviousCreationUtcTime: "2026-03-13 23:00:00.000" }],
  ["injected", SYSMON + "/Operational", 8, "", { SourceImage: "C:\\ProgramData\\a.exe", TargetImage: SYS + "notepad.exe" }], ["no injected", SYSMON + "/Operational", 8, "", { SourceImage: SYS + "csrss.exe", TargetImage: SYS + "cmd.exe" }],
];

const says = {}, bytesOf = (cases) => evtx.log({ channel: cases[0][1], computer: "DC01.example.test", events: cases.map(([, , id, provider, data, who], i) => ({ id, t: T + CASES.indexOf(cases[i]) * 60, provider: provider || cases[0][1].split("/")[0], sid: who || "S-1-5-18", data })) });
for (const one of CASES) {
  const got = TRAWL_READ.evtx.read(bytesOf([one]), { name: one[1].replace("/", "%4") + ".evtx" });
  says[one[0]] = got.events.map((e) => [e.kind, e.what, e.who, e.path, e.command || "", e.detail]);
}
const files = [], LOGS = "C/Windows/System32/winevt/Logs/";
for (const channel of new Set(CASES.map((c) => c[1]))) files.push([LOGS + channel.replace("/", "%4") + ".evtx", bytesOf(CASES.filter((c) => c[1] === channel))]);

// ---- the registry's part
const S = "ControlSet001\\", U = "Software\\", at = (n) => T + 86400 + n * 60;
const trust = (last) => { const d = new Uint8Array(24), v = new DataView(d.buffer); v.setBigUint64(0, (BigInt(at(0)) + 11644473600n) * 10000000n, true); d.set(last, 20); return d; };
const hives = {
  "C/Windows/System32/config/SYSTEM": ["SYSTEM", { Select: { values: { Current: 1 } }, [S + "Control\\ComputerName\\ComputerName"]: { values: { ComputerName: "DC01" } }, [S + "Services\\Tcpip"]: { values: {} },
    [S + "Services\\PortProxy\\v4tov4\\tcp"]: { t: at(1), values: { "0.0.0.0/8443": "10.0.0.31/3389" } }, [S + "Services\\CertSvc\\Configuration\\EXAMPLE-CA\\PolicyModules\\CertificateAuthority_MicrosoftDefault.Policy"]: { t: at(2), values: { EditFlags: 0x15014e | 0x40000 } } }],
  "C/Windows/System32/config/SOFTWARE": ["SOFTWARE", { "Microsoft\\Windows NT\\CurrentVersion": { values: { ProductName: "Windows Server 2022" } }, "Microsoft\\Windows\\CurrentVersion\\Run": { values: {} },
    "Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit\\notepad.exe": { t: at(3), values: { MonitorProcess: "C:\\ProgramData\\a.exe", ReportingMode: 1 } } }],
  "C/Users/j.example/NTUSER.DAT": ["NTUSER.DAT", { [U + "Microsoft\\Windows\\CurrentVersion\\Explorer"]: { values: {} }, [U + "Sysinternals\\PsExec"]: { t: at(4), values: { EulaAccepted: 1 } }, [U + "Sysinternals\\ZoomIt"]: { t: at(4), values: { EulaAccepted: 1 } }, [U + "Sysinternals\\ProcDump"]: { t: at(4), values: { EulaAccepted: 0 } },
    [U + "Microsoft\\Windows\\CurrentVersion\\Lxss\\{a0000001-0000-4000-8000-000000000001}"]: { t: at(5), values: { DistributionName: "Ubuntu", BasePath: "\\\\?\\C:\\Users\\j.example\\AppData\\Local\\wsl\\{a0000001}" } },
    [U + "Microsoft\\Office\\16.0\\Word\\Security\\Trusted Documents\\TrustRecords"]: { t: at(6), values: { "file:///C:/Users/j.example/Downloads/invoice.docm": trust([255, 255, 255, 127]), "%USERPROFILE%/Documents/notes.docx": trust([1, 0, 0, 0]) } } }],
  "C/Users/j.example/AppData/Local/Microsoft/Windows/UsrClass.dat": ["UsrClass.dat", { "Local Settings\\Software": { values: {} },
    "CLSID\\{a0000001-0000-4000-8000-000000000002}\\InprocServer32": { t: at(7), values: { "": "C:\\Users\\j.example\\AppData\\Roaming\\a.dll" } }, "CLSID\\{a0000001-0000-4000-8000-000000000003}\\InprocServer32": { t: at(7), values: { "": "C:\\Windows\\System32\\shell32.dll" } } }],
};
const registry = [];
for (const [where, [name, keys]] of Object.entries(hives)) {
  const bytes = reg.hive({ keys });
  files.push([where, bytes]);
  for (const e of TRAWL_READ.registry.read(bytes, { name, path: where, user: where.includes("Users") ? "j.example" : "" }).events) registry.push([e.kind, e.what, e.path || "", e.detail || "", e.host || ""]);
}

global.postMessage = (d) => {
  const stop = (say) => { console.error(say); process.exit(1); };
  if (d.type === "error") stop(d.message);
  if (d.type === "done") return global.onmessage({ data: { type: "findings", id: 1 } });
  if (!d.id) return;
  if (d.error) stop(d.error);
  const found = d.result.findings.map((f) => [f.rule, f.name || "", f.calm || "", f.count || 1]);
  process.stdout.write(JSON.stringify({ says, registry, found }), () => process.exit(0));
};
window.JEB_WORKER();
global.onmessage({ data: { type: "load", rules: window.JEB_RULES, includeDeleted: false, files: files.map(([p, b]) => ({ path: p, file: new File([b], p.split("/").pop()) })) } });
