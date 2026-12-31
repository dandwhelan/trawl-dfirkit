// Runs docs/evidence/hunt.js on made-up results of Hayabusa, Chainsaw and THOR. tests/test_evidence_hunt.py runs this and
// checks what it says. Usage: node evidence_hunt.js <repo> <part>
"use strict";
const [repo, part] = process.argv.slice(2);
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
const path = require("path"), fs = require("fs");
global.window = {};
const folder = path.resolve(repo, "docs/evidence");
for (const f of fs.readdirSync(folder).sort()) if (f.endsWith(".js")) require(path.join(folder, f));
// The reader has to stand alone: it is put into the worker as text.
const fresh = (f) => new Function("return (" + f.toString() + ")()")();
const R = fresh(window.TRAWL_READERS.hunt), make = fresh(window.TRAWL_MAKERS.hunt);
const T0 = Date.parse("2026-03-07T00:00:00Z") / 1000, MD5 = "ab".repeat(16), SHA = "cd".repeat(32), SETUP = "C:\\Users\\sam\\AppData\\Local\\Temp\\setup7.exe";
const where = (name) => ({ path: "other\\" + name, folder: "other", name, size: 0, user: "", created: 0, modified: T0 + 86400 });
const read = (bytes, name) => R.read(bytes, where(name || "a.txt")), text = (s) => new TextEncoder().encode(s);

// One telling thing for each tool, on an ordinary day.
const EVENT = { t: "09:14:02", rule: "Example: a program from a Temp folder", level: "high", author: "A. Writer", id: "0a1b2c3d-0000-4000-8000-000000000009", tactics: ["Exec"], tags: ["T1204.002"], event: 4688, record: 41, file: "temp_program.yml",
  fields: { Cmdline: `"${SETUP}" /quiet`, Proc: SETUP, User: "OFFICE\\sam", ParentCmdline: "C:\\Windows\\explorer.exe" } };
const SAW = { ...EVENT, tags: ["attack.execution", "attack.t1204.002"], refs: ["https://example.org/a-note"], fields: { CommandLine: `"${SETUP}" /quiet`, NewProcessName: SETUP, SubjectUserName: "sam", SubjectDomainName: "OFFICE", ParentProcessName: "C:\\Windows\\explorer.exe" } };
const FILE = { t: "11:00:00", level: "Alert", score: 91, file: SETUP, made: "08:10:03", changed: "08:10:04", md5: MD5, sha256: SHA, owner: "OFFICE\\sam",
  reasons: [{ rule: "Example_Loader", about: "A made-up loader", score: 85, author: "A. Writer", tags: ["EXE", "T1204_002"], ref: "https://example.org/b-note" }, { rule: "Filename IOC \\\\Temp\\\\setup[0-9]\\.exe", kind: "Filename IOC", ref: "Odd name", score: 65 }, { rule: "Example_Small_Thing", score: 40 }] };

const plainRule = (r) => ({ ...r, first: r.first && r.first - T0, last: r.last && r.last - T0 });
const plainResult = (got, r) => ({ ...r, rules: r.rules.map((i) => got.hunt.rules[i].title), t: r.t && r.t - T0, events: r.events.map(([e, n, t]) => [e, n, t - T0]) });
function short(bytes, name) {
  const got = read(bytes, name);
  return got && { mine: R.mine(bytes.subarray(0, 65536)), what: got.what, records: got.records, notes: got.notes, computers: got.computers, from: got.from && got.from - T0, to: got.to && got.to - T0,
    ...got.hunt, rules: got.hunt.rules.map(plainRule), results: got.hunt.results.map((r) => plainResult(got, r)) };
}

function formats() {
  const out = {};
  for (const profile of make.PROFILES) for (const form of ["csv", "json", "jsonl"]) out[`hayabusa ${profile} ${form}`] = short(make.hayabusa([EVENT], { profile, form }));
  out["hayabusa whole"] = short(make.hayabusa([EVENT], { whole: true }));
  out["hayabusa lines"] = short(make.hayabusa([EVENT], { lines: true }));
  for (const [name, how] of [["csv", {}], ["json", { form: "json" }], ["json pretty", { form: "json", pretty: true }], ["jsonl", { form: "jsonl" }]]) out["chainsaw " + name] = short(make.chainsaw([SAW], how));
  for (const form of ["text", "rfc3339", "keyval", "json1", "json2", "json3", "csv"]) out["thor " + form] = short(make.thor([FILE], { form }));
  out["thor flagged"] = short(make.flagged([FILE]));
  return out;
}

// An ordinary day by itself: nothing of it is told one by one.
function quiet() {
  const out = {};
  for (const form of ["csv", "json", "jsonl"]) { out["hayabusa " + form] = short(make.hayabusa([], { form })); if (form !== "csv") out["chainsaw " + form] = short(make.chainsaw([], { form })); }
  for (const form of ["text", "rfc3339", "keyval", "json1", "json2", "json3", "csv"]) out["thor " + form] = short(make.thor([], { form }));
  out["thor flagged"] = short(make.flagged([]));
  return out;
}

function times() {
  const out = { hayabusa: {}, thor: {} }, of = (g) => g.results.map((r) => [r.t, r.loose]);
  for (const time of make.TIMES) for (const form of ["csv", "jsonl"]) out.hayabusa[`${time} ${form}`] = of(short(make.hayabusa([EVENT], { time, form })));
  // 3 April or 4 March: where no number is over 12 the order of the lines says which.
  const day = (d, h) => Date.parse(`2026-${d}T${h}:00:00Z`) / 1000, later = [day("04-08", "10"), day("05-06", "10"), day("06-05", "10")].map((t, i) => ({ ...EVENT, t, record: 50 + i }));
  const orders = (time) => { const g = short(make.hayabusa(later, { time }).slice(), "a.csv"), lines = new TextDecoder().decode(make.hayabusa(later, { time })).split("\n"), own = text([lines[0], ...lines.slice(3)].join("\n")), only = short(own); return { all: g.results.map((r) => r.t + T0), own: only.results.map((r) => r.t + T0), notes: only.notes }; };
  out.wanted = later.map((x) => x.t);
  out.european = orders("european");
  out.us = orders("usMilitary");
  for (const form of ["text", "json1", "json2", "json3", "csv"]) { const g = short(make.thor([FILE], { form })); out.thor[form] = g.results.map((r) => [r.t, r.loose, r.how, r.seen]); }
  out.bad = short(text('"Timestamp","RuleTitle","Level","Computer","Channel","EventID","RecordID"\n"2026-02-31 10:00:00.000 +00:00","A rule","high","WKS-7","Sec",1,2\n"soon","A rule","high","WKS-7","Sec",1,3\n')).results.map((r) => r.t);
  return out;
}

function counts() {
  const out = {}, few = (g) => ({ rules: g.rules.map((r) => [r.title, r.level, r.weight, r.n, r.left]), results: g.results.length, notes: g.notes });
  const levels = ["emergency", "critical", "high", "medium", "low", "informational", "undefined"].map((level, i) => ({ ...EVENT, rule: "Level " + level, level, record: 60 + i }));
  out.hayabusa = few(short(make.hayabusa(levels)));
  out.chainsaw = few(short(make.chainsaw(levels, { form: "json" })));
  out.thor = few(short(make.thor([["Alert", 95], ["Warning", 70], ["Notice", 50]].map(([level, score], i) => ({ ...FILE, level, score, file: SETUP + i, reasons: [{ rule: "Level " + level, score }] })))));
  // The same event under two rules is two results, and one rule on many events is one rule.
  const twice = short(make.hayabusa([EVENT, { ...EVENT, rule: "Example: another view of it", level: "medium" }, { ...EVENT, record: 42, t: "10:00:00" }]));
  out.twice = { rules: twice.rules.filter((r) => r.weight).map((r) => [r.title, r.n, r.first, r.last]), results: twice.results.map((r) => [r.rules, r.record]) };
  const csv = short(make.chainsaw([{ ...SAW, rules: ["Example: another view of it"], n: 3 }]));
  out.oneCell = { rules: csv.rules.map((r) => [r.title, r.level, r.weight, r.n]), results: csv.results.map((r) => [r.rules, r.n]) };
  const several = short(make.chainsaw([{ ...SAW, rule: "Example: three failed sign-ins", of: [{ t: "09:00:00", event: 4625, record: 71 }, { t: "09:00:05", event: 4625, record: 72 }, { t: "09:00:09", event: 4625, record: 73, computer: "SRV-2" }] }], { form: "json" }));
  out.several = { results: several.results.map((r) => [r.n, r.events]), computers: several.computers };
  out.mft = short(make.chainsaw([{ ...SAW, mft: "Users/sam/AppData/Local/Temp/setup7.exe", source: "chainsaw", group: "MFT" }], { form: "json" })).results.map((r) => [r.path, r.log, r.how, r.event]);
  const long = short(make.hayabusa(Array.from({ length: 5200 }, (_, i) => ({ ...EVENT, record: 1000 + i }))));
  out.long = { results: long.results.length, rule: long.rules.filter((r) => r.weight).map((r) => [r.n, r.left]), notes: long.notes };
  return out;
}

// What THOR says of a process, an event and what was only on a list, and what it says of its own scan.
function thor() {
  const out = {}, process_ = { t: "11:05:00", level: "Warning", module: "ProcessCheck", message: "Odd program running", score: 70, reasons: [{ rule: "Example_Running", score: 70, tags: ["T1036"] }] };
  const keys = { PID: 4711, PPID: 800, COMMAND: `"${SETUP}" /quiet`, IMAGE_FILE: SETUP, CREATED: "Sat Mar  7 08:11:00.000 2026", OWNER: "OFFICE\\sam" };
  const event = { t: "11:06:00", level: "Warning", module: "Eventlog", message: "Sigma match in an event log", score: 75, reasons: [{ rule: "Example: service set up", kind: "Sigma Rule", said: "Sigma rule Example: service set up / A service nobody expects", about: "A service nobody expects", score: 75, author: "B. Writer", tags: ["attack.persistence", "attack.t1543.003"] }] };
  const own = { EVENT_ID: 7045, EVENT_CHANNEL: "System", EVENT_COMPUTER: "WKS-7", EVENT_TIME: "Sat Mar  7 08:12:00.000 2026", ENTRY: "EventRecordID: 512 ServiceName: Example Updater ImagePath: " + SETUP };
  const key = { t: "11:07:00", level: "Warning", module: "Registry", message: "Odd key", score: 65, reasons: [{ rule: "Example_Key", score: 65 }] };
  for (const form of ["text", "json1", "json2"]) out[form] = short(make.thor([{ ...process_, keys }, { ...event, keys: own }, { ...key, keys: { KEY: "HKLM\\SOFTWARE\\Example\\Run", VALUE: SETUP } }], { form })).results;
  out.json3 = short(make.thor([
    { ...process_, subject: { type: "process", pid: 4711, name: "setup7.exe", command: `"${SETUP}" /quiet`, owner: "OFFICE\\sam", image: { path: SETUP }, created: "2026-03-07T09:11:00.5+01:00", parent_info: { exe: "C:\\Windows\\explorer.exe" } } },
    { ...event, subject: { type: "eventlog entry", event_id: 7045, channel: "System", computer: "WKS-7", time: "2026-03-07T08:12:00Z", entry: { EventID: 7045, EventRecordID: 512, Channel: "System", Computer: "WKS-7", ServiceName: "Example Updater", ImagePath: SETUP } } },
    { ...key, subject: { type: "registry value", key: "HKLM\\SOFTWARE\\Example\\Run", value: SETUP, modified: "2026-03-07T08:13:00Z" } }], { form: "json3" })).results;
  // One line of an older log: a reason and a pattern in keys of their own, and a time with no zone.
  out.older = short(text(`Mar  7 11:00:00 WKS-7/10.0.0.7 THOR: Warning: MODULE: Amcache MESSAGE: Suspicious file name in Amcache entry detected ELEMENT: ${SETUP} PATTERN: \\\\Temp\\\\setup[0-9]\\.exe SCORE: 75 DESC: An odd name in Temp FILE: ${SETUP} SHA1: ${"ef".repeat(20)} FIRST_RUN: 2026-03-07 08:15:00.021779\r\n`)).results;
  const said = (list, how) => short(make.thor(list, how)).notes;
  out.closed = said([FILE], {});
  out.open = said([FILE], { open: true });
  out.stopped = said([FILE, { t: "11:30:00", level: "Error", module: "SignalHandler", message: "THOR was terminated by interrupt command." }], { open: true });
  out.muted = said([FILE, { t: "11:30:00", level: "Notice", module: "MatchLimit", message: "Rule triggered more than 10 times. Future matches will be suppressed." }], {});
  out.version = short(make.thor([FILE], { version: "10.7.99" })).what;
  return out;
}

// Passwords, keys and whose licence it is are in none of what comes back, whichever way a tool wrote them.
function secrets() {
  const said = 'C:\\Tools\\example.exe --password=hunter2secret --api-key qqqqsecret https://sam:p4ssw0rd@example.org/x?token=zzzzsecretzzzz', NEEDLES = ["hunter2secret", "qqqqsecret", "p4ssw0rd", "zzzzsecretzzzz", "Summer2026", "Example Licence Holder"], out = {};
  const files = {};
  for (const form of ["csv", "json", "jsonl"]) {
    files["hayabusa " + form] = make.hayabusa([{ ...EVENT, fields: { Cmdline: said, User: "sam", Password: "Summer2026" }, rule: "A title with password=hunter2secret in it" }], { form });
    files["chainsaw " + form] = make.chainsaw([{ ...SAW, fields: { CommandLine: said, SubjectUserName: "sam", Password: "Summer2026" }, refs: ["https://sam:p4ssw0rd@example.org/x"] }], { form });
  }
  for (const form of ["text", "keyval", "json1", "json2", "json3", "csv"]) files["thor " + form] = make.thor([{ ...FILE, keys: { COMMAND: said, PASSWORD: "Summer2026" }, subject: form === "json3" ? { type: "process", command: said, owner: "sam", image: { path: SETUP }, password: "Summer2026" } : undefined }], { form });
  for (const [name, bytes] of Object.entries(files)) {
    const got = JSON.stringify(read(bytes)), view = R.look(bytes, where("a")).view({ limit: 1000 }), all = JSON.stringify(view);
    out[name] = { read: NEEDLES.filter((n) => got.includes(n)), look: NEEDLES.filter((n) => all.includes(n)), hidden: got.includes("(hidden)") && all.includes("(hidden)"), rows: view.total,
      // What is hidden cannot be found by searching for it either.
      searched: NEEDLES.filter((n) => R.look(bytes, where("a")).view({ q: n }).total) };
  }
  return out;
}

// Files that are broken, or made to break something.
function hostile() {
  const out = {}, titles = (g) => g && g.rules.map((r) => r.title), whole = (b) => new TextDecoder().decode(b);
  const nasty = "<img src=x onerror=alert(1)>\u202e\u0007 \u200bfdp.exe", long = "x".repeat(5000);
  for (const [name, bytes] of [["hayabusa", make.hayabusa([{ ...EVENT, rule: nasty, author: nasty, fields: { Cmdline: nasty, Svc: long } }])], ["chainsaw", make.chainsaw([{ ...SAW, rule: nasty, author: nasty, fields: { CommandLine: nasty, ServiceName: long } }], { form: "json" })], ["thor", make.thor([{ ...FILE, file: "C:\\" + nasty.replace(/[<>]/g, ""), message: nasty, reasons: [{ rule: nasty, about: long, score: 90, author: nasty }] }], { form: "json1" })]]) {
    const g = short(bytes), r = g.results[0], rule = g.rules.find((x) => x.weight > 1);
    out[name] = { title: rule.title, author: rule.author, about: rule.about.length, detail: r.detail.length, odd: /[\p{Cc}\p{Cf}]/u.test(JSON.stringify([g.rules.map((x) => x.title + x.author), r.detail, r.command, r.who])) };
  }
  out.names = titles(short(text(["__proto__", "constructor", "toString", "hasOwnProperty"].map((n, i) => JSON.stringify({ Timestamp: "2026-03-07 09:14:02.123 +00:00", RuleTitle: n, Level: n, Computer: n, Channel: n, EventID: i + 1, RecordID: i + 1, Details: { __proto__: null, [n]: n } })).join("\n"))));
  out.polluted = {}.polluted === undefined && Object.keys(Object.prototype).length === 0;
  // Cut off in the middle, with a line of rubbish in it, a quote that never ends, and with a mark at its start.
  const jsonl = whole(make.hayabusa([EVENT, { ...EVENT, record: 42 }], { form: "jsonl" })), csv = whole(make.hayabusa([EVENT, { ...EVENT, record: 42 }])), thor_ = whole(make.thor([FILE, { ...FILE, file: SETUP + "2" }]));
  const tell = (s) => { const g = short(text(s)); return g && [g.results.length, g.notes.filter((n) => /could not be read|closing line/.test(n))]; };
  out.cut = { jsonl: tell(jsonl.slice(0, -40)), csv: tell(csv.slice(0, -30)), thor: tell(thor_.slice(0, thor_.lastIndexOf("THOR: Info"))) };
  out.rubbish = { jsonl: tell(jsonl.replace("\n", "\n{ not json }\n")), csv: tell(csv.replace("\n", '\n"never ends\n')), thor: tell(thor_.replace("\r\n", "\r\nsomething else\r\n")) };
  out.marked = { jsonl: tell("\ufeff" + jsonl), csv: tell("\ufeff" + csv), thor: tell("\ufeff" + thor_), windows: tell(csv.replace(/\n/g, "\r\n")) };
  out.none = [read(new Uint8Array(0)), read(text("{}")), read(text("[]")), read(text("a,b,c\n1,2,3\n")), R.look(text("nothing"), where("a")), R.mine(text("")), R.mine(text("THOR: a film\n"))];
  // A table with a title and no more, and a level nobody knows: it is told, because what it means is not known.
  out.unknown = short(make.hayabusa([{ ...EVENT, level: "purple" }])).rules.map((r) => [r.level, r.weight]);
  return out;
}

// Read in small pieces, as a large file is, it has to say the same.
function pieces() {
  const out = {}, all = { hayabusa: make.hayabusa([EVENT, { ...EVENT, record: 42, fields: { Cmdline: 'say "\u00e9\u4e2d" \u00a6 twice' } }]), "hayabusa json": make.hayabusa([EVENT], { form: "json" }), "hayabusa lines": make.hayabusa([EVENT], { lines: true }), chainsaw: make.chainsaw([SAW]), "chainsaw json": make.chainsaw([SAW, { ...SAW, record: 42 }], { form: "json", pretty: true }),
    thor: make.thor([FILE]), "thor json": make.thor([FILE], { form: "json3" }), flagged: make.flagged([FILE]) };
  for (const [name, bytes] of Object.entries(all)) {
    const one = JSON.stringify(read(bytes));
    out[name] = [1, 7, 777].map((n) => { const it = R.open(where("a.txt")); for (let i = 0; i < bytes.length; i += n) it.push(bytes.subarray(i, i + n)); return JSON.stringify(it.end()) === one; });
  }
  return out;
}

// No other log is taken for one of these, and neither is Chainsaw's list of files, which is read as a list.
function others() {
  const out = {}, use = (kind, name, bytes) => { if (bytes instanceof Uint8Array && R.mine(bytes.subarray(0, 65536))) (out[kind] || (out[kind] = [])).push(name); };
  let tried = 0;
  for (const kind of ["antivirus", "cloud", "device", "firewall", "nas", "sensor", "weblog", "linux", "text"]) {
    const m = window.TRAWL_MAKERS[kind] && fresh(window.TRAWL_MAKERS[kind]);
    for (const [name, write] of Object.entries(m || {})) { if (typeof write !== "function") continue; let got; try { got = write([]); } catch (e) { continue; } if (got instanceof Uint8Array) tried++; use(kind, name, got); }
  }
  const mft = "FileNamePath,StandardInfoLastModified0x10,StandardInfoLastAccess0x10,FileNameCreated0x30,FileNameLastModified0x30,FileNameLastAccess0x30,FileSize,IsADirectory,IsDeleted";
  for (const [name, s] of Object.entries({ mft: `timestamp,detections,path,count,${mft}\n2026-03-07T09:14:02+00:00,AnyDesk,$MFT,1,Users/sam/a.exe,,,,,,1,false,false\n`, list: "Path,Size,Modified\nC:\\a.txt,1,2026-03-07\n", events: '{"timestamp":"2026-03-07T09:14:02Z","level":"info","message":"started","module":"web"}\n', csv: "level,module,message\ninfo,web,started\n",
    hashes: `${MD5}  a.exe\n${MD5}  b.exe\n`, story: "THOR: Alert: the film\nsecond line\n", still: "Rank,Kind,Name\nfirst,Run key,Example\n", timeline: "datetime,timestamp_desc,message\n2026-03-07T09:14:02Z,Created,a file\n" })) use("made up", name, text(s));
  return { claimed: out, tried };
}

function table() {
  const out = {};
  for (const [name, bytes] of [["hayabusa", make.hayabusa([EVENT])], ["chainsaw", make.chainsaw([SAW], { form: "json" })], ["thor", make.thor([FILE])], ["flagged", make.flagged([FILE])]]) {
    const v = R.look(bytes, where("a")), all = v.view({ limit: 50 }), by = (id) => (all.filters.find((f) => f.id === id) || { options: [] }).options.map((o) => [o.value, o.n]);
    out[name] = { title: all.title, total: all.total, columns: all.columns.map((c) => c.label), levels: by("level"), rows: all.rows.map((r) => r.cells.map((c, i) => (i ? c : c && c - T0))), labels: all.rows[0].more.map((m) => m.label), notes: all.notes,
      found: v.view({ q: "setup7" }).total, none: v.view({ q: "no such words" }).total, high: v.view({ filters: { level: [by("level")[0] ? by("level")[0][0] : ""] } }).total, up: v.view({ desc: false, sort: "t" }).rows.map((r) => r.cells[0] && r.cells[0] - T0) };
  }
  return out;
}

const parts = { formats, quiet, times, counts, thor, secrets, hostile, pieces, others, table };
process.stdout.write(JSON.stringify(parts[part]()), () => process.exit(0));
