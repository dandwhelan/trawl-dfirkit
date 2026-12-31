// Opens made-up cases with docs/worker.js: a file list and event logs, with and without what Hayabusa, Chainsaw and THOR found on
// the same machine. tests/test_evidence_hunt.py runs this and checks what comes of it.
// Usage: node evidence_hunt_case.js <repo> <part>
"use strict";
const [repo, part] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
const path = require("path"), fs = require("fs"), root = path.resolve(repo);
global.window = {}; global.self = global;
for (const name of ["patterns.js", "intel.js", "holes.js", "respond.js", "hashes.js", "unpack.js", "worker.js", "sample.js", "learn.js"]) require(path.join(root, "docs", name));
const evidence = path.join(root, "docs", "evidence"), fresh = (f) => new Function("return (" + f.toString() + ")()")();
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js")) require(path.join(evidence, f));
Object.assign(global, { TRAWL_READ: Object.fromEntries(Object.entries(window.TRAWL_READERS).map(([k, r]) => [k, fresh(r)])), TRAWL_OPEN: fresh(window.TRAWL_UNPACK), TRAWL_HASHES: window.TRAWL_HASHES, TRAWL_INTEL: window.TRAWL_INTEL, TRAWL_HOLES: window.TRAWL_HOLES, TRAWL_RESPOND: window.TRAWL_RESPOND });
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
const make = fresh(window.TRAWL_MAKERS.hunt), evtx = fresh(window.TRAWL_MAKERS.evtx);
let id = 0, opened = null;
const waiting = new Map(), stop = (e) => { console.error((e && e.stack) || e); process.exit(1); };
global.postMessage = (data) => {
  if (data.type === "error") return stop(data.message);
  if (data.id) { const [done, fail] = waiting.get(data.id); waiting.delete(data.id); return data.error ? fail(new Error(data.error)) : done(data.result); }
  if (data.type === "done") opened(data.summary);
};
window.JEB_WORKER();
const ask = (type, args = {}) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { ...args, type, id } }); });
const text = async (kind, args = {}) => (await ask(kind, args)).text();
const SAVED = Date.parse("2026-03-08T00:00:00Z"), file = (as, bytes) => ({ path: as, file: new File([bytes], as.split("/").pop(), { lastModified: SAVED }) });
const open = (files, choices = null) => new Promise((done) => { opened = done; global.onmessage({ data: { type: "load", files, rules, includeDeleted: false, choices } }); });

// The machine: three files, and an evening on which an account was made, a service was set up and the log was cleared.
const T0 = Date.parse("2026-03-07T00:00:00Z") / 1000, at = (clock) => Date.parse("2026-03-07T" + clock + "Z") / 1000, LOGS = "C/Windows/System32/winevt/Logs/", PC = "WKS-7.example.test";
const HEAD = "EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,IsDirectory,IsAds,Created0x10,Created0x30,LastModified0x10,LastRecordChange0x10,LastAccess0x10";
const FILES = [["Users\\sam\\Downloads", "PsExec.exe", "08:20:00"], ["Users\\sam\\AppData\\Local\\Temp", "setup7.exe", "08:10:03"], ["Program Files\\Example App", "helper.exe", "05:00:00"], ["Users\\sam\\Documents", "minutes.docx", "07:00:00"]];
const LIST = [HEAD, ...FILES.map(([folder, name, t], i) => { const when = `2026-03-07 ${t}.0000000`; return `${100 + i},1,True,5,5,.\\${folder},${name},.${name.split(".").pop()},73802,False,False,${when},,${when},${when},${when}`; })].join("\r\n") + "\r\n";
const sid = (value) => ({ type: "sid", value }), ME = "S-1-5-21-1111111111-2222222222-3333333333-1001", BY = { SubjectUserSid: sid(ME), SubjectUserName: "sam", SubjectDomainName: "OFFICE" };
const SECURITY = [
  { id: 4624, t: at("08:30:00"), data: { ...BY, TargetUserSid: sid(ME), TargetUserName: "sam", TargetDomainName: "OFFICE", LogonType: 2, IpAddress: "-", ProcessName: "C:\\Windows\\System32\\svchost.exe" } },
  { id: 4720, t: at("09:00:00"), data: { ...BY, TargetUserName: "helper", TargetDomainName: "WKS-7", TargetSid: sid(ME.replace(/1001$/, "1002")) } },
  { id: 4688, t: at("09:14:02"), data: { ...BY, NewProcessName: "C:\\Program Files\\Example App\\helper.exe", CommandLine: '"C:\\Program Files\\Example App\\helper.exe" /start', ParentProcessName: "C:\\Windows\\explorer.exe" } },
  { id: 1102, t: at("09:30:00"), provider: "Microsoft-Windows-Eventlog", user: "LogFileCleared", xmlns: "http://manifests.microsoft.com/win/2004/08/windows/eventlog", data: BY }];
const SYSTEM = [{ id: 7045, t: at("09:20:00"), provider: "Service Control Manager", data: { ServiceName: "Example Updater", ImagePath: "C:\\Users\\Public\\upd7.exe", ServiceType: "user mode service", StartType: "auto start", AccountName: "LocalSystem" } }];
const audit = (events) => events.map((e) => ({ provider: "Microsoft-Windows-Security-Auditing", ...e }));
const MACHINE = [file("mft.csv", LIST), file(LOGS + "Security.evtx", evtx.log({ channel: "Security", computer: PC, events: audit(SECURITY) })), file(LOGS + "System.evtx", evtx.log({ channel: "System", computer: PC, events: SYSTEM }))];

// What the three tools have to say of it. Some of it Trawl tells already, some it only has in a list, and some it has not.
const CLEARED = { t: "09:30:00", rule: "Example: the log was cleared", level: "high", author: "A. Writer", id: "0a1b2c3d-0000-4000-8000-0000000000a1", tactics: ["Stealth"], tags: ["T1070.001"], event: 1102, record: 4, fields: { User: "sam" } };
const ACCOUNT = { t: "09:00:00", rule: "Example: an account was made", level: "critical", id: "0a1b2c3d-0000-4000-8000-0000000000a2", tags: ["T1136.001"], event: 4720, record: 2, fields: { TgtUser: "helper", SrcUser: "sam" } };
const SERVICE = { t: "09:20:00", rule: "Example: a service in a public folder", level: "high", id: "0a1b2c3d-0000-4000-8000-0000000000a3", tags: ["T1543.003"], channel: "Sys", event: 7045, record: 1, fields: { Svc: "Example Updater", Path: "C:\\Users\\Public\\upd7.exe", Acct: "LocalSystem" } };
const PROGRAM = { t: "09:14:02", rule: "Example: a program was started", level: "medium", id: "0a1b2c3d-0000-4000-8000-0000000000a4", event: 4688, record: 3, fields: { Cmdline: '"C:\\Program Files\\Example App\\helper.exe" /start', Proc: "C:\\Program Files\\Example App\\helper.exe", User: "sam" } };
const UNSEEN = { t: "10:00:00", rule: "Example: a log Trawl was not given", level: "high", id: "0a1b2c3d-0000-4000-8000-0000000000a5", tags: ["T1204.002"], channel: "Sysmon", event: 1, record: 900, fields: { Cmdline: "C:\\Users\\Public\\other9.exe /go", Proc: "C:\\Users\\Public\\other9.exe", User: "OFFICE\\sam" } };
const SAME = { ...UNSEEN, rule: "Example: the same seen another way", level: "medium", id: "0a1b2c3d-0000-4000-8000-0000000000a6" };
const AWAY = { ...CLEARED, t: "11:00:00", rule: "Example: a log cleared elsewhere", id: "0a1b2c3d-0000-4000-8000-0000000000a7", computer: "SRV-2" };
const TOOL = { t: "12:00:00", level: "Alert", score: 95, file: "C:\\Users\\sam\\Downloads\\PsExec.exe", made: "09:20:00", md5: "ab".repeat(16), sha256: "cd".repeat(32), owner: "OFFICE\\sam", reasons: [{ rule: "Example_Remote_Tool", about: "A tool for running programs elsewhere", score: 95, author: "B. Writer", tags: ["T1569_002"] }] };
const ONLYTHOR = { t: "12:01:00", level: "Warning", score: 70, file: "C:\\Users\\sam\\AppData\\Local\\Temp\\setup7.exe", made: "09:10:03", md5: "ef".repeat(16), reasons: [{ rule: "Example_Loader", score: 70, author: "B. Writer" }] };
// The scan wrote its times an hour ahead of UTC and does not say so.
const THORSERVICE = { t: "12:02:00", level: "Warning", module: "Eventlog", message: "Sigma match in an event log", score: 75, reasons: [{ rule: "Example: service seen by THOR", kind: "Sigma Rule", said: "Sigma rule Example: service seen by THOR", score: 75 }],
  keys: { EVENT_ID: 7045, EVENT_CHANNEL: "System", EVENT_COMPUTER: "WKS-7", EVENT_TIME: "Sat Mar  7 10:20:00.000 2026", ENTRY: "EventRecordID: 1 ServiceName: Example Updater ImagePath: C:\\Users\\Public\\upd7.exe" } };
const HAYABUSA = [CLEARED, ACCOUNT, SERVICE, PROGRAM, UNSEEN, SAME, AWAY], THOR = [TOOL, ONLYTHOR, THORSERVICE];
const SAW = [{ ...CLEARED, rule: "Example: Chainsaw saw the log cleared", tags: ["attack.t1070.001"], fields: {} }];
const hayabusa = (list = HAYABUSA, how = { profile: "super-verbose" }, name = "timeline.csv") => file("other/" + name, make.hayabusa(list, how));
const thor = (list = THOR, how = {}, name = "wks7_thor.txt") => file("other/" + name, make.thor(list, how));
const chainsaw = (list = SAW, how = { form: "json" }, name = "hunt.json") => file("other/" + name, make.chainsaw(list, how));

// A finding as it is told, with the title of its rule in place of its number.
async function told() {
  const got = await ask("findings"), byRule = new Map(got.catalogue.rules.map((r) => [r.id, r])), title = (f) => byRule.get(f.rule).title, byId = new Map(got.findings.map((f) => [f.id, f]));
  const own = got.findings.filter((f) => !f.hunt), theirs = got.findings.filter((f) => f.hunt);
  return { got, own, theirs, title, short: theirs.map((f) => ({ id: f.id, key: f.key, rule: title(f), tool: f.hunt.tool, level: f.hunt.level, weight: byRule.get(f.rule).weight, question: byRule.get(f.rule).question, when: f.when, first: f.first, calm: f.calm, says: f.hunt.says,
    again: (f.again || []).map((i) => title(byId.get(i))), others: (f.others || []).map((o) => o.title + " | " + o.how), loose: f.event.loose, what: f.event.what, who: f.event.who, n: f.event.n, name: f.name })) };
}
const bare = (f) => { const { others, ...rest } = f; return rest; };

const parts = {
  // Trawl's own findings with nothing of the other tools beside them, and with.
  async own() {
    await open(MACHINE);
    const before = await told(), plan = await ask("respond");
    await open([...MACHINE, hayabusa(), thor(), chainsaw()]);
    const after = await told();
    return { before: before.own.map((f) => f.rule), theirsBefore: before.theirs.length, same: JSON.stringify(before.own) === JSON.stringify(after.own.map(bare)), order: after.got.findings.map((f) => !!f.hunt), ids: after.got.findings.map((f) => f.id), keys: new Set(after.got.findings.map((f) => f.key)).size,
      others: Object.fromEntries(after.own.filter((f) => f.others).map((f) => [f.rule, f.others.map((o) => [o.tool, o.title, o.how, o.say])])), totals: Object.entries(after.got.totals).filter(([k]) => k.startsWith("hunt-")).map(([, n]) => n), said: after.got.hunts.said, brief: after.got.hunts.brief, before_: before.got.hunts,
      plan: [plan.strong, (await ask("respond")).strong] };
  },
  async told() {
    const out = {};
    await open([...MACHINE, hayabusa(), thor(), chainsaw()]);
    out.all = (await told()).short;
    await open([...MACHINE, chainsaw(SAW, {}, "sigma.csv")]);
    out.csv = (await told()).short;
    await open([...MACHINE, file("other/x_files_md5s.csv", make.flagged(THOR.filter((x) => x.file)))]);
    out.flagged = (await told()).short;
    // Nothing but the results: every one of them stands by itself.
    await open([hayabusa()]);
    out.alone = (await told()).short;
    return out;
  },
  // The longest of the demo's break-ins, with the results of three other tools beside it: nothing of its own moves.
  async story() {
    const files = window.JEB_SAMPLE.collection("full"), out = {};
    await open(files);
    const before = await told();
    await open([...files, hayabusa(), thor(), chainsaw()]);
    const after = await told();
    return { own: before.own.length, theirs: after.theirs.length, same: JSON.stringify(before.own) === JSON.stringify(after.own.map(bare)), totals: Object.entries(before.got.totals).every(([k, n]) => after.got.totals[k] === n), days: JSON.stringify(before.got.days) === JSON.stringify(after.got.days), none: before.got.hunts === undefined };
  },
  // The same results given twice, in two forms, count once.
  async twice() {
    const out = {}, count = async (...files) => { await open([...MACHINE, ...files]); const { got, theirs, title } = await told(); return { said: got.hunts.said, brief: got.hunts.brief, n: theirs.map((f) => [title(f), f.event.n]) }; };
    out.once = await count(hayabusa());
    out.forms = await count(hayabusa(), hayabusa(HAYABUSA, { form: "jsonl", profile: "super-verbose" }, "timeline.jsonl"));
    out.parts = await count(hayabusa(HAYABUSA.slice(0, 4), {}, "one.csv"), hayabusa(HAYABUSA.slice(2), {}, "two.csv"));
    out.scan = await count(thor());
    out.scans = await count(thor(), thor(THOR, { form: "json1" }, "wks7_thor.json"), file("other/wks7_files_md5s.csv", make.flagged(THOR.filter((x) => x.file))));
    out.tools = await count(hayabusa(), chainsaw(SAW, {}, "sigma.csv"), chainsaw());
    out.clean = await count(hayabusa([], { bare: true }), thor([], { bare: true }));
    out.page = await text("report", { name: "A case", learn: window.TRAWL_LEARN });
    out.kit = (await ask("toolkit")).tools.find((t) => t.id === "hunts").n;
    out.none = (await count(hayabusa([], { bare: true }), thor())).brief;
    // More rules than are told one by one: the strongest of all the tools together stay findings.
    const many = Array.from({ length: 405 }, (_, i) => ({ ...UNSEEN, rule: "Example: rule " + (i + 1), id: "", record: 2000 + i, level: i < 3 ? "medium" : "high" }));
    out.most = await count(hayabusa(many), thor());
    return out;
  },
  // Everything that leaves the page, with a rule and a path in it that somebody made to do harm.
  async outputs() {
    const BAD = { ...UNSEEN, rule: "<script>alert(1)</script> & \"words\"", author: "<b>nobody</b>", record: 901, t: "10:30:00", fields: { Cmdline: "C:\\Users\\Public\\<img src=x>.exe", User: "OFFICE\\sam" } }, FORMULA = { ...UNSEEN, rule: "=1+1", record: 902, t: "10:31:00", fields: { Cmdline: "+2", User: "OFFICE\\sam" } };
    await open([...MACHINE, hayabusa([...HAYABUSA, BAD, FORMULA]), thor(), chainsaw()]);
    const out = { report: await text("report", { name: "A case", learn: window.TRAWL_LEARN }), findings: await text("csv", { kind: "findings" }), timeline: await text("csv", { kind: "timeline" }), layer: await text("layer") }, { got, theirs, title } = await told();
    const ai = await ask("aiExport", { hide: true, size: "long" }), start = await ask("aiStart", { size: "full", hide: true });
    Object.assign(out, { ai: ai.text, key: ai.key, start: start.text || JSON.stringify(start), open: (await ask("aiExport", { hide: false, size: "long" })).text });
    const plan = await ask("respond");
    out.plan = { strong: plan.strong, stages: plan.stages.map((s) => [s.plain, s.n]), names: JSON.stringify(plan).includes("<script>") };
    out.toldAgain = theirs.filter((f) => f.again).map(title);
    // What was told already counts when somebody marks it relevant.
    const one = theirs.find((f) => title(f) === "Example: the log was cleared");
    await ask("choices", { relevant: { [one.key]: ["2026-03-20T10:00:00Z", ""] } });
    out.marked = (await ask("respond")).strong;
    out.review = await text("review", { name: "A case" });
    await ask("choices", { relevant: {}, aside: {}, checked: {} });
    const saved = JSON.parse(out.review);
    saved.checked = { [one.rule]: "2026-03-20T10:00:00Z", "hunt-x": "2026-03-20T10:00:00Z", "hunt-1<b>": "2026-03-20T10:00:00Z" };
    out.restored = await ask("restore", { text: JSON.stringify(saved), sure: true });
    out.checked = (await ask("findings")).checked;
    out.search = await ask("searchCase", { q: "other9.exe" });
    out.locally = await ask("searchCase", { q: "PsExec.exe" });
    out.loose = got.loose;
    return out;
  },
  async list() {
    await open([...MACHINE, hayabusa(), thor(), chainsaw()]);
    const all = await ask("tool", { tool: "hunts", limit: 100 }), kit = (await ask("toolkit")).tools.find((t) => t.id === "hunts");
    const by = async (filters) => (await ask("tool", { tool: "hunts", limit: 100, filters })).total;
    return { title: all.title, total: all.total, columns: all.columns.map((c) => c.label), filters: all.filters.map((f) => [f.id, f.options.map((o) => [o.value, o.n])]), rows: all.rows.map((r) => r.cells), local: all.rows.map((r) => [r.cells[1], r.loose]), more: all.rows[0].more.map((m) => m.label), notes: all.notes, n: kit.n, files: kit.files.map((f) => f.name),
      thor: await by({ tool: ["THOR"] }), one: await by({ tool: ["Hayabusa"], rule: ["Example: the log was cleared"] }), evidence: (await ask("evidence")).kinds };
  },
  // A zip of Trawl's own collector: with THOR's files in it, and with no more than what it says of THOR.
  async collector() {
    const looked = [{ id: "journal", found: 0, copied: 0, bytes: 0, skipped: "only made up" }], out = {};
    const zip = (tool, notes, errors) => [...MACHINE, file("collection.json", JSON.stringify({ tool, version: "0.9.0", startedUtc: "2026-03-07T07:00:00Z", endedUtc: "2026-03-07T07:04:00Z", notes, errors, files: [], looked, notCollected: [] }))];
    const look = async (files) => {
      await open(files);
      const { kinds, more, collector, failed } = await ask("evidence"), { theirs, title } = await told();
      return { hunt: kinds.hunt || null, files: more.files.filter((f) => f.kind === "hunt").map((f) => f.name), tool: collector.tool, looked: collector.looked.map((x) => [x.id, x.skipped]), notes: collector.notes, errors: collector.errors, failed, found: theirs.map((f) => [title(f), f.event.n]) };
    };
    const LOG = "THOR/WKS-7_thor_2026-03-07_0800", named = THOR.filter((x) => x.file);
    for (const tool of ["trawl-collect", "Collect-Trawl.ps1"]) out[tool] = { there: await look([...zip(tool, ["After the collection THOR ran: made up."], []), file("THOR/WKS-7_files_md5s.csv", make.flagged(named)), file(LOG + ".html", "<!DOCTYPE html><title>made up</title>"), file(LOG + ".txt", make.thor(THOR, { form: "rfc3339" }))]),
      later: await look(zip(tool, ["THOR was asked for too. It starts later."], [])), failed: await look(zip(tool, [], [{ step: "thor", target: "C:\\t\\thor64.exe", message: "THOR ended with code 1 and wrote nothing." }])) };
    return out;
  },
};
parts[part]().then((out) => process.stdout.write(JSON.stringify(out), () => process.exit(0)), stop);
