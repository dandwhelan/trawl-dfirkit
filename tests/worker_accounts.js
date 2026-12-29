// Account numbers and names: made-up event logs and one registry hive in the real formats, given to the worker in two
// orders. Usage is node worker_accounts.js <repo>. Prints what the findings say about the accounts, for each order.
const path = require("path"), root = process.argv[2];
global.window = {}; global.self = global;
for (const n of ["patterns.js", "worker.js"]) require(path.join(root, "docs", n));
for (const kind of ["evtx", "registry"]) for (const n of [kind + ".js", kind + ".make.js"]) require(path.join(root, "docs", "evidence", n));
const fresh = (f) => new Function("return (" + f.toString() + ")()")();
global.TRAWL_READ = {};
for (const [k, r] of Object.entries(window.TRAWL_READERS)) global.TRAWL_READ[k] = fresh(r);
const evtx = fresh(window.TRAWL_MAKERS.evtx), reg = fresh(window.TRAWL_MAKERS.registry), T = 1773445260;
const number = (n) => "S-1-5-21-1111111111-2222222222-3333333333-" + n, sid = (n) => ({ type: "sid", value: number(n) });
const by = { SubjectUserSid: sid(1001), SubjectUserName: "j.example", SubjectDomainName: "EXAMPLE" };
const signedIn = (t, n, name) => ({ id: 4624, t, data: { TargetUserSid: sid(n), TargetUserName: name, TargetDomainName: "EXAMPLE", LogonType: 10, IpAddress: "10.0.0.31" } });
const service = (t, n, name) => ({ id: 7045, t, provider: "Service Control Manager", sid: number(n), data: { ServiceName: name, ImagePath: `C:\\ProgramData\\${name}.exe`, ServiceType: "user mode service", StartType: "auto start", AccountName: "LocalSystem" } });
const log = (channel, events) => evtx.log({ channel, computer: "FS01.example.test", events: events.map((e) => ({ provider: "Microsoft-Windows-Security-Auditing", sid: "S-1-5-18", ...e })) });
const files = [
  ["C/Windows/System32/winevt/Logs/Security.evtx", log("Security", [
    { id: 4720, t: T, data: { ...by, TargetSid: sid(1202), TargetUserName: "svc_new", TargetDomainName: "EXAMPLE" } },
    { id: 4732, t: T + 60, data: { ...by, MemberName: "-", MemberSid: sid(1202), TargetUserName: "Administrators", TargetDomainName: "Builtin" } },
    { id: 4728, t: T + 120, data: { ...by, MemberName: "CN=Sample\\, Sam,CN=Users,DC=example,DC=test", MemberSid: sid(1203), TargetUserName: "Domain Admins", TargetDomainName: "EXAMPLE" } },
    { id: 4732, t: T + 180, data: { ...by, MemberName: "-", MemberSid: sid(1299), TargetUserName: "Remote Desktop Users", TargetDomainName: "Builtin" } },
    { id: 4732, t: T + 240, data: { ...by, MemberName: "-", MemberSid: sid(512), TargetUserName: "Remote Desktop Users", TargetDomainName: "Builtin" } },
    signedIn(T + 600, 1204, "new.name"), signedIn(T + 660, 1205, "from.log"), { ...signedIn(T + 700, 1206, "WKS-7$") },
  ])],
  ["C/Windows/System32/winevt/Logs/Archive-Security-2026-03-01-02-10-33-512.evtx", log("Security", [signedIn(T - 86400, 1204, "old.name")])],
  ["C/Windows/System32/winevt/Logs/System.evtx", log("System", [service(T + 900, 1202, "one"), service(T + 960, 1204, "two"), service(T + 1020, 1205, "three"), service(T + 1080, 1206, "four")])],
  ["C/Windows/System32/config/SOFTWARE", reg.hive({ keys: { "Microsoft\\Windows NT\\CurrentVersion": { values: { ProductName: "Windows Server 2022" } }, "Microsoft\\Windows\\CurrentVersion\\Run": { values: {} },
    ["Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + number(1205)]: { values: { ProfileImagePath: "C:\\Users\\from.registry" } } } })],
].map(([p, b]) => ({ path: p, file: new File([b], p.split("/").pop()) }));

let id = 0, loaded;
const waiting = new Map(), ask = (type, args) => new Promise((ok, no) => { waiting.set(++id, [ok, no]); global.onmessage({ data: { ...args, type, id } }); });
global.postMessage = (d) => {
  if (d.type === "error") { console.error(d.message); process.exit(1); }
  if (d.type === "done") loaded();
  if (d.id) { const [ok, no] = waiting.get(d.id); d.error ? no(new Error(d.error)) : ok(d.result); }
};
const load = (list) => new Promise((ok) => { loaded = ok; global.onmessage({ data: { type: "load", rules: window.JEB_RULES, includeDeleted: false, files: list } }); });
(async () => {
  window.JEB_WORKER();
  const out = {};
  for (const [name, list] of [["one", files], ["other", [...files].reverse()]]) {
    await load(list);
    const found = (await ask("findings", {})).findings;
    out[name] = { accounts: found.filter((f) => f.rule === "ev-account").map((f) => [f.event.what, f.event.who, f.event.detail, f.key]).sort(),
      services: found.filter((f) => f.rule === "ev-service").map((f) => [f.name, f.event.who, f.key]).sort() };
  }
  out.hidden = (await ask("aiExport", { hide: true, size: "all" })).text;
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
})().catch((e) => { console.error(e); process.exit(1); });
