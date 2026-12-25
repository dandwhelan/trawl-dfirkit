// The quiet rules for ordinary remote access software (backend/remote.py), tried on evidence. tests/test_remote.py
// reads what this prints. Usage: node worker_remote.js <repo> made, or node worker_remote.js <repo> <story id>...
// made: a registry and an event log written in the real formats, the names that tell something beside ordinary ones.
// story: every finding of a made-up break-in that also has such software on it, with the quiet rules and without.
const path = require("path"), fs = require("fs");
const [root, ...asked] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {}; global.self = global;
for (const name of ["patterns.js", "worker.js", "sample.js"]) require(path.join(root, "docs", name));
const evidence = path.join(root, "docs", "evidence");
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js")) require(path.join(evidence, f));
global.TRAWL_READ = {};
for (const [kind, reader] of Object.entries(window.TRAWL_READERS)) global.TRAWL_READ[kind] = new Function("return (" + reader.toString() + ")()")();
const make = (kind) => new Function("return (" + window.TRAWL_MAKERS[kind].toString() + ")()")();
const QUIET = ["remote-other", "pf-remote-other", "ev-remote-other"], R = window.JEB_RULES;
const without = { ...R, artefacts: { ...R.artefacts, remote: [], rules: R.artefacts.rules.filter((r) => !QUIET.includes(r.id)) } };
let heard = null;
const stop = (message) => { console.error(message); process.exit(1); };
global.postMessage = (d) => {
  if (d.type === "error" || d.error) stop(d.message || d.error);
  if (d.type === "done") global.onmessage({ data: { type: "findings", id: 1 } });
  else if (d.id) heard(d.result);
};
const load = (files, rules) => new Promise((done) => { heard = done; global.onmessage({ data: { type: "load", files, rules, includeDeleted: false } }); });
const T = Date.UTC(2026, 2, 10, 9) / 1000, PF = "C:\\Program Files\\";

function made() {
  const reg = make("registry"), evtx = make("evtx"), UNINSTALL = "Microsoft\\Windows\\CurrentVersion\\Uninstall\\", SERVICE = "ControlSet001\\Services\\";
  const names = [["Quest KACE Agent", "Quest Software"], ["I'm InTouch", "01 Communique"], ["N-able Take Control", "N-able Technologies"], ["pcvisit Host", "pcvisit Software AG"], ["FixMe.IT Unattended", "Techinline"],
    // Louder rules know these two, and nothing knows the rest.
    ["AnyDesk", "AnyDesk Software GmbH"], ["NoMachine", "NoMachine S.a.r.l."],
    ["Example Suite", "Tanium"], ["Able2Extract Professional", "Example"], ["Impero Letter Designer", "Example"], ["Level Up Fonts", "Example"], ["Beacon Reader", "Example"], ["Remote Desktop Connection Manager", "Microsoft"]];
  const software = Object.fromEntries(names.map(([DisplayName, Publisher], i) => [UNINSTALL + "{" + i + "}", { t: T + i, values: { DisplayName, DisplayVersion: "1.0", Publisher, InstallDate: "20260310" } }]));
  const service = (t, ImagePath, DisplayName) => ({ t, values: { Type: 16, Start: 2, ErrorControl: 1, ImagePath, DisplayName, ObjectName: "LocalSystem" } });
  const system = { Select: { values: { Current: 1 } }, [SERVICE + "tanclient"]: service(T, PF + "Client\\svc.exe", "Tanium Client"), [SERVICE + "konea"]: service(T, PF + "Quest\\KACE\\konea.exe", "Quest KACE One Agent"), [SERVICE + "sshd"]: service(T, PF + "Example\\svc.exe", "Example Service") };
  const installed = (t, ServiceName, ImagePath) => ({ id: 7045, t, provider: "Service Control Manager", level: 4, data: { ServiceName, ImagePath, ServiceType: "user mode service", StartType: "auto start", AccountName: "LocalSystem" } });
  const log = evtx.log({ channel: "System", computer: "PC01.example.test", events: [["Veyon Service", PF + "Veyon\\veyon-service.exe"], ["Example Updater", PF + "Example\\updater.exe"]].map(([name, file], i) => installed(T + i * 60, name, file)) });
  const files = [["C/Windows/System32/config/SOFTWARE", reg.hive({ keys: software })], ["C/Windows/System32/config/SYSTEM", reg.hive({ keys: system })], ["C/Windows/System32/winevt/Logs/System.evtx", log]];
  return files.map(([p, b]) => ({ path: p, file: new File([b], p.split("/").pop()) }));
}

// The same software in a break-in's own records: said by a stand-in after the real reader has read the file.
function added() {
  const wrap = (kind, extra) => { const real = TRAWL_READ[kind]; TRAWL_READ[kind] = { ...real, read: (bytes, where) => { const got = real.read(bytes, where), more = extra(where); return more.length ? { ...got, events: [...(got.events || []), ...more] } : got; } }; };
  const programs = ["Quest KACE Agent 13.1, by Quest Software", "JumpCloud Agent 2.0, by JumpCloud", "AnyDesk 9.0, by AnyDesk Software GmbH"];
  const services = [["konea", PF + "Quest\\KACE\\konea.exe"], ["Tanium Client", "C:\\ProgramData\\tc\\run.exe"], ["Veyon Service", "C:\\Users\\Public\\veyon-service.exe"]];
  wrap("registry", ({ name }) => (/^software$/i.test(name) ? programs.map((detail, i) => ({ t: T + i, kind: "installed", what: "Program installed or updated", path: "", detail, from: "SOFTWARE" })) : []));
  wrap("evtx", ({ name }) => (/^system\.evtx$/i.test(name) ? services.map(([detail, p], i) => ({ t: T + i, kind: "service-installed", what: "Service installed", path: p, detail: detail + ", runs as LocalSystem", from: "System.evtx, event 7045" }))
    : /^security\.evtx$/i.test(name) ? services.map(([, p], i) => ({ t: T + i, kind: "process", what: "Program started", who: "EXAMPLE\\j.example", path: p, command: `"${p}" -connect 203.0.113.7`, detail: "", from: "Security.evtx, event 4688" })) : []));
}

(async () => {
  window.JEB_WORKER();
  const said = (x) => [x.what, x.detail];
  let out;
  if (asked[0] === "made") out = (await load(made(), R)).findings.map((f) => ({ rule: f.rule, name: f.name, tool: f.tool || "", detail: f.event ? f.event.detail : "", said: (f.said || []).map(said) }));
  else {
    added();
    out = {};
    for (const story of asked) {
      const short = ({ findings }) => findings.map((f) => [f.rule, f.key, f.source || "", f.folder, f.name, f.when, f.calm || "", f.event ? f.event.detail : "", (f.said || []).length]);
      const files = window.JEB_SAMPLE.collection(story), all = short(await load(files, R));
      out[story] = { quiet: all.filter((f) => QUIET.includes(f[0])), others: all.filter((f) => !QUIET.includes(f[0])), before: short(await load(files, without)) };
    }
  }
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
})().catch((e) => stop(String(e && e.stack || e)));
