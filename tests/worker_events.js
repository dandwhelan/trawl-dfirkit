// Gives the worker made-up events, as a reader would hand them over, and prints the findings it makes of them.
// usage: node worker_events.js <repo> < cases.json, where a case is a list of events. A "t" is seconds after a fixed day.
// A case can also be { events, machine, files }: what the registry says of the machine, and files in base64 by their path,
// which the real readers read.
const path = require("path"), fs = require("fs"), root = path.resolve(process.argv[2]), T = Date.UTC(2026, 2, 13, 10) / 1000;
global.window = {}; global.self = global;
for (const n of ["patterns.js", "worker.js"]) require(path.join(root, "docs", n));
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
const evidence = path.join(root, "docs", "evidence");
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js") && !f.endsWith(".make.js")) require(path.join(evidence, f));
const real = Object.fromEntries(Object.entries(window.TRAWL_READERS || {}).map(([kind, reader]) => [kind, new Function("return (" + reader.toString() + ")()")()]));
let id = 0;
async function run(given) {
  const { events = [], machine = null, files = {} } = Array.isArray(given) ? { events: given } : given;
  global.TRAWL_READ = { ...(Object.keys(files).length ? real : {}), ...(machine ? { registry: { read: () => ({ what: "m", records: 1, machine }) } } : {}), 
    evtx: { read: () => ({ what: "m", records: events.length, events: events.map((e) => ({ who: "", path: "", detail: "", from: "Security.evtx, event 4688", ...e, t: T + (e.t || 0) })) }) } };
  const w = new Map(), ask = (type, a) => new Promise((ok, no) => { w.set(++id, [ok, no]); global.onmessage({ data: { ...a, type, id } }); });
  await new Promise((ok, no) => {
    global.postMessage = (d) => { if (d.type === "error") no(Error(d.message)); if (d.type === "done") ok(d); if (d.id && w.has(d.id)) { const [a, b] = w.get(d.id); w.delete(d.id); d.error ? b(Error(d.error)) : a(d.result); } };
    window.JEB_WORKER();
    global.onmessage({ data: { type: "load", files: [{ path: "C/Windows/System32/winevt/Logs/Security.evtx", file: new File(["x"], "Security.evtx") },
      ...(machine ? [{ path: "C/Windows/System32/config/SOFTWARE", file: new File(["x"], "SOFTWARE") }] : []),
      ...Object.entries(files).map(([at, data]) => ({ path: at, file: new File([Buffer.from(data, "base64")], at.split("/").pop(), { lastModified: T * 1000 }) }))], rules, includeDeleted: false } });
  });
  return (await ask("findings", {})).findings.map((f) => ({ rule: f.rule, key: f.key, name: f.name, folder: f.folder, calm: f.calm, when: f.when, what: f.event && f.event.what, detail: f.event && f.event.detail, command: f.event && f.event.command, open: f.event && f.event.open, n: f.event && f.event.n }));
}
let text = "";
process.stdin.setEncoding("utf8").on("data", (d) => { text += d; }).on("end", async () => {
  const out = [];
  try { for (const events of JSON.parse(text)) out.push(await run(events)); } catch (e) { console.error(e); process.exit(1); }
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
});
