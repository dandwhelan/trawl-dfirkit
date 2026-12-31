// Gives docs/worker.js made-up lists of installed programs, as the registry reader would hand them over, and prints what it
// says of each. Usage: node worker_holes.js <repo> < cases.json. A case is { programs: [[name, version, day]], last: day,
// more: [day], off: [lists], without: true }: "last" is the day of the last sign-in, "more" are days of single records, and
// "without" leaves the list of holes out, as in an offline copy.
const path = require("path"), root = path.resolve(process.argv[2]);
global.window = {}; global.self = global;
for (const n of ["patterns.js", "intel.js", "holes.js", "respond.js", "worker.js"]) require(path.join(root, "docs", n));
Object.assign(global, { TRAWL_INTEL: window.TRAWL_INTEL, TRAWL_RESPOND: window.TRAWL_RESPOND });
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
const at = (day) => Date.parse(day + "T10:00:00Z") / 1000, file = (p) => ({ path: p, file: new File(["x"], p.split("/").pop()) });
let id = 0;
async function run({ programs = [], last = "2026-03-13", more = [], off = [], without = false }) {
  global.TRAWL_HOLES = without ? null : window.TRAWL_HOLES;
  const signs = [...Array(8)].map((_, i) => ({ t: at(last) - i * 3600, kind: "logon", what: "Signed in", who: "EXAMPLE\\j.example", path: "", detail: "Type 2", from: "Security.evtx, event 4624" }));
  global.TRAWL_READ = {
    registry: { read: () => ({ what: "m", records: 1, events: programs.map(([product, version, day = "2026-01-10", from = "SOFTWARE, Uninstall"]) => ({ t: at(day), kind: "installed", what: "Program installed or updated", who: "", path: "", detail: `${product} ${version}. The time is when its uninstall key last changed`, from, product, version, maker: "" })) }) },
    evtx: { read: () => ({ what: "m", records: 8, events: [...signs, ...more.map((day) => ({ ...signs[0], t: at(day) }))] }) },
  };
  const w = new Map(), ask = (type, a = {}) => new Promise((ok, no) => { w.set(++id, [ok, no]); global.onmessage({ data: { ...a, type, id } }); });
  await new Promise((ok, no) => {
    global.postMessage = (d) => { if (d.type === "error") no(Error(d.message)); if (d.type === "done") ok(d); if (d.id && w.has(d.id)) { const [a, b] = w.get(d.id); w.delete(d.id); d.error ? b(Error(d.error)) : a(d.result); } };
    window.JEB_WORKER();
    global.onmessage({ data: { type: "load", files: [file("C/Windows/System32/winevt/Logs/Security.evtx"), file("C/Windows/System32/config/SOFTWARE")], rules: { ...rules, off }, includeDeleted: false } });
  });
  const got = await ask("findings"), found = got.findings.filter((f) => f.rule.startsWith("ev-hole-"));
  return { found: found.map((f) => ({ rule: f.rule, key: f.key, when: f.when, what: f.event.what, detail: f.event.detail, n: f.event.n, holes: f.holes })), rules: got.catalogue.rules.filter((r) => r.id.startsWith("ev-hole-")).map((r) => r.id), off: got.off,
    about: found.length ? await ask("about", { finding: found[0].id }) : null, report: await (await ask("report", { name: "A case", learn: {} })).text() };
}
let text = "";
process.stdin.setEncoding("utf8").on("data", (d) => { text += d; }).on("end", async () => {
  const out = [];
  try { for (const x of JSON.parse(text)) out.push(await run(x)); } catch (e) { console.error(e); process.exit(1); }
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
});
