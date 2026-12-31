// Loads every made-up break-in in docs/sample.js into docs/worker.js and prints what tests/test_stories.py checks, as
// JSON. Usage: node worker_stories.js <repo>
const path = require("path"), fs = require("fs");
const [root] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {}; global.self = global;
const warned = [];
console.warn = (...said) => warned.push(said.map(String).join(" "));
for (const name of ["patterns.js", "intel.js", "holes.js", "respond.js", "worker.js", "sample.js", "unpack.js"]) require(path.join(root, "docs", name));
Object.assign(global, { TRAWL_INTEL: window.TRAWL_INTEL, TRAWL_HOLES: window.TRAWL_HOLES, TRAWL_RESPOND: window.TRAWL_RESPOND });
const evidence = path.join(root, "docs", "evidence");
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js")) require(path.join(evidence, f));
global.TRAWL_OPEN = new Function("return (" + window.TRAWL_UNPACK.toString() + ")()")(); // a bodyfile is read by this
global.TRAWL_READ = {};
for (const [kind, reader] of Object.entries(window.TRAWL_READERS)) global.TRAWL_READ[kind] = new Function("return (" + reader.toString() + ")()")();
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
let id = 0, heard = null;
const waiting = new Map();
const ask = (type) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { type, id } }); });
const stop = (message) => { console.error(message); process.exit(1); };
global.postMessage = (d) => {
  if (d.type === "error") stop(d.message);
  if (d.type === "done") heard(d);
  if (d.id) { const [done, fail] = waiting.get(d.id); return d.error ? fail(new Error(d.error)) : done(d.result); }
};
(async () => {
  window.JEB_WORKER();
  const S = window.JEB_SAMPLE, out = { stories: S.stories, loaded: {} };
  const read = async (f) => ({ name: f.name, text: await f.text() });
  out.usual = (await read(S.file())).text === (await read(S.file("full"))).text;
  for (const story of [...S.stories.map((s) => s.id), "quiet"]) { // the quiet one is not in the list
    const files = S.collection(story);
    const done = await new Promise((ok) => { heard = ok; global.onmessage({ data: { type: "load", files, rules, includeDeleted: false } }); });
    const found = await ask("findings"), told = await ask("evidence"), weight = new Map(found.catalogue.rules.map((r) => [r.id, r.weight]));
    out.loaded[story] = { warnings: done.summary.warnings, failed: told.failed, days: [...new Set(found.findings.map((f) => (f.when || "").slice(0, 10)))], rules: [...new Set(found.findings.filter((f) => !f.calm).map((f) => f.rule))],
      strong: [...new Set(found.findings.filter((f) => !f.calm && weight.get(f.rule) === 3).map((f) => f.rule))], nix: !!found.nix,
      newest: ((await S.file(story).text()).match(/\b20\d\d-\d\d-\d\d(?= \d\d:)/g) || []).reduce((a, b) => (a > b ? a : b), "") };
  }
  out.warned = warned;
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
})().catch((e) => stop(String(e.stack || e)));
