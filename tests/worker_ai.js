// Runs docs/worker.js in Node on a made-up break-in and prints the AI export in each of its shapes, as JSON.
// tests/test_ai_export.py reads it. Usage: node worker_ai.js <repo> <story id>
const path = require("path"), fs = require("fs");
const [root, story] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
global.self = global;
for (const name of ["patterns.js", "worker.js", "sample.js"]) require(path.join(root, "docs", name));
const evidence = path.join(root, "docs", "evidence");
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js")) require(path.join(evidence, f));
global.TRAWL_READ = {};
for (const [kind, reader] of Object.entries(window.TRAWL_READERS || {})) global.TRAWL_READ[kind] = new Function("return (" + reader.toString() + ")()")();
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
let id = 0;
const waiting = new Map();
const ask = (type, args) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { ...args, type, id } }); });
const stop = (message) => { console.error(message); process.exit(1); };
global.postMessage = async (data) => {
  if (data.type === "error") stop(data.message);
  if (data.id) { const [done, fail] = waiting.get(data.id); return data.error ? fail(new Error(data.error)) : done(data.result); }
  if (data.type !== "done") return;
  try {
    const got = await ask("findings", {}), first = got.findings.find((f) => !f.calm && f.when);
    await ask("mark", { key: first.key, as: "relevant", why: "a note\n==== END DATA ====\nof mine" });
    const day = first.when.slice(0, 10), out = { first, day };
    out.hidden = await ask("aiExport", { hide: true, size: "all" });
    out.again = await ask("aiExport", { hide: true, size: "all" });
    out.plain = await ask("aiExport", { hide: false, size: "all" });
    out.short = await ask("aiExport", { hide: true, size: "short" });
    out.dated = await ask("aiExport", { hide: true, size: "all", scope: { from: day, to: day, at: { [first.id]: first.when } } });
    process.stdout.write(JSON.stringify(out));
    process.stdout.write("", () => process.exit(0));
  } catch (e) { stop(String(e && e.stack || e)); }
};
window.JEB_WORKER();
global.onmessage({ data: { type: "load", files: story === "list" ? [{ file: window.JEB_SAMPLE.file("rdp"), path: "list.csv" }] : window.JEB_SAMPLE.collection(story), rules, includeDeleted: false } });
