// Opens collections from everyday machines in Trawl and prints only how often each rule spoke up: no names, paths, times
// or addresses, so the answer can be shared. Nothing is written to the disk and nothing is sent anywhere.
//   node --max-old-space-size=6000 tools/practice/counts.js <collection.zip> [<another.zip> ...]
"use strict";
const path = require("path"), fs = require("fs"), root = path.join(__dirname, "..", ".."), zips = process.argv.slice(2);
if (!zips.length) { console.error("Give one zip or more that the collector made."); process.exit(2); }
if (!fs.openAsBlob) { console.error("This needs Node 20 or later."); process.exit(2); }
global.window = {}; global.self = global;
for (const n of ["patterns.js", "worker.js", "unpack.js", "hashes.js"]) require(path.join(root, "docs", n));
const readers = path.join(root, "docs", "evidence");
for (const f of fs.readdirSync(readers).sort()) if (f.endsWith(".js")) require(path.join(readers, f));
const fresh = (f) => new Function("return (" + f + ")()")();
global.TRAWL_READ = {};
for (const [k, r] of Object.entries(window.TRAWL_READERS)) global.TRAWL_READ[k] = fresh(r);
global.TRAWL_OPEN = fresh(window.TRAWL_UNPACK);
global.TRAWL_HASHES = window.TRAWL_HASHES || null;
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };

let id = 0, loaded, failed;
const waiting = new Map(), ask = (type, a) => new Promise((ok, no) => { waiting.set(++id, [ok, no]); global.onmessage({ data: { ...a, type, id } }); });
global.postMessage = (d) => {
  if (d.type === "error") return failed(new Error("Trawl could not open it"));
  if (d.type === "done") return loaded();
  if (d.id && waiting.has(d.id)) { const [ok, no] = waiting.get(d.id); waiting.delete(d.id); d.error ? no(new Error("a question failed")) : ok(d.result); }
};
(async () => {
  window.JEB_WORKER();
  for (const [n, zip] of zips.entries()) {
    const file = new File([await fs.openAsBlob(zip)], "collection.zip");
    await new Promise((ok, no) => { loaded = ok; failed = no; global.onmessage({ data: { type: "load", files: [{ file, path: "collection.zip" }], rules, includeDeleted: false } }); });
    const ev = await ask("evidence", {}), f = await ask("findings", {}), rows = new Map();
    for (const x of f.findings) { const r = rows.get(x.rule) || [0, 0]; r[x.calm ? 1 : 0]++; rows.set(x.rule, r); }
    const rule = new Map(f.catalogue.rules.map((r) => [r.id, r])), sum = (i) => [...rows.values()].reduce((a, r) => a + r[i], 0);
    const strong = [...rows].reduce((a, [k, r]) => a + (rule.get(k).weight === 3 ? r[0] : 0), 0);
    console.log(`Machine ${n + 1}: ${sum(0)} findings stand out, ${strong} of them strong. ${sum(1)} are marked ordinary. ${ev.failed.length} files could not be read.`);
    console.log("weight  stand out  ordinary  rule");
    for (const [k, r] of [...rows].sort((a, b) => rule.get(b[0]).weight - rule.get(a[0]).weight || b[1][0] - a[1][0] || (a[0] < b[0] ? -1 : 1)))
      console.log(`${String(rule.get(k).weight).padEnd(8)}${String(r[0]).padEnd(11)}${String(r[1]).padEnd(10)}${k}`);
    console.log("");
  }
  process.exitCode = 0;
})().catch((e) => { console.error(e.message); process.exitCode = 1; });
