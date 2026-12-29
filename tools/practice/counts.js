// Opens collections from everyday machines in Trawl and prints only how often each rule spoke up: no names, paths, times
// or addresses, so the answer can be shared. After each rule stands what sort of folder its findings are in, in fixed words. Nothing is written to the disk and nothing is sent anywhere.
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

// The sort of folder, never the folder. "test data" is where practice images and Trawl itself are likely to be.
const PLACES = [["test data", /(?:trawl|practice|dfir|forensic|evidence|evtx)/], ["code", /(?:^|\\)(?:node_modules|site-packages|\.git|\.vscode|\.cargo)(?:\\|$)/], ["old Windows", /^windows\.old(?:\\|$)/], ["Windows", /^windows(?:\\|$)/],
  ["Program Files", /^program files/], ["ProgramData", /^programdata(?:\\|$)/], ["AppData", /^users\\[^\\]+\\appdata(?:\\|$)/], ["Downloads", /^users\\[^\\]+\\downloads(?:\\|$)/], ["a user's folder", /^users(?:\\|$)/], ["Recycle Bin", /^\$recycle\.bin/]];
const placeOf = (folder) => { const f = String(folder || "").replace(/\//g, "\\").replace(/^[a-z]:\\?/i, "").toLowerCase(); return f ? (PLACES.find(([, p]) => p.test(f)) || ["elsewhere"])[0] : "no folder"; };

let id = 0, nth = 0, loaded, failed; // nth: which of the files given it is busy with. Their names are not said either.
const waiting = new Map(), ask = (type, a) => new Promise((ok, no) => { waiting.set(++id, [ok, no]); global.onmessage({ data: { ...a, type, id } }); });
global.postMessage = (d) => {
  if (d.type === "error") return failed(new Error(`Trawl could not open file ${nth}.`));
  if (d.type === "done") return loaded();
  if (d.id && waiting.has(d.id)) { const [ok, no] = waiting.get(d.id); waiting.delete(d.id); d.error ? no(new Error("a question failed")) : ok(d.result); }
};
(async () => {
  window.JEB_WORKER();
  for (const [n, zip] of zips.entries()) {
    let blob;
    nth = n + 1;
    try { blob = await fs.openAsBlob(zip); } catch { throw new Error(`File ${nth} is not there, or it cannot be read.`); }
    const file = new File([blob], "collection.zip");
    await new Promise((ok, no) => { loaded = ok; failed = no; global.onmessage({ data: { type: "load", files: [{ file, path: "collection.zip" }], rules, includeDeleted: false } }); });
    const ev = await ask("evidence", {}), f = await ask("findings", {}), rows = new Map(), places = new Map();
    for (const x of f.findings) { const r = rows.get(x.rule) || [0, 0]; r[x.calm ? 1 : 0]++; rows.set(x.rule, r); if (!x.calm) { const p = places.get(x.rule) || new Map(), at = placeOf(x.folder); p.set(at, (p.get(at) || 0) + 1); places.set(x.rule, p); } }
    const rule = new Map(f.catalogue.rules.map((r) => [r.id, r])), sum = (i) => [...rows.values()].reduce((a, r) => a + r[i], 0);
    const strong = [...rows].reduce((a, [k, r]) => a + (rule.get(k).weight === 3 ? r[0] : 0), 0);
    console.log(`Machine ${n + 1}: ${sum(0)} findings stand out, ${strong} of them strong. ${sum(1)} are marked ordinary. ${ev.failed.length + ev.failedMore} files could not be read.`);
    console.log("weight  stand out  ordinary  rule: where those that stand out are");
    for (const [k, r] of [...rows].sort((a, b) => rule.get(b[0]).weight - rule.get(a[0]).weight || b[1][0] - a[1][0] || (a[0] < b[0] ? -1 : 1)))
      console.log(`${String(rule.get(k).weight).padEnd(8)}${String(r[0]).padEnd(11)}${String(r[1]).padEnd(10)}${k}${r[0] ? ": " + [...places.get(k)].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([p, c]) => `${p} ${c}`).join(", ") : ""}`);
    console.log("");
  }
  process.exitCode = 0;
})().catch((e) => { console.error(e.message); process.exitCode = 1; });
