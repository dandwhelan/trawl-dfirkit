// Runs docs/worker.js in Node on a made-up break-in, with each public list switched off in turn, and prints as JSON what
// is left. tests/test_threat_lists.py reads it. Usage: node worker_lists.js <repo> <story id> [the lists off from the start, as JSON]
const path = require("path"), fs = require("fs");
const [root, story] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
global.self = global;
for (const name of ["patterns.js", "hashes.js", "intel.js", "holes.js", "respond.js", "worker.js", "sample.js"]) require(path.join(root, "docs", name));
Object.assign(global, { TRAWL_INTEL: window.TRAWL_INTEL, TRAWL_HOLES: window.TRAWL_HOLES, TRAWL_RESPOND: window.TRAWL_RESPOND });
const evidence = path.join(root, "docs", "evidence");
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js")) require(path.join(evidence, f));
global.TRAWL_HASHES = window.TRAWL_HASHES;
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
    const out = {}, seen = async () => {
      const got = await ask("findings", {}), text = async (blob) => (await blob).text(), kit = await ask("toolkit", {});
      return { off: got.off, found: got.findings.map((f) => [f.rule, f.key, f.id]), kinds: got.catalogue.rules.map((r) => r.id), totals: Object.keys(got.totals), numbers: got.catalogue.rules.filter((r) => r.attack.length).length,
        tools: kit.tools.map((t) => t.id), report: await text(ask("report", { name: "A case", learn: { registry: { name: "Registry", what: "", why: "", cannot: "", where: "", look: "", more: [["JWDFIR field notes", "https://jwdfir.com/x"], ["Another page", "https://example.com/y"]] } } })),
        table: await text(ask("csv", { kind: "findings" })), layer: await text(ask("layer", {})).catch((e) => "refused: " + e.message), ai: (await ask("aiExport", { hide: true, size: "all" })).text };
    };
    out.all = await seen();
    for (const [name] of R.lists.names) { await ask("lists", { off: [name] }); out[name] = await seen(); }
    await ask("lists", { off: R.lists.names.map((x) => x[0]) });
    out.none = await seen();
    await ask("lists", { off: [] });
    out.again = await seen();
    process.stdout.write(JSON.stringify(out), () => process.exit(0));
  } catch (e) { stop(String(e && e.stack || e)); }
};
window.JEB_WORKER();
global.onmessage({ data: { type: "load", files: story === "list" ? [{ file: window.JEB_SAMPLE.file("rdp"), path: "list.csv" }] : window.JEB_SAMPLE.collection(story), rules: { ...rules, off: JSON.parse(process.argv[4] || "[]") }, includeDeleted: false } });
