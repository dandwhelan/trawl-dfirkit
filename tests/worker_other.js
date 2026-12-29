// Runs docs/worker.js in Node on files from disk and prints the answer to each question it is given, as JSON.
// tests/test_other_logs.py reads it. Everything opened with it is made up.
// Usage: node worker_other.js <repo> <a JSON file with { files: [[file on disk, path in the case], ...], story, choices, asks: [[type, arguments], ...] }>
const path = require("path"), fs = require("fs");
const [root, plan] = process.argv.slice(2), job = JSON.parse(fs.readFileSync(plan, "utf8"));
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
global.self = global;
for (const name of ["patterns.js", "worker.js", "sample.js", "unpack.js"]) require(path.join(root, "docs", name));
const evidence = path.join(root, "docs", "evidence"), fresh = (f) => new Function("return (" + f.toString() + ")()")();
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js")) require(path.join(evidence, f));
global.TRAWL_OPEN = fresh(window.TRAWL_UNPACK);
global.TRAWL_READ = {};
for (const [kind, reader] of Object.entries(window.TRAWL_READERS)) global.TRAWL_READ[kind] = fresh(reader);
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
const stop = (message) => { console.error(message); process.exit(1); };
const waiting = new Map();
let id = 0;
const ask = (type, args) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { ...args, type, id } }); });
global.postMessage = async (data) => {
  if (data.type === "error") stop(data.message);
  if (data.id) { const [done, fail] = waiting.get(data.id); return data.error ? fail(new Error(data.error)) : done(data.result); }
  if (data.type !== "done") return;
  try {
    const out = { summary: data.summary, answers: [] };
    for (const [type, args] of job.asks || []) {
      const got = await ask(type, args || {}).catch((e) => ({ error: e.message }));
      out.answers.push(got instanceof Blob ? await got.text() : got);
    }
    process.stdout.write(JSON.stringify(out), () => process.exit(0));
  } catch (e) { stop(String((e && e.stack) || e)); }
};
window.JEB_WORKER();
const files = [...(job.story ? window.JEB_SAMPLE.collection(job.story) : []), ...(job.files || []).map(([from, as]) => ({ file: new File([fs.readFileSync(from)], path.basename(as), { lastModified: 1773200000000 }), path: as }))];
global.onmessage({ data: { type: "load", files, rules, includeDeleted: false, choices: job.choices || null } });
