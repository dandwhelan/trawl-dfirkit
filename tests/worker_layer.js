// Runs docs/worker.js in Node on a made-up break-in and prints its ATT&CK Navigator layer in several states, as JSON,
// each with the case report made at the same moment. tests/test_attack_layer.py reads it.
// Usage: node worker_layer.js <repo> <story id>, or "nothing" for a list in which there is nothing to find.
const path = require("path"), fs = require("fs");
const [root, story] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
global.self = global;
for (const name of ["patterns.js", "intel.js", "holes.js", "respond.js", "worker.js", "sample.js"]) require(path.join(root, "docs", name));
Object.assign(global, { TRAWL_INTEL: window.TRAWL_INTEL, TRAWL_HOLES: window.TRAWL_HOLES, TRAWL_RESPOND: window.TRAWL_RESPOND });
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
// The layer as text or why there is none, and the report beside it.
const both = async (scope = null) => ({ layer: await ask("layer", { scope }).then((b) => b.text(), (e) => ({ why: e.message })), report: await (await ask("report", { name: "Case Nightjar", scope })).text() });
global.postMessage = async (data) => {
  if (data.type === "error") stop(data.message);
  if (data.id) { const [done, fail] = waiting.get(data.id); return data.error ? fail(new Error(data.error)) : done(data.result); }
  if (data.type !== "done") return;
  try {
    const out = { whole: await both() };
    if (story !== "nothing") {
      const got = await ask("findings", {}), rule = new Map(got.catalogue.rules.map((r) => [r.id, r]));
      const live = got.findings.filter((f) => !f.calm && f.when && rule.get(f.rule).attack.length), of = (weight) => live.filter((f) => rule.get(f.rule).weight === weight);
      const day = of(3)[0].when.slice(0, 10), dated = live.filter((f) => f.when.slice(0, 10) === day);
      out.dates = { from: day, to: day, at: Object.fromEntries(dated.map((f) => [f.id, f.when])) };
      out.dated = await both(out.dates);
      out.never = await both({ from: "1999-01-01", to: "1999-01-02", at: {} });
      // One of the weaker findings is marked relevant, and every finding of one of the stronger kinds not relevant.
      const good = of(2)[0], gone = of(3)[0].rule;
      await ask("mark", { key: good.key, as: "relevant", why: "Seen by Inspector Nightjar" });
      for (const f of got.findings) if (f.rule === gone) await ask("mark", { key: f.key, as: "aside", why: "Ours, says Nightjar" });
      out.good = rule.get(good.rule);
      out.gone = rule.get(gone);
      out.marked = await both();
      // Ordinary looking findings and those marked "Collect" stay out, whatever is said of them by hand.
      out.quiet = got.findings.filter((f) => f.calm || rule.get(f.rule).weight < 2).length;
      out.rules = got.catalogue.rules.map((r) => r.title);
      // Everything the findings take from the case: names, folders, accounts, computers and what was typed.
      out.names = [...new Set(got.findings.flatMap((f) => [f.name, f.folder, ...(f.event ? [f.event.who, f.event.host, f.event.command, f.event.detail] : []), ...(f.said || []).flatMap((x) => [x.who, x.detail, x.command])]).filter((x) => typeof x === "string" && x.length > 3))];
    }
    process.stdout.write(JSON.stringify(out), () => process.exit(0));
  } catch (e) { stop(String((e && e.stack) || e)); }
};
window.JEB_WORKER();
const nothing = () => new File(["Folder,Name,Size,Modified,Created\r\nC:\\Shared,holiday.jpg,5000,2024-03-13 10:00:00,2024-03-13 09:00:00\r\n"], "Nightjar.csv");
global.onmessage({ data: { type: "load", files: story === "nothing" ? [{ file: nothing(), path: "Nightjar.csv" }] : window.JEB_SAMPLE.collection(story), rules, includeDeleted: false } });
