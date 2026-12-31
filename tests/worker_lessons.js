// Loads one made-up break-in into docs/worker.js and holds every lesson's walk and questions on it against what was
// found, with the page's own way of picking a finding. Usage: node worker_lessons.js <repo> <story>. Prints a list of
// what is wrong, as JSON.
const path = require("path"), fs = require("fs");
const [root, story] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {}; global.self = global;
console.warn = () => {};
for (const name of ["patterns.js", "intel.js", "holes.js", "respond.js", "worker.js", "sample.js", "lessons.js", "learnview.js"]) require(path.join(root, "docs", name));
Object.assign(global, { TRAWL_INTEL: window.TRAWL_INTEL, TRAWL_HOLES: window.TRAWL_HOLES, TRAWL_RESPOND: window.TRAWL_RESPOND });
const evidence = path.join(root, "docs", "evidence");
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js")) require(path.join(evidence, f));
global.TRAWL_READ = {};
for (const [kind, reader] of Object.entries(window.TRAWL_READERS)) global.TRAWL_READ[kind] = new Function("return (" + reader.toString() + ")()")();
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
const stop = (message) => { console.error(message); process.exit(1); };
global.postMessage = (d) => {
  if (d.type === "error") stop(d.message);
  if (d.type === "done") global.onmessage({ data: { type: "findings", id: 1 } });
  if (d.id !== 1) return;
  if (d.error) stop(d.error);
  const wrong = [];
  for (const lesson of window.TRAWL_LESSONS.filter((l) => l.story === story)) {
    for (const [kind, steps] of [["walk step", lesson.walk], ["question", lesson.quiz]]) steps.forEach((step, i) => {
      if (!step.rule) return;
      const where = `${lesson.id}, ${kind} ${i + 1}`, got = window.LearnView.pick(d.result.findings, step);
      if (!got) return wrong.push(`${where}: no finding of ${step.rule}${step.name ? " that says " + step.name : ""} stands in ${story}`);
      if (step.at === undefined) return;
      const at = Date.parse(step.at.replace(" ", "T") + "Z"), span = step.span || 60;
      if (!(Math.abs(got.t - at) <= span * 60000)) wrong.push(`${where}: the nearest ${step.rule} is at ${got.f.when}, more than ${span} minutes from ${step.at}`);
    });
  }
  process.stdout.write(JSON.stringify(wrong), () => process.exit(0));
};
window.JEB_WORKER();
global.onmessage({ data: { type: "load", files: window.JEB_SAMPLE.collection(story), rules, includeDeleted: false } });
