// One quick look at one made-up case by a model on this computer, as text. Run by run.py:
//   node review.js <case> <part of the model's name> <port> <python>
"use strict";
const path = require("path"), fs = require("fs"), { spawn } = require("child_process"), root = path.join(__dirname, "..", "..");
const [story, want, port, python] = process.argv.slice(2), webFetch = globalThis.fetch.bind(globalThis);
global.window = {}; global.self = global;
for (const n of ["patterns.js", "worker.js", "sample.js", "analyst.js"]) require(path.join(root, "docs", n));
const readers = path.join(root, "docs", "evidence");
for (const f of fs.readdirSync(readers).sort()) if (f.endsWith(".js")) require(path.join(readers, f));
const fresh = (f) => new Function("return (" + f.toString() + ")()")();
global.TRAWL_READ = {};
for (const [k, r] of Object.entries(window.TRAWL_READERS || {})) global.TRAWL_READ[k] = fresh(r);
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };

let id = 0, loaded, server;
const waiting = new Map(), stop = (code) => { if (server) server.kill(); process.exitCode = code; setTimeout(() => process.exit(code), 300); };
const ask = (type, a) => new Promise((ok, no) => { waiting.set(++id, [ok, no]); global.onmessage({ data: { ...a, type, id } }); });
global.postMessage = (d) => {
  if (d.type === "error") throw new Error(d.message);
  if (d.type === "done") loaded();
  if (d.id && waiting.has(d.id)) { const [ok, no] = waiting.get(d.id); waiting.delete(d.id); d.error ? no(new Error(d.error)) : ok(d.result); }
};

require("./case.js").put(window.JEB_SAMPLE, story);  // one of the files in cases/, if it is
(async () => {
  await new Promise((ok) => { loaded = ok; window.JEB_WORKER(); global.onmessage({ data: { type: "load", files: window.JEB_SAMPLE.collection(story), rules, includeDeleted: false } }); });
  // No key, and no settings file with one: only a model on this computer can be asked.
  const env = { ...process.env, TRAWL_AI_SETTINGS: path.join(__dirname, "no-settings", "ai.json"), PYTHONUNBUFFERED: "1" };
  delete env.ANTHROPIC_API_KEY;
  server = spawn(python, [path.join(root, "analyst.py"), "--no-browser", "--port", port], { env });
  let said = "", gone = false;
  server.stdout.on("data", (d) => (said += d)); server.stderr.on("data", (d) => (said += d)); server.on("exit", () => (gone = true));
  for (let i = 0; !/#start=\S+\s/.test(said); i++) {
    if (gone || i > 300) throw new Error("analyst.py did not start: " + said.replace(/#start=\S+/g, "").slice(-500));
    await new Promise((r) => setTimeout(r, 200));
  }
  const base = `http://127.0.0.1:${port}/`, key = /#start=(\S+)/.exec(said)[1];
  const post = async (where, body) => (await webFetch(base + where, { method: "POST", headers: { "Content-Type": "application/json", "X-Trawl-Start": key, Origin: base.slice(0, -1) }, body: JSON.stringify(body) })).text();
  const have = JSON.parse(await post("ai/status", {})), plain = (x) => x.toLowerCase().replace(/[:/]/g, "-");
  // qwen3:4b and qwen3-4b are the same here. One that setup_ai.py made, so that it reads enough at once, comes first.
  const like = have.here.filter((x) => plain(x.name).includes(plain(want))), m = like.find((x) => x.name === want) || like.find((x) => x.name.startsWith("trawl-")) || like[0];
  if (!m) throw new Error(`No model like "${want}" here. There is: ${have.here.map((x) => x.name).join(", ") || "none"}`);
  console.log("model", JSON.stringify(m));
  const A = window.TrawlAnalyst, began = Date.now();
  let t = began;
  const r = await A.review({
    ask, size: "quick", model: m.id, modelName: m.name, here: { name: m.name, where: m.where, longer: m.longer }, most: 1, hide: true,
    questions: R.artefacts.questions.map((q) => q.id), ready: async (model) => JSON.parse(await post("ai/ready", { model })),
    send: async (body) => {
      const lines = (await post("ai/message", body)).trim().split("\n"), last = JSON.parse(lines[lines.length - 1]);
      console.log(`-- ${((Date.now() - t) / 1000).toFixed(0)}s, read ${last.read}, ${last.stop || last.text}`); t = Date.now();
      return last;
    },
  });
  console.log("ended", r.ended, r.why || "", "after", ((Date.now() - began) / 1000).toFixed(0), "s");
  console.log(A.asText(A.settled(r), story));
  stop(0);
})().catch((e) => { console.log("ended failed:", e.message); stop(1); });
