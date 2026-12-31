// Opens cases of made-up Windows event logs, whatever their files are called, and prints what docs/worker.js makes of them.
// tests/test_log_names.py reads it. Usage: node worker_lognames.js <repo> < a JSON list of cases
// A case is { files: [{ path, log | hunt | text, gz }], asks: [[type, arguments], ...] }. ``log`` is what the writer in
// docs/evidence/evtx.make.js takes, ``hunt`` the results of Hayabusa as hunt.make.js beside it writes them, ``text`` is a file
// of words, and with ``gz`` the file is packed. What is printed for each is
// { error }, or its findings and what each question was answered, and for every file how many bytes of it were asked for.
const path = require("path"), fs = require("fs"), zlib = require("zlib"), root = path.resolve(process.argv[2]);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {}; global.self = global;
for (const name of ["patterns.js", "intel.js", "holes.js", "respond.js", "hashes.js", "unpack.js", "sigma.js", "fieldnotes.js", "worker.js"]) require(path.join(root, "docs", name));
const evidence = path.join(root, "docs", "evidence"), fresh = (f) => new Function("return (" + f.toString() + ")()")();
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js")) require(path.join(evidence, f));
Object.assign(global, { TRAWL_READ: Object.fromEntries(Object.entries(window.TRAWL_READERS).map(([k, r]) => [k, fresh(r)])), TRAWL_OPEN: fresh(window.TRAWL_UNPACK), TRAWL_HASHES: window.TRAWL_HASHES,
  TRAWL_INTEL: window.TRAWL_INTEL, TRAWL_HOLES: window.TRAWL_HOLES, TRAWL_RESPOND: window.TRAWL_RESPOND, TRAWL_NOTES: window.TRAWL_NOTES, TRAWL_SIGMA: window.TRAWL_SIGMA });
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
const maker = fresh(window.TRAWL_MAKERS.evtx), hunter = fresh(window.TRAWL_MAKERS.hunt);

// A file that counts how much of it is asked for.
let read = {};
class Watched extends File {
  constructor(bytes, name, at) { super([bytes], name, { lastModified: 1773446400000 }); this.at = at; read[at] = 0; }
  slice(from = 0, to = this.size, ...a) { read[this.at] += Math.max(0, Math.min(to, this.size) - from); return super.slice(from, to, ...a); }
  stream() { read[this.at] += this.size; return super.stream(); }
  arrayBuffer() { read[this.at] += this.size; return super.arrayBuffer(); }
}

let id = 0, loaded = null, failed = null;
const waiting = new Map(), ask = (type, args = {}) => new Promise((ok, no) => { waiting.set(++id, [ok, no]); global.onmessage({ data: { ...args, type, id } }); });
global.postMessage = (d) => {
  if (d.type === "error") return failed(new Error(d.message));
  if (d.type === "done") return loaded();
  if (d.id) { const [ok, no] = waiting.get(d.id); waiting.delete(d.id); return d.error ? no(new Error(d.error)) : ok(d.result); }
};
const made = new Map(), bytesOf = (f) => { // the same log is only written once
  const k = JSON.stringify([f.log || f.hunt || f.text, !!f.gz]);
  if (!made.has(k)) { const raw = f.log ? maker.log(f.log) : f.hunt ? hunter.hayabusa(f.hunt, { bare: true }) : Buffer.from(f.text || ""); made.set(k, f.gz ? zlib.gzipSync(raw) : raw); }
  return made.get(k);
};
const short = (f) => ({ rule: f.rule, key: f.key, folder: f.folder, name: f.name, calm: !!f.calm, when: f.when, first: f.first, source: f.source || "", machine: f.machine || (f.event && f.event.machine) || "", what: f.event ? f.event.what : "", who: f.event ? f.event.who : "",
  detail: f.event ? f.event.detail : "", from: f.event ? f.event.from : "", n: f.event ? f.event.n : 0, said: (f.said || []).map((x) => [x.t, x.what, x.who, x.detail, x.from].join(" | ")), ran: !!f.ran, log: !!f.log,
  others: (f.others || []).map((x) => x.title), ...(f.hunt ? { on: f.hunt.on, says: f.hunt.says, again: !!f.again } : {}) });

async function run({ files, asks = [] }) {
  read = {};
  const given = files.map((f) => ({ path: f.path, file: new Watched(bytesOf(f), f.path.split("/").pop(), f.path) })), mine = read;
  window.JEB_WORKER();
  try { await new Promise((ok, no) => { loaded = ok; failed = no; global.onmessage({ data: { type: "load", files: given, rules, includeDeleted: false } }); }); } catch (e) { return { error: e.message, read: mine }; }
  const out = { read: { ...mine }, findings: (await ask("findings")).findings.map(short), answers: [] };
  for (const [type, args] of asks) { const got = await ask(type, args); out.answers.push(got instanceof Blob ? await got.text() : got); }
  return out;
}

let text = "";
process.stdin.setEncoding("utf8").on("data", (d) => { text += d; }).on("end", async () => {
  const out = [];
  try { for (const one of JSON.parse(text)) out.push(await run(one)); } catch (e) { console.error((e && e.stack) || e); process.exit(1); }
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
});
