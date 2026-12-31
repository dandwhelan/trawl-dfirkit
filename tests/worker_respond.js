// Opens a made-up break-in with docs/worker.js and prints what the Respond page, the list of what to look for, the links to
// other sites and somebody's own threat lists give. tests/test_respond.py reads it.
// Usage: node worker_respond.js <repo> <story id> [all]. Without "all" only the plan is printed.
//    or: node worker_respond.js <repo> - < cases.json, for made-up records handed over as the readers would. A case is
//        { events, programs, machine, list, mail, wall }, where a time is written out, "list" is the text of somebody's threat list,
//        "mail" is what was done in Microsoft 365, which the real reader gets as an export: [time, operation, user, address, parameters],
//        and "wall" what a firewall wrote down that day, which its own reader gets as a log with no time zone.
const path = require("path"), fs = require("fs"), zlib = require("zlib"), [where, story, whole] = process.argv.slice(2), root = path.resolve(where);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {}; global.self = global;
for (const name of ["patterns.js", "intel.js", "holes.js", "respond.js", "hashes.js", "unpack.js", "worker.js", "sample.js"]) require(path.join(root, "docs", name));
const evidence = path.join(root, "docs", "evidence"), fresh = (f) => new Function("return (" + f.toString() + ")()")();
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js")) require(path.join(evidence, f));
Object.assign(global, { TRAWL_READ: Object.fromEntries(Object.entries(window.TRAWL_READERS).map(([k, r]) => [k, fresh(r)])), TRAWL_OPEN: fresh(window.TRAWL_UNPACK), TRAWL_HASHES: window.TRAWL_HASHES, TRAWL_INTEL: window.TRAWL_INTEL, TRAWL_HOLES: window.TRAWL_HOLES, TRAWL_RESPOND: window.TRAWL_RESPOND });
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
let id = 0;
const waiting = new Map(), stop = (e) => { console.error(e && e.stack || e); process.exit(1); };
const ask = (type, args = {}) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { ...args, type, id } }); });
const text = async (kind, args = {}) => (await ask(kind, args)).text(), list = (name, words) => ({ name, file: new File([words], name) });

async function all(out) {
  const got = await ask("findings"), byRule = new Map(got.catalogue.rules.map((r) => [r.id, r])), same = (g) => g.findings.filter((f) => !f.theirs).map((f) => [f.id, f.key, f.rule]);
  const before = JSON.stringify(same(got));
  out.findings = got.findings.map((f) => ({ id: f.id, key: f.key, rule: f.rule, weight: byRule.get(f.rule).weight, stage: byRule.get(f.rule).stage, calm: !!f.calm, when: f.when }));
  out.things = await ask("indicators");
  out.forms = {};
  for (const format of ["text", "csv", "stix", "misp", "kql"]) out.forms[format] = await ask("indicators", { format, tlp: "green" });
  out.wrongForm = await ask("indicators", { format: "constructor" }).then(() => "written", (e) => e.message);
  out.tool = await ask("tool", { tool: "indicators", limit: 500 });
  out.search = [];
  for (const q of ["198.51.100", "files.example.net", "svchost", "psexesvc.exe", "knocked", "no such words"]) out.search.push([q, ((await ask("searchCase", { q })).lists.find((l) => l.go.tool === "indicators") || { total: 0 }).total, (await ask("tool", { tool: "indicators", q, limit: 1 })).total]);
  // Every link that any finding gives.
  out.links = [];
  for (const f of got.findings) { const a = await ask("about", { finding: f.id }); out.links.push({ rule: f.rule, name: f.name, things: a.things.map((x) => [x.kind, x.value, x.sites.map((s) => s.href)]), other: a.other.map((x) => [x.what, x.sites.map((s) => s.href)]) }); }
  out.report = await text("report", { name: "A case", learn: {} });

  // Lists somebody added.
  const value = (kind, way) => out.things.rows.find((x) => x.kind === kind && (!way || x.way === way)), one = (await ask("tool", { tool: "indicators", limit: 500 })).rows;
  const hash = value("sha1"), site = value("domain"), came = value("ip", "It came in");
  out.used = { hash, site, came };
  const run = async (files) => { const said = await ask("listsRun", { files }), now = await ask("findings"); return { said, same: JSON.stringify(same(now)) === before, found: now.findings.filter((f) => f.theirs).map((f) => ({ id: f.id, key: f.key, rule: f.rule, what: f.event.what, detail: f.event.detail, names: f.names, when: f.when, name: f.name })), kinds: now.catalogue.rules.filter((r) => r.theirs).map((r) => [r.id, r.weight, r.attack.length]), theirs: now.theirs || null }; };
  const bad = `# made for a test\n${hash.value.toUpperCase()},<img src=x onerror=alert(1)> \u201cworm\u201d\n${came.value.replaceAll(".", "[.]")}\n${site.value},"Example C2, family = Example"\n10.0.0.31\nmicrosoft.com\n8.8.8.8\n203.0.113.250\nnobody.example.org\n`;
  out.lists = { plain: await run([list("mine.txt", bad)]) };
  out.listed = { report: await text("report", { name: "A case", learn: {} }), csv: await text("csv", { kind: "findings" }), layer: await text("layer"), ai: (await ask("aiExport", { hide: true, size: "all" })).text, plan: await ask("respond"), again: await text("review", { name: "A case" }) };
  out.lists.gz = await run([{ name: "mine.txt.gz", file: new File([zlib.gzipSync(bad)], "mine.txt.gz") }]);
  out.lists.range = await run([list("r.txt", came.value.replace(/\d+$/, "0/24") + " ; SBL1\n")]);
  out.lists.page = await run([list("p.txt", `http://${site.value}/another/file.exe\n`)]);
  out.lists.other = await run([list("o.txt", "203.0.113.250\nnobody.example.org\n" + "ab".repeat(20) + "\n"), list("words.txt", "Dear all,\nthe meeting is on Monday.\n")]);
  out.lists.bare = await run([list("bare.txt", came.value + "\n")]);
  const zip = await new Promise((ok) => { const names = ["repo-main/README.md", "repo-main/list.txt", "repo-main/tool.exe", "repo-main/deep/other.csv"], parts = [], ends = []; let at = 0; // a zip with nothing packed
    const crc = (b) => { let c = ~0; for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1; } return ~c >>> 0; };
    for (const n of names) { const body = Buffer.from(bad), name = Buffer.from(n), head = Buffer.alloc(30), end = Buffer.alloc(46); head.writeUInt32LE(0x04034b50, 0); head.writeUInt16LE(20, 4); head.writeUInt32LE(crc(body), 14); head.writeUInt32LE(body.length, 18); head.writeUInt32LE(body.length, 22); head.writeUInt16LE(name.length, 26);
      end.writeUInt32LE(0x02014b50, 0); end.writeUInt16LE(20, 6); end.writeUInt32LE(crc(body), 16); end.writeUInt32LE(body.length, 20); end.writeUInt32LE(body.length, 24); end.writeUInt16LE(name.length, 28); end.writeUInt32LE(at, 42); parts.push(head, name, body); ends.push(end, name); at += 30 + name.length + body.length; }
    const dir = Buffer.concat(ends), last = Buffer.alloc(22); last.writeUInt32LE(0x06054b50, 0); last.writeUInt16LE(names.length, 8); last.writeUInt16LE(names.length, 10); last.writeUInt32LE(dir.length, 12); last.writeUInt32LE(at, 16); ok(new File([...parts, dir, last], "repo.zip")); });
  const inside = await ask("listZip", { file: zip, path: "repo.zip" });
  out.zip = { files: inside.files.map((f) => f.name), left: inside.left };
  out.lists.zip = await run(inside.files);
  await ask("listsClear");
  const cleared = await ask("findings");
  out.cleared = { same: JSON.stringify(same(cleared)) === before, theirs: cleared.findings.some((f) => f.theirs) || !!cleared.theirs, kinds: cleared.catalogue.rules.some((r) => r.theirs) };
  out.reviewWithout = await ask("restore", { text: out.listed.again }).catch((e) => ({ error: e.message }));

  // Steps that are ticked, kept in a review and put back. A step nobody has is not taken.
  await ask("check", { rule: "plan-isolate", on: true });
  out.nonsense = await ask("check", { rule: "plan-nonsense", on: true }).then((x) => Object.keys(x.checked), (e) => e.message);
  const saved = JSON.parse(await text("review", { name: "A case" }));
  await ask("choices", { ticks: [], checked: {}, relevant: {}, aside: {} });
  out.unticked = (await ask("respond")).phases.flatMap((p) => p.steps).filter((s) => s.done).map((s) => s.id);
  await ask("restore", { text: JSON.stringify({ ...saved, checked: { ...saved.checked, "plan-nonsense": Object.values(saved.checked)[0] } }) });
  out.ticked = (await ask("respond")).phases.flatMap((p) => p.steps).filter((s) => s.done).map((s) => s.id);
  out.kept = Object.keys((await ask("findings")).checked);
  out.tickedReport = await text("report", { name: "A case", learn: {} });
  await ask("choices", { ticks: [], checked: {}, relevant: {}, aside: {} });

  // What somebody marked counts: one that is relevant is asked about first, and with everything set aside there is no plan.
  const weak = got.findings.find((f) => byRule.get(f.rule).weight === 1 && !f.calm);
  out.sureBefore = (await ask("indicators", { sure: true })).total;
  await ask("mark", { key: came.key, as: "relevant", why: "" });
  out.sure = (await ask("indicators", { sure: true })).rows.map((x) => [x.kind, x.value, x.sure]);
  await ask("choices", { ticks: [], checked: {}, relevant: {}, aside: Object.fromEntries(got.findings.filter((f) => byRule.get(f.rule).weight > 1 && !f.calm).map((f) => [f.key, ["2026-03-20T10:00:00Z", "Ours"]])) });
  out.asideAll = await ask("respond");
  out.asideThings = (await ask("indicators")).total;
  await ask("choices", { ticks: [], checked: {}, relevant: { [weak.key]: ["2026-03-20T10:00:00Z", ""] }, aside: {} });
  out.raised = (await ask("respond")).strong;
  await ask("choices", { ticks: [], checked: {}, relevant: {}, aside: {} });
  // Chosen dates: only what is in them.
  const some = got.findings.filter((f) => f.when >= "2026-03-13" && f.when < "2026-03-15");
  out.dated = await ask("respond", { scope: { from: "2026-03-13", to: "2026-03-14", at: Object.fromEntries(some.map((f) => [f.id, f.when])) } });
  // MITRE's numbers switched off: no stage can be told.
  await ask("lists", { off: ["attack"] });
  out.noStages = { stages: (await ask("respond")).stages, report: /How far it got/.test(await text("report", { name: "A case", learn: {} })) };
}

// One made-up case after another.
async function cases() {
  let words = "";
  for await (const part of process.stdin.setEncoding("utf8")) words += part;
  const out = [], secs = (t) => Date.parse(t.replace(" ", "T") + "Z") / 1000, file = (p) => ({ path: p, file: new File(["x"], p.split("/").pop()) });
  const M = window.TRAWL_MAKERS.cloud(), W = window.TRAWL_MAKERS.firewall(), { cloud, firewall } = global.TRAWL_READ;
  for (const { events = [], programs = [], machine = [], list: theirs = "", mail = [], wall = [] } of JSON.parse(words)) {
    const log = mail.length ? [{ path: "audit.json", file: new File([JSON.stringify(mail.map(([t, op, user, ip, more]) => M.command(secs(t), op, user, ip, more)))], "audit.json") }] : [];
    if (wall.length) log.push({ path: "filter.log", file: new File([W.pfsense({ day: "2026-03-10", quiet: 0, items: wall })], "filter.log", { lastModified: Date.parse("2026-03-11T12:00:00Z") }) });
    global.TRAWL_READ = { cloud, firewall, registry: { read: () => ({ what: "m", records: 1, machine, programs: programs.map((p) => ({ by: "amcache", from: "Amcache.hve", ...p, first: secs(p.first) })) }) },
      evtx: { read: () => ({ what: "m", records: events.length, events: events.map((e) => ({ who: "", path: "", detail: "", from: "Security.evtx, event 4624", ...e, t: secs(e.t) })) }) } };
    await new Promise((done) => { opened = done; window.JEB_WORKER(); global.onmessage({ data: { type: "load", files: [file("C/Windows/System32/winevt/Logs/Security.evtx"), file("C/Windows/System32/config/SYSTEM"), file("C/Windows/appcompat/Programs/Amcache.hve"), ...log], rules, includeDeleted: false } }); });
    const plan = await ask("respond"), things = (await ask("tool", { tool: "indicators", limit: 100 }).catch(() => ({ rows: [], columns: [] })));
    const said = theirs ? await ask("listsRun", { files: [list("mine.txt", theirs)] }) : null, found = (await ask("findings")).findings;
    const shared = (await ask("indicators")).rows, addresses = await ask("tool", { tool: "addresses", limit: 100 }).catch(() => ({ rows: [], notes: [] }));
    out.push({ plan, shared: shared.map((x) => x.value), loose: shared.filter((x) => x.loose).map((x) => x.value), notes: [things.notes || [], addresses.notes || []], zones: Object.fromEntries(things.rows.map((r) => [r.cells[0], (r.more.find((m) => m.label === "Time zone") || {}).value || ""])),
      timeline: (await text("csv", { kind: "timeline" })).split("\r\n").filter((l) => /On your list/.test(l)), report: await text("report", { name: "A case", learn: {} }), things: things.rows.map((r) => Object.fromEntries(things.columns.map((c, i) => [c.id, r.cells[i]]).concat([["share", r.share]]))), said: said && said.said, found: found.map((f) => ({ rule: f.rule, theirs: !!f.theirs, what: f.event ? f.event.what : "", detail: f.event ? f.event.detail : "", names: f.names, when: f.when, loose: !!(f.event && f.event.loose) })) });
  }
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
}

let opened = null;
global.postMessage = async (data) => {
  if (data.type === "error") stop(data.message);
  if (data.id) { const [done, fail] = waiting.get(data.id); waiting.delete(data.id); return data.error ? fail(new Error(data.error)) : done(data.result); }
  if (data.type !== "done") return;
  if (opened) return opened();
  try {
    const out = { plan: await ask("respond") };
    if (whole) await all(out);
    process.stdout.write(JSON.stringify(out), () => process.exit(0));
  } catch (e) { stop(e); }
};
if (story === "-") cases().catch(stop);
else window.JEB_WORKER();
if (story !== "-") global.onmessage({ data: { type: "load", files: window.JEB_SAMPLE.collection(story), rules, includeDeleted: false } });
