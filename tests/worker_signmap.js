// The map of sign-ins: made by docs/worker.js from made-up records, and drawn by docs/signmap.js on a page that is only a
// stand-in. tests/test_sign_map.py reads what this prints. Usage: node worker_signmap.js <repo> < a JSON list of cases
// A case is { story } or { files: [{ path, text | log | jump | shortcut | wtmp }], modified }. All but ``text`` are what
// the writers in docs/evidence/*.make.js take. With ``ai`` the AI export is printed as well, and with ``marks`` how many ends are to
// be looked at first when every finding is set aside, and when only the plainest one is marked relevant.
const path = require("path"), fs = require("fs"), root = path.resolve(process.argv[2]);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {}; global.self = global;
for (const name of ["patterns.js", "intel.js", "holes.js", "respond.js", "hashes.js", "unpack.js", "worker.js", "sample.js"]) require(path.join(root, "docs", name));
const evidence = path.join(root, "docs", "evidence"), fresh = (f) => new Function("return (" + f.toString() + ")()")();
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js")) require(path.join(evidence, f));
Object.assign(global, { TRAWL_READ: Object.fromEntries(Object.entries(window.TRAWL_READERS).map(([k, r]) => [k, fresh(r)])), TRAWL_OPEN: fresh(window.TRAWL_UNPACK), TRAWL_HASHES: window.TRAWL_HASHES, TRAWL_INTEL: window.TRAWL_INTEL, TRAWL_HOLES: window.TRAWL_HOLES, TRAWL_RESPOND: window.TRAWL_RESPOND });
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
const stop = (e) => { console.error((e && e.stack) || e); process.exit(1); };

// ---- the stand-in page: things in things, with what the drawing asks of them
let width = 0, made = new Set();
class Thing {
  constructor(tag) { made.add(tag); const names = new Set(); Object.assign(this, { tag, kids: [], attrs: {}, heard: {}, className: "", clientWidth: 0 }); this.classList = { names, contains: (c) => names.has(c), toggle: (c, yes) => { if (yes) names.add(c); else names.delete(c); } }; }
  append(...kids) { for (const k of kids) this.kids.push(k instanceof Thing ? k : String(k)); }
  replaceChildren(...kids) { this.kids = []; this.append(...kids); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener(type, fn) { (this.heard[type] || (this.heard[type] = [])).push(fn); }
  tell(type, e = {}) { for (const fn of this.heard[type] || []) fn(e); }
  contains(x) { return this === x || this.kids.some((k) => k instanceof Thing && k.contains(x)); }
  focus() { document.activeElement = this; this.tell("focus"); }
  getContext() { return { font: "", measureText(text) { return { width: String(text).length * parseFloat(/([\d.]+)px/.exec(this.font)[1]) * .5 }; } }; }
  set textContent(v) { this.kids = [String(v)]; }
  get textContent() { return this.kids.map((k) => (k instanceof Thing ? k.textContent : k)).join(""); }
}
global.Node = Thing;
global.document = { addEventListener() {}, activeElement: null, createElement: (tag) => new Thing(tag), createElementNS: (_, tag) => new Thing(tag) };
global.addEventListener = () => {};
global.matchMedia = () => ({ matches: false });
global.ResizeObserver = class { observe() {} disconnect() {} };
for (const name of ["visuals.js", "signmap.js"]) require(path.join(root, name === "signmap.js" ? "docs" : "web", name));
const M = window.SignMap, all = (x) => [x, ...x.kids.filter((k) => k instanceof Thing).flatMap(all)];

// What is drawn at this width: its words, what can be pressed, and whether any words are over others or outside the picture.
function drawn(model, wide) {
  made = new Set();
  let picked = null;
  const hands = { pick: (id) => { picked = id; } }, map = M.make(model, hands), foot = M.foot(model, hands), box = map.node.kids[1];
  box.clientWidth = wide;
  map.fit();
  const [w, h] = box.kids[0].attrs.viewBox.split(" ").slice(2).map(Number), things = all(box.kids[0]), SIZE = { "sm-name": wide < 600 ? 14.5 : 14, "sm-who": 13.5, "sm-title": 15 };
  const words = things.filter((x) => x.tag === "text" && x.textContent).map((x) => { const long = x.textContent.length * (SIZE[x.attrs.class] || 12.5) * .5, at = +x.attrs.x, from = { start: at, middle: at - long / 2, end: at - long }[x.attrs["text-anchor"]]; return { words: x.textContent, y: +x.attrs.y, from, to: from + long }; });
  const over = [], outside = words.filter((a) => a.from < -1 || a.to > w + 1 || a.y < 8 || a.y > h).map((a) => a.words);
  words.sort((a, b) => a.y - b.y).forEach((a, i) => { for (let k = i + 1; k < words.length && words[k].y - a.y < 10; k++) if (a.from < words[k].to - 1 && words[k].from < a.to - 1) over.push([a.words, words[k].words]); });
  const parts = things.filter((x) => x.attrs.role === "button").map((x) => {
    x.tell("click");
    const id = picked, lit = () => things.filter((y) => y.attrs.role === "button" && y.classList.contains("on")).length;
    map.press([id]);
    const told = { id, label: x.attrs["aria-label"], pressed: x.attrs["aria-pressed"], lit: lit() };
    map.press([]);
    return { ...told, left: lit() };
  });
  // The arrow keys go to every part once, and Enter presses the one that they are on.
  const buttons = things.filter((x) => x.attrs.role === "button"), seen = new Set(), key = (name) => box.tell("keydown", { key: name, preventDefault() {} });
  buttons[0].focus();
  key("End");
  const last = document.activeElement;
  key("Home");
  for (let i = 0; i < buttons.length; i++) { seen.add(document.activeElement); key("ArrowDown"); }
  picked = null;
  key("Enter");
  const byKeys = seen.size === buttons.length && last === document.activeElement && picked === parts[buttons.indexOf(document.activeElement)].id && buttons.filter((b) => b.attrs.tabindex === "0").length === 1;
  return { width: w, height: h, words: words.map((x) => x.words), say: map.node.kids[0].textContent, keys: map.node.kids[2].textContent, foot: foot.textContent, over, outside, parts, byKeys, tags: [...made].sort(), styled: [...all(map.node), ...all(foot)].filter((x) => x.attrs.style || x.style).length };
}

// ---- the worker
let id = 0, heard = null;
const waiting = new Map(), ask = (type, args = {}) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { ...args, type, id } }); });
global.postMessage = (d) => {
  if (d.type === "error") stop(d.message);
  if (d.type === "done") heard();
  if (d.id) { const [done, fail] = waiting.get(d.id); return d.error ? fail(new Error(d.error)) : done(d.result); }
};
const write = { log: (o) => fresh(window.TRAWL_MAKERS.evtx).log(o), jump: (o) => fresh(window.TRAWL_MAKERS.links).jumpList(o), shortcut: (o) => fresh(window.TRAWL_MAKERS.links).shortcut(o), wtmp: (o) => fresh(window.TRAWL_MAKERS.linux).records(o), text: (o) => o };
const filesOf = (one) => one.files.map((f) => { const kind = Object.keys(write).find((k) => f[k] !== undefined); return { path: f.path, file: new File([write[kind](f[kind])], f.path.split("/").pop(), { lastModified: (one.modified || 0) * 1000 }) }; });

async function look(one) {
  const files = one.story ? await window.JEB_SAMPLE.collection(one.story) : filesOf(one);
  await new Promise((ok) => { heard = ok; global.onmessage({ data: { type: "load", files, rules, includeDeleted: false } }); });
  const told = async () => JSON.stringify((await ask("findings")).findings.map((f) => [f.id, f.key, f.rule]));
  const before = await told(), list = await ask("tool", { tool: "signins", limit: 5000 }), view = await ask("tool", { tool: "signins", as: "map", limit: 5000 }), map = view.map;
  const same = (await told()) === before && JSON.stringify(list.rows) === JSON.stringify(view.rows);
  // Every part of the map, with the number it shows and the number of rows that are left when it is pressed.
  const ends = map.blocks.flatMap((b) => [...b.in, ...b.out]), want = new Map(ends.flatMap((x) => [[x.id, x.machines ? x.n + x.failed : x.rows], ...(x.lines || []).map((l) => [l.id, l.n + l.failed])]));
  for (const x of [map.more, map.here]) if (x) want.set(x.id, x.n + x.failed);
  const pressed = [];
  for (const [part, n] of want) {
    const got = await ask("tool", { tool: "signins", as: "map", limit: 5000, filters: { map: [part] } }), chip = got.filters.find((f) => f.id === "map"), times = got.rows.map((r) => r.cells[0]);
    const x = ends.flatMap((e) => [e, ...(e.lines || [])]).find((e) => e.id === part);
    pressed.push({ id: part, want: n, got: got.total, label: chip ? chip.options[0].label : "", moved: JSON.stringify(got.map) !== JSON.stringify(map), last: x && !x.rows ? Math.max(x.met[1], x.tried[1]) - times.reduce((a, b) => Math.max(a, b), 0) : 0 });
  }
  const marked = one.marks ? async (relevant, aside) => {
    const mark = (keys) => Object.fromEntries(keys.map((k) => [k, ["2026-03-20T10:00:00Z", ""]]));
    await ask("choices", { ticks: [], checked: {}, relevant: mark(relevant), aside: mark(aside) });
    return (await ask("tool", { tool: "signins", as: "map", limit: 1 })).map.ends;
  } : null, plain = marked && ends.find((x) => x.cls === "plain" && x.finding);
  const marks = marked ? { aside: await marked([], JSON.parse(before).map((f) => f[1])), relevant: await marked([plain.finding], []), none: await marked([], []) } : undefined;
  // Only some of the days.
  const day = map.blocks.length ? Math.floor(Math.max(...ends.map((x) => Math.max(x.met[1], x.tried[1]))) / 86400) * 86400 : 0, some = await ask("tool", { tool: "signins", as: "map", limit: 5000, from: day, to: day + 86399 });
  return { marks, day: { total: some.total, on: some.map.apart + some.map.blocks.flatMap((b) => [...b.in, ...b.out]).reduce((n, x) => n + x.n + x.failed, 0) + (some.map.here ? some.map.here.n + some.map.here.failed : 0) + (some.map.more ? some.map.more.n + some.map.more.failed : 0), early: some.map.blocks.flatMap((b) => [...b.in, ...b.out]).some((x) => Math.max(x.met[1], x.tried[1]) < day) }, total: list.total, draws: !!list.draws, map, notes: view.notes, same, pressed, what: list.rows.reduce((all, r) => ({ ...all, [r.cells[1]]: (all[r.cells[1]] || 0) + 1 }), {}),
    ...(map.blocks.length ? { wide: drawn(map, 1100), middle: drawn(map, 800), phone: drawn(map, 340) } : {}), ...(one.ai ? { ai: (await ask("aiExport", { hide: true, size: "all" })).text } : {}) };
}
(async () => {
  window.JEB_WORKER();
  const out = [];
  for (const one of JSON.parse(fs.readFileSync(0, "utf8"))) out.push(await look(one));
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
})().catch(stop);
