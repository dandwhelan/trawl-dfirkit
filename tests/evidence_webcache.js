// Runs the browser reader on a made-up WebCacheV01.dat, for tests/test_evidence_webcache.py. Everything here is made up.
// Usage: node evidence_webcache.js <repo> read <json: what the maker is asked for> [file to write it to]
//        node evidence_webcache.js <repo> damaged <json>     cut short and scrambled copies: nothing may hang or crash
const fs = require("fs"), path = require("path");
const [root, what, asked, to] = process.argv.slice(2);
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
global.window = {};
for (const name of ["srum.js", "browser.js", "srum.make.js"]) require(path.join(root, "docs", "evidence", name));
const reader = (kind) => new Function("return (" + window.TRAWL_READERS[kind].toString() + ")()")();
const srum = reader("srum"), browser = reader("browser"), made = window.TRAWL_MAKERS.srum().webcache(JSON.parse(fs.readFileSync(asked, "utf8")));
const where = { path: "C/Users/j.example/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat", folder: "Users\\j.example\\AppData\\Local\\Microsoft\\Windows\\WebCache", name: "WebCacheV01.dat", user: "j.example", ese: srum.database };
const all = (bytes) => {
  const open = browser.look(bytes, where);
  if (!open) return null;
  const first = open.view({}), views = { "": first };
  for (const b of first.branches) views[b.at] = open.view({ at: b.at });
  return views;
};
let out;
if (what === "read") {
  if (to) fs.writeFileSync(to, made);
  const views = all(made), found = browser.look(made, where).view({ at: "pages", q: "bing", sort: "url", desc: false, filters: { app: ["Internet Explorer"] } });
  out = { result: browser.read(made, where), views, found, lost: browser.look(made, where).view({ at: "tables/CookieEntryEx_3" }).at, without: browser.read(made, { ...where, ese: undefined }) };
} else {
  let seed = 4711, slowest = 0, read = 0;
  const random = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return Math.floor((seed / 4294967296) * n); }, bad = [];
  for (let i = 0; i < 160; i++) {
    const b = i % 2 ? made.slice(0, random(made.length)) : made.slice();
    if (!(i % 2)) for (let k = 0; k < 60; k++) b[8192 + random(b.length - 8192)] = random(256);
    const start = performance.now();
    try { const r = browser.read(b, where); all(b); if (r) { read++; for (const e of r.events) if (!Number.isInteger(e.t) || /undefined|NaN/.test(JSON.stringify(e))) bad.push(JSON.stringify(e)); } } catch (e) { if (e.constructor !== Error) bad.push(String(e.stack)); }
    slowest = Math.max(slowest, performance.now() - start);
  }
  out = { read, slowest, bad: bad.slice(0, 5) };
}
process.stdout.write(JSON.stringify(out), () => process.exit(0));
