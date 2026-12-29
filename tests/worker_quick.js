// The quick ways in the worker and the readers, held against the plain ones they stand for: node worker_quick.js <repo>
// Prints what differs, which should be nothing, and how much was tried.
"use strict";
const fs = require("fs"), path = require("path"), root = process.argv[2];
global.window = {}; global.self = global;
for (const n of ["patterns.js", "worker.js"]) require(path.join(root, "docs", n));
for (const n of ["linux", "text", "nas"]) require(path.join(root, "docs/evidence", n + ".js"));

// One of our functions as it stands, which also hands over what it has inside by those names, from just before ``at``.
function inside(f, at, names) {
  const s = String(f), cut = at ? s.indexOf(at) : s.lastIndexOf("}");
  if (cut < 0) throw new Error("not there: " + at);
  new Function("return (" + s.slice(0, cut) + "\n;globalThis.given = { " + names + " };\n" + s.slice(cut) + ")()")();
  return global.given;
}
const out = { differ: [], tried: {} }, differ = (what) => { if (out.differ.length < 20) out.differ.push(what); };

// ---- names: every path that is written down anywhere in the tests, as the worker asks for it
const paths = new Set(["", "log", "var\\log\\messages"]);
for (const file of fs.readdirSync(path.join(root, "tests"))) if (/\.(?:js|py)$/.test(file)) {
  for (const m of fs.readFileSync(path.join(root, "tests", file), "utf8").matchAll(/(["'`])((?:(?!\1)[^\n]){3,200})\1/g)) {
    if (!/[\\/]/.test(m[2]) || /[\s<>|]{2}/.test(m[2])) continue;
    const at = m[2].replace(/\\\\/g, "\\").replace(/\//g, "\\").toLowerCase();
    for (const p of [at, at + ".gz", at.replace(/^c\\/, ""), at.split("\\").slice(-2).join("\\")]) paths.add(p);
  }
}
out.tried.paths = paths.size;

const { anyOf, LATER, laterOf, written, yearOf, rulesFor, begin } = inside(window.JEB_WORKER, "", "anyOf, LATER, laterOf, written, yearOf, rulesFor, begin: (rules) => { setRules(rules); L = newListing(); return [A, L]; }");
// Joined into one expression, a part with a flag of its own would lose it.
for (const [kind, rx] of LATER) if (rx.source !== undefined && rx.flags) differ("flags on " + kind);
let hits = 0;
for (const p of paths) {
  const plain = (LATER.find(([, rx]) => rx.test(p)) || [""])[0];
  if (plain) hits++;
  if (laterOf(p) !== plain) differ(`the kind of ${p}: ${laterOf(p)}, not ${plain}`);
}
out.tried.kinds = hits;

// The rules' folders, and a few expressions that would be cut in the wrong place by somebody who does not count brackets.
const wheres = [...new Set(window.JEB_RULES.artefacts.rules.map((r) => r.where).filter(Boolean)), "(?:^|\\\\)a(?:b|c)|(?:^|\\\\)d$", "x[|(]y|z\\|(?:^|\\\\)w", "[\\]|]q"];
const each = wheres.map((w) => new RegExp(w)), any = anyOf(wheres), folders = [...paths, "a|y", "x(y", "x|y", "z|w", "]q", "|q", "abc\\ac", "ad"];
hits = 0;
for (const p of folders) { const plain = each.some((rx) => rx.test(p)); if (plain) hits++; if (any.test(p) !== plain) differ("a rule's folder: " + p); }
for (let i = 0; i < wheres.length; i++) { const one = anyOf([wheres[i]]); for (const p of folders) if (one.test(p) !== each[i].test(p)) { differ(`${wheres[i].slice(0, 80)} on ${p}`); break; } }
if (anyOf([]).test("")) differ("no expressions at all is not none");
out.tried.folders = hits;

// The rules a name in a folder could be about, for a folder the file list does not have: asked of every rule by itself, asked for the first time, and kept.
{
  const [A, L] = begin(window.JEB_RULES), told = (hits) => [...(hits || [])].sort((a, b) => a - b).join(" "), names = ["a.exe", "a.ps1", "web.config", "readme.txt"];
  hits = 0;
  for (const p of folders) {
    const placed = A.rules.map((r, i) => i).filter((i) => A.rules[i].whereRx && A.rules[i].whereRx.test(p) && (A.rules[i].check !== "copy" || A.nested.test(p)));
    for (const name of names) {
      const first = told(rulesFor(-1, p, name)), kept = told(rulesFor(-1, p, name)), here = L.hereBy.get(p);
      if (first) hits++;
      if (first !== kept || !here || [...here].join(" ") !== placed.join(" ")) differ(`the rules for ${name} in ${p}: ${first}, then ${kept}; its folder has ${placed.join(" ")}`);
    }
  }
  out.tried.kept = hits;
}

for (const [name, list, names] of [["linux", "ROUTES", "NIX"], ["text", "ROUTES", ""], ["nas", "KNOWN", ""]]) {
  const got = inside(window.TRAWL_READERS[name], "const ANY = ", `routes: ${list}${names ? ", " + names : ""}`), all = got.routes.map((r) => (Array.isArray(r) ? r[0] : r));
  const R = new Function("return (" + window.TRAWL_READERS[name] + ")()")();
  for (const rx of all) {
    if (rx.flags) differ(`${name}: flags on ${rx.source.slice(0, 60)}`);
    if (!got.NIX || !rx.source.startsWith(got.NIX)) continue;
    // What NIX was taken off has to have had it in front of every part.
    let depth = 0;
    for (let i = 0; i < rx.source.length; i++) {
      const c = rx.source[i];
      if (c === "\\") i++; else if (c === "[") { while (rx.source[++i] !== "]") if (rx.source[i] === "\\") i++; } else if (c === "(") depth++; else if (c === ")") depth--;
      else if (c === "|" && !depth && !rx.source.startsWith(got.NIX, i + 1)) differ(`${name}: a part without NIX in ${rx.source.slice(0, 80)}`);
    }
  }
  hits = 0;
  for (const p of paths) {
    const at = name === "nas" ? p.replace(/\.(?:gz|bz2|xz)$/, "") : p, plain = all.some((rx) => rx.test(at));
    if (plain) hits++;
    if (R.knows(p) !== plain) differ(`${name} and ${p}`);
  }
  out.tried[name] = hits;
}

// ---- times
const iso = (s) => new Date(s * 1000).toISOString().slice(0, 19).replace("T", " ");
const times = [0, 1, 59, 60, 3599, 3600, 86399, 86400, 951782399, 951782400, 1709164800, 1773133200.75, 4102444800, 253402300799, 253402300800, -1, -86401];
for (let i = 0; i < 40000; i++) times.push((i * 7919 * 104729) % 4102444800);
for (const s of times) if (written(s) !== iso(s)) differ(`${s} written as ${written(s)}`);
out.tried.times = times.length;
for (const [said, year] of [["2024-03-13 22:02:11", 2024], ["1601-01-01 00:00:00", 1601], ["2024/03/13", 2024], ["13/03/2024 22:02", 2024], ["1-2-2024", 2024], ["", 0], ["20x4-01-01", 0], ["3024-01-01", 0], ["0999-01-01", 0], ["not-a date", 0]]) if (yearOf(said) !== year) differ(`the year of "${said}": ${yearOf(said)}`);
// The Linux reader keeps the last day it saw. A day that does not exist, or a second that is the next day's, has to be no time as before.
const { time } = inside(window.TRAWL_READERS.linux, "const ANY = ", "time"), plainly = (y, mo, d, h, mi, s) => {
  const t = Date.UTC(+y, mo - 1, +d, +h, +mi, +(s || 0)) / 1000, back = new Date(t * 1000);
  return +y >= 1980 && +y < 2100 && back.getUTCMonth() === mo - 1 && back.getUTCDate() === +d && +h < 24 && +mi < 60 && +(s || 0) < 61 ? t : 0;
};
let clocks = 0;
for (const y of ["1979", 1980, "2023", 2024, 2099, 2100]) for (const mo of [1, 2, 6, 12]) for (const d of ["1", 1, "28", 29, 30, "31", 32]) for (const [h, mi, s] of [["00", "00", "00"], [0, 0, 0], ["23", "59", "59"], ["23", "59", "60"], [12, 30, 60], [12, 59, 60], [24, 0, 0], [12, 60, 0], [12, 0, 61], ["7", "05", undefined], ["00", "00", "00"]]) {
  clocks++;
  if (time(y, mo, d, h, mi, s) !== plainly(y, mo, d, h, mi, s)) differ(`${[y, mo, d, h, mi, s].join(" ")}: ${time(y, mo, d, h, mi, s)}, not ${plainly(y, mo, d, h, mi, s)}`);
}
out.tried.clocks = clocks;

process.stdout.write(JSON.stringify(out), () => process.exit(0));
