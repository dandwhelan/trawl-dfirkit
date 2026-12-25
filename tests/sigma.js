// Runs docs/sigma.js in Node for tests/test_sigma.py: the jobs come in as JSON and the answers go out.
"use strict";
const path = require("path"), fs = require("fs");
const [root] = process.argv.slice(2);

global.window = global;
require(path.join(root, "docs", "sigma.js"));
require(path.join(root, "docs", "evidence", "evtx.js"));
require(path.join(root, "docs", "evidence", "evtx.make.js"));
// As the worker gets them: from their text alone.
const make = (f) => new Function("return (" + f.toString() + ")()")();
const S = make(window.TRAWL_SIGMA), reader = make(window.TRAWL_READERS.evtx), maker = make(window.TRAWL_MAKERS.evtx);

const jobs = {
  yaml: (j) => ({ docs: S.yaml(j.text) }),
  read: (j) => {
    const r = S.read(j.name || "rules.yml", j.text);
    return { rules: r.rules.map(({ detect, ...rest }) => rest), skipped: r.skipped };
  },
  // rules: the text of each file. events: what see() is given. log: events to write as a real log and read back.
  run: (j) => {
    const rules = [], skipped = [];
    j.rules.forEach((text, i) => { const r = S.read("r" + i + ".yml", text); rules.push(...r.rules); skipped.push(...r.skipped); });
    let clock = 0;
    const c = S.compile(rules, j.tick ? { now: () => (clock += j.tick), budget: j.budget } : undefined);
    const seen = [];
    if (j.log) reader.read(maker.log(j.log), { name: "made.evtx" }, (e) => seen.push(c.see(e).map((i) => rules[i].title)));
    for (const e of j.events || []) seen.push(c.see(e).map((i) => rules[i].title));
    return { seen, stats: c.stats(), skipped, wants: (j.wants || []).map(([channel, id]) => c.wants(channel, id)) };
  },
  regex: (j) => j.cases.map(([source, flags, text]) => {
    try { return S.regex(source, flags).test(text); } catch (e) { return e.why || "threw " + e.message; }
  }),
  // The engine's regular expressions against the browser's own, on small made-up patterns.
  regexes: (j) => {
    let seed = j.seed;
    const rnd = (n) => (seed = (seed * 48271) % 2147483647) % n;
    const atoms = ["a", "b", "A", " ", "\\d", "\\w", "\\s", "\\b", "\\B", "[ab]", "[^a]", "[a-c1]", ".", "^", "$", "\\.", "-", "1", "\\\\", "[\\s\\d]", "é", "É"];
    const atom = (d) => (d < 2 && rnd(5) === 0 ? (rnd(2) ? "(" : "(?:") + pattern(d + 1) + ")" : atoms[rnd(atoms.length)]);
    const quant = ["", "", "", "*", "+", "?", "*?", "{2}", "{1,3}", "{2,}", "{0,2}"];
    const part = (d) => { let s = ""; for (let i = rnd(4) + 1; i; i--) { const a = atom(d); s += a + (/^(\^|\$|\\b|\\B)$/.test(a) || a[0] === "(" ? "" : quant[rnd(quant.length)]); } return s; };
    const pattern = (d) => { let s = part(d); while (rnd(5) === 0) s += "|" + part(d); return s; };
    const letters = ["a", "b", "c", "A", "B", "1", "2", " ", "\n", ".", "-", "\\", "é", "É", "_"];
    const text = () => { let s = ""; for (let i = rnd(14); i; i--) s += letters[rnd(letters.length)]; return s; };
    const different = [];
    let compared = 0;
    for (let i = 0; i < j.patterns; i++) {
      const p = pattern(0), flags = ["", "i", "m", "s", "im", "is"][rnd(6)];
      let theirs;
      try { theirs = new RegExp(p, flags); } catch (e) { continue; }
      const ours = S.regex(p, flags);
      for (let k = 0; k < 8; k++) {
        let t = text();
        if (t.endsWith("\n") && !flags.includes("m")) t = t.slice(0, -1) + "a"; // $ before a last line break is PCRE's, not the browser's
        const want = theirs.test(t);
        compared++;
        if (ours.test(t) !== want || (want && ours.needs && !ours.needs.some((x) => t.toLowerCase().includes(x)))) different.push([p, flags, t]);
      }
    }
    return { compared, different: different.slice(0, 10) };
  },
  // Cut and changed rule files and events: nothing may throw, and every refusal says why.
  fuzz: (j) => {
    let seed = j.seed;
    const rnd = (n) => (seed = (seed * 48271) % 2147483647) % n;
    const bits = ["\t", "  ", "- ", ": ", "|", ">", "'", "\"", "[", "]", "{", "}", "&a", "*a", "!x", "#", "\n", "\\", "%", "?", "null", "---\n", "...", "__proto__: 1", "constructor", "|all", "|re", "(", ")", " not ", " and ", "1 of ", "*", "\0", "\ud800", "99999999999", "|windash", "|base64offset", "|cidr", "|fieldref", "|lt", "(a+)+", "{999999}", "toString"];
    const change = (s) => {
      for (let i = rnd(6) + 1; i; i--) {
        const at = rnd(s.length + 1), how = rnd(4);
        s = how === 0 ? s.slice(0, at) : how === 1 ? s.slice(0, at) + bits[rnd(bits.length)] + s.slice(at) : how === 2 ? s.slice(0, at) + s.slice(at + rnd(30) + 1) : s.slice(0, at) + s.slice(rnd(s.length + 1));
        s = s.slice(0, 5000);
      }
      return s;
    };
    const odd = [];
    for (let n = 0; n < j.times; n++) {
      const text = n % 20 === 0 ? Array.from({ length: rnd(500) }, () => bits[rnd(bits.length)]).join("") : change(j.text);
      try {
        const r = S.read("f.yml", text);
        for (const s of r.skipped) if (!s.why || /could not be read\.$/.test(s.why)) odd.push([s.why, text]);
        const c = S.compile(r.rules);
        const values = [];
        for (let i = 0; i < 6; i++) values.push([null, "__proto__", "constructor", "Image", "CommandLine", "EventID"][rnd(6)], change("C:\\Windows\\a.exe -x 10.0.0.1"));
        c.see({ id: 1, channel: "Microsoft-Windows-Sysmon/Operational", provider: "p", values });
        for (const s of c.stats()) if (/could not be run/.test(s.why)) odd.push([s.why, text]);
      } catch (e) { odd.push([String(e.stack), text]); }
    }
    return { odd: odd.slice(0, 5) };
  },
};

const out = JSON.parse(fs.readFileSync(0, "utf8")).map((j) => jobs[j.do](j));
process.stdout.write(JSON.stringify(out), () => process.exit(0));
