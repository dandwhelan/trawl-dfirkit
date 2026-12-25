// Sigma rules (https://sigmahq.io): reads a person's own rule files and runs them over Windows events.
//
// The page puts this one function's text into the worker, so everything it needs is inside it: no DOM, no
// network, no eval, and nothing made into code. A rule file and a log are both text that anybody can write.
//
//   const S = TRAWL_SIGMA();
//   S.read(name, text)    { rules, skipped: [{ name, title, id, why, kind }] }. One file can hold several rules.
//   S.compile(rules)      { see(event) -> [places in rules that it matches], wants(channel, id), stats() }
//   S.yaml(text)          the documents of a YAML file
//
// An event is what the event log reader (docs/evidence/evtx.js) gives its last function:
// { provider, id, channel, computer, sid, level, values: [name or null, value, ...] }.
//
// A rule is run whole or not at all. What is not understood is never left out of a rule: the rule is skipped,
// and says why. A rule that ran and found nothing is told apart from one that could not have matched because
// the case has no such log, or its events do not record the fields the rule asks about (stats()).
(function (root) {
  "use strict";
  function sigma() {
    // ---- bounds, so that no file can fill the memory or hang the tab
    const MOST = { file: 2000000, depth: 32, docs: 2000, rules: 10000, values: 20000, allValues: 600000, value: 8192,
      names: 200, condition: 4000, nest: 60, wild: 1000, regex: 4000, states: 3000, repeat: 1000, table: 60000000, text: 131072, budget: 10000 };
    const number = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    class Skip extends Error {
      constructor(why, kind) { super(why); this.why = why; this.kind = kind || "unknown"; }
    }
    const SLOW = {}; // thrown when a rule's time is up
    const none = () => Object.create(null); // a map with no prototype: "__proto__" is a key like any other

    // ---- YAML: what Sigma files use, read as YAML 1.2 reads it. Anything else is refused, never guessed.

    // A value that is not text (a number, true, false, null) keeps the way it was written: Sigma compares text.
    class Scalar {
      constructor(value, raw) { this.value = value; this.raw = raw; }
      toJSON() { return this.value; }
    }
    function resolve(raw) {
      if (/^(?:|~|null|Null|NULL)$/.test(raw)) return new Scalar(null, raw);
      if (/^(?:true|True|TRUE)$/.test(raw)) return new Scalar(true, raw);
      if (/^(?:false|False|FALSE)$/.test(raw)) return new Scalar(false, raw);
      if (/^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$/.test(raw)) return new Scalar(/^0o/.test(raw) ? parseInt(raw.slice(2), 8) : Number(raw), raw);
      if (/^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$/.test(raw)) return new Scalar(Number(raw), raw);
      if (/^[-+]?\.(?:inf|Inf|INF)$/.test(raw)) return new Scalar(raw[0] === "-" ? -Infinity : Infinity, raw);
      if (/^\.(?:nan|NaN|NAN)$/.test(raw)) return new Scalar(NaN, raw);
      return raw;
    }
    const ESCAPES = { 0: "\0", a: "\x07", b: "\b", t: "\t", "\t": "\t", n: "\n", v: "\v", f: "\f", r: "\r", e: "\x1b", " ": " ", "\"": "\"", "/": "/", "\\": "\\", N: "\x85", _: "\xa0", L: "\u2028", P: "\u2029" };

    function yaml(text) {
      let src = String(text);
      if (src.length > MOST.file) throw new Skip("The file is larger than " + number(MOST.file) + " letters.", "limit");
      if (src.charCodeAt(0) === 0xfeff) src = src.slice(1);
      if (/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(src)) throw new Skip("Not valid YAML: the file has control characters in it. Is it text?", "yaml");
      const lines = src.split(/\r\n|\r|\n/);
      const ended = lines.length > 1 && lines[lines.length - 1] === ""; // the file ends with a line break
      if (ended) lines.pop();
      let y = 0, x = 0; // the line and the column that are next
      const fail = (why, at) => { throw new Skip("Not valid YAML, or a part of YAML that is not read here: " + why + " (line " + ((at === undefined ? y : at) + 1) + ").", "yaml"); };
      const line = () => lines[y] || "";
      const marker = () => x === 0 && /^(?:---|\.\.\.)(?:[ \t]|$)/.test(line());
      const blank = (c) => c === undefined || c === "" || c === " " || c === "\t";
      // Past spaces, comments and empty lines, to what comes next. Its column, or -1 at the end of a document.
      function next() {
        while (y < lines.length) {
          const l = line(), from = x;
          while (l[x] === " " || l[x] === "\t") x++;
          if (x >= l.length || (l[x] === "#" && (x === 0 || blank(l[x - 1])))) { y++; x = 0; continue; }
          if (from === 0 && l.slice(0, x).includes("\t")) fail("a tab is used to indent");
          return marker() ? -1 : x;
        }
        return -1;
      }
      // Nothing more on this line but a comment.
      function rest() {
        const l = line();
        while (l[x] === " " || l[x] === "\t") x++;
        if (x < l.length && !(l[x] === "#" && blank(l[x - 1]))) fail("there is something after a value");
        y++; x = 0;
      }
      const atEnd = () => { const l = line(); let i = x; while (l[i] === " " || l[i] === "\t") i++; return i >= l.length || (l[i] === "#" && blank(l[i - 1])); };

      function refuse(c) {
        if (c === "&") fail("an anchor (&)");
        if (c === "*") fail("an alias (*)");
        if (c === "!") fail("a tag (!)");
        if (c === "%") fail("a directive or a value that starts with %");
        if (c === "@" || c === "`" || c === ",") fail("a value cannot start with " + c);
      }

      // "..." or '...', which may run over several lines.
      function quoted() {
        const q = line()[x++], began = y;
        let out = "", keep = 0; // what may not be trimmed from the end of a line
        for (;;) {
          const l = line();
          if (x >= l.length) {
            // A line break inside quotes is a space, and each empty line after it is a line break.
            let end = out.length;
            while (end > keep && (out[end - 1] === " " || out[end - 1] === "\t")) end--;
            out = out.slice(0, end);
            let empty = 0;
            for (;;) {
              y++; x = 0;
              if (y >= lines.length || marker()) fail("a quoted value is never closed", began);
              const n = line();
              while (n[x] === " " || n[x] === "\t") x++;
              if (x < n.length) break;
              empty++;
            }
            out += empty ? "\n".repeat(empty) : " ";
            keep = out.length;
            continue;
          }
          const c = l[x++];
          if (c === q) {
            if (q === "'" && l[x] === "'") { out += "'"; x++; continue; }
            return out;
          }
          if (c === "\\" && q === "\"") {
            if (x >= l.length) { // the line goes on with no space
              for (;;) {
                y++; x = 0;
                if (y >= lines.length || marker()) fail("a quoted value is never closed", began);
                const n = line();
                while (n[x] === " " || n[x] === "\t") x++;
                if (x < n.length) break;
                out += "\n";
              }
              keep = out.length;
              continue;
            }
            const e = l[x++];
            const digits = e === "x" ? 2 : e === "u" ? 4 : e === "U" ? 8 : 0;
            if (digits) {
              const hex = l.slice(x, x + digits);
              if (hex.length !== digits || !/^[0-9a-fA-F]+$/.test(hex) || parseInt(hex, 16) > 0x10ffff) fail("a broken \\" + e + " escape");
              out += String.fromCodePoint(parseInt(hex, 16));
              x += digits;
            } else if (Object.prototype.hasOwnProperty.call(ESCAPES, e)) out += ESCAPES[e];
            else fail("an escape that YAML does not have, \\" + e);
            keep = out.length;
            continue;
          }
          out += c;
        }
      }

      // | and > blocks. parent is the column of what they belong to.
      function block(parent) {
        const l = line(), folded = l[x++] === ">";
        let chomp = "", width = 0;
        for (let i = 0; i < 2; i++) {
          if ((l[x] === "+" || l[x] === "-") && !chomp) chomp = l[x++];
          else if (l[x] >= "1" && l[x] <= "9" && !width) width = +l[x++];
        }
        if (x < l.length && !blank(l[x])) fail("a broken | or > header");
        rest();
        const body = [];
        let indent = width ? Math.max(parent, 0) + width : -1, widest = 0;
        for (; y < lines.length; y++) {
          const n = lines[y];
          let s = 0;
          while (n[s] === " ") s++;
          if (s === n.length) { // only spaces
            if (indent >= 0 && s > indent) body.push(n.slice(indent));
            else { body.push(""); widest = Math.max(widest, s); }
            continue;
          }
          if (indent < 0) {
            if (s <= parent) break;
            if (widest > s) fail("the first lines of a block are indented more than the rest");
            indent = s;
          }
          if (s < indent || (s === 0 && /^(?:---|\.\.\.)(?:[ \t]|$)/.test(n))) break;
          body.push(n.slice(indent));
        }
        x = 0;
        let last = body.length;
        while (last > 0 && body[last - 1] === "") last--;
        const trailing = body.length - last, broken = y < lines.length || ended || trailing > 0;
        let out = "";
        if (!folded) out = body.slice(0, last).join("\n");
        else {
          let before = null, empty = 0;
          for (let i = 0; i < last; i++) {
            const n = body[i];
            if (n === "") { empty++; continue; }
            const more = n[0] === " " || n[0] === "\t";
            if (before === null) out += "\n".repeat(empty);
            else if (!more && !before) out += empty ? "\n".repeat(empty) : " ";
            else out += "\n".repeat(empty + 1);
            out += n;
            before = more;
            empty = 0;
          }
        }
        if (chomp === "-") return out;
        if (!last) return chomp === "+" ? "\n".repeat(trailing) : "";
        if (!broken) return out;
        return out + (chomp === "+" ? "\n".repeat(trailing + 1) : "\n");
      }

      // Where a plain value or key on this line ends: at ": " (a key), a comment or the line's end.
      function plainEnd(l, from, flow) {
        for (let i = from; i < l.length; i++) {
          const c = l[i];
          if (c === ":" && (blank(l[i + 1]) || (flow && ",[]{}".includes(l[i + 1])))) return i;
          if (c === "#" && blank(l[i - 1]) && i > from) return i;
          if (flow && ",[]{}".includes(c)) return i;
        }
        return l.length;
      }
      // A plain value. It goes on over lines indented more than parent.
      function plain(parent) {
        const c = line()[x];
        refuse(c);
        if ("]{}#|>".includes(c) || ((c === "-" || c === "?" || c === ":") && blank(line()[x + 1]))) fail("a value cannot start with " + c);
        let end = plainEnd(line(), x, false);
        if (line()[end] === ":") fail("a \": \" inside a value that has no quotes");
        let out = line().slice(x, end).trimEnd();
        const comment = line()[end] === "#";
        y++; x = 0;
        if (comment) return out;
        for (;;) {
          let at = y, empty = 0;
          while (at < lines.length && /^[ \t]*$/.test(lines[at])) { at++; empty++; }
          if (at >= lines.length) break;
          const n = lines[at];
          let s = 0;
          while (n[s] === " ") s++;
          if (s <= parent || /^(?:---|\.\.\.)(?:[ \t]|$)/.test(n)) break;
          while (n[s] === " " || n[s] === "\t") s++;
          if (n[s] === "#") break;
          end = plainEnd(n, s, false);
          if (n[end] === ":") fail("a \": \" inside a value that has no quotes", at);
          out += (empty ? "\n".repeat(empty) : " ") + n.slice(s, end).trimEnd();
          y = at + 1;
          if (n[end] === "#") break;
        }
        return out;
      }

      // [a, b] and {a: b}
      function flow(depth) {
        if (depth > MOST.depth) fail("too many levels inside one another");
        const open = line()[x++], map = open === "{", close = map ? "}" : "]", out = map ? none() : [];
        const space = () => { if (next() === -1 || y >= lines.length) fail("a list or map in brackets is never closed"); };
        const item = () => {
          const c = line()[x];
          if (c === "[" || c === "{") return flow(depth + 1);
          if (c === "\"" || c === "'") return quoted();
          refuse(c);
          if ("]}#|>:".includes(c) || ((c === "-" || c === "?") && blank(line()[x + 1]))) fail("something is missing inside brackets");
          const end = plainEnd(line(), x, true), raw = line().slice(x, end).trimEnd();
          x = end;
          return resolve(raw);
        };
        for (;;) {
          space();
          if (line()[x] === close) { x++; return out; }
          if (map) {
            if (line()[x] === "[" || line()[x] === "{") fail("a list or a map used as a key");
            const k = item();
            const key = k instanceof Scalar ? k.raw : k;
            space();
            let value = new Scalar(null, "");
            if (line()[x] === ":") {
              x++;
              space();
              if (line()[x] !== "," && line()[x] !== close) value = item();
            }
            if (key in out) fail("the key " + key.slice(0, 40) + " is there twice");
            out[key] = value;
          } else out.push(item());
          space();
          if (line()[x] === ",") x++;
          else if (line()[x] !== close) fail("a comma or " + close + " is missing");
        }
      }

      // Is a "key:" next on this line? Gives the key and leaves x after the colon, or gives null.
      function key() {
        const l = line(), c = l[x];
        if (c === "\"" || c === "'") {
          const wasX = x, wasY = y;
          const k = quoted();
          if (y === wasY) {
            let i = x;
            while (l[i] === " " || l[i] === "\t") i++;
            if (l[i] === ":" && blank(l[i + 1])) { x = i + 1; return k; }
          }
          x = wasX; y = wasY;
          return null;
        }
        if (c === "[" || c === "{" || c === "|" || c === ">") return null;
        if (c === "?" && blank(l[x + 1])) fail("a ? key");
        const end = plainEnd(l, x, false);
        if (l[end] !== ":") return null;
        refuse(c);
        const k = l.slice(x, end).trimEnd();
        if (!k || c === "#") fail("a key is missing");
        x = end + 1;
        return k;
      }
      const dash = () => line()[x] === "-" && blank(line()[x + 1]);

      // A value that starts on this line, after "key:" or "- ". parent is that map's or list's column.
      function inline(parent, depth) {
        const c = line()[x];
        if (c === "|" || c === ">") return block(parent);
        if (c === "\"" || c === "'") { const v = quoted(); rest(); return v; }
        if (c === "[" || c === "{") { const v = flow(depth); rest(); return v; }
        return resolve(plain(parent));
      }

      // What starts here, at this column. parent is the column of the map or list it is in.
      function node(parent, depth) {
        if (depth > MOST.depth) fail("too many levels inside one another");
        const column = x;
        if (dash()) return sequence(column, depth);
        const began = y, k = key();
        if (k !== null) return mapping(column, k, began, depth);
        return inline(parent, depth);
      }
      // After "key:" or "-" with nothing else on the line: what is indented under it, or nothing.
      function under(column, depth, dashes) {
        rest();
        const at = next();
        if (at > column) return node(column, depth + 1);
        if (dashes && at === column && dash()) return sequence(column, depth + 1);
        return new Scalar(null, "");
      }
      function sequence(column, depth) {
        const out = [];
        for (;;) {
          x++; // the dash
          if (atEnd()) out.push(under(column, depth, false));
          else {
            const from = x;
            while (line()[x] === " " || line()[x] === "\t") x++;
            const nested = dash(), was = y, at = x, k = key();
            if (k !== null || nested) {
              if (line().slice(from, at).includes("\t")) fail("a tab is used to indent");
              x = at; y = was;
              out.push(node(column, depth + 1));
            } else out.push(inline(column, depth + 1));
          }
          const at = next();
          if (at === column && dash()) continue;
          if (at > column) fail("a line is indented more than it should be");
          return out;
        }
      }
      function mapping(column, first, began, depth) {
        const out = none();
        let k = first;
        for (;;) {
          if (k in out) fail("the key " + k.slice(0, 40) + " is there twice", began);
          if (k === "<<") fail("a merge key (<<)", began);
          let value;
          if (atEnd()) value = under(column, depth, true);
          else {
            while (line()[x] === " " || line()[x] === "\t") x++;
            if (dash()) fail("a list cannot start on the line of its key");
            value = inline(column, depth + 1);
          }
          out[k] = value;
          const at = next();
          if (at > column) fail("a line is indented more than it should be");
          if (at !== column) return out;
          began = y;
          k = key();
          if (k === null) { if (dash()) return out; fail("a key and a colon are expected"); }
        }
      }

      const docs = [];
      let opened = false; // "---" was read and its document has not been added yet
      for (;;) {
        const at = next();
        if (y >= lines.length) break;
        if (at === -1) {
          const end = line().startsWith("...");
          x = 3;
          rest();
          if (opened) docs.push(new Scalar(null, ""));
          opened = !end;
          continue;
        }
        if (at === 0 && line()[0] === "%") fail("a directive");
        docs.push(node(-1, 0));
        opened = false;
        if (docs.length > MOST.docs) throw new Skip("The file holds more than " + number(MOST.docs) + " documents.", "limit");
        const after = next();
        if (y < lines.length && after !== -1) fail("a line is indented less than it should be, or a second value follows the first");
      }
      if (opened) docs.push(new Scalar(null, ""));
      return docs;
    }

    // ---- regular expressions
    //
    // Trawl's own, not the browser's: the browser's can take longer than the age of the universe on a pattern
    // such as (a+)+b and cannot be stopped. This one looks at each letter once, whatever the pattern, so it
    // needs no list of dangerous shapes. It has what Sigma asks for: . ^ $ * + ? {n,m} [..] | ( ), the
    // escapes \d \w \s \b and the flags i, m and s. What it does not have is refused, never left out.

    const DIGIT = [[48, 57]], WORD = [[48, 57], [65, 90], [95, 95], [97, 122]];
    const SPACE = [[9, 13], [32, 32], [133, 133], [160, 160], [5760, 5760], [8192, 8202], [8232, 8233], [8239, 8239], [8287, 8287], [12288, 12288], [65279, 65279]];
    const isWord = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || c === 95 || (c >= 97 && c <= 122);
    const CHAR = 0, SPLIT = 1, ASSERT = 2, MATCH = 3;

    function regex(source, flags) {
      const bad = (why) => { throw new Skip("The regular expression " + why + ".", "regex"); };
      if (source.length > MOST.regex) bad("is longer than " + number(MOST.regex) + " letters");
      const f = { i: flags.includes("i"), m: flags.includes("m"), s: flags.includes("s") };
      let p = 0, depth = 0, anchors = 0;

      const set = (ranges, negate, fold) => ({ t: "set", ranges, negate, fold });
      const single = (c) => set([[c, c]], false, f.i);
      // \x41, \u0041, \x{41}
      function hex(n) {
        let h;
        if (source[p] === "{") {
          const end = source.indexOf("}", p);
          h = end < 0 ? "" : source.slice(p + 1, end);
          p = end + 1;
        } else { h = source.slice(p, p + n); p += n; if (h.length !== n) h = ""; }
        const v = /^[0-9a-fA-F]{1,6}$/.test(h) ? parseInt(h, 16) : -1;
        if (v < 0 || v > 0xffff) bad("has a character number that is not read here");
        return v;
      }
      // What follows a backslash: a number (one character), or a set.
      function escape(inSet) {
        if (p >= source.length) bad("ends with a single backslash");
        const c = source[p++];
        const ch = c.charCodeAt(0);
        if (c === "d" || c === "D") return { ranges: DIGIT, negate: c === "D" };
        if (c === "w" || c === "W") return { ranges: WORD, negate: c === "W" };
        if (c === "s" || c === "S") return { ranges: SPACE, negate: c === "S" };
        if (c === "t") return 9;
        if (c === "n") return 10;
        if (c === "r") return 13;
        if (c === "f") return 12;
        if (c === "v") return 11;
        if (c === "0" && !/[0-7]/.test(source[p] || "")) return 0;
        if (c === "x") return hex(2);
        if (c === "u") return hex(4);
        if (inSet && c === "b") return 8;
        if (/[0-9]/.test(c)) bad("refers back to an earlier group (\\" + c + "), which Trawl's regular expressions cannot do");
        if (/[a-zA-Z]/.test(c)) bad("uses \\" + c + ", which is not read here");
        return ch;
      }
      function klass() {
        const ranges = [], more = [];
        let negate = false;
        if (source[p] === "^") { negate = true; p++; }
        for (let first = true; ; first = false) {
          if (p >= source.length) bad("has a [ that is never closed");
          let c = source[p];
          if (c === "]" && !first) { p++; break; }
          if (c === "[" && /^\[[:.=]/.test(source.slice(p, p + 2))) bad("uses a class such as [:alpha:], which is not read here");
          p++;
          const low = c === "\\" ? escape(true) : c.charCodeAt(0);
          if (typeof low !== "number") { more.push(low); continue; }
          if (source[p] === "-" && p + 1 < source.length && source[p + 1] !== "]") {
            p++;
            c = source[p++];
            const high = c === "\\" ? escape(true) : c.charCodeAt(0);
            if (typeof high !== "number" || high < low) bad("has a range in [ ] that goes the wrong way");
            ranges.push([low, high]);
          } else ranges.push([low, low]);
        }
        return { t: "set", ranges, negate, fold: f.i, more };
      }
      function atom() {
        const c = source[p++];
        if (c === ".") return { t: "set", ranges: f.s ? [] : [[10, 10]], negate: true, fold: false };
        if (c === "[") return klass();
        if (c === "^") { anchors++; return { t: "assert", kind: f.m ? "line" : "start" }; }
        if (c === "$") return { t: "assert", kind: f.m ? "lineEnd" : "end" };
        if (c === "*" || c === "+" || c === "?") bad("has " + c + " with nothing to repeat");
        if (c === "(") {
          if (++depth > MOST.nest) bad("has too many groups inside one another");
          const was = { i: f.i, m: f.m, s: f.s };
          if (source[p] === "?") {
            p++;
            const m = /^(?::|<[A-Za-z_]\w*>|P<[A-Za-z_]\w*>)/.exec(source.slice(p, p + 64));
            if (m) p += m[0].length;
            else {
              const fm = /^([ims]*)(?:-([ims]+))?([:)])/.exec(source.slice(p, p + 16));
              if (!fm || !(fm[1] || fm[2])) bad("uses (?" + (source[p] || "") + (source[p] === "<" ? source[p + 1] || "" : "") + ", such as a lookahead, which Trawl's regular expressions cannot do");
              p += fm[0].length;
              for (const k of fm[1]) f[k] = true;
              for (const k of fm[2] || "") f[k] = false;
              if (fm[3] === ")") { depth--; return { t: "seq", kids: [] }; } // flags for the rest of the group
            }
          }
          const inside = choice();
          if (source[p] !== ")") bad("has a ( that is never closed");
          p++;
          depth--;
          f.i = was.i; f.m = was.m; f.s = was.s;
          return inside;
        }
        if (c === "\\") {
          const n = source[p];
          if (n === "b" || n === "B") { p++; return { t: "assert", kind: n === "b" ? "word" : "inside" }; }
          if (n === "A") { p++; anchors++; return { t: "assert", kind: "start" }; }
          if (n === "z" || n === "Z") { p++; return { t: "assert", kind: n === "z" ? "last" : "end" }; }
          const e = escape(false);
          return typeof e === "number" ? single(e) : set(e.ranges, e.negate, false);
        }
        return single(c.charCodeAt(0));
      }
      function sequence() {
        const kids = [];
        while (p < source.length && source[p] !== "|" && source[p] !== ")") {
          const a = atom();
          let min = 1, max = 1;
          const c = source[p];
          if (c === "*") { min = 0; max = -1; p++; }
          else if (c === "+") { min = 1; max = -1; p++; }
          else if (c === "?") { min = 0; p++; }
          else if (c === "{") {
            const m = /^\{(\d{1,9})(,(\d{0,9}))?\}/.exec(source.slice(p, p + 24));
            if (m) {
              min = +m[1];
              max = m[2] === undefined ? min : m[3] === "" ? -1 : +m[3];
              if (min > MOST.repeat || max > MOST.repeat) bad("repeats something more than " + number(MOST.repeat) + " times");
              if (max >= 0 && max < min) bad("has a repeat whose numbers are the wrong way round");
              p += m[0].length;
            } else { kids.push(a); continue; } // a { that is not a repeat is only a {
          } else { kids.push(a); continue; }
          if (source[p] === "?") p++; // as few as possible: whether it matches is the same
          else if (source[p] === "+") bad("uses a repeat that never gives back (such as *+), which is not read here");
          if (source[p] === "*" || source[p] === "+" || source[p] === "?" || /^\{\d+(,\d*)?\}/.test(source.slice(p, p + 24))) bad("has one repeat straight after another");
          kids.push({ t: "repeat", a, min, max });
        }
        return { t: "seq", kids };
      }
      function choice() {
        const options = [sequence()];
        while (source[p] === "|") { p++; options.push(sequence()); }
        return options.length === 1 ? options[0] : { t: "choice", options };
      }
      const tree = choice();
      if (p < source.length) bad("has a ) that closes nothing");

      // The tree as a machine of states, built from the end.
      const states = [{ op: MATCH }];
      const add = (s) => { if (states.length >= MOST.states) bad("is too large, once its repeats are written out"); states.push(s); return states.length - 1; };
      function build(n, out) {
        if (n.t === "set") return add({ op: CHAR, set: n, out });
        if (n.t === "assert") return add({ op: ASSERT, kind: n.kind, out });
        if (n.t === "seq") { for (let i = n.kids.length - 1; i >= 0; i--) out = build(n.kids[i], out); return out; }
        if (n.t === "choice") {
          let at = build(n.options[n.options.length - 1], out);
          for (let i = n.options.length - 2; i >= 0; i--) at = add({ op: SPLIT, out: build(n.options[i], out), other: at });
          return at;
        }
        let at = out;
        if (n.max < 0) {
          const loop = add({ op: SPLIT, out: 0, other: out });
          states[loop].out = build(n.a, loop);
          at = loop;
        } else for (let i = n.min; i < n.max; i++) at = add({ op: SPLIT, out: build(n.a, at), other: out });
        for (let i = 0, count = states.length; i < n.min; i++) {
          at = build(n.a, at);
          if (states.length === count) break; // nothing in it: once is as good as many times
        }
        return at;
      }
      const start = build(tree, 0);

      // Text that any match has in it, in small letters: a list of which one must be there, or null. It saves
      // trying the pattern on text that cannot match.
      const exact = (n) => (n.t === "set" && !n.negate && !n.more?.length && n.ranges.length === 1 && n.ranges[0][0] === n.ranges[0][1] ? String.fromCharCode(n.ranges[0][0]) : null);
      const shortest = (l) => Math.min(...l.map((x) => x.length));
      function literals(n) {
        if (n.t === "choice") {
          const each = n.options.map(literals);
          return each.some((e) => !e) ? null : each.flat();
        }
        if (n.t === "repeat") return n.min ? literals(n.a) : null;
        if (n.t !== "seq") return exact(n) === null ? null : [exact(n).toLowerCase()];
        let best = null, run = "";
        const offer = (l) => { if (l && (!best || shortest(l) > shortest(best) || (shortest(l) === shortest(best) && l.length < best.length))) best = l; };
        for (const k of n.kids) {
          const c = exact(k);
          if (c !== null) run += c.toLowerCase();
          else if (k.t !== "assert") {
            if (run) offer([run]);
            run = "";
            offer(literals(k));
          }
        }
        if (run) offer([run]);
        return best;
      }
      const needs = literals(tree);

      // A pattern that is only one thing over and over, such as .{1000,}, is a count: met as states it would be
      // thousands of them at once.
      let lone = tree;
      while (lone.t === "seq" && lone.kids.length === 1) lone = lone.kids[0];
      const counted = lone.t === "repeat" && lone.a.t === "set" ? lone : null;

      const inRanges = (ranges, c) => { for (const r of ranges) if (c >= r[0] && c <= r[1]) return true; return false; };
      const code = (s) => (s.length === 1 ? s.charCodeAt(0) : -1);
      function takes(s, c) {
        const one = (x) => {
          if (inRanges(s.ranges, x)) return true;
          if (s.more) for (const m of s.more) if (inRanges(m.ranges, x) !== m.negate) return true;
          return false;
        };
        let hit = one(c);
        if (!hit && s.fold) {
          const ch = String.fromCharCode(c), low = code(ch.toLowerCase()), up = code(ch.toUpperCase());
          hit = (low >= 0 && low !== c && one(low)) || (up >= 0 && up !== c && one(up));
        }
        return hit !== s.negate;
      }

      // Which states can be reached from these without reading a letter. prev and next are the letters on
      // each side, -1 at an end. Gives the ones that read a letter, or true when the pattern has matched.
      const seen = new Int32Array(states.length);
      let round = 0;
      function reach(list, prev, next, final) {
        const chars = [], stack = list.slice();
        round++;
        while (stack.length) {
          const i = stack.pop();
          if (seen[i] === round) continue;
          seen[i] = round;
          const s = states[i];
          if (s.op === MATCH) return true;
          if (s.op === CHAR) chars.push(i);
          else if (s.op === SPLIT) stack.push(s.other, s.out);
          else {
            const k = s.kind;
            const holds = k === "start" ? prev === -1 : k === "line" ? prev === -1 || prev === 10
              : k === "last" ? next === -1 : k === "end" ? next === -1 || (final && next === 10) : k === "lineEnd" ? next === -1 || next === 10
                : (isWord(prev) !== isWord(next)) === (k === "word");
            if (holds) stack.push(s.out);
          }
        }
        return chars;
      }

      // Sets of states are kept as they are met, so that most letters cost one look-up. Too many and they are
      // thrown away and met again, so the memory stays small.
      let kept = new Map(), size = 0;
      const anchored = !f.m && anchors > 0 && states[start].op === ASSERT && states[start].kind === "start";
      function state(list, prev) {
        const key = prev + ":" + list.join(",");
        let s = kept.get(key);
        if (!s) {
          s = { list, prev, next: new Map() };
          size += list.length + 8;
          if (size > 200000) { kept = new Map(); size = 0; }
          kept.set(key, s);
        }
        return s;
      }
      // prev matters only as far as the assertions can tell: the start, a line break, a letter of a word, other.
      const side = (c) => (c === 10 ? 10 : isWord(c) ? 97 : 32);
      function step(from, c, final) {
        const chars = reach(from.list, from.prev, c, final);
        if (chars === true) return true;
        const list = [];
        for (const i of chars) if (takes(states[i].set, c)) list.push(states[i].out);
        if (!anchored) list.push(start);
        list.sort((a, b) => a - b);
        let n = 0;
        for (let i = 0; i < list.length; i++) if (!i || list[i] !== list[i - 1]) list[n++] = list[i];
        list.length = n;
        return state(list, side(c));
      }
      // Does the pattern match anywhere in this text? cut says that the text goes on past what is given.
      // late() is called now and then while new states are being met, and throws when the time is up.
      let misses = 0;
      function test(text, cut, late) {
        if (counted) {
          let run = 0;
          for (let i = 0; run < counted.min && i < text.length; i++) run = takes(counted.a, text.charCodeAt(i)) ? run + 1 : 0;
          return run >= counted.min;
        }
        let at = state([start], -1);
        const length = text.length;
        for (let i = 0; i < length; i++) {
          const c = text.charCodeAt(i), final = !cut && i === length - 1 && c === 10;
          const key = final ? c + 65536 : c;
          let to = at.next.get(key);
          if (to === undefined) {
            if ((++misses & 63) === 0 && late) late();
            to = step(at, c, final);
            at.next.set(key, to);
            size += 4;
          }
          if (to === true) return true;
          if (!to.list.length) return false;
          at = to;
        }
        // At a cut, what comes next is not known: a letter of a word, so that nothing matches by the end alone.
        return reach(at.list, at.prev, cut ? 97 : -1, false) === true;
      }
      return { test, needs, states: states.length };
    }

    // ---- internet addresses

    function address(text) {
      let s = String(text).trim();
      const zone = s.indexOf("%");
      if (zone >= 0) s = s.slice(0, zone);
      if (s.length > 45) return null;
      const four = (t) => {
        const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(t);
        if (!m) return null;
        const b = [+m[1], +m[2], +m[3], +m[4]];
        return b.every((n) => n < 256) ? b : null;
      };
      if (!s.includes(":")) { const b = four(s); return b && { six: false, bytes: b }; }
      let tail = [];
      const dot = s.lastIndexOf(":");
      if (s.includes(".")) {
        const b = four(s.slice(dot + 1));
        if (!b) return null;
        tail = b;
        s = s.slice(0, dot + 1) + "0:0";
      }
      const halves = s.split("::");
      if (halves.length > 2) return null;
      const words = (t) => (t === "" ? [] : t.split(":"));
      const left = words(halves[0]), right = halves.length === 2 ? words(halves[1]) : [];
      const gap = 8 - left.length - right.length;
      if (halves.length === 2 ? gap < 1 : left.length !== 8) return null;
      const all = [...left, ...Array(halves.length === 2 ? gap : 0).fill("0"), ...right];
      const bytes = [];
      for (const w of all) {
        if (!/^[0-9a-fA-F]{1,4}$/.test(w)) return null;
        const n = parseInt(w, 16);
        bytes.push(n >> 8, n & 255);
      }
      if (tail.length) bytes.splice(12, 4, ...tail);
      return { six: true, bytes };
    }
    function network(text) {
      const m = /^([^/]+)\/(\d{1,3})$/.exec(String(text).trim());
      const a = address(m ? m[1] : text), bits = a && (m ? +m[2] : a.six ? 128 : 32);
      if (!a || bits > (a.six ? 128 : 32)) throw new Skip("It asks about the network " + String(text).slice(0, 60) + ", which is not an internet address with a size.", "invalid");
      const within = (x) => {
        for (let i = 0, left = bits; left > 0; i++, left -= 8) {
          const mask = left >= 8 ? 255 : 255 << (8 - left) & 255;
          if ((x.bytes[i] & mask) !== (a.bytes[i] & mask)) return false;
        }
        return true;
      };
      return (value) => {
        const x = address(value);
        if (!x) return false;
        if (x.six === a.six && within(x)) return true;
        // ::ffff:10.0.0.1 is how Windows often writes 10.0.0.1
        return !a.six && x.six && x.bytes.slice(0, 10).every((n) => !n) && x.bytes[10] === 255 && x.bytes[11] === 255 && within({ bytes: x.bytes.slice(12) });
      };
    }

    // ---- one value a rule looks for

    const DASHES = "-/\u2013\u2014\u2015", DASH_CLASS = "[\\-/\u2013\u2014\u2015]";
    const ANY = 0, STAR = 1, DASH = 2; // the parts of a pattern that are not letters
    // Sigma's wildcards: * and ? stand for any letters, unless a backslash is before them. A backslash before
    // anything else is only a backslash.
    function wildcards(text) {
      const parts = [];
      let lit = "";
      const push = (p) => { if (lit) { parts.push(lit); lit = ""; } if (p !== STAR || parts[parts.length - 1] !== STAR) parts.push(p); };
      for (let i = 0; i < text.length; i++) {
        const c = text[i];
        if (c === "\\" && (text[i + 1] === "*" || text[i + 1] === "?" || text[i + 1] === "\\")) lit += text[++i];
        else if (c === "*") push(STAR);
        else if (c === "?") push(ANY);
        else lit += c;
      }
      if (lit) parts.push(lit);
      return parts;
    }
    const letter = /[\p{L}\p{N}_]/u;
    // windash: a - or / that starts a switch (nothing or no letter before it, a letter after) may be any dash.
    function windash(parts) {
      const out = [];
      for (const part of parts) {
        if (typeof part !== "string") { out.push(part); continue; }
        let from = 0;
        for (let i = 0; i < part.length; i++) {
          if ((part[i] === "-" || part[i] === "/") && !(i && letter.test(part[i - 1])) && i + 1 < part.length && letter.test(part[i + 1])) {
            if (i > from) out.push(part.slice(from, i));
            out.push(DASH);
            from = i + 1;
          }
        }
        if (from < part.length) out.push(part.slice(from));
      }
      return out;
    }
    const literal = (s) => s.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");

    // A test of one piece of text against a pattern, which is its parts. Unless cased, the text given is in
    // small letters. Each stretch between stars is found at the first place it fits, so nothing goes back.
    function matcher(parts, cased) {
      const stretches = [[]];
      for (const p of parts) {
        if (p === STAR) stretches.push([]);
        else stretches[stretches.length - 1].push(typeof p === "string" && !cased ? p.toLowerCase() : p);
      }
      const made = stretches.map((s) => {
        if (s.every((p) => typeof p === "string")) return { text: s.join("") };
        let source = "", length = 0;
        for (const p of s) {
          source += p === ANY ? "[\\s\\S]" : p === DASH ? DASH_CLASS : literal(p);
          length += typeof p === "string" ? p.length : 1;
        }
        // Its worst is the text's length times its own, so both are kept small.
        if (length > MOST.wild) throw new Skip("A value with ? or |windash is longer than " + number(MOST.wild) + " letters.", "limit");
        return { re: new RegExp(source, "g"), length }; // no repeats in it, so it cannot run away
      });
      const first = made[0], last = made[made.length - 1], only = made.length === 1;
      const startsAt = (value, m, at) => {
        if (m.text !== undefined) return value.startsWith(m.text, at);
        m.re.lastIndex = at;
        const hit = m.re.exec(value);
        return hit !== null && hit.index === at;
      };
      const size = (m) => (m.text !== undefined ? m.text.length : m.length);
      const find = (value, m, from) => {
        if (m.text !== undefined) return value.indexOf(m.text, from);
        m.re.lastIndex = from;
        const hit = m.re.exec(value);
        return hit === null ? -1 : hit.index;
      };
      if (only) return (value) => value.length === size(first) && startsAt(value, first, 0);
      return (value) => {
        let at = size(first);
        const end = value.length - size(last);
        if (at > end || !startsAt(value, first, 0) || !startsAt(value, last, end)) return false;
        for (let i = 1; i < made.length - 1; i++) {
          const hit = find(value, made[i], at);
          if (hit < 0 || (at = hit + size(made[i])) > end) return false;
        }
        return true;
      };
    }
    // The longest run of letters that any text matching the pattern must have, in small letters.
    function need(parts) {
      let best = "";
      for (const p of parts) if (typeof p === "string" && p.length > best.length) best = p;
      return best.toLowerCase();
    }

    // Base64 of some bytes, and the pieces of it that stay the same wherever the bytes are in a longer text.
    function base64(bytes) {
      let s = "";
      for (let i = 0; i < bytes.length; i += 8192) s += String.fromCharCode.apply(null, bytes.slice(i, i + 8192));
      return btoa(s);
    }
    function utf8(text) {
      const bytes = Array.from(new TextEncoder().encode(text));
      if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf && text[0] === "\ufeff") bytes.splice(0, 3, 0xff, 0xfe);
      return bytes;
    }
    const START = [0, 2, 3], END = [0, 3, 2];
    function offsets(bytes) {
      return [0, 1, 2].map((i) => {
        const all = base64([...Array(i).fill(32), ...bytes]);
        return all.slice(START[i], all.length - END[(bytes.length + i) % 3]);
      });
    }
    function wide(text, big) {
      let s = "";
      for (let i = 0; i < text.length; i++) {
        const c = text.charCodeAt(i);
        if (c > 127) throw new Skip("The wide and utf16 modifiers are only for plain English letters.", "invalid");
        s += big ? "\0" + text[i] : text[i] + "\0";
      }
      return s;
    }

    // ---- a rule's searches, as a tree
    //
    // { op: "and" | "or", kids }, { op: "not", kid } and a field's test:
    // { op: "is", field, name, tests: [test], all, neg, cost }
    // where a test is { test(value) } on one of the field's texts, or { isNull }, { exists }, { other } (a field
    // to compare with). A field of "" is a keyword: every value of the event is looked at.

    const KNOWN = new Set(["contains", "startswith", "endswith", "all", "cased", "exists", "windash", "re", "i", "m", "s", "ignorecase", "multiline", "dotall",
      "cidr", "base64", "base64offset", "wide", "utf16", "utf16le", "utf16be", "lt", "lte", "gt", "gte", "fieldref", "neq"]);
    const FLAGS = { i: "i", ignorecase: "i", m: "m", multiline: "m", s: "s", dotall: "s" };
    const COMPARE = { lt: (a, b) => a < b, lte: (a, b) => a <= b, gt: (a, b) => a > b, gte: (a, b) => a >= b };
    const numeric = (s) => {
      const t = String(s).trim();
      if (/^-?0x[0-9a-f]{1,16}$/i.test(t)) return t[0] === "-" ? -Number(t.slice(1)) : Number(t);
      return /^[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[-+]?\d+)?$/i.test(t) ? Number(t) : NaN;
    };
    const isMap = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof Scalar);
    const textOf = (v) => (v instanceof Scalar ? v.raw : v);

    function item(key, value, count) {
      const parts = key.split("|"), name = parts[0], mods = parts.slice(1);
      for (const m of mods) {
        if (m === "expand") throw new Skip("It has a placeholder to be filled in for your own network (|expand), which Trawl does not do.", "unknown");
        if (!KNOWN.has(m)) throw new Skip("It uses |" + m.slice(0, 30) + ", a modifier that Trawl does not know.", "unknown");
      }
      const has = (m) => mods.includes(m);
      let values = Array.isArray(value) ? value : [value];
      if (!values.length) throw new Skip("The field " + name.slice(0, 40) + " has an empty list of values.", "invalid");
      if ((count.values += values.length) > MOST.values) throw new Skip("It looks for more than " + number(MOST.values) + " values.", "limit");
      for (const v of values) {
        if (v === null || (typeof v === "object" && !(v instanceof Scalar))) throw new Skip("A value of " + (name.slice(0, 40) || "a keyword") + " is a list or a map.", "invalid");
        if (String(textOf(v)).length > MOST.value) throw new Skip("A value is longer than " + number(MOST.value) + " letters.", "limit");
      }
      const field = name.toLowerCase(), atom = { op: "is", field, name, tests: [], all: has("all"), neg: has("neq"), cost: 0, cased: has("cased") };
      const wrong = (why) => { throw new Skip("The key " + key.slice(0, 60) + " " + why + ".", "invalid"); };
      const others = (allowed) => { for (const m of mods) if (m !== "all" && m !== "neq" && !allowed.includes(m)) wrong("puts |" + m + " where it cannot go"); };

      if (has("re")) {
        others(["re", ...Object.keys(FLAGS)]);
        if (mods[0] !== "re") wrong("must have |re first");
        const flags = mods.map((m) => FLAGS[m] || "").join("");
        for (const v of values) {
          if (v instanceof Scalar && v.value === null) wrong("has no regular expression");
          const re = regex(textOf(v), flags);
          atom.tests.push({ re, needs: re.needs });
        }
        atom.cost = 60;
        return atom;
      }
      for (const m of mods) if (FLAGS[m]) wrong("has |" + m + " without |re");
      if (has("exists")) {
        others(["exists"]);
        if (!field) wrong("needs a field");
        for (const v of values) {
          if (!(v instanceof Scalar) || typeof v.value !== "boolean") {
            if (!/^(?:true|false|yes|no)$/i.test(textOf(v))) wrong("needs true or false");
          }
          atom.tests.push({ exists: /^(?:true|yes)$/i.test(textOf(v)) });
        }
        return atom;
      }
      const compare = mods.filter((m) => COMPARE[m]);
      if (compare.length) {
        others([compare[0]]);
        if (compare.length > 1 || !field) wrong("needs a field and one comparison");
        for (const v of values) {
          const limit = numeric(textOf(v)), is = COMPARE[compare[0]];
          if (isNaN(limit)) wrong("compares with something that is not a number");
          atom.tests.push({ test: (s) => { const n = numeric(s); return !isNaN(n) && is(n, limit); }, raw: true });
        }
        atom.cost = 3;
        return atom;
      }
      if (has("cidr")) {
        others(["cidr"]);
        if (!field) wrong("needs a field");
        for (const v of values) atom.tests.push({ test: network(textOf(v)), raw: true });
        atom.cost = 8;
        return atom;
      }
      if (has("fieldref")) {
        others(["fieldref", "cased", "contains", "startswith", "endswith"]);
        if (!field) wrong("needs a field");
        for (const v of values) {
          const other = String(textOf(v));
          if (!other || /[*?]/.test(other)) wrong("must name another field");
          atom.tests.push({ other: other.toLowerCase(), otherName: other, how: has("contains") ? "contains" : has("startswith") ? "startswith" : has("endswith") ? "endswith" : "is" });
        }
        atom.cost = 4;
        return atom;
      }

      const encoded = mods.filter((m) => m === "base64" || m === "base64offset");
      if (encoded.length > 1) wrong("encodes twice");
      for (const v of values) {
        if (v instanceof Scalar && v.value === null) {
          if (mods.some((m) => m !== "all" && m !== "neq") || !field) wrong("cannot look for nothing (null) that way");
          atom.tests.push({ isNull: true });
          continue;
        }
        let alternatives = [wildcards(String(textOf(v)))], dashes = false;
        const plain = (what) => {
          if (alternatives.some((a) => a.some((p) => typeof p !== "string"))) wrong("cannot use |" + what + " on a value with wildcards in it");
          return alternatives.map((a) => a.join(""));
        };
        // The modifiers change the value in the order they are written.
        for (const m of mods) {
          if (m === "contains") alternatives = alternatives.map((a) => [a[0] === STAR ? [] : STAR, a, a[a.length - 1] === STAR ? [] : STAR].flat());
          else if (m === "startswith") alternatives = alternatives.map((a) => (a[a.length - 1] === STAR ? a : [...a, STAR]));
          else if (m === "endswith") alternatives = alternatives.map((a) => (a[0] === STAR ? a : [STAR, ...a]));
          else if (m === "windash") { alternatives = alternatives.map(windash); dashes = true; }
          else if (m === "wide" || m === "utf16le" || m === "utf16be" || m === "utf16") {
            alternatives = alternatives.map((a) => {
              const out = a.map((p) => (typeof p === "string" ? wide(p, m === "utf16be") : p));
              if (m === "utf16") out.unshift("\ufeff");
              return out;
            });
          } else if (m === "base64") alternatives = plain(m).map((s) => [base64(utf8(s))]);
          else if (m === "base64offset") alternatives = plain(m).flatMap((s) => offsets(utf8(s)).map((o) => [o]));
          if (dashes && (m === "base64" || m === "base64offset")) wrong("cannot use |windash before |" + m);
        }
        // Base64 is compared as Sigma says, without regard to case.
        if (!field) alternatives = alternatives.map((a) => [a[0] === STAR ? [] : STAR, a, a[a.length - 1] === STAR ? [] : STAR].flat());
        const matchers = alternatives.map((a) => matcher(a, atom.cased));
        const needs = alternatives.map(need);
        const t = { test: matchers.length === 1 ? matchers[0] : (s) => matchers.some((m) => m(s)), needs, raw: atom.cased };
        // A number written with no quotes is also equal to the same number written another way: 23 and 0x17.
        if (v instanceof Scalar && typeof v.value === "number" && Number.isSafeInteger(v.value) && field && !mods.some((m) => m !== "all" && m !== "neq")) {
          const as = t.test, n = v.value;
          t.test = (s) => as(s) || numeric(s) === n;
          t.needs = null;
          t.number = v.raw;
        }
        atom.tests.push(t);
      }
      atom.cost = !field ? 40 : atom.tests.every((t) => t.needs && t.needs.length === 1) && !mods.includes("contains") ? 1 + atom.tests.length / 50 : 5 + atom.tests.length / 10;
      return atom;
    }

    const join = (op, kids) => (kids.length === 1 ? kids[0] : { op, kids, cost: kids.reduce((n, k) => n + k.cost, 0) });
    function mapSearch(map, count) {
      const keys = Object.keys(map);
      if (!keys.length) throw new Skip("It has an empty search.", "invalid");
      return join("and", keys.map((k) => item(k, map[k], count)));
    }
    function search(value, name, count) {
      if (isMap(value)) return mapSearch(value, count);
      const list = Array.isArray(value) ? value : [value];
      if (!list.length) throw new Skip("The search " + name.slice(0, 40) + " is empty.", "invalid");
      const maps = list.filter(isMap), words = list.filter((v) => !isMap(v));
      if (words.some((v) => Array.isArray(v) || (v instanceof Scalar && v.value === null))) throw new Skip("The search " + name.slice(0, 40) + " has a list inside its list, or nothing in it.", "invalid");
      const kids = maps.map((m) => mapSearch(m, count));
      if (words.length) kids.push(item("", words, count));
      return join("or", kids);
    }

    // and binds tighter than or, not tighter than and, and "1 of x*" tighter than not.
    function condition(text, searches) {
      if (text.length > MOST.condition) throw new Skip("Its condition is longer than " + number(MOST.condition) + " letters.", "limit");
      if (text.includes("|")) throw new Skip("It counts events (\"| count\" or near), which Trawl does not do.", "unknown");
      const words = text.match(/[()]|[^\s()]+/g) || [];
      let at = 0, depth = 0;
      const bad = (why) => { throw new Skip("Its condition " + why + ".", "invalid"); };
      const names = Object.keys(searches);
      const named = (word) => {
        if (!(word in searches)) bad("names a search that is not there: " + word.slice(0, 40));
        return searches[word];
      };
      function operand() {
        const w = words[at++];
        if (w === undefined) bad("ends too soon");
        if (w === "(") {
          if (++depth > MOST.nest) bad("has too many brackets inside one another");
          const inside = or();
          if (words[at++] !== ")") bad("has a bracket that is never closed");
          depth--;
          return inside;
        }
        if (w === "not") {
          if (++depth > MOST.nest) bad("has too many \"not\"s inside one another");
          const kid = operand();
          depth--;
          return { op: "not", kid, cost: kid.cost };
        }
        if ((w === "1" || w === "any" || w === "all") && words[at] === "of") {
          at++;
          const pattern = words[at++];
          if (pattern === undefined) bad("ends too soon");
          const re = pattern === "them" ? null : matcher(wildcards(pattern), true);
          const hit = names.filter((n) => (re ? re(n) : true) && (n[0] !== "_" || (pattern !== "them" && pattern[0] === "_")));
          if (!hit.length) bad("asks for searches that are not there: " + pattern.slice(0, 40));
          return join(w === "all" ? "and" : "or", hit.map(named));
        }
        if (w === ")" || w === "and" || w === "or" || w === "of") bad("has \"" + w + "\" where a search should be");
        return named(w);
      }
      function and() {
        const kids = [operand()];
        while (words[at] === "and") { at++; kids.push(operand()); }
        return join("and", kids);
      }
      function or() {
        const kids = [and()];
        while (words[at] === "or") { at++; kids.push(and()); }
        return join("or", kids);
      }
      const tree = or();
      if (at < words.length) bad("has something it should not: " + words[at].slice(0, 40));
      return tree;
    }

    // ---- which events a rule is about

    const SYSMON = "Microsoft-Windows-Sysmon/Operational", PS = ["Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational"], CLASSIC = "Windows PowerShell";
    const MS = "Microsoft-Windows-";
    const SERVICES = new Map(Object.entries({
      application: ["Application"], security: ["Security"], system: ["System"], sysmon: [SYSMON], powershell: PS, "powershell-classic": [CLASSIC],
      "application-experience": [MS + "Application-Experience/Program-Telemetry", MS + "Application-Experience/Program-Compatibility-Assistant"],
      applocker: [MS + "AppLocker/MSI and Script", MS + "AppLocker/EXE and DLL", MS + "AppLocker/Packaged app-Deployment", MS + "AppLocker/Packaged app-Execution"],
      "appmodel-runtime": [MS + "AppModel-Runtime/Admin"],
      "appxdeployment-server": [MS + "AppXDeploymentServer/Operational"],
      "appxpackaging-om": [MS + "AppxPackaging/Operational"],
      bitlocker: [MS + "BitLocker/BitLocker Management"],
      "bits-client": [MS + "Bits-Client/Operational"],
      capi2: [MS + "CAPI2/Operational"],
      "certificateservicesclient-lifecycle-system": [MS + "CertificateServicesClient-Lifecycle-System/Operational"],
      "codeintegrity-operational": [MS + "CodeIntegrity/Operational"],
      dhcp: [MS + "DHCP-Server/Operational"],
      "diagnosis-scripted": [MS + "Diagnosis-Scripted/Operational"],
      "dns-client": [MS + "DNS Client Events/Operational", MS + "DNS-Client/Operational"],
      "dns-server": ["DNS Server"],
      "dns-server-analytic": [MS + "DNS-Server/Analytical"],
      "dns-server-audit": [MS + "DNS-Server/Audit"],
      "driver-framework": [MS + "DriverFrameworks-UserMode/Operational"],
      firewall: [MS + "Windows Firewall With Advanced Security/Firewall"],
      "firewall-as": [MS + "Windows Firewall With Advanced Security/Firewall"],
      "hyper-v-worker": [MS + "Hyper-V-Worker", MS + "Hyper-V-Worker-Admin", MS + "Hyper-V-Worker/Admin"],
      "iis-configuration": ["Microsoft-IIS-Configuration/Operational"],
      "kernel-event-tracing": [MS + "Kernel-EventTracing", MS + "Kernel-EventTracing/Admin"],
      "kernel-shimengine": [MS + "Kernel-ShimEngine/Operational", MS + "Kernel-ShimEngine/Diagnostic"],
      ldap: [MS + "LDAP-Client/Debug"],
      "lsa-server": [MS + "LSA/Operational"],
      "microsoft-servicebus-client": ["Microsoft-ServiceBus-Client/Operational", "Microsoft-ServiceBus-Client/Admin"],
      "servicebus-client": ["Microsoft-ServiceBus-Client/Operational", "Microsoft-ServiceBus-Client/Admin"],
      "msexchange-management": ["MSExchange Management"],
      ntfs: [MS + "Ntfs/Operational"],
      ntlm: [MS + "NTLM/Operational"],
      openssh: ["OpenSSH/Operational"],
      "printservice-admin": [MS + "PrintService/Admin"],
      "printservice-operational": [MS + "PrintService/Operational"],
      "security-mitigations": [MS + "Security-Mitigations/Kernel Mode", MS + "Security-Mitigations/User Mode", MS + "Security-Mitigations/KernelMode", MS + "Security-Mitigations/UserMode"],
      sense: [MS + "SENSE/Operational"],
      "shell-core": [MS + "Shell-Core/Operational"],
      "smbclient-connectivity": [MS + "SmbClient/Connectivity"],
      "smbclient-security": [MS + "SmbClient/Security"],
      "smbserver-connectivity": [MS + "SMBServer/Connectivity"],
      taskscheduler: [MS + "TaskScheduler/Operational"],
      "terminalservices-localsessionmanager": [MS + "TerminalServices-LocalSessionManager/Operational"],
      vhdmp: [MS + "VHDMP/Operational", MS + "VHDMP-Operational"],
      windefend: [MS + "Windows Defender/Operational"],
      wmi: [MS + "WMI-Activity/Operational"],
    }));
    // A category is Sysmon's events, and for some also Windows' own, whose fields are given Sysmon's names.
    const sys = (...ids) => [{ channel: SYSMON, ids, view: "" }];
    const registry = (ids, view4657, view12) => [{ channel: SYSMON, ids, view: view12 || "" }, { channel: "Security", ids: [4657], view: view4657 }];
    const CATEGORIES = new Map(Object.entries({
      process_creation: [...sys(1), { channel: "Security", ids: [4688], view: "4688" }],
      file_change: sys(2), network_connection: [...sys(3), { channel: "Security", ids: [5156], view: "5156" }],
      sysmon_status: sys(4, 16), process_termination: sys(5), driver_load: sys(6), image_load: sys(7), create_remote_thread: sys(8),
      raw_access_thread: sys(9), raw_access_read: sys(9), process_access: sys(10), file_event: sys(11),
      registry_event: registry([12, 13, 14], "4657"),
      registry_add: registry([12], "4657add", "12add"), registry_delete: registry([12], "4657delete", "12delete"), registry_set: registry([13], "4657set"),
      registry_rename: sys(14), create_stream_hash: sys(15), pipe_created: sys(17, 18), wmi_event: sys(19, 20, 21), dns_query: sys(22),
      file_delete: sys(23), clipboard_capture: sys(24), clipboard_change: sys(24), process_tampering: sys(25), file_delete_detected: sys(26),
      file_block_executable: sys(27), file_block_shredding: sys(28), file_executable_detected: sys(29), sysmon_error: sys(255),
      ps_module: PS.map((channel) => ({ channel, ids: [4103], view: "" })),
      ps_script: PS.map((channel) => ({ channel, ids: [4104], view: "" })),
      ps_classic_start: [{ channel: CLASSIC, ids: [400], view: "" }],
      ps_classic_provider_start: [{ channel: CLASSIC, ids: [600], view: "" }],
      ps_classic_script: [{ channel: CLASSIC, ids: [800], view: "" }],
    }));
    const TRACED = new Set(["file_access", "file_rename"]); // Windows' file tracing, which no event log holds

    // [{ channel, ids, view }], channel null for every Windows event. ids null for every number.
    function sources(logsource) {
      const get = (k) => (logsource[k] === undefined ? "" : String(textOf(logsource[k])).toLowerCase());
      const product = get("product"), category = get("category"), service = get("service");
      const other = (what) => { throw new Skip("It is for another kind of log: " + what.slice(0, 80) + ". Trawl runs rules over Windows event logs only.", "other-log"); };
      if (product && product !== "windows") other([product, category, service].filter(Boolean).join(", "));
      if (!product && !CATEGORIES.has(category)) other([category, service].filter(Boolean).join(", ") || "it does not say it is for Windows");
      if (TRACED.has(category)) throw new Skip("It needs Windows' tracing of files (" + category + "), which is not kept in any event log.", "other-log");
      const unknown = (what) => { throw new Skip("Trawl does not know which events the log source \"" + what.slice(0, 60) + "\" means.", "unknown"); };
      const wanted = service ? SERVICES.get(service) || unknown("service " + service) : null;
      if (category) {
        const list = CATEGORIES.get(category) || unknown("category " + category);
        const out = wanted ? list.filter((s) => wanted.includes(s.channel)) : list;
        if (!out.length) unknown("category " + category + " with service " + service);
        return out;
      }
      return wanted ? wanted.map((channel) => ({ channel, ids: null, view: "" })) : [{ channel: null, ids: null, view: "" }];
    }

    // The event numbers a tree can be true for, or null for any.
    function numbers(n) {
      if (n.op === "not") return null;
      if (n.op === "is") {
        if (n.field !== "eventid" || n.neg || (n.all && n.tests.length > 1)) return null;
        const out = new Set();
        for (const t of n.tests) {
          const id = t.number !== undefined ? Number(t.number) : t.needs && t.needs.length === 1 && /^\d{1,6}$/.test(t.needs[0]) ? Number(t.needs[0]) : NaN;
          // Only an exact value pins the number down: "46" with |contains does not.
          if (!Number.isInteger(id) || t.test("x" + id) || t.test(id + "x") || !t.test(String(id))) return null;
          out.add(id);
        }
        return out;
      }
      if (n.op === "or") {
        const out = new Set();
        for (const k of n.kids) {
          const got = numbers(k);
          if (!got) return null;
          for (const id of got) out.add(id);
        }
        return out;
      }
      let out = null;
      for (const k of n.kids) {
        const got = numbers(k);
        if (got) out = out ? new Set([...out].filter((id) => got.has(id))) : got;
      }
      return out;
    }

    // Some text the event must have somewhere for the tree to be true: a list of [field, text], one of which
    // must be there. Null when there is no such list. A rule is only tried on events that pass this.
    function required(n) {
      if (n.op === "not") return null;
      if (n.op === "is") {
        // One plain letter is in nearly every text, so it is no help. One such as an emoji is.
        if (n.neg || n.field === "eventid" || !n.tests.every((t) => t.needs && t.needs.every((s) => s.length >= 2 || s.charCodeAt(0) > 127))) return null;
        const each = n.tests.map((t) => t.needs.map((s) => [n.field, s]));
        if (!n.all) return each.flat();
        return each.sort((a, b) => worth(b) - worth(a))[0];
      }
      const each = n.kids.map(required);
      if (n.op === "or") return each.some((e) => !e) ? null : each.flat();
      const some = each.filter(Boolean);
      return some.length ? some.sort((a, b) => worth(b) - worth(a))[0] : null;
    }
    // How well a list narrows things down: whether it does without the log's and the provider's name, which most
    // events of a log share, then its shortest text, then how few there are.
    function worth(list) {
      let least = 60, shared = false;
      for (const [field, s] of list) {
        least = Math.min(least, field ? s.length : s.length / 2);
        if (field === "channel" || field === "provider_name") shared = true;
      }
      return (shared ? 0 : 1e9) + Math.min(least, 12) * 1000 - list.length;
    }

    // The fields a tree asks about. plus is the ones whose absence can hide a match, minus the ones whose
    // absence leaves an exception out.
    function fields(n, not, plus, minus) {
      if (n.op === "not") fields(n.kid, !not, plus, minus);
      else if (n.kids) for (const k of n.kids) fields(k, not, plus, minus);
      else if (n.field) {
        const positive = not === n.neg, asksNothing = n.tests.every((t) => t.isNull || t.exists === false);
        const into = positive !== asksNothing ? plus : minus;
        into.set(n.field, n.name);
        for (const t of n.tests) if (t.other) into.set(t.other, t.otherName);
      }
    }
    // Children in the order of what they cost, so that the cheap ones are tried first.
    function cheapest(n) {
      if (n.kid) cheapest(n.kid);
      if (n.kids) { n.kids = [...n.kids].sort((a, b) => a.cost - b.cost); n.kids.forEach(cheapest); }
      return n;
    }

    // ---- reading rule files

    const short = (v, most) => (v === undefined || (v instanceof Scalar && v.value === null) || typeof textOf(v) !== "string" ? "" : String(textOf(v)).slice(0, most));
    const many = (v, most) => (v === undefined ? [] : (Array.isArray(v) ? v : [v]).slice(0, most).map((x) => short(x, 1000)).filter(Boolean));

    function rule(doc, file) {
      if (doc.action !== undefined) throw new Skip("It is part of an old collection of rules (action: " + short(doc.action, 20) + "), which Trawl does not read.", "unknown");
      if (doc.correlation !== undefined) throw new Skip("It is a correlation rule, which links several events. Trawl does not do that.", "unknown");
      if (doc.filter !== undefined) throw new Skip("It is a filter that adds exceptions to other rules. Trawl does not apply it, so those rules run without it.", "unknown");
      const detection = doc.detection, logsource = doc.logsource;
      if (!isMap(detection)) throw new Skip("It has no detection part, so it is not a rule.", "invalid");
      if (!isMap(logsource)) throw new Skip("It does not say which log it is for (logsource).", "invalid");
      if (detection.timeframe !== undefined) throw new Skip("It asks for events within a time (timeframe), which Trawl does not do.", "unknown");
      const from = sources(logsource);
      const searches = none(), count = { values: 0 };
      const names = Object.keys(detection).filter((n) => n !== "condition");
      if (names.length > MOST.names) throw new Skip("It has more than " + MOST.names + " searches.", "limit");
      for (const n of names) searches[n] = search(detection[n], n, count);
      const asked = detection.condition === undefined ? [] : Array.isArray(detection.condition) ? detection.condition : [detection.condition];
      if (!asked.length || asked.length > 20 || !asked.every((c) => typeof c === "string" && c.trim())) throw new Skip("It has no condition that can be read.", "invalid");
      const tree = cheapest(join("or", asked.map((c) => condition(c, searches))));
      // A condition can name one search many times over, and "all of them" many times more.
      let size = 0;
      const measure = (n) => { if (++size > 100000) throw new Skip("Its condition repeats its searches too many times over.", "limit"); if (n.kid) measure(n.kid); if (n.kids) n.kids.forEach(measure); };
      measure(tree);
      const level = short(doc.level, 20).toLowerCase();
      const id = short(doc.id, 100);
      return {
        // What the rule is known by from one load to the next: its own id, or else what it is called and looks for.
        print: print(JSON.stringify(detection, (k, v) => (v instanceof Scalar ? v.raw : v))), title_print: print(short(doc.title, 500)),
        id, title: short(doc.title, 500) || file, level, status: short(doc.status, 30), author: short(doc.author, 1000),
        description: short(doc.description, 4000), falsepositives: many(doc.falsepositives, 50), references: many(doc.references, 50), tags: many(doc.tags, 100),
        logsource: { product: short(logsource.product, 60), category: short(logsource.category, 60), service: short(logsource.service, 60) },
        file, detect: { tree, from, values: count.values },
      };
    }

    // Two numbers from a text, the same every time.
    function print(text) {
      let a = 0x811c9dc5, b = 0xcbf29ce4;
      for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); a = Math.imul(a ^ c, 0x01000193); b = Math.imul(b ^ c, 0x85ebca6b); }
      return (a >>> 0).toString(16).padStart(8, "0") + (b >>> 0).toString(16).padStart(8, "0");
    }

    function read(name, text) {
      const file = String(name), rules = [], skipped = [];
      const skip = (title, id, e) => skipped.push({ name: file, title, id, why: e instanceof Skip ? e.why : "It could not be read.", kind: e instanceof Skip ? e.kind : "invalid" });
      let docs;
      try { docs = yaml(text); } catch (e) { skip("", "", e); return { rules, skipped }; }
      let any = false;
      for (const doc of docs) {
        if (doc instanceof Scalar && doc.value === null) continue;
        any = true;
        if (!isMap(doc)) { skip("", "", new Skip("It is not a Sigma rule.", "invalid")); continue; }
        try {
          if (rules.length >= MOST.rules) throw new Skip("The file has more than " + number(MOST.rules) + " rules.", "limit");
          rules.push(rule(doc, file));
        } catch (e) {
          skip(short(doc.title, 500), short(doc.id, 100), e);
        }
        // A collection's first document is shared by the ones after it, so none of them can be run alone.
        if (doc.action !== undefined) {
          skipped.push(...rules.splice(0).map((r) => ({ name: file, title: r.title, id: r.id, why: "It is in a collection of rules that share parts (action), which Trawl does not read.", kind: "unknown" })));
          break;
        }
      }
      if (!any) skip("", "", new Skip("The file has no rule in it.", "invalid"));
      return { rules, skipped };
    }

    // ---- events

    const INTEGRITY = { "s-1-16-0": "Untrusted", "s-1-16-4096": "Low", "s-1-16-8192": "Medium", "s-1-16-8448": "Medium", "s-1-16-12288": "High", "s-1-16-16384": "System", "s-1-16-20480": "Protected" };
    const SERVICE_ACCOUNTS = { "s-1-5-18": "NT AUTHORITY\\SYSTEM", "s-1-5-19": "NT AUTHORITY\\LOCAL SERVICE", "s-1-5-20": "NT AUTHORITY\\NETWORK SERVICE" };
    const one = (f, name) => { const v = f.get(name); return v === undefined ? "" : Array.isArray(v) ? v[0] : v; };
    const real = (v) => v !== "" && v !== "-";
    const decimal = (v) => (/^0x[0-9a-f]{1,13}$/i.test(v) ? String(Number(v)) : v);
    const userOf = (f, who) => {
      const sid = SERVICE_ACCOUNTS[one(f, who + "usersid").toLowerCase()];
      if (sid) return sid;
      const name = one(f, who + "username"), domain = one(f, who + "domainname");
      return !real(name) ? "" : real(domain) ? domain + "\\" + name : name;
    };
    // \REGISTRY\MACHINE\SYSTEM\ControlSet001\... as Sysmon writes it: HKLM\System\CurrentControlSet\...
    const keyOf = (path) => path.replace(/^\\REGISTRY\\MACHINE(?=\\|$)/i, "HKLM").replace(/^\\REGISTRY\\USER(?=\\|$)/i, "HKU").replace(/^(HKLM\\SYSTEM\\)ControlSet\d{3}(?=\\|$)/i, "$1CurrentControlSet");
    const VALUE_TYPE = { "%%1876": "DWORD", "%%1883": "QWORD", "%%1875": "Binary Data" };
    const hex8 = (n) => "0x" + n.toString(16).padStart(8, "0");
    function detailsOf(type, value) {
      const kind = VALUE_TYPE[type];
      if (!kind) return value;
      if (kind === "Binary Data") return kind;
      if (!/^(?:0x[0-9a-f]{1,16}|\d{1,20})$/i.test(value)) return value;
      const n = BigInt(value);
      return kind === "DWORD" ? "DWORD (" + hex8(n & 0xffffffffn) + ")" : "QWORD (" + hex8(n >> 32n) + "-" + hex8(n & 0xffffffffn) + ")";
    }

    // A view turns an event's fields into what a rule's category expects, or gives null when the event is not of
    // that category. A field Windows did not record, such as an empty command line on 4688, is not there at all.
    const eventType = (f) => one(f, "eventtype").toLowerCase();
    function view4657(want) {
      return (f) => {
        const op = one(f, "operationtype"), deleted = op === "%%1906";
        if ((want === "add" && op !== "%%1904") || (want === "delete" && !deleted) || (want === "set" && deleted)) return null;
        const out = new Map(f);
        const put = (name, v) => { if (v) out.set(name, v); else out.delete(name); };
        const object = one(f, "objectname"), value = one(f, "objectvaluename");
        put("targetobject", real(object) ? keyOf(object) + "\\" + (real(value) ? value : "(Default)") : "");
        put("details", deleted || !f.has("newvalue") ? "" : detailsOf(one(f, "newvaluetype"), one(f, "newvalue")));
        put("image", real(one(f, "processname")) ? one(f, "processname") : "");
        put("processid", decimal(one(f, "processid")));
        put("eventtype", deleted ? "DeleteValue" : "SetValue");
        put("user", userOf(f, "subject"));
        return out;
      };
    }
    const VIEWS = {
      "": (f) => f,
      "4688": (f) => {
        const out = new Map(f);
        const put = (name, v) => { if (v) out.set(name, v); else out.delete(name); };
        const as = real(one(f, "targetusername"));
        put("image", one(f, "newprocessname"));
        put("parentimage", real(one(f, "parentprocessname")) ? one(f, "parentprocessname") : "");
        put("processid", decimal(one(f, "newprocessid")));
        put("parentprocessid", decimal(one(f, "processid")));
        put("user", userOf(f, as ? "target" : "subject"));
        put("logonid", one(f, as ? "targetlogonid" : "subjectlogonid"));
        put("integritylevel", INTEGRITY[one(f, "mandatorylabel").toLowerCase()] || "");
        if (!real(one(f, "commandline"))) out.delete("commandline"); // Windows records it only when told to
        return out;
      },
      "4657": view4657(""), "4657add": view4657("add"), "4657delete": view4657("delete"), "4657set": view4657("set"),
      "5156": (f) => {
        const out = new Map(f);
        const put = (name, v) => { if (v) out.set(name, v); else out.delete(name); };
        const way = one(f, "direction"), protocol = one(f, "protocol");
        // The path is the drive's number as the kernel has it. Rules and their exceptions name C:\, so it is taken to be
        // that drive. It is a guess, and a match from such an event says so.
        put("image", real(one(f, "application")) ? one(f, "application").replace(/^\\device\\harddiskvolume\d+\\/i, "C:\\") : "");
        put("processid", one(f, "processid"));
        put("sourceip", one(f, "sourceaddress"));
        put("destinationip", one(f, "destaddress"));
        put("destinationport", one(f, "destport"));
        put("protocol", protocol === "6" ? "tcp" : protocol === "17" ? "udp" : protocol);
        put("initiated", way === "%%14593" ? "true" : way === "%%14592" ? "false" : "");
        put("sourceisipv6", f.has("sourceaddress") ? String(one(f, "sourceaddress").includes(":")) : "");
        put("destinationisipv6", f.has("destaddress") ? String(one(f, "destaddress").includes(":")) : "");
        return out;
      },
      "12add": (f) => (eventType(f).startsWith("delete") ? null : f),
      "12delete": (f) => (eventType(f).startsWith("create") ? null : f),
    };

    const SYSTEM = new Set(["eventid", "level", "security_userid"]); // not searched for keywords
    function fieldsOf(event) {
      const f = new Map();
      const add = (name, value) => {
        const k = name === null ? "data" : String(name).toLowerCase(), v = String(value), was = f.get(k);
        if (was === undefined) f.set(k, v);
        else if (Array.isArray(was)) was.push(v);
        else f.set(k, [was, v]);
      };
      add("EventID", event.id);
      if (event.channel) add("Channel", event.channel);
      if (event.provider) add("Provider_Name", event.provider);
      if (event.computer) add("Computer", event.computer);
      if (event.sid) add("Security_UserID", event.sid);
      if (event.level !== undefined) add("Level", event.level);
      // Sigma's specification names a field with its spaces taken out: Defender's "New Value" is NewValue.
      const both = (name, value) => {
        add(name, value);
        if (name !== null && String(name).includes(" ")) add(String(name).replace(/ /g, ""), value);
      };
      const values = event.values;
      if (values) for (let i = 0; i + 1 < values.length; i += 2) both(values[i], values[i + 1]);
      else if (event.data) for (const k of Object.keys(event.data)) both(k, event.data[k]);
      return f;
    }

    // Finds which of many texts are in a text, in one pass (Aho and Corasick), as a table with one step for
    // each letter. Letters that no text has share a column.
    function finder(words) { // [[text, what]]
      const column = new Uint16Array(65536);
      let width = 1;
      const next = [new Map()], out = [null];
      for (const [word, what] of words) {
        let n = 0;
        for (let i = 0; i < word.length; i++) {
          const c = word.charCodeAt(i), k = column[c] || (column[c] = width++);
          let to = next[n].get(k);
          if (to === undefined) { next[n].set(k, to = next.length); next.push(new Map()); out.push(null); }
          n = to;
        }
        (out[n] || (out[n] = [])).push(what);
      }
      const table = new Int32Array(next.length * width), fail = new Int32Array(next.length), more = new Int32Array(next.length);
      const queue = [0];
      for (let at = 0; at < queue.length; at++) {
        const n = queue[at];
        if (n) table.copyWithin(n * width, fail[n] * width, (fail[n] + 1) * width); // where its fall-back goes
        for (const [k, to] of next[n]) {
          fail[to] = n ? table[fail[n] * width + k] : 0;
          more[to] = out[fail[to]] ? fail[to] : more[fail[to]];
          table[n * width + k] = to;
          queue.push(to);
        }
      }
      const told = new Int32Array(next.length); // the event each text was last reported for
      return (text, found, event) => {
        for (let i = 0, n = 0; i < text.length; i++) {
          n = table[n * width + column[text.charCodeAt(i)]];
          // once reported, so were all the shorter texts that end where it does
          for (let m = out[n] ? n : more[n]; m && told[m] !== event; m = more[m]) {
            told[m] = event;
            for (const what of out[m]) found(what);
          }
        }
      };
    }

    // ---- running rules

    const logWords = (channel) => (channel === SYSMON ? "Sysmon's log" : channel === null ? "a Windows event log" : PS.includes(channel) ? "the PowerShell log" : channel === CLASSIC ? "the Windows PowerShell log" : "the " + channel.replace(MS, "") + " log");
    function needsWords(from, ids) {
      const parts = new Map();
      for (const s of from) {
        const name = logWords(s.channel), own = s.ids ? (ids ? s.ids.filter((i) => ids.has(i)) : s.ids) : ids ? [...ids] : null;
        if (own && !own.length) continue;
        const had = parts.get(name) || new Set();
        for (const i of own || []) had.add(i);
        parts.set(name, had);
      }
      return [...parts].map(([name, had]) => name + (had.size ? " (event " + [...had].sort((a, b) => a - b).slice(0, 12).join(", ") + (had.size > 12 ? " and more" : "") + ")" : "")).join(" or ");
    }
    const list = (names) => (names.length < 2 ? names.join("") : names.slice(0, -1).join(", ") + " and " + names[names.length - 1]);

    function compile(rules, options) {
      const now = (options && options.now) || (() => performance.now());
      const budget = (options && options.budget) || MOST.budget;
      const byId = new Map(), byChannel = new Map(), every = []; // the buckets an event can be in
      const buckets = [], channels = new Set();
      let events = 0, values = 0, failed = 0, cells = 0; // cells: the size of the tables made so far
      const bucket = (map, key, view) => {
        let at = map ? map.get(key) : every;
        if (!at) map.set(key, at = []);
        let b = at.find((x) => x.view === view);
        if (!b) { at.push(b = { view, rules: [], shapes: new Map(), ready: false, always: [], finders: [], careful: false }); buckets.push(b); }
        return b;
      };

      const states = rules.map((r, i) => {
        const s = { tree: null, buckets: [], matched: 0, spent: 0, stopped: "", cut: 0, ids: null, from: [], need: null };
        const d = r && r.detect;
        if (!d) { s.stopped = "It was not read."; return s; }
        if (i >= MOST.rules) { s.stopped = "Only the first " + number(MOST.rules) + " rules are run."; return s; }
        if ((values += d.values) > MOST.allValues) { s.stopped = "The rules before it look for more than " + number(MOST.allValues) + " values together, which is all that is run."; return s; }
        s.tree = d.tree;
        s.from = d.from;
        s.ids = numbers(d.tree);
        s.need = required(d.tree);
        for (const src of d.from) {
          const channel = src.channel === null ? null : src.channel.toLowerCase();
          const ids = src.ids ? src.ids.filter((id) => !s.ids || s.ids.has(id)) : s.ids ? [...s.ids] : null;
          if (ids) for (const id of ids) s.buckets.push(bucket(byId, channel + "|" + id, src.view));
          else s.buckets.push(channel === null ? bucket(null, null, src.view) : bucket(byChannel, channel, src.view));
        }
        s.buckets = [...new Set(s.buckets)];
        for (const b of s.buckets) b.rules.push(i);
        return s;
      });
      // (A rule with no channel but a list of numbers is filed under "null|id".)

      function prepare(b) {
        const byField = new Map();
        for (const i of b.rules) {
          const need = states[i].need;
          if (!need) b.always.push(i);
          else for (const [field, text] of need) {
            if (!byField.has(field)) byField.set(field, []);
            byField.get(field).push([text, i]);
          }
        }
        // Plain letters and the rest have a table each, so that a few emoji do not widen every row. A table
        // too large for the memory is not made: its rules are tried on every event, which only costs time.
        const always = new Set(b.always);
        b.finders = [];
        for (const [field, words] of byField) {
          for (const some of [words.filter(([t]) => !/[^\x00-\x7f]/.test(t)), words.filter(([t]) => /[^\x00-\x7f]/.test(t))]) {
            if (!some.length) continue;
            const columns = new Set();
            let letters = 1;
            for (const [text] of some) { letters += text.length; for (let i = 0; i < text.length; i++) columns.add(text.charCodeAt(i)); }
            if (letters * (columns.size + 1) > MOST.table - cells) for (const [, i] of some) always.add(i);
            else { cells += letters * (columns.size + 1); b.finders.push([field, finder(some)]); }
          }
        }
        b.always = [...always];
        b.ready = true;
      }

      const tried = new Int32Array(rules.length); // which event a rule was last tried on
      let turn = 0;

      // ---- one rule on one event
      let view = null, low = null, all = null, allLow = null, current = null, deadline = Infinity, work = 0;
      const lowered = (name, v) => {
        let l = low.get(name);
        if (l === undefined) low.set(name, l = Array.isArray(v) ? v.map((x) => x.toLowerCase()) : v.toLowerCase());
        return l;
      };
      function everything(cased) {
        if (all === null) {
          all = [];
          for (const [name, v] of view) if (!SYSTEM.has(name)) { if (Array.isArray(v)) all.push(...v); else all.push(v); }
        }
        if (cased) return all;
        return allLow || (allLow = all.map((v) => v.toLowerCase()));
      }
      // The clock is only read once there has been some work, so that a quick rule costs no look at it.
      const late = () => {
        if (!deadline) deadline = now() + Math.max(budget - current.spent, 0);
        else if (now() > deadline) throw SLOW;
      };
      const tick = () => { if ((++work & 255) === 0) late(); };
      function holds(t, n, raw, small) {
        tick();
        if (t.re) {
          const test = (v) => {
            const cut = v.length > MOST.text;
            if (cut) current.cut++;
            const hit = t.re.test(cut ? v.slice(0, MOST.text) : v, cut, late);
            if (v.length > 4096) late();
            return hit;
          };
          return Array.isArray(raw) ? raw.some(test) : test(raw);
        }
        if (t.other !== undefined) {
          const other = view.get(t.other);
          if (other === undefined) return false;
          const mine = n.cased ? raw : small, theirs = n.cased ? other : lowered(t.other, other);
          const is = (a, b) => (t.how === "contains" ? a.includes(b) : t.how === "startswith" ? a.startsWith(b) : t.how === "endswith" ? a.endsWith(b) : a === b);
          return [mine].flat().some((a) => [theirs].flat().some((b) => is(a, b)));
        }
        const v = t.raw ? raw : small;
        return Array.isArray(v) ? v.some(t.test) : t.test(v);
      }
      function is(n) {
        let out;
        if (!n.field) {
          const raw = everything(true), small = n.cased || n.tests[0].re ? raw : everything(false);
          const test = (t) => (t.re ? raw : t.raw ? raw : small).some((v) => holds(t, n, v, v));
          out = n.all ? n.tests.every(test) : n.tests.some(test);
        } else {
          const raw = view.get(n.field);
          const small = raw === undefined || n.cased || n.tests[0].re ? raw : lowered(n.field, raw);
          const test = (t) => {
            if (t.exists !== undefined) return (raw !== undefined) === t.exists;
            if (t.isNull) return raw === undefined || (Array.isArray(raw) ? raw.every((v) => v === "") : raw === "");
            return raw !== undefined && holds(t, n, raw, small);
          };
          out = n.all ? n.tests.every(test) : n.tests.some(test);
        }
        return out !== n.neg;
      }
      function truth(n) {
        if (n.op === "is") return is(n);
        if (n.op === "not") return !truth(n.kid);
        const or = n.op === "or";
        for (const k of n.kids) if (truth(k) === or) return or;
        return !or;
      }

      function run(b, i, found) {
        const s = states[i];
        if (tried[i] === turn || s.stopped) return;
        tried[i] = turn;
        current = s;
        const timed = b.careful, from = timed ? now() : 0;
        deadline = timed ? from + Math.max(budget - s.spent, 0) : 0;
        work = 0;
        try {
          if (truth(s.tree)) { s.matched++; found.push(i); }
          if (timed) {
            s.spent += now() - from;
            if (s.spent > budget) s.stopped = "It was too slow and was stopped.";
          }
        } catch (e) {
          s.stopped = e === SLOW ? "It was too slow and was stopped." : "It could not be run on an event of this case.";
        }
      }

      function inBucket(b, fields, event, found, again) {
        const seen = VIEWS[b.view](fields);
        if (!seen) return;
        // Which fields this event records, for stats(): most events of a kind record the same ones.
        let key = event.id + "\n" + String(event.provider || "").toLowerCase();
        for (const name of seen.keys()) key += "\n" + name;
        const shape = b.shapes.get(key);
        if (again) { /* put together from events that are counted already */ }
        else if (shape) shape.count++;
        else {
          const names = new Set(seen.keys());
          if (b.shapes.size < 2000) b.shapes.set(key, { count: 1, names, id: String(event.id) });
          else { // a log made to have endless kinds of event: the rest are counted together
            const rest = b.shapes.get("") || b.shapes.set("", { count: 0, names, id: String(event.id) }).get("");
            rest.count++;
            for (const name of names) rest.names.add(name);
          }
        }
        if (!b.ready) prepare(b);
        view = seen; low = new Map(); all = allLow = null;
        turn++;
        const started = now();
        for (const i of b.always) run(b, i, found);
        for (const [field, find] of b.finders) {
          const v = field ? seen.get(field) : null;
          if (v === undefined) continue;
          const texts = field ? lowered(field, v) : everything(false);
          const hit = (i) => run(b, i, found);
          if (Array.isArray(texts)) for (const t of texts) find(t, hit, turn);
          else find(texts, hit, turn);
        }
        // Once an event has been slow, each rule is timed by itself.
        if (!b.careful && now() - started > 20) b.careful = true;
      }

      // again: this event was put together from others that were seen, such as a long script's parts, so it is
      // matched but not counted a second time among the events looked at.
      function see(event, again) {
        const found = [];
        try {
          if (!again) events++;
          const channel = String(event.channel || "").toLowerCase(), id = Number(event.id);
          if (channels.size < 1000) channels.add(channel);
          const lists = [byId.get(channel + "|" + id), byChannel.get(channel), every.length ? every : undefined, byId.get("null|" + id)];
          if (!lists.some(Boolean)) return found;
          const fields = fieldsOf(event);
          for (const at of lists) if (at) for (const b of at) inBucket(b, fields, event, found, again);
        } catch (e) { failed++; }
        return found.length > 1 ? [...new Set(found)].sort((a, b) => a - b) : found;
      }
      // Is any rule about this event? The log it is in counts as being in the case either way.
      function wants(channel, id) {
        const c = String(channel || "").toLowerCase();
        if (channels.size < 1000) channels.add(c);
        return byId.has(c + "|" + Number(id)) || byChannel.has(c) || every.length > 0 || byId.has("null|" + Number(id));
      }

      // What a tree comes to on a kind of event, when only the names of its fields are known: true, false, or
      // null for "it depends on what the fields say".
      function could(n, shape) {
        if (n.op === "not") { const k = could(n.kid, shape); return k === null ? null : !k; }
        if (n.kids) {
          const or = n.op === "or";
          let open = false;
          for (const k of n.kids) {
            const got = could(k, shape);
            if (got === or) return or;
            if (got === null) open = true;
          }
          return open ? null : !or;
        }
        if (!n.field) return null;
        const has = shape.names.has(n.field);
        let out;
        if (n.field === "eventid") out = n.tests.every((t) => t.test) ? (n.all ? n.tests.every((t) => t.test(shape.id)) : n.tests.some((t) => t.test(shape.id))) : null;
        else if (n.tests.every((t) => t.exists !== undefined)) out = n.all ? n.tests.every((t) => has === t.exists) : n.tests.some((t) => has === t.exists);
        else if (has) out = n.tests.every((t) => t.other !== undefined && !shape.names.has(t.other)) ? false : null;
        else {
          const nothing = (t) => t.isNull === true || t.exists === false;
          out = n.all ? n.tests.every(nothing) : n.tests.some(nothing);
        }
        return out === null ? null : out !== n.neg;
      }

      // For each rule, in the order given: what became of it.
      //   status  "matched", "no match" (it looked and could have matched), "partly" (the same, but some events
      //           lack some of what it asks about), "cannot" (no event records what it needs), "no log" (the
      //           case has no event it is about), "stopped" (it was not run to the end)
      //   why     the same in plain words, "" for a plain "no match" or "matched"
      //   looked, able, matched: events it is about, how many of those could have answered, how many it matched
      //   missing  fields no event records. lacking: fields only some events record, with how many do not
      //   unfiltered  fields that only its exceptions use and that no event records
      function stats() {
        return states.map((s, i) => {
          const out = { status: "stopped", why: s.stopped, looked: 0, able: 0, matched: s.matched, needs: "", missing: [], lacking: [], unfiltered: [], cut: s.cut };
          if (!s.tree) return out;
          out.needs = needsWords(s.from, s.ids);
          const plus = new Map(), minus = new Map();
          fields(s.tree, false, plus, minus);
          const without = new Map(), excepted = new Map();
          for (const b of s.buckets) for (const shape of b.shapes.values()) {
            out.looked += shape.count;
            if (could(s.tree, shape) !== false) out.able += shape.count;
            for (const [field, name] of plus) if (!shape.names.has(field)) without.set(name, (without.get(name) || 0) + shape.count);
            for (const [field, name] of minus) if (!shape.names.has(field)) excepted.set(name, (excepted.get(name) || 0) + shape.count);
          }
          for (const [name, n] of without) { if (n === out.looked) out.missing.push(name); else out.lacking.push({ field: name, events: n }); }
          for (const [name, n] of excepted) if (n === out.looked) out.unfiltered.push(name);
          const looked = number(out.looked) + (out.looked === 1 ? " event" : " events");
          const gaps = [
            out.missing.length ? "none of the " + looked + " records " + list(out.missing) : "",
            ...out.lacking.map((l) => number(l.events) + " of the " + looked + " do not record " + l.field),
            out.cut ? "some text was too long and only its first " + number(MOST.text) + " letters were searched" : "",
          ].filter(Boolean).join("; ");
          if (s.stopped) {
            out.why = s.stopped + (s.matched ? " It matched " + number(s.matched) + " events before that, and may match more." : " It may have matches that were not found.");
            return out;
          }
          if (s.matched) { out.status = "matched"; out.why = gaps ? "Matched, though " + gaps + "." : ""; return out; }
          if (!s.buckets.length) {
            out.status = "cannot";
            out.why = "It asks for an event number that its kind of log does not have, so it can never match.";
          } else if (!out.looked) {
            out.status = "no log";
            const here = s.from.filter((src) => (src.channel === null ? channels.size : channels.has(src.channel.toLowerCase())));
            out.why = here.length ? "It needs " + out.needs + ". The case has " + list([...new Set(here.map((src) => logWords(src.channel)))]) + " but no such event in it." : "It needs " + out.needs + ", which is not in this case.";
            if (failed) out.why += " " + number(failed) + " events could not be looked at.";
          } else if (!out.able) {
            out.status = "cannot";
            out.why = "It could not match: " + (gaps || "none of the " + looked + " records what it asks about") + ". It needs " + out.needs + " with those fields.";
          } else if (gaps || failed) {
            out.status = "partly";
            out.why = "No match, but " + [gaps, failed ? number(failed) + " events could not be looked at" : ""].filter(Boolean).join("; ") + ".";
          } else { out.status = "no match"; out.why = ""; }
          return out;
        });
      }

      return { see, wants, stats };
    }

    return { read, compile, yaml, regex };
  }
  root.TRAWL_SIGMA = sigma;
})(typeof window !== "undefined" ? window : globalThis);
