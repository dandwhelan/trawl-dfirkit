// Reads what three other tools found, so that it can stand beside Trawl's own findings: Hayabusa's timeline, what
// Chainsaw's hunt matched, and THOR's log. docs/evidence/README.md has the contract.
//
//   TRAWL_READERS.hunt().read(bytes, where)    the whole result
//   TRAWL_READERS.hunt().open(where)           { push(bytes), end() } for a file too large to hold whole
//   TRAWL_READERS.hunt().look(bytes, where)    { view(ask) }: one file as a table to search, filter and sort
//   TRAWL_READERS.hunt().mine(head)            whether the start of a file is one of these
//
// The formats are as each tool's own source and manual had them in December 2026:
//   Hayabusa 4.7.0     dfir-timeline as CSV, JSON or JSONL, in any profile: a column is known by its name, never its place.
//   Chainsaw 2.18.3    hunt with --csv, --json or --jsonl. Its mft.csv is a list of files and is read as one, not here.
//   THOR 10.7 and 11   the text log (also with --rfc3339 or --keyval), its JSON in versions 1, 2 and 3, a CSV that has the
//                      log's own keys as columns, and the list of flagged files, <host>_files_md5s.csv.
//
// What another tool says is no record of this machine, so none of it is an event. The result has it in ``hunt``:
//   { tool, form, scans, listed, people, others, rules: [rule], results: [result] }
//            ``people`` and ``others`` are the accounts and other computers it names, so that they can be hidden.
//   rule     { title, level, weight, author, id, file, status, about, tags, refs, n, first, last, loose, left }
//            One for each rule that matched, however low. ``level`` is the tool's own word, "" when the file has none.
//            ``weight`` is 3, 2, or 0 for what is only counted. ``n`` is every match, and ``left`` those with no result here.
//   result   { rules, also, t, loose, how, seen, score, scan, computer, log, event, record, events, path, paths, who, command,
//              detail, hash, n, at }
//            One for each match of weight 2 or more. ``rules`` are places in the list above, the main one first, and ``also``
//            the titles of rules too weak to count. ``t`` is when the thing itself happened, which ``how`` puts in words, and
//            ``seen`` when the scan came across it. ``loose`` is a time with no time zone: nothing may call it UTC.
//            ``event`` and ``record`` are the numbers Windows gave the event, ``events`` those of a match of several.
//
// Every title, author and value is a stranger's text. Passwords, keys and tokens are never returned, and neither is what a
// THOR log says of its licence, which names whose it is.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { head: 65536, value: 1 << 25, row: 1 << 22, line: 1 << 18, results: 100000, each: 5000, rules: 20000, table: 200000, names: 5000, title: 200, about: 600, cell: 300, detail: 500, command: 4000, raw: 4000, path: 1000, paths: 8, docs: 200, pairs: 200 };
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const plural = (n, one, many) => count(n) + " " + (n === 1 ? one : many || one + "s");
    // A piece of a longer text keeps the whole of it in memory. This makes a copy that stands alone.
    const own = (s) => (s.length < 13 ? s : ("~" + s).slice(1));

    // ---- what must not be shown (text.js, evtx.js and links.js have the same lines, and a test compares them)
    const HID = "(hidden)";
    const NAMED = "(?:pass(?:words?|wd|phrase|code)|pwd|secret|token|cookies?|(?:api|access|account|auth|client|encryption|licen[cs]e|master|private|product|secret|shared|signing|storage)[-_ ]?key)";
    const WORTH_HIDING = /pass|obscure|pwd|secret|token|key|cookie|credential|authorization|bearer|securestring|(?:^|\s)["']?[-/]{1,2}(?:p|rp|hp|u|ntlm|rc4|lm|aes|hash)|\bnet1?(?:\.exe)?["']?(?:\s{1,50}|<\/Command>\s{0,50}<Arguments>)use|[?&](?:sig|signature|code|auth)=|:\/\/[^\s\/@]{1,300}@|eyJ|gh[pousr]_|glpat-|AKIA|ASIA|AIza|xox|sk-|(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5}/i;
    // A value is in quotes (written &quot; inside XML) or goes on to the next space, or to the end of its XML element.
    const INXML = "&quot;(?:[^&<\\r\\n]|&(?!quot;)){0,300}(?:&quot;)?", QUOTED = "\\\\?\"[^\"\\r\\n]*\"?|'[^'\\r\\n]*'?|" + INXML, VALUE = "(" + QUOTED + "|(?:[^\\s\"'<]|<(?!/))+)", PART = "(" + QUOTED + "|(?:[^\\s\"';<]|<(?!/))+)";
    const isCode = (v) => v.length < 300 && (/^\(hidden/.test(v) || /^(?:\*|\$?(?:true|false|null)|0x[0-9a-f]{1,16}|%\w+%|<[^<>]*>|--?[a-z][\w-]*(?:[:=].*)?|\/[a-z?]{1,12}(?::.*)?|\([a-z$[(].*|\[[a-z].*|@[({].*|\$[({].*|\$(?:\w+:)?\w*(?:pass|pwd|cred|secret|token|key|cookie|auth|_|input|args)\w*(?:[.[].*)?)$/i.test(v));
    // On the right of an equals sign there may also be a command (Read-Host), a call (f.x()) or the start of a list.
    const isCall = (v) => v.length < 300 && /^(?:[{[(].*|none|(?:add|convertfrom|convertto|get|import|invoke|join|new|out|read|select|set)-[a-z]+\)?|[a-z_][\w.]*\(.*|\$\w+(?:[.:[].*)?)$/i.test(v);
    const put = (v, call) => {
      const q = /^(?:\\?["']|&quot;)/.exec(v), inside = q ? v.slice(q[0].length) : v;
      if (q ? !inside || /^["']|^[\s),;]|^(?:\$\w+|\$\([^)]*\)|\(hidden\)|%\w+%)(?:\\?["']|&quot;)?$/.test(inside) : isCode(v) || (call && isCall(v))) return v; // an empty value, one that ends something else, or a variable in quotes
      return q ? q[0] + HID + (/(?:["']|&quot;)$/.test(inside) ? q[0] : "") : HID;
    };
    const after = (all, before, v) => before + put(v), set = (all, before, v) => before + put(v, true), gone = (all, before) => before + HID;
    const GAP = "(?:\\s{0,20}[:=]\\s{0,20}|[ \\t]{1,40})", WORD = "(?:\"[^\"\\r\\n]*\"|" + INXML + "|[^\\s\"/][^\\s\"]*)", TYPED = "(\"[^\"\\r\\n]*\"?|" + INXML + "|[^\\s\"/*(|&<>](?:[^\\s<]|<(?!/))*)";
    const TO = "[\"']?(?:\\s{1,20}|</Command>\\s{0,50}<Arguments>)", NET = "\\bnet1?(?:\\.exe)?" + TO; // from a program to its arguments, also as a task writes them
    const many = (text) => new RegExp(text, "gi");
    // Programs that take a password as -p. The rest of the line is read with that in mind.
    const TAKES_P = many("\\b(?:p[as]exec(?:64|svc)?|ps(?:kill|list|service|loggedon|info|shutdown)(?:64)?|wmic|schtasks|sqlcmd|osql|bcp|sshpass|plink|pscp|psftp|winscp|cmdkey|runas|crackmapexec|netexec|nxc|evil-winrm|xfreerdp|mysql\\w{0,12}|curl|(?:win|un)?rar|7z[arg]?)(?:\\.exe|\\.com)?" + TO + "[^\\r\\n]{0,4000}");
    const APART = many("([\\s>][\"']?[-/](?:rp|pw|p)" + GAP + ")" + VALUE);
    const withP = (line) => (/^(?:mysql|(?:win|un)?rar|7z)/i.test(line) ? line.replace(/(\s"-h?p)([^"\r\n]+)/g, gone).replace(/([\s>]'?-h?p)("[^"\r\n]*"?|(?:[^\s"'<]|<(?!\/))+)/g, gone)
      : /^curl/i.test(line) ? line.replace(/(\s(?:-u|-U|--(?:proxy-)?user)\s{0,20}["']?[^\s:"']{1,200}:)([^\s"']+)/g, after) : line.replace(APART, after));
    const HIDE = [
      [/-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[^-]*(?:-----END [A-Z ]{0,40}PRIVATE KEY-----)?/g, HID],
      // tokens that are known by their shape, and Windows product keys
      [/\b(?:eyJ[\w-]{8,}\.[\w-]{4,}(?:\.[\w-]*)?|gh[pousr]_\w{20,}|github_pat_\w{20,}|glpat-[\w-]{16,}|A[KS]IA[0-9A-Z]{16}|AIza[\w-]{30,}|xox[a-z]-[\w-]{10,}|sk-[\w-]{20,}|(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5})/g, HID],
      [/(:\/\/[^\s:@\/"']{1,200}:)([^\s@"']{1,200})(?=@)/g, after],                                          // https://name:password@host
      [many("([?&][\\w.-]{0,40}?(?:" + NAMED + "|sig|signature|code|auth|key)=)([^\\s&\"'<>]+)"), after],
      [/(\bauthorization["']?\]?\s{0,20}[:=,]\s{0,20}["']?(?:(?:bearer|basic|token|digest|ntlm|negotiate)\s{1,20})?)([^\s"',;]+)/gi, (all, before, v) => before + (/^(?:bearer|basic|token|digest|ntlm|negotiate)$/i.test(v) ? v : put(v, true))],
      [/(\bbearer\s{1,20})([\w.~+/=-]{16,})/gi, gone],
      [/(\bcookie["']?\s{0,20}:\s{0,20}["']?)([^"'\s$(:][^"'\r\n]*)/gi, gone],
      [/((?:"[^"\r\n]{1,300}"|'[^'\r\n]{1,300}'))(?=\s{0,20}\|\s{0,20}ConvertTo-SecureString)/gi, (v) => put(v)],
      [many("(ConvertTo-SecureString\\s{1,20}(?:-String\\s{1,20})?)" + VALUE), after],
      [many("((?:Network|PS)Credential[\"']?\\]?(?:::new)?\\s{0,20}(?:-ArgumentList\\s{0,20})?\\(?\\s{0,20}(?:\"[^\"\\r\\n]*\"|'[^'\\r\\n]*'|[^\\s\"',()]{1,200})\\s{0,20},\\s{0,20})" + PART), set],
      [many("(<[\\w:.-]{0,60}?" + NAMED + "(?:\\s[^<>]{0,300})?>\\s{0,50}(?:<value>)?)([^<]+)"), gone],
      [many("(" + NET + "user\\s{1,20}" + WORD + "\\s{1,20})" + TYPED), after],                               // net user name password /add
      [many("(" + NET + "use\\s{1,20}(?:[^\\s\\\\]{1,20}\\s{1,20})?\"?\\\\\\\\[^\\s\"]+\"?\\s{1,20})" + TYPED), after], // net use X: \\server\share password
      [many("(" + NET + "use\\s[^\\r\\n]{0,400}?/user:(?:\"[^\"\\r\\n]*\"|\\S+)\\s{1,20})" + TYPED), after],
      [TAKES_P, withP],
      // rclone takes its settings as pairs of words: rclone config create name sftp host x pass y
      [many("\\brclone(?:\\.exe)?[\"']?\\s{1,20}(?:config\\s{1,20}(?:create|update|password)|obscure)\\s[^\\r\\n]{0,4000}"),
        (line) => line.replace(many("(\\s(?:obscure|\\w{0,30}pass(?:word)?2?|token|bearer_token|key_pem|\\w{0,30}secret\\w{0,20}|api_key|key|\\w{0,30}credentials)\\s{1,20})" + VALUE), after)],
      [/((?:^|\s)["']?[-/](?:ntlm|rc4|lm|aes128|aes256|hashes|hash|pth)(?:[:=]|\s{1,20}))((?:[0-9a-f]{32})?:[0-9a-f]{32}|[0-9a-f]{32,64})(?![\w])/gi, (all, before, v) => (/hash["']?.$/i.test(before) && !v.includes(":") ? all : before + HID)], // a password's hash, used in place of it
      [many("((?:^|[\\s\"'(,;=|&`>])[-/]{1,2}(?!no[-_]?pass)(?!bypass)[\\w-]{0,40}?(?:" + NAMED + "|pass|pw)" + GAP + ")" + VALUE), after],   // -Password x, /password:x, --api-key=x
      [many("((?:PublicKey)?(?:" + NAMED + "|\\bpass)\\\\?[\"']?\\]?\\s{0,20}(?:=(?!=)|:(?![:/\\\\]))\\s{0,20})" + PART), (all, before, v) => (/^publickey/i.test(before) ? all : set(all, before, v))],                          // password=x, "token": "x", $secret = 'x'
      [many("((?:^|[\\s>])[\"']?[-/]p:)" + VALUE), (all, before, v) => (/^\w+=/.test(v) ? all : before + put(v))],                 // /p:x, but /p:Name=Value is a build setting
    ];
    function hide(text) {
      let s = String(text === undefined || text === null ? "" : text);
      if (WORTH_HIDING.test(s)) for (const [find, put] of HIDE) s = s.replace(find, put);
      return s;
    }
    // A value whose own name says it is a secret. A number that points at one is not one.
    const SECRET_NAME = new RegExp("^(?!.*public).{0,200}(?:" + NAMED + "|credentials?|ntlm|nthash|lmhash)$", "i");
    const NO_SECRET = /^(?:|-|%%\d+|\d{1,3}|0x[0-9a-f]+|true|false|\{[^}]*\}|\(hidden\))$/i;
    // A command can be packed as Base64. When what it stands for has a secret in it, none of it is shown.
    const PACKED = /[A-Za-z0-9+/]{24,}={0,2}/g;
    function unpacked(code) {
      let raw = "", text = "";
      try { raw = atob(code.replace(/=+$/, "").slice(0, 20000 - (code.replace(/=+$/, "").length % 4 === 1 ? 1 : 0))); } catch (e) { return ""; }
      if (raw.charCodeAt(1)) return raw;
      for (let i = 0; i + 1 < raw.length; i += 2) text += String.fromCharCode(raw.charCodeAt(i) | raw.charCodeAt(i + 1) << 8);
      return text;
    }
    const safe = (text) => { const s = hide(text); return s.length < 24 ? s : s.replace(PACKED, (x) => { const said = unpacked(x); return said && hide(said) !== said ? "(packed, with something hidden in it)" : x; }); };
    const shown = (name, value) => (SECRET_NAME.test(name) && !NO_SECRET.test(value) ? HID : safe(value));

    // One line with nothing in it that moves the cursor or turns the letters round.
    const cut = (s, most) => own(s.length > most ? s.slice(0, most) + "…" : s);
    const words = (v, most) => cut(String(v === undefined || v === null ? "" : v).slice(0, most * 4 + 100).replace(/[\p{Cc}\p{Cf}\u2028\u2029]+/gu, " ").replace(/ {2,}/g, " ").trim(), most);
    const EMPTY = /^(?:|-|n\/a|none|null|dup|\((?:null|none|no value)\)|not set|unknown)$/i;
    const some = (v) => { const s = v === undefined || v === null ? "" : String(v).trim(); return EMPTY.test(s) ? "" : s; };
    const numberOf = (v) => { const n = typeof v === "number" ? v : /^\d{1,15}$/.test(String(v === undefined || v === null ? "" : v).trim()) ? +v : 0; return Number.isSafeInteger(n) && n > 0 ? n : 0; };
    const plain = (name) => String(name).toLowerCase().replace(/[^a-z0-9]/g, "");

    // ---- times
    const MONTHS = "jan feb mar apr may jun jul aug sep oct nov dec".split(" ");
    const ISO = /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,]\d+)?\s?(Z|UTC|[+-]\d\d:?\d\d)?$/i;
    const DASHED = /^(\d\d)-(\d\d)-(\d{4}) (\d\d):(\d\d):(\d\d)(?:\.\d+)?(?: ([AP]M))?(?: (Z|[+-]\d\d:?\d\d))?$/i;
    const MAIL = /^(?:[A-Z][a-z]{2}, {1,2})?(\d{1,2}) ([A-Z][a-z]{2}) (\d{4}) (\d\d):(\d\d):(\d\d)(?:\.\d+)? (Z|UTC|GMT|[+-]\d\d:?\d\d)$/i;
    const ANSI = /^(?:[A-Z][a-z]{2} )?([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d)(?:\.\d+)? (\d{4})$/i;
    const DOTTED = /^(\d\d)\.(\d\d)\.(\d{4}) (\d\d):(\d\d):(\d\d)(?:\.\d+)?$/;
    function stamp(y, mo, d, h, mi, s) {
      if (!(y >= 1980 && y < 2200 && mo >= 1 && mo <= 12 && d >= 1 && h < 24 && mi < 60 && s < 61)) return 0;
      const t = Date.UTC(y, mo - 1, d, h, mi, s) / 1000;
      return new Date(Date.UTC(y, mo - 1, d)).getUTCDate() === d ? t : 0;
    }
    const offset = (z) => { const m = /^([+-])(\d\d):?(\d\d)$/.exec(z || ""); return m ? (m[1] === "+" ? 1 : -1) * (m[2] * 3600 + m[3] * 60) : 0; };
    // ``alt`` is the same time read with the day first, where only the rest of the file can say which it is.
    const NONE = { t: 0, alt: 0, either: false, loose: false };
    const made = (t, z) => (t ? { t: t - offset(z), alt: 0, either: false, loose: !z } : NONE);
    function when(v) {
      const s = typeof v === "string" ? v.trim() : "";
      let m;
      if (s.length < 14 || s.length > 60) return NONE;
      if ((m = ISO.exec(s))) return made(stamp(+m[1], +m[2], +m[3], +m[4], +m[5], +m[6]), m[7]);
      if ((m = DASHED.exec(s))) {
        const h = m[7] ? (+m[4] % 12) + (/p/i.test(m[7]) ? 12 : 0) : +m[4], month = made(stamp(+m[3], +m[1], +m[2], h, +m[5], +m[6]), m[8]), day = m[7] ? NONE : made(stamp(+m[3], +m[2], +m[1], h, +m[5], +m[6]), m[8]);
        return m[7] ? month : month.t || day.t ? { t: month.t, alt: day.t, either: true, loose: !m[8] } : NONE;
      }
      if ((m = MAIL.exec(s))) return made(stamp(+m[3], MONTHS.indexOf(m[2].toLowerCase()) + 1, +m[1], +m[4], +m[5], +m[6]), m[7]);
      if ((m = ANSI.exec(s))) return made(stamp(+m[6], MONTHS.indexOf(m[1].toLowerCase()) + 1, +m[2], +m[3], +m[4], +m[5]), "");
      if ((m = DOTTED.exec(s))) return made(stamp(+m[3], +m[2], +m[1], +m[4], +m[5], +m[6]), "");
      return NONE;
    }
    // 03-04-2026 is March in Hayabusa's American time and April in its European one. The whole file says which: a number
    // over 12 settles it, and if there is none, when the file was saved (nothing in it can be later) or the order of the lines.
    function orders(saved) {
      let any = 0, day = 0, month = 0, wasM = 0, wasD = 0, backM = 0, backD = 0, lateM = 0, lateD = 0;
      const late = saved ? saved + 172800 : Infinity;
      return {
        see(T) {
          if (!T.either) return;
          any++;
          if (!T.t) day++; else if (!T.alt) month++;
          if (T.t) { if (T.t < wasM) backM++; wasM = T.t; if (T.t > late) lateM++; }
          if (T.alt) { if (T.alt < wasD) backD++; wasD = T.alt; if (T.alt > late) lateD++; }
        },
        end() {
          if (!any || day || month) return { day: day > month, note: "" };
          if (!lateM !== !lateD) return { day: !lateD, note: `The dates in this file could be read day first or month first. ${lateD ? "Month" : "Day"} first is taken, because the other way some would be later than the file itself.` };
          if (backM !== backD) return { day: backD < backM, note: `The dates in this file could be read day first or month first. ${backD < backM ? "Day" : "Month"} first is taken, because the lines are in order of time that way.` };
          return { day: false, note: "The dates in this file could be read day first or month first, and nothing in it says which. Month first is taken, so check one against another record." };
        },
      };
    }
    const savedOf = (where) => (where && +where.modified > 0 ? +where.modified : 0);
    const stampText = (t) => new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ");
    function seenOf(v, saved) {
      const T = when(v), m = /^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d)$/.exec(String(v || ""));
      if (T.t) return stampText(T.t) + (T.loose ? "" : " UTC");
      if (!m) return "";
      const month = MONTHS.indexOf(m[1].toLowerCase()) + 1, year = saved ? new Date(saved * 1000).getUTCFullYear() : 0;
      let t = year ? stamp(year, month, +m[2], +m[3], +m[4], +m[5]) : 0;
      if (t > saved + 172800) t = stamp(year - 1, month, +m[2], +m[3], +m[4], +m[5]);
      return t ? stampText(t) + " UTC" : `${m[2]} ${m[1]} ${m[3]}:${m[4]}:${m[5]} UTC`;
    }

    // ---- levels: the tool's own word in full, and what it weighs here
    const LEVELS = { emer: ["emergency", 3], emergency: ["emergency", 3], crit: ["critical", 3], critical: ["critical", 3], high: ["high", 3], med: ["medium", 2], medium: ["medium", 2], low: ["low", 0], info: ["informational", 0], informational: ["informational", 0], undef: ["undefined", 0], undefined: ["undefined", 0] };
    const levelOf = (v) => { const s = words(v, 20).toLowerCase(); return Object.hasOwn(LEVELS, s) ? LEVELS[s] : [s, 2]; };
    const THOR_LEVELS = { alert: ["Alert", 3], warning: ["Warning", 2], notice: ["Notice", 0], info: ["Info", 0], debug: ["Debug", 0], error: ["Error", 0] };
    // What THOR says of a score by itself. A result's level comes of all its reasons together, so only the strongest has it.
    const byScore = (n) => (n >= 81 ? THOR_LEVELS.alert : n >= 60 ? THOR_LEVELS.warning : n >= 40 ? THOR_LEVELS.notice : THOR_LEVELS.info);

    // ---- MITRE ATT&CK, written the way a Sigma rule writes it
    const TACTICS = { recon: "reconnaissance", resdev: "resource-development", initaccess: "initial-access", exec: "execution", persis: "persistence", privesc: "privilege-escalation", evas: "defense-evasion", stealth: "stealth", defimpair: "defense-impairment", credaccess: "credential-access", disc: "discovery", latmov: "lateral-movement", collect: "collection", c2: "command-and-control", exfil: "exfiltration", impact: "impact" };
    const listOf = (v) => (Array.isArray(v) ? v : typeof v === "string" ? v.split(/ ¦ |[,;\r\n\t]+/) : []).filter((x) => typeof x === "string").map((x) => x.trim()).filter((x) => !EMPTY.test(x)).slice(0, 30);
    function tagsOf(tactics, tags) {
      const out = [];
      for (const x of listOf(tactics)) { const key = plain(x.replace(/^attack\./i, "")); out.push("attack." + (Object.hasOwn(TACTICS, key) ? TACTICS[key] : x.replace(/^attack\./i, "").toLowerCase().replace(/[ _]+/g, "-"))); }
      for (const x of listOf(tags)) { const m = /^(?:attack\.)?(t\d{4})(?:[._](\d{3}))?$/i.exec(x); out.push(m ? "attack." + m[1].toLowerCase() + (m[2] ? "." + m[2] : "") : x); }
      return [...new Set(out)].slice(0, 30).map((x) => words(x, 80));
    }

    // ---- paths
    const IS_PATH = /^(?:\\\\\?\\|\\\?\?\\)?(?:[A-Za-z]:\\|\\\\[\w.$-]+\\|\\Device\\|\\SystemRoot\\|%\w+%\\|SYSVOL\\|\/(?!\/))[^"<>|*?\r\n]*$/;
    const IN_TEXT = /"((?:[A-Za-z]:|\\\\[\w.$-]{1,80}|%\w{1,40}%)\\[^"<>|*?\r\n]{1,500})"|((?:[A-Za-z]:|\\\\[\w.$-]{1,80}|%\w{1,40}%)\\[^\s"'<>|*?,;()=]{1,500})|(?:^|[\s"'=:])(\/(?:[\w.@+~-]{1,80}\/){1,20}[\w.@+~-]{1,120})/g;
    const once = (s) => (/^[A-Za-z]:\\\\/.test(s) && !/[^\\]\\[^\\]/.test(s) ? s.replace(/\\\\/g, "\\") : s); // with every backslash written twice
    const bare = (v) => { const s = once(String(v).trim().replace(/^["']+|["']+$/g, "").trim()); return s.length <= MOST.path && IS_PATH.test(s) ? s : ""; };
    function pathsIn(values) {
      const out = [], put = (p) => { if (p && p.length > 3 && out.length < MOST.paths && !out.includes(p)) out.push(own(p)); };
      for (const v of values) {
        if (!v || out.length >= MOST.paths) continue;
        const s = String(v).slice(0, 8000), whole = bare(s);
        // "C:\Program Files\x\y.exe" is a path, and "C:\Windows\cmd.exe /c dir C:\Users" is a command.
        if (whole && !/\s["']?[-/]\w|\.(?:exe|com|cmd|bat)\s/i.test(whole)) { put(whole); continue; }
        for (const m of s.matchAll(IN_TEXT)) put(m[1] || m[2] || m[3]);
      }
      return out;
    }

    // ---- what an event says, field by field
    // The short names Hayabusa gives the logs.
    const LOGS = { sec: "Security", sys: "System", app: "Application", sysmon: "Sysmon", pwsh: "PowerShell", pwshclassic: "Windows PowerShell", defender: "Defender", tasksch: "Task Scheduler", wmi: "WMI activity", winrm: "WinRM", "rdp-client": "RDP client", bitscli: "BITS client", codeinteg: "Code integrity", firewall: "Windows Firewall", ntlm: "NTLM", openssh: "OpenSSH", printadm: "Print service", printop: "Print service", smbclisec: "SMB client", "dns-svr": "DNS server", exchange: "Exchange management" };
    const LONG_LOGS = [[/sysmon/i, "Sysmon"], [/powershell[\\/%4]*operational/i, "PowerShell"], [/windows defender/i, "Defender"], [/taskscheduler/i, "Task Scheduler"], [/wmi-activity/i, "WMI activity"], [/winrm/i, "WinRM"], [/localsessionmanager/i, "Remote Desktop sessions"], [/remoteconnectionmanager/i, "Remote Desktop connections"], [/rdpclient/i, "RDP client"], [/firewall with advanced/i, "Windows Firewall"], [/bits-client/i, "BITS client"]];
    function logOf(v) {
      const s = some(v).replace(/^.*[\\/](?=[^\\/]+\.evtx$)/i, "").replace(/\.evtx$/i, ""), low = s.toLowerCase();
      if (Object.hasOwn(LOGS, low)) return LOGS[low];
      const known = LONG_LOGS.find(([rx]) => rx.test(s));
      return known ? known[1] : words(s.replace(/%4/g, "/"), 100);
    }
    const flat = (v) => (v === null || v === undefined ? "" : typeof v === "object" ? (Array.isArray(v) ? v.slice(0, 100).map(flat).filter(Boolean).join(", ") : Object.hasOwn(v, "#text") ? flat(v["#text"]) : JSON.stringify(v).slice(0, MOST.raw)) : String(v));
    // "Proc: C:\x.exe ¦ User: OFFICE\sam", with new lines or tabs between them when Hayabusa was asked for those.
    function fieldsOf(text) {
      const s = String(text), out = [];
      if (EMPTY.test(s.trim())) return out;
      for (const part of s.includes(" ¦ ") ? s.split(" ¦ ") : s.split(/\r?\n|\t/)) {
        const m = /^\s*([A-Za-z][\w .()/-]{1,60}?):(?: ([\s\S]*)|$)/.exec(part);
        if (m) out.push([m[1], m[2] || ""]); else if (out.length) out[out.length - 1][1] += " ¦ " + part; else if (part.trim()) out.push(["", part]);
        if (out.length >= MOST.pairs) break;
      }
      return out;
    }
    const entriesOf = (v) => (typeof v === "string" ? fieldsOf(v) : v && typeof v === "object" && !Array.isArray(v) ? Object.keys(v).slice(0, MOST.pairs).map((k) => [k, flat(v[k])]) : []);
    // The event data in Chainsaw's CSV is YAML: a name and a value on a line, and a long value on the lines below, further in.
    function yamlOf(text) {
      const out = [];
      let block = false;
      for (const line of String(text).split(/\r?\n/)) {
        const m = /^([^\s:#'"-][^:]{0,80}|'[^']{1,80}'|"[^"]{1,80}"):(?: (.*))?$/.exec(line);
        if (m) {
          let v = (m[2] || "").trim();
          block = !v || /^[|>][-+\d]{0,3}$/.test(v);
          if (block) v = "";
          else if (/^'.*'$/.test(v)) v = v.slice(1, -1).replace(/''/g, "'");
          else if (/^".*"$/.test(v)) { try { v = JSON.parse(v); } catch (e) { v = v.slice(1, -1); } }
          out.push([m[1].replace(/^["']|["']$/g, ""), v]);
          if (out.length >= MOST.pairs) break;
        } else if (out.length && line.trim()) { const last = out[out.length - 1]; if (last[1].length < 65536) last[1] += (last[1] ? "\n" : "") + line.trim(); }
      }
      return out;
    }
    const COMMAND = ["cmdline", "commandline", "processcommandline", "command", "scriptblock", "scriptblocktext", "hostapplication", "launchstring", "payload"];
    const PATHS = ["path", "targetfilename", "tgtfile", "filepath", "file", "filename", "imageloaded", "imagepath", "servicefilename", "svcpath", "objectname", "relativetargetname", "image", "proc", "newprocessname", "process", "processname", "application", "applicationpath", "tgtproc", "targetimage", "srcproc", "sourceimage"];
    const WHO = ["user", "srcuser", "subjectusername", "tgtuser", "targetusername", "acct", "account", "accountname", "username", "detectionuser", "targetuser", "sourceuser"];
    // In these the account the event is about is the one that signed in or tried to.
    const SIGN_IN = new Set([4624, 4625, 4634, 4647, 4648, 4768, 4769, 4770, 4771, 4776, 4778, 4779, 1149, 21, 22, 23, 24, 25, 261]);
    const TARGET = ["tgtuser", "targetusername", "user", "username", "acct", "account"];
    const DOMAINS = { subjectusername: "subjectdomainname", targetusername: "targetdomainname" };
    const PARENT = ["parentcmdline", "parentcommandline"];
    // The names that say the most, first and in plain words. The others follow under their own.
    const SAID_AS = { rulename: "Name", tgtobj: "Key", targetobject: "Key", regkey: "Key", details: "Value", newvalue: "Value", svc: "Service", servicename: "Service", taskname: "Task", task: "Task", log: "Log", threat: "Threat", threatname: "Threat", name: "Name",
      srcip: "From", ipaddress: "From", sourceip: "From", sourceaddress: "From", clientaddress: "From", srccomp: "From the computer", srchost: "From the computer", workstationname: "From the computer", workstation: "From the computer", sourcehostname: "From the computer", tgtip: "To", destinationip: "To", destaddress: "To", tgtport: "Port", destinationport: "Port", destport: "Port", tgthost: "To the computer", destinationhostname: "To the computer", targetservername: "To the computer",
      query: "Asked for", queryname: "Asked for", type: "Type", logontype: "Type of sign-in", srcproc: "By", sourceimage: "By", proc: "By", image: "By", modifyingapplication: "By", tgtproc: "To the program", targetimage: "To the program", tgtuser: "For the account", targetusername: "For the account", targetuser: "For the account", srcuser: "By the account", sourceuser: "By the account", access: "Access", grantedaccess: "Access", sig: "Signed by", signature: "Signed by", localports: "Port here", remoteports: "Port there" };
    const FIRST = Object.keys(SAID_AS);
    const NO_USE = /guid|hash|(?:process|thread|logon|session)id$|^(?:p?pid|parentpid|srcpid|tgtpid|l?lid|sid)$|sid$|utctime$|^(?:fileversion|company|product|description|integritylevel|mandatorylabel|origfilename|originalfilename|keylength|startaddress|startmodule|startfunction|transmittedservices|impersonationlevel|virtualaccount|elevatedtoken|restrictedadminmode|logonprocessname|ipport|srcport|sourceport|currentdirectory|providername|eventsystemprovider|calltrace|contextinfo)$|packagename$|startkey$|isipv\d$|portname$|domainname$|^subjectusername$|^(?:targetoutbound|targetlinked|parent|remotemachine|localonly|loosesource|embedded|schema|unused)/;
    // What Windows itself adds to a script block, a firewall rule or a Defender event, which says nothing of what was done.
    const NO_NEWS = new Set(["messagenumber", "messagetotal", "scriptblockid", "tokenelevationtype", "edgetraversal", "flags", "origin", "securityoptions", "rulestatus", "active", "profiles", "interfacetypes", "modifyinguser", "additionalactionsstring", "additionalactionsid", "actionid", "categoryid", "typeid", "typename", "severityid", "originid", "originname", "sourceid", "statuscode", "statusdescription", "state", "executionid", "executionname", "preexecutionstatus", "postcleanstatus",
      "threatid", "fwlink", "engineversion", "productname", "productversion", "signatureversion", "securityintelligenceversion", "errorcode", "errordescription", "remediationuser", "detectiontime", "version", "opcode", "task_", "execution", "keywords", "correlation"]);
    const IS_WHO = /(?:user(?:name|context)?|accountname|acct|requester|owner)$/, IS_WHERE = /(?:workstation(?:name)?|computer(?:name)?|host(?:name)?|servername|comp)$/;
    function tell(out, fields, event) {
      const map = new Map();
      for (const [k, v] of fields) { const key = plain(k), s = some(v); if (s && s !== "*" && !/^\{[0-9a-f-]{36}\}$/i.test(s) && !map.has(key)) map.set(key, [k, s]); }
      if (out.log === "Sysmon") map.delete("rulename"); // only which line of Sysmon's settings it was
      const used = new Set(), take = (names) => { for (const n of names) if (map.has(n)) { used.add(n); return n; } return ""; }, of = (n) => (n ? map.get(n)[1] : "");
      const command = of(take(COMMAND)), who = take(SIGN_IN.has(event) ? TARGET : WHO), domain = who && DOMAINS[who] && map.has(DOMAINS[who]) ? map.get(DOMAINS[who])[1] : "";
      out.command = cut(safe(command.slice(0, MOST.command * 2)).replace(/(?!\n)[\p{Cc}\p{Cf}]/gu, " ").trim(), MOST.command);
      out.who = words((domain && !of(who).includes("\\") ? domain + "\\" : "") + of(who), 100);
      for (const n of PATHS) { if (!map.has(n)) continue; const p = bare(of(n)) || pathsIn([of(n)])[0] || ""; if (p) { used.add(n); out.path = own(p); break; } }
      out.paths = pathsIn([out.path || "", ...PATHS.map((n) => (map.has(n) ? of(n) : "")), command, ...PARENT.map((n) => (map.has(n) ? of(n) : "")), ...["parentimage", "parentprocessname", "details", "newvalue", "taskcontent", "taskcontentnew"].map((n) => (map.has(n) ? of(n) : ""))]);
      for (const [key, [, v]] of map) if (v.length < 80) { if (IS_WHO.test(key)) out.names.push([1, words(v, 80)]); else if (IS_WHERE.test(key)) out.names.push([0, words(v, 80)]); }
      const said = [];
      let long = 0;
      const put = (name, v) => { if (long > MOST.detail) return; const s = words((name ? name + ": " : "") + (SECRET_NAME.test(name) && !NO_SECRET.test(v) ? HID : safe(v.slice(0, 1000))), 200); said.push(s); long += s.length + 2; };
      for (const key of FIRST) if (map.has(key) && !used.has(key)) { used.add(key); if (!said.some((x) => x.endsWith(": " + map.get(key)[1]))) put(SAID_AS[key], map.get(key)[1]); }
      for (const [key, [k, v]] of map) if (!used.has(key) && !NO_USE.test(key) && !NO_NEWS.has(key)) put(k, v);
      const parent = take(PARENT);
      if (parent) put("Started by", of(parent));
      out.detail = cut(said.join("; "), MOST.detail);
    }

    // ---- taking a file apart: the rows of a table, the lines of a log, and the values of any sort of JSON
    // ``each`` gets the cells and the line a row starts on. A value in quotes can go on over several lines.
    function table(sep, each, odd) {
      const END = sep === "," ? /[,\n]/g : sep === ";" ? /[;\n]/g : /[\t\n]/g;
      let rest = "", line = 1;
      function run(last) {
        let start = 0, at = 0, cells = [];
        const row = () => {
          const lines = rest.slice(start, at).split("\n").length - 1;
          if (cells.length > 1 || cells[0]) each(cells, line);
          line += lines; start = at; cells = [];
        };
        while (at < rest.length || (last && cells.length)) {
          let cell = "";
          if (rest[at] === '"') {
            let end = at + 1, twice = false;
            for (;;) {
              end = rest.indexOf('"', end);
              if (end < 0 || (end === rest.length - 1 && !last)) { end = -1; break; }
              if (rest[end + 1] !== '"') break;
              twice = true; end += 2;
            }
            if (end < 0) {
              if (!last && rest.length - start < MOST.row) break; // the rest of it is in the next piece
              // A quote that never ends: that line is not one, and the next may be.
              const next = rest.indexOf("\n", start);
              odd();
              if (next < 0) { start = at = rest.length; cells = []; break; }
              at = next + 1; cells = []; line++; start = at;
              continue;
            }
            cell = rest.slice(at + 1, end);
            if (twice) cell = cell.replace(/""/g, '"');
            at = end + 1;
          }
          END.lastIndex = at;
          const m = END.exec(rest);
          if (!m && !last) { if (rest.length - start > MOST.row) { odd(); start = at = rest.length; cells = []; } break; }
          const stop = m ? m.index : rest.length;
          if (stop > at) cell += rest.slice(at, stop).replace(/\r$/, "");
          cells.push(cell);
          at = stop + 1;
          if (!m || m[0] === "\n") { at = Math.min(at, rest.length); row(); if (!m) break; }
        }
        rest = rest.slice(start);
      }
      return { push(text) { rest += text; run(false); }, end() { run(true); rest = ""; } };
    }
    function lines(each) {
      let rest = "", n = 0;
      return {
        push(text) {
          rest += text;
          let at = 0;
          for (let end; (end = rest.indexOf("\n", at)) >= 0; at = end + 1) each(rest.slice(at, Math.min(end, at + MOST.line)).replace(/\r$/, ""), ++n);
          rest = rest.slice(at);
          if (rest.length > MOST.row) rest = rest.slice(0, MOST.line); // no line is that long
        },
        end() { if (rest) each(rest.slice(0, MOST.line).replace(/\r$/, ""), ++n); rest = ""; },
      };
    }
    // One object on each line, one after another over many lines, or all in one list: it is the same to this.
    function values(each, odd) {
      const OUT = /["{}]/g, IN = /["\\]/g;
      let text = "", at = 0, from = -1, depth = 0, quoted = false, long = false, n = 0;
      const give = (s) => { n++; let v; try { v = JSON.parse(s); } catch (e) { odd(); return false; } each(v, n); return true; };
      function run() {
        while (at < text.length) {
          const rx = quoted ? IN : OUT;
          rx.lastIndex = at;
          const m = rx.exec(text);
          if (!m) { at = text.length; break; }
          at = m.index + 1;
          if (m[0] === "\\") at++; // whatever is next, also when it is in the next piece
          else if (m[0] === '"') quoted = !quoted;
          else if (m[0] === "{") { if (!depth++) { from = m.index; long = false; } } else if (depth && !--depth) { if (long) odd(); else give(text.slice(from, at)); from = -1; }
        }
        const keep = depth ? from : at;
        // Too long to be a result. What is held of it goes, and the end of it is still looked for.
        if (depth && at - from > MOST.value) { long = true; at -= text.length; text = ""; from = 0; return; }
        if (keep > 0) { text = text.slice(keep); at -= keep; if (depth) from = 0; }
      }
      return {
        push(more) { text += more; run(); },
        // A record that was cut off takes what follows with it, so the lines after it are tried one by one.
        end() { if (!depth || long) return; const [, ...after] = text.split("\n"); odd(); for (const line of after) if (/^\s*\{.*\}\s*,?\s*$/.test(line)) give(line.trim().replace(/,$/, "")); },
      };
    }

    // ---- Hayabusa
    function hayabusa(get, at) {
      const level = levelOf(get("level"));
      return { at, computer: some(get("computer")), time: when(get("timestamp") || get("datetime")),
        rules: [{ title: get("ruletitle") || get("message"), level: level[0], weight: level[1],
          rest: () => ({ author: listOf(get("ruleauthor")).join(", "), id: some(get("ruleid")), file: some(get("rulefile")), status: some(get("status")), about: "", tags: tagsOf(get("mitretactics"), get("mitretags")), refs: [] }) }],
        more(out) {
          out.log = logOf(get("channel")); out.event = numberOf(get("eventid")); out.record = numberOf(get("recordid"));
          tell(out, [...entriesOf(get("details") || get("allfieldinfo")), ...entriesOf(get("extrafieldinfo"))], out.event);
          if (/^(?:y|yes|true)$/i.test(some(get("recoveredrecord")))) out.detail = cut("From a deleted record that was recovered; " + out.detail, MOST.detail);
        } };
    }

    // ---- Chainsaw
    const systemOf = (doc) => { const e = doc && doc.data && doc.data.Event; return (e && e.System) || {}; };
    const eventId = (sys) => numberOf(sys.EventID && typeof sys.EventID === "object" ? sys.EventID["#text"] : sys.EventID);
    function chainsaw(o, at) {
      const level = typeof o.level === "string" ? levelOf(o.level) : ["", 2], docs = (Array.isArray(o.documents) ? o.documents : [o.document]).filter((d) => d && typeof d === "object"), first = docs[0] || {}, sys = systemOf(first);
      return { at, computer: some(flat(sys.Computer)), computers: docs.slice(1, MOST.docs).map((d) => some(flat(systemOf(d).Computer))), time: when(o.timestamp),
        rules: [{ title: o.name, level: level[0], weight: level[1],
          rest: () => ({ author: listOf(o.authors || o.author).join(", "), id: some(flat(o.id)), file: "", status: some(flat(o.status)), about: some(flat(o.description)), tags: tagsOf([], o.tags), refs: listOf(o.references) }) }],
        more(out) {
          const data = first.data && typeof first.data === "object" ? first.data : {}, event = data.Event;
          out.log = logOf(flat(sys.Channel) || first.path); out.event = eventId(sys); out.record = numberOf(sys.EventRecordID);
          tell(out, event ? [...entriesOf(event.EventData), ...entriesOf(event.UserData)] : entriesOf(data), out.event);
          // A rule about the file table gives the path without its drive, and the one of the file's times that the rule goes by.
          const file = event ? "" : some(flat(data.FullPath || data.FileNamePath)).replace(/\//g, "\\").slice(0, MOST.path);
          if (file) { out.path = own(file); out.paths = [own(file)]; out.how = "One of the file's times"; out.log = "File table"; }
          if (docs.length > 1) { out.n = docs.length; out.events = docs.slice(0, MOST.docs).map((d) => { const s = systemOf(d), a = s.TimeCreated_attributes || {}; return [eventId(s), numberOf(s.EventRecordID), when(flat(a.SystemTime)).t]; }).filter((x) => x[0] && x[1]); }
        } };
    }
    // Its CSV has the titles of all the rules an event matched in one cell, and neither their level nor who wrote them.
    function chainsawRow(get, others, at) {
      return { at, computer: some(get("computer")), time: when(get("timestamp")), rules: String(get("detections") || "").split(/[;\r\n]+/).map((x) => x.trim()).filter(Boolean).slice(0, 50).map((title) => ({ title, level: "", weight: 2, rest: () => ({}) })),
        more(out) {
          out.log = logOf(get("path")); out.event = numberOf(get("eventid")); out.record = numberOf(get("recordid"));
          out.n = Math.max(1, numberOf(get("count")));
          let data = get("data");
          if (data) { try { data = JSON.parse(data); } catch (e) { data = null; } }
          tell(out, [...others(), ...yamlOf(get("eventdata") || ""), ...(data ? entriesOf((data.Event && data.Event.EventData) || data) : [])], out.event);
        } };
    }

    // ---- THOR
    const THOR = /^(.{0,300}?)\bTHOR ?: ?(Alert|Warning|Notice|Info|Error|Debug): ?([\s\S]*)$/;
    const KEY = /(?:^| )([A-Z][A-Z0-9_]{0,60}):(?= |$)/g, PAIR = /([A-Z][A-Z0-9_]{0,60})=(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")/g, QUOTED_VALUE = /"(?:[^"\\]|\\.)*"(?= [A-Z][A-Z0-9_]{0,60}:(?: |$)|\s*$)/y;
    const ESCAPES = { n: "\n", t: "\t", r: "\r", a: "", b: "", f: "", v: "" };
    const unquote = (s) => s.replace(/\\(?:x([0-9a-f]{2})|u([0-9a-f]{4})|U([0-9a-f]{8})|([\s\S]))/gi, (all, x, u, U, c) => (c === undefined ? String.fromCodePoint(Math.min(0x10ffff, parseInt(x || u || U, 16))) : Object.hasOwn(ESCAPES, c) ? ESCAPES[c] : c));
    // The names and values of one line. A value that could be taken for more of them is in quotes, as the Go language writes
    // them. A path that only stands in quotes has single backslashes, and stays as it is.
    function keysOf(body) {
      const out = new Map();
      if (/^\s*[A-Z][A-Z0-9_]*=['"]/.test(body)) {
        for (const m of body.matchAll(PAIR)) if (!out.has(m[1]) && out.size < 500) out.set(m[1], unquote(m[2] === undefined ? m[3] : m[2]));
        return out;
      }
      KEY.lastIndex = 0;
      for (let m = KEY.exec(body); m && out.size < 500;) {
        const start = KEY.lastIndex + 1;
        let value;
        if (body[start] === '"') {
          QUOTED_VALUE.lastIndex = start;
          const q = QUOTED_VALUE.exec(body);
          if (q) { value = /^"(?:[A-Za-z]:|%\w+%|\\)\\(?!\\)/.test(q[0]) ? q[0].slice(1, -1) : unquote(q[0].slice(1, -1)); KEY.lastIndex = QUOTED_VALUE.lastIndex; }
        }
        const next = KEY.exec(body);
        if (value === undefined) value = body.slice(start, next ? next.index : body.length).trim();
        if (!out.has(m[1])) out.set(m[1], value);
        m = next;
      }
      return out;
    }
    const isLink = (s) => /^https?:\/\//i.test(s);
    // One reason THOR gives. A rule has a name. What was only on a list of names or hashes has the pattern that matched, and
    // often a few words on what it stands for where a rule has its link.
    function reasonOf({ said, name, score, kind, about, author, tags, refs, id }) {
      const text = String(said || "").replace(/\s+(?:Score|Trigger|Value): [\s\S]*$/, ""), links = listOf(refs).slice(0, 5), m = /^(?:YARA rule|Sigma rule) ([\s\S]+)$/i.exec(text), of = m ? m[1] : text, slash = of.indexOf(" / ");
      const ioc = /\bIOC$/i.test(kind || "") ? kind : (/^([A-Z][\w ]{2,20} IOC)\b/.exec(text) || ["", ""])[1], note = links.find((x) => !isLink(x)) || "";
      const title = some(name) || (ioc ? ioc + (note ? ": " + note : text.length > ioc.length ? ": " + text.slice(text.startsWith(ioc) ? ioc.length + 1 : 0, 120).trim() : "") : slash > 0 ? of.slice(0, slash) : of);
      return { title, score: score === "" || score === undefined || score === null || !Number.isFinite(+score) ? NaN : +score, rest: () => ({ author: some(flat(author)), id: some(flat(id)), file: "", status: "", about: some(flat(about)) || (slash > 0 ? of.slice(slash + 3) : ""), tags: tagsOf([], tags), refs: links.filter(isLink) }) };
    }
    function reasonsOf(k) {
      const out = [];
      for (let i = 1; i <= 50; i++) {
        const get = (n) => k.get(n + "_" + i), said = get("REASON");
        if (!some(said) && !some(get("RULENAME"))) break;
        out.push(reasonOf({ said, name: get("RULENAME"), score: get("SUBSCORE"), kind: get("SIGCLASS"), about: get("DESCRIPTION"), author: get("AUTHOR"), tags: get("TAGS"), refs: get("REF"), id: get("ID") }));
      }
      if (out.length) return out;
      // Before THOR 10.5 a line had one reason, in keys of its own.
      const message = k.get("MESSAGE") || "", rule = /yara|rule match/i.test(message) ? some(k.get("RULE")) || some(k.get("NAME")) : "", about = some(k.get("DESC")) || some(k.get("DESCRIPTION")) || some(k.get("REASON"));
      return rule || some(k.get("PATTERN")) || some(k.get("REASON")) ? [reasonOf({ said: rule || message, name: rule || message, score: k.get("SCORE"), kind: "", about, author: "", tags: "", refs: k.get("REF") || k.get("REFERENCE"), id: "" })] : [];
    }
    // Lines about the scan itself. In version 3 they say so; before it only the module tells.
    const OF_SCAN = /^(?:init|startup|rescontrol|resourcecontrol|signalhandler|matchlimit|report|control|controller|shutdown|cleanup|licen[cs]\w*|update|upgrade|interrupt|watchdog|progress|thordb|bifrost\w*|quarantine|syslog|main|scanner|config\w*|output)$/i;
    const OF_LICENCE = /licen[cs]e|scan information|invocation information/i;
    function thor({ at, level, module, message, host, seen, scan, score, message_, reasons, more }) {
      const said = Object.hasOwn(THOR_LEVELS, String(level).toLowerCase()) ? THOR_LEVELS[String(level).toLowerCase()] : [words(level, 20), 0], scored = score !== "" && score !== undefined && score !== null && Number.isFinite(+score);
      const rec = { at, computer: some(host).split("/")[0], time: NONE, scan: words(scan, 60), module: words(module, 60), message: words(message, 300), level: said[0], rules: [] };
      if (message_ || said[0] === "Error" || OF_SCAN.test(rec.module) || (!reasons.length && said[1] < 2 && !scored)) { rec.status = true; return rec; }
      if (!reasons.length && !(said[1] > 1 || said[0] === "Notice")) { rec.listed = true; return rec; } // THOR 11 lists what it looked at
      const sorted = reasons.length ? reasons.map((r, i) => [r, i]).sort((a, b) => (b[0].score || 0) - (a[0].score || 0) || a[1] - b[1]).map((x) => x[0]) : [reasonOf({ said: "", name: rec.message || `A result of ${rec.module || "THOR"} with no message` })];
      rec.rules = sorted.map((r, i) => { const l = i && !Number.isNaN(r.score) ? byScore(r.score) : said; return { title: r.title, level: l[0], weight: Math.min(l[1], said[1]), rest: r.rest }; });
      rec.score = scored ? +score : 0;
      const got = more();
      rec.time = got.time || NONE;
      rec.more = (out) => {
        Object.assign(out, { how: got.how || "", log: got.log || rec.module, event: got.event || 0, record: got.record || 0, path: "", paths: [], who: "", command: "", detail: "", hash: got.hash || "" });
        if (got.fields) tell(out, got.fields, out.event);
        if (got.path) out.path = own(got.path);
        if (got.who) out.who = words(String(got.who).replace(/ \([^()]*\)$/, ""), 100);
        if (got.command) out.command = cut(safe(got.command).replace(/(?!\n)[\p{Cc}\p{Cf}]/gu, " ").trim(), MOST.command);
        if (got.computer) rec.computer = got.computer;
        out.paths = [...new Set([...pathsIn([got.path || "", got.command || "", ...(got.values || [])]), ...out.paths])].slice(0, MOST.paths);
        const score_ = (r) => (Number.isNaN(r.score) ? "" : ` (${r.score})`);
        out.seen = seen; out.score = rec.score;
        const main = String(sorted[0].title).trim().toLowerCase(), many = sorted.length > 1 ? sorted.slice(0, 6).map((r) => words(r.title, 100) + score_(r)).join(", ") : "";
        out.detail = cut([rec.message.toLowerCase() === main ? "" : safe(rec.message), rec.score ? `Score ${rec.score}` + (many ? ": " + many : "") : many, ...(got.said || []).filter(([, v]) => some(v) && some(v).toLowerCase() !== main).slice(0, 6).map(([k, v]) => words(k + ": " + shown(k, String(v).slice(0, 1000)), 200)), out.detail].filter(Boolean).join("; "), MOST.detail);
      };
      return rec;
    }
    const hashOf = (...all) => { for (const h of all) { const s = String(h || "").trim(); if (/^(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})$/i.test(s)) return s.toLowerCase(); } return ""; };
    // The first of some times that is one, with what it is the time of.
    const firstTime = (all) => { for (const [v, how] of all) { const T = when(flat(v)); if (T.t) return { time: T, how }; } return {}; };
    const SAYS = [["KEY", "Key"], ["ENTRY", "Entry"], ["SERVICE_NAME", "Service"], ["LOCATION", "Location"], ["ELEMENT", "Found in"], ["VALUE", "Value"], ["LINE", "Line"], ["NAME", "Name"], ["PARENT", "Started by"], ["RIP", "Address"], ["IP", "Address"], ["KEYWORD", "Keyword"], ["EXE", "Program"], ["EVENTCONSUMER", "Event consumer"], ["PARENT_FILE", "Inside"], ["ARCHIVE_FILE", "Inside"]];
    // What a line of the text log, or of JSON version 1 or 2, is about.
    function aboutKeys(k) {
      const get = (...names) => { for (const n of names) { const v = some(k.get(n)); if (v) return v; } return ""; };
      const process = k.has("PID"), path = ["FILE", "IMAGE_FILE", "IMAGE_PATH", "PATH", "TARGET", "APPPATH", "ELEMENT"].map((n) => bare(k.get(n) || "")).find(Boolean) || "", entry = get("ENTRY"), event = numberOf(get("EVENT_ID"));
      return { path, command: get("COMMAND", "LAUNCH_STRING"), who: get("USER") || (process ? get("OWNER") : ""), log: event ? logOf(get("EVENT_CHANNEL")) : "", event, computer: get("EVENT_COMPUTER"),
        record: event ? numberOf((/EventRecordID\W{1,6}(\d{1,15})/.exec(entry) || [])[1]) : 0, hash: hashOf(k.get("SHA256"), k.get("SHA1"), k.get("MD5"), k.get("IMAGE_SHA256")), values: [k.get("ELEMENT"), k.get("VALUE"), k.get("PARENT"), k.get("LOCATION"), k.get("LAUNCH_STRING"), event ? entry : ""],
        ...firstTime([[k.get("EVENT_TIME"), "Event"], ...(process ? [[k.get("CREATED"), "Process started"]] : k.has("FIRST_RUN") ? [[k.get("FIRST_RUN"), "First run"]] : [[k.get("CREATED"), "File created"], [k.get("CHANGED"), "File record changed"], [k.get("MODIFIED"), k.has("KEY") ? "Key last changed" : "File last changed"]])]),
        said: SAYS.filter(([n]) => n !== "ELEMENT" || !bare(k.get(n) || "")).map(([n, name]) => [name, k.get(n)]) };
    }
    // The keys of JSON version 1 are those of the text in small letters. Version 2 has a file as an object, and a list of reasons.
    function keysOfJson(o) {
      const k = new Map();
      for (const name of Object.keys(o).slice(0, 500)) {
        const v = o[name], up = name.toUpperCase();
        if (v && typeof v === "object" && !Array.isArray(v)) { for (const inner of Object.keys(v).slice(0, 100)) { const key = inner === "path" ? up : up === "FILE" ? inner.toUpperCase() : up + "_" + inner.toUpperCase(); if (!k.has(key)) k.set(key, flat(v[inner])); } } else k.set(up, flat(v));
      }
      return k;
    }
    function thorKeys(k, head) {
      return thor({ level: head.level, module: k.get("MODULE"), message: k.get("MESSAGE"), host: head.host, seen: head.seen, scan: k.get("SCANID"), score: k.get("SCORE"), at: head.at, reasons: head.reasons || reasonsOf(k), more: () => aboutKeys(k) });
    }
    function thorLine(line, n) {
      const m = THOR.exec(line);
      if (!m) return null;
      const p = /(?:^|[\s>])(?:([A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d)|(\d{4}-\d\d-\d\dT\S+)) (\S+) $/.exec(m[1]) || [];
      return thorKeys(keysOf(m[3]), { level: m[2], host: p[3] || "", seen: p[1] || p[2] || "", at: "line " + n });
    }
    // What version 3 calls the subject.
    function aboutSubject(o) {
      const s = o.subject && typeof o.subject === "object" ? o.subject : {}, type = String(s.type || ""), part = (v) => (v && typeof v === "object" ? v : {});
      const task = part((Array.isArray(s.commands) ? s.commands : [])[0]), file = type === "file" ? s : [s.file, s.image, task.image].map(part).find((x) => x.path) || {}, times = part(file.file_times), hashes = part(file.hashes), above = (Array.isArray(o.ancestors) ? o.ancestors : Array.isArray(o.context) ? o.context : []).map((a) => part(part(a).object)).filter((x) => x.path);
      const out = { path: bare(flat(file.path || (type === "shim cache entry" ? s.path : ""))), command: flat(s.command || s.launch_string || task.command), who: flat(type === "process" ? s.owner : s.user || s.run_as_user), hash: hashOf(hashes.sha256, hashes.sha1, hashes.md5, s.sha1), values: [flat(s.value), flat(s.values), flat(s.line), flat(s.location), flat(part(s.parent_info).exe), ...above.map((x) => flat(x.path))] };
      out.said = [[type === "file" || !type ? "" : type[0].toUpperCase() + type.slice(1), type === "file" ? "" : flat(s.key || s.service_name || s.name || s.entry && typeof s.entry !== "object" && s.entry || s.line || s.location || s.domain || type)], ["Value", flat(s.value)], ["Started by", flat(part(s.parent_info).exe)], ["Inside", above.length ? flat(above[0].path) : ""]].filter(([name]) => name);
      if (type === "eventlog entry") {
        const entry = part(s.entry);
        Object.assign(out, { event: numberOf(s.event_id), record: numberOf(entry.EventRecordID), log: logOf(flat(s.channel)), computer: some(flat(s.computer)), fields: entriesOf(Object.fromEntries(Object.entries(entry).filter(([k]) => !/^(?:EventID|EventRecordID|Channel|Computer|Level|Version|Task|Opcode|Keywords|TimeCreated.*|Provider.*|Execution.*|Security.*|Correlation.*)$/.test(k)))), said: [] });
        return Object.assign(out, firstTime([[s.time, "Event"]]));
      }
      return Object.assign(out, firstTime(type === "process" ? [[s.created, "Process started"]] : /^registry (?:key|value)$|service$/i.test(type) ? [[s.modified, "Key last changed"]] : type === "AmCache entry" ? [[s.first_run, "First run"]] : type === "file" ? [[times.created, "File created"], [times.changed, "File record changed"], [times.modified, "File last changed"]] : type === "shim cache entry" ? [] : [[s.time, "Written in it"], [s.created, "Created"], [s.modified, "Last changed"]]));
    }
    function thorJson(o, n) {
      const at = "record " + n;
      if (typeof o.type === "string" && /^THOR /.test(o.type)) {
        const m = o.meta && typeof o.meta === "object" ? o.meta : {};
        const reasons = (Array.isArray(o.reasons) ? o.reasons : []).filter((r) => r && typeof r === "object").slice(0, 50).map((r) => { const g = r.signature && typeof r.signature === "object" ? r.signature : {}; return reasonOf({ said: r.summary, name: g.rule_name, score: g.score, kind: g.kind, about: g.description, author: g.author, tags: g.tags, refs: g.reference, id: g.id }); });
        return thor({ at, level: m.level, module: m.module, message: o.message, host: m.hostname, seen: m.time, scan: m.scan_id, score: o.score, message_: o.type === "THOR message", reasons, more: () => aboutSubject(o) });
      }
      const k = keysOfJson(o), list = Array.isArray(o.reasons) ? o.reasons.filter((r) => r && typeof r === "object").slice(0, 50) : null;
      return thorKeys(k, { at, level: o.level, host: o.hostname, seen: o.time,
        reasons: list && list.length ? list.map((r) => { const g = r.signature && typeof r.signature === "object" ? r.signature : {}; return reasonOf({ said: r.name || r.reason || r.summary, name: g.rulename || r.rulename, score: r.score, kind: r.sigclass, about: g.description, author: g.author, tags: g.tags || r.tags, refs: g.ref || r.ref, id: g.id }); }) : null });
    }
    // The list of flagged files has a hash, a path and a score: no rule, no reason and no time.
    const FLAGGED = /^"?[0-9a-f]{32}"?,.+,"?-?\d{1,4}"?\s*$/i, NO_REASON = "In THOR's list of flagged files, which gives no reason", LOW_SCORE = "In THOR's list of flagged files, with a low score";
    function flagged(cells, line) {
      const score = +cells[cells.length - 1], path = cells.slice(1, -1).join(",");
      if (!/^[0-9a-f]{32}$/i.test(cells[0]) || !Number.isFinite(score) || !path) return null;
      const inside = path.indexOf("|"), file = inside > 0 ? path.slice(0, inside) : path;
      return { at: "line " + line, computer: "", time: NONE, level: "", score, rules: [{ title: score >= 60 ? NO_REASON : LOW_SCORE, level: "", weight: score >= 60 ? 2 : 0, rest: () => ({}) }],
        more(out) { out.path = own(file); out.paths = [own(file)]; out.hash = cells[0].toLowerCase(); out.score = score; out.detail = `Score ${score}` + (inside > 0 ? "; Inside the archive: " + words(path.slice(inside + 1), 200) : ""); } };
    }

    // ---- which of them a file is
    const has = (o, ...names) => names.every((n) => Object.hasOwn(o, n));
    const JSONS = [
      ["hayabusa-json", (o) => (has(o, "RuleTitle", "Level") && (has(o, "Timestamp") || has(o, "Computer", "Channel"))) || (o.timestamp_desc === "hayabusa" && has(o, "message", "datetime"))],
      ["chainsaw-json", (o) => typeof o.name === "string" && has(o, "timestamp") && (has(o, "document") || has(o, "documents")) && (has(o, "group") || has(o, "kind")) && (o.source === "sigma" || o.source === "chainsaw" || has(o, "authors"))],
      ["thor-json", (o) => (typeof o.type === "string" && /^THOR (?:assessment|message|finding)$/.test(o.type)) || (has(o, "level", "module", "message", "log_version") && (has(o, "scanid") || has(o, "hostname")))]];
    // A first record too long for the piece that is looked at is known by how it starts.
    const STARTS = [["hayabusa-json", /^\[?\s*\{\s*"(?:Timestamp|datetime)"\s*:\s*"[^"]{10,60}"\s*,\s*"(?:RuleTitle|Computer|timestamp_desc|Level)"/], ["chainsaw-json", /^\[?\s*\{\s*"group"\s*:\s*"[^"]{0,200}"\s*,\s*"kind"\s*:\s*"(?:individual|aggregate|cached)"/], ["thor-json", /^\[?\s*\{\s*(?:"type"\s*:\s*"THOR (?:assessment|message|finding)"|"message"\s*:\s*"[^"]{0,300}"\s*,\s*"type"\s*:\s*"THOR )/]];
    function headOf(line, sep) { let cells = null; const t = table(sep, (c) => { if (!cells) cells = c; }, () => {}); t.push(line + "\n"); t.end(); return (cells || []).map((x) => x.replace(/^\ufeff/, "").trim()); }
    function formOf(text) {
      const s = text.replace(/^\ufeff/, "").trimStart();
      if (s[0] === "{" || s[0] === "[") {
        const got = [], all = values((v) => { if (got.length < 20) got.push(v); }, () => {});
        all.push(s.slice(0, MOST.head));
        const form = got.length ? JSONS.find(([, is]) => got.filter(is).length * 2 > got.length) : STARTS.find(([, rx]) => rx.test(s));
        return form ? { id: form[0] } : null;
      }
      const list = s.slice(0, MOST.head).split(/\r?\n/, 400).filter((l) => l.trim());
      if (!list.length) return null;
      const lines_ = list.filter((l) => THOR.test(l) && /\bMODULE[:=]/.test(l)).length;
      if (lines_ && lines_ * 2 > list.length) return { id: "thor-text" };
      for (const sep of [",", ";", "\t"]) {
        if (!list[0].includes(sep)) continue;
        const names = headOf(list[0], sep), low = names.map(plain), all = (...n) => n.every((x) => low.includes(x));
        if (all("ruletitle", "level") && ["timestamp", "computer", "channel", "eventid", "recordid"].filter((n) => low.includes(n)).length > 2) return { id: "hayabusa-csv", sep, names };
        if (all("timestampdesc", "message", "level", "channel", "eventid")) return { id: "hayabusa-csv", sep, names };
        if (low[0] === "timestamp" && low[1] === "detections" && low[2] === "path" && !low.includes("filenamepath")) return { id: "chainsaw-csv", sep, names };
        if (all("level", "module", "message") && ["scanid", "logversion", "reason1", "subscore1"].some((n) => low.includes(n))) return { id: "thor-csv", sep, names };
      }
      const whole = text.length > MOST.head ? list.slice(0, -1) : list;
      return whole.length && whole.every((l) => FLAGGED.test(l)) ? { id: "thor-files", sep: "," } : null;
    }
    const FORMS = { "hayabusa-csv": ["Hayabusa", "Hayabusa timeline (CSV)"], "hayabusa-json": ["Hayabusa", "Hayabusa timeline (JSON)"], "chainsaw-csv": ["Chainsaw", "Chainsaw hunt (CSV)"], "chainsaw-json": ["Chainsaw", "Chainsaw hunt (JSON)"],
      "thor-text": ["THOR", "THOR log (text)"], "thor-json": ["THOR", "THOR log (JSON)"], "thor-csv": ["THOR", "THOR log (CSV)"], "thor-files": ["THOR", "THOR's list of flagged files (CSV)"] };

    // Reads a file of that form and gives ``to`` each record, with all that stands in it when it wants that.
    function parser(form, to) {
      const odd = () => to.odd();
      if (/json$/.test(form.id)) {
        const of = form.id === "hayabusa-json" ? (o, n) => { const by = new Map(Object.keys(o).map((k) => [plain(k), o[k]])); return hayabusa((name) => { const v = by.get(name); return v === undefined || v === null ? "" : v; }, "record " + n); } : form.id === "chainsaw-json" ? (o, n) => chainsaw(o, "record " + n) : thorJson, is = JSONS.find(([id]) => id === form.id)[1];
        return values((o, n) => { if (is(o)) to.record(of(o, n), () => pairsOf(o)); else odd(); }, odd);
      }
      if (form.id === "thor-text") return lines((line, n) => { if (!line.trim()) return; const rec = thorLine(line, n); if (rec) to.record(rec, () => { const m = THOR.exec(line); return [["Written", m[1].trim()], ...keysOf(m[3])]; }); else odd(); });
      let names = null, places = null;
      return table(form.sep, (cells, line) => {
        if (form.id === "thor-files") { const rec = flagged(cells, line); if (rec) to.record(rec, () => [["MD5", cells[0]], ["Path", cells.slice(1, -1).join(",")], ["Score", cells[cells.length - 1]]]); else odd(); return; }
        if (!names) { names = cells.map((x) => x.replace(/^\ufeff/, "").trim()); places = new Map(); names.forEach((n, i) => { if (!places.has(plain(n))) places.set(plain(n), i); }); return; }
        const get = (n) => { const i = places.get(n); return i === undefined || cells[i] === undefined ? "" : cells[i]; }, pairs = () => names.map((n, i) => [n, cells[i] || ""]);
        if (cells.length < 3) { odd(); return; }
        if (form.id === "hayabusa-csv") to.record(hayabusa(get, "line " + line), pairs);
        else if (form.id === "chainsaw-csv") to.record(chainsawRow(get, () => names.map((n, i) => [n, cells[i] || ""]).filter(([n]) => n && !/^(?:timestamp|detections|path|count|eventid|recordid|computer|eventdata|data|eventsystemprovider|provider)$/.test(plain(n))), "line " + line), pairs);
        else { const k = new Map(names.map((n, i) => [n.toUpperCase().replace(/[^A-Z0-9]+/g, "_"), cells[i] || ""])); to.record(thorKeys(k, { at: "line " + line, level: get("level"), host: get("hostname") || get("host") || get("source"), seen: get("time") || get("timestamp") }), pairs); }
      }, odd);
    }
    // Every value in a record with its name, for the table.
    function pairsOf(o) {
      const out = [], walk = (v, name, deep) => {
        if (out.length >= MOST.pairs) return;
        if (v && typeof v === "object" && !Array.isArray(v) && deep < 7) for (const k of Object.keys(v)) walk(v[k], name ? name + "." + k : k, deep + 1);
        else if (Array.isArray(v) && v.some((x) => x && typeof x === "object") && deep < 7) v.slice(0, 20).forEach((x, i) => walk(x, `${name} ${i + 1}`, deep + 1));
        else out.push([name.replace(/^document\.data\.(?:Event\.)?/, ""), flat(v)]);
      };
      walk(o, "", 0);
      return out;
    }

    // ---- gathering
    function gather(where, form) {
      const [tool, what] = FORMS[form.id], isThor = tool === "THOR", rules = [], byTitle = new Map(), results = [], computers = new Set(), people = new Set(), others = new Set(), scans = new Set(), notes = [], saved = savedOf(where), order = orders(saved), span = { first: 0, last: 0, first2: 0, last2: 0 };
      let records = 0, bad = 0, left = 0, listed = 0, lost = 0, version = "", closed = false, stopped = "", muted = 0, errors = 0, first = "", loose = false;
      const widen = (x, T) => {
        if (T.t) { if (!x.first || T.t < x.first) x.first = T.t; if (T.t > x.last) x.last = T.t; }
        if (T.alt) { if (!x.first2 || T.alt < x.first2) x.first2 = T.alt; if (T.alt > x.last2) x.last2 = T.alt; }
      };
      function ruleOf(r) {
        const title = words(safe(String(r.title || "")), MOST.title) || "A rule with no title", key = title.toLowerCase();
        let one = byTitle.get(key);
        if (!one) {
          if (rules.length >= MOST.rules) { lost++; return null; }
          byTitle.set(key, one = { place: rules.length, title, level: "", weight: -1, author: "", id: "", file: "", status: "", about: "", tags: [], refs: [], n: 0, first: 0, last: 0, first2: 0, last2: 0, loose: false, left: 0, kept: 0 });
          rules.push(one);
        }
        if (r.weight > one.weight) {
          one.weight = r.weight; one.level = r.level;
          const more = r.rest();
          for (const k of ["author", "id", "file", "status", "about"]) if (more[k] && !one[k]) one[k] = words(safe(String(more[k])), k === "about" ? MOST.about : 200);
          if (more.tags && !one.tags.length) one.tags = more.tags.map(safe);
          if (more.refs && !one.refs.length) one.refs = more.refs.slice(0, 5).map((x) => words(safe(x), 300));
        }
        return one;
      }
      // What THOR says of the scan itself. The licence's owner is in some of these lines, so none of them is kept.
      function status(rec) {
        const m = rec.message;
        if (/^thor version:/i.test(m)) version = (/\d+(?:\.\d+)+/.exec(m) || [""])[0];
        if (/^report$/i.test(rec.module) && /^(?:results|assessments|messages)\b|finished/i.test(m)) closed = true;
        if (/terminated by|interrupt|stopping thor|scan (?:was )?(?:aborted|stopped|cancell?ed)/i.test(m)) stopped = "The scan was stopped before its end, so THOR did not look at everything.";
        if (/future matches will be suppressed/i.test(m)) muted++;
        if (rec.level === "Error" && !OF_LICENCE.test(m)) { errors++; if (!first) first = m; }
      }
      return {
        odd() { bad++; },
        record(rec) {
          records++;
          for (const c of [rec.computer, ...(rec.computers || [])]) if (c && computers.size < MOST.names) computers.add(words(c, 100));
          if (rec.scan && scans.size < 100) scans.add(rec.scan);
          if (rec.status) { status(rec); return; }
          if (rec.listed) { listed++; return; }
          const T = rec.time, strong = [], also = [], met = new Set();
          order.see(T);
          if (T.loose) loose = true;
          for (const r of rec.rules) {
            const one = ruleOf(r);
            if (!one || met.has(one)) continue; // two reasons can have one name
            met.add(one);
            one.n++;
            widen(one, T);
            if (T.loose) one.loose = true;
            if (r.weight > 1) strong.push(one); else also.push(one.title);
          }
          if (!isThor) widen(span, T);
          if (!strong.length) return;
          if (results.length >= MOST.results || !strong.some((x) => x.kept < MOST.each)) { left++; for (const x of strong) x.left++; return; }
          for (const x of strong) x.kept++;
          const out = { rules: strong.map((x) => x.place), also: also.slice(0, 10), t: T.t, t2: T.alt, either: T.either, loose: T.loose, how: "Event", seen: "", score: 0, scan: rec.scan || "", computer: "", log: "", event: 0, record: 0, events: [], path: "", paths: [], who: "", command: "", detail: "", hash: "", n: 1, at: rec.at, names: [] };
          rec.more(out);
          if (out.who) out.names.push([1, out.who]);
          for (const [who, name] of out.names) { const to = who ? people : others; if (to.size < MOST.names) to.add(name); }
          delete out.names;
          out.seen = seenOf(out.seen, saved);
          out.computer = words(rec.computer, 100);
          if (out.computer && computers.size < MOST.names) computers.add(out.computer);
          results.push(out);
        },
        end() {
          // A table with its headings and no row is a hunt that matched nothing, and that is worth knowing.
          if (!records && (bad || !/csv$/.test(form.id))) return null;
          if (!records) notes.push(`It has its headings and no row, so ${tool} wrote down nothing that matched.`);
          const { day, note } = order.end();
          const settle = (x) => { if (day && x.first2) { x.first = x.first2; x.last = x.last2; } delete x.first2; delete x.last2; };
          for (const r of rules) { settle(r); delete r.kept; delete r.place; }
          settle(span);
          for (const r of results) { if (r.either) r.t = day ? r.t2 : r.t; delete r.t2; delete r.either; }
          if (note) notes.push(note);
          const weak = rules.filter((r) => r.weight < 2), few = weak.reduce((n, r) => n + r.n, 0);
          if (few) notes.push(`${plural(few, "result")} of ${plural(weak.length, "rule")} that ${tool} calls ${form.id === "thor-files" ? "less than a warning" : isThor ? "notices or less" : "low or informational"} ${few === 1 ? "is" : "are"} counted and not told one by one.`);
          if (form.id === "chainsaw-csv") notes.push("Chainsaw's CSV does not say how serious a rule is or who wrote it. Its JSON does, so give that if you have it.");
          if (form.id === "thor-files") notes.push("This list has no rule and no reason. THOR's own log says why each file was flagged, so give that if you have it.");
          if (isThor && form.id !== "thor-files") {
            if (stopped) notes.push(stopped); else if (!closed) notes.push("The log has no closing line, so the scan may not have finished, or this is only a part of the log.");
            if (loose) notes.push("Some times in this log have no time zone. They are the scanned computer's own time, unless THOR was started with --utc, so they can be hours away from UTC.");
            if (muted) notes.push("THOR stopped writing down some rules after ten matches, so its counts are not complete.");
            if (listed) notes.push(`${plural(listed, "line")} only ${listed === 1 ? "says" : "say"} what THOR looked at.`);
            if (errors) notes.push(`THOR met ${plural(errors, "error")} in its own scan, the first of them: \u201c${words(safe(first), 200).replace(/[\u201c\u201d]/g, "'")}\u201d`);
          }
          if (left) notes.push(`Only the first ${count(MOST.each)} results of a rule and ${count(MOST.results)} of a file are kept one by one. ${plural(left, "more is", "more are")} only counted.`);
          if (lost) notes.push(`There are more than ${count(MOST.rules)} rules in this file, so ${plural(lost, "result")} ${lost === 1 ? "was" : "were"} left out.`);
          if (bad) notes.push(`${plural(bad, "record")} could not be read.`);
          const got = { what: what + (version ? `, version ${version}` : ""), records, notes, computers: [...computers], hunt: { tool, form: form.id, scans: [...scans], listed, people: [...people], others: [...others], rules, results } };
          if (span.first && !loose) { got.from = span.first; got.to = span.last; }
          return got;
        },
      };
    }

    // Which form a file has is told by its start, so that much is held until it is known.
    function start(where, sinkOf) {
      const words_ = new TextDecoder();
      let held = "", run = null, to = null, no = false;
      const begin = () => { const form = formOf(held); if (!form) no = true; else { to = sinkOf(form); run = parser(form, to); run.push(held.replace(/^\ufeff/, "")); } held = ""; };
      return {
        push(b) { if (no || !b || !b.length) return; const text = words_.decode(b, { stream: true }); if (run) run.push(text); else { held += text; if (held.length > MOST.head) begin(); } },
        end() { const text = words_.decode(); if (no) return null; if (run) run.push(text); else { held += text; begin(); } if (no || !run) return null; run.end(); return to.end(); },
      };
    }
    const open = (where) => start(where, (form) => gather(where, form));
    function read(bytes, where) { if (!bytes || !bytes.length) return null; const it = open(where); it.push(bytes); return it.end(); }
    const mine = (head) => !!formOf(new TextDecoder().decode(head.subarray(0, MOST.head)));

    // ---- one file as a table
    function look(bytes, where) {
      if (!bytes || !bytes.length) return null;
      const rows = [], order = orders(savedOf(where));
      let sum = null, over = 0, hidden = 0;
      const it = start(where, (form) => {
        sum = gather(where, form);
        return { odd: sum.odd,
          record(rec, pairs) {
            sum.record(rec);
            if (rows.length >= MOST.table) { over++; return; }
            const T = rec.time, licence = rec.status && OF_LICENCE.test(rec.module + " " + rec.message), out = { path: "", command: "", who: "", detail: "", log: "", event: 0, names: [] };
            if (rec.more) rec.more(out);
            let all = licence ? [] : pairs();
            if (rec.status && all.some(([k, v]) => /LICENSE_OWNER|invocation|licen[cs]e[._ ]/i.test(k) || /^THOR invocation/.test(v))) all = [];
            if (rec.status && !all.length) hidden++;
            order.see(T);
            rows.push({ n: rows.length + 1, t: T.t, t2: T.alt, either: T.either, level: rec.rules.length ? rec.rules[0].level : rec.level || "", rule: rec.rules.length ? words(safe(rec.rules.map((r) => r.title).join("; ")), MOST.cell) : rec.status ? "(about the scan)" : "(looked at)",
              what: words(all.length || rec.rules.length ? safe(out.command) || out.path || out.detail || rec.message || "" : "(a line about THOR's licence)", MOST.cell), who: out.who, computer: words(rec.computer, 100), log: out.log + (out.event ? " " + out.event : ""),
              all: own(all.map(([k, v]) => k + "\u0001" + shown(k, cut(String(v), MOST.raw))).join("\u0002")) });
          },
          end: () => sum.end() };
      });
      it.push(bytes);
      const got = it.end();
      if (!got) return null;
      const { day } = order.end();
      for (const r of rows) if (r.either) r.t = day ? r.t2 : r.t;
      const notes = [...got.notes, ...(hidden ? ["Lines that say whose licence THOR ran with are not shown."] : []), ...(over ? [`Only the first ${count(MOST.table)} records are in this table. There are ${count(over)} more.`] : [])];
      const columns = [{ id: "t", label: "When", type: "time" }, { id: "level", label: "Level", type: "text" }, { id: "rule", label: "Rule", type: "text" }, { id: "what", label: "What", type: "code" }, { id: "who", label: "Account", type: "text" }, { id: "computer", label: "Computer", type: "text" }, { id: "log", label: "Event", type: "text" }];
      const tally = (id) => { const m = new Map(); for (const r of rows) m.set(r[id], (m.get(r[id]) || 0) + 1); return [...m].filter(([v]) => v).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 100).map(([value, n]) => ({ value, label: value, n })); };
      const filters = [["level", "Level"], ["rule", "Rule"], ["computer", "Computer"], ["log", "Event"]].map(([id, label]) => ({ id, label, options: tally(id) })).filter((f) => f.options.length);
      function view(given) {
        const ask = given || {}, q = String(ask.q || "").trim().slice(0, 500).toLowerCase(), desc = ask.desc !== false, sort = columns.some((c) => c.id === ask.sort) ? ask.sort : "t";
        const from = Math.max(0, Math.floor(+ask.offset || 0)), most = Math.max(1, Math.min(1000, Math.floor(+ask.limit || 200)));
        const picked = filters.map((f) => [f.id, ask.filters && ask.filters[f.id] && ask.filters[f.id].length ? new Set([].concat(ask.filters[f.id]).map(String)) : null]).filter((x) => x[1]);
        const hits = rows.filter((r) => picked.every(([id, s]) => s.has(r[id])) && (!q || r.all.toLowerCase().includes(q) || r.rule.toLowerCase().includes(q) || r.what.toLowerCase().includes(q) || r.who.toLowerCase().includes(q)));
        hits.sort((a, b) => (sort === "t" ? a.t - b.t : a[sort] < b[sort] ? -1 : a[sort] > b[sort] ? 1 : 0) || a.n - b.n);
        if (desc) hits.reverse();
        return { title: got.what, at: "", columns, filters, total: hits.length, notes,
          rows: hits.slice(from, from + most).map((r) => ({ cells: [r.t, r.level, r.rule, r.what, r.who, r.computer, r.log], more: [{ label: "Record", value: count(r.n) }, ...(r.all ? r.all.split("\u0002").map((x) => x.split("\u0001")).filter((x) => x[1]).map(([label, value]) => ({ label, value })) : [])] })) };
      }
      return { view };
    }
    return { read, open, look, mine };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).hunt = reader;
})(typeof window !== "undefined" ? window : globalThis);
