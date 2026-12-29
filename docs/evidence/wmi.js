// Reads the WMI repository (C:\Windows\System32\wbem\Repository\OBJECTS.DATA) for permanent event subscriptions: a
// filter says when, a consumer says what is done, and a binding joins the two by name.
// docs/evidence/README.md says what a reader is given and what it returns.
//
// The file is pages of 8 KB. A page starts with a table of the records in it (16 bytes each, ended by zeros). A record
// of an object starts with a hash of its class name in UTF-16 (SHA-256, or MD5 on Windows XP), two Windows times,
// the length of what follows, a table with one slot for each property, and then the texts themselves. This reader looks
// for those hashes anywhere in the file and reads the classes it knows.
//
// What comes back:
//   list "WMI subscriptions"  one row for each subscription, and for each filter or consumer that nothing binds
//   standing                  [{ name, filter, query, type, command, script, detail, own, live, t }], one for each binding
//   events, kind wmi          for a subscription that does not come with Windows, at the time its binding was last written
//
// Whether a subscription is still in place is written in MAPPING1-3.MAP, which this reader is not given. So it says
// `live: null` (not known), or `live: false` when the record is not even in its page's own table any more.
// A record that runs over a page is read on into the next page of the file, which is not always the right one.
(function (root) {
  "use strict";
  function reader() {
    const PAGE = 8192, LEN_MAX = 1 << 20, KEEP = LEN_MAX + 2 * PAGE, STEP = 1 << 22, MOST = 200, SHOW = 4000, COPIES = 20000;
    const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
    const fileTime = (b, o) => Math.floor((u32(b, o + 4) * 4294967296 + u32(b, o)) / 1e7) - 11644473600;
    const sane = (s) => s > 725846400 && s < 4102444800; // 1993 to 2100
    const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const tidy = (s) => s.replace(/[\u0000-\u001f\u007f]+/g, " ").trim();

    // ---- what must not be shown (the same lines as links.js and evtx.js)
    // A command or a script can have a password, key, token or cookie in it. Each pattern finds one kind of
    // place for one and leaves the words around it, so that the line still reads as it did. A variable, another
    // option or a call is left alone: it is not the secret itself. When in doubt the value is hidden. No pattern
    // may look far for its end, because a script can be a megabyte with no space in it.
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

    // ---- the classes: how many properties, and where in the table each text that is wanted has its slot
    // The slots are in the order of the class definition (wbemcons.mof, scrcons.mof, smtpcons.mof).
    const CLASSES = [
      ["__EventFilter", 6, { name: 0, query: 12, space: 16 }],
      ["__FilterToConsumerBinding", 7, { filter: 0, consumer: 4 }],
      ["CommandLineEventConsumer", 27, { name: 12, exe: 16, template: 20, directory: 38 }],
      ["ActiveScriptEventConsumer", 8, { name: 12, engine: 16, script: 20, file: 24 }],
      ["LogFileEventConsumer", 8, { name: 12, file: 16, text: 20 }],
      ["NTEventLogEventConsumer", 13, { name: 12, unc: 16, source: 20 }],
      ["SMTPEventConsumer", 13, { name: 12, server: 16, subject: 20, message: 32, to: 36 }],
    ];
    const SHA256 = ["47C79E62C2227EDD0FF29BF44D87F2FAF9FEDF60A18D9F82597602BD95E20BD3", "0A7ABE63F36E2B2920FEDAFAE849823AF9429CC0EA373FFEE1507EDB21FD9170",
      "BBFCCB444CF66AA09AE6F15967A6865175BB0ED216D19970A7988B72CDF0A3A4", "3E78A37E1DE70357C353A15D6BBB8A17A1D31F8D501ED8F1C3EB8104F5B04F97",
      "2515B1950A64510A509CF61C80D68865E7CFF544688645F2490CFFE0E6C807F2", "8467A5D32DFAA09A39BDC8BB8DDCC953CDC4A4C5E390EC615CB5FA0C07CF5251",
      "9C256CE37E6F9177BC0EC95344373747E0112D20D664373933986EE480BE67C9"];
    const MD5 = ["D4A52B2BD3BF3604AD338F63412AEB3C", "A8B3187D121830A052261C3643ACD9AF", "350EB6ACE592C89B344EECFE24ACDF77", "5D1A479DE8D5AFD9BDEDA7BE5BEA9591",
      "3E809FD8DD509A11D628992AEA792A5E", "E6C579F59FCBD59F5F40D32F3A505E0A", "D2B80DA64B60F0E0BF3170DC5D0AF61D"];
    const KNOWN = new Map(), STARTS = new Set();
    const start = (a, b, c, d) => ((a << 24) | (b << 16) | (c << 8) | d) >>> 0; // the first four letters, to pass by most places at once
    for (const hashes of [SHA256, MD5]) hashes.forEach((h, i) => { KNOWN.set(h, CLASSES[i]); STARTS.add(start(...[0, 1, 2, 3].map((k) => h.charCodeAt(k)))); });
    const HEX = new Uint8Array(256);
    for (const c of "0123456789ABCDEF") HEX[c.charCodeAt(0)] = 1;

    // A page's table: the first record starts right after it, and it ends with 16 zero bytes.
    function isTable(b, p) {
      if (p + PAGE > b.length) return false;
      const id = u32(b, p), off = u32(b, p + 4), size = u32(b, p + 8);
      if (!id || !size || off < 32 || off >= PAGE || off % 16) return false;
      for (let i = p + off - 16; i < p + off; i++) if (b[i]) return false;
      return true;
    }
    function inTable(b, at) {
      const page = at - (at % PAGE);
      for (let e = page; e + 16 <= Math.min(b.length, page + PAGE / 2); e += 16) {
        const off = u32(b, e + 4);
        if (!off && !u32(b, e) && !u32(b, e + 8)) return false;
        if (off === at - page) return true;
        if (off >= PAGE) return false;
      }
      return false;
    }

    // ---- one record
    // A text is a byte 0 and then one byte for each letter, or a byte 1 and then UTF-16, each ended by zero.
    function textAt(r, o, end) {
      if (o < 0 || o >= end) return "";
      const wide = r[o] === 1;
      if (r[o] > 1) return "";
      let i = o + 1, s = "";
      if (wide) {
        while (i + 1 < end && (r[i] || r[i + 1]) && i - o < 2 * SHOW + 4) i += 2;
        return utf16.decode(r.subarray(o + 1, i));
      }
      while (i < end && r[i] && s.length <= SHOW) s += String.fromCharCode(r[i++]);
      return s;
    }
    function record(b, s, size, found) {
      const [type, props, slots] = found.cls, head = size + 16;
      if (s + head + 16 > b.length) return null;
      const len = u32(b, s + head), t = fileTime(b, s + size), born = fileTime(b, s + size + 8);
      if (len < 20 || len > LEN_MAX || !sane(t) || !sane(born)) return null;
      // Over the end of its page: read on into the next, unless that one is plainly a page of its own.
      let end = s + head + len, broken = false, over = false;
      const pageEnd = s - (s % PAGE) + PAGE;
      if (end > pageEnd) {
        over = true;
        if (isTable(b, pageEnd)) { end = pageEnd; broken = true; }
      }
      if (end > b.length) { end = b.length; broken = true; }
      const r = b.subarray(s + head, end), want = type.toLowerCase();
      // The texts begin with the class's own name, after their length with the top bit set.
      let data = -1;
      const table = 9 + Math.ceil(props / 4);
      for (let i = table; i + 6 + type.length <= r.length && i < 4096 && data < 0; i++) {
        if (u32(r, i) !== (0x80000000 | (len - i - 4)) >>> 0 || r[i + 4]) continue;
        let k = 0;
        while (k < want.length && String.fromCharCode(r[i + 5 + k]).toLowerCase() === want[k]) k++;
        if (k === want.length && !r[i + 5 + k]) data = i + 4;
      }
      if (data < 0) return null;
      const o = { type, t, listed: inTable(b, s), over, broken };
      for (const key in slots) {
        const at = table + slots[key], off = at + 4 <= data ? u32(r, at) : 0;
        o[key] = off && off < len ? textAt(r, data + off, r.length) : "";
        if (off && data + off >= r.length) o.broken = true;
      }
      // Who made it: the CreatorSID array of a filter, a binding or a consumer.
      const sidSlot = type === "__EventFilter" ? 4 : type === "__FilterToConsumerBinding" ? 18 : 8;
      o.sid = table + sidSlot + 4 <= data ? sidAt(r, data + u32(r, table + sidSlot)) : "";
      return o;
    }
    function sidAt(r, o) {
      if (o + 12 > r.length) return "";
      const n = u32(r, o), at = o + 4, subs = r[at + 1];
      if (r[at] !== 1 || subs < 1 || subs > 15 || n !== 8 + 4 * subs || at + n > r.length) return "";
      let sid = "S-1-" + r[at + 7];
      for (let i = 0; i < subs; i++) sid += "-" + u32(r, at + 8 + 4 * i);
      return sid;
    }

    // ---- finding the records: a hash is at least 64 bytes of letter, zero, so looking at every 62nd byte meets it
    const pair = (b, i) => i >= 0 && i + 1 < b.length && HEX[b[i]] === 1 && b[i + 1] === 0;
    function scan(b, to, take) {
      const done = new Set();
      for (let p = 0; p < Math.min(b.length, to + 64); p += 62) {
        const q = pair(b, p) ? p : !b[p] && pair(b, p + 1) ? p + 1 : -1;
        if (q < 0) continue;
        let lo = q, hi = q + 2;
        while (q - lo < 126 && pair(b, lo - 2)) lo -= 2;
        while (hi - q < 130 && pair(b, hi)) hi += 2;
        if (hi - lo < 64) continue;
        for (let s = lo; s <= q && s < to; s += 2) {
          if (hi - s < 64 || !STARTS.has(start(b[s], b[s + 2], b[s + 4], b[s + 6])) || done.has(s)) continue;
          for (const size of [128, 64]) {
            if (hi - s < size) continue;
            const cls = KNOWN.get(utf16.decode(b.subarray(s, s + size)));
            if (!cls) continue;
            done.add(s);
            const o = record(b, s, size, { cls });
            if (o) take(o);
            break;
          }
        }
      }
    }

    // ---- collecting, one of each: an old copy of a record that says the same is the same object
    function collector() {
      const seen = new Map(), tally = { records: 0, over: 0, broken: 0, full: false };
      const take = (o) => {
        tally.records++;
        if (o.over) tally.over++;
        if (o.broken) tally.broken++;
        const { t, listed, over, broken, ...same } = o;
        const key = JSON.stringify(same), was = seen.get(key);
        if (!was) {
          if (seen.size < COPIES) seen.set(key, o);
          else tally.full = true;
          return;
        }
        was.t = Math.max(was.t, t);
        was.listed = was.listed || listed;
        was.broken = was.broken && broken;
      };
      return { seen, tally, take };
    }

    // ---- what comes with Windows: only when the whole of it is Windows' own
    const is = (a, b) => a.toLowerCase() === b.toLowerCase();
    const BVT_QUERY = 'SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA "Win32_Processor" AND TargetInstance.LoadPercentage > 99';
    const filterOwn = (f) => (f.name === "SCM Event Log Filter" && is(f.query, "select * from MSFT_SCMEventLogEvent") ? "scm" : f.name === "BVTFilter" && is(f.query, BVT_QUERY) ? "bvt" : "");
    const consumerOwn = (c) => (c.type === "NTEventLogEventConsumer" && c.name === "SCM Event Log Consumer" && is(c.source, "Service Control Manager") && !c.unc ? "scm"
      : c.type === "CommandLineEventConsumer" && c.name === "BVTConsumer" && !c.exe && is(c.template, "cscript KernCap.vbs") && /^c:\\{1,2}tools\\{1,2}kernrate$/i.test(c.directory) ? "bvt" : "");

    // ---- what a consumer does, in words and as a command
    const text = (s) => cut(hide(s || ""), SHOW);
    function does(c) {
      if (c.type === "CommandLineEventConsumer") {
        const leaf = c.exe.split("\\").pop().toLowerCase();
        const command = c.exe && !c.template.toLowerCase().includes(leaf) ? '"' + c.exe + '" ' + c.template : c.template || c.exe;
        return { command: text(command.trim()), script: "", says: "runs " + text(command.trim() || "nothing that is written down"), detail: c.directory ? "Working folder " + text(c.directory) : "" };
      }
      if (c.type === "ActiveScriptEventConsumer") {
        const engine = c.engine ? c.engine + " " : "";
        return { command: text(c.file), script: text(c.script), says: c.script ? "runs a " + engine + "script: " + cut(tidy(text(c.script)), 200) : "runs the " + engine + "script file " + text(c.file), detail: c.engine };
      }
      if (c.type === "LogFileEventConsumer") return { command: "", script: "", says: "writes lines to " + text(c.file), detail: text(c.text) };
      if (c.type === "NTEventLogEventConsumer") return { command: "", script: "", says: "writes to the Windows event log as " + text(c.source), detail: c.unc ? "On " + c.unc : "" };
      return { command: "", script: "", says: "sends mail to " + text(c.to) + " through " + text(c.server), detail: text([c.subject, c.message].filter(Boolean).join(": ")) };
    }

    // ---- joining by name. A binding names its two ends like  CommandLineEventConsumer.Name="x"
    function ref(path) {
      const m = /(\w+)\.Name\s{0,9}=\s{0,9}(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')\s*$/i.exec(path);
      return m ? { type: m[1], name: (m[2] !== undefined ? m[2] : m[3]).replace(/\\(.)/g, "$1") } : { type: "", name: path };
    }
    function join(seen) {
      const filters = new Map(), consumers = new Map(), bindings = new Map();
      const add = (map, key, o) => { const have = map.get(key); if (have) have.push(o); else map.set(key, [o]); };
      for (const o of seen.values()) {
        if (o.type === "__EventFilter") add(filters, o.name.toLowerCase(), o);
        else if (o.type === "__FilterToConsumerBinding") {
          const f = ref(o.filter), c = ref(o.consumer);
          add(bindings, (f.name + "\n" + c.type + "\n" + c.name).toLowerCase(), { ...o, f, c });
        } else add(consumers, (o.type + "\n" + o.name).toLowerCase(), o);
      }
      // Where there are different versions of one name, those still in a page's table and then the newest come first.
      for (const map of [filters, consumers, bindings]) for (const list of map.values()) list.sort((a, b) => b.listed - a.listed || b.t - a.t);
      const standing = [], usedF = new Set(), usedC = new Set();
      let versions = 0;
      for (const [, all] of bindings) {
        const b = all[0], fs = filters.get(b.f.name.toLowerCase()) || [], cs = consumers.get((b.c.type + "\n" + b.c.name).toLowerCase()) || [];
        usedF.add(b.f.name.toLowerCase());
        usedC.add((b.c.type + "\n" + b.c.name).toLowerCase());
        if (fs.length > 1 || cs.length > 1) versions++;
        // Every version is told, a few at most: the newest one alone could hide what was there.
        for (const f of fs.length ? fs.slice(0, 4) : [null]) {
          for (const c of cs.length ? cs.slice(0, 4) : [null]) {
            const what = c ? does(c) : { command: "", script: "", says: "uses a consumer that was not found in this file (" + cut(b.c.type || "class not known", 80) + ")", detail: "" };
            const own = !!f && !!c && filterOwn(f) !== "" && filterOwn(f) === consumerOwn(c);
            const gone = !b.listed || (f && !f.listed) || (c && !c.listed);
            standing.push({
              name: cut(b.c.name, 300), filter: cut(b.f.name, 300), query: f ? text(f.query) : "", type: b.c.type, command: what.command, script: what.script, detail: what.detail,
              exe: c && c.exe ? text(c.exe) : "", directory: c && c.directory ? text(c.directory) : "", says: what.says, own, live: gone ? false : null, t: b.t,
              sid: b.sid || (c && c.sid) || "", found: { filter: !!f, consumer: !!c }, broken: !!(b.broken || (f && f.broken) || (c && c.broken)),
            });
          }
        }
      }
      const loose = [];
      for (const [key, list] of filters) if (!usedF.has(key)) for (const f of list.slice(0, 4)) loose.push({ kind: "Filter", name: f.name, says: "when " + text(f.query), own: !!filterOwn(f), t: f.t, listed: f.listed });
      for (const [key, list] of consumers) if (!usedC.has(key)) for (const c of list.slice(0, 4)) loose.push({ kind: "Consumer", name: c.name, says: does(c).says, own: !!consumerOwn(c), t: c.t, listed: c.listed });
      standing.sort((a, b) => a.own - b.own || b.t - a.t);
      loose.sort((a, b) => a.own - b.own || b.t - a.t);
      return { standing, loose, versions };
    }

    const WHERE = "OBJECTS.DATA, ";
    function result(all) {
      const { standing, loose, versions } = join(all.seen), tally = all.tally, notes = [];
      const rows = standing.map((s) => ({
        text: cut(tidy((s.name || "(no name)") + ": " + s.says), 400),
        note: tidy([s.query ? "Fires when this matches: " + cut(s.query, 300) : "The filter " + cut(s.filter, 100) + " was not found in this file",
          s.own && "Comes with Windows", s.live === false && "Only a leftover copy was found", s.broken && "Part of it could not be read"].filter(Boolean).join(". ")),
      })).concat(loose.map((l) => ({
        text: cut(tidy((l.name || "(no name)") + ": " + l.says), 400),
        note: tidy([l.kind + " that no binding was found for, so nothing shows it fires", l.own && "Comes with Windows", !l.listed && "Only a leftover copy was found"].filter(Boolean).join(". ")),
      })));
      const events = standing.filter((s) => !s.own && s.t).map((s) => ({
        t: s.t, kind: "wmi", what: "WMI subscription written", who: s.sid, path: "", command: s.command || "",
        ref: cut(s.name, 60), detail: cut(tidy([s.name, s.says, s.query && "when " + s.query, s.live === false && "only a leftover copy was found"].filter(Boolean).join(", ")), 600), from: WHERE + "__FilterToConsumerBinding",
      }));
      if (rows.length) notes.push("OBJECTS.DATA on its own does not say whether a subscription is still in place or was deleted and left behind in an unused page.");
      if (rows.length > MOST) notes.push("Only " + MOST + " of " + rows.length + " WMI rows are listed. Those that do not come with Windows are first.");
      if (versions) notes.push("Some filter or consumer names have more than one version in the file. Each version is listed.");
      if (tally.broken) notes.push("Some WMI records run over more than one page and could only be read in part.");
      else if (tally.over) notes.push("Some WMI records run over more than one page. They were read on into the next page of the file, which may not be the right one.");
      if (tally.full) notes.push("There were more different WMI objects than can be kept. The rest were left out.");
      const out = { what: "WMI repository (OBJECTS.DATA)", records: tally.records, notes, standing: standing.slice(0, MOST), events: events.slice(0, MOST) };
      if (rows.length) out.lists = [{ title: "WMI subscriptions", who: "", from: WHERE + "event filters, consumers and bindings", t: 0, rows: rows.slice(0, MOST) }];
      return out;
    }

    // ---- the file in pieces. What is kept is a whole number of pages, and enough after them for the longest record.
    function parser() {
      let buf = new Uint8Array(0), used = 0, pages = 0, looked = 0, table = false;
      const all = collector();
      function sniff(b) {
        for (let p = looked * PAGE; looked < 64 && p + PAGE <= b.length; p += PAGE, looked++) if (isTable(b, p)) table = true;
      }
      return {
        push(bytes) {
          if (used + bytes.length > buf.length) {
            const bigger = new Uint8Array(Math.max(used + bytes.length, Math.min(buf.length * 2, KEEP + 2 * STEP)));
            bigger.set(buf.subarray(0, used));
            buf = bigger;
          }
          buf.set(bytes, used);
          used += bytes.length;
          if (!pages) sniff(buf.subarray(0, used));
          if (used < KEEP + STEP) return;
          const done = Math.floor((used - KEEP) / PAGE) * PAGE;
          scan(buf.subarray(0, used), done, all.take);
          buf.copyWithin(0, done, used);
          used -= done;
          pages += done / PAGE;
        },
        end() {
          scan(buf.subarray(0, used), used, all.take);
          return table || all.tally.records ? all : null;
        },
      };
    }
    function parse(bytes) {
      const all = collector();
      let table = false;
      for (let p = 0; p < 64 * PAGE && p + PAGE <= bytes.length; p += PAGE) if (isTable(bytes, p)) table = true;
      scan(bytes, bytes.length, all.take);
      return table || all.tally.records ? all : null;
    }
    function read(bytes) {
      const all = parse(bytes);
      return all ? result(all) : null;
    }
    function open() {
      const p = parser();
      return { push: p.push, end() { const all = p.end(); return all ? result(all) : null; } };
    }

    // ---- look: every filter, consumer and binding, one row each
    function look(bytes) {
      const all = parse(bytes);
      if (!all) return null;
      const KINDS = { __EventFilter: "Filter", __FilterToConsumerBinding: "Binding" };
      const rows = [...all.seen.values()].map((o) => {
        const kind = KINDS[o.type] || "Consumer", c = kind === "Consumer" ? does(o) : null;
        const what = kind === "Filter" ? text(o.query) : kind === "Binding" ? text(o.filter + " to " + o.consumer) : c.says;
        const name = kind === "Binding" ? ref(o.consumer).name : o.name;
        const more = [["Class", o.type], ["Query", o.query], ["Event namespace", o.space], ["Filter", o.filter], ["Consumer", o.consumer], ["Program", o.exe], ["Command line", o.template],
          ["Working folder", o.directory], ["Scripting engine", o.engine], ["Script", o.script], ["File", o.file], ["Text", o.text], ["Event source", o.source], ["On", o.unc], ["Mail server", o.server],
          ["To", o.to], ["Subject", o.subject], ["Message", o.message], ["Made by", o.sid], ["In its page's table", o.listed ? "Yes" : "No, a leftover"]]
          .filter((m) => m[1]).map((m) => ({ label: m[0], value: text(m[1]) }));
        return { kind, t: o.t, cells: [o.t, kind, cut(name, 300), cut(tidy(what), 300)], more };
      });
      return {
        view(ask) {
          ask = ask || {};
          const q = String(ask.q || "").toLowerCase(), picked = (ask.filters && ask.filters.kind) || [];
          let found = rows.filter((r) => (!picked.length || picked.includes(r.kind)) && (!q || r.more.some((m) => m.value.toLowerCase().includes(q)) || r.cells[2].toLowerCase().includes(q)));
          const col = ["t", "kind", "name", "what"].indexOf(ask.sort || "t"), down = ask.sort ? ask.desc !== false : true;
          const i = col < 0 ? 0 : col;
          found = found.slice().sort((a, b) => (a.cells[i] < b.cells[i] ? -1 : a.cells[i] > b.cells[i] ? 1 : 0) * (down ? -1 : 1));
          const offset = Math.max(0, ask.offset | 0), limit = Math.min(1000, ask.limit || 200);
          return {
            title: "WMI repository", at: "", crumbs: [], branches: [],
            columns: [{ id: "t", label: "Written", type: "time" }, { id: "kind", label: "Kind", type: "text" }, { id: "name", label: "Name", type: "text" }, { id: "what", label: "What", type: "code" }],
            rows: found.slice(offset, offset + limit).map((r) => ({ cells: r.cells, more: r.more })), total: found.length,
            filters: [{ id: "kind", label: "Kind", options: ["Binding", "Filter", "Consumer"].map((k) => ({ value: k, label: k, n: rows.filter((r) => r.kind === k).length })) }],
            notes: ["Only event filters, consumers and bindings are shown. A row can be a deleted object left in an unused page."],
          };
        },
      };
    }

    return { read, open, look };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).wmi = reader;
})(typeof window !== "undefined" ? window : globalThis);
