// Reads one of Microsoft Defender's detection records: the small file, named by a GUID, that Defender writes under
// ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory\<nn> for each thing it found.
// docs/evidence/README.md says what a reader is given and what it returns.
// Microsoft does not describe the format. It was worked out from ten real files held against the same ten
// detections in Defender's event log, and from what others have published (jklepsercyber, plaso).
//
// What comes back:
//   an event `defender-found`  "Defender found a threat" at the time of detection, and, when the record says the
//                              threat was quarantined or removed, "Defender acted on a threat" at the time of the
//                              last change. The kind, the words, the order of the detail and `ref` (the detection's
//                              number, which is also the file's name) are those of events 1116 and 1117.
// look(bytes, where) gives a row for each thing the record says, and one for each thing detected.
(function (root) {
  "use strict";
  function reader() {
    // ---- bytes
    const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
    const u64 = (b, o) => u32(b, o + 4) * 4294967296 + u32(b, o); // exact below 2^53
    const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });
    const text = (b, from, n) => utf16.decode(b.subarray(from, from + (n & ~1))).replace(/\0+$/, "");
    const seconds = (b, o) => { const s = Math.floor(u64(b, o) / 1e7) - 11644473600; return s > 315532800 && s < 4102444800 ? s : 0; }; // 1980 to 2100
    const hex = (b, from, to) => Array.from(b.subarray(from, to), (x) => x.toString(16).padStart(2, "0")).join("");
    const guid = (b, o) => [u32(b, o).toString(16).padStart(8, "0"), hex(b, o + 4, o + 6).replace(/(..)(..)/, "$2$1"), hex(b, o + 6, o + 8).replace(/(..)(..)/, "$2$1"), hex(b, o + 8, o + 10), hex(b, o + 10, o + 16)].join("-").toUpperCase();
    const flat = (s) => String(s).replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const list = (...parts) => parts.filter(Boolean).map((p) => flat(p)).join(", ");

    // ---- what must not be shown (evtx.js and links.js have the same lines, and a test compares them)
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
    // A value whose own name says it is a secret. A number that points at one (a token's handle) is not one.
    const SECRET_NAME = new RegExp("^(?!.*public).{0,200}(?:" + NAMED + "|credentials?)$", "i");
    const shown = (name, value) => (typeof name === "string" && SECRET_NAME.test(name) && value && !/^(?:-|%%\d+|\d{1,3}|0x[0-9a-f]+|true|false|\{[^}]*\}|\(hidden\))$/i.test(value) ? HID : value);

    // powershell -EncodedCommand <Base64 of UTF-16 text>, in any of the ways it may be shortened: -e, -enc, -ec.
    // Gives back the command and what it says. When what it says has a secret in it, that is hidden and the
    // Base64 is cut before it.
    const ENCODED = /((?:^|[\s"'>;])[-/\u2013\u2014\u2015](e[a-z]{0,13})["']?(?:\s{1,2000}|:)["']?)([A-Za-z0-9+/]{8,})(={0,2})/gi;
    function unpack(code) {
      let text = "";
      try {
        const raw = atob(code.length % 4 === 1 ? code.slice(0, -1) : code);
        for (let i = 0; i + 1 < raw.length; i += 8192) {
          const units = [];
          for (let k = i; k + 1 < raw.length && k < i + 8192; k += 2) units.push(raw.charCodeAt(k) | raw.charCodeAt(k + 1) << 8);
          text += String.fromCharCode.apply(null, units);
        }
      } catch (e) { return ""; }
      // Anything can be read as Base64. Text is mostly letters of one alphabet and has no control characters.
      let odd = 0;
      for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); if (c < 9 || (c > 13 && c < 32) || c > 0xfffc) return ""; if (c > 0x24f) odd++; }
      return text.length < 3 || odd * 3 > text.length ? "" : text;
    }
    function plainly(command) {
      const said = [];
      const s = String(command === undefined || command === null ? "" : command).replace(ENCODED, (all, before, name, code) => {
        const text = "encodedcommand".startsWith(name.toLowerCase()) || name.toLowerCase() === "ec" ? unpack(code) : "";
        if (!text) return all;
        const safe = hide(text);
        said.push(safe);
        if (safe === text) return all;
        let same = 0;
        while (same < safe.length && safe[same] === text[same]) same++;
        return before + code.slice(0, Math.floor(same * 2 / 3) * 4) + HID;
      });
      return { text: hide(s), decoded: said.join("\n") };
    }
    // ---- to here

    // ---- the values
    // The whole file is one value after another: 4 bytes of length, 4 of type, the data, then zeros up to the
    // next place that divides by 8.
    const MAGIC = "Magic.Version:1.2", NUMBER = new Set([0, 3, 4, 5, 6, 8]), TIME = 0x0a, TEXT = 0x15, ID = 0x1e, BLOCK = 0x28;
    function isRecord(b) {
      if (!b || b.length < 0x54 || u32(b, 0) !== 8 || u32(b, 4) !== 8 || u32(b, 0x10) !== 16 || u32(b, 0x14) !== ID || u32(b, 0x28) !== 36 || u32(b, 0x2c) !== TEXT) return false;
      return text(b, 0x30, 36) === MAGIC;
    }
    function values(b) {
      const out = [];
      let o = 0;
      while (o + 8 <= b.length && out.length < 20000) {
        const n = u32(b, o), type = u32(b, o + 4);
        if (n > b.length - o - 8) break;
        out.push({ type, at: o + 8, n });
        o += 8 + Math.ceil(n / 8) * 8;
      }
      return { all: out, whole: o >= b.length };
    }
    const asText = (b, v) => (v && v.type === TEXT ? text(b, v.at, Math.min(v.n, 65536)) : "");
    const asNumber = (b, v) => (v && NUMBER.has(v.type) && v.n >= 4 ? u32(b, v.at) : null);
    const asTime = (b, v) => (v && v.type === TIME && v.n >= 8 ? seconds(b, v.at) : 0);
    const isMagic = (b, v) => v.type === TEXT && v.n === 36 && text(b, v.at, 36) === MAGIC;

    // The block of named values that follows a thing detected: the hashes and the rest of what Defender tracks.
    // Each is the length of its name, the name, a type (3: 4 bytes, 4: 8 bytes, 5: 1 byte, 6: length and text) and the value.
    function tracking(b, v) {
      const out = {};
      if (!v || v.type !== BLOCK || v.n < 8) return out;
      const end = v.at + v.n;
      // Version 1 has a header that says how long it is, then the length of the values. Other versions are not
      // in the samples: plaso reads the first number as the end, so the values then start right after it.
      let o = v.at + 4;
      if (u32(b, v.at) === 1) { const head = u32(b, v.at + 4); if (head < 8 || head > v.n) return out; o = v.at + head + 4; }
      for (let i = 0; i < 200 && o + 4 <= end; i++) {
        const k = u32(b, o);
        if (k < 2 || k > 200 || o + 8 + k > end) break;
        const name = text(b, o + 4, k), type = u32(b, o + 4 + k);
        let p = o + 8 + k, n = type === 3 ? 4 : type === 4 ? 8 : type === 5 ? 1 : type === 6 && p + 4 <= end ? u32(b, p) : -1;
        if (type === 6) p += 4;
        if (n < 0 || p + n > end) break;
        if (/^ThreatTracking\w{1,60}$/.test(name)) {
          const key = name.slice(14);
          if (type === 6) out[key] = text(b, p, Math.min(n, 65536));
          else if (key === "StartTime" && n === 8) out[key] = seconds(b, p);
          else out[key] = n === 8 ? u64(b, p) : n === 4 ? u32(b, p) : b[p];
        }
        o = p + n;
      }
      return out;
    }

    // Each thing detected is the marker again, its kind, where it is, two numbers and a block. What is said about
    // the whole detection follows the last one.
    function parse(b) {
      const { all, whole } = values(b);
      const R = { id: guid(b, 0x18), number: u64(b, 8), name: asText(b, all[3]), things: [], whole };
      // The numbers after the name, counted from the marker. 3 severity, 4 category and 7 status match the log.
      R.severity = asNumber(b, all[5]);
      R.category = asNumber(b, all[6]);
      R.status = asNumber(b, all[9]);
      let i = 4;
      while (i < all.length && !isMagic(b, all[i])) i++;
      if (i >= all.length) R.status = null;
      let tail = all.length;
      while (i < all.length && isMagic(b, all[i]) && R.things.length < 1000) {
        const kind = asText(b, all[i + 1]), where = asText(b, all[i + 2]);
        let j = i + 3;
        while (j < all.length && j < i + 8 && all[j].type !== BLOCK && !isMagic(b, all[j])) j++;
        const block = all[j] && all[j].type === BLOCK ? all[j] : null;
        if (kind && where) R.things.push({ kind: flat(kind), where, tracked: tracking(b, block) });
        if (!block) { i = j; tail = j < all.length && isMagic(b, all[j]) ? tail : all.length; if (j >= all.length || !isMagic(b, all[j])) break; continue; }
        i = j + 1;
        tail = i;
      }
      const t = (n) => all[tail + n];
      R.changed = asTime(b, t(0));       // when the status last changed
      R.execution = asNumber(b, t(4));   // the log's Execution ID
      R.user = flat(asText(b, t(6)));    // the log's Detection User
      R.source = asNumber(b, t(7));      // the log's Source ID
      R.process = flat(asText(b, t(8))); // the log's Process Name
      R.origin = asNumber(b, t(10));     // the log's Origin ID
      R.found = asTime(b, t(12));        // the log's Detection Time
      R.acted = asTime(b, t(14));        // in the samples the same as `changed`
      R.second = flat(asText(b, t(18))); // NT AUTHORITY\SYSTEM in every sample; plaso calls it a second user
      R.complete = whole && all.length - tail >= 19;
      // The first time Defender began to follow any of the things, for a record that was cut before its end.
      R.began = R.things.reduce((m, x) => (x.tracked.StartTime && (!m || x.tracked.StartTime < m) ? x.tracked.StartTime : m), 0);
      return R;
    }

    // ---- words
    // The samples had severity 5 and status 3 and 4, and those match the event log. The other words are the ones Microsoft gives
    // for the same numbers (MSFT_MpThreat, MSFT_MpThreatDetection). A category that was in no sample is given as its number.
    const SEVERITY = { 1: "Low", 2: "Moderate", 4: "High", 5: "Severe" };
    const CATEGORY = { 6: "Backdoor", 34: "Tool", 37: "Trojan Dropper", 46: "Suspicious Behavior" };
    const STATUS = { 1: "Detected", 2: "Cleaned", 3: "Quarantined", 4: "Removed", 5: "Allowed", 6: "Blocked", 102: "Could not be cleaned", 103: "Could not be quarantined", 104: "Could not be removed", 105: "Could not be allowed", 107: "Could not be blocked" };
    const ACTION = { 2: "Clean", 3: "Quarantine", 4: "Remove", 5: "Allow", 6: "Block", 102: "Clean", 103: "Quarantine", 104: "Remove", 105: "Allow", 107: "Block" }; // the log's Action Name
    const SOURCE = { 2: "System", 3: "Real-Time Protection", 10: "AMSI" };
    const EXECUTION = { 1: "Suspended", 3: "Executing" }, ORIGIN = { 1: "Local machine" };
    const word = (table, n, what) => (n === null || n === undefined ? "" : table[n] || (what ? what + " " + n : ""));

    // Where the thing is, as the event log's reader picks it: a file before a program, a program before nothing.
    const FOUND = ["file", "containerfile", "webfile", "folder", "amsi", "startup", "taskscheduler", "driver", "cmdline", "internalcmdline", "behavior", "process"];
    const isPath = (p) => /^(?:"?[a-z]:\\|\\|%\w+%\\)/i.test(p);
    function place(R) {
      for (const kind of FOUND) {
        for (const x of R.things) {
          if (x.kind.toLowerCase() !== kind) continue;
          const v = x.where.slice(0, 20000).trim();
          if (/cmdline$/.test(kind)) {
            const m = /^"([^"]+)"|^(.*?\.(?:exe|com|bat|cmd|ps1|vbs|js))(?=\s|$)|^(\S+)/i.exec(v);
            if (m && isPath(v)) return { path: m[1] || m[2] || m[3], command: v };
            continue;
          }
          const at = /^(?:behavior|process)$/.test(kind) ? /[a-z]:\\[^,|;]*/i.exec(v) : null, whole = at ? at[0].trim() : v.split("|")[0], arrow = whole.indexOf("->");
          if (!isPath(whole)) continue;
          // A download is written "path|address|pid:..." in the event log. None was in the samples.
          const web = kind === "webfile" && /\|(https?:\/\/[^|]*)/i.exec(v);
          return { path: arrow > 0 ? whole.slice(0, arrow) : whole, inside: arrow > 0 ? "inside it: " + whole.slice(arrow + 2) : "", web: web ? "from " + web[1] : "", thing: x };
        }
      }
      return R.process && isPath(R.process) ? { path: R.process } : {};
    }
    const hashOf = (R, name, length) => { for (const x of R.things) { const v = x.tracked[name]; if (typeof v === "string" && v.length === length && /^[0-9a-f]+$/i.test(v)) return v.toLowerCase(); } return ""; };

    function eventsOf(R, where) {
      const at = R.found || R.began;
      if (!at) return [];
      const p = place(R), by = R.process && !/^unknown$/i.test(R.process) && (!p.path || R.process.toLowerCase() !== p.path.toLowerCase()) ? "by " + R.process : "";
      const run = R.things.find((x) => /^runkey$/i.test(x.kind)), sha = (p.thing && p.thing.tracked.Sha256) || hashOf(R, "Sha256", 64);
      const from = "Defender detection record " + (where && where.folder ? where.folder + "\\" : "") + ((where && where.name) || "");
      const one = (t, what, action) => ({ t, kind: "defender-found", what, who: R.user, path: cut(p.path || "", 2000), command: cut(hide(p.command || ""), 4000), ref: "{" + R.id + "}", from: hide(from),
        detail: cut(hide(list(R.name, word(SEVERITY, R.severity, "severity"), word(CATEGORY, R.category, "category"), action, p.inside, p.web, by,
          run && "set to run by " + run.where, sha && "SHA-256 " + sha)), 1000) });
      const out = [one(at, "Defender found a threat", R.status !== null && !ACTION[R.status] ? "status " + R.status : "")];
      if (ACTION[R.status] && (R.changed || R.acted)) out.push(one(R.changed || R.acted, R.status > 100 ? "Defender could not act on a threat" : "Defender acted on a threat", "action: " + ACTION[R.status]));
      return out;
    }

    function open(bytes) {
      if (!isRecord(bytes)) return null;
      const R = parse(bytes);
      if (!R.name) throw new Error("The detection record is cut off or damaged before the name of the threat.");
      return R;
    }
    function read(bytes, where) {
      const R = open(bytes);
      if (!R) return null;
      const events = eventsOf(R, where), notes = [];
      if (!R.complete) notes.push("A Defender detection record is cut off or damaged, so only part of it could be read.");
      if (!events.length) notes.push("A Defender detection record has no time that could be read, so it is not on the time line.");
      const out = { what: "Defender detection record", records: 1, events };
      if (events.length) { out.from = Math.min(...events.map((e) => e.t)); out.to = Math.max(...events.map((e) => e.t)); }
      if (notes.length) out.notes = notes;
      return out;
    }

    // ---- look
    // What the block says of the processes and connections behind a detection. It is JSON with no command lines.
    function context(json) {
      const out = [];
      try {
        for (const e of JSON.parse(json).entities.slice(0, 50)) {
          if (e.imagepath) out.push({ label: "Process " + e.pid, value: String(e.imagepath) });
          else if (e.str) out.push({ label: String(e.behavior || "Behaviour"), value: String(e.str) });
          else if (e.username) out.push({ label: "Account involved", value: (e.domain ? e.domain + "\\" : "") + e.username });
        }
      } catch (e) { return []; }
      return out;
    }
    function rowsOf(R) {
      const rows = [], add = (name, value, more) => { if (value !== "" && value !== 0 && value !== null) rows.push({ cells: [name, cut(hide(flat(value)), 300)], more: more || [] }); };
      const stamp = (t) => (t ? new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ") + " UTC" : "");
      add("Threat", R.name);
      add("Threat number", R.number);
      add("Severity", word(SEVERITY, R.severity, "number"));
      add("Category", word(CATEGORY, R.category, "number"));
      add("Status", word(STATUS, R.status, "number"));
      add("Found", stamp(R.found));
      add("Status last changed", stamp(R.changed));
      add("Account", R.user);
      add("Process", R.process);
      add("Found by", word(SOURCE, R.source, "number"));
      add("Where it came from", word(ORIGIN, R.origin, ""));
      add("Was it running", word(EXECUTION, R.execution, ""));
      add("Detection number", "{" + R.id + "}");
      const names = { Sha256: "SHA-256", Sha1: "SHA-1", MD5: "MD5", Size: "Size in bytes", StartTime: "Tracked from", ThreatName: "Threat", SigSha: "SHA-1 of the signature", Id: "Tracking number" };
      for (const x of R.things) {
        const more = [{ label: "In full", value: cut(hide(x.where), 20000) }];
        for (const key of Object.keys(names)) {
          const v = x.tracked[key];
          if (v !== undefined && v !== "") more.push({ label: names[key], value: key === "StartTime" ? stamp(v) : cut(hide(String(v)), 300) });
        }
        if (x.tracked.BMContextRich) for (const m of context(x.tracked.BMContextRich)) more.push({ label: m.label, value: cut(hide(m.value), 2000) });
        add("Detected: " + x.kind, x.where, more);
      }
      return rows;
    }
    function look(bytes, where) {
      const R = open(bytes);
      if (!R) return null;
      const rows = rowsOf(R), title = "Defender detection record";
      const notes = R.complete ? [] : ["The record is cut off or damaged, so only part of it could be read."];
      const view = (ask) => {
        const a = ask || {}, q = String(a.q || "").toLowerCase();
        let got = q ? rows.filter((r) => (r.cells.join(" ") + " " + r.more.map((m) => m.value).join(" ")).toLowerCase().includes(q)) : rows.slice();
        const by = a.sort === "what" ? 0 : a.sort === "value" ? 1 : -1;
        if (by >= 0) got.sort((x, y) => String(x.cells[by]).localeCompare(String(y.cells[by])) * (a.desc ? -1 : 1));
        const from = Math.max(0, a.offset | 0);
        return { title, at: "", crumbs: [], columns: [{ id: "what", label: "What", type: "text" }, { id: "value", label: "Says", type: "code" }], rows: got.slice(from, from + (a.limit > 0 ? a.limit : 200)), total: got.length, notes };
      };
      return { view };
    }
    return { read, look };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).defender = reader;
})(typeof window !== "undefined" ? window : globalThis);
