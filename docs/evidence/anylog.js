// Reads any text log that no other reader knows: lines with a time, syslog, CSV and other tables, JSON, name=value
// lines and W3C logs. docs/evidence/README.md has the contract.
//
//   TRAWL_READERS.anylog().mine(head, force)     "" or a word for the layout, from the first 64 KB
//   TRAWL_READERS.anylog().read(bytes, where)    the whole result
//   TRAWL_READERS.anylog().open(where)           { push(bytes), end() } for a log too large to hold whole
//   TRAWL_READERS.anylog().look(bytes, where)    { view(ask) }: one log as a table to search, filter and sort
//   TRAWL_READERS.anylog().records(on, bad, inside)  { push(bytes), end() }: on(text) for each JSON record, `inside` for those in a list of an object
//
// read, open and look read any file that is text. Ask `mine` first: it says no to a settings file, a document, a list
// of files and the like. `mine(head, true)` is for a person who said "read it as a log", and only says no to a binary.
//
// Besides the usual parts of a result:
//   seen   every internet address in the log: { ip, n, first, last, note }
//   names  programs, scripts and hashes named in it: { name, n, first, last }
// The only events are `log-gap`: a stretch without any line that is far longer than this log ever has.
// Passwords, keys, tokens and cookies are never returned.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { head: 65536, block: 1 << 20, line: 1 << 16, record: 1 << 20, joined: 1 << 15, over: 400, quoted: 200, seen: 100000, names: 50000, messages: 40000, words: 200000,
      fields: 120, columns: 30, depth: 6, rows: 200, cell: 300, sortText: 200000, mask: 8000 };
    const HIDDEN = "(hidden)";
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const plural = (n, one, many) => count(n) + " " + (n === 1 ? one : many || one + "s");
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const tidy = (s, most) => cut(String(s === undefined || s === null ? "" : s).replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim(), most || MOST.cell);
    const stamp = (t) => new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ");
    // A piece of a longer text keeps the whole of it in memory. This makes a copy that stands alone.
    const own = (s) => (s.length < 13 ? s : ("~" + s).slice(1));
    function span(s) {
      if (s < 120) return plural(Math.round(s), "second");
      if (s < 7200) return plural(Math.round(s / 60), "minute");
      if (s < 172800) return plural(Math.round(s / 3600), "hour");
      return plural(Math.round(s / 86400), "day");
    }

    // ---- what is safe to show
    const SECRET = /passw|passwd|passphrase|pwd|secret|token|credential|cookie|authorization|(?:api|access|private|secret|client|auth|shared[_-]?access|account|session|master|encryption|license|product)[_-]?key|session[_-]?id|sess(?:id|ion$)|^sid$|^sig$|signature|^jwt|otp$|^pin$|saml|ticket$|assertion|nonce|csrf|xsrf|connection[_-]?string|^auth$|^pass$|^pw$/i;
    const NO_SECRET = /^(?:token_?type|haspassword|password_?(?:last_?set|age|expired|expires|policy|required|changed)|passwordlastset|ticket_?(?:options|encryption_?type|status)|tokenelevationtype|logon_?session_?id|subjectlogonid|compass|bypass)$/i;
    const secret = (name) => { const n = String(name).slice(-80); return SECRET.test(n) && !NO_SECRET.test(n.slice(n.lastIndexOf(".") + 1)); };
    // Free text: a message, a damaged line, a value. Takes out what follows a name that says it is a secret, and
    // whatever looks like a password, a sign-in, a key or a signed token wherever it is.
    // The value is only taken up when the name says it is a secret, so that a name inside another value is still seen.
    const NAME_THEN = /([\w.$\[\]-]{1,80})(\\?["']?\s{0,3}(?:=>|=|:|%3d|%253d)\s{0,3})/gi;
    const VALUE = /\\?"(?:\\.|[^"\\\r\n]){0,2000}(?:\\?")?|'[^'\r\n]{0,2000}'?|\{[^}\r\n]{0,200}\}?|[^\s&;,"'<>|}]+/y;
    function named(s) {
      let out = "", done = 0;
      NAME_THEN.lastIndex = 0;
      for (let m = NAME_THEN.exec(s); m; m = NAME_THEN.exec(s)) {
        if (!secret(m[1])) continue;
        VALUE.lastIndex = NAME_THEN.lastIndex;
        const v = VALUE.exec(s);
        if (!v || /^\/\/|^["'(]?\(?hidden|^\\?["']{2}$/.test(v[0])) continue;
        out += s.slice(done, NAME_THEN.lastIndex) + HIDDEN;
        done = NAME_THEN.lastIndex = VALUE.lastIndex;
      }
      return done ? out + s.slice(done) : s;
    }
    // Passwords written on a command line, as scheduled tasks and scripts have them. The first group stays.
    const ON_LINE = [
      /((?:^|[\s"';|&])(?:-[uU](?!ser\b|r[il]\b)[ \t]*(?![+])|--(?:user|proxy-user)(?:[ \t]+|=))"[^":%\/]{1,100}[:%])(?!\(hidden\))[^"]+/g,
      /((?:^|[\s"';|&])(?:-[uU](?!ser\b|r[il]\b)[ \t]*(?![+])|--(?:user|proxy-user)(?:[ \t]+|=))'[^':%\/]{1,100}[:%])(?!\(hidden\))[^']+/g,
      /((?:^|[\s"';|&])(?:-[uU](?!ser\b|r[il]\b)[ \t]*(?![+])|--(?:user|proxy-user)(?:[ \t]+|=))[^\s:"'%\/]{1,100}[:%])(?!\(hidden\))[^\s"';|]+/g,
      // user:word@host with no "://" before it.
      /(\b(?:curl|wget|scp|sftp|ssh|rsync|lftp|ftp)\b[^|;&]*?[\s"'][\w.\\-]{1,64}:)(?!\/\/|\(hidden\))[^\s@\/"':=]{1,200}(?=@(?:[\w-]+\.)+\w)/gi,
      /(\bsshpass\b[^|;&]*?\s-p[ \t]*)(?!\(hidden\))(?:"[^"]*"?|'[^']*'?|[^\s"';]+)/g,
      /(\b(?:mysql|mariadb)[\w-]{0,12}\b[^|;&]*?\s-p)(?!\(hidden\))(?:"[^"]*"?|'[^']*'?|[^\s"';]+)/g,
      /(\b(?:plink|pscp|psftp)(?:\.exe)?\b[^|;&]*?\s-pw[ \t]+)(?!\(hidden\))(?:"[^"]*"?|'[^']*'?|[^\s"';]+)/gi,
      /(\b(?:ftpput|ftpget|ncftp\w{0,6})\b[^|;&]*?\s-p[ \t]+)(?!\(hidden\))(?:"[^"]*"?|'[^']*'?|[^\s"';]+)/g,
      /((?:\blftp\b|\bopen\b)[^|;]*?\s-u[ \t]+["']?[^\s,"']{1,100},)(?!\(hidden\))[^\s"';]+/g,
      /(\b(?:zip|unzip)\b[^|;&]*?\s-P[ \t]*)(?!\(hidden\))(?:"[^"]*"?|'[^']*'?|[^\s"';]+)/g,
      /(\b7z[ar]?\b[^|;&]*?\s-p)(?!\(hidden\))(?=\S)(?:"[^"]*"?|'[^']*'?|[^\s"';]+)/g,
      /(\bopenssl\b[^|;&]*?\s-k[ \t]+)(?!\(hidden\))(?:"[^"]*"?|'[^']*'?|[^\s"';]+)/g,
      /(\bcurl\b[^|;&]*?\s(?:-E|--cert)[ \t]+[^\s:"']{1,200}:)(?!\(hidden\))[^\s"';]+/g,
      /(\bsmbclient[ \t]+\/\/\S+[ \t]+)(?!-|\(hidden\))[^\s"';]+/g,
      /(\becho[ \t]+(?:-\w{1,3}[ \t]+)?["']?[\w.$-]{1,64}:)(?!\(hidden\))[^\s"'|]{1,200}(?=["']?[ \t]*\|[ \t]*(?:sudo[ \t]+)?chpasswd)/g,
      /(\becho[ \t]+(?:-\w{1,3}[ \t]+)?)(?!\(hidden\))(?:"[^"]*"|'[^']*'|[^\s|"';]+)(?=[ \t]*\|[ \t]*(?:sudo[ \t]+-S\b|passwd\b|openssl[ \t]+passwd\b))/g,
      // FortiOS: "execute backup config ftp <file> <server> <user> <password>", and tftp or a USB stick with a password last.
      /(\bexecute[ \t]+(?:backup|restore)[ \t]+[\w-]+[ \t]+(?:ftp|sftp|scp)[ \t]+(?:"[^"]*"|[^\s"';]+)[ \t]+[^\s"';]+[ \t]+[^\s"';]+[ \t]+)(?!\(hidden\))[^"';\\]+/g,
      /(\bexecute[ \t]+(?:backup|restore)[ \t]+[\w-]+[ \t]+tftp[ \t]+(?:"[^"]*"|[^\s"';]+)[ \t]+[^\s"';]+[ \t]+)(?!\(hidden\))[^"';\\]+/g,
      /(\bexecute[ \t]+(?:backup|restore)[ \t]+[\w-]+[ \t]+usb(?:-mode)?[ \t]+(?:"[^"]*"|[^\s"';]+)[ \t]+)(?!\(hidden\))[^"';\\]+/g,
    ];
    function maskText(s) {
      return named(ON_LINE.reduce((t, find) => t.replace(find, "$1" + HIDDEN), String(s))
        // {"name": "password", "value": "…"}
        .replace(/("name"\s{0,3}:\s{0,3}"[^"\r\n]{0,60}(?:pass|pwd|secret|token|key|credential)[^"\r\n]{0,60}"\s{0,3},\s{0,3}"value"\s{0,3}:\s{0,3})"(?:\\.|[^"\\\r\n]){0,2000}"?/gi, '$1"' + HIDDEN + '"')
        .replace(/-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY[\s\S]*/g, HIDDEN)
        .replace(/\b((?:set-)?cookie2?|(?:proxy-)?authorization|x-[\w-]{0,30}(?:key|token))(\s*:\s*)[^\r\n]*/gi, (_, name, mid) => name + mid + HIDDEN)
        .replace(/\b(passwords?|passwd|passphrase|pwd|secret|token|api[ _-]?key)(\s+(?:is|was|set to|changed to)\s*:?\s+)(?!\(hidden|wrong|incorrect|expired|invalid|not\b|too\b)["']?[^\s"',;]+["']?/gi, "$1$2" + HIDDEN)
        .replace(/\b(basic|bearer|negotiate|ntlm|digest)([ +]|%20)+(?=[\w+/=.~%-]{0,40}[\d+/=])[\w+/=.~%-]{8,}/gi, "$1 " + HIDDEN)
        .replace(/\beyJ[\w-]{8,}(?:\.[\w-]*){0,4}/g, HIDDEN)
        .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_\w{30,}|\bxox[abposr]-[\w-]{10,}|\bsk-[\w-]{20,}/g, HIDDEN)
        .replace(/\$(?:1|2[abxy]?|5|6|7|y|apr1|argon2[id]{0,2})\$[^\s:"',;]{4,}/g, HIDDEN)
        .replace(/\b[0-9a-f]{32}:[0-9a-f]{32}\b/gi, HIDDEN)
        .replace(/:\/\/[^\s/@?#"']{1,200}@/g, "://" + HIDDEN + "@")
        .replace(/\b(net1?(?:\.exe)?[ +]+user[ +]+[^\s+]+[ +]+)(?!\/)[^\s+]+/gi, "$1" + HIDDEN)
        .replace(/([ +](?:--?|\/)(?:pass|password|passwd|pwd|pw|asplaintext|apikey|api-key|token|secret|client-secret)(?:[ +]+|[:=]))(?!-|\(hidden)("[^"]*"?|'[^']*'?|[^\s+&]+)/gi, "$1" + HIDDEN)
        .replace(/\b((?:sshpass|plink|pscp|psexec|wmic|sqlcmd|osql|schtasks|mysql|mysqldump|net[ +]use)\b[^\r\n|]{0,200}?[ +](?:-p|-P|\/p:?|\/password:|\/rp)[ +]*)(?!-|\/|\(hidden)("[^"]*"?|'[^']*'?|[^\s+&]{3,})/g, "$1" + HIDDEN)
        .replace(/\b((?:curl|wget)\b[^\r\n|]{0,300}?[ +](?:-u|--user)[ +=]+["']?[^\s:"']{1,80}:)[^\s"']+/g, "$1" + HIDDEN)
        .replace(/(\bnet[ +]+use\b[^\r\n]{0,200}?[ +])(?!\/|\\|[A-Za-z]:|\*|\(hidden)([^\s\\]{1,80})([ +]+\/user:)/gi, "$1" + HIDDEN + "$3"));
    }
    const mask = (s) => maskText(s.length > MOST.mask ? s.slice(0, MOST.mask) : s);
    // A column or field that holds a secret, by its name. A key can be a path or a row's number, and a hash that
    // of a file: those are no secrets.
    function hides(name, v) {
      if (secret(name)) return true;
      const own = last(String(name).slice(-80)), words = own.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/);
      if (words.some((w) => /^(?:pin|pincode)$/.test(w))) return true;
      if (words.some((w) => /^keys?$/.test(w))) return !/[\\/]/.test(v) && !/^\d{1,8}$/.test(v);
      if (words.some((w) => /^(?:pw)?hash(?:es)?$/.test(w))) return !/sha|md5|imp|file|image/i.test(own) && !/^(?:SHA1|SHA256|MD5|IMPHASH)=/i.test(v);
      return false;
    }
    // A value under a name.
    function maskValue(name, v) {
      if (v === "") return v;
      return hides(name, v) ? HIDDEN : mask(v);
    }
    // The fields with the secret ones taken out, or null when none is secret.
    function hiddenFields(f) {
      let any = false;
      const values = f.values.map((v, i) => (v && v !== "-" && f.names[i] !== undefined && hides(f.names[i], v) ? ((any = true), HIDDEN) : v));
      return any ? { names: f.names, values } : null;
    }
    // A record written again from its fields: the only text of it that is shown when one of them is secret.
    const written = (f) => f.names.map((n, i) => `${n}=${f.values[i] ?? ""}`).join(" ");

    // ---- times
    const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
    const MON = "(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]{0,6}";
    const ZONE = "(Z(?![a-z])|UTC\\b|GMT\\b|[+-]\\d\\d:?\\d\\d(?!\\d))";
    const ISO = new RegExp("(\\d{4})([-/.:]?)(\\d\\d|(?<=\\D)\\d)\\2(\\d\\d|(?<=\\D)\\d)(?:T|_|-| {1,2})(\\d\\d):(\\d\\d)(?::(\\d\\d)(?:[.,:]\\d{1,9})?)?(?: ?" + ZONE + ")?", "i");
    const SLASH = new RegExp("(\\d{1,2})([/.-])(\\d{1,2})\\2(\\d{4}|\\d\\d)(?:,? {1,2}|[T:]| - )(\\d{1,2}):(\\d\\d)(?::(\\d\\d)(?:[.,:]\\d{1,7})?)?(?: ?([AaPp])\\.?[Mm]\\.?(?![a-zA-Z]))?(?: ?" + ZONE + ")?");
    const NAMED = new RegExp("(\\d{1,2})[- /]" + MON + "[- /,]{1,2}(\\d{4}|\\d\\d)(?:[ :,T]| at ){1,2}(\\d{1,2}):(\\d\\d):(\\d\\d)(?:[.,]\\d+)?(?: ?" + ZONE + ")?", "i");
    const MONTH = new RegExp("\\b" + MON + "\\.? {1,2}(\\d{1,2}),?(?: (\\d{4}))?,? {1,2}(\\d\\d):(\\d\\d):(\\d\\d)(?:[.,]\\d+)?(?: ?" + ZONE + ")?(?: (?:[A-Z]{3,4} )?(\\d{4})(?![\\d:]))?", "i");
    const EPOCH = /^[<\[("\s]{0,3}(1\d{9})(?:[.,]\d{1,9}|\d{3}|\d{6})?(?![\d.])|msg=audit\((1\d{9})(?:\.\d+)?:/;
    const FILETIME = /^"?(1[23]\d{16})(?!\d)/;
    const PATTERNS = [null, ISO, SLASH, NAMED, MONTH, EPOCH, FILETIME];
    // A log without years keeps each time as a number of its own until the last line says which year it was.
    const CODE = 1e11, YEAR = 366 * 86400;
    const found = { t: 0, alt: 0, local: false, start: 0, end: 0, fmt: 0, yearless: false, month: 0, day: 0, secs: 0, first: 0 };
    function midnight(y, mo, d) {
      if (!(y >= 1990 && y < 2100 && mo >= 0 && mo < 12 && d >= 1 && d <= 31)) return NaN;
      const t = Date.UTC(y, mo, d) / 1000;
      return d < 29 || new Date(t * 1000).getUTCDate() === d ? t : NaN;
    }
    const shift = (z) => (!z || !/^[+-]/.test(z) ? 0 : (z[0] === "-" ? 1 : -1) * (+z.slice(1, 3) * 3600 + +z.slice(-2) * 60));
    function hours(h, m, s, half) {
      h = +h;
      if (half) { if (h < 1 || h > 12) return NaN; h = (h % 12) + (half === "p" || half === "P" ? 12 : 0); }
      return h < 24 && +m < 60 && (+s || 0) < 61 ? h * 3600 + m * 60 + (+s || 0) : NaN;
    }
    // One layout of time at one place. Fills `found` and says whether it is a real time.
    function tryTime(s, fmt) {
      const m = PATTERNS[fmt].exec(s);
      if (!m) return false;
      let t = NaN, alt = NaN, local = true;
      found.yearless = false; found.first = 0;
      if (fmt === 1) {
        const c = hours(m[5], m[6], m[7]), d = midnight(+m[1], m[3] - 1, +m[4]);
        t = alt = d + c + shift(m[8]); local = !m[8];
      } else if (fmt === 2) {
        const c = hours(m[5], m[6], m[7], m[8]), y = m[4].length === 2 ? 2000 + +m[4] : +m[4], a = +m[1], b = +m[3];
        t = midnight(y, b - 1, a) + c + shift(m[9]); alt = midnight(y, a - 1, b) + c + shift(m[9]);
        // Which of the two it can be. A full stop between the numbers is only written day first.
        if (m[2] === ".") alt = t;
        found.first = t === t && alt !== alt ? 1 : alt === alt && t !== t ? 2 : 0;
        if (t !== t) t = alt;
        if (alt !== alt) alt = t;
        local = !m[9];
      } else if (fmt === 3) {
        const c = hours(m[4], m[5], m[6]), y = m[3].length === 2 ? 2000 + +m[3] : +m[3];
        t = alt = midnight(y, MONTHS[m[2].toLowerCase()], +m[1]) + c + shift(m[7]); local = !m[7];
      } else if (fmt === 4) {
        const c = hours(m[4], m[5], m[6]), mo = MONTHS[m[1].toLowerCase()], year = +(m[3] || m[8] || 0);
        local = !m[7];
        if (year) t = alt = midnight(year, mo, +m[2]) + c + shift(m[7]);
        else {
          const d = midnight(2000, mo, +m[2]);
          if (d === d && c === c) { found.yearless = true; found.month = mo; found.day = +m[2]; found.secs = c + shift(m[7]); t = alt = 0; }
        }
      } else if (fmt === 5) {
        t = alt = +(m[1] || m[2]); local = false;
      } else {
        t = alt = Math.floor(+m[1].slice(0, 11) - 11644473600); local = false;
        if (t < 946684800 || t > 4102444800) t = NaN;
      }
      if (t !== t) return false;
      found.t = t; found.alt = alt; found.local = local; found.fmt = fmt; found.start = m.index; found.end = m.index + m[0].length;
      return true;
    }
    // The time of a line. The log's usual layout may be a little way along it; another one must be at the start.
    function timeIn(s, usual, far) {
      const head = s.length > 200 ? s.slice(0, 200) : s;
      if (usual && tryTime(head, usual) && found.start <= (far || 80)) return true;
      let best = 0, at = 1e9;
      for (let f = 1; f <= 5; f++) {
        if (f === usual) continue;
        if (tryTime(head, f) && found.start < at) { best = f; at = found.start; }
      }
      return best > 0 && at <= (usual ? 8 : far || 80) && tryTime(head, best);
    }

    // ---- addresses, names of programs and hashes
    const V4 = /(?:\d{1,3}\.){3}\d{1,3}/g;
    const V6 = /[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:(?:\.\d{1,3}){3})?/g;
    // Two colons together, or seven in the line: less than that is only a time.
    function hasV6(s) {
      if (s.indexOf("::") >= 0) return true;
      let n = 0;
      for (let i = s.indexOf(":"); i >= 0; i = s.indexOf(":", i + 1)) if (++n >= 7) return true;
      return false;
    }
    const VERSION = /(?:\bv|version|\bver\.?|\brelease|\bbuild|[A-Za-z]\/)["']?\s{0,3}[:=]?\s{0,3}["']?$/i;
    function inside4(a) {
      const p = a.split("."), x = +p[0], y = +p[1];
      return x === 10 || x === 127 || x === 0 || x >= 224 || (x === 169 && y === 254) || (x === 192 && y === 168) || (x === 172 && y >= 16 && y < 32) || (x === 100 && y >= 64 && y < 128);
    }
    const inside6 = (a) => /^(?:::1?$|fe80:|f[cd][0-9a-f]{2}:|ff[0-9a-f]{2}:)/i.test(a);
    // All addresses in a text, told to `on(address, inside)`.
    function addresses(s, on) {
      if (s.indexOf(".") >= 0) {
        V4.lastIndex = 0;
        for (let m = V4.exec(s); m; m = V4.exec(s)) {
          const a = m[0], i = m.index, before = i ? s.charCodeAt(i - 1) : 0, after = s.charCodeAt(i + a.length), next = s.charCodeAt(i + a.length + 1);
          if ((before >= 48 && before <= 57) || (before === 46 && i > 1 && s.charCodeAt(i - 2) >= 48 && s.charCodeAt(i - 2) <= 57) || (after >= 48 && after <= 57) || (after === 46 && next >= 48 && next <= 57)) continue;
          const p = a.split(".");
          if (+p[0] > 255 || +p[1] > 255 || +p[2] > 255 || +p[3] > 255 || /^0\d|\.0\d|\.0\.0\.0$/.test(a)) continue;
          if (i && (before === 47 || before < 58 || before > 63 || before === 58 || before === 61) && VERSION.test(s.slice(Math.max(0, i - 16), i))) continue;
          if ((before >= 65 && before <= 90) || (before >= 97 && before <= 122)) continue;
          on(a, inside4(a));
        }
      }
      if (hasV6(s)) {
        V6.lastIndex = 0;
        for (let m = V6.exec(s); m; m = V6.exec(s)) {
          let a = m[0];
          if (!a) { V6.lastIndex++; continue; }
          const i = m.index, before = i ? s[i - 1] : "", after = s[i + a.length] || "";
          if (/[\w]/.test(before) || /\w/.test(after)) continue;
          a = a.toLowerCase();
          if (a.startsWith(":") && !a.startsWith("::")) a = a.slice(1);
          if (a.endsWith(":") && !a.endsWith("::")) a = a.slice(0, -1);
          const mapped = /^::ffff:((?:\d{1,3}\.){3}\d{1,3})$/.exec(a);
          if (mapped) continue; // the plain address was told above
          const gap = a.indexOf("::"), groups = a.split(":").filter(Boolean);
          if (gap < 0 ? groups.length !== 8 : a.indexOf("::", gap + 1) >= 0 || groups.length > 7) continue;
          if (!groups.length || groups.join("").length < 4) { if (a !== "::1") continue; }
          on(a, inside6(a));
        }
      }
    }
    const ENDING = /\.(?:exe|dll|sys|scr|msi|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|sh|py|php\d?|phtml|jsp|jspx|asp|aspx|ashx|asmx|cgi|jar)(?![\w-]|\.\w)/gi;
    const NAME_BEFORE = /[\w$~.@+-]/;
    const isHex = (c) => (c >= 48 && c <= 57) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70);
    function things(s, on) {
      if (s.indexOf(".") >= 0) {
        ENDING.lastIndex = 0;
        for (let m = ENDING.exec(s); m; m = ENDING.exec(s)) {
          let a = m.index;
          while (a > 0 && m.index - a < 100 && NAME_BEFORE.test(s[a - 1])) a--;
          if (a === m.index) continue;
          const name = s.slice(a, m.index + m[0].length);
          if (!/^[.@-]/.test(name)) on(name);
        }
      }
      // A run of 32 or more has to cover one of every 32nd letter, so most of a line is never looked at.
      for (let at = 31; at < s.length; at += 32) {
        if (!isHex(s.charCodeAt(at))) continue;
        let a = at, z = at + 1;
        while (a > 0 && isHex(s.charCodeAt(a - 1))) a--;
        while (z < s.length && isHex(s.charCodeAt(z))) z++;
        while (at + 32 < z) at += 32;
        const size = z - a;
        if ((size !== 32 && size !== 40 && size !== 64) || (a && /[0-9a-zA-Z]/.test(s[a - 1])) || /[0-9a-zA-Z]/.test(s[z] || "")) continue;
        const h = s.slice(a, z);
        if (/[a-f]/i.test(h) && /\d/.test(h)) on(h.toLowerCase());
      }
    }

    // ---- turning bytes into text
    function widths(b) {
      const bom = b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "";
      if (bom) return bom;
      const n = Math.min(b.length, 512) & ~1;
      let odd = 0, even = 0;
      for (let i = 0; i < n; i += 2) { if (!b[i]) even++; if (!b[i + 1]) odd++; }
      return n >= 8 && odd > n * 0.3 && !even ? "utf-16le" : n >= 8 && even > n * 0.3 && !odd ? "utf-16be" : "";
    }
    // ``zeros``: a machine that lost its power can leave a run of zeros in a log. Somebody who says it is a log is right about that.
    function isText(b, zeros) {
      const n = Math.min(b.length, MOST.head);
      let bad = 0, nul = 0;
      for (let i = 0; i < n; i++) { const c = b[i]; if (c < 32 && c !== 9 && c !== 10 && c !== 13 && c !== 27 && c !== 12) { bad++; if (!c) nul++; } }
      return n > 0 && (zeros ? nul <= n * 0.3 && bad - nul <= (n - nul) * 0.02 : bad <= n * 0.02 && nul <= n * 0.005 + 1);
    }
    const UTF8 = new TextDecoder("utf-8", { ignoreBOM: true }), LATIN = new TextDecoder("windows-1252");
    // A line that is not UTF-8 is read as Latin-1.
    function decode(b) {
      const s = UTF8.decode(b);
      return s.indexOf("\ufffd") < 0 ? s : LATIN.decode(b);
    }

    // ---- splitting into records. Each splitter has push(bytes) and end(), and tells on(text, at, size, line).
    // Lines, from pieces of any size. Whole lines are turned into text a block at a time.
    function lines(on) {
      const carry = new Uint8Array(MOST.line + 1);
      let have = 0, carryAt = 0, at = 0, number = 0;
      function emit(bytes, from) {
        const text = UTF8.decode(bytes), same = text.length === bytes.length;
        const clean = same || text.indexOf("\ufffd") < 0;
        for (let a = 0, b = 0, e = 0; a < text.length; a = e + 1) {
          e = text.indexOf("\n", a);
          if (e < 0) e = text.length;
          let size = e - a, start = a;
          if (!same) { start = b; let k = bytes.indexOf(10, b); if (k < 0) k = bytes.length; size = k - b; b = k + 1; }
          let line = text.slice(a, e);
          if (!clean && line.indexOf("\ufffd") >= 0) line = LATIN.decode(bytes.subarray(start, start + size));
          if (line.charCodeAt(line.length - 1) === 13) line = line.slice(0, -1);
          if (line.charCodeAt(0) === 0xfeff) line = line.slice(1);
          number++;
          if (line.length > MOST.line) line = line.slice(0, MOST.line);
          if (line) on(line, from + start, size, number);
        }
      }
      // A line that is longer than any log writes is cut into pieces.
      function hold(b, from) {
        for (let i = 0; i < b.length;) {
          if (!have) carryAt = from + i;
          const n = Math.min(b.length - i, MOST.line - have);
          carry.set(b.subarray(i, i + n), have);
          have += n; i += n;
          if (have >= MOST.line && !(i < b.length && b[i] === 10)) { emit(carry.subarray(0, have), carryAt); have = 0; }
        }
      }
      function piece(b) {
        const base = at;
        let from = 0;
        at += b.length;
        if (have) {
          const e = b.indexOf(10);
          if (e < 0) { hold(b, base); return; }
          hold(b.subarray(0, e + 1), base);
          if (have) emit(carry.subarray(0, have), carryAt);
          have = 0; from = e + 1;
        }
        const last = b.lastIndexOf(10);
        if (last >= from) { emit(b.subarray(from, last + 1), base + from); from = last + 1; }
        if (from < b.length) hold(b.subarray(from), base + from);
      }
      return {
        push(b) { for (let i = 0; i < b.length; i += MOST.block) piece(b.subarray(i, i + MOST.block)); },
        end() { if (have) emit(carry.subarray(0, have), carryAt); have = 0; },
      };
    }
    // The objects of a JSON array, or of an array inside one object, or one after another.
    function objects(on, bad, wrapped) {
      let at = 0, number = 1, inStr = false, esc = false, started = -1, startAt = 0, startLine = 0, parts = [], held = 0;
      const stack = []; // 91 for [ and 123 for {
      let base = 0; // how deep the record that is being read began
      function drop() { bad(); started = -1; parts = []; held = 0; inStr = esc = false; stack.length = Math.min(stack.length, base); }
      return {
        push(b) {
          for (let i = 0; i < b.length; i++) {
            const c = b[i];
            if (c === 10) { number++; if (inStr) { inStr = esc = false; } continue; }
            if (inStr) {
              if (esc) esc = false; else if (c === 92) esc = true; else if (c === 34) inStr = false;
              continue;
            }
            if (c === 34) inStr = true;
            else if (c === 123) {
              // The record: the whole top value or a part of the top array, or a part of an array inside the top object.
              const top = stack[stack.length - 1];
              if (started < 0 && (wrapped ? stack.length === 2 && top === 91 : !stack.length || (stack.length === 1 && top === 91))) { started = i; startAt = at + i; startLine = number; base = stack.length; }
              if (stack.length < 256) stack.push(123);
            } else if (c === 91) { if (stack.length < 256) stack.push(91); }
            else if (c === 125 || c === 93) {
              stack.pop();
              if (started >= 0 && stack.length <= base) {
                let rec = b.subarray(Math.max(0, started), i + 1);
                if (parts.length) { const all = new Uint8Array(held + rec.length); let p = 0; for (const x of parts) { all.set(x, p); p += x.length; } all.set(rec, p); rec = all; }
                if (c === 125 && rec.length <= MOST.record) on(decode(rec), startAt, rec.length, startLine); else bad();
                started = -1; parts = []; held = 0;
              }
            }
          }
          if (started >= 0) {
            const rest = b.slice(Math.max(0, started));
            parts.push(rest); held += rest.length; started = 0;
            if (held > MOST.record) drop();
          }
          at += b.length;
        },
        end() { if (started >= 0) bad(); },
      };
    }

    // ---- fields
    // Splits one record of a table. Quotes can hold the separator, line ends and doubled quotes.
    function split(line, sep) {
      const out = [];
      for (let i = 0; i <= line.length && out.length < 1000;) {
        if (line.charCodeAt(i) !== 34) { let e = line.indexOf(sep, i); if (e < 0) e = line.length; out.push(line.slice(i, e)); i = e + 1; continue; }
        let e = i + 1, part = "";
        for (;;) {
          const k = line.indexOf('"', e);
          if (k < 0) { part += line.slice(e); e = line.length; break; }
          part += line.slice(e, k);
          if (line.charCodeAt(k + 1) !== 34) { e = k + 1; break; }
          part += '"'; e = k + 2;
        }
        let end = line.indexOf(sep, e);
        if (end < 0) end = line.length;
        out.push(part + line.slice(e, end));
        i = end + 1;
      }
      return out;
    }
    function flatten(value, name, names, values, depth) {
      if (names.length >= MOST.fields) return;
      if (value !== null && typeof value === "object") {
        const list = Array.isArray(value);
        if (list && value.every((v) => v === null || typeof v !== "object")) { names.push(name); values.push(value.slice(0, 50).join(", ")); return; }
        if (depth >= MOST.depth) { names.push(name); values.push("…"); return; }
        const keys = Object.keys(value);
        for (let i = 0; i < keys.length && i < (list ? 8 : MOST.fields); i++) flatten(value[keys[i]], name ? name + "." + keys[i] : keys[i], names, values, depth + 1);
        // {"name": "password", "value": "…"} carries the name of the secret in another field.
        return;
      }
      names.push(name || "value");
      values.push(value === null ? "" : String(value));
    }
    function fromJson(text) {
      let o;
      try { o = JSON.parse(text); } catch (x) { return null; }
      if (o === null || typeof o !== "object" || Array.isArray(o)) return null;
      const names = [], values = [];
      flatten(o, "", names, values, 0);
      for (let i = 0; i < names.length; i++) {
        const m = /^(.*?)(?:^|\.)value$/i.exec(names[i]);
        if (m) { const j = names.indexOf((m[1] ? m[1] + "." : "") + "name"); if (j >= 0 && hides(values[j], values[i])) values[i] = HIDDEN; }
      }
      return { names, values };
    }
    const PAIR = /([A-Za-z_@][\w.@-]{0,60})=("(?:\\.|[^"\\]){0,4000}"?|[^\s,;"|]*(?:(?:[;,]| )(?![A-Za-z_@][\w.@-]{0,60}=)[^\s,;"|=]+){0,0})/g;
    function pairs(text) {
      const names = [], values = [];
      PAIR.lastIndex = 0;
      for (let m = PAIR.exec(text); m && names.length < MOST.fields; m = PAIR.exec(text)) {
        let v = m[2];
        if (v.charCodeAt(0) === 34) v = v.slice(1, v.length > 1 && v.endsWith('"') ? -1 : v.length).replace(/\\(["\\])/g, "$1");
        names.push(m[1]); values.push(v);
      }
      return { names, values };
    }

    // ---- what the fields are
    const TIME_NAME = /(?:^|[._ -])(?:@?timestamp|time|date|datetime|ts|when|created(?:at|on)?|utc(?:time)?|_time|eventtime|logged|occurred|generated)(?:$|[._ (-])|time(?:stamp|created|generated)?(?:\s?\(?utc\)?)?$|date$|^date|^@?time/i;
    const ROLES = {
      host: /^(?:host|hostname|host[._ -]name|computer|computername|computer[._ -]name|device|devname|devicename|machine|server|s-computername|log[._ -]?source|agent[._ -]name|workstation)$/i,
      prog: /^(?:program|process|processname|process[._ -]name|app|appname|application|service|source|sourcename|provider|providername|component|logger|logger[._ -]name|eventsource|facility|channel|module)$/i,
      level: /^(?:level|severity|loglevel|log[._ -]level|priority|levelname|leveldisplayname|severitytext|severity[._ -]label|pri)$/i,
      acct: /^(?:user|username|user[._ -]name|account|accountname|account[._ -]name|userid|user[._ -]id|userprincipalname|srcuser|src[._ -]?user|targetusername|subjectusername|actor|cs-username|initiatedby|logonname|caller)$/i,
      addr: /(?:^|[._ -])(?:src|source|client|remote|c|peer|caller|origin)[._ -]?(?:ip|addr|address|ipaddress)(?:$|[._ -])|^(?:ip|ipaddress|ip[._ -]address|clientip|sourceipaddress|srcip|src|remoteip|address|client)$|ip(?:address)?$/i,
      msg: /^(?:message|msg|description|details?|event|eventdata|summary|action|operation|activity|eventname)$/i };
    const last = (name) => name.slice(name.lastIndexOf(".") + 1);
    const role = (name) => { for (const k of ["host", "prog", "level", "acct", "addr"]) if (ROLES[k].test(name) || ROLES[k].test(last(name))) return k; return ""; };
    const LEVEL_WORDS = { emerg: "Emergency", emergency: "Emergency", alert: "Alert", crit: "Critical", critical: "Critical", fatal: "Critical", severe: "Error", err: "Error", error: "Error", warn: "Warning", warning: "Warning", notice: "Notice", info: "Information", information: "Information", informational: "Information", debug: "Detail", trace: "Detail", verbose: "Detail" };
    const PRIORITY = ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Information", "Detail"];
    const levelWord = (v) => LEVEL_WORDS[String(v).toLowerCase()] || tidy(mask(String(v).slice(0, 40)), 24);

    // ---- which layout a log has, from its first lines
    const LOGISH = /(?:action|event|message|msg|level|severity|status|user|account|\bip\b|ipaddr|address|src|dst|source|dest|host|computer|operation|description|activity|result|protocol|port|url|method|rule|process|log)/i;
    const FILE_NAME = /^(?:name|file[ _]?name|full[ _]?name|path|file[ _]?path|full[ _]?path|parent[ _]?path|directory|folder|key)$/i;
    const FILE_SIZE = /^(?:size|length|file[ _]?size|size \(bytes\))$/i;
    const FILE_DATE = /^(?:(?:date )?(?:modified|created|accessed)|last[ _]?(?:write|access|modif\w*)(?:[ _]?time)?(?:[ _]?utc)?|creation[ _]?time(?:[ _]?utc)?|m?time|ctime|atime|created0x\d\d|lastmodified0x\d\d)$/i;
    const EVENTISH = /^(?:action|event|event[ _]?id|event[ _]?type|message|level|operation|severity|description|activity|reason|status)$/i;
    function fileList(names) {
      const low = names.map((n) => n.trim().toLowerCase());
      if (low.includes("entrynumber") && low.includes("sequencenumber")) return true;
      const named = low.some((n) => FILE_NAME.test(n)), sized = low.some((n) => FILE_SIZE.test(n)), dates = low.filter((n) => FILE_DATE.test(n)).length;
      return named && (sized || dates >= 2) && !low.some((n) => EVENTISH.test(n));
    }
    const SEPS = [",", "\t", ";", "|"];
    const looksValue = (f) => /^\s*-?[\d.,]+\s*$|^\s*(?:\d{1,3}\.){3}\d{1,3}\s*$|\d\d:\d\d|^\s*\d{4}-\d\d/.test(f);
    function table(rows) {
      if (!rows.length) return null;
      for (const sep of SEPS) {
        const top = split(rows[0], sep);
        if (top.length < 2 || top.length > 999 || top.some((f) => f.length > 80 || looksValue(f) || /^\s*[{\[]\s*"|^\s*\w+=/.test(f)) || top.filter((f) => f.trim()).length < top.length * 0.8) continue;
        // Rows after the header, joined where a quote is still open.
        const rest = [];
        let open = "";
        for (let i = 1; i < rows.length && rest.length < 40; i++) {
          const s = open ? open + "\n" + rows[i] : rows[i];
          if ((s.split('"').length - 1) % 2 && s.length < MOST.joined) { open = s; continue; }
          open = ""; rest.push(split(s, sep));
        }
        const fit = rest.filter((f) => f.length === top.length).length;
        if (!rest.length || fit < rest.length * 0.8 || (sep === "|" && top.length < 3)) continue;
        return { sep, names: top.map((n, i) => n.trim().replace(/^\ufeff/, "") || "column " + (i + 1)), rest: rest.filter((f) => f.length === top.length) };
      }
      return null;
    }
    // Which of the fields is the time. `samples` are records as arrays of values.
    function timeColumn(names, samples) {
      const parses = (v, named) => timeIn(v, 0, 6) || (named && /^1[23]\d{16}$/.test(v)) || (named && /^1\d{9}(?:\d{3}|\d{6}|\d{9})?(?:\.\d+)?$/.test(v));
      const share = (at, named) => { let n = 0, all = 0; for (const s of samples) if (s[at]) { all++; if (parses(s[at], named)) n++; } return all ? n / all : 0; };
      const order = names.map((n, i) => i).filter((i) => TIME_NAME.test(names[i])).sort((a, b) => (/utc|timestamp|time/i.test(names[b]) ? 1 : 0) - (/utc|timestamp|time/i.test(names[a]) ? 1 : 0) || a - b);
      for (const i of order) if (share(i, true) >= 0.6) return { time: i, date: -1, named: true };
      // A date in one column and the time of day in another.
      const day = names.findIndex((n) => /(?:^|[._ -])date$|^date/i.test(n)), clock = names.findIndex((n) => /(?:^|[._ -])time$|^time/i.test(n));
      if (day >= 0 && clock >= 0 && day !== clock && samples.some((s) => timeIn((s[day] || "") + " " + (s[clock] || ""), 0, 6))) return { time: clock, date: day, named: true };
      for (let i = 0; i < names.length && i < 40; i++) if (share(i, false) >= 0.8) return { time: i, date: -1, named: false };
      return null;
    }
    const LIST_LINE = /^[-dlbcps][-rwxsStTl]{9}[.+@]? |^\s*Directory of |^\s*Volume (?:in drive|Serial Number)|^\d\d[/.]\d\d[/.]\d{4}\s+\d\d:\d\d(?:\s[AP]M)?\s+(?:<DIR>|<JUNCTION>|[\d,. ]+)\s+\S|^[^|]*\|[^|]*\|[^|]*\|[^|]*\|\d*\|\d*\|-?\d*\|-?\d*\|-?\d*\|-?\d*\|?-?\d*$/;
    const SQL = /^\s*(?:INSERT|UPDATE|DELETE|SELECT|CREATE|ALTER|DROP|VALUES)\b|^\s*\(\d/i;
    function headLines(text, whole) {
      const all = text.split("\n").slice(0, 2000).map((l) => (l.length > MOST.line ? l.slice(0, MOST.line) : l).replace(/\r$/, ""));
      if (!whole && all.length > 1) all.pop(); // it can be cut off
      return all.filter((l) => l.trim());
    }
    // The layout of a log, and whether it is sure enough to be read without being asked (`log`).
    function recognise(head, whole) {
      const text = decode(head).replace(/^\ufeff/, ""), rows = headLines(text, whole);
      if (!rows.length) return { kind: "lines", log: false, usual: 0 };
      const first = rows[0].trim(), plain = (usual, syslog) => ({ kind: "lines", log: false, usual, syslog });
      if (/^<(?:!doctype|html|\?xml|svg|!--|head|body|Events?\b)/i.test(first)) return plain(0);
      const fieldsAt = rows.findIndex((l, i) => i < 30 && /^#Fields:/i.test(l));
      if (fieldsAt >= 0) {
        const list = rows[fieldsAt].slice(8).trim(), sep = /^[^\s,]+,/.test(list) ? "," : list.indexOf("\t") > 0 ? "\t" : " ";
        const names = sep === " " ? list.split(/\s+/) : list.split(sep).map((n) => n.trim()), samples = rows.slice(fieldsAt + 1, fieldsAt + 40).filter((l) => l[0] !== "#").map((l) => split(l, sep));
        const col = timeColumn(names, samples);
        return { kind: "w3c", sep, names, col, log: names.length > 1 && !fileList(names), utc: !rows.some((l) => /^#Time Format:\s*Local/i.test(l)) && sep === " " };
      }
      // JSON
      const lead = first[0];
      if (lead === "{" || (lead === "[" && /^\[\s*(?:\{|$)/.test(first) && /^\[\s*\{/.test(text.trimStart().slice(0, 4000)))) {
        const single = rows.slice(0, 20).map(fromJson);
        const byLine = lead === "{" && single.filter(Boolean).length >= Math.max(1, single.length * 0.7);
        const samples = byLine ? single.filter(Boolean) : [];
        if (!byLine) objects((t) => { if (samples.length < 40) { const r = fromJson(t); if (r) samples.push(r); } }, () => {}).push(head);
        // One object that holds an array of them: the records are the ones inside.
        // A record a line is no such object, whatever lists it has in it, and neither is one record with a time of its own.
        const mineOnly = byLine && rows.length === 1 ? samples[0].names.map((n, i) => i).filter((i) => !/\.\d+(?:\.|$)/.test(samples[0].names[i])) : [];
        const alone = mineOnly.length ? timeColumn(mineOnly.map((i) => samples[0].names[i]), [mineOnly.map((i) => samples[0].values[i])]) : null;
        const wrapped = lead === "{" && !(byLine && rows.length > 1) && !(alone && alone.named) && /^\{[\s\S]{0,4000}?"[^"\n]{1,80}"\s*:\s*\[\s*\{/.test(text.trimStart());
        if (wrapped) {
          samples.length = 0;
          const inner = head;
          objects((t) => { if (samples.length < 40) { const r = fromJson(t); if (r) samples.push(r); } }, () => {}, true).push(inner);
        }
        if (samples.length) {
          const names = [], seen = new Set();
          for (const s of samples) for (const n of s.names) if (!seen.has(n) && names.length < MOST.fields) { seen.add(n); names.push(n); }
          const values = samples.map((s) => names.map((n) => s.values[s.names.indexOf(n)] || ""));
          const col = timeColumn(names, values), list = fileList(names);
          // One object laid out over many lines is a settings file and not a log.
          const many = wrapped || lead === "[" || samples.length > 1 || (byLine && rows.length === 1);
          return { kind: "json", byLine: byLine && !wrapped, wrapped, names, col, log: !!col && many && !list && (col.named || samples.some((s) => s.names.some((n) => LOGISH.test(n)))) && !(rows.length === 1 && byLine && !wrapped && !names.some((n) => EVENTISH.test(last(n)))) };
        }
        if (lead === "{") return plain(0);
      }
      const some = rows.slice(0, 300), listing = some.filter((l) => LIST_LINE.test(l)).length > some.length * 0.3 || some.slice(0, 5).some((l) => /^\s*(?:Volume in drive|Directory of )/.test(l));
      // A table with a header
      const t = !listing && table(some.filter((l) => l[0] !== "#"));
      if (t && !/^(?:\d{4}-\d\d|<)/.test(first)) {
        const col = timeColumn(t.names, t.rest);
        const good = !!col && !fileList(t.names) && (t.names.some((n) => LOGISH.test(n)) || /timestamp|datetime|utc/i.test(t.names[col.time]));
        // Two lines of prose with a comma in each are not a table.
        if (col || t.names.length >= 3) return { kind: "table", sep: t.sep, names: t.names, col, log: good };
      }
      // A table with lines of explanation above its header, as the DHCP server writes.
      for (let i = 1; !listing && i < 60 && i < some.length - 1; i++) {
        if (some[i].split(",").length < 4 || timeIn(some[i], 0, 8)) continue;
        const t = table(some.slice(i, i + 60)), col = t && t.names.length >= 4 && timeColumn(t.names, t.rest);
        if (col && col.named && !fileList(t.names) && t.names.some((n) => LOGISH.test(n))) return { kind: "table", sep: t.sep, names: t.names, col, log: true, skip: i, monthFirst: some.slice(0, i).some((l) => l.indexOf("Microsoft DHCP") >= 0) };
      }
      // Lines
      const top = some.filter((l) => !/^\s/.test(l) && l[0] !== "#").slice(0, 200), tally = [0, 0, 0, 0, 0, 0, 0];
      let hits = 0, sys = 0, filetimes = 0;
      for (const l of top) {
        if (FILETIME.test(l) && tryTime(l, 6)) filetimes++;
        if (!timeIn(l, 0, 60) || SQL.test(l)) continue;
        tally[found.fmt]++; hits++;
        const rest = l.slice(found.end, found.end + 200);
        if ((found.start <= 6 && headerOf(rest)) || /^<\d{1,3}>/.test(l)) sys++;
      }
      let usual = tally.indexOf(Math.max(...tally));
      if (!hits) usual = 0;
      if (filetimes >= Math.max(3, top.length * 0.8)) { usual = 6; hits = filetimes; }
      const sure = hits > 0 && hits >= (top.length < 3 ? top.length : top.length * 0.5) && !listing;
      // name=value lines that do not start with a time
      const kv = some.slice(0, 100).filter((l) => l[0] !== "#"), paired = kv.filter((l) => pairs(l).names.length >= 3);
      const early = kv.filter((l) => timeIn(l, 0, 8) && l.slice(0, found.start).indexOf("=") < 0).length;
      if (kv.length && paired.length >= kv.length * 0.7 && early < kv.length * 0.5) {
        const timed = paired.filter((l) => { const p = pairs(l), col = timeColumn(p.names, [p.values]); return !!col; }).length;
        if (timed || paired.length >= 3) return { kind: "kv", log: timed >= paired.length * 0.5 && !listing && (kv.length > 1 || paired[0].length > 30) };
      }
      return { kind: "lines", log: sure, usual, syslog: hits > 0 && sys >= hits * 0.6 };
    }
    // What follows the time on a syslog line: the machine, then the program and its number.
    const HEADER = /^(?::\d+)?\s+(?:\d{4}\s+)?([\w.:-]{1,64}?)\s+([\w./-]{1,48}(?:\([\w:.-]{0,32}\))?)(?:\[(\d{1,10})\])?:(?:\s|$)/;
    // ESXi writes how serious a line is where others write the machine: "Er(163) hostd[1]:".
    const HEADER_ESXI = /^\s+(Em|Al|Cr|Er|Wa|No|In|Db)\(\d{1,3}\)\+?\s+(?:([\w./-]{1,48})(?:\[\d{1,10}\])?:(?:\s|$))?/;
    const ESXI_LEVEL = { Em: "Emergency", Al: "Alert", Cr: "Critical", Er: "Error", Wa: "Warning", No: "Notice", In: "Information", Db: "Detail" };
    function headerOf(rest) {
      const e = HEADER_ESXI.exec(rest);
      if (e) return { all: e[0], host: "", prog: e[2] || "", level: ESXI_LEVEL[e[1]] };
      const h = HEADER.exec(rest);
      return h ? { all: h[0], host: h[1], prog: h[2], level: "" } : null;
    }
    const HEADER_5424 = /^<(\d{1,3})>1 (\S{1,40}) (\S{1,255}) (\S{1,48}) (\S{1,128}) (\S{1,32}) /;
    const LEVEL_IN = /\b(EMERG(?:ENCY)?|ALERT|CRIT(?:ICAL)?|FATAL|SEVERE|ERROR|ERR|WARN(?:ING)?|NOTICE|INFO|DEBUG|TRACE)\b|[\[<](emerg|alert|crit|critical|fatal|error|err|warn|warning|notice|info|debug|trace)[\]>]|\blevel=["']?(\w{3,13})/;
    const ACCOUNT = /\bfor (?:invalid user |illegal user )?([\w.$@\\-]{1,64}) from\b|\bfor user ([\w.$@\\-]{1,64})|\bInvalid user ([\w.$@\\-]{1,64})|\b(?:[Uu]ser|USER|acct|[Aa]ccount|[Uu]ser[Nn]ame)\s?=\s?"?([\w.$@\\-]{1,64})|\b[Uu]ser '([\w.$@\\ -]{1,64})'/;
    const NOT_AN_ACCOUNT = /^(?:unknown|invalid|for|from|is|was|not|-|\(null\)|hidden)$/i;

    // What a line says, without the time and the machine and program in front of it.
    function saidBy(text, syslog) {
      const v5 = text.charCodeAt(0) === 60 ? HEADER_5424.exec(text.length > 800 ? text.slice(0, 800) : text) : null;
      let rest = text;
      if (v5) rest = text.slice(v5[0].length).replace(/^(?:- |\[[^\]]{0,400}\] ?)/, "");
      else if (timeIn(text.length > 200 ? text.slice(0, 200) : text, found.fmt, 80)) {
        const h = syslog ? headerOf(text.slice(found.end, found.end + 200)) : null;
        if (h) rest = text.slice(found.end + h.all.length);
        else if (/^(?:<\d{1,3}>)?[\s\[("]{0,3}(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]{0,6},? {1,2})?$/i.test(text.slice(0, found.start))) rest = text.slice(found.end);
      }
      return (rest.length > 4000 ? rest.slice(0, 4000) : rest).replace(/^[\s\]):,|-]+/, "");
    }

    function placed(given) {
      const g = given || {};
      return { name: String(g.name || ""), modified: +g.modified > 0 && +g.modified < 4102444800 ? +g.modified : 0 };
    }

    // ---- reading. each(row) is told about every record, when a table is wanted.
    function reading(where, layout, each) {
      const notes = [], file = where.name || "log", isLines = layout.kind === "lines", fielded = !isLines;
      let usual = layout.usual || 0, col = layout.col || null, names = layout.names || [], utc = layout.utc;
      let records = 0, untimed = 0, over = 0, odd = 0, zoned = 0, local = 0, yearless = 0, dated = 0, dayFirst = 0, monthFirst = 0, slash = 0, seenFull = false, namesFull = false, msgFull = false, inKey = false;
      const seen = new Map(), things_ = new Map(), hosts = new Map(), progs = new Map(), messages = new Map();
      let from = Infinity, to = -Infinity, fromM = Infinity, toM = -Infinity;
      // The waits between lines, by the clock and by both ways of reading a date.
      const gaps = [0, 1].map(() => ({ top: [], latest: -Infinity, first: Infinity, n: 0, at: 0 }));
      let yearK = 0, prevMonth = -1, lastMonth = 0, lastDay = 0, lastSecs = 0;
      // A code for a time whose year is not known yet.
      function coded() {
        let k = yearK;
        const mo = found.month;
        if (prevMonth >= 0) {
          if (mo < prevMonth - 5) k = ++yearK;
          else if (mo > prevMonth + 9) k--; // a late line from before the turn of the year
        }
        if (k === yearK) { prevMonth = mo; lastMonth = mo; lastDay = found.day; lastSecs = found.secs; }
        return CODE + (k + 500) * YEAR + Date.UTC(2000, mo, found.day) / 1000 - 946684800 + found.secs;
      }
      // Seconds that run on evenly, for measuring waits.
      const even = (v) => { if (v < CODE) return v; const k = Math.floor((v - CODE) / YEAR), s = v - CODE - k * YEAR; return k * 365 * 86400 + (s >= 60 * 86400 ? s - 86400 : s); };
      function wait(g, v, line) {
        const t = even(v);
        g.n++;
        if (t > g.latest) {
          const size = t - g.latest;
          if (size >= 3600 && size < Infinity && (g.top.length < 12 || size > g.top[g.top.length - 1].size)) {
            g.top.push({ size, a: g.at, b: v, line, local: found.local });
            g.top.sort((a, b) => b.size - a.size);
            if (g.top.length > 12) g.top.pop();
          }
          g.latest = t; g.at = v;
        }
        if (t < g.first) g.first = t;
      }

      function counted(map, key) { const n = map.get(key); if (n !== undefined) map.set(key, n + 1); else if (map.size < MOST.words) map.set(own(key), 1); }
      function span_(e, t, alt) {
        e.n++;
        if (t) { if (t < e.a) e.a = t; if (t > e.b) e.b = t; if (alt < e.c) e.c = alt; if (alt > e.d) e.d = alt; }
      }
      const entry = (note) => ({ n: 0, a: Infinity, b: -Infinity, c: Infinity, d: -Infinity, note: note || "" });

      // One whole record: its time, who and where it is about, and what it names.
      let pending = null;
      function record(r) {
        records++;
        if (r.t) {
          if (r.t < from) from = r.t;
          if (r.t > to) to = r.t;
          if (r.alt < fromM) fromM = r.alt;
          if (r.alt > toM) toM = r.alt;
          found.local = r.local;
          wait(gaps[0], r.t, r.line);
          if (slash) wait(gaps[1], r.alt, r.line);
        } else untimed++;
        const text = r.text;
        let safe = null; // the record with its secrets taken out, only made when something was found
        const kept = (w) => { if (safe === null) { const s = r.safe || text; safe = maskText(s.length > MOST.joined ? s.slice(0, MOST.joined) : s); } return safe.indexOf(w) >= 0 || safe.toLowerCase().indexOf(w) >= 0; };
        let ip = "", ipInside = true;
        addresses(text, (a, inside) => {
          if (!ip || (ipInside && !inside)) { ip = a; ipInside = inside; }
          if (inside) return;
          let e = seen.get(a);
          if (!e) {
            if (seen.size >= MOST.seen) { seenFull = true; return; }
            if (!kept(a)) return;
            seen.set(own(a), (e = entry(own(tidy(safe, 160)))));
          }
          if (e.line !== r.line) { e.line = r.line; span_(e, r.t, r.alt); }
        });
        things(text, (w) => {
          const key = w.toLowerCase();
          let e = things_.get(key);
          if (!e) {
            if (things_.size >= MOST.names) { namesFull = true; return; }
            if (!kept(w)) return;
            things_.set(own(key), (e = entry(own(w))));
          }
          if (e.line !== r.line) { e.line = r.line; span_(e, r.t, r.alt); }
        });
        if (r.host) counted(hosts, r.host);
        if (r.prog) counted(progs, r.prog);
        if (r.msg) {
          const key = r.msg.slice(0, 160).replace(/\d+/g, "#");
          let m = messages.get(key);
          if (m) m.n++;
          else {
            if (messages.size >= MOST.messages) { msgFull = true; for (const [k, v] of messages) if (v.n < 2) messages.delete(k); }
            if (messages.size < MOST.messages) messages.set(own(key), { n: 1, text: own(r.msg.slice(0, 300)) });
          }
        }
        if (each) { r.ip = ip; each(r); }
      }
      function flush() { if (pending) { record(pending); pending = null; } }
      const blank = (text, at, size, line) => ({ text, at, size, line, t: 0, alt: 0, local: false, host: "", prog: "", level: "", acct: "", msg: "", ip: "", hidden: false, more: 0 });
      // Puts the time that was just found on a record.
      function stampOn(r) {
        if (found.yearless) { r.t = r.alt = coded(); yearless++; }
        else { r.t = found.t; r.alt = found.alt; dated++; }
        r.local = found.local;
        if (found.fmt === 2) { slash++; if (found.first === 1) dayFirst++; else if (found.first === 2) monthFirst++; }
        if (found.local) local++; else zoned++;
      }

      // A line of a log that is read line by line.
      function line_(text, at, size, line) {
        const indented = text.charCodeAt(0) === 32 || text.charCodeAt(0) === 9;
        if (!text.trim()) return;
        let timed = false, pri = -1, v5 = null;
        if (!indented || !pending) {
          if (text.charCodeAt(0) === 60) {
            v5 = HEADER_5424.exec(text.length > 800 ? text.slice(0, 800) : text);
            const m = v5 || /^<(\d{1,3})>/.exec(text);
            if (m) pri = +m[1];
          }
          timed = v5 ? timeIn(v5[2], 1, 6) : usual === 6 ? tryTime(text.slice(0, 40), 6) : usual ? timeIn(text, usual) : (layout.kind === "lines" && timeIn(text, 0, 8));
          // Without a usual layout the file has no times, and every line stands alone.
        }
        if (!timed && pending && (usual || indented) && pending.more < MOST.over && pending.text.length + text.length < MOST.joined && at + size - pending.at < MOST.record) {
          pending.text += "\n" + text;
          pending.size = at + size - pending.at;
          pending.more++; over++;
          return;
        }
        flush();
        const r = blank(text, at, size, line);
        if (inKey || text.indexOf("PRIVATE KEY-----") >= 0) { r.hidden = inKey; inKey = !/-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/.test(text); if (r.hidden) r.text = HIDDEN; }
        if (timed) {
          stampOn(r);
          if (v5) { r.host = v5[3] === "-" ? "" : own(v5[3]); r.prog = v5[4] === "-" ? "" : own(v5[4]); }
          else {
            const h = layout.syslog ? headerOf(text.slice(found.end, found.end + 200)) : null;
            if (h) { r.host = own(h.host); r.prog = own(h.prog); r.level = h.level; }
          }
        }
        r.msg = r.hidden ? r.text : saidBy(text, layout.syslog).slice(0, 2000);
        if (pri >= 0 && pri < 192) r.level = PRIORITY[pri & 7];
        else if (!r.level) {
          const m = LEVEL_IN.exec(text.length > 160 ? text.slice(0, 160) : text);
          if (m) r.level = LEVEL_WORDS[(m[1] || m[2] || m[3]).toLowerCase()] || "";
        }
        if (text.indexOf("ser") >= 0 || text.indexOf("USER") >= 0 || text.indexOf("cc") >= 0 || text.indexOf("for ") >= 0) {
          const a = ACCOUNT.exec(text.length > 600 ? text.slice(0, 600) : text);
          if (a) { const w = a[1] || a[2] || a[3] || a[4] || a[5]; if (!NOT_AN_ACCOUNT.test(w)) r.acct = own(w); }
        }
        pending = r;
      }

      // ---- records with fields
      let roles = null, msgAt = [], zoneAt = -1, at_ = null;
      const columnsOf = (list) => {
        names = list;
        roles = names.map(role);
        msgAt = names.map((n, i) => i).filter((i) => ROLES.msg.test(last(names[i])));
        zoneAt = names.findIndex((n) => /^(?:tz|timezone|time[_ ]?zone)$/i.test(n));
        at_ = null;
      };
      if (names.length) columnsOf(names);
      function timeOf(f, r) {
        const n = f.names;
        let t = -1, d = -1;
        if (col) {
          if (layout.kind === "json" || layout.kind === "kv") {
            const name = layout.kind === "kv" ? col.name : names[col.time];
            t = n[col.time] === name ? col.time : n.indexOf(name);
            if (col.date >= 0) d = n.indexOf(layout.kind === "kv" ? col.dateName : names[col.date]);
          } else { t = col.time; d = col.date; }
        }
        if (t < 0 || !f.values[t]) return;
        let v = f.values[t];
        if (d >= 0) v = f.values[d] + " " + v;
        if (/^1[23]\d{16}$/.test(v)) { if (!tryTime(v, 6)) return; }
        else if (/^1\d{9}(?:\d{3}|\d{6}|\d{9})?(?:\.\d+)?$/.test(v)) { if (!tryTime(v.slice(0, 10), 5)) return; }
        else if (!timeIn(v, usual, 6)) return;
        usual = found.fmt < 6 ? found.fmt : usual;
        // The column or the log itself can say the time zone where the value does not.
        if (found.local && !found.yearless) {
          const z = zoneAt >= 0 ? /^"?([+-]\d\d:?\d\d|UTC|GMT|Z)"?$/i.exec(f.values[zoneAt] || "") : null;
          if (z) { const s = shift(z[1]); found.t += s; found.alt += s; found.local = false; }
          else if (utc || /utc|gmt/i.test(n[t])) found.local = false;
        }
        stampOn(r);
      }
      function fields(f, text, at, size, line) {
        flush();
        const r = blank(text, at, size, line);
        if (!f) { odd++; r.msg = text.slice(0, 2000); record(r); return; }
        const shut = hiddenFields(f);
        if (shut) { f = shut; r.safe = written(f); }
        r.fields = f;
        timeOf(f, r);
        const same = f.names === names;
        for (let i = 0; i < f.values.length; i++) {
          const v = f.values[i];
          if (!v || v === "-" || v === HIDDEN) continue;
          const k = same ? roles[i] : (at_ || (at_ = new Map())).get(f.names[i]) ?? (at_.size < 5000 ? (at_.set(f.names[i], role(f.names[i])), at_.get(f.names[i])) : role(f.names[i]));
          if (!k || k === "addr") continue;
          if (!r[k] && v.length <= 120) r[k] = k === "level" ? levelWord(v) : own(v);
        }
        let msg = "";
        for (let i = 0; i < f.names.length && !msg; i++) if (ROLES.msg.test(last(f.names[i]))) msg = f.values[i];
        if (!msg) { const skip = col ? [col.time, col.date] : []; msg = f.values.filter((v, i) => v && !skip.includes(i)).slice(0, 8).join(" "); }
        r.msg = msg.length > 2000 ? msg.slice(0, 2000) : msg;
        record(r);
      }

      // Tables: lines are joined while a quote is open.
      let open = null, header = layout.kind === "table", above = layout.skip || 0;
      function row(text, at, size, line) {
        if (above > 0) { if (text.trim()) above--; return; }
        if (header) { header = false; return; }
        const f = split(text, layout.sep);
        if (f.length !== names.length) { odd++; }
        fields({ names, values: f.length > names.length ? f.slice(0, names.length) : f }, text, at, size, line);
      }
      const quotes = (s) => { let n = 0; for (let i = s.indexOf('"'); i >= 0; i = s.indexOf('"', i + 1)) n++; return n; };
      function tableLine(text, at, size, line) {
        if (!open) {
          if (above > 0) { row(text, at, size, line); return; }
          if (text.indexOf('"') >= 0 && quotes(text) % 2) { open = { parts: [[text, at, size, line]], length: text.length }; return; }
          if (text.trim()) row(text, at, size, line);
          return;
        }
        open.parts.push([text, at, size, line]);
        open.length += text.length;
        if (quotes(text) % 2) {
          const p = open.parts;
          open = null;
          row(p.map((x) => x[0]).join("\n"), p[0][1], at + size - p[0][1], p[0][3]);
        } else if (open.parts.length > MOST.quoted || open.length > MOST.joined) spill();
      }
      // A quote that is never closed: the lines are read one by one.
      function spill() { if (!open) return; const p = open.parts; open = null; for (const x of p) row(...x); }

      function w3cLine(text, at, size, line) {
        if (text[0] === "#") {
          const m = /^#Fields:\s*(.*)$/i.exec(text);
          if (/^#Time Format:\s*Local/i.test(text)) utc = false;
          if (m) {
            const list = layout.sep === " " ? m[1].trim().split(/\s+/) : m[1].split(layout.sep).map((n) => n.trim());
            if (list.join("\n") !== names.join("\n")) { const c = timeColumn(list, []); columnsOf(list); const d = list.findIndex((n) => n.toLowerCase() === "date"), t = list.findIndex((n) => n.toLowerCase() === "time"); col = t >= 0 ? { time: t, date: d } : c || { time: list.findIndex((n) => TIME_NAME.test(n)), date: -1 }; }
          }
          return;
        }
        const f = split(text, layout.sep);
        if (f.length !== names.length) odd++;
        fields({ names, values: f }, text, at, size, line);
      }
      function jsonRecord(text, at, size, line) {
        const t = text.trim();
        if (layout.byLine && (t === "" || t === "[" || t === "]" || t === ",")) return;
        fields(fromJson(layout.byLine && t.endsWith(",") ? t.slice(0, -1) : t), text, at, size, line);
      }
      function kvLine(text, at, size, line) {
        if (!text.trim()) return;
        const f = pairs(text);
        if (f.names.length < 2) { odd++; fields(null, text, at, size, line); odd--; return; }
        if (!col || f.names.indexOf(col.name) < 0) {
          const c = timeColumn(f.names, [f.values]);
          if (c) col = { time: c.time, date: c.date, name: f.names[c.time], dateName: c.date >= 0 ? f.names[c.date] : "" };
        }
        fields(f, text, at, size, line);
      }

      const splitter = layout.kind === "json" && !layout.byLine ? objects(jsonRecord, () => { odd++; }, layout.wrapped)
        : lines(layout.kind === "table" ? tableLine : layout.kind === "w3c" ? w3cLine : layout.kind === "json" ? jsonRecord : layout.kind === "kv" ? kvLine : line_);

      function what() {
        const n = names.length;
        if (layout.kind === "table") return `Table (${layout.sep === "," ? "CSV" : layout.sep === "\t" ? "TSV" : layout.sep === ";" ? "semicolons" : "bars"}) with ${plural(n, "column")}`;
        if (layout.kind === "json") return "JSON log";
        if (layout.kind === "kv") return "Log of name=value lines";
        if (layout.kind === "w3c") return `W3C log with ${plural(n, "field")}`;
        return !dated && !yearless ? "Log lines with no times" : layout.syslog ? "Log with times (syslog)" : "Log with times";
      }

      function end() {
        splitter.end();
        spill();
        flush();
        // Which way round the dates are.
        let month = monthFirst > dayFirst, guessed = false;
        if (slash && !dayFirst && !monthFirst && (from !== fromM || to !== toM)) {
          if (layout.monthFirst) month = true;
          else {
            guessed = true;
            // The way that spreads the lines least. When both do as well, the one that ends nearest before the file was written.
            const after = (v) => (where.modified && v > where.modified + 2 * 86400 ? Infinity : where.modified ? where.modified - v : 0);
            month = toM - fromM !== to - from ? toM - fromM < to - from : after(toM) < after(to);
          }
        }
        // Which year the lines without one belong to.
        let base = 0;
        if (yearless && where.modified) {
          const y = new Date(where.modified * 1000).getUTCFullYear();
          base = y - yearK - 500;
          if (Date.UTC(y, lastMonth, lastDay) / 1000 + lastSecs > where.modified + 2 * 86400) base--;
        }
        const real = (v) => {
          if (!v || v === Infinity || v === -Infinity) return 0;
          if (v < CODE) return v;
          if (!where.modified) return 0;
          const k = Math.floor((v - CODE) / YEAR), s = v - CODE - k * YEAR, d = new Date((946684800 + s) * 1000);
          return Date.UTC(base + k, d.getUTCMonth(), d.getUTCDate()) / 1000 + d.getUTCHours() * 3600 + d.getUTCMinutes() * 60 + d.getUTCSeconds();
        };
        const first = real(month ? fromM : from), latest = real(month ? toM : to);

        // Notes.
        const timed = records - untimed;
        if (fielded && col && timed) notes.push(`The time is taken from ${names[col.date] && col.date >= 0 ? `the columns "${tidy(names[col.date], 40)}" and "${tidy(names[col.time], 40)}"` : `"${tidy(layout.kind === "kv" ? col.name : names[col.time], 60)}"`}.`);
        else if (timed) notes.push("The time is the one written at the start of each line.");
        if (!timed && records) notes.push("No time was found, so the lines are shown in the order they are in.");
        if (zoned && !local) notes.push("The times are in UTC.");
        else if (local && !zoned) notes.push("The log does not say which time zone its times are in. They are shown as written and can be hours away from UTC.");
        else if (local) notes.push(`${plural(local, "time")} in this log ${local === 1 ? "does" : "do"} not say which time zone. Those are shown as written and can be hours away from UTC.`);
        if (slash) {
          if (guessed) notes.push(`No line settles whether the dates are day/month or month/day. They were read as ${month ? "month/day" : "day/month"}. Check this against another record.`);
          else if (dayFirst && monthFirst) notes.push(`Some dates only work as day/month and others only as month/day. Most were read as ${month ? "month/day" : "day/month"}.`);
          else if (layout.monthFirst && !dayFirst && !monthFirst) notes.push("The Windows DHCP server writes the month first.");
          else if (dayFirst || monthFirst) notes.push(`The dates are written ${month ? "month first" : "day first"}. Lines that can only be read that way settle it.`);
        }
        if (yearless) notes.push(where.modified ? `The lines give no year. It was worked out from the date of the file, ${stamp(where.modified).slice(0, 10)}.` : "The lines give no year and the date of the file is not known, so no times are claimed.");
        if (over) notes.push(`${plural(over, "line")} with no time of ${over === 1 ? "its" : "their"} own ${over === 1 ? "is" : "are"} shown with the line above.`);
        if (untimed && timed) notes.push(`${plural(untimed, "record")} ${untimed === 1 ? "has" : "have"} no time.`);
        if (odd) notes.push(`${plural(odd, "record")} could not be read in full: cut short, damaged or in another layout.`);
        if (seenFull) notes.push(`The log has more than ${count(MOST.seen)} internet addresses. The rest are not listed.`);
        if (namesFull) notes.push(`The log names more than ${count(MOST.names)} programs and hashes. The rest are not listed.`);
        if (msgFull) notes.push("The log has too many different messages to count them all, so the counts of rare ones can be low.");

        // A long stretch without any line. Only when it is far longer than any other wait.
        const events = [], g = gaps[month && slash ? 1 : 0];
        if (timed >= 200 && g.top.length) {
          const mean = (g.latest - g.first) / Math.max(1, g.n - 1);
          for (let k = 1; k <= 3; k++) {
            const least = g.top[k - 1];
            if (!least) break;
            // What the longest wait that is not one of these comes to. Waits under an hour are not kept.
            const next = g.top[k] ? g.top[k].size : 3600;
            const rest = (g.latest - g.first - g.top.slice(0, k).reduce((n, x) => n + x.size, 0)) / Math.max(1, g.n - 1 - k);
            if (least.size < 14400 || least.size < next * 8 || least.size < Math.max(rest, 1) * 200 || !(mean >= 0)) continue;
            for (const x of g.top.slice(0, k)) {
              const a = real(x.a), b = real(x.b);
              if (!(a > 0 && b > a)) continue;
              const e = { t: a, kind: "log-gap", what: "No line in the log for a long time", who: "", path: "", detail: `No line for ${span(x.size)}, from ${stamp(a)} to ${stamp(b)}. ${k > 1 ? "Apart from the waits listed here, " : ""}${g.top[k] ? `${k > 1 ? "the" : "The"} longest other wait in this log is ${span(next)}` : `${k > 1 ? "no" : "No"} other wait in this log is an hour long`}. A quiet machine, a stopped logger and removed lines look the same`, from: `${file}, line ${count(x.line)}`, level: "low" };
              if (x.local) e.local = true;
              events.push(e);
            }
            break;
          }
          events.sort((a, b) => a.t - b.t);
        }

        const span2 = (e) => ({ n: e.n, first: real(month ? e.c : e.a), last: real(month ? e.d : e.b) });
        const seenList = [...seen].map(([ip, e]) => ({ ip, ...span2(e), note: e.note }));
        const nameList = [...things_.values()].map((e) => ({ name: e.note, ...span2(e) }));
        const lists = [], list = (title, rows) => { if (rows.length) lists.push({ title, who: "", from: file, t: latest, rows }); };
        const busiest = (map, one) => {
          const all = new Map();
          for (const [k, n] of map) { const safe = tidy(mask(k), 80); if (safe) all.set(safe, (all.get(safe) || 0) + n); }
          return [...all].sort((a, b) => b[1] - a[1]).slice(0, 50).map(([k, n]) => `${k}: ${plural(n, one)}`);
        };
        list("Busiest programs", busiest(progs, "line"));
        list("Busiest machines", busiest(hosts, "line"));
        const said = new Map();
        for (const [, m] of [...messages].sort((a, b) => b[1].n - a[1].n).slice(0, 400)) {
          const key = tidy(mask(m.text).replace(/\d+/g, "#"), 200);
          if (key) said.set(key, (said.get(key) || 0) + m.n);
        }
        list("Most frequent messages, with numbers shown as #", [...said].filter((x) => x[1] > 1).sort((a, b) => b[1] - a[1]).slice(0, 50).map(([k, n]) => ({ text: k, note: plural(n, "time") })));

        const result = { what: what(), records, notes, events, lists, seen: seenList, names: nameList };
        if (first) { result.from = first; result.to = latest; }
        return { result, month: month && slash > 0, real, names, col };
      }
      return { push: splitter.push, end };
    }

    // ---- from pieces to a reading
    function start(given, each) {
      const where = placed(given), encoder = new TextEncoder();
      let held = [], have = 0, log = null, dead = false, wide = null, layout = null;
      const pass = (b) => log.push(wide ? encoder.encode(wide.decode(b, { stream: true })) : b);
      function begin(whole) {
        let head = held.length === 1 ? held[0] : new Uint8Array(have);
        if (held.length !== 1) { let at = 0; for (const b of held) { head.set(b, at); at += b.length; } }
        held = [];
        const width = widths(head);
        if (width) wide = new TextDecoder(width);
        let top = head.subarray(0, MOST.head);
        if (width) top = encoder.encode(new TextDecoder(width).decode(head.subarray(0, MOST.head)));
        if (!isText(top, true)) { dead = true; return; }
        layout = recognise(top, whole && head.length <= MOST.head);
        log = reading(where, layout, each);
        pass(head);
      }
      return {
        get layout() { return layout; },
        push(b) {
          if (dead || !b || !b.length) return;
          if (log) { pass(b); return; }
          held.push(have + b.length > MOST.head ? b : b.slice()); // the piece can be used again by whoever gave it
          have += b.length;
          if (have > MOST.head) begin(false);
        },
        end() {
          if (!log && !dead && have) begin(true);
          return log ? log.end() : null;
        },
      };
    }
    function mine(head, force) {
      if (!head || !head.length) return "";
      let b = head.subarray(0, MOST.head);
      const width = widths(b);
      if (width) b = new TextEncoder().encode(new TextDecoder(width).decode(b.subarray(0, b.length & ~1)));
      if (!isText(b, force)) return "";
      const l = recognise(b, head.length < MOST.head);
      if (!l.log && !force) return "";
      return l.kind === "table" ? (l.sep === "\t" ? "tsv" : "csv") : l.kind === "lines" && l.syslog ? "syslog" : l.kind;
    }
    function open(where) {
      const log = start(where, null);
      return { push: log.push, end() { const got = log.end(); return got && got.result.records ? got.result : null; } };
    }
    function read(bytes, where) {
      if (!bytes || !bytes.length) return null;
      const log = open(where);
      log.push(bytes);
      return log.end();
    }

    // ---- one log as a table
    function look(bytes, given) {
      if (!bytes || !bytes.length) return null;
      const width = widths(bytes);
      if (width) bytes = new TextEncoder().encode(new TextDecoder(width).decode(bytes.subarray(0, bytes.length & ~1)));
      // One entry for each record, in columns of numbers: an object for each of millions of lines would not fit.
      let room = Math.max(1024, Math.min(bytes.length >> 6, 1 << 22)), n = 0;
      const types = { at: Float64Array, size: Uint32Array, line: Uint32Array, t: Float64Array, alt: Float64Array, host: Uint32Array, prog: Uint32Array, level: Uint16Array, ip: Uint32Array, acct: Uint32Array, hidden: Uint8Array };
      const col = {};
      for (const k of Object.keys(types)) col[k] = new types[k](room);
      const grow = () => { room *= 2; for (const k of Object.keys(col)) { const next = new types[k](room); next.set(col[k]); col[k] = next; } };
      const dict = () => ({ ids: new Map(), list: [""], most: 1 << 20 });
      const dicts = { host: dict(), prog: dict(), level: dict(), ip: dict(), acct: dict() };
      dicts.level.most = 65535;
      const idOf = (d, v) => {
        if (!v) return 0;
        let i = d.ids.get(v);
        if (i === undefined) { if (d.list.length >= d.most) return 0; i = d.list.length; v = own(v); d.ids.set(v, i); d.list.push(v); }
        return i;
      };
      const each = (r) => {
        if (n >= room) grow();
        col.at[n] = r.at; col.size[n] = r.size; col.line[n] = r.line; col.t[n] = r.t; col.alt[n] = r.alt; col.hidden[n] = r.hidden ? 1 : 0;
        for (const k of Object.keys(dicts)) col[k][n] = idOf(dicts[k], r[k]);
        n++;
      };
      const log = start(given, each);
      log.push(bytes);
      const got = log.end();
      if (!got || !n) return null;
      const { result, month, real } = got, layout = log.layout, fielded = layout.kind !== "lines";
      const time = new Float64Array(n);
      for (let i = 0; i < n; i++) time[i] = real(month ? col.alt[i] : col.t[i]);
      // Names are shown with their secrets taken out.
      const shown = {};
      for (const k of Object.keys(dicts)) shown[k] = dicts[k].list.map((v) => (v ? tidy(mask(v), 80) : ""));

      // The fields of one record, again from its bytes.
      const textOf = (row) => {
        if (col.hidden[row]) return HIDDEN;
        return decode(bytes.subarray(col.at[row], col.at[row] + Math.min(col.size[row], MOST.record))).replace(/\r?\n$/, "").replace(/\r$/, "");
      };
      const names = got.names.slice();
      function fieldsOf(text) {
        if (layout.kind === "table" || layout.kind === "w3c") return { names, values: split(text, layout.sep) };
        if (layout.kind === "json") { const t = text.trim(); return fromJson(t.endsWith(",") ? t.slice(0, -1) : t) || { names: [], values: [] }; }
        return pairs(text);
      }
      // The columns of the table.
      const LINES = [["host", "Host"], ["prog", "Program"], ["level", "Level"], ["ip", "Address"], ["acct", "Account"]];
      let own_ = [];
      if (fielded) {
        if (layout.kind === "kv") {
          const seen = new Set();
          for (let i = 0; i < n && i < 200; i++) for (const name of pairs(textOf(i)).names) if (!seen.has(name)) { seen.add(name); names.push(name); }
        }
        const skip = got.col && !(got.col.date >= 0) && layout.kind !== "kv" ? got.col.time : -1;
        own_ = names.map((name, i) => ({ name, i })).filter((c) => c.i !== skip).slice(0, MOST.columns);
      }
      const columns = [{ id: "t", label: "When", type: "time" }].concat(fielded
        ? own_.map((c) => ({ id: "f" + c.i, label: tidy(c.name, 60), type: "text" }))
        : LINES.filter(([k]) => dicts[k].list.length > 1).map(([k, label]) => ({ id: k, label, type: "text" })).concat([{ id: "msg", label: "Message", type: "text" }]));

      // The choices, counted over the whole log.
      const tally = {};
      const FILTERS = [["level", "Level"], ["host", "Host"], ["prog", "Program"], ["ip", "Address"]];
      const filters = [];
      for (const [k, label] of FILTERS) {
        if (dicts[k].list.length < 2) continue;
        const c = (tally[k] = new Uint32Array(dicts[k].list.length));
        for (let i = 0; i < n; i++) c[col[k][i]]++;
        const by = new Map();
        for (let i = 1; i < c.length; i++) if (c[i] && shown[k][i]) by.set(shown[k][i], (by.get(shown[k][i]) || 0) + c[i]);
        const options = [...by].sort((a, b) => b[1] - a[1]).slice(0, 100).map(([v, num]) => ({ value: v, label: v, n: num }));
        if (options.length) filters.push({ id: k === "prog" ? "program" : k === "ip" ? "address" : k, label, key: k, options });
      }

      function rowOf(row) {
        const text = textOf(row), more = [], add = (label, value) => { const v = cut(String(value).replace(/[\u0000-\u0008\u000b-\u001f]+/g, " ").trim(), 4000); if (v && v !== "-") more.push({ label, value: v }); };
        const safe = text === HIDDEN ? HIDDEN : maskText(cut(text, MOST.joined));
        const cells = [time[row]];
        if (fielded) {
          const f = fieldsOf(text), at = new Map();
          f.names.forEach((name, i) => { if (!at.has(name)) at.set(name, i); });
          const value = (name, i) => maskValue(name, String((layout.kind === "table" || layout.kind === "w3c" ? f.values[i] : f.values[at.get(name)]) ?? ""));
          for (const c of own_) cells.push(tidy(value(c.name, c.i)));
          f.names.slice(0, MOST.fields).forEach((name, i) => add(tidy(name, 80), value(name, i)));
          const shut = text !== HIDDEN && hiddenFields(f);
          add("Whole record", shut ? maskText(cut(written(shut), MOST.joined)) : safe);
        } else {
          for (const c of columns.slice(1, -1)) cells.push(shown[c.id][col[c.id][row]]);
          const msg = text === HIDDEN ? HIDDEN : mask(saidBy(text, layout.syslog));
          cells.push(tidy(msg));
          const p = safe.indexOf("=") >= 0 ? pairs(cut(text, 8000)) : { names: [], values: [] };
          // A value under a secret name is taken out of the line as well.
          add("Whole line", p.names.reduce((s, name, i) => (p.values[i] && hides(name, p.values[i]) ? s.split(p.values[i]).join(HIDDEN) : s), safe));
          if (p.names.length >= 3) p.names.slice(0, 60).forEach((name, i) => add(tidy(name, 60), maskValue(name, p.values[i])));
        }
        add("Line", count(col.line[row]));
        return { cells, more };
      }
      // Whether a line that holds the words still holds them once its secrets are taken out: a search must not say
      // which line has a given password.
      const MAYBE = /pass|pwd|secret|token|key|credential|cookie|hash|pin|auth|sig|sess|sid|jwt|otp|saml|ticket|nonce|csrf|connection|:\/\/|eyJ|net1?(?:\.exe)? |bearer|basic|\$\w|-p|-u |[0-9a-f]{32}:|AKIA|ASIA|gh[pousr]_|xox|sk-/i;
      const secretColumn = layout.kind === "table" || layout.kind === "w3c" ? names.some((name) => hides(name, "value")) : false;
      function stillThere(row, q) {
        const text = textOf(row);
        if (!secretColumn && !MAYBE.test(text)) return true;
        let shown = text;
        if (fielded) { const shut = hiddenFields(fieldsOf(text)); if (shut) shown = written(shut); }
        return maskText(cut(shown, MOST.joined)).toLowerCase().indexOf(q.toLowerCase()) >= 0;
      }

      // Text looked for in the bytes as they are, a block at a time.
      let lastQ = "", lastHits = null;
      const byte = new TextDecoder("windows-1252");
      const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      function hitsOf(q) {
        if (lastHits && lastQ === q) return lastHits;
        const ways = [byte.decode(new TextEncoder().encode(q))];
        if (/[\u0080-\u00ff]/.test(q) && !/[^\u0000-\u00ff]/.test(q)) ways.push(q);
        const hits = new Uint8Array(n), re = new RegExp(ways.map(escape).join("|"), "gi");
        for (let first = 0; first < n;) {
          // Whole records, about four million bytes at once.
          const base = col.at[first];
          let lo = first + 1, hi = n;
          while (lo < hi) { const mid = (lo + hi) >> 1; if (col.at[mid] + col.size[mid] - base < 1 << 22) lo = mid + 1; else hi = mid; }
          const next = lo, stop = col.at[next - 1] + col.size[next - 1], text = byte.decode(bytes.subarray(base, stop));
          re.lastIndex = 0;
          for (let m = re.exec(text); m; m = re.exec(text)) {
            const place = base + m.index;
            let a = first, z = next;
            while (a < z) { const mid = (a + z) >> 1; if (col.at[mid] <= place) a = mid + 1; else z = mid; }
            const row = a - 1;
            if (row >= first && place < col.at[row] + col.size[row] && !col.hidden[row]) { if (stillThere(row, q)) hits[row] = 1; if (row + 1 >= next) break; re.lastIndex = Math.max(re.lastIndex, col.at[row + 1] - base); }
          }
          first = next;
        }
        lastQ = q; lastHits = hits;
        return hits;
      }

      // The rows in the order of a column.
      const orders = new Map();
      let lastNote = "";
      function orderOf(id) {
        if (orders.has(id)) return orders.get(id);
        let value = null;
        if (id === "t") value = time;
        else if (dicts[id]) {
          const list = shown[id], rank = new Uint32Array(list.length);
          list.map((v, i) => i).sort((a, b) => (list[a] < list[b] ? -1 : list[a] > list[b] ? 1 : 0)).forEach((i, k) => { rank[i] = k; });
          value = new Float64Array(n);
          for (let i = 0; i < n; i++) value[i] = rank[col[id][i]];
        } else {
          // Text is only in the records themselves, so it takes reading each of them.
          if (n > MOST.sortText) return null;
          const at = columns.findIndex((c) => c.id === id), words = new Array(n);
          for (let i = 0; i < n; i++) words[i] = own(String(rowOf(i).cells[at]).slice(0, 120).toLowerCase());
          const numbers = words.every((w) => w === "" || !isNaN(+w));
          const out = new Uint32Array(n);
          for (let i = 0; i < n; i++) out[i] = i;
          out.sort(numbers ? (a, b) => +words[a] - +words[b] || a - b : (a, b) => (words[a] < words[b] ? -1 : words[a] > words[b] ? 1 : a - b));
          orders.set(id, out);
          return out;
        }
        const out = new Uint32Array(n);
        for (let i = 0; i < n; i++) out[i] = i;
        let sorted = true;
        for (let i = 1; i < n; i++) if (value[i] < value[i - 1]) { sorted = false; break; }
        if (!sorted) out.sort((a, b) => value[a] - value[b] || a - b);
        orders.set(id, out);
        return out;
      }

      let lastKey = "", lastRows = null;
      const known = result.from > 0;
      function rowsOf(ask) {
        const q = String(ask.q || "").trim().slice(0, 500), after = +ask.from || 0, before = +ask.to || 0;
        const picked = [];
        for (const f of filters) { const v = ask.filters && ask.filters[f.id]; if (v && v.length) picked.push([f.key, new Set([].concat(v).map(String))]); }
        const sort = columns.some((c) => c.id === ask.sort) ? ask.sort : known ? "t" : "";
        const desc = sort ? ask.desc !== false : false;
        const key = JSON.stringify([q, picked.map(([k, v]) => [k, [...v]]), sort, desc, after, before]);
        if (key === lastKey) return lastRows;
        const tests = picked.map(([k, set]) => [col[k], Uint8Array.from(shown[k], (v) => (set.has(v) ? 1 : 0))]);
        const hits = q ? hitsOf(q) : null;
        let all = sort ? orderOf(sort) : null;
        lastNote = "";
        if (sort && !all) { lastNote = `There are too many lines to put them in order by this column, so they are in order of time. It works with ${count(MOST.sortText)} or fewer.`; all = orderOf("t"); }
        const out = new Uint32Array(n);
        let k = 0;
        for (let j = 0; j < n; j++) {
          const i = all ? all[j] : j;
          if (hits && !hits[i]) continue;
          if (after && !(time[i] >= after)) continue;
          if (before && !(time[i] && time[i] <= before)) continue;
          let ok = true;
          for (const [from, on] of tests) if (!on[from[i]]) { ok = false; break; }
          if (ok) out[k++] = i;
        }
        const rows = out.slice(0, k);
        if (desc) rows.reverse();
        lastKey = key;
        lastRows = rows;
        return rows;
      }
      function view(given) {
        const ask = given || {}, rows = rowsOf(ask), offset = Math.max(0, Math.floor(+ask.offset || 0)), limit = Math.max(1, Math.min(1000, Math.floor(+ask.limit || 200)));
        return { title: result.what, at: "", columns, rows: Array.from(rows.subarray(offset, offset + limit), rowOf), total: rows.length, filters: filters.map(({ id, label, options }) => ({ id, label, options })), notes: (lastNote ? [lastNote] : []).concat(result.notes) };
      }
      return { view };
    }
    return { mine, read, open, look, records: objects };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).anylog = reader;
})(typeof window !== "undefined" ? window : globalThis);
