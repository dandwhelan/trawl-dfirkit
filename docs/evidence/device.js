// Reads the tech support files and settings backups of firewalls and network boxes: Fortinet FortiGate (settings backup
// and ``execute tac report``), Cisco ASA, IOS and IOS XE (running-config and ``show tech-support``), Juniper, EdgeOS, VyOS and UniFi gateways, Check Point Gaia, Zyxel, SonicWall (settings
// export .exp and Tech Support Report), Sophos Firewall (Entities.xml), WatchGuard (Policy Manager's XML), Palo Alto
// (running-config.xml, and the tech support file's gpsvc.log), pfSense and OPNsense (config.xml, and pfSense's
// Product-Info.txt) and MikroTik (/export). Also the running-config or ``show version`` of Cisco NX-OS and FTD, Aruba
// AOS-CX and AOS-S, HPE Comware, and Netgear and TP-Link switches.
// A file is told by what is in it. Their traffic logs belong to the ``firewall`` reader.
// docs/evidence/README.md has the contract. These files are full of passwords and keys: ``read`` gives named fields
// only and passes each through ``scrub``, and ``look`` shows a file only through it or with the elements' own names.
// A published hole is named only for a version the vendor's advisory lists, and the advisory is linked where it is.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { whole: 96 * 1024 ** 2, events: 2000, rows: 200, line: 4000, value: 20000, lines: 400000, seen: 2000, text: 1500000 };
    const HID = "(hidden)";
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const tidy = (s, most) => cut(String(s === undefined || s === null ? "" : s).replace(/[\u0000-\u001f\u007f]+/g, " ").trim(), most || 300);
    const partly = (s) => (s && s.length > 8 ? s.slice(0, 4) + "…" + s.slice(-4) : s ? s.slice(0, 2) + "…" : "");
    const plural = (n, one, many) => `${count(n)} ${n === 1 ? one : many || one + "s"}`;

    // ---- what must not be shown
    // A name of a setting, element or field whose value is a secret.
    const SECRET_NAME = /pass|pwd|secret|psk|community|private|(?:^|[-_.])prv(?:$|[-_.])|^prv$|^crt$|^(?:ca)?cert(?:ificate)?$|certificate$|hash|token|key|credential|otp|seed|bindpw|^tls$|^auth(?:pwd)?$/i;
    // In a line of text: a word like that, then its value. After "=" or ":" only the value goes; after a space, the rest.
    const WORD = "[\\w.-]{0,40}(?:pass(?:word|wd|phrase|code)?|secret|psk|community|pwd|token|private-key|pre-shared-key|key-string|key|md5|phash|hash)[\\w.-]{0,40}";
    const PAIR = new RegExp("(\\b" + WORD + "\\\\?[\"']?\\s{0,5}[=:]\\s{0,5})(\\\\\"(?:[^\"\\\\]|\\\\(?!\").)*(?:\\\\\")?|\"(?:[^\"\\\\]|\\\\.)*\"?|'[^']*'?|[^\\s;,\"'\\\\}]+)", "gi");
    const SPACED = new RegExp("(\\b" + WORD + "[\"']?[ \\t]{1,20})(?![=:\\s])(\\S.*)$", "i");
    const NO_VALUE = /^(?:\(hidden\)|""|''|-+|\*+|yes|no|none|enable[d]?|disable[d]?)$/i;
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
    // flock's first word is the file it locks, which says nothing of what is run.
    const FLOCK = /(?:\/usr(?:\/local)?\/bin\/)?\bflock[ \t]{1,9}(?:-\S{1,20}[ \t]{1,9}(?:\d{1,6}[ \t]{1,9})?){0,4}(?![-\d])\S{1,200}[ \t]{1,9}(?:-c[ \t]{1,9})?/g;
    const unlocked = (s) => String(s).replace(FLOCK, " ");
    function hideLine(s) {
      for (const find of ON_LINE) s = s.replace(find, "$1" + HID);
      if (s.includes("://")) s = s.replace(/(:\/\/[^\s:@\/"']{1,200}:)([^\s@"']{1,300})(?=@)/g, "$1" + HID);
      if (s.includes("</")) s = s.replace(/(<[\w-]{0,60}(?:pass|secret|key|hash|community|psk)[\w-]{0,60}>)(?!\(hidden\))[^<]+/gi, "$1" + HID);
      // AOS-S writes a secret it has encrypted after "encrypted-key" and the like. It ends in "=", so this goes first.
      s = s.replace(/(\bencrypted-(?:key|secret|password|cak)\s+)(?!\(hidden\))\S.*$/i, "$1" + HID)
        .replace(/\bENC\s+\S.*$/, "ENC " + HID)
        .replace(/\$(?:1|5|6|8|9|y)\$[^\s"';<]+/g, HID)
        .replace(PAIR, (all, before, v) => (NO_VALUE.test(v) ? all : before + HID))
        .replace(SPACED, (all, before, v) => (NO_VALUE.test(v) || /^[=:]/.test(v) || /=\(hidden\)/.test(v) ? all : before + HID));
      // Cisco puts some secrets after words that do not say so.
      s = s.replace(/^(\s*snmp-server host \S+(?: (?:vrf \S+|informs|traps|version (?:1|2c|3(?: (?:auth|noauth|priv))?)))*\s+)(?!\(hidden\))\S.*$/i, "$1" + HID)
        .replace(/(\bsnmp-server user .*?\s(?:auth|encrypted)\s).*$/i, "$1" + HID)
        .replace(/((?:\bstandby\b|\bvrrp\b|\bglbp\b|\bnhrp\b).*?\bauthentication\s+)(?!\(hidden\))\S.*$/i, "$1" + HID);
      // Switches: SNMP version 3 users, trap receivers, Comware's trap name and routing passwords, HSRP's plain word.
      s = s.replace(/(\bsnmp(?:v3|-agent|-server)?\s+(?:usm-)?user\s.*?\s(?:auth|authentication-mode|priv|privacy-mode)\s+)(?!\(hidden\))\S.*$/i, "$1" + HID)
        .replace(/(\bsnmp host \S.*?\sversion (?:1|2c)\s+)(?!\(hidden\))\S.*$/i, "$1" + HID)
        .replace(/(\bsnmp-agent target-host\b.*?\ssecurityname\s+)(?!\(hidden\))\S.*$/i, "$1" + HID)
        .replace(/(\bauthentication-mode (?:simple|md5|hmac-[\w-]+) )(?!\(hidden\))\S.*$/i, "$1" + HID)
        .replace(/^(\s*(?:(?:hsrp|vrrp)\s+\d+\s+)?authentication text )(?!\(hidden\))\S.*$/i, "$1" + HID);
      return s;
    }
    // Takes secrets out one line at a time, keeping track of keys and certificates that go over many lines.
    function scrubber() {
      let pem = false, hex = false, quote = false, below = false, section = "";
      return (line) => {
        if (line.length > MOST.line) line = line.slice(0, MOST.line) + "…";
        if (pem) { if (/-----END /.test(line)) pem = false; return HID; }
        if (quote) { if ((line.replace(/\\./g, "").split("\"").length - 1) % 2) quote = false; return HID; }
        const s = line.trim();
        // Aruba AOS-S writes a password's hash on the line under the one that names it.
        if (below) { below = false; if (/^"[^"]*"/.test(s)) return HID; }
        if (/^(?:password|aaa authentication local-user)\b.*\bsha(?:1|256)\s*$/i.test(s)) below = true;
        // A certificate written as numbers ends at "quit". A line that is not indented means it was cut off.
        if (hex) { if (s === "quit" || s === "!" || !/^\s/.test(line)) hex = false; else return HID; }
        if (s.includes("-----BEGIN ")) {
          if (!s.includes("-----END ")) pem = true;
          return line.slice(0, line.indexOf("-----BEGIN ")).replace(/["']\s*$/, "") + HID;
        }
        if (/^certificate(?: self-signed| ca)?(?: [0-9A-Fa-f]{1,40})?$/i.test(s)) { hex = true; return line; }
        if (/^(?:[0-9A-F]{8}\s+){3,}[0-9A-F]{2,8}$/i.test(s)) return HID;
        // The SNMP community is the "name" of its own section, in FortiOS and in RouterOS.
        if (/^(?:config |\/)/.test(s)) section = s;
        if (/snmp community/.test(section) || /^\/snmp community/.test(s)) line = line.replace(/(\bset name\s+)\S.*$/i, "$1" + HID).replace(/(\bname=)("(?:[^"\\]|\\.)*"|\S+)/gi, "$1" + HID);
        const out = hideLine(line);
        // A secret in quotes that goes on to the next line.
        if (out !== line && /^set \S+ "/.test(s) && (s.replace(/\\./g, "").split("\"").length - 1) % 2) quote = true;
        return out;
      };
    }
    const scrub = (s) => tidy(String(s === undefined || s === null ? "" : s).split("\n").map(hideLine).join("\n"), 600);

    // ---- times and addresses
    const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    function time(y, mo, d, h, mi, s) {
      const t = Date.UTC(+y, mo - 1, +d, +h, +mi, +(s || 0)) / 1000, back = new Date(t * 1000);
      return +y >= 1990 && +y < 2100 && back.getUTCMonth() === mo - 1 && back.getUTCDate() === +d && +h < 24 && +mi < 60 && +(s || 0) < 61 ? t : 0;
    }
    const month = (w) => MONTHS.indexOf(String(w).slice(0, 3).toLowerCase()) + 1;
    // Cisco's "12:34:56.789 UTC Tue Oct 17 2023", "Oct 17 2023 12:34:56 UTC" and "*Oct 17 12:34:56.789 EST".
    function ciscoTime(s, year, now) {
      let m = /(\d\d?):(\d\d):(\d\d)(?:\.\d+)?\s+([A-Za-z]{2,5})?\s*(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+([A-Z][a-z]{2})\s+(\d\d?)\s+(\d{4})/.exec(s);
      if (m) return { t: time(m[7], month(m[5]), m[6], m[1], m[2], m[3]), zone: m[4] || "" };
      m = /\b([A-Z][a-z]{2})\s+(\d\d?)(?:\s+(\d{4}))?\s+(\d\d):(\d\d):(\d\d)(?:\.\d+)?(?:\s+([A-Z]{2,5})\b)?/.exec(s);
      if (!m || !month(m[1])) return null;
      let y = m[3] || year;
      if (!m[3] && year && now && time(year, month(m[1]), m[2], m[4], m[5], m[6]) > now + 86400) y = year - 1;
      return y ? { t: time(y, month(m[1]), m[2], m[4], m[5], m[6]), zone: m[7] || "" } : { t: 0, zone: "" };
    }
    const zoneNote = (z) => (/^(?:UTC|GMT)$/i.test(z) ? "" : z ? `The time zone is the device's own, ${z}.` : "The device does not say which time zone this is.");

    const V4 = /(?<![\w.:-])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w]|\.\d)/g;
    const V6 = /(?<![\w:.])([23][0-9a-f]{3}:[0-9a-f:]{2,36}[0-9a-f:])(?![\w:.])/gi;
    function outside(a, b, c, d) {
      if (a > 255 || b > 255 || c > 255 || d > 255) return false;
      return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b < 128));
    }
    function addresses(text) {
      const out = [];
      if (/\d\.\d/.test(text)) for (const m of text.matchAll(V4)) if (outside(+m[1], +m[2], +m[3], +m[4])) out.push(`${+m[1]}.${+m[2]}.${+m[3]}.${+m[4]}`);
      if (text.includes(":")) for (const m of text.matchAll(V6)) if ((m[1].match(/:/g) || []).length >= 2 && (m[1].includes("::") || m[1].split(":").length === 8)) out.push(m[1].toLowerCase());
      return out;
    }

    // ---- what is found
    const TITLES = {
      admins: "Administrators", users: "VPN and local accounts and groups", rules: "Rules that let the internet in", forwards: "Port forwards",
      pages: "Sign-in pages open to the internet", vpn: "VPN settings and tunnels", scripts: "Scripts and scheduled tasks", servers: "DNS and log servers",
      logging: "Logging that is switched off", firmware: "Firmware version", other: "Other things to check",
    };
    // Ports through which a machine inside is very often broken into once it is reachable from anywhere.
    const RISKY = { 23: "Telnet", 135: "Windows RPC", 139: "Windows file sharing", 445: "Windows file sharing", 3389: "Remote Desktop", 5900: "VNC" };
    const RISKY_NAME = /^(?:rdp|remote desktop|ms-rdp|terminal services|smb|samba|cifs|microsoft-ds|telnet|vnc)(?:$|[\s(_-])/i;
    const risky = (ports) => String(ports || "").split(/[\s,]+/).map((p) => { const m = /^(\d+)(?:[-:](\d+))?$/.exec(p); if (!m) return ""; const lo = +m[1], hi = +(m[2] || m[1]); return Object.keys(RISKY).map(Number).find((n) => n >= lo && n <= hi); }).find(Boolean);

    function found() {
      const lists = new Map(), events = new Map(), seen = new Map(), facts = new Map(), notes = [];
      const F = {
        what: "", records: 0, computers: [], year: 0, now: 0,
        fact(label, value, from) { if (value && !facts.has(label)) facts.set(label, { label, value: scrub(value), from }); },
        has: (label) => facts.has(label),
        note(s) { if (!notes.includes(s) && notes.length < 30) notes.push(s); },
        row(kind, text, note, from) {
          let l = lists.get(kind);
          if (!l) lists.set(kind, l = { title: TITLES[kind], who: "", from, t: 0, rows: [], n: 0, seen: new Set() });
          const row = { text: scrub(text), note: note || "" };
          if (l.seen.has(row.text + row.note)) return;
          l.seen.add(row.text + row.note);
          l.n++;
          // Marked rows are never the ones left out.
          if (l.rows.length < MOST.rows) l.rows.push(row);
          else if (row.note) { const i = l.rows.findIndex((r) => !r.note); if (i >= 0) l.rows[i] = row; }
        },
        ip(address, note, t) {
          let s = seen.get(address);
          if (!s) { if (seen.size >= MOST.seen) return; seen.set(address, s = { ip: address, n: 0, first: 0, last: 0, note: note || "Named in the settings" }); } else if (note && s.note === "Named in the settings") s.note = note;
          s.n++;
          if (t) { s.first = s.first ? Math.min(s.first, t) : t; s.last = Math.max(s.last, t); }
        },
        ips(text, note, t) { for (const a of addresses(text)) F.ip(a, note, t); },
        // One event for one matter: the same thing by the same account on the same day is counted.
        event(t, kind, what, who, host, detail, level, from, sign) {
          if (!t) return;
          who = tidy(who, 100); host = tidy(host, 100);
          const key = [kind, what, who, host, Math.floor(t / 86400)].join("|");
          let e = events.get(key);
          if (!e) {
            if (events.size >= MOST.events) return F.note(`Only the first ${count(MOST.events)} events are kept.`);
            events.set(key, e = { t, first: t, kind, what, who, host, detail: scrub(detail), count: 0, sign: sign || "", level, from });
          }
          e.count++;
          if (t < e.first) e.first = t;
          if (t > e.t) { e.t = t; e.detail = scrub(detail); }
        },
        result() {
          const out = { what: F.what, records: F.records };
          if (notes.length) out.notes = notes;
          if (facts.size) out.machine = [...facts.values()];
          if (events.size) {
            out.events = [...events.values()].sort((a, b) => a.t - b.t);
            out.from = Math.min(...out.events.map((e) => e.first));
            out.to = out.events[out.events.length - 1].t;
          }
          if (lists.size) {
            out.lists = Object.keys(TITLES).filter((k) => lists.has(k)).map((k) => {
              const l = lists.get(k);
              if (l.n > l.rows.length) F.note(`${l.title}: only ${MOST.rows} of the ${count(l.n)} are listed.`);
              l.rows.sort((a, b) => !!b.note - !!a.note);
              return { title: l.title, who: "", from: l.from, t: 0, rows: l.rows };
            });
            if (notes.length) out.notes = notes;
          }
          if (seen.size) out.seen = [...seen.values()];
          if (F.computers.length) out.computers = F.computers;
          return out;
        },
      };
      return F;
    }
    function host(F, name, from) { if (name) { F.fact("Host name", name, from); if (!F.computers.length) F.computers.push(tidy(name, 100)); } }

    // ---- versions that a vendor's advisory lists as open to a known attack
    const parts = (v) => String(v).split(/[^0-9a-z]+/i).map((p) => { const m = /^(\d*)([a-z]*)$/i.exec(p); return m ? [+(m[1] || 0), m[2].toLowerCase()] : [0, p]; });
    function older(a, b) {
      const x = parts(a), y = parts(b);
      for (let i = 0; i < Math.max(x.length, y.length); i++) {
        const [n, s] = x[i] || [0, ""], [m, r] = y[i] || [0, ""];
        if (n !== m) return n < m;
        if (s !== r) return s < r;
      }
      return false;
    }
    const inside = (v, from, fixed) => !older(v, from) && older(v, fixed);
    const listed = (what, cve, advisory) => `${what} is in the range that the vendor's advisory ${advisory} lists as open to ${cve}. Check whether it has been updated or fixed since, and look for what the advisory describes.`;

    function fortiVersion(F, v, sso, from) {
      if (!v) return;
      const marks = [];
      // https://fortiguard.fortinet.com/psirt/FG-IR-22-377
      if (inside(v, "7.0.0", "7.0.7") || inside(v, "7.2.0", "7.2.2")) marks.push(listed("FortiOS " + v, "CVE-2022-40684", "FG-IR-22-377"));
      // https://fortiguard.fortinet.com/psirt/FG-IR-24-535
      if (inside(v, "7.0.0", "7.0.17")) marks.push(listed("FortiOS " + v, "CVE-2024-55591", "FG-IR-24-535"));
      // https://fortiguard.fortinet.com/psirt/FG-IR-26-060 (only with FortiCloud single sign-on)
      if (sso && (inside(v, "7.2.0", "7.2.13") || inside(v, "7.4.0", "7.4.11") || inside(v, "7.6.0", "7.6.6"))) marks.push(listed("FortiOS " + v + " with FortiCloud sign-in on", "CVE-2026-24858", "FG-IR-26-060"));
      if (marks.length) for (const m of marks) F.row("firmware", "FortiOS " + v, m, from);
      else F.row("firmware", "FortiOS " + v, "", from);
    }

    // ---- Fortinet FortiGate: a settings backup, or the settings shown inside a debug report
    const WAN_NAME = /^(?:wan\d*|virtual-wan-link|sd-wan)$/i;
    // Account names that Fortinet's advisories give and that no company is likely to choose.
    // https://fortiguard.fortinet.com/psirt/FG-IR-22-377 https://fortiguard.fortinet.com/psirt/FG-IR-24-535 https://fortiguard.fortinet.com/psirt/FG-IR-26-060
    const FORTI_NAMES = /^(?:fortigate-tech-support|fortinet-support|fortinet-tech-support|Local_Process_Access|watchTowr|cloud-noc@mail\.io|cloud-init@mail\.io|heltaylor\.12@tutamail\.com|support@openmail\.pro)$/i;
    const randomLook = (n) => /^[A-Za-z0-9]{5,6}$/.test(n) && !/^(?:adm|net|sys|svc|sec|ops|fw|it|usr|user|test)/i.test(n) && /\d[A-Za-z]/.test(n) && /[A-Z]/.test(n) && /[a-z]/.test(n);
    // A backup sent to a machine inside is ordinary. One sent to the internet is not.
    const changes = (script) => /config\s+(?:system\s+(?:admin|accprofile)|user\s+(?:local|group))|fnsysctl|set\s+accprofile/i.test(script) || (/execute\s+backup/i.test(script) && addresses(script).length > 0);
    function forti(F) {
      const stack = [], objects = [], interfaces = new Map();
      let quoted = "", n = 0, version = "", sso = false, lines = 0, admins = [];
      const words = (s) => [...String(s || "").matchAll(/"((?:[^"\\]|\\.)*)"|(\S+)/g)].map((m) => (m[1] !== undefined ? m[1].replace(/\\(.)/g, "$1") : m[2]));
      const path = () => stack.map((f) => f.name).filter((x) => x !== "vdom" && x !== "global").join(" ");
      function emit(f, p) {
        if (!f || !Object.keys(f.set).length && f.edit === null) return;
        F.records++;
        const s = f.set, name = f.edit === null ? "" : words(f.edit)[0] || "", one = (k) => words(s[k])[0] || "";
        const all = (k) => words(s[k]);
        if (p === "system global") { host(F, one("hostname"), "config system global"); if (one("admin-forticloud-sso-login") === "enable") sso = true; }
        else if (p === "system admin") admins.push({ name, profile: one("accprofile"), trust: Object.keys(s).filter((k) => /^(?:ip6-)?trusthost\d+$/.test(k)).map((k) => words(s[k]).join(" ")).filter((v) => !/^(?:0\.0\.0\.0 0\.0\.0\.0|::\/0)$/.test(v)), two: one("two-factor"), remote: one("remote-auth") === "enable" });
        else if (p === "system interface") interfaces.set(name, { access: all("allowaccess"), role: one("role"), ip: all("ip")[0] || "", down: one("status") === "down" });
        else if (p === "user local") F.row("users", `VPN or local user ${name}${one("status") === "disable" ? ", switched off" : ""}${one("two-factor") && one("two-factor") !== "disable" ? ", with a second factor" : ""}${one("type") && one("type") !== "password" ? ", checked by " + one("type") : ""}`, FORTI_NAMES.test(name) ? "An account name that a Fortinet advisory gives for intruders." : "", "config user local");
        else if (p === "user group") F.row("users", `Group ${name}: ${all("member").join(", ") || "no members"}`, "", "config user group");
        else if (p === "firewall vip") objects.push({ type: "vip", name, s: { extip: one("extip"), mapped: all("mappedip").join(" "), forward: one("portforward") === "enable", ext: one("extport"), port: one("mappedport"), protocol: one("protocol") || "tcp", off: one("status") === "disable" } });
        else if (p === "firewall policy") objects.push({ type: "policy", name, s: { label: one("name"), from: all("srcintf"), to: all("dstintf"), src: all("srcaddr"), dst: all("dstaddr"), service: all("service"), action: one("action") || "deny", off: one("status") === "disable", who: all("groups").concat(all("users")), log: one("logtraffic") } });
        else if (p === "vpn ssl settings") objects.push({ type: "sslvpn", s: { from: all("source-interface"), port: one("port") || "443", off: one("status") === "disable", source: all("source-address") } });
        else if (p === "vpn ipsec phase1-interface" || p === "vpn ipsec phase1") F.row("vpn", `IPsec tunnel ${name}${one("remote-gw") ? " to " + one("remote-gw") : ", open to callers from any address"}${one("interface") ? " on " + one("interface") : ""}`, "", "config " + p);
        else if (p === "system automation-action") {
          const script = String(s.script || ""), uri = one("uri");
          const bad = changes(script + " " + uri);
          F.row("scripts", `Automation action ${name}${one("action-type") ? " (" + one("action-type") + ")" : ""}${script ? ": " + script.replace(/^"|"$/g, "") : uri ? " to " + uri : ""}`, bad ? "It changes accounts or takes a copy of the settings by itself." : "", "config system automation-action");
        } else if (p === "system auto-script") F.row("scripts", `Script ${name} that runs by itself: ${String(s.script || "").replace(/^"|"$/g, "")}`, changes(s.script || "") ? "It changes accounts or takes a copy of the settings by itself." : "", "config system auto-script");
        else if (/^log syslogd\d? setting$/.test(p)) { if (one("status") === "enable") { F.row("servers", "Logs are sent to " + one("server"), "", "config " + p); F.ips(one("server"), "Log server"); } }
        else if (/^log (?:fortianalyzer\d?|fortiguard) setting$/.test(p)) { if (one("status") === "enable") F.row("servers", `Logs are sent to ${p.split(" ")[1]} ${one("server")}`, "", "config " + p); }
        else if (p === "system dns") F.row("servers", `DNS servers ${[one("primary"), one("secondary")].filter(Boolean).join(" and ")}`, "", "config system dns");
        else if (p === "log eventfilter") { for (const k of ["event", "system", "user", "vpn"]) if (one(k) === "disable") F.row("logging", `The ${k === "event" ? "whole event log" : k + " event log"} is switched off`, "Sign-ins and changes are not written down.", "config log eventfilter"); }
        else if (p === "log setting") { if (one("fwpolicy-implicit-log") === "disable") F.row("logging", "Traffic that no rule allows is not logged", "", "config log setting"); }
        else if (/^log (?:memory|disk) setting$/.test(p)) { if (one("status") === "disable") F.row("logging", `Logging to the firewall's own ${p.split(" ")[1]} is off`, "", "config " + p); }
        for (const [k, v] of Object.entries(s)) if (!SECRET_NAME.test(k) && !/version|serial|uuid|comment/.test(k)) F.ips(String(v), /trusthost/.test(k) ? "Address an administrator may sign in from" : /remote-gw/.test(k) ? "VPN peer" : /extip/.test(k) ? "Public address of the firewall" : p === "system dns" ? "DNS server" : "");
      }
      function line(raw) {
        lines++;
        if (lines <= 40) {
          const h = /^#config-version=([A-Za-z0-9]+)-(\d+\.\d+(?:\.\d+)?)-FW-build(\d+)-\d+(?:.*?:user=([^:\s]+))?/.exec(raw);
          if (h) { version = h[2]; F.fact("Model", h[1], "the first line"); F.fact("Version", `FortiOS ${h[2]}, build ${h[3]}`, "the first line"); F.fact("Backup taken by", h[4], "the first line"); }
        }
        if (!stack.length) {
          let m;
          if ((m = /^Version: (Forti[\w-]+) v(\d+\.\d+\.\d+),build(\d+)/.exec(raw))) { version = m[2]; F.fact("Model", m[1], "get system status"); F.fact("Version", `FortiOS ${m[2]}, build ${m[3]}`, "get system status"); return; }
          if ((m = /^Serial-Number: (\S+)/.exec(raw))) return F.fact("Serial number", partly(m[1]), "get system status");
          if ((m = /^Hostname: (\S+)/.exec(raw))) return host(F, m[1], "get system status");
          if ((m = /^Uptime:\s+(\d+\s+days.*)$/i.exec(raw))) return F.fact("Uptime", m[1], "get system performance status");
          // The crash log: "12: 2026-03-01 04:05:06 <00123> *** signal 11 (Segmentation fault) received ***"
          if (raw.includes("signal ") && (m = /^\d+:\s+(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d).*?\*\*\* signal (\d+) \(([^)]*)\)/.exec(raw))) F.event(time(m[1], +m[2], m[3], m[4], m[5], m[6]), "device-crash", "A part of the firewall crashed", "", "", `Signal ${m[7]}, ${m[8]}. The time is the firewall's own.`, "low", "diagnose debug crashlog read");
          // https://fortiguard.fortinet.com/psirt/FG-IR-22-377
          if (raw.includes("Local_Process_Access") && (m = /date=(\d{4})-(\d\d)-(\d\d) time=(\d\d):(\d\d):(\d\d)/.exec(raw))) F.event(time(m[1], +m[2], m[3], m[4], m[5], m[6]), "device-bypass", "The log has the account Local_Process_Access", "Local_Process_Access", "", "Fortinet's advisory FG-IR-22-377 gives this as a sign of CVE-2022-40684.", "high", "the log lines in the report", "advisory");
        }
        if (quoted) {
          quoted += "\n" + raw;
          if ((raw.replace(/\\./g, "").split("\"").length - 1) % 2 === 0 && quoted.length < MOST.value) return;
          raw = quoted; quoted = "";
        }
        const s = raw.trim();
        if (s.startsWith("set ") && stack.length) {
          if ((s.replace(/\\./g, "").split("\"").length - 1) % 2 === 1) { quoted = s; return; }
          const m = /^set (\S+)\s+([\s\S]*)$/.exec(s), f = stack[stack.length - 1];
          if (m && n++ < 2000000) f.set[m[1]] = SECRET_NAME.test(m[1]) && !/script/.test(m[1]) ? HID : m[2].slice(0, MOST.value);
        } else if (s.startsWith("config ")) { if (stack.length < 30) stack.push({ name: s.slice(7).trim(), edit: null, set: {} }); }
        else if (s.startsWith("edit ") && stack.length) { const f = stack[stack.length - 1]; f.edit = s.slice(5); f.set = {}; }
        else if (s === "next" && stack.length) { const f = stack[stack.length - 1]; emit(f, path()); f.edit = null; f.set = {}; }
        else if (s === "end" && stack.length) { const p = path(); emit(stack.pop(), p); }
      }
      function end() {
        if (stack.length) F.note("The file ends in the middle of its settings, so some may be missing.");
        const wan = new Set([...interfaces].filter(([name, i]) => i.role === "wan" || WAN_NAME.test(name)).map(([name]) => name));
        for (const [, i] of interfaces) if (i.ip) F.ips(i.ip, "Public address of the firewall");
        const isWan = (name) => wan.has(name) || WAN_NAME.test(name);
        const open = admins.filter((a) => !a.trust.length).length;
        for (const a of admins) {
          let note = "";
          if (FORTI_NAMES.test(a.name)) note = "An account name that a Fortinet advisory gives for intruders.";
          else if (a.profile === "super_admin" && !a.trust.length && randomLook(a.name)) note = "A full administrator with a name that looks made up at random, which may sign in from anywhere. Fortinet's advisory FG-IR-24-535 describes such accounts.";
          F.row("admins", `${a.name}: ${a.profile || "no profile"}, ${a.trust.length ? "may sign in from " + a.trust.join(", ") : "may sign in from any address"}, ${a.two && a.two !== "disable" ? "second factor by " + a.two : "no second factor"}${a.remote ? ", checked by another server" : ""}`, note, "config system admin");
        }
        for (const [name, i] of interfaces) {
          const ways = i.access.filter((w) => /^(?:https|http|ssh|telnet)$/.test(w));
          if (isWan(name) && ways.length) F.row("pages", `The firewall's own sign-in (${ways.join(", ")}) answers on ${name}${i.down ? ", which is switched off" : ""}`, open && !i.down ? `Anyone on the internet can try to sign in, and ${plural(open, "administrator")} may sign in from any address.` : "", "config system interface");
        }
        const vips = new Map(objects.filter((o) => o.type === "vip").map((o) => [o.name, o.s]));
        for (const [name, v] of vips) {
          const port = v.forward && !v.off ? risky(v.port || v.ext) : 0;
          F.row("forwards", `${name}: ${v.extip}${v.forward ? ` port ${v.ext}` : ""} goes to ${v.mapped}${v.forward ? ` port ${v.port || v.ext}` : " on every port"}${v.off ? ", switched off" : ""}`, port ? `${RISKY[port]} on a machine inside can be reached through the firewall.` : "", "config firewall vip");
        }
        let unlogged = 0;
        for (const o of objects) {
          if (o.type === "sslvpn" && o.s.from.length) F.row("pages", `SSL VPN sign-in on ${o.s.from.join(", ")}, port ${o.s.port}${o.s.source.length && !o.s.source.includes("all") ? ", from " + o.s.source.join(", ") : ""}${o.s.off ? ", switched off" : ""}`, "", "config vpn ssl settings");
          if (o.type !== "policy") continue;
          const p = o.s;
          if (p.action !== "accept") continue;
          if (p.log === "disable" && !p.off) unlogged++;
          if (!p.from.some(isWan)) continue;
          const any = p.src.includes("all"), everything = any && p.dst.includes("all") && p.service.includes("ALL") && !p.who.length;
          const to = p.dst.map((d) => vips.get(d)).filter(Boolean);
          const bad = p.service.find((x) => RISKY_NAME.test(x));
          let note = "";
          if (!p.off && everything) note = "It lets anything from anywhere on the internet through to any address and port.";
          else if (!p.off && any && bad && !p.who.length) note = `It lets anyone on the internet use ${bad}.`;
          else if (!p.off && any && !p.who.length && to.some((v) => !v.forward && !v.off && p.service.includes("ALL"))) note = "It opens every port of a machine inside to anyone on the internet.";
          F.row("rules", `Rule ${o.name}${p.label ? ` (${p.label})` : ""}${p.off ? ", switched off" : ""}: from ${p.from.join(", ")} (${p.src.join(", ")}) to ${p.to.join(", ")} (${p.dst.join(", ")}), ${p.service.join(", ")}${p.who.length ? ", only for " + p.who.join(", ") : ""}`, note, "config firewall policy");
        }
        if (unlogged) F.row("logging", `${plural(unlogged, "rule that allows", "rules that allow")} traffic without logging it`, "", "config firewall policy");
        if (sso) F.row("pages", "Administrators can sign in with a FortiCloud account", "", "config system global");
        fortiVersion(F, version, sso, "the version of the file");
      }
      return { line, end };
    }

    // ---- Cisco ASA, IOS and IOS XE
    // https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z
    const CISCO_NAMES = /^(?:cisco_tac_admin|cisco_support)$/i;
    const CISCO_NAMED = "An account name that Cisco's advisory for CVE-2023-20198 gives for intruders.";
    function cisco(F, tech, only) {
      let ftd = false;
      // Firepower Threat Defense says so in one line of ``show version`` and at the top of its settings.
      const threat = (s) => {
        const m = /^Model\s*:\s*(Cisco [^():]{0,60}?Threat Defense)[^()]{0,30}\(\d+\) Version (\d+\.\d+[.\d]*)(?: \(Build (\d+)\))?/.exec(s);
        if (!m) return false;
        ftd = asa = true; version = version || m[2];
        F.fact("Model", m[1], "show version"); F.fact("Version", `Cisco Firepower Threat Defense ${m[2]}${m[3] ? ", build " + m[3] : ""}`, "show version");
        return true;
      };
      let section = tech ? "" : only || "show running-config", head = "", block = [], asa = false, xe = false, version = "", http = "", httpClass = false, logNoYear = 0, model = "";
      const acls = new Map(), groups = [], statics = [], down = new Set();
      const user = (name, rest) => F.row("admins", `${name}${/privilege 15/.test(rest) ? ": full rights (privilege 15)" : /privilege (\d+)/.test(rest) ? ": privilege " + /privilege (\d+)/.exec(rest)[1] : ""}`, CISCO_NAMES.test(name) ? CISCO_NAMED : "", "username");
      function finish() {
        if (!head) return;
        const b = block.map((x) => x.trim()), all = b.join("\n");
        let m;
        if ((m = /^interface (\S+)/.exec(head))) {
          const ip = /^ip address (\S+)/m.exec(all), peer = /^tunnel destination (\S+)/m.exec(all), shut = b.includes("shutdown"), called = /^nameif (\S+)/m.exec(all);
          if (shut && called) down.add(called[1]);
          if (ip) F.ips(ip[1], "Public address of the device");
          if (peer) { F.row("vpn", `Tunnel ${m[1]} to ${peer[1]}${shut ? ", switched off" : ""}`, "", head); F.ips(peer[1], "Tunnel peer"); }
        } else if ((m = /^event manager applet (\S+)/.exec(head))) {
          const acts = b.filter((x) => /^(?:event |action )/.test(x)).map((x) => x.replace(/^action \S+ /, ""));
          const bad = /cli command ".*?(?:\busername\b|no logging|\baaa new|\bno aaa\b)/i.test(all) || (/cli command ".*?(?:\bcopy\b|\bmore\b.*\|)/i.test(all) && addresses(all).length > 0);
          F.row("scripts", `Embedded script ${m[1]}: ${acts.join("; ")}`, bad ? "By itself it copies files away, makes accounts or changes logging." : "", head);
        } else if ((m = /^webvpn$/.exec(head))) { for (const x of b) if (/^enable \S+/.test(x)) F.row("pages", `Web VPN sign-in on the interface ${x.split(" ")[1]}`, "", "webvpn"); }
        else if ((m = /^tunnel-group (\S+)/.exec(head))) F.row("vpn", head.replace("tunnel-group", "VPN profile"), "", head);
        head = ""; block = [];
      }
      function config(s, raw) {
        let m;
        if (raw[0] === " ") { if (block.length < 500) block.push(raw); if ((m = /^set peer (\S+)/.exec(s))) { F.row("vpn", `VPN to ${m[1]}`, "", head); F.ips(m[1], "VPN peer"); } return; }
        finish();
        head = s;
        F.records++;
        if ((m = /^NGFW Version (\S+)/.exec(s))) { ftd = asa = true; version = version || m[1]; F.fact("Version", "Cisco Firepower Threat Defense " + m[1], "the settings"); }
        else if ((m = /^ASA Version (\S+)/.exec(s))) { asa = true; version = version || m[1]; F.fact("Version", "Cisco ASA " + m[1], "the settings"); }
        else if ((m = /^version (\d+\.\d+)$/.exec(s))) F.fact("Version line in the settings", m[1], "the settings");
        else if ((m = /^hostname (\S+)/.exec(s))) host(F, m[1], "hostname");
        else if ((m = /^username (\S+)\s*(.*)$/.exec(s))) { if (!/^attributes$/.test(m[2])) user(m[1], m[2]); }
        else if (/^ip http (?:secure-)?server$/.test(s)) http = http ? http + " and " + s.slice(3) : s.slice(3);
        else if (/^ip http access-class/.test(s)) httpClass = true;
        else if ((m = /^(?:logging host(?: \S+)??|logging) (\d+\.\d+\.\d+\.\d+|[0-9a-f]*:[0-9a-f:]+)\b/i.exec(s))) { F.row("servers", "Logs are sent to " + m[1], "", "logging"); F.ips(m[1], "Log server"); }
        else if (/^no logging (?:on|enable)$/.test(s)) F.row("logging", "Logging is switched off", "Sign-ins and changes are not written down.", s);
        else if (/^no logging message /.test(s)) F.row("logging", `Message ${s.split(" ")[3]} is not logged`, "", s);
        else if ((m = /^(?:ip )?name-server (.*)$/.exec(s))) { F.row("servers", "DNS servers " + m[1], "", "name-server"); F.ips(m[1], "DNS server"); }
        else if ((m = /^(ssh|telnet|http) (\S+) (\S+) (\S+)$/.exec(s))) {
          const open = /^0\.0\.0\.0$/.test(m[2]) && /^0\.0\.0\.0$/.test(m[3]) && /outside|wan|internet/i.test(m[4]);
          F.row("pages", `${m[1] === "http" ? "ASDM web sign-in" : m[1]} from ${m[2]} ${m[3]} on ${m[4]}`, open ? "Anyone on the internet can try to sign in to the firewall itself." : "", s);
          F.ips(m[2], "Address an administrator may sign in from");
        } else if ((m = /^access-list (\S+) extended permit (.*)$/.exec(s))) { if (!acls.has(m[1])) acls.set(m[1], []); if (acls.get(m[1]).length < 2000) acls.get(m[1]).push(m[2]); F.ips(m[2]); }
        else if ((m = /^access-group (\S+) in interface (\S+)/.exec(s))) groups.push([m[1], m[2]]);
        else if ((m = /^ip nat inside source static (?:(tcp|udp) )?(\S+) (?:(\d+) )?(?:interface )?(\S+)(?: (\d+))?/.exec(s))) statics.push({ to: m[2], port: m[3] || "", at: m[4], from: m[5] || "" });
        else if ((m = /^nat \(\S+\) static (\S+)(?: .*?service (tcp|udp) (\S+) (\S+))?/.exec(s))) statics.push({ to: "the object above", port: m[3] || "", at: m[1], from: m[4] || "", off: /\binactive\b/.test(s) });
        else if (/^object network /.test(s)) F.ips(s);
        else if ((m = /^crypto isakmp key .* address (\S+)/.exec(s))) F.ips(m[1], "VPN peer");
      }
      // Lines of "show logging" and the messages inside it.
      function logLine(raw) {
        if (!raw.includes("%")) return;
        const m = /%([A-Z0-9_]+)-(\d)-([A-Z0-9_]+): (.*)$/.exec(raw);
        if (!m) return;
        const at = ciscoTime(raw.slice(0, m.index), F.year, F.now);
        if (!at) return;
        if (!at.t) { logNoYear++; return; }
        const code = m[1] + "-" + m[3], said = m[4], zone = zoneNote(at.zone);
        let x, who = "", from = "", what = "", level = "low", kind = "";
        if (code === "SYS-CONFIG_I" && (x = /by (\S+) on (\S+)(?: \(([^)]+)\))?/.exec(said))) { who = x[1]; from = x[3] || ""; what = "Settings were changed"; kind = "device-config"; }
        else if (code === "SEC_LOGIN-WEBLOGIN_SUCCESS" && (x = /\[user: ([^\]]*)\] \[Source: ([^\]]*)\]/.exec(said))) { who = x[1]; from = x[2]; what = "Signed in to the web page of the device"; kind = "device-signin"; }
        else if (code === "SEC_LOGIN-LOGIN_SUCCESS" && (x = /\[user: ([^\]]*)\] \[Source: ([^\]]*)\]/.exec(said))) { who = x[1]; from = x[2]; what = "Signed in to the device"; kind = "device-signin"; }
        else if (code === "SYS-CONFIG_P" && (x = /process (\S+) from \S+ as (\S+)/.exec(said))) { who = x[2]; what = /webui/i.test(x[1]) ? "Settings were changed through the web page" : "Settings were changed by a program"; kind = "device-config"; }
        else if (code === "WEBUI-INSTALL_OPERATION_INFO" && (x = /User: ([^,]+), Install Operation: (.*)/.exec(said))) { who = x[1]; what = "Software was added through the web page"; level = "medium"; kind = "device-install"; }
        else if (/^ASA-605005|^ASA-611101/.test("ASA-" + m[3]) && (x = /from ([\d.a-f:]+)\S* to .*? for user "([^"]*)"|IP\/address: ([\d.a-f:]+)/.exec(said))) { from = x[1] || x[3] || ""; who = x[2] || (/Uname: (\S+)/.exec(said) || [])[1] || ""; what = "Signed in to the device"; kind = "device-signin"; }
        else if (code === "SYS-RELOAD") { who = (/Reload requested by (\S+)/.exec(said) || [])[1] || ""; what = "A restart was asked for"; kind = "device-restart"; }
        else return;
        const named = CISCO_NAMES.test(who.replace(/\.$/, ""));
        F.event(at.t, kind, what, who.replace(/\.$/, ""), from, [said, named ? CISCO_NAMED : "", zone].filter(Boolean).join(" "), named ? "high" : level, "show logging", named ? "advisory" : "");
        if (from) F.ips(from, "Signed in from here", at.t);
      }
      function line(raw) {
        const s = raw.trim();
        let m;
        if (tech && raw.startsWith("---") && (m = /^-{3,} ((?:show|dir)\b.{0,120}?) -{3,}$/.exec(s))) { finish(); section = m[1]; return; }
        if (!s) return;
        if (s[0] === "!" || s[0] === ":") {
          if ((m = /^! (Last configuration change|NVRAM config last updated) at (.*?)(?: by (\S+))?$/.exec(s)) || (m = /^: (Written) by (\S+) at (.*)$/.exec(s) && [0, "Written", /at (.*)$/.exec(s)[1], /by (\S+)/.exec(s)[1]])) {
            const at = ciscoTime(m[2], 0, 0), who = m[3] || "", named = CISCO_NAMES.test(who);
            if (at && at.t) {
              const what = m[1] === "Last configuration change" ? "Settings were last changed" : "Settings were last saved";
              F.fact(what, new Date(at.t * 1000).toISOString().slice(0, 16).replace("T", " ") + (who ? " by " + who : ""), "the top of the settings");
              F.event(at.t, "device-config", what, who, "", [named ? CISCO_NAMED : "", zoneNote(at.zone)].filter(Boolean).join(" "), named ? "high" : "low", "the top of the settings", named ? "advisory" : "");
            }
          }
          return;
        }
        if (section === "show version") {
          if (only) F.records++;
          if (threat(s)) return;
          // By itself, plain IOS gets a row for its version as well.
          if (only && !xe && !asa && (m = /^(?:Cisco IOS Software|IOS \(tm\)).{0,200}? Version ([^,\s]+)/.exec(s))) { version = version || m[1]; F.fact("Version", "Cisco IOS " + m[1], "show version"); return; }
          if ((m = /^Cisco IOS XE Software, Version (\S+)/.exec(s))) { xe = true; version = m[1].replace(/(^|\.)0+(?=\d)/g, "$1"); F.fact("Version", "Cisco IOS XE " + version, "show version"); }
          else if ((m = /^Cisco Adaptive Security Appliance Software Version (\S+)/.exec(s))) { asa = true; version = m[1]; F.fact("Version", "Cisco ASA " + m[1], "show version"); }
          else if ((m = /^Cisco IOS Software.*Version ([^,\s]+)/.exec(s)) && !F.has("Version")) F.fact("Version", "Cisco IOS " + m[1], "show version");
          else if ((m = /^Hardware:\s+([^,]+)/.exec(s)) || (m = /^cisco (\S+) \(.*processor/i.exec(s))) { model = m[1]; F.fact("Model", m[1], "show version"); }
          else if ((m = /^(?:Processor board ID|Serial Number:)\s*(\S+)/.exec(s))) F.fact("Serial number", partly(m[1]), "show version");
          else if ((m = /^(\S+) (?:uptime is|up) (.+)$/.exec(s)) && /day|week|hour|min|year/.test(m[2])) F.fact("Uptime", m[2], "show version");
        } else if (section === "show clock") { const at = ciscoTime(s, 0, 0); if (at && at.t) { F.now = at.t; F.year = new Date(at.t * 1000).getUTCFullYear(); } }
        else if (section === "show logging" || section === "show log") logLine(raw);
        else if (/^show (?:running|startup)-config/.test(section)) { if (raw.includes("%")) logLine(raw); else config(s, raw.replace(/\s+$/, "")); }
        // https://sec.cloudapps.cisco.com/security/center/resources/detection_guide_for_continued_attacks
        if (tech && raw.includes("firmware_update.log") && /^dir|^show (?:flash|disk)/.test(section)) F.row("other", "A file called firmware_update.log is on the device's disk", "Cisco's detection guide for the ArcaneDoor attacks says to take this file to Cisco for a look.", section);
      }
      function end() {
        finish();
        for (const [name, on] of groups) {
          const out = /outside|wan|internet/i.test(on);
          for (const rule of acls.get(name) || []) {
            if (!out) continue;
            const port = /^tcp any4? .*\beq (\S+)$/.exec(rule), named = port && { rdp: 3389, telnet: 23, "microsoft-ds": 445 }[port[1]], n = port && (named || risky(port[1]));
            const every = /^ip any4? any4?(?: log.*)?$/.test(rule), off = /\binactive\b/.test(rule) || down.has(on);
            F.row("rules", `List ${name} on ${on}: permit ${rule}${off ? ", switched off" : ""}`, off ? "" : every ? "It lets anything from anywhere on the internet through to any address and port." : n ? `It lets anyone on the internet use ${RISKY[n]}.` : "", "access-list " + name);
          }
        }
        for (const s of statics) {
          const n = risky(s.port);
          F.row("forwards", `${s.at}${s.from ? " port " + s.from : ""} goes to ${s.to}${s.port ? " port " + s.port : ""}${s.off ? ", switched off" : ""}`, n && !s.off ? `${RISKY[n]} on a machine inside can be reached through the device.` : "", "nat");
          F.ips(s.at, "Public address of the device");
        }
        // https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z
        const open = xe && http && [["17.9", "17.9.4a"], ["17.6", "17.6.6a"], ["17.3", "17.3.8a"], ["16.12", "16.12.10a"]].find(([train, fixed]) => version.startsWith(train + ".") && older(version, fixed) && (train !== "16.12" || /C(?:36|38)50/i.test(model)));
        if (version && !asa) F.row("firmware", (xe ? "IOS XE " : "IOS ") + version, open ? listed("IOS XE " + version + " with its web page on", "CVE-2023-20198", "cisco-sa-iosxe-webui-privesc-j22SaA4z") + " Cisco also gave small fixes that leave the version number as it was." : "", "show version");
        else if (version) F.row("firmware", (ftd ? "FTD " : "ASA ") + version, "", "show version");
        if (http) F.row("pages", `Web page of the device is on (${http})${httpClass ? ", limited by an access list" : ""}`, "", "ip http server");
        if (logNoYear) F.note(`${plural(logNoYear, "log line")} had no year and no clock to take it from, so ${logNoYear === 1 ? "it was" : "they were"} left out of the time line.`);
        if (asa) F.note("The ArcaneDoor attacks on ASA firewalls hide in memory and leave no mark in the settings. Cisco's detection guide has the checks to run on the device.");
      }
      return { line, end };
    }

    // ---- switches: Cisco NX-OS, Aruba AOS-CX and AOS-S, HPE Comware, Netgear and TP-Link. Their settings are one
    // line a thing, and only named fields of them are read. A community string is counted and never kept.
    const bare = (w) => String(w || "").replace(/^"(.*)"$/, "$1");
    const OS_NAMES = { nxos: "Cisco NX-OS", aoscx: "Aruba AOS-CX", aoss: "Aruba AOS-S", comware: "HPE Comware", netgear: "Netgear", tplink: "TP-Link" };
    function switches(F, os) {
      const people = new Map(), readOnly = new Set(), writers = new Set();
      let version = "", v3 = 0, communities = 0, writable = 0, open = 0, telnet = false, http = false, local = null, applet = null;
      const person = (name, about, kind) => {
        name = bare(name);
        let p = people.get(name);
        if (!p) { if (people.size >= 2000) return null; people.set(name, p = { kind: kind || "admins", about: [] }); }
        if (kind) p.kind = kind;
        if (about && !p.about.includes(about) && p.about.length < 8) p.about.push(about);
        return p;
      };
      const machine = (name) => host(F, bare(name), "the settings");
      const ver = (v) => { if (v && !version) { version = v; F.fact("Version", OS_NAMES[os] + " " + v, "the settings"); } };
      const logs = (to) => { to = bare(to); F.row("servers", "Logs are sent to " + to, "", "the settings"); F.ips(to, "Log server"); };
      const off = (what) => F.row("logging", what, "Sign-ins and changes are not written down there.", "the settings");
      // A community string: whether it may change settings, and whether the line itself lets every address use it.
      const community = (write, everyone) => { communities++; if (write) writable++; if (write && everyone) open++; };
      const address = (s) => { const m = /^(?:ip|ipv6) address (\S+)/.exec(s); if (m) F.ips(m[1], "Public address of the device"); };
      function nxos(s) {
        let m;
        if (applet) { if (/^(?:event|action) /.test(s)) { if (applet.acts.length < 100) applet.acts.push(s.replace(/^action \S+ /, "")); return; } endApplet(); }
        if ((m = /^username (\S+)\s+(.*)$/.exec(s))) {
          const role = /\srole (\S+)/.exec(" " + m[2]);
          if (role) person(m[1], /^(?:network|vdc)-admin$/.test(role[1]) ? "full rights (role " + role[1] + ")" : "role " + role[1]);
          else if (/^password /.test(m[2])) person(m[1], "");
        } else if ((m = /^(?:hostname|switchname) (\S+)/.exec(s))) machine(m[1]);
        else if ((m = /^version (\d+\.\d+\([\w.]+\)[\w()]*)/.exec(s))) ver(m[1]);
        else if (s === "feature telnet") telnet = true;
        else if (/^nxapi http port \d+/.test(s)) http = true;
        else if ((m = /^snmp-server community \S+(.*)$/.exec(s))) community(/\s(?:rw|group (?:network-admin|vdc-admin))\b/i.test(m[1]), false);
        else if (/^snmp-server user \S+ .*\bauth /.test(s)) v3++;
        else if ((m = /^logging server (\S+)/.exec(s))) logs(m[1]);
        else if (s === "no logging logfile") off("Logging to the switch's own log file is switched off");
        else if ((m = /^ip name-server (.+)$/.exec(s))) { F.row("servers", "DNS servers " + m[1], "", "ip name-server"); F.ips(m[1], "DNS server"); }
        else if ((m = /^event manager applet (\S+)/.exec(s))) applet = { name: m[1], acts: [] };
        else address(s);
      }
      // What NX-OS says about itself, in ``show version`` or as comment lines above saved settings.
      function nxosAbout(s) {
        let m;
        if ((m = /^(?:NXOS|system):\s+version (\S+)/.exec(s))) ver(m[1]);
        else if ((m = /^cisco (Nexus[^(]{0,60}?) Chassis/i.exec(s))) F.fact("Model", m[1], "show version");
        else if ((m = /^Device name: (\S+)/.exec(s))) machine(m[1]);
        else if ((m = /^Kernel uptime is (.+)$/.exec(s))) F.fact("Uptime", m[1], "show version");
        else if ((m = /^Running configuration last done at: (?:\w{3} )?([A-Z][a-z]{2})\s+(\d\d?) (\d\d):(\d\d):(\d\d) (\d{4})/.exec(s))) {
          const t = month(m[1]) ? time(m[6], month(m[1]), m[2], m[3], m[4], m[5]) : 0;
          if (t) F.event(t, "device-config", "Settings were last changed", "", "", zoneNote(""), "low", "the top of the settings");
        }
      }
      function endApplet() {
        const all = applet.acts.join("\n");
        const bad = /cli .*?(?:\busername\b|no logging|\baaa new|\bno aaa\b)/i.test(all) || (/cli .*?\bcopy\b/i.test(all) && addresses(all).length > 0);
        F.row("scripts", `Embedded script ${applet.name}: ${applet.acts.join("; ")}`, bad ? "By itself it copies files away, makes accounts or changes logging." : "", "event manager applet");
        applet = null;
      }
      function aoscx(s) {
        let m;
        if ((m = /^!Version ArubaOS-CX (\S+)/.exec(s)) || (m = /^! Version\s+: (\S+)/.exec(s))) ver(m[1]);
        else if (s[0] === "!") return;
        else if ((m = /^hostname (\S+)/.exec(s))) machine(m[1]);
        else if ((m = /^user (\S+) group (\S+)/.exec(s))) person(m[1], m[2] === "administrators" ? "full rights (group administrators)" : "group " + m[2]);
        else if (/^telnet server\b/.test(s)) telnet = true;
        else if (/^snmp-server community \S/.test(s)) community(false, false);
        else if (/^snmpv3 user \S/.test(s)) v3++;
        else if ((m = /^logging (\S+\.\S+|[0-9a-f]*:[0-9a-f:]+)(?:\s|$)/i.exec(s))) logs(m[1]);
        else if ((m = /^ip dns server-address (\S+)/.exec(s))) { F.row("servers", "DNS server " + m[1], "", "ip dns"); F.ips(m[1], "DNS server"); }
        else address(s);
      }
      function aoss(s) {
        let m;
        if ((m = /^; (\S{3,12}) Configuration Editor; Created on release #([\w.]+)/.exec(s))) { F.fact("Model", m[1], "the first lines"); ver(m[2]); }
        else if ((m = /^hostname ("[^"]*"|\S+)/.exec(s))) machine(m[1]);
        else if ((m = /^(?:encrypted-)?password (manager|operator)(?: user-name ("[^"]*"|\S+))?/.exec(s))) person(m[2] || m[1], m[1] === "manager" ? "full rights (manager)" : "read only (operator)");
        else if ((m = /^aaa authentication local-user ("[^"]*"|\S+) group ("[^"]*"|\S+)/.exec(s))) person(m[1], "group " + bare(m[2]));
        else if (/^telnet-server\b/.test(s)) telnet = true;
        else if (/^no telnet-server\b/.test(s)) telnet = false;
        else if (/^web-management plaintext\b/.test(s)) http = true;
        else if ((m = /^snmp-server community ("[^"]*"|\S+)(.*)$/.exec(s))) community(/\sunrestricted\b/.test(m[2]), false);
        else if (/^snmpv3 user \S/.test(s)) v3++;
        else if ((m = /^logging (\d+\.\d+\.\d+\.\d+|[0-9a-f]*:[0-9a-f:]+)(?:\s|$)/i.exec(s))) logs(m[1]);
        else address(s);
      }
      function comware(s, indented) {
        let m;
        if (local && indented) {
          if ((m = /^service-type (.+)$/.exec(s))) person(local, "may use " + m[1].split(/\s+/).join(", "));
          else if ((m = /^authorization-attribute (?:.*\s)?user-role (\S+)/.exec(s))) person(local, m[1] === "network-admin" ? "full rights (role network-admin)" : "role " + m[1]);
          else if ((m = /^authorization-attribute (?:.*\s)?level (\d+)/.exec(s))) person(local, "level " + m[1]);
          return;
        }
        local = null;
        if ((m = /^local-user (\S+)(?: class (manage|network))?$/.exec(s))) { local = bare(m[1]); person(local, "", m[2] === "network" ? "users" : "admins"); }
        else if ((m = /^version (\d+\.\d+\.\d+, \w+ \w+)/.exec(s))) ver(m[1]);
        else if ((m = /^sysname (\S+)/.exec(s))) machine(m[1]);
        else if (s === "telnet server enable") telnet = true;
        else if (s === "ip http enable") http = true;
        else if ((m = /^snmp-agent community (read|write)\b/.exec(s))) community(m[1] === "write", false);
        else if (/^snmp-agent usm-user v3 \S/.test(s)) v3++;
        else if ((m = /^info-center loghost (?:vpn-instance \S+ )?(\S+\.\S+|[0-9a-f]*:[0-9a-f:]+)/i.exec(s))) logs(m[1]);
        else if (s === "undo info-center enable") off("Logging is switched off");
        else address(s);
      }
      function netgear(s) {
        let m;
        if ((m = /^! Firmware Version: (\S+)/.exec(s))) ver(m[1]);
        else if ((m = /^! Model: (\S+)/.exec(s))) F.fact("Model", m[1], "the first lines");
        else if ((m = /^! System Name: (\S+)/.exec(s))) machine(m[1]);
        else if (s[0] === "!") return;
        else if ((m = /^username ("[^"]*"|\S+)/.exec(s))) person(m[1], "");
        else if ((m = /^snmp community ("[^"]*"|\S+) (.*)$/.exec(s))) community(/\brw$/.test(m[2]), /\b0\.0\.0\.0 mask 0\.0\.0\.0\b/.test(m[2]));
        else if (/^snmp user \S/.test(s)) v3++;
        else address(s);
      }
      // https://static.tp-link.com/2020/202008/20200821/1910012862_T1600G%20Series_CLI.pdf
      function tplink(s) {
        let m;
        if ((m = /^!\s+Software Version\s+- (.+)$/.exec(s))) ver(m[1]);
        else if ((m = /^!\s+Hardware Version\s+- (.+)$/.exec(s))) F.fact("Model", m[1], "the first lines");
        else if (s[0] === "!" || s[0] === "#") return;
        else if ((m = /^hostname ("[^"]*"|\S+)/.exec(s))) machine(m[1]);
        else if ((m = /^user name (\S+)(?: privilege (\S+))?/.exec(s))) person(m[1], !m[2] ? "" : m[2] === "admin" ? "full rights (privilege admin)" : "privilege " + m[2]);
        else if (s === "telnet enable") telnet = true;
        else if (s === "ip http server") http = true;
        else if ((m = /^snmp-server community \S+ (read-only|read-write)\b/.exec(s))) community(m[1] === "read-write", false);
        else if (/^snmp-server user \S/.test(s)) v3++;
        else if ((m = /^logging host index \d+ (\S+)/.exec(s))) logs(m[1]);
        else address(s);
      }
      const one = { nxos, aoscx, aoss, comware, netgear, tplink }[os];
      function line(raw) {
        let s = raw.trim();
        if (!s) return;
        F.records++;
        if (os === "nxos" && s[0] === "!") return nxosAbout(s.replace(/^!\s*/, ""));
        if (os === "nxos" && /^(?:NXOS:|system:|cisco Nexus|Device name:|Kernel uptime)/i.test(s)) return nxosAbout(s);
        one(s, raw[0] === " ");
      }
      function end() {
        if (applet) endApplet();
        for (const [name, p] of people) F.row(p.kind, `${p.kind === "users" ? "Network access account " : ""}${name}${p.about.length ? ": " + p.about.join(", ") : ""}`, "", "the settings");
        if (version) F.row("firmware", OS_NAMES[os] + " " + version, "", "the version");
        if (telnet) F.row("other", "Telnet is on, and everything typed over it crosses the network without encryption", "", "the settings");
        if (http) F.row("other", "The web page of the device answers over plain HTTP, without encryption", "", "the settings");
        if (communities) F.row("other", `SNMP version 1 or 2c is on (${count(communities)} set up${writable ? `, ${count(writable)} of them able to change settings` : ""})${v3 ? ", beside version 3 users" : ", and no version 3 user is set"}`,
          open ? "The settings let every address use a community string that can change them." : "", "the settings");
      }
      return { line, end };
    }

    // ---- pfSense: Product-Info.txt of the status output (the rest of it that is read is config-sanitized.xml)
    // https://github.com/pfsense/pfsense/blob/master/src/usr/local/pfSense/include/www/status_output.inc
    function pfinfo(F) {
      function line(raw) {
        const m = /^([A-Za-z][\w +-]{0,40}?):\s+(\S.*)$/.exec(raw.trim());
        if (!m) return;
        F.records++;
        const k = m[1], v = m[2];
        if (k === "Product Name") F.fact("Model", v, "Product-Info.txt");
        else if (k === "Platform") F.fact("Platform", v, "Product-Info.txt");
        else if (k === "Serial") F.fact("Serial number", partly(v), "Product-Info.txt");
        else if (/ version$/.test(k)) { F.fact("Version", `${k.slice(0, -8)} ${v}`, "Product-Info.txt"); F.row("firmware", `${k.slice(0, -8)} ${v}`, "", "Product-Info.txt"); }
      }
      return { line, end() {} };
    }

    // ---- MikroTik: what /export writes
    function mikrotik(F) {
      let menu = "", held = "", version = "";
      const pairs = (s) => { const o = {}; for (const m of s.matchAll(/([\w.-]+)=("(?:[^"\\]|\\.)*"|[^\s\]]*)/g)) o[m[1]] = m[2].replace(/^"([\s\S]*)"$/, "$1").replace(/\\r\\n/g, "; ").replace(/\\(["\\$])/g, "$1"); return o; };
      // Updating a name service with "fetch" is ordinary. Fetching from a bare internet address, or running what came, is not.
      const scripty = (s) => /\/user add|\/ip socks|\/ip proxy|\/ppp secret add/i.test(s) || (/\bfetch\b/i.test(s) && (addresses(s).length > 0 || /\/import\b/.test(s)));
      function line(raw) {
        if (held) raw = held + raw.replace(/^\s+/, "");
        held = "";
        if (/\\$/.test(raw) && raw.length < MOST.value) { held = raw.slice(0, -1); return; }
        const s = raw.trim();
        let m;
        if (s[0] === "#") {
          if ((m = /by RouterOS (\S+)/.exec(s))) { version = m[1]; F.fact("Version", "RouterOS " + m[1], "the first lines"); }
          if ((m = /^# model = (.*)$/.exec(s))) F.fact("Model", m[1], "the first lines");
          if ((m = /^# serial number = (.*)$/.exec(s))) F.fact("Serial number", partly(m[1]), "the first lines");
          return;
        }
        let rest = s;
        if (s[0] === "/") {
          const at = s.search(/\s(?:add|set)\b/);
          menu = at < 0 ? s : s.slice(0, at);
          rest = at < 0 ? "" : s.slice(at + 1);
        }
        const verb = /^(add|set)\b\s*(.*)$/.exec(rest);
        if (!verb) return;
        F.records++;
        const o = pairs(verb[2]), off = o.disabled === "yes", from = menu;
        for (const [k, v] of Object.entries(o)) if (!SECRET_NAME.test(k) && !/^(?:comment|source|on-event|version)$/.test(k)) F.ips(v, /connect-to|endpoint-address|sa-dst/.test(k) ? "VPN peer" : /remote/.test(k) ? "Log server" : menu === "/ip dns" ? "DNS server" : "");
        // Whether what comes in by the rule's interfaces can be from the internet. "!" means every other one.
        const way = o["in-interface-list"] || o["in-interface"] || "";
        const inward = way[0] === "!" ? /wan|ether1|pppoe/i.test(way) : /^(?:lan|bridge)/i.test(way);
        if (menu === "/system identity") host(F, o.name, from);
        else if (menu === "/user" && verb[1] === "add") F.row("admins", `${o.name}: group ${o.group || "not said"}${o.address ? ", may sign in from " + o.address : ", may sign in from any address"}${off ? ", switched off" : ""}`, !off && o.name === "ops" && o.group === "full" ? "CERT Polska names a full account called ops in attacks on RouterOS. Check who made it." : "", from);
        else if (menu === "/ppp secret" && verb[1] === "add") F.row("users", `VPN account ${o.name}${o.service ? " for " + o.service : ""}${o.profile ? ", profile " + o.profile : ""}${off ? ", switched off" : ""}`, "", from);
        else if (menu === "/ip socks" && o.enabled === "yes") F.row("other", `The SOCKS proxy is on${o.port ? ", port " + o.port : ""}`, "A SOCKS proxy lets others send their traffic through the router. MikroTik has warned that intruders switch it on.", from);
        else if (menu === "/ip proxy" && o.enabled === "yes") F.row("other", `The web proxy is on${o.port ? ", port " + o.port : ""}`, "", from);
        else if (/^\/interface (?:l2tp|pptp|sstp|ovpn)-client$/.test(menu) && verb[1] === "add") F.row("vpn", `The router calls out to ${o["connect-to"]} as ${o.name}${off ? ", switched off" : ""}`, !off && o.name === "lvpn" ? "A tunnel called lvpn is a known mark of the Meris network of taken-over routers." : "", from);
        else if (menu === "/system scheduler") F.row("scripts", `Scheduled task ${o.name}${o.interval ? " every " + o.interval : ""}${off ? ", switched off" : ""}: ${o["on-event"] || ""}`, !off && scripty(o["on-event"] || "") ? "By itself it fetches from another computer, makes accounts or turns on a proxy." : "", from);
        else if (menu === "/system script") F.row("scripts", `Script ${o.name}${off ? ", switched off" : ""}: ${o.source || ""}`, !off && scripty(o.source || "") ? "It fetches from another computer, makes accounts or turns on a proxy." : "", from);
        else if (menu === "/ip firewall nat" && o.action === "dst-nat") {
          const n = risky(o["to-ports"] || o["dst-port"]);
          F.row("forwards", `${o["dst-address"] || o["in-interface-list"] || o["in-interface"] || "any address"}${o["dst-port"] ? " port " + o["dst-port"] : ""} goes to ${o["to-addresses"] || "?"}${o["to-ports"] ? " port " + o["to-ports"] : ""}${off ? ", switched off" : ""}`, n && !off && !inward && !o["src-address"] && !o["src-address-list"] ? `${RISKY[n]} on a machine inside can be reached from the internet.` : "", from);
        } else if (menu === "/ip firewall filter" && o.chain === "input" && o.action === "accept" && o["dst-port"]) {
          const ports = o["dst-port"].split(","), ways = ports.filter((p) => /^(?:21|22|23|80|443|1080|5678|8291|8728|8729)$/.test(p));
          const wide = !o["src-address"] && !o["src-address-list"] && (way[0] === "!" ? !inward : /wan|ether1/i.test((o["in-interface-list"] || "") + (o["in-interface"] || "") || "wan"));
          if (ways.length) F.row("pages", `The router accepts port ${o["dst-port"]}${o["src-address"] ? " from " + o["src-address"] : ""}${off ? ", switched off" : ""}`, wide && !off && ports.some((p) => /^(?:23|80|1080|5678|8291)$/.test(p)) ? "A way of signing in to the router, or a proxy, is open to the internet." : "", from);
        } else if (menu === "/ip dns" && o.servers) F.row("servers", "DNS servers " + o.servers, "", from);
        else if (/^\/system logging action$/.test(menu) && o.remote) F.row("servers", "Logs are sent to " + o.remote, "", from);
      }
      function end() {
        // https://mikrotik.com/supportsec/winbox-vulnerability (6.29 to 6.42 affected, fixed in 6.40.8 and 6.42.1)
        if (version) F.row("firmware", "RouterOS " + version, inside(version, "6.29", "6.40.8") || inside(version, "6.41", "6.42.1") ? listed("RouterOS " + version, "CVE-2018-14847", "on the Winbox vulnerability") : "", "the first lines");
      }
      return { line, end };
    }

    // ---- settings written as one path a line ("set a b c") or in braces: Junos (Juniper SRX), EdgeOS and VyOS (also
    // UniFi's config.boot and config.gateway.json), Palo Alto's set form, Check Point Gaia's clish and Zyxel.
    const wordsOf = (s) => [...s.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+)/g)].map((m) => (m[1] !== undefined ? m[1].replace(/\\(.)/g, "$1") : m[2] !== undefined ? m[2] : m[3]));
    // A task that runs by itself is worth a look when it runs from a folder anyone can write to, or calls out.
    const oddTask = (whole, s = unlocked(whole)) => /(?:^|[\s"'=])\/(?:tmp|var\/tmp|dev\/shm)\//.test(s) || (/\b(?:curl|wget|fetch|nc|tftp|scp|ftp)\b|https?:\/\/|file copy/i.test(s) && addresses(s).length > 0);
    function jsonLines(value, path, out, depth) {
      if (out.length > 100000 || depth > 20) return;
      if (value === null || typeof value !== "object") { out.push(["set", ...path, ...(value === null || value === "" ? [] : [String(value)])]); return; }
      if (Array.isArray(value)) { for (const v of value) jsonLines(v, path, out, depth + 1); return; }
      const keys = Object.keys(value);
      if (!keys.length && path.length) out.push(["set", ...path]);
      for (const k of keys) jsonLines(value[k], [...path, k], out, depth + 1);
    }
    function paths(F, os) {
      const stack = [], rules = new Map(), tasks = new Map();
      let held = "", json = null, comment = false;
      // Gathers the words said about one numbered or named thing over many lines.
      const of = (map, key, first) => { let o = map.get(key); if (!o) { if (map.size >= 5000) return first(); map.set(key, o = first()); } return o; };
      const add = (o, k, v) => { if (v !== undefined && (o[k] = o[k] || []).length < 40) o[k].push(v); };
      const users = new Map(), policies = new Map(), pools = new Map(), servers = new Set();
      // Junos keeps a switched-off part in the file, and can say so long after it, so its statements wait for the end.
      const inactive = new Set(), later = [];
      const SEP = "\u0000", sleeps = (w) => { if (inactive.size < 5000) inactive.add(w.join(SEP)); };
      // How many words of a statement name the part of it that is switched off.
      const depthOf = (w) => { if (inactive.size) for (let i = 1; i <= Math.min(w.length, 40); i++) if (inactive.has(w.slice(0, i).join(SEP))) return i; return Infinity; };
      const OFF = ", switched off";
      const server = (what, address) => { if (address && !servers.has(what + address) && servers.size < 200) { servers.add(what + address); F.row("servers", `${what} ${address}`, "", "the settings"); F.ips(address, what === "Logs are sent to" ? "Log server" : "DNS server"); } };
      const cron = (name, what) => { if (what) add(of(tasks, name, () => ({})), "what", what); };
      function junos(w, depth) {
        const [a, b, c, d] = w, off = depth !== Infinity;
        if (a === "version") { if (!off) F.fact("Version", "Junos " + b, "the settings"); }
        else if (a === "system" && b === "host-name") { if (!off) host(F, c, "set system host-name"); }
        else if (a === "system" && b === "login" && c === "user") {
          if (off && depth > 4) return;
          const u = of(users, d, () => ({ kind: "admins" }));
          if (off) u.off = 1;
          if (w[4] === "class") u.level = "class " + w[5];
        } else if (a === "system" && b === "root-authentication") { if (!off) of(users, "root", () => ({ kind: "admins", level: "the built-in root account" })); }
        else if (a === "system" && b === "services" && c === "web-management" && w[4] === "interface") F.row("pages", `Web sign-in (${d}) on ${w[5]}${off ? OFF : ""}`, "", "system services web-management");
        else if (a === "system" && b === "name-server") { if (!off) server("DNS server", c); }
        else if (a === "system" && b === "syslog" && c === "host") { if (!off) server("Logs are sent to", d); }
        else if (a === "system" && b === "scripts" && w[4] === "file") cron(w[5] + (off ? OFF : ""), `${c} script`);
        else if (a === "event-options" && b === "policy") { const i = w.indexOf("commands"); if (i > 0) for (const x of w.slice(i + 1)) if (x !== "[" && x !== "]") cron("event policy " + c + (off ? OFF : ""), x); }
        else if (a === "security" && b === "zones" && c === "security-zone" && OUT_ZONE.test(d)) {
          const i = w.indexOf("system-services");
          if (i > 0 && /^(?:https?|telnet|ssh|all)$/.test(w[i + 1]) && w[i + 2] !== "except") F.row("pages", `The firewall itself answers ${w[i + 1] === "all" ? "every service" : w[i + 1]} in the zone ${d}${off ? OFF : ""}`, off ? "" : "A way of signing in to the firewall itself is open to the internet.", "security zones");
        } else if (a === "security" && b === "policies" && c === "from-zone" && w[4] === "to-zone" && w[6] === "policy") {
          // Part of a rule switched off (one address, say) is left out. The rule itself switched off stays, marked.
          if (off && depth > 8) return;
          const p = of(policies, [d, w[5], w[7]].join(" "), () => ({ from: d, to: w[5], name: w[7] }));
          if (off) p.off = 1;
          if (w[8] === "match") for (const x of w.slice(10)) if (x !== "[" && x !== "]") add(p, w[9], x);
          if (w[8] === "then" && /^(?:permit|deny|reject)$/.test(w[9])) p.action = w[9];
        } else if (a === "security" && b === "nat" && c === "destination") {
          if (off && depth > (d === "rule-set" ? 7 : 5)) return;
          if (d === "pool" && w[5] === "address") { const p = of(pools, w[4], () => ({})); if (w[6] === "port") p.port = w[7]; else p.address = w[6]; }
          if (d === "rule-set" && w[5] === "rule") {
            const r = of(rules, "dst " + w[4] + " " + w[6], () => ({ nat: 1, name: w[6] }));
            if (off) r.off = 1;
            if (w[7] === "match" && w[8] === "destination-address") r.at = w[9];
            if (w[7] === "match" && w[8] === "destination-port") r.port = w[9];
            if (w[7] === "match" && w[8] === "source-address" && w[9] !== "0.0.0.0/0") r.source = w[9];
            if (w[7] === "then" && w[9] === "pool") r.pool = w[10];
          }
          F.ips(w.join(" "));
        } else if (a === "security" && b === "ike" && c === "gateway") { if (w[4] === "address") { F.row("vpn", `VPN to ${w[5]} (${d})${off ? OFF : ""}`, "", "security ike gateway"); F.ips(w[5], "VPN peer"); } }
      }
      function edge(w) {
        const [a, b, c, d] = w;
        if (a === "system" && b === "host-name") host(F, c, "system host-name");
        else if (a === "system" && b === "login" && c === "user") { const u = of(users, d, () => ({ kind: "admins" })); if (w[4] === "level") u.level = "level " + w[5]; }
        else if (a === "system" && b === "name-server") server("DNS server", c);
        else if (a === "service" && b === "dns" && c === "forwarding" && d === "name-server") server("DNS server", w[4]);
        else if (a === "system" && b === "syslog" && c === "host") server("Logs are sent to", d);
        else if (a === "system" && b === "task-scheduler" && c === "task") { if (w[4] === "executable") cron(d, (w[5] === "path" ? "" : "with ") + w[6]); else if (w[4] === "disable") of(tasks, d, () => ({})).off = 1; }
        else if (a === "service" && (b === "socks" || b === "webproxy") && c) of(rules, "proxy " + b, () => ({ proxy: b }));
        else if (a === "vpn" && w.includes("local-users") && w[w.indexOf("local-users") + 1] === "username") of(users, w[w.indexOf("local-users") + 2], () => ({ kind: "users", level: "VPN account for " + b }));
        else if (a === "vpn" && b === "ipsec" && c === "site-to-site" && d === "peer") of(rules, "peer " + w[4], () => ({ peer: w[4] }));
        else if (a === "interfaces" && w[3] === "server-address" || a === "interfaces" && /^(?:openvpn|pptp-client|l2tp-client)$/.test(b) && d === "remote-host") { F.row("vpn", `The router calls out to ${w[w.length - 1]} on ${c}`, "", "interfaces"); F.ips(w[w.length - 1], "VPN peer"); }
        else if (a === "port-forward" && b === "rule") {
          const r = of(rules, "pf " + c, () => ({ nat: 1, name: "port forward " + c }));
          if (d === "original-port") r.port = w[4];
          if (d === "disable") r.off = 1;
          if (d === "forward-to" && w[4] === "address") r.to = w[5];
          if (d === "forward-to" && w[4] === "port") r.toPort = w[5];
        } else if ((a === "service" && b === "nat" && c === "rule") || (a === "nat" && b === "destination" && c === "rule")) {
          const rest = w.slice(4), r = of(rules, "nat " + d, () => ({ nat: 1, name: "NAT rule " + d }));
          if (a === "nat" || (rest[0] === "type" && rest[1] === "destination")) r.dest = 1;
          if (rest[0] === "destination" && rest[1] === "port") r.port = rest[2];
          if (rest[0] === "destination" && rest[1] === "address") r.at = rest[2];
          if (rest[0] === "source" && (rest[1] === "address" || rest[1] === "group")) r.source = rest[rest.length - 1];
          if (/^(?:inside-address|translation)$/.test(rest[0]) && rest[1] === "address") r.to = rest[2];
          if (/^(?:inside-address|translation)$/.test(rest[0]) && rest[1] === "port") r.toPort = rest[2];
          if (rest[0] === "disable") r.off = 1;
        } else if (a === "firewall" && b === "name" && d === "rule" && /(?:^|[_-])(?:local|self)$/i.test(c) && /wan|internet|outside/i.test(c)) {
          const r = of(rules, "local " + c + " " + w[4], () => ({ local: 1, name: c + " rule " + w[4] })), rest = w.slice(5);
          if (rest[0] === "action") r.action = rest[1];
          if (rest[0] === "destination" && rest[1] === "port") r.port = rest[2];
          if (rest[0] === "source") r.source = 1;
          if (rest[0] === "state") r.state = 1;
          if (rest[0] === "disable") r.off = 1;
        }
      }
      function pan(w) {
        const i = w.findIndex((x) => x === "deviceconfig" || x === "mgt-config" || x === "rulebase");
        if (i < 0) return;
        const v = w.slice(i);
        if (v[0] === "deviceconfig" && v[1] === "system") {
          if (v[2] === "hostname") host(F, v[3], "deviceconfig system");
          if (v[2] === "dns-setting" && v[3] === "servers") server("DNS server", v[5]);
        } else if (v[0] === "mgt-config" && v[1] === "users") {
          const u = of(users, v[2], () => ({ kind: "admins" }));
          if (v[3] === "permissions") u.level = v.slice(5).join(" ");
        } else if (v[0] === "rulebase" && v[1] === "security" && v[2] === "rules") {
          const p = of(policies, "pan " + v[3], () => ({ name: v[3], pan: 1 }));
          if (/^(?:from|to|source|destination|application|service)$/.test(v[4])) for (const x of v.slice(5)) if (x !== "[" && x !== "]") add(p, v[4], x);
          if (v[4] === "action") p.action = v[5];
          if (v[4] === "disabled") p.off = v[5] === "yes" ? 1 : 0;
        }
      }
      function gaia(w, raw) {
        const [a, b, c, d] = w;
        if (a === "set" && b === "hostname") host(F, c, "set hostname");
        else if ((a === "set" || a === "add") && b === "user") {
          const u = of(users, c, () => ({ kind: "admins" }));
          if (d === "uid") u.level = "user number " + w[4];
          if (d === "shell") u.shell = w[4];
        } else if (a === "add" && b === "rba" && c === "user") { const u = of(users, d, () => ({ kind: "admins" })); if (w[4] === "roles") u.level = "roles " + w[5]; }
        else if (a === "add" && b === "allowed-client") F.row("pages", `Addresses that may sign in to the machine: ${w.slice(2).join(" ")}`, "", "add allowed-client");
        else if (a === "set" && b === "dns" && /^(?:primary|secondary|tertiary)$/.test(c)) server("DNS server", d);
        else if (a === "add" && b === "syslog" && c === "log-remote-address") server("Logs are sent to", d);
        else if ((a === "add" || a === "set") && b === "cron" && c === "job") { const i = w.indexOf("command"); if (i > 0) cron(d, w[i + 1]); }
      }
      function zyxel(w) {
        if (w[0] === "hostname") host(F, w[1], "hostname");
        else if (w[0] === "username") { const i = w.indexOf("user-type"); if (i > 0) of(users, w[1], () => ({ kind: w[i + 1] === "admin" ? "admins" : "users", level: "type " + w[i + 1] })); } else if (w[0] === "ip" && w[1] === "virtual-server") {
          const at = (k) => (w.indexOf(k) > 0 ? w[w.indexOf(k) + 1] : "");
          of(rules, "vs " + w[2], () => ({ nat: 1, name: w[2], at: at("original-ip"), to: at("map-to"), port: at("original-port"), toPort: at("mapped-port"), source: at("source-ip") }));
          if (w.includes("deactivate")) rules.get("vs " + w[2]) && (rules.get("vs " + w[2]).off = 1);
        }
      }
      function take(w, raw) {
        F.records++;
        if (os === "junos") { if (later.length < MOST.lines) later.push(w[0] === "set" ? w.slice(1) : w); }
        else if (os === "edgeos") edge(w[0] === "set" ? w.slice(1) : w);
        else if (os === "panset") pan(w);
        else if (os === "gaia") gaia(w, raw);
        else zyxel(w);
      }
      function line(raw) {
        if (json !== null) { if (json.length < MOST.value * 100) json += raw + "\n"; return; }
        let s = raw.trim();
        if (!F.records && !stack.length && s === "{" && os === "edgeos") { json = "{\n"; return; }
        if (comment) { if (s.includes("*/")) comment = false; return; }
        if (s.startsWith("/*")) { if (!s.includes("*/")) comment = true; return; }
        if (held) s = held + " " + s;
        held = "";
        if ((s.split("\"").length - (s.split("\\\"").length)) % 2 && s.length < MOST.value) { held = s; return; }
        if (s[0] === "#") {
          const m = /^# Configuration of (\S+)/.exec(s);
          if (m && os === "gaia") host(F, m[1], "the first lines");
          const v = /^## Last (?:commit|changed): (\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d) (\S+)(?: by (\S+))?/.exec(s);
          if (v) F.event(time(v[1], +v[2], v[3], v[4], v[5], v[6]), "device-config", "Settings were last committed", v[8] || "", "", zoneNote(v[7]), "low", "the top of the settings");
          return;
        }
        if (!s) return;
        if (/^(?:set|add|username|hostname|ip) /.test(s) && !stack.length && !s.endsWith("{")) return take(wordsOf(s.replace(/;$/, "")), s);
        if (os === "junos" && !stack.length && /^deactivate /.test(s)) return sleeps(wordsOf(s.replace(/;$/, "")).slice(1));
        if (os !== "junos" && os !== "edgeos") return;
        s = s.replace(/;\s*##[^"]*$/, ";");
        const marks = /^(?:(?:inactive|protect|replace):\s*)+/.exec(s), asleep = !!marks && marks[0].includes("inactive:");
        if (marks) s = s.slice(marks[0].length);
        if (s.endsWith("{")) { if (stack.length < 30) { stack.push(wordsOf(s.slice(0, -1))); if (asleep) sleeps([].concat(...stack)); } }
        else if (s === "}") stack.pop();
        else { const w = wordsOf(s.replace(/;$/, "")); if (w.length) { const all = [].concat(...stack, w); if (asleep) sleeps(all); take(all, s); } }
      }
      function end() {
        if (json !== null) {
          let data;
          try { data = JSON.parse(json); } catch (e) { F.note("This file of settings in JSON is damaged or cut short, so it was not read."); return; }
          const out = [];
          jsonLines(data, [], out, 0);
          for (const w of out) take(w, "");
        }
        for (const w of later) junos(w, depthOf(w));
        for (const [name, u] of users) F.row(u.kind, `${name}${u.level ? ": " + u.level : ""}${u.shell ? ", shell " + u.shell : ""}${u.off ? OFF : ""}`, "", "the settings");
        for (const [name, t] of tasks) {
          const what = (t.what || []).join("; "), off = t.off || name.endsWith(OFF);
          F.row("scripts", `${name}${t.off ? OFF : ""}: ${what}`, !off && oddTask(what) ? "By itself it runs something from a temporary folder or talks to another computer." : "", "the settings");
          F.ips(what, "Named in a task");
        }
        for (const p of policies.values()) {
          const has = (k, v) => !!(p[k] && p[k].includes(v));
          if (p.action !== (p.pan ? "allow" : "permit")) continue;
          const from = p.pan ? (p.from || []).find((z) => OUT_ZONE.test(z)) : OUT_ZONE.test(p.from) ? p.from : "";
          if (!from) continue;
          const src = p.pan ? p.source : p["source-address"], dst = p.pan ? p.destination : p["destination-address"], apps = p.application || [];
          const any = has(p.pan ? "source" : "source-address", "any"), all = any && has(p.pan ? "destination" : "destination-address", "any") && (p.pan ? has("application", "any") && has("service", "any") : has("application", "any"));
          const bad = apps.find((x) => /^(?:junos-)?(?:ms-rdp|rdp|smb|telnet|vnc|ms-ds-smb)(?:-\w+)?$/i.test(x));
          F.row("rules", `Rule ${p.name}${p.off ? OFF : ""}: from ${from} (${(src || []).join(", ")}) to ${p.pan ? (p.to || []).join(", ") : p.to} (${(dst || []).join(", ")}), ${apps.join(", ")}`,
            p.off ? "" : all ? "It lets anything from anywhere on the internet through to any address and port." : any && bad ? `It lets anyone on the internet use ${bad}.` : "", "the security rules");
        }
        for (const r of rules.values()) {
          if (r.proxy) F.row("other", `The ${r.proxy === "socks" ? "SOCKS proxy" : "web proxy"} is on`, "", "service " + r.proxy);
          else if (r.peer) { F.row("vpn", `VPN to ${r.peer}`, "", "vpn ipsec"); F.ips(r.peer, "VPN peer"); }
          else if (r.local) {
            const ways = String(r.port || "").split(",").filter((p) => /^(?:22|23|80|443|ssh|telnet|http|https)$/.test(p));
            if (r.action === "accept" && ways.length) F.row("pages", `${r.name} accepts port ${r.port} from the internet side${r.off ? OFF : ""}`, !r.off && !r.source && !r.state ? "A way of signing in to the router is open to the internet." : "", "firewall name");
          } else if (r.nat && (r.dest !== undefined || !/^NAT rule/.test(r.name))) {
            const pool = r.pool && pools.get(r.pool), to = r.to || (pool && pool.address) || "?", port = r.toPort || (pool && pool.port) || r.port;
            const n = risky(port);
            F.row("forwards", `${r.name}: ${r.at || "the public address"}${r.port ? " port " + r.port : ""} goes to ${to}${port ? " port " + port : ""}${r.off ? ", switched off" : ""}`, n && !r.off && !r.source ? `${RISKY[n]} on a machine inside can be reached from the internet.` : "", "the port forwards");
            if (r.at) F.ips(r.at, "Public address of the firewall");
          }
        }
      }
      return { line, end };
    }
    // Which of those a file is, from its first part.
    function pathsKind(s) {
      const many = (rx) => (s.match(rx) || []).length >= 3;
      const rancid = /^#\s?RANCID-CONTENT-TYPE: (juniper|paloalto)/m.exec(s);
      if (rancid && /^set /m.test(s)) return rancid[1] === "juniper" ? "junos" : "panset";
      if (/^# Language version: \S+/m.test(s) && /^set /m.test(s) || many(/^(?:set|add) (?:installer|clienv|allowed-client|rba|expert-password-hash|snmp agent)\b/gm)) return "gaia";
      if (/^set (?:deviceconfig system|mgt-config users|rulebase security rules) /m.test(s) && many(/^set /gm)) return "panset";
      if (many(/^set (?:interfaces ethernet eth\d|firewall name |service (?:gui|nat|dns) |system login user \S+ (?:level|authentication (?:encrypted|plaintext)-password))/gm)) return "edgeos";
      if (/^set version \d+\.\d+[A-Z]/m.test(s) && many(/^set (?:system|interfaces|security|snmp|routing-options) /gm) || many(/^set (?:security (?:policies|zones|nat|ike|ipsec) |system (?:root-authentication|services) |interfaces (?:ge|xe|fe|reth)-?\d)/gm) || /^set system host-name /m.test(s) && many(/^set (?:security|policy-options|routing-options|routing-instances|protocols|firewall family|forwarding-options|system syslog|system login) /gm)) return "junos";
      if (/^\s*(?:interfaces|service|system|firewall) \{\s*$/m.test(s)) {
        if (/^\s*ethernet eth\d+ \{/m.test(s)) return "edgeos";
        if (/^\s*host-name [^\s;]+;/m.test(s) && /^system \{/m.test(s)) return "junos";
      }
      if (/^\{\s*"(?:firewall|service|interfaces|system|vpn|protocols|port-forward)"\s*:\s*\{/.test(s) && /"eth\d+"\s*:|"vif"\s*:|"nat"\s*:\s*\{\s*"rule"|"WAN_[A-Z]+"\s*:/.test(s)) return "edgeos";
      if (/^username \S+ (?:.*\s)?user-type \S+/m.test(s) && /^(?:interface ge\d|secure-policy|ip virtual-server|address-object)/m.test(s)) return "zyxel";
      return "";
    }

    // ---- SonicWall: the Tech Support Report, of which only named facts are read
    function tsr(F) {
      let version = "";
      function line(raw) {
        const m = /^\s*(Model|Product Name|Serial Number|Firmware Version|ROM Version|System Name|Firewall Name|Up ?time|System Up ?Time)\s*[:=]\s*(.+?)\s*$/i.exec(raw);
        F.records++;
        if (!m) return;
        const k = m[1].toLowerCase(), v = m[2];
        if (/model|product/.test(k)) F.fact("Model", v, "the report");
        else if (/serial/.test(k)) F.fact("Serial number", partly(v), "the report");
        else if (k === "firmware version") { version = (/\d+\.\d+\.\d+(?:\.\d+)?(?:-\w+)?/.exec(v) || [""])[0]; F.fact("Version", v, "the report"); }
        else if (/name/.test(k)) host(F, v, "the report");
        else if (/up/.test(k)) F.fact("Uptime", v, "the report");
      }
      function end() {
        sonicVersion(F, version);
        F.note("Only the facts at the top of a SonicWall Tech Support Report are read, as its layout is not published. Open the file to look through it, or add the settings export (.exp).");
      }
      return { line, end };
    }
    // https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2024-0015 (7.0.1-5035 and older are affected)
    function sonicVersion(F, v) {
      if (!v) return;
      // The advisory's last open version of each generation. Versions are compared number by number.
      const last = { 5: "5.9.2.14-12o", 6: "6.5.4.14-109n", 7: "7.0.1-5035" }[parseInt(v, 10)];
      F.row("firmware", "SonicOS " + v, last && !older(last, v.replace(/^(7\..*?)[a-z]+$/i, "$1")) ? listed("SonicOS " + v, "CVE-2024-40766", "SNWLID-2024-0015") + " SonicWall also advises new passwords for local VPN users, above all those brought over from an older firewall." : "", "the version");
    }

    // ---- SonicWall settings export: base64 of name=value&name=value
    const EXP_HEAD = /^(?:buildNum|shortProdName|serialNumber|addrObjId_\d+|svcObjId_\d+|policyAction_\d+|zoneObjId_\d+|iface_name_\d+|prefs\w+|userObjId_\d+)=/;
    const B64 = /^[A-Za-z0-9+\/=\s&]+$/;
    function expText(text) {
      let s = text.replace(/^\uFEFF/, "").trim();
      if (EXP_HEAD.test(s)) return s;
      if (!B64.test(s.slice(0, 4096))) return "";
      s = s.replace(/[\s&]+/g, "");
      try {
        const raw = atob(s.slice(0, s.length - (s.length % 4)));
        return EXP_HEAD.test(raw) ? raw : "";
      } catch (e) { return ""; }
    }
    function expPairs(text) {
      const keys = new Map();
      for (const part of text.split(/[&\r\n]+/)) {
        const at = part.indexOf("=");
        if (at < 1 || keys.size >= 300000) continue;
        let v = part.slice(at + 1, at + 1 + MOST.line);
        try { v = decodeURIComponent(v.replace(/\+/g, " ")); } catch (e) { /* as written */ }
        keys.set(part.slice(0, at), v);
      }
      return keys;
    }
    // Only these settings' values are ever shown. The export holds passwords under many names.
    const EXP_SHOWN = /^(?:buildNum|shortProdName|firewallName|userObjId|userObjComment|userObjTimeCreated|userObjTimeUpdated|userGroupObjId|userGroupObjComment|addrObjId|addrObjIp\d|addrObjZone|addrObjType|svcObjId|svcObjPort\d|zoneObjId|iface_name|iface_lan_ip|iface_static_ip|policyAction|policySrcZone|policyDstZone|policySrcNet|policyDstNet|policyDstSvc|policyEnabled|policyComment|policyName|natPolicyOrigSrc|natPolicyOrigDst|natPolicyOrigSvc|natPolicyTransDst|natPolicyTransSvc|natPolicyEnabled|syslogServerName|syslogServerPort|vpnPolicyName|vpnPolicyGwAddr|sslvpnSvcPort|sslvpnWebMgmt|sslvpnSshMgmt)(?:V6)?(?:_\d+)*$/;
    const expShown = (k, v) => (k === "serialNumber" ? partly(v) : EXP_SHOWN.test(k) ? v : v === "" || /^\d{1,6}$/.test(v) || /^(?:on|off|true|false)$/i.test(v) ? v : HID);
    function exp(F, text) {
      const keys = expPairs(text), get = (k) => keys.get(k) || "";
      F.records = keys.size;
      F.fact("Model", get("shortProdName"), "shortProdName");
      F.fact("Version", get("buildNum") && "SonicOS " + get("buildNum"), "buildNum");
      F.fact("Serial number", partly(get("serialNumber")), "serialNumber");
      host(F, get("firewallName"), "firewallName");
      for (const [k, v] of keys) {
        let m;
        if ((m = /^userObjId_(\d+)$/.exec(k)) && v) {
          const comment = get("userObjComment_" + m[1]), made = +get("userObjTimeCreated_" + m[1]), changed = +get("userObjTimeUpdated_" + m[1]);
          F.row("users", `Local user ${v}${comment ? " (" + comment + ")" : ""}`, "", "userObj settings");
          const good = (t) => (t > 631152000 && t < 4102444800 ? t : 0);
          F.event(good(made), "device-account", "A local user account was made", v, "", "The time comes from the settings export.", "low", "userObjTimeCreated_" + m[1]);
          if (good(changed) && changed - made > 86400) F.event(good(changed), "device-account-change", "A local user account was changed", v, "", "The time comes from the settings export.", "low", "userObjTimeUpdated_" + m[1]);
        } else if ((m = /^userGroupObjId_(\d+)$/.exec(k)) && v) F.row("users", "Group " + v, "", "userGroupObj settings");
        else if ((m = /^policyAction(V6)?_(\d+)$/.exec(k))) {
          const g = (n) => get("policy" + n + (m[1] || "") + "_" + m[2]), src = g("SrcZone"), dst = g("DstZone"), off = g("Enabled") === "0";
          if (v !== "2" || src !== "WAN" || dst === "WAN") continue;
          const any = !g("SrcNet"), service = g("DstSvc");
          let note = "";
          if (!off && any && !g("DstNet") && !service) note = "It lets anything from anywhere on the internet through to any address and port.";
          else if (!off && any && RISKY_NAME.test(service)) note = `It lets anyone on the internet use ${service}.`;
          F.row("rules", `From ${src} (${g("SrcNet") || "any"}) to ${dst} (${g("DstNet") || "any"}), ${service || "any service"}${off ? ", switched off" : ""}${g("Comment") ? ", " + g("Comment") : ""}`, note, "policy settings");
        } else if ((m = /^natPolicyOrigDst_(\d+)$/.exec(k))) {
          const to = get("natPolicyTransDst_" + m[1]), service = get("natPolicyOrigSvc_" + m[1]);
          const off = get("natPolicyEnabled_" + m[1]) === "0";
          if (to && to !== v) F.row("forwards", `${v || "any"}${service ? " for " + service : ""} goes to ${to}${off ? ", switched off" : ""}`, !off && RISKY_NAME.test(service) && !get("natPolicyOrigSrc_" + m[1]) ? `${service} on a machine inside is forwarded from outside.` : "", "natPolicy settings");
        } else if (/^syslogServerName(?:_\d+)?$/.test(k) && v) { F.row("servers", "Logs are sent to " + v, "", k); F.ips(v, "Log server"); }
        else if (/^vpnPolicyName_\d+$/.test(k) && v) F.row("vpn", "VPN policy " + v, "", k);
        else if (/^vpnPolicyGwAddr_\d+$/.test(k) && v) F.ips(v, "VPN peer");
        if (/^(?:addrObjIp\d|iface_(?:lan|static)_ip)_\d+$/.test(k)) F.ips(v);
      }
      sonicVersion(F, get("buildNum"));
      if (get("sslvpnSvcPort")) F.row("pages", "SSL VPN sign-in, port " + get("sslvpnSvcPort"), "", "sslvpnSvcPort");
    }

    // ---- a small XML reader, as a worker has none
    const ENT = { amp: "&", lt: "<", gt: ">", quot: "\"", apos: "'" };
    const unescape = (s) => (s.includes("&") ? s.replace(/&(amp|lt|gt|quot|apos|#\d{1,7}|#x[0-9a-f]{1,6});/gi, (all, e) => { if (e[0] !== "#") return ENT[e.toLowerCase()]; const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : +e.slice(1); return n < 0x110000 ? String.fromCodePoint(n) : all; }) : s);
    function xml(text) {
      const top = { n: "", a: "", c: [], t: "" }, stack = [top];
      let at = 0, made = 0, sound = true;
      while (at < text.length && made < 3000000) {
        let lt = text.indexOf("<", at);
        if (lt < 0) lt = text.length;
        if (lt > at) { const s = text.slice(at, lt).trim(); if (s) stack[stack.length - 1].t += unescape(s); }
        if (lt >= text.length) break;
        if (text.startsWith("<!--", lt)) { const end = text.indexOf("-->", lt + 4); at = end < 0 ? text.length : end + 3; continue; }
        if (text.startsWith("<![CDATA[", lt)) { const end = text.indexOf("]]>", lt + 9); stack[stack.length - 1].t += text.slice(lt + 9, end < 0 ? text.length : end); at = end < 0 ? text.length : end + 3; continue; }
        const gt = text.indexOf(">", lt + 1);
        if (gt < 0) { sound = false; break; }
        at = gt + 1;
        const tag = text.slice(lt + 1, gt);
        if (tag[0] === "?" || tag[0] === "!") continue;
        if (tag[0] === "/") {
          const name = tag.slice(1).trim();
          let i = stack.length - 1;
          while (i > 0 && stack[i].n !== name) i--;
          if (i > 0) stack.length = i; else sound = false;
          continue;
        }
        const m = /^([^\s\/]+)([\s\S]*?)(\/?)$/.exec(tag);
        if (!m) { sound = false; continue; }
        const node = { n: m[1], a: m[2].trim(), c: [], t: "" };
        stack[stack.length - 1].c.push(node);
        made++;
        if (!m[3] && stack.length < 100) stack.push(node);
      }
      return { top, sound: sound && stack.length === 1 };
    }
    const kids = (node, path) => {
      let list = node ? [node] : [];
      for (const name of path.split("/")) { const next = []; for (const x of list) for (const c of x.c) if (c.n === name || name === "*") next.push(c); list = next; }
      return list;
    };
    const kid = (node, path) => kids(node, path)[0];
    const val = (node, path) => { const x = path ? kid(node, path) : node; return x ? x.t.trim() : ""; };
    const attr = (node, name) => { const m = new RegExp("\\b" + name + "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)')").exec(node ? node.a : ""); return m ? unescape(m[1] !== undefined ? m[1] : m[2]) : ""; };
    const list = (node, path) => kids(node, path).map((x) => x.t.trim()).filter(Boolean);
    const walk = (node, do1, under) => { for (const c of node.c) { do1(c, under); walk(c, do1, under ? under + "/" + c.n : c.n); } };

    // The settings as XML again, with every secret's own element hidden.
    function xmlShown(node, out, depth, secret) {
      if (out.length > MOST.lines) return;
      const hide = secret || SECRET_NAME.test(node.n), pad = "  ".repeat(Math.min(depth, 40));
      const a = node.a.replace(/([\w:.-]+)(\s*=\s*)("[^"]*"|'[^']*')/g, (all, k, eq, v) => (SECRET_NAME.test(k) || hide ? k + eq + "\"" + HID + "\"" : all));
      const open = "<" + node.n + (a ? " " + a : "");
      const text = node.t.trim() ? (hide ? HID : hideLine(node.t.trim().replace(/-----BEGIN[\s\S]*/, HID))) : "";
      if (!node.c.length) return out.push(pad + (text ? open + ">" + cut(text, MOST.line) + "</" + node.n + ">" : open + "/>"));
      out.push(pad + open + ">");
      if (text) out.push(pad + "  " + cut(text, MOST.line));
      for (const c of node.c) xmlShown(c, out, depth + 1, hide);
      out.push(pad + "</" + node.n + ">");
    }

    function xmlSeen(F, doc) {
      walk(doc, (node, under) => {
        if (!node.t || SECRET_NAME.test(node.n) || /version|serial|descr|comment|uuid|oid|revision/i.test(node.n) || /(?:^|\/)revision(?:\/|$)/.test(under)) return;
        F.ips(node.t, /syslog|log-settings|remoteserver|ServerAddress/i.test(under + "/" + node.n) ? "Log server" : /dns/i.test(under + "/" + node.n) ? "DNS server" : /gateway|peer|ipsec/i.test(under + "/" + node.n) ? "VPN peer" : "");
      }, "");
    }

    // ---- pfSense and OPNsense: config.xml
    function pfsense(F, cfg) {
      const sys = kid(cfg, "system"), brand = cfg.n === "opnsense" ? "OPNsense" : "pfSense", BAD = /\/tmp\/|\b(?:curl|fetch|wget)\b.*https?:|\bnc\b\s|\bsh -c\b|base64|\b(?:python|perl|php) -[cre]\b/i;
      host(F, val(sys, "hostname"), "system, hostname");
      F.fact("Model", brand, "config.xml");
      F.fact("Settings format version", val(cfg, "version"), "config.xml");
      if (val(cfg, "version")) F.row("firmware", `${brand}, settings format ${val(cfg, "version")}`, "", "config.xml");
      const web = val(sys, "webgui/port") || (val(sys, "webgui/protocol") === "http" ? "80" : "443");
      const t = Math.floor(+val(cfg, "revision/time")) || 0, by = val(cfg, "revision/username").replace(/\s*\(.*$/, ""), at = by.indexOf("@");
      const who = at > 0 ? by.slice(0, at) : by, from = at > 0 ? by.slice(at + 1) : "";
      if (t > 631152000 && t < 4102444800) {
        F.fact("Settings were last changed", new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") + (by ? " by " + by : ""), "revision");
        F.event(t, "device-config", "Settings were last changed", who, from, val(cfg, "revision/description"), "low", "config.xml, revision");
        F.ips(from, "Signed in from here", t);
      }
      const admins = new Set();
      for (const g of kids(sys, "group")) if (val(g, "name") === "admins") for (const m of list(g, "member")) for (const x of m.split(",")) admins.add(x);
      for (const u of kids(sys, "user")) {
        const name = val(u, "name"), full = admins.has(val(u, "uid")) || val(u, "groupname") === "admins" || list(u, "priv").includes("page-all"), off = !!kid(u, "disabled") && val(u, "disabled") !== "0";
        const two = val(u, "otp_seed") ? ", with a one time password" : "", key = kid(u, "authorizedkeys") && val(u, "authorizedkeys") ? ", may sign in with a key" : "";
        F.row(full ? "admins" : "users", `${name}${full ? ": full rights" : ""}${val(u, "descr") ? " (" + val(u, "descr") + ")" : ""}${two}${key}${off ? ", switched off" : ""}`, "", "system, user");
      }
      for (const r of kids(cfg, "nat/rule")) {
        const port = val(r, "local-port"), n = risky(port), off = !!kid(r, "disabled");
        F.row("forwards", `${val(r, "interface")} port ${val(r, "destination/port") || "any"} goes to ${val(r, "target")} port ${port || "the same"}${val(r, "descr") ? " (" + val(r, "descr") + ")" : ""}${off ? ", switched off" : ""}`, n && !off && kid(r, "source/any") ? `${RISKY[n]} on a machine inside can be reached from the internet.` : "", "nat, rule");
        F.ips(val(r, "target"));
      }
      for (const r of kids(cfg, "filter/rule")) {
        if (val(r, "type") !== "pass" && val(r, "type") !== "") continue;
        const on = val(r, "interface"), off = !!kid(r, "disabled") && val(r, "disabled") !== "0";
        if (!/(?:^|,)wan(?:,|$)/.test(on)) continue;
        const any = !!kid(r, "source/any") || val(r, "source/network") === "any", port = val(r, "destination/port"), self = /^(?:\(self\)|wanip)$/.test(val(r, "destination/network"));
        const all = !!kid(r, "destination/any") || val(r, "destination/network") === "any";
        const to = val(r, "destination/address") || val(r, "destination/network") || "any";
        let note = "";
        // Other services of the firewall, such as a VPN, may listen on 443 when its own sign-in was moved.
        if (!off && any && self && !/icmp/i.test(val(r, "protocol")) && (!port || port === web || /^(?:22|ssh)$/i.test(port) || (port === "https" && web === "443") || (port === "http" && web === "80"))) note = "A way of signing in to the firewall itself is open to anyone on the internet.";
        else if (!off && any && all && !port) note = "It lets anything from anywhere on the internet through to any address and port.";
        else if (!off && any && risky(port) && !val(r, "associated-rule-id")) note = `It lets anyone on the internet use ${RISKY[risky(port)]}.`;
        F.row(self ? "pages" : "rules", `WAN rule from ${any ? "any address" : val(r, "source/address") || val(r, "source/network")} to ${to}${port ? " port " + port : ""}${val(r, "descr") ? " (" + val(r, "descr") + ")" : ""}${off ? ", switched off" : ""}`, note, "filter, rule");
      }
      for (const c of kids(cfg, "cron/item")) { const cmd = val(c, "command"); if (cmd) F.row("scripts", "Scheduled command: " + cmd, BAD.test(unlocked(cmd)) ? "It runs a file from a temporary folder or fetches from another computer." : "", "cron"); }
      for (const c of kids(cfg, "installedpackages/shellcmdsettings/config")) F.row("scripts", "Command run at start: " + val(c, "cmd"), BAD.test(unlocked(val(c, "cmd"))) ? "It runs a file from a temporary folder or fetches from another computer." : "", "installedpackages, shellcmdsettings");
      for (const c of kids(sys, "shellcmd")) F.row("scripts", "Command run at start: " + c.t, BAD.test(unlocked(c.t)) ? "It runs a file from a temporary folder or fetches from another computer." : "", "system, shellcmd");
      for (const s of kids(cfg, "openvpn/openvpn-server")) F.row("vpn", `OpenVPN server, port ${val(s, "local_port")}${val(s, "description") ? " (" + val(s, "description") + ")" : ""}${kid(s, "disable") ? ", switched off" : ""}`, "", "openvpn");
      for (const p of kids(cfg, "ipsec/phase1")) F.row("vpn", `IPsec tunnel to ${val(p, "remote-gateway")}${val(p, "descr") ? " (" + val(p, "descr") + ")" : ""}${kid(p, "disabled") ? ", switched off" : ""}`, "", "ipsec");
      for (const d of list(sys, "dnsserver")) F.row("servers", "DNS server " + d, "", "system, dnsserver");
      for (const k of ["remoteserver", "remoteserver2", "remoteserver3"]) if (val(cfg, "syslog/" + k)) F.row("servers", "Logs are sent to " + val(cfg, "syslog/" + k), "", "syslog");
      if (kid(cfg, "syslog/disablelocallogging")) F.row("logging", "Logging on the firewall itself is switched off", "Sign-ins and changes are not kept on the firewall.", "syslog");
    }

    // ---- Palo Alto: running-config.xml
    const OUT_ZONE = /untrust|outside|internet|^wan/i;
    function paloalto(F, cfg) {
      F.fact("Model", "Palo Alto Networks firewall", "the settings");
      F.fact("Version in the settings", attr(cfg, "detail-version") || attr(cfg, "version"), "the first element");
      for (const u of kids(cfg, "mgt-config/users/entry")) {
        const role = kid(u, "permissions/role-based"), what = role && role.c.length ? role.c[0].n : "no role";
        F.row("admins", `${attr(u, "name")}: ${what}${kid(u, "public-key") ? ", may sign in with a key" : ""}`, "", "mgt-config, users");
      }
      for (const u of kids(cfg, "shared/local-user-database/user/entry").concat(kids(cfg, "devices/entry/vsys/entry/local-user-database/user/entry"))) F.row("users", `Local user ${attr(u, "name")}${val(u, "disabled") === "yes" ? ", switched off" : ""}`, "", "local-user-database");
      let gp = false;
      for (const device of kids(cfg, "devices/entry")) {
        host(F, val(device, "deviceconfig/system/hostname"), "deviceconfig, system");
        const permitted = kids(device, "deviceconfig/system/permitted-ip/entry").map((x) => attr(x, "name"));
        F.row("pages", `Management port: ${permitted.length ? "only from " + permitted.join(", ") : "from any address that reaches it"}`, "", "deviceconfig, system, permitted-ip");
        for (const k of ["primary", "secondary"]) { const d = val(device, "deviceconfig/system/dns-setting/servers/" + k); if (d) F.row("servers", "DNS server " + d, "", "deviceconfig"); }
        for (const p of kids(device, "network/profiles/interface-management-profile/entry")) {
          const ways = ["https", "http", "ssh", "telnet"].filter((w) => val(p, w) === "yes");
          if (ways.length) F.row("pages", `Management profile ${attr(p, "name")} allows ${ways.join(", ")}`, "", "interface-management-profile");
        }
        for (const vsys of kids(device, "vsys/entry")) {
          if (kids(vsys, "global-protect/global-protect-gateway/entry").length || kids(vsys, "global-protect/global-protect-portal/entry").length) gp = true;
          for (const r of kids(vsys, "rulebase/security/rules/entry")) {
            const from = list(r, "from/member"), to = list(r, "to/member"), src = list(r, "source/member"), dst = list(r, "destination/member"), service = list(r, "service/member"), app = list(r, "application/member");
            if (val(r, "action") !== "allow" || !from.some((z) => OUT_ZONE.test(z))) continue;
            const off = val(r, "disabled") === "yes", any = src.includes("any"), bad = app.concat(service).find((x) => /^(?:ms-rdp|telnet|vnc|ms-ds-smb|smb)/i.test(x));
            let note = "";
            if (!off && any && dst.includes("any") && app.includes("any") && service.includes("any")) note = "It lets anything from anywhere on the internet through to any address and port.";
            else if (!off && any && bad) note = `It lets anyone on the internet use ${bad}.`;
            F.row("rules", `${attr(r, "name")}${off ? ", switched off" : ""}: from ${from.join(", ")} (${src.join(", ")}) to ${to.join(", ")} (${dst.join(", ")}), ${app.join(", ")} on ${service.join(", ")}`, note, "rulebase, security");
          }
          for (const r of kids(vsys, "rulebase/nat/rules/entry")) {
            const t = kid(r, "destination-translation") || kid(r, "dynamic-destination-translation");
            if (!t) continue;
            const port = val(t, "translated-port"), n = risky(port), off = val(r, "disabled") === "yes";
            F.row("forwards", `${attr(r, "name")}: ${list(r, "destination/member").join(", ")} goes to ${val(t, "translated-address")}${port ? " port " + port : ""}${off ? ", switched off" : ""}`, !off && n && list(r, "source/member").includes("any") ? `${RISKY[n]} on a machine inside is forwarded from outside.` : "", "rulebase, nat");
          }
        }
      }
      for (const e of kids(cfg, "shared/log-settings/syslog/entry/server/entry")) F.row("servers", "Logs are sent to " + val(e, "server"), "", "log-settings, syslog");
      if (gp) F.row("pages", "GlobalProtect VPN sign-in is set up", "", "global-protect");
    }
    // The gpsvc.log and sslvpn_ngx_error.log of a tech support file.
    // https://security.paloaltonetworks.com/CVE-2024-3400 https://unit42.paloaltonetworks.com/cve-2024-3400/
    function panLog(F, where) {
      let sw = "";
      function line(raw) {
        F.records++;
        let m;
        const stamp = () => { const t = /(\d{4})[-\/](\d\d)[-\/](\d\d)[T ](\d\d):(\d\d):(\d\d)/.exec(raw); return t ? time(t[1], +t[2], t[3], t[4], t[5], t[6]) : 0; };
        if (raw.includes("failed to unmarshal session(") && (m = /failed to unmarshal session\((.*\.\/.*)\)/.exec(raw))) {
          const t = stamp();
          if (t) F.event(t, "device-exploit", "The VPN log has a session name that reaches into folders", "", "", `${tidy(m[1], 200)}. Palo Alto's advisory for CVE-2024-3400 says to look into this. It can be a try that failed.`, "high", where.name, "advisory");
          F.ips(raw, "Tried the VPN", t);
        } else if (raw.includes("img[") && /img\[[A-Za-z0-9+\/=]{16,}\]/.test(raw)) {
          const t = stamp();
          F.event(t, "device-exploit", "The VPN web log has a coded command in it", "", "", "Researchers at Unit 42 describe a back door after CVE-2024-3400 that takes its commands this way.", "high", where.name, "advisory");
          F.row("other", "A coded command in " + where.name, "Unit 42 describes a back door that reads its commands from this log.", where.name);
        } else if ((m = /^sw-version:\s*(\S+)/.exec(raw))) { sw = m[1]; F.fact("Version", "PAN-OS " + m[1], "show system info"); }
        else if ((m = /^hostname:\s*(\S+)/.exec(raw))) host(F, m[1], "show system info");
        else if ((m = /^model:\s*(\S+)/.exec(raw))) F.fact("Model", m[1], "show system info");
        else if ((m = /^serial:\s*(\S+)/.exec(raw))) F.fact("Serial number", partly(m[1]), "show system info");
        else if ((m = /^uptime:\s*(.+)$/.exec(raw))) F.fact("Uptime", m[1], "show system info");
      }
      return { line, end() { panVersion(F, sw); } };
    }
    // https://security.paloaltonetworks.com/CVE-2024-3400 lists a fixed hotfix for each maintenance release.
    const PAN_FIXED = { "10.2": [3, 2, 5, 13, 16, 6, 3, 8, 3, 1], "11.0": [3, 4, 4, 10, 1], "11.1": [3, 1, 3] };
    function panVersion(F, v) {
      const m = /^(\d+\.\d+)\.(\d+)(?:-h(\d+))?$/.exec(v || "");
      if (!m) return;
      const fixed = PAN_FIXED[m[1]], open = fixed && +m[2] < fixed.length && +(m[3] || 0) < fixed[+m[2]];
      F.row("firmware", "PAN-OS " + v, open ? listed("PAN-OS " + v, "CVE-2024-3400", "of that name") + " It matters only where the GlobalProtect VPN is set up." : "", "show system info");
    }

    // ---- Sophos Firewall: Entities.xml
    function sophos(F, cfg) {
      F.fact("Model", "Sophos Firewall", "Entities.xml");
      F.fact("Settings format version", attr(cfg, "APIVersion"), "the first element");
      for (const u of kids(cfg, "User")) {
        const admin = val(u, "UserType") === "Administrator", name = val(u, "Username") || val(u, "Name");
        F.row(admin ? "admins" : "users", `${name}${admin ? ": " + (val(u, "Profile") || "no profile") : ""}${val(u, "Group") ? ", group " + val(u, "Group") : ""}${val(u, "LoginRestrictionForAppliance") ? ", sign-in limited to " + val(u, "LoginRestrictionForAppliance") : ""}${val(u, "Status") && !/^(?:active|1)$/i.test(val(u, "Status")) ? ", " + val(u, "Status") : ""}`, "", "User");
      }
      for (const g of kids(cfg, "UserGroup")) F.row("users", "Group " + val(g, "Name"), "", "UserGroup");
      for (const r of kids(cfg, "FirewallRule")) {
        const p = kid(r, "NetworkPolicy");
        if (!p || !/^accept$/i.test(val(p, "Action"))) continue;
        const from = list(p, "SourceZones/Zone"), to = list(p, "DestinationZones/Zone"), src = list(p, "SourceNetworks/Network"), dst = list(p, "DestinationNetworks/Network"), service = list(p, "Services/Service");
        if (!from.includes("WAN")) continue;
        const off = /disable/i.test(val(r, "Status")), any = !src.length || src.every((x) => /^any$/i.test(x)), bad = service.find((x) => RISKY_NAME.test(x));
        let note = "";
        if (!off && any && !dst.length && !service.length && !kid(p, "Identity")) note = "It lets anything from anywhere on the internet through to any address and port.";
        else if (!off && any && bad) note = `It lets anyone on the internet use ${bad}.`;
        F.row("rules", `${val(r, "Name")}${off ? ", switched off" : ""}: from ${from.join(", ")} (${src.join(", ") || "any"}) to ${to.join(", ") || "any"} (${dst.join(", ") || "any"}), ${service.join(", ") || "any service"}`, note, "FirewallRule");
      }
      for (const r of kids(cfg, "NATRule")) if (val(r, "TranslatedDestination") && !/^original$/i.test(val(r, "TranslatedDestination"))) F.row("forwards", `${val(r, "Name")}: ${list(r, "OriginalDestinationNetworks/Network").join(", ") || "any"} goes to ${val(r, "TranslatedDestination")}${/disable/i.test(val(r, "Status")) ? ", switched off" : ""}`, "", "NATRule");
      for (const s of kids(cfg, "SyslogServers")) { F.row("servers", "Logs are sent to " + val(s, "ServerAddress"), "", "SyslogServers"); F.ips(val(s, "ServerAddress"), "Log server"); }
      for (const v of kids(cfg, "DNS")) for (const k of ["DNS1", "DNS2", "DNS3"]) { const d = val(v, "IPv4Settings/DNSIPList/" + k); if (d) F.row("servers", "DNS server " + d, "", "DNS"); }
      for (const v of kids(cfg, "VPNIPSecConnection/Configuration")) F.row("vpn", `IPsec connection ${val(v, "Name")}${val(v, "RemoteHost") ? " to " + val(v, "RemoteHost") : ""}`, "", "VPNIPSecConnection");
    }

    // ---- WatchGuard: the XML file Policy Manager saves
    function watchguard(F, cfg) {
      F.fact("Model", "WatchGuard Firebox", "the settings");
      F.fact("Version the settings are for", val(cfg, "for-version"), "for-version");
      if (val(cfg, "for-version")) F.row("firmware", "Fireware " + val(cfg, "for-version"), "", "for-version");
      host(F, val(cfg, "system-parameters/device-conf/system-name"), "system-parameters");
      const aliases = new Map(kids(cfg, "alias-list/alias").map((a) => [val(a, "name"), a]));
      const concrete = new Map(kids(cfg, "policy-list/policy").map((p) => [val(p, "name"), p]));
      const abstract = kids(cfg, "abs-policy-list/abs-policy");
      for (const p of abstract.length ? abstract : [...concrete.values()]) {
        const name = val(p, "name"), from = list(p, "from-alias-list/alias"), to = list(p, "to-alias-list/alias"), service = val(p, "service");
        const inner = concrete.get(val(p, "policy-list/policy")), action = (val(p, "firewall") || val(inner, "firewall")).toLowerCase(), on = (val(p, "enabled") || val(p, "enable")).toLowerCase();
        const allow = /^(?:allow|allowed|proxy|1|4)$/.test(action), off = /^(?:false|0)$/.test(on);
        if (!from.some((x) => /^(?:any|any-external|external)(?:\.|$)/i.test(x))) continue;
        const snat = to.filter((x) => /\.snat$/i.test(x) || [...kids(aliases.get(x), "alias-member-list/alias-member")].some((m) => /\.snat$/i.test(val(m, "alias-name"))));
        const self = to.every((x) => /^firebox$/i.test(x));
        let note = "";
        if (allow && !off && !self && /^any$/i.test(service)) note = "It lets anyone on the internet use every port it leads to.";
        else if (allow && !off && !self && RISKY_NAME.test(service)) note = `It lets anyone on the internet use ${service}.`;
        else if (allow && !off && self && /web-?ui|fireware-xtm|ssh|telnet|wg-mgmt/i.test(service + " " + name) && !/sslvpn|ssl-vpn|certificate|quarantine|auth/i.test(service + " " + name)) note = "A way of managing the Firebox is open to anyone on the internet.";
        const line = `${name}${off ? ", switched off" : ""}: ${allow ? "allows" : "does not allow"} ${service || "?"} from ${from.join(", ")} to ${to.join(", ")}`;
        if (snat.length) F.row("forwards", line, note, "abs-policy-list");
        if (allow) F.row(self ? "pages" : "rules", line, note, "abs-policy-list");
      }
      for (const n of kids(cfg, "nat-list/nat")) if (val(n, "name")) F.ips(val(n, "name"));
    }

    // ---- which kind a file is
    const XML_ROOTS = [
      ["pfsense", /^<pfsense[\s>]/, "pfSense settings"], ["opnsense", /^<opnsense[\s>]/, "OPNsense settings"],
      ["paloalto", /^<config\s[^>]*(?:urldb="paloaltonetworks"|detail-version=)|^<config[\s>][\s\S]{0,3000}<mgt-config>/, "Palo Alto settings"],
      ["sophos", /^<Configuration\s[^>]*APIVersion=/, "Sophos Firewall settings"],
      ["watchguard", /^<profile[\s>][\s\S]{0,60000}?<(?:for-version|system-parameters|abs-policy-list|policy-list|alias-list|service-list)\b/, "WatchGuard Firebox settings"],
    ];
    const NAMES = { fortios: "FortiGate settings", tac: "FortiGate debug report", ciscocfg: "Cisco settings", ciscotech: "Cisco show tech-support", tsr: "SonicWall Tech Support Report", exp: "SonicWall settings export", routeros: "MikroTik settings export", junos: "Juniper settings", edgeos: "EdgeOS or VyOS settings", panset: "Palo Alto settings", gaia: "Check Point Gaia settings", zyxel: "Zyxel settings", panlog: "Palo Alto tech support log", ciscover: "Cisco show version", nxos: "Cisco NX-OS settings or show version", aoscx: "Aruba AOS-CX settings", aoss: "Aruba AOS-S settings", comware: "HPE Comware settings", netgear: "Netgear switch settings", tplink: "TP-Link switch settings", pfinfo: "pfSense status output" };
    function kindOf(head, name) {
      const s = head.replace(/^\uFEFF/, "").replace(/^(?:\s|<\?[^>]*\?>|<!--[\s\S]{0,2000}?-->)+/, "");
      if (s[0] === "<") { const x = XML_ROOTS.find(([, rx]) => rx.test(s)); return x ? x[0] : ""; }
      if (/^#config-version=F[A-Z0-9]+-\d/.test(s) || (/^config system global\s*$/m.test(s) && /^\s*set (?:hostname|admin-sport|timezone|alias)\b/m.test(s)) || /^config (?:system (?:interface|admin|object-tagging|global|settings)|firewall (?:policy|vip|address))\r?\n\s+(?:edit "|set )/.test(s)) return "fortios";
      if (/^Version: Forti[\w-]+ v\d+\.\d+\.\d+,build/m.test(s) && /^Serial-Number: F/m.test(s)) return "tac";
      if (/^-{3,} show (?:version|clock|running-config) -{3,}\s*$/m.test(s) && /Cisco|^!|ASA/m.test(s)) return "ciscotech";
      if (/^(?:: Saved\s*[\r\n]+)?(?::[^\n]*[\r\n]+){0,8}ASA Version \d/m.test(s) || (/^version \d+\.\d+\s*$/m.test(s) && /^(?:service timestamps|service password-encryption|no service pad|hostname \S+)/m.test(s) && /^!\s*$/m.test(s))) return "ciscocfg";
      if (/^# .*by RouterOS \d/m.test(s.slice(0, 600))) return "routeros";
      if (/SonicWall|SonicOS/i.test(s) && /Tech(?:nical)? ?Support ?Report/i.test(s.slice(0, 8000)) && /^\s*(?:Model|Product Name|Serial Number|Firmware Version)\s*[:=]/mi.test(s)) return "tsr";
      if (EXP_HEAD.test(s) && s.includes("&")) return "exp";
      if (s.length > 80 && B64.test(s.slice(0, 4096)) && expText(s.slice(0, 4096).replace(/[\s&]+/g, ""))) return "exp";
      if (/^(?:gpsvc|sslvpn_ngx_error)\.log(?:\.\d+)?$/i.test(name || "") || /^.{0,40}\d{4}[-\/]\d\d[-\/]\d\d[ T]\d\d:\d\d:\d\d.{0,300}failed to unmarshal session\(/m.test(s)) return "panlog";
      if (/^(?:hostname|model|sw-version):/m.test(s) && /^sw-version:\s*\d+\.\d+\.\d+/m.test(s) && /^serial:/m.test(s)) return "panlog";
      return pathsKind(s) || laterKind(s);
    }
    // Makes that came after, told by a line that only they write, so that no file read before is taken from another.
    function laterKind(s) {
      const top = s.slice(0, 4000);
      // What a neighbour says of itself over CDP or LLDP is not this device's own version or settings.
      if (/^\s*(?:Device ID:|Device ID\s+Local|Entry address\(es\)|Chassis id:)/m.test(top)) return "";
      if (/^!Command: (?:show (?:running|startup)-config|Checkpoint cmd)/m.test(s) || /^(?:! ?)?Cisco Nexus Operating System \(NX-OS\) Software\s*$/m.test(top)
        || (/^version \d+\.\d+\(\d+\)/m.test(s) && /^feature [\w-]+\s*$/m.test(s) && /^(?:hostname|switchname) \S/m.test(s))) return "nxos";
      if (/^!Version ArubaOS-CX \S/m.test(s) || /^! ArubaOS-CX\s*$/m.test(top)) return "aoscx";
      if (/^; \S{3,12} Configuration Editor; Created on release #[A-Z]{1,2}\.\d\d\.\d\d/m.test(s)) return "aoss";
      if (/^\s{0,4}version \d+\.\d+\.\d+, (?:Release|Feature|Alpha|Beta|Test|ESS) \w+/m.test(s) && /^\s{0,4}sysname \S/m.test(s) && /^#\s*$/m.test(s)) return "comware";
      if (/^! System Description: NETGEAR /m.test(s)) return "netgear";
      if (/^user name \S+ (?:privilege \S+ )?(?:secret|password) \d /m.test(s) && /^[#!]/m.test(s)) return "tplink";
      if (/^Product Name: [^\n]{0,40}pfSense/m.test(top) && /^[^\n:]{0,40} version: \d+\.\d+/m.test(top)) return "pfinfo";
      if (/^NGFW Version \d/m.test(s)) return "ciscocfg";
      if ((/^Building configuration\.\.\.\s*$/m.test(top) && /^Current configuration : \d+ bytes/m.test(top)) || (/^! Last configuration change at \d\d:\d\d:\d\d /m.test(top) && /^version \d+\.\d+\s*$/m.test(s))) return "ciscocfg";
      // ``show version`` by itself. A syslog can quote the same words, so lines of a log rule it out.
      if (!/%[A-Z][A-Z0-9_]*-\d-[A-Z0-9_]+:/.test(top) && ((/^(?:Cisco IOS XE Software, Version |Cisco IOS Software.{0,200}? Version |Cisco Internetwork Operating System Software|Cisco Adaptive Security Appliance Software Version )/m.test(top) && /^(?:Copyright|Compiled|Technical Support)|\suptime is |\sup \d+ (?:year|week|day|hour|min)/m.test(s))
        || /^Model\s*:\s*Cisco [^\n]{0,60}Threat Defense[^\n]{0,40} Version \d/m.test(top))) return "ciscover";
      return "";
    }
    const utf16 = (b) => (b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "utf-8");
    const headText = (b) => new TextDecoder(utf16(b)).decode(b.subarray(0, 65536));
    const place = (w) => ({ name: String((w && w.name) || ""), folder: String((w && w.folder) || "") });

    // Takes the file in pieces. Line by line formats are read as they come; XML and the .exp export are held whole.
    function open(given) {
      const where = place(given), F = found();
      let decoder = null, start = [], startSize = 0, kind = "", parser = null, rest = "", whole = null, size = 0, dropped = false, decided = false, skip = false;
      const PATHS = /^(?:junos|edgeos|panset|gaia|zyxel)$/;
      const WHOLE = /^(?:pfsense|opnsense|paloalto|sophos|watchguard|exp)$/;
      function text(s) {
        if (whole) { if (size < MOST.whole) { whole.push(s); size += s.length; } else dropped = true; return; }
        rest += s;
        let at = 0;
        for (;;) {
          const end = rest.indexOf("\n", at);
          if (end < 0) break;
          let line = rest.slice(at, end);
          at = end + 1;
          if (skip) { skip = false; continue; }
          if (line.charCodeAt(line.length - 1) === 13) line = line.slice(0, -1);
          parser.line(line.length > MOST.value ? line.slice(0, MOST.value) : line);
        }
        rest = rest.slice(at);
        // A line too long to be real is taken as far as it goes and the rest of it is passed over.
        if (rest.length > 1000000) { if (!skip) parser.line(rest.slice(0, MOST.value)); rest = ""; skip = true; }
      }
      function decide() {
        decided = true;
        const b = new Uint8Array(startSize);
        let at = 0;
        for (const part of start) { b.set(part, at); at += part.length; }
        start = [];
        kind = kindOf(headText(b), where.name);
        if (!kind) return;
        decoder = new TextDecoder(utf16(b));
        if (WHOLE.test(kind)) whole = [];
        else parser = kind === "fortios" || kind === "tac" ? forti(F) : Object.hasOwn(OS_NAMES, kind) ? switches(F, kind) : kind === "pfinfo" ? pfinfo(F) : kind === "ciscover" ? cisco(F, false, "show version") : kind === "ciscocfg" ? cisco(F, false) : kind === "ciscotech" ? cisco(F, true) : kind === "routeros" ? mikrotik(F) : kind === "tsr" ? tsr(F) : PATHS.test(kind) ? paths(F, kind) : panLog(F, where);
        text(decoder.decode(b, { stream: true }));
      }
      return {
        push(bytes) {
          if (!decided) {
            start.push(bytes.slice()); startSize += bytes.length;
            if (startSize >= 65536) decide();
          } else if (kind) for (let at = 0; at < bytes.length; at += 1048576) text(decoder.decode(bytes.subarray(at, at + 1048576), { stream: true }));
        },
        end() {
          if (!decided && startSize) decide();
          if (!kind) return null;
          F.what = NAMES[kind] || XML_ROOTS.find((x) => x[0] === kind)[2];
          if (whole) {
            const all = whole.join("");
            whole = [];
            if (dropped) F.note("The file is very large, so only the first part of it was read.");
            if (kind === "exp") {
              const plain = expText(all);
              if (!plain) throw new Error("This SonicWall settings export could not be decoded. Newer firmware can encrypt it, and it may be cut short.");
              exp(F, plain);
            } else {
              const doc = xml(all), cfg = doc.top.c[0];
              if (!cfg || !cfg.c.length) throw new Error("This looks like a firewall's settings in XML, but nothing in it could be read.");
              if (!doc.sound) F.note("The file is damaged or cut short, so some settings may be missing.");
              F.records = 0;
              walk(cfg, () => F.records++, "");
              ({ pfsense, opnsense: pfsense, paloalto, sophos, watchguard })[kind](F, cfg);
              xmlSeen(F, cfg);
            }
          } else {
            text(decoder.decode());
            if (rest && !skip) parser.line(rest.replace(/\r$/, ""));
            parser.end();
          }
          if (kind === "tac") F.what = NAMES.tac;
          return F.result();
        },
      };
    }
    function read(bytes, where) {
      if (!bytes || !bytes.length) return null;
      const one = open(where);
      for (let at = 0; at < bytes.length; at += 4194304) one.push(bytes.subarray(at, at + 4194304));
      return one.end();
    }

    // ---- one file opened in the Toolkit
    function look(bytes, given) {
      if (!bytes || !bytes.length) return null;
      const where = place(given), kind = kindOf(headText(bytes), where.name);
      if (!kind) return null;
      const title = NAMES[kind] || XML_ROOTS.find((x) => x[0] === kind)[2], notes = ["Passwords, keys and certificates are hidden."];
      const most = Math.min(bytes.length, MOST.whole);
      if (most < bytes.length) notes.push("The file is very large, so only the first part of it is shown.");
      let all = new TextDecoder(utf16(bytes)).decode(bytes.subarray(0, most));
      if (kind === "edgeos" && /^\s*\{/.test(all)) {
        const out = [];
        try { jsonLines(JSON.parse(all), [], out, 0); } catch (e) { return null; }
        all = out.map((w) => w.join(" ")).join("\n");
      }
      let rows = null, columns;
      if (kind === "exp") {
        const plain = expText(all);
        if (!plain) return null;
        columns = [{ id: "name", label: "Setting", type: "text" }, { id: "value", label: "Value", type: "text" }];
        rows = [...expPairs(plain)].slice(0, MOST.lines).map(([k, v]) => [k, cut(hideLine(expShown(k, v)), 300)]);
        notes.push("A SonicWall export keeps passwords under many names, so only settings known to be safe show their value.");
      } else {
        let out = [];
        if (/^(?:pfsense|opnsense|paloalto|sophos|watchguard)$/.test(kind)) for (const node of xml(all).top.c) xmlShown(node, out, 0, false);
        else {
          const one = scrubber();
          for (let at = 0; at < all.length && out.length < MOST.lines;) {
            let end = all.indexOf("\n", at);
            if (end < 0) end = all.length;
            out.push(one(all.slice(at, Math.min(end, at + MOST.line + 1)).replace(/\r$/, "")));
            at = end + 1;
          }
        }
        if (out.length >= MOST.lines) notes.push(`Only the first ${count(MOST.lines)} lines are shown.`);
        columns = [{ id: "n", label: "Line", type: "number" }, { id: "line", label: "Text", type: "code" }];
        rows = out.map((line, i) => [i + 1, line]);
      }
      return {
        view(ask) {
          const q = String((ask && ask.q) || "").toLowerCase(), offset = Math.max(0, (ask && ask.offset) || 0), limit = Math.min(1000, (ask && ask.limit) || 200);
          let hit = q ? rows.filter((r) => String(r[0]).toLowerCase().includes(q) || String(r[1]).toLowerCase().includes(q)) : rows;
          if (ask && ask.sort) { const i = columns.findIndex((c) => c.id === ask.sort), d = ask.desc ? -1 : 1; if (i >= 0) hit = [...hit].sort((a, b) => (a[i] > b[i] ? d : a[i] < b[i] ? -d : 0)); }
          const base = { title, at: "", crumbs: [], branches: [], filters: [], notes };
          // A short settings file reads best as one text.
          if (!q && kind !== "exp" && rows.length <= 3000) {
            const text = rows.map((r) => r[1]).join("\n");
            if (text.length <= MOST.text) return { ...base, columns: [], rows: [], total: 0, text };
          }
          return { ...base, columns, total: hit.length, text: "", rows: hit.slice(offset, offset + limit).map((r) => ({ cells: [r[0], cut(String(r[1]), 300)], more: String(r[1]).length > 300 ? [{ label: "Whole line", value: String(r[1]) }] : [] })) };
        },
      };
    }

    // ---- what the worker asks about
    // Names only these files have, from a folder and name in lower case with backslashes.
    const knows = (at) => /(?:^|\\)running-config\.xml$|(?:^|\\)var\\log\\pan\\(?:gpsvc|sslvpn_ngx_error)\.log(?:\.\d+)?$|(?:^|\\)techsupport_[\w.-]*\.txt$|(?:^|\\)config\.gateway\.json$/.test(at);
    const mine = (head) => !!head && head.length > 0 && !!kindOf(headText(head), "");
    function bundle(names) {
      const has = (rx) => names.some((n) => rx.test(String(n).replace(/\\/g, "/")));
      const sophos = [/(?:^|\/)access_server\.log$/, /(?:^|\/)csc\.log$/, /(?:^|\/)applog\.log$/, /(?:^|\/)sslvpn\.log$/].filter(has).length;
      if (sophos >= 2 && has(/(?:^|\/)csc\.log$/)) return "Sophos troubleshooting report (CTR)";
      if (has(/(?:^|\/)var\/log\/pan\//) || (has(/running-config\.xml$/) && has(/(?:^|\/)gpsvc\.log$/))) return "Palo Alto tech support file";
      return "";
    }

    return { read, open, look, knows, mine, bundle, hide: hideLine };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).device = reader;
})(typeof window !== "undefined" ? window : globalThis);
