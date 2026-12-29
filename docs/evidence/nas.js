// Reads the logs and support files of storage boxes and backup servers: Synology DSM, QNAP QTS, Netgear ReadyNAS,
// TrueNAS, NetApp ONTAP, Dell PowerScale (Isilon), Pure Storage FlashArray and Veeam Backup and Replication.
// The SQLite logs (Synology's /var/log/synolog, QNAP's event.log and conn.log), logs exported as CSV or HTML, the
// syslog lines of ReadyNAS, TrueNAS and NetApp, what QNAP runs at start (autorun.sh, crontab), and the few settings
// files that say which box it is. Plain Linux logs in the same bundles (auth.log, messages) stay with linux.js.
// docs/evidence/README.md has the contract.
//
// Which wording is confirmed, by which address, and which is a guess. A guess is matched loosely, by what is in it.
//   Synology database names and the table "logs": support.gen.uk/kb/faq.php?id=251, and the queries in
//     github.com/u2giants/synology-monitor (apps/nas-api/internal/activity/activity.go: .SMBXFERDB and .DSMFMXFERDB
//     have time, username, cmd, filesize, filename, isdir; cmd is read, write, create, rename, move, delete, upload, copy).
//   Synology syslog wording (sign-ins, blocked addresses, accounts, groups, shares, packages, WinFileService Event):
//     github.com/calebyourison/simple_template_log_parser (template_workflows_templates_synology.py).
//   QNAP NASLOG_EVENT columns: github.com/TheCatLady/docker-qnap-pushover. The numbers for connection type and action:
//     docs.qnap.com, QTS 4.2, System Logs. The other columns of NASLOG_CONN are a guess.
//   QNAP "conn log:" and "event log:" syslog lines: the Cyderes parser notes and the sample lines of Sophos and Wazuh
//     integrations. Checked against Elastic's qnap_nas samples.
//   ReadyNAS: the bundle is System_log-<host>.zip (kb.netgear.com 23106). The wording of readynasd is a guess.
//   NetApp audit parts joined by " :: ": kb.netapp.com and github.com/UK-Cyber-Defence/wazuh
//     (decoders/netapp_ontap_decoders.xml). EMS header: docs.netapp.com/us-en/ontap-ems-9181.
//   TrueNAS "@cee:{"TNAUDIT": ...}", its fields and event_data: github.com/truenas/samba
//     (source3/modules/vfs_truenas_audit.c and auth/auth_log.c).
//   PowerScale "audit_protocol" lines of parts joined by "|": two posts on dell.com/community (conversations/isilon,
//     "audit with syslog" and "smb log formatting"). Dell does not document the layout, so parts are found by what they are.
//   Pure Storage "purity.audit" and "purity.alert": the field patterns of github.com/PureStorage-Connect/LogInsight-ContentPack.
//     The words around the command are a guess. No real line was found.
//   Veeam: helpcenter.veeam.com/docs/vbr/events (one page for each instanceId). Checked against Elastic's veeam samples.
//   Not read by their own names here, because no public sample was found: Asustor, WD My Cloud, Buffalo, Dell Unity,
//     HPE 3PAR, Primera and MSA.
//
// Times. A number of seconds is UTC. A date and a time with no zone are the box's own time: the event says
// ``local: true`` and the worker moves it when it knows the zone.
//
// SQLite is not read here. ``where.sqlite(bytes)`` gives [{ name, columns, rows }] or null, each row an array in the
// order of ``columns`` (or an object by column name). When ``where.wal`` holds the bytes of the -wal file beside a
// database, its committed pages are put over the database first, so that the newest rows are there.
//
// No password, hash, key, token or cookie is ever returned.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { matters: 4000, rows: 200, line: 4000, record: 20000, times: 200000, held: 512 * 1024 ** 2, seen: 2000, view: 200000 };
    const DAY = 86400, HOUR = 3600;
    const GUESSES = 10, BEFORE = 5;                 // wrong tries from one address: guessing, and enough to colour a sign-in
    const MANY_DELETED = 300, VERY_MANY = 2000, FAR_DELETED = 50, WAVE = 50, MANY_RENAMED = 1000;
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const tidy = (s, most) => cut(String(s === undefined || s === null ? "" : s).replace(/[\u0000-\u001f\u007f]+/g, " ").trim(), most || 200);

    // ---- what must not be shown
    const HID = "(hidden)";
    const HIDE = [
      [/-----BEGIN [A-Z ]{0,40}(?:PRIVATE )?KEY-----[^-]*(?:-----END [A-Z ]{0,40}KEY-----)?/g, HID],
      [/\$(?:1|5|6|y|2[aby])\$[^\s:"'|]{4,}/g, HID],
      [/(:\/\/[^\s:@\/"']{1,100}:)[^\s@"']{1,200}(?=@)/g, "$1" + HID],
      [/(\s(?:-u|--user)\s{1,5}["']?(?!\+)[^\s:"']{1,100}:)[^\s"']{1,200}/g, "$1" + HID],
      [/(\b(?:sshpass|mysql\w{0,12})\b[^|;\r\n]{0,200}?\s-p\s{0,3})("[^"]*"|'[^']*'|[^\s"']+)/g, "$1" + HID],
      [/(\becho\s{1,5}(?:-\w\s{1,3})?["']?[\w.$-]{1,64}:)[^\s"'|]{1,200}(?=["']?\s{0,5}\|\s{0,5}(?:sudo\s{1,3})?chpasswd)/g, "$1" + HID],
      [/((?:(?:pass(?:words?|wd|phrase|code)?|pwd|secret|token|cookies?|credentials?)[\w-]{0,16}|(?:api|access|private|auth|encryption)[_-]?key|\bsid|\bpsk|authorization|bearer|hash|md5)["']?\s{0,5}[=:]\s{0,5}["']?(?:(?:bearer|basic)\s{1,5})?)(?!\(hidden)[^\s"',;&|\]\[]{1,400}/gi, "$1" + HID],
      [/(\s--?(?:password|passwd|pass|pw|token|secret|key)[ =]{1,3})("[^"]*"|'[^']*'|[^\s"']+)/gi, "$1" + HID],
      [/((?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S{1,20})\s{1,3})[A-Za-z0-9+\/=]{40,}/g, "$1" + HID],
    ];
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
    function hide(text) {
      let s = String(text === undefined || text === null ? "" : text);
      for (const find of ON_LINE) s = s.replace(find, "$1" + HID);
      for (const [find, put] of HIDE) s = s.replace(find, put);
      return s;
    }
    const safe = (v, most) => tidy(hide(tidy(v, 8000)), most);
    const SECRET_COLUMN = /pass|token|cookie|secret|key|hash|otp|^sid$/i;

    // ---- addresses
    function address(v) {
      let s = String(v === undefined || v === null ? "" : v).trim().replace(/^\[|\]$/g, "").replace(/^::ffff:(?=\d+\.)/i, "");
      let m = /^(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?$/.exec(s);
      if (m) return m[1].split(".").every((n) => +n < 256) ? m[1] : "";
      return /^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:%\w+)?$/i.test(s) && /[0-9a-f]/i.test(s) ? s.toLowerCase() : "";
    }
    // From the internet. The ranges kept for documents count, so that made-up cases work.
    function outside(ip) {
      if (!ip) return false;
      if (ip.includes(".") && !ip.includes(":")) {
        const [a, b] = ip.split(".").map(Number);
        return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b < 128));
      }
      return !/^(?:::1?$|fe[89ab]|f[cd]|ff)/i.test(ip);
    }
    const FIND_IP = /(?<![\w.])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){3,7}|[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?)(?![\w.])/i;

    // ---- times
    const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
    function time(y, mo, d, h, mi, s) {
      const t = Date.UTC(+y, mo - 1, +d, +h, +mi, +(s || 0)) / 1000, back = new Date(t * 1000);
      return +y >= 1990 && +y < 2100 && back.getUTCMonth() === mo - 1 && back.getUTCDate() === +d && +h < 24 && +mi < 60 && +(s || 0) < 61 ? t : 0;
    }
    const zoned = (t, z) => (!t || !z || /^z|^utc|^gmt/i.test(z) ? t : t - (z[0] === "-" ? -1 : 1) * (+z.slice(1, 3) * 3600 + +z.slice(-2) * 60));
    // 12/03/2026 is March in Britain and December in America. One order is taken for the whole file: a number over 12
    // settles it, or else the order in which the lines go one way in time, newest first or oldest first.
    let dayFirst = false;
    const SLASHED = /(?:^|[\t ,;">\[])(\d{1,2})\/(\d{1,2})\/(\d{4})(?=,? {1,3}\d{1,2}:\d\d|["<]?[,;\t]|["<])/gm;
    function orderOf(text) {
      let first = 0, second = 0, n = 0;
      const dm = { up: 0, down: 0, was: 0 }, md = { up: 0, down: 0, was: 0 };
      const step = (way, v) => { if (way.was && v > way.was) way.up++; else if (way.was && v < way.was) way.down++; way.was = v; };
      SLASHED.lastIndex = 0;
      for (let m; n < 200000 && (m = SLASHED.exec(text));) {
        const a = +m[1], b = +m[2], y = m[3] * 10000;
        if (!a || !b || a > 31 || b > 31 || (a > 12 && b > 12)) continue;
        n++;
        if (a > 12) first++; else if (b > 12) second++;
        step(dm, y + b * 100 + a);
        step(md, y + a * 100 + b);
      }
      if (!n) return { day: false, note: "" };
      if (first || second) return { day: first > second, note: first && second ? "Some dates in this file have the day first and some the month, so dates in it can be wrong." : "" };
      const x = Math.min(dm.up, dm.down), y = Math.min(md.up, md.down);
      if (x !== y) return { day: x < y, note: `The dates in this file could be read day first or month first. ${x < y ? "Day" : "Month"} first is taken, because the lines are in order of time that way.` };
      return { day: false, note: "The dates in this file could be read day first or month first, and nothing in it says which. Month first is taken, so check one against another record." };
    }
    // A time however a log writes it. ``after`` is where the rest of the text starts.
    function stamp(value, end) {
      if (typeof value === "bigint") value = Number(value);
      if (typeof value === "number" || /^\s*\d{9,13}\s*$/.test(value)) {
        let n = +value;
        if (n > 1e11) n /= 1000;
        return n > 6e8 && n < 4102444800 ? { t: Math.floor(n), local: false, after: String(value).length } : null;
      }
      const s = String(value || "");
      let m, t = 0, z = "", after = 0;
      if ((m = /^\s*\[?(\d{4})[-\/.](\d{1,2})[-\/.](\d{1,2})[ T,]{1,3}(\d{1,2}):(\d\d)(?::(\d\d)(?:[.,]\d+)?)?\s?(Z\b|UTC\b|[+-]\d\d:?\d\d)?\]?/.exec(s))) { t = time(m[1], +m[2], m[3], m[4], m[5], m[6]); z = m[7]; }
      else if ((m = /^\s*(?:(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat)\w*,? )?([A-Z][a-z]{2}) {1,2}(\d{1,2}),? (\d{4}) (\d{1,2}):(\d\d):(\d\d)(?: (Z\b|UTC\b|GMT\b|[+-]\d\d:?\d\d))?/.exec(s))) { t = time(m[3], MONTHS[m[1].toLowerCase()], m[2], m[4], m[5], m[6]); z = m[7]; }
      else if ((m = /^\s*(\d{1,2})\/(\d{1,2})\/(\d{4}),? {1,3}(\d{1,2}):(\d\d)(?::(\d\d))?(?: ?([AP]M))?/i.exec(s))) {
        const us = +m[2] > 12 || (+m[1] <= 12 && !dayFirst), h = m[7] ? (+m[4] % 12) + (/p/i.test(m[7]) ? 12 : 0) : +m[4];
        t = time(m[3], us ? +m[1] : +m[2], us ? m[2] : m[1], h, m[5], m[6]);
      } else if (end && (m = /^\s*(?:<\d{1,3}>)?([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d\d):(\d\d):(\d\d)/.exec(s))) {
        const mo = MONTHS[m[1].toLowerCase()], last = new Date(end * 1000);
        if (mo) t = time(last.getUTCFullYear() - (mo > last.getUTCMonth() + 1 ? 1 : 0), mo, m[2], m[3], m[4], m[5]);
      }
      if (!t) return null;
      after = m[0].length;
      return { t: zoned(t, z), local: !z, after };
    }

    // ---- what is gathered while a file is read
    function gathered(where) {
      return { where, records: 0, from: 0, to: 0, matters: new Map(), left: 0, fails: new Map(), signs: [], ops: new Map(), seen: new Map(),
        machine: new Map(), accounts: new Map(), computers: new Set(), lists: [], notes: new Set(), disk: 0, noyear: 0, own: 0, undated: 0, restores: [] };
    }
    function fact(G, label, value, from) {
      value = safe(value, 120);
      if (value && !G.machine.has(label)) G.machine.set(label, { label, value, from: from || G.where.name });
    }
    // One event for each matter: the same thing by the same account from the same place is counted.
    function matter(G, key, at, e) {
      let m = G.matters.get(key);
      if (!m) {
        if (G.matters.size >= MOST.matters) { G.left++; return null; }
        G.matters.set(key, m = { t: at.t, first: at.t, local: at.local, count: 0, ...e });
      }
      m.count++;
      if (at.t >= m.t) { m.t = at.t; if (e.detail) m.detail = e.detail; if (e.from) m.from = e.from; }
      if (at.t < m.first) m.first = at.t;
      if (WEIGHT[e.level] > WEIGHT[m.level]) { m.level = e.level; m.what = e.what; }
      return m;
    }
    const WEIGHT = { low: 1, medium: 2, high: 3 };
    function saw(G, ip, t, note) {
      let s = G.seen.get(ip);
      if (!s) { if (G.seen.size >= MOST.seen * 5) return; G.seen.set(ip, s = { ip, n: 0, first: t, last: t, notes: new Map() }); }
      s.n++;
      if (t < s.first) s.first = t;
      if (t > s.last) s.last = t;
      if (s.notes.size < 20 || s.notes.has(note)) s.notes.set(note, (s.notes.get(note) || 0) + 1);
    }

    // ---- files moved about
    // Endings that ordinary programs, cameras and backup tools write. Anything else on a great many files is news.
    const USUAL = new Set(("txt doc docx docm dot dotx xls xlsx xlsm xlsb ppt pptx pps ppsx odt ods odp rtf csv pdf xml json yml yaml html htm css js ts py sh ps1 bat cmd md log ini cfg conf " +
      "jpg jpeg png gif bmp tif tiff heic heif webp svg psd ai raw cr2 cr3 nef arw dng orf rw2 xmp aae thm lrv lrcat lrdata mov mp4 m4v avi mkv wmv mpg mpeg 3gp mts m2ts vob srt sub " +
      "mp3 m4a m4p aac flac wav ogg wma aiff m3u zip rar gz tgz bz2 xz zst tar cab iso img dmg vhd vhdx vmdk ova exe msi dll sys so deb rpm apk ipa pkg app plist db sqlite mdb accdb dbf " +
      "pst ost eml msg mbox vcf ics dwg dxf stl obj step epub mobi azw3 nfo sfv torrent part partial crdownload download tmp temp bak old orig swp lock lnk url dat bin idx index pack " +
      "bands band bundle sparsebundle sparseimage backupbundle bkf bkp bkc vbk vib vrb vbm tib tibx spf spi mrimg hbk bucket chunk cache thumb ds_store " +
      "raf sr2 srw pef x3f 3fr iiq kdc mef mrw erf dcr braw r3d java c h cpp hpp cs go rs rb php swift kt scala m pl r lua jsx tsx vue scss less toml tex " +
      "one onetoc2 pages numbers key indd qbw qbb tax mpp vsd vsdx pub wpd fit gpx kml sav ttf otf woff fon cur ico icns mo po class jar war").split(" "));
    const DOCUMENT = /^(?:docx?|docm|xlsx?|xlsm|pptx?|pdf|odt|ods|odp|rtf|txt|csv|jpe?g|png|gif|tiff?|heic|raw|cr2|nef|dng|psd|mp4|mov|avi|mkv|mp3|m4a|zip|pst|dwg|mdb|accdb|sqlite|db|vmdk|vhdx?|vbk)$/i;
    // Endings and note names that storage ransomware is known for: DeadBolt, eCh0raix, SynoLocker.
    const RANSOM_END = /^(?:deadbolt|encrypt|encrypted|locked|crypt|crypted|synolock|enc|qlocker)$/i;
    // "How to back up" is an ordinary paper. The notes say how to get files or data back.
    const RANSOM_NOTE = /(?:^|[\/\\])(?:!{1,5}\s?)?(?:READ_?ME_?FOR_?DECRYPT|README_FOR_DECRYPT|HOW_?TO_?(?:RECOVER|DECRYPT|(?:BACK|RESTORE)_?(?:YOUR_?|MY_?|ALL_?)?(?:FILES?|DATA))\w{0,20}|DECRYPT_?INSTRUCTIONS?\w{0,10}|!{2,5}\s?READ_?ME)[^\/\\]{0,10}\.(?:txt|html?|hta)$|(?:^|[\/\\])!!!READ_ME\.txt$/i;
    const opOf = (s) => (/^(?:del|delete|deleted|remove|removed|unlink|rmdir)\b/i.test(s) ? "delete" : /^(?:rename|renamed|move|moved)\b/i.test(s) ? "rename" : /^(?:write|written|create|created|add|added|upload|uploaded|copy|copied|edit|modify|create_open)\b/i.test(s) ? "write" : "");
    const endingOf = (p) => { const m = /\.([^.\/\\]{1,20})$/.exec(p); return m ? m[1].toLowerCase() : ""; };
    // ``stays`` is for a move that gives one path only: a moved file keeps its name.
    function moved(G, at, op, user, ip, file, proto, from, stays) {
      // A rename can be written "old -> new": the new name is what counts.
      const both = String(file || "").split(/\s{0,3}(?:->|=>|→)\s{0,3}/), name = both[both.length - 1].slice(-400);
      const kept = both.length > 1 ? endingOf(both[0]) === endingOf(name) : !!stays;
      // A note that is deleted is somebody tidying up.
      if (op !== "delete" && RANSOM_NOTE.test(name)) matter(G, "note|" + user + "|" + ip, at, { kind: "nas-files", what: "A ransom note was written to a share", who: user, host: ip, path: safe(name, 300), detail: "A file named like a ransom note", sign: "ransom-note", level: "high", from });
      const key = user + "\n" + ip;
      let k = G.ops.get(key);
      if (!k) { if (G.ops.size >= 2000) return; G.ops.set(key, k = { user, ip, proto, from, local: at.local, delete: [], rename: [], write: [], ends: new Map(), sample: { delete: [], rename: [], write: [] } }); }
      const list = k[op];
      if (list.length < MOST.times) list.push(at.t);
      const sample = k.sample[op];
      if (sample.length < 5) sample.push(safe(name, 200));
      // A file that keeps its ending was not given a new one.
      if (op === "delete" || (op === "rename" && kept)) return;
      const parts = name.slice(name.search(/[^\/\\]*$/)).split(".");
      if (parts.length < 2) return;
      const end = parts[parts.length - 1].toLowerCase(), inner = parts.length > 2 ? parts[parts.length - 2] : "";
      // Written files count only with a second ending on a document, so that a backup of odd files is left alone.
      const double = DOCUMENT.test(inner);
      const odd = RANSOM_END.test(end) || (!USUAL.has(end) && /^[\w-]{2,20}$/.test(end) && (op === "rename" || double)) || (end === "7z" && double);
      if (!odd) return;
      let e = k.ends.get(end);
      if (!e) { if (k.ends.size >= 100) return; k.ends.set(end, e = { times: [], names: [] }); }
      if (e.times.length < MOST.times) e.times.push(at.t);
      if (e.names.length < MOST.rows) e.names.push(safe(name, 200));
    }
    // The most that fall within one hour, and when that hour was.
    function most(times) {
      times.sort((a, b) => a - b);
      let best = 0, first = 0, last = 0;
      for (let i = 0, j = 0; i < times.length; i++) {
        while (times[i] - times[j] > HOUR) j++;
        if (i - j + 1 > best) { best = i - j + 1; first = times[j]; last = times[i]; }
      }
      return { n: best, first, last };
    }
    function waves(G) {
      for (const k of G.ops.values()) {
        const from = k.from, far = outside(k.ip), by = { who: k.user, host: k.ip, from };
        const add = (key, w, e) => {
          const m = matter(G, key + "|" + k.user + "|" + k.ip, { t: w.last, local: k.local }, e);
          if (m) { m.first = w.first; m.count = w.n; }
        };
        let named = false;
        for (const [end, e] of k.ends) {
          const w = most(e.times);
          if (w.n < WAVE) continue;
          named = true;
          add("wave|" + end, w, { kind: "nas-files", what: "Many files were given a new ending", ...by, path: e.names[0] || "", detail: `${count(w.n)} files ending .${end} within an hour. For example ${e.names.slice(0, 3).join("; ")}`, sign: "rename-wave", level: "high" });
          G.lists.push({ title: "Files given the ending ." + end, who: k.user, from, t: w.last, rows: e.names });
        }
        const d = most(k.delete);
        if (d.n >= MANY_DELETED || (far && d.n >= FAR_DELETED)) add("deleted", d, { kind: "nas-files", what: "Many files were deleted in a short time", ...by, path: k.sample.delete[0] || "",
          detail: `${count(d.n)} within an hour. For example ${k.sample.delete.slice(0, 3).join("; ")}`, sign: "delete-wave", level: d.n >= VERY_MANY || far ? "high" : "medium" });
        const r = most(k.rename);
        if (!named && (r.n >= MANY_RENAMED || (far && r.n >= WAVE))) add("renamed", r, { kind: "nas-files", what: "Many files were renamed or moved in a short time", ...by, path: k.sample.rename[0] || "",
          detail: `${count(r.n)} within an hour. For example ${k.sample.rename.slice(0, 3).join("; ")}`, sign: "rename-many", level: "medium" });
        const x = most(k.write);
        if (!named && far && x.n >= WAVE) add("written", x, { kind: "nas-files", what: "Many files were written from an internet address", ...by, path: k.sample.write[0] || "",
          detail: `${count(x.n)} within an hour. For example ${k.sample.write.slice(0, 3).join("; ")}`, sign: "write-wave", level: "medium" });
      }
    }

    // ---- sign-ins
    function signedIn(G, at, ok, user, ip, proto, from) {
      user = safe(user === "---" ? "" : user, 80);
      proto = tidy(proto === "---" ? "" : proto, 30);
      ip = address(ip);
      if (!ip || /^(?:127\.|::1$)/.test(ip)) return;
      if (outside(ip)) saw(G, ip, at.t, ok ? `Signed in as ${user || "an unnamed account"}${proto ? " over " + proto : ""}` : "Sign-in failed");
      if (ok) { if (G.signs.length < MOST.times) G.signs.push({ at, user, ip, proto, from }); return; }
      let f = G.fails.get(ip);
      if (!f) { if (G.fails.size >= 20000) return; G.fails.set(ip, f = { times: [], users: new Set(), proto: new Set(), local: at.local, from }); }
      if (f.times.length < MOST.times) f.times.push(at.t);
      if (user && f.users.size < 200) f.users.add(user);
      if (proto) f.proto.add(proto);
    }
    function signIns(G) {
      for (const [ip, f] of G.fails) {
        f.times.sort((a, b) => a - b);
        let best = 0;
        for (let i = 0, j = 0; i < f.times.length; i++) { while (f.times[i] - f.times[j] > DAY) j++; best = Math.max(best, i - j + 1); }
        if (best < GUESSES) continue;
        const names = [...f.users];
        const m = matter(G, "guess|" + ip, { t: f.times[f.times.length - 1], local: f.local }, { kind: "nas-guess", what: "Passwords were guessed", who: names.length === 1 ? names[0] : "", host: ip, path: "",
          detail: `${count(f.times.length)} failed tries from ${ip}${f.proto.size ? " over " + [...f.proto].slice(0, 4).join(", ") : ""}${names.length ? `, for ${count(names.length)} account names among them ${names.slice(0, 4).join(", ")}` : ""}`, sign: "guessing", level: "medium", from: f.from });
        if (m) { m.first = f.times[0]; m.count = f.times.length; }
      }
      // How many failed tries from an address came in the day before a time.
      const before = (ip, t) => {
        const f = G.fails.get(ip);
        if (!f) return 0;
        const upto = (x) => { let lo = 0, hi = f.times.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (f.times[mid] <= x) lo = mid + 1; else hi = mid; } return lo; };
        return upto(t) - upto(t - DAY);
      };
      G.signs.sort((a, b) => a.at.t - b.at.t);
      for (const s of G.signs) {
        const tries = before(s.ip, s.at.t), far = outside(s.ip), many = tries >= (far ? BEFORE : GUESSES);
        if (!far && !many) continue;
        matter(G, `signin|${s.ip}|${s.user}|${s.proto}`, s.at, { kind: "nas-signin", what: many ? "Signed in after many wrong passwords" : "Signed in from the internet", who: s.user, host: s.ip, path: "",
          detail: `From ${s.ip}${s.proto ? " over " + s.proto : ""}${many ? `, after ${count(tries)} failed tries in the day before` : ""}`, sign: many ? "after-failures" : "internet", level: many ? "high" : "medium", from: s.from });
      }
    }

    // ---- what a line of a system log says
    const AUTO = /\b(?:rotat\w*|retention|schedul\w*|prun\w*|polic(?:y|ies)|expired?|automatic\w*|recycl\w* rule|snapper|version limit)\b/i;
    const NAME = "[\\[\"'“]([^\\]\"'”]{1,64})[\\]\"'”]";
    const MADE = [
      new RegExp("\\b(create|created|add|added|delete|deleted|remove|removed)\\b[^\\[\\]\"'.]{0,30}?\\b(?:user|account)(?: account)?\\s{0,3}:?\\s{0,3}" + NAME, "i"),
      new RegExp("\\b(?:user|account)(?: account)?\\s{0,3}" + NAME + "\\s{0,3}(?:(?:was|has been|is)\\s{1,3})?(?:successfully\\s{1,3})?(created|added|deleted|removed)\\b", "i"),
      /\b(created|added|deleted|removed)\b (?:a )?(?:new )?(?:local )?user(?: account)?:? (?!\[|to\b|from\b|group\b|account\b|interface\b|data\b|folder\b|home\b|settings?\b|profile\b|script\b|defined\b)([\w.$@-]{2,64})/i,
    ];
    const GUARD = /\b(firewall|auto[- ]?block|account protection|antivirus|anti-virus|malware remover|security (?:advisor|counselor)|2-step verification|two-step verification|qufirewall|ip access protection)\b/i;
    const OFF = /\b(?:disabled|turned off|deactivated|stopped)\b/i;
    const THING = "\\b(snapshots?|volume|storage pool|storage space|raid (?:group|array)|LUN|backup (?:task|job|version|set|vault|destination|folder)s?|backups?)\\b";
    const GONE = "\\b(?:delet(?:ed|e|ing)|remov(?:ed|e|ing)|destroy(?:ed)?|wiped?|formatted)\\b";
    // "Deleted files from volume 1" deletes no volume, so nothing may stand between that says where from.
    const DESTROYED = [new RegExp(GONE + "(?:(?!\\b(?:from|on|in|files?|user)\\b).){0,50}?" + THING, "i"), new RegExp(THING + "(?:(?!\\b(?:files?|user)\\b).){0,90}?" + GONE, "i")];
    function message(G, at, text, who, ip, from, via, box) {
      const s = tidy(text, 2000);
      if (!s) return;
      who = safe(who === "---" || /^system$/i.test(who || "") ? "" : who, 80);
      ip = address(ip) || address((/(?:from|ip|address)\s{0,3}[:=]?\s{0,3}\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){3,7})\]?/i.exec(s) || [])[1]);
      if (/^(?:127\.|::1$)/.test(ip)) ip = ""; // the box talking to itself
      const named = (new RegExp("^\\s{0,3}(?:\\[[^\\]]{1,30}\\]\\s{0,3})?(?:user|cifs client|client)\\s{0,3}" + NAME + "\\s{0,3}from\\b", "i").exec(s) || [])[1];
      if (named) who = safe(named, 80);
      const shown = safe(s, 300);
      const add = (kind, key, what, sign, level, extra) => {
        if (ip && outside(ip)) saw(G, ip, at.t, what);
        matter(G, kind + "|" + key + "|" + who + "|" + ip, at, { kind, what, who, host: ip, path: "", detail: shown, sign, level: ip && outside(ip) && level === "medium" ? "high" : level, from, ...extra });
      };
      // sign-ins
      const bad = /\bfail(?:ed|ure)? to (?:log ?in|sign ?in|connect via)\b|\b(?:log ?in|sign-?in|authentication|password) fail|\bfailed (?:password|log ?in|sign ?in|publickey)\b|\bincorrect password\b|\bwrong password\b/i.test(s);
      const good = !bad && /\b(?:logged in|signed in|log ?in succe\w+|successfully (?:log|sign)\w* ?(?:in)?|accepted (?:password|publickey)|accessed the shared folder)\b|\blogin success\b/i.test(s);
      if (bad || good) {
        const user = named || (/\b(?:for(?: invalid user| illegal user)?|user)\s{1,3}(?!from\b)[\["']?([\w.$@\\-]{1,64})/i.exec(s) || [])[1] || who;
        const proto = (/\b(?:to|via)\s{1,3}\[?(DSM|SSH|FTP|SFTP|SMB|AFP|rsync|WebDAV|File ?Station|Telnet)\b/i.exec(s) || [])[1] || via || (/\b(?:via|over|through)\s{1,3}\[?([A-Za-z][\w -]{1,20}?)\]?(?=[\s.,]|$)(?! with)/i.exec(s) || [])[1] || (/\bssh2?\b/i.test(s) ? "SSH" : /\bsmb|cifs\b/i.test(s) ? "SMB" : /\bftp\b/i.test(s) ? "FTP" : "");
        signedIn(G, at, good, user, ip, /^(?:password|otp|passkey)$/i.test(proto) ? "" : proto, from);
        return;
      }
      // an address the box shut out by itself, after too many wrong passwords
      const blocked = /\bhost \[([^\]]{1,60})\] was blocked\b/i.exec(s);
      if (blocked) {
        ip = address(blocked[1]) || ip;
        if (ip && outside(ip)) saw(G, ip, at.t, "Blocked for wrong passwords");
        return void matter(G, "blocked|" + ip, at, { kind: "nas-guess", what: "An address was blocked for too many wrong passwords", who: "", host: ip, path: "", detail: shown, sign: "guessing", level: "low", from });
      }
      // passwords and names of accounts
      const changed = new RegExp("\\bpassword of (?:the )?user\\s{0,3}" + NAME, "i").exec(s) || new RegExp("\\buser\\s{0,3}" + NAME + "\\s{0,3}was renamed\\b", "i").exec(s);
      if (changed) return add("nas-account", changed[1] + "-changed", "An account was changed", "changed", "medium", { detail: `The account ${safe(changed[1], 64)}. ${shown}` });
      if (who && /\bempty recycle bin of shared folder\b/i.test(s)) return add("nas-destroyed", "bin", "The recycle bin of a share was emptied", "destroyed", "medium");
      // logs cleared
      if ((/\blogs?\b.{0,40}\b(?:cleared|erased|emptied|wiped)\b/i.test(s) || /\b(?:cleared|erased|emptied|wiped|deleted all)\b.{0,30}\blogs?\b/i.test(s)) && !AUTO.test(s) && !/\b(?:old|archiv)/i.test(s)) return add("nas-logs-cleared", "logs", "Logs were cleared", "cleared", "high");
      // antivirus finds
      if (/\b(?:malware|virus|trojan|ransomware|infected|quarantine\w*|threat)\b/i.test(s) && /\b(?:removed|detected|found|quarantined?|infected|cleaned|blocked|deleted)\b/i.test(s)
        && !/\b(?:infected(?: files?| items?)?|threats?(?: found| detected)?|virus(?:es)?(?: found| detected)?|malware(?: found)?)\s{0,2}[:=]\s{0,2}0\b/i.test(s)
        // A scan that somebody set up, changed or took away has found nothing.
        && !(/\b(?:scan (?:job|task|schedule)s?|scheduled scans?)\b/i.test(s) && /\b(?:creat|add|delet|remov|edit|modif|chang)(?:e|ed)?\b/i.test(s) && !/\b(?:infected|trojan|quarantine\w*|detected|found)\b/i.test(s))
        && !/\bno (?:\w+ ){0,2}(?:threats?|malware|virus\w*|infected|problem)|\b0 (?:\w+ )?(?:threats?|infected|virus)|\b(?:definition|signature|database) |\bnot (?:found|detected|infected)|\b(?:enabled|disabled|installed|updated)\b/i.test(s)) return add("nas-malware", shown.slice(0, 80), "An antivirus or malware scan found something", "found", "high");
      // snapshots, backups and volumes
      const what = DESTROYED[0].exec(s) || DESTROYED[1].exec(s);
      if (what && !/\b(?:usb|external|eject\w*|unmount\w*|failed|unable|cannot|could not|notification)\b/i.test(s)) {
        if (AUTO.test(s)) return;
        // A QNAP line with no account and no address is the box itself, which deletes old snapshots as it goes.
        if (box && /snapshot/i.test(what[1])) { G.own++; return; }
        const word = /snapshot/i.test(what[1]) ? "Snapshots were deleted" : /backup/i.test(what[1]) ? "A backup was deleted" : "A volume or storage pool was deleted";
        return add("nas-destroyed", word, word, "destroyed", "high", { level: "high" });
      }
      // accounts and administrator rights
      const admins = /\b(?:added|joined|assigned|moved)\b.{0,80}\b(?:to|into)\b.{0,20}\badministrators?\b|\badministrators?\b.{0,20}\bgroup\b.{0,40}\b(?:added|joined)\b|\bwas added (?:to )?(?:the )?group \[administrators\]|\b(?:granted|given)\b.{0,30}\badmin(?:istrator)? (?:rights?|privileges?)/i.test(s);
      if (admins && !/\bremoved\b/i.test(s)) {
        const user = (new RegExp("\\b(?:user|account|member)\\s{0,3}" + NAME, "i").exec(s) || /\b(?:user|added)\s{1,3}(?!to\b)["']?([\w.$@-]{2,64})/i.exec(s) || [])[1] || "";
        return add("nas-admin", user, "An account was given administrator rights", "rights", "medium", { path: "", detail: shown });
      }
      for (let i = 0; i < MADE.length && !/\bfrom\s{0,3}\[/i.test(s) && !/\b(?:shared? folder|group|file|package)\b/i.test(s); i++) {
        const m = MADE[i].exec(s);
        if (!m) continue;
        const user = safe(i === 1 ? m[1] : m[2], 64), verb = (i === 1 ? m[2] : m[1]).toLowerCase(), gone = /^(?:delet|remov)/.test(verb);
        G.accounts.set(user.toLowerCase(), { sid: "", name: user, folder: "", t: at.t });
        return add("nas-account", user + (gone ? "-gone" : ""), gone ? "An account was deleted" : "An account was made", gone ? "deleted" : "made", "medium", { detail: `The account ${user}. ${shown}` });
      }
      // shares
      const share = new RegExp("\\bshared? ?folder\\s{0,3}" + NAME, "i").exec(s) || /\b(?:shared? folder|network share)\s{1,3}([\w.$-]{1,64})/i.exec(s);
      if (share || /\b(?:guest access|anonymous (?:ftp|access|login))\b/i.test(s)) {
        const name = share ? safe(share[1], 64) : "";
        if (/\b(?:guest|anonymous|everyone|public access)\b/i.test(s) && /\b(?:enabled|allowed|granted|opened|read\/write|read only|turned on|changed)\b/i.test(s) && !/\b(?:disabled|denied|no access|removed|turned off)\b/i.test(s))
          return add("nas-share", name + "-guest", "A share or service was opened to guests", "guest", "medium", { path: name });
        const m = /\b(created|added|deleted|removed)\b/i.exec(s);
        if (share && m && !/\b(?:file|accessed)\b/i.test(s)) return add("nas-share", name + m[1], /^(?:delet|remov)/i.test(m[1]) ? "A shared folder was deleted" : "A shared folder was made", /^(?:delet|remov)/i.test(m[1]) ? "deleted" : "made", /^(?:delet|remov)/i.test(m[1]) ? "medium" : "low", { path: name });
      }
      // remote shells and protection
      const shell = /\b(ssh|telnet)\b(?: service| server| access)?.{0,20}\b(?:enabled|turned on)\b|\b(?:enabled?|turned on)\b.{0,10}\b(ssh|telnet)\b/i.exec(s);
      if (shell && !/\bdisabled\b/i.test(s)) { const n = (shell[1] || shell[2]).toUpperCase() === "SSH" ? "SSH" : "Telnet"; return add("nas-guard-off", n, n + " was switched on", n.toLowerCase() + "-on", "medium"); }
      const guard = GUARD.exec(s);
      if (guard && OFF.test(s) && !/\b(?:scan|task) (?:was )?stopped\b/i.test(s)) return add("nas-guard-off", guard[1].toLowerCase(), "A protection was switched off", "protection-off", "medium", { detail: shown });
      // packages and firmware
      if (/\b(?:package|application|app center|qpkg|add-on)\b/i.test(s) && /\binstall/i.test(s) && !/\b(?:uninstall|fail)/i.test(s)) {
        const odd = /\b(?:manual\w*|unsigned|unknown (?:source|publisher)|third[- ]party|untrusted|not verified|without (?:a )?(?:digital )?signature)\b/i.test(s);
        return add("nas-package", shown.slice(0, 80), odd ? "A package was put in by hand or from an unknown source" : "A package was installed", odd ? "by-hand" : "installed", odd ? "medium" : "low");
      }
      if (/\b(?:firmware|DSM|QTS|QuTS hero|ReadyNASOS|system software)\b.{0,60}\b(?:updated|upgraded|downgraded|installed)\b/i.test(s) && !/\b(?:check\w*|available|fail\w*|package|definition)\b/i.test(s)) {
        const down = /\bdowngrad|\bmanual/i.test(s);
        return add("nas-firmware", shown.slice(0, 80), "The system software was changed", down ? "downgraded" : "updated", down ? "medium" : "low");
      }
      // disks
      if (/\b(?:bad sectors?|S\.M\.A\.R\.T|smart (?:error|fail|warning)|disk \d.{0,30}(?:fail|error)|degraded)\b/i.test(s)) G.disk++;
    }

    // ---- what runs by itself
    const LOCALHOST = /\b(?:127\.0\.0\.1|localhost)\b/;
    // flock's first word is the file it locks, which says nothing of what is run.
    const FLOCK = /(?:\/usr(?:\/local)?\/bin\/)?\bflock[ \t]{1,9}(?:-\S{1,20}[ \t]{1,9}(?:\d{1,6}[ \t]{1,9})?){0,4}(?![-\d])\S{1,200}[ \t]{1,9}(?:-c[ \t]{1,9})?/g;
    function telling(whole) {
      const command = whole.replace(FLOCK, " ");
      if (/\b(?:wget|curl|tftp|ftpget)\b/.test(command) && !LOCALHOST.test(command) && (/https?:\/\/|ftp:\/\/|\btftp\b|\bftpget\b|(?:\d{1,3}\.){3}\d/.test(command))) return "Downloads from another machine";
      if (/\bbase64\s{1,3}(?:-d\b|--decode)|\/dev\/tcp\/|\b(?:nc|ncat)\b[^|;]{0,80}\s-e\s/.test(command)) return "Runs hidden or coded commands";
      const run = command.replace(/\d?>{1,2}\s{0,3}(?:&\d|[^\s;&|]+)/g, " ");
      if (/(?:^|[\s;&|="'])(?:\/tmp|\/dev\/shm|\/var\/tmp)\/[^\s;&|"']+/.test(run) && !/^\s*(?:rm|find|ls|cat)\b/.test(run)) return "Runs a file from a temporary folder";
      if (/(?:^|[\s;&|="'])\/[^\s;&|"']{0,200}\/\.(?!qpkg\b|config\b|@|qos\b|liveupdate\b)[\w][^\s\/;&|"']{0,60}(?:\/|(?=[\s;&|"']|$))/.test(run)) return "Runs something from a hidden folder";
      return "";
    }
    function startLine(G, line, kind, rows) {
      let s = line.trim();
      if (!s || s.startsWith("#")) return;
      if (kind === "cron") { const m = /^(?:@\w+|(?:[\d*\/,\-A-Za-z]{1,40}\s{1,9}){4}[\d*\/,\-A-Za-z]{1,40})\s{1,9}(.+)$/.exec(s); if (!m) return; s = m[1]; }
      G.records++;
      const why = telling(s), shown = safe(s, 500);
      if (rows.length < MOST.rows) rows.push({ text: shown, note: why });
      if (!why) return;
      const t = G.where.modified;
      if (!t) return;
      matter(G, "task|" + shown, { t, local: false }, { kind: "nas-task", what: kind === "autorun" ? "autorun.sh runs something that does not look right" : "A scheduled task runs something that does not look right", who: "", host: "", path: "", command: safe(s, 2000),
        detail: `${why}: ${cut(shown, 250)}. The time is when the file last changed.`, sign: kind, level: "high", from: G.where.name });
      const ip = address((FIND_IP.exec(s) || [""])[0]);
      if (outside(ip)) saw(G, ip, t, "Named in what the box runs by itself");
    }

    // ---- one record, wherever it came from
    const CONN_TYPE = ["", "SMB", "FTP", "HTTP", "NFS", "AFP", "Telnet", "SSH", "iSCSI"];
    const ACTION = ["", "DEL", "READ", "WRITE", "OPEN", "MKDIR", "NFSMOUNT_SUCC", "NFSMOUNT_FAIL", "RENAME", "LOGIN_FAIL", "LOGIN_SUCC", "LOGOUT", "NFSUMOUNT", "COPY", "MOVE", "ADD"];
    function record(G, r, from) {
      if (!r.at) return;
      G.records++;
      const t = r.at.t;
      if (!G.from || t < G.from) G.from = t;
      if (t > G.to) G.to = t;
      const action = /^\d{1,2}$/.test(r.action) ? ACTION[+r.action] || "" : String(r.action || "").trim();
      const proto = /^\d$/.test(r.proto) ? CONN_TYPE[+r.proto] : r.proto;
      if (action) {
        if (/log(?:in|on)?[_ ]?(?:fail|err)|fail.{0,12}log ?in/i.test(action)) return signedIn(G, r.at, false, r.user, r.ip, proto, from);
        if (/log(?:in|on)?[_ ]?(?:succ|ok)|^log ?in\b|mount_succ/i.test(action)) return signedIn(G, r.at, true, r.user, r.ip, proto, from);
        const op = opOf(action);
        if (op) {
          const ip = address(r.ip), user = safe(r.user, 80);
          if (outside(ip)) saw(G, ip, t, `${op === "delete" ? "Deleted" : op === "rename" ? "Renamed" : "Wrote"} files${proto ? " over " + proto : ""}`);
          return moved(G, r.at, op, user, ip, r.res || r.msg, proto, from, /^moved?\b/i.test(action));
        }
        const ip = address(r.ip);
        if (outside(ip)) saw(G, ip, t, "Used the box");
        if (!r.msg) return;
      }
      message(G, r.at, r.msg, r.user, r.ip, from, /^\d*$/.test(proto) ? "" : proto, r.box);
    }

    // ---- columns: the names that could be confirmed, then anything that says the same
    function columnsIn(names) {
      const low = names.map((n) => String(n).toLowerCase().replace(/[^a-z]+/g, ""));
      const find = (...tries) => { for (const rx of tries) { const i = low.findIndex((n) => rx.test(n)); if (i >= 0) return i; } return -1; };
      return {
        date: find(/^(?:event|conn)?date$/), clock: find(/^(?:event|conn)?time$/),
        time: find(/^(?:time|timestamp|utcsec|datetime|datetimeutc|datatime|logtime)$/, /dateandtime|datetime|^date.*time/, /^(?:event|conn)?time$/, /^(?:event|conn)?date$/),
        user: find(/^(?:username|eventuser|connuser|users?)$/, /user|account/),
        ip: find(/^(?:ip|eventip|connip|sourceip|ipaddress|clientip)$/, /sourceip|ipaddress|^from$/),
        proto: find(/^(?:protocol|connserv|connectiontype|connservice|service)$/, /^conntype$/),
        action: find(/^(?:cmd|connaction|action|operation)$/),
        res: find(/^(?:filename|connres|accessedresources|resource|resources|file|filepath|path)$/),
        msg: find(/^(?:msg|eventdesc|content|description|message|eventdescription)$/, /^event$/, /^log$/, /desc|content|message/),
        level: find(/^(?:level|loglevel|eventtype|severity|type)$/),
      };
    }
    function row(G, c, get, from) {
      let at = null;
      if (c.date >= 0 && c.clock >= 0 && c.date !== c.clock) at = stamp(`${get(c.date)} ${get(c.clock)}`, G.where.modified);
      if (!at && c.time >= 0) at = stamp(get(c.time), G.where.modified);
      const s = (i) => (i < 0 ? "" : tidy(get(i), 2000));
      record(G, { at, user: s(c.user), ip: s(c.ip), proto: s(c.proto), action: s(c.action), res: s(c.res), msg: s(c.msg) }, from);
    }

    // ---- NetApp ONTAP
    function ontapAudit(G, line, from) {
      const parts = line.split(" :: ").map((p) => p.trim());
      if (parts.length < 4) return false;
      const at = stamp(parts[0], G.where.modified);
      if (!at) return true;
      G.records++;
      const status = parts[parts.length - 1], command = parts[parts.length - 2], who = parts[parts.length - 3], mid = parts.slice(1, -3).join(" ");
      const ip = address((FIND_IP.exec(mid) || [""])[0]), user = safe(who.slice(who.lastIndexOf(":") + 1), 80), proto = (/:(ssh|ontapi|http|console|rest)\b/i.exec(parts[1]) || [])[1] || "";
      if (!G.from || at.t < G.from) G.from = at.t;
      if (at.t > G.to) G.to = at.t;
      if (/^(?:logging in|login attempt)$/i.test(command)) { signedIn(G, at, !/error|fail/i.test(status), user, ip, proto, from); return true; }
      if (/authentication fail|login fail/i.test(status + " " + command)) { signedIn(G, at, false, user, ip, proto, from); return true; }
      if (!/^success/i.test(status)) return true;
      if (outside(ip)) saw(G, ip, at.t, "Ran commands on the storage system");
      const add = (kind, what, sign, level) => matter(G, `${kind}|${what}|${user}|${ip}`, at, { kind, what, who: user, host: ip, path: "", command: safe(command, 1000), detail: safe(command, 300), sign, level, from });
      if (/\bsnapshot\s+(?:delete|autodelete|policy (?:delete|remove))|DELETE \/api\/storage\/volumes\/[^\/\s]+\/snapshots/i.test(command)) add("nas-destroyed", "Snapshots were deleted", "destroyed", "high");
      else if (/^(?:volume|aggregate|storage aggregate|vserver|lun)\s+(?:delete|destroy|offline)\b|DELETE \/api\/storage\/(?:volumes|aggregates)\//i.test(command)) add("nas-destroyed", "A volume or storage was deleted or taken offline", "destroyed", "high");
      else if (/^snapmirror\s+(?:delete|break|release)\b|^snapvault .*delete/i.test(command)) add("nas-destroyed", "A copy of the data to another system was broken off", "destroyed", "high");
      else if (/^security\s+login\s+create\b/i.test(command)) add("nas-account", "An account was made", "made", "medium");
      else if (/^security\s+login\s+delete\b/i.test(command)) add("nas-account", "An account was deleted", "deleted", "medium");
      else if (/^security\s+login\s+(?:modify|password|role)\b/i.test(command)) add("nas-account", "An account was changed", "changed", "medium");
      else if (/^(?:vserver )?(?:cifs )?share\s+create\b|^vserver cifs share create/i.test(command)) add("nas-share", "A shared folder was made", "made", "low");
      else if (/anti-ransomware.*(?:disable|pause)|^vserver (?:fpolicy|vscan).*(?:disable|delete)|^security multi-admin-verify modify .*false/i.test(command)) add("nas-guard-off", "A protection was switched off", "protection-off", "high");
      else if (/^(?:vserver audit (?:disable|delete)|security audit (?:modify|log delete)|event log delete|cluster log-forwarding delete)/i.test(command)) add("nas-logs-cleared", "Logging was switched off or changed", "cleared", "high");
      return true;
    }
    function ontapEms(G, line, from) {
      const m = /\[([\w.-]{1,64}):([\w.]{3,80}):([a-z]+)\]:?\s*(.*)$/i.exec(line);
      if (!m || !m[2].includes(".")) return false;
      const at = stamp(line.replace(/^\s*\[?\?*\]?\s*/, ""), G.where.modified);
      if (!at) return true;
      G.records++;
      if (!G.from || at.t < G.from) G.from = at.t;
      if (at.t > G.to) G.to = at.t;
      G.computers.add(m[1]);
      if (/^(?:callhome\.arw\.activity\.seen|arw\.volume\.state|callhome\.andi)/i.test(m[2]) && !/enabled|learning|dry.run/i.test(m[4]))
        matter(G, "arw|" + m[2], at, { kind: "nas-malware", what: "The storage system's ransomware protection raised an alert", who: "", host: "", path: "", detail: safe(m[2] + ": " + m[4], 300), sign: "found", level: "high", from });
      else if (/^(?:disk\.|raid\.)/i.test(m[2]) && /fail|error/i.test(m[4])) G.disk++;
      return true;
    }

    // ---- TrueNAS
    function truenas(G, line, from) {
      const i = line.indexOf("{", line.indexOf("TNAUDIT") - 3);
      let o = null;
      try { o = JSON.parse(line.slice(line.indexOf("{"), line.lastIndexOf("}") + 1)); } catch (e) { try { o = JSON.parse(line.slice(i, line.lastIndexOf("}") + 1)); } catch (e2) { return; } }
      o = (o && o.TNAUDIT) || o;
      if (!o || typeof o !== "object") return;
      const inner = (v) => { if (typeof v !== "string") return v || {}; try { return JSON.parse(v) || {}; } catch (e) { return {}; } };
      const data = inner(o.event_data), at = stamp(String(o.time || ""), G.where.modified) || stamp(line, G.where.modified);
      if (!at) return;
      if (o.time && !/[Z+]/.test(o.time)) at.local = false; // the documentation says UTC
      G.records++;
      if (!G.from || at.t < G.from) G.from = at.t;
      if (at.t > G.to) G.to = at.t;
      const user = safe(o.user, 80), ip = address(o.addr), ok = o.success !== false && o.success !== "false", event = String(o.event || "").toUpperCase(), proto = String(o.svc || "").toUpperCase() === "SMB" ? "SMB" : "";
      if (event === "AUTHENTICATION") return signedIn(G, at, ok, user, ip, proto || "the web page or API", from);
      if (!ok) return;
      const file = data.file && typeof data.file === "object" ? data.file.path || (data.file.name) : data.path;
      const dst = data.dst_file && (data.dst_file.path || data.dst_file.name);
      if (event === "UNLINK") return moved(G, at, "delete", user, ip, file, proto, from);
      if (event === "RENAME") return moved(G, at, "rename", user, ip, dst && file ? `${file} -> ${dst}` : dst || file, proto, from);
      // Samba calls every opening of a file CREATE. Only one that can make or replace the file is a write.
      const disposition = String((data.parameters && data.parameters.CreateDisposition) || "");
      if (/^(?:OPEN|OPEN_IF)$/i.test(disposition)) { if (outside(ip)) saw(G, ip, at.t, "Opened files"); return; }
      if (event === "CREATE" || event === "CREATE_OPEN" || event === "WRITE") return moved(G, at, "write", user, ip, file, proto, from);
      if (event !== "METHOD_CALL") return;
      const method = String(data.method || ""), about = safe(data.description || method + " " + JSON.stringify(data.params || []).slice(0, 200), 300);
      const add = (kind, what, sign, level) => { if (outside(ip)) saw(G, ip, at.t, what); matter(G, `${kind}|${what}|${user}|${ip}`, at, { kind, what, who: user, host: ip, path: "", detail: about, sign, level, from }); };
      if (/snapshot\w*\.(?:delete|destroy)/i.test(method)) add("nas-destroyed", "Snapshots were deleted", "destroyed", "high");
      else if (/^(?:pool\.(?:export|destroy|delete)|pool\.dataset\.delete|zfs\.dataset\.delete|disk\.wipe|replication\.delete|cloudsync\.delete)/i.test(method)) add("nas-destroyed", "A dataset, pool or backup task was deleted", "destroyed", "high");
      else if (/^user\.create/i.test(method)) add("nas-account", "An account was made", "made", "medium");
      else if (/^user\.delete/i.test(method)) add("nas-account", "An account was deleted", "deleted", "medium");
      else if (/^sharing\.\w+\.create/i.test(method)) add("nas-share", "A shared folder was made", "made", "low");
      else if (/^(?:ssh\.update|service\.(?:start|control))/i.test(method) && /ssh/i.test(about)) add("nas-guard-off", "SSH was switched on", "ssh-on", "medium");
      else if (/^(?:cronjob|initshutdownscript)\.(?:create|update)/i.test(method)) add("nas-task", "A task was set to run by itself", "made", "medium");
      else if (/^audit\.(?:update|delete)/i.test(method)) add("nas-logs-cleared", "Logging was switched off or changed", "cleared", "medium");
    }

    // ---- Dell PowerScale (Isilon) protocol audit
    // After "audit_protocol" come parts joined by "|". Their places differ between versions, so each is known by what it is.
    const ONEFS_OP = /^(?:OPEN|CLOSE|CREATE|DELETE|RENAME|READ|WRITE|SET_SECURITY|GET_SECURITY|LOGON|LOGOFF|TREE_CONNECT)$/;
    function onefs(G, line, from) {
      const m = /audit_protocol(?:\[\d{1,10}\]:?| \d{1,10} - -)?\s{0,3}(.*)$/.exec(line);
      if (!m) return;
      const parts = m[1].split("|").slice(0, 40), k = parts.findIndex((p) => ONEFS_OP.test(p));
      if (k < 0) return;
      const head = line.replace(/^<\d{1,3}>(?:1 )?/, ""), at = stamp(head, G.where.modified) || stamp(line, G.where.modified);
      if (!at) return;
      G.records++;
      if (!G.from || at.t < G.from) G.from = at.t;
      if (at.t > G.to) G.to = at.t;
      const node = /^\S{1,40}\s+(\S{1,80}?)(?:\(id\d+\))?\s+audit_protocol/.exec(head);
      if (node) G.computers.add(node[1]);
      const ip = address(parts.slice(0, k).find((p) => address(p)) || ""), user = safe(parts[0].trim(), 80), op = parts[k], ok = /^SUCCESS/i.test(parts[k + 1] || "");
      const paths = parts.slice(k + 2).filter((p) => /^\/ifs\//i.test(p));
      const proto = parts.slice(0, k).find((p) => /^(?:SMB|NFS|HDFS|S3|FTP|HTTP)$/i.test(p)) || "";
      if (op === "LOGON") return signedIn(G, at, ok, user, ip, proto, from);
      if (!ok) return;
      if (ip && outside(ip)) saw(G, ip, at.t, "Used the storage system");
      if (op === "DELETE" && paths.length) return moved(G, at, "delete", user, ip, paths[paths.length - 1], proto, from);
      if (op === "RENAME" && paths.length) return moved(G, at, "rename", user, ip, paths.length > 1 ? `${paths[0]} -> ${paths[paths.length - 1]}` : paths[0], proto, from);
      if ((op === "CREATE" || (op === "OPEN" && parts.some((p) => /^(?:CREATED|OVERWRITTEN|SUPERSEDED)$/.test(p)))) && paths.length)
        return moved(G, at, "write", user, ip, paths[paths.length - 1], proto, from);
    }

    // ---- Pure Storage FlashArray
    function pure(G, line, from) {
      const m = /\bpurity\.(audit|alert)\b[:\[\]\d]{0,20}\s*(.*)$/i.exec(line);
      if (!m) return;
      const at = stamp(line.replace(/^<\d{1,3}>(?:1 )?/, ""), G.where.modified) || stamp(line, G.where.modified);
      if (!at) return;
      G.records++;
      if (!G.from || at.t < G.from) G.from = at.t;
      if (at.t > G.to) G.to = at.t;
      const array = /\s([\w-]{1,60}?)-ct[01]\s+purity/.exec(line);
      if (array) { G.computers.add(array[1]); fact(G, "Maker", "Pure Storage"); }
      const text = m[2], user = safe((/\bUser:?\s{0,3}'?([\w.@\\-]{1,64})/i.exec(text) || [])[1] || "", 80), ip = address((/\bLocation:?\s{0,3}'?([\da-f.:]{3,45})/i.exec(text) || [])[1]);
      if (m[1].toLowerCase() === "alert") return;
      const c = /\bpure(vol|snap|pgroup|admin|host|hgroup|array|pod|dir|fs|bucket|dns|ds|subnet)\b[ \w-]{0,200}/i.exec(text);
      if (!c) return;
      const command = safe(c[0], 300), thing = c[1].toLowerCase();
      const add = (kind, what, sign, level) => { if (ip && outside(ip)) saw(G, ip, at.t, what); matter(G, `${kind}|${what}|${user}|${ip}`, at, { kind, what, who: user, host: ip, path: "", command, detail: command, sign, level, from }); };
      if (/\b(?:destroy|eradicate)\b/i.test(command)) add("nas-destroyed", /snap/i.test(command) ? "Snapshots were deleted" : "A volume or protection group was deleted", "destroyed", "high");
      else if (/safemode|eradication/i.test(command) && /\b(?:disable|setattr)\b/i.test(command)) add("nas-guard-off", "A protection was switched off", "protection-off", "high");
      else if (thing === "admin" && /\bcreate\b/i.test(command)) add("nas-account", "An account was made", "made", "medium");
      else if (thing === "admin" && /\bdelete\b/i.test(command)) add("nas-account", "An account was deleted", "deleted", "medium");
      else if (thing === "admin" && /\bsetattr\b/i.test(command)) add("nas-account", "An account was changed", "changed", "medium");
    }

    // ---- Veeam Backup and Replication
    // [categoryId=0 instanceId=NNN Name="value" ... Description="..."], with or without a syslog header in front.
    function veeam(G, line, from) {
      const m = /\[categoryId=\d{1,3} instanceId=(\d{1,6}) /.exec(line);
      if (!m) return;
      const id = +m[1];
      const value = (k) => (new RegExp("\\b" + k + '="([^"]{0,300})"').exec(line) || [])[1] || "";
      const text = (/\bDescription="(.{0,1500}?)"\s{0,3}\]\s*$/.exec(line) || /\bDescription="([^"]{0,1500})/.exec(line) || [])[1] || "";
      const head = line.slice(0, m.index).replace(/\[origin[^\]]{0,200}\]\s*$/, "").replace(/^\s*<\d{1,3}>(?:1 )?/, "");
      let at = stamp(head, G.where.modified);
      const dated = !!at;
      if (!at) { if (!G.where.modified) { G.undated++; return; } at = { t: G.where.modified, local: false }; G.undated++; }
      G.records++;
      if (!G.from || at.t < G.from) G.from = at.t;
      if (at.t > G.to) G.to = at.t;
      fact(G, "Maker", "Veeam");
      const server = value("VbrHostName");
      if (server) G.computers.add(safe(server, 80));
      const version = value("VbrVersion");
      if (version) fact(G, "System software", "Veeam Backup and Replication " + version);
      const by = value("UserName") || value("InitiatorName") || (/\bfullName="([^"]{1,80})"/.exec(line) || [])[1] || (/\b(?:by|for) (?:user )?([\w .-]{1,40}\\[\w.$@-]{1,64})/.exec(text) || [])[1] || "";
      const person = safe(by, 80), auto = !by || /(?:^|\\)(?:system|network service|local service)$/i.test(by);
      const ip = address(value("SourceIpAddress") || value("IpAddress") || value("Endpoint"));
      const note = safe(text, 300) + (dated ? "" : " The line gives no time, so this is when the file last changed.");
      const add = (kind, what, sign, level) => { if (ip && outside(ip)) saw(G, ip, at.t, what); matter(G, `${kind}|${what}|${person}|${ip}`, at, { kind, what, who: person, host: /^(?:127\.|::1$)/.test(ip) ? "" : ip, path: "", detail: note, sign, level, from }); };
      if (id === 44001 || id === 44002 || id === 40205) return signedIn(G, at, false, person || "", ip, "Veeam", from);
      if (id === 40210) { if (!auto && G.restores.length < MOST.rows) G.restores.push({ text: safe(text, 300), note: "" }); return; }
      if (id === 41600 || id === 42220) return add("nas-malware", id === 41600 ? "Veeam found signs of malware in a backup" : "A restore point was marked as infected", "found", "high");
      if (id === 41800) return add("nas-destroyed", "An attempt to delete a backup was refused", "destroyed", "medium");
      if (id === 41810) return add("nas-guard-off", "An attempt to change a protected object was refused", "protection-off", "medium");
      if (id === 42230 || id === 42260 || id === 42280) return add("nas-guard-off", "Something was marked clean or left out of malware scans", "protection-off", "medium");
      if (/\b(?:multi-factor authentication|four-eyes authori[sz]ation)\b/i.test(text) && /\bdisabled?\b/i.test(text))
        return add("nas-guard-off", /four/i.test(text) ? "Approval by a second person was switched off" : "Multi-factor sign-in was switched off", "protection-off", "high");
      if (id === 24080) return add("nas-guard-off", "All licences were removed", "protection-off", "medium");
      if (/\bjob\b.{0,120}\bhas been disabled\b/i.test(text)) return add("nas-guard-off", "A backup job was switched off", "protection-off", "medium");
      if (/\b(?:has|have) been (?:deleted|removed)\b|\bwas (?:deleted|removed)\b/i.test(text)) {
        if (/^user or group\b|^custom user role\b/i.test(text)) return add("nas-account", "An account was deleted", "deleted", "medium");
        if (/^encryption password\b/i.test(text)) return add("nas-guard-off", "An encryption password was deleted", "protection-off", "medium");
        // Old restore points go by themselves, so one is told only when a person is named.
        if (/restore point/i.test(text)) return auto ? undefined : add("nas-destroyed", "Restore points were deleted by hand", "destroyed", "high");
        if (/^(?:backup repository|scale-out|object storage|backup\b(?! proxy))/i.test(text)) return add("nas-destroyed", "A backup or a backup repository was deleted", "destroyed", "high");
        if (/\bjob\b|^protection group\b|^tape media pool\b/i.test(text)) return add("nas-destroyed", "A backup job was deleted", "destroyed", "medium");
        return;
      }
      if (id === 31200) return add("nas-account", "An account or group was given a role on the backup server", "made", "medium");
      if (id === 36011) return add("nas-account", "A recovery token was made", "made", "low");
    }

    // ---- lines of text
    // Comma, semicolon or tab, with quotes. null when a quoted part is still open.
    function cells(line, sep) {
      const out = [];
      let cur = "", open = false;
      for (let i = 0; i < line.length; i++) {
        const c = line[i];
        if (open) { if (c === '"') { if (line[i + 1] === '"') { cur += '"'; i++; } else open = false; } else cur += c; }
        else if (c === '"' && !cur.trim()) { open = true; cur = ""; }
        else if (c === sep) { out.push(cur); cur = ""; if (out.length > 60) return out; }
        else cur += c;
      }
      if (open) return null;
      out.push(cur);
      return out;
    }
    const ENTITY = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
    const unescape = (s) => s.replace(/&(#x?[0-9a-f]{1,6}|\w{2,6});/gi, (all, n) => (n[0] !== "#" ? ENTITY[n.toLowerCase()] || all : String.fromCodePoint(Math.min(0x10ffff, parseInt(n.slice(n[1] === "x" ? 2 : 1), n[1] === "x" ? 16 : 10) || 32))));
    function headerOf(names) {
      const c = columnsIn(names);
      return (c.time >= 0 || c.date >= 0) && (c.msg >= 0 || c.action >= 0) && (c.user >= 0 || c.level >= 0) ? c : null;
    }
    const NAS_WORDS = /User \[|Shared folder|\bDSM\b|\bQTS\b|\bCIFS\b|\bSMB\b|SAMBA|[Ss]napshot|\[Users\]|\bNAS\b|Connection type|Accessed resources|Computer name|Login (?:Succ|Fail)/;
    const VENDOR_NAME = /^(?:synolog|synology|qulog|qnap|nas|readynas)[^\\\/]*\.(?:csv|html?)$/i;

    // Which way a file is laid out: by its name, and failing that by its first lines. "" when it is not ours.
    function wayOf(where, head) {
      const at = ((where.folder ? where.folder + "\\" : "") + where.name).toLowerCase(), name = where.name.toLowerCase();
      if (name === "autorun.sh") return "autorun";
      if (/(?:^|\\)etc\\config\\crontab$/.test(at)) return "cron";
      if (/\.task$/.test(name) && /synoschedule/.test(at)) return "task";
      if (/(?:^|\\)etc(?:\.defaults)?\\(?:version|synoinfo\.conf)$/.test(at) && /(?:productversion|buildnumber|upnpmodelname|unique)\s*=/i.test(head)) return "synology";
      if (name === "ulinux.conf") return "qnap";
      if (/^(?:smart_history|disk_info|volume|status)\.log$/.test(name)) return "disks";
      const first = head.slice(0, 20000);
      if (/TNAUDIT/.test(first)) return "truenas";
      if (/\binstanceId=\d{1,6} [^\n]{0,4000}?\b(?:VbrHostName|VbrVersion)=|\bVeeam_MP\b|\benterpriseId="31023"/.test(first)) return "veeam";
      if (/\baudit_protocol\b[^\n]{0,400}\|(?:OPEN|CLOSE|CREATE|DELETE|RENAME|READ|WRITE|LOGON|LOGOFF|TREE_CONNECT|SET_SECURITY|GET_SECURITY)\|/.test(first)) return "onefs";
      if (/\bpurity\.(?:audit|alert)\b/.test(first)) return "pure";
      if (/\bWinFileService Event: [^\n]{0,600}, Path: |\bConnection: User \[[^\]\n]{1,80}\] from \[/.test(first)) return "lines";
      if (/\[kern_audit:\w+:\d+\]| :: \w[\w-]{0,40}:(?:ssh|ontapi|http|console) :: /.test(first)) return "ontap";
      if (/\[[\w.-]{1,64}:[a-z][\w]{1,30}(?:\.\w{1,40}){1,6}:(?:emergency|alert|critical|error|err|warning|notice|informational|info|debug)\]/i.test(first)) return "ems";
      if (/^\s*(?:<!doctype html|<html|<table|<meta)/i.test(first) && /<t[dh][\s>]/i.test(head)) return VENDOR_NAME.test(name) || NAS_WORDS.test(first) ? "html" : "";
      const lines = first.split(/\r?\n/, 40).filter((l) => l.trim());
      for (const line of lines.slice(0, 5)) for (const sep of [",", ";", "\t"]) {
        const got = cells(line, sep);
        if (got && got.length >= 3 && got.length <= 30 && got.every((c) => c.length < 40) && headerOf(got))
          return VENDOR_NAME.test(name) || NAS_WORDS.test(line) || NAS_WORDS.test(first) ? "csv" : "";
      }
      if (/(?:conn|event) log: Users: |\bq[u]?logd\[\d+\]: (?:conn|event) log: /.test(first)) return "syslog";
      if (/^(?:systemd-journal|readynasd)\.log$/.test(name) || /\breadynasd\[\d+\]/.test(first)) return "syslog";
      if (/malware[ _-]?remover/.test(at)) return "lines";
      if (/(?:synolog|synology)\w*\[?\d*\]?:? .{0,40}User \[/i.test(first) || (VENDOR_NAME.test(name) && /User \[|\bNAS\b/.test(first))) return "lines";
      return "";
    }
    const WHAT = { autorun: "QNAP start-up script (autorun.sh)", cron: "QNAP scheduled jobs", task: "Synology scheduled task", synology: "Synology settings", qnap: "QNAP settings", disks: "Storage box disk report",
      veeam: "Veeam backup server log", onefs: "Dell PowerScale audit log", pure: "Pure Storage log", truenas: "TrueNAS audit log", ontap: "NetApp audit log", ems: "NetApp event log (EMS)", html: "Storage box log saved as a web page", csv: "Storage box log saved as CSV", syslog: "Storage box system log", lines: "Storage box log" };

    // ---- settings files
    const SETTING = /^\s*([\w .-]{1,60}?)\s*=\s*"?([^"\r\n]{0,200})"?\s*$/;
    function setting(G, way, line, state) {
      const section = /^\s*\[(.{1,60})\]\s*$/.exec(line);
      if (section) { state.section = section[1]; return; }
      const m = SETTING.exec(line);
      if (!m) return;
      const key = m[1].toLowerCase(), value = m[2].trim();
      if (!value) return;
      const mask = (v) => (v.length > 4 ? "…" + v.slice(-3) : HID);
      if (/^(?:serial|serialnumber|serial number|sn)$/.test(key)) return fact(G, "Serial number (end of it)", mask(value));
      if (way === "synology") {
        fact(G, "Maker", "Synology");
        if (key === "upnpmodelname") fact(G, "Model", value);
        else if (key === "productversion") state.version = value;
        else if (key === "buildnumber") state.build = value;
        else if (key === "smallfixnumber") state.fix = value;
        else if (key === "timezone") fact(G, "Time zone", value);
      } else if (/^system$/i.test(state.section || "")) {
        fact(G, "Maker", "QNAP");
        if (key === "model") fact(G, "Model", value);
        else if (key === "version") state.version = value;
        else if (key === "build number") state.build = value;
        else if (key === "server name") { fact(G, "Host name", value); G.computers.add(value); }
        else if (key === "time zone") fact(G, "Time zone", value);
      }
    }

    // ---- reading, a piece at a time
    function parser(G, way) {
      const state = { header: null, sep: ",", held: "", rows: [], n: 0 };
      const from = G.where.name;
      function plain(line) {
        // Some senders put two records on one line.
        const next = line.search(/(?!^)<\d{1,3}>[A-Z][a-z]{2} {1,2}\d{1,2} \d\d:/);
        if (next > 0) { const tail = line.slice(next); plain(line.slice(0, next)); plain(tail); return; }
        const at = stamp(line, G.where.modified);
        if (!at) { if (/^\s*(?:<\d+>)?[A-Z][a-z]{2} {1,2}\d{1,2} \d\d:/.test(line)) G.noyear++; return; }
        let rest = line.slice(at.after).trim(), prog = "";
        // Synology: "host WinFileService Event: delete, Path: ..., User: ..., IP: ..."
        const w = /^(\S{1,80})\s+WinFileService Event: ([\w ]{1,30}), Path: (.*?), File\/Folder: [^,]{0,20}, Size: [^,]{0,30}, User: (.*?), IP: (\S{1,60})\s*$/.exec(rest);
        if (w) { G.computers.add(w[1]); fact(G, "Maker", "Synology"); return record(G, { at, user: w[4], ip: w[5], proto: "SMB", action: w[2], res: w[3], msg: "" }, from); }
        // Synology: "host System SYSTEM:\tmessage", where the tab can arrive written as #011
        const y = /^(\S{1,80}) [A-Za-z][\w ]{1,30}? ([\w.$@\\-]{1,64}):(?:#011|\t)\s*(.*)$/.exec(rest);
        if (y) { G.computers.add(y[1]); return record(G, { at, user: y[2], ip: "", proto: "", action: "", res: "", msg: y[3] }, from); }
        const m = /^(\S{1,80})\s+([\w.\/-]{1,60})(?:\[\d{1,10}\])?:\s?(.*)$/.exec(rest);
        if (m) { G.computers.add(m[1]); prog = m[2]; rest = m[3]; }
        if (/^kernel$/i.test(prog)) return;
        const q = /^(conn|event) log: (.*)$/.exec(rest);
        if (q) {
          // What the event says comes last and can hold commas and colons of its own.
          const c = q[2].indexOf(", Content: "), parts = c < 0 ? q[2] : q[2].slice(0, c);
          const of = (k) => (new RegExp("(?:^|, )" + k + ": (.*?)(?=, (?:Source IP|Computer name|Connection type|Accessed resources|Action|Application|Category): |$)").exec(parts) || [])[1] || "";
          const user = of("Users"), ip = of("Source IP");
          fact(G, "Maker", "QNAP");
          return record(G, { at, user, ip, proto: of("Connection type"), action: of("Action"), res: of("Accessed resources"), msg: c < 0 ? "" : q[2].slice(c + 11), box: user === "---" && ip === "---" }, from);
        }
        const version = /\bReadyNAS ?OS (?:version )?(\d+\.\d+\.\d+)/i.exec(rest);
        if (version) fact(G, "System software", "ReadyNASOS " + version[1]);
        if (/^readynas/i.test(prog)) fact(G, "Maker", "Netgear");
        // In a journal, programs that only say they started or stopped are passed by.
        if (way === "syslog" && !/^(?:readynas\w*|sshd|proftpd|vsftpd|smbd|afpd|apache2?|httpd|su|sudo|login|useradd|usermod|userdel|passwd|qulogd|Connection|System|snapperd)/i.test(prog) && prog) return;
        record(G, { at, user: "", ip: "", proto: "", action: "", res: "", msg: rest }, from);
      }
      function csvLine(line) {
        state.held = state.held ? state.held + "\n" + line : line;
        if (!state.header) {
          for (const sep of [",", ";", "\t"]) { const got = cells(state.held, sep); if (got && got.length >= 3) { const c = headerOf(got); if (c) { state.header = c; state.sep = sep; break; } } }
          state.held = "";
          return;
        }
        const got = cells(state.held, state.sep);
        if (!got && state.held.length < MOST.record) return;
        state.held = "";
        if (got) row(G, state.header, (i) => got[i] || "", from);
      }
      function htmlText(text) {
        state.held += text;
        let at = 0;
        for (;;) {
          const end = state.held.indexOf("</tr", at);
          if (end < 0) break;
          const whole = state.held.slice(at, end), open = whole.lastIndexOf("<tr"), piece = whole.slice(Math.max(0, open), Math.max(0, open) + MOST.record);
          at = end + 4;
          const got = [];
          const rx = /<t[dh](?:\s[^<>]{0,200})?>/gi;
          for (let m; got.length < 30 && (m = rx.exec(piece));) {
            const stop = piece.indexOf("</t", rx.lastIndex);
            got.push(unescape(piece.slice(rx.lastIndex, stop < 0 ? piece.length : stop).replace(/<[^<>]{0,300}>/g, " ")).trim());
          }
          if (!state.header) state.header = headerOf(got);
          else row(G, state.header, (i) => got[i] || "", from);
        }
        state.held = state.held.slice(at);
        if (state.held.length > MOST.record * 4) state.held = state.held.slice(-MOST.record);
      }
      return {
        html: way === "html" ? htmlText : null,
        line(line) {
          if (way === "csv") csvLine(line);
          else if (way === "autorun" || way === "cron") startLine(G, line, way === "cron" ? "cron" : "autorun", state.rows);
          else if (way === "task") { const m = /^(cmd|cmd64|owner|name|state)=(.*)$/.exec(line.trim()); if (m) state[m[1]] = m[2]; }
          else if (way === "synology" || way === "qnap") setting(G, way, line, state);
          else if (way === "veeam") veeam(G, line, from);
          else if (way === "onefs") onefs(G, line, from);
          else if (way === "pure") pure(G, line, from);
          else if (way === "truenas") { if (line.includes("TNAUDIT")) truenas(G, line, from); }
          else if (way === "ontap") { if (!ontapAudit(G, line, from)) ontapEms(G, line, from); }
          else if (way === "ems") { if (!ontapEms(G, line, from)) ontapAudit(G, line, from); }
          else if (way === "disks") {
            G.records++;
            if (/\b(?:fail\w*|degraded|bad sector|pending sector|reallocat\w* sector\w*:\s*[1-9])/i.test(line)) G.disk++;
            const m = /^\s*(?:Model|Firmware|OS Version)\s*[:=]\s*(ReadyNAS[\w .-]{1,40}|RN\w{3,10}|\d+\.\d+\.\d+)\s*$/i.exec(line);
            if (m) fact(G, /^\d/.test(m[1]) ? "System software" : "Model", m[1]);
          } else plain(line);
        },
        end() {
          if (way === "csv" && state.held && state.header) csvLine("\"");
          if (way === "task") {
            let command = state.cmd || "";
            if (!command && state.cmd64) try { command = new TextDecoder().decode(Uint8Array.from(atob(state.cmd64.trim()), (c) => c.charCodeAt(0))); } catch (e) { G.notes.add("The task's command could not be read."); }
            for (const line of command.split(/\r?\n|\\n/).slice(0, 200)) startLine(G, line, "task", state.rows);
          }
          if (G.restores.length) G.lists.push({ title: "Restores that people started", who: "", from, t: G.to, rows: G.restores });
          if (state.rows.length) G.lists.push({ title: way === "autorun" ? "What autorun.sh runs" : way === "cron" ? "What the box runs on a schedule" : "What the task runs", who: state.owner || "", from, t: G.where.modified, rows: state.rows });
          if ((way === "autorun") && state.rows.length) {
            if (G.where.modified && !G.matters.size) matter(G, "autorun", { t: G.where.modified, local: false }, { kind: "nas-task", what: "The box has a start-up script (autorun.sh)", who: "", host: "", path: "", detail: "QNAP boxes have none unless somebody made one. The time is when the file last changed.", sign: "autorun-there", level: "low", from });
            if (!G.where.modified) G.notes.add("The file list gives no date for autorun.sh, so it is listed and not put on the time line.");
          }
          if (state.version) fact(G, "System software", (way === "synology" ? "DSM " : "QTS ") + state.version + (state.build ? " build " + state.build : "") + (state.fix && state.fix !== "0" ? " update " + state.fix : ""));
        },
      };
    }

    // ---- databases
    // The tables of these boxes' logs, by their names. Also which box a table is from.
    function logTables(all, name) {
      const out = [];
      for (const t of Array.isArray(all) ? all : []) {
        if (!t || !Array.isArray(t.columns)) continue;
        const table = String(t.name || "").toLowerCase();
        if (/^naslog_(?:event|conn|notice)$/.test(table)) out.push({ t, vendor: "QNAP", what: table === "naslog_conn" ? "QNAP connection log" : "QNAP system event log" });
        else if (table === "logs" && t.columns.some((c) => /^time$/i.test(c))) {
          const vendor = /syno(?:conn|sys)db|xferdb$/i.test(name) || t.columns.some((c) => /^(?:msg|cmd)$/i.test(c)) ? "Synology" : "";
          if (vendor) out.push({ t, vendor, what: /xferdb$/i.test(name) || t.columns.some((c) => /^cmd$/i.test(c)) ? "Synology file transfer log" : /conn/i.test(name) || t.columns.some((c) => /^protocol$/i.test(c)) ? "Synology connection log" : "Synology system log" });
        }
      }
      return out;
    }
    const cellsOfRow = (t, r) => (Array.isArray(r) ? r : t.columns.map((c) => (r || {})[c]));
    const isDatabase = (b) => b.length > 100 && b[0] === 0x53 && b[1] === 0x51 && b[2] === 0x4c && b[3] === 0x69 && b[4] === 0x74 && b[5] === 0x65 && b[15] === 0;
    function tablesOf(bytes, where) {
      if (typeof where.sqlite !== "function") return null;
      try { return where.sqlite(bytes); } catch (e) { throw new Error("This database is damaged and could not be read."); }
    }
    // The -wal file holds pages that are newer than the database. Only those up to the last commit, written since the
    // file was last started again (their salts match its header), are put over the database.
    function withWal(db, wal) {
      if (!wal || !wal.length || wal.length < 32) return db;
      const word = (b, i) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
      const page = word(wal, 8), magic = word(wal, 0);
      if ((magic !== 0x377f0682 && magic !== 0x377f0683) || page < 512 || page > 65536 || page & (page - 1) || page !== (((db[16] << 8) | db[17]) === 1 ? 65536 : (db[16] << 8) | db[17])) return db;
      const found = [];
      let commit = 0, size = 0;
      for (let at = 32; at + 24 + page <= wal.length; at += 24 + page) {
        if (word(wal, at + 8) !== word(wal, 16) || word(wal, at + 12) !== word(wal, 20)) break;
        const n = word(wal, at);
        if (!n || n > 2 ** 21) break;
        found.push([n, at + 24]);
        if (word(wal, at + 4)) { commit = found.length; size = word(wal, at + 4); }
      }
      if (!commit || size * page > MOST.held) return db;
      const out = new Uint8Array(size * page);
      out.set(db.subarray(0, out.length));
      for (const [n, at] of found.slice(0, commit)) if (n <= size) out.set(wal.subarray(at, at + page), (n - 1) * page);
      return out;
    }
    function database(G, bytes, given) {
      const whole = withWal(bytes, given.wal);
      const logs = logTables(tablesOf(whole, given), G.where.name);
      if (!logs.length) return "";
      fact(G, "Maker", logs[0].vendor);
      for (const { t, what } of logs) {
        const c = columnsIn(t.columns), from = `${G.where.name}, table ${t.name}`;
        for (const r of t.rows || []) { const got = cellsOfRow(t, r); row(G, c, (i) => (got[i] === undefined || got[i] === null || typeof got[i] === "object" ? "" : got[i]), from); }
        if (c.time < 0 && c.date < 0) G.notes.add(`The table ${t.name} of ${what} has no column of times that is known, so nothing was read from it.`);
      }
      if (bytes[19] === 2 && !(given.wal && given.wal.length)) G.notes.add("The newest rows of this database can be in a second file ending -wal, which is not read here.");
      return logs[0].what;
    }

    // ---- the result
    function result(G, what) {
      signIns(G);
      waves(G);
      const events = [...G.matters.values()].sort((a, b) => a.t - b.t).map((m) => {
        const e = { t: m.t, first: m.first, kind: m.kind, what: m.what, who: m.who || "", host: m.host || "", path: m.path || "", detail: tidy(m.detail, 400), count: m.count, sign: m.sign, level: m.level, from: m.from };
        if (m.command) e.command = m.command;
        if (m.local) e.local = true;
        return e;
      });
      if (G.disk) G.notes.add(`${count(G.disk)} lines say a disk or a volume had trouble. That is no sign of an attack, but it can explain missing files.`);
      if (G.own) G.notes.add(`${count(G.own)} lines say the box deleted old snapshots by itself. They are not counted as an attack.`);
      if (G.undated) G.notes.add(`${count(G.undated)} lines give no time of their own.`);
      if (G.noyear) G.notes.add("Some lines give no year and the file has no date, so they could not be put in time.");
      if (G.left) G.notes.add(`Only ${count(MOST.matters)} separate matters are kept: ${count(G.left)} more lines were left out.`);
      if (events.some((e) => e.local)) G.notes.add("Some times are the box's own local time, so they can be hours away from UTC.");
      const seen = [...G.seen.values()].sort((a, b) => b.n - a.n).slice(0, MOST.seen).map((s) => ({ ip: s.ip, n: s.n, first: s.first, last: s.last, note: cut([...s.notes].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([n, k]) => (k > 1 ? `${n} (${count(k)} times)` : n)).join(". "), 200) }));
      return { what, records: G.records, from: G.from || (events.length ? events[0].t : 0), to: G.to || (events.length ? events[events.length - 1].t : 0),
        notes: [...G.notes].slice(0, 8), machine: [...G.machine.values()], accounts: [...G.accounts.values()].slice(0, 1000), computers: [...G.computers].slice(0, 100),
        lists: G.lists.slice(0, 40).map((l) => ({ ...l, rows: l.rows.slice(0, MOST.rows) })), events, seen };
    }

    function placed(given) {
      const g = given || {};
      return { name: String(g.name || ""), folder: String(g.folder || "").replace(/\//g, "\\").replace(/\\+$/, ""), modified: Math.floor(+g.modified) || 0, path: String(g.path || "") };
    }
    const PIECE = 1 << 20, WHOLE = 64 * 1024 ** 2;
    function encodingOf(b) { return b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "utf-8"; }
    const joined = (parts) => {
      let n = 0, at = 0;
      for (const p of parts) n += p.length;
      const out = new Uint8Array(n);
      for (const p of parts) { out.set(p, at); at += p.length; }
      return out;
    };
    // The worker pushes a file in pieces. A database is held until the end, and text is read as it comes.
    function open(given) {
      const where = placed(given), G = gathered(where);
      let mode = "", start = [], size = 0, decoder = null, rest = "", way = "", reading = null, long = false;
      function text(chunk, last) {
        let s = chunk ? decoder.decode(chunk, { stream: !last }) : decoder.decode();
        if (s.includes("\0")) s = s.replace(/\0+/g, "");
        if (reading.html) { reading.html(s); return; }
        rest += s;
        let at = 0;
        for (let end; (end = rest.indexOf("\n", at)) >= 0; at = end + 1) {
          if (long) { long = false; continue; } // the end of a line too long to be real
          reading.line(rest.slice(at, Math.min(end > at && rest[end - 1] === "\r" ? end - 1 : end, at + MOST.record)));
        }
        rest = rest.slice(at);
        if (rest.length > MOST.record) { if (!long) reading.line(rest.slice(0, MOST.record)); long = true; rest = ""; }
        if (last && rest) { if (!long) reading.line(rest); rest = ""; }
      }
      function begin(all) {
        const head = all.subarray(0, 65536);
        if (isDatabase(head)) { mode = "database"; return; }
        decoder = new TextDecoder(encodingOf(head));
        const sample = new TextDecoder(encodingOf(head)).decode(head);
        way = head.subarray(0, 4096).includes(0) && encodingOf(head) === "utf-8" ? "" : wayOf(where, sample);
        if (!way) { mode = "no"; return; }
        mode = "text";
        const order = orderOf(sample === "" ? "" : new TextDecoder(encodingOf(head)).decode(all));
        dayFirst = order.day;
        if (order.note) G.notes.add(order.note);
        reading = parser(G, way);
      }
      const feed = (all) => { for (let i = 0; i < all.length; i += PIECE) text(all.subarray(i, i + PIECE), false); };
      return {
        push(bytes) {
          if (mode === "no") return;
          if (mode === "text") return feed(bytes);
          // A file with dates like 12/03/2026 is held, so that all of it says which way round they are.
          if (mode === "dates") { start.push(bytes.slice()); if ((size += bytes.length) <= WHOLE) return; const all = joined(start); start = []; mode = ""; begin(all); return feed(all); }
          size += bytes.length;
          if (size > MOST.held) throw new Error("This database is too large to read in the browser.");
          start.push(bytes.slice());
          if (mode === "database" || (size < 65536 && !mode)) return;
          const all = joined(start);
          SLASHED.lastIndex = 0;
          if (!isDatabase(all) && SLASHED.test(new TextDecoder(encodingOf(all)).decode(all.subarray(0, 65536)))) { mode = "dates"; start = [all]; return; }
          begin(all);
          if (mode === "database") start = [all];
          else { start = []; if (mode === "text") feed(all); }
        },
        end() {
          if (mode === "dates") mode = "";
          if (!mode && size) { const all = joined(start); begin(all); if (mode === "text") { start = []; feed(all); } else start = [all]; }
          if (mode === "database") {
            const what = database(G, start.length === 1 ? start[0] : joined(start), given || {});
            return what ? result(G, what) : null;
          }
          if (mode !== "text") return null;
          text(null, true);
          reading.end();
          let what = WHAT[way];
          const maker = G.machine.get("Maker");
          if (maker) what = what.replace("Storage box", maker.value);
          return result(G, what);
        },
      };
    }
    function read(bytes, given) {
      const where = placed(given);
      if (!bytes || !bytes.length) return null;
      const into = open({ ...where, sqlite: given && given.sqlite, wal: given && given.wal });
      into.push(bytes);
      return into.end();
    }

    // ---- opening one file for a person
    function viewOf(title, columns, rows, notes) {
      return { view(asking) {
        const a = asking || {}, q = String(a.q || "").toLowerCase(), offset = Math.max(0, Math.floor(a.offset) || 0), limit = Math.min(1000, Math.max(1, Math.floor(a.limit) || 200));
        let found = q ? rows.filter((r) => r.join("\n").toLowerCase().includes(q)) : rows;
        const k = columns.findIndex((c) => c.id === a.sort);
        if (k >= 0) found = [...found].sort((x, y) => (x[k] < y[k] ? -1 : x[k] > y[k] ? 1 : 0) * (a.desc === false ? 1 : -1));
        return { title, at: "", crumbs: [], columns, total: found.length, notes,
          rows: found.slice(offset, offset + limit).map((r) => ({ cells: r.map((v, i) => (columns[i].type === "time" ? v : cut(String(v), 300))), more: r.map((v, i) => ({ label: columns[i].label, value: columns[i].type === "time" ? v : String(v) })).filter((m) => String(m.value).length > 80) })) };
      } };
    }
    function look(bytes, given) {
      const where = placed(given);
      if (!bytes || !bytes.length) return null;
      if (isDatabase(bytes.subarray(0, 200))) {
        const logs = logTables(tablesOf(withWal(bytes, given && given.wal), given || {}), where.name);
        if (!logs.length) return null;
        const views = logs.map(({ t, what }) => {
          const c = columnsIn(t.columns), times = new Set([c.time].filter((i) => i >= 0));
          const columns = t.columns.map((name, i) => ({ id: "c" + i, label: String(name), type: times.has(i) ? "time" : "text" }));
          const rows = (t.rows || []).slice(-MOST.view).map((r) => cellsOfRow(t, r).map((v, i) => {
            if (times.has(i)) { const at = stamp(v === null || v === undefined ? "" : v, where.modified); return at ? at.t : 0; }
            if (SECRET_COLUMN.test(t.columns[i])) return v === null || v === undefined || v === "" ? "" : HID;
            return v === null || v === undefined ? "" : typeof v === "object" ? "(data)" : safe(v, 2000);
          }));
          return { name: String(t.name), what, view: viewOf(what, columns, rows, []) };
        });
        if (views.length === 1) return views[0].view;
        return { view(ask) {
          const one = views.find((v) => v.name === (ask && ask.at)) || views[0];
          return { ...one.view.view(ask), at: one.name, branches: views.map((v) => ({ at: v.name, name: v.name, note: v.what, t: 0 })) };
        } };
      }
      const head = new TextDecoder(encodingOf(bytes)).decode(bytes.subarray(0, 65536)), way = wayOf(where, head);
      if (!way) return null;
      const text = new TextDecoder(encodingOf(bytes)).decode(bytes.subarray(0, 16 * 1024 ** 2)), title = WHAT[way];
      dayFirst = orderOf(text).day;
      const shut = bytes.length > 16 * 1024 ** 2 ? ["Only the first 16 MB of this file is shown."] : [];
      const lines = text.split(/\r?\n/);
      if (way === "csv") {
        let header = null, sep = ",", held = "";
        const rows = [];
        for (const line of lines) {
          held = held ? held + "\n" + line : line;
          if (!header) { for (const s of [",", ";", "\t"]) { const got = cells(held, s); if (got && got.length >= 3 && headerOf(got)) { header = got; sep = s; break; } } held = ""; continue; }
          const got = cells(held, sep);
          if (!got && held.length < MOST.record) continue;
          held = "";
          if (got && got.some((c) => c.trim()) && rows.length < MOST.view) rows.push(header.map((n, i) => (SECRET_COLUMN.test(n) && got[i] ? HID : safe(got[i] || "", 2000))));
        }
        if (header) return viewOf(title, header.map((n, i) => ({ id: "c" + i, label: tidy(n, 40), type: "text" })), rows, shut);
      }
      return viewOf(title, [{ id: "n", label: "Line", type: "number" }, { id: "text", label: "Text", type: "text" }], lines.slice(0, MOST.view).map((l, i) => [i + 1, safe(l, 2000)]).filter((r) => r[1]), shut);
    }

    // ---- is a file of one of these, by what is in it
    // Only words that no other product writes. ``head`` is the first part of the file.
    const MINE = [
      /\bq[u]?logd\[\d+\]: (?:conn|event) log: /,
      /\b(?:conn|event) log: Users: [^\n]{0,200}, Source IP: /,
      /\breadynasd\[\d+\]: /,
      /@cee:\{"TNAUDIT"/,
      /\[kern_audit:\w+:\d+\] \S+ :: /,
      /\baudit_protocol(?:\[\d+\]:?| \d+ - -)? ?S-1-[\d-]+\|/,
      /\baudit_protocol\b[^\n]{0,200}\|(?:OPEN|CLOSE|CREATE|DELETE|RENAME|LOGON|TREE_CONNECT)\|/,
      /-ct[01]\s+purity\.(?:audit|alert)\b/,
      /\bWinFileService Event: [^\n]{0,600}, Path: [^\n]{0,2000}, User: /,
      /\bConnection: User \[[^\]\n]{1,80}\] from \[/,
      // An export of Synology's Log Center, and of QNAP's connection log, under any name.
      /\bUser \[[^\]\n]{1,80}\] from \[[^\]\n]{1,80}\] (?:logged in successfully via|failed to (?:sign|log) in(?: to| via)) \[/,
      /^\uFEFF?"?Type"?,"?Date"?,"?Time"?,"?Users?"?,"?Source IP"?,"?Computer name"?,/i,
      /\[categoryId=\d+ instanceId=\d+ [^\n]{0,4000}?\b(?:VbrHostName|VbrVersion)="/,
      /\bVeeam_MP\b[^\n]{0,400}\[categoryId=/,
    ];
    function mine(head) {
      if (!head || !head.length) return false;
      const some = head.subarray(0, 65536);
      if (isDatabase(some.subarray(0, 200))) return /CREATE TABLE NASLOG_(?:EVENT|CONN)\b|CREATE TABLE "?logs"? ?\([^)]{0,600}\bfilesize\b[^)]{0,200}\bisdir\b/i.test(new TextDecoder("latin1").decode(some));
      const text = new TextDecoder(encodingOf(some)).decode(some);
      // A document of JSON is some other tool's copy of a log, and a file full of zero bytes is not text.
      if (/^\uFEFF?\s*\{\s*"/.test(text) || (text.match(/\0/g) || []).length > 8) return false;
      const lines = text.split("\n", 600).join("\n");
      if (MINE.some((rx) => rx.test(lines))) return true;
      // NetApp's event lines are plain brackets, so several of them have to be there.
      const ems = lines.match(/\[[\w.-]{1,64}:[a-z]\w{1,30}(?:\.\w{1,40}){1,6}:(?:emergency|alert|error|notice|informational|debug)\]:/g);
      return !!ems && ems.length >= 3;
    }

    // ---- which files are these boxes'
    const KNOWN = [
      /(?:^|\\)\.(?:synoconndb|synosysdb|smbxferdb|ftpxferdb|afpxferdb|dsmfmxferdb|davxferdb|tftpxferdb)$/,
      /(?:^|\\)etc\\logs\\(?:event|conn)\.log$/, /^(?:event|conn)\.log$/,
      /(?:^|\\)etc\.defaults\\(?:version|synoinfo\.conf)$|(?:^|\\)etc\\synoinfo\.conf$/,
      /(?:^|\\)etc\\config\\(?:ulinux\.conf|crontab)$|^ulinux\.conf$/,
      /(?:^|\\)autorun\.sh$/,
      /(?:^|\\)synoschedule\.d\\(?:.*\\)?[^\\]+\.task$/,
      /(?:^|\\)(?:systemd-journal|readynasd|smart_history|disk_info)\.log$/,
      /(?:^|\\)mroot\\etc\\log\\(?:mlog\\)?(?:audit|ems)[^\\]*$|(?:^|\\)(?:audit[-_]mlog[^\\]*|ems-log-file[^\\]*|ems\.log(?:\.\d+)?)$/,
      /(?:^|\\)(?:synolog|synology|qulog|qnap|readynas)[^\\]*\.(?:csv|html?)$/,
      /malware[ _-]?remover[^\\]*(?:\\[^\\]+){0,3}\.log$/,
    ];
    // A log that was packed when it was put aside (audit-mlog-txt.1.gz) keeps its name. The worker unpacks it.
    const ANY = new RegExp(KNOWN.map((rx) => "(?:" + rx.source + ")").join("|"));
    const knows = (at) => ANY.test(String(at).toLowerCase().replace(/\//g, "\\").replace(/\.(?:gz|bz2|xz)$/, ""));
    // What kind of support file an opened archive is, from the paths in it.
    function bundle(names) {
      const all = (names || []).slice(0, 200000).map((n) => String(n).toLowerCase().replace(/\//g, "\\"));
      const has = (rx) => all.some((n) => rx.test(n));
      if (has(/(?:^|\\)dsm\\(?:var|etc)(?:\.defaults)?\\|(?:^|\\)\.(?:synoconndb|synosysdb)$|(?:^|\\)etc\.defaults\\synoinfo\.conf$/)) return "Synology support file (debug.dat)";
      if (has(/(?:^|\\)etc\\config\\ulinux\.conf$|(?:^|\\)etc\\logs\\(?:event|conn)\.log$/)) return "QNAP diagnostic file";
      if (has(/(?:^|\\)systemd-journal\.log$/) && has(/(?:^|\\)(?:volume|smart_history|disk_info)\.log$/)) return "Netgear ReadyNAS log bundle (Download Logs)";
      if (has(/(?:^|\\)ixdiagnose(?:\\|$)/)) return "TrueNAS debug file";
      if (has(/(?:^|\\)mroot\\etc\\log\\|(?:^|\\)(?:ems-log-file|audit-mlog)[^\\]*$/)) return "NetApp log collection";
      return "";
    }
    return { read, open, look, mine, knows, bundle, hide };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).nas = reader;
})(typeof window !== "undefined" ? window : globalThis);
