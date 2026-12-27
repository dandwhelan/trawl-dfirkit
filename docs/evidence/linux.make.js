// Writes made-up Linux and VMware ESXi records in the real formats, for the tests (and for a demo, when there is one).
// docs/evidence/linux.js reads them. Each returns a Uint8Array, and the same words always give the same bytes. Times
// are Unix seconds, UTC. Use addresses kept for examples (192.0.2.x, 198.51.100.x, 203.0.113.x) or 10.x.
//
//   const make = TRAWL_MAKERS.linux();
//
//   make.history({ shell: "bash",                         // or "zsh", "fish", "sh" (never has times)
//     commands: [{ t: 1773445260, text: "ls -la" }, "uptime"] })   // with no t, the command has no time
//
//   make.auth({ host: "web01", style: "old", zone: 60, entries: [  // auth.log or secure
//     { t: 1773445260, wrong: "root", ip: "203.0.113.66", times: 40, every: 3, unknown: false },
//     { t: 1773445500, in: "deploy", ip: "203.0.113.66", key: false },
//     { t: 1773445520, sudo: "/usr/bin/systemctl stop auditd", who: "deploy", as: "root", dir: "/home/deploy" },
//     { t: 1773445530, made: "sysd", uid: 0, gid: 0, shell: "/bin/bash" },
//     { t: 1773445540, group: "sudo", who: "sysd" },
//     { t: 1773445550, say: "CRON[811]: pam_unix(cron:session): session opened for user root by (uid=0)" }] })
//     // style: "old" has no year ("Mar 13 23:41:00"), and is in the machine's own time, ``zone`` minutes ahead of UTC.
//     // "new" is what current systems write (2026-03-13T23:41:00.000000+01:00). "esxi" is ESXi's own (…Z, no host).
//
//   make.audit({ entries: [                               // audit.log
//     { t: 1773445260, run: ["cat", "/etc/shadow"], exe: "/usr/bin/cat", uid: 1000, as: 0, dir: "/root", who: "deploy" },
//     { t: 1773445500, in: "deploy", ip: "203.0.113.66" }, { t: 1773445400, wrong: "root", ip: "203.0.113.66" },
//     { t: 1773445600, sudo: "systemctl stop auditd", uid: 1000 }, { t: 1773445700, made: "sysd" },
//     { t: 1773445800, say: "MAC_STATUS", more: "enforcing=0 old_enforcing=1 auid=0 ses=1" }] })
//     // who: also writes the names newer systems add at the end of a line
//
//   make.shell({ entries: [{ t: 1773445260, who: "root", text: "esxcli vm process list" }], level: "" })
//     // ESXi's shell.log. level: "In(14)" writes the word some versions put before the program's name
//
//   make.records({ entries: [{ t: 1773445260, in: "sam", ip: "203.0.113.66", line: "pts/0" }, { t: 1773445300, start: true },
//     { t: 1773445400, out: "pts/0" }, { nothing: 1 }] })   // wtmp, or btmp with { wrong: "root", ip }
//     // wide: true writes the longer records of an ARM machine. nothing: records with only zeros
//
//   make.journal({ host: "web01", entries: [ ...as for auth... ] })   // systemd's journal, as journald writes it
//     // compact: true is the form since systemd 252. long: packs the lines with these words in them, as journald does with long ones
(function (root) {
  "use strict";
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).linux = function maker() {
    const enc = new TextEncoder(), two = (n) => String(n).padStart(2, "0"), MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");
    const file = (lines) => enc.encode(lines.join("\n") + (lines.length ? "\n" : ""));
    const iso = (t) => new Date(t * 1000).toISOString();

    function history({ shell = "bash", commands = [] }) {
      const out = [];
      for (const c of commands) {
        const t = c.t || 0, text = typeof c === "string" ? c : c.text;
        if (shell === "zsh") out.push((t ? `: ${t}:0;` : "") + text.replace(/\n/g, "\\\n"));
        else if (shell === "fish") { out.push("- cmd: " + text.replace(/\\/g, "\\\\").replace(/\n/g, "\\n")); if (t) out.push("  when: " + t); }
        else { if (t && shell === "bash") out.push("#" + t); out.push(text); }
      }
      return file(out);
    }

    // The start of a line, in each of the three ways.
    function stamped(style, zone, host) {
      return (t) => {
        const d = new Date((t + zone * 60) * 1000);
        if (style === "esxi") return iso(t).replace(".000Z", "Z ");
        if (style === "new") return `${d.toISOString().slice(0, 19)}.000000${zone < 0 ? "-" : "+"}${two(Math.floor(Math.abs(zone) / 60))}:${two(Math.abs(zone) % 60)} ${host} `;
        return `${MONTHS[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, " ")} ${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())} ${host} `;
      };
    }
    function auth({ host = "web01", style = "old", zone = 0, entries = [] }) {
      const at = stamped(style, zone, host), all = [];
      let pid = 2000;
      const put = (t, text) => all.push([t, all.length, at(t) + text]);
      for (const e of entries) {
        const id = ++pid, port = 40000 + (id % 20000), sshd = `sshd[${id}]: `;
        if (e.in) {
          put(e.t, `${sshd}Accepted ${e.key ? "publickey" : "password"} for ${e.in} from ${e.ip} port ${port} ssh2${e.key ? ": ED25519 SHA256:bWFkZSB1cCBmb3IgYSB0ZXN0" : ""}`);
          put(e.t, `${sshd}pam_unix(sshd:session): session opened for user ${e.in}(uid=1000) by (uid=0)`);
        } else if (e.wrong) {
          for (let i = 0; i < (e.times || 1); i++) {
            const t = e.t + i * (e.every || 1);
            if (e.unknown) put(t, `${sshd}Invalid user ${e.wrong} from ${e.ip} port ${port}`);
            put(t, `${sshd}Failed password for ${e.unknown ? "invalid user " : ""}${e.wrong} from ${e.ip} port ${port} ssh2`);
            put(t, `${sshd}Connection closed by ${e.unknown ? "invalid" : "authenticating"} user ${e.wrong} ${e.ip} port ${port} [preauth]`);
          }
        } else if (e.sudo) {
          put(e.t, `sudo: ${(e.who || "deploy").padStart(8, " ")} : TTY=pts/0 ; PWD=${e.dir || "/home/" + (e.who || "deploy")} ; USER=${e.as || "root"} ; COMMAND=${e.sudo}`);
          put(e.t, `sudo: pam_unix(sudo:session): session opened for user ${e.as || "root"}(uid=0) by ${e.who || "deploy"}(uid=1000)`);
        } else if (e.made) put(e.t, `useradd[${id}]: new user: name=${e.made}, UID=${e.uid === undefined ? 1001 : e.uid}, GID=${e.gid === undefined ? 1001 : e.gid}, home=/home/${e.made}, shell=${e.shell || "/bin/bash"}, from=/dev/pts/0`);
        else if (e.group) put(e.t, `usermod[${id}]: add '${e.who}' to group '${e.group}'`);
        else if (e.say) put(e.t, e.say);
      }
      return file(all.sort((a, b) => a[0] - b[0] || a[1] - b[1]).map((x) => x[2]));
    }

    // The audit log writes a value with a space or a quote in it as hex.
    const hex = (s) => Array.from(enc.encode(s), (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
    const value = (s) => (/[\s"\x00-\x1f\x7f-\uffff]/.test(s) ? hex(s) : `"${s}"`);
    function audit({ entries = [] }) {
      const out = [];
      let id = 100;
      for (const e of entries) {
        const at = (type) => `type=${type} msg=audit(${e.t}.${String(100 + (id % 900))}:${id}): `, uid = e.uid === undefined ? 1000 : e.uid, by = `pid=${3000 + id} uid=0 auid=${uid} ses=4`;
        const names = e.who ? `\x1dARCH=x86_64 SYSCALL=execve AUID="${e.who}" UID="root"` : "", sshd = `exe="/usr/sbin/sshd" hostname=${e.ip || "?"} addr=${e.ip || "?"} terminal=ssh`;
        id++;
        if (e.run) {
          out.push(`${at("SYSCALL")}arch=c000003e syscall=59 success=${e.failed ? "no exit=-13" : "yes exit=0"} a0=55d0 a1=55d1 a2=55d2 a3=0 items=2 ppid=2900 pid=${3000 + id} auid=${uid} uid=${e.as === undefined ? uid : e.as} gid=0 euid=${e.as === undefined ? uid : e.as} tty=pts0 ses=4 comm=${value(e.run[0].slice(0, 15))} exe=${value(e.exe || "/usr/bin/" + e.run[0])} key=(null)${names}`);
          out.push(`${at("EXECVE")}argc=${e.run.length} ${e.run.map((a, i) => `a${i}=${value(a)}`).join(" ")}`);
          out.push(`${at("CWD")}cwd=${value(e.dir || "/root")}`);
          out.push(`${at("PROCTITLE")}proctitle=${hex(e.run.join("\0"))}`);
        } else if (e.in) out.push(`${at("USER_LOGIN")}${by} msg='op=login id=${uid} ${sshd} res=success'${e.who ? `\x1dUID="root" AUID="${e.who}" ID="${e.in}"` : `\x1dID="${e.in}"`}`);
        else if (e.wrong) out.push(`${at("USER_AUTH")}pid=${3000 + id} uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:authentication grantors=? acct="${e.wrong}" ${sshd} res=failed'`);
        else if (e.sudo) out.push(`${at("USER_CMD")}pid=${3000 + id} uid=${uid} auid=${uid} ses=4 msg='cwd=${value(e.dir || "/root")} cmd=${hex(e.sudo)} exe="/usr/bin/sudo" terminal=pts/0 res=success'${names}`);
        else if (e.made) out.push(`${at("ADD_USER")}${by} msg='op=add-user acct="${e.made}" exe="/usr/sbin/useradd" hostname=? addr=? terminal=pts/0 res=success'${names}`);
        else if (e.say) out.push(at(e.say) + (e.more || ""));
      }
      return file(out);
    }
    const shell = ({ entries = [], level = "" }) => file(entries.map((e) => `${iso(e.t).replace(".000Z", level ? ".000Z" : "Z")} ${level ? level + " " : ""}shell[${e.pid || 2099716}]: [${e.who || "root"}]: ${e.text}`));
    const bytesOf = (ip) => (/^\d+(?:\.\d+){3}$/.test(ip) ? ip.split(".").map(Number) : null);
    function records({ entries = [], wide = false }) {
      const size = wide ? 400 : 384, all = entries.flatMap((e) => (e.nothing ? Array(e.nothing).fill({}) : [e])), out = new Uint8Array(all.length * size), v = new DataView(out.buffer);
      all.forEach((e, i) => {
        const at = i * size, put = (from, most, text) => out.set(enc.encode(text || "").subarray(0, most), at + from), ip = e.v6 || bytesOf(e.ip || "") || (e.name && bytesOf(e.addr)) || null;
        if (!e.t) return;
        v.setInt16(at, e.start ? 2 : e.out ? 8 : e.wrong ? 6 : 7, true);
        v.setInt32(at + 4, 2000 + i, true);
        put(8, 32, e.start ? "~" : e.out || e.line || (e.wrong ? "ssh:notty" : "pts/0"));
        put(44, 32, e.start ? "reboot" : e.in || e.wrong);
        put(76, 256, e.start ? "6.1.0-18-amd64" : e.name || e.ip);
        v.setInt32(at + (wide ? 344 : 340), e.t, true);
        if (ip) out.set(ip, at + (wide ? 360 : 348));
      });
      return out;
    }
    // Each line as journald keeps it: its fields first, each once however many lines have it, and then the line.
    function journal({ host = "web01", entries = [], compact = false, long = "" }) {
      const parts = [], HEAD = 272, fields = new Map();
      let at = HEAD, last = 0, n = 0;
      const object = (kind, flags, body) => {
        const size = 16 + body.length, one = new Uint8Array(Math.ceil(size / 8) * 8);
        one[0] = kind; one[1] = flags;
        new DataView(one.buffer).setUint32(8, size, true);
        one.set(body, 16);
        parts.push(one);
        last = at; at += one.length; n++;
        return last;
      };
      const data = (text, long) => {
        if (!fields.has(text)) { const b = enc.encode(text), room = compact ? 56 : 48, body = new Uint8Array(room + b.length); body.set(long ? b.map((c) => c ^ 165) : b, room); fields.set(text, object(1, long ? 4 : 0, body)); }
        return fields.get(text);
      };
      object(5, 0, new Uint8Array(160)); object(4, 0, new Uint8Array(320));
      for (const line of new TextDecoder().decode(auth({ host, style: "new", entries })).split("\n").filter(Boolean)) {
        const m = /^(\S+) (\S+) ([^\[:]+)(?:\[(\d+)\])?: (.*)$/.exec(line), t = Date.parse(m[1]);
        const to = ["_TRANSPORT=syslog", "PRIORITY=6", "SYSLOG_IDENTIFIER=" + m[3], ...(m[4] ? ["SYSLOG_PID=" + m[4]] : []), "_HOSTNAME=" + m[2], "MESSAGE=" + m[5]].map((f) => data(f, !!long && f.startsWith("MESSAGE=") && f.includes(long))), step = compact ? 4 : 16;
        const body = new Uint8Array(48 + to.length * step), v = new DataView(body.buffer);
        v.setBigUint64(8, BigInt(t) * 1000n + 123456n, true);
        to.forEach((o, i) => v.setUint32(48 + i * step, o, true));
        object(3, 0, body);
        if (n % 9 === 0) object(6, 0, new Uint8Array(40));
      }
      const head = new Uint8Array(HEAD), v = new DataView(head.buffer), out = new Uint8Array(at + 4096); // room kept for more
      head.set(enc.encode("LPKSHHRH"));
      v.setUint32(12, 4 | 8 | (compact ? 16 : 0), true);
      v.setUint32(88, HEAD, true); v.setUint32(96, at - HEAD, true); v.setUint32(136, last, true); v.setUint32(144, n, true);
      out.set(head);
      let to = HEAD;
      for (const p of parts) { out.set(p, to); to += p.length; }
      return out;
    }
    return { history, auth, audit, shell, records, journal };
  };
})(typeof window !== "undefined" ? window : globalThis);
