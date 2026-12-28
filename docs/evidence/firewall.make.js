// Writes made-up firewall logs in the real formats, for the demo and the tests. docs/evidence/firewall.js reads them.
// Each returns a Uint8Array: an ordinary day of a small office, with what you give put in among it in order of time.
// The same options always give the same bytes. Every internet address is from the ranges kept for examples
// (192.0.2.x, 198.51.100.x, 203.0.113.x), every inside one is 10.x and every name is under example.com.
//
//   const make = TRAWL_MAKERS.firewall();
//   make.pfsense({ day: "2026-03-07", quiet: 2000, items: [
//     { t: "02:10:00", src: "203.0.113.66", dst: "10.0.0.5", dport: 3389 },                    // let in
//     { t: "02:20:00", src: "10.0.0.5", dst: "198.51.100.23", dport: 4444, sent: 2e8 },        // out
//     { t: "03:00:00", src: "10.0.0.9", dst: "10.0.1.1", dport: 1, ports: 40, act: "block" }, // a scan
//     { t: "02:00:00", login: { ok: true, user: "admin", ip: "203.0.113.66" } }] })
//
// An item:
//   t        when, UTC: Unix seconds, or "HH:MM:SS" on `day`
//   src, dst, dport    a connection. proto "tcp", sport by itself. act "pass" (left out) or "block"
//   sent, rcvd         bytes from the one that asked and back to it, where the format has them
//   times (1), every (1)   how many of them, and the seconds between
//   ports, hosts       that many, one port higher or one address higher each time
//   login    { ok, user, ip, vpn }   a sign-in to the firewall or its VPN
//   change   { what, user, ip }      what: "rules", "settings", "account", "backup", "logging-off", "log-cleared"
//   threat   { name, src, dst, blocked, severity }
//   line     a whole line of your own, with {t} where the time goes
// Writers: pfsense, pfsense5424, opnsense, iptables, ufw, fortigate, asa, paloalto, checkpoint, sonicwall, sophos,
// watchguard, mikrotik, windows, netgear, draytek, stormshield, barracuda, sophosutm. circular(bytes, size) makes
// pfSense's old circular file of any of them.
// Cloud logs, which have connections and no sign-ins: aws (both directions, with `custom` the header of a file of
// S3's and `transit` a transit gateway's lines), azurensg and azurevnet (one document of records), azurefirewall,
// googleflow (both directions) and googlefirewall (a list).
(function (root) {
  "use strict";
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).firewall = function maker() {
    const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const two = (n) => String(n).padStart(2, "0");
    const d = (t) => new Date(t * 1000);
    const iso = (t) => d(t).toISOString().slice(0, 19);
    const day = (t) => iso(t).slice(0, 10), clock = (t) => iso(t).slice(11);
    const bsd = (t) => `${MONTHS[d(t).getUTCMonth()]} ${String(d(t).getUTCDate()).padStart(2, " ")} ${clock(t)}`;

    function items(o) {
      const start = Date.parse((o.day || "2026-03-07") + "T00:00:00Z") / 1000;
      let seed = o.seed || 1;
      const random = (n) => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0, (seed >>> 8) % n);
      const out = [], step = (ip, k) => ip.replace(/\d+$/, (x) => String((+x + k) % 254 || 1));
      for (const item of o.items || []) {
        const t = typeof item.t === "string" ? Date.parse(day(start) + "T" + item.t + "Z") / 1000 : item.t === undefined ? start + 43200 : item.t;
        const times = item.ports || item.hosts || item.times || 1;
        for (let i = 0; i < times; i++) out.push({ proto: "tcp", act: "pass", sent: 1200, rcvd: 5000, ...item, sport: item.sport || 49152 + random(16000), t: t + i * (item.every === undefined ? 1 : item.every), dport: item.ports ? (item.dport || 1) + i : item.dport, dst: item.hosts ? step(item.dst, i) : item.dst });
      }
      // An ordinary day: the office browses, asks for names and the time, the public web site is visited, and the
      // internet tries the doors and is turned away.
      const quiet = o.quiet === undefined ? 1000 : o.quiet;
      for (let i = 0; i < quiet; i++) {
        const t = start + 25200 + random(43200), k = random(100), pc = `10.0.0.${20 + random(30)}`, sport = 49152 + random(16000), base = { t, sport, proto: "tcp", act: "pass" };
        if (k < 45) out.push({ ...base, src: pc, dst: `198.51.100.${100 + random(60)}`, dport: k < 40 ? 443 : 80, sent: 800 + random(20000), rcvd: 2000 + random(2000000) });
        else if (k < 60) out.push({ ...base, proto: "udp", src: pc, dst: "192.0.2.53", dport: 53, sent: 80, rcvd: 200 });
        else if (k < 63) out.push({ ...base, proto: "udp", src: pc, dst: "192.0.2.123", dport: 123, sent: 76, rcvd: 76 });
        else if (k < 75) out.push({ ...base, src: `203.0.113.${100 + random(80)}`, dst: "10.0.0.10", dport: 443, sent: 900 + random(3000), rcvd: 4000 + random(100000) });
        else if (k < 95) out.push({ ...base, act: "block", src: `192.0.2.${100 + random(100)}`, dst: "203.0.113.1", dport: [22, 23, 445, 3389, 8080, 5900, 1433][random(7)], sent: 0, rcvd: 0 });
        else if (k < 98) out.push({ ...base, src: "10.0.0.20", dst: "10.0.0.10", dport: k === 95 ? 22 : k === 96 ? 3389 : 445, sent: 5000, rcvd: 9000 });
        else out.push({ ...base, src: pc, dst: `198.51.100.${200 + random(20)}`, dport: 993, sent: 3000, rcvd: 30000 });
      }
      return out.sort((a, b) => a.t - b.t);
    }
    const inside = (ip) => /^10\./.test(ip);
    const bytes = (lines) => new TextEncoder().encode(lines.join("\n") + "\n");
    // A writer is told how to say one item. Lines of your own are kept as they are.
    const writer = (say, top) => (o = {}) => bytes((top ? top(o) : []).concat(items(o).flatMap((e) => (e.line !== undefined ? [e.line.replace("{t}", bsd(e.t))] : [].concat(say(e, o) || [])))));

    // ---- pfSense and OPNsense
    function filterlog(e, label) {
      const face = inside(e.src) ? "em1" : "em0", six = e.src.includes(":");
      const head = ["5", "", "", label, face, "match", e.act === "block" ? "block" : "pass", "in"];
      const proto = e.proto === "tcp" ? 6 : e.proto === "udp" ? 17 : 1;
      const ip = six ? ["6", "0x00", "0x00000", "64", e.proto.toUpperCase(), proto, "40", e.src, e.dst] : ["4", "0x0", "", "64", "1", "0", "DF", proto, e.proto, "60", e.src, e.dst];
      const rest = e.proto === "tcp" ? [e.sport, e.dport, "0", e.flags || "S", "1", "", "65535", "", "mss"] : e.proto === "udp" ? [e.sport, e.dport, "40"] : ["request", "1", "1"];
      return head.concat(ip, rest).join(",");
    }
    const bsdBox = (label, app) => (e) => {
      const at = `${bsd(e.t)} fw1`;
      if (e.threat) return "";
      if (e.login) return e.login.ok ? `${at} php-fpm[362]: /index.php: Successful login for user '${e.login.user}' from: ${e.login.ip} (Local Database)` : `${at} php-fpm[362]: /index.php: webConfigurator authentication error for user '${e.login.user}' from: ${e.login.ip}`;
      if (e.change) {
        const c = e.change, who = `${c.user || "admin"}@${c.ip || "10.0.0.20"} (Local Database)`;
        if (c.what === "backup") return `${at} php-fpm[362]: /diag_backup.php: Configuration Change: ${who}: Downloaded a backup of the settings`;
        if (c.what === "account") return `${at} php-fpm[362]: /system_usermanager.php: Successfully created user ${c.name || "helper"}`;
        if (c.what === "log-cleared") return `${at} php-fpm[362]: /status_logs.php: Configuration Change: ${who}: The log file was cleared`;
        return `${at} php-fpm[362]: /${c.what === "rules" ? "firewall_rules_edit" : "system_advanced_misc"}.php: Configuration Change: ${who}: saved ${c.what === "rules" ? "a firewall rule" : "the settings"}`;
      }
      return `${at} ${app}: ${filterlog(e, label)}`;
    };
    const pfsense = writer(bsdBox("1000000103", "filterlog[1234]"));
    const pfsense5424 = writer((e) => e.src && `<134>1 ${iso(e.t)}+00:00 fw1.example.com filterlog 1234 - [meta sequenceId="1"] ${filterlog(e, "1000000103")}`);
    const opnsense = writer((e) => e.src && `<134>1 ${iso(e.t)}+00:00 OPNsense.example.com filterlog 1234 - [meta sequenceId="1"] ${filterlog(e, "02f4bab031b57d1e30553ce08e0ec131")}`);

    // ---- iptables and UFW
    const kernel = (prefix) => (e) => {
      if (e.login || e.change || e.threat) return "";
      const out = !inside(e.dst);
      return `${bsd(e.t)} gw kernel: [ 1000.000000] ${prefix(e)}IN=${out ? "eth1" : "eth0"} OUT=${out ? "eth0" : "eth1"} MAC=00:00:5e:00:53:01 SRC=${e.src} DST=${e.dst} LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=${e.proto.toUpperCase()} SPT=${e.sport} DPT=${e.dport}${e.proto === "tcp" ? " WINDOW=64240 RES=0x00 SYN URGP=0" : " LEN=40"}`;
    };
    const iptables = writer(kernel((e) => (e.act === "block" ? "DROP: " : "ACCEPT: ")));
    const ufw = writer(kernel((e) => (e.act === "block" ? "[UFW BLOCK] " : "[UFW ALLOW] ")));

    // ---- FortiGate
    const fortigate = writer((e) => {
      const at = `date=${day(e.t)} time=${clock(e.t)} devname="FG-EXAMPLE" devid="FG100EXAMPLE" tz="+0000"`;
      if (e.login) return e.login.vpn ? `${at} logid="0101039426" type="event" subtype="vpn" action="${e.login.ok ? "tunnel-up" : "ssl-login-fail"}" user="${e.login.user}" remip=${e.login.ip}`
        : `${at} logid="0100032001" type="event" subtype="system" logdesc="Admin login ${e.login.ok ? "successful" : "failed"}" action="login" status="${e.login.ok ? "success" : "failed"}" user="${e.login.user}" ui="https(${e.login.ip})" srcip=${e.login.ip}`;
      if (e.change) {
        const c = e.change, who = `user="${c.user || "admin"}" ui="https(${c.ip || "10.0.0.20"})"`;
        if (c.what === "backup") return `${at} logid="0100032095" type="event" subtype="system" logdesc="Admin performed an action from GUI" action="backup" msg="User backed up the system config" ${who}`;
        if (c.what === "log-cleared") return `${at} logid="0100032200" type="event" subtype="system" logdesc="Disk log cleared" msg="All logs cleared" ${who}`;
        const path = c.what === "rules" ? "firewall.policy" : c.what === "account" ? "system.admin" : c.what === "logging-off" ? "log.syslogd.setting" : "system.global";
        return `${at} logid="0100044547" type="event" subtype="system" logdesc="Object attribute configured" action="${c.what === "account" ? "Add" : "Edit"}" cfgpath="${path}" cfgobj="${c.name || "1"}" cfgattr="${c.what === "logging-off" ? "status[enable->disable]" : c.what === "account" ? "password[ENC S3CR3TS3CR3T]accprofile[super_admin]" : "comments[x]"}" ${who}`;
      }
      if (e.threat) return `${at} logid="0419016384" type="utm" subtype="ips" action="${e.threat.blocked ? "dropped" : "detected"}" severity="${e.threat.severity || "critical"}" srcip=${e.threat.src} dstip=${e.threat.dst} attack="${e.threat.name}"`;
      return `${at} logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=${e.src} srcport=${e.sport} srcintfrole="${inside(e.src) ? "lan" : "wan"}" dstip=${e.dst} dstport=${e.dport} dstintfrole="${inside(e.dst) ? "lan" : "wan"}" proto=${e.proto === "udp" ? 17 : 6} action="${e.act === "block" ? "deny" : "close"}" policyid=${e.act === "block" ? 0 : 4} sentbyte=${e.sent} rcvdbyte=${e.rcvd}`;
    });

    // ---- Cisco ASA
    let id = 0;
    const asa = writer((e) => {
      const at = `${MONTHS[d(e.t).getUTCMonth()]} ${two(d(e.t).getUTCDate())} ${d(e.t).getUTCFullYear()} ${clock(e.t)} asa1 : `;
      const face = (ip) => (inside(ip) ? "inside" : "outside");
      if (e.login) return e.login.vpn ? at + (e.login.ok ? `%ASA-4-722051: Group <staff> User <${e.login.user}> IP <${e.login.ip}> IPv4 Address <10.9.0.2> IPv6 address <::> assigned to session` : `%ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.0.0.2 : user = ${e.login.user} : user IP = ${e.login.ip}`)
        : at + `%ASA-6-60500${e.login.ok ? 5 : 4}: Login ${e.login.ok ? "permitted" : "denied"} from ${e.login.ip}/50000 to inside:10.0.0.1/ssh for user "${e.login.user}"`;
      if (e.change) {
        const c = e.change, cmd = c.what === "rules" ? "access-list outside_in extended permit tcp any any eq 3389" : c.what === "account" ? "username helper password S3CR3TS3CR3T encrypted privilege 15" : c.what === "backup" ? "copy running-config tftp://10.0.0.20/fw.cfg" : c.what === "logging-off" ? "no logging enable" : c.what === "log-cleared" ? "clear logging buffer" : "hostname asa1";
        return at + `%ASA-5-111010: User '${c.user || "admin"}', running 'CLI' from IP ${c.ip || "10.0.0.20"}, executed '${cmd}'`;
      }
      if (e.threat) return "";
      const proto = e.proto.toUpperCase();
      if (e.act === "block") return at + `%ASA-4-106023: Deny ${e.proto} src ${face(e.src)}:${e.src}/${e.sport} dst ${face(e.dst)}:${e.dst}/${e.dport} by access-group "outside_in" [0x0, 0x0]`;
      const n = ++id, inward = !inside(e.src), a = `${face(e.src)}:${e.src}/${e.sport}`, b = `${face(e.dst)}:${e.dst}/${e.dport}`, first = inward ? a : b, second = inward ? b : a, code = e.proto === "udp" ? 5 : 3;
      return [at + `%ASA-6-30201${code}: Built ${inward ? "inbound" : "outbound"} ${proto} connection ${n} for ${first} (${first.split(":")[1]}) to ${second} (${second.split(":")[1]})`,
        at + `%ASA-6-30201${code + 1}: Teardown ${proto} connection ${n} for ${first} to ${second} duration 0:00:05 bytes ${e.sent + e.rcvd} TCP FINs`];
    });

    // ---- Palo Alto
    const slashed = (t) => `${day(t).replace(/-/g, "/")} ${clock(t)}`;
    const quoted = (list) => list.map((v) => (/[",]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : v)).join(",");
    const paloalto = writer((e) => {
      const lead = (type, sub) => [`${bsd(e.t)} pa1 1`, slashed(e.t), "000000000000", type, sub, "2561", slashed(e.t)];
      if (e.login) return quoted(lead("SYSTEM", e.login.vpn ? "globalprotect" : "auth").concat(["vsys1", e.login.ok ? "auth-success" : "auth-fail", "", "0", "0", "general", "informational", e.login.ok ? `User ${e.login.user} logged in via Web from ${e.login.ip} using https` : `failed authentication for user '${e.login.user}'. Reason: Invalid username/password. From: ${e.login.ip}.`, "1", "0x0"]));
      if (e.change) {
        const c = e.change, path = c.what === "rules" ? " rulebase security rules allow-all" : c.what === "account" ? " mgt-config users helper" : c.what === "logging-off" ? " shared log-settings syslog remote" : c.what === "backup" ? " config running" : " deviceconfig system";
        return quoted(lead("CONFIG", "0").concat([c.ip || "10.0.0.20", "vsys1", c.what === "backup" ? "export" : c.what === "logging-off" ? "delete" : "set", c.user || "admin", "Web", "Succeeded", path, "1", "0x0"]));
      }
      if (e.threat) return quoted(lead("THREAT", "vulnerability").concat([e.threat.src, e.threat.dst, "0.0.0.0", "0.0.0.0", "rule1", "", "", "web-browsing", "vsys1", "untrust", "trust", "e1", "e2", "default", "1", "1", "1", "50000", "443", "0", "0", "0x0", "tcp", e.threat.blocked ? "reset-both" : "alert", "", e.threat.name, "any", e.threat.severity || "critical", "client-to-server"]));
      return quoted(lead("TRAFFIC", e.act === "block" ? "drop" : "end").concat([e.src, e.dst, "0.0.0.0", "0.0.0.0", "rule1", "", "", "app", "vsys1", "trust", "untrust", "e1", "e2", "default", "1", "1", "1", e.sport, e.dport, "0", "0", "0x0", e.proto, e.act === "block" ? "deny" : "allow", e.sent + e.rcvd, e.sent, e.rcvd, "10", slashed(e.t), "5", "any"]));
    });

    // ---- Check Point
    const checkpoint = writer((e) => {
      const head = `<134>1 ${iso(e.t)}Z cp1 CheckPoint 1000 - `;
      const say = (o) => head + "[" + Object.entries(o).map(([k, v]) => `${k}:"${v}"`).join("; ") + "]";
      if (e.login) return say({ action: e.login.ok ? "Log In" : "Failed Log In", product: e.login.vpn ? "Mobile Access" : "SmartConsole", time: e.t, user: e.login.user, src: e.login.ip });
      if (e.change) return say({ operation: e.change.what === "rules" ? "Modify Rule" : "Modify Object", administrator: e.change.user || "admin", client_ip: e.change.ip || "10.0.0.20", product: "SmartConsole", time: e.t, objectname: "example" });
      if (e.threat) return say({ action: e.threat.blocked ? "Prevent" : "Detect", product: "IPS", time: e.t, src: e.threat.src, dst: e.threat.dst, protection_name: e.threat.name, severity: e.threat.severity || "4" });
      return say({ action: e.act === "block" ? "Drop" : "Accept", product: "VPN-1 & FireWall-1", time: e.t, src: e.src, dst: e.dst, s_port: e.sport, service: e.dport, proto: e.proto === "udp" ? 17 : 6, rule_name: "rule1", sent_bytes: e.sent, received_bytes: e.rcvd });
    });

    // ---- SonicWall
    const sonicwall = writer((e) => {
      const at = `id=firewall sn=000000000000 time="${day(e.t)} ${clock(e.t)} UTC" fw=203.0.113.1 pri=6 c=262144`;
      if (e.login) return `${at} m=29 msg="${e.login.vpn ? "SSL VPN user" : "Administrator"} login ${e.login.ok ? "allowed" : "denied due to bad credentials"}" usr="${e.login.user}" src=${e.login.ip}:50000:X1 dst=10.0.0.1:443:X0`;
      if (e.change) return `${at} m=440 msg="${e.change.what === "rules" ? "Access rule modified" : e.change.what === "backup" ? "Settings exported" : "Configuration settings changed"}" usr="${e.change.user || "admin"}" src=${e.change.ip || "10.0.0.20"}:50000:X0`;
      if (e.threat) return `${at} m=608 msg="IPS ${e.threat.blocked ? "Prevention" : "Detection"} Alert: ${e.threat.name}" sid=100 ipscat="${e.threat.name}" src=${e.threat.src}:50000:X1 dst=${e.threat.dst}:443:X0`;
      return `${at} m=537 msg="${e.act === "block" ? "TCP connection dropped" : "Connection Closed"}" n=1 src=${e.src}:${e.sport}:${inside(e.src) ? "X0" : "X1"} dst=${e.dst}:${e.dport}:${inside(e.dst) ? "X0" : "X1"} proto=${e.proto}/${e.dport} sent=${e.sent} rcvd=${e.rcvd}`;
    });

    // ---- Sophos
    const sophos = writer((e) => {
      const at = `device="SFW" date=${day(e.t)} time=${clock(e.t)} timezone="GMT" device_name="XG" log_id=010101600001`;
      if (e.login) return `${at} log_type="Event" log_component="${e.login.vpn ? "SSL VPN Authentication" : "GUI"}" status="${e.login.ok ? "Successful" : "Failed"}" user_name="${e.login.user}" src_ip=${e.login.ip} message="sign-in"`;
      if (e.change) return `${at} log_type="Event" log_component="Firewall Rule" status="" user_name="${e.change.user || "admin"}" src_ip=${e.change.ip || "10.0.0.20"} message="Firewall rule example was updated"`;
      if (e.threat) return `${at} log_type="IDP" log_component="Signatures" log_subtype="${e.threat.blocked ? "Drop" : "Detect"}" signature_msg="${e.threat.name}" severity="${e.threat.severity || "Critical"}" src_ip=${e.threat.src} dst_ip=${e.threat.dst}`;
      return `${at} log_type="Firewall" log_component="Firewall Rule" log_subtype="${e.act === "block" ? "Denied" : "Allowed"}" status="${e.act === "block" ? "Deny" : "Allow"}" fw_rule_id=4 src_ip=${e.src} dst_ip=${e.dst} protocol="${e.proto.toUpperCase()}" src_port=${e.sport} dst_port=${e.dport} sent_bytes=${e.sent} recv_bytes=${e.rcvd}`;
    });

    // ---- WatchGuard, MikroTik, Windows
    const watchguard = writer((e) => {
      const at = `${bsd(e.t)} wg1 0000000000 (${iso(e.t)}) `;
      if (e.login) return `${at}sessiond[1]: msg_id="3E00-0002" Authentication of ${e.login.vpn ? "SSLVPN" : "Management"} user [${e.login.user}] from ${e.login.ip} ${e.login.ok ? "accepted" : "rejected"}`;
      if (e.change || e.threat) return "";
      return `${at}firewall: msg_id="3000-0148" ${e.act === "block" ? "Deny" : "Allow"} 0-External 1-Trusted 60 ${e.proto} 20 63 ${e.src} ${e.dst} ${e.sport} ${e.dport} offset 10 (Example-00)`;
    });
    const mikrotik = writer((e) => {
      const at = `${bsd(e.t)} router `;
      if (e.login) return at + (e.login.ok ? `system,info,account user ${e.login.user} logged in from ${e.login.ip} via winbox` : `system,error,critical login failure for user ${e.login.user} from ${e.login.ip} via winbox`);
      if (e.change) return at + `system,info ${e.change.what === "account" ? "user helper" : e.change.what === "rules" ? "filter rule" : "ip service"} ${e.change.what === "account" ? "added" : "changed"} by ${e.change.user || "admin"}`;
      if (e.threat) return "";
      return at + `firewall,info ${e.act === "block" ? "drop" : "accept"} forward: in:ether1 out:bridge, src-mac 00:00:5e:00:53:01, proto ${e.proto.toUpperCase()}${e.proto === "tcp" ? " (SYN)" : ""}, ${e.src}:${e.sport}->${e.dst}:${e.dport}, len 60`;
    });
    const windows = writer((e) => (e.login || e.change || e.threat ? "" : `${day(e.t)} ${clock(e.t)} ${e.act === "block" ? "DROP" : "ALLOW"} ${e.proto.toUpperCase()} ${e.src} ${e.dst} ${e.sport} ${e.dport} 60 ${e.proto === "tcp" ? "S 1 0 64240" : "- - - -"} - - - ${inside(e.dst) ? "RECEIVE" : "SEND"} 4`),
      () => ["#Version: 1.5", "#Software: Microsoft Windows Firewall", "#Time Format: Local", "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid", ""]);

    // ---- Netgear: what comes in from outside and who signs in; newest first, in the router's own words.
    const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
    const worded = (t) => `${DAYS[d(t).getUTCDay()]}, ${MONTHS[d(t).getUTCMonth()]} ${two(d(t).getUTCDate())},${d(t).getUTCFullYear()} ${clock(t)}`;
    const netgearSay = (e) => {
      const at = worded(e.t);
      if (e.login) return `[${e.login.vpn || !inside(e.login.ip) ? "remote" : "admin"} login${e.login.ok ? "" : " failure"}] from source ${e.login.ip}, ${at}`;
      if (e.change) return e.change.what === "log-cleared" ? `[Log Cleared] from source ${e.change.ip || "10.0.0.20"}, ${at}` : "";
      if (e.threat) return "";
      if (!inside(e.src)) return e.act === "block" ? `[DoS Attack: ACK Scan] from source: ${e.src}, port ${e.sport}, ${at}` : `[LAN access from remote] from ${e.src}:${e.sport} to ${e.dst}:${e.dport}, ${at}`;
      if (inside(e.dst)) return `[DHCP IP: (${e.src})] to MAC address 00:00:5e:00:53:01, ${at}`;
      return e.proto === "udp" ? `[UPnP set event: add_nat_rule] from source ${e.src}, ${at}` : `[Site allowed: www.example.com] from source ${e.src}, ${at}`;
    };
    const netgear = (o = {}) => bytes(items(o).reverse().map((e) => (e.line !== undefined ? e.line.replace("{t}", worded(e.t)) : netgearSay(e))).filter(Boolean));

    // ---- DrayTek Vigor: the filter, the user access log and VPN sign-ins.
    const draytek = writer((e) => {
      const at = `<134>${bsd(e.t)} Vigor: `;
      if (e.login) {
        if (!e.login.vpn) return "";
        return at + (e.login.ok ? `[H2L][UP][IPsec][@1:${e.login.user} from ${e.login.ip}]` : `[PPTP][Radius/LDAP][0:${e.login.user}][@${e.login.ip}] Radius authentication fail`);
      }
      if (e.change || e.threat) return "";
      if (inside(e.src) && e.act !== "block" && (e.dport === 443 || e.dport === 80)) return `${at}Local User (MAC=00-00-5E-00-53-01): ${e.src}:${e.sport} -> ${e.dst}:${e.dport} (TCP)Web`;
      const way = !inside(e.src) ? "WAN->LAN/RT" : inside(e.dst) ? "LAN/RT->LAN/RT" : "LAN/RT/VPN->WAN";
      return `${at}[FILTER][${e.act === "block" ? "Block" : "Pass"}][${way}, 1:00:00 ][@S:R=2:1, ${e.src}:${e.sport}->${e.dst}:${e.dport}][${e.proto.toUpperCase()}][HLen=20, TLen=52${e.proto === "tcp" ? ", Flag=S, Seq=1, Ack=0, Win=64240" : ""}]`;
    });

    // ---- Stormshield
    const stormshield = writer((e) => {
      const when = `${day(e.t)} ${clock(e.t)}`, at = `id=firewall time="${when}" fw="SN000EXAMPLE" tz=+0000 startime="${when}"`;
      if (e.login) {
        if (!e.login.vpn) return `${at} src=${e.login.ip} user="${e.login.user}" domain="" msg="SSH authentication ${e.login.ok ? "success on the firewall" : "failed: bad password"}" logtype="auth"`;
        return e.login.ok ? `${at} user="${e.login.user}" src=${e.login.ip} msg="SSL tunnel created" logtype="xvpn"` : `${at} user="${e.login.user}" src=${e.login.ip} method="OPENVPN" error=3 msg="Authentication Failed" logtype="auth"`;
      }
      if (e.change) {
        const said = e.change.what === "rules" ? "CONFIG FILTER ACTIVATE" : "SYSTEM IDENT";
        return `${at} error=0 user="${e.change.user || "admin"}" address=${e.change.ip || "10.0.0.20"} sessionid=5 msg="${said}" logtype="server"`;
      }
      if (e.threat) return `${at} pri=1 ipproto=tcp src=${e.threat.src} srcport=50000 dst=${e.threat.dst} dstport=443 action=${e.threat.blocked ? "block" : "pass"} msg="${e.threat.name}" logtype="alarm"`;
      return `${at} pri=5 srcif="Ethernet0" ipproto=${e.proto} src=${e.src} srcport=${e.sport} dst=${e.dst} dstport=${e.dport} sent=${e.sent} rcvd=${e.rcvd} action=${e.act === "block" ? "block" : "pass"} logtype="${e.act === "block" ? "filter" : "connection"}"`;
    });

    // ---- Barracuda CloudGen: the activity log, with names or with values alone, and the sign-ins to the box.
    const barracuda = (o = {}) => {
      const at = (t, level) => `<14>${iso(t)}+00:00 cgf1 cgf1/box_Firewall_Activity: ${level} cgf1 `;
      const say = (e) => {
        if (e.login) return `${at(e.t, "Security")}` + (e.login.ok ? `boxconfig[100]: Login ${e.login.user} from ${e.login.ip} : Allowed.` : `LOGIN ATTEMPT: Login from ${e.login.ip}: Denied: Firewall Rule MGMT`);
        if (e.change || e.threat) return "";
        const type = !inside(e.src) ? "IFWD" : "FWD", did = e.act === "block" ? "Block" : "Allow";
        const v = [type, e.proto.toUpperCase(), "p1", e.src, e.sport, "00:00:5e:00:53:01", e.dst, e.dport, "", "p2", "EXAMPLE-RULE", "", "", "", "0", "1", String(e.rcvd), String(e.sent), "1", "1", ""];
        const names = ["type", "proto", "srcIF", "srcIP", "srcPort", "srcMAC", "dstIP", "dstPort", "dstService", "dstIF", "rule", "info", "srcNAT", "dstNAT", "duration", "count", "receivedBytes", "sentBytes", "receivedPackets", "sentPackets", "user"];
        return `${at(e.t, "Info")}${did}: ${o.values ? v.join("|") + "||||||" : v.map((x, i) => `${names[i]}=${x}`).join("|")}`;
      };
      return writer(say)(o);
    };

    // ---- Sophos UTM 9: the packet filter and the authentication daemon.
    const sophosutm = writer((e) => {
      const at = `${day(e.t).replace(/-/g, ":")}-${clock(e.t)} utm `;
      if (e.login) return `${at}aua[100]: id="300${e.login.ok ? 4 : 5}" severity="${e.login.ok ? "info" : "warn"}" sys="System" sub="auth" name="Authentication ${e.login.ok ? "successful" : "failed"}" srcip="${e.login.ip}" host="" user="${e.login.user}" caller="${e.login.vpn ? "openvpn" : "webadmin"}" engine="local"`;
      if (e.change || e.threat) return "";
      return `${at}ulogd[100]: id="200${e.act === "block" ? 1 : 2}" severity="info" sys="SecureNet" sub="packetfilter" name="Packet ${e.act === "block" ? "dropped" : "accepted"}" action="${e.act === "block" ? "drop" : "accept"}" fwrule="1" srcip="${e.src}" dstip="${e.dst}" proto="${e.proto === "udp" ? 17 : 6}" srcport="${e.sport}" dstport="${e.dport}"`;
    });

    // pfSense's circular file: the text goes round a fixed space, and the footer says where it has got to.
    function circular(log, size) {
      const most = (size || 511488) - 20, out = new Uint8Array(most + 20);
      let next = 0, wrap = 0;
      for (let i = 0; i < log.length; i++) { out[next++] = log[i]; if (next === most) { next = 0; wrap++; } }
      out.set([67, 76, 79, 71], most);
      const view = new DataView(out.buffer, most);
      view.setUint32(4, wrap, true); view.setUint32(8, next, true); view.setUint32(12, most, true); view.setUint32(16, 0, true);
      return out;
    }
    // ---- cloud providers
    const secs = (e) => Math.floor(e.t);
    const only = (e) => e.src !== undefined && !e.login && !e.change && !e.threat;
    const PROTO = { tcp: 6, udp: 17, icmp: 1 };
    // A flow log writes what went and what came back, each as a line of its own.
    const bothWays = (e) => (e.act === "block" || e.oneWay ? [e] : [e, { ...e, back: true, src: e.dst, dst: e.src, sport: e.dport, dport: e.sport, sent: e.rcvd }]);
    const eni = (e) => "eni-0123456789abcdef0";
    function awsFields(e) {
      return { version: 2, "account-id": "123456789012", "interface-id": eni(e), srcaddr: e.src, dstaddr: e.dst, srcport: e.sport, dstport: e.dport, protocol: PROTO[e.proto] || 6, packets: 10, bytes: e.act === "block" ? 40 : e.sent, start: secs(e), end: secs(e) + 60, action: e.act === "block" ? "REJECT" : "ACCEPT", "log-status": "OK",
        "tcp-flags": e.proto !== "tcp" ? "-" : e.back ? 18 : 2, "flow-direction": inside(e.src) ? "egress" : "ingress", "resource-type": "TransitGateway", "tgw-id": "tgw-0123456789abcdef0", "tgw-attachment-id": "tgw-attach-0123456789abcdef0", type: "IPv4" };
    }
    const V2 = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status".split(" ");
    const TGW = "version resource-type account-id tgw-id tgw-attachment-id tgw-src-vpc-account-id tgw-dst-vpc-account-id tgw-src-vpc-id tgw-dst-vpc-id tgw-src-subnet-id tgw-dst-subnet-id tgw-src-eni tgw-dst-eni tgw-src-az-id tgw-dst-az-id tgw-pair-attachment-id srcaddr dstaddr srcport dstport protocol packets bytes start end log-status type packets-lost-no-route packets-lost-blackhole packets-lost-mtu-exceeded packets-lost-ttl-expired tcp-flags region flow-direction pkt-src-aws-service pkt-dst-aws-service".split(" ");
    const awsLine = (names, e, more) => { const f = { ...awsFields(e), ...more }; return names.map((n) => (f[n] === undefined ? "-" : f[n])).join(" "); };
    function aws(o = {}) {
      const names = o.custom ? o.custom.split(" ") : o.transit ? TGW : V2;
      return bytes((o.custom ? [o.custom] : []).concat(items(o).filter(only).flatMap((e) => bothWays(e).map((x) => awsLine(names, x, o.transit ? { version: 6 } : {})))));
    }
    const SUB = "/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000000/RESOURCEGROUPS/EXAMPLE/PROVIDERS/MICROSOFT.NETWORK/";
    const chunks = (list, n) => Array.from({ length: Math.ceil(list.length / n) }, (_, i) => list.slice(i * n, (i + 1) * n));
    // The same flows as tuples: one that begins and one that ends, which carries the bytes.
    function tuples(e, vnet) {
      const way = inside(e.src) ? "O" : "I", head = vnet ? [secs(e) * 1000, e.src, e.dst, e.sport, e.dport, PROTO[e.proto] || 6, way] : [secs(e), e.src, e.dst, e.sport, e.dport, e.proto === "udp" ? "U" : "T", way];
      const state = (s, a, b) => (vnet ? [...head, s, "NX", a === "" ? 0 : 3, a || 0, b === "" ? 0 : 3, b || 0] : [...head, e.act === "block" ? "D" : "A", s, a === "" ? "" : 3, a, b === "" ? "" : 3, b]).join(",");
      if (e.act === "block") return [state(vnet ? "D" : "B", "", "")];
      return [state("B", "", ""), state("E", e.sent, e.rcvd)];
    }
    const flowList = (o) => items(o).filter(only);
    function byRule(list, vnet) {
      const rules = [["DefaultRule_DenyAllInBound", list.filter((e) => e.act === "block")], ["UserRule_example", list.filter((e) => e.act !== "block")]];
      return rules.filter(([, l]) => l.length).map(([rule, l]) => ({ rule, tuples: l.flatMap((e) => tuples(e, vnet)) }));
    }
    function azurensg(o = {}) {
      const records = chunks(flowList(o), 200).map((list) => ({ time: iso(list[0].t) + "Z", category: "NetworkSecurityGroupFlowEvent", resourceId: SUB + "NETWORKSECURITYGROUPS/EXAMPLE-NSG", operationName: "NetworkSecurityGroupFlowEvents",
        properties: { Version: 2, flows: byRule(list).map((g) => ({ rule: g.rule, flows: [{ mac: "00005E005301", flowTuples: g.tuples }] })) } }));
      return bytes([JSON.stringify({ records })]);
    }
    function azurevnet(o = {}) {
      const records = chunks(flowList(o), 200).map((list) => ({ time: iso(list[0].t) + "Z", flowLogVersion: 4, category: "FlowLogFlowEvent", targetResourceID: SUB + "virtualNetworks/example-vnet", operationName: "FlowLogFlowEvent",
        flowRecords: { flows: [{ aclID: "00000000-0000-0000-0000-000000000000", flowGroups: byRule(list, true).map((g) => ({ rule: g.rule, flowTuples: g.tuples })) }] } }));
      return bytes([JSON.stringify({ records }, null, 2)]);
    }
    function azurefirewall(o = {}) {
      return bytes(flowList(o).map((e) => {
        const dnat = e.act !== "block" && !inside(e.src) && inside(e.dst), proto = e.proto.toUpperCase();
        const msg = dnat ? `${proto} request from ${e.src}:${e.sport} to 203.0.113.1:${e.dport} was DNAT'ed to ${e.dst}:${e.dport}` : `${proto} request from ${e.src}:${e.sport} to ${e.dst}:${e.dport}. Action: ${e.act === "block" ? "Deny" : "Allow"}. `;
        return JSON.stringify({ category: "AzureFirewallNetworkRule", operationName: dnat ? "AzureFirewallNatRuleLog" : "AzureFirewallNetworkRuleLog", properties: { msg }, resourceId: SUB + "AZUREFIREWALLS/EXAMPLE-FW", time: iso(e.t) + ".000000Z" });
      }));
    }
    function googleflow(o = {}) {
      return bytes(flowList(o).flatMap((e) => bothWays(e).map((x) => JSON.stringify({ insertId: "x", jsonPayload: { connection: { src_ip: x.src, src_port: x.sport, dest_ip: x.dst, dest_port: x.dport, protocol: PROTO[x.proto] || 6 }, reporter: inside(x.dst) ? "DEST" : "SRC", disposition: x.act === "block" ? "DROPPED" : "ALLOWED", bytes_sent: String(x.act === "block" ? 0 : x.sent), start_time: iso(x.t) + "Z", end_time: iso(x.t) + "Z" },
        logName: "projects/example/logs/compute.googleapis.com%2Fvpc_flows", resource: { type: "gce_subnetwork" }, timestamp: iso(x.t) + "Z" }))));
    }
    function googlefirewall(o = {}) {
      return bytes([JSON.stringify(flowList(o).map((e) => ({ jsonPayload: { connection: { src_ip: e.src, src_port: e.sport, dest_ip: e.dst, dest_port: e.dport, protocol: PROTO[e.proto] || 6 }, disposition: e.act === "block" ? "DENIED" : "ALLOWED", rule_details: { reference: "network:default/firewall:example", direction: inside(e.src) && !inside(e.dst) ? "EGRESS" : "INGRESS" }, instance: { vm_name: "example-vm" } },
        logName: "projects/example/logs/compute.googleapis.com%2Ffirewall", timestamp: iso(e.t) + "Z" })), null, 2)]);
    }

    return { items, aws, azurensg, azurevnet, azurefirewall, googleflow, googlefirewall, pfsense, pfsense5424, opnsense, iptables, ufw, fortigate, asa, paloalto, checkpoint, sonicwall, sophos, watchguard, mikrotik, windows, netgear, draytek, stormshield, barracuda, sophosutm, circular };
  };
})(typeof window !== "undefined" ? window : globalThis);
