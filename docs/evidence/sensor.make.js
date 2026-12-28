// Writes made-up sensor, proxy and name server logs in the real formats, for the tests. docs/evidence/sensor.js reads
// them. Each returns a Uint8Array of what you give, in order of time, as far as its format can say it. Every internet
// address is from the ranges kept for examples (192.0.2.x, 198.51.100.x, 203.0.113.x), every inside one is 10.x and
// every name is under example.com.
//
//   const make = TRAWL_MAKERS.sensor();
//   make.eve([{ t: "02:00:00", src: "10.0.0.5", dst: "203.0.113.66", dport: 443, alert: { msg: "ET MALWARE Example CnC Checkin", cls: "trojan" } }])
//
// An item: t (Unix seconds, or "HH:MM:SS" on 2026-03-07, UTC), src, dst, sport, dport, times, every (seconds), hosts
// (that many inside addresses one after another), and one of
//   alert  { msg, cls, sid, blocked }      cls: success, trojan, web, scan, policy, exploit
//   conn   { sent, rcvd }                  left out when nothing else is given
//   dns    { name, type }
//   http   { host, url, status, mime, sent, rcvd, method, denied }
//   signin { how: "ssh" | "rdp", ok }
// name in dns may hold "{n}", which becomes a long label that differs each time.
// Writers: snortFast, snortFull, snortSyslog, snortCsv, snortJson, suricataFast, eve, zeek, zeekJson, squid, proxysg,
// zscaler, windowsDns, dhcp, coredns, infoblox, sophos, route53.
(function (root) {
  "use strict";
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).sensor = function maker() {
    const two = (n) => String(n).padStart(2, "0");
    const d = (t) => new Date(t * 1000);
    const iso = (t) => d(t).toISOString().slice(0, 19);
    const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const bsd = (t) => `${MONTHS[d(t).getUTCMonth()]} ${String(d(t).getUTCDate()).padStart(2, " ")} ${iso(t).slice(11)}`;
    const snortTime = (t) => `${two(d(t).getUTCMonth() + 1)}/${two(d(t).getUTCDate())}-${iso(t).slice(11)}.000001`;
    const CLASSES = { success: "Successful Administrator Privilege Gain", trojan: "A Network Trojan was detected", web: "Web Application Attack", scan: "Detection of a Network Scan", policy: "Potential Corporate Privacy Violation", exploit: "Attempted Administrator Privilege Gain" };

    function items(list) {
      const start = Date.parse("2026-03-07T00:00:00Z") / 1000, out = [];
      let k = 0;
      for (const item of list || []) {
        const t = typeof item.t === "string" ? Date.parse("2026-03-07T" + item.t + "Z") / 1000 : item.t === undefined ? start + 43200 : item.t;
        for (let i = 0; i < (item.hosts || item.times || 1); i++, k++) {
          const one = { sport: 49152 + (k % 16000), dport: 443, src: "10.0.0.5", dst: "203.0.113.10", ...item, t: t + i * (item.every === undefined ? 1 : item.every) };
          if (item.hosts) one.dst = item.dst.replace(/(\d+)\.(\d+)$/, (_, a, b) => `${+a + Math.floor((+b + i) / 250)}.${(+b + i) % 250 + 1}`);
          if (item.dns) one.dns = { type: "A", ...item.dns, name: item.dns.name.replace("{n}", "a9f3c2".repeat(6) + i) };
          if (!one.alert && !one.dns && !one.http && !one.signin && !one.conn) one.conn = {};
          out.push(one);
        }
      }
      return out.sort((a, b) => a.t - b.t);
    }
    const file = (lines) => new TextEncoder().encode(lines.filter((l) => l !== "").join("\n") + "\n");
    const each = (list, f) => file(items(list).map(f));
    const sid = (a) => `1:${a.sid || 1000001}:1`;
    const proto = (i) => (i.dns ? "UDP" : "TCP");
    const braces = (i) => `{${proto(i)}} ${i.src}:${i.sport} -> ${i.dst}:${i.dport}`;
    const bracket = (i) => `[${sid(i.alert)}] ${i.alert.msg} [**] [Classification: ${CLASSES[i.alert.cls]}] [Priority: 1] ${braces(i)}`;

    const snortFast = (list) => each(list, (i) => (i.alert ? `${snortTime(i.t)}  ${i.alert.blocked ? "[Drop] " : ""}[**] ${bracket(i)}` : ""));
    const suricataFast = (list) => each(list, (i) => (i.alert ? `${two(d(i.t).getUTCMonth() + 1)}/${two(d(i.t).getUTCDate())}/${d(i.t).getUTCFullYear()}-${iso(i.t).slice(11)}.000001  ${i.alert.blocked ? "[Drop] " : ""}[**] ${bracket(i)}` : ""));
    const snortFull = (list) => each(list, (i) => (i.alert ? `[**] [${sid(i.alert)}] ${i.alert.msg} [**]\n[Classification: ${CLASSES[i.alert.cls]}] [Priority: 1] \n${snortTime(i.t)} ${i.src}:${i.sport} -> ${i.dst}:${i.dport}\n${proto(i)} TTL:64 TOS:0x0 ID:1 IpLen:20 DgmLen:60\n***A**** Seq: 0x1  Ack: 0x2  Win: 0x100  TcpLen: 20\n` : ""));
    const snortSyslog = (list) => each(list, (i) => (i.alert ? `${bsd(i.t)} sensor snort[411]: [${sid(i.alert)}] ${i.alert.msg} [Classification: ${CLASSES[i.alert.cls]}] [Priority: 1]: ${braces(i)}` : ""));
    const snortCsv = (list) => each(list, (i) => (i.alert ? `${snortTime(i.t)} ,1,${i.alert.sid || 1000001},1,"${i.alert.msg}",${proto(i)},${i.src},${i.sport},${i.dst},${i.dport},12345,${CLASSES[i.alert.cls]},1,alert,${i.alert.blocked ? "Drop" : "Allow"}` : ""));
    const snortJson = (list) => each(list, (i) => (i.alert ? JSON.stringify({ seconds: i.t, action: i.alert.blocked ? "drop" : "allow", class: CLASSES[i.alert.cls], b64_data: "UzNDUjNUUzNDUjNU", msg: i.alert.msg, proto: proto(i), rule: sid(i.alert), sid: i.alert.sid || 1000001, gid: 1, src_addr: i.src, src_port: i.sport, dst_addr: i.dst, dst_port: i.dport }) : ""));

    const stamp = (t) => iso(t) + ".000000+0000";
    function eve(list) {
      return each(list, (i) => {
        const base = { timestamp: stamp(i.t), flow_id: i.sport, src_ip: i.src, src_port: i.sport, dest_ip: i.dst, dest_port: i.dport, proto: proto(i) };
        if (i.alert) return JSON.stringify({ ...base, event_type: "alert", alert: { action: i.alert.blocked ? "blocked" : "allowed", gid: 1, signature_id: i.alert.sid || 1000001, rev: 1, signature: i.alert.msg, category: CLASSES[i.alert.cls] }, payload: "UzNDUjNUUzNDUjNU", payload_printable: "S3CR3TS3CR3T" });
        if (i.dns) return JSON.stringify({ ...base, event_type: "dns", dns: { type: "query", rrname: i.dns.name, rrtype: i.dns.type } });
        if (i.http) return JSON.stringify({ ...base, event_type: "http", http: { hostname: i.http.host, url: i.http.url, status: i.http.status || 200, http_method: i.http.method || "GET", http_content_type: i.http.mime || "text/html", length: i.http.rcvd || 500, request_headers: [{ name: "Cookie", value: "S3CR3TS3CR3T" }] } });
        if (i.signin) return JSON.stringify({ ...base, event_type: i.signin.how });
        return JSON.stringify({ ...base, event_type: "flow", flow: { bytes_toserver: i.conn.sent || 500, bytes_toclient: i.conn.rcvd || 900, start: stamp(i.t) } });
      });
    }
    // Zeek writes one file for each sort of thing, so each call gives the sort asked for.
    const ZEEK = {
      conn: [["id.resp_p", "proto", "orig_bytes", "resp_bytes", "conn_state"], (i) => i.conn && [i.dport, "tcp", i.conn.sent || 500, i.conn.rcvd || 900, "SF"]],
      dns: [["id.resp_p", "proto", "query", "qtype_name"], (i) => i.dns && [53, "udp", i.dns.name, i.dns.type]],
      http: [["id.resp_p", "method", "host", "uri", "status_code", "resp_mime_types", "request_body_len", "response_body_len", "password"], (i) => i.http && [i.dport, i.http.method || "GET", i.http.host, i.http.url, i.http.status || 200, i.http.mime || "text/html", i.http.sent || 0, i.http.rcvd || 500, "S3CR3TS3CR3T"]],
      ssh: [["id.resp_p", "auth_success", "auth_attempts", "client"], (i) => i.signin && i.signin.how === "ssh" && [22, i.signin.ok ? "T" : "F", 1, "SSH-2.0-Example"]],
      rdp: [["id.resp_p", "result", "security_protocol", "cookie"], (i) => i.signin && i.signin.how === "rdp" && [3389, i.signin.ok ? "Success" : "encrypted", "HYBRID", "S3CR3TS3CR3T"]],
      notice: [["id.resp_p", "note", "msg"], (i) => i.alert && [i.dport, "Scan::Port_Scan", i.alert.msg]],
    };
    const NAMES = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h"];
    function zeek(list, path = "conn") {
      const [names, row] = ZEEK[path], lines = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#path\t" + path, "#open\t2026-03-07-00-00-00", "#fields\t" + [...NAMES, ...names].join("\t"), "#types\ttime\tstring"];
      for (const i of items(list)) { const v = row(i); if (v) lines.push([i.t.toFixed(6), "C" + i.sport, i.src, i.sport, i.dst, ...v].join("\t")); }
      lines.push("#close\t2026-03-07-23-59-59");
      return file(lines);
    }
    function zeekJson(list, path = "conn") {
      const [names, row] = ZEEK[path];
      return each(list, (i) => {
        const v = row(i);
        if (!v) return "";
        const o = { ts: i.t, uid: "C" + i.sport, "id.orig_h": i.src, "id.orig_p": i.sport, "id.resp_h": i.dst };
        names.forEach((n, k) => { o[n] = n === "auth_success" ? v[k] === "T" : v[k]; });
        return JSON.stringify(o);
      });
    }

    const address = (i) => i.http.host + (i.dport === 80 || i.dport === 443 ? "" : ":" + i.dport);
    const squid = (list) => each(list, (i) => (i.http ? `${i.t}.000    120 ${i.src} ${i.http.denied ? "TCP_DENIED/403" : `TCP_MISS/${i.http.status || 200}`} ${i.http.rcvd || 500} ${i.http.method || "GET"} http://${address(i)}${i.http.url} j.example HIER_DIRECT/${i.dst} ${i.http.mime || "text/html"}` : ""));
    const proxysg = (list) => each(list, (i) => (i.http ? `${iso(i.t).replace("T", " ")} 40 ${i.src} ${i.http.status || 200} TCP_NC_MISS ${i.http.rcvd || 500} ${i.http.sent || 300} ${i.http.method || "GET"} http ${i.http.host} ${i.dport === 443 ? 80 : i.dport} ${i.http.url} - j.example - ${i.http.host} ${i.http.mime || "text/html"} - "Example Agent" ${i.http.denied ? "DENIED" : "OBSERVED"} "Technology" - ${i.dst}` : ""));
    const zTime = (t) => `${DAYS[d(t).getUTCDay()]} ${MONTHS[d(t).getUTCMonth()]} ${two(d(t).getUTCDate())} ${iso(t).slice(11)} ${d(t).getUTCFullYear()}`;
    const zscaler = (list) => each(list, (i) => (i.http ? JSON.stringify({ sourcetype: "zscalernss-web", event: { time: zTime(i.t), action: i.http.denied ? "Blocked" : "Allowed", cltintip: i.src, serverip: i.dst, host: i.http.host, url: i.http.host + i.http.url, reqmethod: i.http.method || "GET", respcode: String(i.http.status || 200), reqsize: String(i.http.sent || 300), respsize: String(i.http.rcvd || 500), login: "j@example.com", threatname: "None" } }) : ""));
    const sophos = (list) => each(list, (i) => (i.http ? `${iso(i.t).replace(/-/g, ":").replace("T", "-")} gate httpproxy[77]: id="0001" severity="info" sys="SecureWeb" sub="http" name="http access" action="${i.http.denied ? "block" : "pass"}" method="${i.http.method || "GET"}" srcip="${i.src}" dstip="${i.dst}" user="jo" statuscode="${i.http.status || 200}" size="${i.http.rcvd || 500}" url="http://${address(i)}${i.http.url}"` : ""));

    const labels = (name) => name.split(".").map((p) => `(${p.length})${p}`).join("") + "(0)";
    const windowsDns = (list) => file(["DNS Server log file creation at 3/7/2026 12:00:00 AM", "Message logging key:"].concat(items(list).filter((i) => i.dns).map((i) => `${d(i.t).getUTCMonth() + 1}/${d(i.t).getUTCDate()}/${d(i.t).getUTCFullYear()} ${d(i.t).getUTCHours() % 12 || 12}:${iso(i.t).slice(14)} ${d(i.t).getUTCHours() < 12 ? "AM" : "PM"} 0A3C PACKET  000001A2B3C4 UDP Rcv ${i.src.padEnd(15)} 8a3b   Q [0001   D   NOERROR] ${i.dns.type.padEnd(6)} ${labels(i.dns.name)}`)));
    const dhcp = (list) => file(["\t\tMicrosoft DHCP Service Activity Log", "ID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name, TransactionID, QResult"].concat(items(list).map((i, k) => `10,${two(d(i.t).getUTCMonth() + 1)}/${two(d(i.t).getUTCDate())}/${two(d(i.t).getUTCFullYear() % 100)},${iso(i.t).slice(11)},Assign,${i.src},pc${k}.example.com,00155D000001,,1,0,,,`)));
    const coredns = (list) => each(list, (i) => (i.dns ? `${iso(i.t)}Z [INFO] ${i.src}:${i.sport} - 4 "${i.dns.type} IN ${i.dns.name}. udp 40 false 512" NOERROR qr,rd,ra 80 0.0001s` : ""));
    const infoblox = (list) => each(list, (i) => (i.dns ? `<30>${bsd(i.t)} infoblox.example.com named[11]: ${two(d(i.t).getUTCDate())}-${MONTHS[d(i.t).getUTCMonth()]}-${d(i.t).getUTCFullYear()} ${iso(i.t).slice(11)}.001 client ${i.src}#${i.sport}: UDP: query: ${i.dns.name} IN ${i.dns.type} response: NOERROR +` : ""));

    // Amazon's name server inside a virtual network.
    const route53 = (list) => each(list, (i) => (i.dns ? JSON.stringify({ version: "1.100000", account_id: "123456789012", region: "eu-west-2", vpc_id: "vpc-0a1b2c3d", query_timestamp: iso(i.t) + "Z", query_name: i.dns.name + ".", query_type: i.dns.type, query_class: "IN", rcode: "NOERROR", answers: [], srcaddr: i.src, srcport: String(i.sport), transport: "UDP", srcids: {} }) : ""));
    return { route53, snortFast, snortFull, snortSyslog, snortCsv, snortJson, suricataFast, eve, zeek, zeekJson, squid, proxysg, zscaler, sophos, windowsDns, dhcp, coredns, infoblox };
  };
})(typeof window !== "undefined" ? window : globalThis);
