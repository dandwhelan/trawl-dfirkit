// Runs docs/evidence/firewall.js in Node on made-up firewall logs and prints what it read, as JSON.
// tests/test_evidence_firewall.py reads it. Every name and address here is made up.
// Usage: node evidence_firewall.js <repo> formats   every firewall, its busy day and an ordinary one
//        node evidence_firewall.js <repo> signs     each kind of event, beside what must give none
//        node evidence_firewall.js <repo> lines     lines written out by hand, in the shapes the makers do not write
//        node evidence_firewall.js <repo> look      the log viewer
//        node evidence_firewall.js <repo> more      the later makes: a story, an ordinary day, lines read back
//        node evidence_firewall.js <repo> cloud     cloud providers' flow logs: a story, ordinary days, lines read back
//        node evidence_firewall.js <repo> damaged   cut short, scrambled and hostile files, and pieces of every size
const path = require("path");
const [root, what] = process.argv.slice(2);
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
global.window = {};
require(path.resolve(root, "docs", "evidence", "firewall.js"));
require(path.resolve(root, "docs", "evidence", "firewall.make.js"));
// As the worker gets them: from their text alone.
const alone = (f) => new Function("return (" + f.toString() + ")()")();
const R = alone(window.TRAWL_READERS.firewall), M = alone(window.TRAWL_MAKERS.firewall);

const enc = new TextEncoder(), S = "S3CR3TS3CR3T";
const NOW = Date.parse("2026-03-09T00:00:00Z") / 1000;
const where = (name, folder, modified) => ({ path: name, folder: folder || "", name, size: 0, user: "", created: 0, modified: modified === undefined ? NOW : modified });
const file = (...lines) => enc.encode(lines.join("\n") + "\n");
const out = (v) => { const text = JSON.stringify(v); process.stdout.write(text, () => process.exit(0)); };
const brief = (r) => r && r.events.map((e) => ({ kind: e.kind, sign: e.sign, level: e.level, host: e.host, who: e.who, count: e.count, t: e.t, first: e.first, detail: e.detail, from: e.from, local: !!e.local }));
const WRITERS = ["pfsense", "pfsense5424", "opnsense", "iptables", "ufw", "fortigate", "asa", "paloalto", "checkpoint", "sonicwall", "sophos", "watchguard", "mikrotik", "windows"];

const BAD = "203.0.113.66";
const BUSY = [
  { t: "02:10:00", src: BAD, dst: "10.0.0.5", dport: 3389 },
  { t: "02:20:00", src: "10.0.0.5", dst: "198.51.100.23", dport: 4444, sent: 2e9, rcvd: 100 },
  { t: "03:00:00", src: "10.0.0.9", dst: "10.0.1.1", dport: 1, ports: 40, act: "block" },
  { t: "01:00:00", src: "10.0.0.7", dst: "198.51.100.9", dport: 8081, times: 30, every: 600 },
  { t: "02:00:00", login: { ok: false, user: "admin", ip: BAD }, times: 8 },
  { t: "02:01:00", login: { ok: true, user: "admin", ip: BAD } },
  { t: "02:02:00", login: { ok: true, user: "jo", ip: "203.0.113.67", vpn: true } },
  { t: "02:05:00", change: { what: "account", ip: BAD } },
  { t: "02:06:00", change: { what: "rules" } },
  { t: "02:07:00", change: { what: "backup" } },
  { t: "02:08:00", threat: { name: "Example.Exploit", src: BAD, dst: "10.0.0.10", blocked: false } },
  { t: "02:09:00", threat: { name: "Example.Stopped", src: BAD, dst: "10.0.0.10", blocked: true } },
];

// One or two made-up lines of each other layout: [name, lines].
const O = "203.0.113.66", I = "10.0.0.10";
const LAYOUTS = [
  ["bridge", [`Feb  1 00:00:02 bridge kernel: INBOUND TCP: IN=br0 PHYSIN=eth0 OUT=br0 PHYSOUT=eth1 SRC=${O} DST=${I} LEN=40 PROTO=TCP SPT=4000 DPT=139 SYN URGP=0`]],
  ["asa-acl", [`Mar  1 10:00:00 fw1 %ASA-4-106023: Deny udp src v1:outside:${O}/5000 dst inside:${I}/53 by access-group "outside_acl" [0x0, 0x0]`]],
  ["ftd-event", [`2026-03-01T10:00:00Z ftd1 %FTD-1-430003: AccessControlRuleAction: Allow, SrcIP: ${I}, DstIP: ${O}, SrcPort: 5000, DstPort: 443, Protocol: tcp, InitiatorBytes: 5000, ResponderBytes: 9000`]],
  ["forti-webfilter", [`date=2026-03-01 time=10:00:00 devname="fw1" logid="0316013056" type="utm" subtype="webfilter" action="blocked" srcip=${I} srcport=5000 dstip=${O} dstport=443 proto=6`]],
  ["forti-json", [JSON.stringify({ date: "2026-03-01", time: "10:00:00", logid: "0000000013", devname: "fw1", type: "traffic", subtype: "forward", action: "accept", srcip: I, srcport: "5000", dstip: O, dstport: "443", proto: "6" })]],
  ["pan-globalprotect", [`1,2026/03/01 10:00:00,0001,GLOBALPROTECT,0,2305,2026/03/01 10:00:00,vsys1,gateway-auth,login,,,example\\sam,GB,PC1,${O},0.0.0.0,10.0.9.9,0.0.0.0,id,sn,5.2,Windows,"10",1,,,"",failure,,0,,0,GW,1,0x0`]],
  ["pan-userid", [`1,2026/03/01 10:00:00,0001,USERID,login,2305,2026/03/01 10:00:00,vsys1,${I},example\\sam,,0,1,10800`]],
  ["juniper", [`<14>1 2026-03-01T10:00:00Z srx RT_FLOW - RT_FLOW_SESSION_DENY [junos@1 source-address="${O}" source-port="5000" destination-address="${I}" destination-port="3389" protocol-id="6" policy-name="deny-all"]`]],
  ["junos-ssh", [`<37>1 2026-03-01T10:00:00Z srx sshd - SSHD_LOGIN_FAILED [junos@1 username="sam" source-address="${O}"]`]],
  ["ios", [`<190>12: Mar  1 2026 10:00:00.000: %SEC-6-IPACCESSLOGP: list 110 denied tcp ${O}(5000) -> ${I}(22), 1 packet`]],
  ["meraki", [`<134>1 1772359200.1 MX84 flows deny src=${O} dst=${I} mac=00:00:5E:00:53:01 protocol=tcp sport=5000 dport=445`]],
  ["barracuda", [`<129>2026-03-01 10:00:00.000 +0000  cuda NF ALER TCP ${O} 5000 ${I} 80 DENY EXAMPLE_RULE MGMT interface traffic:deny`]],
  ["cloudgen", [JSON.stringify({ timestamp: 1772359200, action: "End", fw_rule: "LAN-2-INTERNET", src_ip: I, src_port: 5000, dst_ip: O, dst_port: 443, fwd_bytes: 4000, rev_bytes: 9000 })]],
  ["stormshield", [`id=firewall time="2026-03-01 10:00:00" fw="sn1" tz=+0000 ipproto=tcp src=${O} srcport=5000 dst=${I} dstport=22 action=block ruleid=7`]],
  ["arista", [`<174>Mar  1 10:00:00 INFO  uvm[0]:  {"timeStamp":"2026-03-01 10:00:00.1","login":"admin","clientAddress":"${O}","class":"class com.untangle.uvm.event.AdminLoginEvent","succeeded":false}`]],
  ["forticlient", [`March 1 10:00:00 pc.example proto=tcp service=http status=deny src=${I} dst=${O} src_port=5000 dst_port=80 traff_direct=external logon_user=sam`]],
  ["pulse", [`<174>1 2026-03-01T10:00:00+00:00 10.0.0.1 PulseSecure: - - - 2026-03-01 10:00:00 - vpn1 - [${O}] sam(REALM)[] - Primary authentication failed for sam/REALM from ${O}`]],
  ["f5", [JSON.stringify({ errdefs_msgno: "23003", date_time: "2026-03-01T10:00:00.000Z", action: "Reject", src_ip: O, src_port: "5000", dest_ip: I, dest_port: "80", acl_rule_name: "r1" })]],
  ["citrix", [`<134> 03/01/2026:10:00:00 GMT NS1 0-PPE-0 : default AAA LOGIN_FAILED 1 0 : User sam - Client_ip ${O} - Failure_reason "bad"`]],
  ["citrix-command", [`<134> 03/01/2026:10:00:00 GMT NS1 0-PPE-0 : default CLI CMD_EXECUTED 2 0 : User sam - Remote_ip ${O} - Command "add system user eve ${S}" - Status "Success"`]],
  ["checkpoint-packets", [`<134>1 2026-03-01T10:00:00Z gw CheckPoint 1 - [action:"Drop"; time:"1772359200"; packets:" <${O},5000,${I},1990,6;eth0>"]`]],
  ["watchguard-vpn", [`<150>Mar  1 10:00:00 FW (2026-03-01T10:00:00) sessiond[1]: msg_id="3E00-0003" SSL VPN user sam@Firebox-DB from ${O} log in attempt was rejected.`]],
  ["sophos-proxy", [`2026:03:01-10:00:00 utm httpproxy[1]: id="0001" sys="SecureWeb" sub="http" action="block" method="GET" srcip="${I}" dstip="${O}" url="http://example.com/"`]],
];

const MORE = ["netgear", "draytek", "stormshield", "barracuda", "sophosutm"];
// One line of each layout of the later makes: [name, line].
const R5 = "10.0.0.5";
const CUDA = `2026 03 07 03:10:00 +01:00 Info     cgf1 Block: FWD|TCP|p1|${O}|4444|00:00:5e:00:53:01|${R5}|3389|rdp|p2|BLOCKALL|0|||0|1|0|0|0|0||||||`;
const FIELDS = [
  ["netgear-let-in", `[LAN access from remote] from ${O}:4444 to ${R5}:3389, Saturday, Mar 07,2026 02:10:00`],
  ["netgear-long-date", `[LAN access from remote] from ${O}:4444 to ${R5}:3389, Saturday, March 7, 2026 02:10:00`],
  ["netgear-day-first", `[LAN Access from Remote] from ${O}:4444 to ${R5}:3389 , Saturday, 07 Mar 2026 02:10:00`],
  ["netgear-dos", `[DoS Attack: ACK Scan] from source: ${O}, port 443, Saturday, Mar 07,2026 02:10:00`],
  ["netgear-dos-colon", `[DoS attack: RST Scan] from source: ${O}:443 Saturday, March 07,2026 02:10:00`],
  ["netgear-login", `[admin login] from source 192.168.1.11, Saturday, Mar 07,2026 02:10:00`],
  ["netgear-bad-login", `[remote login failure] from source ${O}, Saturday, Mar 07,2026 02:10:00`],
  ["netgear-dhcp", `[DHCP IP: (192.168.1.3)] to MAC address 00:00:5e:00:53:01, Saturday, Mar 07,2026 02:10:00`],
  ["netgear-syslog", `<14>Mar  7 02:10:00 R7000 user.info syslog: [admin login] from source 192.168.1.13`],
  ["draytek-filter", `<134>Mar  7 02:10:00 Vigor: [FILTER][Pass][WAN->LAN/RT, 44:06:54 ][@S:R=2:2, ${O}:4444->${R5}:3389][TCP][HLen=20, TLen=52, Flag=S, Seq=1, Ack=0, Win=64240]`],
  ["draytek-no-ports", `<134>Mar  7 02:10:00 DrayTek: [FILTER][Block][LAN/RT/VPN->WAN, 0:10:22 ][@S:R=2:2, ${R5}->${O}][ICMP][HLen=20, TLen=60, Type=8, Code=0]`],
  ["draytek-ipf", `Mar  7 02:10:00 Vigor: [IPF-unknown] BLOCK src ip ${O} mac 00:00:5e:00:53:01 dst ip ${R5} proto udp DPT=500, skbmark=10000002/0`],
  ["draytek-user", `<150>Mar  7 02:10:00 Vigor: Local User (MAC=00-00-5E-00-53-01): ${R5}:64281 -> ${O}:80 (TCP)Web`],
  ["draytek-vpn-up", `<134>Mar  7 02:10:00 Vigor: [H2L][UP][IPsec][@1:backup from ${O}]`],
  ["draytek-vpn-fail", `Mar  7 02:10:00 Vigor: [PPTP][Radius/LDAP][0:backup][@${O}] Radius authentication fail`],
  ["draytek-portal-fail", `Mar  7 02:10:00 Vigor: [SSL]Portal login fail from IP ${O}!`],
  ["stormshield-filter", `id=firewall time="2026-03-07 03:10:00" fw="SN000EXAMPLE" tz=+0100 startime="2026-03-07 03:10:00" pri=5 ipproto=tcp src=${O} srcport=4444 dst=${R5} dstport=3389 action=pass logtype="filter"`],
  ["stormshield-no-id", `time="2026-03-07 02:10:00" fw="SN000EXAMPLE" tz=+0000 startime="2026-03-07 02:10:00" ipproto=tcp src=${O} srcport=4444 dst=${R5} dstport=3389 action=block logtype="connection"`],
  ["stormshield-auth", `id=firewall time="2026-03-07 02:10:00" fw="SN000EXAMPLE" tz=+0000 startime="2026-03-07 02:10:00" src=${O} user="backup" msg="SSH authentication success on the firewall" logtype="auth"`],
  ["stormshield-xvpn", `id=firewall time="2026-03-07 02:10:00" fw="SN000EXAMPLE" tz=+0000 startime="2026-03-07 02:10:00" user="backup" src=${O} msg="SSL VPN tunnel opened" logtype="xvpn"`],
  ["stormshield-server", `id=firewall time="2026-03-07 02:10:00" fw="SN000EXAMPLE" tz=+0000 startime="2026-03-07 02:10:00" error=0 user="admin" address=${O} sessionid=5 msg="CONFIG FILTER ACTIVATE" logtype="server"`],
  ["cloudgen-names", `<14>2026-03-07T02:10:00+00:00 cgf1 cgf1/box_Firewall_Activity: Info cgf1 Allow: type=IFWD|proto=TCP|srcIF=p1|srcIP=${O}|srcPort=4444|srcMAC=00:00:5e:00:53:01|dstIP=${R5}|dstPort=3389|dstService=rdp|dstIF=p2|rule=RDP|info=|srcNAT=|dstNAT=|duration=0|count=1|receivedBytes=0|sentBytes=0`],
  ["cloudgen-values", `2026 03 07 03:10:00 +01:00 Info     cgf1 Block: FWD|TCP|p1|${O}|4444|00:00:5e:00:53:01|${R5}|3389|rdp|p2|BLOCKALL|0|||0|1|0|0|0|0||||||`],
  // The values may be 4,000 characters long. When they are longer than that, a later place where they can begin counts.
  ["cloudgen-longest", CUDA + "x".repeat(4000 - CUDA.length + CUDA.indexOf("FWD|") + 4)],
  ["cloudgen-later-start", CUDA.replace("Block: ", "Allow: LIN|" + "x".repeat(4500) + " Block: ")],
  ["cloudgen-two-in-one", JSON.stringify({ message: CUDA.replace("Block: ", "Allow: ").replace(O, "192.0.2.77") + "\n" + CUDA })],
  ["cloudgen-no-action", `<14>2026-03-07T02:10:00+00:00 cgf1 cgf1/FW_Activity: Info cgf1 type=FWD|proto=TCP|srcIF=p7|srcIP=${O}|srcPort=4444|srcMAC=00:00:5e:00:53:01|dstIP=${R5}|dstPort=3389|dstService=rdp|dstIF=p1|rule=x`],
  ["cloudgen-login", `<14>2026-03-07T02:10:00+00:00 cgf1 cgf1/box_Auth: Info cgf1 boxconfig[100]: Login backup from ${O} : Allowed.`],
  ["cloudgen-denied", `<14>2026-03-07T02:10:00+00:00 cgf1 cgf1/box_Auth: Security cgf1 LOGIN ATTEMPT: Login from ${O}: Denied: Firewall Rule MGMT`],
  ["utm-filter", `2026:03:07-02:10:00 utm ulogd[100]: id="2001" severity="info" sys="SecureNet" sub="packetfilter" name="Packet dropped" action="drop" fwrule="60001" srcip="${O}" dstip="${R5}" proto="6" srcport="4444" dstport="3389"`],
  ["utm-aua-ok", `2026:03:07-02:10:00 utm aua[100]: id="3004" severity="info" sys="System" sub="auth" name="Authentication successful" srcip="${O}" host="" user="backup" caller="webadmin" engine="local"`],
  ["utm-aua-fail", `2026:03:07-02:10:00 utm aua[100]: id="3005" severity="warn" sys="System" sub="auth" name="Authentication failed" srcip="${O}" host="" user="backup" caller="webadmin" reason="DENIED"`],
];
const citrixLine = (date, user, ip) => `<134> ${date}:10:00:00 GMT NS1 0-PPE-0 : default AAA LOGIN_FAILED 1 0 : User ${user} - Client_ip ${ip} - Failure_reason "bad"`;

// The cloud logs: [name, writer, options].
const CLOUDS = [["aws", "aws"], ["aws-custom", "aws", { custom: "version vpc-id interface-id srcaddr dstaddr srcport dstport protocol bytes start end tcp-flags flow-direction action log-status" }], ["aws-transit", "aws", { transit: true }], ["azurensg", "azurensg"], ["azurevnet", "azurevnet"], ["azurefirewall", "azurefirewall"], ["googleflow", "googleflow"], ["googlefirewall", "googlefirewall"]];
const msgLine = `2 123456789012 eni-0123456789abcdef0 ${O} 10.0.0.5 4444 3389 6 10 840 1772849400 1772849460 ACCEPT OK`;
const gcp = (payload, more) => JSON.stringify({ jsonPayload: { connection: { src_ip: O, src_port: 4444, dest_ip: R5, dest_port: 3389, protocol: 6 }, ...payload }, timestamp: "2026-03-07T02:10:00Z", ...more });
const azure = (category, properties) => JSON.stringify({ time: "2026-03-07T02:10:00.000Z", category, resourceId: "/x/AZUREFIREWALLS/EXAMPLE-FW", properties });
// One record of each layout: [name, lines].
const CLOUD_FIELDS = [
  ["aws-v2", [msgLine]],
  ["aws-cloudwatch", [`2026-03-07T02:10:00.000Z ${msgLine}`]],
  ["aws-message", [JSON.stringify({ message: msgLine })]],
  ["aws-events", [JSON.stringify({ events: [{ timestamp: 1, message: msgLine }] })]],
  ["aws-custom", ["srcaddr dstaddr srcport dstport protocol start action", `${O} ${R5} 4444 3389 6 1772849400 ACCEPT`]],
  ["aws-nat", ["srcaddr dstaddr srcport dstport protocol start action pkt-srcaddr pkt-dstaddr", `10.0.9.9 ${R5} 4444 3389 6 1772849400 ACCEPT ${O} -`]],
  ["nsg-tuple", [JSON.stringify({ properties: { flows: [{ rule: "r", flows: [{ flowTuples: [`1772849400,${O},${R5},4444,3389,T,I,A`] }] }] }, resourceId: "/x/NSG" })]],
  ["vnet-tuple", [JSON.stringify({ flowRecords: { flows: [{ flowGroups: [{ rule: "r", flowTuples: [`1772849400000,${O},${R5},4444,3389,6,I,B,NX,0,0,0,0`] }] }] } })]],
  ["azfw-msg", [azure("AzureFirewallNetworkRule", { msg: `TCP request from ${O}:4444 to ${R5}:3389. Action: Allow. ` })]],
  ["azfw-dnat", [azure("AzureFirewallNetworkRule", { msg: `TCP request from ${O}:4444 to 198.51.100.1:33890 was DNAT'ed to ${R5}:3389. Policy: p. Rule: r` })]],
  ["azfw-time", [JSON.stringify({ time: "3/7/2026 3:10:00 AM +01:00", category: "AZFWNetworkRule", properties: { SourceIp: O, SourcePort: 4444, DestinationIp: R5, DestinationPort: 3389, Protocol: "TCP", Action: "Allow", Rule: "r" } })]],
  ["azfw-nat-table", [azure("AZFWNatRule", { SourceIp: O, SourcePort: 4444, DestinationIp: "198.51.100.1", DestinationPort: 33890, TranslatedIp: R5, TranslatedPort: 3389, Protocol: "TCP" })]],
  ["google-flow", [gcp({ reporter: "DEST", bytes_sent: "840" }, { logName: "projects/example/logs/compute.googleapis.com%2Fvpc_flows" })]],
  ["google-firewall", [gcp({ disposition: "ALLOWED", rule_details: { direction: "INGRESS" } })]],
];

if (what === "cloud") {
  const story = [
    { t: "01:00:00", src: BAD, dst: "10.0.0.5", dport: 3389, sport: 40000 },
    { t: "02:20:00", src: "10.0.0.5", dst: "198.51.100.23", dport: 4444, sent: 2e9, rcvd: 100 },
    { t: "03:00:00", src: "10.0.0.9", dst: "10.0.1.1", dport: 1, ports: 40, act: "block" },
  ];
  const makes = {};
  for (const [name, w, extra] of CLOUDS) {
    const bytes = M[w]({ items: story, ...extra }), r = R.read(bytes, where("x.log")), ordinary = [];
    for (let seed = 1; seed <= 4; seed++) ordinary.push(brief(R.read(M[w]({ seed, quiet: 2500, ...extra }), where("x.log"))));
    const table = R.look(bytes, where("x.log")), found = table.view({ q: BAD, limit: 20 });
    const big = M[w]({ items: story, quiet: 1500, ...extra }), log = R.open(where("x.log"));
    for (let i = 0; i < big.length; i += 777) log.push(big.slice(i, i + 777));
    makes[name] = { what: r.what, events: brief(r), mine: R.mine(bytes.subarray(0, 65536)), ordinary, notes: r.notes, found: found.total, pieces: JSON.stringify(log.end()) === JSON.stringify(R.read(big, where("x.log"))) };
  }
  const fields = {};
  for (const [name, lines] of CLOUD_FIELDS) {
    const bytes = file(...lines), r = R.read(bytes, where("x.log")), row = r && R.look(bytes, where("x.log")).view({ limit: 1 }).rows[0];
    fields[name] = r && { cells: row.cells.slice(0, 5), mine: R.mine(bytes) };
  }
  // What answers, and what is written again and again, must give nothing.
  const line = (t, src, dst, sport, dport, flags) => `2 123456789012 eni-0123456789abcdef0 ${src} ${dst} ${sport} ${dport} 6 10 840 ${t} ${t + 60} ACCEPT OK`;
  const t0 = 1772841600, quiet = {};
  const ask = (name, lines) => { const r = R.read(file(...lines), where("x.log")); quiet[name] = r ? r.events.map((e) => e.kind) : null; };
  ask("answers", [8443, 10000, 5900, 4444, 9001].map((p, i) => line(t0 + i, O, "10.0.0.5", 443, p)));
  ask("served", [line(t0, "10.0.0.5", O, 443, 4444)]);
  ask("long", Array.from({ length: 40 }, (_, i) => line(t0 + i * 600, "10.0.0.5", "198.51.100.9", 50000, 8081)));
  ask("calls", Array.from({ length: 40 }, (_, i) => line(t0 + i * 600, "10.0.0.5", "198.51.100.9", 50000 + i, 8081)));
  ask("nothing", [`2 123456789012 eni-0123456789abcdef0 - - - - - - - ${t0} ${t0 + 60} - NODATA`, `2 123456789012 eni-0123456789abcdef0 - - - - - - - ${t0} ${t0 + 60} - SKIPDATA`]);
  const other = R.mine(file(JSON.stringify({ firewall_name: "f", event: { event_type: "netflow", timestamp: "x", src_ip: O } }), JSON.stringify({ protoPayload: { methodName: "x" }, logName: "a" })));
  out({ makes, fields, quiet, other, big: (() => { const r = R.read(file(`{"records":[{"flowRecords":{"x":"${"y".repeat(1 << 24)}"}},{"flowRecords":{"flows":[{"flowGroups":[{"flowTuples":["1772849400,${O},${R5},4444,3389,6,I,B,NX,0,0,0,0"]}]}]}}]}`), where("x.log")); return r && { records: r.records, said: r.notes.filter((n) => /were not read|was not read/.test(n)).length }; })() });
} else if (what === "more") {
  const story = [
    { t: "01:00:00", src: BAD, dst: "10.0.0.5", dport: 3389 },
    { t: "02:00:00", login: { ok: false, user: "backup", ip: BAD }, times: 8 },
    { t: "02:01:00", login: { ok: true, user: "backup", ip: BAD } },
    { t: "02:02:00", login: { ok: false, user: "jo", ip: "203.0.113.67", vpn: true }, times: 8 },
    { t: "02:03:00", login: { ok: true, user: "jo", ip: "203.0.113.67", vpn: true } },
  ];
  const makes = {};
  for (const [name, w, extra] of [["netgear", "netgear"], ["draytek", "draytek"], ["stormshield", "stormshield"], ["barracuda", "barracuda"], ["barracuda-values", "barracuda", { values: true }], ["sophosutm", "sophosutm"]]) {
    const bytes = M[w]({ items: story, ...extra }), r = R.read(bytes, where("x.log")), ordinary = [];
    for (let seed = 1; seed <= 4; seed++) ordinary.push(brief(R.read(M[w]({ seed, quiet: 2500, ...extra }), where("x.log"))));
    makes[name] = { what: r.what, events: brief(r), mine: R.mine(bytes.subarray(0, 65536)) && R.mine(M[w]({ quiet: 300, ...extra }).subarray(0, 65536)), ordinary, records: R.read(M[w]({ quiet: 2500, ...extra }), where("x.log")).records };
  }
  const fields = {};
  for (const [name, line] of FIELDS) {
    const bytes = file(line), r = R.read(bytes, where("x.log")), row = r && R.look(bytes, where("x.log")).view({ limit: 1 }).rows[0];
    const extra = row && Object.fromEntries(row.more.map((m) => [m.label, m.value]));
    fields[name] = r && { what: r.what, cells: row.cells.slice(0, 5), sport: +(extra["Port it came from"] || 0), user: extra.Account || "", mine: R.mine(file(line, line, line)) };
  }
  const citrix = {};
  const ask = (name, ...lines) => { const r = R.read(file(...lines), where("ns.log")); citrix[name] = { from: r.from, to: r.to, notes: r.notes.filter((n) => /day first/i.test(n)) }; };
  ask("settled", citrixLine("10/03/2026", "a", BAD), citrixLine("17/03/2026", "a", BAD));
  ask("monthFirst", citrixLine("03/10/2026", "a", BAD), citrixLine("03/17/2026", "a", BAD));
  ask("byOrder", citrixLine("12/01/2026", "a", BAD), citrixLine("01/02/2026", "a", BAD), citrixLine("02/03/2026", "a", BAD));
  ask("unsettled", citrixLine("03/04/2026", "a", BAD), citrixLine("03/05/2026", "a", BAD));
  ask("oneReading", citrixLine("03/03/2026", "a", BAD));
  const sonic = `id=firewall sn=000000000000 time="2026-03-07 02:10:00 UTC" fw=203.0.113.1 pri=6 c=262144 m=537 msg="Connection Closed" src=${O}:4444:X1 dst=${R5}:3389:X0 proto=tcp/3389`;
  const secret = [`id=firewall time="2026-03-07 02:10:00" fw="SN1" tz=+0000 startime="x" error=0 user="admin" address=${O} msg="CONFIG BACKUP password=${S}" logtype="server"`, `Mar  7 02:10:00 Vigor: ## XAuth DBG : Verify Username/Password : backup/${S} ifno = 19`, `[admin login] from source 192.168.1.1 password=${S}, Saturday, Mar 07,2026 02:10:00`];
  out({ makes, fields, citrix, sonic: R.read(file(sonic), where("x.log")).what, secret: secret.map((l) => { const r = R.read(file(l), where("x.log")); return !!r && JSON.stringify([r, R.look(file(l), where("x.log")).view({ limit: 9 })]).includes(S); }) });
} else if (what === "layouts") {
  const all = {};
  for (const [name, lines] of LAYOUTS) {
    const bytes = file(...lines), r = R.read(bytes, where("x.log"));
    const v = r && R.look(bytes, where("x.log")).view({ limit: 10 });
    all[name] = { what: r && r.what, mine: R.mine(file(...lines, ...lines, ...lines)), rows: v ? v.rows.map((x) => x.cells.slice(1, 5)) : [], logins: brief(r) && r.events.filter((e) => /^fw-(?:login|vpn|changed)$/.test(e.kind)).map((e) => [e.kind, e.host]), secret: !!r && JSON.stringify([r, v]).includes(S) };
  }
  out(all);
} else if (what === "fixes") {
  const run = (lines) => R.read(file(...lines), where("fw.log"));
  const asa = (t, rest) => `Mar 12 2026 ${t} fw1 : %ASA-${rest}`;
  const session = (t) => [asa(t, `6-113039: Group <VPN> User <sam> IP <${BAD}> AnyConnect parent session started.`), asa(t, `4-722051: Group <VPN> User <sam> IP <${BAD}> IPv4 Address <10.9.9.9> IPv6 address <::> assigned to session`)];
  const wrong = (t) => [asa(t, `6-113015: AAA user authentication Rejected : reason = Invalid password : local database : user = sam : user IP = ${BAD}`), asa(t, `6-716039: Group <VPN> User <sam> IP <${BAD}> Authentication: rejected, Session Type: WebVPN.`)];
  const forti = (i, id) => `date=2026-03-12 time=${String(9 + Math.floor(i / 30)).padStart(2, "0")}:${String((i % 30) * 2).padStart(2, "0")}:00 devname="fw1" devid="FG1" tz="+0000" logid="0000000020" type="traffic" subtype="forward" srcip=10.0.0.7 srcport=51000 srcintfrole="lan" dstip=198.51.100.9 dstport=443 dstintfrole="wan" proto=6 action="accept" sessionid=${id} sentbyte=${i * 1000} rcvdbyte=${i * 10} sentdelta=1000 rcvddelta=10`;
  const pan = (sub, t, sent, id) => { const f = new Array(40).fill(""); const d = "2026/03/12 " + t; Object.assign(f, { 0: "1", 1: d, 2: "0001", 3: "TRAFFIC", 4: sub, 6: d, 7: BAD, 8: "10.0.0.5", 11: "r", 22: id, 24: "4444", 25: "3389", 29: "tcp", 30: "allow", 32: String(sent), 33: "100" }); return f.join(","); };
  const many = (n, f) => Array.from({ length: n }, (_, i) => f(i));
  const table = (lines) => { const r = run(lines), v = R.look(file(...lines), where("fw.log")).view({ limit: 1000 }); return { events: brief(r), all: JSON.stringify([r, v]) }; };
  const cfg = (c) => `<189>12: Mar 12 2026 09:00:00.000: %PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:${c}`;
  const COMMANDS = [
    "snmp-server user bob grp v3 auth sha KEYA1 priv aes 128 KEYA2", "snmp-server user bob grp v3 auth md5 KEYA3 priv 3des KEYA4", "ip ospf message-digest-key 1 md5 KEYA5", "ntp authentication-key 1 md5 KEYA6",
    "radius-server host 192.0.2.5 auth-port 1812 key KEYA7", "radius server ONE key 7 KEYA8", "tacacs-server host 192.0.2.5 key 0 KEYA9", "crypto isakmp key KEYB1 address 198.51.100.1", "crypto isakmp key 6 KEYB2 address 198.51.100.1",
    "enable secret 5 KEYB3", "enable secret KEYB4", "enable password KEYB5 level 15", "username bob privilege 15 secret 9 KEYB6", "username bob password 0 KEYB7", "key-string 7 KEYB8", "neighbor 192.0.2.9 password 7 KEYB9",
    "wpa-psk ascii 0 KEYC1", "snmp-server community KEYC2 RO", "snmp-server host 192.0.2.5 version 2c KEYC3", "standby 1 authentication md5 key-string KEYC4", "ikev2 local-authentication pre-shared-key KEYC5", "pre-shared-key address 198.51.100.1 key KEYC6",
    "key config-key password-encryption KEYC7", "ip nhrp authentication KEYC8",
  ];
  const ordinary = ["ip ospf authentication message-digest", "snmp-server host 192.0.2.5 traps version 3 priv monitor", "standby 1 authentication md5 key-chain HSRP", "crypto pki certificate chain TP-1"];
  const hidden = table(COMMANDS.map(cfg)), kept = table(ordinary.map(cfg));
  out({
    session: run(session("09:00:00")).events.filter((e) => e.sign !== "").map((e) => [e.kind, e.count]),
    sessions: run(session("09:00:00").concat(session("11:00:00"))).events.map((e) => [e.kind, e.count]),
    guessed: brief(run(many(6, (i) => `09:0${i}:00`).flatMap(wrong).concat(session("09:10:00")))),
    interim: brief(run(many(120, (i) => forti(i + 1, 4242)))),
    separate: brief(run(many(120, (i) => forti(i + 1, 5000 + i)))),
    both: brief(run([pan("start", "09:00:00", 100, "77"), pan("end", "09:30:00", 5000, "77")])),
    two: brief(run([pan("end", "09:00:00", 100, "78"), pan("end", "09:30:00", 5000, "79")])),
    shown: [...new Set(hidden.all.match(/KEY[ABC]\d/g) || [])],
    lost: ordinary.filter((c) => !kept.all.includes(c)),
  });
} else if (what === "formats") {
  const all = {};
  for (const w of WRITERS) {
    const bytes = M[w]({ items: BUSY }), quiet = M[w]({ quiet: 3000 });
    const r = R.read(bytes, where("x.log")), q = R.read(quiet, where("x.log"));
    const view = R.look(bytes, where("x.log")).view({ limit: 1000, q: "10.0.0.5" });
    all[w] = { what: r.what, records: r.records, from: r.from, to: r.to, events: brief(r), quiet: brief(q), quietRecords: q.records, seen: r.seen.filter((s) => /^(203\.0\.113\.66|198\.51\.100\.23)$/.test(s.ip)), mine: R.mine(bytes.subarray(0, 65536)) && R.mine(quiet.subarray(0, 65536)),
      lists: r.lists.map((l) => l.title), found: view.total, secret: JSON.stringify([r, view, R.look(bytes, where("x.log")).view({ limit: 1000, offset: view.total })]).includes(S), everySecret: false };
    const table = R.look(bytes, where("x.log")), total = table.view({}).total;
    for (let at = 0; at < total; at += 1000) if (JSON.stringify(table.view({ limit: 1000, offset: at })).includes(S)) all[w].everySecret = true;
  }
  out(all);
} else if (what === "signs") {
  const read = (items, more) => brief(R.read(M.fortigate({ quiet: 0, items, ...(more || {}) }), where("fw.log")));
  const pf = (items) => brief(R.read(M.pfsense({ quiet: 0, items }), where("filter.log")));
  const cases = {
    inRdp: pf([{ t: "01:00:00", src: BAD, dst: "10.0.0.5", dport: 3389, times: 5 }]),
    inSsh: pf([{ src: BAD, dst: "10.0.0.5", dport: 22 }]),
    inMany: pf(Array.from({ length: 14 }, (_, i) => ({ t: 3600 + i + Date.parse("2026-03-07") / 1000, src: `203.0.113.${i + 1}`, dst: "10.0.0.5", dport: 3389 }))),
    inWeb: pf([{ src: BAD, dst: "10.0.0.10", dport: 443, times: 50 }, { src: BAD, dst: "10.0.0.11", dport: 25 }]),
    inRefused: pf([{ src: BAD, dst: "10.0.0.5", dport: 3389, act: "block", times: 200 }]),
    inFromInside: pf([{ src: "10.0.0.9", dst: "10.0.0.5", dport: 3389 }]),
    inReply: pf([{ src: BAD, sport: 443, dst: "10.0.0.5", dport: 50123, flags: "SA" }]),
    outRdp: pf([{ src: "10.0.0.5", dst: BAD, dport: 3389 }]),
    outSsh: pf([{ src: "10.0.0.5", dst: BAD, dport: 22 }]),
    outMany: pf([{ src: "10.0.0.5", dst: "203.0.113.1", dport: 445, hosts: 30 }]),
    outRefused: pf([{ src: "10.0.0.5", dst: BAD, dport: 4444, act: "block" }]),
    outWeb: pf([{ src: "10.0.0.5", dst: BAD, dport: 443, times: 5 }]),
    outReply: pf([{ src: "10.0.0.10", sport: 443, dst: BAD, dport: 4444, flags: "SA" }]),
    scanHosts: pf([{ src: "10.0.0.9", dst: "10.0.1.1", dport: 445, hosts: 120, act: "block" }]),
    scanFew: pf([{ src: "10.0.0.9", dst: "10.0.1.1", dport: 445, hosts: 5, act: "block", times: 1 }, { src: "10.0.0.8", dst: "10.0.1.1", dport: 80, act: "block", times: 500 }]),
    scanOutside: pf([{ src: BAD, dst: "203.0.113.1", dport: 1, ports: 500, act: "block" }]),
    scanLate: pf(Array.from({ length: 60 }, (_, i) => ({ src: "10.0.0.9", sport: 50000 + i, dst: `198.51.100.${i + 1}`, dport: 443, act: "block", flags: "FA" }))),
    big: read([{ src: "10.0.0.5", dst: BAD, dport: 443, sent: 3e9 }, { src: "10.0.0.6", dst: "198.51.100.1", dport: 443, sent: 2e6 }]),
    bigSmaller: read([{ src: "10.0.0.5", dst: BAD, dport: 443, sent: 3e8 }]),
    bigDownload: read([{ src: "10.0.0.5", dst: BAD, dport: 443, sent: 5000, rcvd: 4e9 }]),
    bigSmall: read([{ src: "10.0.0.5", dst: BAD, dport: 443, sent: 5e7 }]),
    bigAlike: read(Array.from({ length: 6 }, (_, i) => ({ src: "10.0.0.5", dst: `198.51.100.${i + 1}`, dport: 443, sent: 2e8 }))),
    beat: pf([{ t: "01:00:00", src: "10.0.0.7", dst: BAD, dport: 443, times: 40, every: 300 }]),
    beatUneven: pf(Array.from({ length: 40 }, (_, i) => ({ t: Date.parse("2026-03-07") / 1000 + i * 300 + (i * i * 137) % 250, src: "10.0.0.7", dst: BAD, dport: 443 }))),
    beatShort: pf([{ src: "10.0.0.7", dst: BAD, dport: 443, times: 40, every: 60 }]),
    beatNtp: pf([{ src: "10.0.0.7", dst: BAD, proto: "udp", dport: 123, times: 40, every: 300 }]),
    beatShared: pf([7, 8, 9].map((n) => ({ t: "01:00:00", src: "10.0.0." + n, dst: BAD, dport: 443, times: 40, every: 300 }))),
    loginInside: read([{ login: { ok: true, user: "admin", ip: "10.0.0.20" } }]),
    loginOutside: read([{ login: { ok: true, user: "admin", ip: BAD } }]),
    loginAfter: read([{ t: "02:00:00", login: { ok: false, user: "admin", ip: "10.0.0.20" }, times: 6 }, { t: "02:01:00", login: { ok: true, user: "admin", ip: "10.0.0.20" } }]),
    loginTypo: read([{ t: "02:00:00", login: { ok: false, user: "admin", ip: "10.0.0.20" }, times: 2 }, { t: "02:01:00", login: { ok: true, user: "admin", ip: "10.0.0.20" } }]),
    loginFailsOnly: read([{ login: { ok: false, user: "root", ip: BAD }, times: 500 }]),
    loginGuessInside: read([{ login: { ok: false, user: "admin", ip: "10.0.0.20" }, times: 30 }]),
    changedInside: read([{ change: { what: "rules" } }, { change: { what: "settings" } }]),
    changedOutside: read([{ change: { what: "rules", ip: BAD } }]),
    changedOff: read([{ change: { what: "logging-off" } }, { change: { what: "log-cleared" } }]),
    changedNothing: brief(R.read(file('Mar 07 2026 10:00:00 asa1 : %ASA-5-111010: User \'admin\', running \'CLI\' from IP 10.0.0.20, executed \'show running-config\'', 'Mar 07 2026 10:01:00 asa1 : %ASA-5-111008: User \'admin\' executed the \'write memory\' command.', 'Mar 07 2026 10:02:00 asa1 : %ASA-5-111008: User \'enable_15\' executed the \'copy running-config startup-config\' command.'), where("asa.log"))),
    vpnOk: read([{ login: { ok: true, user: "jo", ip: BAD, vpn: true } }]),
    vpnAfter: read([{ t: "02:00:00", login: { ok: false, user: "jo", ip: BAD, vpn: true }, times: 9 }, { t: "02:01:00", login: { ok: true, user: "jo", ip: BAD, vpn: true } }]),
    vpnFails: read([{ login: { ok: false, user: "jo", ip: BAD, vpn: true }, times: 90 }]),
    threatThrough: read([{ threat: { name: "Example.Trojan", src: "10.0.0.5", dst: BAD, blocked: false } }]),
    threatStopped: read([{ threat: { name: "Example.Trojan", src: BAD, dst: "10.0.0.5", blocked: true }, times: 30 }]),
    threatMany: read(Array.from({ length: 25 }, (_, i) => ({ threat: { name: "Example." + i, src: BAD, dst: "10.0.0.5", blocked: true } }))),
    threatNoise: read([{ threat: { name: "Example.Probe", src: BAD, dst: "10.0.0.5", blocked: false, severity: "info" } }]),
  };
  const ordinary = [];
  for (let seed = 1; seed <= 6; seed++) for (const w of WRITERS) ordinary.push([seed, w, brief(R.read(M[w]({ seed, quiet: 2500 }), where("x.log")))]);
  out({ cases, ordinary });
} else if (what === "lines") {
  const read = (lines, name, folder, modified) => { const r = R.read(file(...lines), where(name || "x.log", folder, modified)); return r && { what: r.what, records: r.records, from: r.from, to: r.to, events: brief(r), seen: r.seen, notes: r.notes, lists: r.lists, rows: R.look(file(...lines), where(name || "x.log", folder, modified)).view({ limit: 100, desc: false }).rows.map((x) => x.cells) }; };
  const pf = "filterlog[1]: 5,,,1000000103,em0,match,";
  out({
    ipv6: read([`Mar  7 02:00:00 fw1 ${pf}pass,in,6,0x00,0x00000,64,TCP,6,40,2001:db8::66,fd00::5,50000,3389,0,S,1,,65535,,mss`]),
    icmp: read([`Mar  7 02:00:00 fw1 ${pf}block,in,4,0x0,,64,1,0,DF,1,icmp,60,192.0.2.7,10.0.0.5,request,1,1`]),
    bare: read([`Mar  7 02:00:00 filterlog: 5,,,1000000103,em0,match,pass,in,4,0x0,,64,1,0,DF,6,tcp,60,${BAD},10.0.0.5,50000,22,0,S,1,,65535,,mss`]),
    newYear: read([`Dec 31 23:59:00 fw1 ${pf}pass,in,4,0x0,,64,1,0,DF,6,tcp,60,${BAD},10.0.0.5,50000,22,0,S,1,,65535,,mss`, `Jan  1 00:01:00 fw1 ${pf}pass,in,4,0x0,,64,1,0,DF,6,tcp,60,${BAD},10.0.0.5,50001,22,0,S,1,,65535,,mss`], "filter.log", "", Date.parse("2026-01-02T00:00:00Z") / 1000),
    future: read([`Nov  3 10:00:00 fw1 ${pf}pass,in,4,0x0,,64,1,0,DF,6,tcp,60,${BAD},10.0.0.5,50000,22,0,S,1,,65535,,mss`], "filter.log", "", Date.parse("2026-03-02T00:00:00Z") / 1000),
    unifi: read(["<4>1 2026-03-07T02:00:00+01:00 gw kernel - - - [WAN_IN-A-10000]IN=eth8 OUT=br0 SRC=203.0.113.66 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=50000 DPT=445 SYN", "Mar  7 02:00:01 gw kernel: [WAN_LOCAL-default-D]IN=eth8 OUT= SRC=192.0.2.9 DST=203.0.113.1 LEN=40 PROTO=TCP SPT=40000 DPT=23 SYN"]),
    unknownPrefix: read(["Mar  7 02:00:00 gw kernel: [ 5.000000] MYRULE IN=eth0 OUT= SRC=203.0.113.66 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=50000 DPT=3389 SYN"]),
    nftables: read(["2026-03-07T02:00:00.000000+00:00 gw kernel: nft-accept: IN=eth0 OUT= MAC=00:00:5e:00:53:01 SRC=203.0.113.66 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=50000 DPT=5900 SYN"]),
    asaMore: read(["<166>2026-03-07T02:00:00Z asa1 : %FTD-6-106100: access-list outside_in permitted tcp outside/203.0.113.66(50000) -> inside/10.0.0.5(3389) hit-cnt 1 first hit [0x0, 0x0]",
      "<164>Mar 07 2026 02:00:01: %ASA-4-106001: Inbound TCP connection denied from 192.0.2.5/40000 to 10.0.0.5/23 flags SYN on interface outside",
      "Mar 07 2026 02:00:02 asa1 : %ASA-6-302014: Teardown TCP connection 9 for outside:198.51.100.23/443 to inside:10.0.0.5/50000 duration 0:10:00 bytes 500000000 TCP FINs",
      "Mar 07 2026 02:00:03 asa1 : %ASA-6-113019: Group = staff, Username = jo, IP = 203.0.113.67, Session disconnected. Session Type: SSL, Duration: 1h:00m:00s, Bytes xmt: 700000000, Bytes rcv: 1000, Reason: User Requested"]),
    fortiEpoch: read([`<189>date=2026-03-07 time=03:00:00 devname="FG" logid="0000000013" type="traffic" subtype="forward" eventtime=1772848800000000000 tz="+0100" srcip=${BAD} srcport=50000 srcintfrole="wan" dstip=10.0.0.5 dstport=3389 proto=6 action="accept" sentbyte=100 rcvdbyte=200`]),
    paloBack: read([`Mar  7 02:00:00 pa1 1,2026/03/07 02:00:00,000,THREAT,spyware,2561,2026/03/07 02:00:00,198.51.100.23,10.0.0.5,0.0.0.0,0.0.0.0,r,,,a,vsys1,u,t,e1,e2,d,1,1,1,443,50000,0,0,0x0,tcp,alert,"x, y",Example.C2,any,critical,server-to-client`,
      "Mar  7 02:00:01 pa1 1,2026/03/07 02:00:01,000,THREAT,url,2561,2026/03/07 02:00:01,10.0.0.5,198.51.100.23,0.0.0.0,0.0.0.0,r,,,a,vsys1,t,u,e1,e2,d,1,1,1,50000,443,0,0,0x0,tcp,alert,example.com/,(9999),business,informational,client-to-server"]),
    checkPipe: read(["time=1772848800|action=Accept|src=203.0.113.66|dst=10.0.0.5|service=3389|proto=6|product=VPN-1 & FireWall-1|origin=cp1"]),
    sophosUtm: read([`2026:03:07-02:00:00 utm ulogd[1]: id="2001" severity="info" sys="SecureNet" sub="packetfilter" name="Packet accepted" action="accept" fwrule="1" srcip="${BAD}" dstip="10.0.0.5" proto="6" srcport="50000" dstport="1433"`]),
    pfSystem: read([`Mar  7 01:59:00 pfSense check_reload_status: Syncing firewall`, `Mar  7 02:00:00 pfSense sshd[99]: Accepted keyboard-interactive/pam for admin from ${BAD} port 50000 ssh2`, "Mar  7 02:01:00 pfSense php-fpm[362]: /system_usermanager.php: Successfully created user helper",
      `Mar  7 02:02:00 pfSense php-fpm[362]: /diag_backup.php: Configuration Change: admin@${BAD} (Local Database): Downloaded a backup`, "Mar  7 02:03:00 pfSense kernel: em0: link state changed to UP"], "system.log"),
    userlog: read(["2026-03-07 02:00:00 [admin@203.0.113.66:useradd] helper(2000):nobody(65534):Helper:/home/helper:/bin/sh", "2026-03-07 02:00:01 [root:useradd] dhcpd(136):dhcpd(136):ISC DHCP daemon:/nonexistent:/usr/sbin/nologin", "2026-03-07 02:00:02 [root:usermod] admin(0):wheel(0):System Administrator:/root:/etc/rc.initial"], "userlog"),
    opnsenseWeb: read([`<37>1 2026-03-07T02:00:00+00:00 OPNsense.example.com audit 1 - [meta] /index.php: Web GUI authentication error for 'root' from ${BAD}`, `<37>1 2026-03-07T02:00:05+00:00 OPNsense.example.com audit 1 - [meta] /index.php: Successful login for user 'root' from ${BAD}`]),
    linuxAuth: R.read(file(`Mar  7 02:00:00 web sshd[99]: Accepted password for root from ${BAD} port 50000 ssh2`, "Mar  7 02:00:01 web CRON[1]: pam_unix(cron:session): session opened"), where("auth.log")),
    newestFirst: read(["05", "04", "03"].map((h) => `date=2026-03-07 time=${h}:00:00 devname="FG" logid="0000000013" type="traffic" subtype="forward" tz="+0000" srcip=${BAD} srcport=5 dstip=10.0.0.5 dstport=3389 proto=6 action="accept"`)),
  });
} else if (what === "look") {
  const bytes = M.pfsense({ quiet: 500, items: BUSY });
  const table = R.look(bytes, where("filter.log"));
  const v = (ask) => { const got = table.view(ask); return { total: got.total, rows: got.rows.slice(0, 5).map((r) => r.cells), columns: got.columns.map((c) => c.id), filters: got.filters.map((f) => f.id), more: got.rows[0] && got.rows[0].more.map((m) => m.label) }; };
  const all = table.view({});
  const counted = all.filters.flatMap((f) => f.options.filter((o) => table.view({ filters: { [f.id]: [o.value] }, limit: 1 }).total !== o.n).map((o) => [f.id, o.value]));
  const circ = M.circular(bytes, 40000);
  const c = R.read(circ, where("filter.log")), plain = R.read(bytes, where("filter.log"));
  const used = M.circular(M.pfsense({ quiet: 20 }), 40000), empty = M.circular(new Uint8Array(0), 40000);
  const windows = R.look(M.windows({ items: BUSY }), where("pfirewall.log")).view({ limit: 3 });
  const wide = new Uint8Array(2 + bytes.length * 2); wide[0] = 0xff; wide[1] = 0xfe;
  for (let i = 0; i < bytes.length; i++) wide[2 + i * 2] = bytes[i];
  out({ all: v({}), oldest: v({ desc: false }), byPort: v({ sort: "port" }), bySrc: v({ sort: "src", desc: false }), refused: v({ filters: { action: ["2"] } }), rdp: v({ filters: { port: ["3389"], address: [BAD] } }), to: v({ filters: { dst: ["10.0.0.5"] } }), q: v({ q: "4444" }), none: v({ q: "nothing like this" }), paged: v({ offset: 5, limit: 2 }), counted,
    circular: { records: c.records, whole: plain.records, newest: c.to === plain.to, inOrder: R.look(circ, where("filter.log")).view({ limit: 1000, desc: false }).rows.every((r, i, a) => !i || a[i - 1].cells[0] <= r.cells[0]), mine: R.mine(circ.subarray(0, 65536)), what: c.what },
    used: R.read(used, where("filter.log")).records, empty: R.read(empty, where("filter.log")), emptyOther: R.read(empty, where("dhcpd.log")),
    windows: windows.total, wide: R.read(wide, where("filter.log")).records, wideLook: R.look(wide, where("filter.log")).view({ limit: 1 }).total,
    knows: ["logs\\filter.log", "c\\windows\\system32\\logfiles\\firewall\\pfirewall.log", "fortigate-2026.log", "ciscoasa.log", "asa.log", "fw\\ufw.log.1", "firewall.log", "filter_20260307.log", "var\\log\\syslog", "system.log", "database.log", "casablanca.log", "access.log", "microsoft-windows-windows firewall with advanced security%4firewall.evtx", "firewall.evtx"].map(R.knows) });
} else if (what === "damaged") {
  let seed = 5;
  const random = (n) => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0, (seed >>> 8) % n), failed = [], uneven = [];
  let runs = 0, slowest = 0;
  const run = (name, bytes) => {
    const start = Date.now();
    try { R.mine(bytes.subarray(0, 65536)); R.read(bytes, where("x.log")); const l = R.look(bytes, where("x.log")); if (l) l.view({ limit: 200, q: "a", sort: "src" }); }
    catch (e) { failed.push(name + ": " + e.message); }
    runs++; slowest = Math.max(slowest, Date.now() - start);
  };
  const pieces = (bytes, next) => { const log = R.open(where("x.log")); for (let i = 0; i < bytes.length;) { const n = next(); const piece = bytes.slice(i, i + n); log.push(piece); piece.fill(0); i += n; } return JSON.stringify(log.end()); };
  for (const w of [...WRITERS, ...MORE, ...CLOUDS.map(([name]) => name)]) {
    const [, make, extra] = CLOUDS.find(([name]) => name === w) || [w, w];
    const bytes = M[make]({ quiet: 150, items: BUSY, ...extra });
    for (let i = 0; i < 8; i++) run(w + " cut", bytes.subarray(random(bytes.length), bytes.length - random(bytes.length >> 1)));
    for (let i = 0; i < 8; i++) { const b = bytes.slice(); for (let k = 0; k < 200; k++) b[random(b.length)] = random(256); run(w + " scrambled", b); }
    for (const [kind, b] of [["plain", bytes], ["circular", M.circular(bytes, 30000)]]) {
      const one = JSON.stringify(R.read(b, where("x.log")));
      for (const [k, next] of [["7", () => 7], ["odd", () => 1 + random(300)], ["large", () => 5000 + random(90000)]]) if (pieces(b, next) !== one) uneven.push(`${w} ${kind} ${k}`);
    }
  }
  run("random", Uint8Array.from({ length: 300000 }, () => random(256)));
  run("nuls", new Uint8Array(511488));
  for (const [a, b, c] of [[1, 0xffffffff, 80], [1, 0, 0xffffffff], [9, 80, 80]]) { const bad = M.circular(M.pfsense({ quiet: 5 }), 100); const view = new DataView(bad.buffer, 80); view.setUint32(4, a, true); view.setUint32(8, b, true); view.setUint32(12, c, true); run("footer", bad); }
  const top = "Mar  7 02:00:00 fw1 ";
  const HOSTILE = ["filterlog: " + "1".repeat(19000), "filterlog: " + "1,".repeat(9000), "%ASA-6-302013: Built inbound TCP connection 1 for " + "a:".repeat(9000), "%ASA-5-111008: User '" + "' executed '".repeat(1500), "IN= SRC=1 DST=2 " + "[".repeat(19000), "devname=" + "a.".repeat(9000), "type=" + "a".repeat(19000), "logid=" + '"\\'.repeat(9000),
    "id=firewall sn=" + "a=".repeat(9000), 'product:"' + "a ".repeat(9000), 'msg_id="' + " Allow tcp".repeat(1800), "in:a out:".repeat(2000) + "proto ->", "password=".repeat(2000), "key ".repeat(4000) + "executed", "Successful login for user '".repeat(700), "sshd[".repeat(3800), ",TRAFFIC,".repeat(2000), "<" + "1".repeat(19000), " ".repeat(19000), '"'.repeat(19000), "://".repeat(6000), "Configuration Change: " + "a@".repeat(9000),
    "[DoS attack: ".repeat(1400), "[LAN access from remote] from " + "1:".repeat(9000), "[admin login] " + "Mar 1 ".repeat(3000), "[FILTER][Block][".repeat(1200), "[CSM][Block]" + "[@S:R=1:1, ".repeat(1600), "[PPTP] [1:".repeat(1800), "Allow: type=LIN|".repeat(1200), "LOGIN ATTEMPT: ".repeat(1200), "-PPE-1 " + "01/01/2026:00:00:00 ".repeat(900), 'fw="x" tz=+0000 startime="x" logtype="'.repeat(500), '{"flowTuples":' + "[".repeat(5000), '{"jsonPayload":'.repeat(1000), "srcaddr dstaddr " + "a ".repeat(9000), "2 123456789012 eni-0123456789abcdef0 " + "1 ".repeat(9000) + "OK"];
  for (const s of HOSTILE) run("hostile " + s.slice(0, 40), enc.encode((top + "check_reload_status: x\n") + (top + s + "\n").repeat(40)));
  for (const t of ['{"flowTuples":["' + "1,".repeat(200000), '{"records":[{"flowRecords":{"flows":[{"flowGroups":[{"flowTuples":[1,null,{}]}]},null,7]}}]}', '[{"jsonPayload":{"connection":null}},{"jsonPayload":{"connection":{"src_ip":{},"dest_ip":[]},"reporter":"SRC"}}]', '{"category":"AZFWNetworkRule","properties":{"msg":"' + "TCP request from ".repeat(3000) + '"}}', '{"flowTuples":0}' + '"'.repeat(100000)]) run("hostile json " + t.slice(0, 30), enc.encode(t));
  run("one line", enc.encode("filterlog: " + "x".repeat(3e6)));
  out({ runs, failed, uneven, slowest });
}
