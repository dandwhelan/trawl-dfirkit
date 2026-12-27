// Writes made-up Defender detection records in the real layout, for the demo and the tests.
// docs/evidence/defender.js reads them. Windows gives no tool that opens one of these, and none of these has been
// put in front of Defender, so they are only held to the layout of real files. Returns a Uint8Array. Times are
// Unix seconds, UTC. Nothing here is random, so the same words always give the same bytes.
//
//   const make = TRAWL_MAKERS.defender();
//
//   make.detection({ id: "11111111-2222-3333-4444-555555555555",   // the detection's number, which names the file
//     threat: 2147000001, name: "Example:Win32/Madeup.A",
//     severity: 5, category: 37,                                   // 5 Severe; 37 Trojan Dropper
//     status: 3,                                                   // 3 Quarantined, 4 Removed
//     found: 1773358800, changed: 1773358820,
//     user: "WS01.example.test\\j.example", process: "C:\\Windows\\explorer.exe",
//     source: 3, origin: 1, execution: 1,                          // as the event log numbers them
//     things: [{ kind: "file", where: "C:\\Users\\j.example\\Downloads\\madeup.exe",
//       sha256: "…64…", sha1: "…40…", md5: "…32…", size: 51200 },  // any of these, or none
//       { kind: "behavior", where: "pid:4242:100", context: { entities: [] } }] })
(function (root) {
  "use strict";
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).defender = function maker() {
    const bytes = (...parts) => {
      let n = 0;
      for (const p of parts) n += p.length;
      const out = new Uint8Array(n);
      let o = 0;
      for (const p of parts) { out.set(p, o); o += p.length; }
      return out;
    };
    const n32 = (v) => Uint8Array.of(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255);
    const n64 = (v) => { const big = BigInt(v), out = new Uint8Array(8); for (let i = 0; i < 8; i++) out[i] = Number((big >> BigInt(i * 8)) & 0xffn); return out; };
    const fileTime = (s) => (s ? n64((BigInt(Math.floor(s)) + 11644473600n) * 10000000n) : new Uint8Array(8));
    const wide = (s) => { const out = new Uint8Array(s.length * 2 + 2); for (let i = 0; i < s.length; i++) { out[i * 2] = s.charCodeAt(i) & 255; out[i * 2 + 1] = s.charCodeAt(i) >> 8; } return out; };
    const value = (type, data) => bytes(n32(data.length), n32(type), data, new Uint8Array((8 - (data.length % 8)) % 8));
    const num = (v, type) => value(type === undefined ? 6 : type, n32(v || 0)), str = (s) => value(0x15, wide(String(s || ""))), time = (s) => value(0x0a, fileTime(s));
    const magic = () => str("Magic.Version:1.2");
    function guidBytes(s) {
      const h = String(s).replace(/[^0-9a-f]/gi, "").padEnd(32, "0"), b = Uint8Array.from({ length: 16 }, (_, i) => parseInt(h.slice(i * 2, i * 2 + 2), 16));
      return Uint8Array.of(b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], ...b.subarray(8));
    }

    // One named value of the block: the length of the name, the name, the type and the value.
    function named(key, type, data) {
      const name = wide("ThreatTracking" + key);
      return bytes(n32(name.length), name, n32(type), type === 6 ? n32(data.length) : new Uint8Array(0), data);
    }
    function block(o, thing, i) {
      if (!thing.sha256 && !thing.sha1 && !thing.md5 && !thing.size && !thing.context && !thing.tracked) return value(0x28, new Uint8Array(0));
      const all = [named("Id", 6, wide("00000000-0000-4000-8000-00000000000" + (i % 10))), named("StartTime", 4, fileTime(o.found))];
      if (thing.sha256) all.push(named("Sha256", 6, wide(thing.sha256)));
      if (thing.sha1) all.push(named("Sha1", 6, wide(thing.sha1)));
      if (thing.md5) all.push(named("MD5", 6, wide(thing.md5)));
      if (thing.size) all.push(named("Size", 4, n64(thing.size)));
      all.push(named("ThreatId", 3, n32(o.threat || 0)), named("IsEsuSig", 5, Uint8Array.of(0)));
      if (thing.context) all.push(named("BMContextRich", 6, wide(JSON.stringify(thing.context))));
      const body = bytes(...all), size = body.length + 4;
      return value(0x28, bytes(n32(1), n32(20), n32(size), n32(size + 20), n32(0), n32(size), body));
    }

    function detection(o) {
      const threat = n64(o.threat || 0), things = o.things || [];
      const parts = [
        value(8, threat), value(0x1e, guidBytes(o.id)),
        magic(), str(o.name), num(0), num(o.severity), num(o.category), num(0), num(4), num(o.status), num(2), num(6), num(o.status),
      ];
      things.forEach((thing, i) => {
        const tracked = block(o, thing, i);
        parts.push(magic(), str(thing.kind), str(thing.where), num(tracked.length > 8 ? 0x10000001 : 0), num(tracked.length > 8 ? tracked.length - 8 : 0), tracked);
      });
      parts.push(
        time(o.changed), num(0, 5), num(0), value(0x1e, bytes(threat, guidBytes(o.id).subarray(0, 8))), num(o.execution), num(2), str(o.user),
        num(o.source), str(o.process), num(o.source), num(o.origin), num(0), time(o.found), num(0), time(o.changed), num(0), num(0, 0), num(0),
        str("NT AUTHORITY\\SYSTEM"), num(0), num(0), num(0, 0), num(0), num(0), num(0), num(1));
      return bytes(...parts);
    }
    return { detection };
  };
})(typeof window !== "undefined" ? window : globalThis);
