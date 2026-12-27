// Writes a small made-up OBJECTS.DATA holding WMI event subscriptions, for the demo and the tests.
// It has the pages, record tables and records that wmi.js reads. It is NOT a whole repository: there is no INDEX.BTR
// and no MAPPING file, and no class definitions, so Windows' own WMI cannot open it.
//
//   TRAWL_MAKERS.wmi().repository([
//     { filter: "Example Nightly Backup", query: "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE ...",
//       type: "CommandLineEventConsumer", name: "Example Backup", template: '"C:\\Program Files\\Example Backup\\backup.exe" /nightly',
//       t: 1700000000, sid: "S-1-5-21-1-2-3-500" }], { xp: false, pages: 4 })   // -> Uint8Array
//
// A part is left out with `only`: "filter", "consumer" or "binding" (a list of them). `unlisted: true` leaves the
// records out of their page's table, as a leftover. A record longer than a page takes the next pages.
(function (root) {
  "use strict";
  function maker() {
    const PAGE = 8192;
    const CLASSES = {
      __EventFilter: [6, { name: 0, query: 12, language: 8, space: 16 }, 4, 0],
      __FilterToConsumerBinding: [7, { filter: 0, consumer: 4 }, 18, 1],
      CommandLineEventConsumer: [27, { name: 12, exe: 16, template: 20, directory: 38 }, 8, 2],
      ActiveScriptEventConsumer: [8, { name: 12, engine: 16, script: 20, file: 24 }, 8, 3],
      LogFileEventConsumer: [8, { name: 12, file: 16, text: 20 }, 8, 4],
      NTEventLogEventConsumer: [13, { name: 12, unc: 16, source: 20 }, 8, 5],
      SMTPEventConsumer: [13, { name: 12, server: 16, subject: 20, message: 32, to: 36 }, 8, 6],
    };
    const SHA256 = ["47C79E62C2227EDD0FF29BF44D87F2FAF9FEDF60A18D9F82597602BD95E20BD3", "0A7ABE63F36E2B2920FEDAFAE849823AF9429CC0EA373FFEE1507EDB21FD9170",
      "BBFCCB444CF66AA09AE6F15967A6865175BB0ED216D19970A7988B72CDF0A3A4", "3E78A37E1DE70357C353A15D6BBB8A17A1D31F8D501ED8F1C3EB8104F5B04F97",
      "2515B1950A64510A509CF61C80D68865E7CFF544688645F2490CFFE0E6C807F2", "8467A5D32DFAA09A39BDC8BB8DDCC953CDC4A4C5E390EC615CB5FA0C07CF5251",
      "9C256CE37E6F9177BC0EC95344373747E0112D20D664373933986EE480BE67C9"];
    const MD5 = ["D4A52B2BD3BF3604AD338F63412AEB3C", "A8B3187D121830A052261C3643ACD9AF", "350EB6ACE592C89B344EECFE24ACDF77", "5D1A479DE8D5AFD9BDEDA7BE5BEA9591",
      "3E809FD8DD509A11D628992AEA792A5E", "E6C579F59FCBD59F5F40D32F3A505E0A", "D2B80DA64B60F0E0BF3170DC5D0AF61D"];

    const le32 = (n) => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
    const fileTime = (t) => { let n = (BigInt(t) + 11644473600n) * 10000000n; const out = []; for (let i = 0; i < 8; i++, n >>= 8n) out.push(Number(n & 255n)); return out; };
    const wide = (s) => { const out = []; for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i) & 255, s.charCodeAt(i) >> 8); return out; };
    // a byte 0 and one byte a letter, or a byte 1 and UTF-16 when a letter needs it
    const str = (s) => (/^[\u0000-\u00ff]*$/.test(s) ? [0, ...Array.from(s, (c) => c.charCodeAt(0)), 0] : [1, ...wide(s), 0, 0]);
    const sidBytes = (sid) => {
      const p = sid.split("-").slice(2).map(Number), subs = p.slice(1);
      const body = [1, subs.length, 0, 0, 0, 0, 0, p[0], ...subs.flatMap(le32)];
      return [...le32(body.length), ...body];
    };

    function record(type, values, t, sid, xp) {
      const [props, slots, sidSlot, at] = CLASSES[type];
      const data = str(type), table = new Map();
      if (sid) { table.set(sidSlot, data.length); data.push(...sidBytes(sid)); }
      for (const key in slots) if (values[key]) { table.set(slots[key], data.length); for (const byte of str(values[key])) data.push(byte); }
      const size = Math.max(sidSlot, ...Object.values(slots)) + 4;
      const slotBytes = new Array(size).fill(0);
      for (const [where, off] of table) slotBytes.splice(where, 4, ...le32(off));
      const rest = [0, 0, 0, 0, 0, ...new Array(Math.ceil(props / 4)).fill(0), ...slotBytes, ...le32(4), 1, ...le32((0x80000000 | data.length) >>> 0)];
      const len = 4 + rest.length + data.length;
      const out = [...wide((xp ? MD5 : SHA256)[at]), ...fileTime(t), ...fileTime(t - 1), ...le32(len)];
      for (const byte of rest) out.push(byte);
      for (const byte of data) out.push(byte);
      return out;
    }

    function repository(subscriptions, options) {
      options = options || {};
      const records = [];
      for (const s of subscriptions || []) {
        const parts = s.only || ["filter", "consumer", "binding"];
        const sid = s.sid === undefined ? "S-1-5-21-1111111111-2222222222-3333333333-500" : s.sid, t = s.t || 1700000000;
        const add = (type, values) => records.push({ bytes: record(type, values, t, sid, options.xp), unlisted: !!s.unlisted });
        if (parts.includes("filter")) add("__EventFilter", { name: s.filter, query: s.query, language: "WQL", space: "root\\cimv2" });
        if (parts.includes("consumer")) add(s.type, s);
        if (parts.includes("binding")) add("__FilterToConsumerBinding", { filter: '__EventFilter.Name="' + s.filter + '"', consumer: s.type + '.Name="' + s.name + '"' });
      }
      // Page 0 holds one ordinary record, so that the file is told apart even with nothing in it. Then one table page
      // for each few records; a long record gets a page's table to itself and runs on into the pages after it.
      const pages = [];
      let group = [], used = 0;
      const flush = () => { if (group.length) pages.push(group); group = []; used = 0; };
      group.push({ bytes: new Array(64).fill(0x41), unlisted: false });
      used = 64;
      for (const r of records) {
        if (16 * (group.length + 2) + used + r.bytes.length > PAGE) flush();
        group.push(r);
        used += r.bytes.length;
        if (used + 16 * (group.length + 1) > PAGE) flush();
      }
      flush();
      const sizes = pages.map((g) => Math.ceil((16 * (g.length + 1) + g.reduce((n, r) => n + r.bytes.length, 0)) / PAGE));
      const out = new Uint8Array(PAGE * Math.max(options.pages || 0, sizes.reduce((a, b) => a + b, 0)));
      let page = 0, id = 1;
      pages.forEach((g, i) => {
        const base = page * PAGE, listed = g.filter((r) => !r.unlisted);
        let off = 16 * (g.length + 1), entry = 0;
        for (const r of g) {
          if (!r.unlisted) { out.set([...le32(id++), ...le32(off), ...le32(r.bytes.length), ...le32(0)], base + 16 * entry++); }
          out.set(r.bytes, base + off);
          off += r.bytes.length;
        }
        // A table with nothing left in it still ends with zeros where its first record would be expected.
        if (!listed.length) out.set([...le32(id++), ...le32(16 * (g.length + 1)), ...le32(1), ...le32(0)], base);
        page += sizes[i];
      });
      return out;
    }
    return { repository };
  }
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).wmi = maker;
})(typeof window !== "undefined" ? window : globalThis);
