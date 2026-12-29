// Runs docs/unpack.js in Node on one file and prints what came out, as JSON. tests/test_unpack.py reads it.
// Usage: node unpack.js <repo> inflate64 <file> <size it should be>
//        node unpack.js <repo> body <a bodyfile>
//        node unpack.js <repo> untar <file, gzipped or not> <most bytes to keep of one file>
//        node unpack.js <repo> unxz|bunzip <file>
//        node unpack.js <repo> sevenzip <file> <most bytes to keep in all> [names wanted, as JSON]
//        node unpack.js <repo> sweep <file> unxz|bunzip|sevenzip    the file cut short and changed at many places
const path = require("path"), fs = require("fs"), crypto = require("crypto");
const [root, what, file, limit] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
require(path.join(root, "docs", "unpack.js"));
const U = window.TRAWL_UNPACK(), data = fs.readFileSync(file), sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
// The packed bytes in chunks of ``n``, because where a chunk ends must not matter.
const feed = (b, n) => { let at = 0; return async () => { if (at >= b.length) return null; const c = new Uint8Array(b.subarray(at, at + n)); at += n; return c; }; };
const pull = (stream) => { const r = stream.getReader(); return async () => { const x = await r.read(); return x.done ? null : x.value; }; };
const print = (x) => process.stdout.write(JSON.stringify(x));
// Everything a stream gives, as one hash.
async function unpacked(next) {
  const all = crypto.createHash("sha256");
  for (let part; (part = await next());) all.update(part);
  return all.digest("hex");
}
async function seven(bytes, want, most) {
  let read = 0;
  const got = await U.sevenZip(new Blob([bytes]), want, most, (n) => { read += n; }), files = [];
  for (const f of got.files) files.push({ name: f.name, size: f.size, when: f.when, password: f.password,
    sha: f.at < 0 ? null : sha(Buffer.from(await got.blob.slice(f.at, f.at + f.size).arrayBuffer())) });
  return { files, folders: got.folders, short: got.short, why: got.why, read };
}
// One go at a broken file: "same", "less" (a 7z which kept only files that are right) or what was said.
async function attempt(bytes, how, good) {
  try {
    if (how !== "sevenzip") return (await unpacked(U[how](feed(bytes, 997)))) === good ? "same" : "wrong bytes";
    const got = await seven(bytes, () => true, 1e8);
    if (got.files.some((f) => f.sha && !good.includes(f.name + " " + f.sha))) return "wrong bytes";
    return got.why || (got.files.filter((f) => f.sha).length === good.length ? "same" : "less");
  } catch (e) { return e.constructor === Error ? e.message : e.stack; }
}

(async () => {
  if (what === "unxz" || what === "bunzip") {
    const out = [];
    for (const n of [data.length || 1, 65536, 4093, 777, ...(data.length < 3000 ? [1] : [])]) {
      try { out.push(await unpacked(U[what](feed(data, n)))); }
      catch (e) { out.push(e.message); }
    }
    return print(out);
  }
  if (what === "sevenzip") {
    const names = process.argv[6] && JSON.parse(process.argv[6]);
    try { return print(await seven(data, (name) => !names || names.includes(name), Number(limit))); }
    catch (e) { return print({ error: e.message }); }
  }
  if (what === "sweep") {
    const how = limit, said = {}, began = Date.now();
    const good = how === "sevenzip" ? (await seven(data, () => true, 1e8)).files.map((f) => f.name + " " + f.sha) : await unpacked(U[how](feed(data, 997)));
    let seed = 7;
    const random = (n) => { seed = (seed * 48271) % 2147483647; return seed % n; };
    const note = (kind, x) => { (said[kind] = said[kind] || new Set()).add(x); };
    for (let i = 0; i < 250; i++) note("cut", await attempt(data.subarray(0, i < 40 ? i : i < 80 ? data.length - (i - 39) : random(data.length)), how, good));
    for (let i = 0; i < 400; i++) {
      const b = Buffer.from(data);
      b[random(b.length)] ^= 1 + random(255);
      note("changed", await attempt(b, how, good));
    }
    for (let i = 0; i < 100; i++) { // its own first bytes, then noise
      const b = Buffer.from(Array.from({ length: 40 + random(3000) }, () => random(256)));
      data.copy(b, 0, 0, i % 2 ? 6 : 12);
      note("noise", await attempt(b, how, good));
    }
    return print({ cut: [...said.cut], changed: [...said.changed], noise: [...said.noise], seconds: (Date.now() - began) / 1000 });
  }
  if (what === "headers") { // a 7z whose header is not packed, changed, with its sums put right again
    const zlib = require("zlib"), at = 32 + Number(data.readBigUInt64LE(12)), said = new Set();
    let seed = 11;
    const random = (n) => { seed = (seed * 48271) % 2147483647; return seed % n; };
    for (let i = 0; i < 2500; i++) {
      const b = Buffer.from(data);
      for (let k = 0; k <= i % 3; k++) b[at + random(b.length - at)] = i % 2 ? random(256) : [0, 1, 127, 128, 255][random(5)];
      b.writeUInt32LE(zlib.crc32(b.subarray(at)), 28);
      b.writeUInt32LE(zlib.crc32(b.subarray(12, 32)), 8);
      try { said.add((await seven(b, () => true, 1e6)).why || "read"); }
      catch (e) { said.add(e.constructor === Error ? e.message : e.stack); }
    }
    return print([...said]);
  }
  if (what === "inflate64") {
    const out = [];
    for (const n of [data.length || 1, 4096, 1023, 777, ...(data.length < 3000 ? [1] : [])]) {
      try {
        const next = U.inflate64(feed(data, n), Number(limit)), parts = [];
        for (let part; (part = await next());) parts.push(part);
        out.push(sha(Buffer.concat(parts)));
      } catch (e) { out.push(e.message); }
    }
    return print(out);
  }
  if (what === "body") return print(data.toString("utf8").split("\n").filter(Boolean).map((line) => U.bodyRow(line)));
  const zipped = data[0] === 0x1f && data[1] === 0x8b;
  const next = zipped ? pull(new Blob([data]).stream().pipeThrough(new DecompressionStream("gzip"))) : feed(data, 1000);
  const got = await U.untar(next, (name, size) => size <= Number(limit), 1e8), files = [];
  for (const f of got.files) files.push({ name: f.name, size: f.size, when: f.when, sha: f.at < 0 ? null : sha(Buffer.from(await got.blob.slice(f.at, f.at + f.size).arrayBuffer())) });
  print({ files, short: got.short, isTar: U.isTar(zipped ? new Uint8Array(512) : new Uint8Array(data.subarray(0, 512))) });
})().catch((e) => { console.error(e.stack || e); process.exit(1); });
