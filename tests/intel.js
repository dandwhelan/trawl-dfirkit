// Runs docs/intel.js in Node: usage is node intel.js <repo> < calls.json, where a call is [name, ...arguments], and
// prints what each gives. "held" is [name of the file, its text, bytes at a time] and gives the counts and every entry.
const path = require("path");
global.window = {};
require(path.join(process.argv[2], "docs", "intel.js"));
const I = window.TRAWL_INTEL();
let text = "";
process.stdin.setEncoding("utf8").on("data", (d) => { text += d; }).on("end", () => {
  const out = JSON.parse(text).map(([name, ...args]) => {
    if (name !== "held") return I[name](...args);
    const got = [], bytes = Buffer.from(args[1]), step = args[2] || bytes.length || 1;
    const reads = I.held(args[0], ({ kind, value, by, full }, says) => got.push({ kind, value, by: by || "", full: full || "", says: says() }));
    for (let at = 0; at < bytes.length; at += step) reads.push(bytes.subarray(at, at + step));
    return { counts: reads.end(), got };
  });
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
});
