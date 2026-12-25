// Runs docs/sw.js against stand-ins for the browser and a made-up set of files, and says what it did.
"use strict";
const fs = require("fs");
const vm = require("vm");

const SITE = "https://example.test/trawl-dfirkit/";
const source = fs.readFileSync(process.argv[2], "utf8");
const hash = async (text) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))).toString("hex");

async function run({ served, listed, stored = {}, version = "new" }) {
  const stores = new Map(Object.entries(stored).map(([name, urls]) => [name, new Map(urls.map((u) => [u, "old"]))]));
  const fetched = [], on = {}, taken = [];
  const caches = {
    has: async (name) => stores.has(name),
    keys: async () => [...stores.keys()],
    delete: async (name) => stores.delete(name),
    open: async (name) => {
      if (!stores.has(name)) stores.set(name, new Map());
      return { put: async (url, answer) => stores.get(name).set(url, await answer.text()) };
    },
    match: async (url, { cacheName }) => stores.get(cacheName)?.get(url),
  };
  const fetch = async (what, how) => {
    fetched.push([typeof what === "string" ? what : what.url, how?.cache || ""]);
    const url = new URL(typeof what === "string" ? what : what.url);
    const body = served[url.pathname.slice(new URL(SITE).pathname.length)];
    return body === undefined ? new Response("", { status: 404 }) : new Response(body);
  };
  const rows = [];
  for (const [path, text] of Object.entries(listed)) rows.push([path, await hash(text)]);
  const list = `// files: start\nconst VERSION = ${JSON.stringify(version)};\nconst FILES = ${JSON.stringify(rows)};\n// files: end`;
  const self = { location: { href: SITE + "sw.js" }, addEventListener: (type, fn) => { on[type] = fn; }, skipWaiting: () => taken.push(true) };
  vm.runInNewContext(source.replace(/\/\/ files: start\n[\s\S]*\/\/ files: end/, () => list), { self, caches, fetch, crypto, URL, Response, Uint8Array, Set, Promise, Error });
  const step = async (type) => { let waits; on[type]({ waitUntil: (p) => { waits = p; } }); await waits; };
  const out = { fetched, taken };
  try { await step("install"); out.installed = true; } catch (e) { out.installed = false; out.error = e.message; }
  out.afterInstall = Object.fromEntries([...stores].map(([n, m]) => [n, [...m.keys()].sort()]));
  out.tookOverAfterInstall = taken.length;
  return { out, on, step, stores, fetched, taken };
}

(async () => {
  const good = { "index.html": "<p>page</p>", "app.js": "one", "evidence/a.js": "two" };
  const old = { "trawl-dfir-app-old": [SITE + "index.html"], "trawl-app-theirs": ["x"], "somebody-else": ["y"] };
  const result = {};

  const ok = await run({ served: good, listed: good, stored: old });
  result.install = { ...ok.out, fetched: [...ok.out.fetched] };
  await ok.step("activate");
  result.afterActivate = [...ok.stores.keys()].sort();
  result.tookOverAfterActivate = ok.taken.length;

  for (const [name, served] of [["wrong", { ...good, "app.js": "changed" }], ["missing", { "index.html": good["index.html"], "app.js": "one" }]]) {
    const bad = await run({ served, listed: good, stored: old });
    result[name] = { installed: bad.out.installed, caches: bad.out.afterInstall };
  }

  const before = ok.fetched.length;
  const ask = async (url, method = "GET", mode = "no-cors") => {
    let answer;
    ok.on.fetch({ request: { url, method, mode }, respondWith: (p) => { answer = p; } });
    return answer === undefined ? null : await answer;
  };
  result.answered = {
    root: await ask(SITE, "GET", "navigate"),
    query: await ask(SITE + "index.html?from=link", "GET", "navigate"),
    script: await ask(SITE + "evidence/a.js"),
  };
  result.untouched = [
    await ask(SITE + "app.js", "POST"),
    await ask(SITE + "app.js", "HEAD"),
    await ask(SITE + "app.js?extra=1"),
    await ask(SITE + "other.js"),
    await ask(SITE + "sw.js"),
    await ask("https://elsewhere.test/trawl-dfirkit/app.js"),
    await ask("https://example.test/trawlpiicheck/app.js"),
    await ask("https://example.test/app.js"),
  ];
  result.fetchedByRequests = ok.fetched.length - before;

  const said = [];
  for (const data of ["hello", { type: "take-over" }, "version"]) ok.on.message({ data, ports: [{ postMessage: (x) => said.push(x) }] });
  result.messages = { said, took: ok.taken.length };
  ok.on.message({ data: "take-over", ports: [] });
  result.messages.tookWhenAsked = ok.taken.length;

  process.stdout.write(JSON.stringify(result), () => process.exit(0));
})();
