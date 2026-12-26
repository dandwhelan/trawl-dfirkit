// Keeps the website on this computer, so that it works with no internet. Only install.js
// registers this, and only after the person has said yes.
//
// It answers requests for the files on the list below and for nothing else. It asks the
// network for those files only, sends nothing, and never takes over from an older copy of
// itself unless the page asks it to.
//
// tools/build_static.py writes the list, with the SHA-256 of every file. Do not edit it by hand.
"use strict";
// files: start
const VERSION = "c0173b99d740cf76855282ace91cabe68e57d2966894f7acae2c07eb1265adac";
const FILES = [
  ["index.html", "b5e62d00dcacf390fa1e3415dc016cf19ffdb7fbc5250fdacb4d0213b9f2ba98"],
  ["favicon.svg", "fb682c41b451c9f17cc7aada324b56b8ce53512ecac5c3bdafd2ec3bcca4d088"],
  ["icons/maskable-512.png", "11bf25e23d2fca4b3dcf3cecd466c6f05ac5920bf87a2efc33a73a7b88a72b49"],
  ["manifest.webmanifest", "1dd4545eb89c1b9dc82a2e74ccb74f6e4ca19cd5fdc700fb0e3c7192c27fefd6"],
  ["explorer.css", "f23bcd4d6fd5f4be621442e4e4a3f8d417ebee2425388b884902c567da7a6edb"],
  ["toolkit.css", "d652aae4169c7f2295f537a02ba83898768c70e91552d9ecb589a577fa746012"],
  ["learnview.css", "12e5cdfcd7d7663ab82e2a7f19d0a48bcd3216442de750e4ecd272bc62da0356"],
  ["remember.css", "0bb6ffc2a95aa86f912870fb3473104235c18aa801a8a38a765aac324c124923"],
  ["home.css", "3859e9945934d6950f13ed57b7deb4e76021829171714f742e63bf3f0b6474a5"],
  ["preview.css", "4eff780499e4dfcc80b945e3489b600cb65710de794e514cff8797c8ca6dea48"],
  ["install.css", "e59927ad556f00bd778f961d2a4d5a6f7db15a6d95b50dad724b5918d1b71050"],
  ["analyst.css", "aa3a44c1c58855d3f8a9168e47df36d110ba8581489e3611dc48352be1b3f2dd"],
  ["look.js", "b6e58ce3c20b6df88fed809fe08299015c42b7fac9803d557ccaf783b9f08181"],
  ["patterns.js", "d364629fe64942f9f331b82864f6b12b732ffbfe8ed24d065e6eaac68e2c4f0a"],
  ["worker.js", "e69f1ec4a1be66a2107e8ca2a8f645919eac8508e94663d70070ef4326bba4ba"],
  ["sigma.js", "3b9243bf05c06b72cea90fbb4b3fe5f1da7be49a41294447f6af8b700ac44a4f"],
  ["packs.js", "1c54a8aea2afd6f14a518d0f7066a5a9297bb8bc70460d9aa7282e0097808283"],
  ["unpack.js", "8137fe928256ee4912e7d10441e2646151db3808d36ca23db01bfa82a28ed94e"],
  ["visuals.js", "6e58efca00cf9a209c6f6d8b9ef09e12245c9ba1f5871a3d86870f2c1718624b"],
  ["targets.js", "639f9d7f27a300cdcc71c53e94c65fd999ac1cd7680c70ebf7e44878495e9079"],
  ["toolkit.js", "b1b056bbfc818b3328b51106c26e60a8a37af113172bb417a7cc958fed286aff"],
  ["explorer.js", "9ad503612ebae994ebdc0edc1208bd154b9c16117b029db27f14213f0d770ff8"],
  ["learn.js", "e711d9e77b0a0cb313cfa5125f2dcadefd81f94b7c4c5fdd83ffb824389687f2"],
  ["lessons.js", "34010c35e9eaed2489a403f5ef4a7e3a9f2ad66db56a5d060fdfad4aed0ac5fa"],
  ["learnview.js", "28d2d71873ad0e63fbff17e282d3437a79e0c928d9d0630ee95512703f83ce6f"],
  ["fieldnotes.js", "f1b4a43fcd3b408bbfeeeeae7cecabd69566151e0a3647110cf1a14e30da745e"],
  ["hashes.js", "5831b49931deb190c084b31c19fac295f4de9dd54000c1caa576524be34924e4"],
  ["evidence/registry.js", "3a399bc6172230087be1ccd1307accf196b84fba003750556be31b523eb8815b"],
  ["evidence/registry.make.js", "42d9bcbc7442617b26aaa1efd143876fc3795095c664e4a6d92511e7b9120034"],
  ["evidence/evtx.js", "652ba2b252c05ebbbfb75d7f77df588b827196fb029c3e47215a053cb462e056"],
  ["evidence/evtx.make.js", "cf7b13a1fe6d17533a455428e3fbac03196dfa1a9ce545eb202f8d6c5dc93a67"],
  ["evidence/srum.js", "81a6a326de1fb1131857639f5166089458ab88d1a4864de53293ac0bd814b6b5"],
  ["evidence/srum.make.js", "a2597c5a6407edbd6f5e9bb6286d6c12c2c1071eb7c56ebd2d133050f3a0e821"],
  ["evidence/links.js", "4b3d483e9f3fcc7f335b70550417d5324f2393fd5b3bd3eb967016486aeaf2bb"],
  ["evidence/links.make.js", "a4150b36fe9a2a0a53214197a3741d17e7f2397aa3c46f693196596c8f3aa5e6"],
  ["evidence/browser.js", "bf6d837705849aad52cbe40e44ff754add6fd94a278a0b2939f78d73d0b6c03f"],
  ["evidence/browser.make.js", "615df3eb2e6915c4eab35758522a9db62055c370d9f41714dcfbfc3a5219ac82"],
  ["evidence/text.js", "f8ce6d8e9c4a869852489e2f3e0c6e922bc4e6239a3af9795175cba99cfd0aef"],
  ["evidence/text.make.js", "346c8e4313706ec4b1359feb7412362e7a46233a90924b1258d1e35660a5a9ee"],
  ["evidence/weblog.js", "1966dc79ed3babb189a56f881d369000c831579e89250ec9e2bd01685d3073b9"],
  ["evidence/weblog.make.js", "edc2004ecc7b30d1e19397970588dbda412700ab011c3341302ea202d909a5f4"],
  ["evidence/linux.js", "a5ef8bdc79cacbe61c899dfdabc2044b67a0370569c0a04410fb8b3fc3977ecc"],
  ["evidence/linux.make.js", "ac4f1f0eb8a25c33e9a960f69b2b1ff28e5fa2ac79e30b881bf421f60133820f"],
  ["sample.js", "441a61677e1e4728d12f89063be715910e860698de30e97c1fbd7d4226c0a08d"],
  ["remember.js", "e9bd2c4914672048f167d07c7a3d3316f349949b80aae7391d8645e9fde3c50b"],
  ["preview.js", "cbbfc891f1ecbc0aeb8ebaf3cdeb957d672ac83b4ff473cc6e4d09479d8b7088"],
  ["install.js", "372feb13ca0811e777ae4de96ed6e4394a117e22b96405a159c91eb472115e0d"],
  ["news.js", "d1d597bdda6b64f17654225fe73e813337b867a7bef00c16a73d96a0ef1c178c"],
  ["analyst.js", "df1b93e43d774b10612e4fd6c6c1f6052d41f7280a5f9c20cc1023461551159b"],
  ["app.js", "634e5c5d89a41acfedf175721b2c8e468aa83571c22ea4787664adcdcdc51fd2"],
  ["privacy.html", "30eea7cfd29c54e7545ad03cf1300b712d20afdcd64dba06ef3b65f5109a548f"],
  ["offline.js", "791391c562167d7455d7cfed75a1c4f423f9584c118c159580d690d2a7c783c7"],
  ["icons/icon-192.png", "998de2ce64fc87af470764f2e4b129766f45f3d02871ba5a28739098671945b3"],
  ["icons/icon-512.png", "19736dc3fe4ef9ff5f4ba3fca6b6f141470d82ec0d98e3bcf72d27a7b0a10a80"],
  ["licences/apache-2.0.txt", "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4"]
];
// files: end

// Trawl PII Check has the same address, so only caches with this start are touched.
const PREFIX = "trawl-dfir-app-";
const CACHE = PREFIX + VERSION;
const BASE = new URL("./", self.location.href);
const LISTED = new Set(FILES.map(([path]) => new URL(path, BASE).href));

// All or nothing: every file is fetched and compared before any of them is kept.
async function keepAll() {
  const got = await Promise.all(FILES.map(async ([path, hash]) => {
    const url = new URL(path, BASE).href;
    // Past the browser's cache, and past a copy the server's own cache may still hold.
    const answer = await fetch(url + "?v=" + hash.slice(0, 16), { cache: "no-store" });
    if (!answer.ok) throw new Error(path + " did not download: " + answer.status);
    const bytes = await answer.arrayBuffer();
    const sum = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
    if (sum !== hash) throw new Error(path + " is not the file this version expects");
    return [url, new Response(bytes, { headers: { "Content-Type": answer.headers.get("Content-Type") || "application/octet-stream" } })];
  }));
  const had = await caches.has(CACHE);
  try {
    const cache = await caches.open(CACHE);
    await Promise.all(got.map(([url, answer]) => cache.put(url, answer)));
  } catch (e) {
    if (!had) await caches.delete(CACHE);
    throw e;
  }
}

self.addEventListener("install", (e) => e.waitUntil(keepAll()));

self.addEventListener("activate", (e) => e.waitUntil(caches.keys().then((names) =>
  Promise.all(names.filter((name) => name.startsWith(PREFIX) && name !== CACHE).map((name) => caches.delete(name))))));

self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET") return;
  const url = new URL(e.request.url);
  url.hash = "";
  if (e.request.mode === "navigate") url.search = "";
  if (url.href === BASE.href) url.pathname += "index.html";
  if (!LISTED.has(url.href)) return;
  // caches.match, not caches.open: after "Remove it" no empty cache is made again.
  e.respondWith(caches.match(url.href, { cacheName: CACHE }).then((kept) => kept || fetch(e.request)));
});

self.addEventListener("message", (e) => {
  if (e.data === "take-over") self.skipWaiting();
  else if (e.data === "version" && e.ports[0]) e.ports[0].postMessage(VERSION);
});
