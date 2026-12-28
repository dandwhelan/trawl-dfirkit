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
const VERSION = "9423808623b4aeea6166f4163194897db4207d8091d1aa32eadbe302ea151d64";
const FILES = [
  ["index.html", "61500fae7873d23d964c582195c7319ccf69e871333e70e0f300e881106d1feb"],
  ["favicon.svg", "fb682c41b451c9f17cc7aada324b56b8ce53512ecac5c3bdafd2ec3bcca4d088"],
  ["icons/maskable-512.png", "11bf25e23d2fca4b3dcf3cecd466c6f05ac5920bf87a2efc33a73a7b88a72b49"],
  ["manifest.webmanifest", "1dd4545eb89c1b9dc82a2e74ccb74f6e4ca19cd5fdc700fb0e3c7192c27fefd6"],
  ["explorer.css", "e4569ebc403bd1705dce2edd9d3e800a73c8de7961313d8bd13e5514759cd39d"],
  ["toolkit.css", "4d0f682e4470b6a0b8d21d750d1431b26d3e00f45a0e9192459f139f87566cfa"],
  ["learnview.css", "12e5cdfcd7d7663ab82e2a7f19d0a48bcd3216442de750e4ecd272bc62da0356"],
  ["remember.css", "0bb6ffc2a95aa86f912870fb3473104235c18aa801a8a38a765aac324c124923"],
  ["home.css", "3859e9945934d6950f13ed57b7deb4e76021829171714f742e63bf3f0b6474a5"],
  ["preview.css", "4eff780499e4dfcc80b945e3489b600cb65710de794e514cff8797c8ca6dea48"],
  ["install.css", "e59927ad556f00bd778f961d2a4d5a6f7db15a6d95b50dad724b5918d1b71050"],
  ["analyst.css", "aa3a44c1c58855d3f8a9168e47df36d110ba8581489e3611dc48352be1b3f2dd"],
  ["look.js", "51f454cbeae0d56da593404251abd991d9b01d6f8a5c9dc3427358df0e897185"],
  ["patterns.js", "e5afc17e06968f1294087f30cb651e10884e5ab607ade0cb9cdcddff6b069ff7"],
  ["worker.js", "621889f6e36c5e753a01e04d3029f2ec1ed78ef26fb59f54a607b8bef7c9f50b"],
  ["sigma.js", "3b9243bf05c06b72cea90fbb4b3fe5f1da7be49a41294447f6af8b700ac44a4f"],
  ["packs.js", "1c54a8aea2afd6f14a518d0f7066a5a9297bb8bc70460d9aa7282e0097808283"],
  ["unpack.js", "8a0d6a0baa3278a8279e67e160c1f1b1b4bd59d2f11f20515f2f41218c7eca20"],
  ["visuals.js", "6a8c1dc360f284080fe2c2f563b198cf197228311e9e41faaa82e2846bc49444"],
  ["targets.js", "3d7de2f53112b1ce0625763b5f984014967308b02f16d3f0f8b87ad66e69415b"],
  ["toolkit.js", "2e8600f39c89bb097b0fc66f91c2751b8d983b2156abd5b29a7d9e1053162855"],
  ["explorer.js", "80b6d4e5afe694eddb332b2f56fe997535fe3a1582ab038d15bfda9322518409"],
  ["learn.js", "7daa25711b1e584d7291eb331bc3ff01bde0c8564d2a8769e78c60b6931b9908"],
  ["lessons.js", "9e1b3c4cf78be263cbf7ae8042dc00a9e2aa510d9a4dd1f9f4f78385fe61026b"],
  ["learnview.js", "28d2d71873ad0e63fbff17e282d3437a79e0c928d9d0630ee95512703f83ce6f"],
  ["fieldnotes.js", "f1b4a43fcd3b408bbfeeeeae7cecabd69566151e0a3647110cf1a14e30da745e"],
  ["hashes.js", "5831b49931deb190c084b31c19fac295f4de9dd54000c1caa576524be34924e4"],
  ["evidence/registry.js", "1cc459e83b932b6a39cfabbd16894f5ec93bf8d587221286c68ea6ff4515206b"],
  ["evidence/registry.make.js", "42d9bcbc7442617b26aaa1efd143876fc3795095c664e4a6d92511e7b9120034"],
  ["evidence/evtx.js", "89af28c650923455e81f152498947ed98097a4626e2130ec4496b13176bb6272"],
  ["evidence/evtx.make.js", "cf7b13a1fe6d17533a455428e3fbac03196dfa1a9ce545eb202f8d6c5dc93a67"],
  ["evidence/srum.js", "71455414441b4ba265919a8a924acaee9638896357645d60af898df5c54e3a8a"],
  ["evidence/srum.make.js", "96cb07dc1f1d39f022d4098e69cf8f8915fd007d85631958cacf179f6b411d0b"],
  ["evidence/links.js", "4b3d483e9f3fcc7f335b70550417d5324f2393fd5b3bd3eb967016486aeaf2bb"],
  ["evidence/links.make.js", "a4150b36fe9a2a0a53214197a3741d17e7f2397aa3c46f693196596c8f3aa5e6"],
  ["evidence/browser.js", "3a445a02d0dc0265edb1a9f27b0210775da19a18caadd4c02327900614e5aaf3"],
  ["evidence/browser.make.js", "fa6a07199a93754ad5c77474978e8f5aae5d6421cc41b9a78510272ddbe63476"],
  ["evidence/text.js", "a19b950d33b446b46813f8f77fa8f610eebb03b569235571d7e72350a1243040"],
  ["evidence/text.make.js", "2df3cc9d6a72c9da22b488729bea2878aed850408a13258b68bd7ead7bc7821d"],
  ["evidence/weblog.js", "b5698c002495a57c678fd62ca00a5d42dde43b2cc9ccff8ae0f27a5bc84290a8"],
  ["evidence/weblog.make.js", "edc2004ecc7b30d1e19397970588dbda412700ab011c3341302ea202d909a5f4"],
  ["evidence/defender.js", "5c139ed91d3c50dc11ede9c59d26226bdfb3741479cc44cbcb059e7dbc46e482"],
  ["evidence/defender.make.js", "93260f90c1d49cbec305e24be6885fff5884e505b15839fa0a2567e6bba5425d"],
  ["evidence/wmi.js", "3444d02e58ab1cdedd99db5a259c7fcd5ee17eaa9e0bb800c7333e6e8a6a0b65"],
  ["evidence/wmi.make.js", "a94a3b5a765eca4b4c3c23559d40fedf3853446e98b3bac2805b1e70f355dd82"],
  ["evidence/linux.js", "e5d56c0430c5aaef0ba45f60de3a7b7821aa0f2f036f6687e19394143dab635e"],
  ["evidence/linux.make.js", "1788aa5309cb880536db583dd9b184bf8ff6e8670847605b03a2a0c9bfc85376"],
  ["evidence/cloud.js", "1234e8bd44f0b7a58ca0e1fa263cf8f15ebd388073ae5f569142e4f7e583d156"],
  ["evidence/firewall.js", "902a4b40537aa57a74966d740b1126155cc23c09c6a3213710462f96cee80c43"],
  ["evidence/device.js", "7f23fd800d0c11fec26756a33b61593b3399a23172b28ce9fc3c6ea97074fd4a"],
  ["evidence/nas.js", "e56d5e4f57d7509ad094875b6aaf64459feef5082c8ca0d3fdc8cbfbf06c38ca"],
  ["evidence/antivirus.js", "251169f78bbb7a75c9e4ac22944eb1b88ef106bdfad99dee7abc26a7a26d2add"],
  ["evidence/sensor.js", "f68969335d9bfb55c93ca5a4ef3c2a8061fa0edc15cb2237e36916e0f6de0409"],
  ["evidence/anylog.js", "59d481794acf06d8ed10646fd462c22e4f6135833a9223c13e422a62fb060a26"],
  ["sample.js", "2e2fe0d44728e7eaaff16b3e93f96e857725b67d46bde631a1a117133171f7d1"],
  ["remember.js", "283b9e1218e4e5234c6e9542795ee5fa41a370b246655eb6159d9b37d99ed705"],
  ["preview.js", "cbbfc891f1ecbc0aeb8ebaf3cdeb957d672ac83b4ff473cc6e4d09479d8b7088"],
  ["install.js", "497eca09220ad5a8ee77dc4a8ea363956b43ee309963636286eda431f2130487"],
  ["news.js", "b6c27685fc110489443fa3b59b261358a5e1523073732b1fe3d4efc9b1a15538"],
  ["analyst.js", "bf767f5d683d6aa3ff823b7d24e0bbc32270a9f7f9d6b69533ec7eb3c8560bf4"],
  ["app.js", "18e716e90d60429a6c72636a986eb917be98b2e1bbf54e149c22ce016c634c1f"],
  ["privacy.html", "30eea7cfd29c54e7545ad03cf1300b712d20afdcd64dba06ef3b65f5109a548f"],
  ["offline.js", "5081bbd6df288dadae445cdc109bcd04b7f2abb565480e498e0f85ead10904c9"],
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
