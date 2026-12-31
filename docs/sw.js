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
const VERSION = "afacaa3bf471a7c6b27c18785b46f3e58b0db94d3a71b98634bc701ed67f664d";
const FILES = [
  ["index.html", "e35d10676b4ad581677a612ce7b3876a637500398604541073d85108155ed90a"],
  ["favicon.svg", "fb682c41b451c9f17cc7aada324b56b8ce53512ecac5c3bdafd2ec3bcca4d088"],
  ["icons/maskable-512.png", "11bf25e23d2fca4b3dcf3cecd466c6f05ac5920bf87a2efc33a73a7b88a72b49"],
  ["manifest.webmanifest", "1dd4545eb89c1b9dc82a2e74ccb74f6e4ca19cd5fdc700fb0e3c7192c27fefd6"],
  ["explorer.css", "24356609c2a0814545293ab3020903bb04f7992a0b0b6312433d6ffdb209f5f9"],
  ["toolkit.css", "7ad26f58608e2e23f421ecf0beaee379c519d39e98d3706cc20825ffa75365b0"],
  ["learnview.css", "12e5cdfcd7d7663ab82e2a7f19d0a48bcd3216442de750e4ecd272bc62da0356"],
  ["respondview.css", "42cb4a0c7986bdf05c41de35a9a8eb8402aa2334e99da1a1158bb3384ddbeefa"],
  ["remember.css", "0bb6ffc2a95aa86f912870fb3473104235c18aa801a8a38a765aac324c124923"],
  ["home.css", "045a6709000a44c04f13a1b31baaaf5c7af2715e2c730edc12c69be6388d4ab9"],
  ["preview.css", "035d1a4244bbf497a4d0b4eef587257de38b9cc71d9d46f309b95e00283bbe09"],
  ["install.css", "e59927ad556f00bd778f961d2a4d5a6f7db15a6d95b50dad724b5918d1b71050"],
  ["analyst.css", "aa3a44c1c58855d3f8a9168e47df36d110ba8581489e3611dc48352be1b3f2dd"],
  ["look.js", "51f454cbeae0d56da593404251abd991d9b01d6f8a5c9dc3427358df0e897185"],
  ["patterns.js", "78e6839f1f2ade40c2fe07a6bcee2319ad5dffa54a1910dd69c751c4236d40d8"],
  ["worker.js", "efa970002d0ceea8f9b689c0a6d29e4f65ef210b703b9360237b00f59a433028"],
  ["sigma.js", "3b9243bf05c06b72cea90fbb4b3fe5f1da7be49a41294447f6af8b700ac44a4f"],
  ["packs.js", "1c54a8aea2afd6f14a518d0f7066a5a9297bb8bc70460d9aa7282e0097808283"],
  ["intel.js", "b85cad5842e4c32257f38ab7deb5d6957ee7eee736a03afb2cee297f69a3a270"],
  ["holes.js", "2a8dec5a244e82fbcecade04f404cb56f889d9d705aefe35d4f73830e9fca9c2"],
  ["respond.js", "d2a6bcc6e2176aaaa706a41d03abf2cf564b76fc70a5288a5ae6a20b83b37c78"],
  ["respondview.js", "23bed8795dd911e1c5b099e05f050c7ee55e2d42126c2ec412d09c4762d23094"],
  ["lists.js", "87508e3170d08e76bf291af65a4b37e89a98c62e1b79630beb6f00cc03321170"],
  ["unpack.js", "8a0d6a0baa3278a8279e67e160c1f1b1b4bd59d2f11f20515f2f41218c7eca20"],
  ["targets.js", "74927314662b782f83b4cc54dab9a4644329ee0daa8a9aa99c70ce8a1f1a6742"],
  ["toolkit.js", "36dfb399a35639957678ea2ef8a9665be45d8f933d21c4f4e99d204fb6037130"],
  ["explorer.js", "ebf52129d77ba051ba906136be7ddf45733e37e678d002f16511894cc4ef8783"],
  ["learn.js", "b55b5549c7af8ca840e1d3a18a6fc537eba2196245d35b421a2dd53d5747e002"],
  ["lessons.js", "9e1b3c4cf78be263cbf7ae8042dc00a9e2aa510d9a4dd1f9f4f78385fe61026b"],
  ["learnview.js", "28d2d71873ad0e63fbff17e282d3437a79e0c928d9d0630ee95512703f83ce6f"],
  ["fieldnotes.js", "f1b4a43fcd3b408bbfeeeeae7cecabd69566151e0a3647110cf1a14e30da745e"],
  ["lookup.js", "743173ae864ebff0819907257d50f4d9ce64d7cce36c450841921040c4b500b7"],
  ["hashes.js", "5831b49931deb190c084b31c19fac295f4de9dd54000c1caa576524be34924e4"],
  ["evidence/registry.js", "b7a62f51f1e1e2649ef91a19b2f5105b272e21c01759145983f460b6d64a2996"],
  ["evidence/registry.make.js", "42d9bcbc7442617b26aaa1efd143876fc3795095c664e4a6d92511e7b9120034"],
  ["evidence/evtx.js", "cafe3a2987e5b8856f13c5619f21b9b052ff3638e2ce2fa9abf793f5f7776a04"],
  ["evidence/evtx.make.js", "cf7b13a1fe6d17533a455428e3fbac03196dfa1a9ce545eb202f8d6c5dc93a67"],
  ["evidence/srum.js", "71455414441b4ba265919a8a924acaee9638896357645d60af898df5c54e3a8a"],
  ["evidence/srum.make.js", "96cb07dc1f1d39f022d4098e69cf8f8915fd007d85631958cacf179f6b411d0b"],
  ["evidence/links.js", "4b3d483e9f3fcc7f335b70550417d5324f2393fd5b3bd3eb967016486aeaf2bb"],
  ["evidence/links.make.js", "a4150b36fe9a2a0a53214197a3741d17e7f2397aa3c46f693196596c8f3aa5e6"],
  ["evidence/browser.js", "3a445a02d0dc0265edb1a9f27b0210775da19a18caadd4c02327900614e5aaf3"],
  ["evidence/browser.make.js", "fa6a07199a93754ad5c77474978e8f5aae5d6421cc41b9a78510272ddbe63476"],
  ["evidence/text.js", "4db69863e551f8e25699dc12e51d675fbd53c091aa25a4e7ce94d5cc2863d491"],
  ["evidence/text.make.js", "2df3cc9d6a72c9da22b488729bea2878aed850408a13258b68bd7ead7bc7821d"],
  ["evidence/weblog.js", "b5698c002495a57c678fd62ca00a5d42dde43b2cc9ccff8ae0f27a5bc84290a8"],
  ["evidence/weblog.make.js", "edc2004ecc7b30d1e19397970588dbda412700ab011c3341302ea202d909a5f4"],
  ["evidence/defender.js", "5c139ed91d3c50dc11ede9c59d26226bdfb3741479cc44cbcb059e7dbc46e482"],
  ["evidence/defender.make.js", "93260f90c1d49cbec305e24be6885fff5884e505b15839fa0a2567e6bba5425d"],
  ["evidence/wmi.js", "3444d02e58ab1cdedd99db5a259c7fcd5ee17eaa9e0bb800c7333e6e8a6a0b65"],
  ["evidence/wmi.make.js", "a94a3b5a765eca4b4c3c23559d40fedf3853446e98b3bac2805b1e70f355dd82"],
  ["evidence/linux.js", "621cd9642d5cfd6ba5944457794ae5ef217e964b7eb2d56c93c2aa4d6ef65042"],
  ["evidence/linux.make.js", "1788aa5309cb880536db583dd9b184bf8ff6e8670847605b03a2a0c9bfc85376"],
  ["evidence/cloud.js", "e2c28db99d95b55eab227a7ce72e73e39cf523324a45383b02266b7f1139afda"],
  ["evidence/firewall.js", "e1606fb528cf1363c5ff1215ce64cefcd2a156a335a44ec628523b8a770037cd"],
  ["evidence/device.js", "7f23fd800d0c11fec26756a33b61593b3399a23172b28ce9fc3c6ea97074fd4a"],
  ["evidence/nas.js", "1bd90c34b5b6292d4a7e34112141ec5224011d84940251fa79277170bfcf1b39"],
  ["evidence/antivirus.js", "251169f78bbb7a75c9e4ac22944eb1b88ef106bdfad99dee7abc26a7a26d2add"],
  ["evidence/sensor.js", "f68969335d9bfb55c93ca5a4ef3c2a8061fa0edc15cb2237e36916e0f6de0409"],
  ["evidence/hunt.js", "d21b000cfeecc624a8258957f0abd66423d39f7961794ccaec3bb4b8dd9e9455"],
  ["evidence/anylog.js", "59d481794acf06d8ed10646fd462c22e4f6135833a9223c13e422a62fb060a26"],
  ["sample.js", "d7d88b58eb90292131394d3007dec4b995923d3c73abe0657a2dde9de90116d7"],
  ["analyst.js", "bf767f5d683d6aa3ff823b7d24e0bbc32270a9f7f9d6b69533ec7eb3c8560bf4"],
  ["visuals.js", "f26dc056884b29109b8e2a557d9ac174446116d2dd87740e44ec87dacd76c1f7"],
  ["remember.js", "7be5be0291b33db706c6fa686d858ac5e8ec1883c858a469bb282a0ee2d7e2b7"],
  ["install.js", "497eca09220ad5a8ee77dc4a8ea363956b43ee309963636286eda431f2130487"],
  ["news.js", "bdd4f019058c486cc498c84cd7f9e0f463859da1b0b649ffb36b0a75f9606b25"],
  ["app.js", "e95c58f76d07bccaa476ca2e536f51df1bde5e5b83363ef68b1a4b14c118758a"],
  ["privacy.html", "a79d5d8fadc8351164d25681b05ec0d6753532c5a11e0d58b07a90d8f5c96328"],
  ["offline.js", "03ef7f442107e778fe2a8057ed07c5a5a2540fcb655e0c43b9afb39785e511ad"],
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
