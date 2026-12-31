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
const VERSION = "db3edfcc1d2f7cdeefb184aff55115efba6ec09da92fc6250e7ed1c7e512f75c";
const FILES = [
  ["index.html", "d7f7058a4252281144cd30a89e71bf362f3116172814b38cab4728fee42f6a0f"],
  ["favicon.svg", "fb682c41b451c9f17cc7aada324b56b8ce53512ecac5c3bdafd2ec3bcca4d088"],
  ["icons/maskable-512.png", "11bf25e23d2fca4b3dcf3cecd466c6f05ac5920bf87a2efc33a73a7b88a72b49"],
  ["manifest.webmanifest", "1dd4545eb89c1b9dc82a2e74ccb74f6e4ca19cd5fdc700fb0e3c7192c27fefd6"],
  ["explorer.css", "24356609c2a0814545293ab3020903bb04f7992a0b0b6312433d6ffdb209f5f9"],
  ["toolkit.css", "9c33e853ae42e45597bd23578b66b509a91e1c01e13e81a6b1cc1f0c659e210d"],
  ["learnview.css", "12e5cdfcd7d7663ab82e2a7f19d0a48bcd3216442de750e4ecd272bc62da0356"],
  ["respondview.css", "42cb4a0c7986bdf05c41de35a9a8eb8402aa2334e99da1a1158bb3384ddbeefa"],
  ["remember.css", "0bb6ffc2a95aa86f912870fb3473104235c18aa801a8a38a765aac324c124923"],
  ["home.css", "045a6709000a44c04f13a1b31baaaf5c7af2715e2c730edc12c69be6388d4ab9"],
  ["preview.css", "035d1a4244bbf497a4d0b4eef587257de38b9cc71d9d46f309b95e00283bbe09"],
  ["install.css", "e59927ad556f00bd778f961d2a4d5a6f7db15a6d95b50dad724b5918d1b71050"],
  ["analyst.css", "aa3a44c1c58855d3f8a9168e47df36d110ba8581489e3611dc48352be1b3f2dd"],
  ["look.js", "51f454cbeae0d56da593404251abd991d9b01d6f8a5c9dc3427358df0e897185"],
  ["patterns.js", "78e6839f1f2ade40c2fe07a6bcee2319ad5dffa54a1910dd69c751c4236d40d8"],
  ["worker.js", "4ccce53889645d86d87aa595b412ae7111d041ea9b7bfa701bf6ab4400714989"],
  ["sigma.js", "3b9243bf05c06b72cea90fbb4b3fe5f1da7be49a41294447f6af8b700ac44a4f"],
  ["packs.js", "1c54a8aea2afd6f14a518d0f7066a5a9297bb8bc70460d9aa7282e0097808283"],
  ["intel.js", "b85cad5842e4c32257f38ab7deb5d6957ee7eee736a03afb2cee297f69a3a270"],
  ["holes.js", "2a8dec5a244e82fbcecade04f404cb56f889d9d705aefe35d4f73830e9fca9c2"],
  ["respond.js", "41d5a6d270e0d00729fc59e527ce5cec68561220744ef1412d4552be3a171c88"],
  ["respondview.js", "a64a5ec4fc329d427b7c0699a4ed535b2f5a1e04a55ebef049de54cdb2b8ebdc"],
  ["lists.js", "87508e3170d08e76bf291af65a4b37e89a98c62e1b79630beb6f00cc03321170"],
  ["unpack.js", "8a0d6a0baa3278a8279e67e160c1f1b1b4bd59d2f11f20515f2f41218c7eca20"],
  ["targets.js", "74927314662b782f83b4cc54dab9a4644329ee0daa8a9aa99c70ce8a1f1a6742"],
  ["toolkit.js", "fa594df3547fbe1b74f4ed29bc86387bc07efd8492479b26f66a8efd70c29ba5"],
  ["signmap.js", "f4522b0f9d717520421ed63b52f29c218561cece964982a8a03d3cd47dee1767"],
  ["explorer.js", "91ed0c91e52b58dbe730c931f249e84b34091fce922b30e0d85bd9f5385a7622"],
  ["learn.js", "f350c42c5493fbd07383ec853445b36c45822766b2b8ba13d7f6a4210e818937"],
  ["lessons.js", "9e1b3c4cf78be263cbf7ae8042dc00a9e2aa510d9a4dd1f9f4f78385fe61026b"],
  ["learnview.js", "28daaebf0a943d3fcc49e6a1774f7aab48599d7d0f603e2743e5f1042d6d0152"],
  ["fieldnotes.js", "f1b4a43fcd3b408bbfeeeeae7cecabd69566151e0a3647110cf1a14e30da745e"],
  ["lookup.js", "743173ae864ebff0819907257d50f4d9ce64d7cce36c450841921040c4b500b7"],
  ["hashes.js", "5831b49931deb190c084b31c19fac295f4de9dd54000c1caa576524be34924e4"],
  ["evidence/registry.js", "b7a62f51f1e1e2649ef91a19b2f5105b272e21c01759145983f460b6d64a2996"],
  ["evidence/registry.make.js", "42d9bcbc7442617b26aaa1efd143876fc3795095c664e4a6d92511e7b9120034"],
  ["evidence/evtx.js", "55953ce6e98cac5cd7375c1d611b34c0f6bb31c35151016c77e775b7d0fafa66"],
  ["evidence/evtx.make.js", "f3e4355f7afb7c31eb24400fcd4a19f8318929bdfbcd05fa46cb5992ea3070e6"],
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
  ["evidence/linux.js", "00b3a5fed643ff2a48bc09a0e0cb019eb8bbfd813749b3d085436d81cbb19c92"],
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
  ["news.js", "2a65943492cc3dc13fc75f12fb8b3cf99334cd15653c2736917fd5240c223480"],
  ["app.js", "e95c58f76d07bccaa476ca2e536f51df1bde5e5b83363ef68b1a4b14c118758a"],
  ["privacy.html", "a79d5d8fadc8351164d25681b05ec0d6753532c5a11e0d58b07a90d8f5c96328"],
  ["offline.js", "944678124710214760b49b42b19429d5e2d287ac37e2ed1c332596a0c32de6a9"],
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
