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
const VERSION = "87b69833bf4a33d8dd90c1abee1b8c2c7808837e8f6c0e59fb7d87f9ecd03e87";
const FILES = [
  ["index.html", "dfdd4e0f587d648d5167f98ac089bf9b83274d50a9ee38839b02919f53f811d6"],
  ["favicon.svg", "fb682c41b451c9f17cc7aada324b56b8ce53512ecac5c3bdafd2ec3bcca4d088"],
  ["icons/maskable-512.png", "11bf25e23d2fca4b3dcf3cecd466c6f05ac5920bf87a2efc33a73a7b88a72b49"],
  ["manifest.webmanifest", "1dd4545eb89c1b9dc82a2e74ccb74f6e4ca19cd5fdc700fb0e3c7192c27fefd6"],
  ["explorer.css", "32a7af76d4aa124762f0d562eb6868878b185340826554be2833fe34ff991674"],
  ["toolkit.css", "4d0f682e4470b6a0b8d21d750d1431b26d3e00f45a0e9192459f139f87566cfa"],
  ["learnview.css", "12e5cdfcd7d7663ab82e2a7f19d0a48bcd3216442de750e4ecd272bc62da0356"],
  ["remember.css", "0bb6ffc2a95aa86f912870fb3473104235c18aa801a8a38a765aac324c124923"],
  ["home.css", "3859e9945934d6950f13ed57b7deb4e76021829171714f742e63bf3f0b6474a5"],
  ["preview.css", "4eff780499e4dfcc80b945e3489b600cb65710de794e514cff8797c8ca6dea48"],
  ["install.css", "e59927ad556f00bd778f961d2a4d5a6f7db15a6d95b50dad724b5918d1b71050"],
  ["analyst.css", "aa3a44c1c58855d3f8a9168e47df36d110ba8581489e3611dc48352be1b3f2dd"],
  ["look.js", "51f454cbeae0d56da593404251abd991d9b01d6f8a5c9dc3427358df0e897185"],
  ["patterns.js", "4bec2b2244e79cc0caeafd4827151a079e344fb92a24bb4bb86d89ed7004c383"],
  ["worker.js", "ef1e0c62f1675baba357f93a24d709f49bc7f78c103459439e9198b599b7e0c3"],
  ["sigma.js", "3b9243bf05c06b72cea90fbb4b3fe5f1da7be49a41294447f6af8b700ac44a4f"],
  ["packs.js", "1c54a8aea2afd6f14a518d0f7066a5a9297bb8bc70460d9aa7282e0097808283"],
  ["unpack.js", "3c41f408065a270045d7964873302a34fb3b380e985f83c47293dd956cd4efbb"],
  ["visuals.js", "6a8c1dc360f284080fe2c2f563b198cf197228311e9e41faaa82e2846bc49444"],
  ["targets.js", "363f67828877fac90bf0e119ee068436655f7aabf045ec4dc8cf0a6ba6a1e4ab"],
  ["toolkit.js", "fe684c6daffdd23565c408525a7ae9a14a27c128026bd9c73d95b4f5a5e989a3"],
  ["explorer.js", "6f959223679f0b316b266c8c3ca087966cec80e5cc24e49ebec05077a1a017e0"],
  ["learn.js", "055adf9a8ea14b505b561bf6eace9c8fcd9c8f6eb190b06ae17e065e303367e7"],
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
  ["evidence/weblog.js", "1fdd350a9be6db7a1f919081580f3163faf6de2d88981612c44032f1ea872d14"],
  ["evidence/weblog.make.js", "edc2004ecc7b30d1e19397970588dbda412700ab011c3341302ea202d909a5f4"],
  ["evidence/defender.js", "5c139ed91d3c50dc11ede9c59d26226bdfb3741479cc44cbcb059e7dbc46e482"],
  ["evidence/defender.make.js", "93260f90c1d49cbec305e24be6885fff5884e505b15839fa0a2567e6bba5425d"],
  ["evidence/wmi.js", "3444d02e58ab1cdedd99db5a259c7fcd5ee17eaa9e0bb800c7333e6e8a6a0b65"],
  ["evidence/wmi.make.js", "a94a3b5a765eca4b4c3c23559d40fedf3853446e98b3bac2805b1e70f355dd82"],
  ["evidence/linux.js", "3400c805c3dab86e0d5ffd8d48d81ce4e451293f8abffc958a601739dbeb6212"],
  ["evidence/linux.make.js", "1788aa5309cb880536db583dd9b184bf8ff6e8670847605b03a2a0c9bfc85376"],
  ["evidence/cloud.js", "9cf25be2a09d1951d4e66d522891486c85c643c982a664171c434e0e28fca5af"],
  ["evidence/firewall.js", "118e63d759f13233bfbae7a791f0304b7cf93b38c2536a1677cba64ebbdaa84e"],
  ["evidence/device.js", "790cf1bfce4ff85bf689b54e1e7e36b2e41e16e6a5c66ce4f308e03e57a64def"],
  ["evidence/nas.js", "dffc334642f5bb6bd25669e46d4ae442a32eb1d9ca0cdc3b445db086d6928fc7"],
  ["evidence/anylog.js", "16bd7977623c51616668351d96d87ea6d20e0f5685a37e593109b39e43728029"],
  ["sample.js", "2e2fe0d44728e7eaaff16b3e93f96e857725b67d46bde631a1a117133171f7d1"],
  ["remember.js", "283b9e1218e4e5234c6e9542795ee5fa41a370b246655eb6159d9b37d99ed705"],
  ["preview.js", "cbbfc891f1ecbc0aeb8ebaf3cdeb957d672ac83b4ff473cc6e4d09479d8b7088"],
  ["install.js", "86f24082a246c3207741efd82bc29b5ab1b0e91efecb84782c7b129491e7b012"],
  ["news.js", "515b1bc1f5048fd9446779c5eb7b9c4239f52c87ac75c082b44caea78e0a69e9"],
  ["analyst.js", "bf767f5d683d6aa3ff823b7d24e0bbc32270a9f7f9d6b69533ec7eb3c8560bf4"],
  ["app.js", "d9b37d2cd5bf0408654895c8fd14f966875c6beaaf663204df7dc1bff70dece6"],
  ["privacy.html", "30eea7cfd29c54e7545ad03cf1300b712d20afdcd64dba06ef3b65f5109a548f"],
  ["offline.js", "877842094fe77e1893cecc4f8957eac162b15a39f1d596d76681e27e2da22b4a"],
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
