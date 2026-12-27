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
const VERSION = "80d91d9defcd79673c104c89a8fc2862712d345e58807e9bbe9edc5d5506a3e0";
const FILES = [
  ["index.html", "b5e62d00dcacf390fa1e3415dc016cf19ffdb7fbc5250fdacb4d0213b9f2ba98"],
  ["favicon.svg", "fb682c41b451c9f17cc7aada324b56b8ce53512ecac5c3bdafd2ec3bcca4d088"],
  ["icons/maskable-512.png", "11bf25e23d2fca4b3dcf3cecd466c6f05ac5920bf87a2efc33a73a7b88a72b49"],
  ["manifest.webmanifest", "1dd4545eb89c1b9dc82a2e74ccb74f6e4ca19cd5fdc700fb0e3c7192c27fefd6"],
  ["explorer.css", "de52153bcd9d034c127a752d564e59370fdeb03f1b6f4a9a23105085a1b94e10"],
  ["toolkit.css", "4d0f682e4470b6a0b8d21d750d1431b26d3e00f45a0e9192459f139f87566cfa"],
  ["learnview.css", "12e5cdfcd7d7663ab82e2a7f19d0a48bcd3216442de750e4ecd272bc62da0356"],
  ["remember.css", "0bb6ffc2a95aa86f912870fb3473104235c18aa801a8a38a765aac324c124923"],
  ["home.css", "3859e9945934d6950f13ed57b7deb4e76021829171714f742e63bf3f0b6474a5"],
  ["preview.css", "4eff780499e4dfcc80b945e3489b600cb65710de794e514cff8797c8ca6dea48"],
  ["install.css", "e59927ad556f00bd778f961d2a4d5a6f7db15a6d95b50dad724b5918d1b71050"],
  ["analyst.css", "aa3a44c1c58855d3f8a9168e47df36d110ba8581489e3611dc48352be1b3f2dd"],
  ["look.js", "b6e58ce3c20b6df88fed809fe08299015c42b7fac9803d557ccaf783b9f08181"],
  ["patterns.js", "4d7a48200442150709e76eb6139f3cce0091d6b8f734c48c19880acfff201b26"],
  ["worker.js", "86acb31b9b6fdf10304683d805fec7d6286093d7202009f65c089e3d0beb5154"],
  ["sigma.js", "3b9243bf05c06b72cea90fbb4b3fe5f1da7be49a41294447f6af8b700ac44a4f"],
  ["packs.js", "1c54a8aea2afd6f14a518d0f7066a5a9297bb8bc70460d9aa7282e0097808283"],
  ["unpack.js", "8137fe928256ee4912e7d10441e2646151db3808d36ca23db01bfa82a28ed94e"],
  ["visuals.js", "6a8c1dc360f284080fe2c2f563b198cf197228311e9e41faaa82e2846bc49444"],
  ["targets.js", "3b8f625087b738d6ee63cae1b96a91a2336abb3b92a8004be3489b111ec177ee"],
  ["toolkit.js", "465fa37e3ef3326f42e06cc99f9c11188316a76a01541ed803befe931a92a144"],
  ["explorer.js", "b6e7b749d1d5a9dd3d3dd3ac7f97bbb834e9f4416b535c4540ab7bb8e079a12c"],
  ["learn.js", "766a8c13643078087da49b12752b116cc5f6f6b8768ee757afdbf30f8b760dc5"],
  ["lessons.js", "34010c35e9eaed2489a403f5ef4a7e3a9f2ad66db56a5d060fdfad4aed0ac5fa"],
  ["learnview.js", "28d2d71873ad0e63fbff17e282d3437a79e0c928d9d0630ee95512703f83ce6f"],
  ["fieldnotes.js", "f1b4a43fcd3b408bbfeeeeae7cecabd69566151e0a3647110cf1a14e30da745e"],
  ["hashes.js", "5831b49931deb190c084b31c19fac295f4de9dd54000c1caa576524be34924e4"],
  ["evidence/registry.js", "fde0a52fbce60b4500b70061f43d2a61314927a33679bc31d095e3a4b564d272"],
  ["evidence/registry.make.js", "42d9bcbc7442617b26aaa1efd143876fc3795095c664e4a6d92511e7b9120034"],
  ["evidence/evtx.js", "585a37c5f9205f6c1a45c944509f44eab22d573de4f748c8477a6dbcff7c45e9"],
  ["evidence/evtx.make.js", "cf7b13a1fe6d17533a455428e3fbac03196dfa1a9ce545eb202f8d6c5dc93a67"],
  ["evidence/srum.js", "71455414441b4ba265919a8a924acaee9638896357645d60af898df5c54e3a8a"],
  ["evidence/srum.make.js", "96cb07dc1f1d39f022d4098e69cf8f8915fd007d85631958cacf179f6b411d0b"],
  ["evidence/links.js", "4b3d483e9f3fcc7f335b70550417d5324f2393fd5b3bd3eb967016486aeaf2bb"],
  ["evidence/links.make.js", "a4150b36fe9a2a0a53214197a3741d17e7f2397aa3c46f693196596c8f3aa5e6"],
  ["evidence/browser.js", "39b000b09fd4c0320470fda2534de1bed24f05e9dcb1ec65e79f246016a752ab"],
  ["evidence/browser.make.js", "615df3eb2e6915c4eab35758522a9db62055c370d9f41714dcfbfc3a5219ac82"],
  ["evidence/text.js", "64beeaf0e6fd506d23e7953de4599d2f5d9c5164a6e16536f7c7ca08e5f12349"],
  ["evidence/text.make.js", "346c8e4313706ec4b1359feb7412362e7a46233a90924b1258d1e35660a5a9ee"],
  ["evidence/weblog.js", "1966dc79ed3babb189a56f881d369000c831579e89250ec9e2bd01685d3073b9"],
  ["evidence/weblog.make.js", "edc2004ecc7b30d1e19397970588dbda412700ab011c3341302ea202d909a5f4"],
  ["evidence/linux.js", "e3cd952cda9fc1256d31dbb62ba7c101af47c7ba25188b1e45aec8beaface1c6"],
  ["evidence/linux.make.js", "ac4f1f0eb8a25c33e9a960f69b2b1ff28e5fa2ac79e30b881bf421f60133820f"],
  ["sample.js", "203fe014dc5173c6a2ccfc0f1d858e1462eb14d5af56ff5d47c40dded3a95f91"],
  ["remember.js", "e9bd2c4914672048f167d07c7a3d3316f349949b80aae7391d8645e9fde3c50b"],
  ["preview.js", "cbbfc891f1ecbc0aeb8ebaf3cdeb957d672ac83b4ff473cc6e4d09479d8b7088"],
  ["install.js", "372feb13ca0811e777ae4de96ed6e4394a117e22b96405a159c91eb472115e0d"],
  ["news.js", "417c0794a11029c43d6e7e014a47cf59c637ec301457ce098f6207e4eb1bbf04"],
  ["analyst.js", "86990477e05fb6b57a272bc6ce607201a1b5d17a80901662a4d1c47864915c03"],
  ["app.js", "b80d0ff70af71d243e53426fdc4bde26f4562a57abd2ad9024fa875ef4071801"],
  ["privacy.html", "30eea7cfd29c54e7545ad03cf1300b712d20afdcd64dba06ef3b65f5109a548f"],
  ["offline.js", "4553699d5f480c29ea070d34f829dfa4059eea9a728175001d259650490e174b"],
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
