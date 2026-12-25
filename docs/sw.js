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
const VERSION = "0f24af011ceb31a382973cc5ee6ff129b86f75af260871f4cd7701493fc61403";
const FILES = [
  ["index.html", "b9c0b15dc246ab0ea2dbce279965a9d15139dcbe9b7b09358c4c46bec3b1bad6"],
  ["favicon.svg", "fb682c41b451c9f17cc7aada324b56b8ce53512ecac5c3bdafd2ec3bcca4d088"],
  ["icons/maskable-512.png", "11bf25e23d2fca4b3dcf3cecd466c6f05ac5920bf87a2efc33a73a7b88a72b49"],
  ["manifest.webmanifest", "1dd4545eb89c1b9dc82a2e74ccb74f6e4ca19cd5fdc700fb0e3c7192c27fefd6"],
  ["explorer.css", "887babac841dc38b058fc47cb27c862e5860d7f4d54ee7cf3935a090b161c71b"],
  ["toolkit.css", "d652aae4169c7f2295f537a02ba83898768c70e91552d9ecb589a577fa746012"],
  ["remember.css", "0bb6ffc2a95aa86f912870fb3473104235c18aa801a8a38a765aac324c124923"],
  ["preview.css", "0a934d0d04b2994b65fd1797a7be42ce115258e2d7bbc541f2533581bc8cd3f8"],
  ["install.css", "af9b620b934f6834892840b35e9759608c1f72a16bc33cb159f58cf2349b6501"],
  ["look.js", "b6e58ce3c20b6df88fed809fe08299015c42b7fac9803d557ccaf783b9f08181"],
  ["patterns.js", "a69d2caf6d3161f03b5abbc8347c0699b7b8518a10c955431fdd6901d0cb1154"],
  ["worker.js", "eb1f487243451f3edb5d2c0e5e8ff69d130f43e0931abbb061f8767a3ce5ebf0"],
  ["unpack.js", "8137fe928256ee4912e7d10441e2646151db3808d36ca23db01bfa82a28ed94e"],
  ["visuals.js", "ab4bb498dffd93f3dc3ac96207f04fb5bbef5a5f73bc6e938ae2e8a188314552"],
  ["targets.js", "639f9d7f27a300cdcc71c53e94c65fd999ac1cd7680c70ebf7e44878495e9079"],
  ["toolkit.js", "b1b056bbfc818b3328b51106c26e60a8a37af113172bb417a7cc958fed286aff"],
  ["explorer.js", "81d46356d7ecee5459d4189d87ce84c5c9135dca2dd36a4e385caffb0c4fd16a"],
  ["learn.js", "3829ec36a428efec3a106b55575be86c4edcf0aedd3fed7e12e3a24a9dbaf33e"],
  ["fieldnotes.js", "f1b4a43fcd3b408bbfeeeeae7cecabd69566151e0a3647110cf1a14e30da745e"],
  ["hashes.js", "5831b49931deb190c084b31c19fac295f4de9dd54000c1caa576524be34924e4"],
  ["evidence/registry.js", "3a399bc6172230087be1ccd1307accf196b84fba003750556be31b523eb8815b"],
  ["evidence/registry.make.js", "42d9bcbc7442617b26aaa1efd143876fc3795095c664e4a6d92511e7b9120034"],
  ["evidence/evtx.js", "b5cf573af5a41e8de1678041ae4ef1e3b1ca065c17281300c1b001709757fc76"],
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
  ["evidence/linux.js", "6aff35b1fc7c14c6a4f6c15489b93fe9a69f861283b3e0340156fa2863592983"],
  ["evidence/linux.make.js", "ac4f1f0eb8a25c33e9a960f69b2b1ff28e5fa2ac79e30b881bf421f60133820f"],
  ["sample.js", "49f322952a788ff01b5dde15451ee4b24e555f7cf2ca15205fc73a9b376f088e"],
  ["remember.js", "9b2e3dd8a24e9089cbb95657b69b188158595fe40ed947813ce1a2b769c12381"],
  ["preview.js", "f16e47ced754473d656b9ba6b4b89aaf6a7f5ce6a687e98fad7d077378c5c0ec"],
  ["install.js", "7dfd53e4a43f74478c24fcefc31b7fad0bd6faf2042c398e1260eb22bfe4cd1b"],
  ["app.js", "e0793f218e5fbc2ba4d843e3fb689eb137d6c73e7ddfac1653a2d701700202a3"],
  ["offline.js", "9eea4022b63a879645240a323ecfc42ed5aee372668eee0dc4117d67fc7b79f0"],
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
