"""Keeping the website on a computer to use with no internet: docs/sw.js and docs/install.js."""
import hashlib
import json
import re
import shutil
import struct
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SITE = "https://example.test/trawl-dfirkit/"


def listed():
    text = (DOCS / "sw.js").read_text(encoding="utf-8")
    block = text.split("// files: start\n")[1].split("// files: end")[0]
    return dict(json.loads(block.split("const FILES = ")[1].rstrip().rstrip(";")))


class ListTest(unittest.TestCase):
    """That the list is fresh is checked with the other generated files, in test_static_patterns."""

    def test_the_collectors_the_page_offers_are_ones_a_release_has(self):
        offered = set(re.findall(r'releases/latest/download/([^"]+)"', (DOCS / "index.html").read_text(encoding="utf-8")))
        made = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertEqual(offered, {"trawl-collect.exe", "trawl-collect-old-servers.exe", "Collect-Trawl.ps1"})
        for name in offered:
            self.assertIn("/" + name, made)

    def test_covers_everything_the_page_loads(self):
        files = listed()
        page = (DOCS / "index.html").read_text(encoding="utf-8")
        loaded = re.findall(r'<(?:script|link|img)\b[^>]*?\b(?:src|href)="([^"]+)"', page)
        manifest = json.loads((DOCS / "manifest.webmanifest").read_text(encoding="utf-8"))
        loaded += ["index.html", *(icon["src"] for icon in manifest["icons"])]
        # What a script loads by name once the page is up.
        for script in DOCS.glob("*.js"):
            loaded += re.findall(r'el\("script", \{ src: "([^"]+)"', script.read_text(encoding="utf-8"))
        loaded += [p.relative_to(DOCS).as_posix() for p in (DOCS / "licences").iterdir()]
        self.assertEqual(sorted(set(loaded) - set(files)), [])
        self.assertNotIn("sw.js", files)

    def test_hashes_are_of_the_bytes_git_serves(self):
        files = listed()
        for name, hash_ in files.items():
            data = (DOCS / name).read_bytes()
            if not name.endswith(".png"):
                data = data.replace(b"\r\n", b"\n")
            self.assertEqual(hashlib.sha256(data).hexdigest(), hash_, name)

    @unittest.skipUnless(shutil.which("git") and (ROOT / ".git").exists(), "not a git checkout")
    def test_git_keeps_every_text_file_with_lf(self):
        done = subprocess.run(["git", "-C", str(ROOT), "ls-files", "--eol", "--", "docs"], capture_output=True, text=True, check=True)
        for line in done.stdout.splitlines():
            index, name = line.split()[0], line.split("\t")[1]
            self.assertNotIn(index, ("i/crlf", "i/mixed"), name)

    def test_the_size_said_is_about_right(self):
        size = sum((DOCS / name).stat().st_size for name in listed())
        said = int(re.search(r'const ABOUT = "(\d+) MB"', (DOCS / "install.js").read_text(encoding="utf-8"))[1])
        self.assertLess(abs(said - size / 1e6), 1)


class PageTest(unittest.TestCase):
    def test_policy_still_sends_nothing(self):
        page = (DOCS / "index.html").read_text(encoding="utf-8")
        policy = re.search(r'Content-Security-Policy" content="([^"]+)"', page)[1]
        self.assertEqual(dict(part.strip().split(" ", 1) for part in policy.split(";")), {
            "default-src": "'none'", "script-src": "'self'", "style-src": "'self'", "worker-src": "'self' blob:",
            "connect-src": "'none'", "img-src": "'self'", "manifest-src": "'self'", "form-action": "'none'",
            "base-uri": "'none'"})

    def test_nothing_is_registered_before_a_yes(self):
        script = (DOCS / "install.js").read_text(encoding="utf-8")
        self.assertEqual(script.count(".register("), 1)
        self.assertIn('register("sw.js", { updateViaCache: "none" })', script)
        # Only the two buttons that say yes reach it.
        self.assertEqual(len(re.findall(r"\bkeepIt\b", script)), 3)

    def test_manifest_and_icons(self):
        manifest = json.loads((DOCS / "manifest.webmanifest").read_text(encoding="utf-8"))
        self.assertEqual((manifest["short_name"], manifest["display"], manifest["start_url"], manifest["scope"]),
                         ("Trawl", "standalone", "./", "./"))
        self.assertEqual([i.get("purpose", "any") for i in manifest["icons"]], ["any", "any", "maskable"])
        for icon in manifest["icons"]:
            data = (DOCS / icon["src"]).read_bytes()
            self.assertEqual("%dx%d" % struct.unpack(">II", data[16:24]), icon["sizes"])
            at, chunks = 8, set()
            while at < len(data):
                length = struct.unpack(">I", data[at:at + 4])[0]
                chunks.add(data[at + 4:at + 8])
                at += 12 + length
            # No text chunks, which could name a machine or an account.
            self.assertLessEqual(chunks, {b"IHDR", b"IDAT", b"IEND"})


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class WorkerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        done = subprocess.run(["node", str(ROOT / "tests" / "worker_install.js"), str(DOCS / "sw.js")],
                              capture_output=True, text=True, encoding="utf-8", timeout=60)
        if done.returncode:
            raise AssertionError(done.stderr)
        cls.out = json.loads(done.stdout)

    def test_install_keeps_every_file_fetched_past_the_cache(self):
        install = self.out["install"]
        self.assertTrue(install["installed"])
        self.assertEqual(install["afterInstall"]["trawl-dfir-app-new"],
                         [SITE + name for name in ("app.js", "evidence/a.js", "index.html")])
        self.assertEqual({how for _, how in install["fetched"]}, {"no-store"})
        self.assertEqual(sorted(url.split("?")[0] for url, _ in install["fetched"][:3]),
                         [SITE + name for name in ("app.js", "evidence/a.js", "index.html")])

    def test_one_wrong_or_missing_file_fails_the_whole_install(self):
        for name in ("wrong", "missing"):
            self.assertFalse(self.out[name]["installed"], name)
            # Nothing new is kept, and the old copy is as it was.
            self.assertEqual(sorted(self.out[name]["caches"]), ["somebody-else", "trawl-app-theirs", "trawl-dfir-app-old"], name)

    def test_only_its_own_old_caches_are_deleted(self):
        self.assertEqual(self.out["afterActivate"], ["somebody-else", "trawl-app-theirs", "trawl-dfir-app-new"])

    def test_answers_for_listed_files_only(self):
        self.assertEqual(self.out["answered"], {"root": "<p>page</p>", "query": "<p>page</p>", "script": "two"})
        self.assertEqual(self.out["untouched"], [None] * 8)
        self.assertEqual(self.out["fetchedByRequests"], 0)

    def test_does_not_take_over_unasked(self):
        self.assertEqual((self.out["install"]["tookOverAfterInstall"], self.out["tookOverAfterActivate"]), (0, 0))
        self.assertEqual(self.out["messages"], {"said": ["new"], "took": 0, "tookWhenAsked": 1})


if __name__ == "__main__":
    unittest.main()
