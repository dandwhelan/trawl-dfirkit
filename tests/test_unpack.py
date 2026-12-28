"""Archives the browser cannot open by itself: Deflate64 zips, tar, xz, bzip2 and 7z. Everything in them is made up.

docs/unpack.js opens them, so these run it in Node. The bodyfile format, which the server reads too, is at the end.
"""
from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import random
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from backend.readers import clean_path, read_listing
from tests.archives import deflate64, sevenz, sevenz_around

ROOT = Path(__file__).resolve().parent.parent
DAMAGED = "The compressed file is damaged or cut short."


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def samples() -> dict[str, bytes]:
    r = random.Random(5)
    words = [bytes(r.choices(b"abcdefghijklmnop", k=r.randint(2, 9))) for _ in range(400)]
    text, noise = b" ".join(r.choices(words, k=20000)), r.randbytes(70000)
    return {
        "empty": b"", "one byte": b"x", "words": text, "noise": noise,
        "long codes": bytes(min(255, int(r.expovariate(0.08))) for _ in range(60000)),
        "a match longer than Deflate has": bytes(200000),
        "a match further back than Deflate goes": noise[:65000] + r.randbytes(536) + noise[:65000] + b"end",
        "a match of 258": b"abcd" + b"q" * 259 + b"z",
    }


def tar(files: dict[str, bytes], form: int = tarfile.GNU_FORMAT, extra=()) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=form) as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 1700000000
            t.addfile(info, io.BytesIO(data))
        for info in extra:
            t.addfile(info)
    return out.getvalue()


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class UnpackTests(unittest.TestCase):
    def node(self, what: str, data: bytes, limit: int | str = 0, *more: str):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "in"
            path.write_bytes(data)
            done = subprocess.run(["node", str(ROOT / "tests" / "unpack.js"), str(ROOT), what, str(path), str(limit), *more],
                                  capture_output=True, text=True, encoding="utf-8")
        if done.returncode == 3:
            self.skipTest("Node is older than 20")
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_deflate64_gives_back_what_went_in(self):
        for name, data in samples().items():
            for kinds in ("dynamic", "fixed", "stored", "stored dynamic fixed"):
                with self.subTest(name, kinds=kinds):
                    self.assertEqual(set(self.node("inflate64", deflate64(data, kinds), len(data))), {sha(data)})

    def test_damaged_deflate64_is_refused(self):
        data = samples()["words"]
        packed = deflate64(data)
        self.assertEqual(set(self.node("inflate64", packed[:len(packed) // 2], len(data))), {DAMAGED})
        for size in (len(data) - 1, len(data) + 1):
            self.assertEqual(set(self.node("inflate64", packed, size)), {DAMAGED})

    def test_tar_in_every_form(self):
        files = {"uac.log": b"made up\n", "[root]/var/log/" + "long-name/" * 14 + "access_log": b"x" * 1500,
                 "[root]/home/ann/r\u00e9sum\u00e9.txt": b"", "exactly one block": b"y" * 512}
        for form in (tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT):
            for data in (tar(files, form), gzip.compress(tar(files, form))):
                with self.subTest(form=form, zipped=data[:2] == b"\x1f\x8b"):
                    got = self.node("untar", data, 10**6)
                    self.assertFalse(got["short"])
                    self.assertEqual({f["name"]: f["sha"] for f in got["files"]}, {n: sha(d) for n, d in files.items()})
                    self.assertEqual({f["when"] for f in got["files"]}, {"2023-11-14 22:13:20"})

    def test_tar_lists_a_large_file_without_keeping_it(self):
        got = self.node("untar", tar({"big": b"x" * 5000, "small": b"y"}), 100)
        self.assertEqual([(f["name"], f["size"], f["sha"]) for f in got["files"]], [("big", 5000, None), ("small", 1, sha(b"y"))])

    def test_where_localtime_leads_is_kept(self):
        zone, other = tarfile.TarInfo("[root]/etc/localtime"), tarfile.TarInfo("[root]/etc/other")
        zone.type = other.type = tarfile.SYMTYPE
        zone.linkname, other.linkname = "/usr/share/zoneinfo/Europe/Brussels", "/etc/passwd"
        got = self.node("untar", tar({"a": b"one"}, extra=[zone, other]), 100)
        self.assertEqual([("a", sha(b"one")), ("[root]/etc/localtime", sha(b"/usr/share/zoneinfo/Europe/Brussels"))], [(f["name"], f["sha"]) for f in got["files"]])

    def test_tar_links_folders_and_a_name_written_twice(self):
        folder, link, hard = tarfile.TarInfo("etc"), tarfile.TarInfo("etc/link"), tarfile.TarInfo("etc/second name")
        folder.type, link.type, hard.type = tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE
        link.linkname, hard.linkname = "../secret", "etc/passwd"
        data = tar({"etc/passwd": b"one"}, extra=[folder, link, hard])
        got = self.node("untar", data, 100)
        self.assertEqual([(f["name"], f["sha"]) for f in got["files"]], [("etc/passwd", sha(b"one")), ("etc/second name", sha(b"one"))])
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as t:
            for text in (b"old", b"newer"):
                info = tarfile.TarInfo("uac.log")
                info.size = len(text)
                t.addfile(info, io.BytesIO(text))
        self.assertEqual([f["sha"] for f in self.node("untar", out.getvalue(), 100)["files"]], [sha(b"newer")])

    def test_a_tar_cut_short_keeps_what_came_before(self):
        r = random.Random(1)
        whole = tar({"first": b"1", "second": r.randbytes(200000), "third": b"3"})
        for data in (whole[:100000], gzip.compress(whole)[:100000]):
            got = self.node("untar", data, 10**6)
            self.assertTrue(got["short"])
            self.assertEqual([(f["name"], f["sha"]) for f in got["files"]], [("first", sha(b"1")), ("second", None)])

    def test_other_files_are_not_tar(self):
        for data in (b"", b"path\n" * 200, bytes(1024), random.Random(2).randbytes(2048)):
            self.assertFalse(self.node("untar", data, 100)["isTar"])
        self.assertTrue(self.node("untar", tar({"a": b"b"}), 100)["isTar"])

    def test_a_bodyfile_reads_the_same_as_on_the_server(self):
        empty = ("0|/tmp/none|16|-rw-r--r--|48|48|0|1700000000|1700000001|1700000002|0\n",
                 "0|C:/Share/HR/none|42-128-1|r/rrwxrwxrwx|0|0|0|1700000000|1700000001|1700000002|1700000003\n"
                 "0|C:/Share/HR/none gone (deleted)|43-128-1|r/rrwxrwxrwx|0|0|0|1700000000|1700000001|1700000002|1700000003\n")
        for text in (BODY + empty[0], FLS + empty[1]):
            js = []
            for r in self.node("body", text.encode()):
                if not r["again"]:
                    full = clean_path(r["path"])
                    folder, _, name = full.rpartition("\\")
                    if full:
                        js.append((full, "") if r["folder"] else (folder, name, r["size"], r["modified"], r["created"], r["changed"], r["accessed"], r["gone"], r["empty"]))
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "in"
                path.write_bytes(text.encode())
                rows = list(read_listing(path, include_deleted=True)[1])
            self.assertEqual(js, [(e.folder, "") if not e.name else (e.folder, e.name, e.size, e.modified, e.created, e.changed, e.accessed, e.gone, e.empty) for e in rows])
            self.assertEqual([e.name for e in rows if e.empty], ["none"])


def machine_code(n: int) -> bytes:
    """Bytes with many x86 CALLs and JMPs in them, close together and far apart, for the BCJ filter."""
    r, out = random.Random(9), bytearray()
    while len(out) < n:
        out += r.choice((b"\xe8", b"\xe9", b"\x90", b"\x8b\xc0", r.randbytes(1)))
        if r.random() < 0.4:
            out += r.randbytes(3) + r.choice((b"\x00", b"\xff", b"\xe8", b"\x01"))
    return bytes(out[:n])


SEVEN_FILES = {"logs/r\u00e9sum\u00e9 \u65e5.log": b"line one\n" * 900, "logs/auth.log": b"made up sign in\n" * 400,
               "logs/one byte": b"x", "logs/noise.bin": random.Random(4).randbytes(5000)}
PASSWORD = "This 7z has a password. Unpack it with 7-Zip first, then drop the folder or a zip here."


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class NewKindTests(unittest.TestCase):
    node = UnpackTests.node

    def streams(self, what: str, packed: bytes, data: bytes):
        self.assertEqual(set(self.node(what, packed, len(data))), {sha(data)})

    def test_bzip2_gives_back_what_went_in(self):
        for name, data in samples().items():
            for level in (1, 9):
                with self.subTest(name, level=level):
                    self.streams("bunzip", bz2.compress(data, level), data)
        long = samples()["words"] * 3 + bytes(1000000) + b"aaaa" * 70000
        self.streams("bunzip", bz2.compress(long, 1), long)
        self.streams("bunzip", bz2.compress(b"one ") + bz2.compress(b"") + bz2.compress(b"two") + bytes(100), b"one two")

    def test_xz_gives_back_what_went_in(self):
        for name, data in samples().items():
            for check in (lzma.CHECK_NONE, lzma.CHECK_CRC32, lzma.CHECK_CRC64, lzma.CHECK_SHA256):
                with self.subTest(name, check=check):
                    self.streams("unxz", lzma.compress(data, check=check), data)
        long = samples()["words"] * 20  # many chunks, and a dictionary that goes round
        self.streams("unxz", lzma.compress(long, filters=[{"id": lzma.FILTER_LZMA2, "preset": 1, "dict_size": 4096, "lc": 0, "lp": 2, "pb": 0}]), long)
        both = lzma.compress(b"one ") + bytes(8) + lzma.compress(b"two")
        self.streams("unxz", both, b"one two")

    def test_xz_filters(self):
        for data in (machine_code(120000), b"abc", b"\xe8\0\0\0\0", b"\xe8\xe8\xe8\xff\xff\xff\xff" * 30):
            for filters in ([{"id": lzma.FILTER_X86}], [{"id": lzma.FILTER_DELTA, "dist": 4}],
                            [{"id": lzma.FILTER_X86, "start_offset": 4096}, {"id": lzma.FILTER_DELTA, "dist": 256}]):
                with self.subTest(size=len(data), filters=len(filters)):
                    self.streams("unxz", lzma.compress(data, filters=[*filters, {"id": lzma.FILTER_LZMA2, "preset": 2}]), data)

    def seven(self, data: bytes, most: int = 10**8, *names):
        return self.node("sevenzip", data, most, *([json.dumps(names[0])] if names else []))

    def same(self, got: dict, files: dict[str, bytes]):
        self.assertEqual({f["name"]: (f["size"], f["sha"]) for f in got["files"]}, {n: (len(d), sha(d)) for n, d in files.items()})
        self.assertEqual((got["short"], got["why"]), (False, ""))

    def test_a_7z_of_each_method(self):
        for method in ("copy", "lzma", "lzma2", "deflate", "bzip2", "x86", "delta"):
            for packed in (True, False):
                files = {**SEVEN_FILES, "code.exe": machine_code(30000)}
                with self.subTest(method, packed_header=packed):
                    self.same(self.seven(sevenz([(method, files)], packed_header=packed)), files)

    def test_a_7z_with_blocks_folders_and_empty_files(self):
        first = {"a/first": b"1" * 100, "a/second": b"2" * 7000, "a/third": b"3"}
        data = sevenz([("lzma2", first), ("lzma", {"b/fourth": b"4" * 90})], folders=("a", "b"), empty=("a/nothing",))
        got = self.seven(data)
        self.same(got, {**first, "b/fourth": b"4" * 90, "a/nothing": b""})
        self.assertEqual(got["folders"], ["a", "b"])
        self.assertEqual({f["when"] for f in got["files"]}, {"2024-03-01 10:30:15"})
        some = self.seven(data, 10**8, ["a/second"])
        self.assertEqual([f["sha"] is not None for f in some["files"]], [False, True, False, False, False])
        self.assertEqual([f["sha"] is None for f in self.seven(data, 101)["files"]], [False, True, False, True, False])
        nothing = self.seven(data, 10**8, [])
        self.assertEqual((nothing["read"], len(nothing["files"])), (0, 5))
        self.assertEqual(self.seven(sevenz([]))["files"], [])

    def test_a_7z_that_cannot_be_opened_says_why(self):
        more = " Unpack it with 7-Zip first, then drop the folder or a zip here."
        for method, said in (("ppmd", "Part of this 7z is packed with PPMd, which the browser cannot open." + more),
                             ("bcj2", "Part of this 7z is packed with BCJ2, which the browser cannot open." + more), ("aes", PASSWORD)):
            with self.subTest(method):
                alone = sevenz([(method, {"tool.exe": b"made up"})])
                self.assertEqual(self.seven(alone), {"error": said})
                self.assertEqual([(f["name"], f["password"]) for f in self.seven(alone, 10**8, [])["files"]], [("tool.exe", method == "aes")])
                got = self.seven(sevenz([("lzma2", {"a.log": b"made up"}), (method, {"tool.exe": b"made up"})]))
                self.assertEqual([(f["name"], f["sha"]) for f in got["files"]], [("a.log", sha(b"made up")), ("tool.exe", None)])
                self.assertEqual((got["why"], got["short"]), (said, False))

    def test_a_block_that_is_damaged_leaves_the_others(self):
        data = bytearray(sevenz([("copy", {"good": b"g" * 50}), ("copy", {"bad": b"b" * 50, "after": b"a" * 50}), ("copy", {"last": b"l"})]))
        data[data.index(b"b" * 50) + 3] ^= 1
        got = self.seven(bytes(data))
        self.assertEqual([f["sha"] is not None for f in got["files"]], [True, False, False, True])
        self.assertEqual((got["short"], got["why"]), (True, DAMAGED))

    def test_a_dictionary_too_large_is_said(self):
        data = sevenz([("lzma2", {"a": b"made up"})], packed_header=False)
        head = bytearray(data[32 + int.from_bytes(data[12:20], "little"):])
        head[head.index(b"\x21\x21\x01\x08") + 3] = 40
        head[head.index(b"\x0c\x07") + 1:head.index(b"\x0c\x07") + 2] = b"\xf0\xff\xff\xff\x7f"  # and 34 GB to come out
        got = self.seven(sevenz_around(data[32:32 + int.from_bytes(data[12:20], "little")], bytes(head)), 10**10)
        self.assertIn("needs a dictionary of", got.get("error", got.get("why")))

    def test_cut_and_damaged_files_are_refused_quickly(self):
        text = samples()["words"][:30000]
        made = {"bunzip": bz2.compress(text, 1), "unxz": lzma.compress(text + machine_code(3000), filters=[{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_LZMA2}]),
                "sevenzip": sevenz([("lzma2", SEVEN_FILES), ("bzip2", {"b": text[:3000]}), ("x86", {"c": machine_code(3000)}), ("lzma", {"d": text[:2000]})])}
        for how, data in made.items():
            with self.subTest(how):
                got = self.node("sweep", data, how)
                self.assertEqual(got["cut"], [DAMAGED])
                self.assertLessEqual(set(got["changed"]), {DAMAGED, "same"})
                self.assertEqual(got["noise"], [DAMAGED])
                self.assertLess(got["seconds"], 60)

    def test_a_7z_header_that_lies(self):
        said = self.node("headers", sevenz([("lzma2", SEVEN_FILES), ("x86", {"c": b"made up"})], folders=("logs",), empty=("e",), packed_header=False))
        for line in said:
            self.assertRegex(line, "^(read|The compressed file is damaged or cut short\\.|This 7z has a password\\..*|Part of this 7z is packed with .*|"
                             "This file needs a dictionary .*)$")


SEVEN_ZIP = shutil.which("7z") or next((p for p in (r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe") if os.path.exists(p)), None)


@unittest.skipUnless(shutil.which("node") and SEVEN_ZIP, "Node or 7-Zip is not installed")
class RealSevenZipTests(unittest.TestCase):
    """Against archives 7-Zip itself makes."""
    node, seven, same = UnpackTests.node, NewKindTests.seven, NewKindTests.same

    def make(self, files: dict[str, bytes], *options: str) -> bytes:
        with tempfile.TemporaryDirectory() as folder:
            inside = Path(folder) / "in"
            for name, data in files.items():
                (inside / name).parent.mkdir(parents=True, exist_ok=True)
                (inside / name).write_bytes(data)
            subprocess.run([SEVEN_ZIP, "a", str(Path(folder) / "out.7z"), ".", *options], cwd=inside, check=True, capture_output=True)
            return (Path(folder) / "out.7z").read_bytes()

    def test_what_7_zip_makes(self):
        files = {**SEVEN_FILES, "bin/code.exe": machine_code(200000), "empty.txt": b"", "words.txt": samples()["words"]}
        for options in ((), ("-mx=1",), ("-mx=9", "-ms=off"), ("-m0=lzma",), ("-m0=copy",), ("-m0=deflate",), ("-m0=bzip2",), ("-mf=BCJ",),
                        ("-m0=delta:4", "-m1=lzma2"), ("-mhc=off",), ("-mf=off", "-mtm=off")):
            with self.subTest(options=options):
                got = self.seven(self.make(files, *options, *(() if "-mf=BCJ" in options or "-mf=off" in options else ("-mf=off",))))
                self.same(got, files)
                self.assertEqual(set(got["folders"]), {"logs", "bin"})

    def test_what_7_zip_makes_and_is_refused(self):
        files = {"a.log": b"made up\n" * 200}
        self.assertIn("PPMd", self.seven(self.make(files, "-m0=ppmd"))["error"])
        self.assertIn("BCJ2", self.seven(self.make({"a.exe": machine_code(100000)}, "-mf=BCJ2"))["error"])
        self.assertEqual(self.seven(self.make(files, "-pmade-up"))["error"], PASSWORD)
        self.assertEqual(self.seven(self.make(files, "-pmade-up", "-mhe=on"))["error"], PASSWORD)


BODY = (
    "0|/|2|drwxr-xr-x|0|0|4096|1700000000|1700000001|1700000002|0\n"
    "0|/home/ann|11|drwxr-x---|1000|1000|4096|1700000000|1700000001|1700000002|0\n"
    "0|/home/ann/payslip jan.pdf|12|-rw-r--r--|1000|1000|1234|1700000000|1700000001|1700000002|1700000003\n"
    "0|/tmp/one|two;x|13|-rw-r--r--|48|48|10|1700000000|1700000001|1700000002|0\n"
    "0|/tmp/it\\'s \\\\ here|14|-rw-r--r--|48|48|10|0|1700000001|1700000002|0\n"
    "0|/slides' -> /srv/slides|15|lrwxrwxrwx|0|0|11|1700000000|1700000001|1700000002|0\n")
FLS = (
    "0|C:/Share/HR/cv.docx|40-128-1|r/rrwxrwxrwx|0|0|70|1700000000|1700000001|1700000002|1700000003\n"
    "0|C:/Share/HR/cv.docx ($FILE_NAME)|40-48-2|r/rrwxrwxrwx|0|0|90|1600000000|1600000000|1600000000|1600000000\n"
    "0|C:/Share/HR/old payslip.pdf (deleted)|41-128-1|r/rrwxrwxrwx|0|0|80|1700000000|1700000001|1700000002|1700000003\n"
    "0|C:/Share/HR|39-144-1|d/drwxrwxrwx|0|0|0|1700000000|1700000001|1700000002|1700000003\n")


class BodyfileTests(unittest.TestCase):
    def read(self, text: str, **kw):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "in"
            path.write_bytes(text.encode())
            kind, rows = read_listing(path, **kw)
            return kind, list(rows)

    def test_a_linux_bodyfile(self):
        kind, rows = self.read(BODY)
        self.assertEqual(kind, "body")
        self.assertEqual([(r.folder, r.name, r.size) for r in rows], [
            ("home\\ann", "", 0), ("home\\ann", "payslip jan.pdf", 1234), ("tmp", "one|two;x", 10),
            ("tmp", "it's %5C here", 10), ("", "slides", 11)])
        cv = rows[1]
        self.assertEqual((cv.accessed, cv.modified, cv.changed, cv.created),
                         ("2023-11-14 22:13:20", "2023-11-14 22:13:21", "2023-11-14 22:13:22", "2023-11-14 22:13:23"))
        self.assertEqual((rows[2].created, rows[3].accessed), ("", ""))

    def test_a_windows_bodyfile_with_deleted_files(self):
        kind, rows = self.read(FLS)
        self.assertEqual((kind, [(r.folder, r.name, r.size) for r in rows]),
                         ("body", [("C:\\Share\\HR", "cv.docx", 70), ("C:\\Share\\HR", "", 0)]))
        self.assertEqual([(r.name, r.gone) for r in self.read(FLS, include_deleted=True)[1] if r.name],
                         [("cv.docx", False), ("old payslip.pdf", True)])
        self.assertEqual([r.name for r in self.read(FLS, traces=True)[1] if r.gone], ["old payslip.pdf"])

    def test_a_csv_with_bars_is_still_a_csv(self):
        self.assertEqual(self.read("Path|Size|Modified\n/srv/a.txt|5|2024-01-01\n")[0], "csv")


if __name__ == "__main__":
    unittest.main()
