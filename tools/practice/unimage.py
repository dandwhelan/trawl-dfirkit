"""Copies the records Trawl reads out of a practice disk image (.E01), as the collector would on the machine itself.

    pip install pytsk3 libewf-python
    python tools/practice/unimage.py <image.E01> <new folder>

It only reads the image and runs nothing that is in it. The places are those of collector/targets.json, without the ones the
collector asks about first. The other parts of the image (.E02 and so on) have to be beside the first.
"""
import json
import os
import re
import sys
from pathlib import Path

import pyewf
import pytsk3

if len(sys.argv) != 3:
    sys.exit(__doc__)
targets, out, images = Path(__file__).resolve().parents[2] / "collector" / "targets.json", Path(sys.argv[2]), pyewf.glob(sys.argv[1])
if out.exists():
    sys.exit(f"{out} is already there. Give a new folder.")


class Img(pytsk3.Img_Info):
    def __init__(self, h): self.h = h; super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)
    def read(self, off, n): self.h.seek(off); return self.h.read(n)
    def get_size(self): return self.h.get_media_size()
h = pyewf.handle(); h.open(images); img = Img(h)
best = None
try: parts = [(p.start, p.len, p.desc) for p in pytsk3.Volume_Info(img)]
except OSError: parts = [(0, 0, b"whole")]
for start, n, desc in parts:
    print(start, n, desc)
    try: fs = pytsk3.FS_Info(img, offset=start * 512); fs.open("/Windows/System32")
    except OSError: continue
    if best is None or n > best[1]: best = (fs, n)
if best is None:
    sys.exit("No Windows was found in this image. A drive locked with BitLocker cannot be read.")
fs = best[0]
MOST = 1 << 30
kept, long = 0, []
def name(e): return e.info.name.name.decode("utf-8", "replace")
cache = {}
def ls(folder):
    if folder not in cache:
        try: cache[folder] = [(name(e), e) for e in fs.open_dir(path="/" + folder) if name(e) not in (".", "..") and e.info.meta and e.info.name.flags == pytsk3.TSK_FS_NAME_FLAG_ALLOC]
        except OSError: cache[folder] = []
    return cache[folder]
isdir = lambda e: e.info.meta.type == pytsk3.TSK_FS_META_TYPE_DIR
isfile = lambda e: e.info.meta.type == pytsk3.TSK_FS_META_TYPE_REG
def find(folder, parts, depth=0):
    if not parts: return
    head, rest = parts[0], parts[1:]
    if head == "**":
        for n, e in ls(folder):
            p = f"{folder}/{n}".strip("/")
            if isfile(e): yield p, e
            elif isdir(e) and depth < 8: yield from find(p, parts, depth + 1)
        return
    want = re.compile("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in head) + r"\Z", re.I)
    for n, e in ls(folder):
        if not want.match(n): continue
        p = f"{folder}/{n}".strip("/")
        if rest:
            if isdir(e): yield from find(p, rest, depth)
        elif isfile(e): yield p, e
done = set()
def save(p, f, size, attr=None, skip=0):
    global kept
    safe = "/".join(re.sub(r'[\x00-\x1f<>:"|?*\\]|[. ]$', "_", x) for x in p.split("/") if x)
    to = out / "C" / safe; to.parent.mkdir(parents=True, exist_ok=True)
    with open(to, "wb") as w:
        at = skip
        while at < size:
            try: b = f.read_random(at, min(1 << 20, size - at), *(attr or ()))
            except OSError as x: long.append((p, str(x)[:80])); break
            if not b: break
            w.write(b); at += len(b)
    m = f.info.meta
    if m and m.mtime: os.utime(to, (m.mtime, m.mtime))
    kept += 1
for g in json.load(open(targets, encoding="utf-8")):
    for i in g["items"]:
        if i.get("switch") in ("-content", "-secrets", "-screens"): continue
        for w in i["where"]:
            if not w.startswith("C:\\") or "$UsnJrnl" in w: continue
            for p, e in find("", w[3:].split("\\")):
                if p.lower() in done or p.lower().endswith("config/security"): continue
                done.add(p.lower()); size = e.info.meta.size
                if size > MOST: long.append((p, f"{size} bytes: too large")); continue
                try: save(p, fs.open_meta(e.info.meta.addr), size)
                except OSError as x: long.append((p, str(x)[:80]))
m = fs.open_meta(0); save("$MFT", m, m.info.meta.size)
try:
    j = fs.open("/$Extend/$UsnJrnl")
    for a in j:
        if a.info.name == b"$J":
            start = next((r.offset * fs.info.block_size for r in a if not int(r.flags) & 2), 0)
            print("journal", a.info.size, "from", start); save("$Extend/$J", j, a.info.size, (pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA, a.info.id), start)
except OSError as x: print("no journal", x)
print("kept", kept, "files; not kept:", len(long)); [print("  ", *x) for x in long[:40]]
