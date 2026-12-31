#!/usr/bin/env python3
"""Keep Trawl's threat data up to date from the public lists. THREAT-DATA.md says what each list is and its licence.

This fetches nothing. Clone the lists into one folder first (THREAT-DATA.md has the commands), then:

    python3 tools/threat_data.py attack <enterprise-attack.json>
        writes backend/attack.json: the names of the ATT&CK techniques backend/attack.py uses, and nothing else of it.
        It stops if a technique was withdrawn or replaced, and says which number took its place.

    python3 tools/threat_data.py gaps <folder of clones> [--all]
        lists the file names those lists know and Trawl does not, most often named first. A person picks from it: a
        name goes in backend/artefacts.py only if nothing ordinary has it. Nothing is ever added by this script.

    python3 tools/threat_data.py hashes <folder of clones>
        writes docs/hashes.js from LOLDrivers: a shortened SHA-1 of each weak or harmful driver, and which driver it is.

    python3 tools/threat_data.py holes <CISA's catalogue, .json> <folder of the database's records, one .json each>
        writes docs/holes.js for the programs in backend/holes.py: which versions have each hole, when it was made public
        and since when it is known to be used. With --list it prints the CVE numbers whose records are needed.

The lists are other people's text. They are only read for names and numbers, never run and never copied whole. The
hashes are the one exception: a hash is of no use unless every one is there, and it says nothing but which file it is.
"""

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend import artefacts, attack, holes  # noqa: E402

NOTICE = "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
# The folder a clone makes, the files in it that hold names, and the kinds of name worth having from it.
LISTS = (
    ("LOLRMM", "**/*.y*ml", (".exe", ".msi")),
    ("LOLDrivers", "yaml/*.y*ml", (".sys",)),
    ("Ransomware-Tool-Matrix", "**/*.md", (".exe", ".dll", ".sys", ".ps1", ".bat", ".msi")),
    ("HijackLibs", "yml/**/*.y*ml", (".dll",)),
    ("sigma", "rules*/windows/**/*.yml", (".exe", ".dll", ".sys", ".ps1")),
    ("awesome-lists", "Lists/**/*.csv", (".exe", ".sys", ".ps1")),
)


# A word, the signs of a pattern included, so that "*tool.exe" is not taken for the name "tool.exe"; what a name looks
# like; and a name that is only a hash or a number, which says nothing about the file.
WORD, NAME, NUMBERS = re.compile(r"[\w.+*?$%-]+"), re.compile(r"[a-z0-9][\w.+-]{2,60}"), re.compile(r"[0-9a-f]{8,}\.\w+")


# The drivers, by hash. A SHA-1 is 40 characters, and 16 are kept. That is 64 bits: for a machine with 100,000 files and
# a list of some 2,250 drivers, one machine in 80 billion would have a file that fits by chance.
HASHES, KEPT = ROOT / "docs" / "hashes.js", 16
KINDS = {"malicious": "harmful", "vulnerable driver": "weak", "vulnerable drivers": "weak"}
# LOLDrivers files WinDivert under "malicious", because it can cut security software off from the network. It is also in
# honest network tools that people install, so here it is one that can be misused, not a harmful one.
HONEST = {"windivert.sys"}
SHA1, EMPTY = re.compile(r"[0-9a-f]{40}"), hashlib.sha1(b"").hexdigest()
# "Key: value" in a list's YAML, a name worth keeping, and a name that LOLDrivers made up from the file's own hash.
FIELD, DRIVER, MADE_UP = re.compile(r"([A-Za-z]\w*):(?: +(.*))?"), re.compile(r"[\w.+()-][\w.+() -]{2,59}"), re.compile(r"(?=[0-9a-f]*\d)[0-9a-f]{8,}")


class Problem(Exception):
    """Something is wrong with what was given; the words say what to do."""


def number_of(thing: dict) -> str:
    return next((r["external_id"] for r in thing.get("external_references", []) if r.get("source_name") == "mitre-attack"), "")


def attack_table(bundle: dict, wanted: list[str]) -> dict:
    """The techniques in ``wanted`` from MITRE's file: {number: [name, [stage, ...]]}, and the stages in their order."""
    objects = bundle.get("objects", [])
    version = next((o.get("x_mitre_version") for o in objects if o.get("type") == "x-mitre-collection"), "")
    stages = {o["x_mitre_shortname"]: o for o in objects if o.get("type") == "x-mitre-tactic"}
    matrix = next((o for o in objects if o.get("type") == "x-mitre-matrix" and o.get("tactic_refs")), None)
    if not version or not matrix:
        raise Problem("This is not MITRE's enterprise-attack.json: it has no version or no matrix.")
    techniques = {number_of(o): o for o in objects if o.get("type") == "attack-pattern"}
    by_id = {o["id"]: o for o in objects if o.get("type") == "attack-pattern"}
    instead = {r["source_ref"]: number_of(by_id[r["target_ref"]]) for r in objects
               if r.get("type") == "relationship" and r.get("relationship_type") == "revoked-by" and r.get("target_ref") in by_id}
    wrong, out = [], {}
    for number in wanted:
        one = techniques.get(number)
        if not one:
            wrong.append(f"{number} is not in it")
        elif one.get("revoked") or one.get("x_mitre_deprecated"):
            wrong.append(f"{number} ({one['name']}) was withdrawn" + (f"; use {instead[one['id']]}" if instead.get(one["id"]) else ""))
        else:
            name = one["name"]
            if "." in number:
                name = techniques[number.split(".")[0]]["name"] + ": " + name
            out[number] = [name, [p["phase_name"] for p in one["kill_chain_phases"] if p["kill_chain_name"] == "mitre-attack"]]
    if wrong:
        raise Problem("Change these in backend/attack.py first:\n  " + "\n  ".join(wrong))
    order = [next(s for s in stages.values() if s["id"] == ref) for ref in matrix["tactic_refs"]]
    return {"version": version, "notice": NOTICE, "stages": [[s["x_mitre_shortname"], s["name"]] for s in order], "techniques": out}


def write_attack(path: Path) -> str:
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Problem(f"Could not read {path}: {e}") from None
    table = attack_table(bundle, attack.used())
    rows = ",\n".join(f"    {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}" for k, v in table["techniques"].items())
    head = json.dumps({k: v for k, v in table.items() if k != "techniques"}, ensure_ascii=False, indent=2)
    attack.FILE.write_text(head[:-2] + ',\n  "techniques": {\n' + rows + "\n  }\n}\n", encoding="utf-8", newline="\n")
    return f"ATT&CK {table['version']}: wrote {len(table['techniques'])} techniques to {attack.FILE.relative_to(ROOT)}."


def held() -> set[str]:
    """Every file name a rule already knows, in small letters."""
    return {name for rule in artefacts.RULES for name in rule["names"]}


def gaps(folder: Path) -> tuple[list[str], dict[str, set[str]]]:
    """The lists found in ``folder``, and each file name Trawl does not know with the lists that name it."""
    have, found, named = held(), [], defaultdict(set)
    for name, files, endings in LISTS:
        where = next((d for d in folder.iterdir() if d.is_dir() and d.name.lower() == name.lower()), None)
        if not where:
            continue
        found.append(name)
        for path in where.glob(files):
            if not path.is_file() or path.is_symlink():
                continue
            for one in set(WORD.findall(path.read_text(encoding="utf-8", errors="replace").lower())):
                if one.endswith(endings) and one not in have and NAME.fullmatch(one) and not NUMBERS.fullmatch(one):
                    named[one].add(name)
    return found, named


def value_of(text: str | None) -> str:
    """A YAML value on one line, without its quotes."""
    text = (text or "").strip()
    if len(text) > 1 and text[0] == text[-1] == "'":
        return text[1:-1].replace("''", "'").strip()
    return text[1:-1].strip() if len(text) > 1 and text[0] == text[-1] == '"' else text


def driver_entry(text: str) -> dict:
    """The few fields wanted from one file of LOLDrivers: {category, created, tags, samples}. A sample has its sha1, its
    names, and ``inside``: the SHA-1 in its Authentihash block, which leaves the signature out and so is no file's own.

    Python has no YAML reader of its own, but how far in a line starts says what it belongs to: a sample starts with
    a dash, its own fields are where the word after that dash is, and what is further in belongs to the field above it.
    So the other hashes, such as those of its certificates, are passed by."""
    out, top, dash, own, block = {"category": "", "created": "", "tags": [], "samples": []}, "", -1, -1, ""
    for line in text.splitlines():
        body = line.lstrip(" ")
        depth = len(line) - len(body)
        if not body or body.startswith("#"):
            continue
        item = body.startswith("- ")
        if not depth and not item:
            field = FIELD.fullmatch(body)
            top, block = field[1] if field else top, ""
            if field and top in ("Category", "Created"):
                out[top.lower()] = value_of(field[2])
        elif top == "Tags" and item:
            out["tags"].append(value_of(body[2:]))
        elif top == "KnownVulnerableSamples":
            dash = depth if dash < 0 and item else dash
            if item and depth == dash:
                out["samples"].append({"sha1": "", "names": {}, "inside": ""})
                body = body[2:].lstrip(" ")
                own = depth = len(line) - len(body)
            field = FIELD.fullmatch(body)
            if not field or not out["samples"]:
                continue
            name, value, sample = field[1], value_of(field[2]), out["samples"][-1]
            if depth == own:
                block = name
                if name == "SHA1":
                    sample["sha1"] = value.lower()
                elif name in ("Filename", "OriginalFilename", "InternalName"):
                    sample["names"][name] = value
            elif depth > own and block == "Authentihash" and name == "SHA1":
                sample["inside"] = value.lower()
    return out


def bare(name: str) -> str:
    """A driver's name without its ending and signs. ``bareName`` in docs/worker.js does the same."""
    return re.sub(r"[^a-z0-9]", "", re.sub(r"\.\w{1,5}$", "", name.lower()))


def driver_names(sample: dict, tags: list[str]) -> list[str]:
    """What a driver is called, the best name first. Left out are names made up from a hash, products, which have a space
    and no ending, and a name that only adds to one before it, as cpuz141.sys does to cpuz.sys: the worker takes those for the same."""
    own, kept, low = [sample["names"].get(k, "") for k in ("Filename", "OriginalFilename", "InternalName")], [], {t.lower() for t in tags}
    for name in [n for n in own if n.lower() in low] + tags[:1] + own + tags[1:]:
        name = " ".join(name.split())
        if name and "." not in name and " " not in name:
            name += ".sys"
        if "." not in name or not DRIVER.fullmatch(name) or not name.isascii() or MADE_UP.search(name.lower()) or not bare(name):
            continue
        if not any(bare(name) == bare(k) or (len(bare(k)) > 3 and bare(name).startswith(bare(k))) for k in kept):
            kept.append(name)
    return kept


def driver_hashes(folder: Path) -> dict:
    """Every driver in the clone of LOLDrivers in ``folder``: {date, harmful, weak, passed, without}. Harmful and weak are
    {"name|other name": [start of a SHA-1, ...]}, passed is how many were left out for being the other kind of hash,
    and without is how many the list gives no SHA-1 for."""
    where = next((d for d in sorted(folder.iterdir()) if d.is_dir() and d.name.lower() == "loldrivers"), None)
    if not where:
        raise Problem(f"LOLDrivers is not in {folder}. Clone it there first: THREAT-DATA.md has the commands.")
    files = sorted(p for p in where.glob("yaml/*.y*ml") if p.is_file() and not p.is_symlink())
    known, inside, dates, without = {}, set(), [], 0
    for path in files:
        entry = driver_entry(path.read_text(encoding="utf-8", errors="replace"))
        kind = KINDS.get(entry["category"].lower())
        if entry["samples"] and not kind:
            raise Problem(f"{path.name} has the category \"{entry['category'][:60]}\", which is new. Say in KINDS in tools/threat_data.py if it is harmful or weak.")
        if re.fullmatch(r"\d{4}-\d\d-\d\d", entry["created"]):
            dates.append(entry["created"])
        if kind == "harmful" and entry["tags"] and entry["tags"][0].lower() in HONEST:
            kind = "weak"
        for sample in entry["samples"]:
            inside.add(sample["inside"])
            without += not sample["sha1"]
            if SHA1.fullmatch(sample["sha1"]) and sample["sha1"] != EMPTY:
                one = known.setdefault(sample["sha1"], {"kind": kind, "names": []})
                one["kind"] = "harmful" if "harmful" in (kind, one["kind"]) else "weak"
                one["names"] += [n for n in driver_names(sample, entry["tags"]) if n.lower() not in {m.lower() for m in one["names"]}]
    # Some entries give an Authentihash as if it were the file's own. No file has it, so it would only be in the way.
    passed = [h for h in known if h in inside]
    out = {"date": max(dates, default=""), "harmful": defaultdict(list), "weak": defaultdict(list), "passed": len(passed), "without": without}
    for sha1 in sorted(set(known) - set(passed)):
        out[known[sha1]["kind"]]["|".join(known[sha1]["names"])].append(sha1[:KEPT])
    if not out["harmful"] or not out["weak"]:
        raise Problem(f"No drivers could be read from {where}{'' if files else ', which has no yaml files'}. The list may be laid out in a new way: see driver_entry in tools/threat_data.py.")
    return out


def write_hashes(folder: Path, file: Path = HASHES) -> str:
    got = driver_hashes(folder)
    harmful, weak = (sum(map(len, got[k].values())) for k in ("harmful", "weak"))
    text = (f"// Generated by tools/threat_data.py hashes: change that and run it again, not this file.\n"
            f"// From the LOLDrivers project, https://github.com/magicsword-io/LOLDrivers, licence Apache-2.0 (licences/apache-2.0.txt).\n"
            f"// Taken from it: the first {KEPT} characters of each driver's SHA-1 and what the driver is called, and nothing else.\n"
            f"// {harmful + weak:,} drivers, {harmful:,} harmful and {weak:,} weak. The newest entry in the list is from {got['date'] or 'a day it does not give'}.\n"
            f'"use strict";\nwindow.TRAWL_HASHES = {{ list: "LOLDrivers", date: {json.dumps(got["date"])}, kept: {KEPT}')
    for kind in ("harmful", "weak"):
        rows = sorted(got[kind].items(), key=lambda r: (r[0].lower(), r[0]))
        text += f",\n {kind}: {{\n" + ",\n".join(f'  {json.dumps(names)}: "{" ".join(hashes)}"' for names, hashes in rows) + "\n }"
    file.write_text(text + " };\n", encoding="utf-8", newline="\n")
    return (f"LOLDrivers: wrote {harmful:,} harmful and {weak:,} weak drivers to {file.name}. "
            f"Left out {got['passed']} that are not the hash of a whole file. The list gives no SHA-1 for {got['without']}.")


# What is written for one hole: the versions, the day it was made public, the day CISA added it, and whether ransomware used it.
HOLES = ROOT / "docs" / "holes.js"


def hole_versions(record: dict, products: tuple[str, ...]) -> list[list]:
    """The versions with the hole, as [from, before] or [from, last, 1], from one record of the database."""
    out = []
    for setup in record.get("configurations", []):
        for node in setup.get("nodes", []):
            for one in node.get("cpeMatch", []):
                part = re.split(r"(?<!\\):", one["criteria"])
                if not one.get("vulnerable") or part[2] != "a" or part[4] not in products:
                    continue
                start = one.get("versionStartIncluding") or one.get("versionStartExcluding") or ""
                if one.get("versionEndExcluding"):
                    out.append([start, one["versionEndExcluding"]])
                elif one.get("versionEndIncluding"):
                    out.append([start, one["versionEndIncluding"], 1])
                elif part[5] not in ("*", "-") and part[6] in ("*", "-"):
                    out.append([part[5], part[5], 1])
    numbers = lambda text: [int(n) for n in re.findall(r"\d+", text)]  # noqa: E731
    return sorted((r for i, r in enumerate(out) if r not in out[:i]), key=lambda r: (numbers(r[0]), numbers(r[1])))


def holes_table(catalogue: dict, folder: Path) -> dict:
    known = {v.get("cveID"): v for v in catalogue.get("vulnerabilities", [])}
    if not known or not catalogue.get("catalogVersion"):
        raise Problem("This is not CISA's catalogue of holes known to be used: it has no version or no list.")
    wrong, programs = [], []
    for ident, name, how, pattern, products, rows in holes.PROGRAMS:
        out = []
        for number, what, *own in rows:
            path, entry = folder / f"{number}.json", known.get(number)
            if not entry:
                wrong.append(f"{number} ({name}) is not in CISA's catalogue")
                continue
            try:
                record = json.loads(path.read_text(encoding="utf-8"))["vulnerabilities"][0]["cve"]
            except (OSError, ValueError, KeyError, IndexError):
                wrong.append(f"{path.name} is missing or no record of the database")
                continue
            versions = [[a, b, *([1] if last else [])] for a, b, *last in own[0]] if own else hole_versions(record, products)
            if not versions:
                wrong.append(f"{number} ({name}) has no versions under {' or '.join(products)}")
            out.append([number, what, versions, record["published"][:10], entry["dateAdded"], 1 if entry.get("knownRansomwareCampaignUse") == "Known" else 0])
        programs.append([ident, name, how, pattern, out])
    if wrong:
        raise Problem("Nothing was written:\n  " + "\n  ".join(wrong))
    return {"version": catalogue["catalogVersion"], "date": str(catalogue.get("dateReleased", ""))[:10], "programs": programs}


def write_holes(file: Path, folder: Path, to: Path = HOLES) -> str:
    try:
        catalogue = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Problem(f"Could not read {file}: {e}") from None
    got = holes_table(catalogue, folder)
    line = lambda x: json.dumps(x, ensure_ascii=False, separators=(", ", ": "))  # noqa: E731
    rows = ",\n".join(f"  [{line(i)}, {line(n)}, {line(h)}, {line(p)}, [\n" + ",\n".join("    " + line(r) for r in some) + "]]" for i, n, h, p, some in got["programs"])
    total = len(holes.used())
    to.write_text(
        "// Generated by tools/threat_data.py holes: change backend/holes.py and run it again, not this file.\n"
        "// Which holes are used by attackers, since when, and whether by ransomware: CISA's Known Exploited Vulnerabilities catalogue,\n"
        f"// version {got['version']}, public domain (CC0 1.0). Which versions have each: the National Vulnerability Database. This product uses the\n"
        "// NVD API but is not endorsed or certified by the NVD. The programs were picked by hand, and what each hole does is in our own words.\n"
        "// A program: [id, name, how, the name Windows shows, holes]. A hole: [CVE, what it does, [[from, before] or [from, last, 1]], made public,\n"
        "// known to be used, 1 when ransomware used it].\n"
        f'"use strict";\nwindow.TRAWL_HOLES = {{ version: {line(got["version"])}, date: {line(got["date"])}, programs: [\n{rows}\n] }};\n',
        encoding="utf-8", newline="\n")
    return f"CISA's catalogue {got['version']}: wrote {total} holes of {len(got['programs'])} programs to {to.name}."


def main() -> int:
    ask = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    does = ask.add_subparsers(dest="do", required=True)
    one = does.add_parser("attack", help="write backend/attack.json from MITRE's file")
    one.add_argument("file", type=Path)
    two = does.add_parser("gaps", help="list the file names the public lists know and Trawl does not")
    two.add_argument("folder", type=Path)
    two.add_argument("--all", action="store_true", help="also the names only one list has")
    three = does.add_parser("hashes", help="write docs/hashes.js from LOLDrivers")
    three.add_argument("folder", type=Path)
    four = does.add_parser("holes", help="write docs/holes.js from CISA's catalogue and the NVD's records")
    four.add_argument("file", type=Path, nargs="?")
    four.add_argument("folder", type=Path, nargs="?")
    four.add_argument("--list", action="store_true", help="print the CVE numbers whose records are needed")
    got = ask.parse_args()
    try:
        if got.do == "attack":
            print(write_attack(got.file))
            return 0
        if got.do == "holes":
            if got.list:
                print("\n".join(holes.used()))
                return 0
            if not got.file or not got.folder:
                raise Problem("Give CISA's catalogue and the folder with the database's records. --list says which records.")
            print(write_holes(got.file, got.folder))
            return 0
        if not got.folder.is_dir():
            raise Problem(f"{got.folder} is not a folder.")
        if got.do == "hashes":
            print(write_hashes(got.folder))
            return 0
        found, named = gaps(got.folder)
        if not found:
            raise Problem(f"None of the lists are in {got.folder}. Clone them there first: THREAT-DATA.md has the commands.")
        rows = sorted(((len(by), name, by) for name, by in named.items() if got.all or len(by) > 1), key=lambda r: (-r[0], r[1]))
        print(f"Read {', '.join(found)}. {len(rows)} names Trawl does not have" + ("" if got.all else " that two lists or more do") + ":")
        for _, name, by in rows:
            print(f"  {name}  ({', '.join(sorted(by))})")
        return 0
    except Problem as e:
        print(e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
