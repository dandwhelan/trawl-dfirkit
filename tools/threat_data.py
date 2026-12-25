#!/usr/bin/env python3
"""Keep Trawl's threat data up to date from the public lists. THREAT-DATA.md says what each list is and its licence.

This fetches nothing. Clone the lists into one folder first (THREAT-DATA.md has the commands), then:

    python3 tools/threat_data.py attack <enterprise-attack.json>
        writes backend/attack.json: the names of the ATT&CK techniques backend/attack.py uses, and nothing else of it.
        It stops if a technique was withdrawn or replaced, and says which number took its place.

    python3 tools/threat_data.py gaps <folder of clones> [--all]
        lists the file names those lists know and Trawl does not, most often named first. A person picks from it: a
        name goes in backend/artefacts.py only if nothing ordinary has it. Nothing is ever added by this script.

The lists are other people's text. They are only read for names and numbers, never run and never copied whole.
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend import artefacts, attack  # noqa: E402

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


def main() -> int:
    ask = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    does = ask.add_subparsers(dest="do", required=True)
    one = does.add_parser("attack", help="write backend/attack.json from MITRE's file")
    one.add_argument("file", type=Path)
    two = does.add_parser("gaps", help="list the file names the public lists know and Trawl does not")
    two.add_argument("folder", type=Path)
    two.add_argument("--all", action="store_true", help="also the names only one list has")
    got = ask.parse_args()
    try:
        if got.do == "attack":
            print(write_attack(got.file))
            return 0
        if not got.folder.is_dir():
            raise Problem(f"{got.folder} is not a folder.")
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
