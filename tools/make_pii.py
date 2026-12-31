#!/usr/bin/env python3
"""Write the files Trawl PII Check shares with this kit.

    python tools/make_pii.py <folder of trawlpiicheck>          # write them there
    python tools/make_pii.py <folder of trawlpiicheck> --check  # exit 1 if any differs

Trawl PII Check is the file browser on its own: the same listing readers, the
same personal data rules and the same pages, without Investigate, Evidence, the
Toolkit, the Report and the collector. Both are written here, once. This script
takes the forensic parts out and writes the rest into the other repository, so
a fix to the file browser or a new country is made here and copied across.

The parts only the kit has are marked where they stand:

    // [kit             from here
    // kit]             to here: lines left out ("# [kit" in Python, "/* [kit */" in CSS, "<!-- [kit -->" in HTML)
    x /*[kit*/ + y /*kit]*/      the same, inside a line
    // pii: code        a line only the other one has, written there without "// pii: " ("/* pii: code */" in CSS)

A mark does not go inside another. FILES says which files are shared. Everything
else over there (the README, CLAUDE.md, docs/index.html) is its own and is
never touched. Its generated files are made by its own tools/build_static.py,
which this runs at the end.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Shared files, as patterns from the top of the repository. Generated copies are not here.
FILES = (
    "app.py", "dev.py", "import_listing.py", "backend/*.py",
    "web/explorer.js", "web/explorer.css", "web/visuals.js", "web/look.js", "web/review.js", "web/review.html",
    "docs/worker.js", "docs/app.js", "docs/remember.js", "docs/remember.css", "docs/sample.js", "docs/unpack.js",
    "frontend/src/**/*.ts", "frontend/src/**/*.tsx", "frontend/src/index.css",
    "tools/build_static.py", "tools/Get-FileListing.ps1", "tools/offline/*",
    "tests/*.py", "tests/*.js", "data/examples/*",
)
# What only the kit has. Any of these found over there is deleted, if git has it: a file git does not know is
# somebody's own, such as a collection left in collector/, and is never touched.
KIT_ONLY = (
    "backend/artefacts.py", "backend/attack.*", "backend/threat_lists.py", "backend/remote.py", "tests/test_threat_lists.py", "tests/worker_lists.js", "frontend/src/components/ThreatLists.tsx", "tools/threat_data.py", "tests/test_attack*.py", "tests/worker_layer.js", "collector/**/*", "docs/evidence/*", "docs/targets.js", "docs/toolkit.*", "docs/learn.js", "docs/lessons.js", "docs/learnview.*", "tests/test_lessons.py", "tests/worker_lessons.js", "docs/fieldnotes.js", "docs/hashes.js", "docs/licences/*", "tools/field_notes.py", "docs/preview.*", "docs/home.css", "docs/privacy.html",
    "docs/sw.js", "docs/news.js", "docs/lookup.js", "tests/test_news.py", "docs/analyst.*", "tests/test_analyst_page.py", "tests/worker_analyst.js", "docs/install.*", "docs/manifest.webmanifest", "docs/icons/*", "tests/test_install.py", "tests/worker_install.js", "tests/test_start_page.py",
    "web/toolkit.*", "web/learn.js", "frontend/public/toolkit.*", "frontend/public/learn.js",
    "tests/data/**/*", "tests/evidence_*.js", "tests/test_evidence*.py", "tests/test_artefacts.py", "tests/test_choices.py", "tests/test_ordinary.py", "tests/test_open_archives.py",
    "analyst.py", "backend/analyst.py", "backend/local_ai.py", "backend/ai_models.json", "tests/test_analyst.py", "tests/test_local_ai.py",
    "setup_ai.py", "backend/setup_ai.py", "backend/local_models.json", "install-trawl-ai.sh", "Install-TrawlAI.ps1", "tests/test_setup_ai.py",
    "docs/intel.js", "docs/holes.js", "docs/lists.js", "docs/respond.js", "docs/respondview.*", "backend/holes.py", "tests/test_holes.py", "tests/worker_holes.js", "tests/test_intel.py", "tests/intel.js", "tests/test_respond.py", "tests/worker_respond.js",
    "docs/signmap.js", "tests/test_sign_map.py", "tests/worker_signmap.js", "tests/test_log_names.py", "tests/worker_lognames.js",
    "docs/sigma.js", "docs/packs.js", "tests/test_sigma.py", "tests/sigma.js", "tests/test_sigma_page.py", "tests/worker_sigma.js",
    "tests/test_toolkit.py", "tests/test_stories.py", "tests/stories.json", "tests/worker_stories.js", "tests/test_field_notes.py", "tests/test_remote.py", "tests/worker_remote.js", "tests/test_ai_export.py", "tests/test_collector_places.py", "tests/worker_ai.js", "tests/test_signs.py", "tests/worker_signs.js", "tests/test_accounts.py", "tests/worker_accounts.js", "tests/test_quick_ways.py", "tests/worker_quick.js", "tests/explorer_reads.js", "tests/test_still.py", "tests/worker_still.js", "tests/worker_choices.js", "tests/worker_evidence.js", "tests/worker_findings.js", "tests/worker_ordinary.js",
    "tests/worker_toolkit.js", "tests/test_views.py", "tests/test_driver_hashes.py", "tests/worker_drivers.js", "tests/test_make_pii.py", "tools/evidence/*", "tools/make_pii.py", "tools/ai_test/*", "tools/practice/*", "tests/test_ai_test.py", "tests/test_practice_counts.py",
    "tests/test_evtx_rules.py", "tests/test_first_look.py", "tests/test_hidden_traces.py", "tests/registry_notice.js", "tests/test_report_signs.py", "tests/worker_events.js", "tests/test_other_logs.py", "tests/worker_other.js",
)
# Both sites have the same address, so each keeps its things in the browser under names of its own.
NAMES = (("trawl-dfir-", "trawl-"), ('"trawl-dfir"', '"trawl"'),
         ("trawl-dfirkit/blob/main/tools/", "trawlpiicheck/blob/main/tools/"))

_OPEN = re.compile(r"^\s*(?://|#|/\*|<!--) \[kit(?: \*/| -->)?$")
_CLOSE = re.compile(r"^\s*(?://|#|/\*|<!--) kit\](?: \*/| -->)?$")
# The space before a part inside a line goes with it, unless a word or a bracket follows that needs it.
_INSIDE = re.compile(r"( ?)/\*\[kit\*/.*?/\*kit\]\*/(?=([\s,;)\]}]|$)?)")
_OTHER = re.compile(r"^(\s*)(?:(?://|#) pii: ?(.*)|/\* pii: ?(.*) \*/)$")
_LEFT = re.compile(r"\[kit|kit\]|(?://|#|/\*) pii:")


class MarkError(Exception):
    """A mark that does not make a pair."""


def without_kit(text: str, name: str = "") -> str:
    """``text`` as Trawl PII Check has it."""
    out, since = [], 0
    for number, line in enumerate(text.split("\n"), 1):
        if _OPEN.match(line):
            if since:
                raise MarkError(f"{name}:{number}: a part marked for the kit starts inside the one from line {since}.")
            since = number
        elif _CLOSE.match(line):
            if not since:
                raise MarkError(f"{name}:{number}: a part marked for the kit ends here and never started.")
            since = 0
        elif not since:
            other = _OTHER.match(line)
            line = other[1] + (other[2] or other[3] or "") if other else _INSIDE.sub(lambda m: m[1] if m[2] is None else "", line)
            if _LEFT.search(line):
                raise MarkError(f"{name}:{number}: this mark is not one tools/make_pii.py knows.")
            out.append(line)
    if since:
        raise MarkError(f"{name}:{since}: a part marked for the kit starts here and never ends.")
    made = "\n".join(out)
    for ours, theirs in NAMES:
        made = made.replace(ours, theirs)
    return made


def _named(root: Path, patterns: tuple[str, ...]) -> set[str]:
    return {p.relative_to(root).as_posix() for pattern in patterns for p in root.glob(pattern)
            if p.is_file() and "__pycache__" not in p.parts and "node_modules" not in p.parts}


def shared() -> dict[str, str]:
    """Every shared file by its path, as Trawl PII Check has it."""
    return {name: without_kit((ROOT / name).read_text(encoding="utf-8"), name)
            for name in sorted(_named(ROOT, FILES) - _named(ROOT, KIT_ONLY))}


def _tracked(target: Path) -> set[str]:
    """The files git keeps in ``target``, which can be had back from it."""
    done = subprocess.run(["git", "-C", str(target), "ls-files", "-z"], capture_output=True, check=True)
    return set(done.stdout.decode("utf-8").split("\0"))


def differences(target: Path) -> tuple[dict[str, str], list[str]]:
    """What to write over there, and what to delete."""
    write = {}
    for name, text in shared().items():
        there = target / name
        if not there.is_file() or there.read_text(encoding="utf-8") != text:
            write[name] = text
    return write, sorted(_named(target, KIT_ONLY) & _tracked(target))


def main(argv: list[str]) -> int:
    folders = [a for a in argv if not a.startswith("-")]
    if len(folders) != 1:
        print(__doc__)
        return 2
    target = Path(folders[0]).resolve()
    # Deleting the kit's files from the kit itself, or from a folder that is something else, would be a disaster.
    if target == ROOT or (target / "tools" / "make_pii.py").exists() or not (target / "docs" / "worker.js").is_file():
        print(f"{target} is not a copy of trawlpiicheck.", file=sys.stderr)
        return 2
    try:
        write, extra = differences(target)
    except MarkError as e:
        print(e, file=sys.stderr)
        return 1
    if "--check" in argv:
        for name in [*write, *extra]:
            print(f"{name} differs. Run: python tools/make_pii.py {folders[0]}", file=sys.stderr)
        return 1 if write or extra else 0
    for name, text in write.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print("Wrote", name)
    for name in extra:
        (target / name).unlink()
        print("Removed", name)
    return subprocess.run([sys.executable, str(target / "tools" / "build_static.py")], check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
