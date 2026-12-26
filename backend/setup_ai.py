"""One command from nothing to the AI review with a model on this computer: python3 setup_ai.py.

It looks at the computer, uses a model that is already there if Trawl can use it, and otherwise says what it would
install and download, and asks once. Ollama comes from the system's own package manager, or on Linux from Ollama's own
install script. Ollama is only asked at this computer's own address, by backend/local_ai.py's ways. The one thing
remembered is which models this downloaded or made, so that --remove never touches another.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from backend import analyst, local_ai

MODELS = json.loads((Path(__file__).parent / "local_models.json").read_text(encoding="utf-8"))["models"]
NEED = 8000  # tokens a quick look has to read at once, as NEEDS in docs/analyst.js
DEEP = 32000  # and the other two sizes
CONTEXT = 8192  # what a model that is not in the table is set to
LEAST = min(m["memory_gb"] for m in MODELS)
CPU_MOST = 6  # memory_gb: with no graphics card a larger model takes an hour or more, and only this one was tried without
SMALLEST = 2e9  # bytes: a model that was already there and is smaller opens no records worth the name
OLLAMA_DISK = 4  # GB, what Ollama's documentation says to allow for it on Windows
SPARE = 1  # GB to leave free on the disk
STARTING = 90  # seconds for Ollama to answer after it was started
APPEARING = 15  # seconds for an installer to start it by itself
STALLED = 600  # seconds without a word during a download
DOWNLOAD = "https://ollama.com/download"
SCRIPT = "https://ollama.com/install.sh"


class Stop(Exception):
    """Why it cannot go on, in words for the person."""


# ---------------------------------------------------------------- this computer

def system() -> str:
    return platform.system()  # "Windows", "Darwin" or "Linux"


def memory() -> tuple[float, float]:
    """All of the memory and what is free of it, in GB. 0 for what could not be learned."""
    gb = 1024 ** 3
    try:
        if system() == "Windows":
            class Status(ctypes.Structure):
                _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in ("total", "free", "page", "page_free", "virtual", "virtual_free", "extended")]

            s = Status()
            s.length = ctypes.sizeof(s)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)):
                return 0, 0
            return s.total / gb, s.free / gb
        if system() == "Darwin":
            total = int(_said(["sysctl", "-n", "hw.memsize"]))
            stat = _said(["vm_stat"])
            page = int(re.search(r"page size of (\d+)", stat)[1])
            free = sum(int(n) for n in re.findall(r"Pages (?:free|inactive|speculative|purgeable):\s+(\d+)", stat))
            return total / gb, free * page / gb
        rows = dict(re.findall(r"^(\w+):\s+(\d+) kB", Path("/proc/meminfo").read_text(), re.M))
        return int(rows["MemTotal"]) * 1024 / gb, int(rows.get("MemAvailable", 0)) * 1024 / gb
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        return 0, 0


def _said(command: list[str]) -> str:
    return subprocess.run(command, capture_output=True, text=True, timeout=15, check=True).stdout.strip()


def graphics() -> float:
    """The memory of the largest NVIDIA card in GB, or 0. Other cards are not asked about."""
    tool = shutil.which("nvidia-smi")
    if not tool:
        return 0
    try:
        return max(float(x) for x in _said([tool, "--query-gpu=memory.total", "--format=csv,noheader,nounits"]).split()) / 1024
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0


def models_dir(installing: bool) -> Path:
    if os.environ.get("OLLAMA_MODELS"):
        return Path(os.environ["OLLAMA_MODELS"])
    # Ollama's Linux installer runs it as a user of its own.
    if system() == "Linux" and (installing or Path("/usr/share/ollama").is_dir()):
        return Path("/usr/share/ollama/.ollama/models")
    return Path.home() / ".ollama" / "models"


def disk_free(path: Path) -> float:
    """GB free where ``path`` is or will be, or 0 when that cannot be learned."""
    for one in (path, *path.parents):
        try:
            return shutil.disk_usage(one).free / 1e9
        except OSError:
            continue
    return 0


@dataclass
class Machine:
    total: float
    free: float
    card: float
    shared: bool  # Apple silicon, where the graphics share the memory

    @property
    def room(self) -> float:
        """What a model may take."""
        return max(self.free or self.total * 0.7, self.card)

    def says(self, disk: float) -> str:
        mem = f"{self.total:.1f} GB of memory ({self.free:.1f} GB free)" if self.total else "memory that could not be measured"
        card = f"an NVIDIA graphics card with {self.card:.0f} GB" if self.card else "graphics that share the memory (Apple silicon)" if self.shared else "no NVIDIA graphics card found"
        return f"This computer: {system()}, {platform.machine()}, {mem}, {card}, {disk:.0f} GB of disk free where models go."


def look() -> Machine:
    total, free = memory()
    return Machine(total, free, graphics(), system() == "Darwin" and platform.machine() == "arm64")


def choose_row(machine: Machine) -> dict | None:
    """The largest model of the table that fits, or None. One that does not fit on the card runs mostly without it."""
    most = float("inf") if machine.shared else max(machine.card, CPU_MOST)
    fits = [m for m in MODELS if m["memory_gb"] <= min(most, machine.room if machine.total else LEAST)]
    return fits[-1] if fits else None


# ---------------------------------------------------------------- what this did before

def record_path() -> Path:
    return analyst.settings_path().with_name("ai-setup.json")


def read_record() -> dict:
    try:
        got = json.loads(record_path().read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        got = {}
    got = got if isinstance(got, dict) else {}
    return {k: [n for n in got.get(k, []) if isinstance(n, str) and good_name(n)] if isinstance(got.get(k), list) else [] for k in ("downloaded", "made")}


def write_record(got: dict) -> None:
    path = record_path()
    if not got["downloaded"] and not got["made"]:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_name(path.name + ".new")
    new.write_text(json.dumps(got, indent=1), encoding="utf-8")
    os.replace(new, path)


def remember(kind: str, name: str) -> None:
    got = read_record()
    if name not in got[kind]:
        got[kind].append(name)
        write_record(got)


# ---------------------------------------------------------------- names

def good_name(name: str) -> bool:
    """A model of Ollama's own library, and not one in its cloud. A dot before a slash would be another server."""
    ok = re.fullmatch(r"(?:[a-z0-9][a-z0-9_-]*/)?[a-z0-9][a-z0-9._-]*(?::[A-Za-z0-9][A-Za-z0-9._-]*)?", name)
    return bool(ok) and len(name) <= 100 and ".." not in name and not re.search(r"[:-]cloud$", name, re.I)


def tagged(name: str) -> str:
    return name if ":" in name else name + ":latest"


def row_of(name: str) -> dict | None:
    return next((m for m in MODELS if tagged(m["name"]) == tagged(name)), None)


def made_name(base: str) -> str:
    return "trawl-" + re.sub(r"[:/]", "-", base.removesuffix(":latest")).lower()


# ---------------------------------------------------------------- Ollama

def place() -> local_ai.Place:
    return local_ai.Place("ollama", dict(local_ai.USUAL).get("ollama", 11434))


def running() -> bool:
    status, got = local_ai._json(place(), "/api/tags", within=4)
    return status == 200 and isinstance(got.get("models"), list)


def usual_places() -> list[Path]:
    """Where Ollama is put. A window that was open while it was installed does not have it on its PATH."""
    if system() == "Windows":
        return [Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local") / "Programs/Ollama/ollama.exe"]
    if system() == "Darwin":
        return [Path(p) for p in ("/opt/homebrew/bin/ollama", "/usr/local/bin/ollama", "/Applications/Ollama.app/Contents/Resources/ollama")]
    return [Path("/usr/local/bin/ollama"), Path("/usr/bin/ollama")]


def ollama_program() -> str:
    return shutil.which("ollama") or next((str(p) for p in usual_places() if p.is_file()), "")


def wait_for_ollama(seconds: float) -> bool:
    until = time.monotonic() + seconds
    while not running():
        if time.monotonic() >= until:
            return False
        time.sleep(0.5)
    return True


def start_ollama(program: str) -> None:
    if running():
        return
    print("Starting Ollama.", flush=True)
    how = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
           "env": {**os.environ, "OLLAMA_HOST": f"127.0.0.1:{place().port}"}}  # this computer only
    if os.name == "nt":
        how["creationflags"] = 0x00000200 | 0x08000000  # its own group and no window, so that it stays when this ends
    else:
        how["start_new_session"] = True
    try:
        subprocess.Popen([program, "serve"], **how)
    except OSError as e:
        raise Stop(f"Ollama could not be started ({e.strerror}). Start it yourself, then run this again.") from None
    if not wait_for_ollama(STARTING):
        raise Stop(f"Ollama did not answer within {STARTING} seconds of being started. Start it yourself (the Ollama app, or: ollama serve), then run this again.")


def no_network(said: str) -> str:
    if re.search(r"dial |lookup|no such host|timeout|timed out|proxy|tls|x509|certificate|refused|unreachable|reset|EOF|403|407", said, re.I):
        return (" Check the internet connection. A proxy or firewall may be refusing Ollama: it needs registry.ollama.ai, and takes a proxy from "
                "HTTPS_PROXY, which has to be set for the Ollama program itself.")
    return ""


def pull(name: str) -> None:
    """Downloads a model and shows how far it is. Ollama keeps what it has, so a download can be taken up again."""
    print(f"Downloading {name}. It can be stopped with Ctrl+C and taken up again by running this file once more.", flush=True)
    line = local_ai.Line(local_ai.Model(place(), name, name), {"model": name, "stream": True}, "/api/pull")
    sizes: dict[str, tuple[int, int]] = {}
    shown, quiet, live = -1, time.monotonic(), sys.stdout.isatty()
    again = " Run this file again: it goes on from where it stopped."
    try:
        for raw in line:
            if not raw.strip():
                if time.monotonic() - quiet > STALLED:
                    raise Stop("The download stopped: nothing came for ten minutes." + again)
                continue
            quiet = time.monotonic()
            try:
                got = json.loads(raw)
                error, status = got.get("error"), got.get("status")
            except (ValueError, RecursionError, AttributeError):
                continue
            if error:
                said = local_ai._plain(error)[:300]
                raise Stop(f"Ollama could not download {name}. It says: {said}.{no_network(said)}{again}")
            if status == "success":
                print(("\r" if live else "") + "Downloaded." + " " * 30, flush=True)
                return
            total, done = local_ai.whole(got.get("total")), local_ai.whole(got.get("completed"))
            if total:
                sizes[str(got.get("digest"))] = (total, min(done, total))
                total, done = (sum(x[i] for x in sizes.values()) for i in (0, 1))
                percent = done * 100 // total
                if total > 5e7 and (percent != shown if live else percent // 10 != shown // 10):
                    shown = percent
                    text = f"  {done / 1e9:.1f} of {total / 1e9:.1f} GB ({percent}%)"
                    print("\r" + text if live else text, end="" if live else "\n", flush=True)
    except local_ai.Unfit as e:
        raise Stop(str(e)) from None
    finally:
        line.close()
    raise Stop(("\n" if live else "") + f"The download of {name} was cut off." + again)


def sizes_of() -> dict[str, int]:
    rows = local_ai._rows(local_ai._json(place(), "/api/tags", within=local_ai.PATIENT)[1], "models")
    return {x.get("model") or x.get("name"): local_ai.whole(x.get("size")) for x in rows}


def choose(machine: Machine, wanted: str) -> tuple[tuple[local_ai.Model, int] | None, local_ai.Model | None, list[str]]:
    """A model that Trawl can use now and what it can read; else one of Ollama's that reads too little; and what to say."""
    models, notes = local_ai.find()
    made, sizes = read_record()["made"], sizes_of()

    def fits(m: local_ai.Model) -> bool:
        if wanted:
            return m.place.kind == "ollama" and tagged(m.asked) in (tagged(wanted), tagged(made_name(wanted)))
        if m.place.kind != "ollama" or tagged(m.asked) in map(tagged, made) or row_of(m.asked):
            return True
        return sizes.get(m.asked, 0) >= SMALLEST and (not machine.total or sizes[m.asked] / 1e9 + 2 <= max(machine.total, machine.card))

    def order(m: local_ai.Model):
        row = row_of(m.asked)
        too_big = bool(row and machine.total and row["memory_gb"] > max(machine.total, machine.card))
        return (tagged(m.asked) not in map(tagged, made), too_big, not row, -sizes.get(m.asked, 0))

    short = None
    for m in sorted(filter(fits, models.values()), key=order)[:4]:
        print(f"Checking {m.name} in {m.place.name}. Loading it can take a few minutes.", flush=True)
        try:
            context = local_ai.ready(m)
        except local_ai.Unfit as e:
            notes.append(str(e))
            continue
        if context >= NEED:
            return (m, context), None, notes
        if m.place.kind == "ollama":
            short = short or m
            break  # Ollama gives every model the same length unless it was set otherwise, so one tells for all
        notes.append(f"{m.name} in {m.place.name} reads only {context:,} tokens at once, and a quick look needs {NEED:,}. {local_ai.LONGER[m.place.kind]}")
    return None, short, notes


def longer(base: local_ai.Model, machine: Machine) -> tuple[local_ai.Model, int]:
    """A second name for a model, set to read enough at once. It shares the files of the first and takes no room."""
    row, name = row_of(base.asked), made_name(base.asked)
    context = row["context"] if row else CONTEXT
    there = tagged(name) in map(tagged, sizes_of())
    print(f"Ollama would give {base.name} too little to read at once. Making {name}, which reads {context:,} tokens.", flush=True)
    status, got = local_ai._json(place(), "/api/create", {"model": name, "from": base.asked, "parameters": {"num_ctx": context}, "stream": False}, local_ai.LOADING)
    if status != 200 or got.get("error"):
        raise Stop(f"Ollama could not set up {name}. {local_ai._plain(got.get('error'))[:300]} Updating Ollama may help.")
    if not there:
        remember("made", name)
    found = choose(machine, base.asked)[0]
    if not found:
        raise Stop(f"Ollama still does not give {name} at least {NEED:,} tokens. {local_ai.LONGER['ollama']}")
    return found


# ---------------------------------------------------------------- the plan

@dataclass
class Install:
    says: list[str]
    commands: list[list[str]]
    folder: str = ""  # where a script is downloaded to


def installer() -> Install | None:
    """How Ollama is installed here, or None when only its download page will do."""
    if system() == "Windows" and shutil.which("winget"):
        return Install(["with Windows' own package manager, winget:"], [["winget", "install", "--id", "Ollama.Ollama", "-e"]])
    if system() == "Darwin" and shutil.which("brew"):
        return Install(["with Homebrew:"], [["brew", "install", "--cask", "ollama-app"]])
    if system() == "Linux" and shutil.which("curl"):
        folder = str(Path(tempfile.gettempdir()) / f"trawl-ollama-{os.urandom(4).hex()}")
        script = str(Path(folder) / "install.sh")
        return Install(["with Ollama's own install script. It asks for your password itself (sudo),", "and sets Ollama to start with the computer:"],
                       [["curl", "-fsSL", SCRIPT, "-o", script], ["sh", script]], folder)
    return None


def uninstall_words() -> list[str]:
    if system() == "Windows":
        return ["winget uninstall --id Ollama.Ollama -e   (or Settings, Apps, Ollama)"]
    if system() == "Darwin":
        return ["brew uninstall --cask ollama-app   (or move Ollama from Applications to the Bin)"]
    return ["sudo systemctl disable --now ollama", "then as https://docs.ollama.com/linux says under Uninstall"]


@dataclass
class Plan:
    install: Install | None = None
    start: bool = False
    row: dict | None = None  # the model to download
    base: local_ai.Model | None = None  # one already there that only has to be set to read more
    note: str = ""


def plan_words(plan: Plan, start_trawl: bool) -> str:
    steps: list[list[str]] = []
    if plan.install:
        steps.append([f"Install Ollama, the program that runs the model, {plan.install.says[0]}", *plan.install.says[1:],
                      *("    " + shlex.join(c) for c in plan.install.commands), f"Allow about {OLLAMA_DISK} GB of disk for it, besides the model."])
    if plan.start:
        steps.append(["Start Ollama, listening on this computer only."])
    if plan.row:
        row = plan.row
        size = f"{row['download_gb']:g} GB" if row["download_gb"] else "of a size this file does not know"
        steps.append([f"Download the model {row['name']} from Ollama's library (registry.ollama.ai): {size}.", row["says"],
                      f"It goes into {models_dir(bool(plan.install))}", *(["If Ollama already has a model that will do, nothing is downloaded."] if plan.start else [])])
        steps.append([f"If Ollama would give it less than {NEED:,} tokens to read at once, give it a second name",
                      f"({made_name(row['name'])}) that is set to read {row['context']:,}. No download."])
    elif plan.base:
        row = row_of(plan.base.asked)
        steps.append([f"Give {plan.base.name}, which is already here, a second name ({made_name(plan.base.asked)})",
                      f"that is set to read {row['context'] if row else CONTEXT:,} tokens at once. No download."])
    else:
        steps.append(["Use a model that Ollama already has. Nothing is downloaded."])
    if start_trawl:
        steps.append(["Start Trawl and open it in your browser."])
    out = ["", "The plan:"]
    for n, step in enumerate(steps, 1):
        out += [f"  {n}. {step[0]}", *("     " + x for x in step[1:])]
    if plan.note:
        out += ["", plan.note]
    out += ["", "The model runs on this computer only, and nothing from a case is sent anywhere."]
    out += ["To take it off again: run this with --remove, which takes off the models it put there."]
    if plan.install:
        out += ["Ollama itself is taken off with:", *("    " + x for x in uninstall_words())]
    return "\n".join(out)


def make_plan(machine: Machine, wanted: str, program: str, up: bool, short: local_ai.Model | None) -> Plan:
    if short:
        return Plan(base=short)
    plan = Plan(start=not up, install=None if program or up else installer())
    stopped = bool(program) and not up  # it may already have a model, which only starting it can tell
    if not plan.install and not program and not up:
        raise Stop(f"Ollama is not here, and there is no package manager this can use to install it. Download it from {DOWNLOAD}, install and start it, then run this file again.")
    installing = bool(plan.install)
    row = row_of(wanted) if wanted else choose_row(machine)
    if wanted and not row:
        row = {"name": wanted, "download_gb": 0, "memory_gb": LEAST, "context": CONTEXT, "says": "Not one of the models this file knows. Look up its size and licence first."}
    disk = disk_free(models_dir(installing))
    need = (row["download_gb"] if row else 0) + (OLLAMA_DISK if installing else 0) + SPARE
    why = ""
    if machine.total and machine.room < LEAST and not wanted:  # one somebody named is theirs to try
        why = (f"There are only {machine.room:.1f} GB of memory free, and the smallest model worth having needs about {LEAST} GB. "
               "A model small enough for this computer is not worth it. Close other programs and try again, or use Claude (python3 analyst.py).")
    elif row and disk and disk < need:
        why = (f"The disk is too small: {disk:.1f} GB free where models go ({models_dir(installing)}), and about {need:.0f} GB are needed. "
               "Free some room, or set OLLAMA_MODELS to a folder on a larger disk.")
    if why and not stopped:
        raise Stop(why)
    if why:
        plan.note = why + " So nothing will be downloaded."
        return plan
    if row and machine.total and wanted and not row_of(wanted):
        plan.note = f"Careful: this file does not know how much memory {row['name']} needs. {machine.room:.1f} GB are free."
    elif row and machine.total and row["memory_gb"] > machine.room:
        plan.note = f"Careful: {row['name']} wants about {row['memory_gb']} GB of memory and {machine.room:.1f} GB are free. It may be very slow or not load."
    plan.row = row
    return plan


def agreed(question: str, yes: bool) -> bool:
    if yes:
        return True
    if not sys.stdin or not sys.stdin.isatty():
        print("\nThere is nobody to ask here and --yes was not given, so nothing was changed.")
        return False
    try:
        answer = input(f"\n{question} [y/N] ")
    except EOFError:
        answer = ""
    if answer.strip().lower() in ("y", "yes"):
        return True
    print("Nothing was changed.")
    return False


def run_install(install: Install) -> str:
    if install.folder:
        os.mkdir(install.folder, 0o700)  # new, so that nobody else can have put a script there
    try:
        for command in install.commands:
            print("Running: " + shlex.join(command), flush=True)
            program = shutil.which(command[0])
            if not program or subprocess.run([program, *command[1:]]).returncode:
                raise Stop(f"That did not finish. If there is no internet or a proxy refused it, sort that out and run this file again. Or install Ollama from {DOWNLOAD}.")
    finally:
        if install.folder:
            shutil.rmtree(install.folder, ignore_errors=True)
    program = ollama_program()
    if not program and not running():
        raise Stop("Ollama was installed but cannot be found. Open a new window and run this file again.")
    wait_for_ollama(APPEARING)  # most installers start it themselves
    return program


def carry_out(plan: Plan, machine: Machine, wanted: str) -> tuple[local_ai.Model, int]:
    program = run_install(plan.install) if plan.install else ollama_program()
    if not running():
        start_ollama(program)
    if plan.base:
        return longer(plan.base, machine)
    found, short, notes = choose(machine, wanted)
    if found:
        return found
    if short:
        return longer(short, machine)
    if not plan.row:
        raise Stop(plan.note or "Ollama has no model that will do.")
    name = plan.row["name"]
    before = tagged(name) in map(tagged, sizes_of())
    if not before:
        pull(name)
        remember("downloaded", name)
    found, short, notes = choose(machine, name)
    if found:
        return found
    if short:
        return longer(short, machine)
    raise Stop(f"{name} is downloaded, but Trawl cannot use it. {' '.join(notes)}".strip())


# ---------------------------------------------------------------- the commands

def remove(yes: bool) -> int:
    record = read_record()
    names = record["made"] + record["downloaded"]
    after = ["", "Ollama itself was left. To take it off:", *("    " + x for x in uninstall_words()), "Trawl's own files and your AI settings were left as they are."]
    if not names:
        print("\n".join(["This has put no model on this computer, so there is none to take off.", *after]))
        return 0
    print("These models were put there by this file, and no other is touched:")
    for name in names:
        print(f"  {name}")
    if not agreed("Take them off?", yes):
        return 1
    if not running():
        program = ollama_program()
        if not program:
            raise Stop(f"Ollama is not here any more, so it cannot be asked to delete them. Their files may still be in {models_dir(False)}.")
        start_ollama(program)
    failed = 0
    for kind in ("made", "downloaded"):
        for name in list(record[kind]):
            status = local_ai._json(place(), "/api/delete", {"model": name}, local_ai.PATIENT, "DELETE")[0]
            if status in (200, 404):
                record[kind].remove(name)
                write_record(record)
                print(f"Taken off: {name}" if status == 200 else f"Already gone: {name}")
            else:
                failed += 1
                print(f"Ollama would not delete {name}. Try: ollama rm {name}")
    print("\n".join(after))
    return 1 if failed else 0


def check(machine: Machine, wanted: str) -> int:
    """What it finds and would do. Nothing is started, loaded or written."""
    models, notes = local_ai.find()
    for note in notes:
        print(note)
    for m in models.values():
        print(f"Found {m.name} in {m.place.name}" + (f", reading {m.context:,} tokens at once." if m.context else "."))
    made = {tagged(n) for n in read_record()["made"]}
    if not wanted and any(m.context >= NEED or tagged(m.asked) in made for m in models.values()):
        print("\nEverything is there. Without --check, this would start Trawl.")
        return 0
    if models:
        print("\nWithout --check, a model that is there is tried first. If none will do, this is the plan.")
    program, up = ollama_program(), running()
    if program and not up:
        print("Ollama is installed and not running.")
    print(plan_words(make_plan(machine, wanted, program, up, None), True))
    print("\nNothing was changed (--check).")
    return 0


def set_up(given: argparse.Namespace) -> int:
    wanted = given.model or ""
    machine = look()
    up, program = running(), ollama_program()
    print(machine.says(disk_free(models_dir(not program and not up))), flush=True)
    if given.check:
        return check(machine, wanted)
    # This set it up before, so starting it again needs no question.
    if program and not up and any(read_record().values()):
        start_ollama(program)
        up = True
    found, short, notes = choose(machine, wanted)
    for note in notes:
        print(note)
    if not found:
        plan = make_plan(machine, wanted, program, up, short)
        print(plan_words(plan, not given.no_start), flush=True)
        if not agreed("Go ahead?", given.yes):
            return 1
        found = carry_out(plan, machine, wanted)
    model, context = found
    what = "a quick look, and the two longer sizes" if context >= DEEP else f"a quick look. In depth and Everything need {DEEP:,}"
    print(f"\nReady: {model.name} in {model.place.name} reads {context:,} tokens at once, which is enough for {what}.")
    if given.no_start:
        print("Run this file again without --no-start to open Trawl.")
        return 0
    print("In the AI review, choose it under \u201cOn this computer\u201d.\n", flush=True)
    return analyst.main((["--port", str(given.port)] if given.port else []) + (["--no-browser"] if given.no_browser else []))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="setup_ai.py", description="Sets up a model on this computer for Trawl's AI review, and starts it.")
    parser.add_argument("--check", action="store_true", help="say what is here and what would be done, and change nothing")
    parser.add_argument("--model", metavar="NAME", help="use this model of Ollama's library, such as qwen3.5:9b")
    parser.add_argument("--yes", action="store_true", help="do not ask before installing, downloading or removing")
    parser.add_argument("--no-start", action="store_true", help="set up, and do not start Trawl")
    parser.add_argument("--remove", action="store_true", help="take off the models this downloaded or made")
    parser.add_argument("--port", type=int, help=f"Trawl's port on this computer (default {analyst.PORT})")
    parser.add_argument("--no-browser", action="store_true", help="print Trawl's address and do not open it")
    given = parser.parse_args(argv)
    if given.model is not None and not good_name(given.model):
        print(f"Not the name of a model in Ollama's library on this computer: {given.model[:100]!r}. It has to be like qwen3.5:9b.", file=sys.stderr)
        return 1
    try:
        return remove(given.yes) if given.remove else set_up(given)
    except (Stop, local_ai.Unfit, analyst.Refused) as e:
        print(f"\n{e}", file=sys.stderr)
    except OSError as e:
        print(f"\nThat did not work: {e}", file=sys.stderr)
    except KeyboardInterrupt:
        print("\nStopped. Run this file again to go on.", file=sys.stderr)
    return 1
