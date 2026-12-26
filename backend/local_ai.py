"""Models on this computer, for the AI review.

Ollama, LM Studio and llama.cpp's server all take a question in the form Anthropic does (POST /v1/messages), so
backend/analyst.py puts it together and reads the answer the same way for all of them. What is here finds those
programs, and keeps what they are given on this computer as far as Trawl can see to it:

- only this computer's own address is ever asked, straight and never through a proxy, and no key goes with it;
- a model that Ollama passes on to its cloud is left out, and that is looked at again before every question;
- how much a model can read at once is asked for, because a program that is given more can drop the start of it
  and say nothing.
"""
from __future__ import annotations

import http.client
import json
import queue
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

NAMES = {"ollama": "Ollama", "lmstudio": "LM Studio", "llama": "llama.cpp"}
USUAL = (("ollama", 11434), ("lmstudio", 1234), ("llama", 8080))  # where each listens unless it was told otherwise
LONGER = {
    "ollama": "In Ollama, raise the context length in its settings, or start it with OLLAMA_CONTEXT_LENGTH=32768.",
    "lmstudio": "In LM Studio, load the model again with a longer context length.",
    "llama": "Start llama-server with -c 32768.",
}
# LM Studio has no such word that all of its models know, so there it is up to the model.
QUIET = {"ollama": {"reasoning_effort": "none"}, "llama": {"chat_template_kwargs": {"enable_thinking": False}}}
MOST = 16 * 1024 * 1024  # bytes of any one answer that is not a stream
MOST_LINE = 1024 * 1024  # and of one line of one that is
MOST_MODELS = 60
LOOKING = 8  # seconds for looking for all of them, whatever listens there
PATIENT = 20  # seconds for one short answer of a program that has been chosen, and may be busy
LOADING = 900  # seconds for a model to be read from the disk


class Unfit(Exception):
    """A program or a model on this computer that cannot be used, in words for the person."""


@dataclass(frozen=True)
class Place:
    kind: str
    port: int
    host: str = "127.0.0.1"

    @property
    def name(self) -> str:
        return NAMES[self.kind]

    @property
    def no_thinking(self) -> dict:
        """What has it answer at once. A small model held to a form gains little from thinking aloud, and it is slow."""
        return QUIET.get(self.kind, {})


@dataclass(frozen=True)
class Model:
    place: Place
    asked: str  # what the program calls it
    name: str
    context: int = 0  # tokens it can read at once as it is loaded now, 0 when it is not loaded
    tools: bool = True  # one that cannot use tools can still take a quick look, which asks one question at a time

    @property
    def id(self) -> str:
        return f"local:{self.place.kind}:{self.place.port}:{self.asked}"


def address(text: str) -> tuple[str, int]:
    """The host and port of an address on this computer. Any other is refused: that is the promise this makes."""
    m = re.fullmatch(r"(?:http://)?(127\.0\.0\.1|localhost|\[::1\]):([0-9]{1,5})/?", str(text).strip(), re.I)
    if not m or not 0 < int(m[2]) < 65536:
        raise Unfit(f"Not an address on this computer: {str(text)[:100]!r}. It has to be like http://127.0.0.1:11434.")
    return "::1" if m[1] == "[::1]" else "127.0.0.1", int(m[2])


def _shut(connected: socket.socket | None) -> None:
    """Ends a connection that another thread may be waiting on."""
    try:
        if connected:
            connected.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _json(place: Place, path: str, body: dict | None = None, within: float = 4, method: str = "") -> tuple[int, dict]:
    """The status and the object that came back, or 0 when nothing sensible did in time. http.client knows no proxies
    and follows no redirects, so this goes nowhere else."""
    if within <= 0:
        return 0, {}
    line = http.client.HTTPConnection(place.host, place.port, timeout=within)
    # The connection's own time limit starts again with every byte, so one that drips would never end.
    ends = None
    try:
        line.connect()
        ends = threading.Timer(within, _shut, (line.sock,))
        ends.daemon = True
        ends.start()
        line.request(method or ("GET" if body is None else "POST"), path, None if body is None else json.dumps(body).encode(), {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "trawl"})
        got = line.getresponse()
        raw = got.read(MOST + 1)
        out = json.loads(raw) if raw and len(raw) <= MOST else {}
        return got.status, out if isinstance(out, dict) else {}
    except (OSError, ValueError, RecursionError, http.client.HTTPException):
        return 0, {}
    finally:
        if ends:
            ends.cancel()
        line.close()


def whole(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 1 << 40 else 0


def _rows(got: dict, key: str) -> list[dict]:
    rows = got.get(key)
    return [x for x in rows if isinstance(x, dict)][:MOST_MODELS * 4] if isinstance(rows, list) else []


def _plain(text: object) -> str:
    return re.sub(r"[^\x20-\x7e\u00a0-\uffff]+", " ", text).strip()[:200] if isinstance(text, str) else ""


# ---------------------------------------------------------------- the programs

def _away(name: str, *said: dict) -> bool:
    """Whether Ollama only passes this model on: it runs in Ollama's cloud, or on another computer."""
    return bool(re.search(r"[:-]cloud$", name, re.I)) or any(x.get("remote_host") or x.get("remote_model") for x in said)


def _ollama_context(place: Place, name: str) -> int:
    for x in _rows(_json(place, "/api/ps", within=PATIENT)[1], "models"):
        if name in (x.get("model"), x.get("name")):
            return whole(x.get("context_length"))
    return 0


def _ollama(place: Place, until: float) -> tuple[list[Model], list[str]] | None:
    status, got = _json(place, "/api/tags", within=until - time.monotonic())
    if status != 200 or not isinstance(got.get("models"), list):
        return None
    names = {x.get("model") or x.get("name"): x for x in _rows(got, "models") if _plain(x.get("model") or x.get("name"))}
    # Asked about a model in its cloud, Ollama asks its cloud. So those that are known to be there are not asked about.
    away = [name for name, x in names.items() if _away(name, x)]
    names = [name for name in names if name not in away][:MOST_MODELS]
    with ThreadPoolExecutor(8) as pool:
        shown = list(pool.map(lambda name: _json(place, "/api/show", {"model": name}, until - time.monotonic()), names))
    out, no_words, silent = [], 0, 0
    for name, (status, more) in zip(names, shown):
        can = more.get("capabilities") if isinstance(more.get("capabilities"), list) else []
        if _away(name, more):
            away.append(name)
        elif status != 200:
            silent += 1
        elif "tools" not in can and "completion" not in can:
            no_words += 1
        else:
            # How much it can read is not told here: another program can have loaded it with more or less than Trawl gets.
            out.append(Model(place, name, _plain(name), tools="tools" in can))
    return out, _left_out(place, no_words, len(away), silent)


def _lmstudio(place: Place, until: float) -> tuple[list[Model], list[str]] | None:
    status, got = _json(place, "/api/v1/models", within=until - time.monotonic())
    if status in (401, 403):
        return [], ["LM Studio asks for a token, which Trawl does not have. Switch that off in its server settings to use it here."]
    rows = _rows(got, "models")
    if status != 200 or not isinstance(got.get("models"), list) or (rows and not any("key" in x for x in rows)):
        return None
    out = []
    for x in rows:
        name, can = x.get("key"), x.get("capabilities")
        if x.get("type") != "llm" or not _plain(name):
            continue
        loaded = next((i for i in _rows(x, "loaded_instances") if _plain(i.get("id"))), {})
        how = loaded.get("config") if isinstance(loaded.get("config"), dict) else {}
        out.append(Model(place, loaded.get("id") or name, _plain(x.get("display_name")) or _plain(name), whole(how.get("context_length")),
                         isinstance(can, dict) and can.get("trained_for_tool_use") is True))
    return out[:MOST_MODELS], []


def _llama(place: Place, until: float) -> tuple[list[Model], list[str]] | None:
    status, got = _json(place, "/props", within=until - time.monotonic())
    how = got.get("default_generation_settings")
    if status != 200 or not isinstance(how, dict) or not whole(how.get("n_ctx")):
        return None
    caps = got.get("chat_template_caps")
    tools = not (isinstance(caps, dict) and caps.get("supports_tools") is False)  # it would leave them out and say nothing
    name = _plain(got.get("model_alias")) or re.split(r"[\\/]", _plain(got.get("model_path")))[-1] or "the model it has loaded"
    return [Model(place, name, name, whole(how.get("n_ctx")), tools)], []


_LOOK = {"ollama": _ollama, "lmstudio": _lmstudio, "llama": _llama}


def _left_out(place: Place, no_words: int, away: int = 0, silent: int = 0) -> list[str]:
    out = []
    if away:
        out.append(f"{place.name}: {away} left out, because {'it runs' if away == 1 else 'they run'} in Ollama's cloud and not on this computer.")
    if no_words:
        out.append(f"{place.name}: {no_words} left out, because {'it is' if no_words == 1 else 'they are'} not made to answer questions.")
    if silent:
        out.append(f"{place.name}: {silent} left out, because it did not say in time what {'it' if silent == 1 else 'they'} can do. Look again.")
    return out


def find(also: tuple[str, int] | None = None) -> tuple[dict[str, Model], list[str]]:
    """The models there are to choose from on this computer, and what the person should know about those left out."""
    until = time.monotonic() + LOOKING

    def usual(one: tuple[str, int]):
        place = Place(*one)
        return _LOOK[place.kind](place, until), place

    def given(where: tuple[str, int]):
        # llama.cpp first: some of its versions answer as Ollama does as well.
        for kind in ("llama", "lmstudio", "ollama"):
            place = Place(kind, where[1], where[0])
            got = _LOOK[kind](place, until)
            if got is not None:
                return got, place
        return ([], [f"Nothing Trawl knows how to ask answers at port {where[1]} on this computer."]), None

    jobs = [(usual, one) for one in USUAL if not also or one[1] != also[1]] + ([(given, also)] if also else [])
    models: dict[str, Model] = {}
    notes: list[str] = []
    with ThreadPoolExecutor(max(1, len(jobs))) as pool:
        for got, place in pool.map(lambda job: job[0](job[1]), jobs):
            if got is None:
                continue
            for m in got[0]:
                models[m.id] = m
            notes += got[1]
            if not got[0] and not got[1] and place:
                notes.append(f"{place.name} is running and has no model yet.")
    return models, notes


def ready(model: Model) -> int:
    """Loads the model if it is not, makes sure that it is run here, and says how many tokens it can read at once."""
    place = model.place
    gone = Unfit(f"{place.name} did not answer, or no longer has {model.name}. Check that it is still running.")
    if place.kind == "ollama":
        status, got = _json(place, "/api/show", {"model": model.asked}, PATIENT)
        if status != 200:
            raise gone
        if _away(model.asked, got):
            raise Unfit(f"{model.name} runs in Ollama's cloud and not on this computer, so nothing was given to it.")
        # Also when it is loaded: another program can have loaded it to read more or less at once than a question of
        # Trawl's gets. An empty question like Trawl's makes Ollama load it as it will for that.
        status, got = _json(place, "/api/generate", {"model": model.asked, "stream": False}, LOADING)
        if status != 200:
            raise Unfit(f"Ollama could not load {model.name}. {_plain(got.get('error'))[:300]}".strip())
        context = _ollama_context(place, model.asked)
    elif place.kind == "lmstudio":
        def now() -> int:
            for x in _rows(_json(place, "/api/v1/models", within=PATIENT)[1], "models"):
                for i in _rows(x, "loaded_instances"):
                    if model.asked in (i.get("id"), x.get("key")) and isinstance(i.get("config"), dict):
                        return whole(i["config"].get("context_length"))
            return 0
        context = now()
        if not context:
            if _json(place, "/api/v1/models/load", {"model": model.asked}, LOADING)[0] != 200:
                raise Unfit(f"LM Studio could not load {model.name}.")
            context = now()
    else:
        got = _llama(place, time.monotonic() + PATIENT)
        if not got or not got[0] or got[0][0].asked != model.asked:
            raise gone
        if model.tools and not got[0][0].tools:
            raise Unfit(f"{model.name} can no longer use tools, the way {place.name} was started. Look for models again.")
        context = got[0][0].context
    if not context:
        raise Unfit(f"{place.name} did not say how much {model.name} can read at once, so Trawl cannot tell whether it would see everything it is given.")
    return context


# ---------------------------------------------------------------- one question

class Line:
    """One question and the stream that answers it, read on a thread of its own. A program says nothing at all while its
    model reads, which can take minutes, and meanwhile Stop has to be noticed and passed on."""

    def __init__(self, model: Model, body: dict, path: str = "/v1/messages") -> None:
        self.name, self.path = model.place.name, path
        self.came: queue.Queue = queue.Queue(64)
        self.closed = threading.Event()
        self.line = http.client.HTTPConnection(model.place.host, model.place.port, timeout=10)
        try:
            self.line.connect()
            self.socket = self.line.sock
            self.socket.settimeout(None)
        except OSError:
            self.line.close()
            raise Unfit(f"{self.name} did not answer. Check that it is still running.") from None
        threading.Thread(target=self._read, args=(json.dumps(body, ensure_ascii=False).encode("utf-8", "replace"),), daemon=True).start()

    def _put(self, one: object) -> None:
        """Waits until there is room, or until nobody wants it any more."""
        while not self.closed.is_set():
            try:
                return self.came.put(one, timeout=1)
            except queue.Full:
                pass

    def _read(self, body: bytes) -> None:
        try:
            self.line.request("POST", self.path, body, {"Content-Type": "application/json", "Accept": "text/event-stream", "User-Agent": "trawl"})
            got = self.line.getresponse()
            if got.status != 200:
                self._put(Unfit(self._why(got.status, got.read(65536))))
                return
            while not self.closed.is_set() and (one := got.readline(MOST_LINE)):
                self._put(one)
        except (OSError, ValueError, AttributeError, http.client.HTTPException):
            pass  # it was closed, by the program or by us
        finally:
            self._put(None)

    def _why(self, status: int, raw: bytes) -> str:
        try:
            said = json.loads(raw)
            said = said.get("error") if isinstance(said, dict) else ""
            said = _plain(said.get("message") if isinstance(said, dict) else said)
        except (ValueError, RecursionError):
            said = ""
        if status in (401, 403):
            return f"{self.name} asks for a key or a token, which Trawl does not have. Switch that off to use it here."
        if status == 404:
            return f"{self.name} does not have this model, or is too old to be asked this way. Try its newest version." + (f" It says: {said}" if said else "")
        return f"{self.name} refused the question ({status})." + (f" It says: {said}" if said else "")

    def __iter__(self):
        """Each line as it comes, and an empty one for every second without."""
        while True:
            try:
                one = self.came.get(timeout=1)
            except queue.Empty:
                yield b""
                continue
            if one is None:
                return
            if isinstance(one, Unfit):
                raise one
            yield one

    def close(self) -> None:
        """Ends it, which also stops the model: the programs give up when nobody listens."""
        self.closed.set()
        _shut(self.socket)
        self.line.close()
