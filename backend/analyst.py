"""Trawl's website on this computer, with the AI review.

The public website sends nothing, and its policy stops it from trying. This serves the same pages on
127.0.0.1 and passes what the AI review asks on to Anthropic, with the person's own key, or to a model on this
computer (backend/local_ai.py). So this is the one place in Trawl that anything leaves the computer from, and it is
kept small:

- the key is read here and goes to one address only. The page never has it, and it is never printed;
- only a tab that opened the address printed at the start can ask: its page sends the start key back in a
  header. A cookie would go to every other program on 127.0.0.1 as well. And only from Trawl's own page
  (Origin) and under this computer's own name (Host), so no other website can;
- a request is put together here from the few parts that are allowed. Tools that Anthropic runs, such as web
  search, and anything that would fetch an address are refused;
- it counts what is spent, and asks for nothing that could go past what was allowed.

Nothing that is sent or answered is written to disk or to the screen.
"""
from __future__ import annotations

import argparse
import getpass
import http.client
import json
import mimetypes
import os
import queue
import re
import secrets
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from hmac import compare_digest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from backend import local_ai

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
PORT = 8377
ADDRESS = "https://api.anthropic.com/v1/messages"
VERSION = "2026-10-21"
FALLBACK = "server-side-fallback-2026-07-01"
MOST_BODY = 24 * 1024 * 1024
LIMIT = 10.0  # dollars, until the program is closed, unless the settings file says otherwise
LETTERS = 2.5  # to a token, at the fewest: paths and hashes take more tokens than prose
FEWEST = 5.0  # letters to a token, at the most: a text longer than this many times the room cannot fit
LEAST_ANSWER = 1500  # tokens: with room for less than this there is no use in asking
MOST_ANSWER = 32000
TRIES = 4
QUIET = 180  # seconds without a word from Anthropic, which sends something at least every 30
LONGEST = 1800  # seconds for one answer, whatever is sent
LONGEST_HERE = 7200  # and from a model on this computer, which can be slow
_PRICES = json.loads((Path(__file__).parent / "ai_models.json").read_text(encoding="utf-8"))
MODELS = {m["id"]: m for m in _PRICES["models"]}
KNOWN = {**MODELS, **{m["id"]: m for m in _PRICES["others"]}}
DEAREST = {k: max(m[k] for m in KNOWN.values()) for k in ("input", "output", "again", "kept")}
# What a turn may be made of. Pictures and documents are left out, as those can be an address to fetch.
SAID = {"text", "tool_use", "thinking", "redacted_thinking", "fallback"}
GIVEN = {"text": {"type", "text"}, "tool_result": {"type", "tool_use_id", "content", "is_error"}}


class Refused(Exception):
    """A request that is not passed on, or one that failed. ``kind`` is for the page, the words for the person."""

    def __init__(self, kind: str, text: str):
        super().__init__(text)
        self.kind = kind


# ---------------------------------------------------------------- the settings file

def settings_path() -> Path:
    """Apart from the repository and from every setting that is shared, so that it cannot go with them by accident."""
    if os.environ.get("TRAWL_AI_SETTINGS"):
        return Path(os.environ["TRAWL_AI_SETTINGS"])
    if os.name == "nt" and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "trawl-dfir" / "ai.json"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "trawl-dfir" / "ai.json"


def read_settings() -> dict:
    try:
        got = json.loads(settings_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, RecursionError) as e:
        # Never the text of the file, which can hold the key.
        raise Refused("key", f"The settings file could not be read ({type(e).__name__}): {settings_path()}") from None
    return got if isinstance(got, dict) else {}


def write_settings(got: dict) -> Path:
    path = settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_name(path.name + ".new")
    new.unlink(missing_ok=True)
    # Nobody else on the computer may read it, from the moment it is there.
    with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        json.dump(got, f, indent=1)
    os.replace(new, path)
    return path


def tidy_key(text: object) -> str:
    """The key, or "" when it cannot be one. It goes into a header, so nothing but plain letters is let in."""
    key = str(text or "").strip()
    return key if re.fullmatch(r"[A-Za-z0-9_\-.]{20,300}", key) else ""


def find_key() -> str:
    got = read_settings().get("key")
    return tidy_key(got) if got else tidy_key(os.environ.get("ANTHROPIC_API_KEY"))


def find_limit() -> float:
    got = read_settings().get("limit")
    fits = isinstance(got, (int, float)) and not isinstance(got, bool) and 0 < got <= 10000
    return float(got) if fits else LIMIT


# ---------------------------------------------------------------- what a request may be

def _text(value: object, most: int, what: str) -> str:
    if not isinstance(value, str) or len(value) > most:
        raise Refused("bad", f"The page asked for something that is not allowed: {what}.")
    return value


def _block(block: object, allowed) -> None:
    kind = block.get("type") if isinstance(block, dict) else None
    # What the model said goes back as it was given. What the page says has only the parts it needs, and neither may
    # ask for a dearer cache.
    if not isinstance(kind, str) or kind not in allowed or "cache_control" in block or (allowed is not SAID and set(block) - GIVEN[kind]):
        raise Refused("bad", "The page asked for something that is not allowed: a part of a message.")
    inside = block.get("content")
    if kind == "tool_result" and not isinstance(inside, str):
        for one in inside if isinstance(inside, list) else [None]:
            _block(one, {"text": 1})


def parts_of(asked: dict) -> dict:
    """The parts of what the page asked that may be passed on, and nothing else."""
    tools, messages = asked.get("tools"), asked.get("messages")
    if not isinstance(tools, list) or len(tools) > 30 or not isinstance(messages, list) or not messages:
        raise Refused("bad", "The page asked for something that is not allowed: its tools or messages.")
    sent_tools = []
    for tool in tools:
        # One with a type is run by Anthropic (web search, for one), and evidence must not get out that way.
        if not isinstance(tool, dict) or set(tool) - {"name", "description", "input_schema", "strict"} or not isinstance(tool.get("input_schema"), dict):
            raise Refused("bad", "The page asked for something that is not allowed: a tool.")
        sent_tools.append(tool)
    for turn in messages:
        if not isinstance(turn, dict) or set(turn) != {"role", "content"} or turn["role"] not in ("user", "assistant"):
            raise Refused("bad", "The page asked for something that is not allowed: a message.")
        if not isinstance(turn["content"], str):
            for block in turn["content"] if isinstance(turn["content"], list) else [None]:
                _block(block, SAID if turn["role"] == "assistant" else GIVEN)
    most = asked.get("max_tokens")
    if not isinstance(most, int) or isinstance(most, bool) or most < 1:
        raise Refused("bad", "The page asked for something that is not allowed: a length.")
    return {"max_tokens": min(most, MOST_ANSWER), "stream": True, "system": _text(asked.get("system"), 60000, "its instructions"), "tools": sent_tools, "messages": messages}


def request_for(asked: dict, room: float) -> dict:
    """What is sent to Anthropic. ``room`` is what may still be spent, in dollars."""
    model, effort = asked.get("model"), asked.get("effort")
    if not isinstance(model, str) or model not in MODELS or effort not in ("low", "medium", "high"):
        raise Refused("bad", "The page asked for something that is not allowed: a model.")
    body = {"model": model, **parts_of(asked), "output_config": {"effort": effort}, "cache_control": {"type": "ephemeral"}, "fallbacks": "default"}
    body["max_tokens"] = affordable(body, room)
    return body


def request_here(asked: dict, model: local_ai.Model, context: int) -> dict:
    """What a model on this computer is given: only what all of the programs know. The page keeps the conversation
    short enough. This stops one that cannot fit, because a program can drop the start of it and say nothing."""
    if local_ai.whole(asked.get("context")) > context:
        raise Refused("full", f"{model.name} can read less at once than when the review began. Start the review again.")
    if not model.tools:
        raise Refused("tools", f"{model.name} is not made to use tools, so it can only take a quick look.")
    body = {"model": model.asked, **parts_of(asked)}
    body["tools"] = [{k: v for k, v in tool.items() if k != "strict"} for tool in body["tools"]]
    body["max_tokens"] = min(body["max_tokens"], context // 4)
    if size_of(body) / FEWEST > context - body["max_tokens"]:
        raise Refused("full", f"The review grew too long for {model.name}, which can read {context:,} tokens at once.")
    return body


def one_answer(asked: dict, model: local_ai.Model, context: int) -> dict:
    """One question on its own to a model on this computer, whose answer is held to a form: a JSON Schema. A small model
    cannot write that wrongly, and needs no tools for it. Asked as OpenAI's programs do, which all three know."""
    if local_ai.whole(asked.get("context")) > context:
        raise Refused("full", f"{model.name} can read less at once than when the review began. Start the review again.")
    schema, most = asked.get("schema"), asked.get("max_tokens")
    if not isinstance(schema, dict) or len(json.dumps(schema)) > 20000 or not isinstance(most, int) or isinstance(most, bool) or most < 1:
        raise Refused("bad", "The page asked for something that is not allowed: the form of an answer.")
    system, question = _text(asked.get("system"), 60000, "its instructions"), _text(asked.get("question"), 400000, "its question")
    # Left alone, a program uses a temperature of about 0.8, which is for writing stories. Reading records wants little.
    body = {"model": model.asked, "stream": True, "stream_options": {"include_usage": True}, "max_tokens": min(most, MOST_ANSWER, context // 3),
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": question}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "answer", "strict": True, "schema": schema}},
            "temperature": 0.2, **model.place.no_thinking}
    if (len(system) + len(question)) / FEWEST > context - body["max_tokens"]:
        raise Refused("full", f"The question is too long for {model.name}, which can read {context:,} tokens at once.")
    return body


def size_of(body: dict) -> int:
    """How many letters are sent."""
    return len(json.dumps([body["system"], body["tools"], body["messages"]], ensure_ascii=False))


def worst(letters: int, model: str) -> tuple[float, float]:
    """Dollars at the very most: for reading so many letters, and for each token of the answer.

    When the model that was asked declines part-way, another goes on, and both are paid. So both are counted, the
    second at the dearest price there is, and nothing is counted on to be read from the cache."""
    price = MODELS[model]
    return letters / LETTERS * (price["kept"] + DEAREST["kept"]) / 1e6, (price["output"] + DEAREST["output"]) / 1e6


def affordable(body: dict, room: float) -> int:
    """The longest answer that cannot go past ``room``, whatever happens."""
    reading, writing = worst(size_of(body), body["model"])
    left = int((room - reading) / writing)
    if left < LEAST_ANSWER:
        raise Refused("limit", "What is left of the money allowed for this is not enough for another question.")
    return min(body["max_tokens"], left)


def cost_of(message: dict) -> float | None:
    """Dollars, or None when the message does not say in a way that makes sense. When one model declined and another
    went on, each attempt is counted at its own price."""
    usage = message.get("usage") or {}
    attempts = usage.get("iterations") or [usage]
    if not isinstance(attempts, list) or not all(isinstance(x, dict) for x in attempts):
        return None
    total = 0.0
    for x in attempts:
        price = _price(x.get("model") or (message.get("model") if len(attempts) == 1 else None))
        for name, of in (("input_tokens", "input"), ("output_tokens", "output"), ("cache_read_input_tokens", "again"), ("cache_creation_input_tokens", "kept")):
            amount = x.get(name, None if of in ("input", "output") else 0)
            amount = 0 if amount is None and of in ("again", "kept") else amount
            if isinstance(amount, bool) or not isinstance(amount, (int, float)) or not 0 <= amount < 1e12:
                return None
            total += amount * price[of] / 1e6
    return total


def _price(model: object) -> dict:
    return KNOWN.get(model, DEAREST) if isinstance(model, str) else DEAREST


# ---------------------------------------------------------------- putting an answer together

class Answer:
    """The message a stream of events adds up to. ``body`` is what was asked, and ``who`` was asked."""

    def __init__(self, body: dict, who: str = "Anthropic") -> None:
        self.body, self.who = body, who
        self.message: dict = {}
        self.blocks: dict[int, dict] = {}
        self.inputs: dict[int, list[str]] = {}
        self.broken: list[str] = []
        self.letters = 0
        self.whole = False

    def take(self, raw: bytes) -> None:
        """One line of the stream."""
        self.add(json.loads(raw))

    def add(self, event: dict) -> None:
        kind = event.get("type")
        if kind == "message_start":
            self.message = dict(event["message"])
            self.message["usage"] = dict(self.message.get("usage") or {})
        elif kind == "content_block_start":
            self.blocks[event["index"]] = dict(event["content_block"])
        elif kind == "content_block_delta":
            block, delta = self.blocks[event["index"]], event["delta"]
            for how, name in (("text_delta", "text"), ("thinking_delta", "thinking")):
                if delta.get("type") == how:
                    block[name] = (block.get(name) or "") + (delta.get(name) or "")
                    self.letters += len(delta.get(name) or "")
            if delta.get("type") == "signature_delta":
                block["signature"] = (block.get("signature") or "") + delta["signature"]
            elif delta.get("type") == "input_json_delta":
                self.inputs.setdefault(event["index"], []).append(delta["partial_json"])
                self.letters += len(delta["partial_json"])
        elif kind == "content_block_stop":
            block = self.blocks[event["index"]]
            if block.get("type") == "tool_use" and event["index"] in self.inputs:
                text = "".join(self.inputs[event["index"]])
                try:
                    block["input"] = json.loads(text or "{}")
                    if not isinstance(block["input"], dict):
                        raise ValueError
                except ValueError:
                    block["input"] = {}
                    self.broken.append(block.get("id") or "")
        elif kind == "message_delta":
            self.message.update({k: v for k, v in (event.get("delta") or {}).items()})
            self.message.setdefault("usage", {}).update({k: v for k, v in (event.get("usage") or {}).items() if v is not None})
        elif kind == "message_stop":
            self.whole = True
        elif kind == "error":
            raise Refused("network", _words(event.get("error")) or f"{self.who} stopped part-way.")

    def content(self) -> list[dict]:
        """The turn, ready to be sent back. When a model declined part-way and another went on, what the first one
        thought and asked for has to be left out, and the mark between the two has to stay where it is."""
        blocks = [self.blocks[i] for i in sorted(self.blocks)]
        last = max((i for i, b in enumerate(blocks) if b.get("type") == "fallback"), default=-1)
        return [b for i, b in enumerate(blocks) if i >= last or b.get("type") in ("text", "fallback")]

    def spent(self) -> float:
        """What it cost. One that was cut off, or that does not say, is counted as the most it can have cost: the model
        thinks before it writes, that is paid for, and nothing shows how much of it there was."""
        said = cost_of(self.message)
        if self.whole and said is not None:
            return said
        prices = [_price(self.message.get("model"))]
        if self.message.get("model") != self.body["model"] or any(b.get("type") == "fallback" for b in self.blocks.values()):
            prices.append(MODELS[self.body["model"]])
        tokens = size_of(self.body) / LETTERS
        return max(said or 0.0, sum(tokens * p["kept"] + self.body["max_tokens"] * p["output"] for p in prices) / 1e6)

    def other(self) -> str:
        """The name of the model that answered when it was not the one that was asked, because that one declined."""
        usage = self.message.get("usage") or {}
        if any(isinstance(x, dict) and x.get("type") == "fallback_message" for x in usage.get("iterations") or []) or any(b.get("type") == "fallback" for b in self.blocks.values()):
            return KNOWN.get(self.message.get("model"), {}).get("name") or "Another model"
        return ""


class Form(Answer):
    """An answer held to a form, in the pieces OpenAI's programs send. Only the text of it is kept, and what it was
    given back as: the JSON in it, or nothing when there is none."""

    def __init__(self, body: dict, who: str) -> None:
        super().__init__(body, who)
        self.text: list[str] = []
        self.part = False  # whether what was given back is only the part that came whole

    def take(self, raw: bytes) -> None:
        if raw.strip() == b"[DONE]":
            self.whole = True
        else:
            self.add(json.loads(raw))

    def add(self, event: dict) -> None:
        if event.get("error"):
            raise Refused("network", _words(event["error"]) or f"{self.who} stopped part-way.")
        if isinstance(event.get("usage"), dict):
            self.message["usage"] = {"input_tokens": event["usage"].get("prompt_tokens")}
        for one in event.get("choices") or []:
            said = one.get("delta") or {}
            if isinstance(said.get("content"), str):
                self.text.append(said["content"])
            self.letters += sum(len(said[k]) for k in ("content", "reasoning_content", "reasoning") if isinstance(said.get(k), str))
            if one.get("finish_reason"):
                self.message["stop_reason"] = str(one["finish_reason"])

    def given(self) -> dict | None:
        text = re.sub(r"^.*</think>", "", "".join(self.text), flags=re.S)
        try:
            got = json.loads(text[text.index("{"):text.rindex("}") + 1])
        except (ValueError, RecursionError):
            got = _came_whole(text) if self.message.get("stop_reason") == "length" else None
            self.part = got is not None
        return got if isinstance(got, dict) else None


def _came_whole(text: str) -> dict | None:
    """The part of an answer that was cut off for its length which came whole: its first entries, and the items of a list
    in it. Half an item is left out, never filled in."""
    start = text.find("{")
    inside, quoted, skip, end, close = "", False, False, 0, ""
    for i in range(max(start, 0), len(text)):
        c = text[i]
        if quoted:
            quoted, skip = skip or c != '"', c == "\\" and not skip
            continue
        if c == '"':
            quoted = True
        elif c in "{[":
            inside += c
            if len(inside) > 9:
                return None
        elif c in "}]":
            inside = inside[:-1]
        if inside in ("{", "{[") and c in ",}]":
            end, close = i + (c != ","), "]}"[len(inside) == 1:]
    try:
        got = json.loads(text[start:end] + close) if end else None
    except (ValueError, RecursionError):
        return None
    return got if isinstance(got, dict) else None


def _words(error: object) -> str:
    text = error.get("message") if isinstance(error, dict) else ""
    return re.sub(r"[^\x20-\x7e]+", " ", text)[:400] if isinstance(text, str) else ""


class _Stay(urllib.request.HTTPRedirectHandler):
    """The key goes to one address. An answer that points somewhere else is an error."""

    def redirect_request(self, *args, **kwargs):  # noqa: D102
        return None


def _open(body: dict, key: str):
    headers = {"Content-Type": "application/json", "Accept": "text/event-stream", "x-api-key": key, "anthropic-version": VERSION, "anthropic-beta": FALLBACK, "User-Agent": "trawl"}
    request = urllib.request.Request(ADDRESS, json.dumps(body, ensure_ascii=False).encode("utf-8", "replace"), headers, method="POST")
    # urllib follows the computer's own proxy settings, which many workplaces need.
    return urllib.request.build_opener(_Stay, urllib.request.HTTPSHandler(context=ssl.create_default_context())).open(request, timeout=QUIET)


def _failed(e: urllib.error.HTTPError) -> Refused:
    try:
        said = _words(json.loads(e.read(65536)).get("error"))
    except (ValueError, OSError, AttributeError, http.client.HTTPException):
        said = ""
    said = f" Anthropic says: {said}" if said else ""
    if e.code == 401:
        return Refused("key", "Anthropic did not accept the key. Close this program and start it again with --set-key to put in another.")
    if e.code in (402, 403):
        return Refused("key", f"The key's account may not do this.{said}")
    if e.code == 413:
        return Refused("bad", "The conversation has become too long to send.")
    if e.code in (429, 529) or e.code >= 500:
        return Refused("busy", f"Anthropic is busy, or the account is over what it may send for now.{said}")
    return Refused("bad", f"Anthropic refused the request ({e.code}).{said}")


def ask(body: dict, key: str, tell, wait=time.sleep) -> Answer:
    """Send one request and put the answer together. ``tell`` is given what is happening, and raises when the page has gone."""
    def lost(kind: str, words: str) -> Refused:
        """It was sent, so it is paid for, and it is not sent again without the person knowing."""
        problem = Refused(kind, words)
        problem.answer = answer
        return problem

    answer = Answer(body)
    for tries in range(1, TRIES + 1):
        try:
            stream = _open(body, key)
            break
        except urllib.error.HTTPError as e:
            with e:
                after, why = e.headers.get("retry-after") or "", _failed(e)
            if why.kind != "busy" or tries == TRIES:
                raise why from None
            pause = min(60, float(after) if re.fullmatch(r"\d{1,6}(\.\d+)?", after) else 4 ** tries)
        except urllib.error.URLError as e:  # it was not sent
            if tries == TRIES:
                raise Refused("network", f"Anthropic could not be reached ({type(e.reason).__name__}).") from None
            pause = 2 ** tries
        except (http.client.HTTPException, OSError):
            raise lost("network", "The connection to Anthropic was cut off before it answered.") from None
        for left in range(round(pause), 0, -1):  # a second at a time, so that Stop is noticed
            tell({"type": "wait", "text": f"Anthropic is busy or cannot be reached. Trying again in {left} s."})
            wait(1)
    try:
        with stream:
            _hear(stream, answer, tell, LONGEST)
    except Refused as e:
        raise lost(e.kind, str(e)) from None
    except Gone:
        raise lost("gone", "Stopped.") from None
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, http.client.HTTPException, OSError):
        raise lost("network", "The connection to Anthropic was cut off part-way.") from None
    return answer


def _hear(lines, answer: Answer, tell, longest: float, most: float = float("inf")) -> None:
    """Takes in a stream until the answer is whole, and says each second how far it is. ``most`` is the most bytes."""
    told, began, came = 0.0, time.monotonic(), 0
    for line in lines:
        came += len(line)
        if came > most:
            raise Refused("network", f"{answer.who} went on for much longer than it was asked to, and was stopped.")
        if line.startswith(b"data:"):
            answer.take(line[5:])
        now = time.monotonic()
        if now - told >= 1:
            told = now
            tell({"type": "going", "letters": answer.letters, "seconds": round(now - began)})
        if answer.whole:
            return
        if now - began > longest:
            raise Refused("network", "The answer took too long and was stopped.")
    raise Refused("network", f"The connection to {answer.who} was cut off part-way.")


def while_told(work, tell):
    """What ``work`` gives, on a thread of its own so that Stop is noticed while a model loads. It ends by itself."""
    out: queue.SimpleQueue = queue.SimpleQueue()

    def run() -> None:
        try:
            out.put((work(), None))
        except Exception as e:  # handed on, and raised where it is waited for
            out.put((None, e))
    threading.Thread(target=run, daemon=True).start()
    began = time.monotonic()
    while True:
        try:
            got, wrong = out.get(timeout=1)
        except queue.Empty:
            tell({"type": "going", "letters": 0, "seconds": round(time.monotonic() - began)})
            continue
        if wrong:
            raise wrong
        return got


def ask_here(body: dict, model: local_ai.Model, tell) -> Answer:
    """The same for a model on this computer. Nothing is paid, so nothing is counted, and nothing is tried again."""
    form = "response_format" in body
    answer = (Form if form else Answer)(body, model.place.name)
    line = local_ai.Line(model, body, "/v1/chat/completions" if form else "/v1/messages")
    try:
        # A piece of an answer is one token or more, and comes as a line of some 200 bytes.
        _hear(line, answer, tell, LONGEST_HERE, 4_000_000 + 1000 * body["max_tokens"])
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Refused("network", f"The answer of {model.place.name} could not be read. Try its newest version.") from None
    finally:
        line.close()
    # Not every program says that it stopped for a tool when it did.
    if answer.message.get("stop_reason") == "end_turn" and any(b.get("type") == "tool_use" for b in answer.blocks.values()):
        answer.message["stop_reason"] = "tool_use"
    return answer


def tokens_read(answer: Answer) -> int:
    """How many tokens the question was, as the program counted them, or 0. What it still had in memory can be left out."""
    usage = answer.message.get("usage") or {}
    parts = [usage.get(k) for k in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")]
    return sum(x for x in parts if isinstance(x, int) and not isinstance(x, bool) and 0 < x < 1 << 40)


class Gone(OSError):
    """The page stopped listening."""


# ---------------------------------------------------------------- the server

class Purse:
    """What was spent, by review and altogether, until the program is closed."""

    def __init__(self, limit: float):
        self.limit, self.spent, self.runs = limit, 0.0, {}
        self.one = threading.Lock()  # one question at a time, so that two cannot spend the same money

    def room(self, run: str, most: float) -> float:
        return min(self.limit - self.spent, most - self.runs.get(run, 0.0))

    def pay(self, run: str, cost: float) -> None:
        self.spent += cost
        self.runs[run] = self.runs.get(run, 0.0) + cost

    def says(self, run: str, cost: float) -> dict:
        return {"cost": round(cost, 6), "run": round(self.runs.get(run, 0.0), 6), "spent": round(self.spent, 6)}

    def tight(self, body: dict, answer: Answer, room: float) -> bool:
        """Whether only two or three more questions would be allowed, so that the page can ask for the ending while it still can."""
        look, last = 16000, 3000  # letters that the next look can give, and tokens for the ending
        letters = size_of(body) + answer.letters + look
        reading, writing = worst(letters, body["model"])
        usual = (letters * DEAREST["again"] + look * DEAREST["kept"]) / LETTERS / 1e6 + last * DEAREST["output"] / 1e6
        return room < reading + last * writing + 2 * usual


TYPES = {".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".svg": "image/svg+xml", ".png": "image/png", ".webmanifest": "application/manifest+json", ".json": "application/json", ".ico": "image/x-icon"}


def index_page() -> bytes:
    """The website's page, told that it is served here, and let ask this program and nobody else."""
    page = (DOCS / "index.html").read_text(encoding="utf-8")
    was, first = "connect-src 'none'", '<meta charset="utf-8">'
    if page.count(was) != 1 or page.count(first) != 1:
        raise RuntimeError("docs/index.html is not as this program expects it.")
    return page.replace(was, "connect-src 'self'").replace(first, first + '\n<meta name="trawl-ai" content="1">').encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "Trawl", ""
    timeout = 60

    def log_message(self, *args) -> None:
        """Nothing is printed: an address can hold the start key, and a request the evidence."""

    # ---- who is asking
    def _here(self) -> bool:
        """The name this was asked under. Another name that leads here is a website trying to pass for this program."""
        return self.headers.get("Host", "") in self.server.names

    def _known(self) -> bool:
        return compare_digest(self.headers.get("X-Trawl-Start", "").encode("utf-8", "replace"), self.server.secret.encode())

    def _send(self, code: int, body: bytes, kind: str) -> None:
        self.send_response(code)
        for name, value in {"Content-Type": kind + ("; charset=utf-8" if kind.startswith(("text/", "application/")) else ""), "Content-Length": str(len(body)), "Cache-Control": "no-store",
                            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin", "X-Frame-Options": "DENY"}.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _no(self, code: int, words: str) -> None:
        self.close_connection = True
        self._send(code, words.encode("utf-8"), "text/plain")

    # ---- the pages
    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        if not self._here():
            return self._no(403, "This is only for the browser on this computer.")
        # These are the public website's own files, so anybody on this computer may have them. Asking is what needs the
        # start key, which is after the # in the address and so is never sent here with it.
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            return self._send(200, index_page(), "text/html")
        file = self.server.files.get(path)
        try:
            body = file.read_bytes() if file else None
        except OSError:
            body = None
        if body is None:
            return self._no(404, "Not here.")
        self._send(200, body, TYPES.get(file.suffix.lower()) or mimetypes.guess_type(file.name)[0] or "application/octet-stream")

    # ---- the AI review
    def do_POST(self) -> None:
        if not self._here() or not self._known() or self.headers.get("Origin") not in self.server.origins:
            return self._no(403, "Only Trawl's own page, in the tab that opened the printed address, can ask.")
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json" or self.path not in ("/ai/status", "/ai/ready", "/ai/message"):
            return self._no(404, "Not here.")
        length = self.headers.get("Content-Length") or ""
        if not length.isascii() or not length.isdigit() or int(length) > MOST_BODY:
            return self._no(413, "That is too long.")
        try:
            asked = json.loads(self.rfile.read(int(length)))
            if not isinstance(asked, dict):
                raise ValueError
        except (ValueError, RecursionError):
            return self._no(400, "That could not be read.")
        if self.path == "/ai/status":
            return self._send(200, json.dumps(self._status()).encode("utf-8"), "application/json")
        if self.path == "/ai/ready":
            return self._send(200, json.dumps(self._ready(asked)).encode("utf-8"), "application/json")
        self._message(asked)

    def _status(self) -> dict:
        why = ""
        try:
            if not find_key():
                why = "There is no Anthropic key yet, so Claude cannot be asked. To use it, close this program and start it again with --set-key."
        except Refused as e:
            why = str(e)
        purse, server = self.server.purse, self.server
        server.here, notes = local_ai.find(server.also)
        return {"why": why, "limit": purse.limit, "spent": round(purse.spent, 6), "notes": notes,
                "models": [] if why else [{k: m[k] for k in ("id", "name", "input", "output", "note")} for m in MODELS.values()],
                "here": [{"id": m.id, "name": m.name, "where": m.place.name, "context": m.context, "tools": m.tools, "longer": local_ai.LONGER[m.place.kind]} for m in server.here.values()]}

    def _model_here(self, asked: dict) -> local_ai.Model | None:
        """The model on this computer that was asked for. Only one that was found and offered can be."""
        name = asked.get("model")
        if not isinstance(name, str) or not name.startswith("local:"):
            return None
        if name not in self.server.here:
            raise Refused("bad", "That model is not there now. Close this page, open it again and choose another.")
        return self.server.here[name]

    def _ready(self, asked: dict) -> dict:
        try:
            model = self._model_here(asked)
            if not model:
                raise Refused("bad", "The page asked for something that is not allowed: a model.")
            return {"context": local_ai.ready(model), "why": ""}
        except (Refused, local_ai.Unfit) as e:
            return {"context": 0, "why": str(e)}

    def _message(self, asked: dict) -> None:
        purse, run, most = self.server.purse, asked.get("run"), asked.get("most")
        self.close_connection = True  # the end of the answer is the end of the connection
        self.send_response(200)
        for name, value in (("Content-Type", "application/x-ndjson; charset=utf-8"), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("Connection", "close")):
            self.send_header(name, value)
        self.end_headers()

        def tell(line: dict) -> None:
            try:
                self.wfile.write(json.dumps(line).encode("utf-8") + b"\n")
                self.wfile.flush()
            except OSError:
                raise Gone from None

        name = run if isinstance(run, str) and 0 < len(run) <= 100 else ""
        cost, held = 0.0, purse.one.acquire(blocking=False)
        try:
            if not held:
                raise Refused("busy", "Another AI review is running. Stop it, or wait for it to finish.")
            if not name or isinstance(most, bool) or not isinstance(most, (int, float)) or not 0 < most <= 10000:
                raise Refused("bad", "The page asked for something that is not allowed: what it may spend.")
            here = self._model_here(asked)
            if here:
                context = while_told(lambda: local_ai.ready(here), tell)
                if "schema" in asked:
                    answer = ask_here(one_answer(asked, here, context), here, tell)
                    tell({"type": "message", "stop": answer.message.get("stop_reason") or "", "answer": answer.given(), "part": answer.part, "context": context, "read": tokens_read(answer), **purse.says(name, 0.0)})
                    return
                answer = ask_here(request_here(asked, here, context), here, tell)
                tell({"type": "message", "stop": answer.message.get("stop_reason") or "", "why": "", "content": answer.content(), "broken": answer.broken, "other": "", "tight": False,
                      "context": context, "read": tokens_read(answer), **purse.says(name, 0.0)})
                return
            key = find_key()
            if not key:
                raise Refused("key", "There is no key yet. Close this program and start it again with --set-key.")
            body = request_for(asked, purse.room(name, most))
            try:
                answer = ask(body, key, tell)
            except Refused as e:
                cost = e.answer.spent() if getattr(e, "answer", None) else 0.0
                purse.pay(name, cost)
                raise
            cost = answer.spent()
            purse.pay(name, cost)
            details = answer.message.get("stop_details")
            stop = answer.message.get("stop_reason") or ""
            tell({"type": "message", "stop": stop, "why": str((details or {}).get("category") or "") if isinstance(details, dict) else "",
                  "content": [] if stop == "refusal" else answer.content(), "broken": answer.broken, "other": answer.other(),
                  "tight": purse.tight(body, answer, purse.room(name, most)), **purse.says(name, cost)})
        except (Refused, local_ai.Unfit) as e:
            try:
                tell({"type": "error", "kind": getattr(e, "kind", "network"), "text": str(e), **purse.says(name, cost)})
            except Gone:
                pass
        except Gone:
            pass
        finally:
            if held:
                purse.one.release()


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, limit: float, also: tuple[str, int] | None = None):
        super().__init__(("127.0.0.1", port), Handler)
        port = self.server_address[1]
        self.names = {f"127.0.0.1:{port}", f"localhost:{port}"}
        self.origins = {"http://" + name for name in self.names}
        self.secret = secrets.token_urlsafe(32)
        # Looked up by name. A path out of a request is never given to the disk: on Windows one can lead to another
        # computer. The service worker is left out, as a kept copy would hide what is changed here.
        self.files = {"/" + p.relative_to(DOCS).as_posix(): p for p in DOCS.rglob("*") if p.is_file() and p.name != "sw.js"}
        self.purse = Purse(limit)
        self.here: dict[str, local_ai.Model] = {}  # the models on this computer, as last looked for
        self.also = also  # where a program listens that is not at its usual address

    def handle_error(self, request, client_address) -> None:
        """A page that was closed is no news, and an error's words could hold what was sent."""

    @property
    def start(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/#start={self.secret}"


def ask_for_key() -> bool:
    print("To let Claude do the AI review you need your own Anthropic API key. You make one at https://platform.claude.com under API keys.")
    print("To use a model on this computer instead, you need no key: start Ollama, LM Studio or llama.cpp's server.")
    print(f"It is kept in {settings_path()}, which only your account on this computer can read.")
    key = getpass.getpass("Paste the key (it is not shown), or press Enter to go on without: ")
    if not key.strip():
        return False
    if not tidy_key(key):
        print("That does not look like a key. Nothing was kept.")
        return False
    print(f"Kept in {write_settings({**read_settings(), 'key': tidy_key(key)})}")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="analyst.py", description="Trawl's website on this computer, with the AI review.")
    parser.add_argument("--port", type=int, default=PORT, help=f"the port on this computer (default {PORT})")
    parser.add_argument("--limit", type=float, help=f"the most it may spend, in dollars, until it is closed (default {LIMIT:g})")
    parser.add_argument("--set-key", action="store_true", help="put in a key, or another one")
    parser.add_argument("--forget-key", action="store_true", help="take the key out of the settings file, and stop")
    parser.add_argument("--local", metavar="ADDRESS", help="where Ollama, LM Studio or llama.cpp's server listens on this computer, if not where it usually does")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser")
    given = parser.parse_args(argv)
    try:
        if given.forget_key:
            kept = read_settings()
            if kept.pop("key", None) is None:
                print("There was no key in the settings file.")
            else:
                print(f"Taken out of {write_settings(kept)}. To stop it working anywhere, delete it at https://platform.claude.com too.")
            return 0
        also = local_ai.address(given.local) if given.local else None
        here = local_ai.find(also)[0]
        if given.set_key or (not find_key() and not here and sys.stdin.isatty()):
            ask_for_key()
        if os.name == "posix" and settings_path().is_file() and settings_path().stat().st_mode & 0o077 and read_settings().get("key"):
            print(f"Other accounts on this computer can read your key. To stop that: chmod 600 {settings_path()}", file=sys.stderr)
        limit = given.limit if given.limit is not None else find_limit()
        key = bool(find_key())
    except (Refused, local_ai.Unfit) as e:
        print(e, file=sys.stderr)
        return 1
    if not 0 < limit <= 10000:
        print("The limit has to be more than 0 and at most 10000 dollars.", file=sys.stderr)
        return 1
    try:
        server = Server(given.port, limit, also)
    except (OSError, OverflowError):
        print(f"Port {given.port} is in use, perhaps by this program in another window. Try --port {given.port + 1}.", file=sys.stderr)
        return 1
    index_page()  # says at once if the page is not as expected
    print(f"Trawl is open at {server.start}")
    if here:
        print(f"Models found on this computer: {len(here)}, in {' and '.join(sorted({m.place.name for m in here.values()}))}.")
    print(f"The AI review may spend up to ${limit:g} with Claude until this is closed." if key else "There is no Anthropic key, so only a model on this computer can be used. Add a key with --set-key.")
    print("Press Ctrl+C to close it.")
    if not given.no_browser:
        webbrowser.open(server.start)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nClosed.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
