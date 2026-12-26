"""The AI review by a model on this computer (backend/local_ai.py and the parts of backend/analyst.py that use it),
against a made-up Ollama, LM Studio and llama.cpp. The answers are shaped as the real programs give them."""
import contextlib
import io
import json
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from backend import analyst, local_ai
from tests.test_analyst import KEY, MODEL, QUESTION, Program, answer

TOOLS = {"capabilities": ["completion", "tools"]}


class Here(BaseHTTPRequestHandler):
    """A program that runs models. ``server.says`` maps a path to (status, object), or to a function of the request."""

    def log_message(self, *args):
        pass

    def _go(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        self.server.asked.append((self.command, self.path, dict(self.headers), body))
        if self.path == "/v1/chat/completions":
            what = self.server.answers.pop(0) if self.server.answers else (200, formed('{"claims": []}'))
        elif self.path == "/v1/messages":
            what = self.server.answers.pop(0) if self.server.answers else (200, answer([{"type": "text", "text": "Hello"}]))
        else:
            what = self.server.says.get(self.path, (404, {"error": "not found"}))
        if callable(what):
            what = what(body)
        code, out = what
        self.send_response(code)
        self.send_header("Connection", "close")
        if code in (301, 302, 307):
            self.send_header("Location", out)
            out = {}
        self.end_headers()
        if isinstance(out, dict):
            return self.wfile.write(json.dumps(out).encode())
        for event in out:
            if isinstance(event, dict) and "type" not in event:
                event = b"data: " + json.dumps(event).encode() + b"\n\n"  # as OpenAI's programs send it
            try:
                if event == "drip":
                    while True:
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        time.sleep(0.05)
                if event == "flood":
                    while True:
                        self.wfile.write(b'event: ping\ndata: {"type": "ping"}\n\n' * 200)
                if event == "wait":
                    self.server.waiting.set()
                    # As the real ones do: they look whether anybody is still there.
                    self.connection.settimeout(8)
                    if self.connection.recv(1) == b"":
                        self.server.dropped.set()
                    return
                self.wfile.write(event if isinstance(event, bytes) else f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode())
                self.wfile.flush()
            except OSError:
                self.server.dropped.set()
                return

    do_GET = do_POST = _go


def formed(text, stop="stop", usage=(700, 40), **more):
    """An answer held to a form, in the pieces all three programs send."""
    piece = lambda delta, end=None: {"object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": end}]}
    half = len(text) // 2
    return [piece({"role": "assistant", "content": None}), *([piece(more)] if more else []), piece({"content": text[:half]}), piece({"content": text[half:]}), piece({}, stop),
            {"object": "chat.completion.chunk", "choices": [], "usage": {"prompt_tokens": usage[0], "completion_tokens": usage[1]}}, b"data: [DONE]\n\n"]


FORM = {"type": "object", "properties": {"claims": {"type": "array"}}, "required": ["claims"]}


def ollama(*models, context=32768, loaded=True, shown=None):
    """What an Ollama with these models says. A model is a name, or a name and what /api/tags adds to it."""
    rows = [(m, {}) if isinstance(m, str) else m for m in models]
    state = {"loaded": loaded}

    def load(body):
        state["loaded"] = True
        return 200, {"model": body["model"], "done": True}

    return {"/api/tags": (200, {"models": [{"name": n, "model": n, "size": 1, **more} for n, more in rows]}),
            "/api/show": lambda body: (200, {**TOOLS, **(shown or {}).get(body["model"], {})}) if body["model"] in [n for n, _ in rows] else (404, {"error": "model not found"}),
            "/api/ps": lambda body: (200, {"models": [{"name": n, "model": n, "context_length": context} for n, _ in rows] if state["loaded"] else []}),
            "/api/generate": load}


def lmstudio(*rows):
    return {"/api/v1/models": (200, {"models": [{"type": "llm", "display_name": "", "capabilities": {"trained_for_tool_use": True}, "loaded_instances": [], **row} for row in rows]})}


def llama(context=32768):
    return {"/props": (200, {"default_generation_settings": {"n_ctx": context}, "model_path": "/home/someone/models/Small-Q4.gguf", "total_slots": 1})}


class Local(Program):
    """The program with one made-up program that runs models beside it."""

    def setUp(self):
        super().setUp()
        self.here = ThreadingHTTPServer(("127.0.0.1", 0), Here)
        self.here.daemon_threads = True
        self.here.asked, self.here.answers, self.here.says, self.here.waiting, self.here.dropped = [], [], ollama("small:4b"), threading.Event(), threading.Event()
        threading.Thread(target=self.here.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.here.server_close)
        self.addCleanup(self.here.shutdown)
        self.there = self.here.server_address[1]
        self.usual("ollama")

    def usual(self, kind):
        patch = mock.patch.object(local_ai, "USUAL", ((kind, self.there),))
        patch.start()
        self.addCleanup(patch.stop)
        self.kind = kind

    def status(self):
        got, body = self.ask("/ai/status", {})
        self.assertEqual(got.status, 200)
        return json.loads(body)

    def ready(self, model):
        return json.loads(self.ask("/ai/ready", {"model": model})[1])

    def id(self, name="small:4b"):
        return f"local:{self.kind}:{self.there}:{name}"

    def chat(self, **changes):
        self.status()
        return self.question(**{"model": self.id(), **changes})

    def form(self, model="", **changes):
        """One question whose answer is held to a form."""
        if not model:
            self.status()
        got, body = self.ask("/ai/message", {"run": "r1", "most": 1, "model": model or self.id(), "context": 8192, "max_tokens": 1800, "system": "Be brief.", "question": "What was run?", "schema": FORM, **changes})
        lines = [json.loads(x) for x in body.splitlines()]
        return lines[-1], lines[:-1]

    def questions(self):
        return [x for x in self.here.asked if x[1] == "/v1/messages"]


class WhereItGoes(Local):
    def test_only_this_computer(self):
        for text, want in (("http://127.0.0.1:9000", ("127.0.0.1", 9000)), ("localhost:9000/", ("127.0.0.1", 9000)), ("HTTP://LOCALHOST:1", ("127.0.0.1", 1)), ("[::1]:9000", ("::1", 9000))):
            self.assertEqual(local_ai.address(text), want)
        for text in ("http://192.168.1.5:11434", "http://example.com:11434", "http://127.0.0.1.example.com:80", "http://127.0.0.1:80@example.com:80", "http://127.0.0.1:80/x", "https://127.0.0.1:80", "http://0.0.0.0:80", "127.0.0.1",
                     "http://127.0.0.1:0", "http://127.0.0.1:70000", "http://127.1:80", "http://localhost.:80", "http://127.0.0.1:80\nx", "", "file:///etc/passwd", "http://[::1%25eth0]:80", "http://127.0.0.1:٣٤٥"):
            with self.subTest(text), self.assertRaises(local_ai.Unfit):
                local_ai.address(text)

    def test_neither_the_key_nor_anything_for_anthropic_goes_with_it(self):
        last, _ = self.chat()
        self.assertEqual((last["type"], last["cost"], last["run"], last["spent"]), ("message", 0, 0, 0))
        method, path, headers, body = self.questions()[0]
        self.assertEqual(set(body), {"model", "max_tokens", "stream", "system", "tools", "messages"})
        self.assertEqual(body["model"], "small:4b")
        self.assertNotIn("strict", body["tools"][0])
        self.assertEqual(self.fake.asked, [], "Anthropic was not asked")
        self.assertNotIn(KEY, json.dumps(self.here.asked))
        self.assertNotIn(self.server.secret, json.dumps(self.here.asked))
        self.assertFalse({k.lower() for k in headers} & {"x-api-key", "authorization", "cookie", "origin", "anthropic-beta"})

    def test_it_does_not_go_through_a_proxy_or_follow_a_redirect(self):
        with mock.patch.dict("os.environ", {"http_proxy": f"http://127.0.0.1:{self.fake.server_address[1]}", "HTTP_PROXY": f"http://127.0.0.1:{self.fake.server_address[1]}", "all_proxy": f"http://127.0.0.1:{self.fake.server_address[1]}"}):
            self.assertEqual(self.chat()[0]["type"], "message")
            self.here.answers = [(307, f"http://127.0.0.1:{self.fake.server_address[1]}/v1/messages")]
            self.assertEqual(self.chat()[0]["type"], "error")
        self.assertEqual(self.fake.asked, [])

    def test_a_model_in_a_cloud_is_never_offered_or_asked(self):
        away = {"remote_host": "https://ollama.com:443", "remote_model": "big"}
        self.here.says = ollama("small:4b", ("big:cloud", {}), ("large-cloud", {}), ("renamed", away), "hidden", shown={"hidden": away})
        got = self.status()
        self.assertEqual([m["name"] for m in got["here"]], ["small:4b"])
        self.assertIn("4 left out, because they run in Ollama's cloud", got["notes"][0])
        # Asked about one of those, Ollama asks its cloud.
        self.assertEqual(sorted(x[3]["model"] for x in self.here.asked if x[1] == "/api/show"), ["hidden", "small:4b"])
        for name in ("big:cloud", "renamed", "hidden"):
            self.assertEqual(self.question(model=self.id(name))[0]["kind"], "bad")
        # One that was here and is now passed on.
        self.here.says = ollama("small:4b", shown={"small:4b": away})
        self.assertIn("cloud", self.question(model=self.id())[0]["text"])
        self.assertEqual(self.questions(), [])

    def test_only_what_was_found_can_be_asked(self):
        for name in (self.id(), self.id("other"), "local:", "local:ollama:80:x", "local:ollama:11434:../x", "small:4b", 5, None, ["local:"], {}):
            with self.subTest(name):
                self.assertEqual(self.question(model=name)[0]["type"], "error")
        self.assertEqual(self.here.asked, [])

    def test_the_same_parts_are_refused_as_for_anthropic(self):
        for changes in ({"tools": [{"type": "web_search_20260318", "name": "web_search"}]}, {"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "url", "url": "http://example.com"}}]}]},
                        {"messages": [{"role": "system", "content": "x"}]}, {"messages": []}, {"system": 5}, {"max_tokens": 0}):
            with self.subTest(changes):
                self.assertEqual(self.chat(**changes)[0]["kind"], "bad")
        self.assertEqual(self.questions(), [])

    def test_another_page_cannot_reach_it(self):
        self.status()
        for path in ("/ai/ready", "/ai/message", "/ai/status"):
            self.assertEqual(self.ask(path, {"model": self.id()}, X_Trawl_Start="wrong")[0].status, 403)
            self.assertEqual(self.ask(path, {"model": self.id()}, Origin="https://example.com")[0].status, 403)


class WhatThereIs(Local):
    def test_ollama(self):
        self.here.says = ollama("small:4b", "words-only", "numbers", shown={"words-only": {"capabilities": ["completion"]}, "numbers": {"capabilities": ["embedding"]}})
        got = self.status()
        self.assertEqual(got["here"], [{"id": self.id(name), "name": name, "where": "Ollama", "context": 0, "tools": tools, "longer": local_ai.LONGER["ollama"]} for name, tools in (("small:4b", True), ("words-only", False))])
        self.assertEqual(got["notes"], ["Ollama: 1 left out, because it is not made to answer questions."])
        self.assertEqual(got["models"][0]["id"], MODEL)

    def test_ollama_loads_a_model_to_see_how_much_it_can_read(self):
        self.here.says = ollama("small:4b", loaded=False, context=4096)
        self.status()
        self.assertEqual(self.ready(self.id()), {"context": 4096, "why": ""})
        self.assertEqual([x[3] for x in self.here.asked if x[1] == "/api/generate"], [{"model": "small:4b", "stream": False}])

    def test_what_another_program_loaded_it_with_is_not_believed(self):
        # As Ollama does it: what is loaded is loaded anew when the next question is to be read another way.
        self.here.says, reads = ollama("small:4b"), {"now": 131072}
        self.here.says["/api/ps"] = lambda body: (200, {"models": [{"name": "small:4b", "model": "small:4b", "context_length": reads["now"]}]})
        self.here.says["/api/generate"] = lambda body: (reads.update(now=4096), (200, {"done": True}))[1]
        self.status()
        self.assertEqual(self.ready(self.id())["context"], 4096)
        reads["now"] = 131072
        self.assertEqual(self.question(model=self.id(), context=4096)[0]["context"], 4096)

    def test_a_program_that_never_ends_an_answer(self):
        self.here.says = {**ollama("small:4b"), "/api/tags": (200, ["drip"])}
        with mock.patch.object(local_ai, "LOOKING", 0.6):
            began = time.monotonic()
            got = self.status()
            self.assertLess(time.monotonic() - began, 3)
        self.assertEqual((got["here"], len(got["models"]) > 0), ([], True), "Claude can still be asked")
        # One of its models only.
        self.here.says = {**ollama("small:4b", "slow"), "/api/show": lambda body: (200, TOOLS) if body["model"] == "small:4b" else (200, ["drip"])}
        with mock.patch.object(local_ai, "LOOKING", 0.6):
            got = self.status()
        self.assertEqual([m["name"] for m in got["here"]], ["small:4b"])
        self.assertIn("did not say in time", got["notes"][0])

    def test_a_model_that_does_not_load(self):
        self.here.says = {**ollama("small:4b", loaded=False), "/api/generate": (500, {"error": "not enough\nmemory"})}
        self.status()
        self.assertEqual(self.ready(self.id()), {"context": 0, "why": "Ollama could not load small:4b. not enough memory"})
        self.here.says = {**ollama("small:4b", loaded=False), "/api/ps": (200, {"models": []})}
        self.assertIn("did not say how much", self.ready(self.id())["why"])

    def test_lm_studio(self):
        self.usual("lmstudio")
        rows = [{"key": "maker/one", "display_name": "One", "loaded_instances": [{"id": "maker/one:2", "config": {"context_length": 40000}}]}, {"key": "maker/two", "display_name": "Two"},
                {"key": "maker/plain", "capabilities": {"trained_for_tool_use": False}}, {"key": "embed", "type": "embedding"}]
        self.here.says = lmstudio(*rows)
        got = self.status()
        self.assertEqual([(m["id"], m["name"], m["context"], m["where"], m["tools"]) for m in got["here"]],
                         [(self.id("maker/one:2"), "One", 40000, "LM Studio", True), (self.id("maker/two"), "Two", 0, "LM Studio", True), (self.id("maker/plain"), "maker/plain", 0, "LM Studio", False)])
        self.assertEqual(got["notes"], [])
        self.assertEqual(self.ready(self.id("maker/one:2"))["context"], 40000)

        def load(body):
            self.assertEqual(body, {"model": "maker/two"})
            rows[1]["loaded_instances"] = [{"id": "maker/two", "config": {"context_length": 8192}}]
            self.here.says.update(lmstudio(*rows))
            return 200, {"status": "loaded"}
        self.here.says["/api/v1/models/load"] = load
        self.assertEqual(self.ready(self.id("maker/two"))["context"], 8192)
        self.here.says = {"/api/v1/models": (401, {"error": "no token"})}
        got = self.status()
        self.assertEqual((got["here"], "asks for a token" in got["notes"][0]), ([], True))

    def test_llama(self):
        self.usual("llama")
        self.here.says = llama()
        got = self.status()["here"]
        self.assertEqual([(m["name"], m["context"], m["where"]) for m in got], [("Small-Q4.gguf", 32768, "llama.cpp")])
        self.assertEqual(self.ready(got[0]["id"])["context"], 32768)
        self.assertEqual(self.question(model=got[0]["id"])[0]["type"], "message")
        # One that cannot use tools leaves them out and says nothing.
        self.here.says["/props"][1]["chat_template_caps"] = {"supports_tools": False}
        self.assertEqual(self.question(model=got[0]["id"])[0]["type"], "error")
        got = self.status()
        self.assertEqual(([m["tools"] for m in got["here"]], got["notes"]), ([False], []))
        last = self.question(model=got["here"][0]["id"])[0]
        self.assertEqual((last["kind"], "only take a quick look" in last["text"]), ("tools", True))
        self.assertEqual(self.form(got["here"][0]["id"])[0]["answer"], {"claims": []})

    def test_an_address_of_its_own_can_be_any_of_them(self):
        for says, where in ((ollama("small:4b"), "Ollama"), (lmstudio({"key": "a"}), "LM Studio"), (llama(), "llama.cpp")):
            self.here.says = says
            with mock.patch.object(local_ai, "USUAL", ()):
                self.assertEqual([m.place.name for m in local_ai.find(("127.0.0.1", self.there))[0].values()], [where])
        # Some versions of llama.cpp answer as Ollama does as well.
        self.here.says = {**ollama("x", shown={"x": {"capabilities": ["completion"]}}), **llama()}
        with mock.patch.object(local_ai, "USUAL", ()):
            self.assertEqual([m.place.name for m in local_ai.find(("127.0.0.1", self.there))[0].values()], ["llama.cpp"])
        self.here.says = {}
        with mock.patch.object(local_ai, "USUAL", ()):
            models, notes = local_ai.find(("127.0.0.1", self.there))
        self.assertEqual((models, len(notes)), ({}, 1))

    def test_something_else_at_that_address(self):
        for says in ({}, {"/api/tags": (200, {"models": "x"})}, {"/api/tags": (200, {"models": [5, None, {}, {"name": 5}, {"name": "\u0000"}]})}, {"/api/tags": (500, {})}, {"/api/tags": (302, "http://example.com/")}):
            with self.subTest(says):
                self.here.says = says
                self.assertEqual(self.status()["here"], [])
        for kind, says in (("lmstudio", {"/api/v1/models": (200, {"models": [{"type": "llm", "key": 5}, {"type": "llm", "key": "a", "loaded_instances": "x", "capabilities": {"trained_for_tool_use": 1}}]})}),
                           ("llama", {"/props": (200, {"default_generation_settings": {"n_ctx": "9"}})}), ("llama", {"/props": (200, {"default_generation_settings": {"n_ctx": -9}})})):
            self.usual(kind)
            self.here.says = says
            self.assertIsInstance(self.status()["here"], list)

    def test_none_running(self):
        with mock.patch.object(local_ai, "USUAL", (("ollama", 1),)):
            got = self.status()
        self.assertEqual((got["here"], got["notes"], len(got["models"]) > 0), ([], [], True))

    def test_no_key_is_needed(self):
        analyst.write_settings({})
        got = self.status()
        self.assertEqual((got["models"], len(got["here"]), "--set-key" in got["why"]), ([], 1, True))
        self.assertEqual(self.question(model=self.id())[0]["type"], "message")
        self.assertEqual(self.question()[0]["kind"], "key")


class OneQuestion(Local):
    def test_an_answer_with_a_tool(self):
        self.here.answers = [(200, answer([{"type": "thinking", "thinking": "Hm.", "signature": ""}, {"type": "tool_use", "id": "call_1", "name": "look", "input": {"at": "C:\\Temp"}}], stop="tool_use", usage={"input_tokens": 900, "output_tokens": 30}))]
        last, before = self.chat()
        self.assertEqual((last["stop"], last["context"], last["read"], last["broken"], last["tight"]), ("tool_use", 32768, 900, [], False))
        self.assertEqual(last["content"][1]["input"], {"at": "C:\\Temp"})
        self.here.answers = [(200, answer([{"type": "tool_use", "id": "call_1", "name": "look", "input": {}}], stop="end_turn"))]
        self.assertEqual(self.chat()[0]["stop"], "tool_use", "it asked for a tool, whatever it says it stopped for")

    def test_an_answer_as_llama_cpp_gives_it(self):
        # Its parts are closed at the end, when later ones have begun, and there are lines with nothing in them.
        made = lambda **x: x
        self.here.answers = [(200, [made(type="message_start", message=made(id="m", type="message", role="assistant", content=[], usage=made(input_tokens=70, cache_read_input_tokens=300, output_tokens=0))), b":\n\n",
            made(type="content_block_start", index=0, content_block=made(type="thinking", thinking="")), made(type="content_block_delta", index=0, delta=made(type="thinking_delta", thinking="Hm.")),
            made(type="content_block_start", index=1, content_block=made(type="tool_use", id="a", name="look", input={})), made(type="content_block_delta", index=1, delta=made(type="input_json_delta", partial_json='{"at":')),
            made(type="content_block_delta", index=1, delta=made(type="input_json_delta", partial_json='"x"}')), made(type="content_block_delta", index=0, delta=made(type="signature_delta", signature="")),
            made(type="content_block_stop", index=0), made(type="content_block_stop", index=1), made(type="message_delta", delta=made(stop_reason="tool_use", stop_sequence=None), usage=made(output_tokens=9), timings=made(cache_n=0)), made(type="message_stop")])]
        last, _ = self.chat()
        self.assertEqual((last["stop"], last["read"], last["broken"], last["content"][1]["input"], last["content"][0]["thinking"]), ("tool_use", 370, [], {"at": "x"}, "Hm."))

    def test_the_answer_is_no_longer_than_a_quarter_of_what_it_can_read(self):
        self.here.says = ollama("small:4b", context=16384)
        self.chat(max_tokens=20000)
        self.assertEqual(self.questions()[-1][3]["max_tokens"], 4096)

    def test_a_question_that_cannot_fit_is_not_asked(self):
        self.here.says = ollama("small:4b", context=16384)
        last, _ = self.chat(messages=[{"role": "user", "content": "x" * 70000}])
        self.assertEqual((last["kind"], self.questions()), ("full", []))
        self.assertIn("16,384", last["text"])

    def test_one_that_was_set_to_read_less_meanwhile_is_not_asked(self):
        self.here.says = ollama("small:4b", context=16384)
        last, _ = self.chat(context=32768)
        self.assertEqual((last["kind"], self.questions()), ("full", []))
        self.assertIn("Start the review again", last["text"])
        self.assertEqual(self.chat(context=16384)[0]["type"], "message")

    def test_it_can_be_quiet_for_long_and_says_so(self):
        def slow(body):
            time.sleep(2.3)
            return 200, answer([{"type": "text", "text": "Hello"}])
        self.here.answers = [slow]
        last, before = self.chat()
        self.assertEqual(last["type"], "message")
        self.assertGreaterEqual(len(before), 2)
        self.assertEqual({x["letters"] for x in before[:2]}, {0})
        self.assertGreaterEqual(max(x["seconds"] for x in before), 1)

    def start_and_leave(self):
        line = socket.create_connection(("127.0.0.1", self.port))
        body = json.dumps({**QUESTION, "model": self.id()}).encode()
        line.sendall(f"POST /ai/message HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nOrigin: http://127.0.0.1:{self.port}\r\nX-Trawl-Start: {self.server.secret}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        return line

    def test_stop_reaches_a_model_that_is_still_reading(self):
        self.status()
        self.here.answers = [(200, ["wait"])]
        line = self.start_and_leave()
        self.assertTrue(self.here.waiting.wait(5))
        line.close()
        self.assertTrue(self.here.dropped.wait(6), "the program was told that nobody listens")
        self.free()

    def free(self):
        """Another review can start."""
        for _ in range(50):
            if self.server.purse.one.acquire(blocking=False):
                break
            time.sleep(0.1)
        else:
            self.fail("another review cannot start")

    def test_stop_reaches_a_model_that_is_still_loading(self):
        self.status()
        self.here.says["/api/generate"] = (200, ["wait"])
        line = self.start_and_leave()
        self.assertTrue(self.here.waiting.wait(5))
        line.close()
        self.free()

    def test_an_answer_that_never_ends(self):
        self.here.answers = [(200, ["flood"])]
        began = time.monotonic()
        last, _ = self.chat(max_tokens=10)
        self.assertIn("much longer than it was asked to", last["text"])
        self.assertLess(time.monotonic() - began, 10)
        self.free()

    def test_a_reader_that_nobody_listens_to_ends(self):
        self.here.answers = [(200, ["flood"])]
        self.status()
        before = threading.active_count()
        line = local_ai.Line(self.server.here[self.id()], {"model": "small:4b"})
        next(iter(line))
        time.sleep(0.5)
        self.assertLessEqual(line.came.qsize(), 64)
        line.close()
        for _ in range(60):
            if threading.active_count() <= before:
                break
            time.sleep(0.1)
        self.assertLessEqual(threading.active_count(), before + 1)

    def test_what_can_go_wrong(self):
        whole = answer([{"type": "text", "text": "Hello"}])
        for what, words in (((400, {"type": "error", "error": {"type": "invalid_request_error", "message": "does not support tools"}}), "does not support tools"), ((400, {"error": "too long"}), "too long"), ((401, {}), "key or a token"),
                            ((404, {"error": {"message": "no such page"}}), "newest version"), ((500, {"error": {"message": 5}}), "refused the question (500)"), ((200, whole[:3]), "cut off"), ((200, []), "cut off"),
                            ((200, [b"data: {not json\n\n"]), "could not be read"), ((200, [b"data: [1]\n\n"]), "could not be read"), ((200, [{"type": "content_block_delta", "index": 4, "delta": {}}]), "could not be read"),
                            ((200, [*whole[:2], {"type": "error", "error": {"message": "out of memory"}}]), "out of memory")):
            with self.subTest(words):
                self.here.answers = [what]
                last, _ = self.chat()
                self.assertEqual((last["type"], last["cost"]), ("error", 0))
                self.assertIn(words, last["text"])
                self.assertNotIn("Anthropic", last["text"])
        self.assertEqual(len(self.questions()), 11, "nothing is asked twice")
        self.assertEqual(self.chat()[0]["type"], "message")

    def test_a_program_that_has_gone(self):
        self.status()
        self.here.shutdown()
        self.here.server_close()
        self.assertIn("did not answer", self.question(model=self.id())[0]["text"])

    def test_the_count_of_what_was_read(self):
        one = analyst.Answer({})
        for usage, want in (({"input_tokens": 10, "cache_read_input_tokens": 90}, 100), ({"input_tokens": "9"}, 0), ({"input_tokens": -4, "cache_read_input_tokens": True}, 0), ({}, 0), (None, 0)):
            one.message = {"usage": usage}
            self.assertEqual(analyst.tokens_read(one), want)


class HeldToAForm(Local):
    """One question on its own, for a quick look."""

    def asked(self):
        return [x[3] for x in self.here.asked if x[1] == "/v1/chat/completions"]

    def test_the_answer_comes_back_as_what_it_says(self):
        self.here.answers = [(200, formed('{"claims": [{"title": "One"}]}'))]
        last, _ = self.form()
        self.assertEqual((last["type"], last["answer"], last["stop"], last["read"], last["cost"]), ("message", {"claims": [{"title": "One"}]}, "stop", 700, 0))
        body = self.asked()[0]
        self.assertEqual(body["response_format"], {"type": "json_schema", "json_schema": {"name": "answer", "strict": True, "schema": FORM}})
        self.assertLess(body["temperature"], 0.5, "little is left to chance")
        self.assertEqual(body["messages"], [{"role": "system", "content": "Be brief."}, {"role": "user", "content": "What was run?"}])
        self.assertEqual((body["model"], body["stream"], body["max_tokens"]), ("small:4b", True, 1800))
        self.assertEqual(self.questions(), [])

    def test_each_program_is_told_to_answer_at_once_in_its_own_way(self):
        for kind, says, more in (("ollama", ollama("m"), {"reasoning_effort": "none"}), ("lmstudio", lmstudio({"key": "m", "loaded_instances": [{"id": "m", "config": {"context_length": 32768}}]}), {}), ("llama", llama(), {"chat_template_kwargs": {"enable_thinking": False}})):
            with self.subTest(kind):
                self.usual(kind)
                self.here.says = says
                self.assertEqual(self.form(self.status()["here"][0]["id"])[0]["type"], "message")
                self.assertEqual({k: v for k, v in self.asked()[-1].items() if k in ("reasoning_effort", "chat_template_kwargs")}, more)

    def test_an_answer_that_cannot_be_read_is_nothing_and_no_error(self):
        for text, want in (('{"claims": [{"ti', None), ("I think it was mshta.", None), ("[1, 2]", None), ("", None), ('<think>{"no": 1}</think>\n{"claims": []}', {"claims": []}), ('```json\n{"claims": []}\n```', {"claims": []}), ("[" * 100000, None), ('{"a":' * 100000 + "}", None)):
            with self.subTest(text[:30]):
                self.here.answers = [(200, formed(text, reasoning_content="Hm, {."))]
                last, _ = self.form()
                self.assertEqual((last["type"], last["answer"]), ("message", want))

    def test_of_an_answer_that_was_cut_off_what_came_whole_is_kept(self):
        claim = '{"title": "One, {two}", "refs": ["F1", "F2"]}'
        for text, want in ((f'{{"claims": [{claim}, {claim}, {{"title": "Thr', {"claims": [json.loads(claim)] * 2}), (f'{{"claims": [{claim}', {"claims": [json.loads(claim)]}), (f'{{"claims": [{claim}]', {"claims": [json.loads(claim)]}),
                           ('{"summary": "He said \\"no, {\\".", "next": ["a", "b, c", "d', {"summary": 'He said "no, {".', "next": ["a", "b, c"]}), ('{"summary": "It began, and', None), ('{"claims": [{"title": "One", "refs": ["F1"', None),
                           ('{"claims": [' + "[" * 100000, None), ("No.", None), ("", None)):
            with self.subTest(text[-30:]):
                self.here.answers = [(200, formed(text, "length"))]
                last, _ = self.form()
                self.assertEqual((last["type"], last["stop"], last["answer"], last["part"]), ("message", "length", want, want is not None))
        self.here.answers = [(200, formed('{"claims": []}  ', "length")), (200, formed(f'{{"claims": [{claim}, {{"ti'))]
        self.assertEqual([(last["answer"], last["part"]) for last, _ in (self.form(), self.form())], [({"claims": []}, False), (None, False)], "whole after all, and one that stopped by itself")

    def test_what_can_go_wrong(self):
        whole = formed('{"claims": []}')
        for what, words in (((400, {"error": {"message": "response_format is not known"}}), "response_format is not known"), ((200, whole[:4]), "cut off"), ((200, [b"data: {not json\n\n"]), "could not be read"), ((200, [b"data: [1]\n\n"]), "could not be read"),
                            ((200, [b'data: {"choices": 5}\n\n']), "could not be read"), ((200, [whole[0], {"error": {"message": "out of memory"}}]), "out of memory")):
            with self.subTest(words):
                self.here.answers = [what]
                last, _ = self.form()
                self.assertEqual(last["type"], "error")
                self.assertIn(words, last["text"])

    def test_only_what_it_should_be_asked(self):
        for change in ({"schema": "x"}, {"schema": None}, {"schema": {"a": "x" * 30000}}, {"question": 5}, {"question": [{"type": "text", "text": "x"}]}, {"system": None}, {"max_tokens": 0}, {"max_tokens": True}, {"max_tokens": "9"}):
            with self.subTest(str(change)[:40]):
                self.assertEqual(self.form(**change)[0]["kind"], "bad")
        self.assertEqual(self.form(question="x" * 200000)[0]["kind"], "full")
        self.assertEqual(self.form(context=65536)[0]["kind"], "full")
        self.assertEqual(self.asked(), [])

    def test_claude_is_never_asked_this_way(self):
        self.assertEqual(self.form(MODEL)[0]["type"], "error")
        self.assertEqual((self.asked(), self.questions()), ([], []))


class Starting(Local):
    def start(self, *given, tty=True):
        out, err, seen = io.StringIO(), io.StringIO(), []
        with mock.patch.object(analyst.Server, "serve_forever", lambda s: seen.append(s)), mock.patch.object(analyst, "ask_for_key", lambda: seen.append("asked for a key")), mock.patch("sys.stdin") as tin, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            tin.isatty.return_value = tty
            code = analyst.main(["--no-browser", "--port", "0", *given])
        return code, out.getvalue(), err.getvalue(), seen

    def test_a_key_is_only_asked_for_when_there_is_nothing_else(self):
        analyst.write_settings({})
        code, out, _, seen = self.start()
        self.assertEqual((code, len(seen)), (0, 1))
        self.assertIn("Models found on this computer: 1, in Ollama.", out)
        self.assertIn("only a model on this computer can be used", out)
        with mock.patch.object(local_ai, "USUAL", ()):
            self.assertEqual(self.start()[3][0], "asked for a key")

    def test_another_address(self):
        with mock.patch.object(local_ai, "USUAL", ()):
            code, out, _, seen = self.start("--local", f"http://localhost:{self.there}")
        self.assertEqual((code, seen[0].also), (0, ("127.0.0.1", self.there)))
        self.assertIn("Models found on this computer: 1", out)
        code, _, err, seen = self.start("--local", "http://192.168.1.5:11434")
        self.assertEqual((code, seen), (1, []))
        self.assertIn("Not an address on this computer", err)


if __name__ == "__main__":
    unittest.main()
