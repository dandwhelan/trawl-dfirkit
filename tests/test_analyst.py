"""The program that serves the website on this computer with the AI review (backend/analyst.py), against a made-up
Anthropic on this computer. Nothing here asks the real one."""
import contextlib
import http.client
import io
import json
import os
import re
import socket
import stat
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from backend import analyst, local_ai

KEY = "sk-made-up-key-for-the-tests-0123456789"
MODEL = next(iter(analyst.MODELS))
OTHER = max((m for m in analyst.KNOWN if m not in analyst.MODELS), key=lambda m: analyst.KNOWN[m]["output"])  # one that takes over, the dearest
QUESTION = {"run": "r1", "most": 5, "model": MODEL, "effort": "low", "max_tokens": 4000, "system": "Look.", "tools": [{"name": "look", "description": "Looks", "input_schema": {"type": "object"}, "strict": True}],
            "messages": [{"role": "user", "content": "What happened?"}]}


def answer(blocks, stop="end_turn", usage=None, model=MODEL, details=None, start_usage=None):
    """The events of a stream, with every text and input in two halves."""
    events = [{"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": model, "content": [], "stop_reason": None, "usage": start_usage or {"input_tokens": 1000, "output_tokens": 1}}}, {"type": "ping"}]
    for i, block in enumerate(blocks):
        kind = block["type"]
        empty = {"text": {"text": ""}, "thinking": {"thinking": "", "signature": ""}, "tool_use": {"input": {}}}.get(kind, {})
        events.append({"type": "content_block_start", "index": i, "content_block": {**block, **empty}})
        parts = {"text": [("text_delta", "text", block.get("text"))], "thinking": [("thinking_delta", "thinking", block.get("thinking")), ("signature_delta", "signature", block.get("signature"))],
                 "tool_use": [("input_json_delta", "partial_json", block.get("raw") or json.dumps(block.get("input")))]}.get(kind, [])
        for how, name, text in parts:
            for half in (text[: len(text) // 2], text[len(text) // 2:]):
                events.append({"type": "content_block_delta", "index": i, "delta": {"type": how, name: half}})
        events.append({"type": "content_block_stop", "index": i})
    events.append({"type": "message_delta", "delta": {"stop_reason": stop, "stop_details": details}, "usage": usage or {"output_tokens": 100}})
    return [*events, {"type": "message_stop"}]


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.asked.append(("GET", dict(self.headers), None))
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.asked.append(("POST", dict(self.headers), body))
        code, headers, what = self.server.answers.pop(0) if self.server.answers else (200, {}, answer([{"type": "text", "text": "Hello"}]))
        if code == "drop":
            return self.connection.shutdown(socket.SHUT_RDWR)
        self.send_response(code)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if isinstance(what, dict):
            return self.wfile.write(json.dumps(what).encode())
        for event in what:
            if event != "wait" and event["type"] == "message_delta" and "iterations" not in event["usage"]:  # no longer than it was allowed to be
                event = {**event, "usage": {"output_tokens": min(event["usage"]["output_tokens"], body["max_tokens"])}}
            if event == "wait":
                self.server.waiting.set()
                self.server.go.wait(10)
                continue
            try:
                self.wfile.write(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode())
                self.wfile.flush()
            except OSError:
                self.server.dropped.set()
                return


class Program(unittest.TestCase):
    limit = 10.0

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.settings = Path(self.folder.name) / "in" / "ai.json"
        self.fake = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        self.fake.daemon_threads = True
        self.fake.asked, self.fake.answers, self.fake.go, self.fake.waiting, self.fake.dropped = [], [], threading.Event(), threading.Event(), threading.Event()
        kept = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "anthropic_api_key")}
        for patch in (mock.patch.dict(os.environ, {**kept, "TRAWL_AI_SETTINGS": str(self.settings)}, clear=True), mock.patch.object(analyst, "ADDRESS", f"http://127.0.0.1:{self.fake.server_address[1]}/v1/messages"),
                      mock.patch.object(local_ai, "USUAL", ())):  # and no program that happens to run on this computer
            patch.start()
            self.addCleanup(patch.stop)
        analyst.write_settings({"key": KEY})
        self.server = analyst.Server(0, self.limit)
        for s in (self.fake, self.server):
            threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(s.server_close)
            self.addCleanup(s.shutdown)
        self.addCleanup(self.fake.go.set)
        self.port = self.server.server_address[1]

    def ask(self, path, body=None, method=None, **headers):
        line = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        self.addCleanup(line.close)
        given = {"X-Trawl-Start": self.server.secret}
        if body is not None:
            given.update({"Origin": f"http://127.0.0.1:{self.port}", "Content-Type": "application/json"})
        given.update({k.replace("_", "-"): v for k, v in headers.items()})
        line.request(method or ("GET" if body is None else "POST"), path, None if body is None else body if isinstance(body, bytes) else json.dumps(body).encode(), {k: v for k, v in given.items() if v is not None})
        got = line.getresponse()
        return got, got.read()

    def question(self, **changes):
        got, body = self.ask("/ai/message", {**QUESTION, **changes})
        self.assertEqual(got.status, 200)
        lines = [json.loads(x) for x in body.splitlines()]
        self.assertNotIn(KEY, body.decode())
        return lines[-1], lines[:-1]


class WhoMayAsk(Program):
    def test_the_page_says_that_it_is_served_here_and_holds_no_key(self):
        self.assertRegex(self.server.start, r"^http://127\.0\.0\.1:\d+/#start=[\w-]{43}$")  # after the #, a browser sends nothing of it
        got, body = self.ask("/", X_Trawl_Start=None)
        self.assertEqual((got.status, got.getheader("Set-Cookie")), (200, None))
        self.assertIn(b"connect-src 'self'", body)
        self.assertNotIn(b"connect-src 'none'", body)
        self.assertIn(b'<meta name="trawl-ai" content="1">', body)
        self.assertNotIn(KEY.encode(), body)
        self.assertNotIn(self.server.secret.encode(), body)

    def test_the_public_page_still_sends_nothing(self):
        page = (analyst.DOCS / "index.html").read_text(encoding="utf-8")
        self.assertIn("connect-src 'none'", page)
        self.assertNotIn("trawl-ai", page)

    def test_no_other_website_can_ask(self):
        bad = [{"Origin": "https://example.com"}, {"Origin": "null"}, {"Origin": None}, {"Origin": f"http://127.0.0.1:{self.port + 1}"}, {"Host": "example.com"}, {"Host": f"example.com:{self.port}"},
               {"X-Trawl-Start": None}, {"X-Trawl-Start": ""}, {"X-Trawl-Start": self.server.secret[:-1]}, {"X-Trawl-Start": "\u00e9"}, {"X-Trawl-Start": None, "Cookie": "start=" + self.server.secret}]
        for headers in bad:
            with self.subTest(headers):
                for path in ("/ai/status", "/ai/message"):
                    got, body = self.ask(path, QUESTION, **headers)
                    self.assertEqual(got.status, 403)
                    self.assertNotIn(b"models", body)
        got, _ = self.ask("/ai/message", QUESTION, Content_Type="text/plain")  # what a form or a plain script can send
        self.assertEqual(got.status, 404)
        got, _ = self.ask("/", Host="example.com")
        self.assertEqual(got.status, 403)
        self.assertEqual(self.fake.asked, [])

    def test_only_the_websites_files_are_served(self):
        for path in ("/../analyst.py", "/%2e%2e/analyst.py", "/..%2fbackend%2fanalyst.py", "/%2e%2e%2f.git%2fconfig", "//etc/passwd", "/C:/Windows/win.ini", "/a%00b", "/sw.js", "/nothing", "/evidence",
                     "/%5C%5Cexample.com%5Cshare%5Cx", "/\\\\example.com\\share\\x", "//example.com/share/x", "/worker.js/", "/./worker.js", "/evidence/../worker.js", "/worker%2ejs", "/con", "/worker.js::$DATA"):
            with self.subTest(path):
                # On Windows a path can lead to another computer, so the disk is never asked about one that is not known.
                with mock.patch.object(Path, "resolve", side_effect=AssertionError), mock.patch.object(Path, "stat", side_effect=AssertionError), mock.patch.object(Path, "read_bytes", side_effect=AssertionError):
                    self.assertEqual(self.ask(path)[0].status, 404)
        got, body = self.ask("/worker.js?v=1", X_Trawl_Start=None)
        self.assertEqual((got.status, got.getheader("Content-Type"), body), (200, "text/javascript; charset=utf-8", (analyst.DOCS / "worker.js").read_bytes()))
        self.assertEqual(got.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(self.ask("/worker.js", method="HEAD")[1], b"")
        for method in ("PUT", "DELETE", "OPTIONS"):
            self.assertEqual(self.ask("/ai/status", {}, method=method)[0].status, 501)

    def test_odd_bodies(self):
        for body in (b"", b"[]", b"{", b"\xff\xfe", b"[" * 100000):
            self.assertEqual(self.ask("/ai/status", body)[0].status, 400)
        self.assertEqual(self.ask("/ai/status", {}, Content_Length=str(analyst.MOST_BODY + 1))[0].status, 413)
        self.assertEqual(self.ask("/ai/status", {}, Content_Length="-1")[0].status, 413)


class TheKey(Program):
    def test_it_goes_to_one_address_and_nowhere_else(self):
        last, _ = self.question()
        self.assertEqual(last["type"], "message")
        (_, headers, body), = self.fake.asked
        headers = {k.lower(): v for k, v in headers.items()}
        self.assertEqual((headers["x-api-key"], headers["anthropic-version"], headers["anthropic-beta"]), (KEY, analyst.VERSION, analyst.FALLBACK))
        self.assertNotIn(KEY, json.dumps(body))
        for path in ("/ai/status",):
            self.assertNotIn(KEY.encode(), self.ask(path, {})[1])

    def test_an_answer_that_points_elsewhere_is_not_followed(self):
        for code in (301, 302, 303, 307, 308):
            self.fake.asked.clear()
            self.fake.answers = [(code, {"Location": f"http://127.0.0.1:{self.fake.server_address[1]}/elsewhere"}, {})]
            last, _ = self.question()
            self.assertEqual((last["type"], len(self.fake.asked)), ("error", 1), code)

    def test_the_settings_file(self):
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o600)
        self.assertEqual(analyst.find_key(), KEY)
        for bad in ("short", KEY + "\r\nX: y", KEY + " x", 5, None, ["a"], "\u00e9" * 40):
            analyst.write_settings({"key": bad})
            self.assertEqual(analyst.find_key(), "")
            status = json.loads(self.ask("/ai/status", {})[1])
            self.assertEqual((status["models"], status["here"]), ([], []))
            self.assertIn("--set-key", status["why"])
            self.assertEqual(self.question()[0]["kind"], "key")
        self.settings.write_text("{ " + KEY)
        status = json.loads(self.ask("/ai/status", {})[1])
        self.assertEqual((status["models"], status["here"]), ([], []))
        self.assertNotIn(KEY, json.dumps(status))
        for odd in ("[" * 100000, "[]", '"x"', "null", json.dumps({"key": KEY, "limit": 1e400})):
            self.settings.write_text(odd)
            try:
                self.assertIn(analyst.find_key(), ("", KEY))
                self.assertEqual(analyst.find_limit(), analyst.LIMIT)
            except analyst.Refused as e:
                self.assertNotIn(KEY, str(e))
        self.settings.unlink()
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": KEY + "\n"}):
            self.assertEqual(analyst.find_key(), KEY)
        self.assertEqual(self.fake.asked, [])

    def test_nothing_is_printed(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.fake.answers = [(401, {}, {"error": {"message": "bad " + KEY[:4]}}), (200, {}, answer([{"type": "text", "text": "x"}])[:3])]
            self.question()
            self.question()
            self.ask("/ai/message", b"{")
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))

    def test_putting_a_key_in_and_taking_it_out(self):
        def run(*args, typed=""):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch("getpass.getpass", return_value=typed), mock.patch.object(analyst.Server, "serve_forever", side_effect=KeyboardInterrupt), mock.patch("webbrowser.open") as opened:
                code = analyst.main([*args, "--port", "0"])
            self.assertNotIn(KEY, out.getvalue())
            return code, out.getvalue(), opened
        self.settings.write_text(json.dumps({"key": KEY, "limit": 3}))
        self.settings.chmod(0o644)
        code, said, opened = run()
        self.assertEqual(code, 0)
        self.assertIn("up to $3 ", said)
        self.assertRegex(opened.call_args[0][0], r"^http://127\.0\.0\.1:\d+/#start=")
        if os.name == "posix":
            self.assertIn("Other accounts", said)
        self.assertEqual(run("--forget-key")[0], 0)
        self.assertEqual(json.loads(self.settings.read_text()), {"limit": 3})
        self.assertIn("does not look like a key", run("--set-key", typed="hello")[1])
        self.assertEqual(run("--set-key", "--no-browser", typed=f" {KEY} ")[2].call_count, 0)
        self.assertEqual(json.loads(self.settings.read_text()), {"limit": 3, "key": KEY})
        self.assertEqual(run("--limit", "0")[0], 1)
        self.assertEqual(run("--limit", "nan")[0], 1)


class WhatIsSent(Program):
    def test_a_request_is_made_of_the_allowed_parts(self):
        self.question(speed="fast", metadata={"user_id": "x"}, mcp_servers=[{"url": "https://example.com"}], fallbacks=[], stream=False)
        body = self.fake.asked[0][2]
        self.assertEqual(set(body), {"model", "max_tokens", "stream", "output_config", "cache_control", "fallbacks", "system", "tools", "messages"})
        self.assertEqual((body["stream"], body["fallbacks"], body["output_config"], body["tools"], body["messages"]), (True, "default", {"effort": "low"}, QUESTION["tools"], QUESTION["messages"]))

    def test_what_is_not_passed_on(self):
        user = lambda *blocks: {"messages": [{"role": "user", "content": list(blocks)}]}  # noqa: E731
        bad = [{"model": "another"}, {"model": None}, {"effort": "max"}, {"tools": [{"type": "web_search_20260318", "name": "web_search"}]}, {"tools": [{"type": "custom", **QUESTION["tools"][0]}]}, {"tools": "x"}, {"tools": [{"name": "x"}]},
               {"messages": []}, {"messages": "x"}, {"messages": [{"role": "system", "content": "x"}]}, {"messages": [{"role": "user", "content": "x", "more": 1}]}, {"messages": [None]}, {"messages": [{"role": "user", "content": 5}]},
               user({"type": "image", "source": {"type": "url", "url": "https://example.com"}}), user({"type": "document", "source": {"type": "url", "url": "https://example.com"}}), user({"type": "tool_result", "tool_use_id": "a", "content": [{"type": "image"}]}),
               user({"type": "text", "text": "x", "cache_control": {"type": "ephemeral", "ttl": "1h"}}), user({"type": "text", "text": "x", "citations": []}), user({"type": ["text"]}),
               {"messages": [{"role": "assistant", "content": [{"type": "text", "text": "x", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]}]}, user({"type": "tool_result", "tool_use_id": "a", "content": 5}), user(None), user({"type": "thinking"}), {"messages": [{"role": "assistant", "content": [{"type": "server_tool_use"}]}]},
               {"max_tokens": 0}, {"max_tokens": True}, {"max_tokens": "9"}, {"max_tokens": 1.5}, {"system": None}, {"system": "x" * 60001}, {"most": 0}, {"most": True}, {"most": "5"}, {"most": -1}, {"most": 1e9}, {"run": ""}, {"run": 5}, {"run": "x" * 101}]
        for change in bad:
            with self.subTest(str(change)[:80]):
                last, _ = self.question(**change)
                self.assertEqual((last["type"], last["kind"]), ("error", "bad"))
        got, body = self.ask("/ai/message", json.dumps({**QUESTION, "most": float("nan")}).encode())
        self.assertEqual(json.loads(body.splitlines()[-1])["kind"], "bad")
        self.assertEqual(self.fake.asked, [])


class TheAnswer(Program):
    def test_every_kind_of_part_is_put_together(self):
        blocks = [{"type": "thinking", "thinking": "", "signature": "abcdef=="}, {"type": "text", "text": "Caf\u00e9 \u2028 looks"}, {"type": "tool_use", "id": "toolu_1", "name": "look", "input": {"q": "a \"b\" \\ \u00e9", "n": [1, None]}},
                  {"type": "tool_use", "id": "toolu_2", "name": "look", "input": {}}]
        self.fake.answers = [(200, {}, answer(blocks, "tool_use"))]
        last, before = self.question()
        self.assertEqual((last["type"], last["stop"], last["content"], last["broken"], last["other"]), ("message", "tool_use", blocks, [], ""))
        self.assertEqual({x["type"] for x in before}, {"going"})
        messages = [*QUESTION["messages"], {"role": "assistant", "content": last["content"]}, {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "x", "is_error": True}, {"type": "text", "text": "y"}]}]
        self.question(messages=messages)
        self.assertEqual(self.fake.asked[1][2]["messages"], messages)

    def test_an_input_that_is_not_json(self):
        for raw in ('{"q": "cut', "[1]", "nonsense"):
            self.fake.answers = [(200, {}, answer([{"type": "tool_use", "id": "toolu_1", "name": "look", "raw": raw}], "tool_use"))]
            last, _ = self.question()
            self.assertEqual((last["broken"], last["content"][0]["input"]), (["toolu_1"], {}))

    def test_a_refusal_gives_nothing_to_use(self):
        self.fake.answers = [(200, {}, answer([{"type": "text", "text": "Half an"}], "refusal", details={"type": "refusal", "category": "cyber"}))]
        last, _ = self.question()
        self.assertEqual((last["type"], last["stop"], last["why"], last["content"]), ("message", "refusal", "cyber", []))

    def test_another_model_going_on(self):
        mark = {"type": "fallback", "from": {"model": MODEL}, "to": {"model": OTHER}}
        blocks = [{"type": "thinking", "thinking": "a", "signature": "s"}, {"type": "text", "text": "I will"}, {"type": "tool_use", "id": "toolu_1", "name": "look", "input": {}}, mark, {"type": "thinking", "thinking": "b", "signature": "t"}, {"type": "tool_use", "id": "toolu_2", "name": "look", "input": {}}]
        usage = {"output_tokens": 50, "iterations": [{"type": "message", "model": MODEL, "input_tokens": 1000000, "output_tokens": 0}, {"type": "fallback_message", "model": OTHER, "input_tokens": 1000000, "output_tokens": 100000}]}
        self.fake.answers = [(200, {}, answer(blocks, "tool_use", usage, OTHER))]
        last, _ = self.question(most=100)
        self.assertEqual(last["content"], [blocks[1], *blocks[3:]])
        self.assertEqual(last["other"], analyst.KNOWN[OTHER]["name"])
        self.assertAlmostEqual(last["cost"], analyst.MODELS[MODEL]["input"] + analyst.KNOWN[OTHER]["input"] + analyst.KNOWN[OTHER]["output"] / 10)

    def test_a_connection_that_is_cut(self):
        whole = answer([{"type": "text", "text": "word " * 400}])
        for cut in (0, 1, 4, len(whole) - 1):
            self.fake.answers = [(200, {}, whole[:cut])]
            last, _ = self.question(run=f"cut{cut}")
            self.assertEqual((last["type"], last["kind"]), ("error", "network"))
            # What it thought is paid for and nothing shows how much that was, so it is counted as the most it can be.
            self.assertGreaterEqual(last["cost"], QUESTION["max_tokens"] * analyst.MODELS[MODEL]["output"] / 1e6)
        for odd in ([{"type": "content_block_delta", "index": 7, "delta": {"type": "text_delta", "text": "x"}}], [{"type": "message_start"}], [{"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}]):
            self.fake.answers = [(200, {}, odd)]
            self.assertEqual(self.question()[0]["type"], "error")

    def test_a_question_that_was_sent_and_not_answered_is_counted_and_not_sent_again(self):
        self.fake.answers = [("drop", {}, {}), (200, {}, answer([{"type": "text", "text": "x"}]))]
        last, _ = self.question()
        self.assertEqual((last["kind"], len(self.fake.asked)), ("network", 1))
        self.assertGreater(last["cost"], 0)

    def test_a_usage_that_makes_no_sense_is_counted_as_the_most(self):
        most = QUESTION["max_tokens"] * analyst.MODELS[MODEL]["output"] / 1e6
        for usage in ({"output_tokens": -5}, {"output_tokens": "many"}, {"output_tokens": True}, {"output_tokens": 1e300}, {"output_tokens": 5, "iterations": "x"}, {"output_tokens": 5, "iterations": [None]}, {"output_tokens": 5, "iterations": [{"model": MODEL}]}):
            with self.subTest(usage):
                self.server.purse = analyst.Purse(10)
                events = answer([{"type": "text", "text": "x"}])
                events[-2] = {**events[-2], "usage": {"iterations": None, **usage}}
                self.fake.answers = [(200, {}, events)]
                self.assertGreaterEqual(self.question()[0]["cost"], most)

    def test_answers_cut_while_it_thinks_stay_within_the_limit(self):
        self.server.purse = analyst.Purse(1.0)
        paid = 0.0
        self.fake.answers = [(200, {}, answer([{"type": "thinking", "thinking": "", "signature": "s"}])[:3]) for _ in range(40)]
        for n in range(40):
            if self.question(run=f"r{n}", max_tokens=22000)[0]["kind"] == "limit":
                break
            paid += self.fake.asked[-1][2]["max_tokens"] * analyst.MODELS[MODEL]["output"] / 1e6
        self.assertEqual(self.question(run="more", max_tokens=22000)[0]["kind"], "limit")
        self.assertLessEqual(paid, 1.0)

    def test_busy_is_tried_again_and_said(self):
        self.fake.answers = [(529, {}, {"error": {"message": "Overloaded"}}), (429, {"retry-after": "2"}, {})]
        with mock.patch.object(analyst.ask, "__defaults__", (lambda s: None,)):
            last, before = self.question()
        self.assertEqual((last["type"], len(self.fake.asked)), ("message", 3))
        self.assertIn("Trying again in 2 s", " ".join(x.get("text", "") for x in before))
        self.fake.asked.clear()
        self.fake.answers = [(503, {"retry-after": "1"}, {})] * 9
        with mock.patch.object(analyst.ask, "__defaults__", (lambda s: None,)):
            last, _ = self.question()
        self.assertEqual((last["kind"], len(self.fake.asked)), ("busy", analyst.TRIES))

    def test_what_anthropic_says_is_passed_on_as_words(self):
        self.fake.answers = [(400, {}, {"error": {"message": "prompt is too long\n\x1b[31m<b>"}})]
        last, _ = self.question()
        self.assertEqual(last["kind"], "bad")
        self.assertIn("prompt is too long", last["text"])
        self.assertFalse(re.search(r"[\x00-\x1f]", last["text"]))
        for code, kind in ((401, "key"), (402, "key"), (403, "key"), (413, "bad"), (404, "bad")):
            self.fake.answers = [(code, {}, answer([]))]
            self.assertEqual(self.question()[0]["kind"], kind, code)

    def test_stop_drops_the_question(self):
        events = answer([{"type": "text", "text": "word " * 50}])
        self.fake.answers = [(200, {}, [*events[:4], "wait", *([{"type": "ping"}] * 20000)])]
        line = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        line.request("POST", "/ai/message", json.dumps(QUESTION), {"X-Trawl-Start": self.server.secret, "Origin": f"http://127.0.0.1:{self.port}", "Content-Type": "application/json"})
        got = line.getresponse()
        self.assertTrue(self.fake.waiting.wait(5))
        self.assertEqual(self.question(run="r2")[0]["kind"], "busy")  # one at a time
        got.close()
        line.close()
        with mock.patch.object(time, "monotonic", side_effect=iter(range(10, 10**9, 2)).__next__):  # each look at the clock is a second later
            self.fake.go.set()
            for _ in range(200):
                if self.server.purse.one.acquire(timeout=.05):
                    self.server.purse.one.release()
                    break
        self.assertGreater(self.server.purse.spent, 0)
        self.assertEqual(self.question(run="r2")[0]["type"], "message")


class TheMoney(Program):
    limit = 1.0

    def test_prices(self):
        price = analyst.MODELS[MODEL]
        usage = {"input_tokens": 1e6, "output_tokens": 1e6, "cache_read_input_tokens": 1e6, "cache_creation_input_tokens": 1e6}
        self.assertAlmostEqual(analyst.cost_of({"model": MODEL, "usage": usage}), price["input"] + price["output"] + price["again"] + price["kept"])
        self.assertAlmostEqual(analyst.cost_of({"model": "never heard of", "usage": usage}), sum(analyst.DEAREST.values()))
        self.assertIsNone(analyst.cost_of({}))

    def test_an_answer_is_only_as_long_as_can_be_paid_for(self):
        self.question(most=0.1, max_tokens=30000)
        # Both the model that was asked and one that takes over from it could have to be paid.
        self.assertLess(self.fake.asked[0][2]["max_tokens"], 0.1 / (analyst.MODELS[MODEL]["output"] + analyst.DEAREST["output"]) * 1e6)
        self.question(run="r2", most=1, max_tokens=4000)
        self.assertEqual(self.fake.asked[1][2]["max_tokens"], 4000)

    def test_a_review_stops_at_what_it_may_spend(self):
        big = {"output_tokens": 10000}
        self.fake.answers = [(200, {}, answer([{"type": "text", "text": "x"}], usage=big)) for _ in range(20)]
        spent, tight = 0, []
        for _ in range(20):
            last, _ = self.question(most=0.9, max_tokens=10000)
            if last["type"] == "error":
                break
            spent = last["run"]
            tight.append(last["tight"])
        self.assertEqual((last["kind"], last["cost"]), ("limit", 0))
        self.assertLessEqual(spent, 0.9)
        self.assertEqual((tight[0], tight[-1]), (False, True))  # it was told before the end
        # Another review has its own money, but not more than the program may spend altogether.
        self.fake.answers = [(200, {}, answer([{"type": "text", "text": "x"}], usage=big)) for _ in range(20)]
        while self.question(run="r2", most=100, max_tokens=10000)[0]["type"] == "message":
            pass
        self.assertLessEqual(self.server.purse.spent, 1.0)
        self.assertGreater(self.server.purse.spent, 0.7)

    def test_two_models_paid_for_one_answer_stay_within_it(self):
        for model in analyst.MODELS:
            body = {"model": model, "system": "", "tools": [], "messages": ["x" * 50000], "max_tokens": 10**9}
            longest = analyst.affordable(body, 1.0)
            tokens = 50000 / analyst.LETTERS
            attempts = [{"type": t, "model": m, "input_tokens": 0, "cache_creation_input_tokens": tokens, "output_tokens": longest} for t, m in (("message", model), ("fallback_message", OTHER))]
            self.assertLessEqual(analyst.cost_of({"model": OTHER, "usage": {"iterations": attempts}}), 1.0)

    def test_an_ordinary_quick_look_is_not_hurried(self):
        body = {"model": MODEL, "system": "x" * 3000, "tools": [], "messages": ["x" * 60000]}  # the longest first message there is
        purse, answer = analyst.Purse(10), analyst.Answer(body)
        answer.letters = 4000
        self.assertFalse(purse.tight(body, answer, 0.85))
        self.assertTrue(purse.tight(body, answer, 0.5))

    def test_a_long_question_that_cannot_be_paid_for_is_not_sent(self):
        last, _ = self.question(messages=[{"role": "user", "content": "x" * 2000000}])
        self.assertEqual((last["kind"], self.fake.asked), ("limit", []))


if __name__ == "__main__":
    unittest.main()
