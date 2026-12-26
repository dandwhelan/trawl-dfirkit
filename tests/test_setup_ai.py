"""setup_ai.py (backend/setup_ai.py) with made-up ollama, winget, brew and curl programs on PATH and a made-up Ollama
on a port of its own; and install-trawl-ai.sh with a made-up curl. Nothing is installed and nothing outside is asked."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from backend import analyst, local_ai, setup_ai

ROOT = Path(__file__).resolve().parent.parent


class Ollama(BaseHTTPRequestHandler):
    """As the real one answers, for the little that is asked. It is up once ``server.flag`` is there."""

    def log_message(self, *args):
        pass

    def _go(self):
        s = self.server
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        if not s.flag.exists():
            return self._send(503, {})
        s.asked.append((self.command, self.path, body))
        rows = [{"name": n, "model": n, "size": m["size"]} for n, m in s.models.items()]
        name = (body or {}).get("model", "")
        name = name if ":" in name else name + ":latest"
        if self.path == "/api/tags":
            return self._send(200, {"models": rows})
        if self.path == "/api/show":
            return self._send(200, {"capabilities": ["completion", "tools"]}) if name in s.models else self._send(404, {"error": "not found"})
        if self.path == "/api/generate":
            s.loaded[name] = s.models[name].get("ctx", s.context)
            return self._send(200, {"done": True})
        if self.path == "/api/ps":
            return self._send(200, {"models": [{"name": n, "model": n, "context_length": c} for n, c in s.loaded.items()]})
        if self.path == "/api/create":
            s.models[name] = {"size": s.models[body["from"]]["size"], "ctx": body["parameters"]["num_ctx"]}
            return self._send(200, {"status": "success"})
        if self.path == "/api/delete" and self.command == "DELETE":
            return self._send(200 if s.models.pop(name, None) else 404, {})
        if self.path == "/api/pull":
            lines = [{"status": "pulling manifest"}, {"status": "pulling a", "digest": "a", "total": 2_500_000_000, "completed": 1_000_000_000}]
            if s.pull == "whole":
                lines += [{"status": "pulling a", "digest": "a", "total": 2_500_000_000, "completed": 2_500_000_000}, {"status": "success"}]
                s.models[name] = {"size": 2_500_000_000}
            elif s.pull != "cut":
                lines.append({"error": s.pull})
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            return self.wfile.write(b"".join(json.dumps(x).encode() + b"\n" for x in lines))
        self._send(404, {"error": "not found"})

    def _send(self, code, out):
        self.send_response(code)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(json.dumps(out).encode())

    do_GET = do_POST = do_DELETE = _go


@unittest.skipIf(os.name == "nt", "the made-up programs are shell scripts")
class Setting(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.bin, self.log = self.dir / "bin", self.dir / "ran.txt"
        self.bin.mkdir()
        server = self.server = ThreadingHTTPServer(("127.0.0.1", 0), Ollama)
        server.flag, server.asked, server.models, server.loaded = self.dir / "up", [], {}, {}
        server.context, server.pull = 4096, "whole"
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.machine = {"system": "Windows", "memory": (15.7, 11.0), "graphics": 0, "disk_free": 200.0}
        patches = [mock.patch.object(local_ai, "USUAL", (("ollama", server.server_address[1]),)),
                   mock.patch.object(setup_ai, "system", lambda: self.machine["system"]),
                   mock.patch.object(setup_ai, "memory", lambda: self.machine["memory"]),
                   mock.patch.object(setup_ai, "graphics", lambda: self.machine["graphics"]),
                   mock.patch.object(setup_ai, "disk_free", lambda path: self.machine["disk_free"]),
                   mock.patch.object(setup_ai, "usual_places", lambda: []),
                   mock.patch.object(setup_ai, "STARTING", 5), mock.patch.object(setup_ai, "APPEARING", 0),
                   mock.patch.dict(os.environ, {"PATH": str(self.bin), "TRAWL_AI_SETTINGS": str(self.dir / "ai.json"), "OLLAMA_MODELS": str(self.dir / "models")})]
        for one in patches:
            one.start()
            self.addCleanup(one.stop)
        self.started = mock.patch.object(analyst, "main", return_value=0).start()
        self.addCleanup(mock.patch.stopall)

    def program(self, name, does=""):
        path = self.bin / name
        path.write_text(f'#!/bin/sh\necho "{name} $*" >> "{self.log}"\n{does}\n', encoding="utf-8")
        path.chmod(0o755)

    def ollama(self):
        self.program("ollama", f': > "{self.server.flag}"')

    def winget(self):
        # Installing puts the ollama program there, as the real one does.
        made = f'#!/bin/sh\\necho "ollama $*" >> "{self.log}"\\n: > "{self.server.flag}"\\n'
        self.program("winget", f"printf '{made}' > \"{self.bin}/ollama\"\n{shutil.which('chmod', path='/bin:/usr/bin')} +x \"{self.bin}/ollama\"")

    def ran(self):
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def record(self):
        path = self.dir / "ai-setup.json"
        return json.loads(path.read_text()) if path.exists() else None

    def run_it(self, *args, answer=None):
        """The exit code and what was printed. ``answer`` is typed at the question; None is no terminal to ask in."""
        out = io.StringIO()
        stdin = mock.Mock(isatty=lambda: answer is not None)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch.object(sys, "stdin", stdin), mock.patch("builtins.input", return_value=answer) as asked:
            code = setup_ai.main(list(args))
        self.questions = asked.call_count
        return code, out.getvalue()

    def paths(self):
        return [x[1] for x in self.server.asked]

    def changed(self):
        return [p for p in self.paths() if p in ("/api/pull", "/api/create", "/api/delete")]

    def test_everything_there_already(self):
        self.ollama()
        self.server.flag.touch()
        self.server.models = {"llama3:8b": {"size": 5_000_000_000, "ctx": 8192}}
        code, out = self.run_it()
        self.assertEqual((code, self.questions, self.changed(), self.ran(), self.record()), (0, 0, [], [], None))
        self.assertIn("reads 8,192 tokens", out)
        self.started.assert_called_once_with([])

    def test_nothing_there_and_no(self):
        self.winget()
        code, out = self.run_it(answer="n")
        self.assertEqual((code, self.questions, self.ran(), self.changed(), self.record()), (1, 1, [], [], None))
        for words in ("winget install --id Ollama.Ollama -e", "qwen3:4b-instruct", "2.5 GB", "registry.ollama.ai", str(self.dir / "models"), "on this computer only", "--remove",
                      "winget uninstall", "Nothing was changed"):
            self.assertIn(words, out)
        self.started.assert_not_called()

    def test_yes_installs_downloads_sets_up_and_starts(self):
        self.winget()
        code, out = self.run_it("--no-browser", answer="y")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.ran(), ["winget install --id Ollama.Ollama -e", "ollama serve"])
        self.assertEqual(self.changed(), ["/api/pull", "/api/create"])
        self.assertEqual(self.record(), {"downloaded": ["qwen3:4b-instruct"], "made": ["trawl-qwen3-4b-instruct"]})
        self.assertIn("2.5 of 2.5 GB (100%)", out)
        self.started.assert_called_once_with(["--no-browser"])
        # Again: it starts Ollama if it has to, asks nothing and downloads nothing.
        self.server.flag.unlink()
        self.server.asked.clear()
        code, out = self.run_it()
        self.assertEqual((code, self.questions, self.changed()), (0, 0, []), out)
        self.assertEqual(self.ran()[2:], ["ollama serve"])

    def test_linux_and_mac_show_and_run_their_commands(self):
        self.machine["system"] = "Darwin"
        self.program("brew")
        code, out = self.run_it(answer="n")
        self.assertIn("brew install --cask ollama-app", out)
        self.machine["system"] = "Linux"
        self.program("curl")
        code, out = self.run_it(answer="n")
        self.assertIn(f"curl -fsSL {setup_ai.SCRIPT} -o ", out)
        self.assertIn("install.sh", out)
        self.assertEqual(self.ran(), [])
        self.program("sh")
        self.program("ollama")
        os.unlink(self.bin / "ollama")
        code, out = self.run_it("--yes")
        self.assertEqual([x.split()[0] for x in self.ran()], ["curl", "sh"])
        self.assertEqual((code, "cannot be found" in out), (1, True), out)

    def test_no_package_manager(self):
        code, out = self.run_it("--yes")
        self.assertEqual((code, setup_ai.DOWNLOAD in out), (1, True))

    def test_installed_and_not_started_is_asked_about_first(self):
        self.ollama()
        code, out = self.run_it(answer="n")
        self.assertEqual((code, self.ran()), (1, []))
        self.assertIn("Start Ollama", out)
        self.server.models = {"own:latest": {"size": 4_000_000_000}}
        code, out = self.run_it(answer="yes")
        self.assertEqual((code, self.changed(), self.record()), (0, ["/api/create"], {"downloaded": [], "made": ["trawl-own"]}), out)

    def test_one_that_reads_too_little_is_given_a_second_name(self):
        self.server.flag.touch()
        self.server.models = {"qwen3:4b-instruct": {"size": 2_500_000_000}}
        code, out = self.run_it(answer="y")
        self.assertEqual((code, self.changed()), (0, ["/api/create"]), out)
        self.assertNotIn("Download", out)

    def test_a_download_that_is_cut_off_or_refused(self):
        self.server.flag.touch()
        for pull, words in (("cut", "was cut off"), ('Get "https://registry.ollama.ai/v2/": proxyconnect tcp: 403 Forbidden', "proxy or firewall")):
            self.server.pull = pull
            code, out = self.run_it("--yes")
            self.assertEqual((code, self.record()), (1, None))
            self.assertIn(words, out)
            self.assertIn("goes on from where it stopped", out)
        self.started.assert_not_called()
        self.server.pull = "whole"
        self.assertEqual(self.run_it("--yes")[0], 0)

    def test_too_little_disk_or_memory(self):
        self.winget()
        self.machine["disk_free"] = 7.0
        code, out = self.run_it("--yes")
        self.assertEqual((code, "disk is too small" in out, self.ran()), (1, True, []), out)
        self.machine.update(disk_free=200.0, memory=(8.0, 4.0))
        code, out = self.run_it("--yes")
        self.assertEqual((code, "is not worth it" in out, self.ran()), (1, True, []), out)

    def test_a_named_model_is_only_warned_about(self):
        """Too little memory for the models of the table says nothing about a small one somebody asked for."""
        self.winget()
        self.machine.update(disk_free=200.0, memory=(8.0, 4.0))
        for name, words in (("qwen3:0.6b", "does not know how much memory qwen3:0.6b needs. 4.0 GB are free"), ("qwen3:4b-instruct", "qwen3:4b-instruct wants about 6 GB of memory and 4.0 GB are free")):
            code, out = self.run_it("--check", "--model", name)
            self.assertEqual((code, words in out, self.ran()), (0, True, []), out)

    def test_the_model_suits_the_computer(self):
        pick = lambda total, free, card=0: setup_ai.choose_row(setup_ai.Machine(total, free, card, False))
        self.assertEqual(pick(8, 6.5)["name"], "qwen3:4b-instruct")
        self.assertEqual(pick(64, 50)["name"], "qwen3:4b-instruct", "without a graphics card a larger one takes an hour or more")
        self.assertEqual(pick(32, 20, 10)["name"], "qwen3.5:9b")
        self.assertEqual(pick(16, 6, 8188 / 1024)["name"], "qwen3.5:9b", "a card sold as 8 GB says a little less")
        self.assertEqual(pick(32, 20, 4)["name"], "qwen3:4b-instruct", "a small card is no help")
        self.assertEqual(pick(32, 20, 24)["name"], "qwen3:30b-instruct")
        self.assertIsNone(pick(8, 5))

    def test_no_terminal(self):
        self.winget()
        code, out = self.run_it()
        self.assertEqual((code, self.ran(), self.changed(), self.record()), (1, [], [], None))
        self.assertIn("--yes was not given", out)

    def test_check_changes_nothing(self):
        self.winget()
        code, out = self.run_it("--check")
        self.assertEqual((code, self.questions, self.ran(), self.server.asked, self.record()), (0, 0, [], [], None))
        self.assertIn("The plan", out)
        self.ollama()
        self.server.flag.touch()
        self.server.models = {"own:latest": {"size": 4_000_000_000}}
        self.assertEqual(self.run_it("--check")[0], 0)
        self.assertNotIn("/api/generate", self.paths())
        self.assertEqual(self.changed(), [])
        self.started.assert_not_called()

    def test_remove_takes_off_only_its_own(self):
        self.server.flag.touch()
        self.server.models = {"mine:latest": {"size": 100}}
        self.assertEqual(self.run_it("--yes", "--no-start")[0], 0)
        self.assertEqual(sorted(self.server.models), ["mine:latest", "qwen3:4b-instruct", "trawl-qwen3-4b-instruct:latest"])
        code, out = self.run_it("--remove", answer="n")
        self.assertEqual((code, len(self.server.models)), (1, 3))
        code, out = self.run_it("--remove", answer="y")
        self.assertEqual((code, list(self.server.models), self.record()), (0, ["mine:latest"], None), out)
        self.assertIn("uninstall", out)
        code, out = self.run_it("--remove")
        self.assertEqual((code, self.questions), (0, 0))

    def test_a_name_with_odd_characters_is_refused(self):
        for name in ("", "-x", "a b", "a;rm -rf /", "../a", "example.com/model", "a/b/c", "big:cloud", "large-cloud", "A" * 200, "a\nb", "a:$(x)"):
            with self.subTest(name):
                code, out = self.run_it(f"--model={name}", "--yes")
                self.assertEqual((code, self.server.asked, self.ran()), (1, [], []))
        for name in ("qwen3:4b", "gpt-oss:20b", "maker/model-7b:q4_K_M"):
            self.assertTrue(setup_ai.good_name(name), name)

    def test_the_model_asked_for(self):
        self.server.flag.touch()
        self.server.models = {"mine:latest": {"size": 4_000_000_000, "ctx": 8192}}
        code, out = self.run_it("--model", "qwen3:4b", "--yes", "--no-start")
        self.assertEqual((code, self.record()["downloaded"]), (0, ["qwen3:4b"]), out)


@unittest.skipIf(os.name == "nt", "a POSIX shell script")
class Script(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.home, self.bin, self.log = self.dir / "home", self.dir / "bin", self.dir / "ran.txt"
        self.home.mkdir()
        self.bin.mkdir()
        shutil.copy(ROOT / "install-trawl-ai.sh", self.dir)
        self.archive("one")
        curl = self.bin / "curl"
        curl.write_text(f'#!/bin/sh\necho "$*" >> "{self.log}"\nwhile [ "$1" != -o ]; do shift; done\ncp "{self.dir}/made.zip" "$2"\n')
        curl.chmod(0o755)

    def archive(self, version, extra=None):
        with zipfile.ZipFile(self.dir / "made.zip", "w") as z:
            z.writestr("trawl-dfirkit-main/setup_ai.py", f"import sys\nprint('version {version}', *sys.argv[1:])\n")
            z.writestr("trawl-dfirkit-main/backend/setup_ai.py", "")
            if extra:
                z.writestr(extra, "out")

    def run_it(self, *args):
        env = {"HOME": str(self.home), "PATH": f"{self.bin}{os.pathsep}{Path(sys.executable).parent}{os.pathsep}/usr/bin{os.pathsep}/bin"}
        done = subprocess.run(["sh", str(self.dir / "install-trawl-ai.sh"), *args], env=env, capture_output=True, text=True, timeout=60)
        return done.returncode, done.stdout + done.stderr

    def test_it_reads_as_a_shell_script(self):
        self.assertEqual(subprocess.run(["sh", "-n", str(ROOT / "install-trawl-ai.sh")]).returncode, 0)

    def test_download_run_and_update(self):
        share = self.home / ".local" / "share"
        self.assertEqual(self.run_it("--check")[0], 0)
        self.assertEqual(list(self.home.iterdir()), [])
        code, out = self.run_it("--model", "qwen3:4b", "a b")
        self.assertEqual((code, out.splitlines()[-1]), (0, "version one --model qwen3:4b a b"), out)
        self.archive("two")
        self.assertEqual(self.run_it()[1].strip(), "version one", "it updates only when asked")
        code, out = self.run_it("--update", "--yes")
        self.assertEqual((code, out.splitlines()[-1]), (0, "version two --yes"), out)
        kept = [p for p in share.iterdir() if ".previous." in p.name]
        self.assertEqual((len(kept), len(list(share.iterdir()))), (1, 2), "nothing half unpacked is left")
        self.assertEqual(len(self.log.read_text().splitlines()), 2)

    def test_an_archive_that_leads_out_is_refused(self):
        self.archive("bad", "../../out.txt")
        code, out = self.run_it()
        self.assertEqual(code, 1)
        self.assertIn("leads out", out)
        self.assertEqual(list((self.home / ".local" / "share").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
