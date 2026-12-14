import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
from test_protocol import ROOT, isolated_env

CHAT = "/v1/chat/completions"
CONFIG = """detectors:
  regex:
    terms:
      PERSON: [Amelia Finch, Nadia Rowan, Leona Rivers, Hugo Arden, Mira Alden, Owen Harrow]
      ORG: [Acme Research]
      PROJECT: [Project Willow]
"""
FIXTURES = (
    ("person", "📩 日本語 Cafe\u0301 Contact ", "Amelia Finch"),
    ("email", "Email ", "ana@acme-fixture.internal"),
    ("example_email", "Example email ", "ana@example.com"),
    ("phone", "Phone ", "+62 812-3456-7890"),
    ("api_key", "API_KEY=", "sk-" + "proj-a1b2c3d4e5f6ghijklmnopqrstuvwxyz123456"),
    ("credential", "DB_PASSWORD=", "Sample!9code"),
    ("nik", "NIK ", "3201014501900001"),
    ("npwp", "NPWP ", "01.234.567.8-901.000"),
    ("npwp_plain", "NPWP ", "012345678901000"),
    ("org", "Organization ", "Acme Research"),
    ("project", "Project ", "Project Willow"),
)
CORPUS = "\n".join(prefix + value for _, prefix, value in FIXTURES)
TOKEN = re.compile(r"\{\{[A-Z_]+_[a-z2-7]+\}\}|<PRIVYX_[A-Z_]+_[A-Z0-9]+>")


def user_text(body):
    content = next(
        message["content"] for message in body["messages"] if message["role"] == "user"
    )
    if isinstance(content, str):
        return content
    return "".join(part["text"] for part in content if part["type"] == "text")


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.send_json(200, {"object": "list", "data": [{"id": "echo-model"}]})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        body = json.loads(raw)
        capture = (self.path, self.headers.get("Authorization"), raw, body)
        self.server.requests.append(capture)
        self.server.arrivals.append(time.perf_counter())
        if self.server.fail:
            self.send_json(
                429,
                {
                    "error": {
                        "message": "Fixture is rate limited",
                        "type": "rate_limit_error",
                    }
                },
            )
            return

        text = user_text(body)
        if body.get("stream"):
            self.stream(text, body["model"], tool=bool(body.get("tools")))
            return
        self.send_json(
            200,
            {
                "id": "chatcmpl-test",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": text},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    def stream(self, text, model, *, tool):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()

        def delta(content, finish=None):
            body = {
                "id": "chatcmpl-test",
                "object": "chat.completion.chunk",
                "model": model,
                "choices": [{"index": 0, "delta": content, "finish_reason": finish}],
            }
            self.wfile.write(b"data: " + json.dumps(body).encode() + b"\n\n")
            self.wfile.flush()

        delta({"content": "Echo: "})
        self.server.stream_released = self.server.stream_continue.wait(timeout=10)
        token = TOKEN.search(text)
        if tool and token:
            args = json.dumps({"contact": token.group()})
            cut = args.index(token.group()) + 8
            delta(
                {
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": "call_result",
                            "type": "function",
                            "function": {"name": "contact", "arguments": args[:cut]},
                        }
                    ]
                }
            )
            delta({"tool_calls": [{"index": 0, "function": {"arguments": args[cut:]}}]})
            delta({}, "tool_calls")
        else:
            cut = token.start() + 8 if token else len(text) // 2
            delta({"content": text[:cut]})
            delta({"content": text[cut:]})
            delta({}, "stop")
        self.wfile.write(b"data: [DONE]\n\n")


@contextmanager
def upstream(*, fail=False):
    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        server.requests = []
        server.arrivals = []
        server.fail = fail
        server.stream_continue = threading.Event()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", server
        finally:
            server.stream_continue.set()
            server.shutdown()
            thread.join()


def address():
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{reserved.getsockname()[1]}"


@contextmanager
def serving(args, env, addr, ready, log_path):
    with log_path.open("w+b") as log:
        child = subprocess.Popen(args, env=env, stdout=log, stderr=log)
        try:
            with httpx.Client(
                base_url=f"http://{addr}", trust_env=False, timeout=25
            ) as client:
                deadline = time.monotonic() + 15
                while child.poll() is None and time.monotonic() < deadline:
                    try:
                        if client.get(ready, timeout=0.3).is_success:
                            break
                    except httpx.TransportError:
                        pass
                    time.sleep(0.05)
                else:
                    log.seek(0)
                    raise RuntimeError(
                        f"Server did not start: {log.read().decode(errors='replace')[-4000:]}"
                    )
                yield client, child.pid
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


class Profile:
    def __init__(self, root, provider, *, enabled=True, fallback=None):
        self.root = root
        self.env = isolated_env(root)
        self.addr = address()
        self.env.update(
            MAGPIE_ADDR=self.addr, MAGPIE_PLUGIN_MARKET="off", MAGPIE_NO_STATS="1"
        )
        self.magpie = Path(os.environ["MAGPIE_BIN"]).resolve()
        self.plugin = root / "test plugin"
        self.plugin.mkdir()
        for name in ("package.json", "serve.py"):
            shutil.copy2(ROOT / name, self.plugin / name)
        shutil.copytree(ROOT / "bin", self.plugin / "bin")
        self.config = root / "privacy config.yaml"
        self.config.write_text("include: terms.yaml\n", encoding="utf-8")
        self.terms = root / "terms.yaml"
        self.terms.write_text(CONFIG, encoding="utf-8")
        self.alt_config = root / "alternate.yaml"
        self.alt_config.write_text(
            "detectors:\n  regex:\n    terms:\n      PERSON: [Mira Alden]\n",
            encoding="utf-8",
        )
        owner = hashlib.sha256(os.fsencode(self.plugin)).hexdigest()[:16]
        self.model_prefix = f"external/plugin/{owner}/"
        self.settings = root / "config/magpie/settings.json"
        self.settings.parent.mkdir(parents=True)
        self.configure(enabled)
        self.command(
            "provider",
            "add",
            "Fixture",
            "id=fixture",
            f"url={provider}/v1",
            "key=fixture-provider-key",
            "models=echo-model",
        )
        if fallback:
            self.command(
                "provider",
                "add",
                "Fallback",
                "id=fallback",
                f"url={fallback}/v1",
                "key=fixture-fallback-key",
                "models=backup-model",
            )
            self.command(
                "group",
                "add",
                "Fixture fallback",
                "models=fixture/echo-model,fallback/backup-model",
                "routing=order",
                "stays=off",
            )
        if enabled:
            self.command("plugin", "add", self.plugin)
            self.options("1")

    def command(self, *args):
        run = subprocess.run(
            [self.magpie, *args],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if run.returncode:
            raise RuntimeError(f"Magpie {args[:2]} failed: {run.stdout}\n{run.stderr}")
        return run.stdout

    def configure(self, enabled, name="default"):
        settings = (
            json.loads(self.settings.read_text()) if self.settings.exists() else {}
        )
        settings.update(
            redact=True,
            redactPersonal=True,
            redactModel=enabled,
            redactModelOff=not enabled,
            redactModelName=self.model_prefix + name if enabled else "",
            noStats=True,
            noAutoUpdate=True,
        )
        updated = self.settings.with_suffix(".tmp")
        updated.write_text(json.dumps(settings), encoding="utf-8")
        updated.replace(self.settings)

    def options(self, revision):
        options = {
            "models": [
                {
                    "id": "default",
                    "name": "Privyx",
                    "path": str(self.config),
                    "revision": revision,
                },
                {
                    "id": "alternate",
                    "name": "Alternate Privyx",
                    "path": str(self.alt_config),
                },
            ]
        }
        self.command("plugin", "options", self.plugin, json.dumps(options))

    def serve(self):
        return serving(
            [self.magpie, "serve"],
            self.env,
            self.addr,
            "/v1/models",
            self.root / "magpie.log",
        )


def chat(text, *, model="fixture/echo-model", stream=False):
    return {
        "model": model,
        "stream": stream,
        "messages": [{"role": "user", "content": text}],
    }


def reply(response):
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"]


def standalone(root, url):
    env = isolated_env(root)
    path = root / "standalone.yaml"
    path.write_text(CONFIG + '\nanchor:\n  secret: ""\n', encoding="utf-8")
    addr = address()
    args = [
        Path(sys.executable).with_name("privyx"),
        "-c",
        path,
        "proxy",
        "--host",
        "127.0.0.1",
        "--port",
        addr.rsplit(":", 1)[1],
        "--upstream",
        url,
    ]
    return serving(args, env, addr, "/health", root / "privyx.log")


def events(response):
    response.raise_for_status()
    for line in response.iter_lines():
        if line.startswith("data: ") and line != "data: [DONE]":
            yield json.loads(line.removeprefix("data: "))


def exposed_categories(capture):
    lines = user_text(capture[3]).splitlines()
    exposed = set()
    for (category, prefix, original), line in zip(FIXTURES, lines, strict=True):
        if not line.startswith(prefix):
            raise ValueError(f"fixture context changed for {category}")
        value = line.removeprefix(prefix)
        if value == original or TOKEN.fullmatch(value) is None:
            exposed.add(category)
    return exposed


@unittest.skipUnless(
    os.environ.get("MAGPIE_BIN"), "set MAGPIE_BIN for the gateway integration tests"
)
class GatewayTest(unittest.TestCase):
    def directory(self):
        return Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_compare_standalone_rules_and_plugin(self):
        with upstream() as (url, provider):
            with standalone(self.directory(), url) as (client, _):
                self.assertEqual(
                    reply(client.post(CHAT, json=chat(CORPUS, model="echo-model"))),
                    CORPUS,
                )
            privyx = exposed_categories(provider.requests[-1])
            self.assertEqual(privyx, set())

            baseline = Profile(self.directory(), url, enabled=False)
            with baseline.serve() as (client, _):
                self.assertEqual(reply(client.post(CHAT, json=chat(CORPUS))), CORPUS)
            rules = exposed_categories(provider.requests[-1])
            self.assertIn("person", rules)

            profile = Profile(self.directory(), url)
            with profile.serve() as (client, _):
                self.assertEqual(reply(client.post(CHAT, json=chat(CORPUS))), CORPUS)
                received = provider.requests[-1]
                plugin = exposed_categories(received)
                self.assertEqual(received[1], "Bearer fixture-provider-key")
                self.assertEqual(received[3]["model"], "echo-model")
                self.assertNotIn(b"Amelia Finch", received[2])
                self.assertEqual(
                    plugin, {"example_email", "nik", "npwp_plain", "org", "project"}
                )
                self.assertEqual(
                    reply(client.post(CHAT, json=chat("📩 No sensitive data here."))),
                    "📩 No sensitive data here.",
                )
                self.assertEqual(
                    user_text(provider.requests[-1][3]), "📩 No sensitive data here."
                )
            print(
                f"\nUnmasked categories at provider: standalone={sorted(privyx)} rules={sorted(rules)} plugin={sorted(plugin)}"
            )

    def test_stream_tools_and_parallel_requests(self):
        with upstream() as (url, provider):
            profile = Profile(self.directory(), url)
            with profile.serve() as (client, _):
                prompt = "📩 Contact Amelia Finch."
                with client.stream(
                    "POST", CHAT, json=chat(prompt, stream=True)
                ) as response:
                    stream = events(response)
                    first = next(stream)["choices"][0]["delta"]["content"]
                    self.assertEqual(first, "Echo: ")
                    provider.stream_continue.set()
                    self.assertEqual(
                        "".join(
                            event["choices"][0]["delta"].get("content", "")
                            for event in stream
                        ),
                        prompt,
                    )
                self.assertTrue(provider.stream_released)
                self.assertNotIn(b"Amelia Finch", provider.requests[-1][2])

                request = chat("Look up Nadia Rowan.", stream=True)
                request["tools"] = [
                    {
                        "type": "function",
                        "function": {
                            "name": "contact",
                            "parameters": {
                                "type": "object",
                                "properties": {"contact": {"type": "string"}},
                            },
                        },
                    }
                ]
                with client.stream("POST", CHAT, json=request) as response:
                    args = "".join(
                        call["function"].get("arguments", "")
                        for event in events(response)
                        for call in event["choices"][0]["delta"].get("tool_calls", [])
                    )
                    self.assertEqual(json.loads(args), {"contact": "Nadia Rowan"})
                self.assertNotIn(b"Nadia Rowan", provider.requests[-1][2])

                body = chat("Run the contact check.")
                body["messages"].extend(
                    [
                        {
                            "role": "assistant",
                            "tool_calls": [
                                {
                                    "id": "call_fixture",
                                    "type": "function",
                                    "function": {
                                        "name": "contact",
                                        "arguments": json.dumps(
                                            {"name": "Nadia Rowan"}
                                        ),
                                    },
                                }
                            ],
                        },
                        {
                            "role": "tool",
                            "tool_call_id": "call_fixture",
                            "content": "Found Leona Rivers",
                        },
                    ]
                )
                reply(client.post(CHAT, json=body))
                raw = provider.requests[-1][2]
                self.assertNotIn(b"Nadia Rowan", raw)
                self.assertNotIn(b"Leona Rivers", raw)
                self.assertIn(b"call_fixture", raw)

                prompts = [
                    "Pull contact details for Mira Alden.",
                    "Contact Hugo Arden tomorrow.",
                ]
                with ThreadPoolExecutor(max_workers=2) as pool:
                    outputs = list(
                        pool.map(
                            lambda text: reply(client.post(CHAT, json=chat(text))),
                            prompts,
                        )
                    )
                self.assertEqual(outputs, prompts)
                for capture in provider.requests[-2:]:
                    self.assertNotIn(b"Mira Alden", capture[2])
                    self.assertNotIn(b"Hugo Arden", capture[2])

    def test_responses_and_messages_through_chat_provider(self):
        with upstream() as (url, provider):
            profile = Profile(self.directory(), url)
            provider.stream_continue.set()
            with profile.serve() as (client, _):
                prompt = "📩 Contact Leona Rivers."
                response_request = {"model": "fixture/echo-model", "input": prompt}
                result = client.post("/v1/responses", json=response_request)
                result.raise_for_status()
                self.assertEqual(
                    result.json()["output"][0]["content"][0]["text"], prompt
                )
                self.assertNotIn(b"Leona Rivers", provider.requests[-1][2])

                with client.stream(
                    "POST", "/v1/responses", json=response_request | {"stream": True}
                ) as response:
                    deltas = [
                        event["delta"]
                        for event in events(response)
                        if event["type"] == "response.output_text.delta"
                    ]
                self.assertEqual("".join(deltas), "Echo: " + prompt)
                self.assertNotIn(b"Leona Rivers", provider.requests[-1][2])

                message_request = chat("📩 Contact Owen Harrow.") | {"max_tokens": 256}
                result = client.post("/v1/messages", json=message_request)
                result.raise_for_status()
                self.assertEqual(
                    result.json()["content"][0]["text"], "📩 Contact Owen Harrow."
                )
                self.assertNotIn(b"Owen Harrow", provider.requests[-1][2])

                with client.stream(
                    "POST", "/v1/messages", json=message_request | {"stream": True}
                ) as response:
                    deltas = [
                        event["delta"]["text"]
                        for event in events(response)
                        if event["type"] == "content_block_delta"
                        and event["delta"]["type"] == "text_delta"
                    ]
                self.assertEqual("".join(deltas), "Echo: 📩 Contact Owen Harrow.")
                self.assertNotIn(b"Owen Harrow", provider.requests[-1][2])

    def test_profile_and_config_revision_invalidate_cached_results(self):
        with upstream() as (url, provider):
            profile = Profile(self.directory(), url)
            prompt = "📩 Contact Amelia Finch and Owen Harrow."
            with profile.serve() as (client, _):
                new_term = "Call Sasha Linden."
                self.assertEqual(
                    reply(client.post(CHAT, json=chat(new_term))), new_term
                )
                self.assertIn(b"Sasha Linden", provider.requests[-1][2])
                updated = profile.config.with_suffix(".tmp")
                updated.write_text(
                    CONFIG.replace("Amelia Finch,", "Amelia Finch, Sasha Linden,"),
                    encoding="utf-8",
                )
                updated.replace(profile.config)
                deadline = time.monotonic() + 4
                while time.monotonic() < deadline:
                    self.assertEqual(
                        reply(client.post(CHAT, json=chat(new_term))), new_term
                    )
                    if b"Sasha Linden" not in provider.requests[-1][2]:
                        break
                    time.sleep(0.2)
                else:
                    self.fail("the changed YAML did not invalidate the cached miss")

                profile.config.write_text("include: terms.yaml\n", encoding="utf-8")
                profile.options("2")
                self.assertEqual(reply(client.post(CHAT, json=chat(prompt))), prompt)
                self.assertNotIn(b"Owen Harrow", provider.requests[-1][2])
                profile.terms.write_text(
                    CONFIG.replace(", Owen Harrow", ""), encoding="utf-8"
                )
                profile.options("3")
                self.assertEqual(reply(client.post(CHAT, json=chat(prompt))), prompt)
                self.assertNotIn(b"Amelia Finch", provider.requests[-1][2])
                self.assertIn(b"Owen Harrow", provider.requests[-1][2])
            profile.configure(True, "alternate")
            with profile.serve() as (client, _):
                alternate = "Call Mira Alden or Nadia Rowan."
                self.assertEqual(
                    reply(client.post(CHAT, json=chat(alternate))), alternate
                )
                self.assertNotIn(b"Mira Alden", provider.requests[-1][2])
                self.assertIn(b"Nadia Rowan", provider.requests[-1][2])

    def test_invalid_config_and_disabled_plugin(self):
        with upstream() as (url, provider):
            invalid = Profile(self.directory(), url)
            invalid.terms.write_text("detectors:\n  llm: {}\n", encoding="utf-8")
            with invalid.serve() as (client, _):
                response = client.post(CHAT, json=chat("Call Amelia Finch."))
                self.assertEqual(response.status_code, 503, response.text)
                self.assertFalse(provider.requests)
            invalid.command("plugin", "off", invalid.plugin)
            with invalid.serve() as (client, _):
                prompt = "Call Nadia Rowan."
                self.assertEqual(reply(client.post(CHAT, json=chat(prompt))), prompt)
                self.assertIn(b"Nadia Rowan", provider.requests[-1][2])

    def test_helper_exit_and_timeout(self):
        with upstream() as (url, provider):
            for stall in (False, True):
                with self.subTest(stall=stall):
                    profile = Profile(self.directory(), url)
                    launcher = profile.plugin / "bin/magpie-privyx"
                    # Simulate a helper that accepts a frame and stops answering.
                    fake = 'import sys, time; print(\'{"device":"CPU"}\', flush=True); sys.stdin.buffer.read(4)'
                    if stall:
                        fake += "; time.sleep(16)"
                    launcher.write_text(
                        f"#!/bin/sh\nexec {shlex.quote(sys.executable)} -Ic {shlex.quote(fake)}\n"
                    )
                    before = len(provider.requests)
                    prompt = "Contact Leona Rivers."
                    with profile.serve() as (client, _):
                        response = client.post(CHAT, json=chat(prompt))
                        if stall:
                            self.assertEqual(reply(response), prompt)
                            self.assertEqual(len(provider.requests), before + 1)
                            self.assertIn(b"Leona Rivers", provider.requests[-1][2])
                        else:
                            self.assertEqual(response.status_code, 503, response.text)
                            self.assertEqual(len(provider.requests), before)

    def test_group_failover_masks_both_attempts(self):
        with (
            upstream(fail=True) as (primary, rejected),
            upstream() as (secondary, accepted),
        ):
            profile = Profile(self.directory(), primary, fallback=secondary)
            prompt = "Ask Amelia Finch to review."
            with profile.serve() as (client, _):
                response = client.post(
                    CHAT, json=chat(prompt, model="group/fixture-fallback")
                )
                self.assertEqual(reply(response), prompt)
            self.assertTrue(rejected.requests)
            self.assertTrue(accepted.requests)
            for provider, key, model in (
                (rejected, "fixture-provider-key", "echo-model"),
                (accepted, "fixture-fallback-key", "backup-model"),
            ):
                for capture in provider.requests:
                    self.assertEqual(capture[1], "Bearer " + key)
                    self.assertEqual(capture[3]["model"], model)
                    self.assertNotIn(b"Amelia Finch", capture[2])


if __name__ == "__main__":
    unittest.main()
