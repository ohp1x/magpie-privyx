import asyncio
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def frame(*texts):
    data = bytearray(struct.pack("<I", len(texts)))
    for text in texts:
        raw = text.encode("utf-8")
        data.extend(struct.pack("<I", len(raw)))
        data.extend(raw)
    return data


def uint32(pipe):
    return struct.unpack("<I", pipe.read(4))[0]


def result(pipe, texts):
    if uint32(pipe) != 0:
        raise ValueError("expected a successful batch")
    batch = []
    for text in texts:
        values = []
        for _ in range(uint32(pipe)):
            start, end, score, size = struct.unpack("<iifB", pipe.read(13))
            label = pipe.read(size).decode("ascii")
            values.append(
                (text.encode("utf-8")[start:end].decode("utf-8"), label, score)
            )
        batch.append(values)
    return batch


def isolated_env(root):
    if sys.prefix == sys.base_prefix:
        raise RuntimeError("run tests with the plugin's virtual environment")
    data = root / "data"
    (data / "magpie-privyx").mkdir(parents=True)
    (data / "magpie-privyx/venv").symlink_to(sys.prefix, target_is_directory=True)
    home = root / "home"
    home.mkdir()
    return {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(root / "config"),
        "XDG_CACHE_HOME": str(root / "cache"),
        "XDG_STATE_HOME": str(root / "state"),
        "XDG_DATA_HOME": str(data),
        "PATH": os.defpath,
    }


class ProtocolTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env = isolated_env(self.root)
        self.config = self.root / "privacy config.yaml"
        (self.root / "terms.yaml").write_text(
            "detectors:\n  regex:\n    terms:\n      PERSON: [Amelia Finch]\n"
            "      ADDRESS: [14 Willow Lane]\n      ORG: [Acme Research]\n",
            encoding="utf-8",
        )
        self.config.write_text("include: terms.yaml\n", encoding="utf-8")
        self.cmd = [ROOT / "bin/magpie-privyx", self.config]

    def test_batch_unicode_and_reuse(self):
        texts = (
            "📩 日本語 Cafe\u0301 Amelia Finch at 14 Willow Lane. Acme Research",
            "All clear",
        )
        self.env["PRIVYX_DETECTORS__REGEX__BUILTINS"] = "false"
        completed = subprocess.run(
            self.cmd,
            env=self.env,
            input=frame(*texts) + frame("ana@example.com", "", "No match"),
            capture_output=True,
            timeout=10,
            check=True,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stderr, b"")
        output = BytesIO(completed.stdout)
        self.assertEqual(json.loads(output.readline())["device"], "CPU")
        self.assertEqual(
            result(output, texts),
            [
                [
                    ("Amelia Finch", "private_person", 1.0),
                    ("14 Willow Lane", "private_address", 1.0),
                ],
                [],
            ],
        )
        self.assertEqual(
            result(output, ("ana@example.com", "", "No match")),
            [
                [("ana@example.com", "private_email", 1.0)],
                [],
                [],
            ],
        )
        self.assertEqual(output.read(), b"")
        self.assertEqual(list((self.root / "home").iterdir()), [])

    def test_frame_split_across_pipe_writes(self):
        with subprocess.Popen(
            self.cmd,
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as child:
            text = "📩 Amelia Finch"
            data = frame(text)
            for part in (data[:2], data[2:10], data[10:]):
                child.stdin.write(part)
                child.stdin.flush()
                time.sleep(0.02)
            try:
                stdout, stderr = child.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()
                raise
            self.assertEqual((stderr, child.returncode), (b"", 0))
            output = BytesIO(stdout)
            self.assertEqual(json.loads(output.readline())["device"], "CPU")
            self.assertEqual(
                result(output, (text,)), [[("Amelia Finch", "private_person", 1.0)]]
            )
            self.assertEqual(output.read(), b"")

    def test_config_policy_controls_findings(self):
        self.config.write_text(
            "include: terms.yaml\npolicy:\n  type: strict\n  allowed: [PERSON]\n",
            encoding="utf-8",
        )
        text = "Amelia Finch ana@example.com"
        completed = subprocess.run(
            self.cmd,
            env=self.env,
            input=frame(text),
            capture_output=True,
            timeout=10,
            check=True,
        )
        output = BytesIO(completed.stdout)
        self.assertEqual(json.loads(output.readline())["device"], "CPU")
        self.assertEqual(
            result(output, (text,)), [[("Amelia Finch", "private_person", 1.0)]]
        )

    def test_effective_detector_must_be_local(self):
        for config in (
            "detectors:\n  llm: {}\n",
            "detectors:\n  presidio: {}\n",
            "[sensitive-example",
        ):
            with self.subTest(config=config):
                self.config.write_text(config, encoding="utf-8")
                run = subprocess.run(
                    self.cmd,
                    env=self.env,
                    input=b"",
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(run.returncode, 1)
                self.assertEqual(run.stderr, b"")
                self.assertEqual(
                    json.loads(run.stdout),
                    {"error": "Invalid or unsupported Privyx configuration"},
                )

    def test_runtime_never_calls_a_secret_resolver(self):
        from privyx.secrets import OnePasswordResolver

        from serve import make_app

        self.config.write_text(
            "detectors:\n  regex:\n    terms:\n      SECRET: ['op://sample/entry/field']\n",
            encoding="utf-8",
        )

        async def open_engine():
            async with make_app(self.config).engine():
                self.fail("the config should have been rejected")

        with (
            patch.dict(os.environ, {"PRIVYX_NO_DISCOVERY": "1"}, clear=True),
            patch.object(OnePasswordResolver, "resolve") as resolver,
        ):
            with self.assertRaisesRegex(
                ValueError, "secret references are unsupported"
            ):
                asyncio.run(open_engine())
            resolver.assert_not_called()

    def test_malformed_frames_have_no_success_reply_or_input_in_error(self):
        for data in (
            b"\x01\x00",
            struct.pack("<II", 1, 10) + b"example",
            struct.pack("<I", 1025),
            struct.pack("<II", 1, 4 * 1024 * 1024 + 1),
            struct.pack("<II", 1, 1) + b"\xff",
        ):
            with self.subTest(data=data):
                run = subprocess.run(
                    self.cmd,
                    env=self.env,
                    input=frame("Clean text") + data,
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual((run.returncode, run.stderr), (1, b""))
                hello, wire = run.stdout.split(b"\n", 1)
                self.assertEqual(json.loads(hello)["device"], "CPU")
                status, count, error, size = struct.unpack("<IIII", wire[:16])
                self.assertEqual((status, count, error), (0, 0, 1))
                self.assertEqual(
                    wire[16:], b"Privyx could not process the masking batch"
                )
                self.assertEqual(size, len(wire[16:]))


if __name__ == "__main__":
    unittest.main()
