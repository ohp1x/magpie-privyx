"""Measure the three loopback paths with the same synthetic request."""

import argparse
import json
import math
import subprocess
import tempfile
from pathlib import Path
from time import perf_counter

from test_gateway import (
    CHAT,
    CORPUS,
    Profile,
    chat,
    events,
    reply,
    standalone,
    upstream,
)
from test_protocol import ROOT, isolated_env


def milliseconds(values):
    values = sorted(values)
    return {
        f"p{p}": round(values[math.ceil(len(values) * p / 100) - 1] * 1000, 2)
        for p in (50, 95, 99)
    }


def proc_file(path):
    try:
        return path.read_text()
    except (FileNotFoundError, ProcessLookupError):
        return ""


def memory(pid, *, children=False):
    processes = {str(pid)}
    if children:
        tasks = Path(f"/proc/{pid}/task").glob("*/children")
        processes = {child for task in tasks for child in proc_file(task).split()}
    values = {"VmRSS:": 0, "VmHWM:": 0}
    for process in processes:
        for line in proc_file(Path(f"/proc/{process}/status")).splitlines():
            fields = line.split()
            if fields and fields[0] in values:
                values[fields[0]] += int(fields[1])
    return (
        {"rss_kib": values["VmRSS:"], "peak_rss_kib": values["VmHWM:"]}
        if values["VmRSS:"]
        else None
    )


def measure(client, provider, model, samples):
    def receive(text):
        started = perf_counter()
        if reply(client.post(CHAT, json=chat(text, model=model))) != text:
            raise AssertionError("fixture did not round-trip")
        return provider.arrivals[-1] - started

    cold = round(receive(CORPUS) * 1000, 2)
    hits = milliseconds(receive(CORPUS) for _ in range(samples))
    misses = milliseconds(
        receive(f"Sample {index}\n{CORPUS}") for index in range(samples)
    )
    provider.stream_continue.set()
    first_events = []
    for _ in range(samples):
        started = perf_counter()
        with client.stream(
            "POST", CHAT, json=chat(CORPUS, model=model, stream=True)
        ) as response:
            stream = events(response)
            next(stream)
            first_events.append(perf_counter() - started)
            for _event in stream:
                pass
    return {
        "cold_ms": cold,
        "repeat_ms": hits,
        "fresh_ms": misses,
        "first_sse_ms": milliseconds(first_events),
    }


def main(samples):
    results = {}
    with tempfile.TemporaryDirectory() as directory, upstream() as (url, provider):
        root = Path(directory)
        for name in ("standalone", "rules", "plugin", "startup"):
            (root / name).mkdir()
        env = isolated_env(root / "startup")
        starts = []
        for _ in range(5):
            started = perf_counter()
            process = subprocess.run(
                [ROOT / "bin/magpie-privyx", ROOT / "examples/privyx.yaml"],
                env=env,
                input=b"",
                capture_output=True,
                timeout=10,
                check=True,
            )
            starts.append(perf_counter() - started)
            if json.loads(process.stdout)["device"] != "CPU":
                raise AssertionError("helper did not start")
        results["helper_start_and_exit_ms"] = milliseconds(starts)
        modes = (
            ("standalone", standalone(root / "standalone", url), "echo-model"),
            (
                "rules",
                Profile(root / "rules", url, enabled=False).serve(),
                "fixture/echo-model",
            ),
            ("plugin", Profile(root / "plugin", url).serve(), "fixture/echo-model"),
        )
        for name, serve, model in modes:
            with serve as (client, pid):
                results[name] = measure(client, provider, model, samples)
                results[name]["process_memory"] = memory(pid)
                if name == "plugin":
                    results[name]["helper_memory"] = memory(pid, children=True)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=100)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    main(args.samples)
