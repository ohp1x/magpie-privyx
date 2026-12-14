"""Serve Privyx detections on Magpie's local masking model protocol."""

import asyncio
import json
import logging
import os
import struct
import sys
from pathlib import Path
from time import monotonic

LABELS = {
    "PERSON": b"private_person",
    "ADDRESS": b"private_address",
    "STREET_ADDRESS": b"private_address",
    "POSTAL_ADDRESS": b"private_address",
    "EMAIL": b"private_email",
    "PHONE": b"private_phone",
    "CN_MOBILE": b"private_phone",
    "CREDIT_CARD": b"account_number",
    "IBAN": b"account_number",
    "ID_NPWP": b"account_number",
    "API_KEY": b"secret",
    "AUTH_TOKEN": b"secret",
    "JWT": b"secret",
    "PRIVATE_KEY": b"secret",
    "URL_CREDENTIAL": b"secret",
    "SECRET": b"secret",
    "WALLET_KEY": b"secret",
    "ASSIGNED_SECRET": b"secret",
    "HIGH_ENTROPY": b"secret",
}

UINT32 = struct.Struct("<I")
SPAN = struct.Struct("<iifB")
MAX_TEXTS = 1024
MAX_BATCH_BYTES = 4 * 1024 * 1024


def read_exact(pipe, size):
    # BufferedReader.read waits for size bytes or EOF, including across writes.
    data = pipe.read(size)
    if len(data) != size:
        raise ValueError("incomplete frame")
    return data


def read_batch(pipe):
    header = pipe.read(UINT32.size)
    if not header:
        return None
    (count,) = UINT32.unpack(header)
    if count > MAX_TEXTS:
        raise ValueError("too many texts")

    remaining = MAX_BATCH_BYTES
    texts = []
    for _ in range(count):
        (size,) = UINT32.unpack(read_exact(pipe, UINT32.size))
        remaining -= size
        if remaining < 0:
            raise ValueError("batch too large")
        texts.append(read_exact(pipe, size).decode("utf-8"))
    return texts


def encode_findings(text, findings):
    spans = bytearray()
    count = previous_end = byte_end = 0
    for finding in findings:
        start, end = finding.start, finding.end
        if not previous_end <= start < end <= len(text):
            raise ValueError("invalid finding")
        label = LABELS.get(finding.category)
        if label is None:
            continue
        # Privyx findings are sorted and disjoint. Advance over each byte once.
        byte_start = byte_end + len(text[previous_end:start].encode("utf-8"))
        byte_end = byte_start + len(text[start:end].encode("utf-8"))
        previous_end = end
        spans.extend(SPAN.pack(byte_start, byte_end, 1.0, len(label)))
        spans.extend(label)
        count += 1
    return UINT32.pack(count) + spans


def contains_reference(value, prefixes):
    if isinstance(value, dict):
        return any(contains_reference(item, prefixes) for item in value.values())
    if isinstance(value, list):
        return any(contains_reference(item, prefixes) for item in value)
    return isinstance(value, str) and value.startswith(prefixes)


def make_app(config):
    from privyx import Privyx
    from privyx.app import read_config
    from privyx.secrets import SecretResolver

    if not config.is_absolute() or not config.is_file():
        raise ValueError("expected an absolute config file")
    settings = read_config(
        config, secrets=False, extra={"plugins": {"enabled": False}}
    ).settings
    if not settings.active_detectors or any(
        detector.type != "regex" for detector in settings.active_detectors.values()
    ):
        raise ValueError("expected a local regex detector")
    if settings.policy.type not in {"default", "strict"}:
        raise ValueError("unsupported policy")

    detectors = {
        name: {**detector.model_dump(), "cache": False}
        for name, detector in settings.detectors.items()
    }
    policy = settings.policy.model_dump()
    app = Privyx(detectors=detectors, policy=policy, anchor={"secret": ""})
    # Opening the runtime loads these overrides again with secret resolution enabled.
    prefixes = tuple(name + "://" for name in app.registry(SecretResolver).names())
    if contains_reference([detectors, policy], prefixes):
        raise ValueError("secret references are unsupported")
    return app


def hello(pipe, **fields):
    pipe.write(json.dumps(fields, separators=(",", ":")).encode("ascii") + b"\n")
    pipe.flush()


async def serve(config, source, output):
    started = monotonic()
    ready = False
    try:
        app = make_app(config)
        async with app.engine():
            hello(
                output, device="CPU", gpu=False, ms=int((monotonic() - started) * 1000)
            )
            ready = True
            while (texts := read_batch(source)) is not None:
                reply = bytearray(UINT32.pack(0))
                for text in texts:
                    findings = (await app.masking.detect(text)).findings
                    reply.extend(encode_findings(text, findings))
                output.write(reply)
                output.flush()
    except (BrokenPipeError, ConnectionResetError):
        return 1
    except Exception:  # noqa: BLE001 — exception text can include sensitive data
        if not ready:
            hello(output, error="Invalid or unsupported Privyx configuration")
        else:
            message = b"Privyx could not process the masking batch"
            output.write(struct.pack("<II", 1, len(message)) + message)
            output.flush()
        return 1
    return 0


def main():
    # Reserve the original stdout for protocol bytes before importing Privyx.
    with os.fdopen(os.dup(sys.stdout.fileno()), "wb") as protocol:
        with open(os.devnull, "wb") as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())
            os.dup2(sink.fileno(), sys.stderr.fileno())
        logging.disable(sys.maxsize)
        if len(sys.argv) != 2:
            hello(protocol, error="Expected one absolute Privyx configuration path")
            return 1
        return asyncio.run(serve(Path(sys.argv[1]), sys.stdin.buffer, protocol))


if __name__ == "__main__":
    sys.exit(main())
