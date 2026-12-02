# SPDX-License-Identifier: MIT
"""Canonical input and durable output helpers for the retained rehearsal."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat

SHA = re.compile(r"[0-9a-f]{64}")
NONCE = re.compile(r"[0-9a-f]{32}")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ROOT_UUID = "725346d2-f127-47bc-b464-9dd46155e8d6"
ROOT_BYTES = 16 << 30
PACKET_SHA = "91824991747734905956fffc7b44e0516361bf525c27c0fabec82cdebe371f32"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def pin(body):
    return {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def identity(row):
    return (row.st_dev, row.st_ino, row.st_nlink, row.st_mode, row.st_size, row.st_mtime_ns, row.st_ctime_ns)


def absolute(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path, "Expected a canonical absolute pathname")
    return path


def read(path, selected=None, *, cap=16 << 20, links=(1,)):
    path = absolute(path)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink in links and before.st_size <= cap,
             f"Expected bounded ordinary file: {path.name}")
        if selected is not None and type(selected) is dict:
            need(selected.get("bytes") == before.st_size, f"Byte count differs: {path.name}")
        raw = stream.read(before.st_size + 1)
        need(len(raw) == before.st_size
             and identity(before) == identity(os.fstat(stream.fileno())) == identity(path.lstat()),
             f"File changed while reading: {path.name}")
    if selected is not None:
        actual = pin(raw)
        need(actual == selected if isinstance(selected, dict) else actual["sha256"] == selected,
             f"Digest differs: {path.name}")
    return raw


def json_file(path, selected=None, *, cap=1 << 20):
    raw = read(path, selected, cap=cap)
    value = json.loads(raw)
    need(raw == encode(value), f"Expected canonical JSON: {path.name}")
    return value, pin(raw)


def write(path, body, *, mode=0o400):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())


def dump(path, value):
    write(path, encode(value))


def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def leaf(name):
    path = Path(name)
    need(not path.is_absolute() and path.as_posix() == name and len(path.parts) > 0
         and all(re.fullmatch(r"[A-Za-z0-9_.:@+-]+", part) and part != ".." for part in path.parts),
         "Expected a safe canonical relative media name")
    return path
