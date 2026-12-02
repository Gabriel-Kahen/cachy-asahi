# SPDX-License-Identifier: MIT
"""Retain bounded ordinary-user portal lifetimes and unmodified log bytes."""

import base64
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import threading
import time

PREFIX = b"ASAHI629_GLIB_PORTAL_DIAGNOSTICS_V4 "
CLIENT_CAP = 16 << 10
TAIL = 1024
PICKER_TAIL = 160
WIRE_CAP = 14 << 10
PROCESS_STREAMS = {"backend": ("backend",), "frontend": ("frontend",), "compositor": ("compositor",),
                   "client": ("client_stdout", "client_stderr")}
ROLES = set(PROCESS_STREAMS)
STREAMS = {name for labels in PROCESS_STREAMS.values() for name in labels} | {"wayland_frame"}
BUS_NAMES = {"org.freedesktop.impl.portal.desktop.hyprland", "org.freedesktop.portal.Desktop"}
BACKEND = "org.freedesktop.impl.portal.desktop.hyprland"
QUERY_PHASES = {"before_surface", "after_surface"}
MILESTONES = {"backend_owned", "frontend_owned", "frontend_interface", "wayland_frame"}
PICKER_STEPS = {"inspect unfocused", "focus unfocused", "inspect focused", "select focused"}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def picker_proc(identity):
    pid, expected = identity
    try:
        with Path(f"/proc/{pid}/stat").open("rb") as stream:
            raw = stream.read(4097)
    except (FileNotFoundError, ProcessLookupError):
        return {"pid": pid, "start_ticks": expected, "state": "absent"}
    except PermissionError:
        return {"pid": pid, "start_ticks": expected, "state": "unreadable"}
    fields = raw.rpartition(b") ")[2].split()
    if len(raw) > 4096 or len(fields) < 50 or not re.fullmatch(rb"[A-Zt]", fields[0]):
        return {"pid": pid, "start_ticks": expected, "state": "unreadable"}
    try:
        match = int(fields[19]) == expected
        status = int(fields[49]) if fields[0] in (b"Z", b"X") else None
    except ValueError:
        return {"pid": pid, "start_ticks": expected, "state": "unreadable"}
    return {"pid": pid, "start_ticks": expected, "state": fields[0].decode("ascii") if match else "replaced",
            "wait_status": status if match else None}


class Trace:
    def __init__(self, nonce, stack):
        self.nonce = nonce
        self.stack = stack
        self.phase = "seat and compositor setup"
        self.roles = {}
        self.files = {}
        self.streams = {}
        self.owners = {}
        self.queries = {}
        self.milestones = {}
        self.picker_samples = {}
        self.picker_loss = None
        self.started = time.monotonic()

    def stream(self, label):
        need(label in STREAMS and label not in self.files, "Unexpected portal log stream")
        log = PipeLog(label.startswith("client_"))
        self.stack.callback(log.close)
        self.files[label] = log
        return log.writer

    def launched(self, role, process):
        need(role in ROLES and role not in self.roles, "Unexpected portal process role")
        for label in PROCESS_STREAMS[role]:
            self.files[label].writer.close()
        self.roles[role] = process
        return process

    def owner(self, name, process, reply):
        if name in BUS_NAMES:
            row = self.owners.setdefault(name, {"pid": process.pid, "queries": 0, "missing": 0})
            row["queries"] += 1
            row["missing"] += reply is None
            row["last_owner"] = reply
            row["last_exit"] = process.poll()
            row["last_ms"] = int((time.monotonic() - self.started) * 1000)

    def mark(self, label):
        need(label in MILESTONES and label not in self.milestones, "Unexpected portal stage marker")
        self.milestones[label] = int((time.monotonic() - self.started) * 1000)

    def picker(self, action, state, result, identity=None):
        label = f"{action} {state}"
        need(label in PICKER_STEPS, "Unexpected picker observation stage")
        sample = {"exit": result.returncode, "elapsed_ms": int((time.monotonic() - self.started) * 1000),
                  "stdout": self.tail(result.stdout[-PICKER_TAIL:], len(result.stdout)),
                  "stderr": self.tail(result.stderr[-PICKER_TAIL:], len(result.stderr)),
                  "process": picker_proc(identity) if identity is not None else None}
        row = self.picker_samples.setdefault(label, {"first": sample, "attempts": 0})
        row["attempts"] += 1
        row["last"] = sample

    def changed_picker(self, expected, actual):
        self.picker_loss = {"previous": picker_proc(expected), "replacement": actual,
                            "elapsed_ms": int((time.monotonic() - self.started) * 1000)}

    def probe_backend(self, ats, address, env, cleanup, phase):
        need(phase in QUERY_PHASES and phase not in self.queries, "Unexpected backend diagnostic probe")
        argv = ["/usr/bin/busctl", "--address=" + address, "--auto-start=no", "--timeout=2s", "call", BACKEND,
                "/org/freedesktop/portal/desktop", "org.freedesktop.DBus.Properties", "GetAll", "s",
                "org.freedesktop.impl.portal.ScreenCast"]
        started = time.monotonic()
        try:
            done = ats.command(argv, env, seconds=4, limit=4096, cleanup=cleanup)
        except (ValueError, subprocess.TimeoutExpired) as error:
            timeout = isinstance(error, subprocess.TimeoutExpired) or str(error) == "Probe helper timed out"
            if not timeout or getattr(error, "__notes__", ()):
                raise
            result = {"exit": None, "timeout": True, "stdout": self.tail(b"", 0), "stderr": self.tail(b"", 0)}
        else:
            result = {"exit": done.returncode, "timeout": False, "stdout": self.tail(done.stdout[-256:], len(done.stdout)),
                      "stderr": self.tail(done.stderr[-256:], len(done.stderr))}
        self.queries[phase] = result | {"elapsed_ms": int((time.monotonic() - started) * 1000)}

    def note(self, label, body):
        need(label in STREAMS and label not in self.streams, "Unexpected portal transcript role")
        self.streams[label] = self.tail(body[-TAIL:], len(body))

    def body(self, label):
        stream = self.files[label]
        stream.finish()
        need(stream.keep_all and stream.total <= CLIENT_CAP, "Portal client exceeded its bounded transcript")
        return bytes(stream.body)

    @staticmethod
    def tail(raw, size):
        return {"total_bytes": size, "offset": size - len(raw), "base64": base64.b64encode(raw).decode("ascii")}

    def report(self):
        roles = {role: {"pid": process.pid, "exit": process.poll()} if (process := self.roles.get(role)) else None
                 for role in ROLES}
        streams = self.streams.copy()
        for label, stream in self.files.items():
            stream.finish()
            streams[label] = self.tail(stream.tail, stream.total)
        report = {"nonce": self.nonce, "phase": self.phase, "roles": roles,
                  "ownership": self.owners, "streams": streams, "backend_queries": self.queries,
                  "milestones_ms": self.milestones, "picker_samples": self.picker_samples, "picker_loss": self.picker_loss}
        body = PREFIX + json.dumps(report, sort_keys=True, allow_nan=False).encode("ascii") + b"\n"
        need(len(body) <= WIRE_CAP, "Portal diagnostics exceed their UART budget")
        return body


class PipeLog:
    """Drain an owned process's pipe without changing its resource limits."""

    def __init__(self, keep_all):
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        self.writer = os.fdopen(write_fd, "wb", buffering=0)
        self.keep_all = keep_all
        self.body = bytearray()
        self.tail = b""
        self.total = 0
        self.error = None
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.read, args=(read_fd,), daemon=True)
        try:
            self.worker.start()
        except BaseException:
            os.close(read_fd)
            self.writer.close()
            raise

    def read(self, fd):
        try:
            with os.fdopen(fd, "rb", buffering=0) as source:
                while not self.stop.is_set():
                    if not select.select((source,), (), (), 0.1)[0]:
                        continue
                    chunk = source.read(4096)
                    if not chunk:
                        return
                    self.total += len(chunk)
                    self.tail = (self.tail + chunk)[-TAIL:]
                    if self.keep_all:
                        self.body.extend(chunk[:CLIENT_CAP - len(self.body)])
        except (ValueError, OSError) as error:
            self.error = str(error)[:128]

    def finish(self):
        self.writer.close()
        self.worker.join(timeout=2)
        need(not self.worker.is_alive() and self.error is None, "Owned portal log did not drain cleanly after retirement")

    def close(self):
        self.writer.close()
        self.stop.set()
        self.worker.join(timeout=1)


@contextmanager
def capture(nonce):
    with ExitStack() as stack:
        trace = Trace(nonce, stack)
        def emit():
            sys.stderr.buffer.write(trace.report())
            sys.stderr.buffer.flush()
        try:
            yield trace
        except BaseException as primary:
            try:
                emit()
            except (ValueError, OSError) as error:
                primary.add_note("Bounded portal diagnostic export held: " + str(error)[:160])
            raise
        else:
            emit()


def forward(raw, nonce):
    records = [line for line in raw.splitlines() if line.startswith(PREFIX)]
    if records:
        need(len(records) == 1 and len(records[0]) <= WIRE_CAP, "Invalid ordinary portal diagnostics envelope")
        row = json.loads(records[0][len(PREFIX):])
        need(row.keys() == {"nonce", "phase", "roles", "ownership", "streams", "backend_queries", "milestones_ms",
                            "picker_samples", "picker_loss"}
             and row["nonce"] == nonce
             and re.fullmatch(r"[0-9a-f]{32}", nonce) and set(row["roles"]) == ROLES
             and set(row["ownership"]) <= BUS_NAMES and set(row["streams"]) <= STREAMS
             and set(row["backend_queries"]) <= QUERY_PHASES and set(row["milestones_ms"]) <= MILESTONES
             and set(row["picker_samples"]) <= PICKER_STEPS,
             "Ordinary portal diagnostics do not bind the selected nonce and roles")

        def tail(strand, cap):
            body = base64.b64decode(strand["base64"], validate=True)
            need(0 <= strand["offset"] <= strand["total_bytes"] <= 1 << 32
                 and len(body) == min(strand["total_bytes"], cap)
                 and strand["offset"] + len(body) == strand["total_bytes"], "Invalid portal log tail")

        for strand in row["streams"].values():
            tail(strand, TAIL)
        for query in row["backend_queries"].values():
            for label in ("stdout", "stderr"):
                tail(query[label], 256)
        for picker in row["picker_samples"].values():
            for sample in (picker["first"], picker["last"]):
                for label in ("stdout", "stderr"):
                    tail(sample[label], PICKER_TAIL)
        sys.stderr.buffer.write(records[0] + b"\n")
        sys.stderr.buffer.flush()
    return b"\n".join(line for line in raw.splitlines() if not line.startswith(PREFIX))
