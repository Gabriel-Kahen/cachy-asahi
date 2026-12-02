# SPDX-License-Identifier: MIT
"""Bounded UART and QMP protocol for the installed-root recovery lifetime."""
import json
import re
import socket
import time

from common import need, NONCE, UUID

PREFIX = b"ASAHI629_GLIB_B "
ROLES = ("candidate", "inverse", "restored", "finish")
USER = b"asahi629-recovery"
HELPER = b"/usr/local/libexec/asahi629-glib-recovery"
LOGIN = rb"(?m)^[^\r\n]{0,100}login: *"
PASSWORD = rb"(?m:(?:^|(?<=login: ))Password: *)"
# systemd login and shell integration can prefix the prompt with OSC and CSI records.
OSC = rb"\x1b\][\x20-\x7e]{1,1024}(?:\x07|\x1b\\)"
CSI = rb"\x1b\[[0-?]{0,24}[ -/]{0,4}[@-~]"
TERMINAL_PREFIX = rb"(?:" + OSC + rb"|" + CSI + rb"){0,8}"
LINE_START = rb"(?m:^|(?<=\r))" + TERMINAL_PREFIX
SHELL = LINE_START + rb"[^\r\n\x1b]{1,160}\$ "
SESSION = rb"c?[1-9][0-9]{0,8}"
BOOT = rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
HOLD = LINE_START + PREFIX + rb"hold [a-z]+\r{0,2}\n"
LOGIN_FAILURE = LINE_START + rb"(?i: *(?:login incorrect|authentication failure) *)\r{0,2}\n"
ROLE_FAILURE = LINE_START + rb"sudo: [^\r\n]{1,200}\r{0,2}\n"


class Stream:
    def __init__(self, sock, deadline, cap, *, stop=None):
        self.sock = sock
        self.deadline = deadline
        self.cap = cap
        self.data = bytearray()
        self.offset = 0
        self.stop = stop

    def receive(self):
        while True:
            if self.stop is not None and self.stop.is_set():
                raise InterruptedError("Recovery actor requested retirement")
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Bounded guest channel deadline")
            self.sock.settimeout(min(0.5, remaining))
            try:
                chunk = self.sock.recv(min(65536, self.cap - len(self.data) + 1))
            except socket.timeout:
                continue
            self.data.extend(chunk)
            need(len(self.data) <= self.cap, "Guest channel byte cap exceeded")
            return bool(chunk)

    def until(self, pattern, *, deny=None):
        regex = re.compile(pattern)
        refused = re.compile(deny) if deny is not None else None
        while True:
            match = regex.search(self.data, self.offset)
            denial = refused.search(self.data, self.offset) if refused is not None else None
            need(denial is None or match is not None and match.start() < denial.start(),
                 "Guest console refused the in-progress action")
            if match is not None:
                self.offset = match.end()
                return match
            if not self.receive():
                raise EOFError("Guest channel closed before the expected frame")

    def send(self, data):
        self.sock.settimeout(3)
        self.sock.sendall(data)


def frames(data, nonce, challenges):
    marker = LINE_START + PREFIX + rb"([^\r\n\x1b]{1,160})\r{0,2}\n"
    markers = [row.group(1).decode("ascii").split(" ") for row in re.finditer(marker, bytes(data))]
    need([row[0] for row in markers] == ["ready", *ROLES, "cleanup"], "Unexpected UART marker order")
    boot = markers[0][-1]
    need(UUID.fullmatch(boot) and markers[0] == ["ready", nonce, boot]
         and markers[-1] == ["cleanup", nonce, boot], "UART readiness/cleanup binding differs")
    sessions = {}
    for role, row in zip(ROLES, markers[1:-1], strict=True):
        need(len(row) == 4 and row[:3] == [role, challenges[role], boot]
             and re.fullmatch(SESSION, row[3].encode()), "Recovery action or live tty identity differs")
        sessions[role] = row[3]
    need(sessions["candidate"] == sessions["inverse"] and sessions["restored"] == sessions["finish"]
         and sessions["candidate"] != sessions["restored"], "Expected a fresh PAM session after the inverse")
    return {"boot_id": boot, "sessions": sessions}


def recover(stream, nonce, challenges, secret):
    need(NONCE.fullmatch(nonce) and challenges.keys() == set(ROLES)
         and len(set(challenges.values())) == len(ROLES)
         and all(NONCE.fullmatch(value) for value in challenges.values())
         and re.fullmatch(rb"[A-Za-z0-9_-]{32,96}", secret), "Invalid typed serial operands")
    ready = stream.until(LINE_START + PREFIX + b"ready " + nonce.encode() + b" " + BOOT + rb"\r{0,2}\n",
                         deny=HOLD + rb"|(?m:^[^\r\n]{0,100}Kernel panic - not syncing:)")
    # Agetty may have emitted the first prompt during bootstrap.
    initial = list(re.finditer(LOGIN, stream.data[:ready.start()]))
    if initial:
        stream.offset = initial[-1].start()

    def login():
        stream.until(LOGIN, deny=HOLD)
        stream.send(USER + b"\n")
        stream.until(PASSWORD, deny=LOGIN_FAILURE)
        stream.send(secret + b"\n")
        stream.until(SHELL, deny=LOGIN_FAILURE)

    def role(name):
        action, challenge = name.encode(), challenges[name].encode()
        stream.send(b"sudo -n " + HELPER + b" " + action + b" " + challenge + b"\n")
        stream.until(LINE_START + PREFIX + action + b" " + challenge + b" " + BOOT + b" " + SESSION + rb"\r{0,2}\n",
                     deny=HOLD + b"|" + ROLE_FAILURE)
        stream.until(SHELL, deny=HOLD)

    login()
    role("candidate")
    role("inverse")
    stream.send(b"exit\n")
    login()
    role("restored")
    role("finish")
    stream.send(b"exit\n")
    stream.until(LINE_START + PREFIX + b"cleanup " + nonce.encode() + b" " + BOOT + rb"\r{0,2}\n", deny=HOLD)
    while stream.receive():
        pass
    need(secret not in stream.data, "Serial session unexpectedly echoed the fixture password")
    return frames(stream.data, nonce, challenges)


class Qmp:
    def __init__(self, stream):
        self.stream = stream
        self.rows = []
        need("QMP" in self.next(), "Expected QMP greeting")

    def next(self):
        start = self.stream.offset
        end = self.stream.until(rb"\n").end()
        need(end - start <= 65536, "QMP row cap exceeded")
        row = json.loads(self.stream.data[start:end])
        need(isinstance(row, dict), "Unexpected QMP frame")
        self.rows.append(row)
        return row

    def command(self, name):
        self.stream.send(json.dumps({"execute": name, "id": name}).encode() + b"\n")
        while True:
            row = self.next()
            if "event" in row:
                continue
            need(row == {"return": {}, "id": name}, "Unexpected QMP command response")
            return

    def natural(self):
        while True:
            try:
                self.next()
            except EOFError:
                break
        need(self.stream.offset == len(self.stream.data), "Truncated QMP transcript")
        return shutdown(self.rows)


def shutdown(rows):
    stopped = [row for row in rows if row.get("event") == "SHUTDOWN"]
    need(len(stopped) == 1 and stopped[0].get("data") == {"guest": True, "reason": "guest-shutdown"},
         "Expected one guest-originated QMP shutdown")
    need(not any(row.get("event") == "RESET" for row in rows), "Unexpected QEMU reset")
    return stopped[0]
