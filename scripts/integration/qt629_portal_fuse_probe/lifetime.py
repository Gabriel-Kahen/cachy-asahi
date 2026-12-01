# SPDX-License-Identifier: MIT
"""Bind the live libfuse auto-unmount child and reap its exact lifetime."""

from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import select
import signal
import time

PROC = Path("/proc")
USER = b"65534"
# Mount operations, root-fsuid lookup of the ordinary user's runtime, and
# the temporary real-UID switch in libfuse's mtab_needs_update().
HELPER_CAPS = (1 << 21) | (1 << 2) | (1 << 7)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def process_record(pid):
    with (PROC / str(pid) / "stat").open("rb") as stream:
        raw = stream.read(4097)
    prefix = f"{pid} (".encode()
    comm, separator, tail = raw[len(prefix):].rpartition(b") ")
    fields = tail.split()
    require(0 < len(raw) <= 4096 and raw.startswith(prefix) and separator and len(fields) > 19,
            "Invalid process identity")
    ppid, group, session = map(int, fields[1:4])
    start = int(fields[19])
    return (pid, start, ppid, group, session, fields[0]), comm


def process(pid):
    return process_record(pid)[0]


def children(pid):
    # The selected kernel omits CONFIG_PROC_CHILDREN. The stat PPID is the
    # thread-group leader of the parent even when a worker thread spawned it.
    found = set()
    count = 0
    for entry in PROC.iterdir():
        if not entry.name.isdecimal():
            continue
        count += 1
        require(count <= 4096, "Guest process census exceeds its bound")
        try:
            row = process(int(entry.name))
        except FileNotFoundError:
            continue
        if row[2] == pid:
            found.add(row[0])
    return found


def credentials(pid, *, helper=False):
    path = PROC / str(pid) / "status"
    status = dict(line.split(b":", 1) for line in path.read_bytes().splitlines())
    uid = [USER, b"0", b"0", b"0"] if helper else [USER] * 4
    permitted = HELPER_CAPS if helper else 0
    require(status[b"Uid"].split() == uid and status[b"Gid"].split() == [USER] * 4
            and not status[b"Groups"].split() and status[b"NoNewPrivs"].strip() == b"0"
            and all(int(status[b"Cap" + key], 16) == value for key, value in (
                (b"Bnd", HELPER_CAPS), (b"Prm", permitted), (b"Eff", permitted), (b"Inh", 0), (b"Amb", 0))),
            "Documents or helper credentials differ from its private authority")
    if helper:
        require(int(status[b"SigBlk"], 16) & (1 << (signal.SIGTERM - 1)),
                "Auto-unmount helper has not reached its detached wait")


def pidfd_exited(fd, milliseconds=0):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    return bool(poll.poll(milliseconds))


def identity(pid, parent, binary, namespace):
    row = process(pid)
    root = PROC / str(pid)
    require(row[1] > 0 and row[2:5] == (parent, pid, pid) and row[5] not in (b"Z", b"X", b"x")
            and os.path.samestat((root / "ns/mnt").stat(), namespace)
            and os.path.samestat((root / "exe").stat(), binary),
            "Unexpected executable, mount namespace, parent or session")
    return row


@contextmanager
def bind_helper(doc_pid, binary, namespace):
    found = children(doc_pid)
    require(len(found) == 1, "Expected exactly one live Documents auto-unmount child")
    pid = found.pop()
    with pidfd(pid) as fd:
        before = identity(pid, doc_pid, binary, namespace)
        credentials(pid, helper=True)
        after = identity(pid, doc_pid, binary, namespace)
        require(before[:5] == after[:5] and not pidfd_exited(fd) and children(doc_pid) == {pid},
                "Auto-unmount helper changed during observation")
        yield (pid, before[1], fd)


@contextmanager
def pidfd(pid):
    fd = os.pidfd_open(pid)
    try:
        yield fd
    finally:
        os.close(fd)


def reap_group(leader_pid):
    """Reap only this subreaper's adopted zombies in the retired leader's session."""
    require(type(leader_pid) is int and 1 < leader_pid < 1 << 31, "Invalid retired group leader")
    owner = os.getpid()
    group_identity = (owner, leader_pid, leader_pid)
    options = os.WEXITED | os.WNOHANG
    prepared = []
    with ExitStack() as descriptors:
        for pid in sorted(children(owner) - {leader_pid}):
            try:
                row = process(pid)
            except FileNotFoundError:
                continue
            if row[2:5] != group_identity or row[5] != b"Z":
                continue
            require(row[0] == pid and row[1] > 0 and len(prepared) < 64, "Invalid or excessive adopted group zombies")
            fd = descriptors.enter_context(pidfd(pid))
            require(process(pid) == row and pidfd_exited(fd), "Adopted group zombie changed while binding")
            status = os.waitid(os.P_PIDFD, fd, options | os.WNOWAIT)
            require(status is not None and status.si_pid == pid, "Adopted group zombie is not waitable by owner")
            prepared.append((row, fd, status))
        require(all(process(row[0]) == row for row, _, _ in prepared),
                "Adopted group zombie changed before reaping")
        for row, fd, status in prepared:
            actual = os.waitid(os.P_PIDFD, fd, options)
            require(actual == status, "Adopted group zombie exit status changed while reaping")
    return tuple(row[0] for row, _, _ in prepared)


def reap_helper(helper, *, seconds=5):
    pid, start, fd = helper
    require(pidfd_exited(fd, int(seconds * 1000)), "Auto-unmount helper did not exit naturally")
    row = process(pid)
    require(row[1:5] == (start, os.getpid(), pid, pid) and row[5] == b"Z" and pid in children(os.getpid()),
            "Exited auto-unmount helper was not adopted by the Documents subreaper")
    actual, status = os.waitpid(pid, os.WNOHANG)
    require(actual == pid and os.waitstatus_to_exitcode(status) == 0,
            "Auto-unmount helper did not reap with exit zero")
    return {"pid": pid, "start_ticks": start, "adopted": True, "exit": 0}


def stopped(helper_pid, mount_absent, namespace_unchanged, *, pause=time.sleep):
    for _ in range(2):
        require(namespace_unchanged() and not (PROC / str(helper_pid)).exists() and mount_absent(),
                "Auto-unmount helper or Documents mount survived retirement")
        pause(0.05)


def drain_adoptees(disposition):
    """Failure recovery for the direct children of this dedicated subreaper."""
    deadline = time.monotonic() + 4
    for _ in range(2):
        while found := children(os.getpid()):
            require(time.monotonic() < deadline and len(found) <= 16, "Owned descendants did not retire")
            for pid in sorted(found):
                with pidfd(pid) as fd:
                    action = "already-exited"
                    if not pidfd_exited(fd):
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                        action = "SIGKILL-sent"
                    if len(disposition) < 4:
                        disposition.append((pid, action))
                    require(pidfd_exited(fd, 250), "Owned descendant did not exit after SIGKILL")
                    require(os.waitpid(pid, os.WNOHANG)[0] == pid, "Owned descendant did not reap")
        time.sleep(0.05)


def adoptee_census(pids, *, limit=290):
    """A bounded one-line snapshot from proc stat before owned cleanup."""
    owner = os.getpid()
    heading = "[pid/start_ticks/ppid/pgid/sid/state/comm]"
    rows, size = [], len(heading)
    # The cleanup itself may refuse a large census. Still report the first
    # complete rows and count the remainder without splitting any identity.
    for pid in sorted(pids)[:16]:
        try:
            row, comm = process_record(pid)
        except FileNotFoundError:
            entry = f"{pid}/vanished"
        except (OSError, ValueError):
            entry = f"{pid}/unreadable"
        else:
            if row[2] != owner:
                entry = f"{pid}/parent-changed"
            else:
                name = json.dumps(comm.decode("utf-8", "backslashreplace"), ensure_ascii=True)
                entry = "/".join((*map(str, row[:5]), row[5].decode("ascii"), name))
        if size + len(entry) + 1 > limit - 24:
            break
        rows.append(entry)
        size += len(entry) + 1
    remaining = len(pids) - len(rows)
    if remaining:
        rows.append(f"+{remaining} omitted")
    return " ".join((heading, *rows))
