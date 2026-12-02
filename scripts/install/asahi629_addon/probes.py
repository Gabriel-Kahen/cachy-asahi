#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise installed Asahi629 add-ons as an ordinary user with private state."""

import argparse
from contextlib import contextmanager
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import signal
import stat
import subprocess
import sys
import termios
from tempfile import TemporaryDirectory
import time


TOPMEM = "usr/bin/cachy-asahi-topmem"
PREVIEW = "usr/share/cachy-asahi/fish/config.fish"
BANG_DIR = "usr/share/cachy-asahi/fish-bang-bang"
BANG = f"{BANG_DIR}/opt-in.fish"
PAYLOAD = {
    TOPMEM: (4203, "96c1b49a92cb6e97d1fe5c51c23f452d79341f2d71cd624cd3197d33b29633b1"),
    PREVIEW: (931, "d26d8826c8a7e096a55d0a4b3eee8e67013d6c9b201971e89ca32e273c0847aa"),
    BANG: (3290, "47570d644a1525a7c85cb5cfa2d8fc36f9cd1a06b5ef2090d32e4da2e8af0f5e"),
    f"{BANG_DIR}/__history_previous_command.fish":
        (170, "d34b75125a34199775eaa74dd47ae37488c4e67f95f40f71b101b6a8f6f32e50"),
    f"{BANG_DIR}/__history_previous_command_arguments.fish":
        (198, "4e72dcce435d0fe1cf332fb339ed9608f10b29295b28f85ed6e7411ef8c05b64"),
}
CONFIG = "config/fish/config.fish"
HISTORY = "data/fish/fish_history"
CONFIG_TEXT = b"""# Private, user-owned Asahi629 probe configuration.
if test -r "$CAA_PROBE_PREVIEW"
    source "$CAA_PROBE_PREVIEW"; or return 22
end
if test -r "$CAA_PROBE_BANG"
    source "$CAA_PROBE_BANG"; or return 23
end
"""
HISTORY_TEXT = b"- cmd: private-history-sentinel\n  when: 1\n"
RESIDENT_BYTES = 16 * 1024**2
HELPER = """import sys
hold = bytearray(int(sys.argv[1]))
for offset in range(0, len(hold), 4096):
    hold[offset] = 1
print("ready", flush=True)
raise SystemExit(0 if sys.stdin.buffer.read(1) == b"\\n" else 1)
"""
PREVIOUS = b"""printf 'hit\\n' >> "$CAA_PROBE_SESSION/effect"; printf '%s\\n' 'two words'"""
INIT = r"""function fish_prompt
    printf 'CAA629> '
end
function __caa_probe_snapshot
    set -g caa_probe_snapshot_index (math "$caa_probe_snapshot_index + 1")
    commandline --current-buffer > "$CAA_PROBE_SESSION/snapshot-$caa_probe_snapshot_index"
    printf done > "$CAA_PROBE_SESSION/snapshot-$caa_probe_snapshot_index.done"
end
function __caa_probe_custom
    printf hit > "$CAA_PROBE_SESSION/custom"
end
set -g caa_probe_snapshot_index 0
fish_default_key_bindings
bind ctrl-g __caa_probe_custom
bind ctrl-x __caa_probe_snapshot
bind ctrl-u 'commandline --replace ""'
bind ctrl-o 'exit 0'
if test "$CAA_PROBE_PRECEDENCE" = 1
    bind '!' __caa_probe_custom
end
source "$XDG_CONFIG_HOME/fish/config.fish"; or exit 24
functions -q caa_ll caa_mcd; or exit 25
function __caa_probe_repeat
    source "$XDG_CONFIG_HOME/fish/config.fish"; or return 1
    printf continued > "$CAA_PROBE_SESSION/continued"
end
set -l before "$(bind --user)"
__caa_probe_repeat; or exit 26
test "$before" = "$(bind --user)"; or exit 27
set -l active absent
if functions -q caa_history_bang caa_history_argument
    set active active
end
printf '%s\n' "$active" > "$CAA_PROBE_SESSION/mode"
printf done > "$CAA_PROBE_SESSION/ready"
"""


def need(condition, message):
    if not condition:
        raise ValueError(message)


def ordinary(path, bits):
    need(path.is_absolute() and path == path.resolve() and stat.S_IFMT(path.lstat().st_mode) == bits
         and all(not node.is_symlink() for node in (path, *path.parents)), "ordinary absolute path required")
    return path


def checked_payload(root, relative):
    path = ordinary(root / relative, stat.S_IFREG)
    size, digest = PAYLOAD[relative]
    need(path.stat().st_size == size and hashlib.sha256(path.read_bytes()).hexdigest() == digest,
         f"installed payload differs: {relative}")
    return path


def environment(home, scratch):
    return {"PATH": "/usr/bin", "HOME": str(home), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TERM": "xterm",
            "XDG_CONFIG_HOME": str(home / "config"), "XDG_DATA_HOME": str(home / "data"),
            "XDG_CACHE_HOME": str(scratch / "cache"), "XDG_RUNTIME_DIR": str(scratch)}


def confirm_group_gone(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return
    raise ValueError("owned process group remains")


@contextmanager
def owned(process):
    try:
        yield process
    finally:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=3)
        confirm_group_gone(process.pid)


def status_fields(pid):
    with (Path("/proc") / str(pid) / "status").open("rb") as stream:
        raw = stream.read(16385)
    need(len(raw) <= 16384, "owned helper status exceeds bound")
    fields = dict(line.split(":", 1) for line in raw.decode().splitlines() if ":" in line)
    rss, unit = fields["VmRSS"].split()
    need(unit == "kB" and int(fields["Pid"]) == pid and int(fields["PPid"]) == os.getpid()
         and {int(uid) for uid in fields["Uid"].split()} == {os.getuid()}, "owned helper identity differs")
    return fields["Name"].strip(), int(rss) * 1024


def topmem(root, fixture):
    path = checked_payload(root, TOPMEM)
    with TemporaryDirectory(prefix="topmem-", dir=fixture) as scratch:
        home = Path(scratch)
        env = environment(home, home)
        with subprocess.Popen([sys.executable, "-I", "-B", "-c", HELPER, str(RESIDENT_BYTES)],
                              env=env, cwd=home, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, start_new_session=True) as process, owned(process):
            need(select.select([process.stdout], [], [], 5)[0] and process.stdout.readline(16) == b"ready\n",
                 "owned memory helper did not become ready")
            witness = status_fields(process.pid)
            result = subprocess.run([path, "--json", "--limit", "50"], env=env, cwd=home,
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5, check=True)
            need(not result.stderr and 0 < len(result.stdout) <= 32768, "unexpected Topmem output")
            report = json.loads(result.stdout)
            processes = report["processes"]
            found = [entry for entry in processes if entry["pid"] == process.pid]
            need(report["scope"] == "current-real-uid" and report["uid"] == os.getuid()
                 and report["scan_truncated"] is False and 1 <= len(processes) <= 50
                 and found == [{"pid": process.pid, "name": witness[0], "rss_bytes": witness[1]}]
                 and witness[1] >= RESIDENT_BYTES and status_fields(process.pid) == witness
                 and process.poll() is None,
                 f"Topmem did not report the live owned PID and RSS ({report['matching_processes']} matching processes)")
            output, _ = process.communicate(input=b"\n", timeout=5)
            need(not output and process.returncode == 0, "owned memory helper did not exit normally")
            pid = process.pid
    return {"helper_pid": pid, "rss_bytes": witness[1], "proc_rss_matches": True,
            "helper_exit": 0, "helper_retired": True}


class Terminal:
    def __init__(self, executable, env, output):
        self.master, slave = pty.openpty()
        self.output = output
        self.received = 0
        self.tail = b""
        self.count = 0

        def setup():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        try:
            self.process = subprocess.Popen(
                [executable, "--no-config", "--private", "--interactive", "--init-command", INIT],
                cwd=env["HOME"], env=env, stdin=slave, stdout=slave, stderr=slave, preexec_fn=setup)
        except BaseException:
            os.close(self.master)
            raise
        finally:
            os.close(slave)

    def send(self, raw):
        need(0 < len(raw) <= 4096 and os.write(self.master, raw) == len(raw), "bounded Fish PTY write failed")

    def poll(self):
        if not select.select([self.master], [], [], 0.02)[0]:
            return
        try:
            raw = os.read(self.master, 4096)
        except OSError as error:
            if error.errno == errno.EIO:
                return
            raise
        self.received += len(raw)
        need(self.received <= 65536, "Fish PTY output exceeds bound")
        sample = self.tail + raw
        for query, response in ((b"\x1b[0c", b"\x1b[?1;2c"), (b"\x1b[6n", b"\x1b[1;1R")):
            if sample.find(query, max(0, len(self.tail) - len(query) + 1)) >= 0:
                self.send(response)
        self.tail = sample[-3:]

    def until(self, predicate, description, *, allow_exit=False):
        deadline = time.monotonic() + 8
        while not predicate():
            need(allow_exit or self.process.poll() is None, f"Fish exited during {description}")
            need(time.monotonic() < deadline, f"Fish PTY deadline during {description}")
            self.poll()

    def file_is(self, leaf, expected):
        path = self.output / leaf
        self.until(lambda: path.is_file() and path.read_bytes() == expected, leaf)

    def snapshot(self, keys, expected):
        self.count += 1
        filename = f"snapshot-{self.count}"
        self.send(keys + b"\x18")
        self.file_is(filename + ".done", b"done")
        actual = (self.output / filename).read_bytes()
        need(actual == expected + b"\n", f"unexpected Fish edit buffer: {actual!r} != {expected!r}")

    def finish(self):
        self.send(b"\x0f")
        self.until(lambda: self.process.poll() is not None, "normal Fish exit", allow_exit=True)
        need(self.process.returncode == 0, "Fish failed normal exit")


def fish_session(executable, paths, fixture, scenario):
    with TemporaryDirectory(prefix=f"{scenario}-", dir=fixture) as scratch:
        output = Path(scratch)
        env = environment(fixture, output)
        env.update(CAA_PROBE_PREVIEW=str(paths[0]), CAA_PROBE_BANG=str(paths[1]), CAA_PROBE_SESSION=str(output),
                   CAA_PROBE_PRECEDENCE="1" if scenario == "precedence" else "0")
        terminal = Terminal(executable, env, output)
        try:
            with owned(terminal.process):
                terminal.file_is("ready", b"done")
                terminal.file_is("continued", b"continued")
                terminal.file_is("mode", b"active\n" if scenario == "active" else b"absent\n")
                terminal.send(b"!" if scenario == "precedence" else b"\x07")
                terminal.file_is("custom", b"hit")
                if scenario != "precedence":
                    terminal.snapshot(b"!!", b"!!")
                    terminal.send(b"\x15" + PREVIOUS + b"\n")
                    terminal.file_is("effect", b"hit\n")
                    terminal.snapshot(b"!!", PREVIOUS if scenario == "active" else b"!!")
                    need((output / "effect").read_bytes() == b"hit\n", "edited previous command was executed")
                    terminal.snapshot(b"\x15!$", b"'two words'" if scenario == "active" else b"!$")
                    need((output / "effect").read_bytes() == b"hit\n", "edited history argument was submitted")
                    terminal.send(b"\x15")
                terminal.finish()
            return {"fish_pid": terminal.process.pid, "exit": 0, "retired": True, "caller_continued": True,
                    "custom_binding": True, "buffers_observed": terminal.count, "module_active": scenario == "active"}
        finally:
            os.close(terminal.master)


def fish(root, fixture, restored):
    preview = checked_payload(root, PREVIEW)
    bang = root / BANG
    relative_members = sorted(path for path in PAYLOAD if path.startswith(f"{BANG_DIR}/"))
    if restored:
        need(all(not os.path.lexists(root / path) for path in relative_members), "Fish Bang Bang remains after inverse")
    else:
        for path in relative_members:
            checked_payload(root, path)
        for relative, content in ((CONFIG, CONFIG_TEXT), (HISTORY, HISTORY_TEXT)):
            target = fixture / relative
            target.parent.mkdir(parents=True, mode=0o700)
            target.write_bytes(content)

    def state():
        files = {}
        for role, relative, original in (("config", CONFIG, CONFIG_TEXT), ("history", HISTORY, HISTORY_TEXT)):
            path = ordinary(fixture / relative, stat.S_IFREG)
            need(path.stat().st_size == len(original), f"private user sentinel length changed: {relative}")
            actual = path.read_bytes()
            need(actual == original, f"private user sentinel changed: {relative}")
            files[role + "_sha256"] = hashlib.sha256(actual).hexdigest()
        return files

    before = state()
    executable = ordinary(root / "usr/bin/fish", stat.S_IFREG)
    scenarios = ("restored",) if restored else ("active", "precedence")
    observations = {name: fish_session(executable, (preview, bang), fixture, name) for name in scenarios}
    need(state() == before, "private user state changed")
    return {"sessions": observations, "user_state": before, "preview_helpers_loaded": True}


def run(kind, root, fixture_dir):
    """Return finite facts. All probes execute as the current ordinary user."""
    need(os.getuid() == os.geteuid() != 0 and os.getgid() == os.getegid(), "ordinary real/effective user required")
    need(kind in ("topmem", "fish-bang-bang", "fish-bang-bang-restored"), "unknown scoped probe")
    root = ordinary(Path(root), stat.S_IFDIR)
    fixture = ordinary(Path(fixture_dir), stat.S_IFDIR)
    info = fixture.stat()
    need(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700, "ordinary-owned 0700 fixture required")
    restored = kind == "fish-bang-bang-restored"
    if not restored:
        need(not any(fixture.iterdir()), "initial fixture must be empty")
    result = topmem(root, fixture) if kind == "topmem" else fish(root, fixture, restored)
    return {"kind": kind, "status": "PASS", "uid": os.getuid(), "gid": os.getgid(), **result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("topmem", "fish-bang-bang", "fish-bang-bang-restored"))
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--fixture-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.kind, args.root, args.fixture_dir), indent=2, sort_keys=True, allow_nan=False))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Asahi629 ordinary-user probe held: {error}\n")


if __name__ == "__main__":
    main()
