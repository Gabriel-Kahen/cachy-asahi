# SPDX-License-Identifier: MIT
"""Hand selected guest devtmpfs devices and a private seat to the ordinary-user probe."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
from runpy import run_path
import stat
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
CAPSULE = SimpleNamespace(**run_path(str(HERE / "capsule.py")))
DEVICES = SimpleNamespace(**run_path(str(HERE / "devices.py")))
ATSPI = SimpleNamespace(**run_path(str(HERE.parent / "qt629_atspi_probe/run.py")))
TARGET = Path("/trial-scratch")
DEV = Path("/dev")
SEAT_SOCKET = Path("/run/seatd.sock")
WESTON_SOCKET = "/run/qt629-wl/wayland-0"
SEATD = Path("/usr/bin/seatd")
SEATD_PIN = {"bytes": 67760, "sha256": "20fbb79ec7633f7e0db4fb571853c73a050087f594ba8a2a9e989e59bf3b2bc3"}
BASE_DEV = {"fd", "full", "null", "random", "stderr", "stdin", "stdout", "tty", "urandom", "zero"}
need = ATSPI.need


def check_mounts(raw):
    """Require only the four selected target API mounts and genuine guest devtmpfs."""
    seen = {}
    for line in raw.splitlines():
        before, after = line.split(" - ", 1)
        _, _, _, root, point, flags, *_ = before.split()
        if point not in ("/", "/dev", "/sys", str(TARGET)) and not point.startswith(str(TARGET) + "/"):
            continue
        need(point not in seen and root == "/", "Ambiguous or partial ScreenCast mount: " + point)
        seen[point] = (after.split()[0], set(flags.split(",")))
    expected = {
        "/": ("ext4", {"ro"}),
        "/dev": ("devtmpfs", {"rw"}),
        "/sys": ("sysfs", {"ro", "nosuid", "nodev", "noexec"}),
        str(TARGET): ("ext4", {"rw", "nosuid", "nodev"}),
        str(TARGET / "dev"): ("tmpfs", {"rw", "nosuid", "noexec"}),
        str(TARGET / "run"): ("tmpfs", {"rw", "nosuid", "nodev", "noexec"}),
        str(TARGET / "proc"): ("proc", {"ro", "nosuid", "nodev", "noexec"}),
        str(TARGET / "sys"): ("sysfs", {"ro", "nosuid", "nodev", "noexec"}),
    }
    need(seen.keys() == expected.keys(), "ScreenCast target mount set differs")
    for path, (kind, flags) in expected.items():
        actual_kind, actual_flags = seen[path]
        need(actual_kind == kind and flags <= actual_flags and (path not in ("/dev", str(TARGET / "dev")) or "nodev" not in actual_flags),
             "ScreenCast target mount options differ: " + path)


def runtime_state(weston_socket):
    directory = TARGET / "run"
    if weston_socket is None:
        need(not any(directory.iterdir()), "Expected fresh guest target /run")
        return ()
    need(weston_socket == WESTON_SOCKET, "Expected the selected existing Weston runtime under guest /run")
    need(not os.path.lexists(directory / SEAT_SOCKET.name), "Expected an unused private seatd socket path")
    runtime = directory / "qt629-wl"
    socket = runtime / "wayland-0"
    parent, endpoint = runtime.lstat(), socket.lstat()
    need(stat.S_ISDIR(parent.st_mode) and stat.S_IMODE(parent.st_mode) == 0o700
         and stat.S_ISSOCK(endpoint.st_mode) and
         all(info.st_uid == info.st_gid == ATSPI.USER for info in (parent, endpoint)),
         "Selected Weston runtime or socket differs")
    return tuple((info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid) for info in (parent, endpoint))


def guest(nonce, width, height, *, weston_socket=None, full_request=False):
    # Leave guest device and target paths untouched until the boot selection is proven.
    CAPSULE.boot_binding(Path("/proc/cmdline").read_text(), nonce, width, height,
                         selected=True, full_request=full_request)
    need(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0
         and os.uname().machine == "aarch64" and os.sysconf("SC_PAGE_SIZE") == 16384
         and {p.name for p in Path("/sys/class/net").iterdir()} == {"lo"},
         "ScreenCast handoff requires root in the selected offline AArch64 16 KiB guest")
    check_mounts(Path("/proc/self/mountinfo").read_text())
    need(all(path.resolve(strict=True) == path for path in (TARGET, TARGET / "run", TARGET / "dev", DEV))
         and {p.name for p in (TARGET / "dev").iterdir()} == BASE_DEV,
         "ScreenCast handoff requires fresh guest target /dev")
    return runtime_state(weston_socket)


def checked_chroot_path(inside):
    path = TARGET / inside.lstrip("/")
    need(path.resolve(strict=True) == path and path.is_relative_to(TARGET), "Selected probe is outside its target")
    return path


def add_nodes(stack, nodes):
    target_dev = TARGET / "dev"
    for name in ("dri", "input"):
        directory = target_dev / name
        directory.mkdir(mode=0o755)
        stack.callback(directory.rmdir)
        directory.chmod(0o755)
    for node in nodes:
        original = node.verify(DEV)
        path = target_dev / node.relative
        os.mknod(path, stat.S_IFCHR | 0o600, os.makedev(node.major, node.minor))
        stack.callback(path.unlink)
        os.chown(path, ATSPI.USER, ATSPI.USER, follow_symlinks=False)
        path.chmod(0o600)
        need(node.verify(DEV) == original and node.verify(target_dev) == path, "Guest device handoff changed")


def add_shm(stack):
    # The Hyprland backend uses POSIX shm_open for the forced-SHM buffers.
    path = TARGET / "dev/shm"
    path.mkdir(mode=0o700)
    stack.callback(path.rmdir)
    path.chmod(0o1777)


def probe_argv(prefix, source, nonce, width, height, qt_version, pins, seat_pid, preflight_only):
    argv = prefix + [
        "/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs",
        "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all",
        "/usr/bin/python3", "-I", "-B", source + "/scripts/integration/qt629_portal_probe/session.py",
        "--nonce", nonce, "--seat-socket", str(SEAT_SOCKET), "--seat-pid", str(seat_pid),
        "--width", str(width), "--height", str(height), "--qt-version", qt_version,
    ]
    for option, name in (("gbm-probe", "gbm-probe"), ("witness", "screencast"), ("observer", "picker-atspi")):
        argv.extend(["--" + option, source + "/bin/" + name, "--" + option + "-sha256", pins[name]])
    if preflight_only:
        argv.append("--preflight-only")
    return argv


def run(*, kind, nonce, width, height, qt_version, source, pins, preflight_only, weston_socket=None):
    """Caller supplies previously verified source bytes and pins in a root-owned target directory."""
    need(kind == CAPSULE.KIND and type(preflight_only) is bool and qt_version in ("6.12.0-3", "6.12.0-4"),
         "Explicit R132 ScreenCast checkpoint selection required")
    original_runtime = guest(nonce, width, height, weston_socket=weston_socket, full_request=not preflight_only)
    need(source == "/tmp/qt629-screencast-" + nonce and pins.keys() == {"gbm-probe", "screencast", "picker-atspi"},
         "Expected the selected ScreenCast capsule's fixed staging directory and binaries")
    source_dir = checked_chroot_path(source)
    source_info = source_dir.stat()
    need(stat.S_ISDIR(source_info.st_mode) and source_info.st_uid == 0 and not source_info.st_mode & 0o022,
         "Expected a root-owned staging directory")
    for name, digest in pins.items():
        need(ATSPI.executable(checked_chroot_path(source + "/bin/" + name))["sha256"] == digest,
             "Staged ScreenCast probe differs: " + name)
    checked_chroot_path(source + "/scripts/integration/qt629_portal_probe/session.py")
    need(ATSPI.executable(checked_chroot_path(str(SEATD))) == SEATD_PIN, "Selected ALARM seatd differs")
    card, connector, render = DEVICES.gpu()
    need(preflight_only or len(render) == 1, "Full ScreenCast needs the selected DRM render node")
    keyboard = DEVICES.keyboard()
    nodes = (card, *render, keyboard)
    for node in nodes:
        node.verify(DEV)
    prefix = ["/usr/bin/chroot", str(TARGET)]
    retired = {}
    path = TARGET / str(SEAT_SOCKET).lstrip("/")
    with ExitStack() as stack:
        add_nodes(stack, nodes)
        if not preflight_only:
            add_shm(stack)
        # seatd 0.9.3 has a compiled socket path, private to the target's /run mount.
        stack.callback(path.unlink, missing_ok=True)
        seat = stack.enter_context(ATSPI.owned(prefix + [str(SEATD), "-u", "nobody", "-g", "nobody"],
                                             ATSPI.ENV | {"SEATD_VTBOUND": "0"}, retired, "seatd"))

        def ready():
            if not path.exists():
                return None
            info = path.lstat()
            need(path.resolve(strict=True) == path and stat.S_ISSOCK(info.st_mode) and
                 info.st_uid == info.st_gid == ATSPI.USER, "Selected private seatd socket differs")
            return True

        ATSPI.wait(ready, (seat,), 8, "private guest seatd")
        command = probe_argv(prefix, source, nonce, width, height, qt_version, pins, seat.pid, preflight_only)
        outcome = ATSPI.command(command, ATSPI.ENV, seconds=210)
        need(outcome.returncode == 0, "Guest ScreenCast session held: " + outcome.stderr.decode("utf-8", "replace")[:512])
        result = json.loads(outcome.stdout, object_pairs_hook=ATSPI.unique)
        need(result["nonce"] == nonce and result["connector"] == connector and result["physical_m2"] == "NOT RUN"
             and result["status"] == ("PASS_DRM_GBM_PREFLIGHT" if preflight_only else "PASS")
             and seat.poll() is None, "Incomplete selected guest ScreenCast or seat evidence")
    need({p.name for p in (TARGET / "dev").iterdir()} == BASE_DEV and runtime_state(weston_socket) == original_runtime,
         "Guest device and seat staging did not retire")
    return {"kind": kind, "connector": connector, "private_seat": retired["seatd"], "session": result,
            "devices": [f"{n.relative}={n.major}:{n.minor}" for n in nodes]}
