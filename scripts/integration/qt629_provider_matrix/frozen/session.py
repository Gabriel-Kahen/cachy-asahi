# SPDX-License-Identifier: MIT
"""Exercise one private Hyprland ScreenCast in the selected offline Asahi629 guest."""

import argparse
from contextlib import ExitStack, contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
from runpy import run_path
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time
from types import SimpleNamespace


DEVICES = SimpleNamespace(**run_path(str(Path(__file__).resolve().with_name("devices.py"))))
ATSPI_SOURCE = Path(__file__).resolve().parents[1] / "qt629_atspi_probe/run.py"
PACKAGE_LIFETIME_SOURCE = Path(__file__).resolve().parents[1] / "qt629_portal_fuse_probe/lifetime.py"
ATSPI = SimpleNamespace(**run_path(str(ATSPI_SOURCE)))
VIRTUAL = SimpleNamespace(**run_path(str(Path(__file__).resolve().parents[2] / "virtual/common.py")))
USER = ATSPI.USER
need = ATSPI.need
PACKAGES = {
    "aquamarine": "0.15.1-1", "at-spi2-core": "2.62.1-1", "dbus": "1.16.2-1", "glib2": "2.88.3-1",
    "hyprland": "0.56.2-4", "hyprutils": "0.14.2-1", "libpipewire": "1:1.6.9-1", "mesa": "1:26.2.4-1",
    "pipewire": "1:1.6.9-1", "qt6-declarative": "6.12.0-1", "seatd": "0.9.3-1",
    "wireplumber": "0.5.18-1", "xdg-desktop-portal": "1.22.1-2", "xdg-desktop-portal-hyprland": "1.4.1-2",
}
QT_PROVIDER = {"6.12.0-3": "qt6-base", "6.12.0-4": "cachy-asahi-qt612-gui-server-source-reference"}
PICKER = "/usr/bin/hyprland-share-picker"
PICKER_ARCHIVE_MEMBER = {
    "bytes": 133640, "sha256": "861e5f73c1c497bc70137004d5ba8574526094a876bd1e08b5f8dda270e4cf64",
}
PORTAL = "org.freedesktop.portal.Desktop"
BACKEND = "org.freedesktop.impl.portal.desktop.hyprland"
PERMISSIONS = "org.freedesktop.impl.portal.PermissionStore"
PERMISSION_EXEC = Path("/usr/lib/xdg-permission-store")
DOCUMENTS_STAGE = Path("/tmp/documents-witness")
DOCUMENTS_PROBE = DOCUMENTS_STAGE / "scripts/integration/qt629_portal_fuse_probe/probe.py"
DOCUMENTS_ATSPI = DOCUMENTS_STAGE / "scripts/integration/qt629_atspi_probe/run.py"
DOCUMENTS_RUNTIME = re.compile(r"/tmp/qtc-[a-z0-9_]{8}")
DOCUMENTS_ARGS = ("runtime", "bus_pid", "permission_store_pid", "pid", "supervisor_pid", "probe", "probe_sha256")
DOCUMENTS_RETIRED = {"registry", "pipewire", "wireplumber", "compositor", "backend", "portal", "witness"}
PORTAL_CONFIG = "[preferred]\ndefault=none\norg.freedesktop.impl.portal.ScreenCast=hyprland\n"
BACKEND_CONFIG = f"""screencopy {{
    force_shm = 1
    allow_token_by_default = 0
    custom_picker_binary = {PICKER}
}}
"""
HYPRLAND_CONFIG = 'hl.monitor({ output = "", mode = "preferred", position = "auto", scale = 1 })\n'
SCREEN = re.compile(r"Virtual-[1-9][0-9]*")
HEX = re.compile(r"[0-9a-f]{64}")
COMPOSITOR_GRACE_SECONDS = 8
MONITOR_READY_SECONDS = 15
MONITOR_QUERY_SECONDS = 4
MONITOR_RETRY_SECONDS = 0.25
PICKER_INSPECTION_SECONDS = 8
PR_SET_CHILD_SUBREAPER, PR_GET_CHILD_SUBREAPER = 36, 37
HELPER_FAILURES = {
    "Probe helper timed out": "timed out",
    "Unexpected helper output": "exceeded its output limit",
    "Unexpected private bus peer PID reply": "returned an invalid bus PID",
    "Owned process needed forced termination: probe helper": "needed forced termination",
    "Owned process group survived forced retirement: probe helper": "survived forced retirement",
    "Owned process group did not retire: probe helper": "did not retire",
}


class HelperTimeout(ValueError):
    """A helper exceeded its command deadline."""


@contextmanager
def helper_step(step, seconds):
    try:
        yield
    except subprocess.TimeoutExpired:
        reason = "timed out"
    except ValueError as error:
        reason = HELPER_FAILURES.get(str(error), "refused")
    except OSError:
        reason = "could not run"
    else:
        return
    failure = HelperTimeout if reason == "timed out" else ValueError
    raise failure(f"{step} helper {reason} (time limit {seconds:g}s)") from None


def helper_command(step, argv, env, *, seconds=5, cleanup=None):
    with helper_step(step, seconds):
        options = {"cleanup": cleanup} if cleanup is not None else {}
        return ATSPI.command(argv, env, seconds=seconds, **options)


def checked_command(step, argv, env, *, cleanup=None):
    result = helper_command(step, argv, env, cleanup=cleanup)
    need(result.returncode == 0, step + " helper exited unsuccessfully")
    return result.stdout


def installed(qt_version, env, *, cleanup=None):
    expected = PACKAGES | {QT_PROVIDER[qt_version]: qt_version}
    options = {"cleanup": cleanup} if cleanup is not None else {}
    body = checked_command("Package inventory", ["/usr/bin/pacman", "-Q", "--", *expected], env, **options)
    rows = body.decode("ascii").splitlines()
    need(len(rows) == len(expected) and all(len(row.split()) == 2 for row in rows)
         and dict(row.split() for row in rows) == expected, "Selected Asahi629 ScreenCast packages differ")
    need(ATSPI.executable(Path(PICKER)) == PICKER_ARCHIVE_MEMBER
         and checked_command("Picker package ownership", ["/usr/bin/pacman", "-Qoq", "--", PICKER], env, **options)
         == b"xdg-desktop-portal-hyprland\n", "Installed Hyprland picker differs from the selected ALARM archive")
    return expected


def virtual_output():
    card, connector, _render = DEVICES.gpu()
    return card.verify(Path("/dev")), connector


def verify_seat(path, pid):
    need(path.is_absolute() and path.is_relative_to("/run") and path.resolve(strict=True) == path,
         "Expected a private guest seat socket under /run")
    before = path.lstat()
    need(stat.S_ISSOCK(before.st_mode) and before.st_uid == USER, "Seat socket must be owned by the guest user")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(1)
        client.connect(str(path))
        owner = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    after = path.lstat()
    need(owner == (pid, 0, 0) and (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino),
         "seatd PID or private socket inode differs")


def gbm_result(body):
    row = json.loads(body, object_pairs_hook=ATSPI.unique)
    need(type(row) is dict and type(row.get("schema")) is int and row["schema"] == 1 and row.get("status") == "PASS"
         and row.get("scope") == "guest_software_gbm_egl_only" and row.get("stage") == "complete"
         and row.get("failure") is None and type(row.get("prime_caps")) is int and row["prime_caps"] & 3 == 3
         and type(row.get("renderer")) is str and row["renderer"].startswith(("llvmpipe", "softpipe"))
         and type(row.get("modifier")) is int and row["modifier"] == 0 and row.get("verified_pixels") == 4096
         and row.get("expected_rgba") == [255, 0, 255, 255], "Software DRM/GBM frame allocation is unproven")
    return {key: row[key] for key in ("renderer", "prime_caps", "modifier", "verified_pixels")}


def monitor(body, expected, width, height):
    rows = json.loads(body, object_pairs_hook=ATSPI.unique)
    need(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict, "Expected one Hyprland monitor")
    row = rows[0]
    need(SCREEN.fullmatch(expected) and row.get("name") == expected and
         all(type(row.get(key)) is int and row[key] == value for key, value in
             (("width", width), ("height", height), ("x", 0), ("y", 0), ("transform", 0)))
         and type(row.get("scale")) in (int, float) and row["scale"] == 1 and row.get("disabled") is False,
         "Compositor monitor does not match the selected synthetic mode")
    return f"Screen 0 at 0, 0 ({width}x{height}) ({expected})"


def await_monitor(env, processes, connector, width, height):
    step = "Compositor monitor query"
    deadline = time.monotonic() + MONITOR_READY_SECONDS
    pending = "no completed attempt"
    while (remaining := deadline - time.monotonic()) > 0:
        need(all(process.poll() is None for process in processes), "Owned helper exited during synthetic monitor")
        try:
            result = helper_command(step, ["/usr/bin/hyprctl", "-j", "monitors"], env,
                                    seconds=min(MONITOR_QUERY_SECONDS, remaining))
        except HelperTimeout as error:
            pending = str(error)
        else:
            need(result.returncode in (0, 6), "Selected compositor IPC failed")
            if result.returncode == 0 and result.stdout != b"[]\n":
                label = monitor(result.stdout, connector, width, height)
                need(all(process.poll() is None for process in processes),
                     "Owned helper exited during synthetic monitor")
                need(time.monotonic() <= deadline, f"{step} reply arrived after {MONITOR_READY_SECONDS}s")
                return label
            pending = "IPC not ready (exit 6)" if result.returncode == 6 else "empty monitor list"
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(MONITOR_RETRY_SECONDS, remaining))
    raise ValueError(f"{step} did not become ready within {MONITOR_READY_SECONDS}s (last attempt: {pending})")


def sockets(runtime, process):
    ipc = list(runtime.glob("hypr/*/.socket.sock"))
    wayland = [p for p in runtime.glob("wayland-*") if p.is_socket()]
    need(len(ipc) <= 1 and len(wayland) <= 1, "Ambiguous compositor sockets in the private runtime")
    if ipc and wayland:
        ATSPI.peer(ipc[0], process.pid)
        ATSPI.peer(wayland[0], process.pid)
        need(re.fullmatch(r"[A-Za-z0-9_.-]+", ipc[0].parent.name), "Invalid Hyprland instance signature")
        return {"HYPRLAND_INSTANCE_SIGNATURE": ipc[0].parent.name, "WAYLAND_DISPLAY": wayland[0].name}
    return None


def bus_owner(address, name, process, env, step):
    with helper_step(step, 5):
        pid = ATSPI.bus_pid(address, name, env)
    need(pid is None or pid == process.pid, "Private bus service has an unexpected owner: " + name)
    return pid


def monitor_supported(address, env):
    command = ["/usr/bin/busctl", "--address=" + address, "--auto-start=no", "--timeout=2s", "get-property",
               PORTAL, "/org/freedesktop/portal/desktop", "org.freedesktop.portal.ScreenCast", "AvailableSourceTypes"]
    result = helper_command("ScreenCast monitor capability", command, env)
    if result.returncode:
        return None
    match = re.fullmatch(rb"u ([0-9]{1,10})\n", result.stdout)
    need(match and int(match[1]) & 1, "Selected ScreenCast frontend does not support monitors")
    return True


def proc_fields(path):
    # Discard the parenthesized comm field, which can contain spaces or parentheses.
    fields = (path / "stat").read_text().rpartition(") ")[2].split()
    return tuple(int(fields[index]) for index in (1, 2, 3, 19))  # Parent, group, session, start time.


def find_picker(backend, proc=Path("/proc")):
    expected = Path(PICKER).stat()
    matches = []
    for entry in proc.glob("[0-9]*"):
        try:
            parent, group, session, start = proc_fields(entry)
            if group != backend or session != backend:
                continue
            actual = (entry / "exe").stat()
            if (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino):
                continue
            need(parent == backend, "Selected picker is not the Hyprland backend's child")
            matches.append((int(entry.name), start))
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    need(len(matches) <= 1, "More than one selected picker in the owned backend group")
    return matches[0] if matches else None


def observation(raw, pid, action, state):
    need(raw == f"QT629_PICKER {pid} frame push-button check-box {state} {action}\n".encode(),
         "Picker role, focus or action evidence differs")
    return raw.decode("ascii").strip()


def picker_step(args, env, backend, witness, identity, label, action, state):
    pid, _ = identity

    def observed():
        need(find_picker(backend.pid) == identity, "The selected picker changed")
        result = helper_command(f"Picker {action} ({state})", [str(args.observer), str(pid), label, action], env)
        if result.returncode == 75 and not result.stdout:
            return None
        need(result.returncode == 0, "Owned picker observer failed")
        if action == "inspect" and state == "focused" and result.stdout == (
                f"QT629_PICKER {pid} frame push-button check-box unfocused inspect\n").encode():
            return None
        return observation(result.stdout, pid, action, state)

    seconds = PICKER_INSPECTION_SECONDS if action == "inspect" else 4
    return ATSPI.wait(observed, (backend, witness), seconds, f"picker {action} ({state})")


def frame(raw, nonce, portal_pid, width, height):
    need(len(raw) <= 1024, "ScreenCast witness transcript exceeded its bound")
    lines = raw.splitlines(keepends=True)
    need(len(lines) == 4, "Expected three ScreenCast requests followed by the closed frame")
    request_path = b"/org/freedesktop/portal/desktop/request/"
    caller = re.fullmatch(rb"QT629_PORTAL_REQUEST CreateSession " + request_path +
                          rb"([0-9]{1,10}_[0-9]{1,10})/create_([0-9a-f]{32})\n", lines[0])
    token_nonce = nonce.encode("ascii")
    need(caller and caller[2] == token_nonce, "ScreenCast CreateSession request path differs")
    for line, method, token in zip(lines[1:3], (b"SelectSources", b"Start"), (b"select_", b"start_")):
        need(line == b"QT629_PORTAL_REQUEST " + method + b" " + request_path + caller[1] + b"/" +
             token + token_nonce + b"\n", "ScreenCast request order, caller or nonce differs")
    marker = re.fullmatch(rb"QT629_PORTAL_FRAME_SESSION_CLOSED ([0-9a-f]{32}) ([1-9][0-9]{0,9}) "
                          rb"(:[0-9]{1,10}\.[0-9]{1,10}) ([1-9][0-9]{0,9}) ([1-9][0-9]{0,3})x"
                          rb"([1-9][0-9]{0,3}) ([0-9a-f]{64})\n", lines[3])
    need(marker and marker[1].decode() == nonce and int(marker[2]) == portal_pid
         and marker[3][1:].replace(b".", b"_") != caller[1]
         and 0 < int(marker[4]) <= (1 << 32) - 1 and (int(marker[5]), int(marker[6])) == (width, height),
         "Witness did not close the selected ScreenCast session with a complete frame")
    return {"portal_pid": portal_pid, "portal_owner": marker[3].decode(), "node": int(marker[4]),
            "width": width, "height": height, "sha256": marker[7].decode()}


@contextmanager
def session_stack():
    stack = ExitStack()
    try:
        yield stack
    except BaseException as primary:
        try:
            stack.close()
        except BaseException as cleanup:
            detail = " ".join(str(cleanup).split()) or type(cleanup).__name__
            primary.add_note("Retirement also held: " + detail[:120])
        raise
    else:
        stack.close()


@contextmanager
def reaping_scope(lifetime):
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    zero = ctypes.c_ulong(0)
    owner = os.getpid()

    def apply(option, argument):
        if prctl(option, argument, zero, zero, zero) != 0:
            reason = ctypes.get_errno()
            raise OSError(reason, "ScreenCast child subreaper: " + os.strerror(reason))

    def state():
        current = ctypes.c_int()
        apply(PR_GET_CHILD_SUBREAPER, ctypes.byref(current))
        return current.value

    def restore():
        apply(PR_SET_CHILD_SUBREAPER, zero)
        need(state() == 0, "ScreenCast child subreaper did not retire")

    need(state() == 0 and not lifetime.children(owner), "Expected a childless ordinary session without a subreaper")
    with session_stack() as scope:
        apply(PR_SET_CHILD_SUBREAPER, ctypes.c_ulong(1))
        scope.callback(restore)
        need(state() == 1, "ScreenCast child subreaper did not start")
        yield lifetime.reap_group
        need(not lifetime.children(owner), "Adopted child survived ScreenCast group retirement")
        time.sleep(0.05)
        need(not lifetime.children(owner), "Adopted child survived ScreenCast group retirement")


@contextmanager
def compositor_grace(owned):
    # The shared supervisor still forces a stuck group and refuses forced retirement.
    with owned as process:
        try:
            yield process
        finally:
            process.poll()
            if ATSPI.group_signal(process.pid, signal.SIGTERM):
                ATSPI.group_absent(process, COMPOSITOR_GRACE_SECONDS)


def failure_text(error):
    message = " ".join(str(error).split()) or type(error).__name__
    notes = getattr(error, "__notes__", ())
    return message[:284] + " | " + notes[-1][:144] if notes else message[:431]


def documents_scope(args):
    chosen = {name: getattr(args, "documents_" + name, None) for name in DOCUMENTS_ARGS}
    request = getattr(args, "request_nonce", None)
    if all(value is None for value in chosen.values()):
        need(request is None, "A separate request nonce requires the owned Documents handoff")
        return None
    need(all(value is not None for value in chosen.values()) and not args.preflight_only
         and (args.qt_version == "6.12.0-3" if request is None else
              re.fullmatch(r"[0-9a-f]{32}", request) is not None and request != args.nonce),
         "Expected a complete Documents handoff on the selected Qt checkpoint")
    shared = SimpleNamespace(**chosen)
    pids = (shared.bus_pid, shared.permission_store_pid, shared.pid, shared.supervisor_pid, args.seat_pid)
    need(all(type(pid) is int and 1 < pid < 1 << 31 for pid in pids) and len(set(pids)) == len(pids)
         and os.getppid() == shared.supervisor_pid, "Expected distinct services of the direct Documents supervisor")
    need(DOCUMENTS_RUNTIME.fullmatch(str(shared.runtime)) and shared.runtime.resolve(strict=True) == shared.runtime
         and shared.probe == DOCUMENTS_PROBE and HEX.fullmatch(shared.probe_sha256),
         "Expected the exact shared Documents runtime and staged witness")
    return shared


def witness_source(path):
    need(path.resolve(strict=True) == path, "Expected a canonical Documents witness source")
    for directory in path.parents:
        if not directory.is_relative_to(DOCUMENTS_STAGE):
            break
        info = directory.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022,
             "Documents witness directory is not privately staged")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022
             and info.st_nlink == 1 and 0 < info.st_size <= 128 << 10, "Invalid staged Documents witness source")
        raw = stream.read(info.st_size + 1)
        need(len(raw) == info.st_size
             and ATSPI.identity(info) == ATSPI.identity(os.fstat(stream.fileno())) == ATSPI.identity(path.lstat()),
             "Staged Documents witness source changed")
    return hashlib.sha256(raw).hexdigest()


def shared_services(shared, address):
    bus = ATSPI.peer(shared.runtime / "bus", shared.bus_pid)
    store = Path("/proc") / str(shared.permission_store_pid)
    parent, group, sid, start = proc_fields(store)
    need((parent, group, sid) == (shared.supervisor_pid, shared.permission_store_pid, shared.permission_store_pid)
         and start > 0 and os.path.samestat((store / "exe").stat(), PERMISSION_EXEC.stat())
         and bus_owner(address, PERMISSIONS, SimpleNamespace(pid=shared.permission_store_pid), ATSPI.ENV,
                       "Shared PermissionStore owner lookup") == shared.permission_store_pid,
         "Shared PermissionStore lifetime, executable or bus owner differs")
    return bus, start


def documents_readiness(args, shared, address):
    services = shared_services(shared, address)
    need(witness_source(shared.probe) == shared.probe_sha256
         and witness_source(DOCUMENTS_ATSPI) == witness_source(ATSPI_SOURCE),
         "Staged Documents witness or its dependency differs")
    argv = ["/usr/bin/python3", "-I", "-B", str(shared.probe), "--nonce", args.nonce, "documents",
            "--runtime", str(shared.runtime), "--bus-pid", str(shared.bus_pid),
            "--documents-pid", str(shared.pid), "--supervisor-pid", str(shared.supervisor_pid)]
    result = helper_command("Documents readiness", argv, ATSPI.ENV, seconds=12)
    need(result.returncode == 0 and not result.stderr, "Selected Documents readiness witness failed")
    row = json.loads(result.stdout, object_pairs_hook=ATSPI.unique)
    need(type(row) is dict and row.keys() == {"status", "nonce", "documents", "mount", "retirement",
                                             "screencast", "physical_m2"}
         and row["status"] == "PASS_DOCUMENTS_FUSE_READINESS_ONLY" and row["nonce"] == args.nonce
         and row["retirement"] == row["screencast"] == row["physical_m2"] == "NOT RUN"
         and type(row["documents"]) is dict and row["documents"].get("pid") == shared.pid
         and row["documents"].get("supervisor_pid") == shared.supervisor_pid
         and type(row["mount"]) is dict and row["mount"].get("point") == str(shared.runtime / "doc")
         and row["mount"].get("filesystem") == "fuse.portal"
         and shared_services(shared, address) == services, "Shared Documents readiness scope or identity differs")
    return row, services


def run(args):
    ATSPI.guest(args.nonce)
    need(10 <= args.width <= 2048 and 10 <= args.height <= 2048 and args.seat_pid > 1,
         "Expected a bounded synthetic display mode and selected seatd PID")
    shared = documents_scope(args)
    request = getattr(args, "request_nonce", None) or args.nonce
    for role in ("witness", "observer", "gbm_probe"):
        pin = getattr(args, role + "_sha256")
        need(HEX.fullmatch(pin) and ATSPI.executable(getattr(args, role))["sha256"] == pin, role + " bytes differ")
    if shared:
        # The privileged supervisor rehashes this source into the root-owned executable stage.
        lifetime = SimpleNamespace(**run_path(str(PACKAGE_LIFETIME_SOURCE)))
        with reaping_scope(lifetime) as cleanup:
            packages = installed(args.qt_version, ATSPI.ENV, cleanup=cleanup)
    else:
        packages = installed(args.qt_version, ATSPI.ENV)
    verify_seat(args.seat_socket, args.seat_pid)
    card, connector = virtual_output()
    retired = {}
    with session_stack() as stack:
        # The backend can exit before reaping its picker. Keep that adopted
        # child with the process that owns and verifies the backend group.
        cleanup = stack.enter_context(reaping_scope(lifetime)) if shared else None
        work = stack.enter_context(tempfile.TemporaryDirectory(
            dir=shared.runtime if shared else "/tmp", prefix="screencast-" if shared else "qtc-"))
        runtime = shared.runtime if shared else Path(work)
        bus = runtime / "bus"
        address = "unix:path=" + str(bus)
        config = Path(work) / "config/xdg-desktop-portal"
        config.mkdir(parents=True)
        (config / "hyprland-portals.conf").write_text(PORTAL_CONFIG)
        backend_config = config.parent / "hypr"
        backend_config.mkdir()
        (backend_config / "xdph.conf").write_text(BACKEND_CONFIG)
        hypr = Path(work) / "minimal.lua"
        hypr.write_text(HYPRLAND_CONFIG)
        if not shared:
            conf = runtime / "bus.conf"
            conf.write_text(ATSPI.BUS_CONFIG.format(socket=bus))
        env = ATSPI.ENV | {"HOME": work, "TMPDIR": work, "XDG_RUNTIME_DIR": str(runtime),
            "XDG_CONFIG_HOME": str(config.parent), "XDG_DATA_HOME": work + "/data", "XDG_STATE_HOME": work + "/state",
            "XDG_CACHE_HOME": work + "/cache", "XDG_DATA_DIRS": "/usr/share",
            "XDG_SESSION_TYPE": "wayland", "XDG_CURRENT_DESKTOP": "Hyprland",
            "DBUS_SESSION_BUS_ADDRESS": address, "DBUS_SYSTEM_BUS_ADDRESS": address, "AT_SPI_BUS_ADDRESS": address,
            "PIPEWIRE_RUNTIME_DIR": str(runtime), "PIPEWIRE_REMOTE": "pipewire-0", "QT_QPA_PLATFORM": "wayland",
            "SEATD_SOCK": str(args.seat_socket), "LIBSEAT_BACKEND": "seatd", "AQ_DRM_DEVICES": str(card),
            "GBM_ALWAYS_SOFTWARE": "1", "LIBGL_ALWAYS_SOFTWARE": "1", "GALLIUM_DRIVER": "llvmpipe",
            "LP_NUM_THREADS": "0", "GALLIVM_PERF": "nopt"}
        gbm = VIRTUAL.bounded([str(args.gbm_probe), str(card)], env=env | {"CACHY_ASAHI_VIRTUAL_GUEST": "1"},
                              timeout=30, limit=16 << 10)
        need(gbm["error"] is None and gbm["returncode"] == 0, "Selected virtio DRM/GBM probe held")
        allocator = gbm_result(gbm["stdout"])
        if args.preflight_only:
            return {"status": "PASS_DRM_GBM_PREFLIGHT", "nonce": args.nonce, "packages": packages,
                    "connector": connector, "allocator": allocator, "screencast": "NOT RUN", "physical_m2": "NOT RUN"}

        def start(role, argv, **options):
            return stack.enter_context(ATSPI.owned(argv, env, retired, role, **options))

        def await_name(role, name, process):
            ATSPI.wait(lambda: bus_owner(address, name, process, env, role + " owner lookup"),
                       (*local_bus, process), 8, role)

        local_bus, local_permissions = (), ()
        if shared:
            shared_services(shared, address)
        else:
            daemon = start("bus", ["/usr/bin/dbus-daemon", "--nofork", "--nopidfile", "--config-file=" + str(conf)])
            ATSPI.wait(lambda: ATSPI.peer(bus, daemon.pid) if bus.exists() else None, (daemon,), 5, "private bus")
            local_bus = (daemon,)
        registry = start("registry", ["/usr/lib/at-spi2-registryd"])
        await_name("AT-SPI registry", ATSPI.REGISTRY, registry)
        if not shared:
            permissions = start("permissions", [str(PERMISSION_EXEC)])
            await_name("permission store", PERMISSIONS, permissions)
            local_permissions = (permissions,)
        pipewire = start("pipewire", ["/usr/bin/pipewire"])
        pw_socket = runtime / "pipewire-0"
        ATSPI.wait(lambda: ATSPI.peer(pw_socket, pipewire.pid) if pw_socket.exists() else None,
                   (pipewire,), 8, "PipeWire")
        policy = start("wireplumber", ["/usr/bin/wireplumber", "--profile=policy"])
        compositor = stack.enter_context(compositor_grace(
            ATSPI.owned(["/usr/bin/Hyprland", "--config", str(hypr)], env, retired, "compositor")
        ))
        env.update(ATSPI.wait(lambda: sockets(runtime, compositor), (compositor, policy), 60, "compositor sockets"))
        label = await_monitor(env, (compositor, policy), connector, args.width, args.height)
        backend = start("backend", ["/usr/lib/xdg-desktop-portal-hyprland"], cleanup=cleanup)
        await_name("Hyprland backend", BACKEND, backend)
        if shared:
            before, services = documents_readiness(args, shared, address)
        portal = start("portal", ["/usr/lib/xdg-desktop-portal"])
        await_name("portal frontend", PORTAL, portal)
        ATSPI.wait(lambda: monitor_supported(address, env), (portal, backend), 8, "ScreenCast interface")
        witness = start("witness", [str(args.witness), request, str(portal.pid), str(args.width), str(args.height)],
                        output=subprocess.PIPE)
        identity = ATSPI.wait(lambda: find_picker(backend.pid), (witness, backend, compositor), 12, "owned picker")
        evidence = [picker_step(args, env, backend, witness, identity, label, action, state)
                    for action, state in (("inspect", "unfocused"), ("focus", "unfocused"),
                                          ("inspect", "focused"), ("select", "focused"))]
        with helper_step("PipeWire frame and portal close", 38):
            stdout, stderr = witness.communicate(timeout=38)
        need(witness.returncode == 0 and len(stderr) <= 4096, "ScreenCast witness did not complete")
        captured = frame(stdout, request, portal.pid, args.width, args.height)
        need(find_picker(backend.pid) is None and all(p.poll() is None for p in
             (*local_bus, registry, *local_permissions, pipewire, policy, compositor, backend, portal)),
             "Owned services exited early or the selected picker survived its selection")
        ATSPI.peer(pw_socket, pipewire.pid)
        need(bus_owner(address, PORTAL, portal, env, "Portal frontend owner recheck")
             and bus_owner(address, BACKEND, backend, env, "Hyprland backend owner recheck"),
             "Portal or backend changed bus owner")
        if shared:
            after, final_services = documents_readiness(args, shared, address)
            need((after, final_services) == (before, services), "Shared Documents changed during ScreenCast")
    result = {"status": "PASS", "nonce": request, "packages": packages, "connector": connector,
              "monitor_label": label, "allocator": allocator, "picker": evidence, "frame": captured, "retired": retired,
              "physical_m2": "NOT RUN"}
    if shared:
        need(retired.keys() == DOCUMENTS_RETIRED and shared_services(shared, address) == services,
             "ScreenCast or shared Documents services changed during scoped retirement")
        result.update(documents={"before": before, "after": after, "bus_pid": shared.bus_pid,
                                 "permission_store_pid": shared.permission_store_pid}, transcript=stdout.decode("ascii"))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nonce", "witness-sha256", "observer-sha256", "gbm-probe-sha256"):
        parser.add_argument("--" + name, required=True)
    for name in ("seat-socket", "witness", "observer", "gbm-probe"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("seat-pid", "width", "height"):
        parser.add_argument("--" + name, type=int, required=True)
    parser.add_argument("--qt-version", choices=("6.12.0-3", "6.12.0-4"), required=True)
    parser.add_argument("--preflight-only", action="store_true", help="Stop after the selected seat and DRM/GBM checks")
    for name in ("runtime", "probe"):
        parser.add_argument("--documents-" + name, type=Path)
    for name in ("bus-pid", "permission-store-pid", "pid", "supervisor-pid"):
        parser.add_argument("--documents-" + name, type=int)
    parser.add_argument("--documents-probe-sha256")
    parser.add_argument("--request-nonce")
    args = parser.parse_args()

    def interrupted(_signum, _frame):
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        result = run(args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Owned ScreenCast held: {failure_text(error)}\n")
    except KeyboardInterrupt:
        parser.exit(1, "Owned ScreenCast was interrupted\n")
    finally:
        signal.signal(signal.SIGTERM, previous)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
