# SPDX-License-Identifier: MIT
"""Run the selected Asahi629 XWayland and AT-SPI probes at a Qt checkpoint."""

import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import stat
import subprocess
import tarfile
from tempfile import TemporaryFile
import time
import zlib


X11 = "scripts/integration/qt629_xwayland_probe/"
ATSPI = "scripts/integration/qt629_atspi_probe/"
CUPS = "scripts/integration/qt629_cups_probe/"
TARGET = Path("/trial-scratch")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
UID = 65534
TRACE_BUDGET = 1 << 20
HOLD_REPORT_CAP = 96 << 10
UART_PREFIX = "QT629_DESKTOP_DIAGNOSTIC_V1"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def guest(*args, env=None, ordinary=True):
    settings = ENV | (env or {})
    user = ["/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs",
            "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all"] if ordinary else []
    return ["/usr/bin/chroot", str(TARGET), *user, "/usr/bin/env", "-i",
            *(f"{name}={value}" for name, value in sorted(settings.items())), *args]


def chroot_path(path):
    return "/" + str(path.relative_to(TARGET))


def call(argv, *, timeout=120, env=None, cap=32 << 10, ordinary=True):
    with TemporaryFile() as output:
        process = subprocess.Popen(guest(*argv, env=env, ordinary=ordinary), env=ENV, stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            status = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=12)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=3)
            raise
        raw = os.pread(output.fileno(), cap, 0)
    require(status == 0 and len(raw) < cap,
            f"{Path(argv[0]).name} failed ({status}): {raw[-512:].decode(errors='replace')}")
    return raw


def compile_probe(path, name, packages, *options, compiler="/usr/bin/cc"):
    flags = call(["/usr/bin/pkg-config", "--cflags", "--libs", *packages], timeout=12).decode("ascii").split()
    call([compiler, *options, str(path / name), "-o", str(path / name).rsplit(".", 1)[0], *flags])


def copy_sdk(archive, sdk):
    # The caller verified the complete ALARM-signed archive before parsing SDK members.
    count = total = 0
    with tarfile.open(archive, "r:xz") as tar:
        for member in tar:
            name = member.name
            if not name.startswith("usr/include/libweston-15/") and name != "usr/include/weston/weston.h":
                continue
            if member.isdir():
                continue
            require(member.isfile() and not {".", "..", ""}.intersection(name.split("/"))
                    and member.name == name and member.uid == 0 and member.mode == 0o644,
                    "Unexpected Weston SDK member")
            count += 1
            total += member.size
            require(count <= 32 and total <= 256 << 10, "Weston SDK exceeds the diagnostic budget")
            destination = sdk / name
            destination.parent.mkdir(mode=0o755, exist_ok=True, parents=True)
            with tar.extractfile(member) as source, destination.open("xb") as output:
                shutil.copyfileobj(source, output)
            destination.chmod(0o644)
    require((sdk / "usr/include/libweston-15/libweston/libweston.h").is_file()
            and (sdk / "usr/include/weston/weston.h").is_file(), "Missing Weston SDK headers")


def source_snapshot(source, destination, pins, T):
    for name, pin in sorted(pins.items()):
        target = destination / name
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        target.write_bytes(T.read(source / name, pin, cap=128 << 10))
        target.chmod(0o644)


def make_private(path):
    path.mkdir(mode=0o700)
    os.chown(path, UID, UID)


def setup_probe(base, path, binary, *, work="work"):
    source = base / path / binary
    destination = base / work / binary
    shutil.copyfile(source, destination)
    destination.chmod(0o444)
    return chroot_path(destination.parent)


def xwayland(base, nonce, root):
    destination = setup_probe(base, X11, "frame_probe.cpp")
    compile_probe(Path(destination), "frame_probe.cpp", ("Qt6OpenGL", "egl", "glx", "x11"),
                  "-std=c++17", "-fPIC", "-Wall", "-Wextra", "-Werror", compiler="/usr/bin/c++")
    evidence = base / "work/xwayland"
    output = call(["/usr/bin/python3", "-I", "-B", chroot_path(base / X11 / "run.py"), "--guest-nonce", nonce,
                   "--weston-root", chroot_path(root), "--probe", destination + "/frame_probe",
                   "--output", chroot_path(evidence)], timeout=60)
    report = json.loads(output)
    require(report["status"] == "PASS_XWAYLAND_SOFTWARE" and report["nonce"] == nonce, "Incomplete XWayland result")
    traces = {}
    for mode in ("egl", "auto"):
        with (evidence / f"weston-{mode}.log").open("rb") as stream:
            data = stream.read(TRACE_BUDGET)
        require(0 < len(data) < TRACE_BUDGET, "Incomplete Weston trace for independent review")
        traces[mode] = base64.b64encode(zlib.compress(data, 9)).decode()
    return dict(report=report, zlib_base64_trace=traces)


def xwayland_hold(base):
    path = base / "work/xwayland/witness-hold.json"
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        with os.fdopen(os.open(path, flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == UID and info.st_nlink == 1
                    and 0 < info.st_size < HOLD_REPORT_CAP, "Invalid XWayland HOLD report file")
            body = stream.read(HOLD_REPORT_CAP)
        require(len(body) == info.st_size, "XWayland HOLD report changed during capture")
        result = json.loads(body)
        require(type(result) is dict, "Invalid XWayland HOLD report")
        return result
    except FileNotFoundError:
        return None


def atspi(base, nonce, root):
    destination = Path(setup_probe(base, ATSPI, "widget.cpp"))
    setup_probe(base, ATSPI, "observe.c")
    setup_probe(base, ATSPI, "weston_keyboard.c")
    compile_probe(destination, "widget.cpp", ("Qt6Widgets",), "-std=c++17", "-fPIC", "-O0", "-Wall", "-Wextra",
                  "-Werror", compiler="/usr/bin/c++")
    compile_probe(destination, "observe.c", ("atspi-2", "gobject-2.0"), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror")
    sdk = base / "sdk/usr/include"
    lib = chroot_path(root / "usr/lib")
    flags = call(["/usr/bin/pkg-config", "--cflags", "--libs", "wayland-server", "pixman-1", "xkbcommon", "libdrm"],
                 timeout=12).decode("ascii").split()
    module = str(destination / "qt629-keyboard.so")
    call(["/usr/bin/cc", "-std=c11", "-fPIC", "-shared", "-Wall", "-Wextra", "-Werror", "-Wl,--no-undefined",
          "-I" + chroot_path(sdk / "libweston-15"), "-I" + chroot_path(sdk),
          str(destination / "weston_keyboard.c"), "-o", module, "-L" + lib, "-l:libweston-15.so.0", *flags])
    runtime = base / "work/atspi-runtime"
    make_private(runtime)
    sock = runtime / "wayland-qt629"
    env = {"HOME": chroot_path(runtime), "XDG_RUNTIME_DIR": chroot_path(runtime),
           "MESA_SHADER_CACHE_DISABLE": "true", "LD_LIBRARY_PATH": f"{lib}:{lib}/weston",
           "WESTON_MODULE_MAP": f"headless-backend.so={lib}/libweston-15/headless-backend.so;"
                                f"kiosk-shell.so={lib}/weston/kiosk-shell.so"}
    argv = ["/usr/bin/prlimit", "--core=0:0", "--fsize=131072:131072", "--", chroot_path(root / "usr/bin/weston"),
            "-B", "headless", "--renderer=pixman", "--shell=kiosk", f"--modules={module}", f"--socket={sock.name}",
            "--width=256", "--height=256", "--idle-time=0", "--no-config"]
    with TemporaryFile() as log:
        process = subprocess.Popen(guest(*argv, env=env), env=ENV, stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=log, start_new_session=True)
        try:
            end = time.monotonic() + 12
            while time.monotonic() < end and process.poll() is None and not sock.is_socket():
                time.sleep(0.05)
            require(sock.is_socket() and process.poll() is None,
                    "AT-SPI fixture Weston failed to start: " + os.pread(log.fileno(), 512, 0).decode(errors="replace"))
            raw = call(["/usr/bin/python3", "-I", "-B", chroot_path(base / ATSPI / "run.py"),
                        "--guest-nonce", nonce, "--wayland-socket", chroot_path(sock), "--compositor-pid", str(process.pid),
                        "--widget", str(destination / "widget"), "--observer", str(destination / "observe")],
                       timeout=40)
            report = json.loads(raw)
            require(report["status"] == "PASS_ATSPI_BRIDGE_ONLY" and report["guest_nonce"] == nonce,
                    "Incomplete accessibility result")
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                code = process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
                raise
        require(code == 0 and not sock.exists() and not Path(str(sock) + ".lock").exists(),
                "AT-SPI Weston did not retire normally")
    return report


def print_job(base, nonce, media, fixture, checkpoint):
    fixture_root = base / "cups-fixture"
    fixture.stage(media, media / "alarm-public-key.gpg", fixture_root)
    make_private(base / "print-work")
    destination = Path(setup_probe(base, CUPS, "print_probe.cpp", work="print-work"))
    setup_probe(base, CUPS, "observe.c", work="print-work")
    compile_probe(destination, "print_probe.cpp", ("Qt6Widgets", "Qt6PrintSupport"), "-std=c++17", "-fPIC",
                  "-Wall", "-Wextra", "-Werror", compiler="/usr/bin/c++")
    call(["/usr/bin/cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
          str(destination / "observe.c"), "-o", str(destination / "observe"), "-lcups"])
    for leaf in ("print_probe", "observe"):
        path = base / "print-work" / leaf
        os.chown(path, 0, 0, follow_symlinks=False)
        path.chmod(0o755)
    spool = base / "verified-print.pdf"
    output = call(["/usr/bin/python3", "-I", "-B", chroot_path(base / CUPS / "run.py"),
                   "--guest-nonce", nonce, "--checkpoint", checkpoint, "--client", str(destination / "print_probe"),
                   "--observer", str(destination / "observe"), "--fixture-dir", chroot_path(fixture_root),
                   "--spool-output", chroot_path(spool)], timeout=45, ordinary=False)
    report = json.loads(output)
    require(report["status"] == "PASS_PRIVATE_CUPS_JOB" and report["nonce"] == nonce
            and report["checkpoint"] == checkpoint, "Incomplete native CUPS result")
    with spool.open("rb") as stream:
        data = stream.read(128 << 10)
    require(0 < len(data) < 128 << 10, "CUPS spool exceeds the serial evidence budget")
    return dict(report=report, zlib_base64_pdf=base64.b64encode(zlib.compress(data, 9)).decode())


def execute(T, selected, source, fixture, media, nonce, checkpoint, *, cups=None):
    """Write one serial record. The existing provider transaction owns restoration."""
    mask = os.umask(0o022)
    base = TARGET / "tmp" / ("qt629-desktop-" + secrets.token_hex(8))
    base.mkdir(mode=0o755)
    checks = {}
    probes = {"xwayland": lambda: xwayland(base, nonce, base / "weston"),
              "atspi": lambda: atspi(base, nonce, base / "weston")}
    if cups is not None:
        probes["cups"] = lambda: print_job(base, nonce, media, cups, checkpoint)
    try:
        source_snapshot(source, base, {path: selected["code"][path] for path in selected["code"]
                                      if path.startswith("scripts/")}, T)
        fixture.stage(archive=media / fixture.ARCHIVE, signature=media / (fixture.ARCHIVE + ".sig"),
                      public_key=media / "alarm-public-key.gpg", destination=base / "weston")
        copy_sdk(media / fixture.ARCHIVE, base / "sdk")
        make_private(base / "work")
        for name, run in probes.items():
            try:
                checks[name] = dict(status="PASS", evidence=run())
            except (KeyError, ValueError, OSError, tarfile.TarError, subprocess.SubprocessError) as error:
                checks[name] = dict(status="HOLD", error=str(error)[:768])
                if name == "xwayland":
                    try:
                        report = xwayland_hold(base)
                        if report is not None:
                            checks[name]["witness_hold"] = report
                    except (ValueError, OSError) as failure:
                        checks[name]["error"] = (str(error) + "; retained witness refused: " + str(failure))[:768]
    except (KeyError, ValueError, OSError, tarfile.TarError, subprocess.SubprocessError) as error:
        checks["setup"] = dict(status="HOLD", error=str(error)[:768])
    finally:
        try:
            shutil.rmtree(base)
        finally:
            os.umask(mask)
    status = "PASS" if checks.keys() == probes.keys() and all(row["status"] == "PASS" for row in checks.values()) else "HOLD"
    payload = json.dumps(dict(nonce=nonce, checkpoint=checkpoint, status=status, checks=checks), sort_keys=True)
    require(len(payload) < 192 << 10, "Qt diagnostic evidence exceeds the serial budget")
    print(UART_PREFIX + " " + payload, flush=True)
