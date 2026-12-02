#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build the native GTK consumer and capture its mapped Wayland output independently."""

import base64
import os
from pathlib import Path
import resource
from runpy import run_path
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time
from types import SimpleNamespace
import zlib

HERE = Path(__file__).resolve().parent
P = SimpleNamespace(**run_path(str(HERE / "protocol.py")))
T = SimpleNamespace(**run_path(str(HERE.with_name("asahi629_glib_tiff") / "collector.py")))
W = SimpleNamespace(**run_path(str(HERE / "weston_fixture.py")))
R, need, pin, command = P.R, P.need, P.pin, T.command
INPUT = Path("/inputs")


def installed(data):
    sdk = P.canonical(data)
    need(pin(data) == P.SDK and set(sdk) == {"members", "dynamic", "direct_needed", "weston", "gtk_build"}
         and all(sdk["members"][name] == expected for name, expected in P.TOOLS.items()), "Wrong exact GTK SDK")
    for relative, expected in sdk["members"].items():
        T.sdk_file(Path("/") / relative, expected)
    for name, row in sdk["dynamic"].items():
        path = Path("/") / row["path"]
        need((Path("/usr/lib") / name).resolve(strict=True) == path, f"Wrong GTK SONAME: {name}")
        T.sdk_file(path, row["pin"])
    return sdk


def native_build(work, binding, sdk):
    source = HERE / "gtk_tiff.c"
    R.read(source, 16 << 10, binding["witness_source"])
    prefix, gcc = T.IDENTITY, P.T.GCC
    pkg = [*prefix, "/usr/bin/pkgconf"]
    links = command([*pkg, "--cflags", "--libs", "gtk4-wayland"]).decode("ascii").split()
    versions = command([*pkg, "--modversion", "gtk4", "gio-2.0"]).decode("ascii").splitlines()
    target = command([*prefix, gcc, "-dumpmachine"]).decode("ascii").strip()
    version = command([*prefix, gcc, "-dumpfullversion"]).decode("ascii").strip()
    need((target, version, versions, links) == (P.T.TARGET, P.T.VERSION, [P.GTK, P.GIO], sdk["gtk_build"]["flags"]),
         "Wrong GTK/GIO compile identity or dependency flags")
    outputs = []
    for name in ("build-a", "build-b"):
        path = work / name
        T.writable(path)
        command([*prefix, gcc, *P.FLAGS, str(source), "-o", "gtk-consumer", *links],
                T.ENV | {"HOME": str(path), "TMPDIR": str(path)}, directory=path, timeout=50)
        binary = R.read(path / "gtk-consumer", 64 << 10)
        P.T.elf(binary)
        outputs.append(binary)
    need(outputs[0] == outputs[1], "Two independent GTK consumer builds differ")
    witness = work / "gtk-consumer"
    with witness.open("xb") as output:
        output.write(outputs[0])
        os.fchmod(output.fileno(), 0o555)
    return witness, {"compiler": gcc, "target": target, "version": version, "sdk_versions": versions,
                     "source": binding["witness_source"], "flags": P.FLAGS, "outputs": [pin(raw) for raw in outputs],
                     "elf": base64.b64encode(outputs[0]).decode("ascii")}


def socket_peer(path, pid):
    before = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISSOCK(before.st_mode) and before.st_uid == before.st_gid == 65534,
         "Expected a fresh ordinary-user Weston socket")
    with socket.socket(socket.AF_UNIX) as server:
        server.settimeout(2)
        server.connect(str(path))
        credentials = struct.unpack("3i", server.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    after = path.lstat()
    identity = [before.st_dev, before.st_ino]
    need(credentials == (pid, 65534, 65534) and identity == [after.st_dev, after.st_ino], "Weston socket peer changed")
    return identity


def obtain_capture(work, tool, env, expected, app, owner):
    for attempt in range(3):
        path = work / f"capture-{attempt}"
        T.writable(path)
        command([*T.IDENTITY, str(tool)], env, directory=path, timeout=8)
        captures = list(path.glob("wayland-screenshot-*.png"))
        need(len(captures) == 1 and set(path.iterdir()) == set(captures), "Expected one signed Weston PNG capture")
        raw = R.read(captures[0], P.F.MAX_BYTES)
        sample = P.F.samples(raw)
        if sample == expected:
            need(app.poll() is None and owner.poll() is None, "GTK or compositor exited before capture")
            return {"pin": pin(raw), "png": base64.b64encode(raw).decode("ascii"), "samples": sample}
        time.sleep(.1)
    raise ValueError(f"Signed compositor PNG pixels differ: {sample!r}")


def draw(work, witness, sdk, nonce, reached):
    reached("weston-fixture")
    root = work / "weston"
    archive = INPUT / W.ARCHIVE
    signed = W.stage(archive=archive, signature=archive.with_name(archive.name + ".sig"),
                     public_key=INPUT / "alarm-public-key.gpg", destination=root)
    need(signed == sdk["weston"], "Signed Weston and screenshot client differ from SDK")
    runtime = work / "runtime"
    T.writable(runtime)
    fixture = work / "consumer.tiff"
    fixture.write_bytes(P.C.tiff(nonce))
    fixture.chmod(0o444)
    wayland = runtime / "wayland-gtk"
    lib = root / "usr/lib"
    env = T.ENV | {
        "HOME": str(runtime), "TMPDIR": str(runtime), "XDG_RUNTIME_DIR": str(runtime), "WAYLAND_DISPLAY": wayland.name,
        "GDK_BACKEND": "wayland", "GSK_RENDERER": "cairo", "GTK_A11Y": "none",
        "GSETTINGS_BACKEND": "memory", "GIO_USE_VFS": "local",
    }
    weston_env = env | {
        "LD_LIBRARY_PATH": f"{lib}:{lib}/weston",
        "WESTON_MODULE_MAP": (f"headless-backend.so={lib}/libweston-15/headless-backend.so;"
                              f"kiosk-shell.so={lib}/weston/kiosk-shell.so"),
    }
    server, capture = root / "usr/bin/weston", root / W.SCREENSHOT
    launch = [*T.IDENTITY, str(server), "-B", "headless", "--renderer=pixman", "--shell=kiosk",
              "--width=384", "--height=288", "--idle-time=0", "--no-config", "--debug", f"--socket={wayland.name}"]
    retired = {}
    reached("weston-start")
    with R.process(launch, weston_env, runtime, retired, "weston") as (owner, log):
        deadline = time.monotonic() + 15
        while not wayland.is_socket():
            need(time.monotonic() < deadline and owner.poll() is None,
                 "Signed Weston did not open its socket: " + os.pread(log.fileno(), 768, 0).decode(errors="replace"))
            time.sleep(.05)
        identity = socket_peer(wayland, owner.pid)
        reached("gtk-window")
        with R.process([*T.IDENTITY, str(witness), str(fixture)], env, runtime, retired, "gtk") as (app, stdout):
            deadline = time.monotonic() + 16
            while P.READY not in os.pread(stdout.fileno(), 2048, 0):
                need(time.monotonic() < deadline and app.poll() is None, "No mapped GTK/GIO TIFF frame: "
                     + os.pread(stdout.fileno(), 768, 0).decode(errors="replace"))
                time.sleep(.05)
            reached("weston-screenshot")
            pixels = obtain_capture(work, capture, weston_env, P.expected_pixels(nonce), app, owner)
            need(socket_peer(wayland, owner.pid) == identity, "Weston peer changed during frame capture")
            reached("gtk-close")
            app.send_signal(signal.SIGUSR1)
            need(app.wait(timeout=8) == 0 and os.pread(stdout.fileno(), 4096, 0) == P.READY,
                 "GTK did not close normally after the captured frame")
        reached("weston-retirement")
        need(owner.poll() is None and log.tell() < 64 << 10, "Owned Weston exited or exceeded its evidence envelope")
    P.C.retired(retired, {"gtk": {0}, "weston": {0}})
    need(not os.path.lexists(wayland) and not os.path.lexists(str(wayland) + ".lock"), "Private Wayland socket survived")
    return {"backend": "wayland", "width": P.F.WIDTH, "height": P.F.HEIGHT, "scale": 1, "uid": 65534, "gid": 65534,
            "fixture": pin(P.C.tiff(nonce)), "capture": pixels, "capture_tool": P.SHOOTER,
            "archive": signed["inputs"]["archive"], "socket_identity": identity, "socket_removed": True, "retired": retired}


def collect(reached):
    reached("guest-profile")
    need(os.getuid() == os.geteuid() == 0 and os.uname().machine == "aarch64"
         and os.sysconf("SC_PAGE_SIZE") == 16384 and {p.name for p in Path("/sys/class/net").iterdir()} == {"lo"}
         and Path("/proc/self/ns/mnt").stat().st_ino != Path("/proc/1/ns/mnt").stat().st_ino
         and Path("/proc/self/ns/net").stat().st_ino != Path("/proc/1/ns/net").stat().st_ino,
         "Expected the exact AArch64/16 KiB private mount and network namespaces")
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    reached("boot-selection")
    selection = P.canonical(R.read(INPUT / "service-selection.json", 32 << 10))
    raw = R.read(INPUT / "gtk.binding.json", 4096)
    binding = P.role_binding(raw, Path("/proc/cmdline").read_text().split(), selection)
    reached("sdk-readback")
    sdk = installed(R.read(INPUT / "sdk.json", 128 << 10, P.SDK))
    reached("private-tmp")
    command(["/usr/bin/mount", "--internal-only", "--no-mtab", "-t", "tmpfs", "-o",
             "mode=1777,nosuid,nodev,size=96m", "tmpfs", "/tmp"])
    try:
        with tempfile.TemporaryDirectory(prefix="caa-gtk-", dir="/tmp") as directory:
            work = Path(directory)
            work.chmod(0o755)
            reached("native-build")
            witness, build = native_build(work, binding, sdk)
            display = draw(work, witness, sdk, binding["nonce"], reached)
    finally:
        command(["/usr/bin/umount", "--internal-only", "--no-mtab", "/tmp"])
    return {"status": "PASS", "run": P.run_context(selection, Path("/proc/sys/kernel/random/boot_id").read_text().strip()),
            "lock": P.C.CANDIDATE, "binding": pin(raw), "sdk": P.SDK, "build": build, "display": display}


def main():
    phase = "collector-start"

    def reached(value):
        nonlocal phase
        phase = value

    try:
        row = collect(reached)
    except (OSError, ValueError, KeyError, TypeError, IndexError, RuntimeError, subprocess.SubprocessError, zlib.error) as error:
        row = {"status": "HOLD", "phase": phase, "error_type": type(error).__name__, "error": str(error)[:448]}
    print(P.encode(row).decode(), end="", flush=True)
    return int(row["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
