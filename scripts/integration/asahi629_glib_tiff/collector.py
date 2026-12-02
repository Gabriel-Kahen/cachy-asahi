#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build and run the vendor TIFF witness in the selected private guest namespaces."""

import base64
from hashlib import file_digest
import os
from pathlib import Path
import resource
from runpy import run_path
import stat
import subprocess
import tempfile
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
P = SimpleNamespace(**run_path(str(HERE / "protocol.py")))
R = P.R
need, pin = P.need, P.pin
INPUT = Path("/inputs")
LOADER = "/usr/lib/ld-linux-aarch64.so.1"
IDENTITY = ["/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs",
            "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all"]
ENV = R.ENV | {"TZ": "UTC", "SOURCE_DATE_EPOCH": "0", "PKG_CONFIG_LIBDIR": "/usr/lib/pkgconfig:/usr/share/pkgconfig",
               "__EGL_VENDOR_LIBRARY_FILENAMES": "/usr/share/glvnd/egl_vendor.d/50_mesa.json"}


def command(argv, env=ENV, *, directory=Path("/"), limit=64 << 10, timeout=18):
    # Keep capture descriptors on a separate mount while tearing down /tmp.
    with tempfile.TemporaryFile(dir="/run") as out, tempfile.TemporaryFile(dir="/run") as err:
        result = subprocess.run(argv, env=env, cwd=directory, stdout=out, stderr=err, stdin=subprocess.DEVNULL,
                                timeout=timeout, check=False)
        output, errors = os.pread(out.fileno(), limit + 1, 0), os.pread(err.fileno(), limit + 1, 0)
    need(result.returncode == 0 and len(output) <= limit and not errors,
         f"{Path(argv[0]).name} held ({result.returncode}): {errors[-320:]!r}")
    return output


def stable(node):
    return (node.st_dev, node.st_ino, node.st_mode, node.st_size, node.st_uid, node.st_gid, node.st_nlink,
            node.st_mtime_ns, node.st_ctime_ns)


def sdk_file(path, expected):
    node = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(node.st_mode) and (node.st_uid, node.st_gid) == (0, 0)
         and not node.st_mode & 0o022 and 0 < node.st_size == expected["bytes"] <= 64 << 20,
         f"Wrong installed compiler or library inode: {path.name}")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as body:
        before = os.fstat(body.fileno())
        digest = file_digest(body, "sha256").hexdigest()
        after = os.fstat(body.fileno())
    need(stable(node) == stable(before) == stable(after) == stable(path.lstat()) and digest == expected["sha256"],
         f"Installed compiler or library changed: {path.name}")


def verified_sdk(data):
    sdk = P.canonical(data)
    need(pin(data) == P.SDK and set(sdk) == {"members", "dynamic", "direct_needed", "weston"},
         "Wrong exact compiler and compositor SDK receipt")
    for relative, expected in sdk["members"].items():
        sdk_file(Path("/") / relative, expected)
    for soname, row in sdk["dynamic"].items():
        path = Path("/") / row["path"]
        need((Path("/usr/lib") / soname).resolve(strict=True) == path, f"Selected SONAME differs: {soname}")
        sdk_file(path, row["pin"])
    return sdk


def writable(directory):
    directory.mkdir(mode=0o700)
    os.chown(directory, 65534, 65534)


def compile_witness(work, source, source_pin):
    R.read(source, 32 << 10, source_pin)
    pkgconf = "/usr/bin/pkgconf"
    links = command([*IDENTITY, pkgconf, "--cflags", "--libs", "x11-xcb", "xcb-res"]).decode("ascii").split()
    target = command([*IDENTITY, P.GCC, "-dumpmachine"]).decode("ascii").strip()
    version = command([*IDENTITY, P.GCC, "-dumpfullversion"]).decode("ascii").strip()
    need((target, version, links) == (P.TARGET, P.VERSION, P.LINK), "Wrong compiler target, version or selected link flags")
    outputs = []
    for name in ("build-a", "build-b"):
        build = work / name
        writable(build)
        env = ENV | {"HOME": str(build), "TMPDIR": str(build)}
        command([*IDENTITY, P.GCC, *P.FLAGS, str(source), "-o", "tiff-witness", *links],
                env, directory=build, timeout=50)
        data = R.read(build / "tiff-witness", 64 << 10)
        P.elf(data)
        outputs.append(data)
    need(outputs[0] == outputs[1], "Two independent exact SDK builds differ")
    witness = work / "tiff-witness"
    with witness.open("xb") as output:
        output.write(outputs[0])
        os.fchmod(output.fileno(), 0o555)
    return witness, {"compiler": P.GCC, "target": target, "version": version, "source": source_pin,
                     "flags": P.FLAGS, "links": links, "outputs": [pin(data) for data in outputs],
                     "elf": base64.b64encode(outputs[0]).decode("ascii")}


def weston_fixture(work, sdk):
    helper = HERE.with_name("qt629_xwayland_probe") / "weston_fixture.py"
    fixture = run_path(str(helper))
    archive = INPUT / fixture["ARCHIVE"]
    root = work / "weston"
    receipt = fixture["stage"](archive=archive, signature=archive.with_name(archive.name + ".sig"),
                               public_key=INPUT / "alarm-public-key.gpg", destination=root)
    # The expanded fixture adds authenticated GL rendering and the unused nested XWayland module.
    baseline = sdk["weston"]
    need(receipt["inputs"] == baseline["inputs"] and receipt["signer"] == baseline["signer"]
         and all(receipt["members"][name] == row for name, row in baseline["members"].items()),
         "Weston signed fixture differs from independent intake")
    return root, receipt["inputs"]["archive"]


def display(work, sdk, witness, binding, witness_pin, reached):
    reached("weston-fixture")
    root, archive = weston_fixture(work, sdk)
    private = work / "wayland"
    writable(private)
    server = root / "usr/bin/weston"
    socket = private / "wayland-tiff"
    lib = root / "usr/lib"
    modules = {"headless-backend": lib / "libweston-15/headless-backend.so",
               "kiosk-shell": lib / "weston/kiosk-shell.so", "gl-renderer": lib / "libweston-15/gl-renderer.so"}
    env = ENV | {"HOME": str(private), "TMPDIR": str(private), "XDG_RUNTIME_DIR": str(private),
                 "LD_LIBRARY_PATH": f"{lib}:{lib}/weston",
                 "WESTON_MODULE_MAP": ";".join(f"{name}.so={path}" for name, path in modules.items())}
    reached("weston-loader")
    loader_checks = []
    for name, path in (modules | {"weston": server}).items():
        listing = command([*IDENTITY, LOADER, "--list", str(path)], env)
        need(listing and b"not found" not in listing, f"Unresolved signed Weston fixture member: {name}")
        loader_checks.append(name)
    launch = [*IDENTITY, str(server), "-B", "headless", "--renderer=gl", "--shell=kiosk", f"--socket={socket.name}",
              "--width=640", "--height=480", "--idle-time=0", "--no-config"]
    retired = {}
    reached("weston-start")
    with R.process(launch, env, private, retired, "weston") as (owner, log):
        deadline = time.monotonic() + 18
        while not socket.is_socket():
            need(time.monotonic() < deadline and owner.poll() is None,
                 "Signed private Weston did not create a socket: " + os.pread(log.fileno(), 2048, 0).decode(errors="replace"))
            time.sleep(.05)
        reached("xwayland-viewer")
        report = command([*IDENTITY, "/usr/bin/python3", "-I", "-B", str(HERE / "runtime.py"),
                          "--binding", str(binding), "--candidate", str(INPUT / "candidate.lock"),
                          "--witness", str(witness), "--witness-bytes", str(witness_pin["bytes"]),
                          "--witness-sha256", witness_pin["sha256"], "--wayland-socket", str(socket),
                          "--compositor-pid", str(owner.pid)], ENV | {"TMPDIR": str(private)}, timeout=38)
        reached("weston-retirement")
        need(owner.poll() is None and log.tell() < 64 << 10, "Owned Weston exited or emitted excessive diagnostics")
    need(retired["weston"]["exit"] == 0 and not os.path.lexists(socket)
         and not os.path.lexists(str(socket) + ".lock"), "Private compositor did not retire naturally")
    return R.C["decode"](report), retired["weston"] | {"socket_removed": True, "mode": "headless-gl-software",
                                                        "archive": archive, "loader_checks": loader_checks}


def collect(reached):
    reached("guest-profile")
    need(os.getuid() == os.geteuid() == 0 and os.uname().machine == "aarch64"
         and os.sysconf("SC_PAGE_SIZE") == 16384 and {p.name for p in Path("/sys/class/net").iterdir()} == {"lo"}
         and Path("/proc/self/ns/mnt").stat().st_ino != Path("/proc/1/ns/mnt").stat().st_ino
         and Path("/proc/self/ns/net").stat().st_ino != Path("/proc/1/ns/net").stat().st_ino,
         "Expected the selected AArch64/16 KiB private mount and network namespaces")
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    reached("boot-selection")
    sidecar = INPUT / "tiff.binding.json"
    binding_raw = R.read(sidecar, 4096)
    binding = R.selected(binding_raw, Path("/proc/cmdline").read_text().split())
    selection = P.canonical(R.read(INPUT / "service-selection.json", 32 << 10))
    reached("sdk-readback")
    sdk = verified_sdk(R.read(INPUT / "sdk.json", 128 << 10, binding["sdk"]))
    need(binding["nonce"] == selection["nonce"], "Different TIFF boot namespace")
    reached("private-tmp")
    command(["/usr/bin/mount", "--internal-only", "--no-mtab", "-t", "tmpfs", "-o", "mode=1777,nosuid,nodev,size=96m", "tmpfs", "/tmp"])
    try:
        sockets = Path("/tmp/.X11-unix")
        sockets.mkdir(mode=0o1777)
        sockets.chmod(0o1777)
        with tempfile.TemporaryDirectory(prefix="asahi629-tiff-owner-", dir="/tmp") as private:
            work = Path(private)
            work.chmod(0o755)
            reached("native-build")
            witness, build = compile_witness(work, HERE / "tiff_x11.c", binding["witness_source"])
            viewer, weston = display(work, sdk, witness, sidecar, build["outputs"][0], reached)
    finally:
        command(["/usr/bin/umount", "--internal-only", "--no-mtab", "/tmp"])
    reached("guest-report")
    return {"status": "PASS", "run": P.run_context(selection, Path("/proc/sys/kernel/random/boot_id").read_text().strip()),
            "lock": P.C.CANDIDATE, "binding": pin(binding_raw), "sdk": binding["sdk"], "build": build,
            "weston": weston, "viewer": viewer}


def main():
    phase = "collector-start"

    def reached(value):
        nonlocal phase
        phase = value

    try:
        result = collect(reached)
    except (OSError, ValueError, KeyError, TypeError, IndexError, RuntimeError, subprocess.SubprocessError) as error:
        report = {"status": "HOLD", "phase": phase, "error_type": type(error).__name__, "error": str(error)[:448]}
        print(P.encode(report).decode(), end="", flush=True)
        return 1
    print(P.encode(result).decode(), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
