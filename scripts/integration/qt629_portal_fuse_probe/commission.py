# SPDX-License-Identifier: MIT
"""Guest-only Documents commissioning in a disposable private mount namespace."""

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
import stat
import subprocess
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
C = SimpleNamespace(**run_path(str(HERE / "capsule.py")))
P = SimpleNamespace(**run_path(str(HERE / "probe.py")))
L = SimpleNamespace(**run_path(str(HERE / "lifetime.py")))
need = P.need
ATSPI = P.ATSPI
FUSE_CONF = "28c34f67055e9e5f659b5e58e5df40feeb497a3f6f7b3cd39f07e8508697e963"
CODE = Path("/trial-code")
TARGET = Path("/trial-scratch")
PROC = Path("/proc")
HELPER = Path("/usr/bin/fusermount3")
STORE = Path("/usr/lib/xdg-permission-store")
STORE_NAME = "org.freedesktop.impl.portal.PermissionStore"
LIBFUSE = Path("/usr/lib/libfuse3.so.3.18.3")
ELF_PINS = {
    P.DOCUMENTS_EXEC: (396192, P.DOCUMENTS_PIN["sha256"], 0o755),
    HELPER: (67816, "55f36a113408de919ec827822d6ad47a4835f1fa11e7a35b4717a60e0a1671e0", 0o4755),
    STORE: (199152, "4d0b986cfca0e92745bb50c8d9f73e86667738a23714df35432f87b29775b654", 0o755),
    LIBFUSE: (395520, "c3b0f0aade9f36b425b5f547d55fa1f0a7ec9e2012ef5384a4b4f51549079773", 0o755),
}
SOURCES = ("scripts/integration/qt629_portal_fuse_probe/probe.py",
           "scripts/integration/qt629_atspi_probe/run.py")
OPTIONS = {
    "/": ("ext4", {"ro"}),
    "/dev": ("devtmpfs", {"rw"}),
    "/sys": ("sysfs", {"ro", "nosuid", "nodev", "noexec"}),
    str(CODE): ("ext4", {"ro", "nosuid", "nodev", "noexec"}),
    str(TARGET): ("ext4", {"rw", "nosuid", "nodev"}),
    str(TARGET / "dev"): ("tmpfs", {"rw", "nosuid", "noexec"}),
    str(TARGET / "proc"): ("proc", {"ro", "nosuid", "nodev", "noexec"}),
    str(TARGET / "run"): ("tmpfs", {"rw", "nosuid", "nodev", "noexec"}),
    str(TARGET / "sys"): ("sysfs", {"ro", "nosuid", "nodev", "noexec"}),
}
CHARACTERS = {"null": (1, 3), "random": (1, 8), "urandom": (1, 9), "fuse": P.FUSE_DEVICE}
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 32, 4096, 16384, 1 << 18
CLONE_NEWNS = 1 << 17
PR_SET_CHILD_SUBREAPER = 36
CHROOT = ["/usr/bin/chroot", str(TARGET)]
USER_ARGS = ["/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
             "--inh-caps=-all", "--ambient-caps=-all"]
ORDINARY = CHROOT + USER_ARGS + ["--no-new-privs", "--bounding-set=-all"]
DOCUMENTS = CHROOT + USER_ARGS + ["--bounding-set=-all,+sys_admin,+dac_read_search,+setuid", str(P.DOCUMENTS_EXEC)]
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.mount.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p)
LIBC.umount2.argtypes = (ctypes.c_char_p, ctypes.c_int)


def checked(result):
    if result != 0:
        reason = ctypes.get_errno()
        raise OSError(reason, os.strerror(reason))


def as_guest(path):
    return TARGET / path.relative_to("/")


def mount(path, flags, source=None, kind=None, data=None):
    checked(LIBC.mount(os.fsencode(source) if source is not None else None, os.fsencode(path), kind, flags, data))


def unmount(path):
    if LIBC.umount2(os.fsencode(path), 0) != 0:
        reason = ctypes.get_errno()
        # Only staging mounts owned by this process are passed here. Any
        # fallback makes the entire run a refusal, even if it detaches.
        checked(LIBC.umount2(os.fsencode(path), 2))
        raise OSError(reason, "Staging mount needed forced detachment", str(path))


def snapshot():
    return mount_rows(P.read(PROC / "self/mountinfo", 128 << 10))


def mount_rows(raw):
    rows = {}
    for line in raw.decode("ascii").splitlines():
        left, right = line.split(" - ", 1)
        mid, _, device, root, point, options, *tags = left.split()
        fstype, _, _ = right.split()
        need(mid not in rows, "Duplicate guest mount ID")
        rows[mid] = (point, fstype, root, set(options.split(",")), tags, device)
    return rows


def baseline(rows):
    paths = {}
    for point, kind, root, options, _, device in rows.values():
        if point in OPTIONS or point.startswith((str(TARGET) + "/", str(CODE) + "/")):
            expected_root = "/code" if point == str(CODE) else "/"
            need(point not in paths and root == expected_root, "Ambiguous or partial guest mount: " + point)
            paths[point] = (kind, options, device)
    need(paths.keys() == OPTIONS.keys(), "Unexpected guest target mount set")
    for path, (kind, options) in OPTIONS.items():
        actual_kind, actual_options, _ = paths[path]
        need(actual_kind == kind and options <= actual_options, "Unexpected guest mount policy: " + path)
    for path in ("/dev", str(TARGET / "dev")):
        need("nodev" not in paths[path][1], "Guest device mount does not allow its character nodes")
    need("noexec" not in paths[str(TARGET)][1], "Guest target is not executable")
    need(len({paths[path][2] for path in ("/", str(TARGET), str(CODE))}) == 3,
         "Expected separate guest control, target clone and code devices")
    return paths[str(TARGET)][2]


def staged(rows, before, device):
    need(all(rows.get(mid) == row for mid, row in before.items()), "Inherited mount changed during staging")
    need(not any(tags for _, _, _, _, tags, _ in rows.values()), "Mount namespace is not recursively private")
    extras = [row for mid, row in rows.items() if mid not in before]
    need(len(extras) == 4, "Expected exactly four private staging mounts")
    expected = {
        as_guest(HELPER).as_posix(): ("ext4", str(HELPER), {"ro", "nodev"}, {"rw", "nosuid", "noexec"}),
        str(TARGET / "dev"): ("tmpfs", "/", {"rw", "nosuid", "noexec"}, {"nodev"}),
        str(TARGET / "run"): ("tmpfs", "/", {"rw", "nosuid", "nodev", "noexec"}, set()),
        str(TARGET / "tmp"): ("tmpfs", "/", {"rw", "nosuid", "nodev", "noexec"}, set()),
    }
    need({r[0] for r in extras} == expected.keys(), "Unexpected private staging mount")
    for point, kind, root, flags, _, source in extras:
        fstype, file_root, required, forbidden = expected[point]
        need(kind == fstype and root == file_root and required <= flags and not flags & forbidden
             and (kind != "ext4" or source == device), "Private authority mount policy differs: " + point)


def boot(nonce, *, binding=None):
    P.selected_boot(nonce)
    tokens = P.read(PROC / "cmdline", 4096).decode("ascii").split()
    if binding is None:
        C.boot_markers(tokens, selected=True)
    else:
        binding(" ".join(tokens), nonce)
    need(os.uname().release == C.RELEASE, "Expected the pinned FUSE-enabled guest kernel release")
    need((os.getuid(), os.geteuid(), os.getgid(), os.getegid()) == (0, 0, 0, 0)
         and re.search(rb"^NoNewPrivs:\s+0$", (PROC / "self/status").read_bytes(), re.M),
         "Documents commissioning requires the selected guest root")
    need(HERE == CODE / Path(SOURCES[0]).parent, "Commissioning source is outside the read-only guest code mount")


def validate_binary(path, pin):
    size, digest, mode = pin
    need(path.resolve(strict=True) == path, "Expected a canonical installed binary")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0 and before.st_nlink == 1
         and stat.S_IMODE(before.st_mode) == mode and before.st_size == size
         and "security.capability" not in os.listxattr(path, follow_symlinks=False), "Installed binary metadata differs")
    raw = P.read(path, size)
    need(ATSPI.identity(before) == ATSPI.identity(path.lstat()) and raw[:6] == b"\x7fELF\x02\x01"
         and raw[18:20] == b"\xb7\x00" and hashlib.sha256(raw).hexdigest() == digest,
         "Installed AArch64 binary differs: " + str(path))
    return before


def inputs(pins):
    need(type(pins) is dict and pins.keys() == set(SOURCES), "Expected the two sealed witness source digests")
    sources = {}
    for relative, digest in pins.items():
        path = CODE / relative
        raw = P.read(path, 128 << 10)
        need(path.resolve(strict=True) == path and hashlib.sha256(raw).hexdigest() == digest,
             "Witness source differs: " + relative)
        sources[relative] = raw
    for leaf in ("dev", "proc", "run", "sys", "tmp", "etc"):
        path = TARGET / leaf
        need(path.resolve(strict=True) == path and path.is_dir(), "Unexpected target directory: " + leaf)
    mtab_links = {base + suffix for base in ("/proc/", "../proc/") for suffix in ("mounts", "self/mounts")}
    need(not os.path.lexists(TARGET / "dev/fuse") and os.readlink(TARGET / "etc/mtab") in mtab_links,
         "Expected no earlier FUSE handoff and a proc-backed mtab")
    conf = TARGET / "etc/fuse.conf"
    need(conf.is_file() and conf.resolve(strict=True) == conf and
         hashlib.sha256(P.read(conf, 725)).hexdigest() == FUSE_CONF, "Packaged FUSE defaults differ")
    passwd = P.read(TARGET / "etc/passwd", 64 << 10)
    need(len(re.findall(rb"^[^:\n]+:[^:\n]*:65534:65534:", passwd, re.M)) == 1,
         "Expected a resolvable UID/GID 65534 for the selected helper")
    binaries = {path: validate_binary(as_guest(path), pin) for path, pin in ELF_PINS.items()}
    need(os.readlink(TARGET / "usr/lib/libfuse3.so.4") == LIBFUSE.name, "FUSE library soname differs")
    return sources, binaries


def stage(stack, sources, *, screen_buffers=False):
    dev_options = b"size=64m,mode=0755" if screen_buffers else b"size=1m,mode=0755"
    for leaf, flags, options in (("dev", MS_NOSUID | MS_NOEXEC, dev_options),
                                 ("run", MS_NOSUID | MS_NODEV | MS_NOEXEC, b"size=1m,mode=0755"),
                                 ("tmp", MS_NOSUID | MS_NODEV | MS_NOEXEC, b"size=8m,mode=1777")):
        path = TARGET / leaf
        mount(path, flags, "tmpfs", b"tmpfs", options)
        stack.callback(unmount, path)
    for name, (major, minor) in CHARACTERS.items():
        path = TARGET / "dev" / name
        device = os.makedev(major, minor)
        os.mknod(path, stat.S_IFCHR | 0o600, device)
        if name == "fuse":
            os.chown(path, ATSPI.USER, ATSPI.USER)
        else:
            path.chmod(0o666)
        info = path.lstat()
        need(stat.S_ISCHR(info.st_mode) and info.st_rdev == device, "Staged character device differs")
    witness = stage_witness(sources)
    helper = as_guest(HELPER)
    mount(helper, MS_BIND, helper)
    stack.callback(unmount, helper)
    mount(helper, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV)
    return witness


def stage_witness(sources):
    witness = Path("/tmp/documents-witness")
    for relative, raw in sources.items():
        path = as_guest(witness / relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        directory = path.parent
        while directory != TARGET / "tmp":
            directory.chmod(0o755)
            directory = directory.parent
        path.write_bytes(raw)
        path.chmod(0o444)
    return witness / SOURCES[0]


def own_runtime():
    work = Path(tempfile.mkdtemp(dir=TARGET / "tmp", prefix="qtc-"))
    runtime = Path("/") / work.relative_to(TARGET)
    need(P.RUNTIME.fullmatch(str(runtime)), "Unexpected Documents private runtime name")
    os.chown(work, ATSPI.USER, ATSPI.USER)
    return runtime


def stop(process, fd, *, expected=None):
    signalled = process.poll() is None
    if signalled:
        try:
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            exit_code = process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
            process.wait(timeout=2)
            raise ValueError("Owned service needed forced retirement")
        except ProcessLookupError:
            exit_code = process.wait(timeout=2)
            signalled = False
    else:
        exit_code = process.returncode
    if expected is not None:
        need(signalled and exit_code == expected, "Documents did not exit cleanly on the supervisor's TERM")
    return exit_code


@contextmanager
def service(argv, env, output=subprocess.DEVNULL):
    with subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=output,
                          start_new_session=True) as process:
        try:
            fd = os.pidfd_open(process.pid)
        except OSError:
            process.kill()
            process.wait(timeout=2)
            raise
        try:
            yield process, fd
        finally:
            try:
                if process.returncode is None:
                    stop(process, fd)
            finally:
                os.close(fd)


def store_owner(address, pid, *, cleanup=None):
    command = ORDINARY + ["/usr/bin/busctl", "--address=" + address, "--auto-start=no", "--timeout=2s", "call",
                          "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                          "GetConnectionUnixProcessID", "s", STORE_NAME]
    try:
        outcome = ATSPI.command(command, ATSPI.ENV, seconds=4, cleanup=cleanup)
    except (OSError, ValueError) as error:
        raise ValueError("Documents PermissionStore owner lookup held: " + str(error)) from error
    if outcome.returncode:
        return None
    need(outcome.stdout == f"u {pid}\n".encode(), "Unexpected PermissionStore owner")
    return pid


def observe(nonce, runtime, witness, bus, documents, *, cleanup=None):
    argv = ORDINARY + ["/usr/bin/python3", "-I", "-B", str(witness), "--nonce", nonce, "documents",
                       "--runtime", str(runtime), "--bus-pid", str(bus),
                       "--documents-pid", str(documents), "--supervisor-pid", str(os.getpid())]
    try:
        done = ATSPI.command(argv, ATSPI.ENV, seconds=10, cleanup=cleanup)
    except (OSError, ValueError) as error:
        raise ValueError("Ordinary Documents witness cleanup held: " + str(error)) from error
    need(done.returncode == 0, "Ordinary Documents witness held: " + done.stderr[:440].decode("utf-8", "replace").strip())
    result = json.loads(done.stdout, object_pairs_hook=ATSPI.unique)
    need(result["status"] == "PASS_DOCUMENTS_FUSE_READINESS_ONLY" and result["nonce"] == nonce,
         "Expected the nonce-bound Documents witness receipt")
    return result


ADOPTEE_FAILURE = "Unexpected adopted descendants required recovery"


def detail(value, limit):
    line = " ".join(str(value).split()) or type(value).__name__
    return "".join(ch if 32 <= ord(ch) <= 126 else ascii(ch)[1:-1] for ch in line)[:limit]


def failure_text(error):
    notes = getattr(error, "__notes__", ())
    if not notes:
        return detail(error, 1000)
    census = next((note for note in notes if note.startswith(ADOPTEE_FAILURE)), "")
    suffix = " | " + detail(census, 550) if census else ""
    primary = detail(error, 550 if str(error).startswith(ADOPTEE_FAILURE) else 300)
    other = [detail(note, 152) for note in notes if note != census]
    return " | ".join((primary, *other))[:1000 - len(suffix)] + suffix


@contextmanager
def preserving_stack(label):
    stack = ExitStack()
    try:
        yield stack
    except BaseException as primary:
        try:
            stack.close()
        except BaseException as cleanup:
            primary.add_note(label + " " + failure_text(cleanup))
        raise
    else:
        stack.close()


def recover_adoptees():
    residual = L.children(os.getpid())
    if not residual:
        return
    report = ADOPTEE_FAILURE + " " + L.adoptee_census(residual)
    disposition = []
    try:
        L.drain_adoptees(disposition)
    except (OSError, ValueError) as cleanup:
        raise ValueError(adoptee_report(report, disposition) + " | Recovery also held " + detail(cleanup, 64)) from cleanup
    raise ValueError(adoptee_report(report, disposition))


def adoptee_report(report, disposition):
    actions = " ".join(f"{pid}/{action}" for pid, action in disposition) or "unavailable"
    return report + " | pidfd disposition " + actions


def retire_documents(doc, docfd, helper, staging, ns):
    def reap():
        retired = L.reap_helper(helper)
        L.stopped(helper[0], lambda: snapshot() == staging,
                  lambda: os.path.samestat(ns, (PROC / "self/ns/mnt").stat()))
        return retired

    try:
        stop(doc, docfd, expected=0)
    except BaseException as primary:
        if doc.returncode is not None:
            try:
                reap()
            except BaseException as cleanup:
                primary.add_note("Bound Documents helper cleanup also held " + failure_text(cleanup))
        raise
    return reap()


def session(nonce, ns, binaries, witness, staging, *, continuation=None):
    cleanup = L.reap_group if continuation is not None else None
    runtime = own_runtime()
    endpoint = runtime / "bus"
    point = runtime / "doc"
    address = "unix:path=" + str(endpoint)
    config = Path("/tmp/documents-witness/bus.conf")
    as_guest(config).write_text(ATSPI.BUS_CONFIG.format(socket=endpoint))
    as_guest(config).chmod(0o444)
    env = ATSPI.ENV | {"HOME": str(runtime), "XDG_RUNTIME_DIR": str(runtime), "XDG_DATA_HOME": str(runtime / "data"),
                       "XDG_CONFIG_HOME": str(runtime / "config"), "XDG_CACHE_HOME": str(runtime / "cache"),
                       "DBUS_SESSION_BUS_ADDRESS": address}
    primary = None
    try:
        with preserving_stack("Documents service retirement also held") as owners:
            bus, _ = owners.enter_context(service(
                ORDINARY + ["/usr/bin/dbus-daemon", "--nofork", "--nopidfile", "--config-file=" + str(config)], env))
            ATSPI.wait(lambda: ATSPI.peer(as_guest(endpoint), bus.pid) if as_guest(endpoint).exists() else None,
                       (bus,), 5, "private Documents bus")
            store, _ = owners.enter_context(service(ORDINARY + [str(STORE)], env))
            ATSPI.wait(lambda: store_owner(address, store.pid, cleanup=cleanup), (bus, store), 5, "private PermissionStore")
            L.identity(store.pid, os.getpid(), binaries[STORE], ns)
            with tempfile.TemporaryFile(dir=TARGET / "tmp") as log:
                doc, docfd = owners.enter_context(service(DOCUMENTS, env, log))

                def mount_ready():
                    raw = P.read(PROC / "self/mountinfo", 128 << 10)
                    rows = mount_rows(raw)
                    if rows == staging:
                        return None
                    mounted = P.document_mount(raw, as_guest(point))
                    del rows[str(mounted["id"])]
                    need(rows == staging, "Unexpected mount changed during Documents operation")
                    return mounted

                try:
                    live = ATSPI.wait(mount_ready, (bus, store, doc), 12, "actual Documents mount")
                except (OSError, ValueError) as error:
                    diagnostic = os.pread(log.fileno(), 512, 0).decode("utf-8", "replace").strip()
                    raise ValueError(f"{error}. Documents output: {diagnostic!r}") from error
                row = L.identity(doc.pid, os.getpid(), binaries[P.DOCUMENTS_EXEC], ns)
                L.credentials(doc.pid)
                ready = observe(nonce, runtime, witness, bus.pid, doc.pid, cleanup=cleanup)
                need(ready["documents"]["pid"] == doc.pid and ready["documents"]["start_ticks"] == row[1]
                     and ready["documents"]["mount_namespace"] == ns.st_ino
                     and ready["mount"] == live | {"point": str(point)}
                     and mount_ready() == live and store_owner(address, store.pid, cleanup=cleanup) == store.pid,
                     "Witness and supervisor saw different live Documents identities")
                with L.bind_helper(doc.pid, binaries[HELPER], ns) as helper:
                    try:
                        if continuation is not None:
                            continuation(nonce, runtime, witness, bus.pid, store.pid, doc.pid, ready)
                            need(not L.pidfd_exited(helper[2]) and mount_ready() == live
                                 and bus.poll() is None and store.poll() is None and doc.poll() is None
                                 and store_owner(address, store.pid, cleanup=cleanup) == store.pid
                                 and observe(nonce, runtime, witness, bus.pid, doc.pid, cleanup=cleanup) == ready,
                                 "Documents owner, mount or helper changed during ScreenCast")
                            with L.bind_helper(doc.pid, binaries[HELPER], ns) as final_helper:
                                need(final_helper[:2] == helper[:2], "ScreenCast replaced the actual Documents helper")
                    except BaseException as error:
                        try:
                            retire_documents(doc, docfd, helper, staging, ns)
                        except BaseException as cleanup_error:
                            error.add_note("Natural Documents retirement also held " + failure_text(cleanup_error))
                        raise
                    retired = retire_documents(doc, docfd, helper, staging, ns)
                need(bus.poll() is None and store.poll() is None, "Private bus or PermissionStore exited early")
    except BaseException as error:
        primary = error
        raise
    finally:
        # Services exit first so any unknown detached descendants are now
        # adopted. This recovery cannot turn a refused run into a pass.
        try:
            recover_adoptees()
        except BaseException as cleanup_error:
            if primary is None:
                raise
            primary.add_note(failure_text(cleanup_error))
    need(not L.children(os.getpid()), "Service or helper survived retirement")
    return {"readiness": ready, "helper": retired, "documents_exit": 0, "mount_absent_twice": True}


def run(nonce, pins, *, binding=None, stage_session=None):
    boot(nonce, binding=binding)
    original = snapshot()
    baseline(original)
    sources, binaries = inputs(pins)
    device = P.fuse_device()
    parent_ns = (PROC / "self/ns/mnt").stat()
    need(not L.children(os.getpid()), "Expected a dedicated, childless supervisor")
    checked(LIBC.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0))
    checked(LIBC.unshare(CLONE_NEWNS))
    mount(Path("/"), MS_REC | MS_PRIVATE)
    ns = (PROC / "self/ns/mnt").stat()
    need(not os.path.samestat(parent_ns, ns), "Expected a new private mount namespace")
    private = snapshot()
    clone_device = baseline(private)
    try:
        with preserving_stack("Documents mount retirement also held") as mounts:
            witness = stage(mounts, sources, screen_buffers=stage_session is not None)
            staging = snapshot()
            staged(staging, private, clone_device)
            need(os.path.samestat(validate_binary(as_guest(HELPER), ELF_PINS[HELPER]), binaries[HELPER]),
                 "Authority is not the installed signed helper inode")
            continuation = None
            if stage_session is not None:
                try:
                    continuation = stage_session(mounts)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    raise ValueError("ScreenCast device and witness staging held: " + str(error)) from error
                need(not L.children(os.getpid()) and snapshot() == staging,
                     "ScreenCast staging left an owned child or changed the mount set")
            result = session(nonce, ns, binaries, witness, staging, continuation=continuation)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        if getattr(error, "__notes__", ()):
            raise ValueError(failure_text(error)) from error
        raise
    need(snapshot() == private, "Device, witness or helper staging mount survived retirement")
    return {"kind": C.KIND, "status": "PASS_DOCUMENTS_FUSE_COMMISSIONING", "nonce": nonce,
            "fuse": device, "parent_mount_namespace": parent_ns.st_ino, "mount_namespace": ns.st_ino,
            "helper_capability_bound": f"{L.HELPER_CAPS:#x}", "staging_retired": True, "retirement": result,
            "screencast": "NOT RUN", "physical_m2": "NOT RUN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", required=True, choices=(C.KIND,))
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--probe-sha256", required=True)
    parser.add_argument("--atspi-sha256", required=True)
    args = parser.parse_args()

    def interrupted(_signal, _frame):
        raise InterruptedError("Documents supervisor interrupted")

    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        probes = dict(zip(SOURCES, (args.probe_sha256, args.atspi_sha256), strict=True))
        print(json.dumps(run(args.nonce, probes), sort_keys=True))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, "Documents commissioning held: " + str(error) + "\n")


if __name__ == "__main__":
    main()
