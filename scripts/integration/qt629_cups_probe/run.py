#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Paint one native Qt print job and verify it in an isolated Asahi629 scheduler."""

import argparse
import hashlib
import json
import os
from pathlib import Path
from runpy import run_path
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import time


FIXTURE = Path("/run/qt629-cups")
SOCKET = FIXTURE / "cups.sock"
QUEUE = "qt629-private"
USER = 65534
MAX_SPOOL = 2 << 20
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
CHECKPOINTS = ("vendor", "replacement", "restoration")
ENV = {"PATH": "/usr/bin:/bin", "CUPS_SERVER": str(SOCKET), "HOME": str(FIXTURE / "home"),
       "XDG_RUNTIME_DIR": str(FIXTURE / "runtime"), "LC_ALL": "C", "TZ": "UTC"}
FILES = """SystemGroup root
User nobody
Group nobody
ServerRoot /run/qt629-cups
StateDir /run/qt629-cups
RequestRoot /run/qt629-cups/spool
CacheDir /run/qt629-cups/cache
TempDir /run/qt629-cups/tmp
AccessLog /run/qt629-cups/access.log
ErrorLog /run/qt629-cups/error.log
PageLog /run/qt629-cups/page.log
Printcap /run/qt629-cups/printcap
CreateSelfSignedCerts No
PeerCred On
"""
CONF = """Listen /run/qt629-cups/cups.sock
Browsing Off
WebInterface No
LogLevel warn
MaxLogSize 64k
MaxJobs 1
PreserveJobFiles Yes
PreserveJobHistory Yes
<Location />
  Order deny,allow
</Location>
<Policy default>
  <Limit CUPS-Add-Modify-Printer Pause-Printer Resume-Printer CUPS-Accept-Jobs CUPS-Reject-Jobs>
    AuthType Default
    Require user @SYSTEM
    Order deny,allow
  </Limit>
  <Limit All>
    Order deny,allow
  </Limit>
</Policy>
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_guest(nonce):
    cmdline = Path("/proc/cmdline").read_text().split()
    require(os.getuid() == os.geteuid() == 0 and os.uname().machine == "aarch64"
            and os.sysconf("SC_PAGE_SIZE") == 16384
            and {path.name for path in Path("/sys/class/net").iterdir()} == {"lo"}
            and re.fullmatch(r"[0-9a-f]{32}", nonce)
            and [arg for arg in cmdline if arg.partition("=")[0] == "cachy_overlay583_nonce"]
            == ["cachy_overlay583_nonce=" + nonce], "Expected the selected offline Asahi629 guest")
    require(Path("/run").resolve(strict=True) == Path("/run")
            and Path("/run").stat().st_uid == 0 and not Path("/run").stat().st_mode & 0o022,
            "Expected a protected /run in the disposable guest")


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def binary(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, "Expected a canonical fixture executable")
    with os.fdopen(os.open(path, READ_FLAGS), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o111
                and not info.st_mode & 0o6022 and info.st_nlink == 1 and 0 < info.st_size <= 2 << 20,
                "Expected a bounded root-owned fixture executable")
        data = stream.read(info.st_size + 1)
        require(len(data) == info.st_size and data.startswith(b"\x7fELF")
                and identity(info) == identity(os.fstat(stream.fileno())) == identity(path.lstat()),
                "Fixture executable changed or is not ELF")
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def call(argv, expected=(0,), *, env=ENV):
    result = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    require(result.returncode in expected and max(len(result.stdout), len(result.stderr)) <= 8192,
            f"{Path(argv[0]).name} failed ({result.returncode}): {result.stderr[:512].decode(errors='replace')}")
    return result


def peer(process):
    info = SOCKET.lstat()
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1,
            "Private scheduler socket has unexpected type or ownership")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(0.5)
        connection.connect(str(SOCKET))
        observed = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    after = SOCKET.lstat()
    require(observed == (process.pid, 0, 0) and (info.st_dev, info.st_ino) == (after.st_dev, after.st_ino),
            "Private socket does not belong to the owned CUPS scheduler")
    return dict(pid=process.pid, socket_inode=[info.st_dev, info.st_ino])


def await_socket(process):
    end = time.monotonic() + 8
    while time.monotonic() < end and process.poll() is None:
        if SOCKET.exists():
            return peer(process)
        time.sleep(0.05)
    raise ValueError("Private CUPS scheduler failed to start")


def retire(process):
    require(process.poll() is None, "Private CUPS scheduler exited before retirement")
    process.terminate()
    try:
        result = process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)
        raise ValueError("Private CUPS scheduler needed forced termination")
    for _ in range(2):
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            time.sleep(0.05)
        else:
            os.killpg(process.pid, signal.SIGKILL)
            raise ValueError("The owned CUPS process group survived scheduler retirement")
    require(result == 0, "Private CUPS scheduler exited with an error")
    return dict(exit=result, group_absent_twice=True)


def spool(job_id, destination=None):
    leaf = FIXTURE / "spool" / f"d{job_id:05d}-001"
    with os.fdopen(os.open(leaf, READ_FLAGS), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 64 < info.st_size <= MAX_SPOOL,
                "Expected a bounded ordinary CUPS spool payload")
        body = stream.read(info.st_size + 1)
        require(identity(info) == identity(os.fstat(stream.fileno())) == identity(leaf.lstat())
                and len(body) == info.st_size and body.startswith(b"%PDF-") and body.rstrip().endswith(b"%%EOF"),
                "Private spool payload changed or is not a complete PDF")
    require(sorted(path.name for path in leaf.parent.glob("d*")) == [leaf.name],
            "Private spool contains an unexpected document")
    if destination is not None:
        require(destination.is_absolute() and destination.parent.resolve(strict=True) == destination.parent
                and destination.parent.stat().st_uid == 0 and not destination.parent.stat().st_mode & 0o022,
                "Expected a fresh PDF evidence path under a protected root-owned directory")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        with os.fdopen(os.open(destination, flags, 0o600), "wb") as output:
            output.write(body)
    return dict(bytes=len(body), sha256=hashlib.sha256(body).hexdigest(), format="PDF")


def fixture_runtime(root):
    require(root.is_absolute() and root.resolve(strict=True) == root and root.stat().st_uid == 0
            and not root.stat().st_mode & 0o022 and re.fullmatch(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+", str(root)),
            "Expected the verified CUPS fixture in a protected root-owned directory")
    package = run_path(str(Path(__file__).with_name("fixture.py")))
    package["check_staged"](root)
    extra = f"DataDir {root}/usr/share/cups\nServerBin {root}/usr/lib/cups\n"
    return root / "usr/bin", ENV | {"LD_LIBRARY_PATH": str(root / "usr/lib")}, extra


def run(nonce, checkpoint, client, observer, *, fixture=None, spool_output=None):
    bins = {name: binary(path) for name, path in (("client", client), ("observer", observer))}
    title = f"qt629-{nonce}-{checkpoint}"
    bin_dir, service_env, config_extra = fixture_runtime(fixture) if fixture is not None else (Path("/usr/bin"), ENV, "")
    FIXTURE.mkdir(mode=0o755)
    claim = FIXTURE.stat().st_ino
    try:
        for name in ("home", "runtime", "spool", "cache", "tmp"):
            path = FIXTURE / name
            path.mkdir(mode=0o700)
            if name in ("home", "runtime"):
                os.chown(path, USER, USER)
        config = FIXTURE / "cupsd.conf"
        files = FIXTURE / "cups-files.conf"
        config.write_text(CONF)
        files.write_text(FILES + config_extra)
        argv = [str(bin_dir / "cupsd"), "-c", str(config), "-s", str(files)]
        call([*argv, "-t"], env=service_env)
        with (FIXTURE / "scheduler.log").open("wb") as log:
            process = subprocess.Popen([*argv, "-f"], env=service_env, stdin=subprocess.DEVNULL,
                                       stdout=log, stderr=log, start_new_session=True)
            try:
                endpoint = await_socket(process)
                call([str(bin_dir / "lpadmin"), "-p", QUEUE, "-v", "file:/dev/null", "-m", "raw"], env=service_env)
                call([str(bin_dir / "cupsdisable"), QUEUE], env=service_env)
                call([str(bin_dir / "cupsaccept"), QUEUE], env=service_env)
                require(call([str(observer), title], expected=(0, 75)).returncode == 75,
                        "Private CUPS queue contains a preexisting job")
                painted = call(["/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
                                "--no-new-privs", "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all",
                                str(client), title])
                require(painted.stdout == f"QT629_PRINT_PAINTED {title}\n".encode(), "Qt print evidence differs")
                observed = call([str(observer), title])
                match = re.fullmatch(rb"([1-9][0-9]{0,4}) ([34])\n", observed.stdout)
                require(match and peer(process) == endpoint, "CUPS job or scheduler identity differs")
                job_id, state = map(int, match.groups())
                payload = spool(job_id, spool_output)
            finally:
                retirement = retire(process)
    finally:
        info = FIXTURE.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_ino == claim,
                "Private CUPS fixture ownership changed")
        shutil.rmtree(FIXTURE)
    require(not FIXTURE.exists() and bins == {"client": binary(client), "observer": binary(observer)},
            "Private fixture retirement or executable custody failed")
    return dict(kind="QT629_PRIVATE_CUPS_JOB_V1", status="PASS_PRIVATE_CUPS_JOB", nonce=nonce,
                checkpoint=checkpoint, title=title, queue=QUEUE, submitter="nobody", job_id=job_id,
                job_state=state, scheduler=endpoint, spool=payload, binaries=bins, retirement=retirement)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest-nonce", required=True)
    parser.add_argument("--checkpoint", choices=CHECKPOINTS, required=True)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--observer", type=Path, required=True)
    parser.add_argument("--fixture-dir", type=Path, help="Use the private vendor fixture staged by fixture.py")
    parser.add_argument("--spool-output", type=Path, help="Copy the verified PDF to a fresh private evidence path")
    args = parser.parse_args()
    try:
        check_guest(args.guest_nonce)
        print(json.dumps(run(args.guest_nonce, args.checkpoint, args.client, args.observer, fixture=args.fixture_dir, spool_output=args.spool_output), sort_keys=True))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Qt CUPS diagnostic refused: {error}\n")


if __name__ == "__main__":
    main()
