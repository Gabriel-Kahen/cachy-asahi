#!/usr/bin/python3 -I
# SPDX-License-Identifier: MIT
"""Lifetime B's serial-only, signed GLib inverse on the installed guest root."""

import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory, mkstemp
import time
from types import ModuleType


SCRIPT = Path("/usr/local/libexec/asahi629-glib-recovery")
UNIT = Path("/etc/systemd/system/asahi629-glib-recovery.service")
WANTS = UNIT.parent / "multi-user.target.wants" / UNIT.name
INPUT = Path("/run/asahi629-input")
RESULT = Path("/run/asahi629-result")
WORK = Path("/run/asahi629-recovery")
HOME = Path("/run/asahi629-recovery-home")
SUDOERS = Path("/etc/sudoers.d/90-asahi629-recovery")
TTY = Path("/dev/ttyAMA0")
USER = "asahi629-recovery"
UID = 63129
ROOT_UUID = "725346d2-f127-47bc-b464-9dd46155e8d6"
PACKET_SHA = "91824991747734905956fffc7b44e0516361bf525c27c0fabec82cdebe371f32"
SOURCE = "glib-recovery/guest_b.py"
KIND = "ASAHI629_GLIB_RECOVERY_B_GUEST_V1"
ROLES = ("candidate", "inverse", "restored", "finish")
OLD, NEW = "2.88.3-1", "2.90.1-1"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX64 = re.compile(r"[0-9a-f]{64}")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SESSION = re.compile(r"c?[1-9][0-9]{0,8}")
CRYPT = re.compile(rb"\$6\$[./0-9A-Za-z]{8,16}\$[./0-9A-Za-z]{86}\n")


def need(value, message):
    if not value:
        raise ValueError(message)


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def record(raw):
    value = json.loads(raw)
    need(raw == encode(value), "Expected a canonical JSON record")
    return value


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read(path, *, cap=128 << 10, expected=None):
    need(path.resolve(strict=True) == path, "Expected a canonical file: " + path.name)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 <= before.st_size <= cap,
             "Expected a bounded ordinary file: " + path.name)
        raw = stream.read(before.st_size + 1)
        need(len(raw) == before.st_size and identity(before) == identity(os.fstat(fd)) == identity(path.lstat())
             and (expected is None or pin(raw) == expected), "Selected file changed: " + path.name)
        return raw


def new_file(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())


def unit_text(parent_created, wants_created):
    return (
        "[Unit]\nDescription=Asahi629 sealed-root recovery fixture\n"
        "ConditionKernelCommandLine=asahi629_glib_nonce\n"
        "After=systemd-logind.service local-fs.target\nWants=systemd-logind.service\n"
        "[Service]\nType=exec\nExecStart=" + str(SCRIPT) + " service\n"
        "Environment=ASAHI629_HELPER_PARENT_CREATED=" + str(int(parent_created)) + "\n"
        "Environment=ASAHI629_WANTS_PARENT_CREATED=" + str(int(wants_created)) + "\n"
        "TimeoutStopSec=30s\nKillMode=control-group\n"
    ).encode()


def provision(T, target, selected):
    """Install only B's fixed launcher on A's disposable root, without credentials."""
    raw = T.read(Path(__file__), expected=selected["code"][SOURCE], cap=128 << 10)
    script, unit, wants = (target / path.relative_to("/") for path in (SCRIPT, UNIT, WANTS))
    need(all(not os.path.lexists(path) for path in (script, unit, wants)), "B fixture destination already exists")
    need(all(path.is_dir() and path.resolve() == path for path in (script.parent.parent, unit.parent)),
         "B fixture parents must be canonical")
    parent_created = not script.parent.exists()
    if parent_created:
        script.parent.mkdir(mode=0o755)
    wants_created = not wants.parent.exists()
    if wants_created:
        wants.parent.mkdir(mode=0o755)
    need(all(path.is_dir() and path.resolve() == path for path in (script.parent, wants.parent)),
         "B launcher and activation-link parents must be canonical")
    unit_raw = unit_text(parent_created, wants_created)
    new_file(script, raw, 0o500)
    new_file(unit, unit_raw, 0o644)
    wants.symlink_to("../" + UNIT.name)
    return {
        "script": {"path": str(SCRIPT), "pin": pin(raw), "mode": 0o500},
        "unit": {"path": str(UNIT), "pin": pin(unit_raw), "mode": 0o644},
        "wants": {"path": str(WANTS), "target": "../" + UNIT.name},
        "created_helper_parent": parent_created,
        "created_wants_parent": wants_created,
    }


def call(argv, *, data=None, allowed=(0,), seconds=30):
    args = {"stdin": subprocess.DEVNULL} if data is None else {"input": data}
    process = subprocess.run(list(map(str, argv)), env=ENV, capture_output=True, timeout=seconds, **args)
    need(process.returncode in allowed and len(process.stdout) <= 128 << 10 and len(process.stderr) <= 128 << 10,
         "Guest command failed: " + Path(argv[0]).name)
    return process


def cmd_value(words, key, pattern):
    values = [word[len(key) + 1:] for word in words if word.startswith(key + "=")]
    need(len(values) == 1 and pattern.fullmatch(values[0]), "Missing or invalid boot selector: " + key)
    return values[0]


def boot_guard():
    """All root changes require the selected, offline installed R132 guest."""
    need(os.getuid() == os.geteuid() == 0 and os.uname().machine == "aarch64" and os.sysconf("SC_PAGE_SIZE") == 16384
         and {path.name for path in Path("/sys/class/net").iterdir()} == {"lo"}
         and os.path.samefile("/proc/1/exe", "/usr/lib/systemd/systemd"), "Expected offline 16 KiB installed guest")
    words = Path("/proc/cmdline").read_text().split()
    nonce = cmd_value(words, "asahi629_glib_nonce", HEX32)
    binding = cmd_value(words, "asahi629_glib_binding", HEX64)
    required = ("root=/dev/vda", "rootfstype=ext4", "rw", "fstab=no", "systemd.unit=multi-user.target",
                "console=ttyAMA0,115200n8", "init=/usr/lib/systemd/systemd")
    need(all(words.count(word) == 1 for word in required) and "ro" not in words
         and all(not any(other.startswith(word.split("=")[0] + "=") and other != word for other in words)
                 for word in required if "=" in word), "Unexpected installed-guest boot parameters")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    need(UUID.fullmatch(boot), "Expected a live guest boot ID")
    return nonce, binding, boot


def device(path, name, read_only):
    info = path.stat()
    need(stat.S_ISBLK(info.st_mode) and (Path("/sys/class/block") / name / "ro").read_text().strip() == str(int(read_only)),
         "Unexpected guest block device: " + name)
    value = call(["/usr/bin/blkid", "-p", "-o", "export", path]).stdout.decode("ascii")
    fields = dict(line.split("=", 1) for line in value.splitlines())
    need(fields.get("TYPE") == "ext4" and UUID.fullmatch(fields.get("UUID", "")), "Expected an ext4 UUID")
    return f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}", fields["UUID"]


def mount_info(where, major_minor, source, expected):
    lines = [row.split() for row in Path("/proc/self/mountinfo").read_text().splitlines()]
    selected = [row for row in lines if row[4] == str(where)]
    need(len(selected) == 1, "Expected one mount at " + str(where))
    row = selected[0]
    fstype, device_name, _ = row[row.index("-") + 1:]
    devices = {str(source), "/dev/root"} if where == Path("/") else {str(source)}
    need(row[2] == major_minor and row[3] == "/" and fstype == "ext4" and device_name in devices
         and expected <= set(row[5].split(",")), "Unexpected guest mount: " + str(where))


def contract(raw, nonce, digest):
    value = record(raw)
    need(isinstance(value, dict) and pin(raw)["sha256"] == digest and value.keys() == {
        "kind", "nonce", "root_uuid", "input_uuid", "result_uuid", "packet_sha256", "challenges",
        "password_hash_sha256",
    } and value["kind"] == KIND and value["nonce"] == nonce and value["root_uuid"] == ROOT_UUID
         and all(UUID.fullmatch(value[k]) for k in ("root_uuid", "input_uuid", "result_uuid"))
         and len({value[k] for k in ("root_uuid", "input_uuid", "result_uuid")}) == 3
         and value["packet_sha256"] == PACKET_SHA and HEX64.fullmatch(value["password_hash_sha256"])
         and isinstance(value["challenges"], dict) and value["challenges"].keys() == set(ROLES)
         and all(HEX32.fullmatch(x) for x in value["challenges"].values())
         and len(set(value["challenges"].values())) == len(ROLES), "Boot-bound guest contract differs")
    return value


def check_mounts(selected=None):
    root = Path("/dev/vda")
    major_minor, uuid = device(root, "vda", False)
    need(uuid == ROOT_UUID and int(Path("/sys/class/block/vda/size").read_text()) * 512 == 16 << 30,
         "Installed root geometry differs")
    mount_info(Path("/"), major_minor, root, {"rw"})
    if selected is not None:
        for where, leaf, mode, label in ((INPUT, "vdb", "ro", "input_uuid"), (RESULT, "vdc", "rw", "result_uuid")):
            source = Path("/dev") / leaf
            major_minor, uuid = device(source, leaf, mode == "ro")
            need(uuid == selected[label], "Boot-selected media UUID differs")
            mount_info(where, major_minor, source, {mode, "nosuid", "nodev", "noexec"})


def emit(*fields, service=False):
    line = "ASAHI629_GLIB_B " + " ".join(fields)
    if service:
        fd = os.open(TTY, os.O_WRONLY | os.O_NOCTTY | os.O_CLOEXEC)
        with os.fdopen(fd, "w") as stream:
            stream.write("\n" + line + "\n")
    else:
        print(line, flush=True)


def properties(raw):
    return dict(line.split("=", 1) for line in raw.decode("utf-8").splitlines() if "=" in line)


def live_session():
    need(os.environ.get("SUDO_USER") == USER and os.environ.get("SUDO_UID") == str(UID)
         and all(os.isatty(fd) and os.fstat(fd).st_rdev == TTY.stat().st_rdev for fd in (0, 1, 2)),
         "Expected the fixture user's real serial sudo session")
    value = ctypes.c_char_p()
    systemd = ctypes.CDLL("/usr/lib/libsystemd.so.0")
    libc = ctypes.CDLL("/usr/lib/libc.so.6")
    systemd.sd_pid_get_session.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_char_p))
    systemd.sd_pid_get_session.restype = ctypes.c_int
    libc.free.argtypes = (ctypes.c_void_p,)
    libc.free.restype = None
    need(systemd.sd_pid_get_session(0, ctypes.byref(value)) == 0 and value.value is not None,
         "Expected a login-managed serial session")
    try:
        session = value.value.decode("ascii")
    finally:
        libc.free(value)
    need(SESSION.fullmatch(session), "Unexpected PAM session identifier")
    observed = properties(call(["/usr/bin/loginctl", "show-session", session, "--no-pager"]).stdout)
    return validate_session(session, observed)


def validate_session(session, observed):
    # systemd 262 registers this dynamic-range UID as a local user-light tty session.
    expected = {"Id": session, "User": str(UID), "Name": USER, "TTY": TTY.name, "Service": "login",
                "Active": "yes", "Remote": "no", "Class": "user-light", "Type": "tty"}
    need(all(observed.get(key) == value for key, value in expected.items())
         and observed.get("Leader", "").isdecimal() and int(observed["Leader"]) > 1,
         "Expected the active local PAM login on the selected serial console")
    return {key: observed[key] for key in (*expected, "Leader")}


def sessions():
    children = call(["/usr/bin/loginctl", "list-sessions", "--no-legend", "--no-pager"]).stdout.decode("ascii")
    return {row.split()[0] for row in children.splitlines() if row.strip()}


def previous_state(role, session, boot):
    key = {"inverse": "candidate", "restored": "inverse", "finish": "restored"}.get(role)
    need(not (WORK / (role + ".json")).exists(), "Serial checkpoint is already complete")
    if key is None:
        return
    old = record(read(WORK / (key + ".json")))
    need(old["boot_id"] == boot, "Serial checkpoint came from a different boot")
    earlier = old["session"]["Id"]
    if role == "restored":
        need(session["Id"] != earlier and session["Leader"] != old["session"]["Leader"],
             "Restore confirmation requires logout and a new PAM session")
        wait_until(lambda: earlier not in sessions(), 15, "Previous PAM session has not retired after logout")
    else:
        need(session == old["session"], "Serial checkpoint must use the accepted PAM session")


class Runtime:
    def __init__(self):
        self.packet = record(read(INPUT / "PACKET.UNISSUED.json", expected={
            "bytes": 13423, "sha256": PACKET_SHA,
        }))
        self.refs = self.packet["files"]
        paths = self.packet["source"]["reference_files"]
        root = "scripts/integration/jbig_tiff_asahi629/"
        code = {
            "trial": ("trial.py", "scripts/install/overlay583_trial/trial.py"),
            "base": ("asahi-guest-base.py", "scripts/install/asahi_maintenance_trial/guest.py"),
            "entry": ("guest_entry.py", root + "guest_entry.py"),
            "tx": ("transaction.py", root + "transaction.py"),
            "inputs": ("inputs.py", root + "inputs.py"),
        }
        for name, (leaf, source) in code.items():
            path = INPUT / "code" / leaf
            module = ModuleType("asahi629_b_" + name)
            module.__file__ = str(path)
            exec(compile(read(path, expected=paths[source]), str(path), "exec"), vars(module))
            setattr(self, name, module)
        self.tx.TARGET = Path("/")
        self.payload = record(self.data("evidence/glib-payloads.json"))
        self.platform = record(self.data("evidence/platform.lock.json"))
        self.boot_artifact = record(self.data("evidence/original-boot-artifacts.json"))["baseline"]
        self.original = self.data("evidence/original.lock")
        self.candidate = self.data("evidence/candidate.lock")

    def data(self, relative):
        ref = self.refs[relative]
        return read(INPUT / relative, cap=ref["bytes"], expected=ref)

    def snapshot(self, expected, version):
        other = OLD if version == NEW else NEW
        query = call(["/usr/bin/pacman", "--color", "never", "-Q"]).stdout
        raw = self.trial.sorted_rows(query)
        need(raw == expected, "Installed package lock differs")
        rows = self.trial.canonical_lock(raw, 629)
        desc = read(Path("/var/lib/pacman/local") / ("glib2-" + version) / "desc")
        lines = desc.decode("utf-8").splitlines()
        need(lines.count("%REASON%") == 1 and lines[lines.index("%REASON%") + 1] == "1"
             and rows["glib2"] == version, "Unexpected GLib version or install reason")
        observed = self.base.platform(self.trial, Path("/"))
        initramfs = self.base.initramfs(self.trial, Path("/") / self.base.INITRAMFS)[1]
        need(len(observed) == 362 and observed == self.platform and initramfs == self.boot_artifact,
             "Protected boot tree, mount data or boot artifact differs")
        for relative, row in self.payload[version].items():
            path = Path("/") / relative
            if row["type"] == "symlink":
                need(path.is_symlink() and os.readlink(path) == row["target"], "Active GLib symlink differs")
            else:
                read(path, cap=row["bytes"], expected={k: row[k] for k in ("bytes", "sha256")})
                self.ownership(path, "glib2")
        for path in self.payload[other].keys() - self.payload[version].keys():
            need(not os.path.lexists("/" + path), "Opposite GLib payload remains installed")
        self.vendor()
        return dict(lock=pin(raw), reason=1, platform=pin(encode(observed)), initramfs=initramfs,
                    payloads=pin(encode(self.payload[version])), gio=gio_witness(version),
                    installed_root=dict(device="/dev/vda", uuid=ROOT_UUID, bytes=16 << 30),
                    machine=os.uname().machine, page_size=os.sysconf("SC_PAGE_SIZE"),
                    pid1=os.readlink("/proc/1/exe"),
                    command_line=Path("/proc/cmdline").read_text().strip())

    def ownership(self, path, owner):
        actual = call(["/usr/bin/pacman", "--color", "never", "-Qoq", "--", path]).stdout
        need(actual == (owner + "\n").encode(), "Installed package ownership differs: " + path.name)

    def vendor(self):
        payloads = {name: self.inputs.PROVIDER_FILES[name] for name in self.inputs.OFFICIAL}
        payloads["gtk4"] = {path: row["pin"] for path, row in self.inputs.CONSUMERS.items() if row["package"] == "gtk4"}
        for owner, files in payloads.items():
            for relative, ref in files.items():
                path = Path("/") / relative
                read(path, cap=ref["bytes"], expected=ref)
                self.ownership(path, owner)

    def inverse(self):
        initial = self.snapshot(self.candidate, NEW)
        log = RESULT / "inverse.alpm.log"
        with TemporaryDirectory(dir=WORK, prefix="alpm-") as scratch:
            work = Path(scratch)
            home = work / "gpg"
            home.mkdir(mode=0o700)
            (work / "cache").mkdir(mode=0o700)
            self.tx.WORK = work
            try:
                media, trust = self.authenticate(home)
                plan = commit_inverse(self.tx, home, log, media, self.candidate)
            finally:
                call(["/usr/bin/gpgconf", "--homedir", home, "--kill", "all"])
        journal = read(log, cap=32 << 10)
        groups = self.entry.log_groups(self.trial, journal.decode("utf-8"))
        need(groups == [[("downgraded", "glib2", f"{NEW} -> {OLD}")]]
             and not self.trial.HOOK_FAILURE.search(journal), "Unexpected exact inverse journal")
        restored = self.snapshot(self.original, OLD)
        return dict(initial=initial, restored=restored, prepared=plan, trust=trust, alpm_log=pin(journal))

    def authenticate(self, home):
        self.data("vendor/alarm.gpg")
        signer = self.inputs.ALARM_FINGERPRINT
        argv = ["/usr/bin/gpg", "--batch", "--no-options", "--no-auto-key-retrieve", "--homedir", home]
        call([*argv, "--import", INPUT / "vendor/alarm.gpg"])
        listing = call([*argv, "--with-colons", "--fingerprint", "--list-keys"]).stdout.splitlines()
        need(sum(row.startswith(b"pub:") for row in listing) == 1
             and next(row.split(b":")[9] for row in listing if row.startswith(b"fpr:")).decode() == signer,
             "ALARM primary key differs")
        secrets = call([*argv, "--with-colons", "--list-secret-keys"]).stdout.splitlines()
        need(not any(row.startswith((b"sec:", b"ssb:")) for row in secrets), "Vendor keyring contains a private key")
        call([*argv, "--import-ownertrust"], data=(signer + ":6:\n").encode())
        media, trust = {}, {}
        for version in (OLD, NEW):
            leaf = "vendor/glib2-" + version + "-aarch64.pkg.tar.xz"
            self.data(leaf)
            self.data(leaf + ".sig")
            path = media[version] = INPUT / leaf
            signature = call([*argv, "--status-fd", "1", "--verify", str(path) + ".sig", path]).stdout
            trust[version] = self.base.signature(self.trial, signature, signer)
            need(trust[version]["signing"] == signer, "ALARM signing key differs")
            new_file(RESULT / ("trust-" + version + ".status"), signature)
        return media, trust


def gio_witness(version):
    value = call(["/usr/bin/pkg-config", "--modversion", "gio-2.0"]).stdout
    need(value == (version.split("-")[0] + "\n").encode(), "Fresh GIO pkg-config resolution differs")
    loader = call(["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/bin/gio"]).stdout.decode("ascii")
    for library in ("libgio-2.0.so.0", "libglib-2.0.so.0"):
        lines = [line.split() for line in loader.splitlines() if line.split() and line.split()[0] == library]
        need(len(lines) == 1 and lines[0][1] == "=>" and Path(lines[0][2]).resolve() == (Path("/usr/lib") / library).resolve(),
             "Fresh GIO process selected a different loader library")
    return dict(version=value.decode().strip(), loader=loader)


def commit_inverse(tx, home, log, media, candidate):
    alpm = tx.Alpm(home, log)
    try:
        need(alpm.inventory() == candidate, "Exact candidate lock required before inverse")
        for version in (OLD, NEW):
            alpm.load(media[version], "glib2", version)
        with alpm.prepared({"glib2": media[OLD]}, {"glib2": OLD}, {"glib2": NEW}, candidate,
                           same_name=True) as plan:
            tx.check_prepared(plan["add"], plan["remove"], plan["conflicts"], {"glib2": OLD},
                              {"glib2": NEW}, same_name=True)
            alpm.commit()
        return plan
    finally:
        alpm.close()


def role_main(role, challenge):
    nonce, digest, boot = boot_guard()
    selected = contract(read(INPUT / "binding.json"), nonce, digest)
    check_mounts(selected)
    need(selected["challenges"][role] == challenge, "Unexpected serial checkpoint challenge")
    need(call(["/usr/bin/systemctl", "is-active", "multi-user.target"]).stdout == b"active\n",
         "Installed multi-user target is not active")
    session = live_session()
    with (WORK / "serial.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous_state(role, session, boot)
        evidence = dict(kind=KIND, role=role, challenge=challenge, nonce=nonce, binding=digest,
                        boot_id=boot, session=session)
        if role == "inverse":
            new_file(WORK / "inverse.started", b"commit path entered\n")
            evidence["state"] = Runtime().inverse()
        elif role != "finish":
            runtime = Runtime()
            expected, version = (runtime.candidate, NEW) if role == "candidate" else (runtime.original, OLD)
            evidence["state"] = runtime.snapshot(expected, version)
        body = encode(evidence)
        new_file(RESULT / (role + ".json"), body)
        new_file(WORK / (role + ".json"), body)
    emit(role, challenge, boot, session["Id"])



def replace(path, body, info, attributes):
    fd, name = mkstemp(dir=path.parent, prefix=".asahi629-recovery-")
    scratch = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fchown(stream.fileno(), info.st_uid, info.st_gid)
            os.fchmod(stream.fileno(), stat.S_IMODE(info.st_mode))
            for key, value in attributes.items():
                os.setxattr(stream.fileno(), key, value)
            os.utime(stream.fileno(), ns=(info.st_atime_ns, info.st_mtime_ns))
            os.fsync(stream.fileno())
        os.replace(scratch, path)
    finally:
        scratch.unlink(missing_ok=True)


def account_additions(password, day):
    need(CRYPT.fullmatch(password), "Invalid fixture password hash format")
    return {
        "passwd": f"{USER}:x:{UID}:{UID}:Disposable serial recovery:{HOME}:/usr/bin/bash\n".encode(),
        "group": f"{USER}:x:{UID}:\n".encode(),
        "shadow": USER.encode() + b":" + password.removesuffix(b"\n") + f":{day}:0:1:0::{day + 1}:\n".encode(),
        "gshadow": f"{USER}:!::\n".encode(),
    }


class Fixture:
    def __init__(self):
        self.preimages = {}
        self.rule = None
        self.home = False

    def install(self, selected):
        password = read(INPUT / "auth.sha512", cap=128)
        need(pin(password)["sha256"] == selected["password_hash_sha256"], "Fixture password hash pin differs")
        additions = account_additions(password, int(time.time()) // 86400)
        candidates = {}
        for name, addition in additions.items():
            path = Path("/etc") / name
            info = path.lstat()
            body = read(path, cap=1 << 20)
            need(info.st_uid == 0 and not info.st_mode & 0o022 and body.endswith(b"\n"), "Unsafe account database: " + name)
            fields = [row.split(b":") for row in body.splitlines()]
            need(all(row[0] != USER.encode() for row in fields), "Fixture user already exists")
            if name in {"passwd", "group"}:
                need(all(len(row) > 2 and row[2] != str(UID).encode() for row in fields), "Fixture UID already exists")
            attributes = {key: os.getxattr(path, key, follow_symlinks=False)
                          for key in os.listxattr(path, follow_symlinks=False)}
            need(identity(info) == identity(path.lstat()), "Account database changed")
            candidates[path] = (body, body + addition, info, attributes)
        need(not os.path.lexists(SUDOERS) and not os.path.lexists(HOME) and SUDOERS.parent.resolve() == SUDOERS.parent
             and SUDOERS.parent.is_dir(), "Unexpected existing fixture files")
        HOME.mkdir(mode=0o700)
        self.home = True
        os.chown(HOME, UID, UID)
        for path, entry in candidates.items():
            original, changed, info, attributes = entry
            need(identity(info) == identity(path.lstat()), "Account database changed before fixture installation")
            self.preimages[path] = entry
            replace(path, changed, info, attributes)
        allowed = ", ".join(f"{SCRIPT} {role} {selected['challenges'][role]}" for role in ROLES)
        rule = f"Defaults:{USER} !use_pty\n{USER} ALL=(root) NOPASSWD: {allowed}\n".encode()
        new_file(SUDOERS, rule, 0o440)
        self.rule = rule
        call(["/usr/bin/visudo", "-c", "-q"])
        for role in ROLES:
            call(["/usr/bin/sudo", "-l", "-U", USER, "--", SCRIPT, role, selected["challenges"][role]])
        probe = call(["/usr/bin/sudo", "-l", "-U", USER, "--", "/usr/bin/true"], allowed=(0, 1))
        need(probe.returncode == 1, "Fixture user has a broader preexisting privilege grant")

    def remove(self):
        if self.rule is not None:
            need(read(SUDOERS, cap=4096) == self.rule, "Fixture sudoers changed")
            SUDOERS.unlink()
        for path, (original, changed, info, attributes) in self.preimages.items():
            body = read(path, cap=1 << 20)
            need(body in (changed, original), "Account database drifted during fixture ownership")
            if body != original:
                replace(path, original, info, attributes)
            actual = path.lstat()
            need(read(path, cap=1 << 20) == original and
                 (actual.st_uid, actual.st_gid, stat.S_IMODE(actual.st_mode), actual.st_mtime_ns)
                 == (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_mtime_ns)
                 and {key: os.getxattr(path, key, follow_symlinks=False)
                      for key in os.listxattr(path, follow_symlinks=False)} == attributes,
                 "Account database preimage readback differs")
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns), follow_symlinks=False)
        if self.home:
            need(HOME.is_dir() and not HOME.is_symlink() and HOME.stat().st_uid == UID,
                 "Fixture home changed ownership")
            shutil.rmtree(HOME)
        return [path.name for path in self.preimages]


def fixture_processes():
    fixture = str(UID)
    for candidate in Path("/proc").iterdir():
        if not candidate.name.isdecimal():
            continue
        try:
            lines = (candidate / "status").read_text().splitlines()
        except FileNotFoundError:
            continue
        if any(fixture in row.split()[1:] for row in lines if row.startswith(("Uid:", "Gid:"))):
            return True
    return False


def wait_until(check, seconds, message):
    deadline = time.monotonic() + seconds
    while not check():
        need(time.monotonic() < deadline, message)
        time.sleep(0.3)


def detach(where):
    call(["/usr/bin/umount", where])
    where.rmdir()


def mount_selected(where, name, readonly, expected_uuid=None):
    source = Path("/dev") / name
    major_minor, uuid = device(source, name, readonly)
    need(expected_uuid is None or expected_uuid == uuid, "Refusing to mount an unselected block UUID")
    where.mkdir(mode=0o700)
    mode = "ro" if readonly else "rw"
    flags = mode + ",nosuid,nodev,noexec" + (",noload" if readonly else "")
    mounted = False
    try:
        call(["/usr/bin/mount", "-t", "ext4", "-o", flags, source, where])
        mounted = True
        mount_info(where, major_minor, source, {mode, "nosuid", "nodev", "noexec"})
    except BaseException:
        if mounted:
            detach(where)
        else:
            where.rmdir()
        raise


def remove_launcher():
    flag = os.environ.get("ASAHI629_HELPER_PARENT_CREATED")
    wants = os.environ.get("ASAHI629_WANTS_PARENT_CREATED")
    need(flag in ("0", "1") and wants in ("0", "1") and Path(__file__).resolve() == SCRIPT
         and read(UNIT) == unit_text(flag == "1", wants == "1") and WANTS.is_symlink()
         and os.readlink(WANTS) == "../" + UNIT.name,
         "Installed recovery launcher differs")
    WANTS.unlink()
    UNIT.unlink()
    SCRIPT.unlink()
    if flag == "1":
        SCRIPT.parent.rmdir()
    if wants == "1":
        WANTS.parent.rmdir()


def service_main():
    nonce, digest, boot = boot_guard()
    need(os.getppid() == 1, "Expected the installed systemd fixture service")
    check_mounts()
    wait_until(lambda: all(Path("/dev", name).is_block_device() for name in ("vdb", "vdc")),
               15, "Guest media block devices did not appear")
    fixture = Fixture()
    mounted = []
    started = False
    WORK.mkdir(mode=0o700)
    try:
        mount_selected(INPUT, "vdb", True)
        mounted.append(INPUT)
        selected = contract(read(INPUT / "binding.json"), nonce, digest)
        mount_selected(RESULT, "vdc", False, selected["result_uuid"])
        mounted.append(RESULT)
        check_mounts(selected)
        need({path.name for path in RESULT.iterdir()} <= {"lost+found"}, "Result filesystem is not fresh")
        new_file(WORK / "serial.lock", b"")
        fixture.install(selected)
        emit("ready", nonce, boot, service=True)
        wait_until(lambda: (WORK / "finish.json").is_file(), 900, "Serial recovery did not complete")
        finish = record(read(WORK / "finish.json"))
        sid = finish["session"]["Id"]
        wait_until(lambda: sid not in sessions() and not fixture_processes(), 90, "Serial PAM session did not retire")
        started = True
    finally:
        try:
            if (fixture.preimages or fixture.rule is not None or fixture.home) and fixture_processes():
                call(["/usr/bin/loginctl", "terminate-user", USER])
                wait_until(lambda: not fixture_processes(), 30, "Fixture user processes did not retire")
            accounts = fixture.remove()
            if started:
                remove_launcher()
                new_file(RESULT / "cleanup.json", encode(dict(kind=KIND, role="cleanup", nonce=nonce, binding=digest,
                                                              boot_id=boot, covered_accounts=accounts,
                                                              session_retired=sid, launcher_removed=True)))
                os.sync()
        finally:
            for where in reversed(mounted):
                detach(where)
            shutil.rmtree(WORK)
    emit("cleanup", nonce, boot, service=True)
    call(["/usr/bin/systemctl", "--no-block", "poweroff"])


def main():
    sys.dont_write_bytecode = True
    os.umask(0o077)
    args = sys.argv[1:]
    try:
        if args == ["service"]:
            service_main()
        elif len(args) == 2 and args[0] in ROLES and HEX32.fullmatch(args[1]):
            role_main(*args)
        else:
            raise ValueError("Expected one approved serial role and challenge")
    except (OSError, ValueError, IndexError, KeyError, TypeError, StopIteration, subprocess.SubprocessError) as exc:
        role = args[0] if args and args[0] in {"service", *ROLES} else "invalid"
        if role == "service":
            print("ASAHI629_GLIB_B hold service", file=sys.stderr, flush=True)
        else:
            print("ASAHI629_GLIB_B hold " + role, flush=True)
        print(f"Asahi629 GLib recovery held: {exc}", file=sys.stderr, flush=True)
        return 75
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
