# SPDX-License-Identifier: MIT
"""Sequential, signed add-on lifecycle inside the owned offline guest."""

from hashlib import sha256
import json
from pathlib import Path
from runpy import run_path
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

ORDER = ("topmem", "fish-bang-bang")
ROOT = Path("/")
INPUT = Path("/run/asahi629-addon/in")
RESULT = Path("/run/asahi629-addon/out")
WORK = Path("/run/asahi629-addon/work")
ENV = {"PATH": "/usr/bin:/bin", "HOME": str(WORK), "LC_ALL": "C", "TZ": "UTC"}
FIXTURE_ID = 65534
POLICY = b"[options]\nArchitecture = aarch64\nSigLevel = Required TrustedOnly\nLocalFileSigLevel = Required TrustedOnly\n"
KIND = "ASAHI629_ADDON_RESULT_V1"
UPDATE_HOOKS = {
    "usr/share/libalpm/hooks/35-systemd-update.hook": (227, "1090b7b1edba2042298b609a77bbe122982ca936208408fb79d77b33a2f3c27a"),
    "usr/share/libalpm/scripts/systemd-hook": (1799, "90e00dd01359565be85a8cdd93b424b4c1c89563300d16eaf0e7eedc349bf9fc"),
}
PASS = "PASS_SEQUENTIAL_ADDON_TRIAL"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(argv, *, data=None, timeout=60, check_hooks=False):
    options = {"stdin": subprocess.DEVNULL} if data is None else {"input": data}
    result = subprocess.run(argv, **options, env=ENV, capture_output=True, timeout=timeout)
    require(len(result.stdout) + len(result.stderr) <= 256 << 10, "Guest command exceeded evidence bound")
    require(result.returncode == 0, f"Guest command failed ({result.returncode}): {argv[0]}: "
                                   + result.stderr[-512:].decode(errors="replace"))
    if check_hooks:
        require(not re.search(rb"(?im)^error: (?:failed to execute|command failed)", result.stdout + result.stderr),
                "Pacman reported a failed hook or scriptlet")
    return result.stdout


def gpg(*args, data=None):
    return run(["/usr/bin/gpg", "--batch", "--no-options", "--no-auto-key-retrieve",
                "--homedir", str(WORK / "gpg"), *args], data=data, timeout=20)


def trust(T, platform, plan):
    key = plan["key"]
    fingerprint = key["fingerprint"]
    now = int(time.time())
    require(re.fullmatch("[A-F0-9]{40}", fingerprint) and key["created_unix"] <= now
            and now + 600 < key["expires_unix"], "Scoped TEST trust window does not cover the guest")
    certificate = T.read(INPUT / "addons-test.gpg", key["pin"], cap=65536)
    gpg("--import", data=certificate)
    records = [line.split(b":") for line in gpg("--with-colons", "--fingerprint", "--list-keys").splitlines()]
    pubs = [row for row in records if row[0] == b"pub"]
    fprs = [row[9].decode("ascii") for row in records if row[0] == b"fpr"]
    secret = gpg("--with-colons", "--list-secret-keys").splitlines()
    require(len(pubs) == len(fprs) == 1 and fprs[0] == fingerprint
            and int(pubs[0][5]) == key["created_unix"] and int(pubs[0][6]) == key["expires_unix"]
            and not any(line.startswith((b"sec:", b"ssb:")) for line in secret), "Unexpected guest TEST trust")
    gpg("--import-ownertrust", data=(fingerprint + ":6:\n").encode("ascii"))
    owners = gpg("--export-ownertrust").decode("ascii").splitlines()
    require([line for line in owners if line and not line.startswith("#")] == [fingerprint + ":6:"],
            "Private TEST trust has another owner")

    def authenticate(row):
        current = int(time.time())
        require(key["created_unix"] <= current < key["expires_unix"], "Guest TEST key expired")
        path = INPUT / row["filename"]
        sig = INPUT / (path.name + ".sig")
        T.read(path, row["archive"], cap=65536, collect=False)
        T.read(sig, row["signature"], cap=65536, collect=False)
        raw = gpg("--status-fd", "1", "--verify", "--", str(sig), str(path))
        platform["signature"](T, raw, fingerprint)
        return path, raw

    return authenticate


def path_state(T, payload, *, present):
    parents = sorted({item for relative in payload for item in (ROOT / relative).parents if item != ROOT})
    dirs = {}
    for path in parents:
        if os.path.lexists(path):
            row = path.lstat()
            require(stat.S_ISDIR(row.st_mode) and (row.st_uid, row.st_gid) == (0, 0),
                    "Payload ancestor is not an ordinary root-owned directory")
            dirs[str(path)] = stat.S_IMODE(row.st_mode)
    for relative, row in payload.items():
        path = ROOT / relative
        if present:
            T.read(path, dict(bytes=row["size"], sha256=row["sha256"]), cap=65536, collect=False)
            info = path.lstat()
            require((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (row["uid"], row["gid"], row["mode"]),
                    "Installed payload ownership or mode differs")
        else:
            require(not os.path.lexists(path), "Unexpected add-on path: " + relative)
    return dirs


def installed_probe(T, kind, directory):
    raw = run(["/usr/bin/setpriv", "--reuid", str(FIXTURE_ID), "--regid", str(FIXTURE_ID),
               "--clear-groups", "--no-new-privs", "/usr/bin/python3", "-I", "-B",
               str(INPUT / "probes.py"), kind, "--root", "/", "--fixture-dir", str(directory)], timeout=150)
    row = T.decode(raw)
    require(row["status"] == "PASS" and row["kind"] == kind and row["uid"] == row["gid"] == FIXTURE_ID,
            "Unexpected ordinary-user probe checkpoint")
    return raw


def transaction(T, base, plan, kind, observe, auth, write, target_fixture):
    name = "cachy-asahi-" + kind
    row = plan["packages"][name]
    path, signature = auth(row)
    write(kind + "-signature.status", signature)
    log = WORK / (kind + "-pacman.log")
    cmd = ["/usr/bin/pacman", "--config", str(WORK / "pacman.conf"), "--gpgdir", str(WORK / "gpg"),
           "--cachedir", str(WORK / "cache"), "--logfile", str(log), "--color", "never"]
    label = f'{name} {row["version"]}\n'.encode("ascii")
    expected_before = T.read(INPUT / "rollback.lock", plan["lock"], cap=65536)
    expected_after = T.read(INPUT / (kind + ".added.lock"), row["added_lock"], cap=65536)

    def snapshot(suffix, expected):
        raw = T.sorted_rows(run([*cmd, "-Q"]))
        require(raw == expected, f"{kind} {suffix} inventory differs")
        observe()
        write(kind + "-" + suffix + ".lock", raw)

    def preview(action, operand):
        actual = run([*cmd, action, "--print", "--print-format", "%n %v", "--", str(operand)])
        require(actual == label, f"{kind} {action} does not resolve to the exact one-package operand")
        return actual

    def apply(action, operand):
        run([*cmd, action, "--noconfirm", "--", str(operand)], check_hooks=True)

    snapshot("before", expected_before)
    prior_dirs = path_state(T, row["payload"], present=False)
    usr = ROOT / "usr"
    stamp = usr.stat()
    require(stamp.st_mtime_ns == plan["usr_mtime_ns"], "Unexpected pre-transaction /usr modification time")
    for leaf, (size, digest) in UPDATE_HOOKS.items():
        T.read(ROOT / leaf, dict(bytes=size, sha256=digest), cap=65536, collect=False)
    write(kind + "-add-preview.txt", preview("-U", path))
    apply("-U", path)
    # Only the exact planned installed set can enter the inverse.
    require(T.sorted_rows(run([*cmd, "-Q"])) == expected_after, "Unexpected installed transaction; hold the clone")
    try:
        snapshot("added", expected_after)
        write(kind + "-add-clean.txt", run([*cmd, "-Dk"]))
        run([*cmd, "-Qk", "--", name])
        path_state(T, row["payload"], present=True)
        for leaf in row["payload"]:
            require(run([*cmd, "-Qoq", "--", "/" + leaf]) == (name + "\n").encode(),
                    "Unexpected installed package owner")
        write(kind + "-probe.json", installed_probe(T, kind, target_fixture))
    finally:
        require(T.sorted_rows(run([*cmd, "-Q"])) == expected_after, "Scope changed before add-on inverse")
        write(kind + "-remove-preview.txt", preview("-R", name))
        apply("-R", name)
        require((usr.stat().st_dev, usr.stat().st_ino) == (stamp.st_dev, stamp.st_ino),
                "The /usr inode changed before hook timestamp restoration")
        os.utime(usr, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        require(usr.stat().st_mtime_ns == stamp.st_mtime_ns, "Systemd-update timestamp was not restored")
        snapshot("restored", expected_before)
        write(kind + "-remove-clean.txt", run([*cmd, "-Dk"]))
        require(path_state(T, row["payload"], present=False) == prior_dirs, "Payload directory state differs after undo")
        raw = T.read(log, cap=65536)
        write(kind + "-alpm.log", raw)
    if kind == "fish-bang-bang":
        write(kind + "-restored-probe.json", installed_probe(T, kind + "-restored", target_fixture))


def execute(nonce, digest, worker_digest):
    require(os.getuid() == os.geteuid() == 0 and os.uname().machine == "aarch64"
            and os.sysconf("SC_PAGE_SIZE") == 16384 and set(os.listdir("/sys/class/net")) == {"lo"},
            "Offline AArch64 16 KiB guest required")
    require(re.fullmatch("[a-f0-9]{32}", nonce) and re.fullmatch("[a-f0-9]{64}", digest)
            and re.fullmatch("[a-f0-9]{64}", worker_digest), "Invalid boot pins")
    require(len({item.stat().st_dev for item in (ROOT, INPUT, RESULT, WORK)}) == 4
            and not list(RESULT.glob("evidence")) and not any(WORK.iterdir()),
            "Expected distinct root, read-only media, result, and private work")
    with (INPUT / "plan.json").open("rb") as stream:
        raw = stream.read((128 << 10) + 1)
    require(0 < len(raw) <= 128 << 10 and sha256(raw).hexdigest() == digest, "Unbound boot plan")
    plan = json.loads(raw)
    with (INPUT / "trial.py").open("rb") as stream:
        trial = stream.read((128 << 10) + 1)
    require(len(trial) == plan["trial"]["bytes"] <= 128 << 10
            and sha256(trial).hexdigest() == plan["trial"]["sha256"], "Unbound helper source")
    definitions = {"__name__": "addon_trial", "__file__": str(INPUT / "trial.py")}
    exec(compile(trial, definitions["__file__"], "exec"), definitions)
    T = SimpleNamespace(**definitions)
    plan = T.decode(raw)
    T.need(T.pin(raw)["sha256"] == digest and raw == T.encoded(plan)
           and plan["kind"] == "ASAHI629_ADDON_GUEST_PLAN_V1" and plan["nonce"] == nonce
           and plan["guest"]["sha256"] == worker_digest, "Exact boot-selected add-on plan required")
    for leaf, role in (("trial.py", "trial"), ("platform.py", "platform_code"), ("guest.py", "guest"),
                       ("probes.py", "probes"), ("addon-init.sh", "init")):
        T.read(INPUT / leaf, plan[role], cap=128 << 10, collect=False)
    base = run_path(str(INPUT / "platform.py"))
    protect = T.decode(T.read(INPUT / "protected-platform.json", plan["platform"], cap=128 << 10))
    require(len(protect) == 362 and set(plan["packages"]) == {"cachy-asahi-" + kind for kind in ORDER},
            "Exact platform and ordered add-on set required")

    def observe():
        seen = base["platform"](T, ROOT)
        require(seen == protect, "Protected boot and mount state drift")
        return seen

    evidence = RESULT / "evidence"
    evidence.mkdir(mode=0o700)
    files = {}

    def write(leaf, body):
        with (evidence / leaf).open("xb") as stream:
            stream.write(body)
            os.fchmod(stream.fileno(), 0o600)
        files[leaf] = T.pin(body)

    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    status, cleanup = "HOLD_SEQUENTIAL_ADDON_TRIAL", False
    fixtures = {kind: WORK / kind for kind in ORDER}
    try:
        require(any(line.split(":")[:4] == ["nobody", "x", "65534", "65534"]
                    for line in Path("/etc/passwd").read_text().splitlines()), "Exact ordinary fixture account required")
        for name in ("gpg", "cache"):
            (WORK / name).mkdir(mode=0o700)
        (WORK / "pacman.conf").write_bytes(POLICY)
        for path in fixtures.values():
            path.mkdir(mode=0o700)
            os.chown(path, FIXTURE_ID, FIXTURE_ID)
        # The private work root is searchable, while each fixture and trust home is private.
        WORK.chmod(0o711)
        auth = trust(T, base, plan)
        for kind in ORDER:
            transaction(T, base, plan, kind, observe, auth, write, fixtures[kind])
        write("platform.json", T.encoded(observe()))
        status = PASS
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Addon checkpoint HOLD: {error}", file=sys.stderr, flush=True)
    finally:
        try:
            if (WORK / "gpg").exists():
                run(["/usr/bin/gpgconf", "--homedir", str(WORK / "gpg"), "--kill", "all"], timeout=20)
            for target in WORK.iterdir():
                if target.is_dir() and not target.is_symlink():
                    shutil.rmtree(target)
                else:
                    target.unlink()
            cleanup = not any(WORK.iterdir())
        except (OSError, ValueError, subprocess.SubprocessError):
            status = "HOLD_SEQUENTIAL_ADDON_TRIAL"
        result = dict(kind=KIND, status=status, nonce=nonce, plan=T.pin(raw), boot_id=boot_id,
                      fingerprint=plan["key"]["fingerprint"], cleanup=cleanup, files=files)
        write("result.json", T.encoded(result))
    return 0 if status == PASS and cleanup else 75


if __name__ == "__main__":
    raise SystemExit(execute(*sys.argv[1:]))
