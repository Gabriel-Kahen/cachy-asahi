# SPDX-License-Identifier: MIT
"""Exercise the packaged updater and exact inverse inside the boot-selected Asahi629 guest."""

from contextlib import ExitStack
from itertools import islice
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import time


SCOPE = "updater-recovery/"
ENTRY = SCOPE + "guest_entry.py"
INVERSE_BACKEND = SCOPE + "inverse_alpm.py"
MANIFEST = "updater-stage.json"
KIND = "ASAHI629_INSTALLED_UPDATER_CHECKPOINT_V3"
PASS = "PASS_ASAHI629_INSTALLED_UPDATER_INVERSE"
HOLD = "HOLD_ASAHI629_INSTALLED_UPDATER"
INVERSE_KIND = "ASAHI629_PAYLOAD_INVERSE_JOURNAL_V1"
JOURNAL = "var/lib/cachy-asahi-updater629-recovery"
LOCK = Path("var/lib/pacman/local")
WORK = "/var/tmp/cachy-asahi-updater629"
MEDIA = "/run/cachy-asahi-updater629-input"
ALARM = "68B3537F39A313B3E574D06777193F152BDBE6A6"
UPDATER = "cachy-asahi-update-4.4.2-3-aarch64.pkg.tar.xz"
BOOTSTRAP = {
    "archlinux-contrib": "20261009-1", "cachy-asahi-update": "4.4.2-3",
    "htmlq": "0.4.0-3", "pyalpm": "0.12.0-1",
}
PACMAN = "/usr/bin/pacman"
PROGRAM = "/usr/bin/arch-update"
HOME = WORK + "/user"
CONF = WORK + "/candidate.conf"
UPGRADE = (PACMAN, "--config", CONF, "--noconfirm", "--color", "never", "-Syu")
SERVICES = ("checkservices -F -P -R -i gdm.service -i plasmalogin.service -i sddm.service -i lightdm.service"
            " -i lxdm.service -i slim.service -i xdm.service -i greetd.service -i nodm.service"
            " -i ly.service -i lemurs.service")
VENDOR_BIN = ("NoAUR\nNoFlatpak\nNoNotification\nNoALHPCheck\nNoColor\nPrivilegeElevationCommand=sudo\n")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
LOG_ACTION = re.compile(rb"\[ALPM\] (installed|upgraded|downgraded|removed|reinstalled) (.+)$")
# Executable and interpreter-library members from the six pinned vendor archives
# in the candidate and recovery repositories. The Perl executable is identical
# in both archives, so include libperl to distinguish those releases.
PAYLOADS = {
    "usr/bin/NetworkManager": (
        4530248, "e446b26f467e16811cd321eb06a89efc92a855760dbe4f436fa0b1a482e66c43",
        "f8a246ea31d02ee1849983085ecef2bbf1ee9b80445a86e1595d13ac8c64eab8",
    ),
    "usr/bin/perl": (
        67720, "056a9ecb8dd9192027b2849190a266aea08c3c4197e6bbac754205cf9115f7dc",
        "056a9ecb8dd9192027b2849190a266aea08c3c4197e6bbac754205cf9115f7dc",
    ),
    "usr/lib/perl5/5.42/core_perl/CORE/libperl.so": (
        4277576, "e297d19f8975344a28bf0828cf4d9cfadb7fbfb88e188d53684fed8638a04b43",
        "72fa37d8044eb4d8f7bcce063029df17ba98225d0ad002b755a3433c69b37933",
    ),
    "usr/bin/python3.14": (
        67720, "d1f9615fa32814f0bb9149959a72450c2d45e14fa8fe1e9c5ce41dc40d659350",
        "c6bc1ef497b896b7575c546b13f9bafe52e2066f184fdd3fec6af4b5b6349947",
    ),
    "usr/lib/libpython3.14.so.1.0": (
        6995416, "6d01ac24a706adc3d178321b786ab12629998cef33582b2c0d3d38546da75105",
        "7e88cb35da4d8fc0fd4c3f595483f98765ee59e23ef43d9eb3ebd1e1c5432c65",
    ),
}


def io(T, argv, *, env=ENV, data=None, exit_code=0, seconds=30):
    kwargs = dict(stdin=subprocess.DEVNULL) if data is None else dict(input=data)
    result = subprocess.run(argv, env=env, capture_output=True, timeout=seconds, **kwargs)
    T.need(len(result.stdout) + len(result.stderr) <= 2 << 20, "Guest command output exceeded its bound")
    if result.returncode != exit_code:
        command = " ".join(map(os.fspath, argv))[:320]
        detail = " ".join(result.stderr.decode("utf-8", errors="replace").split())[-240:]
        raise ValueError(f"Guest command exit {result.returncode}, expected {exit_code}: {command}. {detail}")
    return result


def chroot(T, target, argv, *, user=False, **options):
    prefix = ("/usr/bin/chroot", "--userspec=1000:1000", "--groups=1000") if user else ("/usr/bin/chroot",)
    return io(T, (*prefix, target, *argv), **options)


def bind(T, stack, target, source, *, setuid=False):
    io(T, ("/usr/bin/mount", "-n", "--bind", source, target))
    stack.callback(io, T, ("/usr/bin/umount", "-n", target))
    flags = "remount,bind,ro,nodev," + ("suid,exec" if setuid else "nosuid,noexec")
    io(T, ("/usr/bin/mount", "-n", "-o", flags, target))
    fs = os.statvfs(target).f_flag
    T.need(fs & os.ST_RDONLY and bool(fs & os.ST_NOSUID) == (not setuid),
           "Guest bind mount flags did not settle")


def pin_inventory(T, raw, size):
    return T.pin(T.sorted_rows(raw)) | {"packages": size}


def same_unselected(T, before, after, before_rows, after_rows, names):
    def retained(snapshot, inventory):
        touched = {f"{name}-{inventory[name]}" for name in names}
        return {key: value for key, value in T.decode(snapshot).items() if Path(key).parts[0] not in touched}

    T.need(retained(before, before_rows) == retained(after, after_rows),
           "Package records outside the exact transaction changed")


def verify_projected_policy(T, O, policy, before):
    versions = T.canonical_lock(before, 633)
    roles = policy["policy"]["platform_roles"]
    current = {name: versions[name] for names in roles.values() for name in names}
    modules = {}
    for package in roles["kernel"]:
        body = T.read(O.TARGET / LOCK / f"{package}-{versions[package]}" / "files", cap=8 << 20)
        fields = [part.splitlines()[1:] for part in body.decode().split("\n\n") if part.startswith("%FILES%\n")]
        T.need(len(fields) == 1, "Expected actual kernel-owned file list")
        modules[package] = sorted("/" + path for path in fields[0] if path.startswith("usr/lib/modules/")
                                  and path.endswith((".ko", ".ko.xz", ".ko.zst", ".ko.gz")))
    for key in ("pre", "post"):
        state = policy[key]
        T.need(state["before_versions"] == state["after_versions"] == current
               and state["before_kernel_files"] == state["after_kernel_files"] == modules,
               "Synthetic maintenance policy differs from observed protected package and module ownership")


def check_runtime(T, target):
    probe = ("import os,pyalpm,sys; "
             "assert os.getuid()==1000 and os.sysconf('SC_PAGE_SIZE')==16384 and pyalpm.alpmversion()=='16.0.1'; "
             "print(sys.version.split()[0])")
    return chroot(T, target, ("/usr/bin/python3.14", "-I", "-B", "-c", probe), user=True).stdout.strip().decode()


def expected_payloads(phase):
    forward = {"before": False, "candidate": True, "recovery": False}[phase]
    return {path: dict(bytes=size, sha256=candidate if forward else predecessor)
            for path, (size, candidate, predecessor) in PAYLOADS.items()}


def read_payloads(T, target, phase):
    return {path: T.read(target / path, expected, cap=expected["bytes"], collect=False)
            for path, expected in expected_payloads(phase).items()}


def archives(media, stage, phase):
    return sorted(f"{media}/{path}" for path in stage["files"]
                  if path.startswith(phase + "/") and path.endswith(".pkg.tar.xz"))


def expected_preview(stage, O, role):
    index = 1 if role == "candidate" else 0
    return {name: (versions[index],
                   f"{role}/{name}-{versions[index]}-aarch64.pkg.tar.xz",
                   stage["files"][f"{role}/{name}-{versions[index]}-aarch64.pkg.tar.xz"]["sha256"])
            for name, versions in O.REVERSED.items()}


def preview_rows(T, selected, raw):
    expected = {f"TARGET {name} {version} {body} file://{MEDIA}/{leaf}"
                for name, (version, leaf, body) in selected.items()}
    actual = [row for row in raw.decode("utf-8").splitlines() if row.startswith("TARGET ")]
    T.need(set(actual) == expected and len(actual) == len(expected),
           "Prepared repository targets differ from the exact selected file-only release")


def read_config(role=None):
    body = ("[options]\nArchitecture = aarch64\nSigLevel = Required TrustedOnly\n"
            f"LocalFileSigLevel = Required TrustedOnly\nGPGDir = {WORK}/trust\n"
            f"CacheDir = {WORK}/cache\nLogFile = {WORK}/alpm.log\n")
    if role is not None:
        body += f"[{role}]\nSigLevel = Required TrustedOnly\nServer = file://{MEDIA}/{role}\n"
    return body


def sudo_rule():
    return ("Defaults env_reset\nalarm ALL=(root) NOPASSWD: " + " ".join(UPGRADE) + "\n").encode()


def user_fixture(folder, pending):
    config = folder / "config/arch-update"
    state = folder / "state/arch-update"
    runtime = folder / "runtime"
    for path in (config, state, runtime):
        path.mkdir(parents=True, mode=0o700)
    (config / "arch-update.conf").write_text(VENDOR_BIN)
    for name in ("last_updates_check", "last_updates_check_packages"):
        (state / name).write_bytes(pending)
    for path in (folder, *folder.rglob("*")):
        os.chown(path, 1000, 1000)
    folder.chmod(0o700)
    runtime.chmod(0o700)


def wrappers(folder, pending):
    tools = folder / "bin"
    tools.mkdir(mode=0o755)
    tools.chmod(0o755)
    sudo = (
        'printf "%s\\n" "$*" >> "$HOME/sudo.calls"\n'
        'if [[ "$*" == "pacman --color never -Syu" ]]; then\n'
        '  [[ $# == 4 ]] || exit 99\n'
        '  (set -o noclobber; : > "$HOME/sudo.upgrade") || exit 99\n'
        '  exec /usr/bin/sudo -n -- ' + shlex.join(UPGRADE) + '\nfi\n'
        '[[ "$*" == ' + shlex.quote(SERVICES) + ' ]]\n'
    )
    scripts = dict(checkupdates="printf %s " + shlex.quote(pending.decode()),
                   curl="exit 22", paccache='[[ $# == 1 && ( $1 == -dk3 || $1 == -duk0 ) ]]',
                   pacman='[[ $# == 1 && $1 == -Qtdq ]]', sudo=sudo)
    for name, body in scripts.items():
        path = tools / name
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(0o755)


def authentication(T, O, G, work, media, stage):
    home = work / "trust"
    home.mkdir(mode=0o700)
    gpg = ("/usr/bin/gpg", "--batch", "--no-options", "--homedir", home, "--no-auto-key-retrieve")
    test = stage["test"]
    fpr = test["fingerprint"]
    G.current_test(T, test, int(time.time()), remaining=900)
    T.need(fpr != ALARM, "Guest TEST and ALARM key roles must differ")
    for role in ("alarm", "updater-test"):
        leaf = f"keys/{role}.gpg"
        io(T, (*gpg, "--import"), data=T.read(media / leaf, stage["files"][leaf], cap=64 << 10))
    pubs = G.key_listing(T, io(T, (*gpg, "--with-colons", "--fingerprint", "--list-keys")).stdout)
    T.need(pubs.keys() == {ALARM, fpr} and pubs[fpr] == {name: test[name] for name in ("not_before", "not_after")},
           "Unexpected guest updater public key or certificate window")
    G.public_only(T, io(T, (*gpg, "--with-colons", "--list-secret-keys")).stdout)
    io(T, (*gpg, "--import-ownertrust"), data=f"{ALARM}:6:\n{fpr}:6:\n".encode())
    signatures = {}
    for role in ("bootstrap", "candidate", "recovery"):
        leaves = [path for path in stage["files"] if path.startswith(role + "/") and path.endswith(".pkg.tar.xz")]
        if role != "bootstrap":
            leaves.append(f"{role}/{role}.db")
        for leaf in sorted(leaves):
            location = media / leaf
            raw = io(T, (*gpg, "--status-fd", "1", "--verify", str(location) + ".sig", location), seconds=90).stdout
            project = leaf.endswith(UPDATER) or leaf.endswith(".db")
            signatures[leaf] = G.test_signature(T, raw, test, int(time.time())) if project else G.signature(T, raw, ALARM)
    return signatures


def verify_installed(T, target, archive):
    names = io(T, ("/usr/bin/bsdtar", "-tf", archive)).stdout.decode().splitlines()
    relative = {name.removeprefix("./"): name for name in names if not name.endswith("/")}
    libs = target / "usr/share/arch-update/lib"
    wanted = {"usr/bin/arch-update", "usr/lib/cachy-asahi-update/asahi-policy"}
    wanted |= {str(path.relative_to(target)) for path in libs.iterdir()}
    T.need(relative.keys() & (wanted | {name for name in relative if name.startswith("usr/share/arch-update/lib/")}) == wanted,
           "Installed updater source file inventory differs")
    return {name: T.pin(T.read(target / name, T.pin(io(T, ("/usr/bin/bsdtar", "-xOf", archive, relative[name])).stdout),
                              cap=1 << 20)) for name in sorted(wanted)}


def install_phase(T, O, stage):
    def pacman(*args, **kw):
        return chroot(T, O.TARGET, (PACMAN, "--config", WORK + "/bootstrap.conf", "--color", "never", *args), **kw)

    baseline = T.sorted_rows(pacman("-Q").stdout)
    T.canonical_lock(baseline, 629)
    T.need(T.pin(baseline) == O.lock_ref("rollback.lock"), "Exact Asahi629 rollback checkpoint required before bootstrap")
    leafs = archives(MEDIA, stage, "bootstrap")
    expected = b"".join(f"{name} {version}\n".encode() for name, version in sorted(BOOTSTRAP.items()))
    T.need(T.sorted_rows(pacman("-Up", "--print-format", "%n %v", *leafs).stdout) == expected,
           "Four exact bootstrap packages required")
    pacman("-U", "--noconfirm", *leafs, seconds=300)
    before = T.sorted_rows(pacman("-Q").stdout)
    T.canonical_lock(before, 633)
    T.need(pin_inventory(T, before, 633) == stage["inventories"]["before"], "Exact updater-equipped inventory differs")
    return before


def run_user(T, target, stage, pending, *, configured, expected):
    folder = target / HOME.lstrip("/")
    user_fixture(folder, pending)
    env = ENV | {"PATH": WORK + "/bin:/usr/bin:/bin", "HOME": HOME, "TERM": "dumb", "USER": "alarm",
                 "LOGNAME": "alarm", "XDG_CONFIG_HOME": HOME + "/config", "XDG_RUNTIME_DIR": HOME + "/runtime",
                 "XDG_STATE_HOME": HOME + "/state", "XDG_DATA_HOME": HOME + "/data", "XDG_DATA_DIRS": HOME + "/data",
                 "ARCH_UPDATE_LIBDIR": "/usr/share/arch-update/lib"}
    if configured:
        for role, file in (("POLICY", "policy"), ("PRE_OBSERVATION", "pre"), ("POST_OBSERVATION", "post")):
            leaf = f"policy/{file}.json"
            env[f"CACHY_ASAHI_{role}_FILE"] = f"{MEDIA}/{leaf}"
            env[f"CACHY_ASAHI_{role}_SHA256"] = stage["files"][leaf]["sha256"]
    try:
        result = chroot(T, target, (PROGRAM,), user=True, env=env, data=b"Y\n\n", exit_code=expected, seconds=900)
        path = folder / "sudo.calls"
        calls = T.read(path, cap=16 << 10).decode().splitlines() if path.exists() else []
        state = folder / "state/arch-update"
        values = [T.read(state / name, cap=16 << 10)
                  for name in ("last_updates_check", "last_updates_check_packages")]
        T.need(values == ([b"", b""] if configured else [pending, pending]), "Pending user update records differ")
        upgrades = [row for row in calls if row == "pacman --color never -Syu"]
        T.need(len(upgrades) == int(configured) and (configured or not calls),
               "Unexpected updater privilege elevation request")
        return result, dict(exit=expected, elevation_count=len(upgrades), pending_after=[T.pin(part) for part in values])
    finally:
        shutil.rmtree(folder)


def expected_actions(O):
    stages = [[f"installed {name} ({version})" for name, version in BOOTSTRAP.items()]]
    stages += [[f"{action} {name} ({versions[index]} -> {versions[1-index]})"
                for name, versions in O.REVERSED.items()]
               for index, action in ((0, "upgraded"), (1, "downgraded"))]
    return [sorted(stage) for stage in stages]


def verify_alpm_actions(T, O, log):
    stages, current = [], None
    for line in log.splitlines():
        if line.endswith(b"[ALPM] transaction started"):
            T.need(current is None, "Nested updater transaction observed")
            current = []
        elif line.endswith(b"[ALPM] transaction completed"):
            T.need(current is not None, "Updater transaction completion without a start")
            stages.append(current)
            current = None
        elif match := LOG_ACTION.search(line):
            T.need(current is not None, "Updater ALPM action outside a committed transaction")
            current.append(match.group(1).decode() + " " + match.group(2).decode())
    T.need(current is None and [sorted(stage) for stage in stages] == expected_actions(O),
           "Unselected ALPM event in updater rehearsal")
    return stages


def preserve_scoped_initramfs(T, G, path, original, evidence, artifacts, phase, stdout):
    if G.base.regeneration(T, stdout) is not None:
        G.base.preserve_initramfs(T, path, *original, evidence, artifacts, phase, stdout)
        return
    _, expected, _ = original
    _, observed, _ = G.base.initramfs(T, path, expected["pin"])
    T.need(observed == expected, "Scoped update changed initramfs metadata without a verified hook")
    artifacts[phase] = dict(restored=observed, generated=None, hook=None)


def inverse_intent(stage, plan, reasons):
    return dict(kind=INVERSE_KIND, phase="commit-started", nonce=plan["nonce"],
                stage=plan["updater_media"][SCOPE + MANIFEST], candidate=stage["inventories"]["candidate"],
                recovery=stage["inventories"]["recovery"], reasons=reasons, flags=0)


def durable_record(T, path, record):
    raw = T.encoded(record)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    T.read(path, T.pin(raw), cap=4096)
    return T.pin(raw)


def held_journal(T, target):
    """Export bounded journal bytes before a naturally held clone is retired."""
    try:
        journal = T.ordinary(target / JOURNAL)
        if not journal.exists():
            return dict(state="absent", files={})
        entries = list(islice(journal.iterdir(), 3))
        T.need(len(entries) <= 2 and {node.name for node in entries} <= {"intent.json", "completed.json"},
               "Unexpected inverse journal directory")
        files = {}
        for entry in entries:
            raw = T.read(entry, cap=4096)
            files[entry.name] = dict(pin=T.pin(raw), hex=raw.hex())
        return dict(state="present", files=files)
    except (ValueError, OSError):
        return dict(state="unreadable", files={})


def lock_pin(T, rows):
    raw = "".join(f"{name} {version}\n" for name, version in sorted(rows.items())).encode("ascii")
    return T.pin(raw) | {"packages": len(rows)}


def payload_inverse(T, O, backend, stage, work, plan):
    media = O.IN / SCOPE
    targets = {}
    for name, (version, leaf, _) in expected_preview(stage, O, "recovery").items():
        for suffix in ("", ".sig"):
            T.read(media / (leaf + suffix), stage["files"][leaf + suffix], cap=64 << 20, collect=False)
        targets[name] = (version, media / leaf)
    journal = T.ordinary(O.TARGET / JOURNAL)
    T.need(not os.path.lexists(journal), "Existing payload inverse state requires stopped review")
    with backend.locked(O.TARGET, work / "trust", work / "alpm.log", payload_scope=O.REVERSED) as transaction:
        before, reasons = transaction.inventory()
        T.need(lock_pin(T, before) == stage["inventories"]["candidate"], "Expected exact locked candidate inventory")
        read_payloads(T, O.TARGET, "candidate")
        transaction.prepare(targets)
        T.need(transaction.inventory() == (before, reasons), "Candidate changed during inverse preparation")
        journal.mkdir(mode=0o700)
        intent = inverse_intent(stage, plan, T.pin(T.encoded(reasons)))
        pin = durable_record(T, journal / "intent.json", intent)
        io(T, ("/usr/bin/sync", "-f", journal), seconds=120)
        transaction.commit()
        after, final_reasons = transaction.inventory()
        T.need(lock_pin(T, after) == stage["inventories"]["recovery"] and reasons == final_reasons,
               "Signed payload inverse did not restore the locked predecessor and reasons")
        read_payloads(T, O.TARGET, "recovery")
        output = bytes(transaction.scriptlet_output)
        T.need(not T.HOOK_FAILURE.search(output), "Recovery hook or scriptlet failed")
    return journal, intent, pin, output


def lifecycle(T, O, G, stage, policy, work, start_platform, backend, plan):
    config = {name: work / (name + ".conf") for name in ("bootstrap", "candidate", "recovery")}
    (work / "cache").mkdir()
    for role, path in config.items():
        path.write_text(read_config(None if role == "bootstrap" else role))
    before = install_phase(T, O, stage)
    print("ASAHI629_UPDATER installed four runtime packages", flush=True)
    before_rows = T.canonical_lock(before, 633)
    verify_projected_policy(T, O, policy, before)
    runtime = {"before": check_runtime(T, O.TARGET)}
    payloads = {"before": read_payloads(T, O.TARGET, "before")}
    local = O.TARGET / LOCK
    pre = T.local_database_snapshot(local, count=633)
    print_args = ("--print-format", "TARGET %n %v %h %l")
    options = ("--noconfirm", "--color", "never")
    def pacman(role, *args, **kw):
        return chroot(T, O.TARGET, (PACMAN, "--config", WORK + "/" + role + ".conf", *options, *args), **kw)
    approved = expected_preview(stage, O, "candidate")
    preview_rows(T, approved, pacman("candidate", "-Syup", *print_args, seconds=120).stdout)
    initial_reasons = pacman("bootstrap", "-Qqe").stdout
    initial_files = verify_installed(T, O.TARGET, O.IN / SCOPE / "bootstrap" / UPDATER)
    pending = "".join(f"{name} {versions[0]} -> {versions[1]}\n" for name, versions in sorted(O.REVERSED.items())).encode()
    wrappers(work, pending)
    result, refused = run_user(T, O.TARGET, stage, pending, configured=False, expected=21)
    del result
    T.need(pre == T.local_database_snapshot(local, count=633), "Policy refusal changed the local database")
    original = G.base.initramfs(T, O.TARGET / G.INITRAMFS, G.INITRAMFS_PIN)
    artifacts = {}
    generated = O.WORK / "updater-hooks"
    generated.mkdir(mode=0o700)
    result, updated = run_user(T, O.TARGET, stage, pending, configured=True, expected=0)
    print("ASAHI629_UPDATER installed CLI exited successfully", flush=True)
    T.need(not T.HOOK_FAILURE.search(result.stdout + result.stderr), "Updater hook or transaction failed")
    preserve_scoped_initramfs(T, G, O.TARGET / G.INITRAMFS, original, generated, artifacts, "forward", result.stdout)
    actual = pacman("bootstrap", "-Q").stdout
    T.need(pin_inventory(T, actual, 633) == stage["inventories"]["candidate"], "Exact candidate inventory differs")
    snapshot = T.local_database_snapshot(local, count=633)
    candidate_rows = T.canonical_lock(T.sorted_rows(actual), 633)
    same_unselected(T, pre, snapshot, before_rows, candidate_rows, O.REVERSED)
    payloads["candidate"] = read_payloads(T, O.TARGET, "candidate")
    runtime["candidate"] = check_runtime(T, O.TARGET)
    T.need(T.pin(T.encoded(G.base.platform(T, O.TARGET))) == start_platform, "Protected state changed after update")
    pacman("bootstrap", "-Dk")
    pacman("recovery", "-Sy", seconds=120)
    preview_rows(T, expected_preview(stage, O, "recovery"),
                 pacman("recovery", "-Sp", *print_args, *sorted(O.REVERSED), seconds=120).stdout)
    journal, intent, intent_pin, output = payload_inverse(T, O, backend, stage, work, plan)
    print("ASAHI629_UPDATER signed inverse exited successfully", flush=True)
    preserve_scoped_initramfs(T, G, O.TARGET / G.INITRAMFS, original, generated, artifacts, "rollback", output)
    restored = pacman("bootstrap", "-Q").stdout
    T.need(T.sorted_rows(restored) == before and pacman("bootstrap", "-Qqe").stdout == initial_reasons,
           "Rollback inventory or package installation reasons differ")
    T.need(T.pin(T.encoded(G.base.platform(T, O.TARGET))) == start_platform, "Protected state changed after inverse")
    pacman("bootstrap", "-Dk")
    pacman("bootstrap", "-Qk", *sorted(O.REVERSED))
    T.need(verify_installed(T, O.TARGET, O.IN / SCOPE / "bootstrap" / UPDATER) == initial_files,
           "Packaged updater source drifted across the inverse")
    after = T.local_database_snapshot(local, count=633)
    same_unselected(T, pre, after, before_rows, before_rows, O.REVERSED)
    payloads["recovery"] = read_payloads(T, O.TARGET, "recovery")
    runtime["recovery"] = check_runtime(T, O.TARGET)
    T.need(runtime == {"before": "3.14.7", "candidate": "3.14.8", "recovery": "3.14.7"},
           "AArch64 updater runtime observed unexpected Python versions")
    log = T.read(work / "alpm.log", cap=256 << 10)
    actions = verify_alpm_actions(T, O, log)
    completed = intent | {"phase": "completed", "intent": intent_pin, "alpm_log": T.pin(log),
                          "protected": start_platform, "payloads": payloads["recovery"]}
    complete_pin = durable_record(T, journal / "completed.json", completed)
    io(T, ("/usr/bin/sync", "-f", journal), seconds=120)
    return dict(inventories=stage["inventories"], protected=start_platform, restored=artifacts,
                actions=actions, log=T.pin(log), installed_code=initial_files, payloads=payloads,
                inverse=dict(intent=intent, completed=complete_pin),
                refusal=refused, forward=updated, cli_uid=1000, runtime=runtime,
                boot_session_recovery="NOT RUN")


def run(T, O, G, selected):
    T.need(os.getuid() == os.geteuid() == 0 and os.uname().machine == "aarch64"
           and os.sysconf("SC_PAGE_SIZE") == 16384 and set(os.listdir("/sys/class/net")) == {"lo"},
           "Expected the owned offline 16 KiB Asahi629 guest")
    T.need(selected["kind"] == G.BOOT and
           Path("/proc/cmdline").read_text().split().count("cachy_overlay583_nonce=" + selected["nonce"]) == 1,
           "Missing updater checkpoint boot nonce")
    G.check_mounts(T, O, Path("/proc/self/mountinfo").read_text().splitlines())
    G.check_rtc(T, Path("/sys/class/rtc/rtc0"), int(time.time()))
    backend = G.pinned_module(G.GUEST_CODE / INVERSE_BACKEND, selected["code"][INVERSE_BACKEND])
    digest = selected["updater_media"][SCOPE + MANIFEST]
    media = O.IN / SCOPE
    raw = T.read(media / MANIFEST, digest, cap=64 << 10)
    stage = T.decode(raw)
    T.need(raw == T.encoded(stage) and stage["preview"] == selected["manifest"]
           and stage["authority"] is None and stage["status"] == "PREPARED_UNISSUED"
           and selected["updater_media"] == {SCOPE + name: ref for name, ref in stage["files"].items()} |
           {SCOPE + MANIFEST: digest}, "Boot-selected updater stage differs")
    all_mounts = set(G.target_submounts(O.TARGET))
    T.need(all_mounts == {str(O.TARGET / leaf) for leaf in ("dev", "proc", "run", "sys")},
           "Expected only the standard Asahi target API mounts")
    original = G.base.platform(T, O.TARGET)
    protected = T.pin(T.encoded(original))
    T.need(len(original) == 362, "Expected 362 protected paths at the restored baseline")
    policy = T.decode(T.read(media / "policy/packet.json", stage["files"]["policy/packet.json"], cap=1 << 20))
    T.need(policy["authority"] is None and policy["preview"] == selected["manifest"]
           and T.pin(T.encoded(dict.fromkeys(G.SHOW, original))) == policy["protected_paths"],
           "Exact observed protected baseline differs from the selected test policy")
    work = O.TARGET / WORK.lstrip("/")
    mount = O.TARGET / MEDIA.lstrip("/")
    def retire_trust():
        home = work / "trust"
        if home.is_dir():
            io(T, ("/usr/bin/gpgconf", "--homedir", home, "--kill", "all"))

    with ExitStack() as cleanup:
        work.mkdir(mode=0o755)
        cleanup.callback(shutil.rmtree, work)
        work.chmod(0o755)
        mount.mkdir(mode=0o755)
        cleanup.callback(mount.rmdir)
        mount.chmod(0o755)
        cleanup.callback(retire_trust)
        certificates = authentication(T, O, G, work, media, stage)
        sudo = T.ordinary(O.TARGET / "usr/bin/sudo")
        sudoers = T.ordinary(O.TARGET / "etc/sudoers")
        mode = sudo.lstat()
        T.need(stat.S_ISREG(mode.st_mode) and mode.st_uid == mode.st_gid == 0 and mode.st_mode & stat.S_ISUID
               and not mode.st_mode & 0o022 and os.statvfs(sudo).f_flag & os.ST_NOSUID,
               "Expected the staged target's nosuid sudo binary")
        rule = O.WORK / "updater-sudoers"
        rule.write_bytes(sudo_rule())
        rule.chmod(0o440)
        with ExitStack() as stack:
            bind(T, stack, mount, media)
            bind(T, stack, sudo, sudo, setuid=True)
            bind(T, stack, sudoers, rule)
            chroot(T, O.TARGET, ("/usr/bin/sudo", "-n", "-l", "--", *UPGRADE), user=True)
            chroot(T, O.TARGET, ("/usr/bin/sudo", "-n", "-l", "--", PACMAN, "-R", "python"),
                   user=True, exit_code=1)
            result = lifecycle(T, O, G, stage, policy, work, protected, backend, selected)
        T.need(set(G.target_submounts(O.TARGET)) == all_mounts, "Updater scope did not release the guest bind mounts")
    return dict(kind=KIND, status=PASS, nonce=selected["nonce"], stage=digest, signatures=certificates, **result)
