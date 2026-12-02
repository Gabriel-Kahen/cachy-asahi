# SPDX-License-Identifier: MIT
"""Run signed interpreter replacements from the inherited Asahi629 rollback seam."""

import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import time


SCOPE = "interpreters/"
CODE = Path("/trial-code") / "interpreters"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
POLICY = b"[options]\nArchitecture = aarch64\nSigLevel = Required TrustedOnly\nLocalFileSigLevel = Required TrustedOnly\n"
SOURCES = {"guest_entry.py", "inputs.py", "lifecycle.py", "alpm_base.py", "perl_probe.pl", "python_probe.py"}


def call(argv, *, env=ENV, data=None, timeout=40):
    stdio = subprocess.DEVNULL if data is None else subprocess.PIPE
    with subprocess.Popen(argv, env=env, stdin=stdio, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as process:
        try:
            stdout, stderr = process.communicate(input=data, timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate(timeout=5)
            raise
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            pass
        else:
            os.killpg(process.pid, signal.SIGKILL)
            raise ValueError("Unexpected descendant remained after " + argv[0])
    if process.returncode or max(len(stdout), len(stderr)) > 128 << 10:
        raise ValueError(f"Guest command failed ({process.returncode}): {argv[0]}: "
                         + stderr[-640:].decode("utf-8", errors="replace"))
    return stdout


def gpg(home, *argv, data=None):
    return call(["/usr/bin/gpg", "--batch", "--no-options", "--no-auto-key-retrieve",
                 "--no-autostart", "--homedir", str(home), *argv], data=data)


def authenticate(T, O, G, I, plan, review, paths):
    homes = G.trust_homes(O)
    keys = plan["media"]["keys"]
    fingerprint = review["fingerprint"]
    T.need(keys["alarm"]["fingerprint"] == I.ALARM
           and fingerprint not in O.HISTORICAL_TEST | {row["fingerprint"] for row in keys.values()}
           and T.read(O.WORK / "pacman.conf", cap=4096) == POLICY, "Distinct TEST and Required TrustedOnly required")
    for scope, home in homes.items():
        info = T.ordinary(home).lstat()
        T.need(stat.S_ISDIR(info.st_mode) and info.st_dev == O.WORK.stat().st_dev
               and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, 0, 0o700)
               and not any((home / config).exists() for config in ("gpg.conf", "gpg-agent.conf", "common.conf")),
               "Expected disposable scoped keyring")
        G.verify_key_listing(T, keys, scope, gpg(home, "--with-colons", "--fingerprint", "--list-keys"))
        G.public_only(T, gpg(home, "--with-colons", "--list-secret-keys"))
    certificate = T.read(O.IN / SCOPE / I.CERT, review["certificate"], cap=64 << 10)
    window = {key: review[key] for key in ("not_before", "not_after")}
    for scope in ("project-test", "pacman"):
        home = homes[scope]
        raw = gpg(home, "--with-colons", "--fingerprint", "--import-options", "show-only", "--dry-run", "--import",
                  data=certificate)
        T.need(G.key_listing(T, raw) == {fingerprint: window}
               and not any(row.startswith((b"sec:", b"ssb:")) for row in raw.splitlines()),
               "Exact short-lived TEST public certificate required")
        gpg(home, "--import", data=certificate)
        enrolled = {row["fingerprint"] for row in keys.values() if scope == "pacman" or row["scope"] == scope}
        actual = G.key_listing(T, gpg(home, "--with-colons", "--fingerprint", "--list-keys"))
        T.need(set(actual) == enrolled | {fingerprint} and actual[fingerprint] == window,
               "Unexpected enrolled TEST trust")
        G.public_only(T, gpg(home, "--with-colons", "--list-secret-keys"))
    gpg(homes["pacman"], "--import-ownertrust", data=(fingerprint + ":6:\n").encode("ascii"))
    ownertrust = gpg(homes["pacman"], "--export-ownertrust").decode("ascii").splitlines()
    wanted = {row["fingerprint"] + ":6:" for row in keys.values()} | {fingerprint + ":6:"}
    T.need(set(line for line in ownertrust if line and not line.startswith("#")) == wanted,
           "Wrong scoped ALPM ownertrust")
    signatures = {}
    for label, path in paths.items():
        project = label in I.PROJECT
        home = homes["project-test" if project else "vendor"]
        raw = gpg(home, "--status-fd", "1", "--verify", "--", str(path) + ".sig", str(path))
        now = int(time.time())
        verified = G.test_signature(T, raw, review, now) if project else G.signature(T, raw, I.ALARM)
        signatures[label] = dict(proof=verified, status=raw.decode("utf-8"), observed_at=now)
    return dict(fingerprint=fingerprint, signatures=signatures)


def inventory_and_reasons(T, A, tx, keyring, log):
    with tx.opened(A, keyring, log) as alpm:
        lock = alpm.inventory()
        entries = alpm._db_get_pkgcache(alpm._get_localdb(alpm.handle))
        reasons = {}
        while entries:
            name, _ = alpm.identity(entries.contents.data)
            T.need(name not in reasons and len(reasons) < 1024, "Unexpected complete reason list")
            reasons[name] = alpm._pkg_get_reason(entries.contents.data)
            entries = entries.contents.next
    T.need(set(reasons.values()) <= {0, 1}, "Unknown ALPM install reason")
    return lock, reasons


def init_runtime(T, O, I, plan, relative):
    target = O.TARGET
    parent = T.ordinary(target / relative.parent)
    T.need(parent.is_dir() and parent.stat().st_dev == target.stat().st_dev and not os.path.lexists(target / relative),
           "Expected fresh executable scratch in the disposable target")
    for leaf in ("passwd", "group"):
        rows = T.read(target / "etc" / leaf, cap=64 << 10).decode("ascii").splitlines()
        T.need(all(len(row.split(":")) >= 3 and row.split(":")[2] != str(I.UID) for row in rows if row),
               "Ordinary probe numeric identity already exists")
    staged = {lane: T.read(CODE / leaf, plan["code"][SCOPE + leaf], cap=128 << 10)
              for lane, leaf in I.PROBES.items()}
    root = target / relative
    root.mkdir(mode=0o755)
    try:
        root.chmod(0o755)
        for lane, leaf in I.PROBES.items():
            code = root / leaf
            with code.open("xb") as output:
                output.write(staged[lane])
            code.chmod(0o444)
            work = root / lane
            work.mkdir(mode=0o700)
            os.chown(work, I.UID, I.UID)
    except BaseException:
        shutil.rmtree(root)
        raise


def run_probe(T, O, I, relative, lane, phase):
    interpreter = ["/usr/bin/perl"] if lane == "perl" else ["/usr/bin/python3", "-I", "-B"]
    path = Path("/") / relative
    work = str(path / lane)
    env = ENV | {"HOME": work, "TMPDIR": work, "USER": "asahi629-probe", "LOGNAME": "asahi629-probe"}
    raw = call(["/usr/bin/chroot", f"--userspec={I.UID}:{I.UID}", f"--groups={I.UID}", str(O.TARGET),
                *interpreter, str(path / I.PROBES[lane]), phase, work], env=env, timeout=150)
    T.need(len(raw) <= 24 << 10 and raw.count(b"\n") == 1, "Expected one bounded consumer JSON line")
    report = T.decode(raw)
    runtime = ("5.42.3" if lane == "perl" else "3.14.8") if phase == "candidate" else (
        "5.42.2" if lane == "perl" else "3.14.7")
    T.need(report["phase"] == phase and report["uid"] == report["gid"] == I.UID
           and report["version" if lane == "perl" else "python"] == runtime,
           "Wrong consumer checkpoint identity")
    return report


def lane_callbacks(T, O, G, I, A, tx, plan, lane, relative, paths, review, baseline):
    target = O.TARGET
    keyring = G.trust_homes(O)["pacman"]
    log = O.WORK / (lane + "-interpreters.alpm.log")
    candidate = I.project(T, baseline, lane)
    original = I.versions(I.INVERSE[lane])
    forward = I.versions(I.FORWARD[lane])
    baseline_read, baseline_reasons = inventory_and_reasons(T, A, tx, keyring, log)
    T.need(baseline_read == baseline and T.pin(T.encoded(baseline_reasons)) == I.REASONS,
           "Complete Asahi629 baseline rows and install reasons required")
    projected_reasons = baseline_reasons | dict.fromkeys(forward, 1)

    def observe(phase):
        replacement = phase == "candidate"
        expected = candidate if replacement else baseline
        reasons = projected_reasons if replacement else baseline_reasons
        raw, actual_reasons = inventory_and_reasons(T, A, tx, keyring, log)
        T.need(raw == expected and actual_reasons == reasons, "Installed inventory or reason differs: " + phase)
        protected = G.base.platform(T, target)
        T.need(len(protected) == 362 and T.pin(T.encoded(protected)) == I.PROTECTED,
               "The 362 protected boot/mount entries differ")
        labels = I.FORWARD[lane] if replacement else I.INVERSE[lane]
        payloads = {}
        for label in labels:
            for leaf, pin in I.OPERANDS[label]["payloads"].items():
                payloads[leaf] = T.read(target / leaf, pin, cap=pin["bytes"], collect=False)
        if lane == "perl":
            absent_paths = I.PERL_VENDOR_PATHS if replacement else I.PERL_ALIASES
            T.need(all(not os.path.lexists(target / leaf) for leaf in absent_paths),
                   "Unexpected retained Perl hook, profile, or command alias")
            if replacement:
                T.need(all(os.readlink(target / leaf) == "core_perl/" + Path(leaf).name
                           for leaf in I.PERL_ALIASES), "Wrong candidate Perl command alias")
        if not replacement:
            T.need(all(not os.path.lexists(target / leaf) for label in I.REMOVE[lane]
                       for leaf in I.OPERANDS[label]["payloads"]), "Transient Tcl or Tk payload remains")
        return dict(lock=T.pin(raw), protected=I.PROTECTED, entries=len(protected), payloads=payloads,
                    reasons={name: actual_reasons[name] for name in I.versions(labels)})

    def swap(direction, mark_commit):
        G.current_test(T, review, int(time.time()))
        reverse = direction == "inverse"
        labels = I.INVERSE[lane] if reverse else I.FORWARD[lane]
        add = original if reverse else forward
        remove = I.versions(I.REMOVE[lane]) if reverse else {}
        archives = {I.OPERANDS[label]["name"]: paths[label] for label in labels}
        result, reasons = inventory_and_reasons(T, A, tx, keyring, log)
        T.need((result, reasons) == ((candidate, projected_reasons) if reverse else (baseline, baseline_reasons)),
               "Complete inventory or reason changed before prepare")
        tx.apply(A, keyring, log, candidate if reverse else baseline, forward if reverse else original,
                 add, remove, archives, mark_commit)

    def read_log():
        return T.read(log, cap=48 << 10).decode("ascii") if log.exists() else ""

    return observe, lambda phase: run_probe(T, O, I, relative, lane, phase), swap, read_log


def run(T, O, G, selected):
    nonce = selected["nonce"]
    T.need(os.getuid() == os.geteuid() == 0 and os.uname().machine == "aarch64"
           and os.sysconf("SC_PAGE_SIZE") == 16384 and set(os.listdir("/sys/class/net")) == {"lo"},
           "Expected offline AArch64 16 KiB guest")
    mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    G.check_mounts(T, O, mounts)
    target_mount, = (row.split()[5] for row in mounts if row.split()[4] == str(O.TARGET))
    T.need("noexec" not in target_mount.split(","), "Executable ordinary-user probe scratch required")
    T.need(set(G.target_submounts(O.TARGET)) == {str(O.TARGET / name) for name in ("dev", "proc", "run", "sys")}
           and Path("/proc/cmdline").read_text().split().count("cachy_overlay583_nonce=" + nonce) == 1,
           "Exact owned guest nonce and target mounts required")
    pins = selected["code"]
    T.need({leaf for leaf in pins if leaf.startswith(SCOPE)} == {SCOPE + leaf for leaf in SOURCES},
           "Wrong interpreter guest code namespace")
    I, tx, A = [G.pinned_module(CODE / leaf, pins[SCOPE + leaf])
                for leaf in ("inputs.py", "lifecycle.py", "alpm_base.py")]
    review = I.review(T, selected["interpreter_review"])
    T.need(selected["interpreter_media"] == I.media(review), "Exact scoped interpreter input pins required")
    paths = {label: O.IN / SCOPE / spec["filename"] for label, spec in I.OPERANDS.items()}
    G.check_rtc(T, Path("/sys/class/rtc/rtc0"), int(time.time()))
    G.current_test(T, review, int(time.time()), remaining=900)
    report = dict(kind=I.KIND, nonce=nonce, status=I.HOLD, trust={}, cleanup={}, lanes={})
    relative = Path("var/tmp") / ("interpreters-" + nonce)
    root = O.TARGET / relative
    created = False
    try:
        report["trust"] = authenticate(T, O, G, I, selected, review, paths)
        baseline = T.read(O.IN / "rollback.lock", I.LOCKS["baseline"], cap=64 << 10)
        init_runtime(T, O, I, selected, relative)
        created = True
        for lane in ("perl", "python"):
            report["lanes"][lane] = {}
            callbacks = lane_callbacks(T, O, G, I, A, tx, selected, lane, relative, paths, review, baseline)
            T.need(tx.run_lane(I, lane, *callbacks, report["lanes"][lane]), "Interpreter checkpoint held: " + lane)
        report["status"] = I.PASS
    except Exception as error:
        report["error"] = str(error)[:640]
    finally:
        if created:
            try:
                T.need(shutil.rmtree.avoids_symlink_attacks, "Safe scoped temporary cleanup unavailable")
                shutil.rmtree(root)
            except (OSError, ValueError) as error:
                report["error"] = str(error)[:640]
        report["cleanup"] = dict(runtime_removed=not os.path.lexists(root),
                                 db_lock_absent=not os.path.lexists(O.TARGET / "var/lib/pacman/db.lck"))
        if not all(report["cleanup"].values()) or "error" in report:
            report["status"] = I.HOLD
    T.need(len(T.encoded(report)) <= 92 << 10, "Interpreter checkpoint exceeded the result envelope")
    return report
