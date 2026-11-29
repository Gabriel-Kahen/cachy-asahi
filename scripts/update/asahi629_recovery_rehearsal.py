#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Rehearse signed Asahi629 update and recovery using a disposable ALPM database."""

import argparse
import os
from pathlib import Path
import re
from runpy import run_path
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory


SCRIPTS = Path(__file__).resolve().parents[1]
P = run_path(str(SCRIPTS / "update/asahi629_preflight.py"))
R = run_path(str(SCRIPTS / "release/release.py"))
T, A = P["T"], P["A"]
need, read, pin = T["need"], T["read"], T["pin"]
CAPTURE = dict(bytes=415401, sha256="a2e09dbcc10e108793f7ea6a5e334bff27136e9af08015ecbace06c46b39d94c")
DB = Path("var/lib/pacman")
UPDATER_FILE = "cachy-asahi-update-4.4.2-3-aarch64.pkg.tar.xz"
TEST_UID = "Cachy-Asahi private ALPM database rehearsal TEST"
TRUST_CONFIG = "no-auto-key-retrieve\nno-auto-key-import\nauto-key-locate clear\n"


def command(argv, env, *, body=None, expected_error=None):
    result = subprocess.run(argv, env=env, input=body, capture_output=True, timeout=120)
    if expected_error is None:
        need(result.returncode == 0, f"{argv[0]} failed: " + result.stderr.decode(errors="replace")[-3000:])
    else:
        need(result.returncode == 1 and expected_error in result.stderr.lower(),
             f"{argv[0]} did not refuse as expected: " + result.stderr.decode(errors="replace")[-3000:])
    return result


def gpg(home, env, *args, body=None):
    return command(["/usr/bin/gpg", "--batch", "--no-options", "--homedir", home,
                    "--no-auto-key-retrieve", "--no-auto-key-import", "--auto-key-locate", "clear", *args],
                   env, body=body).stdout


def fingerprints(records):
    rows = [line.split(b":") for line in records.splitlines()]
    primary = []
    for index, row in enumerate(rows):
        if row[0] == b"pub":
            need(index + 1 < len(rows) and rows[index + 1][0] == b"fpr"
                 and len(rows[index + 1]) > 9 and re.fullmatch(rb"[0-9A-F]{40}", rows[index + 1][9]),
                 "Unexpected GnuPG primary fingerprint")
            primary.append(rows[index + 1][9].decode("ascii"))
    return primary


def make_trust(work, env, vendor):
    signer, trust = work / "sign", work / "trust"
    for folder in (signer, trust):
        folder.mkdir(mode=0o700)
        (folder / "gpg.conf").write_text(TRUST_CONFIG, encoding="ascii")
    gpg(signer, env, "--pinentry-mode", "loopback", "--passphrase", "",
        "--quick-generate-key", TEST_UID, "ed25519", "sign", "1d")
    test_keys = fingerprints(gpg(signer, env, "--with-colons", "--list-keys"))
    need(len(test_keys) == 1 and A["FINGERPRINT"] not in test_keys, "Expected fresh isolated TEST signer")
    test = test_keys[0]
    gpg(trust, env, "--import", body=vendor)
    gpg(trust, env, "--import", body=gpg(signer, env, "--export", test))
    need(set(fingerprints(gpg(trust, env, "--with-colons", "--list-keys"))) == {test, A["FINGERPRINT"]},
         "Unexpected detached-signature trust roots")
    secrets = gpg(trust, env, "--with-colons", "--list-secret-keys").splitlines()
    need(not any(line.startswith((b"sec:", b"ssb:")) for line in secrets), "Private key in verification home")
    gpg(trust, env, "--import-ownertrust", body=f"{test}:6:\n{A['FINGERPRINT']}:6:\n".encode("ascii"))
    return signer, test, trust


def copy_pair(source, target, name, row):
    for suffix, field in (("", "archive"), (".sig", "signature")):
        item = row[field]
        A["stage_file"](source / (name + suffix), {key: item[key] for key in ("bytes", "sha256")},
                        target / (name + suffix))
    return target / name


def stage_bootstrap(work, report, runtime, updater, signer, test, env):
    boot = work / "bootstrap"
    boot.mkdir()
    packages = report["updater_runtime_projection"]["packages"]
    archives = [copy_pair(runtime, boot, row["archive"]["filename"], row)
                for name, row in packages.items() if name != P["UPDATER_NAME"]]
    archive = boot / UPDATER_FILE
    A["stage_file"](updater, P["UPDATER"], archive)
    gpg(signer, env, "--local-user", test, "--output", str(archive) + ".sig", "--detach-sign", archive)
    return sorted([*archives, archive])


def stage_repository(work, role, report, media, signer, test, env):
    target = work / role
    target.mkdir()
    packages = []
    for name, row in report["operands"][role].items():
        source = media / Path(row["archive"]["path"]).parent
        archive = copy_pair(source, target, Path(row["archive"]["path"]).name, row)
        package = R["pkginfo"](archive)
        need((package["name"], package["version"], package["arch"]) == (name, row["version"], "aarch64"),
             "Selected archive identity differs")
        packages.append(dict(package, filename=archive.name, size=row["archive"]["bytes"], sha256=row["archive"]["sha256"]))
    db = target / f"{role}.db.tar.gz"
    R["add_database"](db, [target / item["filename"] for item in packages], test, dict(env, GNUPGHOME=str(signer)))
    R["database_check"](target, role, packages)
    publish_database(target, role, db)
    return db


def publish_database(target, role, db):
    # The fetch path is an ordinary file on this private media.
    for suffix in ("", ".sig"):
        alias = target / (f"{role}.db" + suffix)
        if alias.is_symlink():
            alias.unlink()
        source = Path(str(db) + suffix)
        body = read(source, cap=128 << 10, allowed_links=(1, 2))
        if alias.exists():
            need(alias.read_bytes() == body, "Generated repository alias differs")
            alias.unlink()
        alias.write_bytes(body)


def stage_bad_package(work, report, signer, test, env):
    role = "bad-package"
    target = work / role
    target.mkdir()
    row = report["operands"]["candidate"]["python"]["archive"]
    candidate = work / "candidate" / Path(row["path"]).name
    archive = target / candidate.name
    A["stage_file"](candidate, {key: row[key] for key in ("bytes", "sha256")}, archive)
    inverse = report["operands"]["recovery"]["python"]["signature"]
    old_sig = work / "recovery" / Path(inverse["path"]).name
    A["stage_file"](old_sig, {key: inverse[key] for key in ("bytes", "sha256")},
                    Path(str(archive) + ".sig"))
    db = target / f"{role}.db.tar.gz"
    R["add_database"](db, [archive], test, dict(env, GNUPGHOME=str(signer)))
    publish_database(target, role, db)
    return db


def verify_test_signature(body, trust, env, signer):
    status = gpg(trust, env, "--status-fd", "1", "--verify", str(body) + ".sig", body)
    accepted = [line.split() for line in status.splitlines() if line.startswith(b"[GNUPG:] VALIDSIG ")]
    need(len(accepted) == 1 and len(accepted[0]) == 12
         and accepted[0][2] == accepted[0][-1] == signer.encode("ascii"),
         "Unexpected TEST signing identity")


def copy_capture(capture, target, expected):
    capture = T["ordinary"](capture)
    raw = read(capture / "manifest.json", CAPTURE, cap=1 << 20)
    manifest = T["decode"](raw)
    need(manifest["kind"] == "ASAHI629_ALPM_LOCAL_CAPTURE_PENDING_V1"
         and manifest["packages"] == 629 and manifest["lock"] == expected,
         "Expected the exact stopped Asahi629 ALPM capture")
    read(capture / "rollback.lock", expected, cap=64 << 10)
    source = capture / "local"
    before = T["local_database_snapshot"](source, count=629)
    need(T["decode"](before) == manifest["files"], "Captured ALPM database body differs")
    target.mkdir(parents=True)
    for relative, item in manifest["files"].items():
        destination = target / relative
        destination.parent.mkdir(exist_ok=True)
        destination.write_bytes(read(source / relative, item, cap=8 << 20))
    need(T["local_database_snapshot"](target, count=629) == before, "Copied ALPM database differs")
    return before


def config(work, trust, role=None):
    path = work / ((role or "bootstrap") + ".conf")
    content = ("[options]\nArchitecture = aarch64\nSigLevel = Required TrustedOnly\n"
               f"LocalFileSigLevel = Required TrustedOnly\nGPGDir = {trust}\n")
    if role is not None:
        content += f"[{role}]\nSigLevel = Required TrustedOnly\nServer = file://{work / role}\n"
    path.write_text(content, encoding="ascii")
    return path


def pacman(work, env, path, *args, expected_error=None):
    root = work / "root"
    return command(["/usr/bin/pacman", "--root", root, "--dbpath", root / DB,
                    "--cachedir", work / "cache", "--logfile", work / "pacman.log", "--config", path,
                    "--noconfirm", "--color", "never", *args], env, expected_error=expected_error)


def query(work, env, conf, *args):
    result = pacman(work, env, conf, *args)
    return b"".join(sorted(result.stdout.splitlines(keepends=True)))


def unchanged_rows(previous, current, old, new, touched):
    prior, after = T["decode"](previous), T["decode"](current)
    for state, rows in ((prior, old), (after, new)):
        need({Path(member).parts[0] for member in state} ==
             {"ALPM_DB_VERSION"} | {f"{name}-{version}" for name, version in rows.items()},
             "Local ALPM directory identities differ")
    def preserved(state, rows):
        skipped = {f"{name}-{version}" for name, version in rows.items() if name in touched}
        return {member: item for member, item in state.items() if Path(member).parts[0] not in skipped}
    need(preserved(prior, old) == preserved(after, new), "An unrelated local ALPM record changed")


def check_namespace(root):
    for path in (root, root / "var", root / "var/lib"):
        expected = {"var"} if path == root else {"lib"} if path == root / "var" else {"pacman"}
        need({entry.name for entry in path.iterdir()} == expected, "Database-only target acquired payload files")
    need({node.name for node in (root / DB).iterdir()} <= {"local", "sync"},
         "Unexpected private database entry or leftover lock")


def run_rehearsal(capture, media, updater, updater_runtime, work):
    need(socket.if_nameindex() == [(1, "lo")], "Use a private network namespace with only loopback")
    uid_map = Path("/proc/self/uid_map").read_text().split()
    need(os.getuid() == 0 and len(uid_map) == 3 and uid_map[0] == "0" and uid_map[2] == "1"
         and int(uid_map[1]) > 0, "Use a private user namespace mapped from an unprivileged account")
    media, updater_runtime = T["ordinary"](media), T["ordinary"](updater_runtime)
    work = T["ordinary"](work)
    env = dict(A["ENV"], HOME=str(work))
    capture = T["ordinary"](capture)
    report = P["audit"](capture / "rollback.lock", media / "forward.lock", media / "rollback.lock",
                        media, updater, updater_runtime)
    source = report["alarm_public_key"]
    vendor_key = read(media / source["file"], {key: source[key] for key in ("bytes", "sha256")}, cap=64 << 10)
    try:
        signer, test, trust = make_trust(work, env, vendor_key)
        return transactions(capture, media, updater, updater_runtime, work, report, signer, test, trust, env)
    finally:
        for home in (work / "sign", work / "trust"):
            if home.is_dir():
                subprocess.run(["/usr/bin/gpgconf", "--homedir", home, "--kill", "all"],
                               env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True)


def transactions(capture, media, updater, runtime, work, report, signer, test, trust, env):
    local = work / "root" / DB / "local"
    baseline_pin = {key: report["inventories"]["before"][key] for key in ("bytes", "sha256")}
    baseline = copy_capture(capture, local, baseline_pin)
    conf = config(work, trust)
    work.joinpath("cache").mkdir()
    original_lock = query(work, env, conf, "-Q")
    original_rows = T["canonical_lock"](original_lock, 629)
    need(pin(original_lock) == baseline_pin, "Observed starting package inventory differs")
    archives = stage_bootstrap(work, report, runtime, updater, signer, test, env)
    names = set(report["updater_runtime_projection"]["packages"])
    updates = set(report["operands"]["candidate"])
    wanted = report["updater_runtime_projection"]["inventories"]
    repos = {role: stage_repository(work, role, report, media, signer, test, env)
             for role in ("candidate", "recovery")}
    for body in [work / "bootstrap" / UPDATER_FILE, *repos.values()]:
        verify_test_signature(body, trust, env, test)

    with TemporaryDirectory(prefix="unsigned-", dir=work) as unsigned:
        unsigned_archive = Path(unsigned) / UPDATER_FILE
        shutil.copyfile(work / "bootstrap" / UPDATER_FILE, unsigned_archive)
        pacman(work, env, conf, "-U", "--dbonly", "--noscriptlet", unsigned_archive,
               expected_error=b"missing required signature")
        need(T["local_database_snapshot"](local, count=629) == baseline,
             "Unsigned updater refusal changed the local database")

    pacman(work, env, conf, "-U", "--dbonly", "--noscriptlet", *archives)
    bootstrap = T["local_database_snapshot"](local, count=633)
    before_lock = query(work, env, conf, "-Q")
    before = T["canonical_lock"](before_lock, 633)
    need(dict(pin(before_lock), packages=633) == wanted["before"], "Exact 633-row bootstrap not observed")
    unchanged_rows(baseline, bootstrap, original_rows, before, names)
    reasons = query(work, env, conf, "-Qqe")

    forward = config(work, trust, "candidate")
    candidate_sig = work / "candidate/candidate.db.sig"
    upstream = read(candidate_sig, cap=64 << 10)
    other = read(work / "recovery/recovery.db.sig", cap=64 << 10)
    candidate_sig.write_bytes(other)
    pacman(work, env, forward, "-Syy", expected_error=b"invalid or corrupted database")
    candidate_sig.write_bytes(upstream)
    need(T["local_database_snapshot"](local, count=633) == bootstrap,
         "Exchanged database signature refusal changed the local database")

    bad_db = stage_bad_package(work, report, signer, test, env)
    verify_test_signature(bad_db, trust, env, test)
    bad_conf = config(work, trust, "bad-package")
    pacman(work, env, bad_conf, "-Syy")
    pacman(work, env, bad_conf, "-S", "--dbonly", "--noscriptlet", "python",
           expected_error=b"invalid or corrupted package")
    need(T["local_database_snapshot"](local, count=633) == bootstrap,
         "Package signature refusal changed the local database")
    # Start the good forward transaction with its own fresh archive cache.
    (work / "cache").rename(work / "bad-cache")
    (work / "cache").mkdir()

    pacman(work, env, forward, "-Syy")
    checkpoint = apply_phase(work, local, conf, forward, env, "candidate", wanted, report,
                             before, bootstrap, updates, reasons, "-Su")
    reverse = config(work, trust, "recovery")
    pacman(work, env, reverse, "-Syy")
    restored = apply_phase(work, local, conf, reverse, env, "recovery", wanted, report,
                           *checkpoint, updates, reasons, "-S", *sorted(updates))
    unchanged_rows(bootstrap, restored[1], before, restored[0], updates)
    need(T["local_database_snapshot"](capture / "local", count=629) == baseline,
         "Retained source database changed during rehearsal")
    check_namespace(work / "root")
    log = read(work / "pacman.log", cap=64 << 10)
    for suffix in (b"transaction started", b"transaction completed"):
        need(sum(line.endswith(b"[ALPM] " + suffix) for line in log.splitlines()) == 3,
             "Expected exactly three completed database-only transactions")
    return dict(kind="ASAHI629_UPDATER_DB_ONLY_REHEARSAL_V1", status="PASS_DATABASE_ONLY",
                authority=None, source=CAPTURE, signer=test, baseline=baseline_pin,
                tools={name: read(Path("/usr/bin") / name, cap=16 << 20, collect=False)
                       for name in ("pacman", "repo-add", "gpg")},
                inventories=wanted, databases=dict(before=pin(bootstrap), candidate=pin(checkpoint[1]),
                                                  recovery=pin(restored[1])),
                repositories={role: dict(database=read(db, cap=128 << 10, collect=False),
                                         signature=read(Path(str(db) + ".sig"), cap=64 << 10, collect=False))
                              for role, db in repos.items()},
                exact_targets=sorted(updates), explicit_names=pin(reasons), unchanged_other_rows=630,
                controls=["unsigned-updater-refused", "exchanged-database-signature-refused",
                          "signed-repository-with-wrong-package-signature-refused"],
                pacman_log=pin(log), payload_transactions=0, installed_updater="NOT RUN",
                boot_session_recovery="NOT RUN")


def apply_phase(work, local, conf, phase_conf, env, role, wanted, report, old, snapshot, touched, reasons, *args):
    target = b"".join(f"{name} {row['version']}\n".encode("ascii")
                      for name, row in sorted(report["operands"][role].items()))
    need(query(work, env, phase_conf, *args, "--print", "--print-format", "%n %v") == target,
         "Prepared repository targets differ from the three exact package versions")
    pacman(work, env, phase_conf, *args, "--dbonly", "--noscriptlet")
    after_lock = query(work, env, conf, "-Q")
    need(dict(pin(after_lock), packages=633) == wanted[role], "Observed repository inventory differs")
    after = T["canonical_lock"](after_lock, 633)
    observed = T["local_database_snapshot"](local, count=633)
    unchanged_rows(snapshot, observed, old, after, touched)
    need(query(work, env, conf, "-Qqe") == reasons, "ALPM changed an install reason")
    return after, observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("capture", "media", "updater", "updater-runtime"):
        parser.add_argument("--" + name, type=Path, required=True)
    os.umask(0o077)
    try:
        with TemporaryDirectory(prefix="asahi629-db-", dir="/tmp") as folder:
            result = run_rehearsal(**vars(parser.parse_args()), work=Path(folder))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, R["Error"]) as error:
        sys.exit(f"Asahi629 database-only rehearsal refused: {error}")
    sys.stdout.buffer.write(T["encoded"](result))


if __name__ == "__main__":
    main()
