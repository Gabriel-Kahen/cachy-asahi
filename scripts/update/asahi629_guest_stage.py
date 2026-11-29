#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Stage public TEST-only Asahi629 updater guest input; no launch is issued."""

import argparse
from pathlib import Path
from runpy import run_path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
G = run_path(str(HERE / "asahi629_guest_policy.py"))
P, R, T, A = G["P"], G["R"], G["T"], G["P"]["A"]
need, read, pin, encode = (T[name] for name in ("need", "read", "pin", "encoded"))


def public_certificate(signer, trust, test, env):
    gpg = R["gpg"]
    entries = gpg(trust, env, "--with-colons", "--list-keys", test).splitlines()
    candidates = [entry.split(b":") for entry in entries if entry.startswith(b"pub:")]
    need(len(candidates) == 1 and len(candidates[0]) > 6, "Expected one disposable TEST public key")
    created, expires = (int(candidates[0][index]) for index in (5, 6))
    need(created <= int(time.time()) + 1 <= expires - G["O"]["TRUST_ALLOWANCE"]
         and 0 < expires - created <= 86400, "Disposable TEST certificate lifetime differs")
    certificate = gpg(signer, env, "--export", test)
    need(0 < len(certificate) < 64 << 10, "Invalid disposable public certificate length")
    return dict(fingerprint=test, not_before=created, not_after=expires, certificate=pin(certificate)), certificate


def matches_selected(fresh, report):
    need(fresh["keys"]["alarm"]["fingerprint"] == report["alarm_public_key"]["fingerprint"],
         "Fresh Preview vendor key differs")
    for role, phase in P["ARCHIVE_PHASES"].items():
        for name, row in report["operands"][role].items():
            expected = fresh["packages"][phase][name]
            need(expected == dict(archive=row["archive"]["path"], scope="vendor", signer=row["signer"]),
                 "Fresh Preview package selection differs")
            for key in ("archive", "signature"):
                item = row[key]
                need(fresh["files"][item["path"]] == {field: item[field] for field in ("bytes", "sha256")},
                     "Fresh Preview has different retained maintenance bytes")


def publish(output, sources, stage):
    output.mkdir(mode=0o700)
    try:
        for relative, source in sources.items():
            path = output / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(source, bytes):
                path.write_bytes(source)
            else:
                A["stage_file"](source, stage["files"][relative], path)
        (output / "updater-stage.json").write_bytes(encode(stage))
    except BaseException:
        shutil.rmtree(output)
        raise


def prepare(capture, media, preview, preview_manifest_sha256, protected_state, updater, updater_runtime, output):
    output = T["ordinary"](output)
    need(not output.exists() and output.parent.is_dir()
         and all(not output.is_relative_to(path) for path in (capture, media, preview, updater_runtime, HERE)),
         "Expected a fresh disjoint stage directory")
    policy = G["render"](capture, preview, preview_manifest_sha256, protected_state)
    fresh = T["decode"](read(preview / "manifest.json", policy["preview"], cap=G["O"]["PLAN_LIMIT"]))
    G["O"]["check_current_trust"](SimpleNamespace(need=need), fresh, int(time.time()))
    report = P["audit"](capture / "rollback.lock", media / "forward.lock", media / "rollback.lock",
                        media, updater, updater_runtime)
    matches_selected(fresh, report)
    origin = report["alarm_public_key"]
    vendor = read(preview / origin["file"], {key: origin[key] for key in ("bytes", "sha256")}, cap=64 << 10)
    with TemporaryDirectory(prefix="asahi629-stage-", dir="/tmp") as name:
        work = Path(name)
        env = dict(A["ENV"], HOME=str(work))
        try:
            signer, test, trust = R["make_trust"](work, env, vendor)
            key, certificate = public_certificate(signer, trust, test, env)
            need(test not in {row["fingerprint"] for row in fresh["keys"].values()},
                 "Guest TEST certificate must have a distinct signing identity")
            archives = R["stage_bootstrap"](work, report, updater_runtime, updater, signer, test, env)
            repos = {role: R["stage_repository"](work, role, report, preview, signer, test, env)
                     for role in ("candidate", "recovery")}
            for body in (*repos.values(), work / "bootstrap" / R["UPDATER_FILE"]):
                R["verify_test_signature"](body, trust, env, test)
            data = {"keys/alarm.gpg": vendor, "keys/updater-test.gpg": certificate,
                    "policy/packet.json": encode(policy)}
            data.update({f"policy/{label}.json": encode(policy[label]) for label in ("policy", "pre", "post")})
            staged_archives = list(archives)
            for role in repos:
                staged_archives.extend(work / role / Path(row["archive"]["path"]).name
                                       for row in report["operands"][role].values())
            bodies = [part for archive in staged_archives for part in (archive, Path(str(archive) + ".sig"))]
            bodies += [work / role / f"{role}.db{suffix}" for role in repos for suffix in ("", ".sig")]
            data.update({str(path.relative_to(work)): path for path in bodies})
            files = {path: pin(source) if isinstance(source, bytes)
                     else read(source, cap=64 << 20, collect=False) for path, source in data.items()}
            result = dict(kind="ASAHI629_UPDATER_PUBLIC_GUEST_STAGE_V1", status="PREPARED_UNISSUED",
                          authority=None, execution="NOT RUN", preview=policy["preview"], test=key,
                          inventories=report["updater_runtime_projection"]["inventories"], files=files)
            publish(output, data, result)
            return result
        finally:
            for home in (work / "sign", work / "trust"):
                if home.is_dir():
                    subprocess.run(["/usr/bin/gpgconf", "--homedir", home, "--kill", "all"],
                                   env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("capture", "media", "preview", "protected-state", "updater", "updater-runtime", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--preview-manifest-sha256", required=True)
    try:
        result = prepare(**vars(parser.parse_args()))
    except (KeyError, OSError, ValueError, R["R"]["Error"], subprocess.SubprocessError) as error:
        sys.exit(f"Asahi629 guest staging refused: {error}")
    sys.stdout.buffer.write(encode(result))


if __name__ == "__main__":
    main()
