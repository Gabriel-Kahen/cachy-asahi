# SPDX-License-Identifier: MIT
"""Seal the interpreter checkpoint over the retained Asahi629 plan without issuing it."""

import argparse
from itertools import islice
from pathlib import Path
from runpy import run_path
import shutil
import subprocess
import tempfile
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
JBIG = HERE.parent / "jbig_tiff_asahi629"
S = SimpleNamespace(**run_path(str(JBIG / "stage.py")))
I = SimpleNamespace(**run_path(str(HERE / "inputs.py")))
CAP = S.CAP
PLAN = "plan.json"
STAGE = "stage.UNISSUED.json"
EXPORT = "export-plan.UNISSUED.json"
KIND = "ASAHI629_INTERPRETERS_STAGE_UNISSUED_V1"
CODE = {leaf: HERE / leaf for leaf in ("guest_entry.py", "inputs.py", "lifecycle.py",
                                     "perl_probe.pl", "python_probe.py")}
CODE["alpm_base.py"] = JBIG / "transaction.py"
ALPM_SOURCE = {"bytes": 14831, "sha256": "995cf8bf875937678281360cfa796fd27799a290104d9c70fdc7b989a306eecb"}
CAPTURE_MANIFEST = {"bytes": 415401, "sha256": "a2e09dbcc10e108793f7ea6a5e334bff27136e9af08015ecbace06c46b39d94c"}
REVIEW = "interpreter-test-review.json"


def legacy():
    return S.legacy()


def extend(T, worker, operands, media):
    insert = b'''
            phase = "interpreter-checkpoint"
            try:
                entry_path = "interpreters/guest_entry.py"
                entry = pinned_module(GUEST_CODE / entry_path, selected["code"][entry_path])
                interpreter_checkpoint = entry.run(T, O, sys.modules[__name__], selected)
            except Exception as error:
                interpreter_checkpoint = dict(kind="ASAHI629_INTERPRETERS_CHECKPOINT_V1", nonce=selected["nonce"],
                                              status="HOLD_ASAHI629_INTERPRETERS", error=str(error)[:640])
            T.need(interpreter_checkpoint["status"] == "PASS_ASAHI629_INTERPRETERS",
                   "Interpreter checkpoint held")
'''
    replace = lambda body, old, new: S.replace_once(T, body, old, new)
    worker = replace(worker, b'                query(stage)\n        phase = "seal"\n',
                     b'                query(stage)\n' + insert + b'        phase = "seal"\n')
    worker = replace(worker, b'    commands = command_plan(O, manifest)\n',
                     b'    interpreter_checkpoint = None\n    commands = command_plan(O, manifest)\n')
    worker = replace(worker, b'O.rehash(T, O.IN, manifest, observed=observed)',
                     b'O.rehash(T, O.IN, manifest, observed=observed, extra=selected["interpreter_media"])')
    output = b'    (evidence / "result.json").write_bytes(T.encoded(result))\n'
    worker = replace(worker, output, b'    result["interpreter_checkpoint"] = interpreter_checkpoint\n' + output)
    operands = replace(operands, b'def rehash(T, root, value, observed=None):',
                       b'def rehash(T, root, value, observed=None, *, extra=None):')
    sizes = {name: ref["bytes"] for name, ref in sorted(media.items())}
    extra = f'''    if extra is not None:
        sizes = {sizes!r}
        T.need(type(extra) is dict and extra.keys() == sizes.keys() and not files.keys() & extra.keys()
               and all(valid_pin(T, ref, sizes[name]) and ref["bytes"] == sizes[name]
                       for name, ref in extra.items()), "Exact scoped interpreter media required")
        files |= extra
'''.encode("ascii")
    seam = b'    directories = {str(parent) for name in files for parent in Path(name).parents if parent != Path(".")}\n'
    operands = replace(operands, seam, extra + seam)
    compile(worker, "asahi-guest.py", "exec")
    compile(operands, "operands.py", "exec")
    return worker, operands


def derive(L, base, review):
    T = L.T
    T.need(base.keys() == {"kind", "nonce", "code", "manifest", "media"} and base["kind"] == L.G.BOOT
           and base["code"] == S.BASE_CODE and S.LHEX.fullmatch(base["nonce"])
           and T.pin(T.encoded(base["media"])) == base["manifest"], "Exact unextended Asahi629 plan required")
    I.review(T, review)
    media = I.media(review)
    paths, _ = L.selection()
    code = {name: T.read(path, S.BASE_CODE[name], cap=128 << 10) for name, path in paths.items()}
    code["asahi-guest.py"], code["operands.py"] = extend(T, code["asahi-guest.py"], code["operands.py"], media)
    for leaf, path in CODE.items():
        code[I.SCOPE + leaf] = T.read(path, ALPM_SOURCE if leaf == "alpm_base.py" else None, cap=128 << 10)
    return base | {"code": {leaf: T.pin(raw) for leaf, raw in code.items()},
                   "interpreter_review": review, "interpreter_media": media}, code


def gpg(home, *argv, data=None):
    params = {"input": data} if data is not None else {"stdin": subprocess.DEVNULL}
    try:
        result = subprocess.run(["/usr/bin/gpg", "--no-options", "--batch", "--no-auto-key-retrieve",
                                 "--homedir", str(home), *argv], timeout=40, capture_output=True, check=True, **params)
    except subprocess.CalledProcessError as error:
        raise ValueError("Scoped GnuPG refused: " + error.stderr[-512:].decode("utf-8", "replace")) from error
    return result.stdout


def verify(L, preview, manifest, folder, review, *, now=None):
    """Verify base Preview and sidecar with three distinct public-only homes."""
    T, G = L.T, L.G
    now = int(time.time()) if now is None else now
    preview_key = manifest["keys"]["preview-test"]
    alarm = manifest["keys"]["alarm"]
    T.need(alarm["fingerprint"] == I.ALARM
           and review["fingerprint"] not in L.O.HISTORICAL_TEST | {row["fingerprint"] for row in manifest["keys"].values()},
           "Distinct scoped test signer and pinned ALARM signer required")
    for row in (preview_key, review):
        G.current_test(T, row, now, remaining=G.TIMEOUT)
    with tempfile.TemporaryDirectory(prefix="asahi-i-verify-") as temp:
        root = Path(temp)
        homes = {scope: root / scope for scope in ("preview", "vendor", "project")}
        subjects = {"preview": preview_key, "vendor": alarm, "project": review}
        certs = {name: T.read(preview / row["file"], manifest["files"][row["file"]], cap=64 << 10)
                 for name, row in (("preview", preview_key), ("vendor", alarm))}
        certs["project"] = T.read(folder / I.CERT, review["certificate"], cap=64 << 10)
        for name, home in homes.items():
            home.mkdir(mode=0o700)
            gpg(home, "--no-autostart", "--import", data=certs[name])
            identities = G.key_listing(T, gpg(home, "--no-autostart", "--with-colons", "--fingerprint", "--list-keys"))
            subject = subjects[name]
            T.need(set(identities) == {subject["fingerprint"]} and (name == "vendor" or
                   identities[subject["fingerprint"]] == {key: subject[key] for key in ("not_before", "not_after")}),
                   "Wrong public signer for " + name)
            G.public_only(T, gpg(home, "--no-autostart", "--with-colons", "--list-secret-keys"))

        def signature(scope, path, sig, ref, signature_pin):
            T.read(path, ref, cap=ref["bytes"], collect=False)
            T.read(sig, signature_pin, cap=signature_pin["bytes"], collect=False)
            raw = gpg(homes[scope], "--no-autostart", "--status-fd", "1", "--verify", "--", str(sig), str(path))
            T.read(path, ref, cap=ref["bytes"], collect=False)
            T.read(sig, signature_pin, cap=signature_pin["bytes"], collect=False)
            key = subjects[scope]
            return (G.signature(T, raw, I.ALARM) if scope == "vendor" else G.test_signature(T, raw, key, now))

        seen = {}
        for label, row in I.OPERANDS.items():
            leaf = row["filename"]
            scope = "project" if label in I.PROJECT else "vendor"
            sig = review["signatures"][label] if scope == "project" else row["signature"]
            seen[label] = signature(scope, folder / leaf, folder / (leaf + ".sig"), row["archive"], sig)
        previous = {}
        for stage, rows in manifest["packages"].items():
            for name, row in rows.items():
                if row["scope"] == "project-test":
                    archive = row["archive"]
                    sig = archive + ".sig"
                    previous[f"{stage}/{name}"] = signature("preview", preview / archive, preview / sig,
                                                             manifest["files"][archive], manifest["files"][sig])
    T.need(len(previous) == 5, "Exactly five base Preview TEST signatures required")
    return dict(interpreters=seen, preview=previous)


def source_pins(T):
    return {name: T.read(HERE / name, cap=128 << 10, collect=False)
            for name in ("stage.py", "owner.py", "readback.py")}


def checked_stage(L, root, expected):
    T = L.T
    raw = T.read(root / STAGE, expected, cap=CAP)
    record = T.decode(raw)
    T.need(raw == T.encoded(record) and record.keys() == {"kind", "authority", "execution", "plan", "base_plan",
                                                        "entries", "source", "export_plan"}
           and record["kind"] == KIND and record["authority"] is None and record["execution"] == "NOT RUN"
           and record["source"] == source_pins(T), "Exact unissued interpreter stage and host source required")
    body = T.read(root / PLAN, record["plan"], cap=CAP)
    plan = T.decode(body)
    entries = {"code/" + name: pin for name, pin in plan["code"].items()} | {
        "inputs/" + name: pin for name, pin in plan["interpreter_media"].items()}
    T.need(body == T.encoded(plan) and record["entries"] == entries, "Wrong scoped stage plan or pin map")
    wanted = set(entries) | {PLAN, STAGE, EXPORT}
    dirs = {parent.as_posix() for leaf in wanted for parent in Path(leaf).parents if parent != Path(".")}
    nodes = list(islice(root.rglob("*"), len(wanted | dirs) + 1))
    T.need({p.relative_to(root).as_posix() for p in nodes} == wanted | dirs
           and all(not path.is_symlink() for path in nodes), "Exact scoped stage path census required")
    for leaf, ref in entries.items():
        T.read(root / leaf, ref, cap=ref["bytes"], collect=False)
    T.read(root / EXPORT, record["export_plan"], cap=CAP, collect=False)
    return record, plan


def prepare(L, preview, manifest_sha256, archive_inputs, test_inputs, nonce, output):
    T = L.T
    T.need(T.ordinary(output.parent) == output.parent
           and all(not output.is_relative_to(path) for path in (preview, archive_inputs, test_inputs, HERE)),
           "Fresh disjoint interpreter stage required")
    manifest, reference = S.stage_paths(T, preview, nonce)
    T.need(reference["sha256"] == manifest_sha256, "Selected base transport changed")
    L.O.rehash(T, preview, manifest)
    raw = T.read(test_inputs / REVIEW, cap=64 << 10)
    review = I.review(T, T.decode(raw))
    T.need(raw == T.encoded(review), "Canonical interpreter TEST review required")
    base = dict(kind=L.G.BOOT, nonce=nonce, code=S.BASE_CODE, manifest=reference, media=manifest)
    plan, code = derive(L, base, review)
    exported = dict(kind="ASAHI629_INTERPRETERS_EXPORT_PLAN_V1", nonce=nonce, guest_plan=T.pin(T.encoded(plan)),
                    capture_manifest=CAPTURE_MANIFEST, protected=I.PROTECTED, locks=I.LOCKS,
                    debugfs=T.read(Path("/usr/bin/debugfs"), cap=1 << 20, collect=False), root=dict(bytes=L.O.SIZE, uuid=L.O.UUID),
                    trust={key: review[key] for key in ("fingerprint", "not_before", "not_after")})
    files = {I.CERT: test_inputs / I.CERT}
    for label, row in I.OPERANDS.items():
        leaf = row["filename"]
        files[leaf] = archive_inputs / leaf
        files[leaf + ".sig"] = (test_inputs if label in I.PROJECT else archive_inputs) / (leaf + ".sig")
    output.mkdir(mode=0o700)
    try:
        for leaf, body in code.items():
            S.put(output / "code" / leaf, body)
        for leaf, ref in plan["interpreter_media"].items():
            S.put(output / "inputs" / leaf, T.read(files[leaf.removeprefix(I.SCOPE)], ref, cap=ref["bytes"]))
        signatures = verify(L, preview, manifest, output / "inputs" / I.SCOPE, review)
        S.put(output / PLAN, T.encoded(plan))
        S.put(output / EXPORT, T.encoded(exported))
        entries = {"code/" + leaf: ref for leaf, ref in plan["code"].items()} | {
            "inputs/" + leaf: ref for leaf, ref in plan["interpreter_media"].items()}
        record = dict(kind=KIND, authority=None, execution="NOT RUN", plan=T.pin(T.encoded(plan)),
                      base_plan=T.pin(T.encoded(base)), entries=entries, source=source_pins(T),
                      export_plan=T.pin(T.encoded(exported)))
        S.put(output / STAGE, T.encoded(record))
        checked_stage(L, output, T.pin(T.encoded(record)))
    except BaseException:
        shutil.rmtree(output)
        raise
    return dict(stage=T.pin(T.encoded(record)), plan=record["plan"], export_plan=record["export_plan"],
                base=reference, nonce=nonce, signature_readback=signatures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("preview", "archive-inputs", "test-inputs", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("manifest-sha256", "nonce"):
        parser.add_argument("--" + name, required=True)
    L = legacy()
    try:
        report = prepare(L, **vars(parser.parse_args()))
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Interpreter stage refused: {error}\n")
    print(L.T.encoded(report).decode("ascii"), end="")


if __name__ == "__main__":
    main()
