#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Select the updater-only checkpoint on the retained Asahi629 guest controller."""

import argparse
from contextlib import ExitStack
import fcntl
from itertools import islice
import os
from pathlib import Path
import re
from runpy import run_path
import stat
import sys
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
SCOPE_RUNNER = HERE.parent / "integration/jbig_tiff_asahi629/runner.py"
CAPTURE = SCOPE_RUNNER.with_name("alpm_capture.py")
RAW_TREE = HERE.parent / "integration/asahi629_glib_recovery/raw_ext4.py"
J = SimpleNamespace(**run_path(str(SCOPE_RUNNER)))
E = SimpleNamespace(**run_path(str(HERE / "asahi629_guest_entry.py")))
PLAN_KIND = "ASAHI629_INSTALLED_UPDATER_EXTENSION_UNISSUED_V1"
SELECTION_KIND = "ROOT_ASAHI629_INSTALLED_UPDATER_SELECTION_V1"
PLAN_LIMIT = 512 << 10
ENTRY_LIMIT = 64 << 20


def pinned_stage(T, stage, expected):
    stage = T.ordinary(stage)
    raw = T.read(stage / E.MANIFEST, cap=64 << 10)
    data = T.decode(raw)
    T.need(T.encoded(data) == raw and T.pin(raw)["sha256"] == expected
           and data.keys() == {"kind", "status", "authority", "execution", "preview", "test", "inventories", "files"}
           and data["kind"] == "ASAHI629_UPDATER_PUBLIC_GUEST_STAGE_V1"
           and data["status"] == "PREPARED_UNISSUED" and data["authority"] is None and data["execution"] == "NOT RUN",
           "Expected the selected unissued public stage")
    wanted = set(data["files"]) | {E.MANIFEST}
    directories = {str(parent) for leaf in wanted for parent in Path(leaf).parents if parent != Path(".")}
    T.need(len(wanted) == 31 and all(not Path(leaf).is_absolute() and
           all(T.NAME.fullmatch(part) and part not in {".", ".."} for part in leaf.split("/")) for leaf in wanted),
           "Expected 30 staged read-only operands and their manifest")
    found = {}
    for node in islice(stage.rglob("*"), len(wanted | directories) + 1):
        relative = node.relative_to(stage).as_posix()
        T.need(not node.is_symlink() and (relative in wanted and node.is_file() or
                                         relative in directories and node.is_dir()), "Unexpected staged path: " + relative)
        found[relative] = None
    T.need(found.keys() == wanted | directories, "Missing selected updater media")
    for leaf, ref in data["files"].items():
        T.read(stage / leaf, ref, cap=ENTRY_LIMIT, collect=False)
    T.need(data["files"]["keys/updater-test.gpg"] == data["test"]["certificate"],
           "Different public TEST certificate")
    return data, T.pin(raw)


def replace(T, body, old, new):
    T.need(body.count(old) == 1, "Exact retained Asahi629 insertion seam required")
    return body.replace(old, new, 1)


def extend(T, worker, operands, extra):
    checkpoint = b'''
            phase = "updater-checkpoint"
            adapter = None
            try:
                leaf = "updater-recovery/guest_entry.py"
                adapter = pinned_module(GUEST_CODE / leaf, selected["code"][leaf])
                updater = adapter.run(T, O, sys.modules[__name__], selected)
            except Exception as error:
                updater = dict(kind="%s", nonce=selected["nonce"],
                               status="HOLD_ASAHI629_INSTALLED_UPDATER", error=str(error)[:640],
                               inverse_journal=(None if adapter is None else adapter.held_journal(T, O.TARGET)))
            T.need(updater["status"] == "PASS_ASAHI629_INSTALLED_UPDATER_INVERSE",
                   "Owned installed updater checkpoint held")
''' % E.KIND.encode("ascii")
    seam = b'                query(stage)\n        phase = "seal"\n'
    worker = replace(T, worker, seam, b"                query(stage)\n" + checkpoint + b'        phase = "seal"\n')
    worker = replace(T, worker, b'    commands = command_plan(O, manifest)\n',
                     b'    updater = None\n    commands = command_plan(O, manifest)\n')
    worker = replace(T, worker, b'O.rehash(T, O.IN, manifest, observed=observed)',
                     b'O.rehash(T, O.IN, manifest, observed=observed, updater=selected["updater_media"])')
    output = b'    (evidence / "result.json").write_bytes(T.encoded(result))\n'
    worker = replace(T, worker, output, b'    result["updater_checkpoint"] = updater\n' + output)
    operands = replace(T, operands, b"def rehash(T, root, value, observed=None):",
                       b"def rehash(T, root, value, observed=None, *, updater=None):")
    scope = f'''
    if updater is not None:
        T.need(type(updater) is dict and set(updater) == set({tuple(sorted(extra))!r})
               and not files.keys() & updater.keys()
               and all(valid_pin(T, ref, 64 << 20) for ref in updater.values()),
               "Exact scoped installed updater media files required")
        files |= updater
'''.encode()
    marker = b'    directories = {str(parent) for name in files for parent in Path(name).parents if parent != Path(".")}\n'
    operands = replace(T, operands, marker, scope + marker)
    compile(worker, "asahi-guest.py", "exec")
    compile(operands, "operands.py", "exec")
    return worker, operands


def source_pins(T):
    paths = (HERE / "asahi629_guest_entry.py", HERE / "asahi629_inverse_alpm.py",
             HERE / "asahi629_guest_runner.py", SCOPE_RUNNER, SCOPE_RUNNER.with_name("stage.py"), CAPTURE, RAW_TREE)
    return {str(path.relative_to(HERE.parents[1])): T.read(path, cap=128 << 10, collect=False) for path in paths}


def derive(L, base, stage, stage_pin):
    T, O, G = L.T, L.O, L.G
    T.need(base.keys() == {"kind", "nonce", "code", "manifest", "media"} and base["kind"] == G.BOOT
           and base["code"] == J.S.BASE_CODE and base["manifest"] == stage["preview"]
           and T.pin(T.encoded(base["media"])) == base["manifest"], "Wrong retained profile or selected Preview media")
    test = stage["test"]
    T.need(test["fingerprint"] not in O.HISTORICAL_TEST | {key["fingerprint"] for key in base["media"]["keys"].values()},
           "Guest updater TEST signer is not distinct")
    G.current_test(T, test, int(time.time()), remaining=G.TIMEOUT)
    T.need(set(stage["inventories"]) == {"before", "candidate", "recovery"}
           and stage["inventories"]["before"] == stage["inventories"]["recovery"]
           and all(row["packages"] == 633 for row in stage["inventories"].values()), "Unexpected exact updater locks")
    media = {E.SCOPE + name: ref for name, ref in (stage["files"] | {E.MANIFEST: stage_pin}).items()}
    paths, _ = L.selection()
    code = {name: T.read(path, base["code"][name], cap=128 << 10) for name, path in paths.items()}
    code["asahi-guest.py"], code["operands.py"] = extend(T, code["asahi-guest.py"], code["operands.py"], media)
    code[E.ENTRY] = T.read(HERE / "asahi629_guest_entry.py", cap=128 << 10)
    code[E.INVERSE_BACKEND] = T.read(HERE / "asahi629_inverse_alpm.py", cap=128 << 10)
    plan = base | {"code": {leaf: T.pin(body) for leaf, body in code.items()}, "updater_media": media}
    record = dict(kind=PLAN_KIND, status="PREPARED_UNISSUED", authority=None, nonce=base["nonce"],
                  base=T.pin(T.encoded(base)), stage=stage_pin, source=source_pins(T), plan=T.pin(T.encoded(plan)),
                  boot_session_recovery="NOT RUN")
    T.need(record["plan"]["bytes"] <= PLAN_LIMIT, "Derived extension plan exceeds the retained boot limit")
    return record, plan, code


def prepared(L, preview, stage, stage_sha, nonce):
    T, O = L.T, L.O
    T.need(type(nonce) is str and re.fullmatch(r"[a-f0-9]{32}", nonce), "A fresh exact boot nonce is required")
    stage, stage_pin = pinned_stage(T, stage, stage_sha)
    raw = T.read(preview / "manifest.json", stage["preview"], cap=O.PLAN_LIMIT)
    media = T.decode(raw)
    T.need(T.encoded(media) == raw, "Noncanonical Preview transport")
    O.check_current_trust(T, media, int(time.time()))
    # Read-only preparation joins exact reviewed media without cloning or starting the guest.
    base = dict(kind=L.G.BOOT, nonce=nonce, code=J.S.BASE_CODE, manifest=stage["preview"], media=media)
    return derive(L, base, stage, stage_pin)[0]


def pack(L, folder, stage, base, plan, code, original, root):
    T = L.T
    files, aliases, _ = L.copy_transport(original, base, root)
    for leaf, raw in code.items():
        path = root / "code" / leaf
        if path.exists():
            path.unlink()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        files["code/" + leaf] = plan["code"][leaf]
    (root / "code/plan.json").write_bytes(T.encoded(plan))
    files["code/plan.json"] = T.pin(T.encoded(plan))
    for leaf, ref in plan["updater_media"].items():
        relative = leaf.removeprefix(E.SCOPE)
        L.C.checked_copy(folder / relative, root / "inputs" / leaf, ref)
        files["inputs/" + leaf] = ref
    T.need(set(plan["updater_media"]) == {E.SCOPE + leaf for leaf in stage["files"].keys() | {E.MANIFEST}},
           "Packed updater media namespace differs")
    directories = {str(path.relative_to(root)) for path in root.rglob("*") if not path.is_symlink() and path.is_dir()}
    return files, aliases, directories


def review_held_journal(T, journal):
    if journal is None:
        return
    T.need(type(journal) is dict and journal.keys() == {"state", "files"}
           and journal["state"] in {"absent", "unreadable", "present"} and type(journal["files"]) is dict
           and journal["files"].keys() <= {"intent.json", "completed.json"}
           and (journal["state"] == "present" or not journal["files"]), "Malformed held inverse journal capture")
    for record in journal["files"].values():
        T.need(type(record) is dict and record.keys() == {"pin", "hex"} and type(record["hex"]) is str
               and re.fullmatch(r"(?:[0-9a-f]{2}){0,4096}", record["hex"])
               and T.pin(bytes.fromhex(record["hex"])) == record["pin"], "Held inverse journal bytes differ")


def stopped_payload(T, image, *, size, uuid, tool_pin, checkpoint):
    capture = SimpleNamespace(**run_path(str(CAPTURE)))
    tree_type = run_path(str(RAW_TREE))["Tree"]
    image, tool = T.ordinary(image), T.ordinary(capture.DEBUGFS)
    deadline = time.monotonic() + 75
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with ExitStack() as resources:
        image_fd = os.open(image, flags)
        resources.callback(os.close, image_fd)
        before = os.fstat(image_fd)
        T.need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
               and before.st_nlink == 1 and before.st_size == size and not before.st_mode & 0o022,
               "Expected the private stopped updater scratch image")
        fcntl.flock(image_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        header, observed_uuid = capture.ext4(T, image_fd, size)
        T.need(observed_uuid == uuid, "Stopped updater scratch UUID differs")
        tool_fd = os.open(tool, flags)
        resources.callback(os.close, tool_fd)
        tool_meta = os.fstat(tool_fd)
        T.need(stat.S_ISREG(tool_meta.st_mode) and tool_meta.st_uid == tool_meta.st_gid == 0
               and tool_meta.st_nlink == 1 and stat.S_IMODE(tool_meta.st_mode) == 0o755
               and 0 < tool_meta.st_size <= 1 << 20
               and T.pin(os.pread(tool_fd, tool_meta.st_size + 1, 0)) == tool_pin,
               "Expected exact stopped updater debugfs tool")
        tree = tree_type(lambda request, limit: capture.command(T, tool_fd, image_fd, request, limit, deadline))
        lock, _ = tree.path("var/lib/pacman/db.lck", optional=True, owner=True)
        T.need(lock is None, "Stopped updater scratch retained its ALPM lock")
        directory, parent = tree.path(E.JOURNAL, owner=True)
        T.need(directory[1:4] == (stat.S_IFDIR | 0o700, 0, 0), "Expected a private stopped updater journal")
        entries = tree.entries(directory[0], parent)
        T.need(entries.keys() == {"intent.json", "completed.json"}, "Stopped updater journal namespace differs")
        observed = {name: T.pin(tree.ordinary(node, 4096)) for name, node in entries.items()}
        inverse = checkpoint["inverse"]
        T.need(observed == {"intent.json": T.pin(T.encoded(inverse["intent"])), "completed.json": inverse["completed"]}
               and all(node[1] == stat.S_IFREG | 0o600 for node in entries.values()),
               "Stopped updater journal bytes or permissions differ")
        payloads = {}
        for leaf, expected in checkpoint["payloads"]["recovery"].items():
            entry, _ = tree.path(leaf, owner=True)
            payloads[leaf] = T.pin(tree.ordinary(entry, expected["bytes"]))
        T.need(payloads == checkpoint["payloads"]["recovery"], "Stopped updater payload bytes differ")
        T.need(T.identity(before) == T.identity(os.fstat(image_fd)) == T.identity(image.lstat())
               and T.identity(tool_meta) == T.identity(os.fstat(tool_fd)) == T.identity(tool.lstat())
               and capture.ext4(T, image_fd, size)[0] == header,
               "Stopped updater scratch or reader changed during readback")
    return dict(superblock=T.pin(header), uuid=observed_uuid, journal=observed, payloads=payloads, live_lock_absent=True)


def reviewed(L, output, plan, stage, *, held):
    T, O = L.T, L.O
    report = L.review(output, plan, held=held)
    row = report["updater_checkpoint"]
    if held:
        T.need(row is None or row["kind"] == E.KIND and row["status"] == E.HOLD and row["nonce"] == plan["nonce"],
               "Unexpected held updater result")
        if row is not None:
            review_held_journal(T, row["inverse_journal"])
        return report
    T.need(row["kind"] == E.KIND and row["status"] == E.PASS and row["nonce"] == plan["nonce"]
           and row["stage"] == plan["updater_media"][E.SCOPE + E.MANIFEST]
           and row["inventories"] == stage["inventories"] and row["cli_uid"] == 1000
           and row["boot_session_recovery"] == "NOT RUN"
           and row["runtime"] == {"before": "3.14.7", "candidate": "3.14.8", "recovery": "3.14.7"},
           "Installed updater readback does not match the selected checkpoint")
    T.need(row["refusal"] == dict(exit=21, elevation_count=0, pending_after=[T.pin(
        "".join(f"{name} {v[0]} -> {v[1]}\n" for name, v in sorted(O.REVERSED.items())).encode())] * 2)
        and row["forward"] == dict(exit=0, elevation_count=1, pending_after=[T.pin(b"")] * 2),
        "Installed updater pending/elevation behavior differs")
    T.need(row.get("payloads") == {phase: E.expected_payloads(phase)
                                  for phase in ("before", "candidate", "recovery")},
           "Exact installed updater payload evidence differs")
    journal = row.get("inverse")
    T.need(type(journal) is dict and journal.keys() == {"intent", "completed"}
           and type(journal["intent"]) is dict and O.valid_pin(T, journal["intent"].get("reasons"), 64 << 10),
           "Missing durable payload inverse journal evidence")
    intent = E.inverse_intent(stage, plan, journal["intent"]["reasons"])
    complete = intent | {"phase": "completed", "intent": T.pin(T.encoded(intent)), "alpm_log": row["log"],
                         "protected": row["protected"], "payloads": row["payloads"]["recovery"]}
    T.need(journal == {"intent": intent, "completed": T.pin(T.encoded(complete))},
           "Payload inverse journal differs from the stopped report")
    packages = {leaf for leaf in stage["files"] if leaf.endswith(".pkg.tar.xz")}
    wanted = packages | {"candidate/candidate.db", "recovery/recovery.db"}
    project = {leaf for leaf in wanted if leaf.endswith((E.UPDATER, ".db"))}
    T.need(row["signatures"].keys() == wanted and all(
        entry["primary"] == entry["signing"] == (stage["test"]["fingerprint"] if leaf in project else E.ALARM)
        for leaf, entry in row["signatures"].items()), "Exact guest detached-signature identities differ")
    T.need(row["protected"] == report["platform"]["rollback"]
           and [sorted(actions) for actions in row["actions"]] == E.expected_actions(O)
           and all(row["restored"][role]["restored"]["pin"] == L.G.INITRAMFS_PIN for role in ("forward", "rollback")),
           "Missing exact protected restoration or signed transaction evidence")
    return report


def controller(L, folder, stage, stage_pin, expected):
    T = L.T
    class ScopedController(L.Controller):
        def run_asahi629(self, path, digest):
            binding = J.with_globals(L.binding, **J.image_reads(L, self.paths, self.authority["references"]))
            return J.with_globals(L.Controller.run_asahi629, binding=binding)(self, path, digest)

        def command(self, label, name, args, seconds, deadline):
            if label in {"clone-control-root", "clone-asahi-target"}:
                T.need(name == "cp" and args[:2] == ["--sparse=always", "--reflink=never"],
                       "Unexpected retained clone command")
                args = ["--sparse=auto", "--reflink=always", *args[2:]]
            return super().command(label, name, args, seconds, deadline)

        def rehearse(self, actual, base, authority_path, authority_digest):
            record, plan, code = derive(L, base, stage, stage_pin)
            T.need(record == expected, "Explicit updater selection differs from the derived boot plan")

            def copy(original, selected, root):
                T.need(selected == plan, "Unexpected retained packer plan")
                return pack(L, folder, stage, base, plan, code, original, root)

            def review(output, selected, *, held):
                return reviewed(L, output, selected, stage, held=held)

            owns = J.with_globals(L.Controller.rehearse, copy_transport=copy, review=review,
                                  **J.image_reads(L, self.paths, actual["references"], out=self.out))
            result = owns(self, actual | {"plan": record["plan"]}, plan, authority_path, authority_digest)
            if result["status"] == L.G.PASS:
                result["stopped_payload"] = stopped_payload(T, self.out / "scratch.raw", size=L.O.SIZE, uuid=L.O.UUID,
                    tool_pin=actual["tools"]["/usr/bin/debugfs"], checkpoint=result["updater_checkpoint"])
            return result
    return ScopedController


def run(L, authority, authority_sha256, selection, selection_sha256, stage):
    T = L.T
    T.need(sys.flags.isolated and sys.dont_write_bytecode, "Use isolated no-bytecode Python")
    selected, selected_pin = J.canonical(T, selection, selection_sha256, 128 << 10)
    base, base_pin = J.canonical(T, authority, authority_sha256, 128 << 10)
    T.need(selected.keys() == {"kind", "issuer", "approval_status", "authority", "extension"}
           and selected["kind"] == SELECTION_KIND and selected["issuer"] == base["issuer"] == "Root"
           and selected["approval_status"] == base["approval_status"] == "UNAPPROVED"
           and base["kind"] == L.KIND and selected["authority"] == base_pin
           and selected["extension"]["nonce"] == base["nonce"], "Separate exact updater selection required")
    selected_extension = selected["extension"]
    stage_data, stage_pin = pinned_stage(T, stage, selected_extension["stage"]["sha256"])
    T.need(stage_pin == selected_extension["stage"] and source_pins(T) == selected_extension["source"],
           "Selected updater stage or source changed")
    L.C.actor_boundary({**{key: Path(value) for key, value in base["paths"].items()},
                        "updater_stage": stage, "updater_selection": selection, "authority": authority})
    L.disjoint(Path(base["paths"]["output"]), (stage, selection))
    owner = controller(L, stage, stage_data, stage_pin, selected_extension)
    report = owner(base).run_asahi629(authority, authority_sha256)
    T.read(selection, selected_pin, cap=128 << 10, collect=False)
    T.need(pinned_stage(T, stage, stage_pin["sha256"]) == (stage_data, stage_pin)
           and source_pins(T) == selected_extension["source"], "Updater media or source drifted during execution")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    prepare = modes.add_parser("prepare")
    for flag in ("preview", "stage"):
        prepare.add_argument("--" + flag, type=Path, required=True)
    for flag in ("stage-sha", "nonce"):
        prepare.add_argument("--" + flag, required=True)
    launch = modes.add_parser("run")
    for flag in ("authority", "selection", "stage"):
        launch.add_argument("--" + flag, type=Path, required=True)
    for flag in ("authority-sha256", "selection-sha256"):
        launch.add_argument("--" + flag, required=True)
    options = vars(parser.parse_args())
    entry = options.pop("mode")
    L = J.S.legacy()
    try:
        report = (prepared if entry == "prepare" else run)(L, **options)
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(1, f"Scoped Asahi629 updater owner refused: {error}\n")
    print(L.T.encoded(report).decode(), end="")
    return int(entry == "run" and report["status"] != L.G.PASS)


if __name__ == "__main__":
    raise SystemExit(main())
