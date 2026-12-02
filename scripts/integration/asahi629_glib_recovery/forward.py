# SPDX-License-Identifier: MIT
"""Stage and enter the vendor-only Lifetime A extension to Asahi629."""

from itertools import islice
import os
from pathlib import Path
from runpy import run_path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
LIB = HERE.parent / "jbig_tiff_asahi629"
R = SimpleNamespace(**run_path(str(LIB / "runner.py")))
S = R.S
F = SimpleNamespace(**run_path(str(HERE / "forward_guest.py")))
STAGE_KIND = "ASAHI629_GLIB_RETAIN_FORWARD_STAGE_UNISSUED_V1"
SELECTION_KIND = "ROOT_ASAHI629_GLIB_RETAIN_FORWARD_V1"
PENDING = "candidate.pending.raw"
STAGE = "stage.UNISSUED.json"
PLAN = "plan.json"


def pins():
    glib = S.GLIB
    media = F.glib_media(glib) | {
        F.SCOPE + "candidate.lock": glib.COMPATIBLE_BASELINE,
        F.SCOPE + "glib-payloads.json": F.PAYLOADS,
    }
    return media


def guest_sources(bootstrap_source=None):
    return {
        "forward_guest.py": HERE / "forward_guest.py",
        "guest_b.py": bootstrap_source or HERE / "guest_b.py",
        **{leaf: LIB / leaf for leaf in ("guest_entry.py", "inputs.py", "transaction.py", "glib_compat.py")},
    }


def extend(T, original, operands):
    repl = S.replace_once
    source = b'''
            phase = "glib-retain-forward"
            try:
                leaf = "glib-recovery/forward_guest.py"
                entry = pinned_module(GUEST_CODE / leaf, selected["code"][leaf])
                glib_forward = entry.run(T, O, sys.modules[__name__], selected)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                glib_forward = dict(nonce=selected["nonce"], status="HOLD_ASAHI629_GLIB_RETAIN_FORWARD",
                                    error=str(error)[:640])
            T.need(glib_forward.get("status") == "PASS_ASAHI629_GLIB_RETAIN_FORWARD",
                   "Retained-forward GLib checkpoint held")
'''
    seam = b'                query(stage)\n        phase = "seal"\n'
    worker = repl(T, original, seam, b"                query(stage)\n" + source + b'        phase = "seal"\n')
    worker = repl(T, worker, b'    commands = command_plan(O, manifest)\n',
                  b'    glib_forward = None\n    commands = command_plan(O, manifest)\n')
    worker = repl(T, worker, b'O.rehash(T, O.IN, manifest, observed=observed)',
                   b'O.rehash(T, O.IN, manifest, observed=observed, extra=selected["glib_recovery_media"])')
    output = b'    (evidence / "result.json").write_bytes(T.encoded(result))\n'
    worker = repl(T, worker, output, b'    result["glib_forward"] = glib_forward\n' + output)
    operands = repl(T, operands, b"def rehash(T, root, value, observed=None):",
                    b"def rehash(T, root, value, observed=None, *, extra):")
    expected = f"""
    T.need(extra == {pins()!r} and not files.keys() & extra.keys(),
           "Exact vendor GLib extension media required")
    files |= extra
""".encode("ascii")
    seam = b'    directories = {str(parent) for name in files for parent in Path(name).parents if parent != Path(".")}\n'
    operands = repl(T, operands, seam, expected + seam)
    compile(worker, "asahi-guest.py", "exec")
    compile(operands, "operands.py", "exec")
    return worker, operands


def derive(L, base, *, bootstrap_source=None):
    T = L.T
    T.need(base.keys() == {"kind", "nonce", "code", "manifest", "media"} and base["kind"] == L.G.BOOT
           and base["code"] == S.BASE_CODE and S.LHEX.fullmatch(base["nonce"])
           and T.pin(T.encoded(base["media"])) == base["manifest"], "Exact Asahi629 base plan required")
    L.O.check_manifest(T, base["media"])
    paths, _ = L.selection()
    code = {leaf: T.read(path, S.BASE_CODE[leaf], cap=128 << 10) for leaf, path in paths.items()}
    code["asahi-guest.py"], code["operands.py"] = extend(T, code["asahi-guest.py"], code["operands.py"])
    for leaf, path in guest_sources(bootstrap_source).items():
        code[F.SCOPE + leaf] = T.read(path, cap=128 << 10)
        compile(code[F.SCOPE + leaf], leaf, "exec")
    return base | {"code": {leaf: T.pin(raw) for leaf, raw in code.items()},
                   "glib_recovery": F.KIND, "glib_recovery_media": pins()}, code


def entries(plan):
    return {"code/" + leaf: ref for leaf, ref in plan["code"].items()} | {
        "inputs/" + leaf: ref for leaf, ref in plan["glib_recovery_media"].items()
    }


def prepare(L, base, packet, output, *, bootstrap_sources=None):
    """Prepare only small public files bound to the exact base media."""
    T = L.T
    schema = {"guest_b.py"}
    T.need(bootstrap_sources is None or bootstrap_sources.keys() == schema, "Expected sole guest_b bootstrap source")
    bootstrap = bootstrap_sources["guest_b.py"] if bootstrap_sources else None
    plan, code = derive(L, base, bootstrap_source=bootstrap)
    L.disjoint(output, (packet, L.REPO, *(() if bootstrap is None else (bootstrap,))))
    T.need(T.ordinary(output.parent) == output.parent and not os.path.lexists(output),
           "Expected a fresh ordinary forward stage destination")
    record = dict(kind=STAGE_KIND, nonce=base["nonce"], authority=None, execution="NOT RUN",
                  plan=T.pin(T.encoded(plan)), base_plan=T.pin(T.encoded(base)),
                  source=T.read(Path(__file__).resolve(), cap=128 << 10, collect=False), entries=entries(plan))
    with TemporaryDirectory(dir=output.parent, prefix=".glib-forward-") as work:
        pending = Path(work)
        for leaf, body in code.items():
            S.put(pending / "code" / leaf, body)
        for relative, ref in pins().items():
            leaf = relative.removeprefix(F.SCOPE)
            directory = "evidence" if leaf in ("candidate.lock", "glib-payloads.json") else "vendor"
            S.put(pending / "inputs" / relative, T.read(packet / directory / leaf, ref, cap=ref["bytes"]))
        S.put(pending / PLAN, T.encoded(plan))
        S.put(pending / STAGE, T.encoded(record))
        T.need(not os.path.lexists(output), "Forward stage destination appeared while staging")
        pending.rename(output)
    return record


def checked_stage(L, stage, expected, nonce):
    T = L.T
    record = T.decode(T.read(stage / STAGE, expected, cap=S.CAP))
    T.need(record.keys() == {"kind", "nonce", "authority", "execution", "plan", "base_plan", "source", "entries"}
           and record["kind"] == STAGE_KIND and record["nonce"] == nonce and record["authority"] is None
           and record["execution"] == "NOT RUN"
           and record["source"] == T.read(Path(__file__).resolve(), cap=128 << 10, collect=False),
           "Unexpected forward stage or source")
    raw = T.read(stage / PLAN, record["plan"], cap=S.CAP)
    plan = T.decode(raw)
    T.need(raw == T.encoded(plan) and plan["nonce"] == nonce and plan.get("glib_recovery") == F.KIND
           and plan["glib_recovery_media"] == pins() and entries(plan) == record["entries"],
           "Forward plan or file pins differ")
    files = set(record["entries"]) | {PLAN, STAGE}
    dirs = {node.as_posix() for leaf in files for node in Path(leaf).parents if node != Path(".")}
    expected = files | dirs
    seen = set()
    for node in islice(stage.rglob("*"), len(expected) + 1):
        relative = node.relative_to(stage).as_posix()
        T.need(not node.is_symlink() and (relative in files and node.is_file() or relative in dirs and node.is_dir()),
               "Unexpected forward stage tree entry")
        seen.add(relative)
    T.need(seen == expected, "Incomplete forward stage tree")
    for leaf, ref in record["entries"].items():
        media = pins().get(leaf.removeprefix("inputs/"))
        T.read(stage / leaf, ref, cap=media["bytes"] if media else 128 << 10, collect=False)
    return record, plan


def pack(L, stage, record, plan, base, staging, root):
    T = L.T
    derived, code = derive(L, base)
    T.need(derived == plan and record["base_plan"] == T.pin(T.encoded(base))
           and entries(derived) == record["entries"],
           "Staged forward plan diverges from revalidated base authority")
    files, aliases, _ = L.copy_transport(staging, base, root)
    for leaf in ("plan.json", *base["code"]):
        (root / "code" / leaf).unlink()
    for leaf, pin in record["entries"].items():
        L.C.checked_copy(stage / leaf, root / leaf, pin)
    T.need({leaf: T.pin(body) for leaf, body in code.items()} == plan["code"], "Derived guest code differs")
    S.put(root / "code" / PLAN, T.encoded(plan))
    directories = {str(path.relative_to(root)) for path in root.rglob("*") if not path.is_symlink() and path.is_dir()}
    return files | record["entries"] | {"code/plan.json": record["plan"]}, aliases, directories


def readback_candidate(L, out, plan, *, held):
    T = L.T
    result = L.review(out, plan, held=held)
    if held:
        return result
    record = result["glib_forward"]
    glib, I = S.GLIB, S.I
    T.need(record.keys() == {"kind", "status", "nonce", "boot_id", "trust", "before", "after", "prepared",
                             "unsigned_refusal", "alpm_log", "fixture"}
           and record["kind"] == F.KIND and record["status"] == F.PASS and record["nonce"] == plan["nonce"]
           and F.BOOT_ID.fullmatch(record["boot_id"])
           and record["prepared"] == dict(add={glib.PACKAGE: glib.COMPATIBLE}, remove={}, conflicts=[])
           and record["unsigned_refusal"] == "package missing required signature",
           "Expected complete guest GLib checkpoint")
    for phase, version, lock in (("before", glib.ORIGINAL, I.BASELINE),
                                 ("after", glib.COMPATIBLE, glib.COMPATIBLE_BASELINE)):
        value = record[phase]
        T.need(value.keys() == {"lock", "reasons", "platform", "initramfs", "payloads", "vendor"}
               and value["lock"] == lock and value["reasons"] == {glib.PACKAGE: 1} and value["platform"] == I.PLATFORM,
               "Unexpected scoped GLib inventory or platform evidence")
        T.need(len(value["payloads"]) == 13 and sum(row["type"] == "symlink" for row in value["payloads"].values()) == 6,
               "All selected GLib files and six active SONAME links required")
        for leaf, pin in glib.PAYLOADS[version].items():
            T.need(value["payloads"].get(leaf) == {"type": "file", **pin}, "Exact installed GLib payload evidence required")
    expected_payloads = {version: record[phase]["payloads"]
                         for phase, version in (("before", glib.ORIGINAL), ("after", glib.COMPATIBLE))}
    T.need(T.pin(T.encoded(expected_payloads)) == F.PAYLOADS, "Forward GLib payload table differs from signed projection")
    boot = T.decode(T.read(out / "boot-artifacts.json", result["boot_artifacts"], cap=64 << 10))["baseline"]
    vendor = {leaf: {"name": name, "pin": pin}
              for name in I.OFFICIAL for leaf, pin in I.PROVIDER_FILES[name].items()}
    vendor.update({leaf: {"name": "gtk4", "pin": row["pin"]} for leaf, row in I.CONSUMERS.items()
                   if row["package"] == "gtk4"})
    T.need(all(record[key]["initramfs"] == boot and record[key]["vendor"] == vendor for key in ("before", "after")),
           "Protected initramfs or vendor providers changed")
    T.need(record["trust"].keys() == glib.ARCHIVES.keys(), "Both signed GLib observations required")
    for item in record["trust"].values():
        T.need(item.keys() == {"status", "observed_at"} and type(item["observed_at"]) is int,
               "Incomplete vendor trust observation")
        proof = L.G.signature(T, item["status"].encode(), I.ALARM_FINGERPRINT)
        T.need(proof["signing"] == proof["primary"] == I.ALARM_FINGERPRINT, "Unexpected ALARM signer")
    F.journal(T, S.ENTRY, record["alpm_log"], glib)
    fixture = record["fixture"]
    T.need(fixture.keys() == {"script", "unit", "wants", "created_helper_parent", "created_wants_parent"}
           and fixture["script"] == {
               "path": "/usr/local/libexec/asahi629-glib-recovery",
               "pin": plan["code"]["glib-recovery/guest_b.py"], "mode": 0o500,
           } and fixture["wants"] == {
               "path": "/etc/systemd/system/multi-user.target.wants/asahi629-glib-recovery.service",
               "target": "../asahi629-glib-recovery.service",
           } and fixture["unit"].keys() == {"path", "pin", "mode"}
           and fixture["unit"]["path"] == "/etc/systemd/system/asahi629-glib-recovery.service"
           and fixture["unit"]["mode"] == 0o644
           and all(type(fixture[key]) is bool for key in ("created_helper_parent", "created_wants_parent")),
           "Unexpected B boot fixture evidence")
    return result


def publish_pending(T, source, destination, *, size):
    """Move a stopped private root without copying or accepting it as sealed."""
    T.need(source.parent == destination.parent and T.ordinary(source.parent) == source.parent
           and not os.path.lexists(destination) and destination.name == PENDING,
           "Candidate pending output must be new and private")
    parent = source.parent.lstat()
    T.need(stat.S_ISDIR(parent.st_mode) and stat.S_IMODE(parent.st_mode) == 0o700
           and parent.st_uid == os.getuid(), "Expected owner-only output directory")
    directory = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    linked = False
    try:
        T.need(T.identity(os.fstat(directory)) == T.identity(parent), "Output directory identity changed")
        fd = os.open(source.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory)
        try:
            before = os.fstat(fd)
            T.need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == size
                   and before.st_uid == os.getuid() and stat.S_IMODE(before.st_mode) == 0o600
                   and T.identity(source.lstat()) == T.identity(before), "Unexpected stopped root identity")
            os.fchmod(fd, 0o400)
            os.fsync(fd)
            os.link(source.name, destination.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            linked = True
            T.need(T.identity(os.fstat(fd)) == T.identity(destination.lstat()), "Pending root identity changed")
            os.unlink(source.name, dir_fd=directory)
            after = os.fstat(fd)
            T.need(T.identity(after) == T.identity(destination.lstat()) and after.st_nlink == 1
                   and after.st_size == size and stat.S_IMODE(after.st_mode) == 0o400,
                   "Pending root post-publication identity differs")
            os.fsync(directory)
        finally:
            os.close(fd)
    except BaseException:
        if linked:
            os.unlink(destination.name, dir_fd=directory)
        raise
    finally:
        os.close(directory)
    return dict(path=destination.name, bytes=size, device=after.st_dev, inode=after.st_ino, custody="PENDING_OUTER_EXIT")


def tracked_runtime(command, need, observations):
    """Reuse the frozen command owner and observe only its exact QEMU spawn."""
    def enter(argv, out, label, *args, **kwargs):
        if label != "qemu":
            return command(argv, out, label, *args, **kwargs)

        def popen(*args, **kwargs):
            started = time.monotonic_ns()
            child = subprocess.Popen(*args, **kwargs)
            # Once a child exists, always hand it to the inherited reaper.
            try:
                proc = Path("/proc") / str(child.pid)
                fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
                observations.update(started_ns=started, pid=child.pid, start_ticks=int(fields[19]),
                                    pid_namespace=(proc / "ns/pid").stat().st_ino)
            except (OSError, ValueError, IndexError):
                observations.clear()
            return child

        need(argv[0] == "/usr/bin/qemu-system-aarch64" and not observations, "Expected one exact QEMU command")
        python = SimpleNamespace(**(vars(subprocess) | {"Popen": popen}))
        observed = R.with_globals(command, subprocess=python)
        result = observed(argv, out, label, *args, **kwargs)
        need(bool(observations), "Missing QEMU process identity")
        observations["exited_ns"] = time.monotonic_ns()
        return result

    return enter


def scoped_controller(L, stage, record, plan):
    T = L.T
    inherited = R.scoped_controller(L, stage, record, plan)

    class ForwardController(inherited):
        pending = False

        def rehearse(self, actual, base, authority_path, authority_digest):
            T.need(base["nonce"] == plan["nonce"] and T.pin(T.encoded(base)) == record["base_plan"],
                   "Forward stage differs from independently selected base plan")

            def copy(staging, selected, root):
                T.need(selected == plan, "Unexpected forward plan")
                return pack(L, stage, record, plan, base, staging, root)

            def review(out, selected, *, held):
                return readback_candidate(L, out, selected, held=held)

            qemu = {}
            self.runtime = SimpleNamespace(**(vars(self.runtime) | {
                "command": tracked_runtime(self.runtime.command, T.need, qemu),
            }))
            run = R.with_globals(L.Controller.rehearse, copy_transport=copy, review=review,
                                 **R.image_reads(L, self.paths, actual["references"], out=self.out))
            result = run(self, actual | {"plan": record["plan"]}, plan, authority_path, authority_digest)
            if result["status"] == L.G.PASS:
                out = self.out
                T.need(all(result["host_realtime"]["before"] - 3 <= item["observed_at"]
                           <= result["host_realtime"]["after"] + 3 for item in result["glib_forward"]["trust"].values()),
                       "GLib signatures were observed outside Lifetime A")
                self.require_absent_twice(plan["nonce"])
                self.command("check-retained-forward-root", "e2fsck", ["-fn", out / "scratch.raw"],
                             120, time.monotonic() + 130)
                result["pending_root"] = publish_pending(T, out / "scratch.raw", out / PENDING, size=L.O.SIZE)
                self.pending = True
                result["qemu_process"] = qemu
            return result

    return ForwardController


def run(L, *, authority, authority_sha256, stage, selection, selection_sha256):
    T = L.T
    T.need(sys.flags.isolated and sys.dont_write_bytecode, "Use isolated no-bytecode Python")
    issued, issued_pin = R.canonical(T, selection, selection_sha256, 128 << 10)
    base, base_pin = R.canonical(T, authority, authority_sha256, 128 << 10)
    T.need(issued.keys() == {"kind", "issuer", "approval_status", "nonce", "authority", "stage"}
           and issued["kind"] == SELECTION_KIND and issued["issuer"] == base["issuer"] == "Root"
           and issued["approval_status"] == base["approval_status"] == "UNAPPROVED"
           and issued["authority"] == base_pin and base["kind"] == L.KIND and issued["nonce"] == base["nonce"],
           "Exact separately issued Lifetime A and base authority required")
    paths = {key: Path(value) for key, value in base["paths"].items()}
    L.C.actor_boundary(paths | {"forward_stage": stage, "forward_selection": selection, "authority": authority})
    L.disjoint(paths["output"], (stage, selection))
    record, plan = checked_stage(L, stage, issued["stage"], issued["nonce"])
    controller = scoped_controller(L, stage, record, plan)(base)
    accepted = False
    try:
        result = controller.run_asahi629(authority, authority_sha256)
        T.read(selection, issued_pin, cap=128 << 10, collect=False)
        T.read(stage / STAGE, issued["stage"], cap=S.CAP, collect=False)
        accepted = result["status"] == L.G.PASS and controller.pending
        T.need(accepted, "Lifetime A held or did not export its pending root")
        return result
    finally:
        if controller.pending and not accepted:
            (controller.out / PENDING).unlink(missing_ok=True)
