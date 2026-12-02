# SPDX-License-Identifier: MIT
"""Run the exact scoped stage only in the separately issued Asahi629 actor."""

import argparse
import hashlib
import os
from pathlib import Path
from runpy import run_path
import stat
import subprocess
import sys
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
S = SimpleNamespace(**run_path(str(HERE / "stage.py")))
R = SimpleNamespace(**run_path(str(HERE.parent / "jbig_tiff_asahi629/runner.py")))
V = SimpleNamespace(**run_path(str(HERE / "readback.py")))
KIND = "ROOT_ASAHI629_INTERPRETERS_SELECTION_V1"


def validate_plan(L, record, plan, base):
    T = L.T
    expected, code = S.derive(L, base, plan["interpreter_review"])
    T.need(expected == plan and record["base_plan"] == T.pin(T.encoded(base))
           and record["plan"] == T.pin(T.encoded(plan))
           and {name: T.pin(body) for name, body in code.items()} == plan["code"],
           "Interpreter stage differs from the independently issued base plan")


def pack(L, stage, record, plan, preview, base, root):
    """Overlay only the exact scoped files in the retained input-tree builder."""
    validate_plan(L, record, plan, base)
    T = L.T
    files, aliases, _ = L.copy_transport(preview, base, root)
    for path in [root / "code/plan.json", *(root / "code" / name for name in base["code"])]:
        path.unlink()
    for leaf, ref in record["entries"].items():
        L.C.checked_copy(stage / leaf, root / leaf, ref)
    S.S.put(root / "code/plan.json", T.encoded(plan))
    files |= record["entries"] | {"code/plan.json": record["plan"]}
    directories = {str(path.relative_to(root)) for path in root.rglob("*") if path.is_dir() and not path.is_symlink()}
    return files, aliases, directories


def validate_authority(L, base, base_pin, selection, record, plan):
    T = L.T
    T.need(selection.keys() == {"kind", "issuer", "approval_status", "nonce", "authority", "stage"}
           and selection["kind"] == KIND and base["kind"] == L.KIND
           and selection["issuer"] == base["issuer"] == "Root"
           and selection["approval_status"] == "UNAPPROVED"
           and selection["nonce"] == base["nonce"] == plan["nonce"]
           and selection["authority"] == base_pin and selection["stage"] == T.pin(T.encoded(record))
           and record["authority"] is None
           and record["base_plan"] == base["plan"] and base["media"] == plan["manifest"],
           "A separate exact interpreter selection and base authority are required")


def preserve_stopped_root(T, out, size):
    source = out / "scratch.raw"
    target = out / "stopped-root.raw"
    info = source.lstat()
    T.need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size
           and not os.path.lexists(target), "Expected exact ordinary stopped scratch image")
    source.chmod(0o400)
    os.rename(source, target)
    fd = os.open(T.ordinary(target), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb", buffering=0) as stream:
        before = os.fstat(fd)
        T.need(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o400
               and before.st_nlink == 1 and before.st_size == size
               and (before.st_dev, before.st_ino) == (info.st_dev, info.st_ino), "Stopped scratch identity differs")
        # The full byte hash must fit the same cgroup limit as the guest.
        os.posix_fadvise(fd, 0, size, os.POSIX_FADV_DONTNEED)
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)
        digest = hashlib.sha256()
        chunk_size = 1 << 20
        for offset in range(0, size, chunk_size):
            length = min(chunk_size, size - offset)
            chunk = stream.read(length)
            T.need(len(chunk) == length, "Short stopped scratch read")
            digest.update(chunk)
            os.posix_fadvise(fd, offset, length, os.POSIX_FADV_DONTNEED)
        T.need(not stream.read(1) and T.identity(before) == T.identity(os.fstat(fd)) == T.identity(target.lstat()),
               "Stopped scratch changed during hashing")
    return {"bytes": size, "sha256": digest.hexdigest()}


def scoped_controller(L, stage, record, plan):
    T = L.T

    class ScopedController(L.Controller):
        def run_asahi629(self, authority_path, authority_digest):
            binding = R.with_globals(L.binding, **R.image_reads(L, self.paths, self.authority["references"]))
            return R.with_globals(L.Controller.run_asahi629, binding=binding)(self, authority_path, authority_digest)

        def rehearse(self, actual, base, authority_path, authority_digest):
            validate_plan(L, record, plan, base)
            S.verify(L, self.paths["staging"], base["media"], stage / "inputs" / S.I.SCOPE,
                     plan["interpreter_review"])

            def copy(preview, selected, root):
                T.need(selected == plan, "Wrong plan supplied to the scoped packer")
                return pack(L, stage, record, selected, preview, base, root)

            def review(out, selected, *, held):
                report = L.review(out, selected, held=held)
                if not held:
                    report["interpreter_readback"] = V.checkpoint(
                        T, L.G, report["interpreter_checkpoint"], selected["nonce"], selected["interpreter_review"])
                return report

            original = R.with_globals(L.Controller.rehearse, copy_transport=copy, review=review,
                                      **R.image_reads(L, self.paths, actual["references"], out=self.out))
            report = original(self, actual | {"plan": record["plan"]}, plan, authority_path, authority_digest)
            if report["status"] == L.G.PASS:
                start, end = (report["host_realtime"][key] for key in ("before", "after"))
                rows = report["interpreter_checkpoint"]["trust"]["signatures"]
                T.need(all(start - 3 <= row["observed_at"] <= end + 3 for row in rows.values()),
                       "Scoped signature verification falls outside the owned QEMU interval")
                self.require_absent_twice(plan["nonce"])
                self.command("check-stopped-target", "e2fsck", ["-fn", self.out / "scratch.raw"], 90,
                             time.monotonic() + 95)
                report["stopped_root"] = preserve_stopped_root(T, self.out, L.O.SIZE)
            return report

        def retire(self, nonce):
            retired = super().retire(nonce)
            stopped = self.out / "stopped-root.raw"
            if stopped.exists():
                info = stopped.lstat()
                T.need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o400 and info.st_nlink == 1,
                       "Expected one private read-only stopped image handed off to the reader")
                retired["independent_readback_root_retained"] = stopped.name
            return retired

    return ScopedController


def enter(L, stage, authority, authority_sha256, selection, selection_sha256):
    T = L.T
    T.need(sys.flags.isolated and sys.dont_write_bytecode, "Exact isolated no-bytecode actor invocation required")
    base, base_pin = R.canonical(T, authority, authority_sha256, 128 << 10)
    chosen, chosen_pin = R.canonical(T, selection, selection_sha256, 128 << 10)
    record, plan = S.checked_stage(L, stage, chosen["stage"])
    validate_authority(L, base, base_pin, chosen, record, plan)
    L.C.actor_boundary({**{key: Path(value) for key, value in base["paths"].items()},
                        "authority": authority, "interpreter_stage": stage, "selection": selection})
    L.disjoint(Path(base["paths"]["output"]), (stage, selection))
    report = scoped_controller(L, stage, record, plan)(base).run_asahi629(authority, authority_sha256)
    T.read(selection, chosen_pin, cap=128 << 10, collect=False)
    T.read(stage / S.STAGE, chosen["stage"], cap=S.CAP, collect=False)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stage", "authority", "selection"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("authority-sha256", "selection-sha256"):
        parser.add_argument("--" + name, required=True)
    L = S.legacy()
    try:
        report = enter(L, **vars(parser.parse_args()))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Interpreter actor refused: {error}\n")
    print(L.T.encoded(report).decode("ascii"), end="")
    return int(report["status"] != L.G.PASS)


if __name__ == "__main__":
    raise SystemExit(main())
