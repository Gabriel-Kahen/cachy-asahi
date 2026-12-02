# SPDX-License-Identifier: MIT
"""One exact guarded interpreter actor with a nondelegating denial seam."""

import json
import os
from pathlib import Path
from runpy import run_path
import shutil
import sys
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
A = SimpleNamespace(**run_path(str(HERE / "guard_common.py")))
L, O, R, S, T = A.L, A.O, A.R, A.S, A.T
QEMU = "/usr/bin/qemu-system-aarch64"
CRITICAL = ("max", "oom", "oom_kill", "oom_group_kill")


class DeniedQemu(BaseException):
    """The reviewed runtime call was reached but QEMU was not invoked."""


def checked_cache():
    raw = T.read(A.CACHE, cap=128 << 10)
    T.need(T.pin(raw)["sha256"] == A.CACHE_PIN, "Exact reviewed cache/fence source required")
    scope = {"__file__": str(A.CACHE), "__name__": "interpreter_cache_controls"}
    exec(compile(raw, str(A.CACHE), "exec"), scope)
    return scope


def fence(cache):
    def audit(event, arguments):
        cache["fence"](event, arguments)
        if event in {"os.fork", "os.forkpty", "os.spawn"}:
            raise PermissionError("No-guest replay denied executable escape")
    return audit


def rebuild(actual, paths):
    fn = R.with_globals(L.binding, **R.image_reads(L, paths, actual["references"]))
    rebuilt, base = fn(**paths, nonce=actual["nonce"], issuer=actual["issuer"],
                       media_digest=actual["media"]["sha256"], control_receipt_sha256=actual["control"]["receipt"]["sha256"],
                       control_boot_receipt_sha256=actual["control_boot"]["receipt"]["sha256"])
    T.need(rebuilt == actual, "Asahi629 authority and pinned base references differ")
    return base


def boot_call(delegate, plan, expected, case, phase, before, post, *, now=None):
    def call(argv, out, label, *args, **kwargs):
        if label != "qemu":
            T.need(argv[0] != QEMU, "Unexpected call to QEMU outside the exact launch seam")
            return delegate(argv, out, label, *args, **kwargs)
        T.need(argv == expected and out == A.OUT and set(before) == A.IMAGE_NAMES
               and kwargs.get("seconds") == L.G.TIMEOUT, "Pinned preboot files, QEMU argv or timeout differs")
        A.window(plan, int(time.time()) if now is None else now(), L.G.TIMEOUT)
        if case == "live":
            return delegate(argv, out, label, *args, **kwargs)
        phase("preboot-complete-qemu-denied", argv=argv, before=before)
        post()
        phase("post-qemu-rehash-replay-complete")
        raise DeniedQemu("Denied at the exact interpreter QEMU command")
    return call


def wrap(stage, record, plan, case, expected, cache, phase):
    before = {}

    def read(path, expected=None, **kwargs):
        seen = T.read(path, expected, **kwargs)
        path = Path(path)
        if expected is None and path.parent == A.OUT and path.name in A.IMAGE_NAMES and kwargs.get("collect") is False:
            T.need(path.name not in before, "Duplicate pre-QEMU file pin")
            before[path.name] = seen
        return seen

    tracked = SimpleNamespace(**(vars(L) | {"T": SimpleNamespace(**(vars(T) | {"read": read}))}))
    Parent = O.scoped_controller(tracked, stage, record, plan)

    class Guarded(Parent):
        def command(self, label, name, args, seconds, deadline):
            pairs = {"clone-control-root": (self.paths["control"] / L.CONTROL_FILES / "guest.raw", self.out / "reference.raw"),
                     "clone-asahi-target": (self.paths["seed"], self.out / "scratch.raw")}
            if label in pairs:
                source, target = pairs[label]
                T.need(name == "cp" and args == ["--sparse=always", "--reflink=never", source, target],
                       "Unexpected inherited image clone command")
                args = ["--sparse=auto", "--reflink=always", source, target]
            return super().command(label, name, args, seconds, deadline)

        def rehearse(self, actual, base, authority, digest):
            runtime = self.runtime

            def post():
                code = cache["post_rehash_code"](L, T)
                refs = actual["references"]
                values = vars(L) | R.image_reads(L, self.paths, refs, out=self.out) | dict(
                    before=before, self=self, out=self.out, control=self.paths["control"], actual=actual,
                    refs=refs, kernel=self.paths["transaction_kernel"], authority_path=authority, authority_digest=digest)
                exec(code, values)

            call = boot_call(runtime.command, plan, expected, case, phase, before, post)
            self.runtime = SimpleNamespace(**(vars(runtime) | {"command": call}))
            try:
                return super().rehearse(actual, base, authority, digest)
            finally:
                self.runtime = runtime

    return Guarded


def no_guest(case, actual, paths, stage, record, plan, expected, cache, prep_pin, binding_pin):
    sys.addaudithook(fence(cache))
    required = L.O.SIZE + L.C.INPUT_SIZE + 2 * actual["references"]["baseline"]["bytes"] + L.C.RESERVE
    T.need(not A.OUT.exists() and shutil.disk_usage(A.OUT.parent).free >= required,
           "Fresh denial output and inherited disk headroom required")
    resources_path = Path("/sys/fs/cgroup")
    quota, period = map(int, (resources_path / "cpu.max").read_text().split())
    T.need(quota == 4 * period and int((resources_path / "pids.max").read_text()) == 256,
           "Reviewed actor CPU quota or PID cap differs")
    phases = A.OUT.parent / "replay-phases.jsonl"

    def resources():
        row = cache["cgroup"]()
        T.need(row["memory.max"] == 6 << 30 and row["memory.swap.max"] == row["memory.swap.current"] == 0
               and 0 <= row["memory.current"] <= row["memory.peak"] <= 5 << 30
               and not any(row["memory.events"].get(key, 0) for key in CRITICAL),
               "Denial exceeded the reviewed memory/swap limits")
        return row

    with phases.open("xb") as stream:
        def phase(name, **fields):
            row = dict(case=case, phase=name, at_ns=time.monotonic_ns(), memory=resources(), **fields)
            stream.write((json.dumps(row, sort_keys=True) + "\n").encode())
            stream.flush()

        phase("begin", plan=record["plan"])
        refs = actual["references"]
        sources = {paths["control"] / L.CONTROL_FILES / "guest.raw": refs["baseline"], paths["seed"]: refs["seed"]}
        check_read = R.image_reads(L, paths, refs)["T"].read
        if case == "warm":
            cache["warm_cache"](T, check_read, sources, phase, resources, lambda: {})
        else:
            for path, pin in sources.items():
                with path.open("rb") as file:
                    os.posix_fadvise(file.fileno(), 0, pin["bytes"], os.POSIX_FADV_DONTNEED)
            residence = {str(path): cache["resident_bytes"](path, pin["bytes"]) for path, pin in sources.items()}
            T.need(all(value <= 1 << 20 for value in residence.values()), "Cold backed source is still resident")
            phase("source-cache-observed", resident_bytes=residence)
        base = rebuild(actual, paths)
        O.validate_plan(L, record, plan, base)
        phase("binding-complete")
        runner = wrap(stage, record, plan, case, expected, cache, phase)(actual)
        runner.runtime = L.C.module(L.C.PERL / "runtime.py")
        runner.reader = L.C.module(L.C.PERL / "frozen/independent_readback.py")
        A.OUT.mkdir(mode=0o700)
        cancel = L.module(L.CANCEL_SOURCE).Cancellation
        with cancel() as cancellation:
            denied = False
            try:
                runner.verify_preview_test(base["media"])
                try:
                    runner.rehearse(actual, base, A.BASE, binding_pin["sha256"])
                except DeniedQemu:
                    denied = True
                T.need(denied, "Did not reach the actual QEMU denial seam")
            finally:
                cancellation.cleaning = True
                retired = runner.retire(plan["nonce"])
                disk = A.OUT / "result.raw"
                if disk.exists():
                    T.need(T.ordinary(disk) == disk and disk.is_file() and disk.stat().st_nlink == 1
                           and disk.stat().st_size == L.C.RESULT_SIZE, "Unexpected denial result image")
                    reader = runner.reader
                    with reader.Ext4Reader(disk, max_nodes=64, max_file_bytes=L.G.INITRAMFS_LIMIT) as image:
                        T.need(set(image.inventory()["nodes"]) == {".", "lost+found"}, "Unexpected guest result in denial")
                    disk.unlink()
                T.need(not any((A.OUT / name).exists() for name in ("scratch.raw", "qemu.json", "qemu.stdout", "stopped-root.raw", "result.raw")),
                       "Unexpected retained guest or live QEMU evidence after denial")
                phase("retired", cleanup=retired)
        T.need(not cancellation.pending, "Denial replay cancelled")
        phase(A.PASS_DENY)
        os.fsync(stream.fileno())
    return dict(kind=A.DENIAL_KIND, status=A.PASS_DENY, authority=None, qemu_started=False, case=case,
                nonce=actual["nonce"], preparation=prep_pin, plan=record["plan"], argv=expected,
                phases=T.read(phases, cap=1 << 20, collect=False))


def actor(case, binding_sha):
    T.need(sys.flags.isolated and sys.dont_write_bytecode and A.ROOT == Path("/src")
           and os.environ.get(L.ACTOR) == "1" and case in A.CASES, "Explicit isolated guarded actor required")
    binding, binding_pin = A.selected(A.AUTHORITY)
    T.need(binding_pin["sha256"] == binding_sha, "Selected actor binding digest differs")
    prep, prep_pin = A.selected(A.PREPARATION, binding["preparation"])
    T.need(prep["kind"] == A.PREP_KIND and prep["authority"] is None
           and binding["nonce"] == prep["nonce"], "Exact unissued preparation required")
    for name, pin in prep["sources"].items():
        path = Path(name)
        T.need(not path.is_absolute() and ".." not in path.parts, "Invalid reviewed source member")
        T.read(A.ROOT / path, pin, cap=128 << 10, collect=False)
    actual, base_pin = A.selected(A.BASE)
    paths = {key: Path(value) for key, value in actual["paths"].items()}
    T.need(paths["output"] == A.OUT and {key: str(value) for key, value in paths.items()} == prep["actor_paths"],
           "Wrong selected actor geometry")
    mounted = {"stage": A.STAGE, "binding": A.AUTHORITY, "base": A.BASE, "preparation": A.PREPARATION}
    mounted |= {"scope": A.SCOPE, "quiet": A.QUIET, "ready": A.READY} if case == "live" else {"fence": A.CACHE}
    L.C.actor_boundary(paths | mounted)
    record, plan = S.checked_stage(L, A.STAGE, prep["stage"])
    T.need(record["plan"] == prep["plan"] and record["base_plan"] == actual["plan"]
           and A.derive_argv(plan, record["plan"]) == prep["expected_qemu"], "Selected guest or QEMU command changed")
    A.window(plan, int(time.time()), L.O.TRUST_ALLOWANCE)
    expected = prep["expected_qemu"]
    if case != "live":
        T.need(actual["issuer"] is None and base_pin == prep["base"]
               and binding == dict(kind=A.DENIAL_KIND, authority=None, preparation=prep_pin, case=case,
                                   nonce=plan["nonce"]), "A denial must use the exact unissued actor binding")
        return no_guest(case, actual, paths, A.STAGE, record, plan, expected, checked_cache(), prep_pin, base_pin)
    A.grant(binding, prep, prep_pin, case, int(time.time()))
    ready, _ = A.selected(A.READY, binding["readiness"])
    T.read(A.QUIET, binding["quiet"], cap=128 << 10, collect=False)
    T.need(ready["kind"] == A.READY_KIND and ready["authority"] is None and ready["preparation"] == prep_pin
           and ready["nonce"] == plan["nonce"] and ready["prior_denials"] == binding["prior_denials"]
           and ready["quiet"] == binding["quiet"], "Fresh live readiness or both denial receipts differ")
    scope, _ = A.selected(A.SCOPE, ready["scope"])
    T.need(base_pin == ready["base"] and T.pin(T.encoded(actual | {"issuer": None})) == prep["base"],
           "Issued base changed outside the reviewed issuer field")
    O.validate_authority(L, actual, base_pin, scope, record, plan)
    return wrap(A.STAGE, record, plan, case, expected, None, None)(actual).run_asahi629(A.BASE, base_pin["sha256"])


if __name__ == "__main__":
    try:
        case, binding = sys.argv[1:]
        report = actor(case, binding)
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit("Guarded interpreter actor refused: " + str(error)) from error
    print(T.encoded(report).decode("ascii"), end="", flush=True)
    raise SystemExit(int(report["status"] not in (A.PASS_DENY, L.G.PASS)))
