# SPDX-License-Identifier: MIT
"""Derive and run the selected Documents checkpoint through the Asahi629 actor."""

import argparse
from hashlib import sha256
import importlib.util
import os
from pathlib import Path
import stat
import sys
import time
from types import FunctionType, ModuleType, SimpleNamespace

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[2]
LANE = HERE.relative_to(SOURCE)
PREPARATION = Path("/inputs/preparation.json")
GUEST_PLAN = Path("/inputs/guest-plan.json")
BINDING = Path("/inputs/authority.json")
PRECEDING = Path("/inputs/preceding-authority.json")
CACHE = Path("/inputs/cache-controls.py")
ACTOR_OUT = Path("/out/qt629")
ACTOR_PATHS = {"staging": Path("/inputs/staging"), "seed": Path("/inputs/seed/seed-root.img"),
               "control": Path("/inputs/control"), "control_boot": Path("/inputs/control-boot"),
               "transaction_kernel": Path("/inputs/transaction-kernel"), "output": ACTOR_OUT}
SUCCESSOR = {"kernel": Path("/inputs/successor/Image"), "config": Path("/inputs/successor/config"),
             "qemu": Path("/usr/bin/qemu-system-aarch64")}
PREP_KIND = "DOCUMENTS_PORTAL_PREPARATION_V1"
AUTH_KIND = "DOCUMENTS_PORTAL_ROOT_AUTHORITY_V1"
REPLAY_KIND = "DOCUMENTS_PORTAL_REPLAY_BINDING_V1"
CACHE_PIN = "718a1e24e8cc4f4f8828589f8aca3be5d98df55852101577ae345a853d2ae023"
PREVIOUS = {"bytes": 7685, "sha256": "fc727bb745bc16a917917b1e32a2aa3f7809e910ecc8db355562499361461ea3"}
FRESH_PREVIEW = {"bytes": 200263, "sha256": "ca7226387caad15508c2a1853a5a75c996f366cc824713e7b1095aef90a921f8"}
DOC_RECEIPT = "documents-portal.json"
STAGED_KERNEL = "Documents-Image"
SUCCESSOR_FIELD = "documents_successor"
REPLAY_PASS = "PASS_DOCUMENTS_PREBOOT_NO_GUEST"
ADMISSION_MOUNTS = {}


def verify_admission(_packet):
    pass

EXTRA = {str(LANE / leaf): SOURCE / LANE / leaf for leaf in
         ("capsule.py", "commission.py", "lifetime.py", "probe.py", "receipt.py")}
ATSPI = "scripts/integration/qt629_atspi_probe/run.py"
AT_SPI_SOURCE = HERE / "frozen/atspi.py"
GUEST_SOURCE = HERE / "frozen/asahi629_guest.py"
ALIASES = {"asahi-guest.py": GUEST_SOURCE, ATSPI: AT_SPI_SOURCE}
ALIAS_PINS = {
    "asahi-guest.py": {"bytes": 29940, "sha256": "008aef20cb259d7f366e3fa05ec28c9151e8ddf80563c8e7d9708ef1e813a8dd"},
    ATSPI: {"bytes": 14481, "sha256": "5900ac2eaa7485c90172af8217d55d50547fea6d9b7ad10872d7e2ac5b52ce32"},
}


def module(path):
    spec = importlib.util.spec_from_file_location("docs_actor_" + path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


L = module(SOURCE / "scripts/install/asahi629_trial/controller.py")
CAPSULE = module(HERE / "capsule.py")
T, C = L.T, L.C
need = T.need
SUCCESSOR_PINS = {role: dict(bytes=size, sha256=digest) for role, (size, digest) in CAPSULE.PINS.items()}


def portal_guest():
    raw = T.read(GUEST_SOURCE, ALIAS_PINS["asahi-guest.py"], cap=128 << 10)
    guest = ModuleType("asahi629_portal_guest")
    # At the host import the sealed worker locates its pinned base beside
    # the stock guest. The staged worker keeps its original /trial-code alias.
    guest.__file__ = L.G.__file__
    exec(compile(raw, str(GUEST_SOURCE), "exec"), vars(guest))
    return guest


G = portal_guest()


def bound(function, **bindings):
    clone = FunctionType(function.__code__, function.__globals__ | bindings, function.__name__,
                         function.__defaults__, function.__closure__)
    clone.__kwdefaults__ = function.__kwdefaults__
    return clone


def portal_selection(extra):
    base, pins = L.selection()
    selected = extra | ALIASES
    return (base | selected,
            pins | {leaf: T.read(path, ALIAS_PINS.get(leaf), cap=128 << 10, collect=False)
                    for leaf, path in selected.items()})


def selection():
    return portal_selection(EXTRA)


def selected_sources():
    paths, _ = selection()
    return L.source_pins() | {
        path.relative_to(SOURCE).as_posix(): T.read(path, cap=128 << 10, collect=False)
        for path in (*paths.values(), HERE / "documents_actor.py")
    }


def init_bytes():
    plain = T.read(L.BASE / "guest-init.sh", cap=128 << 10)
    large = {name: G.INITRAMFS_LIMIT for name in G.GENERATED.values()}
    return L.B.project(T, plain, L.O.UUID, G.NAMES | {DOC_RECEIPT}, large)


def add_checkpoint(base, code):
    return base | {"code": code, "documents_portal": {
        "kind": CAPSULE.KIND, "probe_sha256": code[str(LANE / "probe.py")]["sha256"],
        "atspi_sha256": code[ATSPI]["sha256"],
    }}


def plan_from_staging(staging, nonce):
    raw = T.read(staging / "manifest.json", FRESH_PREVIEW, cap=L.O.PLAN_LIMIT)
    media = T.decode(raw)
    need(T.encoded(media) == raw, "Fresh Preview is not canonical")
    L.O.check_current_trust(T, media, int(time.time()))
    return add_checkpoint({"kind": G.BOOT, "nonce": nonce, "manifest": FRESH_PREVIEW, "media": media}, selection()[1])


def exact(path, ref=None, *, cap=128 << 10):
    raw = T.read(path, ref, cap=cap)
    value = T.decode(raw)
    need(T.encoded(value) == raw, "Noncanonical sealed Documents operand: " + path.name)
    return value, T.pin(raw)


def original_argv(plan):
    nonce = plan["nonce"]
    partition = f"{int(nonce[:8], 16) or 1:08x}-01"
    return C.qemu_argv(ACTOR_OUT, nonce, partition, T.pin(T.encoded(plan))["sha256"],
                       plan["code"]["asahi-guest.py"]["sha256"])


def selected_argv(base, nonce, base_sha):
    return CAPSULE.derive(base, kind=CAPSULE.KIND, nonce=nonce, base_sha256=base_sha,
                          actor=CAPSULE.ACTOR, pins=CAPSULE.PINS)


def bounded_image(path, expected):
    path = T.ordinary(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    chunk, size = 1 << 20, expected["bytes"]
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as stream:
        fd = stream.fileno()
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == size > 0
             and size % os.sysconf("SC_PAGE_SIZE") == 0, "Unexpected selected image shape")
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)
        digest = sha256()
        for offset in range(0, size, chunk):
            length = min(chunk, size - offset)
            data = stream.read(length)
            need(len(data) == length, "Short selected image read")
            digest.update(data)
            os.posix_fadvise(fd, offset, length, os.POSIX_FADV_DONTNEED)
        need(not stream.read(1) and digest.hexdigest() == expected["sha256"]
             and T.identity(before) == T.identity(os.fstat(fd)) == T.identity(path.lstat()),
             "Selected image data or identity changed: " + path.name)
    return expected


def reader_for(images, before=None):
    def read(path, expected=None, *, cap=T.MAX_MEMBER, collect=True, observed=None, allowed_links=(1,)):
        path = Path(path)
        if path in images:
            fixed = images[path]
            need(expected == fixed and cap == fixed["bytes"] and not collect and observed is None
                 and allowed_links == (1,), "Unexpected pinned image check: " + str(path))
            value = bounded_image(path, fixed)
        else:
            value = T.read(path, expected, cap=cap, collect=collect, observed=observed, allowed_links=allowed_links)
        if before is not None and path.parent == ACTOR_OUT and path.name in ("Image", "boot.raw", "inputs.raw") and expected is None:
            need(not collect and path.name not in before, "Unexpected preboot observation")
            before[path.name] = value
        return value

    return SimpleNamespace(**(vars(T) | {"read": read}))


def export(reader, disk, dest, *, held):
    guest = SimpleNamespace(**(vars(G) | {"NAMES": G.NAMES | {DOC_RECEIPT}}))
    return bound(L.export, G=guest)(reader, disk, dest, held=held)


class DeniedQemu(ValueError):
    """The controller reached its exact QEMU command under a no-guest binding."""


def actor(case, binding_sha):
    need(sys.flags.isolated and sys.dont_write_bytecode and SOURCE == Path("/src")
         and os.environ.get(L.ACTOR) == "1", "Expected the selected isolated actor")
    C.actor_boundary(ACTOR_PATHS | {"preparation": PREPARATION, "authority": BINDING, "plan": GUEST_PLAN,
                                    "preceding": PRECEDING, "successor": SUCCESSOR["kernel"],
                                    "successor_config": SUCCESSOR["config"]} | ADMISSION_MOUNTS)
    binding, binding_pin = exact(BINDING)
    need(binding_pin["sha256"] == binding_sha, "Selection digest differs")
    if case == "live":
        need(binding["kind"] == AUTH_KIND and binding["issuer"] == "Root"
             and set(binding["replays"]) == {"cold", "warm"}, "Live Documents authority differs")
        cache = None
    else:
        need(binding["kind"] == REPLAY_KIND and binding["case"] == case and binding["authority"] is None,
             "No-guest replay selection differs")
        cache = {"__file__": str(CACHE), "__name__": "documents_cache_controls"}
        code = T.read(CACHE, cap=128 << 10)
        need(T.pin(code)["sha256"] == CACHE_PIN, "Exact retained no-guest cache controls required")
        exec(compile(code, str(CACHE), "exec"), cache)
        sys.addaudithook(cache["fence"])
    packet, prep_pin = exact(PREPARATION, binding["preparation"])
    nonce = packet["nonce"]
    need(packet["kind"] == PREP_KIND and packet["authority"] is None and binding["nonce"] == nonce
         and packet["preview"] == FRESH_PREVIEW and packet["preceding_authority"] == PREVIOUS
         and packet["source"] == selected_sources() and packet["successor"] == SUCCESSOR_PINS,
         "Prepared Documents operands differ")
    previous, _ = exact(PRECEDING, PREVIOUS)
    plan, _ = exact(GUEST_PLAN, packet["plan"], cap=L.O.PLAN_LIMIT)
    need(plan == plan_from_staging(ACTOR_PATHS["staging"], nonce)
         and T.pin(init_bytes()) == packet["init"], "Prepared plan or guest init differs")
    CAPSULE.verify_inputs(SUCCESSOR)
    verify_admission(packet)

    stock = original_argv(plan)
    base_sha = CAPSULE.argv_digest(stock)
    expected = selected_argv(stock, nonce, base_sha)
    need(packet["base_qemu_sha256"] == base_sha and packet["qemu_sha256"] == CAPSULE.argv_digest(expected),
         "Prepared QEMU derivation differs")

    refs = previous["references"]
    sources = {ACTOR_PATHS["control"] / L.CONTROL_FILES / "guest.raw": refs["baseline"],
               ACTOR_PATHS["seed"]: refs["seed"]}
    scoped = reader_for(sources)
    before = {}
    image_reader = reader_for(sources | {ACTOR_OUT / "reference.raw": refs["baseline"],
                                          ACTOR_OUT / "scratch.raw": refs["seed"]}, before)
    critical = ("max", "oom", "oom_kill", "oom_group_kill")
    peak = 0

    def resources():
        nonlocal peak
        row = cache["cgroup"]()
        peak = max(peak, row["memory.peak"])
        need(row["memory.max"] == 6 << 30 and row["memory.swap.max"] == row["memory.swap.current"] == 0
             and peak <= 5 << 30 and not any(row["memory.events"].get(key, 0) for key in critical),
             "Replay exceeded its memory, swap or limit guard")
        return row

    def phase(name, **fields):
        row = dict(case=case, phase=name, at_ns=time.time_ns(), memory=resources(), **fields)
        with (ACTOR_OUT.parent / "replay-phases.jsonl").open("ab") as stream:
            stream.write(T.encoded(row).replace(b"\n", b" ") + b"\n")

    if cache:
        phase("begin", plan=packet["plan"])
        if case == "cold":
            for path, pin in sources.items():
                with path.open("rb") as stream:
                    os.posix_fadvise(stream.fileno(), 0, pin["bytes"], os.POSIX_FADV_DONTNEED)
            resident = {str(path): cache["resident_bytes"](path, pin["bytes"]) for path, pin in sources.items()}
            need(all(count <= 1 << 20 for count in resident.values()), "Cold backed sources remain resident")
            phase("source-cache-observed", resident_bytes=resident)
        else:
            cache["warm_cache"](T, scoped.read, sources, phase, resources, lambda: {})
        for path, pin in sources.items():
            try:
                scoped.read(path, pin, cap=pin["bytes"] + 1, collect=False)
            except ValueError as error:
                need("Unexpected pinned image check" in str(error), "Unexpected image refusal")
            else:
                raise ValueError("Changed pinned-image check accepted")
        phase("input-selection-refusal")

    actual, packed_base = bound(L.binding, T=scoped, control_refs=bound(L.control_refs, T=scoped))(
        **ACTOR_PATHS, nonce=nonce, issuer="Root", media_digest=FRESH_PREVIEW["sha256"],
        control_receipt_sha256=previous["control"]["receipt"]["sha256"],
        control_boot_receipt_sha256=previous["control_boot"]["receipt"]["sha256"])
    need(all(actual[key] == previous[key] for key in ("actor_image", "tools", "control", "control_boot", "references"))
         and actual["source"] == L.source_pins() and add_checkpoint(packed_base, selection()[1]) == plan,
         "Original tool, source, media, or control provenance differs")
    actual = actual | {"plan": packet["plan"], "init": packet["init"]}
    staged_image = ACTOR_OUT / STAGED_KERNEL

    def qemu_argv(*args):
        supplied = C.qemu_argv(*args)
        need(supplied == stock, "Controller base argv differs")
        return expected

    class DocumentsActor(L.Controller):
        def command(self, label, name, args, seconds, deadline):
            clones = {"clone-control-root": (next(iter(sources)), self.out / "reference.raw"),
                      "clone-asahi-target": (ACTOR_PATHS["seed"], self.out / "scratch.raw")}
            if label in clones:
                source, destination = clones[label]
                need(name == "cp" and args == ["--sparse=always", "--reflink=never", source, destination],
                     "Exact disposable clone operands required")
                args = ["--sparse=auto", "--reflink=always", source, destination]
            return super().command(label, name, args, seconds, deadline)

        def rehearse(self, actual, chosen, path, digest):
            C.checked_copy(SUCCESSOR["kernel"], staged_image, SUCCESSOR_PINS["kernel"])
            staged_image.chmod(0o444)
            invoke = self.runtime.command

            def qemu_command(argv, out, role, *args, **kwargs):
                if role != "qemu":
                    return invoke(argv, out, role, *args, **kwargs)
                need(argv == expected and out == ACTOR_OUT and set(before) == {"Image", "boot.raw", "inputs.raw"},
                     "Exact protected preboot operands differ")
                before[STAGED_KERNEL] = T.read(staged_image, SUCCESSOR_PINS["kernel"],
                                                   cap=CAPSULE.PINS["kernel"][0], collect=False)
                if cache:
                    phase("preboot-complete-qemu-denied", argv=argv, before=before)
                    code = cache["post_rehash_code"](L, T)
                    values = vars(L) | dict(T=image_reader, before=before, out=out,
                        control=self.paths["control"], actual=actual, refs=refs, self=self,
                        kernel=self.paths["transaction_kernel"], authority_path=path, authority_digest=digest,
                        control_refs=bound(L.control_refs, T=image_reader))
                    exec(code, values)
                    CAPSULE.verify_inputs(SUCCESSOR)
                    verify_admission(packet)
                    need(selected_sources() == packet["source"], "Prepared inputs changed during denial replay")
                    phase("post-qemu-rehash-replay-complete")
                    raise DeniedQemu("Owned replay blocked QEMU at the selected command")
                started = time.time_ns()
                try:
                    return invoke(argv, out, role, *args, **kwargs)
                finally:
                    (out / "vm-observation.json").write_bytes(T.encoded({
                        "nonce": nonce, "inputs_verified_at_ns": started, "vm_exited_at_ns": time.time_ns()}))

            self.runtime.command = qemu_command
            try:
                rebuilt = bound(L.Controller.rehearse,
                    T=image_reader, C=SimpleNamespace(**(vars(C) | {"qemu_argv": qemu_argv})),
                    control_refs=bound(L.control_refs, T=image_reader), init_bytes=init_bytes,
                    copy_transport=bound(L.copy_transport, selection=selection), export=export)
                report = rebuilt(self, actual, chosen, path, digest)
                CAPSULE.verify_inputs(SUCCESSOR)
                verify_admission(packet)
                need(selected_sources() == packet["source"], "Prepared sources changed during Documents guest")
                return report | {SUCCESSOR_FIELD: SUCCESSOR_PINS, "base_qemu_sha256": base_sha}
            finally:
                self.runtime.command = invoke

        def retire(self, nonce):
            result = super().retire(nonce)
            if staged_image.exists():
                T.read(staged_image, SUCCESSOR_PINS["kernel"], cap=CAPSULE.PINS["kernel"][0], collect=False)
                staged_image.unlink()
                result["retired"].append(staged_image.name)
            need(not os.path.lexists(staged_image), "Private successor image survived retirement")
            return result

    run = bound(L.Controller.run_asahi629, binding=lambda **_: (actual, plan))
    report = run(DocumentsActor(actual), BINDING, binding_sha)
    if cache:
        need(report.get("failure", {}).get("category") == "DeniedQemu" and
             report["cleanup"]["qemu_absent_twice"] is True and report["cleanup"]["disposable_media_absent"] is True
             and "cleanup_failure" not in report and "signals" not in report and not (ACTOR_OUT / "qemu.json").exists(),
             "No-guest replay did not prove denial and retirement: " + str(report.get("failure")))
        phase("replay-and-retirement-complete")
        report = {"status": REPLAY_PASS, "authority": None, "nonce": nonce, "case": case,
                  "preparation": prep_pin, "plan": packet["plan"], "argv": expected, "peak": peak,
                  "qemu": "NOT RUN", "actor": T.read(ACTOR_OUT / "report.json", cap=128 << 10, collect=False)}
    print(T.encoded(report).decode(), end="", flush=True)
    return int(report["status"] not in (G.PASS, REPLAY_PASS))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("cold", "warm", "live"))
    parser.add_argument("binding_sha")
    args = parser.parse_args()
    return actor(args.case, args.binding_sha)


if __name__ == "__main__":
    raise SystemExit(main())
