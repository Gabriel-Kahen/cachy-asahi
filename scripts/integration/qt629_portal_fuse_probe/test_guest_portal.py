# SPDX-License-Identifier: MIT
"""Check the sealed portal guest and the Asahi629 checkpoint without booting."""

from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
A = SimpleNamespace(**run_path(str(HERE / "documents_actor.py")))
S = SimpleNamespace(**run_path(str(HERE / "screencast_capsule.py")))
T, G, O = A.T, A.G, A.L.O
exercise = run_path(str(REPO / "scripts/install/asahi629_trial/test_guest.py"))["exercise"]
NONCE = "a" * 32


def stage(destination, sources):
    pins = {}
    for role in sorted(sources):
        path = destination / role
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = A.ALIASES.get(role, REPO / role).read_bytes()
        path.write_bytes(raw)
        pins[role] = T.pin(raw)
    return pins


def documents_plan(pins):
    return {"nonce": NONCE, "code": pins, "documents_portal": {
        "kind": G.DOCUMENTS_KIND, "probe_sha256": pins[G.DOCUMENTS_PROBE]["sha256"],
        "atspi_sha256": pins[G.DOCUMENTS_ATSPI]["sha256"],
    }}


def documents_receipt():
    ready = {"status": "PASS_DOCUMENTS_FUSE_READINESS_ONLY", "nonce": NONCE,
             "retirement": "NOT RUN", "screencast": "NOT RUN", "physical_m2": "NOT RUN",
             "documents": {"pid": 34, "supervisor_pid": 31, "start_ticks": 354,
                           "mount_namespace": 101, "owner": ":1.4"},
             "mount": {"id": 83, "device": "0:48", "point": "/tmp/qtc-8owuxg_1/doc", "filesystem": "fuse.portal"}}
    return {"kind": G.DOCUMENTS_KIND, "status": "PASS_DOCUMENTS_FUSE_COMMISSIONING",
            "nonce": NONCE, "parent_mount_namespace": 100, "mount_namespace": 101,
            "helper_capability_bound": "0x200084", "staging_retired": True,
            "screencast": "NOT RUN", "physical_m2": "NOT RUN",
            "fuse": {"device": "10:229", "device_filesystem": "devtmpfs", "kernel_filesystem": "fuse"},
            "retirement": {"readiness": ready, "documents_exit": 0, "mount_absent_twice": True,
                           "helper": {"pid": 35, "start_ticks": 358, "exit": 0, "adopted": True}}}


class PortalGuest(TestCase):
    def test_both_profiles_run_after_verified_rollback_and_publish_only_after_cleanup(self):
        for role, leaf, mark, checkpoint in (
            ("documents_portal", G.DOCUMENTS_RECEIPT, "DOCUMENTS_PORTAL", "documents_checkpoint"),
            ("screencast_portal", G.SCREENCAST_RECEIPT, "SCREENCAST_PORTAL", "screencast_checkpoint"),
        ):
            for refused in (False, True):
                with self.subTest(role=role, refused=refused), TemporaryDirectory() as root:
                    self.check_execution(Path(root), role, leaf, mark, checkpoint, refused)

    def check_execution(self, root, role, leaf, mark, checkpoint, refused):
        body = T.encoded({"fixture": role})
        events = []

        def retire_mounts():
            self.assertFalse((root / "work/evidence" / leaf).exists())
            events.append("retired")

        def mount_api(_target, _env, mounts):
            events.append("mounted")
            mounts.callback(retire_mounts)

        def execute(api, ops, plan):
            plan[role] = {"fixture": "selected"}

            def portal(_api, selected, _env, deadline):
                self.assertIs(selected, plan)
                self.assertEqual(events, ["mounted"])
                self.assertEqual((ops.WORK / "evidence/rollback.lock").read_bytes(),
                                 (ops.IN / "rollback.lock").read_bytes())
                check = G.command_plan(ops, plan["media"])["check-rollback"]
                self.assertEqual(G.subprocess.Popen.call_args.args[0], check)
                self.assertGreater(deadline, time.monotonic())
                events.append("checkpoint")
                if refused:
                    raise ValueError("fixture portal refused")
                return body

            with patch.object(api, "target_api_mounts", side_effect=mount_api), patch.object(G, checkpoint, side_effect=portal):
                return G.execute(api, ops, plan)

        def review(api, ops, evidence, plan, result, seen, *, held):
            G.review_extra(api, ops, evidence, plan, result, seen, held=held or refused)

        worker = SimpleNamespace(**(vars(G) | {"execute": execute, "review_extra": review}))
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            _, plan, evidence, result, _, status, mutations = exercise(T, worker, O, root, expired=False)
        self.assertEqual(events, ["mounted", "checkpoint", "retired"])
        self.assertEqual(mutations, ["forward", "rollback"])
        self.assertEqual(result["cleanup"], T.pin((evidence / "cleanup.json").read_bytes()))
        self.assertIs(T.decode((evidence / "cleanup.json").read_bytes())["completed"], True)
        if refused:
            self.assertEqual((status, result["status"], result["phase"]), (75, G.HOLD, role.replace("_", "-")))
            self.assertNotIn(role, result)
            self.assertFalse((evidence / leaf).exists())
            self.assertEqual(stdout.getvalue(), "")
        else:
            self.assertEqual((status, result["status"]), (0, G.PASS))
            self.assertEqual((evidence / leaf).read_bytes(), body)
            self.assertEqual(result[role], T.pin(body))
            self.assertEqual(stdout.getvalue(), f'{mark} {plan["nonce"]} PASS {T.pin(body)["sha256"]}\n')

    def test_documents_boot_refuses_missing_conflicting_or_repeated_selection(self):
        pins = {leaf: T.pin(leaf.encode()) for leaf in G.DOCUMENTS_CODE}
        plan = documents_plan(pins)
        markers = sorted(G.DOCUMENTS_MARKERS)
        G.documents_selection(T, {}, ["ro"])
        G.documents_selection(T, plan, ["ro", *markers])
        altered = plan["documents_portal"] | {"atspi_sha256": "0" * 64}
        for proposed, cmdline in (({}, markers), (plan, markers[1:]), (plan, markers + markers[:1]),
                                  (plan, markers + [S.INTEGRATED]), (plan | {"code": {}}, markers),
                                  (plan | {"documents_portal": altered}, markers)):
            with self.subTest(cmdline=cmdline), self.assertRaises(ValueError):
                G.documents_selection(T, proposed, cmdline)

    def test_documents_checkpoint_rehashes_the_frozen_guest_alias_and_reads_the_receipt(self):
        with TemporaryDirectory() as root:
            destination = Path(root)
            pins = stage(destination, G.DOCUMENTS_CODE)
            self.assertEqual(pins[G.DOCUMENTS_ATSPI], A.ALIAS_PINS[G.DOCUMENTS_ATSPI])
            plan = documents_plan(pins)
            fixture = documents_receipt()
            child = SimpleNamespace(returncode=0, stdout=T.encoded(fixture), stderr=b"")
            command = Mock(return_value=child)
            load = G.pinned_module

            def load_module(path, pin):
                loaded = load(path, pin)
                if path == destination / G.DOCUMENTS_ATSPI:
                    loaded.command = command
                return loaded

            with (patch.object(G, "GUEST_CODE", destination), patch.object(G, "pinned_module", side_effect=load_module),
                  patch.object(G.time, "monotonic", return_value=300)):
                bad = pins | {G.DOCUMENTS_ATSPI: dict(pins[G.DOCUMENTS_ATSPI], sha256="0" * 64)}
                with self.assertRaisesRegex(ValueError, "Changed pinned bytes: run.py"):
                    G.documents_checkpoint(T, plan | {"code": bad}, {}, 350)
                command.assert_not_called()
                self.assertEqual(G.documents_checkpoint(T, plan, {}, 350), child.stdout)
                self.assertEqual(command.call_args.kwargs["seconds"], 50)
                fixture["retirement"]["helper"]["pid"] = fixture["retirement"]["readiness"]["documents"]["pid"]
                child.stdout = T.encoded(fixture)
                with self.assertRaisesRegex(ValueError, "bound process identities"):
                    G.documents_checkpoint(T, plan, {}, 350)

    def test_screencast_boot_requires_separate_documents_receipt_and_exact_source_bytes(self):
        with TemporaryDirectory() as root:
            destination = Path(root)
            pins = stage(destination, G.SCREENCAST_CODE)
            plan = {"nonce": NONCE, "code": pins,
                    "screencast_portal": {"kind": S.KIND, "documents_stopped": S.DOCUMENTS_STOPPED}}
            base = A.C.qemu_argv(Path("/out/qt629"), NONCE, "aaaaaaaa-01", "b" * 64, "c" * 64)
            argv = S.derive(base, kind=S.KIND, nonce=NONCE, base_sha256=S.argv_digest(base), actor=S.ACTOR, pins=S.PINS)
            tokens = argv[25].split()
            with patch.object(G, "GUEST_CODE", destination):
                G.screencast_selection(T, plan, tokens)
                with self.assertRaisesRegex(ValueError, "commissioned Documents"):
                    G.screencast_selection(T, plan | {"screencast_portal": {"kind": S.KIND}}, tokens)
                with self.assertRaisesRegex(ValueError, "Documents-only boot selection"):
                    G.screencast_selection(T, plan, [*tokens, A.CAPSULE.MARKERS[1]])
                path = destination / G.DOCUMENTS_ATSPI
                raw = path.read_bytes()
                self.assertEqual(raw[-1:], b"\n")
                path.write_bytes(raw[:-1] + b" ")
                with self.assertRaisesRegex(ValueError, "Changed pinned bytes: run.py"):
                    G.screencast_selection(T, plan, tokens)


if __name__ == "__main__":
    main()
