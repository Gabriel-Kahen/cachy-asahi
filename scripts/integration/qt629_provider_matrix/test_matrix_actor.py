# SPDX-License-Identifier: MIT
"""Synthetic guards for joined denial preparation and packing."""

from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


A = run_path(str(Path(__file__).with_name("matrix_actor.py")))
B, L, T = (A[name] for name in ("B", "L", "T"))
M, P = B["M"], B["P"]
LOCAL = A["read_joined"].__globals__
NONCE = "1" * 32


class JoinedFixture(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.stage = self.root / "joined"
        self.qt = self.root / "qt-media"
        self.qt.mkdir()
        self.plan_path = self.root / "guest-plan.json"
        self.enterContext(patch.dict(LOCAL, {"JOINED": self.stage, "QT_MEDIA": self.qt}))
        self.enterContext(patch.dict(A["S"], {"GUEST_PLAN": self.plan_path}))
        self.confined = self.enterContext(patch.object(A["C"], "actor_boundary"))
        self.profile = dict(kind=P["PARITY_KIND"], official_version="6.12.0-3", project_version="6.12.0-4",
                            recipe=P["PARITY_RECIPE"],
                            test_review=dict(fingerprint="C" * 40, certificate=T.pin(b"public certificate"),
                                             signature=T.pin(b"detached"), not_before=100, not_after=10_000),
                            **{name: T.pin(name.encode()) for name in P["PARITY_INPUT_CAPS"]})
        manifest = {"keys": {"preview-test": {"fingerprint": "D" * 40, "not_before": 100, "not_after": 20_000}}}
        roles = M["fixed_media"](self.profile).keys() | M["test_media"](self.profile) | M["WESTON_MEDIA"]
        bodies = {leaf: leaf.encode() for leaf in roles}
        bodies.update({"test-certificate.gpg": b"public certificate", P["project_name"](self.profile) + ".sig": b"detached"})
        qt_media = {"qt-replacement/" + leaf: T.pin(body) for leaf, body in bodies.items()}
        for leaf, body in bodies.items():
            (self.qt / leaf).write_bytes(body)
        paths, sources = B["commit_sources"]()
        self.plan, files, base, argv = B["plan_and_argv"](paths, sources, NONCE, manifest, qt_media, self.profile, L.init_bytes())
        for leaf, body in files.items():
            path = self.stage / leaf
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        self.plan_path.write_bytes(files["code/plan.json"])
        preview = self.plan["manifest"]
        digests = A["CAPSULE"].argv_digest
        self.joined = dict(kind=B["KIND"], authority=None, execution="NOT RUN", custody="UNISSUED_SOURCE_ONLY",
                           trust="CURRENT_QT_TEST_INPUTS_VERIFIED", nonce=NONCE,
                           preview={"manifest": preview}, retained={"authority": A["S"]["PREVIOUS"]},
                           successor=A["S"]["SUCCESSOR_PINS"], source=sources,
                           documents_stopped=A["CAPSULE"].DOCUMENTS_STOPPED, witnesses=self.plan[B["FIELD"]],
                           staged={leaf: T.pin(body) for leaf, body in files.items()},
                           boot_argv=dict(stock_sha256=digests(base), joined_sha256=digests(argv), joined=argv),
                           media={"inputs/" + role: pin | {"path": "/sealed/" + role} for role, pin in qt_media.items()})
        self.packet = dict(kind=A["PREP_KIND"], authority=None, nonce=NONCE, source=sources, preview=preview,
                           preceding_authority=A["S"]["PREVIOUS"], successor=A["S"]["SUCCESSOR_PINS"],
                           plan=T.pin(files["code/plan.json"]), init=T.pin(files["guest-init.sh"]),
                           base_qemu_sha256=digests(base), qemu_sha256=digests(argv),
                           actor_source=T.read(A["ACTOR_SOURCE"], cap=B["SOURCE_CAP"], collect=False))
        self.write_joined()

    def write_joined(self):
        raw = T.encoded(self.joined)
        (self.stage / B["PREPARATION"]).write_bytes(raw)
        self.packet["joined_preparation"] = T.pin(raw)

    def test_exact_stage_reproduces_pins_roles_and_qemu(self):
        plan, profile, paths = A["read_joined"](self.packet, 200)
        self.assertEqual((plan, profile), (self.plan, self.profile))
        self.assertEqual(paths.keys(), plan["qt_media"].keys())
        self.confined.assert_called_once_with({"qt-" + role: path for role, path in paths.items()})

    def test_self_rehashed_foreign_qemu_is_refused(self):
        self.joined["boot_argv"]["joined"][12] = "4096"
        self.write_joined()
        with self.assertRaisesRegex(ValueError, "exact QEMU"):
            A["read_joined"](self.packet, 200)

    def test_changed_worker_or_selected_media_is_refused(self):
        worker = self.stage / "code/asahi-guest.py"
        raw = worker.read_bytes()
        worker.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            A["read_joined"](self.packet, 200)
        worker.write_bytes(raw)
        (self.qt / "test-certificate.gpg").write_bytes(b"crossed public cert")
        with self.assertRaisesRegex(ValueError, "Changed pinned bytes|Expected file length"):
            A["read_joined"](self.packet, 200)

    def test_new_role_and_exhausted_trust_are_refused(self):
        extra = self.qt / "other"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "Exact read-only Qt media"):
            A["read_joined"](self.packet, 200)
        extra.unlink()
        with self.assertRaisesRegex(ValueError, "guarded guest allowance"):
            A["read_joined"](self.packet, self.profile["test_review"]["not_after"] - L.O.TRUST_ALLOWANCE)

    def test_pack_keeps_base_media_and_runtime_aliases(self):
        output = self.root / "output"
        stock_files = {"code/asahi-guest.py": b"stock worker", "code/plan.json": b"stock plan",
                       "inputs/manifest.json": b"selected manifest", "runtime/tool": b"same runtime"}

        def base_pack(_staging, plan, root):
            self.assertEqual(plan["code"], {"asahi-guest.py": T.pin(stock_files["code/asahi-guest.py"])})
            for role, raw in stock_files.items():
                path = root / role
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
            return {role: T.pin(raw) for role, raw in stock_files.items()}, {"runtime/tool-link": "tool"}, set()

        with patch.object(L, "copy_transport", base_pack), patch.object(L, "selection", return_value=(
            {}, {"asahi-guest.py": T.pin(stock_files["code/asahi-guest.py"])},
        )):
            pins, aliases, directories = A["packed_joined"](self.root / "unused", self.plan, output)
        self.assertEqual((output / "inputs/manifest.json").read_bytes(), stock_files["inputs/manifest.json"])
        self.assertEqual((output / "runtime/tool").read_bytes(), stock_files["runtime/tool"])
        self.assertEqual(aliases, {"runtime/tool-link": "tool"})
        self.assertEqual(pins["code/plan.json"], T.pin(T.encoded(self.plan)))
        self.assertEqual(pins["code/asahi-guest.py"], self.plan["code"]["asahi-guest.py"])
        for role, pin in self.plan["qt_media"].items():
            self.assertEqual(pins["inputs/" + role], pin)
            self.assertIn("inputs/qt-replacement", directories)


class Authority(unittest.TestCase):
    def test_live_is_refused_without_loading_actor_inputs(self):
        with patch.object(A["C"], "actor_boundary") as boundary, self.assertRaisesRegex(ValueError, "only admits cold and warm"):
            A["actor"]("live", "0" * 64)
        boundary.assert_not_called()

    def test_both_denials_bind_the_retained_owner_status_before_actor_work(self):
        packet = {"nonce": NONCE, "preview": T.pin(b"preview")}
        prep = T.pin(b"selected actor preparation")

        def inert_retained_actor(case, digest):
            self.assertEqual(case, selected_case)
            self.assertEqual(digest, selected_binding["sha256"])
            self.assertEqual(globals()["REPLAY_PASS"], "PASS_SCREENCAST_PREBOOT_NO_GUEST")
            self.assertEqual(globals()["REPLAY_KIND"], A["REPLAY_KIND"])
            return 0

        for selected_case in ("cold", "warm"):
            with self.subTest(case=selected_case):
                value = {"kind": A["REPLAY_KIND"], "authority": None, "case": selected_case,
                         "nonce": NONCE, "preparation": prep}
                selected_binding = T.pin(T.encoded(value))
                with (patch.object(A["D"], "SOURCE", Path("/src")),
                      patch.object(A["D"], "actor", inert_retained_actor),
                      patch.object(A["D"], "exact", side_effect=[(value, selected_binding), (packet, prep)]),
                      patch.object(A["C"], "actor_boundary") as boundary,
                      patch.dict(A["os"].environ, {L.ACTOR: "1"}),
                      patch.dict(LOCAL, read_joined=lambda *_: ({}, None, None))):
                    self.assertEqual(A["actor"](selected_case, selected_binding["sha256"]), 0)
                    boundary.assert_called_once()

    def test_only_exact_phase_specific_replay_binding_is_admitted(self):
        pin = T.pin(b"synthetic preparation")
        binding = dict(kind=A["REPLAY_KIND"], case="cold", authority=None, preparation=pin, nonce=NONCE)
        A["require_replay"]("cold", binding, pin)
        for change in ({"case": "warm"}, {"authority": pin}, {"issuer": "Root"}, {"nonce": "2" * 64}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "phase-specific unissued"):
                A["require_replay"]("cold", binding | change, pin)


if __name__ == "__main__":
    unittest.main()
