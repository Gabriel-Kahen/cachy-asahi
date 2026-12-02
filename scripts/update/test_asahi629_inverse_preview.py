#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise inverse selection and refusal using temporary metadata only."""

from contextlib import ExitStack
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


N = SimpleNamespace(**run_path(str(Path(__file__).with_name("asahi629_inverse_preview.py"))))
T, O, E = N.T, N.O, N.E


class InversePreviewTests(unittest.TestCase):
    def setUp(self):
        stack = self.enterContext(ExitStack())
        self.root = Path(stack.enter_context(TemporaryDirectory())).resolve()
        self.stage = self.root / "stage"
        self.preview = self.root / "preview"
        self.stage_pin = T.pin(b"selected updater generation")
        roles = {name for packages in N.POLICY.ROLES.values() for name in packages}
        predecessor = {package: "1-1" for package in roles}
        predecessor.update({name: version[0] for name, version in O.REVERSED.items()})
        predecessor.update({f"fixture-{n}": "1-1" for n in range(629 - len(predecessor))})
        candidate = predecessor | {name: version[1] for name, version in O.REVERSED.items()}
        rows = dict(before=predecessor, candidate=candidate, recovery=predecessor)
        self.locks = {role: self.lock(inventory | E.BOOTSTRAP) for role, inventory in rows.items()}
        paths = {f"/fixture/path-{n}": n for n in range(362)}
        reference = self.put("reference.json", T.encoded(dict(baseline=paths, forward=paths, rollback=paths)))
        self.protected = T.encoded(paths)
        self.observed_protected = self.put("observed-protected.json", self.protected)
        self.observed_lock = self.put("observed.lock", self.locks["candidate"])
        reference_pin = T.pin(reference.read_bytes())
        self.media = dict(keys={"preview-test": {"fingerprint": "1" * 40,
                                                 "not_before": 10, "not_after": 10000}},
                          packages={"rollback": {}}, files={})
        files = {}
        for name, (version, _) in O.REVERSED.items():
            archive = f"{name}-{version}-aarch64.pkg.tar.xz"
            self.media["packages"]["rollback"][name] = dict(
                archive="rollback/" + archive, scope="vendor", signer=E.ALARM)
            for leaf in (archive, archive + ".sig"):
                ref = T.pin(leaf.encode("ascii"))
                self.media["files"]["rollback/" + leaf] = files["recovery/" + leaf] = ref
        for leaf in ("recovery/recovery.db", "recovery/recovery.db.sig"):
            files[leaf] = T.pin(leaf.encode("ascii"))
        media_ref = T.pin(T.encoded(self.media))
        self.put("preview/manifest.json", T.encoded(self.media))
        policy = dict(preview=media_ref, protected_paths=reference_pin, policy={"platform_roles": N.POLICY.ROLES})
        files["policy/packet.json"] = T.pin(T.encoded(policy))
        self.put("stage/policy/packet.json", T.encoded(policy))
        self.selected = dict(preview=media_ref, files=files,
                             test=dict(fingerprint="2" * 40, not_before=10, not_after=10000),
                             inventories={role: N.inventory(raw) for role, raw in self.locks.items()})
        self.pinned = stack.enter_context(patch.object(N.RUNNER, "pinned_stage",
                                                       return_value=(self.selected, self.stage_pin)))
        stack.enter_context(patch.object(O, "check_manifest"))
        stack.enter_context(patch.object(N.POLICY, "PROTECTED", reference_pin))
        stack.enter_context(patch.dict(N.POLICY.P, {"inventories": lambda _paths: (rows, None)}))
        self.checkpoint = dict(kind=N.CHECKPOINT, state="candidate-verified", generation=self.stage_pin,
                               inventory=T.pin(self.locks["candidate"]), protected=T.pin(self.protected))
        self.args = dict(stage=self.stage, stage_sha256=self.stage_pin["sha256"], preview=self.preview,
                         observed_lock=self.observed_lock, protected_reference=reference,
                         observed_protected=self.observed_protected, now=20)

    @staticmethod
    def lock(rows):
        return "".join(f"{name} {version}\n" for name, version in sorted(rows.items())).encode("ascii")

    def put(self, leaf, raw):
        path = self.root / leaf
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    def plan(self, *, checkpoint=None, **changes):
        raw = T.encoded(self.checkpoint if checkpoint is None else checkpoint)
        path = self.put("checkpoint.json", raw)
        args = self.args | dict(checkpoint=path, checkpoint_sha256=T.pin(raw)["sha256"]) | changes
        return N.prepare(**args)

    def test_exact_predecessor_and_only_three_explicit_recovery_targets(self):
        result = self.plan()
        self.assertEqual(result["predecessor"], N.inventory(self.locks["recovery"]))
        self.assertEqual(result["candidate"], N.inventory(self.locks["candidate"]))
        self.assertEqual(result["targets"], ["networkmanager", "perl", "python"])
        self.assertEqual(result["tuples"]["python"][0], "3.14.7-1")
        self.assertEqual(result["repository"], "recovery")
        self.assertEqual(result["status"], "UNISSUED_PREVIEW_ONLY")
        self.assertIsNone(result["authority"])

    def test_stale_checkpoint_generation_refuses_before_opening_stage(self):
        stale = self.checkpoint | {"generation": T.pin(b"older generation")}
        with self.assertRaisesRegex(ValueError, "different updater generation"):
            self.plan(checkpoint=stale)
        self.pinned.assert_not_called()

    def test_wrong_checkpoint_digest_refuses(self):
        with self.assertRaisesRegex(ValueError, "Checkpoint digest differs"):
            self.plan(checkpoint_sha256="0" * 64)
        self.pinned.assert_not_called()

    def test_partial_or_unverified_checkpoint_refuses_even_with_exact_inventory(self):
        for phase in ("candidate-preparing", "candidate-in-progress", "inverse-in-progress", "candidate-unverified"):
            with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, "unverified or interrupted"):
                self.plan(checkpoint=self.checkpoint | {"state": phase})
        self.pinned.assert_not_called()

    def test_mixed_inventory_refuses_even_when_rebound_to_new_checkpoint(self):
        mixed = self.locks["candidate"].replace(b"python 3.14.8-1\n", b"python 3.14.7-1\n")
        self.observed_lock.write_bytes(mixed)
        with self.assertRaisesRegex(ValueError, "outside the exact candidate"):
            self.plan(checkpoint=self.checkpoint | {"inventory": T.pin(mixed)})

    def test_already_restored_refuses_candidate_replay(self):
        previous = self.locks["recovery"]
        self.observed_lock.write_bytes(previous)
        with self.assertRaisesRegex(ValueError, "already at the exact predecessor"):
            self.plan(checkpoint=self.checkpoint | {"inventory": T.pin(previous)})

    def test_unrelated_package_drift_refuses(self):
        drifted = self.locks["candidate"].replace(b"fixture-0 1-1\n", b"fixture-0 2-1\n")
        self.observed_lock.write_bytes(drifted)
        with self.assertRaisesRegex(ValueError, "outside the exact candidate"):
            self.plan(checkpoint=self.checkpoint | {"inventory": T.pin(drifted)})

    def test_rebound_protected_drift_refuses(self):
        paths = T.decode(self.protected)
        paths["/fixture/path-0"] = 999
        raw = T.encoded(paths)
        self.observed_protected.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "Observed protected paths differ"):
            self.plan(checkpoint=self.checkpoint | {"protected": T.pin(raw)})

    def test_retained_archive_signature_cannot_come_from_other_generation(self):
        leaf = "recovery/python-3.14.7-1-aarch64.pkg.tar.xz.sig"
        self.selected["files"][leaf] = T.pin(b"signature from another generation")
        with self.assertRaisesRegex(ValueError, "Recovery archive or vendor signature"):
            self.plan()

    def test_selected_predecessor_cannot_be_replaced_with_another_lock(self):
        self.selected["inventories"]["recovery"] = self.selected["inventories"]["candidate"]
        with self.assertRaisesRegex(ValueError, "inventories differ"):
            self.plan()

    def test_preview_cert_window_cannot_be_reused_at_cutoff(self):
        with self.assertRaisesRegex(ValueError, "Current TEST trust"):
            self.plan(now=10000 - O.TRUST_ALLOWANCE)

    def test_updater_certificate_requires_own_remaining_lifetime(self):
        self.selected["test"]["not_after"] = 20 + N.LEGACY.G.TIMEOUT
        with self.assertRaisesRegex(ValueError, "Reviewed 629 TEST certificate"):
            self.plan()


if __name__ == "__main__":
    unittest.main()
