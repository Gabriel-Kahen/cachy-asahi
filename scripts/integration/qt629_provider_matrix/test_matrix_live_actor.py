# SPDX-License-Identifier: MIT
"""Inert checks of the sealed live grant and bound evidence exporter."""

from copy import deepcopy
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


A = run_path(str(Path(__file__).with_name("matrix_live_actor.py")))
S, D, C, T, L = (A[name] for name in ("S", "D", "C", "T", "L"))
NONCE = "1" * 32


class LiveGrant(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        argv = ["inert-qemu", "-fixture"]
        argv_hash = A["CAPSULE"].argv_digest(argv)
        self.prep_pin = T.pin(b"selected actor preparation")
        self.packet = dict(nonce=NONCE, joined_preparation=T.pin(b"joined"), qemu_sha256=argv_hash,
                           preview=T.pin(b"preview"))
        replays = {case: {"owner": T.pin(case.encode()), "peak": 1, "phases": T.pin(b"phases"),
                          "summary": T.pin(b"summary")} for case in ("cold", "warm")}
        self.ready = dict(kind=A["READY_KIND"], authority=None, execution="NOT RUN", nonce=NONCE,
                          actor_preparation=self.prep_pin, joined_preparation=self.packet["joined_preparation"],
                          replays=replays, quiet=T.pin(b"quiet"), argv_sha256=argv_hash,
                          live=dict(actor_source=T.pin(b"new actor"), expected_qemu=argv,
                                    actor_argv_prefix=A["ACTOR_PREFIX"]))
        self.ready_pin = T.pin(T.encoded(self.ready))
        self.binding = dict(kind=A["AUTH_KIND"], issuer="Root", nonce=NONCE, preparation=self.prep_pin,
                            replays=deepcopy(replays), quiet=self.ready["quiet"], readiness=self.ready_pin,
                            actor_source=self.ready["live"]["actor_source"], argv_sha256=argv_hash)

    def validate(self, *, binding=None, ready=None):
        return A["validate_authority"](self.binding if binding is None else binding, self.packet, self.prep_pin,
                                       self.ready if ready is None else ready, self.ready_pin)

    def test_exact_issued_grant_accepts_the_independently_sealed_readiness(self):
        self.validate()

    def test_unissued_wrong_issuer_or_foreign_binding_fields_are_refused(self):
        for changes in ({"kind": "unissued"}, {"issuer": None}, {"authority": None}, {"argv_sha256": "q" * 64}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "Exact issued"):
                self.validate(binding=self.binding | changes)

    def test_missing_or_identical_replays_are_refused(self):
        with self.assertRaisesRegex(ValueError, "Exact issued"):
            self.validate(binding=self.binding | {"replays": {}})
        mock = deepcopy(self.binding)
        mock["replays"]["warm"] = mock["replays"]["cold"]
        with self.assertRaisesRegex(ValueError, "must be distinct"):
            self.validate(binding=mock)
        mock = deepcopy(self.binding)
        mock["replays"]["warm"]["peak"] = (5 << 30) + 1
        with self.assertRaisesRegex(ValueError, "retired matrix denials"):
            self.validate(binding=mock)

    def test_rebound_quiet_qemu_or_actor_source_are_refused(self):
        for name in ("quiet", "readiness", "actor_source"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "exact readiness"):
                self.validate(binding=self.binding | {name: T.pin(b"unreviewed")})
        ready = deepcopy(self.ready)
        ready["live"]["expected_qemu"][-1] = "different"
        with self.assertRaisesRegex(ValueError, "admitted argv"):
            self.validate(ready=ready)

    def test_only_live_mode_selects_any_bound_inputs(self):
        with patch.object(C, "actor_boundary") as boundary, self.assertRaisesRegex(ValueError, "only the live case"):
            A["actor"]("warm", "a" * 64)
        boundary.assert_not_called()

    def exercise_actor(self, *, claimed=False):
        joined = self.root / "actor"
        plan = {"nonce": NONCE}
        pin = T.pin(T.encoded(self.binding))

        def inert_retained_actor(case, digest):
            self.assertEqual(case, "live")
            self.assertEqual(digest, pin["sha256"])
            self.assertEqual(globals()["AUTH_KIND"], A["AUTH_KIND"])
            self.assertNotIn("denial_fence", globals()["ADMISSION_MOUNTS"])
            self.assertEqual(globals()["ADMISSION_MOUNTS"]["quiet"], A["QUIET"])
            self.assertIs(globals()["L"].copy_transport, A["A"]["packed_joined"])
            return 0

        if claimed:
            (joined.parent / (".asahi629-claim-" + NONCE)).write_bytes(b"already claimed")
        reads = [(self.binding, pin), (self.packet, self.prep_pin), (self.ready, self.ready_pin),
                 ({"status": "fixture quiet"}, self.binding["quiet"])]
        with (patch.object(D, "SOURCE", Path("/src")), patch.object(D, "ACTOR_OUT", joined),
              patch.object(D, "actor", inert_retained_actor), patch.object(D, "exact", side_effect=reads) as exact,
              patch.object(C, "actor_boundary"), patch.object(T, "read") as read,
              patch.dict(A["os"].environ, {L.ACTOR: "1"}),
              patch.dict(A["A"], read_joined=lambda *_: (plan, {}, None))):
            if claimed:
                with self.assertRaisesRegex(ValueError, "already been claimed"):
                    A["actor"]("live", pin["sha256"])
            else:
                self.assertEqual(A["actor"]("live", pin["sha256"]), 0)
            self.assertEqual(exact.call_args.args, (A["QUIET"], self.binding["quiet"]))
            self.assertEqual(read.call_args.args, (A["ACTOR_SOURCE"], self.binding["actor_source"]))

    def test_exact_grant_uses_retained_live_actor_wiring(self):
        self.exercise_actor()

    def test_reused_inner_claim_is_refused(self):
        self.exercise_actor(claimed=True)


class JoinedExport(unittest.TestCase):
    def test_selects_only_mounted_test_pair_and_the_joined_plan(self):
        plan = dict(nonce=NONCE)
        plan_pin = T.pin(T.encoded(plan))
        disk_pin = T.pin(b"stopped disk")
        profile = {"test_review": {"certificate": T.pin(b"certificate"), "signature": T.pin(b"signature")}}
        directory = Path("/owned")
        disk, output = directory / "result.raw", directory / "evidence"
        with (patch.object(T, "read", return_value=disk_pin) as read,
              patch.dict(A["P"], project_name=lambda _: "exact-qt.pkg.tar.xz"),
              patch.dict(A["H"], export_result=lambda *args, **kwargs: (args, kwargs))):
            args, kwargs = A["export_matrix"](disk, output, held=True, plan=plan, profile=profile, plan_pin=plan_pin)
        self.assertEqual(args, (disk, disk_pin, directory / "qt-evidence"))
        read.assert_called_once_with(disk, cap=64 << 20, collect=False)
        self.assertEqual(kwargs, dict(held=True, test_inputs={
            "test-certificate.gpg": (Path("/inputs/qt-media/test-certificate.gpg"), profile["test_review"]["certificate"]),
            "test-signature.sig": (Path("/inputs/qt-media/exact-qt.pkg.tar.xz.sig"), profile["test_review"]["signature"]),
        }, asahi_bundle=output, expected_nonce=NONCE, profile=profile, matrix=True,
            plan_raw=T.encoded(plan), plan_pin=plan_pin))


if __name__ == "__main__":
    unittest.main()
