# SPDX-License-Identifier: MIT
"""No-actor controls for window boundaries, authorization, and frozen launch vectors."""

from pathlib import Path
from runpy import run_path
import unittest
from types import SimpleNamespace
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
H = SimpleNamespace(**run_path(str(HERE / "guard_host.py")))
J = SimpleNamespace(**run_path(str(HERE / "guard_actor.py")))
A = H.A
T, L = A.T, A.L
NOW = 10000
NONCE = "14cedeef54bf265bac5696a9c28bd858"


def choices(preview, scoped, *, not_before=1):
    keys = [dict(not_before=not_before, not_after=NOW + remaining) for remaining in (preview, scoped)]
    return {"media": {"keys": {"preview-test": keys[0]}}, "interpreter_review": keys[1]}


def planned():
    data = choices(3601, 3601) | {"nonce": NONCE, "code": {"asahi-guest.py": T.pin(b"test-worker")}}
    return data, T.pin(T.encoded(data))


class WindowTests(unittest.TestCase):
    def test_cutoff_is_strict_for_each_distinct_certificate(self):
        for seconds in (L.G.TIMEOUT, L.O.TRUST_ALLOWANCE):
            A.window(choices(seconds + 1, seconds + 1), NOW, seconds)
            for preview, scoped in ((seconds, seconds + 1), (seconds + 1, seconds), (seconds - 1, seconds + 1)):
                with self.subTest(preview=preview, scoped=scoped, allowance=seconds), self.assertRaises(ValueError):
                    A.window(choices(preview, scoped), NOW, seconds)
            with self.assertRaises(ValueError):
                A.window(choices(seconds + 1, seconds + 1, not_before=NOW + 1), NOW, seconds)

    def test_expiring_scope_refuses_before_the_live_delegate(self):
        plan, _ = planned()
        records = []
        call = J.boot_call(lambda *args, **kwargs: records.append("launched"), plan, ["selected"], "live", None,
                           dict.fromkeys(A.IMAGE_NAMES, T.pin(b"image")), None, now=lambda: NOW + 1)
        with self.assertRaisesRegex(ValueError, "Preview TEST"):
            call(["selected"], A.OUT, "qemu", seconds=L.G.TIMEOUT)
        plan["media"]["keys"]["preview-test"]["not_after"] += 100
        with self.assertRaisesRegex(ValueError, "interpreter TEST"):
            call(["selected"], A.OUT, "qemu", seconds=L.G.TIMEOUT)
        self.assertEqual(records, [])
        plan["interpreter_review"]["not_after"] += 1
        call(["selected"], A.OUT, "qemu", seconds=L.G.TIMEOUT)
        self.assertEqual(records, ["launched"])


class VectorTests(unittest.TestCase):
    def test_stock_vector_and_each_changed_operand(self):
        plan, pin = planned()
        argv = A.derive_argv(plan, pin)
        self.assertEqual(len(argv), 48)
        self.assertEqual(argv[argv.index("-m") + 1], "4096")
        self.assertEqual(argv[argv.index("-nic") + 1], "none")
        self.assertEqual(argv[argv.index("-smp") + 1], "4")
        self.assertIn("root=PARTUUID=14cedeef-01", argv[25])
        A.verify_argv(argv, NONCE, pin, plan["code"]["asahi-guest.py"])
        for index in (12, 19, 23, 25, 37, 41, 45):
            bad = argv[:]
            bad[index] += " tamper"
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "exact|Exact"):
                A.verify_argv(bad, NONCE, pin, plan["code"]["asahi-guest.py"])

    def test_denial_barrier_never_delegates_and_records_post_readback(self):
        plan, _ = planned()
        rows = []
        before = dict.fromkeys(A.IMAGE_NAMES, T.pin(b"image"))
        for case in ("cold", "warm"):
            rows.clear()
            call = J.boot_call(lambda *args, **kwargs: self.fail("denial delegated"), plan, ["selected"], case,
                               lambda label, **_: rows.append(label), before, lambda: rows.append("rehash"), now=lambda: NOW)
            with self.assertRaises(J.DeniedQemu):
                call(["selected"], A.OUT, "qemu", seconds=L.G.TIMEOUT)
            self.assertEqual(rows, ["preboot-complete-qemu-denied", "rehash", "post-qemu-rehash-replay-complete"])
            with self.assertRaisesRegex(ValueError, "Pinned preboot"):
                call(["selected", "extra"], A.OUT, "qemu", seconds=L.G.TIMEOUT)
            with self.assertRaisesRegex(ValueError, "outside the exact"):
                call([J.QEMU], A.OUT, "another role")

    def test_distinct_time_limited_grants(self):
        plan, pin = planned()
        prep = dict(nonce=NONCE, expected_qemu=A.derive_argv(plan, pin))
        prep_pin = T.pin(T.encoded(prep))
        grant = dict(kind=A.GRANT_KIND, issuer="Root", nonce=NONCE, case="cold", preparation=prep_pin,
                     argv_sha256=A.argv_digest(prep["expected_qemu"]), not_before=NOW, not_after=NOW + 700,
                     prior_denials={}, quiet=None, readiness=None)
        A.grant(grant, prep, prep_pin, "cold", NOW)
        for bad in ({"issuer": None}, {"not_after": NOW + 660}, {"preparation": T.pin(b"wrong")}, {"prior_denials": {"warm": pin}}):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "separate coordinator"):
                A.grant(grant | bad, prep, prep_pin, "cold", NOW)
        with self.assertRaisesRegex(ValueError, "separate coordinator"):
            A.grant(grant, prep, prep_pin, "warm", NOW)

    def test_no_invocation_on_invalid_schedule(self):
        plan, pin = planned()
        prep = dict(nonce=NONCE, expected_qemu=A.derive_argv(plan, pin))
        material = (dict(preparation=pin), {}, prep, plan, {}, None, None, {})
        with patch.object(A, "selected", return_value=({}, pin)):
            with self.assertRaisesRegex(ValueError, "slot grant digest"):
                H.run_case(Path("/never-created"), "cold", SimpleNamespace(grant_sha256="0" * 64), material)
        self.assertFalse(Path("/never-created").exists())


if __name__ == "__main__":
    unittest.main()
