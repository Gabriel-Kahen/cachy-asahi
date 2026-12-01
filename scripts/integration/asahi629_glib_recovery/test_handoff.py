#!/usr/bin/env python3
"""Synthetic controls for the independent observation join."""
from copy import deepcopy
import unittest

import handoff as J
from common import encode, pin
PACKET = "1" * 64


def uuid(n):
    return f"00000000-0000-4000-8000-{n:012d}"


def owner(n, start):
    return {
        "nonce": str(n) * 32, "container": str(n) * 64, "host_boot": uuid(4),
        "guest_boot": uuid(n), "qemu": {"pid": n, "start_ticks": start, "pid_namespace": n},
        "started_ns": start, "exited_ns": start + 1, "outer_exited_ns": start + 2,
        "qemu_exit": 0, "outer_exit": 0, "natural": True,
        "absence": [{"at_ns": at, "qemu": [], "containers": []} for at in (start + 3, start + 4)],
        "result_uuid": uuid(n + 10), "binding_sha256": str(n + 4) * 64,
    }


def root(at, inode, byte):
    return {
        "at_ns": at, "dev": 1, "inode": inode, "nlink": 1, "bytes": J.ROOT_BYTES,
        "sha256": byte * 64, "uuid": J.ROOT_UUID, "fsck_exit": 0, "state_sha256": byte * 64,
    }


class Controls(unittest.TestCase):
    def setUp(self):
        self.a = {"packet_sha256": PACKET, "owner": owner(2, 1), "sealed": root(6, 1, "a")}
        self.b = {
            "packet_sha256": PACKET, "owner": owner(3, 9),
            "sealed_a_binding_sha256": pin(encode(self.a))["sha256"],
            "entry": root(8, 2, "a"), "stopped": root(14, 2, "b"),
            "frozen_a_rechecked": root(15, 1, "a"),
        }

    def test_clean_independent_handoff(self):
        J.check(self.a, self.b, PACKET)

    def test_owner_alias(self):
        self.b["owner"]["container"] = self.a["owner"]["container"]
        self.reject("distinct owners")

    def test_boot_alias(self):
        self.b["owner"]["guest_boot"] = self.a["owner"]["guest_boot"]
        self.reject("distinct owners")

    def test_wrong_order(self):
        self.b["entry"]["at_ns"] = self.b["owner"]["started_ns"]
        self.reject("bracket separate lifetimes")

    def test_forged_binding(self):
        self.b["sealed_a_binding_sha256"] = "0" * 64
        self.reject("did not bind")

    def test_unretired_owner(self):
        self.b["owner"]["absence"][0]["qemu"] = [100]
        self.reject("empty owner censuses")

    def test_forced_retirement(self):
        self.b["owner"]["natural"] = False
        self.reject("Natural owned retirement")

    def test_substituted_clone(self):
        for field, value in (("sha256", "a1" * 32), ("uuid", uuid(2)), ("inode", 1)):
            with self.subTest(field=field):
                b = deepcopy(self.b)
                b["entry"][field] = value
                with self.assertRaises(ValueError):
                    J.check(self.a, b, PACKET)

    def test_mutated_frozen_root(self):
        self.b["frozen_a_rechecked"]["sha256"] = "1" * 64
        self.reject("frozen A bytes differ")

    def reject(self, message):
        with self.assertRaisesRegex(ValueError, message):
            J.check(self.a, self.b, PACKET)


if __name__ == "__main__":
    unittest.main(verbosity=2)
