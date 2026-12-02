# SPDX-License-Identifier: MIT
"""Controls for exact stopped Qt matrix ownership evidence."""

from copy import deepcopy
import json
import os
from pathlib import Path
from runpy import run_path
import unittest


R = run_path(str(Path(__file__).with_name("matrix_live_readback.py")))
C, D = R["C"], R["D"]
NONCE = "1234abcd" * 4
CID = "a" * 64
AUTHORITY = C.pin(b"coordinator grant")
PREP = C.pin(b"actor preparation")
LIVE = C.pin(b"live observation")


class StoppedReadback(unittest.TestCase):
    def setUp(self):
        self.argv = ["/bin/qemu-system-aarch64", "-name", "overlay583-" + NONCE, "-m", "4608"]
        self.digest = D.CAPSULE.argv_digest(self.argv)
        unit = "cachy-qt629-provider-matrix-live-" + NONCE + ".scope"
        group = f"/user.slice/user-{os.getuid()}.slice/user@{os.getuid()}.service/app.slice/"
        self.systemd = dict(unit=unit, group=group + unit, invocation="b" * 32)
        self.container = dict(id=CID, name="caa-qt629-provider-matrix-live-" + NONCE, exit=0, oom_killed=False)
        self.spec = dict(expected_qemu=self.argv, roles={"/out": ["/host/live/actor", True], "/src": ["/host/src", False]},
                         actor_argv_prefix=["-I", "-B", "/src/matrix_live_actor.py", "live"])
        self.invocation = dict(case="live", nonce=NONCE, preparation=PREP, authority=AUTHORITY,
                               expected_qemu=self.argv, roles=deepcopy(self.spec["roles"]),
                               actor_args=[*self.spec["actor_argv_prefix"], AUTHORITY["sha256"]])
        self.live = dict(nonce=NONCE, actor_cgroup=group + "docker-" + CID + ".scope", container_id=CID,
                         systemd_invocation=self.systemd["invocation"], argv=self.argv, argv_sha256=self.digest,
                         pid=30, start_ticks=40, observed_at_ns=50)
        self.scoped = dict(status="ACTOR_STOPPED", case="live", nonce=NONCE, container=self.container,
                           systemd=self.systemd, actor_cgroup=self.live["actor_cgroup"], live_argv=LIVE,
                           attach_exit=0, container_absence_at_ns=[60, 70])
        self.terminal = dict(status=R["OWNER_PASS"], case="live", nonce=NONCE, preparation=PREP, authority=AUTHORITY,
                             expected_argv_sha256=self.digest, scope_exit=0, attach_exit=0, live_argv=LIVE,
                             absence=[dict(time_ns=stamp, scope=False, container=False, qemu=[]) for stamp in (80, 90)],
                             container=self.container, systemd=self.systemd)

    def custody(self):
        return R["owner_custody"](self.terminal, self.invocation, self.live, self.scoped,
                                  nonce=NONCE, authority=AUTHORITY, prep=PREP, argv=self.argv)

    def test_exact_command_roles(self):
        verify = R["exact_invocation"]
        verify(self.invocation, self.spec, NONCE, AUTHORITY, PREP, AUTHORITY["sha256"])
        self.invocation["roles"]["/src"][1] = True
        with self.assertRaises(ValueError):
            verify(self.invocation, self.spec, NONCE, AUTHORITY, PREP, AUTHORITY["sha256"])
        self.invocation["roles"] = self.spec["roles"]
        self.invocation["actor_args"].append("extra")
        with self.assertRaises(ValueError):
            verify(self.invocation, self.spec, NONCE, AUTHORITY, PREP, AUTHORITY["sha256"])

    def test_natural_pass_requires_exact_qemu_and_two_absences(self):
        held, ownership = self.custody()
        self.assertFalse(held)
        self.assertEqual(ownership, (self.systemd["unit"], CID, self.systemd["group"], self.live["actor_cgroup"]))
        self.live["argv"] = [*self.argv, "-display", "none"]
        with self.assertRaises(ValueError):
            self.custody()
        self.live["argv"] = self.argv
        self.terminal["absence"][1]["scope"] = True
        with self.assertRaises(ValueError):
            self.custody()

    def test_hold_joins_natural_nested_container_without_mutating_records(self):
        self.container["exit"] = 1
        self.scoped["attach_exit"] = 1
        self.terminal.update(status=R["OWNER_HOLD"], failure=R["HOLD_FAILURE"], attach_exit=1)
        before = deepcopy((self.terminal, self.scoped))
        self.assertTrue(self.custody()[0])
        self.assertEqual((self.terminal, self.scoped), before)
        self.terminal["failure"] = {"type": "ValueError", "detail": "deadline expired"}
        with self.assertRaises(ValueError):
            self.custody()
        self.terminal["failure"] = R["HOLD_FAILURE"]
        self.live["actor_cgroup"] = "/unowned/docker-" + CID + ".scope"
        self.scoped["actor_cgroup"] = self.live["actor_cgroup"]
        with self.assertRaises(ValueError):
            self.custody()

    def test_retained_memory_rejects_swap_or_changed_peak(self):
        cap = 6 << 30
        control = {"memory.max": cap, "memory.peak": 128, "memory.swap.max": 0, "memory.swap.current": 0,
                   "events": dict.fromkeys(R["MEMORY_EVENTS"], 0)}
        first = dict(at_ns=10, available=8 << 30, full_psi_avg10=0.0)
        second = dict(first, at_ns=11, actor=control)
        def trace():
            return (json.dumps(first) + "\n" + json.dumps(second) + "\n").encode()

        self.assertEqual(R["pressure"](trace(), 128)["actor_samples"], 1)
        with self.assertRaises(ValueError):
            R["pressure"](trace(), 127)
        control["memory.swap.current"] = 1
        with self.assertRaises(ValueError):
            R["pressure"](trace(), 128)
        control["memory.swap.current"] = 0
        control["events"]["oom"] = 1
        with self.assertRaises(ValueError):
            R["pressure"](trace(), 128)


if __name__ == "__main__":
    unittest.main()
