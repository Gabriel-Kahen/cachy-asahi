# SPDX-License-Identifier: MIT
"""Exercise narrowly owned group reaping without a guest or mounts."""

from contextlib import nullcontext
import ctypes
import os
from pathlib import Path
from runpy import run_path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import Mock, patch


L = SimpleNamespace(**run_path(str(Path(__file__).with_name("lifetime.py"))))
A = SimpleNamespace(**run_path(str(Path(__file__).with_name("frozen") / "atspi.py")))
LEADER = """import os
detached = os.fork()
if detached == 0:
    os.setsid()
    os._exit(0)
member = os.fork()
if member == 0:
    os._exit(7)
print(member, detached, flush=True)
"""


def process_fixture():
    assert ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0
    with subprocess.Popen([sys.executable, "-I", "-B", "-c", LEADER], start_new_session=True,
                          stdout=subprocess.PIPE) as leader:
        stdout, _ = leader.communicate(timeout=3)
        assert leader.returncode == 0
        member, detached = map(int, stdout.split())
        deadline = time.monotonic() + 3
        owner = os.getpid()
        while time.monotonic() < deadline:
            group_row, detached_row = L.process(member), L.process(detached)
            if (group_row[2:6] == (owner, leader.pid, leader.pid, b"Z")
                    and detached_row[2:6] == (owner, detached, detached, b"Z")):
                break
            time.sleep(0.025)
        else:
            raise AssertionError("Expected two adopted zombies")
        os.killpg(leader.pid, 0)
        reaped = []

        def collect(group):
            assert leader.returncode == 0
            reaped.extend(L.reap_group(group))

        receipt = A.retire(leader, "modeled shared helper", cleanup=collect)
        assert receipt == {"pid": leader.pid, "exit": 0, "group_absent_twice": True}
        assert reaped == [member]
        for _ in range(2):
            try:
                os.killpg(leader.pid, 0)
            except ProcessLookupError:
                pass
            else:
                raise AssertionError("Retired group still has members")
            assert L.process(detached) == detached_row
            time.sleep(0.025)
        assert os.waitpid(detached, os.WNOHANG) == (detached, 0)
        assert not L.children(owner)


class ReapGroupTests(TestCase):
    def test_retired_leader_status_and_unrelated_adopted_session_are_preserved(self):
        result = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--fixture"],
                                capture_output=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    def test_all_zombies_are_rechecked_before_the_first_destructive_wait(self):
        owner, leader = os.getpid(), 30
        rows = {31: (31, 700, owner, leader, leader, b"Z"),
                32: (32, 701, owner, leader, leader, b"Z")}
        snapshots = {31: iter([rows[31]] * 3), 32: iter([rows[32]] * 2 + [(32, 702, *rows[32][2:])])}
        waitid = Mock(side_effect=lambda _kind, fd, _options: SimpleNamespace(si_pid=fd))
        with (patch.dict(L.reap_group.__globals__, {"children": lambda _: set(rows),
                                                   "process": lambda pid: next(snapshots[pid]),
                                                   "pidfd": nullcontext, "pidfd_exited": lambda _: True}),
              patch.object(os, "waitid", waitid), patch.object(signal, "pidfd_send_signal") as send):
            with self.assertRaisesRegex(ValueError, "changed before reaping"):
                L.reap_group(leader)
        self.assertEqual([call.args for call in waitid.call_args_list],
                         [(os.P_PIDFD, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) for pid in (31, 32)])
        send.assert_not_called()

    def test_leader_live_member_and_other_session_are_outside_reaping_scope(self):
        owner, leader = os.getpid(), 30
        rows = {leader: (leader, 699, owner, leader, leader, b"Z"),
                31: (31, 700, owner, leader, leader, b"S"),
                32: (32, 701, owner, 32, 32, b"Z"),
                33: (33, 702, 1, leader, leader, b"Z")}
        with (patch.dict(L.reap_group.__globals__, {"children": lambda _: set(rows),
                                                   "process": rows.__getitem__, "pidfd": Mock()}) as scope,
              patch.object(os, "waitid") as waitid, patch.object(signal, "pidfd_send_signal") as send):
            self.assertEqual(L.reap_group(leader), ())
            scope["pidfd"].assert_not_called()
        waitid.assert_not_called()
        send.assert_not_called()


if __name__ == "__main__":
    if sys.argv[1:] == ["--fixture"]:
        process_fixture()
    else:
        main()
