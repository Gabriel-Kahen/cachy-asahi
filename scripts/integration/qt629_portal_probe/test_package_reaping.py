# SPDX-License-Identifier: MIT
"""Exercise ordinary ScreenCast package-query custody without a guest."""

import ctypes
import os
from pathlib import Path
from runpy import run_path
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import Mock, patch


S = SimpleNamespace(**run_path(str(Path(__file__).with_name("session.py"))))
L = SimpleNamespace(**run_path(str(S.PACKAGE_LIFETIME_SOURCE)))
FROZEN = Path(__file__).resolve().parents[1] / "qt629_portal_fuse_probe/frozen/atspi.py"
A = SimpleNamespace(**run_path(str(FROZEN)))


def subreaper_state():
    value = ctypes.c_int()
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    assert prctl(S.PR_GET_CHILD_SUBREAPER, ctypes.byref(value), 0, 0, 0) == 0
    return value.value


def authority():
    fields = {"Uid", "Gid", "Groups", "NoNewPrivs", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"}
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    return {name: status[name].strip() for name in fields}


def process_fixture():
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    assert prctl(38, ctypes.c_ulong(1), 0, 0, 0) == 0  # PR_SET_NO_NEW_PRIVS
    before = authority()
    assert before["NoNewPrivs"] == "1"
    assert subreaper_state() == 0
    leader = """import os
worker = os.fork()
if worker == 0:
    os._exit(7)
print(os.getpid(), worker, flush=True)
"""
    with S.package_query_reaping(L) as cleanup:
        assert subreaper_state() == 1 and authority() == before
        result = A.command([sys.executable, "-I", "-B", "-c", leader], A.ENV, seconds=3, cleanup=cleanup)
        group, worker = map(int, result.stdout.split())
        assert result.returncode == 0
        assert not Path(f"/proc/{worker}").exists()
        for sample in range(2):
            try:
                os.killpg(group, 0)
            except ProcessLookupError:
                pass
            else:
                raise AssertionError("Adopted helper group was still present")
            if sample == 0:
                time.sleep(0.05)
    assert subreaper_state() == 0 and authority() == before


class PackageReapingTests(TestCase):
    def test_unprivileged_command_reaps_adopted_zombie_and_preserves_authority(self):
        result = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--fixture"],
                                capture_output=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    def test_queries_preserve_exact_argv_timeout_and_guards(self):
        env = {"PATH": "/usr/bin:/bin"}
        reaper = Mock()
        expected = S.PACKAGES | {"qt6-base": "6.12.0-3"}
        inventory = "".join(f"{name} {version}\n" for name, version in expected.items()).encode()
        for cleanup in (None, reaper):
            responses = [SimpleNamespace(returncode=0, stdout=inventory),
                         SimpleNamespace(returncode=0, stdout=b"xdg-desktop-portal-hyprland\n")]
            atspi = S.ATSPI if cleanup is None else A
            with (patch.dict(S.helper_command.__globals__, {"ATSPI": atspi}),
                  patch.object(atspi, "command", side_effect=responses) as command,
                  patch.object(atspi, "executable", return_value=S.PICKER_ARCHIVE_MEMBER)):
                self.assertEqual(S.installed("6.12.0-3", env, cleanup=cleanup), expected)
            actual = [(call.args, call.kwargs) for call in command.call_args_list]
            flags = {"seconds": 5}
            if cleanup is not None:
                flags["cleanup"] = cleanup
            self.assertEqual(actual, [((["/usr/bin/pacman", "-Q", "--", *expected], env), flags),
                                      ((["/usr/bin/pacman", "-Qoq", "--", S.PICKER], env), flags)])

    def test_scope_refuses_nonempty_entry_or_either_retirement_sample(self):
        self.assertEqual(subreaper_state(), 0)
        for children, entered in (([{31}], False), ([set(), {31}], True), ([set(), set(), {31}], True)):
            lifetime = SimpleNamespace(children=Mock(side_effect=children), reap_group=Mock())
            did_enter = False
            with self.subTest(children=children), self.assertRaisesRegex(ValueError, "child"):
                with S.package_query_reaping(lifetime):
                    did_enter = True
                    self.assertEqual(subreaper_state(), 1)
            self.assertEqual(did_enter, entered)
            self.assertEqual(subreaper_state(), 0)

    def test_nested_scope_leaves_inherited_subreaper_state_intact(self):
        self.assertEqual(subreaper_state(), 0)
        with S.package_query_reaping(L):
            with self.assertRaisesRegex(ValueError, "without a subreaper"):
                with S.package_query_reaping(L):
                    self.fail("An inherited subreaper was accepted")
            self.assertEqual(subreaper_state(), 1)
        self.assertEqual(subreaper_state(), 0)

    def test_scope_restores_state_when_check_fails(self):
        original = ValueError("Package inventory differs")
        with self.assertRaises(ValueError) as refusal:
            with S.package_query_reaping(L):
                raise original
        self.assertIs(refusal.exception, original)
        self.assertEqual(subreaper_state(), 0)


if __name__ == "__main__":
    if sys.argv[1:] == ["--fixture"]:
        process_fixture()
    else:
        main()
