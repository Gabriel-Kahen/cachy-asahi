# SPDX-License-Identifier: MIT

from hashlib import sha256
from pathlib import Path
from runpy import run_path
import unittest
from unittest.mock import patch


M = run_path(str(Path(__file__).with_name("checkpoints.py")))
RUN = "ef135622eccc938893df042604242992"
LOCK = b"synthetic inventory"


def screen(provider, nonce, glib=M["GLIB"]):
    return {"nonce": nonce, "sdk": {"glib2": glib},
            "session": {"nonce": nonce, "packages": dict([provider], glib2=glib)}}


class Attribution(unittest.TestCase):
    def setUp(self):
        pin = (len(LOCK), sha256(LOCK).hexdigest())
        patcher = patch.dict(M["LOCKS"], {phase: pin for phase in M["PROVIDERS"]})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_selected_checkpoints(self):
        for phase in ("replacement", "restoration"):
            with self.subTest(phase=phase):
                nonce = M["phase_nonce"](RUN, phase)
                M["attribute"](screen(M["PROVIDERS"][phase], nonce), LOCK, phase=phase, run_nonce=RUN)

    def test_vendor_pass_refused_for_project(self):
        nonce = M["phase_nonce"](RUN, "replacement")
        with self.assertRaisesRegex(ValueError, "replacement: ScreenCast Qt provider"):
            M["attribute"](screen(M["VENDOR"], nonce), LOCK, phase="replacement", run_nonce=RUN)

    def test_prior_vendor_pass_refused_for_restoration(self):
        nonce = M["phase_nonce"](RUN, "restoration")
        self.assertNotEqual(nonce, M["phase_nonce"](RUN, "replacement"))
        with self.assertRaisesRegex(ValueError, "restoration: ScreenCast nonce differs"):
            M["attribute"](screen(M["VENDOR"], RUN), LOCK, phase="restoration", run_nonce=RUN)

    def test_changed_glib_and_lock_refused(self):
        nonce = M["phase_nonce"](RUN, "replacement")
        for receipt, inventory, problem in [
            (screen(M["PROJECT"], nonce, "2.88.4-1"), LOCK, "requires original GLib"),
            (screen(M["PROJECT"], nonce), LOCK + b"\n", "exact Asahi629 inventory differs"),
        ]:
            with self.subTest(problem=problem), self.assertRaisesRegex(ValueError, problem):
                M["attribute"](receipt, inventory, phase="replacement", run_nonce=RUN)

    def test_mixed_providers_refused(self):
        receipt = screen(M["PROJECT"], RUN)
        name, version = M["VENDOR"]
        receipt["session"]["packages"][name] = version
        with self.assertRaisesRegex(ValueError, "replacement: ScreenCast Qt provider"):
            M["attribute"](receipt, LOCK, phase="replacement", run_nonce=RUN)


if __name__ == "__main__":
    unittest.main()
