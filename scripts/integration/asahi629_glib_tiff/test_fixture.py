# SPDX-License-Identifier: MIT
"""Limited native and refusal controls. No installed-root guest starts."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import collector as G
import runtime as R

NONCE = "e726105b3c8c9e76f47a804561980ac3"
SOURCE = Path(__file__).resolve().with_name("tiff_x11.c")
C = R.C


def binding(**changes):
    return {"kind": R.BINDING_KIND, "nonce": NONCE, "sealed_root_sha256": R.SEALED,
            "candidate_lock": C["CANDIDATE"], "fixture": R.pin(C["tiff"](NONCE)),
            "tools": R.TOOLS, "witness_source": R.pin(SOURCE.read_bytes()), "sdk": R.pin(b"fixture SDK metadata")} | changes


def selected(value, *, extras=()):
    raw = json.dumps(value, sort_keys=True).encode()
    return R.selected(raw, ["root=/dev/vda", R.TOKEN + "=" + R.pin(raw)["sha256"], *extras])


class FixtureTests(unittest.TestCase):
    def test_selected_binding_and_wrong_frozen_root_refusal(self):
        self.assertEqual(selected(binding())["nonce"], NONCE)
        with self.assertRaisesRegex(ValueError, "candidate TIFF binding"):
            selected(binding(sealed_root_sha256="0" * 64))

    def test_duplicate_selector_refusal(self):
        with self.assertRaisesRegex(ValueError, "did not select"):
            selected(binding(), extras=(R.TOKEN + "=" + "f" * 64,))

    def test_fixture_rebound_to_another_nonce_refused(self):
        other = "0" * 32
        with self.assertRaisesRegex(ValueError, "candidate TIFF binding"):
            selected(binding(fixture=R.pin(C["tiff"](other))))

    def test_host_refused_before_tool_approval_or_process(self):
        with patch.object(R.os, "getuid", return_value=1000), patch.object(R, "observe") as observe:
            with self.assertRaisesRegex(ValueError, "offline guest"):
                R.run(None)
            observe.assert_not_called()

    def test_collector_command_keeps_captures_off_private_tmp(self):
        open_capture = tempfile.TemporaryFile

        def capture(*, dir):
            self.assertEqual(dir, "/run")
            return open_capture()

        with patch.object(G.tempfile, "TemporaryFile", side_effect=capture) as selected:
            self.assertEqual(G.command(["/usr/bin/printf", "capture"]), b"capture")
        self.assertEqual(selected.call_count, 2)

    def test_collector_reports_bounded_hold_and_exits_nonzero(self):
        def fail(reached):
            reached("native-build")
            raise ValueError("long diagnostic " * 100)

        output = StringIO()
        with patch.object(G, "collect", side_effect=fail), redirect_stdout(output):
            self.assertEqual(G.main(), 1)
        report = G.P.canonical(output.getvalue().encode())
        self.assertEqual((report["status"], report["phase"], report["error_type"]), ("HOLD", "native-build", "ValueError"))
        self.assertEqual(len(report["error"]), 448)

    def test_retirement_record_needs_two_selected_processes(self):
        packages = {"glib2": "2.90.1-1", "libtiff": "4.7.2-1", "xorg-xwayland": "24.1.14-1"}
        result = {"uid":65534,"gid":65534,"packages":packages,"owner":"libtiff","executable":R.TOOLS["/usr/bin/tiffgt"],
                  "loader_exit":0,"fixture_name":f"asahi629-{NONCE}.tiff","fixture":R.pin(C["tiff"](NONCE)),
                  "display_peer_pid": 200, "display_is_private":True,"display_socket_removed":True,
                  "window":{"xid":22,"pid":100,"viewable":True,"samples":C["tiff_samples"](NONCE)},
                  "retired":{"viewer":{"pid":100,"exit":0,"group_absent_twice":True},
                             "xwayland":{"pid":200,"exit":0,"group_absent_twice":True}}}
        C["tiffgt"](result, {"nonce":NONCE}, packages)
        result["retired"]["viewer"]["group_absent_twice"] = False
        with self.assertRaisesRegex(ValueError, "retirement differs"):
            C["tiffgt"](result, {"nonce":NONCE}, packages)

    @unittest.skipUnless(os.geteuid() != 0 and all(shutil.which(tool) for tool in ("Xvfb", "tiffgt", "cc", "pkg-config")),
                         "Requires the native C SDK and unprivileged Xvfb/tiffgt")
    def test_real_local_viewer_frame_and_closed_display(self):
        def refusals(probe, env, directory):
            for index, value, expected in ((2, "1", 1), (3, "1", 1), (6, "0", 75), (1, "localhost:2", 1)):
                wrong = probe.copy()
                wrong[index] = value
                actual, _, _ = R.bounded(wrong, env, directory=directory)
                self.assertEqual(actual, expected, f"wrong witness parameter at {index}")
            wrong = probe.copy()
            wrong[5] = "prime"
            self.assertEqual(R.bounded(wrong, env, directory=directory)[0], 1)

        with tempfile.TemporaryDirectory(prefix="asahi629-native-tiff-") as folder:
            directory = Path(folder)
            witness = directory / "tiff-x11-native"
            link = subprocess.check_output(["pkg-config", "--cflags", "--libs", "x11-xcb", "xcb-res"],
                                           text=True, timeout=5).split()
            subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(witness),
                            str(SOURCE), *link], check=True, timeout=20)
            observed = R.observe(["/usr/bin/Xvfb", "-screen", "0", "640x480x24"], "/usr/bin/tiffgt",
                                 witness, directory, NONCE, R.ENV, controls=refusals, server_role="xvfb")
        self.assertEqual(observed["window"]["samples"], C["tiff_samples"](NONCE))
        self.assertEqual(observed["retired"]["viewer"]["exit"], 0)
        self.assertTrue(observed["display_socket_removed"])
        self.assertTrue(all(r["group_absent_twice"] for r in observed["retired"].values()))
        log = os.environ.get("ASAHI_TIFF_NATIVE_LOG")
        if log:
            Path(log).write_text(json.dumps({"status":"PASS_NATIVE_XVFB_ONLY", "nonce":NONCE, **observed},
                                            sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    unittest.main()
