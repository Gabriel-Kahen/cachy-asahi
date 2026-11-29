# SPDX-License-Identifier: MIT
"""Exercise the live client acknowledgment with delayed and missing callbacks."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory, TemporaryFile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).parent
run_mode = run_path(str(HERE / "run.py"))["one_mode"]
X = run_path(str(HERE / "test_witness.py"))
SOURCE = f"""#!/usr/bin/python3
import os
from pathlib import Path
import sys
root = Path(os.environ["HOME"])
print({json.dumps(X["CLIENT"])!r}, flush=True)
(root / "ready").touch()
ack = sys.stdin.buffer.read(1)
(root / "ack").write_bytes(ack)
sys.exit(ack != b"A")
"""
CALLBACK_ROW = next(row for row in X["ROWS"] if ".done(" in row)
CALLBACK = CALLBACK_ROW.encode() + b"\n"
TRACE_STEM = ("\n".join(row for row in X["ROWS"] if row != CALLBACK_ROW) + "\n").encode()
WESTON = SimpleNamespace(pid=10, poll=lambda: None)


class WaitTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.probe = self.root / "client"
        self.probe.write_text(SOURCE)
        self.probe.chmod(0o700)
        self.trace = self.enterContext(TemporaryFile())
        self.writer = self.enterContext(ThreadPoolExecutor(max_workers=1))

    def append_protocol(self, *, complete):
        deadline = time.monotonic() + 2
        while not (self.root / "ready").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue((self.root / "ready").exists())
        os.write(self.trace.fileno(), TRACE_STEM)
        if complete:
            time.sleep(0.6)
            self.assertFalse((self.root / "ack").exists())
            os.write(self.trace.fileno(), CALLBACK)

    def run_client(self):
        return run_mode(self.probe, X["NONCE"], "egl", ":0", WESTON, self.trace, self.root, self.root)

    def test_waits_for_owned_callback_after_the_previous_dwell(self):
        write = self.writer.submit(self.append_protocol, complete=True)
        client, proof, raw = self.run_client()
        write.result()
        self.assertEqual(client, X["CLIENT"])
        self.assertEqual(proof["frame_callback"], 12)
        self.assertEqual(raw, TRACE_STEM + CALLBACK)
        self.assertEqual((self.root / "ack").read_bytes(), b"A")

    def test_missing_callback_remains_held_and_unacknowledged(self):
        write = self.writer.submit(self.append_protocol, complete=False)
        with patch.dict(run_mode.__globals__, WITNESS_TIMEOUT=0.25):
            with self.assertRaisesRegex(ValueError, "lacks its own committed frame and Weston callback"):
                self.run_client()
        write.result()
        self.assertFalse((self.root / "ack").exists())
        held = json.loads((self.root / "witness-hold.json").read_bytes())
        self.assertEqual(held["client"], X["CLIENT"])
        self.assertEqual(held["trace"]["bytes"], len(TRACE_STEM))

    def test_live_client_refuses_pre_map_report_schema(self):
        self.probe.write_text(SOURCE.replace("QT629_XWAYLAND_CLIENT_FRAME_V2", "QT629_XWAYLAND_CLIENT_FRAME_V1"))
        with self.assertRaisesRegex(ValueError, "Live Qt client must report a mapped title"):
            self.run_client()
        self.assertFalse((self.root / "ack").exists())

    def test_retirement_waits_for_owned_socket_cleanup(self):
        socket = self.root / "socket"
        socket.touch()

        def retire_socket():
            time.sleep(0.1)
            socket.unlink()

        wait = run_mode.__globals__["display_retired"]
        with patch.dict(wait.__globals__["BASE"], group_absent=lambda _pid: True):
            remove = self.writer.submit(retire_socket)
            self.assertTrue(wait(WESTON, (socket,)))
            remove.result()


if __name__ == "__main__":
    unittest.main()
