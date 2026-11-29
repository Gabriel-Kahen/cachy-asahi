# SPDX-License-Identifier: MIT
"""Check that independent Weston evidence cannot cross window or connection boundaries."""

from pathlib import Path
from runpy import run_path
import unittest


witness = run_path(str(Path(__file__).with_name("witness.py")))["witness"]
NONCE = "0123456789abcdef0123456789abcdef"
STAMP = "[2026-11-28 08:30:00.000]"
XWM = STAMP + "[xwm-wm-x11] "
PROTO = STAMP + "[proto] client 0x123 (PID 10) "
ROWS = [
    XWM + 'XCB_PROPERTY_NOTIFY: window 50, _NET_WM_NAME: UTF8_STRING/8, length 36 (value_len 36): "egl ' + NONCE + '"',
    XWM + "XCB_MAP_REQUEST (window 50, 0x888, frame 70, 96x96 @ 0,0)",
    XWM + "XCB_CLIENT_MESSAGE (WL_SURFACE_SERIAL 2 0 0 0 0 win 70)",
    PROTO + "rq xwayland_shell_v1@3.get_xwayland_surface(new id xwayland_surface_v1@5, wl_surface@9)",
    PROTO + "rq xwayland_surface_v1@5.set_serial(2, 0)",
    XWM + "XWM: map shell surface, win 50, weston_surface 0xbbb, xwayland surface 0xccc",
    PROTO + "rq wl_surface@9.attach(wl_buffer@11, 0, 0)",
    PROTO + "rq wl_surface@9.frame(new id wl_callback@12)",
    PROTO + "rq wl_surface@9.commit()",
    PROTO + "ev wl_surface@9.enter(wl_output@1)",
    PROTO + "ev wl_callback@12.done(20)",
]
CLIENT = dict(kind="QT629_XWAYLAND_CLIENT_FRAME_V1", status="PASS_CLIENT_FRAME", nonce=NONCE,
              mode="egl", display=":0", qt="6.12.0", uid=65534, gid=65534, frame_swapped=True,
              backend="EGL", pixel=dict(red=37, green=93, blue=151), xcb_window="50", renderer="softpipe",
              glx_server_version="")


def check(rows, client=CLIENT):
    return witness(("\n".join(rows) + "\n").encode(), client, NONCE, "egl", ":0", 10)


class WitnessTests(unittest.TestCase):
    def test_joined_callback(self):
        result = check(ROWS)
        self.assertEqual((result["xcb_frame"], result["surface"], result["frame_callback"]), (70, 9, 12))

    def test_wrong_window_title(self):
        rows = ROWS.copy()
        rows[0] = rows[0].replace("egl ", "auto ")
        with self.assertRaisesRegex(ValueError, "window title"):
            check(rows)

    def test_serial_from_different_connection(self):
        rows = ROWS.copy()
        rows[4] = rows[4].replace("0x123", "0x456")
        with self.assertRaisesRegex(ValueError, "privileged XWayland connection"):
            check(rows)

    def test_callback_from_different_connection(self):
        rows = ROWS.copy()
        rows[-1] = rows[-1].replace("0x123", "0x456")
        with self.assertRaisesRegex(ValueError, "committed frame"):
            check(rows)

    def test_callback_without_a_buffered_commit(self):
        with self.assertRaisesRegex(ValueError, "committed frame"):
            check([row for row in ROWS if "commit()" not in row])

    def test_client_must_use_selected_egl_context(self):
        with self.assertRaisesRegex(ValueError, "Client frame"):
            check(ROWS, CLIENT | dict(renderer="AMD Radeon", backend="GLX"))


if __name__ == "__main__":
    unittest.main()
