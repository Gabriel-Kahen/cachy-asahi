# SPDX-License-Identifier: MIT
"""Check that independent Weston evidence cannot cross window or connection boundaries."""

import base64
import hashlib
import json
import os
from pathlib import Path
from runpy import run_path
import unittest
import zlib


witness = run_path(str(Path(__file__).with_name("witness.py")))["witness"]
NONCE = "0123456789abcdef0123456789abcdef"
STAMP = "[2026-11-28 08:30:00.000]"
XWM = STAMP + "[xwm-wm-x11] "
PROTO = STAMP + "[proto] client 0x123 (PID 10) "
RETAINED_V1_UART = os.getenv("QT629_XWAYLAND_V1_UART")


def title_event(window=50, mode="egl", nonce=NONCE):
    title = f"{mode} {nonce}"
    return (XWM + f"XCB_PROPERTY_NOTIFY: window {window}, _NET_WM_NAME: UTF8_STRING/8, "
            f'length {len(title)} (value_len {len(title)}): "{title}"')


ROWS = [
    XWM + "XCB_CREATE_NOTIFY (window 50, at (0, 0), width 96, height 96)",
    XWM + "XCB_MAP_REQUEST (window 50, 0x888, frame 70, 96x96 @ 0,0)",
    XWM + "XCB_MAP_NOTIFY (window 50)",
    XWM + "XCB_CLIENT_MESSAGE (WL_SURFACE_SERIAL 2 0 0 0 0 win 70)",
    PROTO + "rq xwayland_shell_v1@3.get_xwayland_surface(new id xwayland_surface_v1@5, wl_surface@9)",
    PROTO + "rq xwayland_surface_v1@5.set_serial(2, 0)",
    XWM + "XWM: map shell surface, win 50, weston_surface 0xbbb, xwayland surface 0xccc",
    PROTO + "rq wl_surface@9.attach(wl_buffer@11, 0, 0)",
    PROTO + "rq wl_surface@9.frame(new id wl_callback@12)",
    PROTO + "rq wl_surface@9.commit()",
    PROTO + "ev wl_surface@9.enter(wl_output@1)",
    PROTO + "ev wl_callback@12.done(20)",
    title_event(),
]
CLIENT = dict(kind="QT629_XWAYLAND_CLIENT_FRAME_V2", status="PASS_CLIENT_FRAME", nonce=NONCE,
              mode="egl", display=":0", qt="6.12.0", uid=65534, gid=65534, frame_swapped=True,
              backend="EGL", pixel=dict(red=37, green=93, blue=151), xcb_window="50", renderer="softpipe",
              glx_server_version="")


def check(rows, client=CLIENT):
    return witness(("\n".join(rows) + "\n").encode(), client, NONCE, client["mode"], ":0", 10)


class WitnessTests(unittest.TestCase):
    def test_joined_callback(self):
        result = check(ROWS)
        self.assertEqual((result["xcb_frame"], result["surface"], result["frame_callback"]), (70, 9, 12))
        self.assertLess(result["create_line"], result["map_line"])
        self.assertLess(result["mapped_line"], result["title_line"])
        self.assertLess(result["callback_line"], result["title_line"])

    def test_post_map_title_can_arrive_before_compositor_callback(self):
        result = check(ROWS[:3] + [ROWS[-1]] + ROWS[3:-1])
        self.assertLess(result["mapped_line"], result["title_line"])
        self.assertLess(result["title_line"], result["callback_line"])

    def test_wrong_window_title(self):
        for invalid in (title_event(mode="auto"), title_event(window=51), title_event(nonce="b" * 32)):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "window title"):
                check(ROWS[:-1] + [invalid])

    def test_missing_title_and_pre_map_title_remain_held(self):
        for body in (ROWS[:-1], ROWS[:2] + [ROWS[-1]] + ROWS[2:-1]):
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, "window title"):
                check(body)

    def test_duplicate_or_conflicting_title_in_the_same_lifetime_remains_held(self):
        for extra in (title_event(), title_event(mode="auto")):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "window title"):
                check(ROWS + [extra])

    def test_reused_window_id_in_adjacent_egl_and_glx_modes(self):
        egl = check(ROWS)
        glx_client = CLIENT | dict(mode="auto", backend="GLX", glx_server_version="1.4")
        prior = [
            title_event(),
            XWM + "XCB_UNMAP_NOTIFY (window 50, event 70)",
            XWM + "XCB_DESTROY_NOTIFY, win 50, event 70",
        ]
        auto_rows = [row.replace("frame 70,", "frame 71,").replace("SERIAL 2 ", "SERIAL 3 ")
                     .replace("win 70)", "win 71)").replace("set_serial(2,", "set_serial(3,")
                     for row in ROWS[:-1]]
        glx = check(prior + auto_rows + [title_event(mode="auto")], glx_client)
        self.assertEqual((egl["xcb_window"], glx["xcb_window"]), (50, 50))
        self.assertEqual((egl["backend"], glx["backend"], glx["xcb_frame"], glx["serial"]), ("EGL", "GLX", 71, [3, 0]))
        with self.assertRaisesRegex(ValueError, "window title"):
            check(prior + auto_rows, glx_client)

    def test_cannot_join_a_title_or_callback_across_unmap_or_destroy(self):
        for close in (
            XWM + "XCB_UNMAP_NOTIFY (window 50, event 70)",
            XWM + "XCB_DESTROY_NOTIFY, win 50, event 70",
            ROWS[0],
        ):
            with self.subTest(close=close), self.assertRaisesRegex(ValueError, "window title"):
                check(ROWS[:-1] + [close, ROWS[-1]])
            with self.subTest(close=close), self.assertRaisesRegex(ValueError, "committed frame"):
                check(ROWS[:-2] + [ROWS[-1], close, ROWS[-2]])

    def test_serial_from_different_connection(self):
        rows = [row.replace("0x123", "0x456") if "set_serial(" in row else row for row in ROWS]
        with self.assertRaisesRegex(ValueError, "privileged XWayland connection"):
            check(rows)

    def test_callback_from_different_connection(self):
        rows = [row.replace("0x123", "0x456") if ".done(" in row else row for row in ROWS]
        with self.assertRaisesRegex(ValueError, "committed frame"):
            check(rows)

    def test_callback_without_a_buffered_commit(self):
        with self.assertRaisesRegex(ValueError, "committed frame"):
            check([row for row in ROWS if "commit()" not in row])

    def test_client_must_use_selected_egl_context(self):
        with self.assertRaisesRegex(ValueError, "Client frame"):
            check(ROWS, CLIENT | dict(renderer="AMD Radeon", backend="GLX"))

    def test_retained_v1_requires_its_original_pre_map_title(self):
        legacy = CLIENT | dict(kind="QT629_XWAYLAND_CLIENT_FRAME_V1")
        result = check([ROWS[-1], *ROWS[:-1]], legacy)
        self.assertEqual(result["kind"], "QT629_XWAYLAND_WESTON_PRESENTATION_V1")
        self.assertNotIn("mapped_line", result)
        with self.assertRaisesRegex(ValueError, "Out of order X11 title"):
            check(ROWS, legacy)

    @unittest.skipUnless(RETAINED_V1_UART, "set QT629_XWAYLAND_V1_UART to the exact retained 3ecd7105 UART")
    def test_real_retained_v1_passes_and_replacement_title_hold_replay(self):
        raw = Path(RETAINED_V1_UART).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "448b83b825957cdde9a9a12cf54978b45cd58c535fbe2ad2a04741b1b0d1c3eb")
        prefix = b"QT629_DESKTOP_DIAGNOSTIC_V1 "
        records = [json.loads(line[len(prefix):]) for line in raw.splitlines() if line.startswith(prefix)]
        self.assertEqual([row["checkpoint"] for row in records], ["vendor", "replacement", "restoration"])
        for row in records:
            outcome = row["checks"]["xwayland"]
            with self.subTest(checkpoint=row["checkpoint"]):
                if row["checkpoint"] == "replacement":
                    self.assertEqual(outcome["status"], "HOLD")
                    held = outcome["witness_hold"]
                    trace = zlib.decompress(base64.b64decode(held["zlib_base64_trace"], validate=True))
                    self.assertEqual(hashlib.sha256(trace).hexdigest(),
                                     "70e516d3c1fa47e9387b7b90adc3d88637c8c9be1772bbdd7526c1e666b30c1e")
                    self.assertNotIn(b"_NET_WM_NAME", trace)
                    with self.assertRaisesRegex(ValueError, "Expected one Weston selected X11 window title"):
                        witness(trace, held["client"], row["nonce"], held["mode"], held["display"], held["weston_pid"])
                    continue
                self.assertEqual(outcome["status"], "PASS")
                evidence = outcome["evidence"]
                report = evidence["report"]
                for mode, item in report["reports"].items():
                    trace = zlib.decompress(base64.b64decode(evidence["zlib_base64_trace"][mode], validate=True))
                    self.assertEqual(witness(trace, item["client"], row["nonce"], mode, item["client"]["display"],
                                             report["weston"]["pid"]), item["compositor"])


if __name__ == "__main__":
    unittest.main()
