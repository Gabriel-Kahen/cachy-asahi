# SPDX-License-Identifier: MIT
"""Check the explicitly selected GLib media, transaction scope and recovery."""

from contextlib import contextmanager
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
S = SimpleNamespace(**run_path(str(HERE / "stage.py")))
R = SimpleNamespace(**run_path(str(HERE / "readback.py")))
L = S.legacy()
T = L.T
GLIB = S.GLIB


def log_lines():
    rows = []
    for action, (before, after) in zip(("upgraded", "downgraded"), GLIB.TRANSACTIONS.values(), strict=True):
        rows.extend(("[ALPM] transaction started", f"[ALPM] {action} glib2 ({before} -> {after})",
                     "[ALPM] transaction completed"))
    return "\n".join(rows)


class GlibCompatibilityTests(unittest.TestCase):
    def test_opt_in_requires_pinned_guest_source_and_all_four_vendor_files(self):
        media = {"example": "reviewed"}
        base = dict(kind=L.G.BOOT, nonce="a" * 32, code=S.BASE_CODE, manifest=T.pin(T.encoded(media)), media=media)
        pin = T.pin(b"test")
        review = dict(fingerprint="A" * 40, not_before=1, not_after=2, certificate=pin,
                      signatures=dict.fromkeys(S.I.PROJECT, pin))
        default, _ = S.derive(L, base, review)
        selected, code = S.derive(L, base, review, GLIB.PROFILE)
        self.assertEqual(selected["jbig_tiff"]["glib_compat"], GLIB.PROFILE)
        self.assertEqual(selected["jbig_tiff_media"], default["jbig_tiff_media"] | GLIB.MEDIA)
        self.assertEqual(selected["code"]["jbig-tiff/glib_compat.py"], T.pin(code["jbig-tiff/glib_compat.py"]))
        with self.assertRaisesRegex(ValueError, "Unknown GTK/GLib compatibility profile"):
            S.derive(L, base, review, "other")

    def test_projection_changes_only_one_version(self):
        original = b"glib2 2.88.3-1\ngtk4 1:4.24.1-1\n"
        changed = b"glib2 2.90.1-1\ngtk4 1:4.24.1-1\n"
        self.assertEqual(GLIB.project(T, original, T.pin(original), T.pin(changed)), changed)
        bad = original * 2
        with self.assertRaisesRegex(ValueError, "exact original inventory"):
            GLIB.project(T, bad, T.pin(bad), T.pin(changed))
        with self.assertRaisesRegex(ValueError, "compatibility inventory"):
            GLIB.project(T, original, T.pin(original), T.pin(changed + b"drift\n"))

    def test_same_name_preparation_and_journal_refuse_extra_changes(self):
        incoming, outgoing = {"glib2": GLIB.COMPATIBLE}, {"glib2": GLIB.ORIGINAL}
        R.TX.check_prepared(incoming, {}, [], incoming, outgoing, same_name=True)
        for remove, questions in ((outgoing, []), ({}, [{"accepted": False}])):
            with self.assertRaisesRegex(ValueError, "same-name upgrade or downgrade"):
                R.TX.check_prepared(incoming, remove, questions, incoming, outgoing, same_name=True)
        self.assertEqual(len(GLIB.journal(T, S.ENTRY, log_lines())), 2)
        with self.assertRaisesRegex(ValueError, "exact GLib upgrade and downgrade"):
            GLIB.journal(T, S.ENTRY, log_lines().replace("upgraded glib2", "upgraded gtk4"))

    def test_compatibility_wraps_pair_and_restores_after_a_known_hold(self):
        for outcome in (R.TX.PASS, R.TX.HOLD_BASELINE, R.TX.HOLD_DISCARD):
            with self.subTest(outcome=outcome):
                events = []
                original, compatible = b"before", b"after"

                @contextmanager
                def prepared(paths, incoming, outgoing, before, *, same_name):
                    self.assertTrue(same_name)
                    self.assertEqual(paths["glib2"].name, GLIB.filename(incoming["glib2"]))
                    events.append(("prepare", outgoing["glib2"], before))
                    yield dict(add=incoming, remove={}, conflicts=[])

                @contextmanager
                def opened():
                    yield SimpleNamespace(prepared=prepared, commit=lambda: events.append("commit"),
                                          load=lambda _path, _name, version: events.append(("authenticate", version)))

                def snapshot(_t, _o, _g, _i, _entry, _backend, raw, version):
                    events.append(("snapshot", version, raw))
                    return {"lock": T.pin(raw)}

                def pair():
                    events.append("pair")
                    return {"status": outcome}

                toolkit = SimpleNamespace(**(vars(T) | {"read": lambda *_args, **_kwargs: log_lines().encode()}))
                guest = SimpleNamespace(trust_homes=lambda _: {"vendor": Path("/vendor")},
                                        signature=lambda *args: {"verified": True})
                entry = SimpleNamespace(gpg=lambda *args: b"signed", log_groups=S.ENTRY.log_groups)
                target = SimpleNamespace(IN=Path("/media"))
                backend = SimpleNamespace(open=opened, log=Path("/trial-work/glib.log"))
                selected = {"media": {"keys": {"alarm": {"fingerprint": S.I.ALARM_FINGERPRINT}}}}
                with patch.dict(GLIB.lifecycle.__globals__, {"snapshot": snapshot}):
                    result = GLIB.lifecycle(toolkit, target, guest, S.I, entry, backend, selected, original,
                                            compatible, pair, lambda: events.append("time"), R.TX.HOLD_DISCARD)
                expected = [("snapshot", GLIB.ORIGINAL, original), ("authenticate", GLIB.ORIGINAL),
                            ("authenticate", GLIB.COMPATIBLE), "time", ("prepare", GLIB.ORIGINAL, original),
                            "commit", ("snapshot", GLIB.COMPATIBLE, compatible), "pair"]
                if outcome != R.TX.HOLD_DISCARD:
                    expected += [("prepare", GLIB.COMPATIBLE, compatible), "commit",
                                 ("snapshot", GLIB.ORIGINAL, original)]
                self.assertEqual(events, expected)
                self.assertEqual(result["status"], outcome)


if __name__ == "__main__":
    unittest.main()
