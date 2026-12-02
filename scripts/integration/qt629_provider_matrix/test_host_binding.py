# SPDX-License-Identifier: MIT

from copy import deepcopy
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
B = run_path(str(HERE / "host_binding.py"))
X = run_path(str(HERE / "bound_export.py"))
C, H, M, P, S, D = (B[key] for key in ("C", "H", "M", "P", "S", "D"))
NONCE = "1" * 32


class Derived(unittest.TestCase):
    def setUp(self):
        self.staged, self.sources = B["commit_sources"]()
        self.profile = dict(kind=P["PARITY_KIND"], official_version="6.12.0-3", project_version="6.12.0-4",
                            recipe=P["PARITY_RECIPE"],
                            test_review=dict(fingerprint="C" * 40, certificate=C.pin(b"public certificate"),
                                             signature=C.pin(b"detached"), not_before=100, not_after=900),
                            **{role: C.pin(role.encode()) for role in P["PARITY_INPUT_CAPS"]})
        self.manifest = {"keys": {"preview-test": {"fingerprint": "D" * 40}}}
        media = M["fixed_media"](self.profile).keys() | M["test_media"](self.profile) | M["WESTON_MEDIA"]
        self.media = {"qt-replacement/" + leaf: C.pin(leaf.encode()) for leaf in media}
        for name, value in (("test-certificate.gpg", "certificate"), (P["project_name"](self.profile) + ".sig", "signature")):
            self.media["qt-replacement/" + name] = self.profile["test_review"][value]

    def derive(self):
        return B["plan_and_argv"](self.staged, self.sources, NONCE, self.manifest, self.media, self.profile, D.L.init_bytes())

    def test_joined_worker_plan_and_frozen_alias_make_one_exact_argv(self):
        plan, files, stock, joined = self.derive()
        self.assertEqual(plan["code"]["scripts/integration/qt629_atspi_probe/run.py"],
                         D.ALIAS_PINS["scripts/integration/qt629_atspi_probe/run.py"])
        self.assertEqual(C.pin(files["code/plan.json"]), C.pin(C.wire(plan)))
        self.assertIn(C.pin(files["code/plan.json"])["sha256"], joined[25])
        self.assertIn(plan["code"]["asahi-guest.py"]["sha256"], joined[25])
        self.assertIn(b"deadline=deadline", files["code/asahi-guest.py"])
        self.assertIn(b"replacement-screencast.json) limit=16384", files["guest-init.sh"])
        self.assertEqual((stock[12], joined[12]), ("4096", "3072"))
        self.assertEqual(joined[23], "/out/qt629/ScreenCast-Image")
        self.assertEqual(joined[41], stock[41] + ",cache=none")
        self.assertEqual(joined[32:41], stock[32:41])
        self.assertEqual(joined[42:48], stock[42:48])
        self.assertEqual(joined[joined.index("-nic") + 1], "none")

    def test_frozen_screencast_alias_loads_qt_without_selecting_desktop_diagnostics(self):
        plan, files, _, _ = self.derive()
        root = Path(self.enterContext(TemporaryDirectory()))
        for leaf, body in files.items():
            path = root / leaf
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        code = root / "code"
        pins = plan["code"]
        entry = D.G.pinned_module(code / (H["LANE"] + "guest_entry.py"), pins[H["LANE"] + "guest_entry.py"])
        self.assertEqual(entry.DESKTOP_SOURCES & pins.keys(), {entry.SCREENCAST_ATSPI})
        seen = {}
        with patch.object(entry, "CODE", code):
            modules = entry.modules(D.T, D.G, plan, seen)
            self.assertEqual(len(modules), 4)
            self.assertEqual(set(seen), {str(code / leaf) for leaf in entry.SOURCES})
            with self.assertRaisesRegex(ValueError, "Incomplete Qt desktop diagnostic source selection"):
                entry.modules(D.T, D.G, {"code": pins}, {})
            mixed = plan | {"code": pins | {entry.DESKTOP: C.pin(b"partial desktop diagnostic scope")}}
            with self.assertRaisesRegex(ValueError, "ScreenCast capsule cannot select Qt desktop diagnostics"):
                entry.modules(D.T, D.G, mixed, {})
        standalone = dict.fromkeys(entry.DESKTOP_SOURCES | entry.CUPS_SOURCES)
        self.assertTrue(entry.diagnostic_scope(standalone))
        self.assertTrue(entry.cups_scope(standalone))
        with self.assertRaisesRegex(ValueError, "ScreenCast capsule cannot select Qt desktop diagnostics"):
            entry.diagnostic_scope(standalone, screencast=True)
        leaf = entry.DESKTOP
        self.staged[leaf] = B["ROOT"] / leaf
        self.sources[leaf] = C.pin(self.staged[leaf].read_bytes())
        with self.assertRaisesRegex(ValueError, "ScreenCast capsule cannot select Qt desktop diagnostics"):
            self.derive()

    def test_crossed_test_operand_or_reused_preview_key_refused(self):
        original = self.media["qt-replacement/test-certificate.gpg"]
        self.media["qt-replacement/test-certificate.gpg"] = C.pin(b"wrong certificate")
        with self.assertRaisesRegex(ValueError, "project TEST archive roles"):
            self.derive()
        self.media["qt-replacement/test-certificate.gpg"] = original
        self.manifest["keys"]["preview-test"]["fingerprint"] = self.profile["test_review"]["fingerprint"]
        with self.assertRaisesRegex(ValueError, "signer must be distinct"):
            self.derive()

    def test_frozen_qt_phase_sources_keep_guest_roles_without_changing_the_vendor_sources(self):
        plan, files, _, _ = self.derive()
        for leaf, pin in B["PHASE"]["PINS"].items():
            with self.subTest(leaf=leaf):
                self.assertNotEqual(self.staged[leaf], B["ROOT"] / leaf)
                self.assertNotEqual((B["ROOT"] / leaf).read_bytes(), files["code/" + leaf])
                self.assertEqual(plan["code"][leaf], pin)
                self.assertEqual(C.pin(files["code/" + leaf]), pin)
                selected = str(self.staged[leaf].relative_to(B["ROOT"]))
                self.assertEqual(self.sources[selected], pin)
                with patch.dict(B["PHASE"]["PINS"], {leaf: C.pin(b"unexpected bytes")}):
                    with self.assertRaisesRegex(ValueError, "Frozen Qt phase source alias differs"):
                        B["commit_sources"]()

    def test_old_vendor_worker_and_source_pin_substitution_refused(self):
        self.staged["asahi-guest.py"] = B["ROOT"] / H["BASE"]["asahi-guest.py"][0]
        with self.assertRaisesRegex(ValueError, "frozen FUSE worker"):
            self.derive()
        self.staged, self.sources = B["commit_sources"]()
        leaf = str(D.AT_SPI_SOURCE.relative_to(B["ROOT"]))
        self.sources[leaf] = C.pin(b"mutated helper")
        with self.assertRaises(ValueError):
            self.derive()


class BindingPublication(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.output = self.root / "joined"
        self.basis = {"history": True}
        self.files = {"code/plan.json": b"selected inert plan", "guest-init.sh": b"selected inert init"}
        self.packet = {"basis": C.pin(C.wire(self.basis)), "staged": {name: C.pin(raw) for name, raw in self.files.items()}}
        self.enterContext(patch.dict(B["prepare"].__globals__, prepare=lambda _basis, **_flags: (self.packet, self.files)))
        self.prep = B["publish"](self.output, self.basis)

    def test_reopens_one_preparation_and_rejects_historical_admission(self):
        self.assertEqual(B["reopen"](self.output, self.prep["sha256"]), (self.packet, self.prep, self.files["code/plan.json"]))
        with self.assertRaisesRegex(ValueError, "ineligible for admission"):
            B["reopen"](self.output, self.prep["sha256"], for_admission=True)
        with self.assertRaisesRegex(ValueError, "Fresh canonical"):
            B["publish"](self.output, self.basis)

    def test_refuses_changed_pin_or_extra_stage_tree_member(self):
        with self.assertRaises(ValueError):
            B["reopen"](self.output, "f" * 64)
        (self.output / "elsewhere").mkdir()
        with self.assertRaisesRegex(ValueError, "unexpected file or directory"):
            B["reopen"](self.output, self.prep["sha256"])


class StoppedSelection(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.prep = C.pin(b"selected unissued preparation")
        self.argv = ["/usr/bin/qemu-system-aarch64", "-m", "3072"]
        digest = S["CAPSULE"].argv_digest(self.argv)
        self.packet = dict(nonce=NONCE, trust="CURRENT_QT_TEST_INPUTS_VERIFIED",
                           boot_argv=dict(joined=self.argv, joined_sha256=digest))
        self.disk = C.file_pin(64 << 20, "3" * 64)
        self.live = dict(nonce=NONCE, argv=self.argv.copy(), argv_sha256=digest, pid=500, start_ticks=10,
                         observed_at_ns=100, container_id="a"*64, systemd_invocation="f"*32)
        qemu = dict(exit=0, reaped=True, timeout=False, signals=[], output_complete=True)
        self.terminal = dict(nonce=NONCE, case="live", preparation=self.prep, expected_argv_sha256=digest,
                             raw={"result": self.disk}, container=dict(id="a"*64, exit=0, oom_killed=False),
                             systemd=dict(invocation="f"*32), qemu=qemu | {"group_census": "EMPTY_TWICE"},
                             status="PASS_SCREENCAST_OWNED_ACTOR", attach_exit=0, scope_exit=0,
                             absence=[dict(time_ns=time, scope=False, container=False, qemu=[]) for time in (200, 300)])
        self.retirement = dict(kind=M["STOPPED"], nonce=NONCE, disk=self.disk, held=False, retirement=dict(
            nonce=NONCE, target_submounts=[], keyrings=dict.fromkeys(B["R"]["TRUST_HOMES"], "removed"), qemu=qemu,
            outer_container=dict(id="a"*64, exit=0, removed=True),
            observations=[dict(event=event, qemu=[], outer_containers=[]) for event in B["R"]["EVENTS"][-2:]]))

    def selection(self):
        def item(name, row):
            path = self.root / name
            raw = C.wire(row)
            path.write_bytes(raw)
            return dict(path=str(path), **C.pin(raw))

        live = item("live.json", self.live)
        terminal = item("terminal.json", self.terminal | {"live_argv": B["pin"](live)})
        return dict(kind=X["STOPPED"], nonce=NONCE, preparation=self.prep, live_argv=live, terminal=terminal,
                    retirement=item("retired.json", self.retirement), disk=dict(path=str(self.root / "result.raw"), **self.disk))

    def test_exact_synthetic_outer_records_bind_one_result(self):
        self.assertEqual(X["validate_selection"](self.packet, self.prep, self.selection()), (False, self.disk))

    def test_modified_argv_and_unretired_scope_are_refused_even_if_rehashed(self):
        self.live["argv"][2] = "4096"
        with self.assertRaisesRegex(ValueError, "Observed QEMU command"):
            X["validate_selection"](self.packet, self.prep, self.selection())
        self.live["argv"] = self.argv.copy()
        self.terminal["absence"][-1]["scope"] = True
        with self.assertRaisesRegex(ValueError, "scope, container and QEMU absences"):
            X["validate_selection"](self.packet, self.prep, self.selection())

    def test_crossed_disk_and_historical_stage_cannot_export(self):
        other = C.file_pin(self.disk["bytes"], "4" * 64)
        self.terminal["raw"]["result"] = other
        with self.assertRaisesRegex(ValueError, "result disk differs"):
            X["validate_selection"](self.packet, self.prep, self.selection())
        historical = deepcopy(self.packet)
        historical["trust"] = "HISTORICAL_QT_TEST"
        with self.assertRaisesRegex(ValueError, "independently selected joined run"):
            X["validate_selection"](historical, self.prep, self.selection())


if __name__ == "__main__":
    unittest.main()
