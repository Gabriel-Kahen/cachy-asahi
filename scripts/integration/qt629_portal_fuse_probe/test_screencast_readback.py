# SPDX-License-Identifier: MIT
"""Fixture controls for ScreenCast commissioning receipt and stopped binding."""

from copy import deepcopy
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
S = SimpleNamespace(**run_path(str(HERE / "screencast_receipt.py")))
D = SimpleNamespace(**run_path(str(HERE / "receipt.py")))
R = SimpleNamespace(**run_path(str(HERE / "screencast_readback.py")))
T = R.T
NONCE = "1234abcd" * 4


def receipt():
    ready = dict(status="PASS_DOCUMENTS_FUSE_READINESS_ONLY", nonce=NONCE,
                 documents=dict(pid=20, supervisor_pid=25, start_ticks=100, mount_namespace=73, owner=":1.3"),
                 mount=dict(id=1, device="0:21", point="/tmp/qtc-12345678/doc", filesystem="fuse.portal"),
                 retirement="NOT RUN", screencast="NOT RUN", physical_m2="NOT RUN")
    docs = dict(kind=D.KIND, status="PASS_DOCUMENTS_FUSE_COMMISSIONING", nonce=NONCE,
                fuse=dict(device="10:229", device_filesystem="devtmpfs", kernel_filesystem="fuse"),
                parent_mount_namespace=74, mount_namespace=73, helper_capability_bound="0x200084",
                staging_retired=True, screencast="NOT RUN", physical_m2="NOT RUN",
                retirement=dict(readiness=ready, helper=dict(pid=26, start_ticks=105, adopted=True, exit=0),
                                documents_exit=0, mount_absent_twice=True))
    processes = {role: dict(pid=pid, exit=0 if role == "witness" else -15, group_absent_twice=True)
                 for pid, role in enumerate(sorted(S.SERVICES), 40)}
    owner = ":1.9"
    portal = processes["portal"]["pid"]
    pixel = "d" * 64
    frame = dict(portal_pid=portal, portal_owner=owner, node=90, width=1280, height=800, sha256=pixel)
    transcript = (
        f"QT629_PORTAL_REQUEST CreateSession {S.REQUEST}1_12/create_{NONCE}\n"
        f"QT629_PORTAL_REQUEST SelectSources {S.REQUEST}1_12/select_{NONCE}\n"
        f"QT629_PORTAL_REQUEST Start {S.REQUEST}1_12/start_{NONCE}\n"
        f"QT629_PORTAL_FRAME_SESSION_CLOSED {NONCE} {portal} {owner} 90 1280x800 {pixel}\n"
    )
    session = dict(status="PASS", nonce=NONCE, packages=S.PACKAGES.copy(), connector="Virtual-1",
                   monitor_label="Screen 0 at 0, 0 (1280x800) (Virtual-1)",
                   allocator=dict(renderer="llvmpipe fixture", prime_caps=3, modifier=0, verified_pixels=4096),
                   picker=["QT629_PICKER 57 frame push-button check-box " + s
                           for s in ("unfocused inspect", "unfocused focus", "focused inspect", "focused select")],
                   frame=frame, transcript=transcript, retired=processes, physical_m2="NOT RUN",
                   documents=dict(before=deepcopy(ready), after=deepcopy(ready), bus_pid=19, permission_store_pid=21))
    return dict(kind=S.KIND, status=S.STATUS, nonce=NONCE, documents=docs, session=session,
                private_seat=dict(pid=13, exit=-15, group_absent_twice=True), screen_cast_staged_retired=True,
                physical_m2="NOT RUN", sdk=S.SDK.copy(),
                binaries={name: {"bytes": 4000, "sha256": char * 64}
                          for name, char in zip(sorted(S.BINARIES), "123", strict=True)},
                devices=["dri/card0=226:0", "dri/renderD128=226:128", "input/event0=13:64"])


class CombinedReceipt(unittest.TestCase):
    def setUp(self):
        self.row = receipt()

    def check(self):
        return S.validate(self.row, NONCE, D.validate)

    def test_complete_combined_receipt(self):
        self.assertEqual(self.check(), self.row)
        self.assertLessEqual(len(T.encoded(self.row)), S.LIMIT)

    def test_same_documents_and_mount_must_survive_start_and_close(self):
        for phase, node, key, changed in (
            ("before", "documents", "start_ticks", 101), ("after", "documents", "owner", ":1.30"),
            ("after", "documents", "mount_namespace", 71), ("before", "mount", "point", "/tmp/qtc-xxxxxxxx/doc"),
            ("after", "mount", "device", "0:22"), ("before", "mount", "id", True),
        ):
            shared = self.row["session"]["documents"][phase][node]
            with self.subTest(phase=phase, key=key), patch.dict(shared, {key: changed}):
                with self.assertRaisesRegex(ValueError, "across session closure"):
                    self.check()

    def test_documents_helper_seat_and_graphical_services_retire(self):
        cases = (
            (self.row["documents"]["retirement"]["helper"], "adopted", False),
            (self.row["documents"]["retirement"], "mount_absent_twice", False),
            (self.row["session"]["retired"]["compositor"], "exit", -9),
            (self.row["session"]["retired"]["witness"], "exit", -15),
            (self.row["private_seat"], "group_absent_twice", False),
            (self.row, "screen_cast_staged_retired", 1),
        )
        for row, key, changed in cases:
            with self.subTest(key=key), patch.dict(row, {key: changed}), self.assertRaises(ValueError):
                self.check()

    def test_service_identity_and_picker_retirement_roles(self):
        s = self.row["session"]
        with patch.dict(s["documents"], {"permission_store_pid": s["documents"]["bus_pid"]}):
            with self.assertRaisesRegex(ValueError, "distinct owned"):
                self.check()
        with patch.dict(s["retired"], {"bus": dict(pid=61, exit=0, group_absent_twice=True)}):
            with self.assertRaisesRegex(ValueError, "session retirement fields"):
                self.check()
        with patch.dict(s, {"picker": list(reversed(s["picker"]))}):
            with self.assertRaisesRegex(ValueError, "picker"):
                self.check()

    def test_real_frame_order_owner_and_session_closure(self):
        s = self.row["session"]
        texts = [s["transcript"].replace("/1_12/start_", "/1_51/start_"),
                 s["transcript"].replace("QT629_PORTAL_FRAME_SESSION_CLOSED", "FRAME_ONLY"),
                 s["transcript"].replace("1280x800", "1280x720"),
                 s["transcript"].replace(s["frame"]["sha256"], "e" * 64),
                 s["transcript"].replace("1_12", "1_3")]
        for changed in texts:
            with self.subTest(changed=changed), patch.dict(s, {"transcript": changed}), self.assertRaises(ValueError):
                self.check()
        with patch.dict(s["frame"], {"portal_owner": self.row["documents"]["retirement"]["readiness"]["documents"]["owner"]}):
            with self.assertRaisesRegex(ValueError, "closed frame"):
                self.check()

    def test_vendor_packages_exact_toolchain_and_device_handoff(self):
        cases = (
            (self.row["session"]["packages"], "qt6-base", "6.12.0-4"),
            (self.row["sdk"], "gcc", "16.1.1-1"),
            (self.row["binaries"]["gbm-probe"], "sha256", "bad"),
            (self.row["binaries"]["gbm-probe"], "bytes", 63),
            (self.row, "devices", ["dri/card0=226:0", "input/event0=13:64"]),
        )
        for row, key, changed in cases:
            with self.subTest(key=key), patch.dict(row, {key: changed}), self.assertRaises(ValueError):
                self.check()


class StoppedBinding(unittest.TestCase):
    def test_independent_screen_argv_and_pins(self):
        q = R.CAPSULE
        plan = {"code": {"asahi-guest.py": T.pin(b"worker")}}
        prep = dict(nonce=NONCE, plan=T.pin(T.encoded(plan)))
        base = R.D.C.qemu_argv(R.D.ACTOR, NONCE, "1234abcd-01", prep["plan"]["sha256"], T.pin(b"worker")["sha256"])
        prep["base_qemu_sha256"] = q.argv_digest(base)
        expected = q.derive(base, kind=q.KIND, nonce=NONCE, base_sha256=prep["base_qemu_sha256"],
                            actor=q.ACTOR, pins=q.PINS)
        prep["qemu_sha256"] = q.argv_digest(expected)
        argv, _ = R.expected_argv(prep, plan)
        self.assertEqual(argv[11:14], ["-m", "3072", "-nodefaults"])
        self.assertEqual(argv[23], "/out/qt629/ScreenCast-Image")
        self.assertEqual(argv[-6:], q.DEVICE_ARGS)
        self.assertTrue(argv[41].endswith(",cache=none"))
        self.assertIn(q.INTEGRATED, argv[25].split())
        with patch.dict(prep, {"qemu_sha256": "f" * 64}), self.assertRaisesRegex(ValueError, "argv digest"):
            R.expected_argv(prep, plan)

    def test_selected_previous_documents_pin_is_independent(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        prior_path = root / "selected-documents.json"
        doc = receipt()["documents"]
        prior = dict(status="PASS_INDEPENDENT_STOPPED_DOCUMENTS_COMMISSIONING", nonce=NONCE,
                     scope_container_qemu_absent_twice=True, restored_packages=629, protected_entries=362,
                     restored_inventory=R.O.lock_ref("rollback.lock"), protected_platform=R.D.PROTECTED,
                     physical_m2="NOT RUN", screencast="NOT RUN", guest_documents=doc,
                     guest_documents_pin=T.pin(T.encoded(doc)))
        raw = T.encoded(prior)
        prior_path.write_bytes(raw)
        pin = T.pin(raw)
        prep = {"paths": {"documents_stopped": str(prior_path)}, "documents_stopped": pin}
        with patch.object(R.CAPSULE, "DOCUMENTS_STOPPED", pin):
            self.assertEqual(R.prior_documents(prep, "a" * 32, D.validate), pin)
            with self.assertRaisesRegex(ValueError, "acceptance differs"):
                R.prior_documents(prep, NONCE, D.validate)
            alias = prior_path.with_name("alias.json")
            alias.symlink_to(prior_path)
            for value in (str(alias), prior_path.name, str(prior_path) + "/."):
                with self.subTest(path=value), patch.dict(prep["paths"], {"documents_stopped": value}):
                    with self.assertRaisesRegex(ValueError, "canonical|Canonical"):
                        R.prior_documents(prep, "a" * 32, D.validate)
            prior_path.write_bytes(raw.replace(b'"restored_packages": 629', b'"restored_packages": 628'))
            with self.assertRaisesRegex(ValueError, "Changed pinned bytes"):
                R.prior_documents(prep, "a" * 32, D.validate)


if __name__ == "__main__":
    unittest.main()
