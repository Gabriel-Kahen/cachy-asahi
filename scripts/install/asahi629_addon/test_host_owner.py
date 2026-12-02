# SPDX-License-Identifier: MIT

from pathlib import Path
from runpy import run_path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
H = run_path(str(HERE / "host_owner.py"))
A = run_path(str(HERE / "host_actor.py"))
T = H["T"]
NOW = 1900000000
NONCE = "a" * 32
PIN = T.pin(b"fixture")
SLOT = {"lease_id": "reviewed-add-ons", "not_before_unix": NOW - 2, "not_after_unix": NOW + 900}


def block(room):
    plan = {"plan_directory": str(room), "nonce": NONCE, "packet": {"path": str(room / "packet"), **PIN},
            "root": str(room / "root.raw"), "source_root": str(room / "src"),
            "sources": {H["LANE"] + "host_actor.py": PIN, H["ORIGIN"]: PIN},
            "argv_sha256": "b" * 64, "qemu_argv": ["fixed-qemu"], "actor_authority": PIN,
            "claim": str(room.parent / f".claim-{NONCE}.json")}
    plan["invocation"] = {
        "roles": {str(dst): [str(src), rw] for dst, (src, rw) in H["roles"](plan).items()},
        "prefix": H["actor_prefix"](plan),
    }
    return plan


class OwnerAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        child = Path(self.tmp.name) / "owner"
        child.mkdir()
        self.room = child
        self.plan = block(child)
        self.authority = child / H["GRANT"]
        self.quiet = H["seal"](child / H["QUIET"], {"sample": "synthetic"})

    def write_grant(self, *, slot=SLOT):
        self.issued = H["authority_fields"](self.plan, PIN, self.quiet, slot)
        return H["seal"](self.authority, self.issued)

    def grant(self, pin, *, now=NOW):
        function = H["verify_grant"]
        with patch.dict(function.__globals__, time=SimpleNamespace(time=lambda: now)):
            return function(self.plan, PIN, self.authority, pin["sha256"], current=True)

    def test_fresh_required_fields_join_exact_argv_and_roles(self):
        proof = self.write_grant()
        self.assertEqual(self.grant(proof), (self.issued, proof))
        invoke = H["invocation"](self.plan, PIN, self.issued, proof)
        self.assertEqual(invoke["actor_args"][-4:], ["--slot-start-unix", str(NOW - 2),
                                                    "--slot-end-unix", str(NOW + 900)])
        self.assertEqual([dst for dst, (_, rw) in invoke["roles"].items() if rw], ["/out"])
        self.assertEqual(invoke["roles"]["/authority/issued.json"][1], False)

    def test_unissued_and_future_or_expired_slots_are_refused(self):
        proof = H["seal"](self.authority, H["authority_fields"](self.plan, PIN, self.quiet))
        with self.assertRaisesRegex(ValueError, "exclusive host slot required"):
            self.grant(proof)
        self.authority.unlink()
        proof = self.write_grant()
        for now in (NOW - 3, NOW + 900):
            with self.assertRaisesRegex(ValueError, "has not opened or has expired"):
                OwnerAdmissionTests.grant(self, proof, now=now)

    def test_wrong_authority_digest_or_quiet_pin_is_refused(self):
        proof = self.write_grant()
        with self.assertRaisesRegex(ValueError, "Selected document digest differs"):
            OwnerAdmissionTests.grant(self, PIN)
        (self.room / H["QUIET"]).unlink()
        H["seal"](self.room / H["QUIET"], {"sample": "changed"})
        with self.assertRaisesRegex(ValueError, "exclusive host slot required"):
            OwnerAdmissionTests.grant(self, proof)

    def run_stubbed(self, *, pass_owner):
        proof = self.write_grant()
        effects = []

        def guard_run(work, **fields):
            self.assertEqual(fields["preparation_pin"], PIN)
            self.assertEqual(fields["expected_qemu"], self.plan["qemu_argv"])
            self.assertTrue(Path(self.plan["claim"]).is_file())
            self.assertEqual((self.room / H["ACTOR_AUTHORITY"]).read_bytes(), b"exact actor grant")
            effects.append("guard")
            return {"status": H["PASS"] if pass_owner else "HOLD_ASAHI629_ADDON_OWNER"}

        def readback(*_args):
            effects.append("reader")
            return {"status": "PASS_INDEPENDENT_STOPPED_SEQUENTIAL_ASAHI629_ADDONS"}

        function = H["start"]
        with patch.dict(function.__globals__,
                        reopen=lambda *_a, **_kw: (self.plan, PIN, b"guard", b"exact actor grant"),
                        verify_grant=lambda *_a, **_kw: (self.issued, proof),
                        guard_namespace=lambda *_a: {"verify_quiet": lambda *_: effects.append("quiet"), "run": guard_run},
                        readback=readback):
            value = function(self.room / H["PLAN"], PIN["sha256"], self.authority, proof["sha256"])
            self.assertEqual(effects, ["quiet", "guard"] + (["reader"] if pass_owner else []))
            self.assertEqual((self.room / "independent-stopped.json").exists(), pass_owner)
            with self.assertRaises((ValueError, FileExistsError)):
                function(self.room / H["PLAN"], PIN["sha256"], self.authority, proof["sha256"])
            self.assertEqual(effects.count("guard"), 1)
        return value

    def test_one_use_claim_and_independent_reader_under_exact_owner(self):
        self.assertTrue(self.run_stubbed(pass_owner=True)["status"].startswith("PASS"))

    def test_held_owner_does_not_run_reader_or_reuse_claim(self):
        self.assertTrue(self.run_stubbed(pass_owner=False)["status"].startswith("HOLD"))


class ActorCompatibilityTests(unittest.TestCase):
    def test_only_exact_clone_arguments_receive_sparse_compatibility(self):
        original = A["OLD_CLONE"]
        self.assertEqual(A["clone_args"](original)[1:3], ["--reflink=always", "--sparse=auto"])
        self.assertEqual(A["clone_args"](["/usr/bin/debugfs", "-R"]), ["/usr/bin/debugfs", "-R"])
        with self.assertRaisesRegex(ValueError, "Unexpected signed-actor clone request"):
            A["clone_args"]([*original[:-1], "/unselected"])

    def test_adapter_refuses_expired_slot(self):
        A["slot_current"](NOW - 1, NOW + 1, now=NOW)
        with self.assertRaisesRegex(ValueError, "No current exclusive slot"):
            A["slot_current"](NOW - 1, NOW, now=NOW)

    def test_reflink_only_fixture_distinct_inode_and_equal_bytes(self):
        with TemporaryDirectory(dir=Path.home()) as scratch:
            root, clone = Path(scratch) / "root", Path(scratch) / "clone"
            root.write_bytes(b"small private fixture")
            args = A["clone_args"](A["OLD_CLONE"])
            args[-2:] = [str(root), str(clone)]
            proc = subprocess.run(args, capture_output=True, timeout=5)
            if proc.returncode and b"Operation not supported" in proc.stderr:
                self.skipTest("this filesystem has no reflinks")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotEqual(root.stat().st_ino, clone.stat().st_ino)
            self.assertEqual(root.read_bytes(), clone.read_bytes())

    def test_live_vector_refuses_wrong_nonce_or_added_device(self):
        plan = dict(nonce=NONCE, guest={"sha256": "c" * 64}, input_uuid="1" * 36, result_uuid="2" * 36)
        vector = H["S"]["qemu_argv"](Path("/packet"), Path("/out"), plan, {"sha256": "d" * 64})
        H["guard_qemu"](vector, NONCE)
        with self.assertRaisesRegex(ValueError, "sealed add-on profile"):
            H["guard_qemu"]([*vector, "-nic", "user"], NONCE)
        with self.assertRaisesRegex(ValueError, "sealed add-on profile"):
            H["guard_qemu"](vector, "b" * 32)


class RetiredOwnerTests(unittest.TestCase):
    def test_raw_live_joins_natural_actor_and_both_absence_rows(self):
        with TemporaryDirectory() as temporary:
            work = Path(temporary)
            out = work / "actor"
            out.mkdir()
            expected = ["qemu", "fixed"]
            container = "d" * 64
            scope = "e" * 32
            group = "/user.slice/owned"
            live = {"nonce": NONCE, "argv": expected, "argv_sha256": H["argv_digest"](expected),
                    "systemd_invocation": scope, "container_id": container, "actor_cgroup": group,
                    "pid": 9, "start_ticks": 17, "observed_at_ns": 2}
            terminal = dict(live_argv=H["seal"](work / "LIVE-QEMU-ARGV.json", live),
                            expected_argv_sha256=live["argv_sha256"], systemd={"invocation": scope},
                            container={"id": container}, absence=[
                                {"time_ns": timestamp, "scope": False, "container": False, "qemu": []}
                                for timestamp in (5, 6)])
            scoped = {"container_absence_at_ns": [3, 4], "actor_cgroup": group}
            qemu_pin = H["seal"](out / "qemu.json", dict(argv=expected, passed=True, reaped=True, ownership="REAPED",
                                                      exit=0, group_census="EMPTY_TWICE", output_complete=True,
                                                      signals=[], timeout=False, error=None))
            serial = H["put"](out / "qemu.stdout", f"ASAHI629-ADDON {NONCE} PASS\n".encode())
            result = H["put"](out / "result.raw", b"fixture")
            memory = {"swap": 0, "peak": 2048, "events": {}}
            actor_pin = H["seal"](out / "actor-stopped.json", dict(kind="ASAHI629_ADDON_ACTOR_STOPPED_V1",
                                  nonce=NONCE, qemu=qemu_pin, serial=serial, result=result,
                                  resource={"before": memory, "after": memory}))
            H["seal"](work / "actor.stdout", actor_pin)
            raw, actor, qemu = H["guard_raw_live"](work, expected, NONCE, terminal, scoped)
            self.assertEqual((raw, actor, qemu["exit"]), (dict(qemu=qemu_pin, uart=serial, result=result), actor_pin, 0))
            terminal["absence"][1]["qemu"] = [live["pid"]]
            with self.assertRaisesRegex(ValueError, "double retirement"):
                H["guard_raw_live"](work, expected, NONCE, terminal, scoped)


if __name__ == "__main__":
    unittest.main()
