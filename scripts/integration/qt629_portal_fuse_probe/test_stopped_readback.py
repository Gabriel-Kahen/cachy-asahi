# SPDX-License-Identifier: MIT
"""Focused fixture controls for independent Documents stopped evidence."""

import copy
import os
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID


R = SimpleNamespace(**run_path(str(Path(__file__).with_name("stopped_readback.py"))))
T = R.T
NONCE = "1234abcd" * 4


class HostCustody(unittest.TestCase):
    def setUp(self):
        self.prep = dict(nonce=NONCE, plan=T.pin(b"plan"))
        self.plan = {"code": {"asahi-guest.py": T.pin(b"worker")}}
        base = R.C.qemu_argv(R.ACTOR, NONCE, "1234abcd-01", self.prep["plan"]["sha256"], T.pin(b"worker")["sha256"])
        self.prep["base_qemu_sha256"] = R.CAPSULE.argv_digest(base)
        expected = R.CAPSULE.derive(base, kind=R.CAPSULE.KIND, nonce=NONCE, base_sha256=self.prep["base_qemu_sha256"],
                                    actor=R.CAPSULE.ACTOR, pins=R.CAPSULE.PINS)
        self.prep["qemu_sha256"] = R.CAPSULE.argv_digest(expected)
        self.argv, self.base = R.expected_argv(self.prep, self.plan)
        cid = "a" * 64
        owner = dict(id=cid, name="caa-qt629-documents-live-" + NONCE, exit=0, oom_killed=False)
        unit = "cachy-qt629-documents-live-" + NONCE + ".scope"
        cgroup = f"/user.slice/user-{os.getuid()}.slice/"
        scope = dict(unit=unit, invocation="b" * 32, group=cgroup + unit)
        self.digest = R.CAPSULE.argv_digest(self.argv)
        self.terminal = dict(status="PASS_DOCUMENTS_OWNED_ACTOR", case="live", nonce=NONCE,
                             authority=T.pin(b"a"), preparation=T.pin(b"p"), expected_argv_sha256=self.digest,
                             container=owner, systemd=scope, scope_exit=0, attach_exit=0, live_argv=T.pin(b"live"),
                             absence=[dict(time_ns=stamp, scope=False, container=False, qemu=[]) for stamp in (12, 13)])
        self.invocation = {name: self.terminal[name] for name in ("case", "nonce", "authority", "preparation")}
        self.invocation["expected_qemu"] = self.argv
        self.live = dict(nonce=NONCE, container_id=cid, systemd_invocation=scope["invocation"], argv=self.argv,
                         argv_sha256=self.digest, actor_cgroup=cgroup + "docker-" + cid + ".scope",
                         pid=20, start_ticks=30, observed_at_ns=9)
        self.scoped = dict(status="ACTOR_STOPPED", case="live", nonce=NONCE, container=owner, systemd=scope,
                           actor_cgroup=self.live["actor_cgroup"], live_argv=self.terminal["live_argv"],
                           attach_exit=0, container_absence_at_ns=[10, 11])

    def check(self):
        return R.custody(self.terminal, self.invocation, self.live, self.scoped, nonce=NONCE, authority=T.pin(b"a"),
                         prep=T.pin(b"p"), argv=self.argv)

    def test_pure_derivation_and_join(self):
        scope = self.terminal["systemd"]
        self.assertEqual(self.check(), (scope["unit"], self.live["container_id"], scope["group"], self.live["actor_cgroup"]))
        self.assertEqual(self.argv[11:14], ["-m", "3072", "-nodefaults"])
        self.assertEqual(self.argv[23], "/out/qt629/Documents-Image")
        self.assertEqual(self.argv[25].split()[-2:], list(R.CAPSULE.MARKERS))
        self.assertIn("root=PARTUUID=1234abcd-01", self.argv[25])
        self.assertEqual([arg for arg in self.argv if "cache=" in arg],
                         ["if=none,id=scratch,file=/out/qt629/scratch.raw,format=raw,readonly=off,cache=none"])
        self.assertNotIn("virtio-gpu-device", self.argv)
        self.assertIn(self.plan["code"]["asahi-guest.py"]["sha256"], self.argv[25])

    def test_refuses_changed_prepared_argv_digests(self):
        for key in ("base_qemu_sha256", "qemu_sha256"):
            with self.subTest(key=key), patch.dict(self.prep, {key: "a" * 64}), self.assertRaises(ValueError):
                R.expected_argv(self.prep, self.plan)

    def test_refuses_replay_hold_or_container_kill(self):
        for key, value in (("case", "warm"), ("status", "HOLD"), ("absence", []),
                           ("nonce", "0" * 32), ("scope_exit", 1), ("attach_exit", 1)):
            with self.subTest(key=key), patch.dict(self.terminal, {key: value}), self.assertRaises(ValueError):
                self.check()
        for key, value in (("exit", 137), ("exit", False), ("oom_killed", True), ("id", "bad")):
            with self.subTest(key=key, value=value), patch.dict(self.terminal["container"], {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_refuses_mismatched_live_argv_cgroup_token_or_absence(self):
        for key, value in (("argv", ["substitute"]), ("systemd_invocation", "c" * 32),
                           ("actor_cgroup", "relative"), ("start_ticks", True), ("observed_at_ns", 10)):
            with self.subTest(key=key), patch.dict(self.live, {key: value}), self.assertRaises(ValueError):
                self.check()
        for key, value in (("qemu", [self.live["pid"]]), ("container", 0), ("time_ns", 10)):
            with self.subTest(key=key), patch.dict(self.terminal["absence"][1], {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_requires_exact_natural_qemu_group_retirement(self):
        qemu = dict(argv=self.argv, passed=True, reaped=True, ownership="REAPED", exit=0, group_census="EMPTY_TWICE",
                    output_complete=True, signals=[], timeout=False, error=None, command_cancelled=[],
                    command_timed_out=False, original_budget_overrun=False, emergency_retirement=False)
        reported = dict(exit=0, reaped=True, ownership="REAPED", group_census="EMPTY_TWICE")
        R.qemu_result(qemu, reported, self.argv)
        for key, value in (("argv", []), ("group_census", "EMPTY_ONCE"), ("signals", [9]), ("exit", True),
                           ("reaped", False), ("command_timed_out", True), ("emergency_retirement", True)):
            with self.subTest(key=key), patch.dict(qemu, {key: value}), self.assertRaises(ValueError):
                R.qemu_result(qemu, reported, self.argv)
        with patch.dict(reported, {"exit": 1}), self.assertRaises(ValueError):
            R.qemu_result(qemu, reported, self.argv)

    def test_refuses_incomplete_scoped_natural_retirement(self):
        for key, value in (("attach_exit", 1), ("container_absence_at_ns", [9, 10]),
                           ("actor_cgroup", "/foreign"), ("status", "HOLD"), ("signals", [])):
            with self.subTest(key=key), patch.dict(self.scoped, {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_invocation_binds_readonly_successor_and_private_output(self):
        work = Path("/fixture/attempt-01/live")
        auth = work.parent / "authority.ROOT.json"
        paths = dict(source="/fixture/source", staging="/fixture/staging", preceding_authority="/fixture/previous",
                     seed="/fixture/seed.img", control_boot="/fixture/control-boot",
                     control="/fixture/control", transaction_kernel="/fixture/transaction-kernel",
                     successor_kernel="/fixture/fuse/Image", successor_config="/fixture/fuse/config")
        args = ["-I", "-B", "/src/scripts/integration/qt629_portal_fuse_probe/documents_actor.py", "live", "a" * 64]
        roles = {
            "/out": [str(work / "actor"), True], "/src": [paths["source"], False],
            "/inputs/staging": [paths["staging"], False],
            "/inputs/seed/seed-root.img": [paths["seed"], False],
            "/inputs/control-boot": [paths["control_boot"], False],
            "/inputs/preparation.json": [str(work.parent / "PREPARATION.json"), False],
            "/inputs/guest-plan.json": [str(work.parent / "guest-plan.json"), False],
            "/inputs/authority.json": [str(auth), False],
            "/inputs/preceding-authority.json": [paths["preceding_authority"], False],
            "/inputs/successor/Image": [paths["successor_kernel"], False],
            "/inputs/successor/config": [paths["successor_config"], False],
            "/inputs/control/verified-candidate": ["/fixture/control/verified-candidate", False],
            "/inputs/control/independent-readback-PASS.json": ["/fixture/control/independent-readback-PASS.json", False],
            "/inputs/control/assembly-only-receipt.json": ["/fixture/control/assembly-only-receipt.json", False],
            "/inputs/control/independent-database-paths.txt": ["/fixture/control/independent-database-paths.txt", False],
            "/inputs/control/independent-e2fsck.log": ["/fixture/control/independent-e2fsck.log", False],
            "/inputs/transaction-kernel/Image": ["/fixture/transaction-kernel/Image", False],
            "/inputs/transaction-kernel/config": ["/fixture/transaction-kernel/config", False],
        }

        def check():
            R.invocation_paths({"roles": roles, "actor_args": args}, work, {"paths": paths}, auth, "a" * 64)

        check()
        for key, value in (("/inputs/successor/Image", ["/stock/Image", False]), ("/out", ["/foreign/output", True]),
                           ("/extra", ["/fixture/unreviewed", True]), ("/extra", ["/fixture/unreviewed", False]),
                           ("/inputs/seed/seed-root.img", ["/fixture/different-seed.img", False]),
                           ("/inputs/control-boot", [paths["control_boot"], 0])):
            with self.subTest(key=key), patch.dict(roles, {key: value}), self.assertRaises(ValueError):
                check()
        for key in ("/inputs/control/verified-candidate", "/inputs/seed/seed-root.img", "/inputs/transaction-kernel/Image"):
            with self.subTest(missing=key), patch.dict(roles), self.assertRaises(ValueError):
                del roles[key]
                check()

    def test_refuses_mismatched_preparation_or_invocation(self):
        for key, value in (("authority", T.pin(b"different")), ("expected_qemu", ["QEMU"])):
            with self.subTest(key=key), patch.dict(self.invocation, {key: value}), self.assertRaises(ValueError):
                self.check()


class SealedSource(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = root / "retained-source"
        self.source.mkdir()
        self.validator = str(R.LANE / "receipt.py")
        self.extra = "scripts/example.py"
        self.prep = {"paths": {"source": str(self.source)}, "source": {}}
        for role, raw in ((self.validator, b"def validate(*_): return __file__\n"), (self.extra, b"fixture\n")):
            path = self.source / role
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            self.prep["source"][role] = T.pin(raw)
        self.plan = {"code": {self.validator: self.prep["source"][self.validator]}}

    def test_uses_sealed_source_instead_of_reader_checkout(self):
        R.check_sources(self.prep)
        module = R.load_validator(self.prep, self.plan, "receipt.py")
        self.assertEqual(module["validate"]({}, NONCE), str(self.source / self.validator))
        (self.source / self.extra).write_bytes(b"changed\n")
        with self.assertRaisesRegex(ValueError, "Changed pinned bytes"):
            R.check_sources(self.prep)

    def test_refuses_noncanonical_source_paths_and_roles(self):
        alias = self.source.with_name("alias")
        alias.symlink_to(self.source, target_is_directory=True)
        for source in ("retained-source", str(alias), str(self.source) + "/."):
            with self.subTest(source=source), patch.dict(self.prep["paths"], {"source": source}):
                with self.assertRaisesRegex(ValueError, "canonical|Canonical"):
                    R.check_sources(self.prep)
        for role in ("/scripts/example.py", "scripts/../example.py", "scripts//example.py"):
            with self.subTest(role=role), patch.dict(self.prep["source"], {role: T.pin(b"fixture\n")}):
                with self.assertRaisesRegex(ValueError, "reviewed source role"):
                    R.check_sources(self.prep)

    def test_requires_matching_and_unchanged_validator_bytes(self):
        with patch.dict(self.plan["code"], {self.validator: T.pin(b"different")}):
            with self.assertRaisesRegex(ValueError, "validator differs"):
                R.load_validator(self.prep, self.plan, "receipt.py")
        path = self.source / self.validator
        path.write_bytes(path.read_bytes().replace(b"return", b"verify"))
        with self.assertRaisesRegex(ValueError, "Changed pinned bytes"):
            R.load_validator(self.prep, self.plan, "receipt.py")


class RawEvidence(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(TemporaryDirectory())
        self.root = Path(self.directory)
        self.path = self.root / "result.raw"
        self.path.write_bytes(bytes(4096))
        self.pin = T.pin(self.path.read_bytes())
        self.output = self.root / "evidence"
        self.output.mkdir()
        self.nodes = {name: dict(type="directory", uid=0, gid=0, xattrs={}) for name in (".", "lost+found", "evidence")}
        self.bodies = {}
        for idx, name in enumerate(sorted(R.G.NAMES | {R.RECEIPT}), start=1):
            body = name.encode()
            inode = dict(type="file", inode=idx, uid=0, gid=0, mode=0o600, links=1, size=len(body), xattrs={})
            self.bodies[idx] = inode, body
            self.nodes["evidence/" + name] = inode | {"sha256": T.pin(body)["sha256"]}
        self.uuid = str(UUID(bytes=R.sha256((NONCE + ":OV583_RESULT").encode()).digest()[:16]))
        self.enterContext(patch.object(R.C, "RESULT_SIZE", 4096))

    def check(self):
        case = self

        class Disk:
            def __init__(self, path, **_limits):
                self.fd = os.open(path, os.O_RDONLY)
                self.uuid = case.uuid

            def __enter__(self):
                return self

            def __exit__(self, *ignored):
                os.close(self.fd)

            def inventory(self):
                return {"nodes": case.nodes}

            def inode(self, number):
                return case.bodies[number]

            def chunks(self, _candidate, body):
                yield body

        R.read_ext4(self.path, self.pin, NONCE, self.output, reader=Disk)

    def test_exact_raw_namespace_and_members(self):
        self.check()
        self.assertEqual({p.name: p.read_bytes() for p in self.output.iterdir()},
                         {name: name.encode() for name in R.G.NAMES | {R.RECEIPT}})

    def test_refuses_foreign_uuid(self):
        self.uuid = str(UUID(int=0))
        with self.assertRaisesRegex(ValueError, "UUID"):
            self.check()

    def test_refuses_unknown_or_missing_raw_member(self):
        for change in (
            self.nodes | {"unexpected": dict(type="directory")},
            {name: row for name, row in self.nodes.items() if name != "evidence/" + R.RECEIPT},
        ):
            with self.subTest(change=set(change) ^ set(self.nodes)), patch.object(self, "nodes", change):
                with self.assertRaisesRegex(ValueError, "namespace"):
                    self.check()

    def test_refuses_wrong_member_mode_and_xattr(self):
        row = self.nodes["evidence/" + R.RECEIPT]
        for key, value in (("mode", 0o644), ("links", 2), ("xattrs", {"user.fixture": "changed"})):
            with self.subTest(key=key), patch.dict(row, {key: value}):
                for path in self.output.iterdir():
                    path.unlink()
                with self.assertRaisesRegex(ValueError, "member identity"):
                    self.check()

    def test_refuses_changed_result_bytes(self):
        self.path.write_bytes(b"x" + bytes(4095))
        with self.assertRaisesRegex(ValueError, "Changed pinned bytes"):
            self.check()


class GuestJoin(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        body = T.encoded(dict(nonce=NONCE))
        self.doc_pin = T.pin(body)
        (self.root / R.RECEIPT).write_bytes(body)
        self.result = {"phase": None, "documents_portal": self.doc_pin}
        self.result["files"] = {R.RECEIPT: self.doc_pin}
        self.plan = {"nonce": NONCE}
        lock = "".join(f"fixture-{idx:03d} 1.0-1\n" for idx in range(629)).encode()
        self.lock = self.root / "rollback.lock"
        self.lock.write_bytes(lock)
        self.enterContext(patch.object(R.O, "lock_ref", return_value=T.pin(lock)))
        self.snapshot = {f"boot/fixture-{idx:03d}": {} for idx in range(362)}
        self.state = dict.fromkeys(R.G.SHOW, self.snapshot)
        self.platform = self.root / "platform-state.json"
        self.write_platform()
        self.marker = f"DOCUMENTS_PORTAL {NONCE} PASS {self.doc_pin['sha256']}".encode()
        self.uart = b"\n".join((self.marker, f"OVERLAY583 {NONCE} PASS 16384".encode(), b""))
        self.enterContext(patch.object(R.A, "review", return_value=self.result))

    def write_platform(self):
        body = T.encoded(self.state)
        self.platform.write_bytes(body)
        self.result["platform_state"] = T.pin(body)

    def check(self):
        # The receipt validator has its own tests. This checks the raw/UART join.
        globals_ = R.guest_result.__globals__
        pin = T.pin(T.encoded(self.snapshot))
        with patch.dict(globals_, {"PROTECTED": pin}):
            return R.guest_result(self.root, self.plan, self.uart, lambda row, nonce: row if row["nonce"] == nonce else None)

    def test_valid_join_requires_629_and_362(self):
        _, docs, count = self.check()
        self.assertEqual(docs, {"nonce": NONCE})
        self.assertEqual(count, 629)

    def test_refuses_repeated_missing_changed_or_held_uart(self):
        for serial in (self.marker + b"\n" + self.uart, self.uart.replace(self.marker, b"missing"),
                       self.uart.replace(b"PASS 16384", b"HOLD lifecycle"),
                       self.uart.replace(self.doc_pin["sha256"].encode(), b"f" * 64),
                       b"\n".join(reversed(self.uart.splitlines()))):
            with self.subTest(serial=serial), patch.object(self, "uart", serial), self.assertRaises(ValueError):
                self.check()

    def test_refuses_wrong_protected_state_despite_matching_guest_hash(self):
        self.state["rollback"] = copy.deepcopy(self.snapshot)
        self.state["rollback"]["boot/fixture-000"] = {"changed": True}
        self.write_platform()
        with self.assertRaisesRegex(ValueError, "protected-platform"):
            self.check()

    def test_refuses_noncanonical_receipt_and_wrong_lock(self):
        raw = (self.root / R.RECEIPT).read_bytes()
        (self.root / R.RECEIPT).write_bytes(b" " + raw)
        self.result["documents_portal"] = T.pin(b" " + raw)
        with self.assertRaisesRegex(ValueError, "canonical"):
            self.check()
        (self.root / R.RECEIPT).write_bytes(raw)
        self.result["documents_portal"] = self.doc_pin
        self.lock.write_bytes(self.lock.read_bytes().replace(b"fixture-100", b"foreign-100"))
        with self.assertRaisesRegex(ValueError, "Changed pinned bytes"):
            self.check()


if __name__ == "__main__":
    unittest.main()
