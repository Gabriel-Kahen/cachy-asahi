# SPDX-License-Identifier: MIT
"""Exercise exact-template rendering and inspect policy without starting actors."""

import ast
import hashlib
import json
import os
from pathlib import Path
import re
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
G = run_path(str(HERE / "owner_guard.py"))
TEMPLATE = os.environ.get("ASAHI629_OWNER_GUARD_TEMPLATE")


def execute_functions(tree, names, namespace):
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    if {node.name for node in nodes} != set(names):
        raise ValueError("Expected exact selected function set")
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "<pure owner validation helpers>", "exec"), namespace)


def need(ok, message):
    if not ok:
        raise ValueError(message)


class PinTests(unittest.TestCase):
    def test_forged_same_length_template_refused(self):
        with self.assertRaisesRegex(ValueError, "template bytes differ"):
            G["render"](b" " * G["TEMPLATE_BYTES"], HERE)

    def test_mutable_or_truncated_template_refused(self):
        for body in (b"", bytearray(G["TEMPLATE_BYTES"])):
            with self.subTest(kind=type(body).__name__), self.assertRaisesRegex(ValueError, "template bytes differ"):
                G["render"](body, HERE)


@unittest.skipUnless(TEMPLATE, "retained attempt-08 source was not explicitly supplied")
class ExactTemplateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = Path(TEMPLATE).read_bytes()
        cls.rendered = G["render"](cls.original, REPO)
        cls.tree = ast.parse(cls.rendered)

    def test_exact_source_and_live_scope(self):
        self.assertEqual(G["render"](self.original, REPO), self.rendered)
        self.assertIn(f"SOURCE = Path({str(REPO)!r})".encode(), self.rendered)
        self.assertIn(b'CASES = ("live",)\nOWNER_SECONDS = 2400\n', self.rendered)
        self.assertIn(b'"org.cachy-asahi.asahi629-addon.phase": case', self.rendered)
        self.assertIn(b'PASS_ASAHI629_ADDON_OWNED_ACTOR', self.rendered)
        for legacy in (b'CACHY_SCREENCAST_SOURCE', b'CAPSULE', b'PASS_SCREENCAST_', b'actor/qt629'):
            self.assertNotIn(legacy, self.rendered)
        with self.assertRaisesRegex(ValueError, "absolute canonical"):
            G["render"](self.original, Path("relative"))
        with TemporaryDirectory(prefix="asahi629-owned-template-") as scratch:
            alternative = Path(scratch) / "source's private path"
            alternative.mkdir()
            self.assertIn(f"SOURCE = Path({str(alternative)!r})".encode(), G["render"](self.original, alternative))

    def test_guard_control_flow_preserved(self):
        preserved = {"quiet", "verify_quiet", "entry_window", "sample", "exclusive", "qemu_pids",
                     "resources", "check_pressure", "attach", "absence_samples", "stop_attach",
                     "systemd", "actor_group", "proc_group"}

        def functions(tree):
            return {node.name: ast.dump(node) for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name in preserved}

        self.assertEqual(set(functions(self.tree)), preserved)
        self.assertEqual(functions(self.tree), functions(ast.parse(self.original)))

    def test_role_names_and_callback_dispatch(self):
        seen = []

        def record(role, *args):
            seen.append((role, args))
            return {"invoke": ("args", "roles"), "qemu": None, "raw": "stopped"}[role]

        env = {"need": need, "re": re, "CASES": ("live",), "H": {
            "guard_qemu": lambda *args: record("qemu", *args),
            "guard_invocation": lambda *args: record("invoke", *args),
            "guard_raw_live": lambda *args: record("raw", *args),
        }}
        execute_functions(self.tree, {"names", "verify_qemu", "args_and_roles", "raw_live"}, env)
        nonce = "a" * 32
        self.assertEqual(env["names"]("live", nonce),
                         ("caa-asahi629-addons-live-" + nonce, "cachy-asahi629-addons-live-" + nonce + ".scope"))
        value = {"case": "live", "nonce": nonce, "expected_qemu": ["qemu"]}
        self.assertEqual(env["args_and_roles"](value, HERE), ("args", "roles"))
        self.assertEqual(env["raw_live"](HERE, ["qemu"], nonce, {}, {}), "stopped")
        self.assertEqual(seen, [("invoke", (value, HERE)), ("qemu", (["qemu"], nonce)),
                                ("raw", (HERE, ["qemu"], nonce, {}, {}))])
        for rejected in ("cold", "warm", "test"):
            with self.subTest(case=rejected), self.assertRaisesRegex(ValueError, "Expected a live"):
                env["args_and_roles"](value | {"case": rejected}, HERE)
        self.assertEqual(len(seen), 3)

    def test_original_create_and_inspect_extend_exact_confinement(self):
        launch = REPO / "scripts/integration/qt612_r132_replacement/launch.py"
        inherited = {"need": need, "GIB": 1 << 30, "json": json, "ACTOR_IMAGE": "sha256:" + "a" * 64}
        execute_functions(ast.parse(launch.read_bytes()), {"create_args", "owned_container"}, inherited)
        env = {"need": need, "L": inherited, "json": json}
        execute_functions(self.tree, {"create_command", "inspect_owned"}, env)
        name = "caa-asahi629-addons-live-" + "0" * 32
        roles = {Path("/src"): (REPO, False), Path("/out"): (HERE, True)}
        args = ["-I", "-B", "/src/example.py"]
        labels = {"org.cachy-asahi.asahi629-addon.phase": "live"}
        operands = (name, labels, roles, args, HERE / "actor.cid")
        base = inherited["create_args"](*operands)
        actual = env["create_command"](*operands)
        seam = base.index("--entrypoint")
        self.assertEqual(actual[:seam] + actual[seam + 4:], base)
        self.assertEqual(actual[seam:seam + 4],
                         ["--env", "CACHY_ASAHI629_ADDON_ACTOR=1", "--ipc=private", "--cgroupns=private"])

        state = {"Status": "created"}
        cid = "b" * 64
        actor_env = [arg for arg in actual if arg.startswith("CACHY_")]
        config = dict(Entrypoint=["/usr/bin/python3"], Cmd=args, Labels=labels, Env=actor_env)
        host = dict(NetworkMode="none", ReadonlyRootfs=True, CapDrop=["ALL"], CapAdd=[], Devices=[],
                    Privileged=False, Init=False, Memory=6 << 30, MemorySwap=6 << 30,
                    NanoCpus=4_000_000_000, PidsLimit=256, SecurityOpt=["no-new-privileges"],
                    Tmpfs={"/tmp": "rw,nodev,nosuid,noexec,size=32m"}, IpcMode="private", CgroupnsMode="private")
        row = dict(Id=cid, Name="/" + name, Image=inherited["ACTOR_IMAGE"], Config=config, HostConfig=host,
                   Mounts=[dict(Type="bind", Destination=str(dest), Source=str(src), RW=writable)
                           for dest, (src, writable) in roles.items()], State=state)
        inspect = env["inspect_owned"]
        self.assertEqual(inspect(json.dumps([row]), cid, name, labels, roles, args), state)
        for key in ("IpcMode", "CgroupnsMode"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "private namespaces"):
                inspect(json.dumps([row | {"HostConfig": host | {key: "host"}}]), cid, name, labels, roles, args)
        with self.assertRaisesRegex(ValueError, "private namespaces"):
            inspect(json.dumps([row | {"Config": config | {"Env": actor_env + ["CACHY_ASAHI629_ADDON_ACTOR=0"]}}]),
                    cid, name, labels, roles, args)
        with self.assertRaisesRegex(ValueError, "Owned container identity"):
            inspect(json.dumps([row | {"HostConfig": host | {"CapDrop": ["NET_RAW"]}}]),
                    cid, name, labels, roles, args)

    def test_digest_keeps_original_argv_wire(self):
        env = {"json": json, "hashlib": hashlib}
        execute_functions(self.tree, {"argv_digest"}, env)
        args = ["hello world", "mapped\nline", "雪"]
        expected = hashlib.sha256(json.dumps(args, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(env["argv_digest"](args), expected)


if __name__ == "__main__":
    unittest.main()
