# SPDX-License-Identifier: MIT
"""Use a tiny inert owner to exercise the live source and authority projection."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
G = run_path(str(HERE / "matrix_live_guard.py"))
REPLAY = run_path(str(HERE / "test_matrix_guard.py"))
RAW = REPLAY["RAW"].replace(
    rb'''def invocation(case):
    entry = "/src/scripts/integration/qt629_portal_fuse_probe/screencast_actor.py"
    labels = {"org.cachy-asahi.qt629.phase": "screencast-" + case}
    return entry, labels
''',
    rb'''def args_and_roles(value, work):
    entry = "/src/scripts/integration/qt629_portal_fuse_probe/screencast_actor.py"
    args = value["actor_args"]
    need(args[2] == entry, "Expected one actor entry")
    roles = {Path(key): (Path(path), write) for key, (path, write) in value["roles"].items()}
    return args, roles

def labels(case):
    return {"org.cachy-asahi.qt629.phase": "screencast-" + case}
''',
)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def pin_value(value):
    return pin(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def need(condition, message):
    if not condition:
        raise ValueError(message)


class LiveGuardTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.root / "joined source"
        self.source.mkdir()
        self.owner = self.root / "owner.py"
        self.actor = self.source / Path(G["ACTOR_ENTRY"]).relative_to("/src")
        self.actor.parent.mkdir(parents=True)
        self.actor.write_bytes(b"# synthetic actor\n")
        self.authority_file = self.root / "authority.ROOT.json"
        self.readiness_file = self.root / "live-readiness.json"
        self.quiet_file = self.root / "quiet-observation.json"
        self.quiet_file.write_bytes(b'{"quiet_seconds":20}')
        projected = self.project()
        self.owner.write_bytes(projected)
        self.namespace = {
            "__file__": str(self.owner), "need": need, "CAP": 4096,
            "CAPSULE": {"argv_digest": lambda argv: pin_value(argv)["sha256"]},
            "C": SimpleNamespace(read=lambda path, *_args, **_options: (None, pin(path.read_bytes()))),
            "selected": lambda path: (json.loads(path.read_bytes()), pin(path.read_bytes())),
        }
        exec(compile(projected, str(self.owner), "exec"), self.namespace)
        nonce = "a" * 32
        args = ["-I", "-B", G["ACTOR_ENTRY"], "live"]
        argv = ["qemu", "--no-defaults"]
        name, unit = self.namespace["names"]("live", nonce)
        roles = {
            "/src": [str(self.source), False], "/out": [str(self.root / "live/actor"), True],
            "/inputs/authority.json": [str(self.authority_file), False],
            str(G["QUIET_ROLE"]): [str(self.quiet_file), False],
            str(G["READINESS_ROLE"]): [str(self.readiness_file), False],
        }
        prep = pin(b"sealed prep")
        quiet = pin(self.quiet_file.read_bytes())
        replays = {case: {"owner": pin(case.encode())} for case in ("cold", "warm")}
        self.ready = {
            "kind": G["READINESS_KIND"], "authority": None, "execution": "NOT RUN",
            "nonce": nonce, "actor_preparation": prep, "argv_sha256": pin_value(argv)["sha256"],
            "replays": replays, "quiet": quiet,
            "live": {"actor_source": pin(self.actor.read_bytes()), "owner_source": pin(projected),
                     "expected_qemu": argv, "actor_argv_prefix": args, "roles": roles,
                     "container": name, "scope": unit},
        }
        self.grant = {
            "kind": G["AUTH_KIND"], "issuer": "Root", "nonce": nonce, "preparation": prep,
            "argv_sha256": self.ready["argv_sha256"], "replays": replays, "quiet": quiet,
            "actor_source": self.ready["live"]["actor_source"],
        }
        self.invocation = {
            "case": "live", "nonce": nonce, "roles": deepcopy(roles), "expected_qemu": argv,
            "preparation": prep, "actor_args": [*args, "placeholder"],
        }
        self.seal()

    def project(self, raw=RAW):
        with patch.dict(G["REPLAY_RENDER"].__globals__, ORIGINAL_PIN=pin(raw)):
            return G["render"](raw, self.source)

    def seal(self):
        self.readiness_file.write_text(json.dumps(self.ready))
        self.grant["readiness"] = pin(self.readiness_file.read_bytes())
        self.grant_file()

    def grant_file(self):
        self.authority_file.write_text(json.dumps(self.grant))
        bound = pin(self.authority_file.read_bytes())
        self.invocation["authority"] = bound
        self.invocation["actor_args"][-1] = bound["sha256"]

    def check(self):
        return self.namespace["args_and_roles"](self.invocation, self.root / "live")

    def test_exact_live_projection_and_grant(self):
        args, roles = self.check()
        self.assertEqual(args, self.invocation["actor_args"])
        self.assertEqual(roles[G["READINESS_ROLE"]], (self.readiness_file, False))
        self.assertEqual(self.owner.read_bytes(), self.project())
        self.assertEqual(self.namespace["CASES"], ("live",))
        self.assertEqual(self.namespace["guard_limits"](), (6 << 30, 5 << 30, 23 << 30))
        for case in ("cold", "warm"):
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "owner case"):
                self.namespace["names"](case, self.grant["nonce"])

    def test_unissued_and_different_grant_fail(self):
        self.grant["issuer"] = None
        self.grant_file()
        with self.assertRaisesRegex(ValueError, "separately issued"):
            self.check()
        self.grant["issuer"] = "Root"
        self.grant["replays"] = {"cold": self.grant["replays"]["cold"]}
        self.grant_file()
        with self.assertRaisesRegex(ValueError, "separately issued"):
            self.check()

    def test_quiet_readiness_and_roles_are_pinned(self):
        self.quiet_file.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "separately issued"):
            self.check()
        self.quiet_file.write_bytes(b'{"quiet_seconds":20}')
        self.invocation["roles"]["/src"] = [str(self.root), False]
        with self.assertRaisesRegex(ValueError, "invocation differs"):
            self.check()
        self.invocation["roles"] = deepcopy(self.ready["live"]["roles"])
        self.readiness_file.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "separately issued"):
            self.check()

    def test_actor_and_projected_owner_pins_are_rechecked(self):
        original_actor = self.actor.read_bytes()
        self.actor.write_bytes(b"changed actor")
        with self.assertRaisesRegex(ValueError, "actor or owner source differs"):
            self.check()
        self.actor.write_bytes(original_actor)
        self.owner.write_bytes(b"changed owner")
        with self.assertRaisesRegex(ValueError, "actor or owner source differs"):
            self.check()

    def test_mismatched_selected_argv_fails(self):
        self.invocation["expected_qemu"] = ["qemu", "wrong"]
        with self.assertRaisesRegex(ValueError, "separately issued"):
            self.check()

    def test_pinned_vendor_input_and_exact_seams(self):
        with self.assertRaisesRegex(ValueError, "owner source pin differs"):
            G["render"](RAW, self.source)
        with self.assertRaisesRegex(ValueError, "exact matrix live owner selection seam"):
            self.project(RAW + b"\n    return args, roles\n")


if __name__ == "__main__":
    unittest.main()
