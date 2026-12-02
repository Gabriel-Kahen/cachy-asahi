# SPDX-License-Identifier: MIT
"""Private host controls for the ordinary-user Asahi629 add-on probes."""

import hashlib
import os
from pathlib import Path
from runpy import run_path
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[2]
ROOT = SCRIPTS.parent
P = run_path(str(Path(__file__).with_name("probes.py")))
TOPMEM, PREVIEW, BANG, BANG_DIR = (P[name] for name in ("TOPMEM", "PREVIEW", "BANG", "BANG_DIR"))
SOURCES = {
    TOPMEM: "packages/tools/cachy-asahi-topmem/cachy-asahi-topmem",
    PREVIEW: "packages/shells/cachy-asahi-fish-config/config.fish",
    **{name: f"packages/shells/cachy-asahi-fish-bang-bang/{Path(name).name}"
       for name in P["PAYLOAD"] if name.startswith(f"{BANG_DIR}/")},
}
ARCHIVES = {
    "ASAHI629_PROBE_TOPMEM_ARCHIVE": (
        "583ffacd614bd741722486d5fbc64b79bb283d62c87974063fc1484dfcbe199b", (TOPMEM,)),
    "ASAHI629_PROBE_FISH_PREVIEW_ARCHIVE": (
        "6dee81130f3ba3e570791cf079d2152893461ec27fa6e2e34a3d614986f9a949", (PREVIEW,)),
    "ASAHI629_PROBE_FISH_BANG_ARCHIVE": (
        "542585b5c6d50f379deca86cc394afbb0eca51174ee9e11d7ec895181ef73f8e",
        tuple(name for name in SOURCES if name.startswith(f"{BANG_DIR}/"))),
}


@unittest.skipUnless(os.getuid() != 0 and os.getuid() == os.geteuid(), "ordinary process required")
class Probes(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(self.enterContext(TemporaryDirectory(prefix="asahi629-probes-test-")))
        self.root = self.workspace / "selected-root"
        self.fixture = self.workspace / "fixture"
        self.root.mkdir()
        self.fixture.mkdir(mode=0o700)
        asserted = set(ARCHIVES) & os.environ.keys()
        if asserted:
            self.assertEqual(asserted, ARCHIVES.keys(), "exact archive replay requires all three archive paths")
            for name, (digest, leaves) in ARCHIVES.items():
                archive = Path(os.environ[name])
                self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), digest)
                with tarfile.open(archive, mode="r:xz") as package:
                    for leaf in leaves:
                        member = package.getmember(leaf)
                        self.assertTrue(member.isfile())
                        with package.extractfile(member) as stream:
                            self.stage(leaf, stream.read())
        else:
            for name, source in SOURCES.items():
                self.stage(name, (ROOT / source).read_bytes())

    def stage(self, leaf, raw):
        target = self.root / leaf
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(0o755 if leaf == TOPMEM else 0o644)

    def test_topmem_reports_exact_live_owned_process_and_cleans_private_home(self):
        owned = 0
        for process in Path("/proc").iterdir():
            if process.name.isdecimal():
                try:
                    owned += process.stat().st_uid == os.getuid()
                except FileNotFoundError:
                    pass
        if owned > 45:
            self.skipTest("use an isolated PID namespace or dedicated UID for a bounded Topmem process list")
        result = P["run"]("topmem", self.root, self.fixture)
        self.assertEqual((result["status"], result["uid"], result["gid"]), ("PASS", os.getuid(), os.getgid()))
        self.assertTrue(result["proc_rss_matches"] and result["helper_retired"])
        self.assertGreaterEqual(result["rss_bytes"], P["RESIDENT_BYTES"])
        self.assertFalse(tuple(self.fixture.iterdir()))

    @unittest.skipUnless(Path("/usr/bin/fish").exists(), "Fish 4.x required")
    def test_interactive_activation_and_fresh_restored_shell_preserve_user_state(self):
        version = subprocess.check_output(["/usr/bin/fish", "--version"], text=True, timeout=5).strip()
        if not version.startswith("fish, version 4."):
            self.skipTest(f"Fish 4.x required, found {version}")
        shutil.copy2("/usr/bin/fish", self.root / "usr/bin/fish")
        installed = P["run"]("fish-bang-bang", self.root, self.fixture)
        self.assertTrue(installed["sessions"]["active"]["module_active"])
        self.assertFalse(installed["sessions"]["precedence"]["module_active"])
        self.assertEqual(installed["sessions"]["active"]["buffers_observed"], 3)
        self.assertTrue(installed["sessions"]["precedence"]["custom_binding"])
        for path in (self.root / BANG_DIR).iterdir():
            path.unlink()
        restored = P["run"]("fish-bang-bang-restored", self.root, self.fixture)
        self.assertFalse(restored["sessions"]["restored"]["module_active"])
        self.assertTrue(restored["sessions"]["restored"]["retired"])
        self.assertEqual(restored["sessions"]["restored"]["buffers_observed"], 3)
        self.assertEqual(installed["user_state"], restored["user_state"])
        self.assertEqual((self.fixture / P["CONFIG"]).read_bytes(), P["CONFIG_TEXT"])
        self.assertEqual((self.fixture / P["HISTORY"]).read_bytes(), P["HISTORY_TEXT"])

    def test_tampered_payload_refused_before_spawn(self):
        (self.root / TOPMEM).write_bytes(b"untrusted payload")
        with patch("subprocess.Popen", side_effect=AssertionError("spawn before payload check")):
            with self.assertRaisesRegex(ValueError, "payload differs"):
                P["run"]("topmem", self.root, self.fixture)

    def test_root_refused_before_spawn(self):
        with patch("os.geteuid", return_value=0), patch("subprocess.Popen", side_effect=AssertionError("spawn as root")):
            with self.assertRaisesRegex(ValueError, "ordinary real/effective"):
                P["run"]("topmem", self.root, self.fixture)

    def test_receipt_reuse_refuses_nonempty_initial_fixture(self):
        (self.fixture / "unexpected").write_bytes(b"foreign content")
        with self.assertRaisesRegex(ValueError, "initial fixture must be empty"):
            P["run"]("topmem", self.root, self.fixture)

    def test_restored_with_installed_files_refused(self):
        with self.assertRaisesRegex(ValueError, "remains after inverse"):
            P["run"]("fish-bang-bang-restored", self.root, self.fixture)

    def test_restored_refuses_changed_history_preimage(self):
        for path in (self.root / BANG_DIR).iterdir():
            path.unlink()
        for relative, raw in ((P["CONFIG"], P["CONFIG_TEXT"]), (P["HISTORY"], b"unexpected history")):
            target = self.fixture / relative
            target.parent.mkdir(parents=True, mode=0o700)
            target.write_bytes(raw)
        with patch("subprocess.Popen", side_effect=AssertionError("shell spawned before history check")):
            with self.assertRaisesRegex(ValueError, "history"):
                P["run"]("fish-bang-bang-restored", self.root, self.fixture)


if __name__ == "__main__":
    unittest.main()
