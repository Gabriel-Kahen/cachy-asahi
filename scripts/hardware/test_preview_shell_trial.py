#!/usr/bin/env python3
# SPDX-License-Identifier: MIT

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("trial", Path(__file__).with_name("preview_shell_trial.py"))
trial = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trial)


def pacman_output(packages):
    return "\n".join(f"{name} {version}" for name, version in packages.items())


class TrialChecks(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.identity = {"architecture": "aarch64", "kernel": "6.19-asahi",
                         "device_tree_compatible": "apple,j413\napple,t8112", "machine_model": "M2 Air",
                         "page_size_bytes": 16384, "os_release": "ID=archarm"}
        self.before = {"pacman": "7.1.0-1", "linux-asahi": "6.19-1"}
        self.current = self.before.copy()
        self.plan = trial.OVERLAY.copy()
        self.removal = trial.OVERLAY.copy()
        self.boot_id = "11111111-2222-4333-8444-555555555555"
        self.local = "PackageOptional\nPackageTrustedOnly"
        self.global_policy = "PackageRequired\nPackageTrustedOnly\nDatabaseOptional"
        self.calls = []
        self.args = SimpleNamespace(phase="before", packages=self.root, before=None, model_id=None,
                                    baseline=self.capture("before", self.before))
        rows = []
        for filename in trial.ARCHIVES:
            (self.root / filename).write_text(filename)
            rows.append(f"{hashlib.sha256(filename.encode()).hexdigest()}  {filename}")
        checksum = self.root / "SHA256SUMS"
        checksum.write_text("\n".join(rows) + "\n")
        for name, value in (("CHECKSUMS", checksum), ("query", self.query), ("live_identity", lambda: self.identity)):
            patcher = patch.object(trial, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name in ("getuid", "geteuid"):
            patcher = patch.object(trial.os, name, return_value=1000)
            patcher.start()
            self.addCleanup(patcher.stop)

    def capture(self, name, packages):
        path = self.root / f"{name}.json"
        path.write_text(json.dumps(dict(self.identity, schema_version=1, record_type="environment-baseline",
                                        execution_context="physical", validation_result="NOT RUN",
                                        boot_id=self.boot_id,
                                        m2_air_size=trial.CAPTURE.exact_target_size(
                                            self.identity["architecture"], self.identity["device_tree_compatible"]),
                                        packages={"command": ["pacman", "-Q"],
                                        "returncode": 0, "stdout": pacman_output(packages)})))
        return path

    def query(self, tool, op, *args):
        self.calls.append((tool, op, *args))
        return {"RootDir": "/", "DBPath": "/var/lib/pacman/", "LocalFileSigLevel": self.local,
                "SigLevel": self.global_policy, "-Q": pacman_output(self.current),
                "-T": "", "-U": pacman_output(self.plan), "-R": pacman_output(self.removal)}[op]

    def test_exact_before_plan_and_passive_commands(self):
        self.local = ""
        self.global_policy = "PackageOptional\nPackageTrustedOnly\nDatabaseOptional"
        result = trial.check(self.args)
        self.assertEqual(result["planned_packages"], trial.OVERLAY)
        self.assertEqual(set(result["archive_sha256"]), set(trial.ARCHIVES))
        self.assertIn(("pacman", "-T", "--", *trial.PREREQUISITES), self.calls)
        plans = [command for command in self.calls if command[:2] == ("pacman", "-U")]
        self.assertEqual(plans, [("pacman", "-U", "--print-format", "%n %v", "--",
                                  *(str(self.root / name) for name in trial.ARCHIVES))])

    def test_required_or_disabled_or_conflicting_policy_stops_before_plan(self):
        for value in ("", "PackageRequired\nPackageTrustedOnly", "PackageNever",
                      "PackageOptional\nPackageTrustedOnly\nPackageNever"):
            with self.subTest(value=value):
                self.local = value
                with self.assertRaisesRegex(ValueError, "signature policy"):
                    trial.check(self.args)
        self.assertFalse(any(command[1] == "-U" for command in self.calls))

    def test_tamper_or_extra_dependency_or_signed_input_refused(self):
        archive = self.root / trial.ARCHIVES[0]
        archive.write_text("different")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            trial.check(self.args)
        archive.write_text(archive.name)
        self.plan["extra"] = "1"
        with self.assertRaisesRegex(ValueError, "plan exceeds"):
            trial.check(self.args)
        signature = archive.with_name(archive.name + ".sig")
        signature.symlink_to(self.root / "absent")
        with self.assertRaisesRegex(ValueError, "detached signatures"):
            trial.check(self.args)

    def test_installed_and_removed_compared_with_live_and_before_inventories(self):
        self.args.before = self.args.baseline
        self.args.phase = "installed"
        self.current = self.before | trial.OVERLAY
        self.args.baseline = self.capture("installed", self.current)
        self.assertEqual(trial.check(self.args)["package_count"], len(self.current))
        self.args.phase = "removed"
        with self.assertRaisesRegex(ValueError, "scoped trial checkpoint"):
            trial.check(self.args)
        self.current = self.before.copy()
        with self.assertRaisesRegex(ValueError, "differs from capture"):
            trial.check(self.args)
        self.args.baseline = self.capture("removed", self.current)
        self.assertEqual(trial.check(self.args)["package_count"], len(self.before))

    def test_wrong_model_or_preinstalled_overlay_refused(self):
        self.identity["device_tree_compatible"] = "apple,j415\napple,t8112"
        with self.assertRaisesRegex(ValueError, "identity differs"):
            trial.check(self.args)
        self.identity["device_tree_compatible"] = "apple,j413\napple,t8112"
        self.current |= {"cachy-asahi-setup": "0.3.0-1"}
        self.args.baseline = self.capture("with-existing", self.current)
        with self.assertRaisesRegex(ValueError, "already installed"):
            trial.check(self.args)

    def test_selected_model_and_same_boot_required_for_day_of_checkpoints(self):
        for model in ("apple,j413", "apple,j415"):
            with self.subTest(model=model):
                self.args.model_id = model
                self.identity["device_tree_compatible"] = f"{model}\napple,t8112"
                self.args.phase = "before"
                self.current = self.before.copy()
                self.args.baseline = self.capture("before", self.before)
                with patch.object(trial.CAPTURE, "read_text", return_value=self.boot_id):
                    result = trial.check(self.args)
                    self.assertEqual((result["model_id"], result["boot_id"]), (model, self.boot_id))
                self.args.phase = "installed"
                self.args.before = self.args.baseline
                self.current |= trial.OVERLAY
                other_boot = "99999999-2222-4333-8444-555555555555"
                with patch.object(self, "boot_id", other_boot):
                    self.args.baseline = self.capture("installed", self.current)
                with patch.object(trial.CAPTURE, "read_text", return_value=other_boot):
                    with self.assertRaisesRegex(ValueError, "different or unknown boot"):
                        trial.check(self.args)

        self.args.model_id = "apple,j413"
        with self.assertRaisesRegex(ValueError, "selected Air model"):
            trial.check(self.args)

    def test_capture_binds_successful_frozen_baseline_to_current_boot(self):
        output = self.root / "bound.json"
        original = self.args.baseline.read_text()
        process = SimpleNamespace(returncode=0, stdout=original)
        with patch.object(trial.CAPTURE, "read_text", return_value=self.boot_id), \
             patch.object(trial.subprocess, "run", return_value=process) as runner:
            trial.capture("Fixture operator", output)
        self.assertEqual(json.loads(output.read_text()), json.loads(original))
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertIn("--require-m2-air", runner.call_args.args[0])

    def test_capture_leaves_no_output_if_baseline_or_boot_verification_fails(self):
        output = self.root / "invalid.json"
        other_boot = "99999999-2222-4333-8444-555555555555"
        for status, boots, error in (
            (2, [self.boot_id], "baseline capture failed"),
            (0, [self.boot_id, other_boot], "boot identifier changed"),
        ):
            with self.subTest(status=status), \
                 patch.object(trial.CAPTURE, "read_text", side_effect=boots), \
                 patch.object(trial.subprocess, "run", return_value=SimpleNamespace(returncode=status)):
                with self.assertRaisesRegex(ValueError, error):
                    trial.capture("Fixture operator", output)
            self.assertFalse(output.exists())

    def test_removal_plan_must_match_exact_installed_overlay(self):
        self.args.before = self.args.baseline
        self.args.phase = "remove-plan"
        self.current = self.before | trial.OVERLAY
        self.args.baseline = self.capture("pre-remove", self.current)
        self.assertEqual(trial.check(self.args)["planned_packages"], trial.OVERLAY)
        plans = [command for command in self.calls if command[:2] == ("pacman", "-R")]
        self.assertEqual(plans, [("pacman", "-R", "--print-format", "%n %v", "--", *trial.OVERLAY)])
        self.removal["extra"] = "1"
        with self.assertRaisesRegex(ValueError, "removal plan differs"):
            trial.check(self.args)


if __name__ == "__main__":
    unittest.main()
