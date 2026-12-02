#!/usr/bin/env python3
# SPDX-License-Identifier: MIT

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


PROBE = Path(__file__).resolve().with_name("perl_probe.pl")
PERL = "/usr/bin/perl"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
HOST_XS = """
use Config;
my ($script, $phase, $work) = @ARGV;
require $script;
umask(0077);
print JSON::PP->new->canonical->encode(xs_phase($phase, $work, $Config{version})), "\\n";
"""


class PerlProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        version = subprocess.run(
            [PERL, "-MConfig", "-e", "print $Config{version}"],
            env=ENV, check=True, capture_output=True, text=True, timeout=10,
        ).stdout
        if not version.startswith("5.42.") or not Path("/usr/bin/gcc").is_file():
            raise unittest.SkipTest("Perl 5.42 headers and ordinary host GCC are required")
        cls.version = version

    def setUp(self):
        workspace = tempfile.TemporaryDirectory(prefix="asahi629-perl-probe-")
        self.addCleanup(workspace.cleanup)
        self.work = Path(workspace.name).resolve()

    def run_phase(self, phase):
        return subprocess.run(
            [PERL, "-e", HOST_XS, str(PROBE), phase, str(self.work)], cwd=self.work,
            env={**ENV, "HOME": str(self.work), "TMPDIR": str(self.work)},
            capture_output=True, text=True, timeout=30,
        )

    def phase(self, phase):
        result = self.run_phase(phase)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 1)
        return json.loads(result.stdout)

    def test_preserves_and_loads_real_host_xs_at_three_checkpoints(self):
        baseline = self.phase("baseline")
        candidate = self.phase("candidate")
        restored = self.phase("restored")
        self.assertIsNone(baseline["candidate_xs"])
        self.assertEqual(restored, baseline)
        self.assertEqual(candidate["baseline_xs"], baseline["baseline_xs"])
        self.assertEqual(candidate["sentinel"], baseline["sentinel"])
        first = baseline["baseline_xs"]
        second = candidate["candidate_xs"]
        self.assertEqual((first["built_perl"], second["built_perl"]), (self.version, self.version))
        self.assertEqual((first["roundtrip"], second["roundtrip"]), (1, 1))
        self.assertNotEqual(first["dso"]["sha256"], second["dso"]["sha256"])
        for proof in (first["dso"], second["dso"], baseline["sentinel"]):
            path = Path(proof["path"])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), proof["sha256"])
            self.assertEqual(path.stat().st_ino, proof["inode"])

    def test_modified_baseline_dso_fails_before_loading(self):
        record = self.phase("baseline")["baseline_xs"]["dso"]
        with Path(record["path"]).open("ab") as stream:
            stream.write(b"unexpected")
        result = self.run_phase("candidate")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("baseline fixture changed", result.stderr)
        self.assertFalse((self.work / "candidate").exists())

    def test_replaced_sentinel_with_identical_bytes_fails(self):
        sentinel = Path(self.phase("baseline")["sentinel"]["path"])
        old = sentinel.with_suffix(".held")
        sentinel.rename(old)
        sentinel.write_bytes(old.read_bytes())
        sentinel.chmod(0o600)
        result = self.run_phase("restored")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("baseline fixture changed", result.stderr)

    def test_invalid_entry_workspace_is_refused(self):
        result = subprocess.run(
            [PERL, str(PROBE), "baseline", str(self.work)],
            env=ENV, capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exact private interpreter workspace", result.stderr)
        self.assertEqual(list(self.work.iterdir()), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
