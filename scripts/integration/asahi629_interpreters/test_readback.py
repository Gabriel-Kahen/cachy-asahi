# SPDX-License-Identifier: MIT
"""Scope and refusal controls for the stopped interpreter evidence reader."""

import hashlib
import os
from pathlib import Path
from runpy import run_path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

HERE = Path(__file__).resolve().parent
R = SimpleNamespace(**run_path(str(HERE / "readback.py")))
L = R.STAGE.legacy()
T, G, I = L.T, L.G, R.I
NONCE = "ab" * 16
REVIEW = dict(fingerprint="A" * 40, not_before=100, not_after=200)
ROOT_UUID = str(UUID(int=621))
FIXTURE_BYTES = 32 << 20


def signature(label):
    key = REVIEW["fingerprint"] if label in I.PROJECT else I.ALARM
    raw = (f"[GNUPG:] GOODSIG {key[-16:]} fixture\n"
           f"[GNUPG:] VALIDSIG {key} 2026-12-01 123 0 4 0 1 8 00 {key}\n")
    return dict(status=raw, observed_at=150, proof=G.signature(T, raw.encode(), key))


def file_pin(path, value=None):
    return dict(path=path, device=3, inode=10, mode=0o600, **(value or T.pin(b"fixture")))


def xs(work, root, name, version):
    base = f"{work}/perl/{root}"
    return dict(built_perl=version, dso=file_pin(f"{base}/auto/{name}/{name}.so", T.pin(version.encode())),
                module=file_pin(f"{base}/{name}.pm"), roundtrip=1)


def perl_probe(phase, payload):
    work = "/var/tmp/interpreters-" + NONCE
    candidate = phase == "candidate"
    core = "/usr/lib/perl5/5.42/core_perl"
    return dict(phase=phase, uid=I.UID, gid=I.UID, machine="aarch64", page_size=16384,
                version="5.42.3" if candidate else "5.42.2",
                interpreter=file_pin("/usr/bin/perl", payload["usr/bin/perl"]),
                libperl=file_pin(core + "/CORE/libperl.so", payload[core[1:] + "/CORE/libperl.so"]),
                core={name: core + "/" + name for name in ("Compress/Raw/Bzip2.pm", "Compress/Raw/Zlib.pm",
                                                           "List/Util.pm", "threads.pm")},
                vendor={name: "/usr/share/perl5/vendor_perl/" + name
                        for name in ("Date/Parse.pm", "Error.pm", "Git.pm", "Mail/Address.pm")},
                baseline_xs=xs(work, "site", "Asahi629BaselineXS", "5.42.2"),
                candidate_xs=xs(work, "candidate", "Asahi629CandidateXS", "5.42.3") if candidate else None,
                sentinel=file_pin(work + "/perl/site/operator.txt",
                                  T.pin(b"Asahi629 ordinary-user Perl sentinel\0preserve\n")))


def python_probe(phase, payload):
    candidate = phase == "candidate"
    return dict(phase=phase, uid=I.UID, gid=I.UID, python="3.14.8" if candidate else "3.14.7",
                compiled_python="3.14.7", soabi=R.ABI, stdlib=["bz2", "decimal", "sqlite3", "zlib", "zstd"],
                interpreter=dict(path="/usr/bin/python3.14", **payload["usr/bin/python3.14"]),
                libpython=dict(path="/usr/lib/libpython3.14.so.1.0", **payload["usr/lib/libpython3.14.so.1.0"]),
                dbus={name: dict(path=f"/usr/lib/python3.14/site-packages/{name}.{R.ABI}.so", **pin)
                      for name, pin in R.DBUS.items()},
                caller=T.pin(b"retained extension"), venv_config=T.pin(b"venv"),
                sentinel=T.pin(b"VALUE = 'asahi629 operator-owned venv sentinel'\n"),
                tcl="8.6.16" if candidate else None,
                tkinter_binding=dict(path=f"/usr/lib/python3.14/lib-dynload/_tkinter.{R.ABI}.so",
                                     **R.TKINTER) if candidate else None,
                tcl_libraries={"/" + name: dict(path="/" + name, **payload[name]) for name in
                               ("usr/lib/libtcl8.6.so", "usr/lib/libtk8.6.so")} if candidate else {})


def rows(*actions):
    return "".join(f"[2026-12-01T20:00:00+0000] [ALPM] {action}\n"
                   for action in ("transaction started", *actions, "transaction completed"))


def completed():
    data = dict(kind=I.KIND, nonce=NONCE, status=I.PASS,
                cleanup=dict(runtime_removed=True, db_lock_absent=True),
                trust=dict(fingerprint=REVIEW["fingerprint"], signatures={name: signature(name) for name in I.OPERANDS}),
                lanes={})
    for lane, probe in (("perl", perl_probe), ("python", python_probe)):
        forward, inverse = I.versions(I.FORWARD[lane]), I.versions(I.INVERSE[lane])
        tcl_tk = I.versions(I.REMOVE[lane])
        log = rows(f"upgraded {lane} ({inverse[lane]} -> {forward[lane]})",
                   *(f"installed {name} ({version})" for name, version in sorted(tcl_tk.items())))
        log += rows(*(f"removed {name} ({version})" for name, version in tcl_tk.items()),
                    f"downgraded {lane} ({forward[lane]} -> {inverse[lane]})")
        child = dict(phases={}, transactions=dict(forward=dict(add=forward, remove={}, questions=[]),
                                    inverse=dict(add=inverse, remove=tcl_tk, questions=[])), log=log)
        data["lanes"][lane] = child
        for phase in I.PHASES:
            candidate = phase == "candidate"
            labels = I.FORWARD[lane] if candidate else I.INVERSE[lane]
            payloads = {name: pin for label in labels for name, pin in I.OPERANDS[label]["payloads"].items()}
            child["phases"][phase] = dict(lock=I.LOCKS[lane if candidate else "baseline"], protected=I.PROTECTED,
                entries=362, reasons=dict.fromkeys(I.versions(labels), 1), payloads=payloads,
                probe=probe(phase, payloads))
    return data


class CheckpointTests(unittest.TestCase):
    def test_complete_raw_transcripts(self):
        result = R.checkpoint(T, G, completed(), NONCE, REVIEW)
        self.assertEqual(set(result), {"perl", "python"})
        self.assertIn(("removed", "tk", "8.6.16-1"), result["python"]["actions"][1])

    def test_status_or_nonce_cannot_replace_live_transcript_and_inventory(self):
        data = completed()
        data["lanes"]["perl"]["phases"]["restored"]["lock"] = I.LOCKS["perl"]
        with self.assertRaisesRegex(ValueError, "Inventory"):
            R.checkpoint(T, G, data, NONCE, REVIEW)
        with self.assertRaisesRegex(ValueError, "another run"):
            R.checkpoint(T, G, completed(), "b" * 32, REVIEW)
        data = completed()
        data["cleanup"]["runtime_removed"] = 1
        with self.assertRaisesRegex(ValueError, "incomplete or belongs"):
            R.checkpoint(T, G, data, NONCE, REVIEW)

    def test_probe_refuses_credential_and_historical_fixture_drift(self):
        data = completed()
        data["lanes"]["python"]["phases"]["restored"]["probe"]["uid"] = 0
        with self.assertRaisesRegex(ValueError, "ordinary-user"):
            R.checkpoint(T, G, data, NONCE, REVIEW)
        data = completed()
        data["lanes"]["perl"]["phases"]["candidate"]["probe"]["sentinel"]["inode"] += 1
        with self.assertRaisesRegex(ValueError, "fixture changed"):
            R.checkpoint(T, G, data, NONCE, REVIEW)

    def test_probe_refuses_wrong_mapped_libraries_or_test_signature(self):
        data = completed()
        data["lanes"]["python"]["phases"]["candidate"]["probe"]["tcl_libraries"].clear()
        with self.assertRaisesRegex(ValueError, "mapped Tcl/Tk"):
            R.checkpoint(T, G, data, NONCE, REVIEW)
        data = completed()
        data["trust"]["signatures"]["python_candidate"]["observed_at"] = 200
        with self.assertRaisesRegex(ValueError, "TEST window"):
            R.checkpoint(T, G, data, NONCE, REVIEW)

    def test_mixed_inverse_must_match_raw_transaction_logs(self):
        data = completed()
        python = data["lanes"]["python"]
        python["log"] = python["log"].replace("removed tcl", "removed sqlite")
        with self.assertRaisesRegex(ValueError, "journal differs"):
            R.checkpoint(T, G, data, NONCE, REVIEW)
        with self.assertRaisesRegex(ValueError, "outside transaction"):
            R.log_groups(T, "[now] [ALPM] installed unrelated (1-1)\n")
        with self.assertRaisesRegex(ValueError, "hook or scriptlet"):
            R.log_groups(T, "[now] [ALPM-SCRIPTLET] error: command failed to execute correctly\n")

    def test_bound_stopped_observation_and_real_pid_refusal(self):
        root = dict(bytes=L.O.SIZE, sha256="c" * 64)
        result = dict(bytes=L.C.RESULT_SIZE, sha256="d" * 64)
        plan = T.pin(b"selected")
        pid = os.getpid()
        tail = Path(f"/proc/{pid}/stat").read_text().rpartition(") ")[2].split()
        qemu = dict(pid=pid, start_ticks=int(tail[19]), exit=0, reaped=True, output_complete=True,
                    timeout=False, signals=[])
        stopped = dict(kind=R.STOPPED, nonce=NONCE, plan=plan, result_disk=result, stopped_root=root, qemu=qemu,
                       container=dict(id="c" * 64, exit=0, removed=True), absence=[dict(qemu=[], containers=[])] * 2)
        self.assertEqual(R.retirement(T, stopped, NONCE, plan, L.C.RESULT_SIZE, L.O.SIZE), qemu)
        with self.assertRaisesRegex(ValueError, "still present"):
            R.process_absent(T, qemu)
        R.process_absent(T, qemu | {"start_ticks": qemu["start_ticks"] + 1})
        with self.assertRaisesRegex(ValueError, "another selected plan"):
            R.retirement(T, stopped, NONCE, T.pin(b"another"), L.C.RESULT_SIZE, L.O.SIZE)
        stopped["absence"].pop()
        with self.assertRaisesRegex(ValueError, "two owner absence"):
            R.retirement(T, stopped, NONCE, plan, L.C.RESULT_SIZE, L.O.SIZE)

    def test_extended_guest_plan_requires_actual_scoped_code(self):
        media = {"keys": {"alarm": {"fingerprint": I.ALARM}}}
        base = dict(kind=L.G.BOOT, nonce=NONCE, code=R.STAGE.BASE_CODE, manifest=T.pin(T.encoded(media)), media=media)
        review = REVIEW | dict(certificate=T.pin(b"cert"), signatures={name: T.pin(b"sig") for name in I.PROJECT})
        stage = run_path(str(HERE / "stage.py"))
        extended, _ = stage["derive"](L, base, review)
        plan = dict(kind=R.PLAN, nonce=NONCE, guest_plan=T.pin(T.encoded(extended)),
                    capture_manifest=R.CAPTURE_MANIFEST, protected=I.PROTECTED, locks=I.LOCKS,
                    debugfs=T.pin(b"debugfs"), root=dict(bytes=L.O.SIZE, uuid=L.O.UUID), trust=REVIEW)
        R.check_plan(T, L, plan, NONCE, extended)
        extended["code"]["interpreters/perl_probe.pl"] = T.pin(b"another probe")
        with self.assertRaisesRegex(ValueError, "scoped source bytes differ"):
            R.check_plan(T, L, plan, NONCE, extended)


def image_from_data(parent, path, files, uuid):
    directories = {p.as_posix() for name in files for p in Path(name).parents if p != Path(".")}
    tree = parent / (path.stem + "-tree")
    tree.mkdir()
    for name in sorted(directories):
        leaf = tree / name
        leaf.mkdir()
        leaf.chmod(0o755)
    for name, body in files.items():
        leaf = tree / name
        leaf.write_bytes(body)
        leaf.chmod(0o644)
    with path.open("xb") as image:
        image.truncate(FIXTURE_BYTES)
    subprocess.run([shutil.which("mke2fs"), "-q", "-t", "ext4", "-F", "-b", "4096", "-U", uuid, "-d", tree, path],
                   check=True, capture_output=True, timeout=15)
    ownership = parent / (path.stem + "-ownership")
    ownership.write_text("".join(f"set_inode_field /{name} {field} 0\n"
                                 for name in sorted(directories | files.keys()) for field in ("uid", "gid")))
    subprocess.run([shutil.which("debugfs"), "-w", "-f", ownership, path],
                   check=True, capture_output=True, timeout=15)


@unittest.skipUnless(shutil.which("mke2fs") and shutil.which("debugfs"), "ext4 fixture tools required")
class StoppedRootTests(unittest.TestCase):
    def test_result_disk_uuid_is_derived_from_one_use_nonce(self):
        reader = L.C.module(L.C.PERL / "frozen/independent_readback.py")
        uuid = str(UUID(bytes=hashlib.sha256((NONCE + ":OV583_RESULT").encode()).digest()[:16]))
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            result = parent / "result.raw"
            image_from_data(parent, result, {"evidence/result.json": b"{}\n"}, uuid)
            R.check_result_image(T, reader, result, T.identity(result.lstat()), NONCE, cap=L.G.INITRAMFS_LIMIT)
            with self.assertRaisesRegex(ValueError, "selected nonce"):
                R.check_result_image(T, reader, result, T.identity(result.lstat()), "c" * 32, cap=L.G.INITRAMFS_LIMIT)

    def fixture(self, parent):
        rows = {f"fixture-{i:03d}": "1-1" for i in range(627)} | {"perl": "5.42.2-2", "python": "3.14.7-1"}
        lock = "".join(f"{name} {version}\n" for name, version in sorted(rows.items())).encode()
        reasons = {name: int(name in {"perl", "python"}) for name in rows}
        files = {"var/lib/pacman/local/ALPM_DB_VERSION": b"9\n"}
        for name, version in rows.items():
            label = f"var/lib/pacman/local/{name}-{version}"
            reason = "%REASON%\n1\n\n" if reasons[name] else ""
            files[label + "/desc"] = f"%NAME%\n{name}\n\n%VERSION%\n{version}\n\n%ARCH%\naarch64\n\n{reason}".encode()
            files[label + "/files"] = b"%FILES%\n\n"
        boot = {f"boot/protected-{i:03d}": f"protected {i}".encode() for i in range(359)}
        boot["etc/fstab"], boot["etc/crypttab"] = b"fstab", b"crypttab"
        # Directory plus 361 file leaves matches the real profile count.
        protected = {"boot": dict(type="directory", uid=0, gid=0, mode=0o755, links=2)}
        protected |= {path: dict(type="file", uid=0, gid=0, mode=0o644, links=1, pin=T.pin(body))
                      for path, body in boot.items()}
        files |= boot | {"var/tmp/operator-unrelated": b"preserved"}
        files.update({f"usr/lib/sibling-{index:04d}": b"" for index in range(1200)})
        operands = {label: spec.copy() for label, spec in I.OPERANDS.items()}
        for label in ("perl_restore", "python_restore"):
            payloads = {path: path.encode() for path in operands[label]["payloads"]}
            files |= payloads
            operands[label]["payloads"] = {path: T.pin(body) for path, body in payloads.items()}
        dbus = {}
        for name in R.DBUS:
            dbus[name] = T.pin(name.encode())
            files[f"usr/lib/python3.14/site-packages/{name}.{R.ABI}.so"] = name.encode()
        return files, lock, reasons, protected, operands, dbus

    def read_fixture(self, parent, *, extra=False, reason_drift=False):
        files, lock, reasons, protected, operands, dbus = self.fixture(parent)
        if extra:
            files[f"var/tmp/interpreters-{NONCE}/leftover"] = b"bad"
        if reason_drift:
            path = "var/lib/pacman/local/perl-5.42.2-2/desc"
            files[path] = files[path].removesuffix(b"%REASON%\n1\n\n")
        disk = parent / "scratch.raw"
        image_from_data(parent, disk, files, ROOT_UUID)
        # Replace only the fixed package and platform content pins for synthetic ext4.
        with patch.object(I, "OPERANDS", operands), patch.object(I, "REASONS", T.pin(T.encoded(reasons))), \
             patch.object(I, "PROTECTED", T.pin(T.encoded(protected))), \
             patch.object(R.CAPTURE, "DEBUGFS", Path(shutil.which("debugfs")).resolve()), \
             patch.dict(R.restored_state.__globals__, DBUS=dbus):
            root_pin = T.read(disk, cap=FIXTURE_BYTES, collect=False)
            return R.read_root(T, disk, dict(bytes=FIXTURE_BYTES, uuid=ROOT_UUID), root_pin,
                               T.read(R.CAPTURE.DEBUGFS, cap=1 << 20, collect=False),
                               parent / "alpm", lock, protected, NONCE, {})

    def test_small_ext4_reopens_all_rows_reasons_paths_and_payloads(self):
        with tempfile.TemporaryDirectory() as temp:
            data = self.read_fixture(Path(temp))
        self.assertEqual((data["packages"], data["protected_entries"], data["members"]), (629, 362, 1259))
        self.assertIn(f"var/tmp/interpreters-{NONCE}", data["absent"])
        self.assertTrue(set(I.PERL_ALIASES) <= set(data["absent"]))
        self.assertIn("usr/bin/perl", data["payloads"])

    def test_small_ext4_refuses_scope_runtime_remnants(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "Transient root path remains"):
                self.read_fixture(Path(temp), extra=True)

    def test_small_ext4_refuses_changed_reason_with_exact_versions(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "629-package install reasons differ"):
                self.read_fixture(Path(temp), reason_drift=True)


if __name__ == "__main__":
    unittest.main()
