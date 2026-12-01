#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Capture and check the Preview 1 shell trial without installing packages."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("hardware_baseline", HERE / "capture-baseline.py")
CAPTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CAPTURE)
CHECKSUMS = HERE.parents[1] / "docs/release/overlay-preview-1/SHA256SUMS"
OVERLAY = {
    "cachy-asahi-first-login": "0.1.0-3",
    "cachy-asahi-fish-config": "0.1.0-2",
    "cachy-asahi-setup": "0.3.0-1",
    "cachy-asahi-zsh-config": "0.1.0-1",
}
ARCHIVES = tuple(f"{name}-{version}-any.pkg.tar.xz" for name, version in OVERLAY.items())
PREREQUISITES = ("fish", "zsh", "coreutils", "diffutils", "gnupg", "pacman", "python>=3.11", "util-linux")
TOKEN = re.compile(r"[A-Za-z0-9@+.~:_-]+")
MODEL_BY_SIZE = {"13-inch": "apple,j413", "15-inch": "apple,j415"}
BOOT_ID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def regular_bytes(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        entry = os.fstat(stream.fileno())
        require(stat.S_ISREG(entry.st_mode) and 0 < entry.st_size <= limit,
                f"expected a nonempty bounded regular file: {path.name}")
        data = stream.read(limit + 1)
        require(len(data) == entry.st_size, f"file size changed: {path.name}")
        return data


def inventory(output):
    packages = {}
    for line in output.splitlines():
        fields = line.split()
        require(len(fields) == 2 and all(TOKEN.fullmatch(field) for field in fields)
                and fields[0] not in packages, "invalid or duplicate pacman inventory row")
        packages[fields[0]] = fields[1]
    require(packages, "empty pacman inventory")
    return packages


def query(tool, *args):
    process = subprocess.run([f"/usr/bin/{tool}", *args], stdin=subprocess.DEVNULL,
                             capture_output=True, text=True,
                             env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=25)
    require(process.returncode == 0,
            f"{tool} {args[0]} refused: {(process.stderr or process.stdout).strip()[:800]}")
    return process.stdout.strip()


def live_identity():
    return {"architecture": platform.machine(), "kernel": platform.release(),
            "device_tree_compatible": CAPTURE.read_text("/proc/device-tree/compatible"),
            "machine_model": CAPTURE.read_text("/proc/device-tree/model"),
            "page_size_bytes": os.sysconf("SC_PAGE_SIZE"),
            "os_release": CAPTURE.read_text("/etc/os-release")}


def live_boot_id():
    boot_id = CAPTURE.read_text(BOOT_ID_PATH)
    require(BOOT_ID.fullmatch(boot_id or ""), "live boot identifier is unavailable")
    return boot_id


def capture(operator, output):
    require(os.getuid() != 0 and os.getuid() == os.geteuid(), "run as the ordinary trial user")
    boot_id = live_boot_id()
    process = subprocess.run(
        [sys.executable, "-I", "-B", str(HERE / "capture-baseline.py"),
         "--operator", operator, "--execution-context", "physical", "--require-m2-air"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, timeout=180,
    )
    require(process.returncode == 0, "M2 Air baseline capture failed")
    require(boot_id == live_boot_id(), "boot identifier changed during capture")
    record = json.loads(process.stdout)
    record["boot_id"] = boot_id
    CAPTURE.write_private(output, json.dumps(record, indent=2) + "\n")


def load_baseline(path, identity, boot_id):
    raw = regular_bytes(path, 8 * 1024**2)
    base = json.loads(raw)
    size = CAPTURE.exact_target_size(identity["architecture"], identity["device_tree_compatible"])
    require(size and identity["page_size_bytes"] == CAPTURE.TARGET_PAGE_SIZE
            and identity["machine_model"] and identity["os_release"],
            "this check requires the selected 16 KiB M2 Air context")
    require(base["schema_version"] == 1 and base["record_type"] == "environment-baseline"
            and base["execution_context"] == "physical" and base["validation_result"] == "NOT RUN"
            and base["m2_air_size"] == size and all(base[key] == value for key, value in identity.items()),
            "capture identity differs from the current M2 Air context")
    if boot_id is not None:
        require(base.get("boot_id") == boot_id, "capture belongs to a different or unknown boot")
    row = base["packages"]
    require(row["command"] == ["pacman", "-Q"] and type(row["returncode"]) is int
            and row["returncode"] == 0, "capture must contain a successful pacman -Q")
    return inventory(row["stdout"]), hashlib.sha256(raw).hexdigest()


def archive_checks(directory):
    expected = {name: digest for digest, name in
                (row.split() for row in CHECKSUMS.read_text().splitlines())}
    pins = {name: hashlib.sha256(regular_bytes(directory / name, 1024**2)).hexdigest()
            for name in ARCHIVES}
    require(pins == {name: expected[name] for name in ARCHIVES}, "overlay package checksum mismatch")
    require(not any(os.path.lexists(directory / (name + ".sig")) for name in ARCHIVES),
            "detached signatures require the separate signed release verification procedure")
    return pins


def local_signature_policy():
    local = query("pacman-conf", "LocalFileSigLevel").splitlines()
    options = local or [line for line in query("pacman-conf", "SigLevel").splitlines()
                        if not line.startswith("Database")]
    require(len(options) == 2 and set(options) in ({"PackageOptional", "PackageTrustedOnly"},
                                                  {"PackageOptional", "PackageTrustAll"}),
            "unsigned preview requires an already-configured optional local package signature policy; "
            "keep the existing policy and obtain authorized signed packages")
    return options


def check(args):
    require(os.getuid() != 0 and os.getuid() == os.geteuid(), "run as the ordinary trial user")
    identity = live_identity()
    model_id = MODEL_BY_SIZE.get(CAPTURE.exact_target_size(
        identity["architecture"], identity["device_tree_compatible"]))
    boot_id = None
    if args.model_id is not None:
        require(model_id == args.model_id, "selected Air model differs from the live device tree")
        boot_id = live_boot_id()
    current, current_pin = load_baseline(args.baseline, identity, boot_id)
    require(Path(query("pacman-conf", "RootDir")) == Path("/"), "unsupported pacman RootDir")
    require(Path(query("pacman-conf", "DBPath")) == Path("/var/lib/pacman"), "unsupported pacman DBPath")
    require(current == inventory(query("pacman", "-Q")), "live package inventory differs from capture")
    result = {"kind": "preview-1-shell-trial-check-v1", "phase": args.phase,
              "capture_sha256": current_pin, "package_count": len(current),
              "result": "PASS_SCOPED_CHECK", "physical_validation": "OPERATOR_REVIEW_REQUIRED"}
    if boot_id is not None:
        result.update(model_id=model_id, boot_id=boot_id)
    if args.phase == "before":
        require(not OVERLAY.keys() & current.keys(), "a selected overlay package is already installed")
        directory = args.packages.resolve(strict=True)
        pins = archive_checks(directory)
        policy = local_signature_policy()
        query("pacman", "-T", "--", *PREREQUISITES)
        plan = query("pacman", "-U", "--print-format", "%n %v", "--",
                     *(str(directory / name) for name in ARCHIVES))
        require(inventory(plan) == OVERLAY, "pacman plan exceeds or differs from the four-package overlay")
        require(pins == archive_checks(directory) and current == inventory(query("pacman", "-Q"))
                and local_signature_policy() == policy,
                "package inputs or local policy changed during preflight")
        result.update(archive_sha256=pins, local_file_signature_policy=policy, planned_packages=OVERLAY)
        return result

    before, before_pin = load_baseline(args.before, identity, boot_id)
    require(not OVERLAY.keys() & before.keys(), "baseline already contains a selected package")
    expected = before if args.phase == "removed" else before | OVERLAY
    require(current == expected, "observed package inventory does not match the scoped trial checkpoint")
    result["before_capture_sha256"] = before_pin
    if args.phase == "remove-plan":
        plan = query("pacman", "-R", "--print-format", "%n %v", "--", *OVERLAY)
        require(inventory(plan) == OVERLAY, "pacman removal plan differs from the four-package overlay")
        require(current == inventory(query("pacman", "-Q")),
                "package inventory changed during removal preflight")
        result["planned_packages"] = OVERLAY
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("capture", "before", "installed", "remove-plan", "removed"), required=True)
    parser.add_argument("--operator", help="Name or pseudonym for a capture")
    parser.add_argument("--model-id", choices=tuple(MODEL_BY_SIZE.values()),
                        help="Require this Air model and bind captures to the live boot")
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--packages", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.phase == "capture":
        if not args.operator or any((args.model_id, args.baseline, args.before, args.packages)):
            parser.error("capture requires --operator and --output")
    elif args.baseline is None or args.operator is not None:
        parser.error("trial checks require --baseline")
    if args.phase == "before" and (args.packages is None or args.before is not None):
        parser.error("before requires --packages")
    if args.phase in ("installed", "remove-plan", "removed") and (args.before is None or args.packages is not None):
        parser.error("installed, remove-plan and removed require --before")
    try:
        if args.phase == "capture":
            capture(args.operator, args.output)
        else:
            result = check(args)
            CAPTURE.write_private(args.output, json.dumps(result, indent=2) + "\n")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as error:
        print(f"Preview shell trial refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
