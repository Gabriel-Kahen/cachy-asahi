#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Render the unissued, unchanged-platform policy fixture for an Asahi629 guest."""

import argparse
from pathlib import Path
from runpy import run_path
import sys


HERE = Path(__file__).resolve().parent
P = run_path(str(HERE / "asahi629_preflight.py"))
R = run_path(str(HERE / "asahi629_recovery_rehearsal.py"))
T, O = P["T"], P["O"]
need, read, pin, decode = (T[name] for name in ("need", "read", "pin", "decode"))
PROTECTED = dict(bytes=290552, sha256="b80e21324a84d747471f685887fba782d7c2effb5db3dcdcfff79b6988930ed2")
ROLES = {
    "boot": ["asahi-bless", "asahi-configs", "asahi-scripts", "m1n1", "uboot-asahi"],
    "kernel": ["linux-asahi"],
    "firmware": ["asahi-fwextract", "linux-firmware", "linux-firmware-broadcom", "linux-firmware-whence"],
    "graphics": ["libdrm", "mesa", "vulkan-asahi", "vulkan-icd-loader"],
    "audio": ["alsa-ucm-conf-asahi", "asahi-audio", "pipewire", "speakersafetyd", "wireplumber"],
}
PROTECTED_UNITS = {
    "system": ["asahi-audio.service", "speakersafetyd.service"],
    "user": ["pipewire-pulse.service", "pipewire.service", "wireplumber.service"],
}
OPERATIONS = ["orphan-removal", "package-cache-removal", "repository-update"]
MODEL = "apple,j413"  # Synthetic policy context. The target guest is generic QEMU.


def owned_modules(raw):
    parts = raw.decode("utf-8").split("\n\n")
    fields = [part.splitlines()[1:] for part in parts if part.startswith("%FILES%\n")]
    need(len(fields) == 1, "Expected one package-owned file list")
    files = sorted("/" + line for line in fields[0]
                   if line.startswith("usr/lib/modules/") and line.endswith((".ko", ".ko.xz", ".ko.zst", ".ko.gz")))
    releases = sorted({Path(name).parts[4] for name in files})
    need(len(files) == len(set(files)) and 0 < len(files) <= 32768 and len(releases) == 1,
         "Expected one unambiguous retained stock kernel release")
    return files, releases[0]


def render(capture, preview, preview_manifest_sha256, protected_state):
    manifest_raw = read(preview / "manifest.json", cap=O["PLAN_LIMIT"])
    manifest = decode(manifest_raw)
    need(pin(manifest_raw)["sha256"] == preview_manifest_sha256 and T["encoded"](manifest) == manifest_raw
         and manifest["kind"] == O["KIND"] and manifest["approval_status"] == "UNAPPROVED",
         "Expected an externally pinned, unapproved Asahi629 Preview manifest")
    paths = dict(before=capture / "rollback.lock", candidate=preview / "forward.lock",
                 recovery=preview / "rollback.lock")
    rows, inventory_pins = P["inventories"](paths)
    captured = decode(read(capture / "manifest.json", R["CAPTURE"], cap=1 << 20))
    stock = ROLES["kernel"][0]
    members = f"{stock}-{rows['before'][stock]}/files"
    member = captured["files"][members]
    files, release = owned_modules(read(capture / "local" / members, member, cap=8 << 20))
    before, after = ({name: rows[role][name] for names in ROLES.values() for name in names}
                     for role in ("before", "candidate"))
    need(before == after and not set(before) & O["REVERSED"].keys(), "No protected package changes in this lane")
    protected = decode(read(protected_state, PROTECTED, cap=1 << 20))
    need(protected.keys() == {"baseline", "forward", "rollback"}
         and protected["baseline"] == protected["forward"] == protected["rollback"]
         and len(protected["rollback"]) == 362, "Expected the exact 362 unchanged protected path rows")
    transition = dict(id="asahi629-synthetic-retained-maintenance-v1", model=MODEL,
                      before_versions=before, after_versions=after, before_kernel_releases={stock: [release]},
                      after_kernel_releases={stock: [release]}, target_kernel_release=release,
                      evidence_sha256={"release_manifest": preview_manifest_sha256,
                                       "transition_validation": PROTECTED["sha256"]})
    policy = dict(schema_version=1, purpose="cachy-asahi-apple-update-policy", release_id=transition["id"],
                  compatible_models=[MODEL], platform_roles=ROLES, protected_units=PROTECTED_UNITS,
                  generic_restart_units={"system": [], "user": []}, permitted_operations=OPERATIONS,
                  transitions=[transition])
    observation = dict(schema_version=1, model=MODEL, running_kernel_release=release,
                       before_versions=before, after_versions=after, before_kernel_files={stock: files},
                       after_kernel_files={stock: files})
    return dict(kind="ASAHI629_UPDATER_GENERIC_GUEST_POLICY_FIXTURE_V1",
                status="UNISSUED_PROJECTED_TEST_CONTEXT", authority=None, source=R["CAPTURE"],
                protected_paths=PROTECTED, protected_kernel_file_count=len(files), preview=pin(manifest_raw),
                inventory_pins=inventory_pins, policy=policy, pre=dict(observation, phase="pre-transaction"),
                post=dict(observation, phase="post-transaction"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("capture", "preview", "protected-state"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--preview-manifest-sha256", required=True)
    try:
        packet = render(**vars(parser.parse_args()))
    except (KeyError, OSError, ValueError) as error:
        sys.exit(f"Asahi629 projected test policy refused: {error}")
    sys.stdout.buffer.write(T["encoded"](packet))


if __name__ == "__main__":
    main()
