# SPDX-License-Identifier: MIT
"""The boot selector and result contract for the two-service Asahi629 guest."""

import hashlib
import json
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace
from uuid import UUID

C = SimpleNamespace(**run_path(str(Path(__file__).resolve().with_name("checkpoint.py"))))
need, pin = C.need, C.pin

KIND = "ASAHI629_DESKTOP_SERVICES_V1"
TOKEN = "cachy_asahi_glib_desktop_services"
INPUT_BYTES, RESULT_BYTES = 16 << 20, 64 << 20
ROLE_NAMES = ("networkmanager", "pipewire")
MASKS = ("asahi629-glib-recovery.service", "NetworkManager.service", "NetworkManager-wait-online.service")
RESULT_DATA = ("before.lock", "after.lock", "before-platform.json", "after-platform.json",
               "networkmanager.json", "pipewire.json")
RESULT_FILES = frozenset((*RESULT_DATA, "guest.json"))
MAX_RESULT = 128 << 10
ROOT_UUID = "725346d2-f127-47bc-b464-9dd46155e8d6"


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def canonical(body):
    decoded = C.decode(body)
    need(encode(decoded) == body, "Expected canonical service evidence")
    return decoded


def media_uuid(nonce, role):
    return str(UUID(bytes=hashlib.sha256(f"{KIND}:{nonce}:{role}".encode()).digest()[:16]))


def selected(binding, selection, selection_data):
    need(set(binding) == {"kind", "nonce", "selection", "entry", "protocol", "initramfs"}
         and binding["kind"] == KIND and C.matches(binding["nonce"], r"[0-9a-f]{32}")
         and all(C.executable_pin(binding[key]) for key in ("selection", "entry", "protocol"))
         and binding["selection"] == pin(selection_data) and binding["nonce"] == selection["nonce"],
         "Desktop service binding or selected predecessor differs")
    need(selection["kind"] == "ASAHI629_GLIB_DESKTOP_SERVICE_SELECTION_UNISSUED_V1"
         and selection["scope"] == selection["launch_order"] == list(ROLE_NAMES)
         and set(selection["collectors"]) == set(ROLE_NAMES)
         and selection["installed_inventory"] == C.CANDIDATE
         and selection["protected_platform"] == C.PLATFORM
         and selection["protected_entries"] == 362 and selection["boot"]["network"] == "none"
         and selection["boot"]["input_mount"] == "/inputs"
         and selection["boot"]["input_access"] == "read-only"
         and selection["boot"]["required_masked_units"] == list(MASKS)
         and selection["authority"] is None and selection["execution"] == "NOT RUN",
         "Unexpected service scope, candidate, or boot mask selection")
    seal = selection["sealed_candidate"]["record"]
    need(seal["uuid"] == ROOT_UUID and seal["bytes"] == 16 << 30
         and C.matches(seal["sha256"], r"[0-9a-f]{64}")
         and C.matches(seal["state_sha256"], r"[0-9a-f]{64}")
         and C.matches(selection["source_revision"], r"[0-9a-f]{40}"),
         "Selected sealed candidate or collector source differs")
    initramfs = binding["initramfs"]
    need(set(initramfs) == {"gid", "links", "mode", "mtime_ns", "pin", "uid"}
         and type(initramfs["mtime_ns"]) is int and initramfs["mtime_ns"] > 0
         and initramfs["uid"] == initramfs["gid"] == 0 and initramfs["links"] == 1 and initramfs["mode"] == 0o600,
         "Selected initramfs metadata differs")
    return binding["nonce"]


def cmdline(selection, binding_data):
    return selection["boot"]["command_line"] + f" {TOKEN}={pin(binding_data)['sha256']}"


def run_context(selection, boot_id):
    need(C.matches(boot_id, r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"), "Expected installed guest boot ID")
    return {"nonce": selection["nonce"], "machine": "aarch64", "page_size": 16384, "boot_id": boot_id,
            "source_revision": selection["source_revision"],
            "sealed_root_sha256": selection["sealed_candidate"]["record"]["sha256"]}


def role_spec(role):
    if role == "networkmanager":
        prefix = ["/usr/bin/unshare", "--mount", "--net", "--propagation", "private", "--"]
        script = "nm"
    else:
        need(role == "pipewire", "Unknown desktop service")
        prefix = ["/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs",
                  "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all"]
        script = "pw"
    binding = f"{role}.binding.json"
    argv = prefix + ["/usr/bin/python3", "-I", "-B",
                     f"/inputs/source/scripts/integration/asahi629_glib_desktop_matrix/collect_{script}.py",
                     "--binding", f"/inputs/{binding}", "--candidate-lock", "/inputs/candidate.lock"]
    return {"argv": argv, "binding": binding, "stdout": role + ".json"}


def profile(selection, role):
    spec = role_spec(role)
    need(spec == selection["collectors"][role], "Selected collector privilege, argv, or destinations differ")
    return spec


def check_role(role, body, run, selection, packages):
    spec = profile(selection, role)
    row = C.decode(body)
    need(row["status"] == "PASS" and row["run"] == run and row["lock"] == C.CANDIDATE
         and row["binding"] == selection["guest_inputs"][spec["binding"]]
         and all(row["executables"][path] == value for path, value in selection["helper_executables"].items()),
         "Collector status, common boot, or exact role binding differs")
    (C.networkmanager if role == "networkmanager" else C.pipewire)(row, run, packages)
    return row


def marker(run, binding_data, guest_data):
    return (f"{KIND} PASS {run['nonce']} {run['boot_id']} "
            f"{pin(binding_data)['sha256']} {pin(guest_data)['sha256']}").encode("ascii")
