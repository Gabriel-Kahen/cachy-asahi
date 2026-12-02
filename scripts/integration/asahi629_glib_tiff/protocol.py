# SPDX-License-Identifier: MIT
"""Bind the TIFF build, installed vendor renderer and stopped guest receipt."""

import base64
import hashlib
import json
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace
from uuid import UUID

HERE = Path(__file__).resolve().parent
R = SimpleNamespace(**run_path(str(HERE / "runtime.py")))
C = SimpleNamespace(**R.C)
need, pin = C.need, C.pin
KIND = "ASAHI629_GLIB_VENDOR_TIFF_V1"
SELECTION = "ASAHI629_GLIB_TIFF_SELECTION_UNISSUED_V1"
TOKEN = "cachy_asahi_glib_tiff_selection"
INPUT_BYTES, RESULT_BYTES = 16 << 20, 64 << 20
ROOT_UUID = "725346d2-f127-47bc-b464-9dd46155e8d6"
ROLE_NAMES = ("tiff",)
MASKS = ("asahi629-glib-recovery.service", "NetworkManager.service", "NetworkManager-wait-online.service")
RESULT_DATA = ("before.lock", "after.lock", "before-platform.json", "after-platform.json", "tiff.json")
RESULT_FILES = frozenset((*RESULT_DATA, "guest.json"))
MAX_RESULT = 128 << 10
SOURCE = "source/scripts/integration/asahi629_glib_tiff/"
INITRAMFS = {"bytes": 13429845, "sha256": "17e38d82a14af39492427e4c66d61e9ed64094871227630ec84e2efdaa134f4f"}
GCC = "/usr/bin/gcc"
TARGET = "aarch64-unknown-linux-gnu"
VERSION = "16.1.1"
LINK = ["-lX11-xcb", "-lX11", "-lxcb-res", "-lxcb"]
FLAGS = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie",
         "-frandom-seed=asahi629-vendor-tiff", "-Wl,--build-id=sha1,-z,max-page-size=16384"]
# This receipt was derived from the retained signed packages and both stopped GLib states.
SDK = {"bytes": 41349, "sha256": "64a0003754c9a7f79985bd6dc5ba3a5b556302499ce7c4092ccae36e9528cfdb"}


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def canonical(body):
    value = C.decode(body)
    need(encode(value) == body, "Expected canonical TIFF selection or evidence")
    return value


def media_uuid(nonce, role):
    return str(UUID(bytes=hashlib.sha256(f"{KIND}:{nonce}:{role}".encode()).digest()[:16]))


def selected(binding, selection, selection_data):
    need(set(binding) == {"kind", "nonce", "selection", "entry", "protocol", "initramfs"}
         and binding["kind"] == KIND and binding["nonce"] == selection["nonce"]
         and binding["selection"] == pin(selection_data)
         and all(C.executable_pin(binding[key]) for key in ("entry", "protocol"))
         and C.matches(selection["nonce"], r"[0-9a-f]{32}"), "Wrong TIFF entry binding")
    boot, files = selection["boot"], selection["guest_inputs"]
    need(selection["kind"] == SELECTION and selection["scope"] == selection["launch_order"] == list(ROLE_NAMES)
         and selection["collectors"] == {"tiff": role_spec("tiff")}
         and selection["installed_inventory"] == C.CANDIDATE and selection["protected_platform"] == C.PLATFORM
         and selection["protected_entries"] == 362 and selection["authority"] is None
         and selection["execution"] == "NOT RUN" and selection["composition_approval"] == "UNAPPROVED"
         and boot["network"] == "none" and boot["input_mount"] == "/inputs" and boot["input_access"] == "read-only"
         and boot["required_masked_units"] == list(MASKS)
         and files["sdk.json"] == SDK, "Wrong TIFF scope, SDK, or boot selection")
    words = boot["command_line"].split()
    need([word for word in words if word.startswith(R.TOKEN + "=")] ==
         [R.TOKEN + "=" + files["tiff.binding.json"]["sha256"]]
         and [word for word in words if word.startswith("cachy_asahi_glib_tiff=")] ==
         ["cachy_asahi_glib_tiff=" + selection["nonce"]]
         and not any(word.startswith(TOKEN + "=") for word in words), "Wrong independent TIFF boot selectors")
    seal = selection["sealed_candidate"]["record"]
    init = binding["initramfs"]
    need(seal["uuid"] == ROOT_UUID and seal["bytes"] == 16 << 30 and seal["sha256"] == R.SEALED
         and C.matches(selection["source_revision"], r"[0-9a-f]{40}")
         and set(init) == {"gid", "links", "mode", "mtime_ns", "pin", "uid"}
         and init["uid"] == init["gid"] == 0 and init["links"] == 1 and init["mode"] == 0o600
         and C.positive(init["mtime_ns"]) and init["pin"] == INITRAMFS, "Wrong frozen TIFF root or initramfs")
    return binding["nonce"]


def cmdline(selection, binding_data):
    return selection["boot"]["command_line"] + f" {TOKEN}={pin(binding_data)['sha256']}"


def run_context(selection, boot_id):
    need(C.matches(boot_id, r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"), "Missing TIFF guest boot ID")
    return {"nonce": selection["nonce"], "machine": "aarch64", "page_size": 16384, "boot_id": boot_id,
            "source_revision": selection["source_revision"], "sealed_root_sha256": R.SEALED}


def role_spec(role):
    need(role == "tiff", "Unknown TIFF role")
    return {"argv": ["/usr/bin/unshare", "--mount", "--net", "--propagation", "private", "--",
                     "/usr/bin/python3", "-I", "-B", "/inputs/" + SOURCE + "collector.py"],
            "binding": "tiff.binding.json", "stdout": "tiff.json"}


def profile(selection, role):
    result = role_spec(role)
    need(selection["collectors"][role] == result, "Selected TIFF collector launch differs")
    return result


def elf(data):
    need(64 <= len(data) <= 64 << 10 and data[:6] == b"\x7fELF\x02\x01"
         and data[16:18] == b"\x03\x00" and data[18:20] == b"\xb7\x00", "Expected a bounded AArch64 PIE witness")


def check_role(role, body, run, selection, packages):
    spec = profile(selection, role)
    row = canonical(body)
    files = selection["guest_inputs"]
    need(set(row) == {"status", "run", "lock", "binding", "sdk", "build", "weston", "viewer"}
         and row["status"] == "PASS" and row["run"] == run and row["lock"] == C.CANDIDATE
         and row["binding"] == files[spec["binding"]] and row["sdk"] == files["sdk.json"], "Wrong TIFF run envelope")
    build = row["build"]
    need(set(build) == {"compiler", "target", "version", "source", "flags", "links", "outputs", "elf"}
         and build["compiler"] == GCC and build["target"] == TARGET and build["version"] == VERSION
         and build["source"] == files[SOURCE + "tiff_x11.c"]
         and build["flags"] == FLAGS and build["links"] == LINK
         and len(build["outputs"]) == 2, "Wrong AArch64 witness build")
    raw = base64.b64decode(build["elf"], validate=True)
    elf(raw)
    need(build["outputs"] == [pin(raw)] * 2 and row["viewer"]["witness"] == pin(raw),
         "Witness bytes or two independent native build outputs differ")
    weston = row["weston"]
    need(set(weston) == {"pid", "exit", "group_absent_twice", "socket_removed", "mode", "archive", "loader_checks"}
         and C.positive(weston["pid"]) and weston["exit"] == 0 and weston["group_absent_twice"] is True
         and weston["socket_removed"] is True and weston["mode"] == "headless-gl-software"
         and weston["archive"] == files["weston-15.0.1-3-aarch64.pkg.tar.xz"]
         and weston["loader_checks"] == ["headless-backend", "kiosk-shell", "gl-renderer", "weston"]
         and weston["pid"] not in [entry["pid"] for entry in row["viewer"]["retired"].values()],
         "Signed Weston loader, private compositor or natural retirement differs")
    need(row["viewer"]["status"] == "PASS" and row["viewer"]["binding"] == row["binding"]
         and row["viewer"]["nonce"] == run["nonce"], "Vendor viewer is from a different boot selection")
    C.tiffgt(row["viewer"], run, packages)
    return row


def marker(run, binding_data, guest_data):
    return (f"{KIND} PASS {run['nonce']} {run['boot_id']} "
            f"{pin(binding_data)['sha256']} {pin(guest_data)['sha256']}").encode("ascii")
