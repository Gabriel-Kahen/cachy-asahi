# SPDX-License-Identifier: MIT
"""Join a signed GTK/GIO TIFF display with stopped compositor pixel evidence."""

import base64
import hashlib
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace
from uuid import UUID

HERE = Path(__file__).resolve().parent
T = SimpleNamespace(**run_path(str(HERE.with_name("asahi629_glib_tiff") / "protocol.py")))
F = SimpleNamespace(**run_path(str(HERE / "frame.py")))
R, C, need, pin, encode, canonical = T.R, T.C, T.need, T.pin, T.encode, T.canonical
KIND = "ASAHI629_GLIB_VENDOR_GTK_V1"
SELECTION = "ASAHI629_GLIB_GTK_SELECTION_UNISSUED_V1"
BINDING_KIND = "ASAHI629_GLIB_GTK_DISPLAY_BINDING_V1"
TOKEN = "cachy_asahi_glib_gtk_selection"
ROLE_TOKEN = "cachy_asahi_glib_gtk_binding"
SOURCE = "source/scripts/integration/asahi629_glib_gtk/"
INPUT_BYTES, RESULT_BYTES, ROOT_UUID, MASKS, MAX_RESULT = (
    T.INPUT_BYTES, T.RESULT_BYTES, T.ROOT_UUID, T.MASKS, T.MAX_RESULT
)
ROLE_NAMES = ("gtk",)
RESULT_DATA = ("before.lock", "after.lock", "before-platform.json", "after-platform.json", "gtk.json")
RESULT_FILES = frozenset((*RESULT_DATA, "guest.json"))
GTK = "4.24.1"
GIO = "2.90.1"
GTK_FILE = "usr/lib/libgtk-4.so.1.2400.1"
GIO_FILE = "usr/lib/libgio-2.0.so.0.9000.1"
TOOLS = {
    GTK_FILE: {"bytes": 14797720, "sha256": "323903a925a86d2a21b51eb0484e94efeca57a7f819cba9a0f82b63fea7167b5"},
    GIO_FILE: {"bytes": 2428456, "sha256": "938879938717b7c9f30743aa2845e735945062fc8c74f14f806012f54552ae6e"},
}
SDK = {"bytes": 57138, "sha256": "3aae3ce3212d7f3b713ff18bbf07b358b5587dd38d42276c93b9f5c7bf759c54"}
SHOOTER = {"bytes": 68168, "sha256": "ff67121c2b27630e848d63c3b697a71f9440fa3aefc939a75d6e538548797aee"}
READY = b"READY wayland 384 288 1\n"
FLAGS = [flag.replace("asahi629-vendor-tiff", "asahi629-vendor-gtk") for flag in T.FLAGS]


def media_uuid(nonce, role):
    return str(UUID(bytes=hashlib.sha256(f"{KIND}:{nonce}:{role}".encode()).digest()[:16]))


def role_spec(role):
    need(role == "gtk", "Unknown GTK role")
    spec = T.role_spec("tiff")
    return {"argv": spec["argv"][:-1] + ["/inputs/" + SOURCE + "collector.py"],
            "binding": "gtk.binding.json", "stdout": "gtk.json"}


def profile(selection, role):
    spec = role_spec(role)
    need(selection["collectors"][role] == spec, "Unexpected GTK collector")
    return spec


def role_binding(data, words, selection):
    row = canonical(data)
    nonce = selection["nonce"]
    files = selection["guest_inputs"]
    need(row == {"kind": BINDING_KIND, "nonce": nonce, "sealed_root_sha256": R.SEALED,
                 "candidate_lock": C.CANDIDATE, "fixture": pin(C.tiff(nonce)), "tools": TOOLS,
                 "witness_source": files[SOURCE + "gtk_tiff.c"], "sdk": SDK}
         and pin(data) == files["gtk.binding.json"]
         and [word for word in words if word.startswith(ROLE_TOKEN + "=")] == [ROLE_TOKEN + "=" + pin(data)["sha256"]],
         "Wrong boot runtime, signed libraries or selected GTK TIFF input")
    return row


def selected(binding, selection, selection_data):
    need(set(binding) == {"kind", "nonce", "selection", "entry", "protocol", "initramfs"}
         and binding["kind"] == KIND and binding["nonce"] == selection["nonce"]
         and binding["selection"] == pin(selection_data)
         and all(C.executable_pin(binding[key]) for key in ("entry", "protocol", "selection"))
         and C.matches(selection["nonce"], r"[0-9a-f]{32}"), "Wrong GTK entry binding")
    boot, files = selection["boot"], selection["guest_inputs"]
    need(selection["kind"] == SELECTION and selection["scope"] == selection["launch_order"] == list(ROLE_NAMES)
         and selection["collectors"] == {"gtk": role_spec("gtk")}
         and selection["installed_inventory"] == C.CANDIDATE and selection["protected_platform"] == C.PLATFORM
         and selection["protected_entries"] == 362 and selection["authority"] is None
         and selection["execution"] == "NOT RUN" and selection["composition_approval"] == "UNAPPROVED"
         and boot["network"] == "none" and boot["input_mount"] == "/inputs" and boot["input_access"] == "read-only"
         and boot["required_masked_units"] == list(MASKS) and files["sdk.json"] == SDK, "Wrong GTK or protected scope")
    words = boot["command_line"].split()
    need([word for word in words if word.startswith(ROLE_TOKEN + "=")] ==
         [ROLE_TOKEN + "=" + files["gtk.binding.json"]["sha256"]]
         and [word for word in words if word.startswith("cachy_asahi_glib_gtk=")] ==
         ["cachy_asahi_glib_gtk=" + selection["nonce"]]
         and not any(word.startswith(TOKEN + "=") for word in words), "Wrong distinct GTK boot selectors")
    seal = selection["sealed_candidate"]["record"]
    init = binding["initramfs"]
    need(seal["uuid"] == ROOT_UUID and seal["bytes"] == 16 << 30 and seal["sha256"] == R.SEALED
         and C.matches(selection["source_revision"], r"[0-9a-f]{40}")
         and set(init) == {"gid", "links", "mode", "mtime_ns", "pin", "uid"}
         and init["uid"] == init["gid"] == 0 and init["links"] == 1 and init["mode"] == 0o600
         and C.positive(init["mtime_ns"]) and init["pin"] == T.INITRAMFS, "Wrong frozen GTK root or initramfs")
    return binding["nonce"]


def cmdline(selection, binding):
    return selection["boot"]["command_line"] + f" {TOKEN}={pin(binding)['sha256']}"


def run_context(selection, boot_id):
    return T.run_context(selection, boot_id)


def marker(run, binding, guest):
    return (f"{KIND} PASS {run['nonce']} {run['boot_id']} "
            f"{pin(binding)['sha256']} {pin(guest)['sha256']}").encode("ascii")


def expected_pixels(nonce):
    return [[3 * x, 3 * y, r, g, b] for x, y, r, g, b in C.tiff_samples(nonce)]


def check_role(role, body, run, selection, packages):
    spec = profile(selection, role)
    row, files = canonical(body), selection["guest_inputs"]
    need(set(row) == {"status", "run", "lock", "binding", "sdk", "build", "display"}
         and row["status"] == "PASS" and row["run"] == run and row["lock"] == C.CANDIDATE
         and row["binding"] == files[spec["binding"]] and row["sdk"] == SDK
         and packages["gtk4"] == "1:4.24.1-1" and packages["glib2"] == "2.90.1-1",
         "Wrong exact GTK run envelope")
    build = row["build"]
    need(set(build) == {"compiler", "target", "version", "sdk_versions", "source", "flags", "outputs", "elf"}
         and build["compiler"] == T.GCC and build["target"] == T.TARGET and build["version"] == T.VERSION
         and build["sdk_versions"] == [GTK, GIO] and build["flags"] == FLAGS
         and build["source"] == files[SOURCE + "gtk_tiff.c"], "Wrong GTK SDK or two witness builds")
    raw = base64.b64decode(build["elf"], validate=True)
    T.elf(raw)
    need(build["outputs"] == [pin(raw)] * 2, "GTK consumer builds differ")
    display = row["display"]
    need(set(display) == {"backend", "width", "height", "scale", "uid", "gid", "fixture", "capture",
                          "capture_tool", "archive", "socket_identity", "socket_removed", "retired"}
         and (display["backend"], display["width"], display["height"], display["scale"]) == ("wayland", 384, 288, 1)
         and display["uid"] == display["gid"] == 65534
         and display["fixture"] == pin(C.tiff(run["nonce"])) and display["capture_tool"] == SHOOTER
         and display["archive"] == files["weston-15.0.1-3-aarch64.pkg.tar.xz"]
         and len(display["socket_identity"]) == 2 and all(C.positive(n) for n in display["socket_identity"])
         and display["socket_removed"] is True, "Wrong mapped GTK window or signed separate compositor")
    C.retired(display["retired"], {"gtk": {0}, "weston": {0}})
    capture = display["capture"]
    pixels = base64.b64decode(capture["png"], validate=True)
    need(set(capture) == {"pin", "png", "samples"} and pin(pixels) == capture["pin"]
         and F.samples(pixels) == capture["samples"] == expected_pixels(run["nonce"]), "GTK frame pixels differ")
    return row
