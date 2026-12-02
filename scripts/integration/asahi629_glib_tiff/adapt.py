# SPDX-License-Identifier: MIT
"""Reuse the independently qualified service owner with exact TIFF-only substitutions."""

from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.with_name("asahi629_glib_desktop_matrix")
LANE = "scripts/integration/asahi629_glib_tiff/"
KIND = "ASAHI629_GLIB_VENDOR_TIFF_V1"
TOKEN = "cachy_asahi_glib_tiff"
UNIT = "asahi629-glib-vendor-tiff.service"
ENTRY = "asahi629-glib-vendor-tiff.py"
WESTON = "weston-15.0.1-3-aarch64.pkg.tar.xz"
PINS = {
    "service_guest.py": "c17692f2a2ac40dec82b39eaf3b5f2ada438525745b3774c3c60d97fb169bc76",
    "service_host.py": "085801a7d44f7b28b91fc3ded9980df8238d672fa7ec95cbee186ecbdc49a616",
    "service_actor.py": "55923378499e500713c7a947681274ff59d4bc9a150817567d9aadb47fa68f98",
    "service_owner_plan.py": "ac08c883b3dd36fefe8da40b447c5fc9ba2d9d517a04744ecd9858dff0141a66",
    "service_readback.py": "8ca199fc226c8ac3f9597fde12506d8cdc8cb7697f3d5ff60511ec22025546fa",
    "asahi629-glib-desktop-services.service": "4f342baff4169925f21a225ad052624b09e582688590cc4977c89001f42524ec",
}
SOURCES = frozenset(LANE + name for name in ("adapt.py", "host.py", "actor.py", "plan.py", "protocol.py",
                                             "readback.py", "collector.py", "runtime.py", "tiff_x11.c")) | {
    "scripts/integration/asahi629_glib_desktop_matrix/" + name
    for name in (*PINS, "checkpoint.py")
} | {
    "scripts/integration/arm16k_perl5423_vm/frozen/owned_process.py",
    "scripts/integration/arm16k_perl5423_vm/frozen/independent_readback.py",
    "scripts/integration/jbig_tiff_asahi629/alpm_capture.py",
    "scripts/integration/jbig_tiff_asahi629/inputs.py",
    "scripts/integration/qt612_r132_replacement/weston_fixture.py",
    "scripts/integration/qt612_vulkan_md4c_successor/arm16k_inputs.py",
    "scripts/integration/qt629_xwayland_probe/weston_fixture.py",
}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def exact(source, old, new):
    need(source.count(old) == 1, f"Expected one reviewed TIFF adaptation seam: {old}")
    return source.replace(old, new)


def rendered(name):
    raw = (BASE / name).read_bytes()
    need(sha256(raw).hexdigest() == PINS[name], f"Reviewed service source drift: {name}")
    source = raw.decode()
    source = source.replace("asahi629-glib-desktop-services.service", UNIT)
    source = source.replace("asahi629-desktop-services.py", ENTRY)
    source = source.replace("cachy_asahi_glib_desktop_services", TOKEN + "_selection")
    source = source.replace("service_owner_plan.py", "plan.py").replace("service_actor.py", "actor.py")
    source = source.replace("service_readback.py", "readback.py").replace("service_protocol.py", "protocol.py")
    if name == "service_host.py":
        return source.replace("org.cachy-asahi.asahi629-desktop.", "org.cachy-asahi.asahi629-vendor-tiff.")
    if name == "service_actor.py":
        return exact(source, "max_nodes=48, max_file_bytes=128 << 10", "max_nodes=64, max_file_bytes=2 << 20")
    if name == "service_guest.py":
        source = source.replace("ASAHI629_DESKTOP_SERVICES_V1", KIND)
        source = source.replace("cachy_asahi_glib_desktop", TOKEN)
        source = source.replace("scripts/integration/asahi629_glib_desktop_matrix/", LANE)
        source = exact(source, "len(files) == 10", "len(files) == 14")
        source = exact(source, "values()) <= 256 << 10", "values()) <= 2 << 20")
        source = exact(source, "read(INPUT / path, 128 << 10)",
                       f"read(INPUT / path, 2 << 20 if name == {WESTON!r} else 128 << 10)")
        source = exact(source, "PW_MAX_FILE = 1 << 20", "PW_MAX_FILE = 16 << 20")
        source = exact(source, "# The PipeWire collector can raise its soft limit for shared-memory files.",
                       "# The TIFF collector can raise its soft limit for XWayland shared-memory files.")
        return source.replace("PASS_SERVICE_COLLECTION", "PASS_VENDOR_TIFF_COLLECTION")
    if name == "service_owner_plan.py":
        source = source.replace("ASAHI629_GLIB_DESKTOP_HOST_UNISSUED_V1", "ASAHI629_GLIB_TIFF_HOST_UNISSUED_V1")
        source = source.replace("ROOT_ASAHI629_GLIB_DESKTOP_SLOT_V1", "ROOT_ASAHI629_GLIB_TIFF_SLOT_V1")
        source = source.replace("sole-local-networkmanager-pipewire", "sole-local-vendor-tiff")
        source = source.replace("asahi629-glib-desktop-", "asahi629-glib-vendor-tiff-")
        source = exact(source, 'LANE = "scripts/integration/asahi629_glib_desktop_matrix/"', f"LANE = {LANE!r}")
        start = source.index("SOURCE_FILES = ")
        end = source.index("REFERENCE_FILES = ", start)
        source = source[:start] + f"SOURCE_FILES = set({sorted(SOURCES)!r})\n" + source[end:]
        source = exact(source, 'inputs["entry"]["sha256"] == ENTRY_SHA', 'file_ref(inputs["entry"], 32 << 10)')
        source = exact(source, "file_ref(ref)[\"bytes\"], ref) for name, ref in expected.items()",
                       f"file_ref(ref, 2 << 20 if name == {WESTON!r} else 128 << 10)[\"bytes\"], ref) for name, ref in expected.items()")
        return source.replace("ASAHI629_GLIB_DESKTOP_SERVICE_ENTRY_UNISSUED_V1", "ASAHI629_GLIB_TIFF_ENTRY_UNISSUED_V1")
    if name == "service_readback.py":
        source = source.replace("ASAHI629_DESKTOP_STOPPED_OWNER_V1", "ASAHI629_TIFF_STOPPED_OWNER_V1")
        source = source.replace("PASS_SERVICE_COLLECTION", "PASS_VENDOR_TIFF_COLLECTION")
        source = source.replace("PASS_STOPPED_ASAHI629_GLIB_SERVICES_ONLY", "PASS_STOPPED_ASAHI629_GLIB_VENDOR_TIFF")
        return exact(source, '"vendor_tiffgt": "NOT RUN"', '"vendor_tiffgt": "PASS"')
    return exact(source, "selected desktop service evidence", "selected vendor TIFF evidence")


def run(name, scope):
    exec(compile(rendered(name), scope["__file__"], "exec"), scope)
