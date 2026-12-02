# SPDX-License-Identifier: MIT
"""Bind the reviewed TIFF owner implementation to the distinct GTK actor scope."""

from hashlib import sha256
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
TIFF = HERE.with_name("asahi629_glib_tiff")
LANE = "scripts/integration/asahi629_glib_gtk/"
KIND = "ASAHI629_GLIB_VENDOR_GTK_V1"
TOKEN = "cachy_asahi_glib_gtk"
UNIT = "asahi629-glib-vendor-gtk.service"
ENTRY = "asahi629-glib-vendor-gtk.py"
PINS = {
    "adapt.py": "859e0d8a00f72a967f65f250918c296e4abfe8b82c19ae232d0f338dc634bea0",
    "stage.py": "191ccdae70e523a10df7764cdfe622b8e42bf8d5c067d269ec1aa0e6a7c37351",
}


def pinned(name):
    data = (TIFF / name).read_bytes()
    if sha256(data).hexdigest() != PINS[name]:
        raise ValueError(f"Reviewed TIFF source drift: {name}")
    return data.decode()


pinned("adapt.py")
T = SimpleNamespace(**run_path(str(TIFF / "adapt.py")))
WESTON = T.WESTON
GUEST_SOURCES = {
    LANE + name for name in ("collector.py", "frame.py", "gtk_tiff.c", "weston_fixture.py")
} | {
    T.LANE + name for name in ("collector.py", "protocol.py", "runtime.py")
} | {
    "scripts/integration/asahi629_glib_desktop_matrix/checkpoint.py",
    "scripts/integration/qt612_r132_replacement/weston_fixture.py",
    "scripts/integration/qt612_vulkan_md4c_successor/arm16k_inputs.py",
}
SOURCES = GUEST_SOURCES | {
    LANE + name for name in ("adapt.py", "host.py", "actor.py", "plan.py", "protocol.py", "readback.py", "stage.py")
} | {T.LANE + name for name in PINS} | {name for name in T.SOURCES if not name.startswith(T.LANE)}


def substitute_scope(source):
    for previous, successor in (
        ("asahi629-glib-vendor-tiff", "asahi629-glib-vendor-gtk"), ("asahi629-vendor-tiff", "asahi629-vendor-gtk"),
        ("sole-local-vendor-tiff", "sole-local-vendor-gtk"), ("cachy_asahi_glib_tiff", TOKEN),
        ("ASAHI629_GLIB_VENDOR_TIFF", "ASAHI629_GLIB_VENDOR_GTK"), ("ASAHI629_GLIB_TIFF", "ASAHI629_GLIB_GTK"),
        ("ASAHI629_TIFF_STOPPED_OWNER", "ASAHI629_GTK_STOPPED_OWNER"), ("PASS_VENDOR_TIFF_COLLECTION", "PASS_VENDOR_GTK_COLLECTION"),
        ("selected vendor TIFF evidence", "selected vendor GTK evidence"),
    ):
        source = source.replace(previous, successor)
    return source


def scope_lines(source, name, next_name, replacement):
    start, end = source.index(name + " = "), source.index(next_name + " = ")
    return source[:start] + f"{name} = set({sorted(replacement)!r})\n" + source[end:]


def rendered(name):
    if name == "stage.py":
        source = substitute_scope(pinned(name))
        start, end = source.index("GUEST_SOURCES = "), source.index("\n\ndef checkout()")
        source = source[:start] + f"GUEST_SOURCES = set({sorted(GUEST_SOURCES)!r})\n" + source[end:]
        source = T.exact(source, 'REPO / "scripts/integration/qt629_xwayland_probe/weston_fixture.py"',
                         'HERE / "weston_fixture.py"')
        return (source.replace("tiff.binding.json", "gtk.binding.json").replace("tiff_x11.c", "gtk_tiff.c")
                .replace("P.R.BINDING_KIND", "P.BINDING_KIND").replace("P.R.TOOLS", "P.TOOLS")
                .replace("P.R.TOKEN", "P.ROLE_TOKEN").replace("TIFF source", "GTK source").replace("TIFF owner", "GTK owner"))
    source = substitute_scope(T.rendered(name))
    if name == "service_owner_plan.py":
        return scope_lines(source.replace(T.LANE, LANE), "SOURCE_FILES", "REFERENCE_FILES", SOURCES)
    if name == "service_guest.py":
        source = source.replace(T.LANE, LANE)
        return T.exact(source, "len(files) == 14", "len(files) == 17")
    if name == "service_readback.py":
        return T.exact(source, '"vendor_tiffgt": "PASS"', '"vendor_tiffgt": "NOT RUN"')
    return source


def run(name, scope):
    exec(compile(rendered(name), scope["__file__"], "exec"), scope)
