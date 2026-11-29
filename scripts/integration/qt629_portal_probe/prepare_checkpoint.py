# SPDX-License-Identifier: MIT
"""Render and seal an unissued Qt replacement ScreenCast profile."""

import argparse
import hashlib
import json
from pathlib import Path
from runpy import run_path


HERE = Path(__file__).resolve().parent
P = run_path(str(HERE / "preflight.py"))
C = run_path(str(HERE / "capsule.py"))
QT = "scripts/integration/qt612_r132_replacement/"
RETAINED = {
    "guest_entry.py": "1adc24b4c45982cdd7b74516bd1ae48b9d6c9d3e546fe23190c99824be013e7a",
    "launch.py": "37f8198b789edcd1905ff88c69c5fd198a550f05782c78ee837cda1dfd7a4265",
}
CAP = 128 << 10
need = P["need"]


def read(path, digest, cap=CAP):
    need(path.is_absolute() and path.resolve(strict=True) == path and path.is_file(), "Canonical selected input required")
    with path.open("rb") as stream:
        raw = stream.read(cap + 1)
    need(len(raw) <= cap and hashlib.sha256(raw).hexdigest() == digest, "Selected bytes differ: " + path.name)
    return raw


def once(body, before, after):
    need(body.count(before) == 1, "Exact retained ScreenCast source seam required")
    return body.replace(before, after, 1)


def guest(body):
    additions = "".join("    " + repr(name) + ",\n" for name in sorted(P["SOURCES"]))
    body = once(body, "\nSOURCES = frozenset({\n", "\nSOURCES = frozenset({\n" + additions)
    body = once(body, """    selected = DESKTOP_SOURCES & pins.keys()
    if selected and selected != DESKTOP_SOURCES:
""", """    optional = DESKTOP_SOURCES - SOURCES
    selected = optional & pins.keys()
    if selected and selected != optional:
""")
    return once(body, "    def desktop(phase):\n", '''    def desktop(phase):
        if phase == "replacement":
            leaf = "scripts/integration/qt629_portal_probe/preflight.py"
            portal = G.pinned_module(CODE / leaf, selected["code"][leaf])
            portal.guest(T, G, selected, CODE, nonce, phase)
''')


def launch(body):
    body = once(body, "\ndef legacy_actor():\n", '''
def portal_modules(packet, source):
    def load(name):
        leaf = "scripts/integration/qt629_portal_probe/" + name
        path = source / leaf
        raw, _ = C.read(path, CAP, packet["qt_source"][leaf])
        namespace = {"__name__": "qt629_selected_portal", "__file__": str(path)}
        exec(compile(raw, str(path), "exec"), namespace)
        return namespace

    portal, capsule = load("preflight.py"), load("capsule.py")
    choice = portal["profile"](packet, capsule)
    need(not H["GUEST_ENTRY"]["diagnostic_scope"](packet["qt_source"]), "Choose only the ScreenCast checkpoint")
    return portal, capsule, choice


def legacy_actor():
''')
    body = once(body, '''    desktop = H["GUEST_ENTRY"]["diagnostic_scope"](packet["qt_source"])
    binding = legacy["binding"]
''', '''    portal, capsule, choice = portal_modules(packet, Path("/src"))
    kernel = ACTOR_PATHS["transaction_kernel"]
    capsule["verify_inputs"](dict(kernel=kernel / "Image", config=kernel / "config",
                                  qemu=Path(capsule["QEMU"]), device_help=Path("/src") / portal["HELP"]))
    legacy_qemu = legacy["C"].qemu_argv

    def portal_qemu(*args):
        return portal["argv"](legacy_qemu(*args), choice, capsule)

    portal_control = SimpleNamespace(**(vars(legacy["C"]) | {"qemu_argv": portal_qemu}))
    desktop = True
    binding = legacy["binding"]
''')
    body = once(body, 'execute = adapted(base.rehearse, init_bytes=stage_pid1, copy_transport=packed, export=export, **reads)',
                'execute = adapted(base.rehearse, init_bytes=stage_pid1, copy_transport=packed, export=export, C=portal_control, **reads)')
    body = once(body, '''    packet, plan = prepared(authority, prep, stage, paths["source"])
    parity = parity_profile(packet)
''', '''    packet, plan = prepared(authority, prep, stage, paths["source"])
    portal, capsule, choice = portal_modules(packet, paths["source"])
    C.read(paths["source"] / portal["HELP"], CAP, choice["device_help"], collect=False)
    parity = parity_profile(packet)
''')
    body = once(body, '            exported = export_after_retirement(out, nonce, packet, stage, cid, state, absence, not host_pass, argv,',
                '            argv = portal["argv"](argv, choice, capsule)\n'
                '            exported = export_after_retirement(out, nonce, packet, stage, cid, state, absence, not host_pass, argv,')
    return once(body, '''            if host_pass:
                report["status"] = "PASS_QT629_OWNED_REPLACEMENT_AND_RESTORATION"
''', '''            if host_pass:
                section = "screencast" if choice["kind"] == portal["FULL_PROFILE"] else "screencast_preflight"
                report[section] = portal["stopped"](C, out, nonce, packet, inner, argv, exported)
                report["status"] = "PASS_QT629_OWNED_REPLACEMENT_AND_RESTORATION"
''')


def render(source, device_help, output):
    size, digest = C["PINS"]["device_help"]
    help_body = read(device_help, digest, size)
    need(len(help_body) == size, "Exact retained QEMU device-help size required")
    patches = {P["HELP"]: help_body}
    for name, edit in (("guest_entry.py", guest), ("launch.py", launch)):
        leaf = QT + name
        body = read(source / leaf, RETAINED[name])
        derived = edit(body.decode("utf-8")).encode("utf-8")
        compile(derived, leaf, "exec")
        patches[leaf] = derived
    output.mkdir(mode=0o700)
    for leaf, raw in patches.items():
        path = output / leaf
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
    return {"kind": P["PROFILE"], "authority": None, "execution": "NOT RUN",
            "files": {leaf: P["pin"](raw) for leaf, raw in patches.items()}}


def sealed_packet(packet, legacy_qemu, actor_out, *, full_request=False, low_memory=False):
    need(type(full_request) is bool, "Expected an explicit ScreenCast selection")
    need(type(low_memory) is bool and (not low_memory or full_request),
         "The low-memory selection requires a full ScreenCast request")
    need(packet["kind"] == "QT629_CONTROLLER_PREPARATION_UNISSUED_V1" and packet["authority"] is None
         and packet["preparation"] == "GUEST_FRAGMENT_STAGED" and packet["pending"] == []
         and packet["execution"] == "NOT RUN" and "screencast" not in packet
         and packet["retained"]["actor_image"] == C["ACTOR_IMAGE"],
         "Expected complete fresh unissued Qt parity preparation")
    nonce, stage = packet["nonce"], packet["staged"]
    part = f"{int(nonce[:8], 16) or 1:08x}-01"
    base = legacy_qemu(actor_out, nonce, part, stage["plan"]["sha256"], stage["worker"]["sha256"])
    size, digest = C["PINS"]["device_help"]
    kind = P["FULL_PROFILE"] if full_request else P["PROFILE"]
    choice = {"kind": kind, "nonce": nonce, "base_argv_sha256": C["argv_digest"](base),
              "device_help": {"bytes": size, "sha256": digest}}
    if low_memory:
        choice["resource_profile"] = P["LOW_MEMORY_PROFILE"]
    new = packet | {"screencast": choice}
    P["profile"](new, C)
    P["argv"](base, choice, C)
    return new


def seal(source, preparation, digest, *, full_request=False, low_memory=False):
    owner = run_path(str(source / QT / "controller.py"))
    raw = read(preparation, digest)
    packet = owner["C"].json_body(raw, canonical=True)
    need(owner["source_selection"](source) == packet["qt_source"], "ScreenCast requires the reviewed shadow source closure")
    size, help_digest = C["PINS"]["device_help"]
    need(len(read(source / P["HELP"], help_digest, size)) == size, "Exact shadow actor help bytes required")
    retained = Path(packet["originals"]["owned_terminal"]["path"]).parent
    legacy, _, _ = owner["retained_controller"](retained)
    selected = sealed_packet(packet, legacy["C"].qemu_argv, Path("/out/qt629"),
                             full_request=full_request, low_memory=low_memory)
    name = "screencast-full-request" if full_request else "screencast-preflight"
    path = preparation.with_name(name + ".UNISSUED.json")
    result = owner["put"](path, owner["C"].wire(selected))
    return {"authority": None, "execution": "NOT RUN", "nonce": selected["nonce"], "path": str(path), **result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    r = commands.add_parser("render")
    r.add_argument("--source", required=True, type=Path)
    r.add_argument("--device-help", required=True, type=Path)
    r.add_argument("--output", required=True, type=Path)
    s = commands.add_parser("seal")
    s.add_argument("--source", required=True, type=Path)
    s.add_argument("--preparation", required=True, type=Path)
    s.add_argument("--preparation-sha256", required=True)
    s.add_argument("--full-request", action="store_true", help="Select the full private portal lifecycle")
    s.add_argument("--low-memory", action="store_true", help="Select 3072 MiB and scratch-only direct I/O")
    args = parser.parse_args()
    try:
        receipt = (render(args.source, args.device_help, args.output) if args.command == "render"
                   else seal(args.source, args.preparation, args.preparation_sha256,
                             full_request=args.full_request, low_memory=args.low_memory))
    except (OSError, TypeError, KeyError, ValueError) as error:
        parser.exit(1, f"ScreenCast preparation refused: {error}\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
