# SPDX-License-Identifier: MIT
"""Project the reviewed portal sources onto the candidate GLib guest profile."""

import hashlib
from pathlib import Path

CANDIDATE = "2.90.1-1"
LEGACY = "2.88.3-1"
KIND = "asahi629-glib290-wayland-screen-v2"
SCREENCAST_KIND = "asahi629-glib290-screencast-only-v1"
NATIVE_KIND = "asahi629-glib290-native-wayland-only-v1"
STATUS = "PASS_CANDIDATE_GLIB_SCREENCAST"
NATIVE_STATUS = "PASS_CANDIDATE_GLIB_NATIVE_WAYLAND_ONLY"
NATIVE_GUEST = "ASAHI629_CANDIDATE_GLIB_NATIVE_WAYLAND_ONLY_GUEST_V1"
COMBINED = "combined"
SCREENCAST_ONLY = "screencast-only"
NATIVE_ONLY = "native-only"
PROFILES = (COMBINED, SCREENCAST_ONLY, NATIVE_ONLY)
LANE = "scripts/integration/asahi629_glib_portal/"
PORTAL = "scripts/integration/qt629_portal_probe/"
FUSE = "scripts/integration/qt629_portal_fuse_probe/"
MATRIX = "scripts/integration/qt629_provider_matrix/frozen/"
AT_SPI = "scripts/integration/qt629_atspi_probe/run.py"
PROTOCOL = "/usr/share/wayland-protocols/stable/xdg-shell/xdg-shell.xml"
PROTOCOL_PIN = {"bytes": 63846, "sha256": "7ba7f9c8473deee674cb1f154a18abd0bb0cc072604fc055b0c15e459fc4c7df"}
SDK_EXTENSION = {"wayland": "1.26.0-1", "wayland-protocols": "1.49-1"}
LOCAL_PACMAN = '"/usr/bin/pacman", "--config", "/dev/null", '
DONORS = {
    MATRIX + "session.py": "2ce6a2d360802d92a9c0e20728c27b13c0ee30eed62aebde1bfde1634735b9f0",
    PORTAL + "preflight.py": "3916d129c6d2a123c48d0c035532fee549a9b1623f5ebd185e942e44dd165074",
    PORTAL + "handoff.py": "d1cd4c3da38766b50964e489033a410b8c96fea9c9d32ee44b86a15d6dec87b7",
    PORTAL + "picker_atspi.c": "e7e1660a1cbf34ef94c28dc4ec4d557f1c28ba79f8d4730f4a57a7877426a776",
    FUSE + "screencast_receipt.py": "94d170f2d58d4638b04b5b16229aa187f2f95541afc0682cdd7571e57419bb8a",
    FUSE + "screencast_supervisor.py": "689e3f70835c0a9f7d782271c0f59b6d0e7839b4e991edaec3a78ead27ac6ca0",
    FUSE + "frozen/atspi.py": "5900ac2eaa7485c90172af8217d55d50547fea6d9b7ad10872d7e2ac5b52ce32",
}
BASE = {
    *(FUSE + leaf for leaf in ("capsule.py", "commission.py", "lifetime.py", "probe.py",
                              "receipt.py", "screencast_capsule.py")),
    *(PORTAL + leaf for leaf in ("capsule.py", "devices.py", "screencast.c")),
    "scripts/virtual/common.py", "scripts/virtual/gbm_probe.c",
    LANE + "diagnostics.py",
}
SURFACE = {LANE + "surface.c", LANE + "surface_session.py"}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def once(body, old, new):
    if body.count(old) != 1:
        raise ValueError("Unexpected source projection seam: " + old[:96])
    return body.replace(old, new, 1)


def sdk(body, combined):
    # This selected row is part of both historical SDK and report checks.
    packages = "" if not combined else "    " + ", ".join(f'"{key}": "{version}"' for key, version in SDK_EXTENSION.items()) + ",\n"
    return once(body, f'"glib2": "{LEGACY}",\n}}', f'"glib2": "{CANDIDATE}",\n{packages}}}')


def project(root, profile=COMBINED):
    if profile not in PROFILES:
        raise ValueError("Unknown candidate portal profile")
    if profile == NATIVE_ONLY:
        return native_profile(project(root, COMBINED), root)
    combined = profile == COMBINED
    kind = KIND if combined else SCREENCAST_KIND
    donors = {}
    for path, expected in DONORS.items():
        data = (root / path).read_bytes()
        if pin(data)["sha256"] != expected:
            raise ValueError("Exact reviewed donor source differs: " + path)
        donors[path] = data
    files = BASE | SURFACE if combined else BASE
    output = {leaf: (root / leaf).read_bytes() for leaf in files}
    picker = donors[PORTAL + "picker_atspi.c"].decode()
    picker = once(picker, "    if (!picker) {\n        atspi_exit();",
                  '    if (!picker) {\n        fprintf(stderr, "ASAHI629_PICKER_PENDING %u registered=0 apps=%d\\n", (guint)pid, count);\n'
                  '        atspi_exit();')
    previous = '''    if (!seen.window || !seen.screen || !seen.restore ||
        !has_state(seen.window, ATSPI_STATE_ACTIVE) || !has_state(seen.screen, ATSPI_STATE_SHOWING)) {
'''
    observed = '''    gboolean found = seen.window && seen.screen && seen.restore;
    int active = found ? has_state(seen.window, ATSPI_STATE_ACTIVE) : -1;
    int showing = active == 1 ? has_state(seen.screen, ATSPI_STATE_SHOWING) : -1;
    if (!found || active != 1 || showing != 1) {
        fprintf(stderr, "ASAHI629_PICKER_PENDING %u registered=1 window=%d screen=%d restore=%d active=%d showing=%d\\n",
                (guint)pid, !!seen.window, !!seen.screen, !!seen.restore, active, showing);
'''
    output[PORTAL + "picker_atspi.c"] = once(picker, previous, observed).encode()
    atspi = donors[FUSE + "frozen/atspi.py"].decode()
    atspi = once(atspi, 'output=subprocess.DEVNULL, cleanup=None):',
                 'output=subprocess.DEVNULL, cleanup=None, error_output=None):')
    atspi = once(atspi, 'stdout=output, stderr=output, start_new_session=True)',
                 'stdout=output, stderr=output if error_output is None else error_output, start_new_session=True)')
    output[AT_SPI] = atspi.encode()
    surface_py = 'SimpleNamespace(**run_path(str(Path(__file__).resolve().parents[1] / "asahi629_glib_portal/surface_session.py")))'
    diag_py = surface_py.replace("surface_session.py", "diagnostics.py")
    session = donors[MATRIX + "session.py"].decode()
    session = once(session, f'"glib2": "{LEGACY}"', f'"glib2": "{CANDIDATE}"')
    for operation in ('"-Q"', '"-Qoq"'):
        session = once(session, '"/usr/bin/pacman", ' + operation, LOCAL_PACMAN + operation)
    imported_surface = "\nSURFACE = " + surface_py if combined else ""
    session = once(session, "USER = ATSPI.USER", f"USER = ATSPI.USER{imported_surface}\nDIAGNOSTICS = {diag_py}")
    witness_roles = '"witness", "observer", "gbm_probe", "surface"' if combined else '"witness", "observer", "gbm_probe"'
    session = once(session, '    for role in ("witness", "observer", "gbm_probe"):',
                   '    need(shared and args.qt_version == "6.12.0-3", "Expected the vendor candidate session")\n'
                   f'    for role in ({witness_roles}):')
    old_launch = '''        backend = start("backend", ["/usr/lib/xdg-desktop-portal-hyprland"], cleanup=cleanup)
        await_name("Hyprland backend", BACKEND, backend)
        if shared:
            before, services = documents_readiness(args, shared, address)
        portal = start("portal", ["/usr/lib/xdg-desktop-portal"])
        await_name("portal frontend", PORTAL, portal)
        ATSPI.wait(lambda: monitor_supported(address, env), (portal, backend), 8, "ScreenCast interface")
        witness = start("witness", [str(args.witness), request, str(portal.pid), str(args.width), str(args.height)],
                        output=subprocess.PIPE)
'''
    traced_launch = '''        backend = trace.launched("backend", start("backend", ["/usr/lib/xdg-desktop-portal-hyprland"],
            output=trace.stream("backend"), cleanup=cleanup))
        trace.phase = "Hyprland backend D-Bus ownership"
        await_name("Hyprland backend", BACKEND, backend)
        trace.mark("backend_owned")
        trace.phase = "shared Documents before ScreenCast"
        if shared:
            before, services = documents_readiness(args, shared, address)
        trace.phase = "backend ScreenCast reply before native surface"
        trace.probe_backend(ATSPI, address, env, cleanup, "before_surface")
        portal = trace.launched("frontend", start("portal", ["/usr/lib/xdg-desktop-portal", "--verbose"],
            output=trace.stream("frontend")))
        trace.phase = "portal frontend D-Bus ownership"
        await_name("portal frontend", PORTAL, portal)
        trace.mark("frontend_owned")
        trace.phase = "portal ScreenCast interface"
        ATSPI.wait(lambda: monitor_supported(address, env), (portal, backend), 8, "ScreenCast interface")
        trace.mark("frontend_interface")
'''
    if combined:
        traced_launch += '''        trace.phase = "native Wayland mapping and frame"
        surface = stack.enter_context(SURFACE.owned_surface(
            ATSPI, args.surface, request, env, runtime, compositor, cleanup))
        trace.note("wayland_frame", surface["frame_transcript"].encode("ascii"))
        trace.mark("wayland_frame")
        trace.phase = "backend ScreenCast reply after native frame"
        trace.probe_backend(ATSPI, address, env, cleanup, "after_surface")
'''
    traced_launch += '''        trace.phase = "portal client, picker and frame"
        witness = trace.launched("client", start("witness",
            [str(args.witness), request, str(portal.pid), str(args.width), str(args.height)],
            output=trace.stream("client_stdout"), error_output=trace.stream("client_stderr")))
'''
    session = once(session, old_launch, traced_launch)
    session = once(session, '        runtime = shared.runtime if shared else Path(work)',
                   '        trace = stack.enter_context(DIAGNOSTICS.capture(request))\n'
                   '        runtime = shared.runtime if shared else Path(work)')
    session = once(session, '''        compositor = stack.enter_context(compositor_grace(
            ATSPI.owned(["/usr/bin/Hyprland", "--config", str(hypr)], env, retired, "compositor")
        ))''', '''        compositor = trace.launched("compositor", stack.enter_context(compositor_grace(
            ATSPI.owned(["/usr/bin/Hyprland", "--config", str(hypr)], env, retired, "compositor",
                        output=trace.stream("compositor"))
        )))''')
    session = once(session, '            ATSPI.wait(lambda: bus_owner(address, name, process, env, role + " owner lookup"),\n'
                   '                       (*local_bus, process), 8, role)',
                   '            def sample():\n'
                   '                reply = bus_owner(address, name, process, env, role + " owner lookup")\n'
                   '                trace.owner(name, process, reply)\n'
                   '                return reply\n'
                   '            ATSPI.wait(sample, (*local_bus, process), 8, role)')
    session = once(session, '            stdout, stderr = witness.communicate(timeout=38)',
                   '            witness.wait(timeout=38)\n'
                   '        stdout, stderr = trace.body("client_stdout"), trace.body("client_stderr")')
    session = once(session, '        captured = frame(stdout, request, portal.pid, args.width, args.height)',
                   '        captured = frame(stdout, request, portal.pid, args.width, args.height)\n'
                   '        trace.phase = "portal close and owner retirement"')
    session = once(session, 'def picker_step(args, env, backend, witness, identity, label, action, state):',
                   'def picker_step(args, env, backend, witness, identity, label, action, state, trace):')
    session = once(session, '        need(find_picker(backend.pid) == identity, "The selected picker changed")',
                   '        selected = find_picker(backend.pid)\n'
                   '        if selected != identity:\n'
                   '            trace.changed_picker(identity, selected)\n'
                   '        need(selected == identity, "The selected picker changed")')
    session = once(session, '        if result.returncode == 75 and not result.stdout:',
                   '        trace.picker(action, state, result, identity)\n        if result.returncode == 75 and not result.stdout:')
    session = once(session, 'picker_step(args, env, backend, witness, identity, label, action, state)\n',
                   'picker_step(args, env, backend, witness, identity, label, action, state, trace)\n')
    if combined:
        session = once(session, '    result = {"status": "PASS", "nonce": request,',
                       '    result = {"status": "PASS", "nonce": request, "surface": surface,')
        session = once(session, '"observer-sha256", "gbm-probe-sha256")',
                       '"observer-sha256", "gbm-probe-sha256", "surface-sha256")')
        session = once(session, '"observer", "gbm-probe"):', '"observer", "gbm-probe", "surface"):')
    output[PORTAL + "session.py"] = session.encode()

    preflight = sdk(donors[PORTAL + "preflight.py"].decode(), combined)
    preflight = once(preflight, '"/usr/bin/pacman", "-Q"', LOCAL_PACMAN + '"-Q"')
    stage_sources = (LANE + "surface_session.py", LANE + "diagnostics.py") if combined else (LANE + "diagnostics.py",)
    source_row = '"scripts/virtual/common.py", "scripts/integration/qt629_atspi_probe/run.py",'
    preflight = once(preflight, source_row, source_row + "\n    " + ", ".join(map(repr, stage_sources)) + ",")
    if combined:
        preflight = once(preflight, '\n}\nSOURCES = frozenset', '\n    "surface": (' + repr(LANE + "surface.c")
                         + ', ("wayland-client",)),\n}\nSOURCES = frozenset')
        preflight = once(preflight, '    result = {}\n    for name, (source, libraries) in WITNESSES.items():',
                     f'    xml = {PROTOCOL!r}\n'
                     f'    with (TARGET / xml[1:]).open("rb") as stream:\n'
                     f'        need(pin(stream.read({PROTOCOL_PIN["bytes"] + 1})) == {PROTOCOL_PIN!r},'
                     ' "Installed xdg-shell protocol bytes differ")\n'
                     '    generated = relative + "/build/"\n'
                     '    for kind, target in (("client-header", "xdg-shell-client.h"), ("private-code", "xdg-shell.c")):\n'
                     '        command(["/usr/bin/wayland-scanner", kind, xml, generated + target], 12)\n'
                     '    result = {}\n    for name, (source, libraries) in WITNESSES.items():')
        preflight = once(preflight, '        work = build_dir / name\n        command(',
                     '        work = build_dir / name\n        if name == "surface":\n'
                     '            flags.extend(("-I" + generated, generated + "xdg-shell.c"))\n        command(')
    output[PORTAL + "preflight.py"] = preflight.encode()

    handoff = donors[PORTAL + "handoff.py"].decode()
    if combined:
        handoff = once(handoff, '("witness", "screencast"), ("observer", "picker-atspi")):',
                       '("witness", "screencast"), ("observer", "picker-atspi"), ("surface", "surface")):')
    output[PORTAL + "handoff.py"] = handoff.encode()

    receipt = sdk(donors[FUSE + "screencast_receipt.py"].decode(), combined)
    receipt = once(receipt, 'KIND = "qt629-r132-screencast-fuse-v1"', f'KIND = "{kind}"')
    receipt = once(receipt, 'STATUS = "PASS_SCREENCAST_FUSE_COMMISSIONING"', f'STATUS = "{STATUS}"')
    receipt = once(receipt, f'"glib2": "{LEGACY}",', f'"glib2": "{CANDIDATE}",')
    if combined:
        receipt = once(receipt, "import json\nimport re", "import json\nfrom pathlib import Path\nimport re\n"
                       "from runpy import run_path\nfrom types import SimpleNamespace\n\n" + "SURFACE = " + surface_py)
        receipt = once(receipt, '{"gbm-probe", "picker-atspi", "screencast"}',
                   '{"gbm-probe", "picker-atspi", "screencast", "surface"}')
        receipt = once(receipt, '"physical_m2 documents transcript", "session"', '"physical_m2 documents transcript surface", "session"')
        receipt = once(receipt, '    frame_receipt(service["frame"]',
                   '    surface = SURFACE.validate(service["surface"], nonce, process_rows["compositor"]["pid"])\n'
                   '    need(surface["client_pid"] not in children, "distinct Wayland surface lifetime")\n'
                   '    frame_receipt(service["frame"]')
    output[FUSE + "screencast_receipt.py"] = receipt.encode()

    supervisor = donors[FUSE + "screencast_supervisor.py"].decode()
    supervisor = once(supervisor, 'T = DOC.TARGET', f'DIAGNOSTICS = {diag_py}\nT = DOC.TARGET')
    supervisor = once(supervisor, '\n        need(done.returncode == 0,',
                      '\n        diagnostic_free = DIAGNOSTICS.forward(done.stderr, nonce)\n'
                      '        need(done.returncode == 0,')
    supervisor = once(supervisor, 'done.stderr[:768]', 'diagnostic_free[:768]')
    supervisor = once(supervisor, 'return dict(kind=CAPSULE.KIND, status="PASS_SCREENCAST_FUSE_COMMISSIONING", nonce=nonce,',
                      f'return dict(kind="{kind}", status="{STATUS}", nonce=nonce,')
    output[FUSE + "screencast_supervisor.py"] = supervisor.encode()
    for leaf, body in output.items():
        if leaf.endswith(".py"):
            compile(body, leaf, "exec", dont_inherit=True)
    return output


def native_profile(output, root):
    session_leaf = PORTAL + "session.py"
    session = output[session_leaf].decode()
    start = session.index('        backend = trace.launched("backend",')
    end = session.index("\n\ndef main():", start)
    native_session = '''        trace.phase = "native Wayland mapping and frame"
        before, shared_roles = documents_readiness(args, shared, address)
        surface = stack.enter_context(SURFACE.owned_surface(
            ATSPI, args.surface, request, env, runtime, compositor, cleanup))
        trace.note("wayland_frame", surface["frame_transcript"].encode("ascii"))
        trace.mark("wayland_frame")
        ATSPI.peer(pw_socket, pipewire.pid)
        after, final_roles = documents_readiness(args, shared, address)
        need((after, final_roles) == (before, shared_roles), "Shared Documents changed during native mapping")
        trace.phase = "native observation sync and owner retirement"
        result = {"status": "PASS", "nonce": request, "packages": packages, "connector": connector,
                "monitor_label": label, "allocator": allocator, "surface": surface, "retired": retired,
                "physical_m2": "NOT RUN", "documents": {"before": before, "after": after,
                    "bus_pid": shared.bus_pid, "permission_store_pid": shared.permission_store_pid}}
    endpoints = (runtime / env["WAYLAND_DISPLAY"], runtime / "hypr" / env["HYPRLAND_INSTANCE_SIGNATURE"] / ".socket.sock")
    for _ in range(2):
        need(all(not os.path.lexists(path) for path in endpoints), "Owned Wayland or Hyprland IPC socket survived")
        time.sleep(0.05)
    result["wayland_sockets_absent_twice"] = True
    return result
'''
    output[session_leaf] = once(session, session[start:end], native_session).encode()
    output[session_leaf] = once(
        output[session_leaf].decode(),
        'ATSPI.owned(["/usr/bin/Hyprland", "--config", str(hypr)], env, retired, "compositor",',
        'ATSPI.owned(["/usr/bin/Hyprland", "--config", str(hypr)], env | {"WAYLAND_DEBUG": "server"},\n'
        '                        retired, "compositor",',
    ).encode()

    receipt_leaf = FUSE + "screencast_receipt.py"
    receipt = output[receipt_leaf].decode().replace("screen_cast_staged_retired", "native_stage_retired")
    receipt = once(receipt, f'KIND = "{KIND}"', f'KIND = "{NATIVE_KIND}"')
    receipt = once(receipt, f'STATUS = "{STATUS}"', f'STATUS = "{NATIVE_STATUS}"')
    receipt = once(receipt, '"registry", "pipewire", "wireplumber", "compositor", "backend", "portal", "witness"',
                   '"registry", "pipewire", "wireplumber", "compositor"')
    receipt = once(receipt, '"status nonce packages connector monitor_label allocator picker frame retired "\n'
                   '                     "physical_m2 documents transcript surface"',
                   '"status nonce packages connector monitor_label allocator retired physical_m2 documents surface wayland_sockets_absent_twice"')
    receipt = once(receipt, '    width, height = MODE\n    need(service["status"] == "PASS"',
                   '    width, height = MODE\n'
                   '    need(service["wayland_sockets_absent_twice"] is True, "owned Wayland and IPC socket retirement")\n'
                   '    need(service["status"] == "PASS"')
    receipt = once(receipt, 'retired(row["private_seat"], "seatd"), picker_pid(service["picker"])]',
                   'retired(row["private_seat"], "seatd")]')
    receipt = once(receipt, 'process_rows["witness"]["exit"] == 0, "distinct owned service, picker, seat and Documents identities"',
                   'process_rows["compositor"]["exit"] == 0, "distinct owned service, seat and Documents identities"')
    receipt = once(receipt, '    frame_receipt(service["frame"], service["transcript"], nonce, process_rows["portal"]["pid"], owned["owner"])\n', "")
    unused = receipt[receipt.index("def picker_pid("):receipt.index("def validate(")]
    output[receipt_leaf] = once(receipt, unused, "").encode()

    supervisor_leaf = FUSE + "screencast_supervisor.py"
    supervisor = output[supervisor_leaf].decode()
    supervisor = once(supervisor, f'kind="{KIND}", status="{STATUS}"', f'kind="{NATIVE_KIND}", status="{NATIVE_STATUS}"')
    output[supervisor_leaf] = once(supervisor, "screen_cast_staged_retired=True", "native_stage_retired=True").encode()

    native_loop = LANE + "native_socket_loop.h"
    output[native_loop] = (root / native_loop).read_bytes()
    preflight_leaf = PORTAL + "preflight.py"
    output[preflight_leaf] = once(output[preflight_leaf].decode(), "SOURCES = frozenset({",
                                 "SOURCES = frozenset({\n    " + repr(native_loop) + ",").encode()
    source_leaf = LANE + "surface.c"
    source = output[source_leaf].decode()
    loop = source[source.index("static bool wait_release("):source.index("static bool still_mapped(")]
    source = once(source, loop, '#include "native_socket_loop.h"\n\n')
    source = once(source, '!wait_release(display, &surface) || wl_display_roundtrip(display) < 0',
                  '!wait_release(display, &surface) || !sync_observation(display, &surface)')
    output[source_leaf] = once(source, 'emit("CLOSE_SYNC"', 'emit("OBSERVATION_SYNC"').encode()
    client_leaf = LANE + "surface_session.py"
    client = output[client_leaf].decode().replace("CLOSE_SYNC", "OBSERVATION_SYNC")
    client = client.replace("close_sync_transcript", "observation_sync_transcript").replace("after session closure", "after mapped observation")
    client = client.replace("while ScreenCast was active", "during mapped observation").replace("after-close sync", "observation sync")
    client = once(client, 'def owned_marker(client, compositor, nonce, phase):', '''SYNC_PROGRESS = b"".join(
    b"ASAHI629_WAYLAND_PROGRESS_V1 " + stage + b"\\n" for stage in
    (b"release_ready", b"release_received", b"sync_queued", b"sync_flushed", b"sync_acknowledged"))


def pending_diagnostics(pipe):
    fd = pipe.fileno()
    blocking = os.get_blocking(fd)
    os.set_blocking(fd, False)
    try:
        return os.read(fd, 512)
    except BlockingIOError:
        return b""
    finally:
        os.set_blocking(fd, blocking)


def owned_marker(client, compositor, nonce, phase):''')
    client = once(client, 'tail = client.stderr.read(256) if client.poll() is not None else b""',
                  'tail = pending_diagnostics(client.stderr)')
    client = once(client, '{detail[:256]}', '{detail[:480]}')
    client = once(client, 'and client.stdout.read(1) == b"" and client.stderr.read(1) == b"",',
                  'and client.stdout.read(1) == b"",')
    client = once(client, '    proof["retirement"] = retired["wayland-surface"]',
                  '        progress = client.stderr.read(513)\n'
                  '        need(progress == SYNC_PROGRESS, "Native Wayland release, flush or acknowledgement trace differs")\n'
                  '        proof["sync_progress_transcript"] = progress.decode("ascii")\n'
                  '    proof["retirement"] = retired["wayland-surface"]')
    client = once(client, '{"peer", "frame_transcript", "observation_sync_transcript", "retirement"}',
                  '{"peer", "frame_transcript", "observation_sync_transcript", "sync_progress_transcript", "retirement"}')
    client = once(client, '    peer = proof["peer"]',
                  '    need(proof["sync_progress_transcript"] == SYNC_PROGRESS.decode("ascii"), "Wrong native sync progress")\n'
                  '    peer = proof["peer"]')
    output[client_leaf] = client.encode()
    for name in (session_leaf, receipt_leaf, supervisor_leaf, preflight_leaf, client_leaf):
        compile(output[name], name, "exec", dont_inherit=True)
    return output


def native_guest(raw):
    body = raw.decode()
    body = once(body, 'REPORT_KIND = "ASAHI629_CANDIDATE_GLIB_PORTAL_GUEST_V2"', f'REPORT_KIND = "{NATIVE_GUEST}"')
    body = once(body, 'STATUS = "PASS_CANDIDATE_GLIB_WAYLAND_AND_SCREENCAST"', f'STATUS = "{NATIVE_STATUS}"')
    return once(body, '"combined": (REPORT_KIND, STATUS)', f'"{NATIVE_ONLY}": (REPORT_KIND, STATUS)').encode()
