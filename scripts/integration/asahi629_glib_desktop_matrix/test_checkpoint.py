# SPDX-License-Identifier: MIT

import copy
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import checkpoint as C

NONCE = "0123456789abcdef" * 2
RUN = {"nonce": NONCE, "boot_id": "12345678-1234-1234-1234-123456789abc", "machine": "aarch64",
       "page_size": 16384, "source_revision": "a" * 40, "sealed_root_sha256": "b" * 64}
NAMES = set(C.SDK + C.SESSION + list(C.PW_PACKAGES) + "libnm networkmanager libtiff xorg-xwayland".split())
PACKAGES = dict.fromkeys(NAMES, "1-1") | {"glib2": "2.90.1-1", "qt6-base": C.VENDOR_QT, "networkmanager": "1.58.1-1"}
PACKAGES.update({f"sample-{i:03d}": "1-1" for i in range(629 - len(PACKAGES))})
LOCK = "".join(f"{name} {version}\n" for name, version in sorted(PACKAGES.items())).encode()
PLATFORM = b'{"synthetic": "platform"}\n'


def encode(row):
    return json.dumps(row, sort_keys=True).encode()


def subset(names):
    return {name: PACKAGES[name] for name in names}


def groups(*names):
    return {name: {"pid": 100 + i, "exit": 0, "group_absent_twice": True} for i, name in enumerate(names)}


def networkmanager():
    owner = {"unique_name": ":1.1", "pid": 101}
    helpers = {name: {"bytes": 1000, "sha256": "e" * 64} for name in C.NM_HELPERS}
    return {"packages": subset(C.NM_PACKAGES), "executables": copy.deepcopy(C.NM_BINARIES) | helpers,
            "before": C.CANDIDATE.copy(), "after": C.CANDIDATE.copy(), "retired": groups("dbus", "daemon"),
            "bus_peer_pid": 100, "owner_before": owner.copy(), "owner_after": owner.copy(),
            "dbus_devices": {"/org/freedesktop/NetworkManager/Devices/1": "lo"},
            "daemon_version": "1.58.1", "nmcli_version": "nmcli tool, version 1.58.1-1", "nmcli_running": "running",
            "nmcli_devices": ["lo:loopback"], "nmcli_active_devices": [], "kernel_interfaces": ["lo"],
            "dbus_socket_removed": True}


def pipewire():
    names = ("dbus", "daemon", "policy", "source", "sink")
    retired = groups(*names)
    for item in retired.values():
        item["term_requested"] = True
    retired["sink"]["exit"] = 1
    source = {"id": 30, "pid": 103, "name": "asahi629-source-" + NONCE, "port": 40}
    sink = {"id": 31, "pid": 104, "name": "asahi629-sink-" + NONCE, "port": 41}
    link = {"id": 32, "source": 30, "sink": 31, "state": "active"}
    def obj(kind, number, props=None, **info):
        return {"type": C.PW_INTERFACE + kind, "id": number, "info": info | {"props": props or {}}}

    graph = [obj("Core", 0, version="1.6.9"),
             obj("Link", 32, **{"output-node-id": 30, "output-port-id": 40, "input-node-id": 31,
                                "input-port-id": 41, "error": None, "state": "active", "format": C.PW_DSP_FORMAT})]
    for role, client_id, direction, alias in ((source, 11, "out", "output_MONO"), (sink, 12, "in", "input_MONO")):
        graph.append(obj("Node", role["id"], {"client.id": client_id, "node.name": role["name"]},
                         params={"Format": [C.PW_PCM_FORMAT]}))
        graph.append(obj("Port", role["port"], {"node.id": role["id"], "port.direction": direction,
                                               "port.name": alias, "audio.channel": "MONO"}))
    for number, pid, binary in ((11, 103, "pw-cat"), (12, 104, "pw-cat"), (13, 102, "wireplumber")):
        graph.append(obj("Client", number, {"pipewire.sec.pid": pid, "pipewire.sec.uid": 65534,
                                           "pipewire.sec.gid": 65534, "pipewire.sec.socket": "pipewire-0",
                                           "application.process.binary": binary}))
    helper_pins = {name: {"bytes": 1000, "sha256": "e" * 64} for name in C.NM_HELPERS}
    payload = C.pcm(NONCE).hex()
    return {"uid": 65534, "gid": 65534, "packages": subset(C.PW_PACKAGES), "before": C.CANDIDATE.copy(),
            "after": C.CANDIDATE.copy(), "executables": copy.deepcopy(C.PW_BINARIES) | helper_pins,
            "credentials": {"groups": [], "no_new_privs": True, "capabilities": dict.fromkeys(C.PW_CAPS, 0)},
            "retired": retired, "core_version": "1.6.9", "socket_peer_pid": 101, "bus_peer_pid": 100,
            "socket_removed": True, "bus_socket_removed": True, "graph_retired": True,
            "source": source, "sink": sink, "link": link, "format": C.PW_FORMAT, "graph": graph,
            "sent_hex": payload, "received_hex": payload, "capture_hex": "0000" + payload + "0000",
            "capture_offset": 2}


def tiffgt():
    return {"uid": 65534, "gid": 65534, "packages": subset(("glib2", "libtiff", "xorg-xwayland")),
            "owner": "libtiff", "executable": C.TIFFGT, "loader_exit": 0, "retired": groups("viewer", "xwayland"),
            "fixture_name": f"asahi629-{NONCE}.tiff", "fixture": C.pin(C.tiff(NONCE)),
            "display_peer_pid": 101, "display_is_private": True, "display_socket_removed": True,
            "window": {"xid": 345, "pid": 100, "viewable": True, "samples": C.tiff_samples(NONCE)}}


def portal():
    mark = {"nonce": NONCE, "mount": {"filesystem": "fuse.portal", "id": 42},
            "documents": {"owner": ":1.12", "pid": 123, "start_ticks": 1234, "mount_namespace": 321}}
    frame = {"portal_pid": 103, "portal_owner": ":1.3", "node": 46, "width": 1280, "height": 800, "sha256": "c" * 64}
    request = "".join(f"QT629_PORTAL_REQUEST {method} /org/freedesktop/portal/desktop/request/1_5/{token}_{NONCE}\n"
                      for method, token in (("CreateSession", "create"), ("SelectSources", "select"), ("Start", "start")))
    request += f"QT629_PORTAL_FRAME_SESSION_CLOSED {NONCE} 103 :1.3 46 1280x800 {'c' * 64}\n"
    picker = [f"QT629_PICKER 234 frame push-button check-box {action}" for action in
              ("unfocused inspect", "unfocused focus", "focused inspect", "focused select")]
    session = {"status": "PASS", "nonce": NONCE, "packages": subset(C.SESSION),
               "connector": "Virtual-1", "monitor_label": "Screen 0 at 0, 0 (1280x800) (Virtual-1)",
               "documents": {"before": copy.deepcopy(mark), "after": copy.deepcopy(mark)},
               "frame": frame, "transcript": request, "picker": picker,
               "retired": groups("backend", "compositor", "pipewire", "portal", "registry", "wireplumber", "witness")}
    docs = {"status": "PASS_DOCUMENTS_FUSE_COMMISSIONING", "nonce": NONCE, "staging_retired": True,
            "retirement": {"readiness": mark, "documents_exit": 0, "mount_absent_twice": True,
                           "helper": {"adopted": True, "exit": 0}}}
    guest = {"status": "PASS_SCREENCAST_FUSE_COMMISSIONING", "nonce": NONCE,
             "sdk": subset(C.SDK), "session": session, "documents": docs, "screen_cast_staged_retired": True,
             "private_seat": {"pid": 99, "exit": 0, "group_absent_twice": True}}
    surface = {"app_id": "asahi629-" + NONCE, "compositor_pid": 101, "client_pid": 110,
               "frame_callbacks": 1, "group_absent_twice": True}
    return {"uid": 65534, "gid": 65534, "guest": guest, "wayland_surface": surface}


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory())
        self.bundle = Path(workspace)
        self.enterContext(patch.object(C, "CANDIDATE", C.pin(LOCK)))
        self.enterContext(patch.object(C, "PLATFORM", C.pin(PLATFORM)))
        self.rows = {fixture.__name__: fixture() | {"run": RUN.copy(), "lock": C.CANDIDATE.copy(), "status": "PASS"}
                     for fixture in (networkmanager, pipewire, tiffgt, portal)}
        self.files = dict.fromkeys(C.LOCKS, LOCK) | dict.fromkeys(C.PLATFORMS, PLATFORM)
        self.manifest = {"kind": "ASAHI629_GLIB_DESKTOP_STOPPED_V1", "run": RUN.copy(), "natural_exit": True,
                         "scope_container_qemu_absent_twice": True, "protected_entries": 362}

    def write(self):
        files = self.files | {name + ".json": encode(row) for name, row in self.rows.items()}
        for name, raw in files.items():
            (self.bundle / name).write_bytes(raw)
        data = encode(self.manifest | {"files": {name: C.pin(raw) for name, raw in files.items()}})
        (self.bundle / "matrix.json").write_bytes(data)
        return C.pin(data)["sha256"]

    def hold(self, detail):
        digest = self.write()
        with self.assertRaisesRegex(ValueError, detail):
            C.verify(self.bundle, digest, LOCK)

    def test_candidate_stopped_join(self):
        result = C.verify(self.bundle, self.write(), LOCK)
        self.assertEqual(result["checks"], dict.fromkeys(C.CHECKS, "PASS"))
        self.assertEqual(result["project_qt_screencast"], "NOT RUN")
        self.assertEqual(result["physical_m2"], "NOT RUN")
        self.assertEqual(result["composition_approval"], "UNAPPROVED")

    def test_original_candidate_input_refused(self):
        original = LOCK.replace(b"glib2 2.90.1-1", b"glib2 2.88.3-1")
        with self.assertRaisesRegex(ValueError, "exact 629-row"):
            C.verify(self.bundle, self.write(), original)

    def test_stopped_original_inventory_refused_even_with_resealed_manifest(self):
        self.files["stopped.lock"] = LOCK.replace(b"2.90.1-1", b"2.88.3-1")
        self.hold("Candidate package inventory differs: stopped.lock")

    def test_protected_byte_drift_refused(self):
        self.files["stopped-platform.json"] += b" "
        self.hold("Protected platform differs")

    def test_held_owner_refused(self):
        self.manifest["scope_container_qemu_absent_twice"] = False
        self.hold("Missing stopped")

    def test_manifest_and_artifact_digest_refusals(self):
        digest = self.write()
        with self.assertRaisesRegex(ValueError, "manifest digest"):
            C.verify(self.bundle, "0" * 64, LOCK)
        with (self.bundle / "portal.json").open("ab") as stream:
            stream.write(b" ")
        with self.assertRaisesRegex(ValueError, "Evidence digest differs: portal.json"):
            C.verify(self.bundle, digest, LOCK)

    def test_symlink_and_duplicate_json_refused(self):
        digest = self.write()
        path = self.bundle / "portal.json"
        path.rename(self.bundle / "alternate.json")
        path.symlink_to(self.bundle / "alternate.json")
        with self.assertRaisesRegex(ValueError, "Unusable evidence file"):
            C.verify(self.bundle, digest, LOCK)
        with self.assertRaisesRegex(ValueError, "Duplicate JSON key"):
            C.decode(b'{"x":1,"x":2}')

    def test_missing_checkpoint_refused(self):
        del self.rows["networkmanager"]
        self.hold("Incomplete or unexpected")

    def test_cross_boot_checkpoint_refused(self):
        self.rows["pipewire"]["run"]["boot_id"] = "22345678-1234-1234-1234-123456789abc"
        self.hold("pipewire does not bind a completed checkpoint")

    def test_nm_requires_real_owner_and_offline_query(self):
        self.rows["networkmanager"]["executables"].pop("/usr/bin/nmcli")
        self.hold("helper executable selection differs")
        self.rows["networkmanager"].update(networkmanager())
        self.rows["networkmanager"]["owner_after"]["pid"] = 411
        self.hold("private bus or service owner differs")
        self.rows["networkmanager"].update(networkmanager(), dbus_devices={})
        self.hold("GetDevices or Interface")
        self.rows["networkmanager"].update(networkmanager(), nmcli_devices=["eth0:ethernet"])
        self.hold("offline daemon query")

    def test_pw_plugin_only_fails_full_graph_and_lossless_payload(self):
        self.rows["pipewire"]["link"]["state"] = "paused"
        self.hold("active graph")
        self.rows["pipewire"].update(pipewire(), received_hex="00" * 512)
        self.hold("graph payload differs")

    def test_pw_root_and_incomplete_retirement_refused(self):
        self.rows["pipewire"]["uid"] = 0
        self.hold("ordinary UID/GID")
        self.rows["pipewire"].update(pipewire())
        self.rows["pipewire"]["retired"]["sink"]["group_absent_twice"] = False
        self.hold("sink retirement differs")

    def test_pw_refuses_wrong_raw_peer_capability_or_spontaneous_client_exit(self):
        row = self.rows["pipewire"]
        row["graph"][-1]["info"]["props"]["pipewire.sec.uid"] = 0
        self.hold("Raw PipeWire graph")
        row.update(pipewire())
        row["credentials"]["capabilities"]["CapBnd"] = 1
        self.hold("ordinary-user authority")
        row.update(pipewire())
        row["retired"]["sink"]["term_requested"] = False
        self.hold("deliberate, non-forced")
        row.update(pipewire())
        row["capture_hex"] = "0100" + row["capture_hex"][4:]
        self.hold("unexpected samples")

    def test_tiffgt_payload_alone_and_wrong_sample_refused(self):
        self.rows["tiffgt"]["window"]["viewable"] = False
        self.hold("viewer window")
        self.rows["tiffgt"].update(tiffgt())
        self.rows["tiffgt"]["window"]["samples"][0][2] ^= 1
        self.hold("fixture pixels")
        self.rows["tiffgt"].update(tiffgt(), owner="cachy-asahi-libtiff")
        self.hold("vendor tiffgt identity")

    def test_original_glib_and_project_qt_portal_refused(self):
        self.rows["portal"]["guest"]["sdk"]["glib2"] = "2.88.3-1"
        self.hold("SDK or runtime packages")
        self.rows["portal"].update(portal())
        packages = self.rows["portal"]["guest"]["session"]["packages"]
        del packages["qt6-base"]
        packages[C.PROJECT_QT_NAME] = C.PROJECT_QT
        self.hold("SDK or runtime packages")

    def test_portal_needs_same_mount_and_closed_frame(self):
        self.rows["portal"]["guest"]["session"]["documents"]["after"]["mount"]["id"] = 52
        self.hold("same retired live Documents mount")
        self.rows["portal"].update(portal())
        self.rows["portal"]["guest"]["session"]["transcript"] = ""
        self.hold("three ScreenCast requests")

    def test_portal_needs_real_wayland_callback_and_picker(self):
        self.rows["portal"]["wayland_surface"]["frame_callbacks"] = 0
        self.hold("Wayland surface or frame")
        self.rows["portal"].update(portal())
        self.rows["portal"]["guest"]["session"]["picker"].pop()
        self.hold("picker focus/selection")

    def test_tiff_pixel_strip_and_nonce_binding(self):
        image = C.tiff(NONCE)
        offset = struct.unpack_from("<I", image, 4)[0]
        count = struct.unpack_from("<H", image, offset)[0]
        entries = {tag: value for tag, _, _, value in
                   (struct.unpack_from("<HHII", image, offset + 2 + 12 * index) for index in range(count))}
        self.assertEqual((entries[256], entries[257]), (C.WIDTH, C.HEIGHT))
        self.assertEqual(image[entries[270]:entries[273]], f"Asahi629 viewer {NONCE}\0".encode())
        for x, y, *rgb in C.tiff_samples(NONCE):
            start = entries[273] + 3 * (y * C.WIDTH + x)
            self.assertEqual(image[start:start + 3], bytes(rgb))
        self.assertNotEqual(C.tiff_samples(NONCE), C.tiff_samples("a" * 32))
        self.assertNotEqual(C.pcm(NONCE), C.pcm("a" * 32))
        with self.assertRaisesRegex(ValueError, "32-hex run nonce"):
            C.tiff("../escape")


if __name__ == "__main__":
    unittest.main()
