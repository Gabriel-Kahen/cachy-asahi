#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prepare an unissued TIFF owner from the exact independently verified GLib recovery."""

import argparse
from pathlib import Path
from runpy import run_path
from secrets import token_hex
import subprocess
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
ADAPT = SimpleNamespace(**run_path(str(HERE / "adapt.py")))
A = SimpleNamespace(**run_path(str(HERE / "plan.py")))
P, pin, need = A.P, A.pin, A.need
PREDECESSOR = "3069ffbd700214aa569576de2c6c97341c1acc8f1606ca19e27b7500262a97aa"
ENTRY_KIND = "ASAHI629_GLIB_TIFF_ENTRY_UNISSUED_V1"
BINDING = "service.binding.json"
SELECTION = "service-selection.json"
ENTRY_RECORD = "SERVICE-ENTRY.UNISSUED.json"
PAST = "cachy_asahi_glib_desktop"
CARRY = {"candidate.lock", "platform.lock.json"}
GUEST_SOURCES = {
    ADAPT.LANE + name for name in ("collector.py", "runtime.py", "tiff_x11.c")
} | {
    "scripts/integration/asahi629_glib_desktop_matrix/checkpoint.py",
    "scripts/integration/qt629_xwayland_probe/weston_fixture.py",
    "scripts/integration/qt612_r132_replacement/weston_fixture.py",
    "scripts/integration/qt612_vulkan_md4c_successor/arm16k_inputs.py",
}


def checkout():
    def git(*args):
        return subprocess.check_output(["/usr/bin/git", "-C", str(REPO), *args], timeout=8).decode().strip()
    need(not git("status", "--porcelain", "--untracked-files=normal"), "Expected a clean exact TIFF source checkout")
    return git("rev-parse", "HEAD")


def old_inputs(path):
    plan, _ = A.records(path, PREDECESSOR)
    stage = Path(plan["paths"]["stage"])
    entry = P.canonical(A.read(stage / ENTRY_RECORD, 32 << 10, plan["inputs"]["entry"]))

    def old_guest(name):
        return A.read(stage / "guest-inputs" / name, 128 << 10, entry["files"]["guest-inputs/" + name])

    return plan, entry, P.canonical(old_guest(SELECTION)), P.canonical(old_guest(BINDING)), {
        name: old_guest(name) for name in CARRY
    }


def closure(args, files, nonce):
    fixture = run_path(str(REPO / "scripts/integration/qt629_xwayland_probe/weston_fixture.py"))
    need(args.weston.name == ADAPT.WESTON, "Expected the pinned ALARM Weston archive basename")
    signature = args.weston.with_name(args.weston.name + ".sig")
    receipt = fixture["verify"](archive=args.weston, signature=signature, public_key=args.key)
    for role, path, name, cap in (("archive", args.weston, ADAPT.WESTON, 2 << 20),
                                  ("signature", signature, ADAPT.WESTON + ".sig", 128 << 10),
                                  ("alarm_public_key", args.key, "alarm-public-key.gpg", 128 << 10)):
        files[name] = A.read(path, cap, receipt["inputs"][role])
    files["sdk.json"] = A.read(args.sdk, 128 << 10, P.SDK)
    for source in sorted(GUEST_SOURCES):
        files["source/" + source] = A.read(REPO / source, 128 << 10)
    files["tiff.binding.json"] = P.encode({
        "kind": P.R.BINDING_KIND, "nonce": nonce, "sealed_root_sha256": P.R.SEALED,
        "candidate_lock": P.C.CANDIDATE, "fixture": pin(P.C.tiff(nonce)), "tools": P.R.TOOLS,
        "witness_source": pin(files[P.SOURCE + "tiff_x11.c"]), "sdk": P.SDK,
    })
    return files


def prepare(args):
    revision, nonce = checkout(), token_hex(16)
    old, entry, selection, binding, files = old_inputs(args.predecessor)
    files = closure(args, files, nonce)
    bootstrap = {ADAPT.ENTRY: ADAPT.rendered("service_guest.py").encode(),
                 ADAPT.UNIT: ADAPT.rendered("asahi629-glib-desktop-services.service").encode()}
    protocol = A.read(HERE / "protocol.py", 64 << 10)
    previous = {PAST, PAST + "_binding", PAST + "_pw_binding"}
    words = [word for word in selection["boot"]["command_line"].split() if word.split("=", 1)[0] not in previous]
    words += [f"{ADAPT.TOKEN}={nonce}", f"{P.R.TOKEN}={pin(files['tiff.binding.json'])['sha256']}"]
    selection["boot"]["command_line"] = " ".join(words)
    selection.update(kind=P.SELECTION, nonce=nonce, source_revision=revision, scope=list(P.ROLE_NAMES),
                     launch_order=list(P.ROLE_NAMES), collectors={role: P.role_spec(role) for role in P.ROLE_NAMES},
                     guest_inputs={name: pin(data) for name, data in files.items()})
    files[SELECTION] = P.encode(selection)
    binding.update(kind=P.KIND, nonce=nonce, selection=pin(files[SELECTION]),
                   entry=pin(bootstrap[ADAPT.ENTRY]), protocol=pin(protocol))
    files[BINDING] = P.encode(binding)
    files[P.SOURCE + "protocol.py"] = protocol
    staged = {"guest-inputs/" + name: data for name, data in files.items()} | {
        "clone-bootstrap/" + name: data for name, data in bootstrap.items()
    }
    clone = {
        "install": {
            "clone-bootstrap/" + ADAPT.ENTRY: {"path": "/usr/local/libexec/" + ADAPT.ENTRY, "mode": "0500", "uid": 0, "gid": 0},
            "clone-bootstrap/" + ADAPT.UNIT: {"path": "/etc/systemd/system/" + ADAPT.UNIT, "mode": "0644", "uid": 0, "gid": 0},
        },
        "enable": {"path": "/etc/systemd/system/multi-user.target.wants/" + ADAPT.UNIT, "target": "../" + ADAPT.UNIT},
    }
    entry.update(kind=ENTRY_KIND, nonce=nonce, source_revision=revision, collector_revision=revision,
                 clone_only=clone, binding=pin(files[BINDING]), files={name: pin(data) for name, data in staged.items()})
    entry["boot"]["command_line"] = P.cmdline(selection, files[BINDING])
    for role in ("input", "result"):
        entry["media"][role]["uuid"] = P.media_uuid(nonce, role)
    reader = HERE / "readback.py"
    entry["stopped_reader"].update(path=str(reader), pin=pin(A.read(reader, 64 << 10)))

    root = A.absolute(args.output)
    root.mkdir(mode=0o700)
    stage = root / "entry"
    for name, data in sorted(staged.items()):
        dst = stage / A.leaf(name)
        dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        A.dump(dst, data)
    entry_pin = A.dump(stage / ENTRY_RECORD, entry)
    argv = A.qemu(nonce, entry["boot"]["command_line"])
    plan = old | {
        "kind": A.PLAN, "nonce": nonce, "revision": revision,
        "paths": old["paths"] | {"source": str(REPO), "stage": str(stage), "output": str(root / "run")},
        "inputs": old["inputs"] | {"entry": entry_pin}, "qemu": {"argv": argv, "pin": pin(P.encode(argv))},
        "source_files": {name: pin(A.read(REPO / name, 128 << 10)) for name in sorted(A.SOURCE_FILES)},
    }
    A.verify(plan, root)
    path = root / "HOST-OWNER.UNISSUED.json"
    print(P.encode({"path": str(path), "pin": A.dump(path, plan), "nonce": nonce, "revision": revision,
                    "authority": None, "execution": "NOT RUN"}).decode(), end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("predecessor", "sdk", "weston", "key", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        prepare(args)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Unissued TIFF owner staging HOLD: {error}\n")


if __name__ == "__main__":
    main()
