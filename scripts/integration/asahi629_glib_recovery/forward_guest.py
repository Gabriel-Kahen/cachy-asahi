# SPDX-License-Identifier: MIT
"""Guest-side vendor-only forward transaction after the exact Asahi629 reversal."""

import os
from pathlib import Path
import re
import time

SCOPE = "glib-recovery/"
CODE = Path("/trial-code")
KIND = "ASAHI629_GLIB_RETAIN_FORWARD_CHECKPOINT_V1"
PASS = "PASS_ASAHI629_GLIB_RETAIN_FORWARD"
HOLD = "HOLD_ASAHI629_GLIB_RETAIN_FORWARD"
PAYLOADS = dict(bytes=3887, sha256="45ad345e4ebd58358b922288af7c0cf14b900e70c91de2f2cd3915d8ec4f219e")
BOOT_ID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")


def module(G, selected, name):
    leaf = SCOPE + name
    return G.pinned_module(CODE / leaf, selected["code"][leaf])


def glib_media(glib):
    return {key.replace(glib.SCOPE, SCOPE, 1): ref for key, ref in glib.MEDIA.items()}


def snapshot(T, O, G, I, entry, glib, backend, expected, version, payloads):
    raw, reasons = backend.inventory({glib.PACKAGE: version})
    T.need(raw == expected and reasons == {glib.PACKAGE: 1}, "Unexpected complete installed state")
    platform = T.pin(T.encoded(G.base.platform(T, O.TARGET)))
    T.need(platform == I.PLATFORM, "Protected Asahi boot and mount entries changed")
    _, boot, _ = G.base.initramfs(T, O.TARGET / G.INITRAMFS, G.INITRAMFS_PIN)
    pacman = ["/usr/bin/chroot", str(O.TARGET), "/usr/bin/pacman", "--color", "never"]
    entry.call([*pacman, "-Qk", "--", "glib2", "gtk4", *I.OFFICIAL])
    observed = {}
    for relative, row in sorted(payloads[version].items()):
        path = O.TARGET / relative
        if row["type"] == "symlink":
            T.need(os.readlink(path) == row["target"], f"Unexpected active GLib symlink: {relative}")
        else:
            T.need(row["type"] == "file", f"Unexpected GLib payload type: {relative}")
            ref = {key: row[key] for key in ("bytes", "sha256")}
            T.read(path, ref, cap=ref["bytes"], collect=False)
        T.need(entry.call([*pacman, "-Qoq", "--", "/" + relative]) == b"glib2\n",
               f"Unexpected GLib file ownership: {relative}")
        observed[relative] = row
    other = glib.COMPATIBLE if version == glib.ORIGINAL else glib.ORIGINAL
    for relative in payloads[other].keys() - payloads[version].keys():
        entry.absent(T, O.TARGET / relative)
    vendor = {relative: (package, ref) for package in I.OFFICIAL for relative, ref in I.PROVIDER_FILES[package].items()}
    vendor.update({relative: ("gtk4", row["pin"]) for relative, row in I.CONSUMERS.items()
                   if row["package"] == "gtk4"})
    for relative, (name, ref) in vendor.items():
        T.read(O.TARGET / relative, ref, cap=ref["bytes"], collect=False)
        T.need(entry.call([*pacman, "-Qoq", "--", "/" + relative]) == (name + "\n").encode(),
               f"Unexpected vendor file ownership: {relative}")
    entry.check_links(T, O.TARGET, "2.1")
    return dict(lock=T.pin(raw), reasons=reasons, platform=platform, initramfs=boot, payloads=observed,
                vendor={relative: {"name": name, "pin": ref} for relative, (name, ref) in vendor.items()})


def journal(T, entry, raw, glib):
    groups = entry.log_groups(T, raw)
    expected = [[("upgraded", glib.PACKAGE, f"{glib.ORIGINAL} -> {glib.COMPATIBLE}")]]
    T.need(groups == expected, "Expected one complete GLib-only upgrade journal")
    return groups


def apply(T, O, G, I, entry, glib, backend, selected, fresh):
    nonce = selected["nonce"]
    namespace = O.IN / SCOPE
    original = T.read(O.IN / "rollback.lock", I.BASELINE, cap=64 << 10)
    expected = T.read(namespace / "candidate.lock", glib.COMPATIBLE_BASELINE, cap=64 << 10)
    T.need(glib.project(T, original, I.BASELINE, glib.COMPATIBLE_BASELINE) == expected,
           "Expected exact candidate with sole GLib package delta")
    raw = T.read(namespace / "glib-payloads.json", PAYLOADS, cap=16 << 10)
    payloads = T.decode(raw)
    T.need(raw == T.encoded(payloads)
           and selected["media"]["keys"]["alarm"]["fingerprint"] == I.ALARM_FINGERPRINT,
           "Expected canonical GLib file projection and selected ALARM trust")
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    T.need(BOOT_ID.fullmatch(boot_id), "A guest boot ID required")
    paths = {version: namespace / glib.filename(version) for version in glib.ARCHIVES}
    trust = {}
    for version, path in paths.items():
        status = entry.gpg(G.trust_homes(O)["vendor"], "--status-fd", "1", "--verify", "--",
                           str(path) + ".sig", str(path))
        proof = G.signature(T, status, I.ALARM_FINGERPRINT)
        T.need(proof["primary"] == proof["signing"] == I.ALARM_FINGERPRINT, "Unexpected GLib signer")
        trust[version] = dict(status=status.decode("utf-8"), observed_at=int(time.time()))
    before = snapshot(T, O, G, I, entry, glib, backend, original, glib.ORIGINAL, payloads)
    with backend.open() as alpm:
        for version, path in paths.items():
            alpm.load(path, glib.PACKAGE, version)
    log = Path(backend.log)
    T.need(not log.exists() or not log.stat().st_size, "Expected fresh GLib transaction journal")
    refused = backend.negative_control(glib.PACKAGE, original)
    T.need(refused == "package missing required signature"
           and snapshot(T, O, G, I, entry, glib, backend, original, glib.ORIGINAL, payloads) == before
           and (not log.exists() or not log.stat().st_size), "Unsigned control changed target or journal")
    fresh()
    with backend.open() as alpm, alpm.prepared(
        {glib.PACKAGE: paths[glib.COMPATIBLE]}, {glib.PACKAGE: glib.COMPATIBLE},
        {glib.PACKAGE: glib.ORIGINAL}, original, same_name=True,
    ) as prepared:
        T.need(prepared == dict(add={glib.PACKAGE: glib.COMPATIBLE}, remove={}, conflicts=[]),
               "Unexpected same-name preparation")
        alpm.commit()
    after = snapshot(T, O, G, I, entry, glib, backend, expected, glib.COMPATIBLE, payloads)
    T.need(before["initramfs"] == after["initramfs"] and before["vendor"] == after["vendor"],
           "Forward change drifted from protected initramfs or vendor providers")
    body = T.read(log, cap=32 << 10).decode("ascii")
    journal(T, entry, body, glib)
    return dict(kind=KIND, status=PASS, nonce=nonce, boot_id=boot_id, trust=trust, before=before, after=after,
                unsigned_refusal=refused, prepared=prepared, alpm_log=body)


def run(T, O, G, selected):
    """Attach to the inherited worker while its confining mounts remain active."""
    T.need(selected.get("glib_recovery") == KIND
           and os.getuid() == os.geteuid() == 0 and os.uname().machine == "aarch64"
           and os.sysconf("SC_PAGE_SIZE") == 16384 and set(os.listdir("/sys/class/net")) == {"lo"}
           and Path("/proc/cmdline").read_text().split().count("cachy_overlay583_nonce=" + selected["nonce"]) == 1,
           "Expected precisely selected offline Lifetime A")
    G.check_mounts(T, O, Path("/proc/self/mountinfo").read_text().splitlines())
    T.need(set(G.target_submounts(O.TARGET)) == {str(O.TARGET / leaf) for leaf in ("dev", "proc", "run", "sys")},
           "Expected exact owned disposable target API mounts")
    I = module(G, selected, "inputs.py")
    entry = module(G, selected, "guest_entry.py")
    glib = module(G, selected, "glib_compat.py")
    tx = module(G, selected, "transaction.py")
    expected = glib_media(glib) | {
        SCOPE + "glib-payloads.json": PAYLOADS, SCOPE + "candidate.lock": glib.COMPATIBLE_BASELINE,
    }
    T.need(selected["glib_recovery_media"] == expected, "Unexpected retained-forward media")
    path = O.IN / SCOPE / glib.filename(glib.COMPATIBLE)
    backend = tx.Backend(G.trust_homes(O)["pacman"], O.WORK / "glib-forward-alpm.log", {glib.PACKAGE: path})
    result = apply(T, O, G, I, entry, glib, backend, selected,
                   lambda: G.current_test(T, selected["media"]["keys"]["preview-test"], int(time.time())))
    fixture = module(G, selected, "guest_b.py")
    result["fixture"] = fixture.provision(T, O.TARGET, selected)
    return result
