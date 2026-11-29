# SPDX-License-Identifier: MIT
"""Temporarily install the signed GLib package required by the selected GTK SDK."""

import os
from pathlib import Path
import time

PROFILE = "GTK424_GLIB2901"
PACKAGE = "glib2"
ORIGINAL = "2.88.3-1"
COMPATIBLE = "2.90.1-1"
SCOPE = "jbig-tiff/"


def pin(size, sha256):
    return dict(bytes=size, sha256=sha256)


def filename(version):
    return f"{PACKAGE}-{version}-aarch64.pkg.tar.xz"


ARCHIVES = {
    ORIGINAL: (pin(4892752, "a1498d94c3ff5e52ea157a09bb55bceaa7f94e47ded7c74ac5611d0e0b9b5ec8"),
               pin(566, "44c300d59dcfe7b2a24c864e86bf7445dc9bee0689491da643c7f3288cb4d99b")),
    COMPATIBLE: (pin(4972100, "c0beb07e62117bf5adef1561580b7878742521a4caea1227bff76a2f894b9bd0"),
                 pin(566, "62000543b3101eb33a688ab7112f7f1f029585b831873d0e7c8b1575ddfeded3")),
}
MEDIA = {SCOPE + filename(version) + suffix: ref for version, refs in ARCHIVES.items()
         for suffix, ref in zip(("", ".sig"), refs, strict=True)}
PAYLOADS = {
    ORIGINAL: {
        "usr/lib/libgio-2.0.so.0.8800.3":
            pin(2428456, "33d25537d9c5ef347a9b79e95e8fd1ef6de768396d24ab9c6f114cb5acbb1a54"),
        "usr/lib/libglib-2.0.so.0.8800.3":
            pin(1576520, "a94149b7c410bd66bc71491fe68fcade5bf736108ffca9fd1af23cf76eab37b7"),
        "usr/lib/pkgconfig/gio-2.0.pc":
            pin(737, "d78a6056a776c3e67a32c6e1e65ed510f3cf8a82b91b83a5c2f5aec373d0ec7b"),
    },
    COMPATIBLE: {
        "usr/lib/libgio-2.0.so.0.9000.1":
            pin(2428456, "938879938717b7c9f30743aa2845e735945062fc8c74f14f806012f54552ae6e"),
        "usr/lib/libglib-2.0.so.0.9000.1":
            pin(1576552, "95390efafbbc55a8d7953095e357226ae754f716289538a8baa8ea8ecdd63c10"),
        "usr/lib/pkgconfig/gio-2.0.pc":
            pin(737, "ef2442fdad76305005c4520ceaa729e8f9059681c8183b4bddd935817ece16be"),
    },
}
COMPATIBLE_BASELINE = pin(12346, "3aeb313b24962fc55b50864f0e5409e8264d5cd30e708cbfa17859128da4fad7")
COMPATIBLE_REPLACEMENT = pin(12374, "2253c3252e18e6338680e9ba398c5b4cdffd629e062140a0f115fba5be7b8203")
PHASES = {"original": ORIGINAL, "compatible": COMPATIBLE, "restored": ORIGINAL}
TRANSACTIONS = {"upgrade": (ORIGINAL, COMPATIBLE), "downgrade": (COMPATIBLE, ORIGINAL)}


def project(T, raw, original, expected):
    old = f"{PACKAGE} {ORIGINAL}\n".encode("ascii")
    new = f"{PACKAGE} {COMPATIBLE}\n".encode("ascii")
    T.need(T.pin(raw) == original and raw.splitlines(keepends=True).count(old) == 1,
           "Expected exact original inventory before changing GLib")
    projected = raw.replace(old, new, 1)
    T.need(T.pin(projected) == expected, "Unexpected GLib compatibility inventory")
    return projected


def journal(T, entry, body):
    groups = entry.log_groups(T, body)
    expected = [[(action, PACKAGE, f"{before} -> {after}")]
                for action, (before, after) in zip(("upgraded", "downgraded"), TRANSACTIONS.values(), strict=True)]
    T.need(groups == expected, "ALPM journal does not show the exact GLib upgrade and downgrade")
    return groups


def snapshot(T, O, G, I, entry, backend, expected, version):
    raw, reasons = backend.inventory({PACKAGE: version})
    T.need(raw == expected, "Unexpected installed inventory at GLib " + version)
    platform = T.pin(T.encoded(G.base.platform(T, O.TARGET)))
    T.need(platform == I.PLATFORM, "Protected Asahi boot and mount entries changed")
    pacman = ["/usr/bin/chroot", str(O.TARGET), "/usr/bin/pacman", "--color", "never"]
    entry.call([*pacman, "-Qk", "--", PACKAGE])
    payloads = {}
    for relative, ref in PAYLOADS[version].items():
        payloads[relative] = T.read(O.TARGET / relative, ref, cap=ref["bytes"], collect=False)
        T.need(entry.call([*pacman, "-Qoq", "--", "/" + relative]) == (PACKAGE + "\n").encode(),
               "Unexpected GLib file ownership: " + relative)
        if ".so.0." in relative:
            library = O.TARGET / relative
            T.need(os.readlink(library.with_name(library.name.split(".so.0.")[0] + ".so.0")) == library.name,
                   "Unexpected active GLib symlink: " + relative)
    return dict(lock=T.pin(raw), platform=platform, reasons=reasons, payloads=payloads)


def lifecycle(T, O, G, I, entry, backend, selected, original, compatible, run_pair, current, discard):
    """Keep GLib changes on the disposable root and bypass downgrade after an indeterminate pair."""
    T.need(selected["media"]["keys"]["alarm"]["fingerprint"] == I.ALARM_FINGERPRINT,
           "Expected the selected ALARM vendor trust root")
    glib = dict(profile=PROFILE, phases={}, transactions={}, trust={}, failure=None)
    phase = "original"
    pair = {}
    log = Path(backend.log)

    def observe(label, raw):
        glib["phases"][label] = snapshot(T, O, G, I, entry, backend, raw, PHASES[label])

    def change(label, before):
        outgoing, incoming = TRANSACTIONS[label]
        path = O.IN / SCOPE / filename(incoming)
        with backend.open() as alpm, alpm.prepared({PACKAGE: path}, {PACKAGE: incoming}, {PACKAGE: outgoing},
                                                  before, same_name=True) as record:
            glib["transactions"][label] = record
            alpm.commit()

    try:
        observe("original", original)
        phase = "trust"
        vendor = G.trust_homes(O)["vendor"]
        for version in ARCHIVES:
            path = O.IN / SCOPE / filename(version)
            status = entry.gpg(vendor, "--status-fd", "1", "--verify", "--", str(path) + ".sig", str(path))
            glib["trust"][version] = dict(status=status.decode("utf-8"),
                                          proof=G.signature(T, status, I.ALARM_FINGERPRINT),
                                          observed_at=int(time.time()))
        with backend.open() as alpm:
            for version in ARCHIVES:
                alpm.load(O.IN / SCOPE / filename(version), PACKAGE, version)
        phase = "upgrade"
        current()
        change("upgrade", original)
        phase = "compatible"
        try:
            observe("compatible", compatible)
            phase = "pair"
            pair = run_pair()
            if pair["status"] == discard:
                return dict(pair, glib_compat=glib)
        except Exception as error:
            glib["failure"] = dict(phase=phase, message=str(error)[:640])
        phase = "downgrade"
        # The locked precondition prevents a downgrade on any other package inventory.
        change("downgrade", compatible)
        phase = "restored"
        observe("restored", original)
        body = T.read(log, cap=32 << 10).decode("ascii")
        glib["alpm"] = journal(T, entry, body)
        glib["alpm_log"] = body
        if glib["failure"] is None:
            return dict(pair, glib_compat=glib)
    except Exception as error:
        glib["failure"] = dict(phase=phase, message=str(error)[:640])
    return dict(pair, status=discard, glib_compat=glib)
