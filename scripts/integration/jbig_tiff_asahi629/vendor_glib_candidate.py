#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Derive the unapproved vendor GLib composition from the retained Asahi629 evidence."""

import argparse
import json
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
I = SimpleNamespace(**run_path(str(HERE / "inputs.py")))
G = SimpleNamespace(**run_path(str(HERE / "glib_compat.py")))
VENDOR = I.OFFICIAL | {"gtk4": I.CONSUMER_ARCHIVES["gtk4"]["version"]}
REVIEW = Path("asahi629-gtk-glib-composition-review-20261129.GVZDAO4E")
TRIAL = Path("asahi629-gtk-glib-retry-20261128.zrPQvvdI")
RUN = TRIAL / "trial-run"
GUEST = RUN / "actor/asahi629/evidence"
PREPARE = Path("asahi629-glib2901-prepare-source-unissued.1gewBb7X/mechanical-prepare.receipt.json")
CATALOG = Path("artifacts/platform/target-metadata-20261012/protected-archive-availability.json")
KIND = "ASAHI629_VENDOR_GLIB2901_CANDIDATE_V1"
INPUTS = {
    "composition_review": (REVIEW / "composition-review.json", 25169,
                           "69a063b7cf6c4f8f069bbe02e44a00fd1b2b2c6828c6c3a5f9f689f4084162b9"),
    "protected_decision_input": (REVIEW / "protected-decision-input.json", 8068,
                                 "c9652c955c7d5325259f55683618da33a61d4322b378b97b0454c048aea89c62"),
    "mechanical_prepare": (PREPARE, 3545, "6574fdb2a016b62b8d2a93edbab88a300471a703bb58f483216c238f470c0fb4"),
    "stopped_readback": (TRIAL / "independent-stopped-readback.json", 73800,
                         "cbcf0a58168ed728f046ec28879a73fb007d3624a9f82fc1492da172d1a05cd6"),
    "stopped_observation": (RUN / "stopped.json", 614,
                            "5f4725c9140bb6e06e8624aa2b7f4990ed35507d5f27e63fe5106916c9c7b335"),
    "outer_terminal": (RUN / "terminal.json", 1034,
                       "7a7375cc820cecc461cce6e7fa2fd9b1f1ee4d2672ee7799b7421508bc08f1a2"),
    "trial_plan": (TRIAL / "stage/plan.json", 215109, "414394c11ab9350b1a3725cfdf0426821b2a038ff528f2576ae5322e38ee33ea"),
    "trial_stage": (TRIAL / "stage/stage.UNISSUED.json", 5018,
                    "a6ba8c3afbf2c296c14b2173f970ed4febcd30a6ef78deb8b1a8a39fc4cafdcb"),
    "trial_binding": (TRIAL / "binding.ROOT.ISSUED.json", 7685,
                      "711f8955417ffa5beac651eded698350f4007a6b921a1dc3ee7cf88d293855e8"),
    "inherited_boot_artifacts": (GUEST / "boot-artifacts.json", 1947,
                                 "12c2ef60359cfcdef8c6f0a632e9879a8ccb233b27c94205973273c0c2302bff"),
}


def lock(rows):
    return "".join(f"{name} {version}\n" for name, version in sorted(rows.items())).encode("ascii")


def selection(original, catalog):
    rows = I.inventory(original)
    protected = {row["name"]: row["protected_version"] for row in catalog["packages"]}
    I.require(len(catalog["packages"]) == len(protected) == 201 and protected.get(G.PACKAGE) == G.ORIGINAL
              and all(rows.get(name) == version for name, version in protected.items()),
              "Original inventory must match all 201 protected package selections")
    I.require(rows[G.PACKAGE] == G.ORIGINAL and all(rows[name] == version for name, version in VENDOR.items())
              and rows.keys().isdisjoint(I.PROJECT), "Expected the original GLib and vendor GTK/JBIG/TIFF")
    candidate = lock(rows | {G.PACKAGE: G.COMPATIBLE})
    I.require(I.body_pin(candidate) == G.COMPATIBLE_BASELINE, "Vendor candidate lock differs from installed evidence")
    return candidate, lock(protected | {G.PACKAGE: G.COMPATIBLE})


def verify_prepare(receipt, review):
    transaction = receipt["transaction"]
    I.require(receipt["status"] == "PASS_PREPARE_ONLY" and receipt["commit_count"] == 0
              and transaction["signer"] == I.ALARM_FINGERPRINT and transaction["alarm_key"] == I.ALARM_KEY
              and transaction["capture"] == review["capture"] and transaction["projection"] == review["projection"],
              "Expected the signature-required preparation against the captured ALPM inventory")
    for label, version, start, starting_db in (
        ("forward", G.COMPATIBLE, I.BASELINE, "ACTUAL_CAPTURE_COPY"),
        ("reverse", G.ORIGINAL, G.COMPATIBLE_BASELINE, "PROJECTED_VERSION_AND_IDENTICAL_HARD_RELATIONS"),
    ):
        phase = transaction[label]
        I.require(phase["add"] == {G.PACKAGE: version} and phase["remove"] == {} and phase["questions"] == []
                  and phase["commit_called"] is False and phase["local_install_reason"] == 1
                  and phase["lock"] == start and phase["starting_db"] == starting_db,
                  "Unexpected ALPM prepare scope or starting database: " + label)
    new = review["packages"]["glib2_candidate"]["relations"]
    expected = {plural: new[singular] for plural, singular in (
        ("depends", "depend"), ("provides", "provides"), ("conflicts", "conflict"), ("replaces", "replaces"))}
    I.require(transaction["forward"]["hard_relations"] == transaction["reverse"]["hard_relations"] == expected,
              "Prepared ALPM relations differ from the archive audit")
    return transaction


def verify_trial(source, refs):
    readback, observation, terminal, plan = (source[key] for key in
        ("stopped_readback", "stopped_observation", "outer_terminal", "trial_plan"))
    empty = [{"containers": [], "qemu": []}] * 2
    I.require(readback["nonce"] == observation["nonce"] == terminal["nonce"] == plan["nonce"]
              and readback["observation"] == refs["stopped_observation"]["pin"] and readback["disk"] == observation["disk"]
              and observation["absence"] == terminal["absence"] == empty and terminal["attach_exit"] == 0
              and observation["container"]["exit"] == 0 and observation["container"]["removed"] is True
              and observation["held"] is False
              and observation["qemu"] == dict(exit=0, output_complete=True, reaped=True, signals=[], timeout=False)
              and readback["original_asahi"] == I.ASAHI_PASS, "Expected the passed and retired exact Asahi629 trial")
    row = readback["checkpoint"]
    glib = row["glib_compat"]
    I.require(row["status"] == "PASS_ASAHI629_JBIG_TIFF_ROUND_TRIP" and row["trust"]["policy"] == "Required TrustedOnly"
              and glib["profile"] == G.PROFILE and glib["failure"] is None,
              "The installed GLib compatibility profile did not pass")
    groups = []
    for (label, (old, new)), action in zip(G.TRANSACTIONS.items(), ("upgraded", "downgraded"), strict=True):
        I.require(glib["transactions"][label] == dict(add={G.PACKAGE: new}, remove={}, conflicts=[]),
                  "Unexpected observed GLib transaction: " + label)
        groups.append([[action, G.PACKAGE, f"{old} -> {new}"]])
    I.require(glib["alpm"] == groups, "The guest journal must show one exact GLib upgrade and downgrade")
    for label, version in G.PHASES.items():
        phase = glib["phases"][label]
        compatible = label == "compatible"
        proof = glib["trust"][version]["proof"]
        I.require(phase == dict(lock=G.COMPATIBLE_BASELINE if compatible else I.BASELINE, platform=I.PLATFORM,
                                reasons={G.PACKAGE: 1}, payloads=G.PAYLOADS[version])
                  and proof["primary"] == proof["signing"] == I.ALARM_FINGERPRINT,
                  "Unexpected installed, signed GLib snapshot: " + label)
    vendor = {}
    payloads = {path: pin for pkg in I.OFFICIAL for path, pin in I.PROVIDER_FILES[pkg].items()}
    for label in ("baseline", "restoration"):
        phase = row["phases"][label]
        runtime = phase["runtime"]
        I.require(phase["lock"] == G.COMPATIBLE_BASELINE and phase["platform"] == I.PLATFORM
                  and phase["provider_reasons"] == dict.fromkeys(I.OFFICIAL, 1) and phase["tiffgt"] == "OFFICIAL"
                  and phase["provider_files"] == payloads
                  and runtime["status"] == "PASS" and runtime["uid"] == runtime["gid"] == 65534
                  and len(runtime["loaders"]) == 8 and set(runtime["probes"]) ==
                  {"gtk", "openjpeg", "pipewire", "roundtrip", "spandsp", "tificc"},
                  "Vendor GTK/TIFF runtime checkpoint differs: " + label)
        vendor[label] = dict(lock=phase["lock"], provider_files=payloads, viewer="OFFICIAL_PAYLOAD_PRESENT",
                             uid=runtime["uid"], probes=sorted(runtime["probes"]), loader_count=len(runtime["loaders"]))
    return dict(nonce=readback["nonce"], platform=I.PLATFORM, protected_paths=362, glib=glib["phases"],
                alpm_journal=groups, glib_trust={v: row["proof"] for v, row in glib["trust"].items()}, vendor=vendor)


def assemble(evidence, protected_catalog=REPO / CATALOG):
    refs, source = {}, {}
    for key, (relative, size, digest) in INPUTS.items():
        path = evidence / relative
        pin = I.pin(size, digest)
        source[key] = json.loads(I.read(path, pin))
        refs[key] = dict(path=str(path), pin=pin)
    review = source["composition_review"]
    decision = source["protected_decision_input"]
    catalog_pin = I.pin(102377, "78357cbf8fe00bb1ac39467c13b65eadc8880cb62a3013d9f8737b30b0c63a2f")
    I.require(all(review["protected_catalog"][key] == value for key, value in catalog_pin.items()),
              "Catalog approval input differs from the composition audit")
    catalog = json.loads(I.read(protected_catalog, catalog_pin))
    start = I.read(evidence / GUEST / "rollback.lock", I.BASELINE)
    candidate, proposed = selection(start, catalog)
    I.require(decision["status"] == "UNAPPROVED" and decision["original_stock_mismatch"] == {}
              and decision["protected_name_deltas_glib_only"] ==
              {G.PACKAGE: dict(before=G.ORIGINAL, after=G.COMPATIBLE)}, "Decision input must select only GLib")
    prepare = verify_prepare(source["mechanical_prepare"], review)
    trial = verify_trial(source, refs)
    stage = source["trial_plan"]
    binding = source["trial_binding"]
    stage_receipt = source["trial_stage"]
    I.require(binding["nonce"] == stage_receipt["nonce"] == trial["nonce"]
              and binding["plan"] == stage_receipt["base_plan"] and stage_receipt["plan"] == refs["trial_plan"]["pin"]
              and source["outer_terminal"]["stage"] == refs["trial_stage"]["pin"]
              and binding["media"] == stage["manifest"] and binding["references"]["seed"] == stage["media"]["seed"]
              and stage["media"]["files"]["rollback.lock"] == I.BASELINE,
              "The boot and seed pins must belong to the retained Asahi629 run")
    packages = review["packages"]
    retained = {name: I.PROVIDERS[name] for name in I.OFFICIAL} | {"gtk4": I.CONSUMER_ARCHIVES["gtk4"]}
    for name, row in retained.items():
        media = stage["media"]["files"] if name == "gtk4" else stage["jbig_tiff_media"]
        path = ("forward/" if name == "gtk4" else G.SCOPE) + row["filename"]
        I.require(media[path] == row["archive"] and media[path + ".sig"] == row["signature"],
                  "Retained vendor media differ: " + name)
    glib = {}
    for label, version in (("glib2_restore", G.ORIGINAL), ("glib2_candidate", G.COMPATIBLE)):
        row = packages[label]
        archive, signature = G.ARCHIVES[version]
        expected = {key: {k: row[key][k] for k in ("bytes", "sha256")} for key in ("archive", "signature")}
        media_path = G.SCOPE + G.filename(version)
        I.require(expected == dict(archive=archive, signature=signature)
                  and stage["jbig_tiff_media"][media_path] == archive
                  and stage["jbig_tiff_media"][media_path + ".sig"] == signature
                  and row["version"] == version and row["signer"] == I.ALARM_FINGERPRINT
                  and row["recipe"]["exact_recipe"] == "MATCH"
                  and row["recipe"]["signed_buildtime_sha256"] == decision["recipe_inputs"][label]["pkgbuild"]["sha256"],
                  "GLib archive, recipe, or guest media pins differ from the candidate: " + version)
        recipe = decision["recipe_inputs"][label]
        recipe_dir = evidence / REVIEW / "recipe-inputs" / f"glib2-{version}"
        I.read(recipe_dir / "PKGBUILD", recipe["pkgbuild"])
        for name, ref in recipe["ancillary"].items():
            I.read(recipe_dir / name, {key: ref[key] for key in ("bytes", "sha256")})
        glib[version] = dict(row, recipe_inputs=dict(recipe, path=str(recipe_dir)))
    exports = review["glib_exports"]
    I.require(len(review["hard_glib_dependents"]) == 91 and review["gtk_glib_symbol_name_count"] == 1535
              and len(exports) == 6 and all(not item["removed_symbols"] and item["original_needed"] == item["candidate_needed"]
                                             for item in exports.values())
              and review["new_path_ownership_conflicts"] == {} and review["glib_install_scriptlets"] == []
              and all(not paths for phase in review["protected_overlap"].values() for paths in phase.values()),
              "Unexpected reverse-dependency, ELF, ownership, or protected-path results")
    kernel = source["inherited_boot_artifacts"]
    I.require(all(phase["restored"] == kernel["baseline"] for phase in kernel["phases"].values()),
              "The inherited Asahi629 initramfs baseline was not restored")
    locks = {"original.lock": start, "candidate.lock": candidate, "proposed-protected.lock": proposed}
    manifest = dict(kind=KIND, approval_status="UNAPPROVED", status="HOLD_PERMANENT_SELECTION",
                    inputs=refs, protected_catalog=dict(path=str(CATALOG), pin=catalog_pin),
                    protected_package_count=201, protected_package_versions_preserved=200,
                    protected_delta={G.PACKAGE: dict(before=G.ORIGINAL, after=G.COMPATIBLE)},
                    lock_pins={name: I.body_pin(body) for name, body in locks.items()},
                    vendor_retained=retained, glib_archives=glib, glib_prepare=prepare, installed_evidence=trial,
                    inherited_base=dict(references=binding["references"], control_boot_receipts=binding["control_boot"],
                                        trial_preview_manifest=stage["manifest"], trial_preflight=stage["media"]["preflight"],
                                        boot_artifacts=kernel,
                                        locks={key: stage["media"]["files"][key] for key in
                                               ("baseline.lock", "forward.lock", "rollback.lock")}),
                    dependency_audit=dict(hard_reverse_packages=review["hard_glib_dependents"],
                                          gtk_import_count=review["gtk_glib_symbol_name_count"],
                                          glib_exports=review["glib_exports"], glib_hooks=review["glib_hooks"],
                                          new_path_ownership_conflicts=review["new_path_ownership_conflicts"]),
                    qualification=qualification())
    return manifest, locks


def qualification():
    return dict(
        established="Signed in-guest upgrade and downgrade with no reboot, using generic R132 in emulated AArch64 16 KiB",
        proposed_install=dict(base="Exact Asahi629 after the inherited forward and three-version reversal",
                             precondition="original.lock", retain="candidate.lock", before_graphical_login=True),
        inverse=dict(precondition="candidate.lock", restore="original.lock", restore_version=G.ORIGINAL,
                     note="The exact inverse restores the original GTK/GIO mismatch. Qualify a recovery console independent of GTK."),
        cold_boot_with_candidate="NOT RUN", installed_asahi_boot_chain_with_candidate="NOT RUN",
        boot_and_session_recovery="NOT RUN", physical_m2_apple_j413="NOT RUN", physical_m2_apple_j415="NOT RUN",
        production_signed_release="NOT RUN",
        next_trial=["Verify detached ALARM signatures on both exact GLib archives; refuse an unsigned candidate before commit",
                    "From the exact Asahi629 original lock apply only the signed GLib upgrade and verify candidate.lock",
                    "Cold boot the retained candidate, verify protected paths and run ordinary-user GTK TIFF, vendor tiffgt, "
                    "NetworkManager, PipeWire and Hyprland/portal checks",
                    "Use the supported recovery path to perform the exact signed inverse, verify original.lock, protected paths "
                    "and active old GLib SONAMEs, then verify console/boot recovery independently",
                    "Qualify the same selected composition and installed Asahi boot/recovery route on apple,j413 and apple,j415"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--protected-catalog", type=Path, default=REPO / CATALOG,
                        help="Path to the retained, checksum-pinned protected archive catalog")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        manifest, locks = assemble(args.evidence.resolve(strict=True), args.protected_catalog)
        args.output.mkdir(mode=0o700)
        for name, body in locks.items():
            (args.output / name).write_bytes(body)
        receipt = json.dumps(manifest, indent=2, sort_keys=True).encode() + b"\n"
        (args.output / "candidate.json").write_bytes(receipt)
    except (LookupError, OSError, ValueError) as error:
        parser.exit(1, f"Vendor GLib composition refused: {error}\n")
    print(json.dumps(dict(status=manifest["status"], receipt=I.body_pin(receipt)), sort_keys=True))


if __name__ == "__main__":
    main()
