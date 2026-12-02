#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Stage or verify an unissued, prepare-only Asahi629 add-on packet."""

import argparse
from pathlib import Path
from runpy import run_path
import shutil
import sys
from types import SimpleNamespace

INSTALL = Path(__file__).resolve().parents[1]
T = SimpleNamespace(**run_path(str(INSTALL / "overlay583_trial/trial.py")))
O = run_path(str(INSTALL / "asahi629_trial/operands.py"))
BASE = "583f9d77cfceedb9d92575c8e80fa74aaa58b493"
KIND = "ASAHI629_ADDON_UNISSUED_V1"


def pin(size, digest):
    return dict(bytes=size, sha256=digest)


COVERAGE = pin(531412, "843edb4a1cb295148c586aee8ca6808930210874827ae9ae95087116c5b68d31")
PLATFORM = pin(88933, "b4d84a4eacba5e57264bdaca91b68034e87cbd4d997975c55e1f2da3688218a7")
CANDIDATES = {
    "cachy-asahi-topmem": {
        "version": "0.1.0-1",
        "preparation": pin(9895, "d3525a965389941620e02b85da20364fad1dc25387d8c2483ddc21e57dc1c6ef"),
        "status": "PASS_TOPMEM_ASAHI629_PREPARE_ONLY",
        "archive_name": "cachy-asahi-topmem-0.1.0-1-any.pkg.tar.xz",
        "archive": pin(8092, "583ffacd614bd741722486d5fbc64b79bb283d62c87974063fc1484dfcbe199b"),
        "payload_count": 4,
        "runtime": {
            "entrypoint": ["/usr/bin/cachy-asahi-topmem", "--json", "--limit", "50"],
            "assertions": [
                "Use a dedicated ordinary fixture UID and a bounded owned helper with resident memory.",
                "Require the helper PID in the report with positive VmRSS while the same process is alive.",
                "Retire the owned helper and verify the fixture home and configuration preimages at removal.",
            ],
        },
    },
    "cachy-asahi-fish-bang-bang": {
        "version": "0.1.0-2",
        "preparation": pin(13145, "1e4445c00e35bc2620cd08d8e1bf769dec78a4d8184565441a52ad9460535e94"),
        "status": "PASS_FISH_BANG_BANG_ASAHI629_PREPARE_ONLY",
        "archive_name": "cachy-asahi-fish-bang-bang-0.1.0-2-any.pkg.tar.xz",
        "archive": pin(9652, "542585b5c6d50f379deca86cc394afbb0eca51174ee9e11d7ec895181ef73f8e"),
        "payload_count": 7,
        "runtime": {
            "entrypoint": ["/usr/bin/fish", "--no-config", "--interactive"],
            "assertions": [
                "Use an ordinary-user PTY and isolated HOME and XDG state with exact Fish Preview present.",
                "Source the installed opt-in wrapper explicitly and check !! and !$ without executing edited buffers.",
                "Exercise repeated source and preserve a preexisting affected binding and user-owned guarded source line.",
                "After removal start a fresh Fish, verify the guarded source is inert, and retain the same user configuration.",
            ],
        },
    },
}
PROFILES = {"forward": "forward.lock", "restored": "rollback.lock"}
COMMON = ("coverage.json", "preparation.json", "protected-platform.json")
PACKET = "packet.UNISSUED.json"


def encoded_lock(rows):
    return "".join(f"{name} {version}\n" for name, version in sorted(rows.items())).encode("ascii")


def prepared_profiles(receipt, name, version, originals):
    result = {}
    for profile, base_lock in originals.items():
        record = receipt["profiles"][profile]
        rows = T.canonical_lock(base_lock, 629)
        T.need(name not in rows, f"{name} already present in {profile}")
        candidate = encoded_lock(rows | {name: version})
        begin, end = T.pin(base_lock), T.pin(candidate)
        T.need((record["start_packages"], record["planned_packages"], record["restored_packages"]) == (629, 630, 629)
               and record["start_lock_identity"] == record["restored_lock_identity"] == begin
               and record["projected_lock_identity"] == end, f"Changed {profile} prepared lock")
        for phase, add, drop, origin in (("add", 1, 0, "transition"), ("remove", 0, 1, "local")):
            checked = record["phases"][phase]
            operand = [{"name": name, "version": version, "repo": origin}]
            T.need(checked["status"] == "PASS-private-metadata-prepare"
                   and checked["prepare_exit"] == 0 and checked["final_candidate_exact"] is True
                   and checked["commit_called"] is False and checked["hooks_run"] is False
                   and checked["add"] == operand * add and checked["remove"] == operand * drop
                   and not (checked["questions"] or checked["errors"] or checked["callback_errors"]),
                   f"Changed {profile} {phase} prepare")
        result[profile] = candidate
    return result


def packet(name, definition, originals, coverage, preparation, platform, archive):
    version = definition["version"]
    receipt, closure = (T.decode(raw) for raw in (preparation, coverage))
    artifact = receipt["artifact"]
    payload = artifact["owned_payload"]
    protected = T.decode(platform)
    T.need(closure["status"] == "PASS_RECONCILIATION_UNAPPROVED" and closure["repo_base"] == BASE
           and closure["counts"]["forward"] == closure["counts"]["rollback"] == 629
           and name in closure["project"]["development_selected_absent"],
           "Expected accepted Asahi629 absence evidence")
    T.need(receipt["status"] == definition["status"] and receipt["source_revision"] == BASE
           and receipt["development_selected"] is True and receipt["release_selected"] is False
           and artifact["archive_name"] == definition["archive_name"]
           and artifact["archive"] == definition["archive"] == T.pin(archive)
           and artifact["architecture"] in {"aarch64", "any"}
           and artifact["signature"] == "unsigned" and receipt["install"] == "NOT RUN",
           "Expected exact unsigned development package")
    T.need(len(protected) == receipt["starting_evidence"]["protected_path_count_observed"] == 362
           and T.pin(platform) == receipt["starting_evidence"]["protected_path_snapshot"] == PLATFORM
           and len(payload) == definition["payload_count"]
           and not ({str(parent) for leaf in payload for parent in Path(leaf).parents} | set(payload)) & protected.keys()
           and not receipt["starting_evidence"]["declared_ownership_conflicts"],
           "Protected platform or package ownership evidence differs")
    projections = prepared_profiles(receipt, name, version, originals)
    contents = dict(zip(COMMON, (coverage, preparation, platform), strict=True))
    contents[definition["archive_name"]] = archive
    profiles = {}
    for profile, phase in (("forward", "forward"), ("restored", "rollback")):
        original, projected = originals[profile], projections[profile]
        protected_packages = closure["protected"][phase]
        rows = T.canonical_lock(original, 629)
        T.need(len(protected_packages) == 201
               and all(rows[pkg] == value for pkg, value in protected_packages.items()),
               f"{profile} protected package tuple differs")
        leaves = {"before_lock": f"{profile}.before.lock", "added_lock": f"{profile}.added.lock",
                  "package_protection": f"{profile}.protected-packages.lock"}
        contents.update({leaves["before_lock"]: original, leaves["added_lock"]: projected,
                         leaves["package_protection"]: encoded_lock(protected_packages)})
        profiles[profile] = dict(leaves, expected_counts=[629, 630, 629],
                                 inverse_lock=leaves["before_lock"])
    metadata = {
        "kind": KIND,
        "source_revision": BASE,
        "status": "UNISSUED_PREPARE_ONLY",
        "package": {
            "name": name, "version": version, "archive": definition["archive_name"],
            "source_inputs": artifact["source_inputs"], "build_source": artifact["build_source"],
            "runtime_dependencies": artifact["runtime_dependency"], "owned_payload": payload,
        },
        "review_owner": "Asahi629 package coverage workstream",
        "live_owner": None,
        "authority": None,
        "detached_signature": None,
        "public_test_key": None,
        "default_review_profile": "restored",
        "profiles": profiles,
        "expected_add": {"add": {name: version}, "remove": {}, "questions": []},
        "expected_inverse": {"add": {}, "remove": {name: version}, "questions": []},
        "review_requirements": [
            "Bind one profile, exact archive, fresh detached TEST signature and public certificate, and one-use owner.",
            "Require trusted local-file signatures and refuse absent or mismatched signatures before commit.",
            "Check the initial lock, protected boot and mount entries, absent payload leaves and regular directory ancestry.",
            "Prepare the exact one-package transaction and check its complete delta before committing on an owned guest.",
            "Record package-owned path bytes and modes, unchanged platform and user state, and an ordinary-user probe.",
            "Prepare nonrecursive single-package removal and verify the exact inverse lock, platform and payload removal.",
            "Independently read the stopped guest and verify retirement of the owned helper, guest and temporary trust.",
        ],
        "runtime": definition["runtime"],
        "files": {leaf: T.pin(raw) for leaf, raw in contents.items()},
    }
    contents[PACKET] = T.encoded(metadata)
    return contents


def load_packet_inputs(name, definition, common, archive, before):
    coverage, preparation, platform = (T.read(path, ref, cap=4 << 20) for path, ref in zip(
        common, (COVERAGE, definition["preparation"], PLATFORM), strict=True))
    archive = T.read(archive, definition["archive"], cap=4 << 20)
    originals = {profile: T.read(before(profile, leaf), O["lock_ref"](leaf), cap=65536)
                 for profile, leaf in PROFILES.items()}
    return packet(name, definition, originals, coverage, preparation, platform, archive)


def verify(name, definition, root):
    root = T.ordinary(root)
    contents = load_packet_inputs(name, definition, [root / leaf for leaf in COMMON],
                                  root / definition["archive_name"],
                                  lambda profile, _leaf: root / f"{profile}.before.lock")
    T.need({leaf.name for leaf in root.iterdir()} == contents.keys(), "Unexpected packet file set")
    observed = {}
    for leaf, raw in contents.items():
        T.read(root / leaf, T.pin(raw), cap=4 << 20, observed=observed)
    T.unchanged(observed)
    return T.pin(contents[PACKET])


def place(contents, output):
    output = T.ordinary(output)
    output.mkdir(mode=0o700)
    try:
        for leaf, raw in contents.items():
            path = output / leaf
            with path.open("xb") as stream:
                stream.write(raw)
            path.chmod(0o444)
        output.chmod(0o555)
    except BaseException:
        output.chmod(0o700)
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", choices=sorted(CANDIDATES))
    actions = parser.add_subparsers(dest="action", required=True)
    stage = actions.add_parser("stage")
    for role in ("output", "coverage", "preparation", "platform", "archive", "locks"):
        stage.add_argument("--" + role, type=Path, required=True)
    check = actions.add_parser("verify")
    check.add_argument("packet", type=Path)
    args = parser.parse_args()
    definition = CANDIDATES[args.package]
    try:
        if args.action == "stage":
            contents = load_packet_inputs(args.package, definition,
                                          (args.coverage, args.preparation, args.platform), args.archive,
                                          lambda _profile, leaf: args.locks / leaf)
            place(contents, args.output)
            output = args.output
        else:
            output = args.packet
        sys.stdout.buffer.write(T.encoded({"status": "VERIFIED_UNISSUED", "packet": verify(args.package, definition, output)}))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Add-on packet refused: {error}\n")


if __name__ == "__main__":
    main()
