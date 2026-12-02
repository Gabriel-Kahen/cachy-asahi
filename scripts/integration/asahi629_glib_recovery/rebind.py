# SPDX-License-Identifier: MIT
"""Stage exact public inputs for both runners without issuing authority or opening a raw image."""
import argparse
import json
from pathlib import Path
from runpy import run_path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
from common import NONCE, PACKET_SHA, absolute, dump, encode, json_file, need, pin, read, syncdir
from cold_actor import ACTOR_IMAGE, GUEST_SOURCES, TOOLS

SOURCE_NAMES = ("cold_actor.py", "common.py", "console.py", "forward.py", "forward_guest.py", "guest_b.py",
                "handoff.py", "observe.py", "owner_capture.py", "raw_ext4.py", "rebind.py", "run_forward.py")
OLD = "50f681eb81af08551fbbcc661577d3d154e79c56837a6773849800dc8a774817"
FRESH = "ca7226387caad15508c2a1853a5a75c996f366cc824713e7b1095aef90a921f8"
STAGE_KIND = "ASAHI629_GLIB_TWO_LIFETIMES_UNISSUED_V1"


def join(old, fresh, link):
    diff = {k for k in fresh["files"] if fresh["files"][k] != old["files"][k]}
    changed_rows = {k for k in fresh["packages"]["forward"]
                    if fresh["packages"]["forward"][k] != old["packages"]["forward"][k]}
    other = (set(old) | set(fresh)) - {"files", "keys", "packages", "test_review"}
    need(link["status"] == "PASS_FRESH_PREVIEW_MATCHES_GLIB_BASE_OPERANDS"
         and link["authority_issued"] is False
         and old["files"].keys() == fresh["files"].keys() and len(old["files"]) == 767
         and old["packages"]["forward"].keys() == fresh["packages"]["forward"].keys()
         and old["packages"]["rollback"] == fresh["packages"]["rollback"]
         and old["keys"].keys() == fresh["keys"].keys()
         and all(old["keys"][k] == fresh["keys"][k] for k in old["keys"] if k != "preview-test")
         and all(old[k] == fresh[k] for k in other)
         and len(changed_rows) == 5 and changed_rows == set(link["changed_project_signer_rows"])
         and len(diff) == 7 and diff == set(link["changed_test_only_files"])
         and len(fresh["files"]) - len(diff) == link["same_file_pins"], "Unexpected Preview transport delta")
    allowed = {"keys/preview-test.gpg", "evidence/test-review.json"}
    for name in changed_rows:
        prior, next_ = old["packages"]["forward"][name], fresh["packages"]["forward"][name]
        need(prior["scope"] == next_["scope"] == "project-test"
             and prior["signer"] == old["keys"]["preview-test"]["fingerprint"]
             and next_ == prior | {"signer": fresh["keys"]["preview-test"]["fingerprint"]},
             "Preview refresh moved a non-TEST archive or role")
        allowed.add(next_["archive"] + ".sig")
    need(diff == allowed and old["keys"]["preview-test"]["fingerprint"] != fresh["keys"]["preview-test"]["fingerprint"],
         "Expected only TEST certificate, review and Preview signatures to change")
    return sorted(diff)


def create(packet, preview, link_path, output, nonce):
    packet, preview, link_path, output = map(absolute, (packet, preview, link_path, output))
    need(NONCE.fullmatch(nonce) and not output.exists() and output.parent.is_dir(), "Fresh private stage and nonce required")
    selected, packet_pin = json_file(packet / "PACKET.UNISSUED.json", PACKET_SHA)
    fresh, fresh_pin = json_file(preview / "manifest.json", FRESH)
    previous = selected["inherited_inputs"]["historical_preview_manifest"]
    old, old_pin = json_file(Path(previous["path"]), OLD)
    # The coordinator tool writes ordinary pretty JSON with insertion order.
    raw = read(link_path, cap=16 << 10)
    link = json.loads(raw)
    for label, ref in (("glib_packet", packet_pin), ("glib_historical_preview", old_pin), ("fresh_preview", fresh_pin)):
        need({k: link[label][k] for k in ref} == ref, "Coordinator link inputs differ")
    changed = join(old, fresh, link)
    f = run_path(str(HERE / "forward.py"))
    legacy = f["S"].legacy()
    legacy.O.check_manifest(legacy.T, fresh)
    for key in changed:
        legacy.T.read(preview / key, fresh["files"][key], cap=64 << 10)
    inherited_ref = selected["inherited_inputs"]["trial_binding"]
    inherited, _ = json_file(Path(inherited_ref["path"]), inherited_ref["pin"])
    need(nonce != inherited["nonce"], "Lifetime A nonce must be fresh")
    base = {"kind": legacy.G.BOOT, "nonce": nonce, "code": legacy.selection()[1], "manifest": fresh_pin, "media": fresh}
    projected = inherited | {"issuer": None, "nonce": nonce, "media": fresh_pin, "plan": pin(encode(base))}
    need(projected["source"] == legacy.source_pins(), "Historic runner source map differs from readonly source")
    sources = {name: pin(read(HERE / name, cap=256 << 10)) for name in SOURCE_NAMES}
    owned = REPO / "scripts/integration/arm16k_perl5423_vm/frozen/owned_process.py"
    b_sources = {name: sources[name] for name in ("cold_actor.py", "common.py", "console.py", "handoff.py", "raw_ext4.py")}
    b_sources["owned_process.py"] = pin(read(owned, cap=256 << 10))
    for path in GUEST_SOURCES.values():
        read(REPO / path, selected["source"]["reference_files"][path])
    with TemporaryDirectory(dir=output.parent, prefix=".asahi629-round2-") as private:
        root = Path(private)
        record = f["prepare"](legacy, base, packet, root / "forward-stage")
        dump(root / "base-plan.json", base)
        dump(root / "base-binding.UNISSUED.json", projected)
        a_stage = pin(encode(record))
        dump(root / "forward-selection.UNISSUED.json", {
            "kind": f["SELECTION_KIND"], "issuer": None, "approval_status": "UNAPPROVED",
            "nonce": nonce, "authority": pin(encode(projected)), "stage": a_stage,
        })
        dump(root / "cold-authority.TEMPLATE.json", {
            "kind": "ROOT_ASAHI629_GLIB_RECOVERY_COLD_V1", "issuer": None, "approval_status": "UNAPPROVED",
            "nonce": None, "not_before": None, "not_after": None, "packet_sha256": PACKET_SHA,
            "a_observation": None, "guest_contract": None, "sources": b_sources,
            "tools": {name: inherited["tools"][name] for name in sorted(TOOLS)},
        })
        dump(root / "cold-guest.TEMPLATE.json", {
            "kind": "ASAHI629_GLIB_RECOVERY_B_GUEST_V1", "nonce": None,
            "packet_sha256": PACKET_SHA, "root_uuid": "725346d2-f127-47bc-b464-9dd46155e8d6",
            "input_uuid": None, "result_uuid": None, "password_hash_sha256": None,
            "challenges": dict.fromkeys(("candidate", "inverse", "restored", "finish")),
        })
        binding = {"kind": STAGE_KIND, "authority": None, "execution": "NOT RUN", "a_nonce": nonce,
                   "actor_image": ACTOR_IMAGE, "packet": packet_pin, "fresh_preview": fresh_pin,
                   "historical_preview": old_pin, "changed_test_only_files": changed, "coordinator_link": pin(raw),
                   "base_binding": pin(encode(projected)), "forward_stage": a_stage, "source": sources,
                   "inherited_image_checks": "DEFERRED_TO_ISSUED_ENTRY",
                   "preview_window": fresh["keys"]["preview-test"]}
        dump(root / "RUNNER.UNISSUED.json", binding)
        syncdir(root)
        need(not output.exists(), "Stage destination appeared while staging")
        root.rename(output)
        syncdir(output.parent)
    return binding


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ("packet", "preview", "link", "output"):
        parser.add_argument("--" + role, type=Path, required=True)
    parser.add_argument("--a-nonce", required=True)
    args = parser.parse_args()
    value = create(args.packet, args.preview, args.link, args.output, args.a_nonce)
    print(json.dumps({"binding": pin(encode(value)), "status": "PASS_STAGED_UNISSUED_SOURCE_INPUTS"}, sort_keys=True))


if __name__ == "__main__":
    raise SystemExit(main())
