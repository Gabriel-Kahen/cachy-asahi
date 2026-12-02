# SPDX-License-Identifier: MIT
"""Attribute raw stopped ScreenCast evidence to the sealed Qt parity phases."""

from pathlib import Path
from runpy import run_path


HERE = Path(__file__).resolve().parent
FUSE = HERE.parent / "qt629_portal_fuse_probe"
QT = run_path(str(HERE.parent / "qt612_r132_replacement/readback.py"))
C, P, need = QT["C"], QT["P"], QT["need"]
MATRIX = run_path(str(HERE / "checkpoints.py"))
DOCUMENTS = run_path(str(FUSE / "receipt.py"))
PHASE = run_path(str(HERE / "phase_sources.py"))
PHASE_RECEIPT = PHASE["paths"](HERE)[PHASE["RECEIPT"]]
PORTAL = {"__file__": str(PHASE_RECEIPT)}
raw, _ = C.read(PHASE_RECEIPT, 16 << 10, PHASE["PINS"][PHASE["RECEIPT"]])
exec(compile(raw, str(PHASE_RECEIPT), "exec"), PORTAL)
CAPSULE = run_path(str(FUSE / "screencast_capsule.py"))
KIND = "QT629_PROVIDER_SCREENCAST_STOPPED_V1"
PLAN_KIND = "ASAHI629_EXACT_GUEST_PLAN_V1"
FIELD = "qt_provider_screencast"
PLAN_LIMIT = 512 << 10
PHASE_PROBES = {"replacement": "probe", "restoration": "restoration-probe"}
FILES = {phase + "-screencast.json": PORTAL["LIMIT"] for phase in PHASE_PROBES}
TX_PASS = "PASS_QT629_PROVIDER_ROUND_TRIP"
TX_HOLDS = {
    "HOLD_QT629_BASELINE_PRECOMMIT", "HOLD_QT629_OFFICIAL_RESTORATION_VERIFIED",
    "HOLD_QT629_DISCARD_CLONE",
}


def exact_plan(raw, expected):
    need(type(raw) is bytes and C.check_pin(expected, PLAN_LIMIT) and C.pin(raw) == expected,
         "Selected matrix guest plan pin differs")
    plan = C.json_body(raw, canonical=True)
    nonce = plan.get("nonce")
    need(plan.get("kind") == PLAN_KIND and type(nonce) is str and QT["NONCE"].fullmatch(nonce)
         and not {"screencast_portal", "documents_portal"} & plan.keys(),
         "Expected the distinct Qt matrix guest plan")
    need(plan.get(FIELD) == MATRIX["plan_selection"](nonce, CAPSULE["DOCUMENTS_STOPPED"]),
         "Selected matrix phase plan differs")
    profile = P["plan_profile"](plan.get("qt_replacement"))
    need(profile is not None, "Matrix stopped evidence requires the signed parity profile")
    return plan, profile


def transaction_rows(raw, nonce, profile, disposition, trust_retired):
    limit = QT["EVIDENCE"]["transaction.jsonl"]
    need(type(raw) is bytes and 0 < len(raw) <= limit and raw.endswith(b"\n"),
         "Expected bounded complete journal lines for the returned matrix transaction")
    rows = [C.json_body(line) for line in raw.splitlines()]
    expected = QT["PARITY_JOURNAL_PHASES"]
    phases = tuple(row.get("phase") for row in rows)
    done = disposition.get("status") == TX_PASS
    shape = expected if done else (*expected[:len(phases) - 1], "terminal")
    need(2 <= len(phases) <= len(expected) and phases == shape, "Misordered Qt matrix transaction journal")
    previous = 0
    observations = {}
    timestamps = {}
    for event, row in zip(phases, rows, strict=True):
        stamp = row.pop("at_ns", None)
        row.pop("phase")
        need(type(stamp) is int and previous < stamp < 2**63, "Misordered matrix journal timestamps")
        observations[event], timestamps[event], previous = row, stamp, stamp
    need(trust_retired is None and not done
         or type(trust_retired) is int and previous < trust_retired < 2**63, "Matrix journal follows trust retirement")
    need(observations["entry"] == {"kind": QT["JOURNAL_KIND"], "nonce": nonce,
                                    "parity_profile": C.pin(C.wire(profile))}
         and observations["terminal"] == disposition and disposition.get("kind") == QT["JOURNAL_KIND"]
         and (done or disposition.get("status") in TX_HOLDS), "Stopped matrix checkpoint and journal differ")
    return observations, timestamps


def exact_phase_observations(owner, qt, profile, observations, timestamps):
    """Verify each reached installed inventory and signed commit, including the inverse."""
    baseline, platform = qt.get("baseline.lock"), qt.get("baseline-platform.json")
    need(type(baseline) is type(platform) is bytes, "Expected original inventory and protected files")
    lock_pin, platform_pin = C.pin(baseline), C.pin(platform)
    size, digest = MATRIX["LOCKS"]["vendor"]
    need(lock_pin == C.file_pin(size, digest) == owner.get("inventory", {}).get("rollback")
         and platform_pin == MATRIX["PROTECTED"] == owner.get("platform", {}).get("rollback"), "Matrix baseline differs from Asahi rollback")
    projected, restored = P["project"](baseline, project_version=profile["project_version"])
    packages = P["A"]["package_inventory"](baseline, P["COUNT"])
    need(restored == baseline and packages.get(b"glib2") == MATRIX["GLIB"].encode("ascii"),
         "Expected the original Asahi629 GLib inventory and exact inverse")
    state = C.json_body(platform, canonical=True)
    need(len(state) == 362 and state.get("boot", {}).get("type") == "directory"
         and all(state.get(name, {}).get("type") == "file" for name in (
             "boot/vmlinuz-linux-asahi", "boot/initramfs-linux-asahi.img", "etc/fstab", "etc/crypttab")),
         "Expected all 362 protected boot and mount entries")
    reason = observations["baseline"].get("install_reason")
    need(type(reason) is int and reason in (0, 1), "Invalid matrix baseline install reason")
    for phase, lock in (("baseline", baseline), ("replacement", projected), ("restoration", restored)):
        if phase in observations:
            row = observations[phase]
            need(qt.get(phase + ".lock") == lock and qt.get(phase + "-platform.json") == platform
                 and row == {"inventory": C.pin(lock), "install_reason": reason, "platform": platform_pin}
                 and type(row["install_reason"]) is int, f"Unexpected matrix {phase} lock, install reason or platform")
    review = profile["test_review"]
    wanted = {
        "replacement": (profile["project_archive"], review["signature"], review["fingerprint"]),
        "restoration": (P["PINS"]["official_archive"], P["PINS"]["official_signature"], P["A"]["FINGERPRINT"]),
    }
    trust = observations["trust"]
    signers = trust.get("signers")
    certificate = qt.get("test-certificate.gpg")
    at_trust = timestamps["trust"] // 10**9
    at_commit = max(timestamps.get(phase + "-commit-done", timestamps["trust"])
                    for phase in PHASE_PROBES) // 10**9
    need(trust.keys() == {"policy", "signers", "test_certificate"}
         and trust["policy"] == "Required TrustedOnly"
         and type(signers) is dict and signers.keys() == {value[0] for value in MATRIX["PROVIDERS"].values()}
         and type(certificate) is bytes and C.pin(certificate) == review["certificate"]
         and trust["test_certificate"] == {"pin": review["certificate"], "fingerprint": review["fingerprint"],
                                             "not_before": review["not_before"], "not_after": review["not_after"]}
         and review["not_before"] <= at_trust <= at_commit < review["not_after"],
         "Matrix journal lacks the selected live TEST trust")
    expected_actions = []
    for phase, (archive, signature, fingerprint) in wanted.items():
        incoming, incoming_version = MATRIX["PROVIDERS"][phase]
        outgoing, outgoing_version = MATRIX["VENDOR" if phase == "replacement" else "PROJECT"]
        status = qt.get(phase + "-signature.status")
        need(type(status) is bytes and signers[incoming] == {
            "archive": archive, "signature": signature, "fingerprint": fingerprint, "status": C.pin(status),
        }, f"Matrix {phase} signed operand differs")
        created, expires = QT["signature_status"](status, fingerprint)
        need(created <= at_trust and (expires == 0 or at_commit < expires)
             and (phase != "replacement" or review["not_before"] <= created),
             f"Matrix {phase} signature is outside its reported validity window")
        prepare = phase + "-prepare"
        if prepare not in observations:
            continue
        row = observations[prepare]
        question = {"type": 4, "pair": [[incoming, incoming_version], [outgoing, outgoing_version]], "accepted": True}
        need(row == {"add": {incoming: incoming_version}, "remove": {outgoing: outgoing_version},
                     "install_reason": reason, "questions": [question]}
             and type(row["install_reason"]) is type(row["questions"][0]["type"]) is int
             and row["questions"][0]["accepted"] is True, f"Matrix {phase} is not the exact inverse package pair")
        need(all(observations.get(phase + boundary, {}) == {} for boundary in ("-commit-start", "-commit-done")),
             f"Unexpected matrix {phase} commit rows")
        expected_actions.extend(((b"removed", outgoing.encode(), outgoing_version.encode()),
                                 (b"installed", incoming.encode(), incoming_version.encode())))
    log = qt.get("pacman.log")
    need(type(log) is bytes and len(log) <= QT["EVIDENCE"]["pacman.log"], "Missing bounded Qt action log")
    actions = []
    for line in log.splitlines():
        if any(b"[ALPM] " + action + b" " in line
               for action in (b"installed", b"reinstalled", b"removed", b"upgraded", b"downgraded")):
            match = QT["ALPM_ACTION"].search(line)
            need(match, "Malformed matrix ALPM package action")
            actions.append(match.groups())
    commits = sum(phase + "-commit-done" in observations for phase in PHASE_PROBES)
    pending = any(phase + "-commit-start" in observations and phase + "-commit-done" not in observations
                  for phase in PHASE_PROBES)
    need(actions[:2 * commits] == expected_actions[:2 * commits]
         and actions == expected_actions[:len(actions)] and (pending or len(actions) == 2 * commits),
         "Matrix ALPM log differs from the verified commits and pending inverse")


def validate(plan_raw, plan_pin, owner, qt, *, held):
    """Validate matrix evidence from authenticated stopped namespaces before publication."""
    plan, profile = exact_plan(plan_raw, plan_pin)
    nonce = plan["nonce"]
    need(type(held) is bool and type(qt) is dict, "Expected explicit stopped disposition and captured evidence")
    result = {"kind": KIND, "status": "HOLD" if held else "PASS", "boot_nonce": nonce,
              "plan": plan_pin, "phases": {}, "uncredited": {}}
    present = {phase: qt[phase + "-screencast.json"] for phase in PHASE_PROBES if phase + "-screencast.json" in qt}
    if owner is not None:
        need(type(owner) is dict and owner.get("nonce") == nonce and owner.get("plan") == plan_pin,
             "Stopped owner does not bind the selected matrix plan")
    checkpoint = owner.get("qt_checkpoint") if owner is not None else None
    if checkpoint is None:
        need(held and not present, "Missing stopped checkpoint for retained matrix receipts")
        return result
    need(type(checkpoint) is dict and checkpoint.get("nonce") == nonce, "Stopped matrix checkpoint nonce differs")
    pins = checkpoint.get(FIELD, {})
    need(type(pins) is dict and pins.keys() == present.keys() and all(
        type(raw) is bytes and 0 < len(raw) <= FILES[phase + "-screencast.json"]
        and C.pin(raw) == pins[phase] for phase, raw in present.items()), "Stopped matrix phase pins differ from raw evidence")
    disposition = checkpoint.get("transaction")
    if disposition is None:
        need(held and (not present or "failure" in checkpoint), "Missing terminal matrix transaction")
        result["uncredited"] = pins
        return result
    need(type(disposition) is dict and (held or owner.get("status") == P["PASS629"]
         and "failure" not in checkpoint and disposition.get("status") == TX_PASS),
         "Matrix PASS requires the successful stopped owner and completed transaction")
    rows, times = transaction_rows(qt.get("transaction.jsonl"), nonce, profile, disposition,
                                    owner.get("trust_retired_at_ns"))
    if disposition["status"] == TX_PASS:
        restored = qt.get(QT["RESTORED_REPORT"])
        need(type(restored) is bytes and disposition == {
            "kind": QT["JOURNAL_KIND"], "status": TX_PASS, "last_verified": "restoration",
            "failure_phase": None, "error": None, "restored_runtime_probe": C.pin(restored),
        }, "Completed matrix terminal does not bind restored runtime evidence")
    successful = {phase for phase, probe in PHASE_PROBES.items()
                  if rows.get(probe) == {"status": "PASS", "error": None}}
    need(present.keys() == successful and (held or successful == PHASE_PROBES.keys()),
         "Stopped matrix receipts differ from successful installed checkpoint probes")
    if not successful:
        return result
    documents_owners = set()
    exact_phase_observations(owner, qt, profile, rows, times)
    for phase, raw in present.items():
        entry = plan[FIELD]["phases"][phase]
        inventory = qt[phase + ".lock"]
        receipt = PORTAL["validate"](C.json_body(raw, canonical=True), entry["request_nonce"], DOCUMENTS["validate"],
                                     phase_provider=MATRIX["PROVIDERS"][phase], boot_nonce=nonce)
        MATRIX["attribute"](receipt, inventory, phase=phase, run_nonce=nonce)
        documents = receipt["documents"]["retirement"]["readiness"]["documents"]
        identity = (documents["mount_namespace"], documents["pid"], documents["start_ticks"])
        need(identity not in documents_owners, "Qt ScreenCast phases reused a live Documents identity")
        documents_owners.add(identity)
        result["phases"][phase] = {
            "receipt": pins[phase], "inventory": entry["inventory"], "provider": entry["provider"],
            "request_nonce": entry["request_nonce"], "checkpoint_at_ns": times[phase],
            "probe_at_ns": times[PHASE_PROBES[phase]],
        }
    return result
