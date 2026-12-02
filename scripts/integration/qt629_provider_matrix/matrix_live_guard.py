# SPDX-License-Identifier: MIT
"""Select the separately granted live Qt matrix in the pinned attempt-08 owner."""

from pathlib import Path
from runpy import run_path


REPLAY = run_path(str(Path(__file__).resolve().with_name("matrix_guard.py")))
REPLAY_RENDER = REPLAY["render"]
LANE = REPLAY["LANE"]
ACTOR_ENTRY = "/src/scripts/integration/qt629_provider_matrix/matrix_live_actor.py"
AUTH_KIND = "QT629_PROVIDER_MATRIX_LIVE_ROOT_AUTHORITY_V1"
READINESS_KIND = "QT629_PROVIDER_MATRIX_LIVE_READINESS_UNISSUED_V1"
READINESS_ROLE = Path("/inputs/live-readiness.json")
QUIET_ROLE = Path("/inputs/quiet-observation.json")

AUTHORITY_CHECK = r'''
def verify_matrix_live_authority(value, roles, args):
    required = {Path("@READINESS@"), Path("@QUIET@"), Path("/inputs/authority.json")}
    need(required <= roles.keys(), "Expected the exact live readiness, quiet and coordinator grant roles")
    authority, authority_pin = selected(roles[Path("/inputs/authority.json")][0])
    readiness, readiness_pin = selected(roles[Path("@READINESS@")][0])
    quiet_pin = C.read(roles[Path("@QUIET@")][0], CAP, collect=False)[1]
    need(type(authority) is dict and authority.keys() == {
             "kind", "issuer", "nonce", "preparation", "replays", "quiet", "readiness", "actor_source", "argv_sha256",
         }
         and authority["kind"] == "@AUTH_KIND@" and authority["issuer"] == "Root"
         and authority_pin == value["authority"] and authority["readiness"] == readiness_pin
         and authority["quiet"] == quiet_pin
         and authority["nonce"] == value["nonce"] and authority["preparation"] == value["preparation"]
         and authority["argv_sha256"] == CAPSULE["argv_digest"](value["expected_qemu"])
         and type(authority["replays"]) is dict and authority["replays"].keys() == {"cold", "warm"},
         "Expected the separately issued exact Qt matrix live grant")

    need(type(readiness) is dict and readiness.get("kind") == "@READINESS_KIND@"
         and "authority" in readiness and readiness["authority"] is None and readiness.get("execution") == "NOT RUN"
         and readiness["actor_preparation"] == authority["preparation"]
         and all(readiness[key] == authority[key] for key in ("nonce", "argv_sha256", "quiet", "replays")),
         "The Qt matrix live grant does not match sealed readiness")
    live = readiness["live"]
    name, unit = names(value["case"], value["nonce"])
    need(type(live) is dict and live["actor_source"] == authority["actor_source"]
         and live["expected_qemu"] == value["expected_qemu"] and live["actor_argv_prefix"] == args[:4]
         and live["roles"] == value["roles"] and (live["container"], live["scope"]) == (name, unit),
         "The Qt matrix live invocation differs from sealed readiness")
    actor = SOURCE / Path(args[2]).relative_to("/src")
    owner = Path(__file__).resolve()
    need(C.read(actor, CAP, collect=False)[1] == live["actor_source"]
         and C.read(owner, CAP, collect=False)[1] == live["owner_source"],
         "The Qt matrix live actor or owner source differs from sealed readiness")


'''


def render(raw, source_root):
    """Preserve the guarded owner and add live-only grant and readiness validation."""
    projected = REPLAY_RENDER(raw, source_root)
    check = AUTHORITY_CHECK
    for marker, value in (
        ("@AUTH_KIND@", AUTH_KIND), ("@READINESS_KIND@", READINESS_KIND),
        ("@READINESS@", str(READINESS_ROLE)), ("@QUIET@", str(QUIET_ROLE)),
    ):
        check = check.replace(marker, value)
    before_entry = repr(REPLAY["ACTOR_ENTRY"]).encode()
    replacements = (
        (f"CASES = {REPLAY['REPLAY_CASES']!r}".encode(), b"CASES = ('live',)"),
        (b"entry = " + before_entry, b"entry = " + repr(ACTOR_ENTRY).encode()),
        (b"def args_and_roles(value, work):", check.encode() + b"def args_and_roles(value, work):"),
        (b"    return args, roles\n", b"    verify_matrix_live_authority(value, roles, args)\n    return args, roles\n"),
    )
    for before, after in replacements:
        if projected.count(before) != 1:
            raise ValueError("Expected one exact matrix live owner selection seam")
        projected = projected.replace(before, after, 1)
    compile(projected, "matrix-live-owner.py", "exec")
    return projected
