# Guarded Qt provider matrix replay lane

This lane accepts the reviewed current-TEST Qt preparation and
preserves its exact signed operands, guest plan, and FUSE QEMU argv.
It uses the pinned attempt-08 owner, with distinct matrix actor,
container, scope and label selections. The projection retains its entry
window, memory and swap limits, global exclusivity, output custody and
retirement checks. The actor uses the retained denial fence and rehash
procedure, and adds only the pinned joined code, PID 1 and Qt media to
the base transport. Both replay cases stop at the exact selected QEMU
command.

## Generate and inspect the handoff

From the guarded source checkout, point to the reviewed joined stage
and the retained attempt-08 cache-control source. Keep the original
reviewed joined source checkout available for independent readback.

```sh
owner=scripts/integration/qt629_provider_matrix/guarded_owner.py
python3 -I -B -Werror "$owner" render \
  --stage "$joined_stage" --preparation-sha256 "$joined_sha" \
  --cache-controls "$retained_cache_controls" --output "$guarded_selection"
python3 -I -B -Werror "$owner" verify \
  --selection "$guarded_selection" --selection-sha256 "$guarded_sha"
```

The published preparation pins the actor and guard sources, the
projected owner bytes, case-specific unissued bindings, exact owner
invocations and exact Docker create arguments. Cold and warm share the
joined QEMU argv, with distinct case, binding and custody fields. Only
the actor output mount is writable. Rendering and verifying are
source and metadata operations. The preboot transcript and process
retirement evidence are obtained only during an owned denial.

## Coordinator replay sequence

After claiming the exclusive local slot, start the cold denial. The
operator supplies the independently reviewed guard-selection digest.

```sh
python3 -I -B -Werror "$owner" replay --case cold \
  --selection "$guarded_selection" --selection-sha256 "$guarded_sha"
```

When cold reaches its exact denial and retires, independently select
the cold `owner-terminal.json` digest. Warm rechecks the cold invocation,
case, container, scope, resource envelope and existing denial receipt
before opening its own owner scope.

```sh
python3 -I -B -Werror "$owner" replay --case warm \
  --selection "$guarded_selection" --selection-sha256 "$guarded_sha" \
  --cold-terminal-sha256 "$reviewed_cold_terminal_sha"
```

A live matrix run requires both accepted denial receipts, a later
fresh quiet observation, a separate one-use live authority, and the
guarded live entry and stopped-readback wiring. The cold/warm owner
and actor reject live use of these unissued artifacts. The existing
Preview and Qt TEST trust windows continue to apply to both replays
and to later live admission.
