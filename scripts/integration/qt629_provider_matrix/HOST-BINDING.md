# Unissued Qt provider ScreenCast host binding

The joined host profile keeps the original Asahi629 GLib 2.88.3-1
inventory. It renders the Qt callback dispatch and PID 1 export onto a
private copy of the frozen portal worker. The TEST packet seals the
resulting worker, plan and PID 1, both phase selections, the reviewed
Qt and Weston operands, the archived Documents stopped prerequisite,
and the exact FUSE successor. The frozen vendor worker and standalone
vendor selector retain their original pins.

The matrix maps three phase-specific portal helpers from `frozen/` to
their existing guest paths. Their bytes match the staged sources selected by
`d2dd13a4dd079effb165c4378410bbce7862b33f`. Standalone portal commissioning
keeps its original source paths and bytes. The integration uses the stricter
stopped-reader bind checks and its own host source map. Retained runs use their
sealed checkout. A run from the integrated checkout needs fresh preparation,
denials, and authority.

## Seal and recheck

From the reviewed combined checkout, generate and independently select
the exact source map. The host input JSON has kind
`QT629_PROVIDER_SCREENCAST_HOST_INPUTS_V1` and these fields.

| Input | Selection |
| --- | --- |
| `nonce` | Fresh 32-hex run nonce, distinct from the Qt precursor, Documents and vendor run |
| `history` | `true` for reproducing historical signed inputs. `false` for current, independently verified TEST inputs. |
| `sources` | Path, bytes and SHA-256 of the complete reviewed source map |
| `profile`, `handoff` | Independently selected Qt parity profile and its canonical unissued Qt archive handoff, each with path and pin |
| `test_dir` | Directory holding the public `test-certificate.gpg`, candidate archive and its detached signature from the profile |
| `weston` | Path and pin of the verified Weston fixture receipt |
| `preview_review` | Path and pin of the public-only independently verified Preview TEST transport receipt |
| `vendor_preparation` | Path and pin of the exact stopped vendor attempt 08 preparation from [the input lock](inputs.lock.json), used for frozen boot/provenance operands and guard sources |
| `r132` | Absolute path map for the retained stock `r132_kernel`, `r132_config` and `r132_transport` inputs selected by the Qt handoff |

```sh
matrix=scripts/integration/qt629_provider_matrix
python3 -I -B -Werror "$matrix/host_binding.py" sources > "$source_review"
python3 -I -B -Werror "$matrix/host_binding.py" prepare \
  --inputs "$host_inputs" --inputs-sha256 "$reviewed_inputs_sha" --output "$stage"
python3 -I -B -Werror "$matrix/host_binding.py" verify \
  --output "$stage" --preparation-sha256 "$reviewed_prep_sha"
```

The preparation publishes a fresh directory containing `BASIS.json`,
`PREPARATION.UNISSUED.json`, `code/` and `guest-init.sh`. The Qt operands
and existing Preview, seed and control media are referenced in place.
Reopening rederives the worker, immediate file allowlist, phase plan
and command, and rechecks all selected source/operand pins. The
historical mode cannot pass admission or enter stopped export.

The guarded owner can call
`host_binding.reopen(stage, reviewed_prep_sha, for_admission=True)` to
require the two currently valid TEST selections and exact unissued
stage. For later media assembly, use the retained transport as the
base. Stage the exact `code/` contents and plan and the extra `media`
path/pin roles. Build control media from the sealed PID 1 bytes. The
base transaction still uses the pinned stock R132 artifact for
provenance. QEMU boots the separately verified `ScreenCast-Image` with
the FUSE configuration, 3,072 MiB, read-only boot/input media, and
`cache=none` only on the disposable scratch image.

The joined packet is a handoff to a guarded owner. Run that integration
in a separate reserved slot with the retained owner and guard sources
pinned in the packet. Cold and warm denials must reproduce the joined
argv and exact artifact rehashes before the quiet window, one-use
authority and independent live-entry checks. No authority is created
by the host-binding commands. The old Qt and vendor-only actor
entry points continue to require their original plan and preparation
schemas.

## Read a stopped run

The independent owner supplies a canonical
`QT629_PROVIDER_SCREENCAST_STOPPED_SELECTION_V1` record. It contains
`nonce`, the independently reviewed `preparation` pin, and the path and
pin for each of `live_argv`, `terminal`, `retirement` and `disk`.
Use the pinned guarded owner records for live argv and terminal, and the
Qt `QT629_STOPPED_RESULT_OBSERVATION_V1` observation for retirement.
Select the record digest independently of the captured evidence.

```sh
python3 -I -B -Werror "$matrix/bound_export.py" \
  --stage "$stage" --preparation-sha256 "$reviewed_prep_sha" \
  --stopped-selection "$stopped_selection" --stopped-sha256 "$reviewed_stopped_sha" \
  --output "$stopped_export"
```

The exporter matches the live argv to the immutable stage and joins
the owner, result pin, scope/container/QEMU absence observations and
nonce-stamped result ext4 UUID. It reads the disk without mounting it.
The stopped validator checks the selected plan, each receipt and its
owner pin, the exact signed forward and inverse package actions,
provider and original GLib locks, and the protected state. It validates
the full portal witnesses for each phase with the original Documents
boot nonce and respective request nonce. On an unsuccessful run,
unverified fallback material remains available as uncredited evidence.

The matrix export atomically publishes `qt/`, `asahi/` and
`MATRIX-STOPPED.json`; the existing ordinary Qt receipt format is
unchanged. A preboot denial has no live or stopped ScreenCast evidence
for this exporter. Test controls use in-memory records and a 2 MiB
synthetic ext4 volume. Project and restoration ScreenCast runtime
still require the exclusive guarded guest run. See the [adapter
handoff](ADAPTER.md) for the checkpoint and timeout decisions.
