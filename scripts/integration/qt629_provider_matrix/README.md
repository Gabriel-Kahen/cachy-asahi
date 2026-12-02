# Asahi629 Qt provider ScreenCast matrix

This private TEST handoff uses the Asahi629 AArch64 16 KiB inventory with
`glib2 2.88.3-1`. Application and package evidence comes from offline
software-rendered guests. Physical M2 qualification remains open.

| ScreenCast checkpoint | Installed provider | Evidence |
| --- | --- | --- |
| Vendor baseline | `qt6-base 6.12.0-3` | December 1 attempt 08 stopped PASS, nonce `ef135622eccc938893df042604242992` |
| Replacement | `cachy-asahi-qt612-gui-server-source-reference 6.12.0-4` | NOT RUN |
| Restoration after the project transaction | `qt6-base 6.12.0-3` | NOT RUN |

The retained November 29 round trip covers XWayland EGL and GLX,
AT-SPI focus and CUPS job/PDF verification at all three checkpoints.
The desktop receipt binds the same project and vendor archive bytes
and protected-state pin as this handoff. Attempt 08 covers a complete
1280×800 PipeWire frame from `Virtual-1`, the real picker, portal closure
and continuous Documents ownership. This provides the vendor baseline
row.

## Run the source and data preflight

Run from this fixture's private checkout based on
`583f9d77cfceedb9d92575c8e80fa74aaa58b493`. Use the portal reader sources
at `05c5ff2eaff43fd3359baa2a074374c11618e903` in a clean checkout.

```sh
fixture=scripts/integration/qt629_provider_matrix
portal="$HOME/.codex/worktrees/cachy-asahi-qt629-portal-validation-20261201"
python3 -I -B -Werror "$fixture/test_checkpoints.py" -v
python3 -I -B -Werror "$fixture/preflight.py" --portal-source "$portal"
```

[inputs.lock.json](inputs.lock.json) selects the historical receipts
under `$HOME/.codex/evidence`. The source/data preflight reproduces the
unissued parity archive handoff, including the build/ABI and vendor
signature checks. It recomputes the forward and reverse locks, rehashes
the retained FUSE Image, config, device help and Preview manifest, replays
the desktop UART reader, and reruns the portal stopped reader against
attempt 08's exact read-only ext4 image. It checks that the true vendor
receipt is refused for both remaining rows. The output contains a null
launch authority.

## Stage inputs after the portal join is reviewed

1. Start from the files in the historical handoff's `inputs` map. Reuse the
   exact project archive, build plan/readback, recipe, ABI comparison, ALPM
   prepare-only transcript, retired predecessor, vendor archive/signature
   and ALARM public key. Use the predecessor's original `rollback.lock`,
   which has 629 rows and GLib `2.88.3-1`. The projected change is one row.
   [Existing archive intake](../qt612_r132_replacement/PARITY-TRIAL.md#reviewed-profile-inputs)
2. Produce a fresh detached project TEST signature on the exact retained
   14,333,964-byte archive with SHA-256
   `d78d8101fac9386f5d2fd2ecc620748ba476c3c94f3041b9487eeb8099617865`.
   Use a dedicated finite signing-only TEST primary. Export only its
   public certificate, independently verify `VALIDSIG` on the pinned
   archive using a separate public-only keyring, and retire the disposable
   signing home. The receipt must bind both file pins, fingerprint and
   `not_before`/`not_after` from the single public primary. Replace only
   `test_review` in the reviewed parity profile and serialize with
   `prepare.py`'s `C.wire`. Keep the historical project TEST pair as evidence
   of the previous run. Both the project TEST and Preview TEST certificates
   must satisfy the current guarded launch allowance. The December 1
   Preview's last admissible entry was set to December 2 at 08:34:24 EST.
   A refreshed transport requires independent signature readback and
   resealing. The vendor signer is
   `68B3537F39A313B3E574D06777193F152BDBE6A6`; the Preview and new project
   TEST signers must be distinct from each other and from the vendor.
3. Rerun the exact unissued Qt handoff with the newly reviewed profile.
   Bind the output SHA-256, fresh TEST certificate/signature, original
   vendor pair, current Preview, complete reviewed portal-plus-Qt source
   closure, and retained Weston fixture. The stock Qt controller's
   `--r132-kernel`, `--r132-config` and `--r132-transport` identify
   retained transaction provenance. Select the FUSE successor separately
   as the **boot** Image/config via the joined portal capsule. Use the
   successor paths and digests in the pinned attempt 08
   `PREPARATION.json`, including the build config and QEMU device-help.
   Select the exact coordinator Documents stopped PASS
   `0d2063fec4d9c8a3632d4cd956ef2b3a076e9dcbd894b1ad2bb67d9d44cc55f5`.
   Retain the Weston runtime checks required by the Qt parity lifecycle.
   The prior desktop trial supplies CUPS, XWayland and Qt widget evidence.
   Its reviewed Weston intake is
   `qt629-weston-fixture.7smdblhs/verified-receipt.json` under the evidence
   root, SHA-256 `f02f1445640209dacb320caec87117b63e511993412da97816332604381d9885`.

The existing handoff CLI accepts these inputs before any guest slot is used.
Set each path from the pinned handoff, and independently select the profile
digest before invoking it.

```sh
python3 -I -B "$qt/prepare.py" \
  --recovery "$project_build_dir" --official-archive "$vendor_archive" \
  --rollback-evidence "$predecessor_evidence" --terminal "$predecessor_terminal" \
  --public-key "$alarm_key" --audit "$parity_audit_dir" \
  --profile "$profile" --profile-sha256 "$profile_sha256" > "$fresh_handoff"
```

## Checkpoint contract for the shared runner

Use the portal-owned FUSE supervisor, bounded ordinary-user package
queries and lifetime helper from the attempt 08 source. The legacy Qt
ScreenCast renderer selects a replacement-only profile with the stock
R132 kernel, which has FUSE disabled. That renderer also refuses the
launcher hash at the selected base. The passing FUSE actor at the
portal revision selects one vendor checkpoint. The portal integration
needs to join its FUSE boot, plan, guest service and stopped export
to the existing Qt parity transaction.

| Exact execution point in the Qt transaction | Required ScreenCast evidence |
| --- | --- |
| `qt612_r132_replacement/transaction.py` runs the replacement probe after `replacement-commit-done` and the observed `replacement` lock/platform report | One project ScreenCast receipt with the replacement-phase nonce. Lock size 12,383 and SHA-256 `8df473640fc9713377f97a0b1900d09af629819fe293441cb124a99d8e80cb2a`. |
| The same transaction runs the restoration probe after `restoration-commit-done` and the observed `restoration` lock/platform report | One new vendor ScreenCast receipt with the restoration-phase nonce. Lock size 12,346 and SHA-256 `f335e8430a1d6f8463e95e16524cf78fc224c24fb31cf8717723370490bae9fa`, byte-identical to entry. |

Use `guest_entry.run_checkpoint`'s `replacement_probe` and
`restored_probe` for the integration. Seal both selections in the
same independently pinned run plan. The boot and Documents witness
continue to verify the actual boot nonce. For ScreenCast use the
16-byte token from `checkpoints.phase_nonce(run_nonce, phase)` in
both the top-level and session ScreenCast receipt and all three
D-Bus request tokens. Join the separate Documents boot nonce and
mount witness explicitly in the new profile's receipt validator.
Start a separately owned process and mount namespace for each phase.
Carry through the same pinned AT-SPI picker ownership and process
identity checks and require an ordinary-user exact provider and GLib
query at each phase. Keep Documents live in that phase's namespace
through portal session close. Require the named monitor, ordered picker
observations, complete nonce-correlated frame, portal close, natural
Documents/helper retirement and two absence observations. Finish
retiring the phase's services, private seat and namespace before
the next package transaction.

Preserve the existing parity return contracts in `transaction.py`.
Replacement probe failure records a HOLD and runs the authenticated
inverse. The restored-runtime pin continues to describe the existing Qt
runtime report. Retain independent, phase-keyed ScreenCast report pins
with the exact journal observations through stopped export. A failure
in either ScreenCast phase leaves the matrix on HOLD, with restoration
reported separately from ScreenCast. Preserve the primary failure and
retirement evidence.

The new stopped reader must join the sealed plan, both phase report
pins, UART, raw stopped ext4, exact observed inventory locks, signed
archive roles, install reason, inverse journal and all 362 protected
paths before crediting either row. Reuse the full portal receipt
validator with phase-specific expected provider and nonce. Apply
`checkpoints.attribute(receipt, inventory, phase=phase, run_nonce=run_nonce)`
after full portal validation as the attribution check. The outer owner
must record natural QEMU exit, complete output, original input rehashes,
no surviving trust or target resources and two observations of scope,
container and QEMU absence. The final receipt must identify the
project and restored-vendor frame and closure evidence independently.

## Coordinator admission

The joined runner must expose a fresh unissued preparation followed
by cold denial, warm denial, one-use issuance, live execution and
independent stopped verification. Use the portal owner's attempt 08
orchestration as the reference for those entry points and ceilings.
The coordinator reserves the exclusive guest slot before image staging
or denial replays, reviews the new source closure and resource/trust
window, and admits the live actor only after both exact derived argv
denials and the fresh quiet and live entry gates. Keep the same
3,072 MiB, scratch-only `cache=none`, offline, read-only input, pressure,
memory, swap and retirement controls. If admission or a checkpoint holds,
retain that evidence and preserve the stopped baseline checks.

The shared portal integration, fresh signing and live admission remain
dependencies. Both new ScreenCast rows must pass before the emulated
provider matrix can close. The physical M2 desktop and release gates
remain separate.
