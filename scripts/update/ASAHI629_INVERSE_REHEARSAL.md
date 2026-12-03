# Asahi629 exact inverse preview

The installed `arch-update` 4.4.2-3 forward action uses `pacman -Syu`. The
stopped Asahi629 16 KiB guest proved that action and a separate, signed
pacman inverse. The inverse explicitly synced only these predecessor packages.

| Package | Candidate | Predecessor |
| --- | --- | --- |
| networkmanager | 1.58.1-2 | 1.58.1-1 |
| perl | 5.42.3-1 | 5.42.2-2 |
| python | 3.14.8-1 | 3.14.7-1 |

The shipped updater has no recovery option. Its generic policy helper
evaluates update, reboot and service decisions. The installed
`cachy-asahi-update-recover apply-db-only` entry applies the three-package
inverse to a disposable ALPM database. The package lifecycle and a real
post-commit interruption are recorded in the
[updater preflight](ASAHI629_PREFLIGHT.md#installed-recovery-companion-and-remaining-exercises).
Repository endpoint recovery selects an endpoint generation with the same
base. Payload recovery through the companion remains open.

## Source candidate

`asahi629_inverse_preview.py` prints an unissued plan for this exact
maintenance checkpoint. Run it from a trusted source checkout with a
separately reviewed TEST stage and a checkpoint collected by the sole
disposable-target owner. The caller pins the checkpoint and stage out of
band and holds custody of the observations. The planner reads exact media
and lock bytes. The rehearsal independently verifies detached signatures
and asks ALPM to resolve the selected file-only transaction.

```sh
python3 -I -B scripts/update/asahi629_inverse_preview.py \
  --stage "$STAGE" --stage-sha256 "$STAGE_SHA256" --preview "$PREVIEW" \
  --observed-lock "$CANDIDATE_LOCK" --protected-reference "$PROTECTED_REFERENCE" \
  --observed-protected "$CANDIDATE_PROTECTED" \
  --checkpoint "$CHECKPOINT" --checkpoint-sha256 "$CHECKPOINT_SHA256"
```

The canonical checkpoint has exactly `kind`, `state`, `generation`,
`inventory` and `protected`. Set `kind` to
`ASAHI629_UPDATER_CANDIDATE_CHECKPOINT_V1`. Each of the last three fields
is a `{bytes, sha256}` pin for the stage manifest, exact 633-row
`pacman -Q` lock and canonical protected-path observation, respectively.
The owner selects `candidate-verified` only after the forward transaction
and its postconditions are independently observed. Other states refuse
even when the inventory appears complete. The planner also refuses an
expired or mismatched generation, mixed inventory, a repeated inverse from
the restored predecessor, a different vendor archive or signature pin,
and protected drift. The 362-path reference comes from the retained
Asahi629 capture. The operation is limited to the unchanged protected
package and path set in that fixture.

## Isolated database rehearsal

Supply the exact retained ALPM capture and a currently reviewed stage and
Preview, then run the narrow disposable rehearsal in an unprivileged
user/network namespace. The runner creates a fresh private root with no
payload and uses only file repositories with required signatures. It
verifies the 633-row before, candidate and restored locks and install reasons.
Treat its protected observation as a projection from the retained reference.
The stopped 16 KiB guest evidence is the separate observed path check.

```sh
unshare --user --map-root-user --net -- python3 -I -B \
  scripts/update/asahi629_inverse_rehearsal.py \
  --capture "$CAPTURE" --stage "$STAGE" --stage-sha256 "$STAGE_SHA256" \
  --preview "$PREVIEW" --protected-reference "$PROTECTED_REFERENCE" \
  --workspace "$PRIVATE_WORK_PARENT"
```

Compare the exact ALPM print rows against the plan's three versions,
locations and archive digests before running the disposable inverse. A
rehearsal receipt must explicitly report any unrun controls.

## Coordinated platform and interrupted recovery handoff

A changed boot, kernel, firmware, graphics or audio set needs a separately
reviewed coordinated path. Keep generic updater permission and the generic
downgrade refusal unchanged. A future installed inverse command should use
a dedicated trusted entry with a fixed authenticated generation. It needs
one ALPM prepare-to-commit lock or provable exclusive target ownership,
fixed signature policy, a durable transaction state, explicit targets and
a complete postcondition readback. Run these checkpoints in the isolated
guest once the coordinator supplies the device-model-specific boot fixture,
mount and recovery media, forward and predecessor archive generations,
expected platform/module ownership and supervisor slot.

| Stop point | Independent stopped observation | Next decision |
| --- | --- | --- |
| Before candidate commit | Original exact lock, install reasons, ALPM state and protected state | Retry only after reconciling the interrupted owner record |
| During candidate commit | Pending transaction or uncertain payload, even when rows look complete | Hold; preserve the lock, log and images for reconciliation |
| After candidate commit, before verification | Candidate lock and files without a complete verified checkpoint | Hold until independent inventory, files, reasons, hooks and path checks settle |
| After verified candidate | Exact candidate and signed explicit predecessor | Review and apply the dedicated inverse under the same ownership rules |
| During inverse and post-inverse boot | Observe independently after each interruption and after boot | Hold while either package state or platform/session state remains uncertain |

For a coordinated platform trial collect both boot and package observations
before and after each phase. Verify signed old and new file sets, module
ownership, initramfs and boot artifacts, protected audio services, exact
package versions and reasons, and expected runtime on each boot. The
separate boot workstream owns the EFI/default-boot fixture. A database-only
test cannot establish interrupted payload recovery, Apple boot, resumed
desktop/audio, or either physical M2 Air's behavior.
