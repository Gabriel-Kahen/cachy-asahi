# Asahi629 interpreter replacement qualification

This lane extends the reviewed Asahi629 guest after its original rollback
checkpoint. The original actor still owns offline admission, boot, and
retirement. Stage the exact signed inputs before a separately issued run.
The packaging, source controls, and stopped fixtures run without a guest.

| Lane | Candidate operands | Inverse | Inventories |
| --- | --- | --- | --- |
| Perl | Project 5.42.3-1.3 | ALARM Perl 5.42.2-2 | 629 → 629 → 629 |
| Full Python | Project 3.14.8-1.1 plus ALARM Tcl and Tk 8.6.16-1 | ALARM Python 3.14.7-1 with explicit removal of Tk and Tcl in the same ALPM transaction | 629 → 631 → 629 |

Every installed checkpoint checks the pinned inventory, full install
reasons, 362 protected entries, and exact package payloads. The Perl lane
checks the candidate's 29 command aliases and omission of six vendor
files, then checks the old vendor hook, helper, profile and packlist
bytes and alias absence after restoration. The ordinary-user probe
reuses the exact 5.42.2-built XS object and separately builds a 5.42.3
fixture. Python reuses one 3.14.7-built extension, venv and sentinel,
checks mapped CPython and D-Bus bytes, and exercises real headless Tcl
on the candidate. Only the private probe directory is writable by that
numeric account. It is removed before guest cleanup.

Required trusted signatures and exact add/remove lists apply to every
transaction. The candidate is reversed after a probe failure when the
exact lock and reasons still permit inverse preparation. An ambiguous
commit is held for clone discard. A held run earns no stopped PASS.

## Stage and admission

Supply the original Asahi629 Preview staging directory and its exact
manifest hash. Place the six archives in an ordinary input directory
with the four original ALARM detached signatures. The separate
interpreter TEST input directory contains `test-certificate.gpg`, the
two candidate detached signatures, and canonical
`interpreter-test-review.json`. Its fields are `certificate`,
`fingerprint`, `not_before`, `not_after` and `signatures`. Signature
pins are keyed by `perl_candidate` and `python_candidate` and use
integer `bytes` and lowercase `sha256`. Use a current short-lived key
distinct from the base Preview and vendor certificates.

```sh
lane=scripts/integration/asahi629_interpreters
python3 -I -B "$lane/stage.py" \
  --preview "$preview" --manifest-sha256 "$preview_sha" \
  --archive-inputs "$archives" --test-inputs "$test_public" \
  --nonce "$fresh_nonce" --output "$new_stage"
```

The stage carries no authority. The owner requires the separately
issued original Asahi629 base binding and a
`ROOT_ASAHI629_INTERPRETERS_SELECTION_V1` selection with fields
`kind`, `issuer`, `approval_status`, `nonce`, `authority`, and `stage`.
`issuer` must be Root, approval status must be UNAPPROVED, and the
authority and stage pins must name the exact selected documents.
The base binding must be for the same fresh nonce, input media, and
expected base guest plan. Run the owner only in the existing
capability-zero, offline Asahi629 actor with the same resource and
ownership controls, after the coordinator grants the serial slot.

```sh
python3 -I -B "$lane/owner.py" --stage "$new_stage" \
  --authority "$issued_base" --authority-sha256 "$issued_base_sha" \
  --selection "$issued_interpreter_selection" \
  --selection-sha256 "$issued_interpreter_selection_sha"
```

## Stopped readback

A successful actor keeps the exact filesystem-checked stopped
`stopped-root.raw` for independent readback, along with `result.raw`
and its report. Preserve it in private custody until readback finishes.
Retire it through the existing owner cleanup after evidence is retained.

The coordinator supplies a canonical, hash-pinned
`ASAHI629_INTERPRETERS_STOPPED_V1` observation for the same nonce.
Its `plan` field pins the export plan. Its `result_disk` and
`stopped_root` fields pin the two actual stopped files.
`qemu` contains `pid`, `start_ticks`, `exit`, `reaped`,
`output_complete`, `timeout`, and `signals`. Use the host-visible
PID and the observed field 22 from its live proc stat, then require the
same process retired naturally. `container` holds `id`, `exit` and
`removed`. `absence` holds the two actual empty QEMU and container
scans as mappings with `qemu` and `containers` lists.

```sh
python3 -I -B "$lane/readback.py" \
  --plan "$new_stage/export-plan.UNISSUED.json" --plan-sha256 "$export_sha" \
  --guest-plan "$new_stage/plan.json" --nonce "$fresh_nonce" \
  --result-disk "$result_raw" --stopped-root "$stopped_root" \
  --observation "$owner_observation" --observation-sha256 "$observation_sha"
```

The reader opens both ext4 images without writing them. It verifies
the original signed rehearsal and scoped transaction journals, compares
the stopped root's exact lock, reasons, protected paths and restored
payloads, and checks that candidate-only files, probe scratch, and
the ALPM lock are absent. Candidate runtime evidence is read from the
stopped guest's bound transcripts. Outer container removal and both
absence scans are separately pinned owner observations.

### December 2 guarded run

The offline AArch64 16 KiB guest installed and rolled back TEST-signed
Perl `5.42.3-1.3` and Python `3.14.8-1.1` in separate transactions.
Perl restored vendor `5.42.2-2`. Python restored vendor `3.14.7-1` and
removed the two transient Tcl/Tk packages in the same inverse. Ordinary-user
probes verified the retained Perl XS fixture and the Python native caller,
D-Bus bindings and virtual environment at the selected checkpoints.

The corrected actor completed its whole stopped-root hash within the
original memory guard. QEMU exited naturally and the host owner and scope
exited zero. Independent readback with reader revision
`b081a12f64fde60bde500dd7c5512017d309e7c9` verified all 629 restored package
rows, all 1,926 ALPM metadata files, install reasons and 362 protected
entries. The stopped receipt SHA-256 is
`6bd2b65b66117f6b9c61c189ba442e244d08e054eb8861ef7ef5425e132388e1`.
Physical M2 validation remains open.

## Source controls

```sh
for source in test_entry.py test_perl_probe.py test_python_probe.py test_readback.py; do
  python3 -I -B -Werror::ResourceWarning "$lane/$source" -v
done
```

The exact recipes for the forward AArch64 vendor Perl 5.42.3-1 and
Python 3.14.8-1 remain held. The scope tests distinct project builds.
The external source request remains unsent. Physical M2 and release
approval require their existing independent evidence.
