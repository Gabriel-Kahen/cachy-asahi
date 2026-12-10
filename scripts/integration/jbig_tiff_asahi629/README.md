# Asahi629 JBIG and TIFF replacement rehearsal

This lane starts after the original TEST-signed Asahi629 replay reaches its
629-package rollback checkpoint in a disposable, offline AArch64 guest with
16 KiB pages. It swaps exactly two providers in one local ALPM transaction,
restores both original providers in one inverse transaction, and exercises
the installed consumers before, during, and after the swap.

The scoped ARM16K provider swap and inverse transaction passed with the
temporary GTK/GLib compatibility profile. The original profile's first
attempt stopped before QEMU. The first guest to boot held at
candidate validation before the scoped ALPM transaction. Stopped-disk
readback verified the original 629-package lock and 362 protected entries.
The replacement lock with 627 unchanged rows was verified as a projection.
The path fix passed its guest-layout regression. The next actor stopped
before QEMU at its 6 GiB memory limit. The earlier [341-package and Minimal206
results](../../../docs/validation/project-libraries-native-20261125.md) and
the [scoped Qt result](../qt612_r132_replacement/README.md) have their own
inputs and receipts. This lane uses vendor Qt from the original Asahi629
composition.

The November 28 guest completed the signed base forward and rollback
transactions and ran all eight scoped baseline loader checks. The GTK SDK
probe then held because its metadata requires GIO 2.89.3 or newer and the
restored inventory supplies 2.88.3. The archived GTK and GLib binaries also
showed two missing required exports. The exact compatibility finding and
stopped evidence are recorded in the
[renewed-input transaction evidence](../../../docs/workstreams/supported-composition-maintenance.md#november-28-renewed-input-transaction-evidence).

## Temporary GTK/GLib compatibility

Pass `--glib-media` to stage the `GTK424_GLIB2901` profile. The directory
must contain the pinned ALARM `glib2 2.88.3-1` and `2.90.1-1` archives and
their adjacent detached signatures. Staging checks both archives and both
vendor signatures. Guest admission binds the profile, archive pins, vendor
trust root, and the original Asahi629 rollback lock.

After the original rollback, the guest upgrades only GLib on the disposable
root. It runs the full JBIG/TIFF replacement and reversal against the compatible
GTK SDK. Then it restores GLib 2.88.3-1 from the vendor archive. The complete
629-package lock, dependency install reason, selected GLib/GIO payloads and
362 protected boot and mount entries must match the original baseline at
restoration. The reader checks both signature records, all three GLib
snapshots, and the exact upgrade and downgrade journal entries. A pair
transaction in indeterminate state causes the clone to be discarded.

The existing protected GLib selection remains in force. The temporary
profile only qualifies the scoped consumer test in the disposable guest.
The GTK runtime checks run with compatible GLib at all three JBIG/TIFF
checkpoints. The original GTK/GIO mismatch still applies after restoration.

### November 28 verified lifecycle

The first compatibility attempt reached PID 1 and mounted the resized
disposable root. The host owner stopped it at the sustained 3% memory PSI
guard. Both retirement scans were empty, and the stopped result volume had
no guest evidence.

On the fresh-nonce retry, cold and warm replays passed with a hard QEMU
denial under the same 6 GiB, zero-swap actor cap. The live AArch64 guest
with 16 KiB pages then passed the original Asahi629 lifecycle, the signed
GLib upgrade, both signed JBIG/TIFF transactions, and the signed inverse
GLib downgrade. Every pair checkpoint passed eight loader checks and six
consumer probes under UID/GID 65534, including the GTK TIFF pixel check.
The 629-package original lock, GLib dependency install reason, selected
GLib/GIO payloads and 362 protected paths matched after downgrade.
QEMU and the outer container exited 0. Independent stopped-ext4 readback
verified the transaction and probe evidence. Actor memory peaked at
4,864,065,536 bytes with zero swap and zero limit or OOM events.

| Retained retry record | SHA-256 |
| --- | --- |
| Outer owner terminal | `7a7375cc820cecc461cce6e7fa2fd9b1f1ee4d2672ee7799b7421508bc08f1a2` |
| Stopped observation | `5f4725c9140bb6e06e8624aa2b7f4990ed35507d5f27e63fe5106916c9c7b335` |
| Guest result | `0467d5ef4146fdc86240e66c7077080df3340cfe17fc8be65782189cfeaeb863` |
| Independent stopped readback | `cbcf0a58168ed728f046ec28879a73fb007d3624a9f82fc1492da172d1a05cd6` |

The project TIFF archive still omits the vendor `tiffgt` viewer. Permanent
GTK/GLib composition selection and physical M2 qualification remain open.

## Retained inputs

| Role | Package and selection |
| --- | --- |
| Original JBIG | `jbigkit 2.1-8`, archive `ecaddb099f4a…` and original ALARM signature `f00be593f9ab…` |
| Original TIFF | `libtiff 4.7.2-1`, archive `02a5d2d74019…` and original ALARM signature `8dae1efda531…` |
| Project JBIG | `cachy-asahi-jbigkit 2.2-1.1`, retained archive `98636579a965…` |
| Historical project TIFF | `cachy-asahi-libtiff 4.7.2-1.1`, retained emulated rebuild `085e8293b170…`, passive evidence |
| Guest qualification TIFF | `cachy-asahi-libtiff 4.7.2-1.2`, audited Minimal206 archive `f6df34ab9ddd3…` |
| Rollback checkpoint | 12,346-byte lock `f335e8430a1d…` and 362 protected boot and mount entries `b4d84a4eacba…` |
| Historical project checkpoint | 12,374-byte lock `1e69e2ebe1f1d021fe85a1b0a0f0aaddc8897ff142e7783197419bd8f093b9a6` |

[inputs.py](inputs.py) contains the full byte counts and hashes. The original
archives reside in the retained ALARM cache. The project archives come from
the earlier Minimal206 work. The TIFF archive is the local 4 KiB emulated
rebuild with the earlier native receipt's shared-library hashes. The hosted
maintained 341-package build's distinct archive digests do not select these
bodies.

The TIFF ELF links `libjpeg.so.8`. The exact Asahi629 seed contains
`libjpeg-turbo 3.2.0-2` with ALPM provision `libjpeg.so=8-64` and the pinned
library bytes. The Asahi629 successor adds that dependency and advances
the release to `4.7.2-1.2`. Prepare the new recipe with
[jpeg_recipe.py](jpeg_recipe.py) using the exact previously materialized
TIFF recipe directory.

```sh
lane=scripts/integration/jbig_tiff_asahi629
python3 -I -B "$lane/jpeg_recipe.py" \
  --materialized "$historical_materialized_tiff_source" --output "$fresh_tiff12_source"
```

The corrected TIFF archive, provider payloads and projected replacement
lock are pinned in `QUALIFICATION_TIFF` in [inputs.py](inputs.py). Use
`--qualification` to check these inputs. Staging and guest admission require the new version,
the exact JPEG dependency in `.PKGINFO`, and the corrected PKGBUILD digest
in `.BUILDINFO`. The default passive audit still takes the historical
archive and reproduces its original projection.

### Viewer-enabled source successor

The tested project `4.7.2-1.2` recipe disables OpenGL and rejects a
packaged `tiffgt`. The exact filtered source already includes the
upstream viewer and its CMake checks. Prepare the separate `4.7.2-1.3`
recipe from the exact seven-file JPEG successor source.

```sh
python3 -I -B "$lane/viewer_recipe.py" \
  --materialized "$reviewed_tiff12_source" --output "$fresh_tiff13_source"
```

The source receipt records exact input and output hashes. The successor
enables OpenGL and requires an executable `tiffgt` after build and
installation into the package directory. It preserves the existing JPEG
and project JBIG dependencies, codec settings, and library provisions.
The recipe declares freeglut, GLU and Mesa for the build and follows the
vendor package by making freeglut optional at runtime.

The vendor viewer ELF needs `libtiff.so.6`, `libGL.so.1`,
`libglut.so.3` and `libc.so.6`. Asahi629 already selects ALARM
freeglut `3.8.0-1`, GLU `9.0.3-3`, libglvnd `1.7.0-3` and Mesa
`1:26.2.4-1`. The exact four package signatures and the vendor TIFF
signature verified against the retained ALARM certificate. Source
verification and host CMake generation confirmed the viewer target.

The new archive still needs a locked AArch64 build and readback of the
viewer ELF, its dependency closure and the two shared libraries. A new
signed install and reversal must retain the Asahi graphics providers,
exercise the scoped TIFF consumers and display the built viewer with
the independently checked [XWayland pixel witness](../asahi629_glib_tiff/README.md).
Keep using the original pinned inputs to replay the `4.7.2-1.2` lifecycle.

The passive audit joins the original completed Asahi629 transport, seed,
result and terminal receipts. It authenticates seven original ALARM
signatures and checks the four provider archives, exact installed archive
members and **84 versioned TIFF imports** across these seven unchanged
objects.

| Unchanged package | Direct consumer paths |
| --- | --- |
| `lcms2 2.19.1-1` | `usr/bin/tificc` |
| `gtk4 1:4.24.1-1` | `usr/bin/gtk4-rendernode-tool`, `usr/lib/libgtk-4.so.1.2400.1` |
| `openjpeg2 2.5.4-1` | `usr/bin/opj_compress`, `usr/bin/opj_decompress`, `usr/bin/opj_dump` |
| `spandsp 0.0.6-7` | `usr/lib/libspandsp.so.2.0.0` |

The eighth pinned ELF is the `pipewire-audio 1:1.6.9-1` BlueZ HFP mSBC
plugin. Its loader closure goes through SpanDSP, TIFF and JBIG. The
retiring-SONAME assessment covers the seven named direct consumers and
this plugin. It checks both `libjbig.so.2.1` and `libjbig85.so.2.1` in that
scope. A full reverse-ELF census of all 629 packages and arbitrary dynamic
loads remain open.

```sh
lane=scripts/integration/jbig_tiff_asahi629
python3 -I -B "$lane/inputs.py" \
  --stage "$historical_preview_transport" --official-cache "$alarm_archive_cache" \
  --project-jbig "$jbig_archive" --project-tiff "$tiff_archive" \
  --rollback-evidence "$original_asahi_evidence" --terminal "$original_asahi_terminal" \
  --seed "$original_raw_asahi_seed"
```

The audit defaults to the original transport's pinned ALARM certificate.
The historical transport is suitable for passive readback. A future launch
requires fresh Preview TEST media from the
[Asahi629 retained runner](../../install/asahi629_trial/README.md), the
same cold control and boot receipts, R132 RTC kernel and config, and the
same raw seed. No Qt replacement media is used.

## Stage and select a future run

The separately reviewed library TEST certificate must be distinct from the
Preview and vendor keys. Supply `test-certificate.gpg` and one detached
`.sig` per project archive. The canonical test review has `fingerprint`,
`not_before`, `not_after`, a `certificate` byte pin, and a `signatures`
map from the two project package names to signature byte pins. A byte pin
contains `bytes` and `sha256`. Use a fresh nonce and enough certificate
lifetime for the retained actor's full run allowance.

```sh
python3 -I -B "$lane/stage.py" \
  --preview "$fresh_preview_transport" --nonce "$fresh_nonce" \
  --official-cache "$alarm_archive_cache" --project-jbig "$jbig_archive" \
  --project-tiff "$tiff_archive" --test-inputs "$library_public_test_inputs" \
  --test-review "$library_test_review" --test-review-sha256 "$library_test_review_sha" \
  --output "$fresh_scoped_stage"
```

For the compatibility profile, add `--glib-media "$vendor_glib_archives"`.

This command verifies the two project signatures and produces the unissued
stage. The outer owner admits the bounded systemd worker and enforces its
resource limits. Inside that worker, pass
`--worker-phase-log "$private_phase_log"` to record the Preview rehash and
library TEST signature checks with the worker's memory PSI and file and
anonymous memory counters. The worker verifies each selected Preview file
of 1 MiB or larger through a pinned descriptor and advises discard for
fully consumed pages. It checks the final partial page, file size, digest
and identity. The host-only GPG preflight disables agent autostart and uses
a temporary home under the worker's private runtime directory.
During packet preparation, use `Worker.held_disk` with the selected plan's
held-disk pin to apply the same descriptor checks and record its own phase.
The retained Asahi629 binding uses the same nonce and Preview manifest.
The coordinator selects the exact original binding and stage in
a canonical `ROOT_ASAHI629_JBIG_TIFF_SELECTION_V1` record with `issuer`
`Root`, `approval_status` `UNAPPROVED`, `nonce`, and exact `authority` and
`stage` byte pins. The `stage` pin is the digest of
`stage.UNISSUED.json`. The original binding must separately carry the
retained runner's issued `Root` value. Once the coordinator schedules the
run, the owning actor enters the existing offline, read-only controller
environment with the same zero-capability, no-new-privileges, disk-headroom
and nonce-claim checks. Mount the stage and both authority records
read-only, and supply the actor’s private writable `/tmp` tmpfs for signature
preflight.

```sh
python3 -I -B "$lane/runner.py" \
  --authority "$issued_asahi_binding" --authority-sha256 "$issued_asahi_sha" \
  --stage "$fresh_scoped_stage" --selection "$issued_pair_selection" \
  --selection-sha256 "$issued_pair_sha"
```

The runner reuses disk setup, PID 1, supervision, Asahi trust, output and
retirement from the pinned controller. The scoped runner
requires a reflink for the control-root and Asahi target copies. The exact
source, destination and retained options are checked before each copy.
The selected copies use GNU cp's compatible `--sparse=auto --reflink=always`. A
filesystem that cannot reflink either copy produces a HOLD with no full-copy
fallback. The scoped SHA-256 reader reads the exact pinned control and seed
images and their two disposable clones in 1 MiB chunks. It checks the
canonical path, single link, length, EOF, digest and stable identity on
each open. It advises discard only for consumed page-aligned ranges on
that descriptor. The advice can evict already-warm pages from the two
selected original inodes. Advice errors hold the run, and eviction itself
remains best-effort. Other reads use the retained controller.

Before scheduling a guest for this reader, require cold and warm no-guest
rehearsals of preboot and post-QEMU verification under the 6 GiB no-swap
actor cap. Require exact pin and refusal checks, at least 1 GiB of peak
headroom, zero new limit or OOM events, and the original pressure gates.
The host owner records actor memory
accounting and host swap counters alongside its existing PSI guard.
Two digest-checked
worker copies add the checkpoint after the original rollback query, before
the target API mounts and keyrings retire. The original evidence exporter
carries the compact scoped result in `evidence/result.json`.

## Acceptance and independent readback

The separate `ROOT_ASAHI629_JBIG_TIFF_ALPM_CAPTURE_SELECTION_V1` authority
selects `runner.py --capture-alpm-db`. After natural QEMU exit and successful
base installation and restoration, the runner can capture the actual local
ALPM database from the stopped disposable target before removing it. The
capture requires either the untouched pair baseline or a verified scoped
restoration. The private `alpm-db.pending` export and its manifest pin
belong to the same nonce as the original 629-row lock. Admit the export for a later
prepare-only audit after the outer owner verifies retirement and an
independent reader checks the manifest and package metadata. Pair
qualification still requires both scoped transactions and consumer probes.

- Both original and project archives verify with Required TrustedOnly.
  Libalpm refuses a private unsigned copy of the candidate while the
  original lock remains intact. Each successful preparation accepts only
  its two expected versioned provider conflicts. An ambiguous commit
  requires discarding the writable clone.
- Each checkpoint requires 629 exact package rows, both original
  dependency install reasons, 362 protected entries, exact consumer
  ownership and bytes, and unchanged ALPM consumer descriptors. It
  verifies the selected provider libraries and symlinks and absence
  of stale provider paths. An ordinary runtime probe failure at the project
  checkpoint still attempts exact restoration and produces a HOLD.
- Run all eight loader checks and the JBIG C roundtrip, LCMS `tificc`
  conversion, GTK headless TIFF memory-texture pixel check, OpenJPEG
  lossless TIFF→JP2→TIFF with pixel verification, SpanDSP fax page read,
  and PipeWire plugin load under UID/GID 65534 at all three checkpoints.
  These are the application checks in scope. The PipeWire test requires
  the exact loader chain and resolves the plugin factory entry point.
  The guest records bounded per-command exit and combined output evidence.
  Stopped readback replays the command sequence and runtime checks from
  those bytes.
- The official `tiffgt` viewer and its exact bytes must be present at the
  original and restored checkpoints. It is deliberately absent from the
  candidate and remains a **package parity gap**, including on this
  composition where `freeglut 3.8.0-1` is installed.
- Require a fully restored lock, the two exact ALPM journal groups, natural
  QEMU and outer actor retirement, and agreement with independent stopped
  ext4 readback. A passed scoped run would qualify only emulated AArch64
  16 KiB for these bytes and probes. Physical M2, real Bluetooth audio and
  release admission remain open.

After the owner verifies outer retirement, record the stopped disk pin,
nonce, QEMU and outer-container terminal facts, and the two empty absence
observations using the schema in [readback.py](readback.py). Pass the exact
canonical record and its digest. The reader checks the result ext4 UUID
derived from the nonce, the original Asahi evidence, and the scoped
transaction, trust, loader and runtime evidence.

```sh
python3 -I -B "$lane/readback.py" \
  --stage "$fresh_scoped_stage" --disk "$stopped_result_disk" \
  --observation "$stopped_observation" --sha256 "$stopped_observation_sha"
```

## Source controls

```sh
for test in test_inputs.py test_jpeg_recipe.py test_runtime.py test_lane.py test_glib_compat.py test_reflink.py test_host_telemetry.py test_clone_rehash.py; do
  python3 -I -B -Werror::ResourceWarning "$lane/$test" || exit
done
```
