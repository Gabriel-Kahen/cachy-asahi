# Asahi629 coordinated-update input preflight

The read-only preflight uses the actual Asahi629 reversal lock as the before
inventory. It selects the original forward lock as the candidate and the
reversal lock as the exact recovery inventory. Each has 629 package rows.
The base rehearsal started from the 261-package Minimal seed. The installed
updater trial bootstrapped four runtime packages from the observed 629-package
baseline, then operated on 633 package rows.

| Package | Before and recovery | Candidate |
| --- | --- | --- |
| NetworkManager | `1.58.1-1` | `1.58.1-2` |
| Perl | `5.42.2-2` | `5.42.3-1` |
| Python | `3.14.7-1` | `3.14.8-1` |

The preflight checks the complete lock pins, the exact three changes, the
complete inverse, and the six archive/signature pairs selected by the original
transport manifest. It verifies complete pairs with the pinned ALARM public
certificate in a temporary offline GnuPG home. Missing retained files are
listed by relative path. A wrong pin, aliased file or invalid signature refuses
the input. The optional updater operand verifies the exact retained
`cachy-asahi-update 4.4.2-3` archive pin.

```sh
python3 -I -B scripts/update/asahi629_preflight.py \
  --before "$ACTUAL_ASAHI629_EVIDENCE/rollback.lock" \
  --candidate "$RETAINED_ASAHI629_MEDIA/forward.lock" \
  --recovery "$RETAINED_ASAHI629_MEDIA/rollback.lock" \
  --media "$RETAINED_ASAHI629_MEDIA" \
  --updater "$UPDATER_ARCHIVE"
```

Use canonical absolute paths. The tool exits zero when it emits the audit,
whose status remains **HOLD**. A refused input exits nonzero. No release or
launch authority is issued. [Retained Asahi629 rehearsal](../install/asahi629_trial/README.md)

## Optional 633-package runtime projection

Supply both `--updater` and `--updater-runtime "$Q3_VENDOR_MEDIA"` to verify
the runtime extension. The directory must contain the following exact
archives and adjacent detached ALARM signatures.

| Package | Version | Architecture |
| --- | --- | --- |
| archlinux-contrib | `20261009-1` | any |
| htmlq | `0.4.0-3` | aarch64 |
| pyalpm | `0.12.0-1` | aarch64 |

The optional audit requires the complete retained Asahi629 operands. It
verifies the extension using the existing [runtime intake pins](../port/updater-native-stage/runtime_intake.py)
and the ALARM public key from the Asahi629 transport. It reads the four
pinned packages' `.PKGINFO`, checks their identities and exact declared
relations, and checks dependency and conflict names against each projected
inventory. The three vendor packages and the updater add four rows to
each original lock. The report contains their metadata and archive pins,
the three vendor signature receipts, and the before, candidate and recovery
lock pins. The before and recovery projections are identical.

This report retains the original 629-package audit and adds
`updater_runtime_projection` with status `PROJECTED_ONLY`. The separate
[stopped guest result](#verified-november-29-installed-updater-run) covers
execution, including `pyalpm` against `libalpm.so.16` under both Python
versions. Issue fresh TEST trust for any new run.

## Unselected inputs

- The 629-package lock lacks the updater and its direct package names
  `archlinux-contrib` and `htmlq`, plus the transitive `pyalpm` dependency.
  Bind the projected closure and any selected adapters to a verified
  updater-equipped local ALPM database and an exact before inventory.
  [Q3 input lock](../ci/updater-optional-check/historical/dependencies/inputs.lock.json)
- The exact updater needs a detached signature under a current reviewed
  disposable TEST certificate for this profile. The candidate and recovery
  repositories each need a pinned database and detached database signature
  under the selected trust policy. The six ALARM package signatures verify
  archive bodies. A signed database must also bind what each repository
  offers. The older Q3 signed repository advertised an inert fixture against
  a different inventory.
  [Q3 transaction and refusal](../../docs/validation/updater-q3-emulated-arm16k-20261126.md)
- A coordinated Apple update needs exact protected before/candidate package
  versions and owned kernel module paths, signed transition evidence, and
  pinned pre- and post-transaction observations. The three-version replay
  selects no new Apple boot, kernel, firmware, graphics or audio tuple.
  The current copied-root updater rejects protected changes, and its scaled
  profile selects one changed package on a 587-package baseline. Recovery
  needs its own reviewed path for the three downgrades, retained boot assets
  and an observed boot/session restore.
  [Platform guard](platform_policy.py) · [Scaled profile](scale_update.py)

The source controls cover candidate/recovery confusion, drift within a
same-count inventory, a missing detached recovery signature, exchanged
detached signatures, and a signature alias. The Apple policy controls also
exercise the three-version maintenance delta alongside protected changes.

```sh
python3 -I -B scripts/update/test_asahi629_preflight.py
python3 -I -B scripts/update/test_platform_policy.py
```

## Database-only update and recovery rehearsal

The November 28 rehearsal used the independently read back 629-package ALPM
database captured from the stopped Asahi guest. It verified the retained
vendor signatures, installed the four updater-runtime records into a private
database copy, and prepared and committed exactly three forward and three
inverse records under required package and database signatures. The
updater archive and repository databases used a new disposable one-day TEST
key. The package transactions used pacman's `--dbonly --noscriptlet` in
private user and network namespaces. Both namespaces, the temporary local
database, the file-only repositories and the TEST signing home were scoped
to this rehearsal.

| Checkpoint | Package records | Inventory SHA-256 |
| --- | ---: | --- |
| Stopped captured baseline | 629 | `f335e8430a1d6f8463e95e16524cf78fc224c24fb31cf7723370490bae9fa` |
| Bootstrap | 633 | `57e70c2237a0fdf4f65710ecf9c7874e1bec964b0afe44c2ca9263e66d0c3828` |
| Candidate | 633 | `deac6bff19189ae3351e562048fd9bce8e12394b571325ce96a3e9246c77bb8d` |
| Recovery | 633 | `57e70c2237a0fdf4f65710ecf9c7874e1bec964b0afe44c2ca9263e66d0c3828` |

Recovery restored the selected NetworkManager, Perl and Python versions.
All 630 other records matched byte for byte throughout the forward and
inverse operations, and install reasons stayed consistent. Three negative
controls preserved the local database: an unsigned updater, an exchanged
repository signature, and a correctly signed repository whose candidate
Python archive had the old Python archive's detached ALARM signature. The
source database matched after the run. The rehearsal receipt SHA-256 is
`551352a12a65c0d3a23d198bbbd0e1606246a98cbd820c947ec92546b286dce1`.

Use the exact stopped capture parent that contains `manifest.json`,
`rollback.lock` and `local/`, along with the operands from the preflight.

```sh
unshare --user --map-root-user --net -- python3 -I -B scripts/update/asahi629_recovery_rehearsal.py \
  --capture "$ACTUAL_ASAHI629_CAPTURE" --media "$RETAINED_ASAHI629_MEDIA" \
  --updater "$UPDATER_ARCHIVE" --updater-runtime "$Q3_VENDOR_MEDIA"
```

This receipt qualifies the signed package-database round trip. See the
later installed guest result for the signed Pacman payload round trip.
A coordinated Apple platform update needs its own protected transition
inputs and boot/session observations.

## Payload and AArch64 userspace checks

A separate disposable copied-root replay made real file changes using the
six ALARM-signed maintenance archives. It started from the captured ALPM
database and the three retained predecessor payloads. After installing the
four updater/runtime packages, the verifier observed exactly three upgrades
and exactly their inverse. It matched content, regular-file modes and
symlink targets for 6,120 candidate and 6,116 restored package file records.
The inverse removed all 13 candidate-only file records and preserved all
1,255 updater-runtime file records. The copy used host pacman with
scriptlets disabled. Receipt SHA-256
`b7b11238a91421d51b9c83003e1ba63f1f1a1bb4fe59365e757bd077c2adb61c`.

In separate network-isolated QEMU 11.1.3 user-mode runs, UID 1000 queried
all 629 captured local records with the ALARM-signed pyalpm 0.12.0 extension
under both ALARM Python 3.14.7 and 3.14.8. Both used the exact stock Asahi
libalpm 16.0.1 from the pinned seed and measured 4 KiB runtime pages. The
exact htmlq package processed a fixture. The updater archive's policy
executable accepted the projected unchanged-platform maintenance operations,
returned `no-kernel-change` for the synthetic post-state and required
coordination for a changed Mesa version. The emulator package's signature
verified with the Arch Linux keyring. Runtime receipt SHA-256
`f961c177b3e3acb105182a358ee192aba9c42bb2e72002cc4df7ce78528a7e00`.
Separate policy receipt SHA-256
`d0498ba2ecf21a079a9b41d84bcf5351b94cd82af01cac520be547f7147b5eaf`.

## Installed updater guest handoff

`asahi629_guest_policy.py` emits the fixture from the exact stopped capture,
the independently reviewed Preview manifest pin and the protected-path
snapshot. It binds the three selected maintenance versions, 1,862
package-owned stock module paths and the 362 unchanged protected paths.
The fixture explicitly projects a synthetic Apple policy context for a
generic guest. It supplies no launch or release authority.

The next installed check uses a new authorized AArch64 16 KiB guest after
the existing 261 → 629 staging and three-version inverse have established
the starting target. Mount the approved fresh media read-only. Verify the
629 inventory and 362 protected paths, install exactly the four signed
updater/runtime packages, and record the resulting 633 inventory. The
existing Asahi629 target already includes signed sudo `1.9.17.p2-6`.

Adapt the [installed Q3 updater entry](../ci/updater-full-update/README.md#owned-guest-adapter).
Make the installed updater files match the selected archive and run the
normal Bash entry as UID 1000. Admit only the exact file-only signed
candidate repository and the fixed forward pacman command through guest
sudo. Use the observed target package versions and owned module paths to
check the projected policy inputs. Verify the three-version preview
before elevation. Exercise refusal while the local database, payload and
pending user records still match. Run the explicit three-package inverse
as a separate guest-owned recovery action. Verify restored package
versions, preserved install reasons, actual selected files, retained
initramfs and all protected paths before retiring the guest. Record the
observed recovery boot and session separately where the execution
environment supports them. A generic QEMU run cannot exercise Apple
firmware boot or prove physical M2 recovery.

Stage the file-only media for separate source and launch review. The
historical input transport supplies the previously pinned maintenance
archives. The fresh Preview must select the same archived versions,
bytes and detached signatures. The new TEST certificate covers only
the exact updater archive and the two generated repository databases.

```sh
python3 -I -B scripts/update/asahi629_guest_stage.py \
  --capture "$ACTUAL_ASAHI629_CAPTURE" --media "$RETAINED_ASAHI629_MEDIA" \
  --preview "$REVIEWED_FRESH_PREVIEW" --preview-manifest-sha256 "$REVIEWED_PREVIEW_SHA256" \
  --protected-state "$ASAHI629_PROTECTED_STATE" \
  --updater "$UPDATER_ARCHIVE" --updater-runtime "$Q3_VENDOR_MEDIA" \
  --output "$FRESH_UPDATER_STAGE"
```

The staged November 28 packet had 30 public files. Independent-of-keyring
readback rehashed every staged file and verified the 12 detached signatures
from public keys. The stage manifest SHA-256 is
`eae0ae7bbaf7896aa30509ce0a28748c75048f63f9d3cc6d43276a7566c23c21`.
The stage remains `PREPARED_UNISSUED` until the guest adapter and launch
have separate selection and execution evidence.

Derive the updater-only extension from the staged manifest and the fresh
nonce selected for the original Asahi629 actor. This operation reads and
rehashes the 30 public inputs, compiles the exact retained worker seam,
and prints an unissued extension record.

```sh
python3 -I -B scripts/update/asahi629_guest_runner.py prepare \
  --preview "$REVIEWED_FRESH_PREVIEW" --stage "$FRESH_UPDATER_STAGE" \
  --stage-sha "$UPDATER_STAGE_SHA256" --nonce "$ASAHI629_GUEST_NONCE"
```

The separate canonical selection has kind
`ROOT_ASAHI629_INSTALLED_UPDATER_SELECTION_V1`, issuer `Root`, approval
status `UNAPPROVED`, the exact original Asahi629 authority pin in
`authority`, and the complete independently reviewed output above in
`extension`. Keep the original authority and extension nonce, source
and input selections identical. Invoke the `run` mode within the
original controller's owned offline actor with the original authority,
the updater selection, both independent SHA-256 pins, and the public
stage. The original controller still owns media packing, image clones,
boot, supervision, readback and retirement.

The reviewed source fixture compiles the worker and tests refusal of a
drifted insertion point, ambiguous repository rows, an altered archive
hash, an unrelated ALPM edit, and an unexpected transaction event. A
separate host ALPM print-only test against the signed stage produced all
three exact expected package hashes and file URLs. The booted results
are recorded below.

### First installed guest result

The first booted 16 KiB Asahi629 updater checkpoint held after the packaged
CLI returned exit 0. The stopped ext4 result was independently reopened.
The enclosing 261 → 629 setup and its three-version reversal completed
with matching 362 protected path rows before the updater checkpoint.
The guest then installed the four updater runtime packages, passed the
ordinary user's unconfigured-policy refusal with no elevation or database
changes, and completed the configured update command. That ordering is
bound by the verified guest source and the retained checkpoint's failure
at the next operation.

The checkpoint held with `Asahi initramfs drift or missing forward
mkinitcpio`. The retained helper required a rebuild marker for the
371-package base forward transaction. The scoped successor allows a
maintenance transaction to leave the initramfs untouched. Without a
rebuild marker it requires the original bytes and metadata exactly,
and with a verified marker it uses the existing generated-image
verification and restoration logic. The held attempt reached neither
the installed updater inverse nor its post-recovery runtime checks.
It did not export the scoped ALPM ledger.

| Evidence | SHA-256 |
| --- | --- |
| Joined cold and warm preboot proofs | `4b67c2cb4eb1ce7012c062e893fb5222697178b26e2a5fa8d5653fd71b4e33d6` |
| Retired owner terminal | `947fd34d1961e54ae4de869ab33298e81a474a6264940c9163b78398b3874124` |
| Independent stopped readback | `4d2427524c44403ab29c8bee7d1f868deffe9717ed836afd1c75568e846738ac` |

Both preboot controls denied QEMU execution with at least 1 GiB of actor
headroom. The live guest powered off naturally and the owner retired the
actor and private images. No memory-limit, swap or OOM events were
observed. The successor requires its own fresh nonce and boot evidence.

The first initramfs successor passed its fresh cold and warm preboot
controls with 2.40 GiB and 2.24 GiB of actor headroom, respectively.
Its live guest booted and mounted the cloned Asahi root. The outer guard
stopped it before the installed updater checkpoint after host full-memory
PSI reached 3.33%, 3.33%, and 3.99% on consecutive samples. The actor
reported no limit, swap or OOM event. Both stopped-custody scans verified
the actor and QEMU absent. No natural guest result exists for this
attempt, and it exercised neither the scoped initramfs correction nor
the installed updater inverse. The stopped-custody receipt is
`df66aed6874c511b51c601932a551ce4003bb7fb5977061e0275e6ab00b0b77f`.

The quiet-window retry requalified both hard-deny preboot controls with
at least 1.70 GiB of headroom. It then met the same entry limits across
20 seconds, booted, and mounted its cloned Asahi filesystem. The
unchanged pressure guard stopped it on 3.52%, 3.52%, and 3.43% host full
memory PSI. Concurrent host swap-out increments were 557, 1,279, and
104 pages. The actor had zero swap, limit or OOM events. Those host-wide
counters establish concurrent reclaim, without identifying a process or
a cause. Both custody scans were empty. No installed updater checkpoint or
scoped ALPM ledger was exported by either pressure-stopped successor.

| Evidence | SHA-256 |
| --- | --- |
| Quiet retry cold and warm preboot proof | `584f4e7e1e3e90ed335ecb381c2f49b1a678110dc9d34b376fe8cc8b174c2853` |
| Quiet entry observation | `f61ceaf8a04251dad8ff969fc075c2485754fe4f40a80f045de04817140cd119` |
| Quiet retry independent stopped custody | `02bd5f6537042aaeda014f1e4460ab0a8e52ec717d513767a98619ec09558ed1` |
| Exact retained initramfs fixture | `2130c214f29c280fc5bbd6f7e7e667c337e9ded0c22f2b33f2414c366b372866` |

A further fresh successor passed the cold replay with 2,928,947,200
bytes of actor headroom. The warm replay denied QEMU and retired its
disposable media before the existing watchdog stopped the replay at 3.21%,
3.21%, and 3.72% host full memory PSI. Actor swap, memory-limit and OOM
counters remained zero. Independent scans observed both owner scopes
absent twice. The plan remained unissued and neither the 16 KiB guest nor
its installed inverse ran. Independent stopped receipt SHA-256
`1388483d61cb88bc332ae9be4f44b1e054596a7c326a4137f8338fb0b224eaec`.

The offline initramfs control used the exact retained stock image, the
retained generated image, and the genuine successful mkinitcpio output.
The corrected helper accepted an unchanged stock image without a rebuild,
refused metadata-only and payload drift without a verified hook, and
restored the original exactly after the verified regeneration.

### Verified November 29 installed updater run

A later offline AArch64 guest with 16 KiB pages passed the installed
`arch-update 4.4.2-3` forward action as UID 1000 and restored the predecessor
with a separate signed Pacman payload transaction. The stopped receipt
verified all 633 package rows and install reasons, the 362 protected paths,
all 24 installed updater code files and the Python/PyALPM runtime under the
predecessor, candidate and restored versions. The guest powered off
naturally. A second read independently reproduced the same receipt.

| Evidence | SHA-256 |
| --- | --- |
| Retired owner terminal | `13d0ba1a6c583fac146e3ee2bf8597e20f55fb49878fc668980e69aba0343a20` |
| Stopped 64 MiB result filesystem | `79a28e2271949a084eac47ae1e359e19f792c3703fac3061815d4f943fea0d25` |
| Independent stopped readback | `e0966e3db51636c7e6d0a608654b14b300228d3364935c2a3c5a5a493d3a8f1b` |

The next checkpoint revision also requires five selected installed payload
pins before the update, at the candidate and after recovery. The pins come
from the exact detached-signature-verified vendor archives in the review
stage. They cover NetworkManager, Perl and Python executables and the
interpreter libraries. The guest streams each installed file through the
existing pin verifier. Stopped receipt review compares all three maps
against the selected archive-member pins. The five-file witness is ready
for a fresh guarded run. Its fixture controls include leaving same-length
candidate bytes behind after recovery.

### December 3 exact-payload successor

The refreshed TEST packet passed both QEMU-denied preboot replays with the
same selected command and at least 2.35 GiB of headroom under the 6 GiB cap.
The live guest booted and mounted the resized root. Three host full-memory
PSI samples of 3.10%, 3.10% and 3.26% triggered the existing watchdog
before an updater checkpoint. The actor peaked at 2,468,163,584 bytes
with zero actor swap or memory-limit events. The same samples recorded
183.6 MiB in host-wide swap-out increments.

Independent stopped custody verified two empty actor scans and a clean
result filesystem with no guest report. The custody receipt SHA-256 is
`70af0ea4a8a30f80d3804910e4bfe42559b156e32001c9442f003fc5d0bfd7d9`.
Reaching the installed payload checkpoint still needs a fresh run.

### Installed recovery companion and remaining exercises

The signed `cachy-asahi-update-recover 0.1.0-1` package passed its
install, `apply-db-only` and removal lifecycle in a mapped disposable
namespace. A debugger stopped a later execution with SIGKILL after
`alpm_trans_commit` returned zero and before the command could verify
and publish completion. Independent stopped readback confirmed the exact
predecessor, unchanged records outside the selection, and three downgrade
actions. An actual retry refused and preserved the in-progress journal,
database action log and ALPM lock. The stopped interruption receipt SHA-256
is `127b0272fe3a5601ba40fe6d5c73f2f6e3bca9f849ea7ed640a2d6174d58983f`.
[Exact inverse runbook](ASAHI629_INVERSE_REHEARSAL.md)

### Payload inverse source checkpoint V3

The V3 guest checkpoint packs the updater adapter and exact libalpm
backend in the nonce-bound boot plan. The backend opens a single locked
transaction in the owned offline AArch64/16 KiB guest after the
file-repository preview. It loads the three pinned vendor-signed
predecessor archives, refuses other targets or questions, and keeps
payload, hook and scriptlet processing enabled. It verifies the
candidate and predecessor inventories, package reasons and selected
installed payload bytes while the lock is held. After release, the
remaining checks verify the exact protected paths, initramfs, package
records, runtime and transaction log.

The guest writes and flushes `intent.json` before commit on the selected
clone, then records `completed.json` after the readbacks. A new attempt
refuses an existing journal. A natural HOLD copies any bounded partial or
complete journal bytes into the result before the owner retires media.
A pressure stop or power loss can preempt that export. Preserve the
owned scratch image and terminal receipt on interruption. The stopped
result reader requires the exact V3 journal before accepting a V3 PASS.
After a natural guest exit, the controller independently reopens the
clean scratch filesystem with its selected read-only debugfs binary.
It verifies both journal files, the five actual predecessor payload
files, and absence of the ALPM lock before retiring the clone. Its
stopped payload observation belongs to the actor report.
The shipped companion `0.1.0-1` still provides its reviewed database-only
entry. This checkpoint exercises prospective payload recovery source.

For a fresh run, select the exact reviewed Asahi629 seed and base
control image, the independent control and boot receipts, and the R132
AArch64 transaction Image and config. Assemble a fresh independently
verified Preview TEST transport with its five package signatures and
original vendor operands. Stage the updater archive, its three pinned
vendor runtime archives, and the two separately TEST-signed file
repositories with their six exact vendor-signed maintenance archives.
Issue a fresh nonce only after reprojecting the exact V3 source and media
pins. The 3,072 MiB cache-none host profile needs its own issued selection,
cold and warm QEMU-denial receipts, an exclusive quiet slot, at least
24 GiB free and the unchanged memory and pressure guards. A different
runner must enforce the same boundaries and attest its input/runtime
identity independently.

After a verified live V3 inverse, stage a separate controlled interruption
and second boot of the stopped restored image. Observe the post-recovery
ordinary-user session and record whether it actually reached the selected
expected state. Use a separately bound transition and boot fixture for
protected Asahi platform changes. V3 guest execution, installed successor
qualification, interruption with actual payloads, boot/session and
physical Apple recovery remain open.
