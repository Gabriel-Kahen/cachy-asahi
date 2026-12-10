# Production signing and repository handoff

The coordinator owns the release decision and assigns the signing and hosting
operators. Use the [acceptance matrix](../acceptance.md) for release gates and
the [signing policy](recovery.md) for custody and incidents.

## Inputs for the handoff

| Owner | Required input |
| --- | --- |
| Coordinator and platform owners | An approved Asahi base, the exact predecessor and successor package sets, and the target install, update and recovery receipts for the supported M2 Air sizes. |
| Release reviewer | The frozen source revision and package hashes, two raw native build records per selected archive, complete dependency locks, distribution review, retrievable base and recovery inputs, and review of which files can be shared publicly. |
| Primary and alternate signing custodians | Named custody and recovery coverage, an independently authenticated public primary certificate, authorized signing-subkey fingerprint and validity, and a private backup/revocation exercise. |
| Hosting and release operators | An approved HTTPS hostname and route, capacity for the retention policy, a way to exclude withdrawn generations from serving, and an authenticated channel for release, signer and withdrawal announcements. |

## Private signing and verification

1. Review and freeze the package archive, source, spec, base inventory and
   evidence hashes before signing. Use the [release interface](interface.md)
   to stage the exact candidate and prepare its promotion gates.
2. Keep the primary secret in offline custody. Provision the controlled signer
   home with only the authorized bound signing subkey. Pass the full **primary**
   fingerprint as `--key` for the release and export commands and as
   `--signer` for the recipient. Record the primary and actual signing-subkey
   fingerprints from GnuPG's verification status alongside the signed artifact
   hashes. The manifest and endpoint use the pinned primary identity.
3. Reverify the staging bundle from a separate public-only GPG home. Review the
   actual signed package, database and release bytes. Promote only after the
   exact stable gates pass. Use [exporter v2](../repository-endpoint.md) to
   materialize the complete generation, then verify it from an independent
   copy with the [endpoint recipient](endpoint-client.md). For a retained
   recovery generation, use the recovery recipient v2 and retain its signed
   recovery authorization with that copy.

## Hosting and withdrawal

1. Keep the complete verified generation available to authorized reviewers.
   Review the exact bytes to be served. Publish packages through the immutable
   HTTPS path ending in `/generations/<generation-digest>/release/repo`, as
   required by [enrollment](../repository-enrollment.md). Give the serving
   process access to the approved copy. Keep signing homes, workspaces and
   private evidence outside the served paths. The complete endpoint recipient
   requires the full verified generation, including its evidence. If evidence
   stays private, use the private copy for that check.
2. In a private hosting rehearsal, use a fresh recipient to retrieve the exact
   approved generation paths. Check the database and file-list names, all
   aliases and detached signatures, and every package/signature pair against
   the reviewed bytes. Check that private paths are inaccessible. Repeat the
   HTTPS preflight against the actual selected origin before announcing its
   public URL. Verify effective
   `PackageRequired PackageTrustedOnly DatabaseRequired DatabaseTrustedOnly`
   on a fresh enrolled client with `pacman-conf --repo REPO SigLevel Server`.
   Pacman uses its global trust store. The independent generation check binds
   the advertised bytes to the authenticated project signer.
   [HTTPS preflight](../../scripts/client/endpoint_https.py)
3. Convey the exact generation, release, signer and public certificate through
   the approved authenticated channel. Keep previous authorized generations
   available according to the retention policy. Rehearse changing the pinned
   generation in enrollment and distributing fresh trust and incident notices.
4. For a withdrawal, retain the signed incident and the restricted forensic
   copy. Quarantine unsafe repository bytes at their existing hosted paths,
   invalidate affected caches, and verify the result from a fresh recipient.
   Clients enrolled against an immutable URL keep that URL when the local
   `current` pointer changes. Check the old URL directly and distribute the
   advisory through the trusted channel. Use the [retained recovery
   contract](retained-selection-recovery.md) when the current generation is
   intact and the predecessor is compatible. After a withdrawal-only
   selection, advance through a reviewed compatible replacement.

## Recovering from an enrollment lock

Enrollment preserves an existing database lock. Use this procedure before
retrying an enrollment or trust-transition command that reported an existing lock.

1. Locate enrollment's lock at `var/lib/pacman/db.lck` under the selected
   root. Check the effective database path of pacman, its front ends, and
   automated jobs. A `DBPath` or `--dbpath` override can put pacman's lock
   elsewhere. Include containers and chroots that share the target database.
   [pacman manual](https://man.archlinux.org/man/core/pacman/pacman.8.en#OPTIONS)
2. Pause new jobs that can write to the same database, managed configuration,
   or keyring. Check running package managers, enrollment and trust-transition
   commands, and `pacman-key` processes. Record the lock's path, device, and
   inode. Use process listings and, where available, `fuser` with sufficient
   privileges. Treat lock age, the recorded PID, and an empty `fuser` result as
   clues. Check each namespace that can write to the affected files.
   [fuser restrictions](https://man.archlinux.org/man/core/psmisc/fuser.1.en#RESTRICTIONS)
3. Preserve the lock if activity, ownership, or identity is uncertain, or if
   the entry changes during diagnosis. For a confirmed stale lock, follow the
   target's manual recovery procedure while new jobs remain paused. If a
   package transaction was interrupted, review its effective pacman log and
   package database before resuming. Inspect the managed include and trust
   state, then preview the intended operation without `--apply` before retrying.

## Readiness on December 10, 2026

Overlay Preview 1 publishes five unsigned archives for existing installations,
their corresponding source bundle and the tagged checksums. All seven
retained downloads matched GitHub's published lengths and digests. The
November 30 native AArch64 build with 4 KiB pages reproduced the exact
8,048-byte Zsh config `0.1.0-1` archive. Its SHA-256 is
`24ba05b60e2740c2e3b97e91a0e502ba17e53c9c083ea6506d7a5e9de8fb8874`.
[Public Preview 1](https://github.com/Gabriel-Kahen/cachy-asahi/releases/tag/overlay-preview-1)
· [Hosted Zsh rebuild](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46342478184)

On December 3, two fresh native AArch64/4 KiB containers reproduced the
published 33,900-byte Setup8 `0.3.0-1` archive with SHA-256
`8de3bd0cf2d9333b41925fecdef5cbfe2ec6d40c3424d90746182142e0c7dc47`.
Both used the same reviewed 574-package build image, separate container
identities and the stock build worker. Independent artifact readback checked
the original bytes, both raw build records and logs, and container retirement.
Retain those records for release assembly and collect equivalent evidence for
the other selected archives.
[Hosted Setup8 build pair](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/47044180912)

On December 10, two fresh native AArch64/4 KiB environments rebuilt the
same published Zsh archive using the build worker with the historical
build path. Independent readback matched both archives, both raw provenance
records and all 57 artifact files. The original First Login CLI public job
log also yielded both exact raw build records with all their file and recipe
pins verified.
[Hosted Zsh build pair](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/48599947125)
· [First Login CLI pair](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/44380483393)

Use the December 10 Fish and optional Hyprland pairs as the primary build
evidence. Each pair ran in two clean containers on one `ubuntu-24.04-arm`
AArch64 runner with 4 KiB pages. Independent readback verified both original
archives, complete raw worker file and recipe bindings, build inventories,
and image and volume retirement.

- Fish config `0.1.0-2` used the 341-package inventory and runner image
  `20261129.199.1`. Both 5,516-byte archives match the published SHA-256
  `6dee81130f3ba3e570791cf079d2152893461ec27fa6e2e34a3d614986f9a949`.
  Workflow source `14253c65ce17669c63a2ef08a95f6a88e15f1c29` retained
  both actual makepkg check logs and both actual zero-byte package logs
  in artifact `16431727860`.
  [Hosted Fish build pair](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/48602840372)
- Optional Hyprland settings `0.1.0-3` used the 349-package inventory and
  runner image `20261207.207.1`. Both 15,409-byte archives match the
  published SHA-256
  `c920fb0b9bec7370f94faaa4eabaff4b00bfea55310b5970b61935dfe9ed69c1`.
  Workflow source `903286459b239172ef4ee6792a24a9e7bcc0a4d7` retained
  both original compressed archives and complete worker records in
  artifact `16432441392`.
  [Hosted Hyprland build pair](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/48601572993)

Keep the historical Fish build records and archives, including the receipt
for the two zero-byte package logs reconstructed from their original
SHA-256 pins after the exporter omitted them. Retain the earlier Hyprland
component record and its isolated TEST-signed lifecycle evidence. Production
signing, native 16 KiB testing and supported-target installation and recovery
have their own evidence requirements.
[Original Fish pair](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/44243507361)
· [Historical Hyprland component](../validation/hyprland03-native-20261108.md)

The verified boot-bound Preview kit prepares a four-package shell trial for
`apple,j413` and `apple,j415`. Each unit needs its own baseline, verified
backup and recovery entry, effective pacman signature policy, operator and
independent receipt. The isolated TEST rehearsal exercised both model
selectors on a synthetic x86_64 fixture. Both physical records remain open.
[Shell trial procedure](overlay-preview-1/m2-shell-trial.md)
· [Per-unit receipt](overlay-preview-1/m2-shell-trial-receipt.md)

The private TEST hosting rehearsal exercised signed package and database
verification, independent signer matching and withdrawal of immutable URLs.
Pacman accepted a database signed by a different globally trusted TEST key.
The independent project-signer check refused that database.
[Recipient verification](endpoint-client.md)

Production still needs the approved supported Asahi composition and recovery
set, release-bound records from both Air sizes, and stable-gate assembly for
the exact selected package set. Name human signing custodians, exercise
offline key recovery and revocation, and select the production HTTPS origin,
retention coverage and authenticated trust channel before promotion.
[Stable gate format](interface.md#stable-gate-envelope-version-1)

## Local rehearsal on November 25, 2026

On source `ea225d8e9b0aee46ae2b93aca022b5a94b6d0956`, six retained
digests matched the [B08/B09 record](../validation/b08-b09-signed-staging-20261125.md).
Both five-package Preview staging bundles, the signed withdrawal, the offline
rehearsal's predecessor, and its signed recovery and withdrawal receipts
verified from new public-only GPG homes. The recorded Preview comparison
reproduced byte for byte. The withdrawn successor refused active verification
and its endpoint had a null package route.

A fresh disposable TEST ceremony signed a package, both repository databases,
the release manifest and a withdrawal with a signing subkey while the primary
secret was absent from the signer home. A public-only verifier authenticated
the bound subkey using the pinned primary. An isolated HTTPS listener on
loopback served 18 retained TEST staging repository names byte for byte,
including four aliases. Four private or mutable path probes returned 404.
The staging manifest digest served as a placeholder in the test route.
