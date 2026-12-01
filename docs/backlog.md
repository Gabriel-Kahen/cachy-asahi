# Execution backlog

Track active engineering follow-ups in
[GitHub Issues](https://github.com/Gabriel-Kahen/cachy-asahi/issues).
The [implementation status](implementation-status.md) records current evidence
and [acceptance.md](acceptance.md) defines the milestone gates.

## Current release gates

[Overlay Preview 1](release/overlay-preview-1.md) is published with five
architecture-independent packages and matching source. The preview guide
records the tested shell lifecycle and the limits of that release. A
[local TEST-signed pair](validation/b08-b09-signed-staging-20261125.md) changed
only the Fish package and exercised staging, comparison and withdrawal.

- JBIG/TIFF [#622](https://github.com/Gabriel-Kahen/cachy-asahi/issues/622)
  passed two byte-identical native AArch64 builds per package on both
  Minimal206 and the reviewed 341-package baseline. Signed replacement and
  restoration passed on both with `tificc` installed throughout. Selecting
  the supported Asahi composition, distribution review and physical 16 KiB
  testing remain open.
  [Native build and lifecycle evidence](validation/project-libraries-native-20261125.md)
- Kernel [#623](https://github.com/Gabriel-Kahen/cachy-asahi/issues/623) passed
  the hosted native AArch64 baseline and candidate builds at `4e5493cb`. Both
  builds exited zero and passed output verification. Cleanup removed the
  run-owned resources and preserved the six pre-existing Docker images. Boot,
  installation, physical M2 validation and performance remain open.
  [Passing native run](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/45784522085)
  · [Verifier and diagnostics](workstreams/kernel-native-job.md)
- Updater 4.4.2-3 passed its native AArch64 build pair and all 15 Check and
  refusal cases after signed installation in a disposable container. Separate
  emulated AArch64 guests with 16 KiB pages passed a TEST-signed upgrade and a
  bad-signature refusal with zero commits. Independent readback and retirement
  passed for both guests. A signed database-only Asahi629 rehearsal added
  the updater's four package records to a copy of the captured ALPM database and
  verified the exact three-package update and inverse at 633 rows. Unsigned
  payloads and mismatched signatures were refused. The configured Asahi629
  updater passed the forward CLI in a disposable 16 KiB guest.
  A separate signature-required pacman inverse restored all 633 package
  rows and preserved the 362 protected paths. A read-only inverse planner
  passed a signed database rehearsal with refusal of interrupted states.
  Installed inverse CLI, coordinated platform update and boot recovery
  remain open.
  [Build and installed Check evidence](validation/updater-native-45715088356.md)
  · [Emulated update and refusal](validation/updater-q3-emulated-arm16k-20261126.md)
  · [Asahi629 ALPM rehearsal](../scripts/update/ASAHI629_PREFLIGHT.md#database-only-update-and-recovery-rehearsal)
  · [Exact inverse planner and rehearsal](../scripts/update/ASAHI629_INVERSE_REHEARSAL.md)
- The [R132 source custody record](../scripts/port/supported-composition/README.md#recover-signed-maintenance-recipes)
  identifies the exact final Perl 5.42.3-1 and Python 3.14.8-1 `PKGBUILD`
  files still needed to complete source custody for the proposed Asahi
  composition.
- The exact stock Asahi kernel booted in offline AArch64 QEMU with 16 KiB
  pages and an auxiliary initramfs. It verified the original 261-package seed
  mounted read-only. A second probe reached installed systemd and
  `basic.target` on a disposable snapshot. Default boot needs the EFI
  volume missing from the retained seed. Apple firmware, the original
  initramfs and physical recovery remain open.
  [Stock-kernel trial](validation/asahi626-maintenance-emulated-arm16k-20261118.md#direct-stock-kernel-boot-with-an-auxiliary-initramfs)
- The November 27 TEST-signed Asahi629 Preview rehearsal passed in offline
  emulated AArch64 with 16 KiB pages. The 261 → 629 → 629 transactions
  restored the original NetworkManager, Perl and Python versions and
  preserved all 362 protected boot and mount entries. The refreshed TEST
  transport passed independent public verification of all 767 payload pins.
  The refreshed inputs also completed both base transactions and restored
  all 629 package rows and 362 protected paths on November 28. The scoped
  JBIG/TIFF trial initially held on the installed GTK SDK/GIO version
  requirement. A follow-up temporarily installed signed GLib 2.90.1-1,
  exercised the JBIG/TIFF consumer swap and inverse at all three checkpoints,
  and restored the original GLib, package lock and protected entries.
  A separate two-boot QEMU trial retained the signed GLib candidate, booted
  installed systemd and restored the original GLib through a serial PAM
  session. A fresh login verified the inverse. Stopped readback matched all
  629 restored records and 362 protected paths. Candidate desktop runtime,
  physical recovery and composition approval remain open.
  [November 27 rehearsal](workstreams/supported-composition-maintenance.md#november-27-offline-installation-and-reversal)
  · [Renewed-input transaction evidence](workstreams/supported-composition-maintenance.md#november-28-renewed-input-transaction-evidence)
  · [GLib serial recovery](../scripts/integration/asahi629_glib_recovery/README.md)
- The Q3 Qtbase 6.12 build completed `all` in the replacement 8 GiB emulated
  AArch64 guest with 16 KiB pages. Independent readback verified 18 linked
  libraries and 1,216 distinct Ninja timing and command tuples. A separate
  guest produced the verified Qtbase 6.12.0-2 archive. Its TEST-signed
  installed lifecycle passed on the Q3 baseline, including database restoration after both
  removals and separate refusals for a tampered signature and an unknown
  signer. On the retained R132 inventory, the project archive's
  `md4c<0.6` requirement is unsatisfied. The installed Qt Quick and Quick
  Widgets binaries also require nine Vulkan symbols absent from that
  archive. The Vulkan/md4c 0.6 successor, 6.12.0-3, finished its emulated AArch64
  16 KiB build. Offline recovery verified the unsigned archive, the final
  357-package build inventory and the required QtGui ABI. The original
  guest recorded HOLD after a missing boot utility interrupted the normal
  export. A separate TEST-signed Asahi629 guest swapped and restored the
  official provider, including software rendering probes before and during
  replacement. The 6.12.0-4 parity candidate completed its offline build
  and smoke test in emulated AArch64 with 16 KiB pages on November 28.
  Independent stopped-disk readback verified the archive. The signed
  replacement and restoration passed, including ordinary-user offscreen,
  Weston/Pixman and Lavapipe runtime at all three checkpoints. The exact
  inventory and all 362 protected entries restored. Separate runtime
  probes cover portal, accessibility, printing and XWayland.
  Independent stopped readback from the emulated AArch64 16 KiB replay
  verified AT-SPI focus and actual CUPS printing under the vendor,
  replacement and restored providers. XWayland reached process discovery
  at all three checkpoints and held because R132 omits the procfs
  task-children file. The corrected witness passed EGL and GLX in a
  private native control. The exact 16 KiB rerun matched the Qt window
  to its Weston surface at all three checkpoints and held on the
  compositor frame callback. CUPS and AT-SPI passed again. The later
  lower-memory ARM64 run verified EGL and GLX at all three checkpoints
  with matching AT-SPI focus and CUPS spool evidence. The separate
  ScreenCast software DRM/GBM and seatd preflight passed. The first full
  ScreenCast run held during Hyprland shutdown and restored vendor Qt.
  On December 1, an exact vendor Qt checkpoint passed picker selection,
  a 1280 × 800 PipeWire frame and session closure with the same
  Documents FUSE mount active until closure. Independent stopped
  readback verified clean retirement, 629 restored package rows and
  362 protected paths. Full ScreenCast with project Qt and with the
  vendor provider restored after a swap still need their own receipts.
  [Full-build record](../scripts/integration/qt612_full_16k_preflight/README.md)
  · [Package evidence](../scripts/integration/qt612_full_16k_preflight/PACKAGING.md)
  · [Installed lifecycle](../scripts/integration/qt612_installed_16k_preflight/README.md#corrected-installed-trial-november-26-2026)
  · [R132 replacement checks](../scripts/integration/qt612_installed_16k_preflight/README.md#official-provider-replacement-on-r132)
  · [Successor build and recovery](../scripts/integration/qt612_vulkan_md4c_successor/README.md#november-27-build-and-offline-package-recovery)
  · [6.12.0-3 scoped replacement](../scripts/integration/qt612_r132_replacement/README.md#corrected-scoped-guest-trial-november-27)
  · [6.12.0-4 verified parity lifecycle](../scripts/integration/qt612_r132_replacement/PARITY-TRIAL.md#verified-installed-lifecycle-on-november-28)
  · [Scoped desktop diagnostics](../scripts/integration/qt629_desktop_trial/README.md#november-29-lower-memory-arm64-run)
  · [Documents and ScreenCast evidence](validation/asahi629-documents-screencast-20261201.md)
- The virtual desktop successor requires a terminal event after guest
  cleanup, bounded UART EOF, and outer-reader verification before accepting
  frames. The retained-input run `45731218357` authenticated all 45 tooling objects,
  ran the generic QEMU desktop and decoded the TEST SVG. The session and seatd
  exited zero, UART reached EOF, and visual review passed for both original
  frames. Signed repository transactions and ARM C01 passed in the same run.
  Hosted successor `46234429934` passed input acceptance, signed TEST
  restage, the seven client cases, evidence publication and cleanup.
  Independent readback verified the 227-file map and all 12 TEST signatures.
  Accelerated graphics and physical M2 testing remain open.
  [Successor admission](workstreams/virtual-desktop-completion-v2-admission.md)
  · [Installed lifecycle run](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/45728195500)
  · [Repository and tooling retry](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/45731218357)
  · [Callback-state diagnostic](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/45765388674)
  · [Passing hosted successor](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46234429934)
- Stable overlay promotion requires approval of the supported Asahi
  composition, production signing custody and repository hosting, and
  installation and recovery records
  for both [13-inch](validation/m2-air-13.md) and [15-inch](validation/m2-air-15.md)
  M2 Air systems. Both sizes also need baseline and final-system measurements
  for the performance milestone.

## Historical execution log

Coordinator: Lila in chat `01a12d58-9194-7643-81eb-fc9d62e4d923`. Source workers have bounded ownership in `docs/orchestration.md`; execution owners must reserve actual capacity before changing a shared machine. The full acceptance matrix is `docs/acceptance.md`.

October 14, 02:38 UTC: diagnostic ARM run `38500392517` completes with
native acquisition/signature/eight-build/four-comparison checkpoint PASS, while
composed integration remains FAIL. Root completion `4a05d69d` and independent
peer `acebb2ea` (53 authenticated leaves) retain the thirteen public bundles.
Repository diagnostics identify `INSPECT_CREATED` / `INSPECT_RESOURCES`, also
failing resource ownership inspection during cleanup. The precise resource field
is unknown. The later hook identifies `GRAPH_OBJECT_BINDING`; its exact failed
term/callsite is unknown. The other six component-stage projections pass, and
final owned-image absence passes separately from failed repository-container
ownership/absence. Build investigates bounded resource observations; a separate
Source owner proves and adapts the required active executor interposition.

All sixteen consumer archives now complete passive inspection. Their 26 direct
JBIG/TIFF edges include 21 matching declarations and five old SONAME references
inside the two packages being replaced. The fourteen unchanged consumers have
no unresolved direct replacement-pair edge. The final inspection/migration
receipts are being sealed; symbol binding, runtime and M2 ABI remain open.
No compatibility SONAME aliases are invented.

Compiler-helper discovery Source `2d107f64` is published after 91-file review.
Run `38501515886` reads the libexec `13/cc1` path and then refuses
`signer-tool-elf`; Root retains its failure artifact (`2c0ef5ba`). A bounded
header/predicate diagnostic is assigned. No usable compiler/signing admission
follows. Private project-library and Topmem/Fish native lanes continue against
explicitly recorded base revisions. Full scope and the development goal remain ACTIVE.

October 14, 02:20 UTC: the fresh whole maintained354 metadata query actually
PASSES (`e0ac1f90` / independently authenticated peer `500852dc`, 55 leaves).
The authoritative parent returns PASS and exits zero; guardian observes natural
exit, owned reap, group absence and cleanup, with no signals sent. Strict nested
validation covers 354 rows, 1,642 relations, 458 targets and four natural-zero
read-only CLI calls. Processing through final acknowledgement takes
2.339122 seconds in the original 300/304-second frame; final metadata sealing is
separate. Current25 postflight is recorded PASS. This closes the complete
whole-query metadata checkpoint, not archive/ABI/install/hardware acceptance.
Original actual01 remains failed and uncertain.

Root adopts the closed repository/hook diagnostics (`0bc41de7`, 599 leaves) as
Source `50e81e32`, Data `b8c2fdff`, plan `1490445e`; all271 committed source
files prove. Exact remote plan and existing19 private input secret names read
back. Native run `38500392517` is in progress; static `38500392407` PASS.
The original341/501 selection and private-cache controller are unchanged.

The Source-filtered project recipes (`57891aa0`, 155 authenticated support
files) exclude nonessential image/reference fixtures and use generated tests.
They are source-reviewed; native compilation is NOT RUN and public promotion
remains blocked by recorded licensing/corresponding-source/output joins.
Tools prepares a concrete private native build lane. The corrected pair runner
has independent cutoff review (`82282f5f`), and Release/Desktop prepare its
registered hosted execution path. Ordinary compiler helper observation still
fails at the selected GCC path in run `38498603144`; current helper-layout
discovery is assigned. Sixteen-consumer inspection preserves three distinct
failures (dynamic padding, repeated check dependencies, tar links); reviewed
padding/metadata corrections have advanced six packages, while a link-header
batch diagnostic prepares the next actual attempt. Full scope and goal remain ACTIVE.

October 14, 01:49 UTC: the native checkpoint now has independently
reviewed retained evidence (`1040b56e`, 47 authenticated leaves): 501 acquisitions,
249 signature observations, eight builds and four equal comparisons. Composed
integration and repository-container cleanup remain failed/uncertain; Build is
adding closed diagnostics at the earlier repository and later hook boundaries.

The sixteen current detached-signature checks pass (`c779fd77`, 50 authenticated
leaves). The first actual passive consumer inspection refuses
`ELF_DYNAMIC_TRAILING` on gdk-pixbuf2; remaining consumers are NOT RUN. Exact-byte
and primary-ABI diagnosis identifies a parser padding restriction, and a narrow
reviewed successor is being prepared. Runtime/symbol/16K/M2 ABI remain open.

The corrected whole-query publisher passes independent Source review
(`d89156c7` / `15f705a7`). Root's actual dedicated parent returns FAIL/exit1 with
`PROC_VISIBILITY_INCOMPLETE`, unverified group cleanup and no accepted outer reap
(completion `09885505`). Later worker/envelope producer receipts report PASS,
but they do not override the parent's authoritative failure. A later absent
reported-PID observation is not whole-group absence proof. The first Root index
reader selected the wrong README for a relative row; the corrected read
 authenticates all six launcher leaves, and operational hash guards held.
A narrow proc-visibility diagnostic/correction continues.

ARM observer run `38496509297` now retains its failure artifact: current selected
GCC `13/cc1` path resolution is missing. Independent peer `5dd2cabc` authenticates
29 leaves; compiler version and missing final/ancestor component remain unknown.
Bounded current-driver selection replaces the fixed directory in a successor.
The previous observation cause is not backfilled. Full scope and goal stay ACTIVE.

October 14, 01:32 UTC: native retry
[38495479762](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/38495479762)
finishes with a successful build checkpoint and failed composed integration.
All 501 frozen objects acquire; 249 signature commands return zero. Eight native
builds pass, and all four package comparisons report byte/content/metadata equality.
Root retains thirteen hash-framed bundles and 260 native evidence members;
completion `344c70cb` indexes 26 files. The startup marker identifies a
`SOURCE_REFUSAL` at `native-hook` / `GRAPH_FUNCTION`; the exact downstream cause
remains unknown. Callback entry is false, initial exit is null, and phase
publication fails. Owned-image cleanup reports PASS/absence verified, while the repository
container cleanup separately records failed ownership/absence checks; complete
composed acceptance remains FAIL, and hardware remains NOT RUN. Build reviews
the retained result and prepares a bounded corrective next step.

The read-only observer diagnostic successor `2f58097a` is authenticated across
73 files, adopted/published as `1def1ef8`, and dispatched in run `38496509297`.
Its result is pending. Whole-query publisher correction `d89156c7` has fake-only
controls and awaits independent admission. Fresh sixteen-pair signature
verification reports all sixteen natural-zero checks; its final receipt precedes
actual dependency decoding. No full-port acceptance is inferred.

October 14, 01:27 UTC: private frozen-input cache transport is independently
reviewed (`f6355048` / `b2c139cf`) and adopted as Source
`0744f413`, Data `ea1db6b5`, exact externally registered plan `bacdcb92`.
The user explicitly approved CI export; nineteen private repository secrets are
provisioned and their names plus the exact plan read back. Package bodies remain
outside public Git. The original 341 packages / 501 descriptors are unchanged.
Native retry [38495479762](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/38495479762)
is running; its result is pending. Exclusive cache access during seeding and
rollback is an explicit operating condition. Historical HTTP404 failures remain.

The newer-package Source09 candidate is separately published as `9059b7c4`,
[PR11](https://github.com/Gabriel-Kahen/cachy-asahi/pull/11); all 271 proposed
files match committed bytes and modes, and static validation passes. This is
source publication, with no native upgrade or release admission.

The read-only ARM signer observation is published as `06a4c47b`,
[PR12](https://github.com/Gabriel-Kahen/cachy-asahi/pull/12). Registered workflow
run [38495158676](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/38495158676)
FAILS at observation with a retained `Refusal` marker; no artifacts were uploaded.
The detailed refusal cause is unknown, and a narrow diagnostic successor is
assigned. No compilation, signing or hardware check is claimed.

Old-pair signatures/current cached-byte custody now have authenticated independent
peer `6ac2a074`. Source/license correspondence peer `3edb9f5b` confirms partial
evidence only: both retained ALARM recipe hashes remain unmatched. Tools develops
explicit project recipes instead of claiming upstream binary correspondence.
Performance's fixed-sixteen passive ELF checker is sealed and awaits fresh
sixteen-pair signatures before actual inspection. Release's concrete pair runner
is sealed for review. Whole-query publication review found falsey-cause and
clock-error preservation defects; adoption is withheld and a small correction
is active. Full R1–R5/M5–M9/A01–A15 scope and the goal remain ACTIVE.

October 14, 00:54 UTC corrective frontier:

- Root: actual new-pair passive intake `a3189f4a` / peer `eefdfef6` PASS;
  retain declaration evidence and keep runtime/symbol/sixteen-consumer ABI open.
- Build/Desktop: correct Source08-based copy joins against the actual Source09
  tree. Root refused all copying (`91611201`); current source remains intact.
- Build/Root: implement and review private CI custody for the four exact old
  cached inputs, with strict chunk/size/hash/clock checks and no package bytes in
  public Git. Register/dispatch only after Root adoption. Preserve HTTP404 history.
- Root/reviewer: verify current old-pair signatures `19534961` and full sixteen
  pair custody `33c43cf2`; mirror availability remains unknown. The newer package
  upgrade remains a separate full341 consistency/ABI corrective track.
- Performance: implement the fixed-sixteen passive ELF dependency-delta checker,
  accounting for Hyprland's larger archive, without package execution or ABI claims.
- Tools/reviewer: match retained BUILDINFO recipe hashes to pinned official source
  and license/notices; metadata declarations alone do not close correspondence.
- Native CI/Root: finish and adopt the minimal native passive observation workflow;
  Root owns publication, exact commit dispatch and retained result review.
- Release/Performance and query author/Root: finish concrete build-capacity and
  whole query-call integration. None of these software tasks requires an M2 Mac.

The goal stays ACTIVE with full R1–R5/M5–M9/A01–A15 scope.

October 14, 00:15 UTC execution batch:

- Root: host common02398 fixture actual `4f689c31` / peer `971bb47b` PASS,
  eight nominal checks and owned-child reap/publication verified; retain as
  regression evidence. Exact ARM/M2 checks remain separate.
- Root/Tools: two replacement package signatures actual `24753627` / peer
  `8d519bd5` PASS; correct the caller's armored versus binary
  certificate binding. Preserve first refusal `0d55d488` and prior trial08.
- Intake author/reviewer: correct actual `4b9f9153` metadata refusal, independently
  review repeatable `makedepend` handling against diagnosis `45a1499d`, then
  Root runs a fresh pair intake. Preserve original Source `32c12a79` and peer
  `99d9f892`. Sixteen reverse
  consumer payload/ABI checks and source/license correspondence remain open.
- Build/Desktop: construct and review the exact two-package successor for the
  maintained341/501 input and packet cascade. Root adopts/registers after
  applicable evidence; execution899 is unchanged.
- Release/Performance: integrate checker `f44dd302` and adapter `9cb66de2`
  into the native Topmem/Fish driver, close actual operation capacity/current
  native bindings, then execute four builds and two comparisons.
- Query author/Desktop/Root: review final terminal gate `0662cf11` and finish
  whole invocation, deadline, publication and private-context bindings before
  the metadata query actor.
- Native CI: prepare minimal executable passive observation adoption from the
  sealed signer compilation lane, then Root dispatches it. Native compilation
  and signing/probes remain subsequent tasks.

These support R1/R4/R5 and A05/A06/A12/A13 without closing full-port acceptance.
Both Air sizes, final measurements, installation/recovery, ongoing maintenance
and the subsequent full-port release remain required.

October 13, 22:52 UTC: the coordinator re-read the current outline, roadmap,
goal, acceptance contract and package inventory and propagated them to all six
worker chats. Full R1–R5/M5–M9 and A01–A15 remain mandatory. Their current
scope hashes are unchanged from the prior verified full-port contract.

The independently reviewed common signal teardown correction is now integrated
as Source `89954b0b6a096ac688a227219e520c121e281138`, with all 271 selected Git
blobs/modes proved and exactly two bootstrap data paths in
`a7f5cde222076a5e3af151e3581929d54aa7e645`. External plan readback and both
published refs match. Static CI `38480580179` passes; fresh native ARM trial08
`38480581279` is FAIL at initial acquisition: 497 PASS/four HTTP404 failures
for jbigkit 2.1-8 and libtiff 4.7.2-1 payloads/signatures. Root retained eleven
files; independent review and a bounded exact-input custody correction are
assigned. Native builds/downstream stages are NOT RUN; historical trial07 stays
FAIL. [Source review](reviews/maintained-composed-opaque-signal-teardown-correction-root-review.md).

A separately reviewed x86 host SIGCHLD fixture verifies the public default-handler
transition and retained waitability primitive. Its command interval excludes later
provenance/publication, and it does not admit the whole updater query.
[Fixture review](reviews/root-sigchld-waitability-fixture-root-review.md).
The prepared common02398 fixture's old supervisor is blocked: it reaps before
numeric group cleanup, permitting group-ID reuse. A minimal retained-pidfd
successor is assigned; no nominal actor permission follows from the old helper.
[Blocked helper review](reviews/maintained-composed-02398-host-fixture-root-review.md).

The guardian deadline successor passes independent bounded Source review; exact
query, gate, publication and whole-caller bindings remain pending. The sealed
query cause-transfer successor is assigned independent review. Native Topmem/Fish
build-pair and bounded package-checker implementations, signer-probe review and
separate transport/launch corrections continue in parallel. Both M2 Air sizes,
final measurements, installation/recovery, ongoing custody and a subsequent
full-port release remain open. The goal remains ACTIVE.

October 13, 23:36 UTC: the independently reviewed downstream signal correction
is published as Source `7fde499b5dcbe216c8e17eb07abe236978300f1c` and two-path
Data `a8222e2256f1dba944ab7fc7911ba83e02442ed8`. All 271 selected Git blobs and
modes are proved. Common02398 stays unchanged; launch/transport now share their
explicit polling/state contract and preserve body causes and uncertainty.
[Downstream review](reviews/maintained-downstream-opaque-signal-correction-root-review.md).
The execution ref remains Source89954b0; the new plan is derived but unregistered,
and no retry is dispatched while required package inputs remain unresolved.

Trial08 remains FAIL. Independent retained review authenticates eleven run files,
271 Source blobs and three framed exports: 497/501 acquisitions pass, with four
jbigkit/libtiff payload/signature HTTP404s before verification or compilation.
[Actual review](reviews/maintained-composed-38480581279-root-review.md).
A finite twelve-GET official-source lookup recovered none of the old objects.
Fresh unsigned metadata proposes jbigkit2.2-1/libtiff4.7.2-2; its exact tuples and
19 dependency/16 reverse-consumer nodes pass retained review. Four-object
payload custody, signatures, source/license, ABI and a newly selected complete
341 lock remain separate work. Two exact read-only host vercmp observations
report positive ordering for the three scoped declared relations; they do not
resolve the complete transaction or certify ARM ABI.
[Input metadata review](reviews/maintained-jbigkit-libtiff-input-custody-root-review.md).

Root implemented and independently reviewed the metadata-bound query result
gate: 27 synthetic corruption controls pass; three coherent predecessor graph
substitutions now refuse against pinned canonical seed/addition metadata. Final
query/runtime pins, terminal-mask correction and whole-payload publication/owner
reservation remain pending; no query actor follows from the gate.
[Gate review](reviews/updater-maintained-query-result-gate-metadata-correction-root-review.md).
Signer deadline classification passes bounded Source review; compilation and
native/runtime/API premises remain open. Package checker and four-build driver
implementations are sealed, with live integration and concrete original-deadline
cleanup corrections under review. The owned common fixture runner is reviewed
separately; an isolated-startup C variant is being prepared before compilation.

Full R1–R5/M5–M9 and A01–A15 remain required. Both exact Air sizes, final-system
measurements, installation/recovery, signing/maintenance custody, independent
onboarding and a subsequent full-port release remain unaccepted. The goal stays
ACTIVE while the bounded software implementation and execution tasks continue.

October 13, 22:10 UTC corrective batch: retain the generic574 host query PASS,
but withhold the new maintained354 query actor admission until its nested
signal-after-reap defect is corrected and its whole-caller guardian is reviewed.
The signer witness needs fresh original-task lifetime proof at every guard.
The common opaque-handler candidate needs teardown-fault first-cause and scope
cleanup corrections before adoption; transport/launch remain separate successors.
Prepare independent native build pairs for the existing Topmem/Fish packages
alongside the signing/lifecycle corrections. Full R1–R5/M5–M9 remains required;
no source, signature, installation, hardware or release gate is silently removed.

October 13, 21:40 UTC corrective batch: the maintained generic metadata query
passes 341+233=574 with all 2,933 reported dependency relationships satisfied;
independent retained review closes this finite query step, without granting
archive authentication or Asahi installation acceptance. B18/B19 trial07
`38468791930` identifies the None-handler restoration observation; prepare and
independently review opaque-handler cancellation/mask preservation before a fresh
native trial. B17's conditional monotonic execution witness and the updater's
maintained354 source/input successor have independent reviews active. Preserve
historical refused cleanup and unknown absence. Root re-read the authoritative
full R1–R5/M5–M9 roadmap; both hardware records and all full-port gates remain open.

October 13, 20:39 UTC corrective batch: B17 trial03 `38463181445` now identifies
errno13 at the signer process-executable readlink expression. Correct direct-owned
child identity and cleanup without guessed PIDs, weakened identity or hardening
changes; independently review retained evidence and proposed runtime correction.
B18/B19's unmatched signal refinement needs bounded predicate attribution.
Exact selected recipe custody remains external; coverage reconciliation and compiled
updater preparation continue in parallel, with full R1–R5/M5–M9 scope active.

October 13, 20:26 UTC corrective batch: B18/B19 trial06 `38462431231` keeps
the restoration-setter TypeError and does not match the new argument refinement.
Diagnose exact hosted wrapper compatibility before another attribution retry;
no handler substitution or cause inference is authorized by the old marker.
B17's caller-only operation/errno successor has focused pure review in progress;
retention must preserve refused signer recovery and unknown absence. The full-port
coverage crosswalk and exact two-package recipe correspondence are parallel tasks.

October 13, 20:07 UTC corrective batch: B18/B19 trial05 `38458048861` narrows
the service TypeError to the handler-restoration setter; diagnose the held handler
argument without suppressing the error or changing unknown dispositions.
B17 Topmem trial02 `38458434811` reports I/O failure during signing startup;
signer recovery cannot prove agent/keyhome absence. Resolve the syscall/errno and
ownership transition before retry admission. Fish Source/workflow `3dc9a80` is
committed/proved131 but undispatched. B18's retained hook/account semantics pass
peer review; close pinned parser/dispatcher-to-package correspondence and generated
constants before proposing account effects. Full R1–R5/M5–M9 remains required.

October 13, 19:33 UTC corrective batch: B18's passive 19-body intake passed an actual
bounded child and independent retained review; hook/account semantics are being
audited without executing those bodies. B18/B19 trial04 `38449904816` attributes
the service TypeError to cancellation exit; the exact predicate remains unknown.
B17 Topmem trial `38450105697` passes a fresh baseline 8/4/249, then fails in the
parent signing phase before addon execution. Resolve that signing predicate before
admitting a shared-path retry. Fish's 130 source/policy rows are committed and proved;
workflow preparation can continue independently. Full R1–R5/M5–M9 remains required.

October 13, 18:29 UTC corrective batch: the current outline/roadmap remain authoritative
for R1–R5/M5–M9. B18/B19's fresh maintained trial `38444735786` reached
service construction before TYPE_ERROR; its cleanup reports PASS and precise cause
remains unknown. A bounded enum diagnostic is active. B17's corrected Topmem caller
and observed policy are published at `70238b7`; reviewed workflow adoption and fresh
native execution are next. B18's minimal selected-body intake correction passes peer
review; prepare the bounded 19-body actual worker before reviewing account/hook
semantics. These software tasks remain runnable without either M2 Air.

October 13, 20:42 UTC coverage/correspondence follow-up: reviewed COV1/COV4
scope reuses the existing 45 roots and ten project candidates. The maintained input
successor and finite source/evidence index are pending independent reconciliation;
no provider/platform selection or resolution PASS is inferred. Exact two selected
PKGBUILD custody requests remain open after the bounded official-source search.
The current signer errno13 correction and hosted signal attribution remain runnable
software work; physical target absence does not block their preparation.

| Task | Owner | Depends on | Expected result | Current status / next concrete action |
| --- | --- | --- | --- | --- |
| B00 Base/resource closure | Coordinator | None | Native builder, both exact Air connections, retained signed base inventory and actual protected package names | Native hosted builder, signed generic inputs and a retained 261-package Asahi image inventory established; exact 13-inch/15-inch Mac access and machine baselines remain unavailable. Protected target transaction and installed platform acceptance remain open |
| B00-CI Native builder alternative | Native ARM CI chat + coordinator | Verified public project repo; primary runner/input trust audit | Free native ARM runner route, pinned retained ALARM build inputs, bounded workflow and actual execution | NATIVE EXECUTION PASS; coordinator dispatched standard public ARM VM, retained authenticated inputs/evidence and all four build pairs; target Mac resources remain B00 |
| B01 Source overlay audit | Desktop and tools/defaults chats | Base/interface decision | Pins/license/dependency/path/hook audit and conservative original recipes | SOURCE-AUDITED; six upstream candidates deferred, four original development candidates, target transaction still B00 |
| B02 Build/inspection implementation | Build/validation chat | B01 interfaces | Isolated build/provision, metadata/archive/dependency inspection, raw evidence and comparison | IMPLEMENTED/LOCALLY TESTED; use actual builder/snapshot from B00 for execution |
| B03 Setup/removal helper | Build/setup chat | B01 original template ownership | Reviewed runtime CLI, interrupted/repeated/existing-user/surgical removal tests and matching guide | IMPLEMENTED/LOCALLY TESTED; packaged CLI matches canonical source, 40 lifecycle and 9 synchronization tests pass; exact-model execution remains B07/B12 |
| B04 Source peer-review closure | Coordinator and independent reviewers | B01/B02/B03 outputs | Reproduced fixes, final source inputs and tests | SOURCE REVIEW CLOSED for reproduced findings; build/release/setup/benchmark fixes independently verified, launcher guide corrected; review actual execution next |
| B05 First desktop integration slice | Coordinator/desktop + physical operator | B00, reviewed B01/B02 desktop artifact | Login/rendering and install/remove smoke record before full package set | NOT RUN; capture target baseline/recovery, clean-build desktop then reserve machine. Shell completion does not delay this |
| B06 Complete native build pair | Build/validation chat | B00 and each audited recipe | Two independent clean ARM attempts per selected package, actual artifacts and comparisons | NATIVE BUILD PAIRS PASS for all four development candidates at ebd5812; archives byte-identical per pair. Actual Asahi target transaction and installation remain B07 |
| B07 Exact-model lifecycle/functional closure | Coordinator/desktop + physical operator | Baseline and reviewed slices | All required tests and user-preservation lifecycle on both Air sizes | NOT RUN; retain separate records and serialize each machine's mutation/sleep jobs |
| B08 Repository/recovery implementation | Release chat | Reviewed artifact interface | Signed local staging, trust/recovery design, fail-closed evidence promotion | IMPLEMENTED; original generic integration and eleven signed repository cases pass. URL/phase corrections adopted at 9340d00; mode correction510e8c3 and all47 source/17 transitive bindings verify. Complete341-package metadata, raw same-job custody and native admission remain open; production promotion and target recovery unaccepted |
| B09 Real update pair, keys and endpoint | Coordinator/release + custodian/operator | B06/B07 and signing custody | Actual repository bootstrap/install/upgrades, key transition, induced failure/recovery, published supported endpoint | LOCAL TEST PAIR VERIFIED for the Fish version change and signed withdrawal. Production signer and endpoint, supported Asahi update pair, and exact-machine recovery remain open. [Local evidence](validation/b08-b09-signed-staging-20261125.md) |
| B10 Performance framework | Performance chat | Baseline schema, workload contract | Plan/telemetry/raw trial/compare harness and instrumentation rules | IMPLEMENTED/LOCALLY TESTED; all six independent source findings resolved |
| B11 Baseline/final measurements | Performance owner + physical operators | Relevant B00 baseline; stable B07/B09 for experiments | Both-size raw reports and frozen practical budgets, including no-winning-tuning case | NOT RUN; reserve controlled windows and calibrated instruments; define budgets from reference before tuning |
| B12 Independent onboarding/contribution | Coordinator + independent operator | Working reviewed slice and B03 | Complete installed journey and independently exercised contribution | NOT RUN; run from clean prerequisites rather than developer-preconfigured system |
| B13 Maintained second release | Coordinator + named ongoing maintainers | B09/B12 and actual staffing | Second stable release, monitoring/triage/key lifecycle evidence | NOT RUN; establish coverage and capacity, then exercise subsequent update process |
| B14 Other-ARM reuse/upstream return | Coordinator/reuse owner | Reusable B02/B08 output and meaningful findings | Execute component on another ARM target; submit useful reports/applicable fixes | COMPONENT REUSE PASS in verified hosted ARM build/inspection/compare job; Asahi checksum correction actually submitted as draft PR99. Maintainer acceptance and full-port reuse remain separate gates |
| B15 Full-port implementation plan (A11) | Coordinator | Operational overlay/capacity evidence | Required R1–R5 coverage, dependency sources, cost/platform/installer approach and owned blockers | NOT RUN; collect operational evidence and select the route to the complete port; a plan alone does not complete it |
| B16 ARM repository expansion (M5/R1) | Desktop/build/release owners + coordinator | Audited recipes, B15 coverage and actual capacity | Broader Cachy-derived aarch64 packages, complete release dependency closure, signed snapshots and maintenance update | FDK9 38326770829/9ed0efa authenticates133source then FAIL501-acquisition497PASS/4HTTP404; GPG/originalbuilds/FDK NOTRUN. Independent seven-file failure reviewPASS; worker cleanup unaccepted. Exact four Vim inputs retained locally; curated seed plus source/license/retention closure active. Correctedcarrier/optionalcleanup projection source4+133packet/WF registered after127models/19workflowcontrols; committed133proofbc18be6/staticPASS, no newnative trial. Composed recovery J correction and clock/grant/runtime registration pending; explicit successor local offline auditPASS501pins/249GPG/248metadata, no ARMbuild; guarded native trial38350748733FAIL/innerUNKNOWN preserved; corrected maintained native38354516537PASS with8builds/4comparisons/249positive signature projections, independentreviewPASS/privatearchives notexported/ownedimage removed. Canonical maintained266/14pins registered; Code677/Source920/Data319/actual271Gitproof+externalvarsPASS/static38428419578PASS. First actualcomposed38428419937FAIL callbackrefused/initialexitnull/cleanupFAIL/innerUNKNOWN, independentreviewPASS; firstdiagnostic11d8 independentlyrejected c0a81 for compoundcancel+publication escape; separate177cec/285 correction independent92aaSourcePASS; Source8a28/Data7764/271Gitproof+newexternalvars Rootregistered; retry38438328328FAIL capture-dependencies/GRAPH_NAMESPACE/cleanupFAIL; retainedpeer29f393PASS; local cwd-dependent frozenstdlib-hook namespace refusal reproduced, minimal authenticated provenance correction active; static38438328195PASS. Maintained complete release remains open |
| B17 Cachy tools/system experience (M6/R4) | Tools/desktop owners + coordinator | Source/license/dependency audits and B16 artifacts as needed | Applicable ARM management tools/defaults/desktop, Apple-aware kernel/boot management and tested exclusions/replacements | KSM refusal diagnostic4 publishedbbc7d6a/committed154 proof/staticPASS; actualKSM6FAIL125/0RPC/cleanupFAIL/causeUNKNOWN unchanged. Updater correction0e07db1/86proof/staticPASS; actual10 38330541760 FAIL beforecompilation on four frozen Vim404, scopedcleanup/recoveryPASS, independentreviewactive. Zsh978635b source94PASS; new borrowed Session adapter source58PASS/registered; reviewedclosedgraph/controlleradmission registered Source4+manifest/258-265-263 packets; actualcallback/grant/native admission pending. SVG76d94d4/b2f3d16 sourcepublished, actualguest4abort and composedintegration pending; originalMIT topmem candidate source13/Root4vectorsPASS/localx86CLI0/recipechecksPASS, v2nativeaddonBLOCKED DAC; v3+beforecleanupcallerRootreviewPASS/testkey+bothjournals registeredSourceonly; correctedTESTtoolchain3331/340 independentRootpeer78f459PASS sourceonly; correctedobserver13e/113 independent001102/11 SourcePASS, exactinlinef01a80b published, actualreadonlyARM38439375132PASS18helpers/versionedlibzstd1.5.5 (actualretainedpeer07f056/schemaPASS, candidateunselected; nativeABI/crypto/lifecycle unrun); Fishcommoncaller integration active, nativepairs/lifecycle/bothAir open |
| B18 Native optimization/platform maintenance (M7/R2–R3) | Performance/platform owners + physical operators | B11 baseline, B16/B17 inputs, protected recovery | M2-native tuning evidence, final performance/power results, coordinated Asahi platform update/recovery | Kernel innerdiagnostic publishedcd0cb58/29stage120job/committedproof/staticPASS; actualKernel7 START1/innerUNKNOWN unchanged, retry waits frozeninputrecovery. ARM-C01 correctness/fourbuildsPASS; targetperformanceunmeasured. S01 actual31query/oneCAT license batch CLI0 SINGLE_FILE_BATCH_MATCH_ONLY;646bytes matcharchive,finalrehash complete, independentactualreviewPASS. Byte-identical primary batch source registered; actual48regularsubset exits1 batch-expected-metadata/no report; fresh diagnostic identifies etc/fstab220image/126archive, independent failure reviewPASS, causeUNKNOWN; actual all48obsFAIL structuralleaf; diagnosticetc/resolv.conf image32byteSYMLINK/0777 vsarchive65byteFILE/0644,CLI1/counters51-13-16-3, causeUNKNOWN; separatefastlinkactualtarget /run/systemd/resolve/resolv.conf observed withoutfollow/extraquery, independentreviewPASS/all48FAIL; ownedassemblycontract originalBLOCKED20 preserved; actualNM+Perl targetarchive recovery/signature+metadataPASS/independentreviewPASS. Exact261reference selection+signedsidecarconsumer runtime29 Rootregistered/readinessCLI0/leaves18/all9flagsfalse, other259crypto/liveSource/assemblyunaccepted. StreamedintakeRootreviewPASS; modeledonly scopes and3pass2251442856B>2147483648 cap blockactual261. Separatefinitepolicy/realprojection13212/167 independentRootpeer392bPASS; boundedreal2runnerde941/63 Rootpeer6355PASS; actualtrial01dataPASS with1220+2guarddeviation preserved, actualtrial02dataPASS exact1208+2envelope/hostparent+child0/3601members/9flagsfalse, retaineddelta peerafb2PASS (metadata-only); all261/images unaccepted. Wholepackage/fullwalk/full341,259/261tuples,26signerjoins,payloadtrust/ABI/hooks/16K/M2/measurements open |
| B19 Complete-port installation (M8/R5) | Installation/release owners + independent operators | Integrated B16–B18 candidate and B09 trust/recovery | Tested full new-user journey via Asahi installer integration or separately qualified new tooling | Current03 tinyany/x86fixture26PASS with reviewed finite process/metadata/crypto-retention limits. Native profile8e1b06b source87PASS; bridge653df4c source92PASS/independentreview/committedproof/staticPASS; self-namespace correction closed. Reviewed Session/bridge/controller source and258/265 packet variants registered after223models and independentpeerPASS; Committed265proof84c43a0/staticPASS; reviewed early-entry source2/258+265 packets registered. Bootstrap/issuer/freshsibling launcher sources registered after independent24controls; readonlyARM38347013591 PASS/observedfixedtools retained; finalWF/data and actual clock/grant/runtime/P0 pending. Actual nativeP0/ABI/same26 matrix NOTRUN. Full341/345 baseline needs measured capacity/ownership/loader admission; fulltrust/hooks/firstboot/macOS-to-Hyprland/both-model recovery open |
| B20 Complete-port acceptance and repeat release (M9/R1–R5) | Coordinator + ongoing maintainers | B16–B19 and A01–A15 records | Same-release full-port acceptance and subsequent maintained port release | NOT RUN; an accepted overlay/feasibility report cannot close this task |

Failing a required check creates a corrective task and affected/integrated rechecks. Resource absence does not close or silently defer a full-goal requirement. No benchmark experiments run indefinitely: freeze trial sets and review points. Platform defects inherited from the base require upstream or base-design correction if they block a core requirement.
