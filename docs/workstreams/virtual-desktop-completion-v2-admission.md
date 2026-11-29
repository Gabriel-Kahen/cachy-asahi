# Generic QEMU desktop successor admission

The source-only workflow checks the successor at `061ee7b52291815837d8e9f4b542f001aa4730b1`
and the maintained carrier at `a3feeebf5f0f9b1f0bc83ce91d1c9ebabe40b734` in separate
checkouts. The pinned virtual adapter is `c347e4641f5f7d1c8b969a588e598f06d6d22e4ad35d1e6e4c816ee309c51e97`.
The maintained outer caller stays at `66b3575463881a6a7f9b3333b06d15e1339b0e9136e147804615b657bb86f52b`.
The profile records all eleven virtual owner files, the caller and the scoped
fixture sources. The workflow runs the UART and composed-caller fixtures from
the selected successor checkout. The two pinned commits must be reachable from
the repository before hosted source CI can check them out.
[Source pins](../../scripts/ci/virtual-desktop-completion-v2/source.json)

## Authority and exact restaging

The existing maintained workflow pins Code `b489e54b5c526525cc083fba0bdcf89962951d00`,
`installer-preflight-maintained-v1` and packet `a989941b2b7c0a342a002838c1c8bc47cec17d4a3a0f767c82b6a8c9bf96825b`.
Its caller enters the installer consumer before reaching the virtual stage. Its
external plan binds the workflow Source and ref, independently selected Data,
source rows and actor. The issued execution grant also binds the run, attempt,
invocation and actor contract. The Code launcher supports a separate 261-row
`repository-svg-maintained-v1` mode. The extra 1,200-second grant covers the
pending repository phase after the broad consumers return.
[Registered workflow](https://github.com/Gabriel-Kahen/cachy-asahi/blob/a3feeebf5f0f9b1f0bc83ce91d1c9ebabe40b734/.github/workflows/maintained-composed-installer-v1.yml#L71)
· [Mode and caller](https://github.com/Gabriel-Kahen/cachy-asahi/blob/a3feeebf5f0f9b1f0bc83ce91d1c9ebabe40b734/scripts/ci/development/controller.py#L765)

To reproduce the new source packet with both checkouts available, run this
from the admission checkout. The output is a new file outside either input tree.

```sh
python3 -I -B scripts/ci/virtual-desktop-completion-v2/preflight.py \
  --root "$SUCCESSOR" --maintained-root "$CARRIER" --packet-output "$FRESH_PACKET"
```

The freeze selects `repository-svg-maintained-v1`, removes the seven installer
rows and updates nine exact source rows. It retains the original 161 source rows,
127 generated fixture rows and 14 metadata pins. The new packet SHA-256 is
`04394d95ac79a5f0574d4adaf21f0b473ec264618bbce94961d6fc3c1a82e3ff`.
The profile lists the nine rows. The base input and recipe locks on the current
integration branch differ from this carrier, so the exact maintained carrier
is required for this freeze. [Restaging code](../../scripts/ci/virtual-desktop-completion-v2/preflight.py)

For live use, the coordinator needs a new workflow Source/ref from the maintained
carrier with the nine substitutions and that exact packet at the canonical
`scripts/ci/development/packet.lock.json` path. The workflow must select the
repository-SVG mode and packet, then obtain a fresh, separately reviewed Data
commit for its selection and peer receipt and register a matching Root plan.
The launcher creates the per-run grant after verifying these bindings. The
virtual controller still requires the same-job lifecycle PASS, original four
packages in the exact 345-package installed image, and 45 authenticated tooling
objects from the selected lock. The hosted workflow also needs the approved
retained-input delivery for the maintained baseline.
[Launcher selection checks](https://github.com/Gabriel-Kahen/cachy-asahi/blob/b489e54b5c526525cc083fba0bdcf89962951d00/.github/bootstrap/development-launcher.py#L301)

The historical direct route is also reproducible as a separate restage from
product `6e7d18a1c79e27fc6a236777a944ae2389dc259c` and workflow
`8774d35b63a77cff50588ae10c75ba81b06f925f`. Its `virtual_retry.py` caller SHA-256
is `fd902b120e2a399587b61b5dea0552ce4e5a1768ce566f147bab3f91bdc58197`. Restaging
that route requires a fresh product pin, re-frozen integration lock and
approved retained-input delivery. It exercises the guest and private controller.
The maintained route also exercises the successor's composed evidence reader.
[Direct workflow](https://github.com/Gabriel-Kahen/cachy-asahi/blob/8774d35b63a77cff50588ae10c75ba81b06f925f/.github/workflows/native-arm-build.yml#L29)

## Measured timings and configured ceilings

Prior direct jobs took **614–631 seconds** wall time, with **294.289–300.057
seconds** in the guest, under a 90-minute job cap. These measurements cover the
older direct route. The maintained composition's full wall time remains
unmeasured. [Visible-client run](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/38792647293)
· [Earlier direct run](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/38784585311)

The virtual stage allows up to 600 seconds for acquisition and 3,420 seconds
for its owner call. That is 67 minutes before short caller preparation and
receipt work, subject to the shared job deadline. The owner allows 3,300
seconds and sets 1,200-second preparation and guest budgets, with at most 15
seconds for QEMU shutdown and UART drain within the guest budget. The launcher
uses an issued 180-minute allowance and a work cutoff of at most 168 minutes
from entry, with a two-minute reserve before the issued deadline. The maintained
carrier workflow caps the job at 190 minutes and its execution step at 185.
The virtual containers cap memory at 6 GiB, CPU at four cores and processes at
256. The guest uses 4 GiB and two vCPUs. It needs an 8 GiB sparse disk and
preparation free space of twice the staged allocation plus 1 GiB. At the
allowed staged ceiling this is just under 13 GiB free, in addition to the
storage already used by the builder and cache.

## Hosted execution

The first hosted run stopped at 206 input download failures. The retained
retry staged 496 objects, authenticated all 501 inputs and verified 249
signatures. Eight native builds produced four byte-identical pairs. The
lifecycle and repository checks refused the reviewed screenshot helper at
separate boundaries, and the direct CPython entry refused the controller's
builtins namespace before the native callback. The job stopped before QEMU.
[First hosted run](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/45715540986)
· [Retained-input run](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/45724826905)

The next Source, `ab4923911f7828978c0caefb06a316ac72440d82`, admits the exact
reviewed helper and TEST upgrade, checks the helper's executable mode, and
normalizes CPython's canonical builtins at the direct entry. The exact replay
verified all eight native archives and 38 payload digests. Independent review
rehashes the 261 packet rows and 161 initial source rows. Both pinned parsers
accepted the separately sealed Data with the exact Code, Source and carrier.
The hosted trial passed the signed installed lifecycle and entered the native
callback. The interposed repository launcher and producer still required the
previous runner hash. The separate virtual tooling request received 18 HTTP
404s. The [public tooling carrier](https://github.com/Gabriel-Kahen/cachy-asahi/tree/9edb7b992419754a6b9b42b85a59a4f5690451c7/tooling-inputs)
returned all 45 exact objects, and all 21 detached signatures verified against
the pinned ALARM key. QEMU and both physical M2 Air records remain `NOT RUN`.
[Installed lifecycle run](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/45728195500)

Source `a902e45a24d09393c0c8f8426d1fcb3ab1f8d9fc` rebinds both repository
worker pins. It uses the retained carrier only for the exact 18 inputs that
returned 404, with the same size, digest and signature checks. The ARM C01
source acquisition uses the upstream fossil URL and handles HTTP response EOF
under its existing deadline. The live download matched the 1,502,830-byte
archive and its pinned SHA-256. The latest trial uses separately verified
Source, Code and Data bindings.
[Repository and tooling retry](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/45731218357)

The retry passed all seven initial integration stages, including signed
repository transactions, and the native ARM C01 base-only correctness trial.
The generic AArch64 QEMU guest completed a software desktop session in
316.817 seconds. Both the session and seatd exited zero. The outer reader
verified the terminal event, UART EOF and owned process retirement. The guest
decoded the exact TEST SVG as a 128 × 128 image. The coordinator compared both
original frame digests, verified lossless PNG readbacks and saw the expected
Wofi prompt and entries over visually distinct backgrounds in both 1024 × 768
frames. The original minimal frame SHA-256 is
`6f26cd2204d7eebd43cd500ccee3fd5c10af59b0ffc1eed42513981d768e0a39`. The original
overlay frame SHA-256 is
`0b07d0411bd638e1b10e6b8a5be3d52b0a136c13f70e4b31dfbcb939c6a00ea1`.

The overall workflow returned `baseline-failed` in the downstream repository
handoff after the producer and virtual checks. Independent replay verified the
243 native provenance entries. The next run reached `collect-base` and
refused. Exact retained inputs exposed valid ALPM relations with uppercase
letters, three literal systemd unit paths and zero-byte records for packages
with no files. The corrected collector advanced beyond this stage.
[Collector refusal](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/45758129072)
· [Post-collection run](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/45761695840)

The next hosted diagnostic identified an extra instance field on the original
controller before the public receiver. The virtual adapter now holds that
field only during its call and restores the prior state on success, error, or
cancellation. A separate source test authenticated the positive callback
state with 89,433 modeled package-owned paths across 341 package rows. The
state reader checks every path's exact type and applies a separate cumulative
limit to those lists. Other values retain the structural limit.
[Exact callback diagnostic](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/45765388674)

Hosted re-verification of the later source changes, graphics acceleration,
physical M2 behavior and performance acceptance remain open.

### November 28 hosted receiver retry

Source `61d7831754ccd74e1f605a91719173a9884593d9` and Data
`efa21731176380d71806873dca080304b063e0a0` passed exact packet and
independent source review before dispatch. The hosted run completed original
integration and entered the repository callback. The generic AArch64 guest
produced both 1024 × 768 software frames. Independent readback verified the
logged bundle and frame digests, decoded each frame losslessly and confirmed
the expected Wofi prompt and entries in both. The virtual tooling, verification,
preparation and runtime containers and their private image retired.

The repository handoff reported `public-receiver-failed` after the original
integration returned zero. Cleanup passed, and input acceptance and restage
remain open. The receiver diagnostic classified the exception as `OTHER`.
An offline replay accepted the 112 exact public files and producer result
using a contract reconstructed from the exported source, image, nonce and
original-input metadata. A separate replay using the captured integration
Controller reproduced a `NameError` in class authentication. It evaluated
the unrelated module assignment `ROOT = native.ROOT` while resolving class
defaults. The corrected source authenticated the captured Controller without
loading that assignment and passed 19 authority controls and 167 handoff
controls. The next hosted run cleared the receiver and reached the
cryptographic handoff. A trailing slash in the public subtree argument
failed the broker's canonical path check before it read the request inputs.
The corrected caller passes `public`. An independent replay verified the
refusal and the valid 15-object request, and 23 focused controls passed.
The corresponding hosted run cleared the cryptographic handoff and stopped
at the authority file-count guard. Its exported input maps establish 830
distinct terminal files. The previous guard expected 794. The correction
requires the candidate to match the exact broker-staged file map and count.
An equal-count path substitution is refused.

Run `46221032021` reached the owned repository acceptance worker, which
exited with status 1 and retired cleanly. The original integration again
returned zero. An independent replay used the published repository evidence
to reconstruct the 128-member phase request and verify all 15 signed
objects with real GnuPG. A separate replay against the published snapshots
reproduced the refusal earlier in the acceptance gate. It expected the
retained `usr/bin/cachy-asahi-screenshot` payload to be `0644`. The native
packaging and installed evidence both require `0755`. The corrected gate
requires that exact mode and still refuses `0644` for this path.

The corrected hosted run `46222983987` verified repository input
acceptance. Its digest-checked status recorded initial exit 0,
`input_acceptance=PASS`, `restage-failed` and cleanup PASS.
The recorded Ubuntu Noble ARM runner image did not list the restage
tools. A separate replay of Noble's exact `repo-add` 6.0.2 reproduced an
unsupported `--include-sigs` invocation. The phase adapter now calls the
existing release helper within the same bounded executor. With the exact
Noble shell tool, the corrected command produced a signed database and
retained the package's exact embedded signature. The provisioning step on
the dedicated disposable runner verified its tools before the composed
check. The test restage, accelerated graphics and physical M2 evidence
remain open.

The next hosted run confirmed signed Ubuntu tool provisioning and
reported `VALUE_ERROR` during restage. The follow-up run `46226309831`
located that failure inside the retired `phase-restage` worker and
recorded the exact `role-descendant-bound` refusal. Cleanup passed.
The 128-entry cumulative census had charged finished helper processes
against the same bound as live processes. A separate offline control
also verified that the publication reader accepts exact `0644` public
files after the writer correction under a restrictive umask.

Hosted run `46227964064` passed the revised process census and retired
the `phase-restage` worker cleanly. The adapter outcome failed the
handoff's success predicate. The independently extracted status records
initial exit 0, repository input acceptance PASS and cleanup PASS, with
restage unaccepted. Its SHA-256 is
`92fc701b7574f9c66e8861f7f8ed37f25e698dcf7d30ceae6051668579ebda00`.
The run exported no phase receipt or case attribution.

An independent replay of the four published baseline archives matched
both native build outputs and verified all four provenance records. On
Noble's `repo-add` 6.0.2, it used a disposable TEST signer and verified
both database signatures, all four normalized aliases and the embedded
package signatures. The 12 direct overlay relations resolved against the
341 locked base versions. Full installed base ownership and conflict
metadata was unavailable in those published bundles.

The diagnostic successor reports one allowlisted adapter phase or client
case from the naturally retired worker. An initial hosted trial
`46229613234` stopped at bootstrap because the authority still pinned
the previous phase source map. The source-only regression reproduced the
refusal before correction. All 19 authority checks passed with the
matching pin, and independent review verified the unchanged phase gate.

With the corrected authority pin, run `46229898695` reported
`collect-public-files` from the retired adapter. Input acceptance and
cleanup passed. The exported status SHA-256 is
`a2e206851036f3a497dd9fb102ffefdadb20df000fc75f814b95724d2372d3a1`.
The adapter reached this phase after constructing the TEST repository
and running all client cases. The public publication receipt was withheld.

A replay of the published package relations counted 526 version
comparisons over the two release scans, using 43 distinct argument
pairs. Two log files per call would exceed the 512-file limit before
counting any package or signature. The comparison receipt SHA-256 is
`24b397d15a6d3972ce5ba729b7d401bfc95485675046237c146ad55c7bd3c9af`.
The replay has all 341 dependency lists and the 248 transaction conflict
lists. The other 93 conflict lists were absent from the published input.

The successor reuses an identical ordered version pair within the same
TEST adapter invocation. A hit checks the pinned comparator and frozen
release sources before reuse. The local replay preserved all 526
comparison results with 43 real tool commands and 86 logs. The known
file projection dropped from 1,191 to 225. Its independent comparison
receipt SHA-256 is
`f977afcf9fa12b96352a8c22a9f079944d1b9f26fba142f0ef3ab85793100e29`.
The adapter suite passed 29 checks and the authority suite passed 19.

Hosted run `46231188323` passed original integration, repository input
acceptance, signed TEST restage and cleanup. Its digest-checked status
SHA-256 is
`bd97e8624a6bedeb5c957e871b69a197e4608f472aee5ac4e9bf903ce1cd9a60`.
The overall workflow still held at outer evidence publication with a
`Refused` error. The approved phase archive was absent from the log.

A source-only replay reproduced a publication refusal from the exact
phase gate and adapter. The dependency loader deliberately keeps their
module objects private. The exporter used a verifier that expected each
function's module to occupy its general import name. The corrected
exporter authenticates the loaded phase graph with the existing namespace
verifier. A replay accepted the exact private modules without registering
them and refused a same-code function transplanted into foreign globals.

Run `46232800748` again passed signed TEST restage and cleanup. Its
independent status SHA-256 is
`374871e767f0cbcc0656ebe65e66422e0c0033c86229d5ce79d778c887747d79`.
The outer failure advanced to `UnicodeDecodeError`. A real-GPG local
replay with modeled accepted inputs found the binary public-key export
in its stdout log. The corrected publisher allows only the exact
selected signer export whose stdout matches `public-key.gpg` byte for
byte. Other logs retain the strict UTF-8 and privacy checks.

The local replay also reproduced terminal color escapes from the host
`repo-add` and verified the signed command with `--nocolor`. The same
option preserved the database and embedded package signature checks
with checksum-pinned Noble `repo-add` 6.0.2. The corrected local
publication check accepted all 108 log files in the modeled restage.
The replay receipt SHA-256 is
`d1d23255bb95b64e363751852012cde6a42dadb5ec9d99f5382b582071854959`.

Hosted run `46234429934` at Source
`447e3a7c2df2743beb34deabede034162b557d12` and Data
`7dc82032c85be45b6ae893baa7a7e7f40f4cebbb` exited zero. Input
acceptance, signed TEST restage, outer evidence publication and cleanup
all passed. Independent readback verified the 521,742-byte archive,
all 227 public file records, the 97 command log pairs, all 12 detached
TEST signatures and all seven client cases. The actual run issued 44
distinct version-comparison commands. The archive SHA-256 is
`5c4e470de8f6c0c2aa0e145fc0d51f591c224c98934ef3b26f0f050fde287376`.
The independent closure receipt SHA-256 is
`2da4da669dd674abfb684885d853cf94a29935a0eec335cf908386599ec5e735`.
This qualifies the development-only hosted composition. Accelerated
graphics, physical M2 behavior and release promotion remain open.

[Hosted retry](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46214303547)
· [Receiver correction](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46216519152)
· [Canonical path trial](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46217915236)
· [Authority file-map trial](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46219360840)
· [Acceptance-worker diagnosis](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46221032021)
· [Hosted repository input acceptance](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46222983987)
· [Runner tool provisioning and restage trial](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46224653472)
· [Hosted restage refusal](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46226309831)
· [Hosted adapter-outcome refusal](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46227964064)
· [Hosted source-map refusal](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46229613234)
· [Hosted evidence-collection refusal](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46229898695)
· [Hosted restage and outer-publication hold](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46231188323)
· [Hosted binary-output hold](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46232800748)
· [Hosted end-to-end TEST workflow](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46234429934)
