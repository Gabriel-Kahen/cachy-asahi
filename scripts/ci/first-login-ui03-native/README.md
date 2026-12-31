# Native First Login UI 0.2.0-3 provisioning

The adapter selects the exact recipe bytes from
`c450c6331452cbeb44c4c43a9b5115ea433c64ee`. The maintained checkout path is
`packages/tools/cachy-asahi-first-login-ui03`. Its Git tree must be
`e4c2127bba783dc59282241e6cddb91eefabf8e2`. The retained UI02 recipe and its
qualification profiles use their original source and version pins.

The reviewed 629-package input inventory is the Asahi snapshot with GLib
2.90.1-1. The adapter validates the full base inventory plus archive-derived
GLib, GTK4, First Login, Setup8, Fish and Zsh file bodies before changing the
disposable container. Both target profiles are additive.

| Profile | Additions | Total |
| --- | --- | --- |
| Build | `libgirepository`, `gobject-introspection-runtime`, `python-gobject` | 632 |
| Graphical | Build additions plus `libxmu`, `xdotool`, `xorg-server-xvfb`, `xorg-xauth` | 636 |

## Stage and provision

Use the official detached signatures and exact archive pins in `profile.json`.
Preview project archives are checked against the published Preview byte pins
and used to verify already installed files. Pacman installs only the official,
signed additions, with normal hooks and `Required TrustedOnly` policy. The stage carries the official public key only.

```sh
slice=scripts/ci/first-login-ui03-native
bash "$slice/check_worker.sh"
git rev-parse HEAD:packages/tools/cachy-asahi-first-login-ui03
python3 -I -B "$slice/contract.py" stage --output "$STAGE" --cache "$VERIFIED_ARCHIVE_CACHE"
python3 -I -B "$slice/contract.py" verify build "$STAGE"
python3 -I -B "$slice/contract.py" verify gui "$STAGE"
"$slice/provision.sh" build "$REVIEWED_BASE_IMAGE_ID" "$STAGE" "$BUILD_IMAGE_RECEIPT"
"$slice/provision.sh" gui "$REVIEWED_BASE_IMAGE_ID" "$STAGE" "$GUI_IMAGE_RECEIPT"
```

Without `--cache`, stage uses the configured bounded HTTPS downloads. Archived
GTK4 1:4.24.1-1 and GLib 2.90.1-1 were unavailable on the tested mirrors.
Use exact retained archive and signature pairs for those versions. Archive
locations and any nonpublic base transfer stay outside Git.

Provision on a native AArch64 controller using a separately prepared and
reviewed Linux/arm64 OCI base image, referenced by its immutable image ID.
An Arch Linux ARM bootstrap image with another inventory cannot satisfy
`base.lock`. Use a sanitized OCI base from trusted inputs. The sealed Asahi
guest disk is an evidence source and is unsuitable for runner transport.

The controller checks the native local daemon before creating a container,
including memory, swap, CPU quota and PID controller support. It uses
one named and labelled offline container per profile,
with a 1 GiB memory limit, no swap allowance, one CPU and 128 processes.
The in-container actor re-verifies its media, checks the exact installed
inventory and selected file bodies after installation, and imports Gtk 4.
The controller writes `image-id` after the container retires.
The generated image stays available for the two build lanes or graphical run.
After use, remove the owned image by its recorded ID.

## Verify the native build and desktop journey

The existing generic builder starts each lane in a fresh offline container.
The existing comparator and the scoped readback require byte-identical
archives, both complete test suites, the selected image and inventory, and
all eight exact package-owned files. Bubblewrap namespace support must work
in the actual native runner profile. A skipped source-hidden test fails the
scoped readback.

```sh
image=$(cat "$BUILD_IMAGE_RECEIPT/image-id")
for lane in a b; do
  python3 -I -B scripts/build/build.py "$STAGE/packages/tools/cachy-asahi-first-login-ui03" \
    --image "$image" --output "$RESULTS/lane-$lane" --mode native --network none \
    --source-date-epoch 1796141501 --timeout 180 --expected-packages "$slice/build.lock" \
    --reviewed-inputs "$STAGE/reviewed-ui-inputs.json"
done
python3 -I -B "$slice/read_pair.py" "$STAGE" "$BUILD_IMAGE_RECEIPT" "$RESULTS/lane-a" "$RESULTS/lane-b"
```

For the graphical stage, use the selected 636-package image on the native
runner and first record ordinary-user `pacman -Q` output matching
`gui.lock`. Use a self-contained checkout with the exact versioned recipe,
the pinned Preview archives in `$STAGE/media` and the newly reproduced UI03
archive with [the desktop-entry driver](../../integration/first_login_desktop_entry/README.md).
A staged desktop journey and signed UI installation require separate evidence.

On December 3 the existing driver passed the staged journey as an ordinary
user on x86_64 at `2bebcae3723756655cbe6907637abc3e404a2f7d`. The receipt
records launch from the desktop entry, Fish and Zsh activation, removal
with edits preserved, recovery from an interrupted Setup8 journal and both
application exits. Its SHA-256 is
`f3cb5fb78814b005bb88dd9e93da148cb7299592c8505513583d8284d67a6261`.
Native graphical execution and the signed UI package lifecycle remain open.

## Hosted bootstrap

The [manual ARM64 preflight](../../../.github/workflows/native-arm-first-login-ui03-worker-preflight.yml)
checks the hosted executor's architecture, Docker limits and one basic
ordinary-user namespace operation under Docker's default policy. Dispatch
becomes available after default-branch registration. A pass still needs the
actual UI03 Bubblewrap profile and complete build checks on the selected
image. [GitHub workflow dispatch documentation](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)

The December 2 intake verified public transport for 619 exact base archive
identities and all 13 UI03 stage inputs. The remaining ten vendor archives
and their required signatures, 20 files totaling 45,096,672 bytes, are in
local custody. No approved hosted carrier covered those files in the intake.
To run the full hosted build, make those exact files available by a reviewed
read-only route alongside the public inputs, or use an authorized native
worker with access to the complete retained context. Keep private media out
of Git and public Actions artifacts.

A December 3 probe of a local ARM64 worker with 16 KiB pages found Docker
memory and swap limits unavailable. The worker's host Bubblewrap probe passed,
but ordinary-user `unshare` and Bubblewrap both failed in its default offline
container. The container was removed and confirmed absent twice. That worker
is unsuitable under the current configuration.

The [December 10 hosted ARM64 probe](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/48600042747)
reached a 4 KiB worker whose Docker daemon reported all required resource
controls. A host `unshare --user` succeeded. The ordinary user in the selected
offline Docker container received `Operation not permitted` and both container
absence checks passed. The Docker lane requires an executor that supports the
existing profile.

## Run the graphical journey on a native host

Use a dedicated AArch64 Linux worker with ordinary-user Bubblewrap nesting,
GNU coreutils, bsdtar and enough tmpfs space for the compressed and extracted
root together. Export the sanitized 636-package GUI image as a compressed
filesystem tar with real `usr`, `dev`, `proc`, `run` and `tmp` directories at
its top level. Use the SHA-256 of those exact bytes from independent review.
The 4 GiB input limit applies to the compressed file. Supply the UI03 archive
and its separately verified digest from the native build pair.

```sh
python3 -I -B "$slice/host_gui.py" run "$GUI_TAR" "$REVIEWED_GUI_TAR_SHA" \
  "$STAGE" "$UI_ARCHIVE" "$REVIEWED_UI_SHA"
```

The host checks the read-only private copy of the compressed archive before
extraction. Only the new namespace's tmpfs receives the root files, which
the inner namespace mounts read-only. The actor verifies the GUI lock and
selected installed payloads before running the
[desktop-entry journey](../../integration/first_login_desktop_entry/README.md).
Its driver uses the UI03 path and private machine ID in tree
`95f1da51f8d3975e57631d904ca7575aea031525`. The earlier driver tree in the
historical intake profile predates that change. The actor and controller
both require the seven checks and all five archive digests. The result
covers the staged graphical session only.

## Rehearse signed transactions on an Arch host

Use a regular account with an idle pacman database, the UI dependencies
installed and no Cachy-Asahi packages installed. Supply the four Preview
archives and a separately checked UI03 package.

```sh
python3 -I -B "$slice/host_lifecycle.py" "$STAGE/media" "$UI_ARCHIVE" "$REVIEWED_UI_SHA"
```

This offline Bubblewrap rehearsal copies the host package database into
tmpfs for dependency resolution. Its empty target receives only the four
Preview packages and UI03. A disposable TEST key signs the selected packages
inside the namespace. The runner checks unsigned refusal, two installation
and removal cycles, all eight UI file bodies and restoration of the package
inventory. It provides no evidence for target system hooks or a full
636-package ARM installation.

Run portable controls with `python3 -I -B scripts/ci/first-login-ui03-native/test_contract.py -v`.
These exercise the profile and archive gates and simulated container control.
They supply no native provision, graphical ARM, signed UI lifecycle or hardware
result.

## Rebuild the base from reviewed package archives

The package-only bootstrap is an alternative source for
`REVIEWED_BASE_IMAGE_ID`. The input is the private custody manifest for all
629 signed packages, bound by an independently reviewed whole-file SHA-256.
The source URLs and local paths in that manifest stay outside Git. Stage the
inputs with `bsdtar` available.

```sh
python3 -I -B "$slice/stage_base.py" "$CUSTODY" \
  --custody-sha256 "$CUSTODY_SHA" --output "$BASE_CONTEXT" > "$BASE_CONTEXT_RECEIPT"
```

The private context carries the 629 exact archives, the 624 vendor detached
signatures and two reviewed vendor public keys. The five Preview archives are
bound to the published SHA-256 pins. The native actor signs those five with a
new disposable TEST key and installs all 629 packages with
`Required TrustedOnly`. The 41 masks generated from the package MTREE records
suppress transaction hooks in the empty root, and scriptlets stay disabled.
The actor explicitly prepares the linker and GSettings schema caches and a
locked, ordinary build account. This profile is for the OCI software trial.

On the native ARM64 runner with a local Docker driver, pull the same public
bootstrap image used by the preview lifecycle. The wrapper verifies its
platform and config ID. BuildKit mounts the package input read-only and uses a
tmpfs for trust. The final scratch image receives the newly installed package
root. The wrapper independently queries the final image and publishes its
local ID only when the result exactly matches `base.lock`. [Docker BuildKit mounts](https://docs.docker.com/reference/dockerfile/#run---mount)

```sh
bash "$slice/check_worker.sh" --buildkit
docker pull --platform linux/arm64 ghcr.io/menci/archlinuxarm@sha256:d2064fd353031cebad94bbc16dd3d5b30c77b8f68314d49b66d2784b7d65637b
"$slice/build_base.sh" "$BASE_CONTEXT" "$REVIEWED_MEDIA_SHA" "$BASE_IMAGE_RECEIPT"
REVIEWED_BASE_IMAGE_ID=$(cat "$BASE_IMAGE_RECEIPT/image-id")
```

Use the resulting image ID for the existing 632 and 636 profile provisioning.
For the graphical trial, provide the session bus with a fresh runtime
machine ID in its disposable environment if needed. Keep generated identity
outside the base image. The package-only route uses no guest disk, guest
accounts, fixture services, installed trust state or machine identity.

## Materialize the reviewed split package intake

The transport adapter joins the held custody manifest and route readback by
exact package version, archive name, size and SHA-256. Its output contains
relative media names, reviewed public URLs and digest pins. Paths from the
original custody host stay outside the transport plan.

```sh
python3 -I -B "$slice/stage_transport.py" plan "$CUSTODY" "$INTAKE_RECEIPT" \
  --custody-sha256 "$CUSTODY_SHA" --intake-sha256 "$INTAKE_SHA" > "$TRANSPORT_PLAN"
```

On the authorized executor, start with the separately verified transport
digest and the read-only directory containing `alarm.gpg`, `community.gpg`
and the held archive and signature pairs under `packages/`. Omit
`--output` for a hash-only check of those retained files. Add `--output`
to obtain all public bodies and emit a relocated custody document. With
`--cache`, the adapter reads the selected public bodies from the supplied
flat directory and requires the same byte pins.

```sh
python3 -I -B "$slice/stage_transport.py" stage "$TRANSPORT_PLAN" \
  --plan-sha256 "$TRANSPORT_SHA" --inputs "$RETAINED_INPUTS" --output "$RELOCATED_MEDIA"
python3 -I -B "$slice/stage_base.py" "$RELOCATED_MEDIA/custody.json" \
  --custody-sha256 "$RELOCATED_CUSTODY_SHA" --output "$BASE_CONTEXT"
python3 -I -B "$slice/contract.py" stage --cache "$RELOCATED_MEDIA/packages" --output "$STAGE"
```

The stage command prints the new custody SHA-256 only after all transfers pass.
Use a fresh output directory for retries. The base build and provisioning
steps apply their original detached-signature and inventory checks. The
transport check alone makes no native or installed-package claim.

The December 10 readback produced a 629-package plan covering 1,267 media
files. The retained preflight matched 20 files totaling 45,096,672 bytes
and both vendored keyring pins. A live sample matched the bytes of nine
public routes covering each selected raw Git commit and download host.
No full public rematerialization or native UI03 run was performed.

## December 30 local results

The full offline transport replay verified all 1,267 media files against
the reviewed plan and both vendor keys. The regenerated 629-package bootstrap
manifest reproduced SHA-256
`7a94448f4b0d92218b6a6ee23db08e80522d8890f0563d57d432cc72ee651ebb`.
Both profile verifiers passed. This run used a retained cache.

On x86_64, a private recipe copy built with
`SOURCE_DATE_EPOCH=1796141501 makepkg --nodeps --check --noconfirm` passed
38 bridge and six delivery tests. Its UI03 archive SHA-256 was
`cb82526ad807aea36b8d604f248ed694f77be42b16f26804380f82d2119d87c0`.
The staged Xvfb desktop journey passed all seven checks. A separate host
ALPM rehearsal restored all 1,221 initial package rows after both cycles.
The namespace launcher rejected a changed tar digest and a small x86_64
fixture verified read-only mounts in the inner namespace. The approved
native root, native build pair, ARM GUI session and signed ARM lifecycle
remain open.

## December 30 public input refresh

Given the December 10 plan with SHA-256
`1fc837d96ee250eda0e540f7b12766b1e4aafbf6e11ecb501108682f6c577fcd`,
reconstruct the revised transport without changing package or signature pins.

```sh
slice=scripts/ci/first-login-ui03-native
python3 -I -B "$slice/stage_transport.py" routes-20261230 "$TRANSPORT_PLAN" > "$NEW_PLAN"
python3 -I -B "$slice/stage_transport.py" stage "$NEW_PLAN" \
  --plan-sha256 5216f4c89b8b1cf9f8a28641dbc42905448b88ce6fbdb9291368cde88896eddb \
  --inputs "$RETAINED_INPUTS" --output "$RELOCATED_MEDIA"
```

The October 3 snapshot supplied the six previously missing ALARM pairs.
The package archive supplied Python GObject and Xvfb after their original
mirror URLs expired. Four Asahi ALARM pairs previously listed on GitHub
returned HTTP 404. Keep these eight packages and their detached signatures
in private custody alongside both vendor keyrings.

- Previously retained packages include `asahi-audio`, `asahi-scripts`,
  `linux-asahi` and `m1n1`.
- Newly unavailable packages include `asahi-fix27`, `avd-fw`, `tiny-dfr`
  and `widevine`.

Fresh public downloads matched 1,251 file pins. The remaining 16 files
totaled 39,568,652 bytes. Combining them locally reproduced all 1,267 files,
the original 629-package media manifest and both additive profiles. The
public downloads covered 621 base packages. No private archive was uploaded.

## Public UI build experiment

The manual UI03 workflow on `codex/asahi-arm64-public` uses a
[290-package subset](public-profile.lock) of the graphical profile.
The [bootstrap](public-bootstrap.sh) verifies the package set with
286 vendor signatures and four locally TEST-signed Preview archives,
masks transaction hooks and provisions the vendor-defined ALPM account.
The [host controller](public-host.sh) exports the filesystem, verifies
the Git recipe and desktop driver trees, and runs two isolated ordinary-user
builds with the network unshared. It checks for both complete suites,
identical archives, the signed UI lifecycle and a staged Xvfb journey.
The temporary user namespace setting on the disposable GitHub worker is
restored on shell exit. No repository write permission or private inputs
are required by this job.

The worker input manifest SHA-256 is
`86afd890ae367b0522c8d6e32b8708c7833e9b38f7797f904900eec7f3402213`.
To verify the public inputs locally, give the following command a fresh
context path in an empty private working directory. Pass `--cache` with
a flat directory of exact public bodies for an offline replay.

```sh
python3 -I -B scripts/ci/first-login-ui03-native/public_profile.py "$WORK/context"
```

The public subset cannot satisfy the separate 632-package build or
636-package graphical inventory checks.

### Hosted UI03 results

[Run 52894171995](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/52894171995)
passed on a GitHub-hosted AArch64 worker with 4 KiB pages. Two fresh
ordinary-user namespaces produced byte-identical packages. Both builds
passed 38 bridge and six delivery tests, including the nested source-hidden
test. The signed lifecycle refused an unsigned archive and completed two
install and removal cycles with all eight payload files checked. The
separate staged desktop entry passed all seven checks under Xvfb, including
activation in fresh shells, removal with preserved edits, and recovery
of an interrupted Setup journal.

The [previous attempt](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/52893951561)
produced the same two archive hashes and passed the lifecycle. Its desktop
wrapper attempted to call Git inside the read-only source snapshot and
failed. The successful run verifies the revision before exporting the
source tree and calls the same journey directly.

After independently checking the run and downloading the public artifact,
use its unpacked directory with the pinned revision and archive hash.

```sh
python3 -I -B scripts/ci/first-login-ui03-native/read_public.py "$ARTIFACT" \
  adc20aec2abdd96e2b9719b5725641acbe4cac88 \
  afc39c372298cc80f8bebbf885cf1e9e54e396721f10886f5d264b8264cfc4f9
```

| Local readback | SHA-256 |
| --- | --- |
| 290-package installed inventory | `cd207c43c633f6031eb02ef03e38052ebc9147c47ece506e7e2038f7dab077f4` |
| Lifecycle transcript | `107d993c701e2562d39310e848931b3ce8fe9519f4547d45e71bfa431a91183f` |
| Desktop result | `220d5e8284e979878ac25d1d2b816c432df0d794010ab2c8344676058f43a756` |
| Independent readback JSON | `4daed0d0b326779d6f997a815beb5749fbc3db60045ae896b021bc64a3dfd960` |

The reader checks artifact consistency. It cannot authenticate GitHub
runner identity from an unpacked directory. The signed transaction used
a private target and the desktop journey used a staged payload. Neither
provides installation approval for an Asahi system.
