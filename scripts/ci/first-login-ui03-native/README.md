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

## Run the staged GUI in a native host namespace

On a dedicated native worker that supports an ordinary-user nested Bubblewrap
session, the graphical journey can run against an independently prepared exact
636-package root tree. The launcher binds that tree read-only and verifies the
GUI lock and staged input payloads from inside the namespace. It binds a source
snapshot matching the current commit and verifies the independently selected UI
archive hash before launching the existing desktop-entry journey. A generated
machine ID is private to its temporary session.

```sh
python3 -I -B "$slice/host_gui.py" run \
  "$REVIEWED_GUI_ROOT" "$STAGE" "$REPRODUCED_UI_ARCHIVE" "$REVIEWED_UI_SHA"
```

This path requires the exact graphical root and staged media in advance.
Its receipt covers the ordinary user's staged GUI journey. The native build
pair and signed ALPM installation/removal each need their own run.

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
