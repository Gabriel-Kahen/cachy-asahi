# Asahi629 Hyprland ScreenCast diagnostic

The December 1 combined profile passed with the Asahi629 vendor Qt
6.12.0-3 inventory in offline AArch64 QEMU with 16 KiB pages. The same
Documents mount stayed live through picker selection, one complete
1280 × 800 PipeWire frame and portal session closure.
[Dated validation and checkpoint matrix](../../../docs/validation/asahi629-documents-screencast-20261201.md)

Use an owned AArch64 16 KiB Hyprland fixture with one synthetic output,
an active seat, private D-Bus and PipeWire, and the real portal frontend
and Hyprland backend. Hyprland needs a DRM/GBM allocator. The
[virtio desktop runner](../../virtual/) supplies a separate reference
for the DRM monitor and seat.

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror screencast.c -o screencast \
    $(pkg-config --cflags --libs gio-unix-2.0 libpipewire-0.3)
cc -std=c11 -O2 -Wall -Wextra -Werror picker_atspi.c -o picker-atspi \
    $(pkg-config --cflags --libs atspi-2 gobject-2.0)
```

Run `screencast "$guest_nonce" "$portal_pid" "$width" "$height"` as UID/GID
65534 with no supplementary groups. Give it the already running frontend's
exact PID, the synthetic output dimensions and the private Unix bus address.
It subscribes to each predicted path
before sending the request, verifies the unique portal owner, selects one
monitor with no persistence, and connects to the returned PipeWire node
using the portal's descriptor. It waits up to eight seconds for a complete
CPU-mappable packed RGB frame of the selected size. The receipt includes
the node ID, dimensions and SHA-256 of the pixel rows. It closes the session
and retains only the digest. The session runner checks that the witness
reports all three request paths in order with the same caller and nonce
before accepting the closed-frame marker.

Hyprland 1.4.1 launches its picker during `SelectSources`. After verifying
the executable and process ancestry, observe its real accessibility
tree on the private bus and select only the known synthetic output.

```sh
picker-atspi "$picker_pid" "$screen_label" inspect
picker-atspi "$picker_pid" "$screen_label" focus
picker-atspi "$picker_pid" "$screen_label" inspect
picker-atspi "$picker_pid" "$screen_label" select
```

The observer returns 75 while the picker tree is pending. Require the
first observation to be unfocused and the last to be focused before
selecting. It checks the real frame, button and unchecked restore checkbox.
On November 28 the actual x86_64 Hyprland picker passed role, focus,
selection and retirement checks under private Weston 15.0.1 and
Qt 6.11.2. That run launched the picker directly.

The frame witness also passed against a private PipeWire server and a
64 × 48 synthetic video source. The buffer controls checked padded rows,
short and out-of-range chunks, corruption flags and unmappable memory.

## Owned Asahi629 session

[session.py](session.py) starts the private bus, AT-SPI registry, permission
store, PipeWire, WirePlumber policy profile, Hyprland, and both portal
processes. Its bus configuration has no activation directories. It selects
the Hyprland backend only for ScreenCast, checks the service owners, and
requires the real picker to be the backend's child with the installed
ALARM executable inode. It checks the initial focus, observes the focused
button, invokes its action, and requires the witness's nonce-bound frame and
session-close receipt. All launched groups must retire.

The runner requires an offline, nonce-selected AArch64 16 KiB guest and
UID/GID 65534 with no supplementary groups and no capabilities. It checks
the exact Asahi629 service versions and selects either Qtbase 6.12.0-3 or
6.12.0-4 for the checkpoint. The picker is from
`xdg-desktop-portal-hyprland 1.4.1-2`, with an exact 133,640-byte member
pin. The guest requires one connected `Virtual-N` output on a virtio GPU.

The backend configuration selects shared-memory delivery. Hyprland portal
1.4.1 still needs a valid DRM DMA-BUF capture format before PipeWire stream
creation. The existing [GBM witness](../../virtual/gbm_probe.c) must first
prove software EGL, linear XRGB GBM allocation, DMA-BUF export and import,
and the 64 × 64 pixel check on the selected card. The frame witness then
checks the actual private portal stream separately.

### Exact actor and target inputs

The Qt lane's R132 config `b8bc8c636ae7e58e8e338e7dba87d84a390d0555fa7307fc76217e0d56553d7f`
has 16 KiB pages, devtmpfs, DRM, virtio GPU/KMS, virtio MMIO, virtio input,
and evdev built in. The exact actor image `sha256:52958d534193d739aeb6d3c9239ed31b97f8fb357a618e14391293068b28cd2a`
uses QEMU 11.1.3 and has the signed MMIO GPU module. Its retained device
help lists `virtio-gpu-device` and `virtio-keyboard-device`. PCI GPU
support would require a separate module and tool qualification for this
image. [Retained device qualification](../arm16k_virtio_seat_vm/README.md#qualified-derived-tool-successor)

[capsule.py](capsule.py) verifies the exact retained R132 kernel, config, QEMU
executable and device-help bytes. A separate caller selects
`qt629-r132-mmio-screencast-v1` and seals the original Qt QEMU argv digest,
the actor image, the four artifact pins, the boot nonce and the intended
synthetic mode. Use `derive()` for the launch and for independent stopped
readback. It preserves the four disk operands and appends the two MMIO
devices plus `-global virtio-mmio.force-legacy=false`. The kernel command
line binds the GBM and ScreenCast markers and the selected width and height.

[handoff.py](handoff.py) runs as guest root while the target API mounts are
active. The caller stages the pinned source files, preserving their
repository-relative paths, under the target's
`/tmp/qt629-screencast-<nonce>/`, root-owned and readable by UID 65534. Include the [AT-SPI helper](../qt629_atspi_probe/run.py)
and the [bounded process helper](../../virtual/common.py). Stage the three
compiled ARM64 witnesses as `bin/gbm-probe`, `bin/screencast` and
`bin/picker-atspi`. The caller supplies their SHA-256 digests and the
selected checkpoint to `handoff.run()`.

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror scripts/virtual/gbm_probe.c -o gbm-probe \
    $(pkg-config --cflags --libs egl gbm glesv2 libdrm)
```

The handoff verifies the R132 boot selection, private target mounts and
genuine guest devtmpfs. It checks that the DRM card sits on the MMIO
transport parent and that the sibling GPU child and keyboard negotiated
modern virtio. It creates only the verified primary DRM, associated
render and keyboard nodes in the target's fresh `/dev` tmpfs. The exact
ALARM seatd daemon uses its compiled `/run/seatd.sock` path in the
target's private `/run` tmpfs. The ordinary-user runner verifies its
peer PID, drops every capability, then performs the selected operation.
The keyboard identity is recorded. Picker input uses AT-SPI.

Set `preflight_only=True` for the installed inputs, seat, connector and
DRM/GBM checks. Set it to `False` to request the full private ScreenCast.
The selected mode is 1280 × 800, the QEMU 11.1.3 default with one output.
The adapter binds it to the guest command line, and the session checks
the actual Hyprland monitor and PipeWire frame dimensions.
[QEMU device defaults](https://github.com/qemu/qemu/blob/v11.1.3/include/hw/virtio/virtio-gpu.h#L162-L168)

The legacy Qt replacement and headless Weston diagnostics each have their
own sealed selections. Full ScreenCast with the replacement provider and
after restoring the vendor provider remains open.

[ScreenCast API](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.ScreenCast.html)
· [Hyprland 1.4.1 backend](https://github.com/hyprwm/xdg-desktop-portal-hyprland/blob/v1.4.1/src/portals/Screencopy.cpp)
· [Portal routing configuration](https://flatpak.github.io/xdg-desktop-portal/docs/portals.conf.html)
· [PipeWire stream API](https://docs.pipewire.org/group__pw__stream.html)

## Unissued replacement GBM and seat capsule

The replacement checkpoint already owns a private Weston runtime. The
portal handoff binds that directory and socket before starting its separate
private seatd and verifies both again after cleanup. The shared AT-SPI
helper is part of this ScreenCast source selection.

[prepare_checkpoint.py](prepare_checkpoint.py) renders the reviewed Qt
launcher and guest checkpoint into a separate source overlay. It checks
both original source hashes and the exact QEMU device-help bytes first.
Use a fresh checkout of the reviewed Qt source with this portal directory.
Apply the rendered overlay only to that checkout.

```sh
portal="$checkout/scripts/integration/qt629_portal_probe"
python3 -I -B "$portal/prepare_checkpoint.py" render \
  --source "$checkout" --device-help "$retained_device_help" --output "$overlay"
cp -a "$overlay"/. "$checkout"/
```

Use that checkout for the standard [Qt parity preparation](../qt612_r132_replacement/PARITY-TRIAL.md#stage-and-independently-verify-a-fresh-trial).
Generate the reviewed source map from its `controller.py` after applying the
overlay. Select the normal parity and Weston inputs. Omit the two optional
desktop diagnostic selections. After preparing the exact stage, seal a
distinct continuation beside it.

```sh
python3 -I -B "$portal/prepare_checkpoint.py" seal \
  --source "$checkout" --preparation "$preparation" \
  --preparation-sha256 "$preparation_sha256"
```

The output names the unissued preparation and its digest. The separate
one-use Qt authority selects those bytes and the rendered launcher. Launch
and stopped readback both derive modern MMIO argv from the same independently
sealed base command. The actor verifies the exact kernel, config, executable
and device-help bytes. The existing disposable-clone, offline and resource
bounds apply.

The guest builds all three witnesses as UID 65534 with the exact SDK packages
already installed on the target, checks their AArch64 ELF headers, and pins
the emitted binaries. At the replacement checkpoint it runs only the
ordinary-user DRM/GBM probe and guest-private seat checks. The retained Qt
transaction restores the official provider if the additional probe holds.
The guest emits a single, nonce-bound UART frame. Stopped readback verifies
that frame against the actor's UART pin, exact reaped QEMU argv, stopped
result disk and independently checked Qt parity receipt. The resulting
`screencast_preflight` records DRM/GBM and seat coverage. The full portal
request, picker selection, PipeWire frame and physical M2 remain **NOT RUN**
for this profile.

## Unissued full ScreenCast request

For the full request, use the same source-render procedure and a fresh Qt
parity preparation with its own nonce. Include the exact frozen reader at
`scripts/integration/arm16k_perl5423_vm/frozen/independent_readback.py`
in the sparse host source. Its SHA-256 is
`8fb8c2c32dc5a40998bf31cc5727768f88ce51e423b7090cfb702116bdc9b5d3`.

```sh
python3 -I -B "$portal/prepare_checkpoint.py" seal \
  --source "$checkout" --preparation "$preparation" \
  --preparation-sha256 "$preparation_sha256" --full-request
```

The authority selects `screencast-full-request.UNISSUED.json` and the rendered
launcher for that nonce. The full profile adds one boot marker to the shared
MMIO command and retains the original DRM/GBM and seat checks. It requires
the selected GPU's render node and creates a disposable `/dev/shm` directory
inside the guest target's existing private `/dev` tmpfs. The XDPH 1.4.1 forced
SHM capture path opens its frame buffers with POSIX `shm_open`. The directory
must be empty when retired with the launched services and the private seat.
[Hyprland 1.4.1 shared-memory allocation](https://github.com/hyprwm/xdg-desktop-portal-hyprland/blob/v1.4.1/src/shared/ScreencopyShared.cpp)

For the guarded low-memory trial, add `--low-memory` to `seal` with
`--full-request`. The hashed preparation selects 3072 MiB of guest RAM
and `cache=none` on the private writable raw scratch image. QEMU requests
direct I/O and continues to honor flushes. The host filesystem can still
buffer some direct requests. Require fresh cold and warm preboot denials of
the exact derived argv before issuance. The same argv is required for
stopped readback and the original host pressure limits still apply.
[QEMU drive options](https://www.qemu.org/docs/master/system/invocation.html)
· [Btrfs I/O compatibility](https://btrfs.readthedocs.io/en/stable/btrfs-man5.html#compatibility)

Require the one full-profile UART frame before the nonce-bound guest PASS.
The stopped `screencast` section binds it to the reaped QEMU argv, result disk,
Qt parity receipt and stopped observation. The receipt checks the four
ordered picker observations, the frontend PID, one 1280 × 800 PipeWire frame
digest, session closure and retirement of the private processes. The
separate GBM/seat profile retains its previous UART frame and stopped
`screencast_preflight` section. Physical M2 remains **NOT RUN**.

## November 28 stopped rehearsal

The exact R132 guest for nonce `62754757660548833ca28132b9c2044a` booted
with 16 KiB pages, the virtio GPU and the virtio keyboard. The preflight
held at the replacement checkpoint because it required the Weston
directory to be the only entry in the guest's `/run`. The signed base
transaction had already run the systemd tmpfiles hook. The exact names of
the other entries were unavailable in the stopped evidence.

The guest restored vendor Qt 6.12.0-3 and passed the restoration runtime
probes before natural shutdown. Independent stopped readback recovered the
transaction journal from the sealed 64 MiB result disk, verified the
629-package closure and 362 protected paths, and confirmed retirement.
Its receipt SHA-256 is
`9a3b18929e8f54e4a2fc650b4847a7539e4a90c77329010b0ec6518e4868ae61`.
The embedded preflight now binds only the existing Weston directory and
socket and requires a fresh private seatd socket. The amended test covers
an existing tmpfiles entry and refuses a pre-existing seatd endpoint.

The corrected nonce `79fd3e9957c6e99b177a7911be02dac3` completed the
DRM/GBM and seat preflight in emulated AArch64 with 16 KiB pages.
The guest verified `Virtual-1`, its virtio card and render node, the
virtio keyboard and private seat retirement. PRIME import and export
were both available. The llvmpipe path verified all 4,096 pixels with the
linear DRM modifier. The provider round trip restored the vendor package
and the protected state. QEMU and the container exited normally and both
retirement scans were clean. The independent stopped PASS receipt has
SHA-256 `bd5a16fb5aac4d6e2cbaf87cf056d94aead6b6d5d356d449701a7bbef9ceda26`.
That replacement profile exercised DRM/GBM and seat readiness.

## November 29 full ScreenCast rehearsal

The exact 16 KiB guest for nonce `376c6a7f3e1b89da2c4457169308ef05` reached
the full ScreenCast profile. The transaction held during the replacement
probe after the owned Hyprland compositor required forced termination.
The previous cleanup path could replace an earlier session error, and the
UART contains no verified full-profile frame marker. The stopped evidence
therefore cannot establish picker or frame completion.

The guest restored vendor Qt 6.12.0-3 and passed its restoration runtime
probes. Independent readback matched the closed guest journal to the
retired container and QEMU, verified the original 629-package inventory
and 362 protected paths, and confirmed the guest trust cleanup.
The receipt SHA-256 is
`bc07070dbebd38d98c4c8daacb6637cd90db6aa864644f965a58fcf3be7b03a1`.

The corrected session preserves the primary error and adds bounded
cleanup detail if retirement also fails. Hyprland gets eight seconds
to exit after SIGTERM before the existing retirement supervisor takes
over. Forced termination still holds the result. All 24 focused
controls passed, including a live child that exits after the previous
two-second grace. Guest verification of the correction remains open.

The exact cleanup retry `4729b1308e0379522951deec55430049` passed cold
and warm preboot denials under the original limits. QEMU then booted
and resized the private root during the guarded live attempt. Host-wide
full memory pressure stopped the run before the Qt checkpoint. The
actor peaked at 5,069,819,904 bytes with no actor swap, memory-limit,
or OOM events in the recorded samples. The highest logged full-pressure
sample was 3.30%.

Independent stopped readback verified the source authority, empty
result disk, absent scope, container and QEMU, and retired the three
remaining disposable images after the forced stop. No picker or frame
checkpoint was produced. The stopped receipt SHA-256 is
`922b1a3aaecee29885285f66a3bd0376ebc70e2caf56a3b8f0277cf4350112cd`.

The transcript retry `9dc539a36681da49bf33863c294b4cfa` reached the
replacement probe. An ordinary-user helper timed out before a full
ScreenCast marker was produced. The guest restored vendor Qt, passed its
restoration probes and shut down naturally. Independent raw result
readback verified the 629 package rows, 362 protected paths and two
retirement observations. Its receipt SHA-256 is
`9553657c8a3e40e5fdfc030b00ef429e30caa7a3ffdd85c63b36553f9fb8c2df`.
The retained error omits the helper identity. The next source revision
records the exact helper step, outcome and configured time limit while
keeping command arguments, private addresses and captured output out of
the diagnostic. The replacement checkpoint still lacks a passing picker
and PipeWire frame receipt.

The step-tagged retry `ca380084b3be1c256f42afb0495996b8` passed its two
preboot denials, then stopped at the host memory-pressure guard after
mounting the disposable target. The last two recorded full-pressure
samples were 3.05%. The actor recorded zero swap, limit and OOM events.
Independent stopped readback verified the empty result filesystem and
the absence of the exact QEMU, container and scope. This run produced
no helper-stage observation. Its stopped receipt SHA-256 is
`63e641c2de39bf8be8e32c4fcf2fc33e301eb7f23263162a5d217c89badacbf0`.

The lower-memory retry `9f2919da0a18b5749fb4dc029ef74260` used 3,072 MiB
of guest RAM and `cache=none` on writable scratch, matching both preboot
denials. The original guard stopped it during base boot. The last two
recorded full-pressure samples were 3.65%, with 9,473,916,928 bytes of
host memory still available at the last sample. The actor peaked at
4,989,022,208 bytes, with zero actor swap, limit and OOM events. Its
last logged file memory was 20,135,936 bytes.

Independent stopped readback verified the empty result filesystem and
confirmed QEMU, container and scope retirement. The run reached no Qt
checkpoint. Its stopped receipt SHA-256 is
`44d4f6e6a80e6c365911d67c3e2b9425550e1a23218c43f13f6da02fd93a585b`.

The next 3,072 MiB run `f343e9cf829cc62c53b820f71e80c902` qualified
after a 20-second quiet observation and passed the original guard.
At the replacement checkpoint, the initial `hyprctl -j monitors` query
hit its four-second limit after the private compositor sockets were
verified. The session stopped before the portal frontend and picker.
The actor peaked at 4,292,919,296 bytes with zero actor swap, limit and
OOM events.

Independent stopped readback verified natural QEMU shutdown, trust and
process retirement, and vendor Qt 6.12.0-3 restoration. All 629 package
rows and 362 protected paths matched. The stopped receipt SHA-256 is
`cbfaa916fd27ee81b39465a345519019c6b35f52f4329089736fa43306d6b513`.

The bounded monitor retry advanced past the monitor query and Hyprland
backend owner checks in nonce `076a541cb3d3c98ab4834c649b8f182a`. The
ARM64 run passed the host guard and held when the Portal frontend failed
to acquire its private D-Bus name. The stopped readback verified natural
QEMU shutdown, vendor restoration, all 629 package rows and 362 protected
paths. Its receipt SHA-256 is
`f015c76453f955453317db549d34adb096271dc9e67497c57fb55abbf6c1ec0f`.

The stock 1.22.1 frontend initializes the document portal before exporting
ScreenCast. The current private bus has no activation directories or
owned document portal process. The pinned R132 kernel disables
`CONFIG_FUSE_FS`, and the stock document portal needs a successful FUSE
mount to serve `GetMountPoint`. Full ScreenCast requires a qualified
FUSE-capable guest and explicit document portal ownership and retirement.
[Frontend registration](https://github.com/flatpak/xdg-desktop-portal/blob/1.22.1/src/xdp-context.c#L319-L329)
· [Document portal startup](https://github.com/flatpak/xdg-desktop-portal/blob/1.22.1/document-portal/document-portal.c#L1556-L1588)
