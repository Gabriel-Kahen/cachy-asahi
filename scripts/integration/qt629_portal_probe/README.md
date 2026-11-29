# Asahi629 Hyprland ScreenCast diagnostic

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
and retains only the digest.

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
Qt 6.11.2. That run launched the picker directly. The portal stream and
exact Asahi629 provider coverage remain open.

The frame witness also passed against a private PipeWire server and a
64 × 48 synthetic video source. The buffer controls checked padded rows,
short and out-of-range chunks, corruption flags and unmappable memory.
Full ScreenCast evidence still needs the selected portal, picker, synthetic
Hyprland monitor and PipeWire stream on the same guest.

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

Give a separate reviewed launch profile the two MMIO devices and
`-global virtio-mmio.force-legacy=false`, as in the
[seat actor](../arm16k_virtio_seat_vm/seat_actor.py). Keep TCG,
`-display none`, `-nic none`, and the existing Asahi629 nonce. Add
`cachy_asahi_virtual_proof=1` to that profile's kernel arguments for the
unchanged GBM witness. Bind the selected synthetic output dimensions to
the same profile and rederive the exact QEMU argv for stopped readback.

The Qt chroot's private `/dev` tmpfs starts with only its fixed base
nodes. In the disposable guest, match the guest devtmpfs DRM card and
any required render node to the selected virtio device in sysfs before
creating the corresponding character nodes in the target tmpfs. Give
the test user read/write access to the selected card for the GBM witness.
If exercising keyboard input, bind the guest's virtio keyboard event node
and seat metadata separately. This runner uses AT-SPI for focus and
selection and records no physical or virtual key delivery.

Start the guest target's `seatd` using `SEATD_VTBOUND=0` and a private
socket under the target's `/run`, owned by UID 65534. Record the
root seatd PID and reap it after the test. Pin the staged session sources,
[accessibility helper](../qt629_atspi_probe/run.py), [bounded process
helper](../../virtual/common.py), and the three compiled probe binaries
in the same caller selection. Preserve their relative source locations.

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror scripts/virtual/gbm_probe.c -o gbm-probe \
    $(pkg-config --cflags --libs egl gbm glesv2 libdrm)

python3 -I -B scripts/integration/qt629_portal_probe/session.py \
  --nonce "$guest_nonce" --seat-socket "$seat_socket" --seat-pid "$seat_pid" \
  --width "$width" --height "$height" --qt-version "$qt_version" \
  --gbm-probe "$gbm_probe" --gbm-probe-sha256 "$gbm_sha256" \
  --witness "$screencast" --witness-sha256 "$screencast_sha256" \
  --observer "$picker_atspi" --observer-sha256 "$picker_sha256"
```

Append `--preflight-only` to stop after the seat, installed inputs,
synthetic connector, and DRM/GBM checks. The ScreenCast lifecycle for the
exact ARM16K guest remains **NOT RUN**. The current headless Weston
diagnostic launch has its own separately sealed selection.

[ScreenCast API](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.ScreenCast.html)
· [Hyprland 1.4.1 backend](https://github.com/hyprwm/xdg-desktop-portal-hyprland/blob/v1.4.1/src/portals/Screencopy.cpp)
· [Portal routing configuration](https://flatpak.github.io/xdg-desktop-portal/docs/portals.conf.html)
· [PipeWire stream API](https://docs.pipewire.org/group__pw__stream.html)
