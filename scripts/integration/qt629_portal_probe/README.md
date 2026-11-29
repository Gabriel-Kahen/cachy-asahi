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

[ScreenCast API](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.ScreenCast.html)
· [Hyprland 1.4.1 backend](https://github.com/hyprwm/xdg-desktop-portal-hyprland/blob/v1.4.1/src/portals/Screencopy.cpp)
· [PipeWire stream API](https://docs.pipewire.org/group__pw__stream.html)
