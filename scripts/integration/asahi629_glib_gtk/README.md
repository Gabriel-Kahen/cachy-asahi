# GTK TIFF display on the Asahi629 GLib candidate

This offline guest checkpoint uses the exact vendor GTK 4.24.1 and
GLib 2.90.1, the installed GCC and a signed Weston 15.0.1-3 fixture. It
builds the GTK consumer twice against the signed SDK and requires the
same AArch64 PIE both times. The consumer uses GIO to load a nonce-bound
TIFF through GDK and draws a fullscreen native Wayland GtkPicture under
an ordinary UID/GID in private mount and network namespaces.

After the GTK window maps and paints, the separately signed Weston
capture client exports the compositor framebuffer. The collector and
stopped reader each decode the bounded PNG and verify the four expected
colors. The GTK process handles a close request after capture. The
collector observes normal exit for it and Weston, then ordinary
unmount. The stopped reader ties the evidence to the boot selection,
guest-originated shutdown, all 629 installed rows and all 362 protected
platform entries.

Run the portable tests with this command.

```sh
python3 -I -B -Werror::ResourceWarning -m unittest discover -s scripts/integration/asahi629_glib_gtk -v
```

Use `stage.py` with the verified service predecessor, the exact GTK SDK
readback, the signed Weston archive and its detached signature, the
ALARM key, and a new output directory on the retained filesystem. Use
`host.py verify` with the generated packet path and digest to check the
unissued plan. The coordinator selects the guest launch separately.

The generic guest provides emulated GTK application evidence. The
candidate's Hyprland portal, normal Asahi EFI/firmware and physical M2
gates have separate checks.
