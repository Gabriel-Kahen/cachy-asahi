# Vendor TIFF under XWayland on Asahi629

This checkpoint exercises the installed `libtiff` 4.7.2-1 `tiffgt` viewer against the sealed GLib 2.90.1-1 candidate in an offline AArch64 guest with 16 KiB pages. It uses the installed GCC 16.1.1 toolchain and X11/XCB headers for two byte-identical witness builds. The SDK receipt binds installed members to the retained signed inputs and the stopped candidate. The signed Arch Linux ARM Weston 15.0.1-3 fixture supplies a headless software compositor with the kiosk shell. The installed, pinned XWayland process and the viewer run as an unprivileged user in the private mount and network namespaces.

The witness verifies the viewer window's XRes client PID, map state, and four nonce-derived pixel values before asking the viewer to exit. The collector then observes termination of both display processes and requires their sockets to disappear. The independently stopped reader joins the report to the selected launch, a guest-originated shutdown, and unchanged installed inventory and protected platform state. Physical M2, Hyprland portals, and permanent composition remain separate acceptance checks.

Run the local x86_64 controls with this command.

```sh
python3 -B -m unittest discover -s scripts/integration/asahi629_glib_tiff -v
```

The Xvfb control builds the same MIT-licensed witness from source against the local X11/XCB SDK. It exercises the window, pixel, and error cases on the host. The selected guest build adds an AArch64 PIE link and a 16 KiB maximum segment page size.

For the offline owner, use `python3 -I -B stage.py` with the selected service predecessor, SDK receipt, signed Weston archive, signing key, and a fresh output directory on the retained root's filesystem. The archive's detached signature must be beside it. The resulting plan includes the fresh nonce and exact source, executable, frozen-root, input, and writable-output pins. Independently check it with `python3 -I -B host.py verify --plan … --plan-sha256 …`. The coordinator selects the guest launch separately after the local slot is available.
