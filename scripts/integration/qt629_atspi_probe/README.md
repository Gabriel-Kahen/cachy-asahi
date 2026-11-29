# Qt629 accessibility bridge diagnostic

This standalone probe exercises the installed Qt 6.12.0 Wayland AT-SPI
bridge with a Qt Widgets dialog. Use an already-running, isolated
AArch64 16 KiB Asahi629 guest, the exact boot nonce, and an owned Wayland
compositor with an active keyboard seat. The probe launches three ordinary-user
children for its private D-Bus, AT-SPI registry and widget. It creates no guest
or compositor and uses no logged-in host session.

From the guest as UID/GID 65534 with no supplementary groups, no capabilities
and no new privileges, compile the fixtures into a fresh writable executable
directory. The installed toolchain, `Qt6Widgets`, `atspi-2` and `gobject-2.0`
must resolve through the guest's pkgconf.

```sh
probe=/absolute/path/to/qt629_atspi_probe
umask 077
fixture=$(mktemp -d /tmp/qt629-atspi-fixture.XXXXXXXX)
c++ -std=c++17 -fPIC -O0 -Wall -Wextra -Werror "$probe/widget.cpp" \
  -o "$fixture/widget" $(pkg-config --cflags --libs Qt6Widgets)
cc -std=c11 -O2 -Wall -Wextra -Werror "$probe/observe.c" \
  -o "$fixture/observe" $(pkg-config --cflags --libs atspi-2 gobject-2.0)

python3 -I -B "$probe/run.py" --guest-nonce "$guest_nonce" \
  --wayland-socket "$owned_wayland_socket" --compositor-pid "$owned_compositor_pid" \
  --widget "$fixture/widget" --observer "$fixture/observe"
```

Supply the absolute socket and exact ordinary-user compositor PID. The
diagnostic verifies the peer before using it. The bus is a fresh local
Unix socket in a private directory with no service activation directories.
Both Qt and libatspi explicitly use that address. This setup deliberately
selects the accessibility bridge. It does not test desktop activation of the
system accessibility bus.

The independent observer first checks the widget's exact D-Bus owner and
PID, the named dialog, the two named push buttons, and their focus states.
Once it sees the initial button focused, the controller sends one byte to
the fixture. The fixture calls Qt's `setFocus` on the second button. The
observer checks that focus moved between the same two accessible object
paths and only then can the fixture finish. The observer performs only
AT-SPI reads. A successful report, `PASS_ATSPI_BRIDGE_ONLY`, also requires
the private processes and runtime directory to retire. A compositor that
cannot give this dialog normal keyboard focus will time out.

This covers the named fixture's bridge under the selected provider. Portal
D-Bus routing, the Hyprland screen-sharing picker, compositor input delivery
and hardware are outside the diagnostic. The historical Qt629 parity
receipt stays separate. Run the inert evidence controls with
`python3 -I -B "$probe/test_probe.py"`.

## Headless keyboard seat

Build `weston_keyboard.c` against the headers and matching
`libweston-15.so.0` from the reviewed Weston 15.0.1-3 archive.

```sh
cc -std=c11 -fPIC -shared -Wall -Wextra -Werror -Wl,--no-undefined \
  -I"$weston_sdk/usr/include/libweston-15" -I"$weston_sdk/usr/include" \
  "$probe/weston_keyboard.c" -o "$fixture/qt629-keyboard.so" \
  -L"$weston_fixture/usr/lib" -l:libweston-15.so.0 \
  $(pkg-config --cflags --libs wayland-server pixman-1 xkbcommon libdrm)
```

Add `--modules="$fixture/qt629-keyboard.so"` to the owned headless
Weston with the kiosk shell and Pixman. The module supplies one virtual
keyboard seat for ordinary Qt focus. The November 28 isolated x86_64
control passed the dialog and focus transition under Weston 15.0.1 and
Qt 6.11.2.

## Asahi629 provider checks on November 28

The retired emulated AArch64 guest with 16 KiB pages recorded
`PASS_ATSPI_BRIDGE_ONLY` with vendor Qt 6.12.0-3, the TEST-signed
Qt 6.12.0-4 replacement, and vendor Qt 6.12.0-3 after restoration.
Independent UART readback verified the same dialog and two accessible
objects before and after each focus transition. The widget, registry and
session bus retired at each checkpoint.

| Retained evidence for nonce `de0ce3f4ba2879e3288abb5e9a71e72a` | Bytes | SHA-256 |
| --- | ---: | --- |
| Guest UART | 19,735 | `15ba303b376723afefd798ac89c188783c47728a1663264a34386e2cb6f295bd` |
| Independent desktop readback | 7,217 | `b0c91eac4e5e68e702202b5aba657de45a5fd3e29fdb527989af3240d9bc8a7b` |
| Recovered provider receipt | 8,111 | `fcb1c6e0887fb8b830cfff0225ae3e0ae81afbcdf8ddd6e176392889db8d7117` |

The desktop report also retains the XWayland and CUPS holds from that run.
The complete provider receipt was recovered from the stopped disk after
restoring the original source pins and correcting the CUPS media check.
The Hyprland ScreenCast picker remains a separate diagnostic.
