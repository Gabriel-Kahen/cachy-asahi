# Asahi629 Weston fixture for XWayland

The signed ALARM Weston 15.0.1-3 AArch64 archive supplies this private
fixture. It includes the [five reviewed Weston files and two SONAME
links](../qt612_r132_replacement/weston_fixture.py) and these two modules.

| Archive member | Bytes | SHA-256 |
| --- | ---: | --- |
| `usr/lib/libweston-15/xwayland.so` | 133,424 | `6db72207ccde3964882c3fba436c6d5674f421e294f845c8195b3096f77a2b4f` |
| `usr/lib/libweston-15/gl-renderer.so` | 198,840 | `bf45c4c9d3cedcac33300c6c960d18102c3d28ab887f825e58905c5ab0f92ec4` |

Use the exact archive, its detached signature, and the pinned binary ALARM
public certificate from the Asahi629 Weston fixture.

```sh
python3 -IB scripts/integration/qt629_xwayland_probe/weston_fixture.py \
  --archive "$archive" --signature "$signature" --public-key "$alarm_key"
```

Add `--destination "$private_parent/weston-xwayland"` to stage the seven
reviewed files and the two relative links. Use an absolute path to a fresh
directory under an owned parent. The receipt is
`QT629_XWAYLAND_WESTON_FIXTURE_VERIFIED_V1`. The command verifies archive
members and optionally stages them. The existing Asahi629 Qt lifecycle
uses its original [Weston fixture](../qt612_r132_replacement/weston_fixture.py).

Use the following test command with the exact retained archive and key to
exercise real signature verification, exact staging, and refusal controls.

```sh
QT629_WESTON_ARCHIVE="$archive" QT629_WESTON_PUBLIC_KEY="$alarm_key" \
  python3 -IB scripts/integration/qt629_xwayland_probe/test_weston_fixture.py
```

## Qt XCB client frame

Build the [client diagnostic](frame_probe.cpp) as the ordinary user in
the selected Qt 6.12.0 guest. Use an owned executable build directory.

```sh
test "$(pkg-config --modversion Qt6OpenGL)" = 6.12.0 &&
  g++ -std=c++17 -fPIC -Wall -Wextra -Werror \
    scripts/integration/qt629_xwayland_probe/frame_probe.cpp \
    -o "$build_dir/frame-probe" $(pkg-config --cflags --libs Qt6OpenGL egl glx x11)
```

Run both commands as UID and GID 65534 without supplementary groups.
Use the generated display from the owned XWayland instance, the selected
trial nonce, and its private home and runtime directory. If that display
requires X authorization, pass its owned `XAUTHORITY` file.

```sh
env -i PATH=/usr/bin:/bin HOME="$probe_home" XDG_RUNTIME_DIR="$probe_runtime" \
  DISPLAY="$owned_display" QT_QPA_PLATFORM=xcb LIBGL_ALWAYS_SOFTWARE=1 \
  QT_XCB_GL_INTEGRATION=xcb_egl /usr/bin/timeout --kill-after=2s 15s \
  "$build_dir/frame-probe" egl "$owned_display" "$trial_nonce"

env -i PATH=/usr/bin:/bin HOME="$probe_home" XDG_RUNTIME_DIR="$probe_runtime" \
  DISPLAY="$owned_display" QT_QPA_PLATFORM=xcb LIBGL_ALWAYS_SOFTWARE=1 \
  /usr/bin/timeout --kill-after=2s 15s \
  "$build_dir/frame-probe" auto "$owned_display" "$trial_nonce"
```

The client joins Qt's X11 connection to the selected display and matches
the Qt native context to the current EGL or GLX context while painting.
It requires a Mesa software renderer, reads back RGB `37,93,151` from
the window framebuffer, and waits for `frameSwapped`. It publishes and
reads back the nonce title on the viewable X11 window before emitting its
`QT629_XWAYLAND_CLIENT_FRAME_V2` receipt. The receipt records the actual
backend, renderer and X11 window ID. Forced EGL requires a current EGL
context. Auto requires a current GLX context
in this GLX-enabled profile. Qt gives GLX priority in
`src/plugins/platforms/xcb/qxcbconnection.cpp:1150` in the
[pinned Qt 6.12.0 source archive](../../../packages/port/qt612-gui-server-source-reference/SOURCE-INPUTS.lock.json).

The client keeps the submitted window alive briefly so the supervisor can
observe it. A separate compositor witness must join the recorded window
to its owned XWayland surface and presentation.

## Owned compositor run

Use the selected offline AArch64 16 KiB guest as UID/GID 65534 without
supplementary groups. Compile the client, stage the exact Weston archive
members as root, and use a fresh evidence directory. Start with an empty X11
namespace and no display lock files. The supervisor can use the standard
root-owned sticky `/tmp/.X11-unix` created by systemd-tmpfiles and leaves it
in place. If it creates a private directory, it removes it after retirement.

```sh
python3 -I -B run.py --guest-nonce "$guest_nonce" --weston-root "$weston_fixture" \
    --probe "$build_dir/frame-probe" --output "$evidence"
```

The supervisor verifies Weston's socket, its lazily started XWayland child,
and two per-mode traces. The process census uses parent PID and start time
from proc stat on the R132 kernel. The witness requires the X11 map
notification and then the nonce title in the same window lifetime.
It joins that XID to the XWayland frame serial, the Weston surface, and
its committed buffer and completed callback. The supervised client keeps
its window open until the acknowledgment for that witness or a fixed
deadline. A refused witness retains its bounded trace and client report
for offline replay. The live supervisor requires the V2 report. The
independent reader also retains the original V1 checks for stopped evidence.
Separate traces handle XID reuse. The fixture pins
Mesa software GL and disables XWM decorations because the fixture omits
the theme assets. It verifies child and socket retirement.

The November 28 isolated x86_64 run passed forced EGL and automatic GLX
1.4 under Weston 15.0.1, Qt 6.11.2 and llvmpipe. Both real client frames
and Weston callbacks were verified. On November 29 the acknowledgment
retry passed both routes on the vendor and restored Qt providers. Its
replacement GLX client produced a frame and a bound surface callback,
but the trace had no selected title notification. The later 3,072 MiB
Asahi629 run verified both V2 presentations at all three checkpoints.
Physical acceleration remains open.
[Stopped ARM64 readback](../qt629_desktop_trial/README.md#november-29-lower-memory-arm64-run)

```sh
python3 -I -B test_witness.py
python3 -I -B test_namespace.py
python3 -I -B test_process.py
python3 -I -B test_wait.py
```

Set `QT629_XWAYLAND_V1_UART` to the retained November 29 retry UART for the
historical replay test. It checks the exact UART digest and reproduces
both accepted checkpoints and the replacement title refusal.
