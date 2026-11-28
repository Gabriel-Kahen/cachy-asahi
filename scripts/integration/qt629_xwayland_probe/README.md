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
the window framebuffer, and waits for `frameSwapped`. The JSON receipt
records the actual backend, the renderer, and the X11 window ID. Forced
EGL requires a current EGL context. Auto requires a current GLX context
in this GLX-enabled profile. Qt gives GLX priority in
`src/plugins/platforms/xcb/qxcbconnection.cpp:1150` in the
[pinned Qt 6.12.0 source archive](../../../packages/port/qt612-gui-server-source-reference/SOURCE-INPUTS.lock.json).

The client keeps the submitted window alive briefly so the supervisor can
observe it. A separate compositor witness must join the recorded window
to its owned XWayland surface and presentation.

## Future guest profile

- Require a distinct, explicitly selected profile and bind the expanded
  fixture receipt, sources, nonce, package inputs, and result schema. Run
  the ordinary-user checks at vendor, replacement, and restoration
  checkpoints on the disposable AArch64 16 KiB target. Check the exact
  installed package inventory and the same protected paths at each
  checkpoint.
- Extend the existing [Weston supervisor](../qt612_r132_replacement/weston_run.py)
  with both pinned modules and a software GL route. Check their loader
  prerequisites against the target. The static dependencies resolve to
  the existing 629 inventory and Weston fixture. Verify software EGL and
  GLX availability in the guest.
- Launch Weston with `--xwayland` and bind the generated X11 display to
  its owned socket, lock and actual XWayland child. XWayland can launch
  when the first client connects. Join the child identity and readiness
  proof before running the probe. Disable TCP listeners. Read the
  generated display and preserve unrelated sockets and locks.
- Run both ordinary-user client modes and verify the forced EGL and
  automatic GLX receipts. Join each frame to its XWayland surface and
  owned Weston connection.
- Retire the X11 clients, XWayland child and Weston, and verify that the
  owned sockets and fixture are absent. The existing Weston witness
  watches native XDG/SHM clients. The new profile needs a witness for the
  XWayland surface. This fixture adds no installed packages and records no
  XWayland runtime result.
