# First Login desktop entry journey

UI 0.2.0-2 can fail before it opens a window on PyGObject 3.56.3. The installed
launcher loads `gui.py` through `runpy`, so PyGObject tries to register the window
as `<run_path>+Window` and GType rejects the name. The earlier widget checks
loaded `gui.py` under a regular module name. UI 0.2.0-3 gives the window an
explicit GType name.

Run as an ordinary user on an Arch-style Linux host. Use Python 3.14, GTK4,
PyGObject, AT-SPI2, Bubblewrap with user namespaces, D-Bus, Xvfb, xauth, xdotool,
Fish and Zsh.
Build UI 0.2.0-3 in a private copy of its recipe and pass the resulting archive.
Supply local copies of the four Overlay Preview 1 archives named in
`run.py`. It checks their full SHA-256 digests and compares the UI archive's
desktop entry and runtime files with this checkout.

```sh
trial="$(mktemp -d)"
cp -a packages/tools/cachy-asahi-first-login-ui02 "$trial/recipe"
(cd "$trial/recipe" && makepkg --nodeps --check --noconfirm)
python3 -I -B scripts/integration/first_login_desktop_entry/run.py \
  --preview-packages "$PREVIEW_PACKAGES" \
  --ui-archive "$trial/recipe"/cachy-asahi-first-login-ui-0.2.0-3-any.pkg.tar.*
```

The runner starts a private Xvfb display, D-Bus session and AT-SPI registry in
Bubblewrap with a new home and no network. It launches the staged desktop entry
through `gtk-launch`, locates controls via AT-SPI and sends X11 pointer clicks
to the separate application. It verifies
that inspect and preview leave configuration unchanged, activation affects new
Fish and Zsh shells, removal preserves user lines, and a relaunched application
resumes an interrupted Setup8 transaction after a read-only recovery preview.
The journal is produced by interrupting the actual archive's Setup8 code at a
known write boundary. Config, Zsh and state roots use separate paths with spaces.

The result covers a staged host X11/Cairo session and source-bound package
payloads. Signed ALPM installation, a supported Asahi desktop login, native ARM
UI delivery and physical M2 qualification remain open.
