# Asahi629 Qt desktop diagnostics

Select `--desktop-diagnostics` in the existing [Qt parity
controller](../qt612_r132_replacement/PARITY-TRIAL.md). The reviewed source
map must come from `controller.source_selection(source, desktop_diagnostics=True)`.
The complete extra source set must be present together. The existing vendor and
TEST signatures, selected package lock and disposable R132 guest are required.

The guest builds the fixture programs as the ordinary user, and builds the
virtual keyboard module using the headers from the verified Weston archive.
The launcher uses the existing software-only QEMU kernel and display setup.
Each provider checkpoint starts private Weston processes. The XWayland
check requires both native context routes and both independent compositor
witnesses. The AT-SPI check requires the named dialog, the same button
objects, a focus transition and retirement. The package transaction still
owns provider restoration if a desktop check holds. CUPS and ScreenCast
have separate fixtures.

After the owner closes the guest and verifies the stopped Qt provider
round trip, pass the retained, independently selected UART and staged plan
pins to the desktop reader.

```sh
python3 -I -B readback.py \
  --serial "$uart" --serial-sha256 "$uart_sha256" \
  --guest-plan "$plan" --guest-plan-sha256 "$plan_sha256"
```

The reader independently joins the raw Weston traces back to each Qt
client, checks accessibility object and process identities, and requires
all three matching checkpoint records in order for a desktop PASS.
A HOLD reports the partial or missing checks without changing the separate
provider lifecycle receipt. The serial review is separate from physical M2
or hardware acceleration evidence.
