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
owns provider restoration if a desktop check holds. ScreenCast uses a
separate DRM-backed Hyprland fixture.

Select `--desktop-cups-media "$cups_media"` to add the private print
probe at all three checkpoints. The media directory supplies the pinned
CUPS and libpaper archives and detached signatures from the [minimal
fixture](../qt629_cups_probe/README.md#minimal-signed-runtime-fixture).
Generate the reviewed source map with `cups_diagnostics=True` as well.
The two archives are verified and staged in guest scratch. The probe uses
the installed libcups and leaves the 629-package composition unchanged.
The stopped UART reader verifies each retained PDF against its exact job
and checkpoint report.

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

## November 28 installed checkpoints

Replay `e95e28a23890374c868a696dbc50928b` ran the vendor Qt 6.12.0-3,
TEST-signed 6.12.0-4 and restored vendor provider in emulated AArch64 with
16 KiB pages. At all three checkpoints AT-SPI verified the focus change and
process retirement. The private paused CUPS queue accepted job 1 in IPP
pending state at each checkpoint. The independent UART reader verified the
retained PDFs at 8,132, 8,226 and 8,306 bytes in checkpoint order. The
stopped provider reader verified the restored package lock and the unchanged
362 protected files.

R132 exposes `/proc/<pid>/stat` and has `CONFIG_PROC_CHILDREN` disabled.
All three XWayland checks held on the older task-children lookup after the
socket check passed. The successor uses a bounded procfs census and verifies
the child's parent PID and start time again before accepting it. The private
native conductor passed EGL, GLX, CUPS and AT-SPI with the new lookup.

| Retained evidence | SHA-256 |
| --- | --- |
| Stopped provider receipt | `7f28843e344bd7b6c815070856aaa7836a9c84d6fb1c0c037f66f9618639e2fa` |
| Independent desktop readback | `c56152f918f8f6045f9cfb5063a26e5deba9c66ef25f4bcf68978370233adf7a` |
| UART | `2dd7ad80830d8af59bd09d918ed0bc8ed0f8d0cb72bf05e9c39558b17ab33a61` |

Replay `f3cf8a7f666d7d90b16c6496b4bb4e16` used the corrected process
witness. The provider round trip, CUPS and AT-SPI again passed. XWayland
matched the private child, Qt frame and Weston surface at all three
checkpoints. Each check held because the compositor frame callback could
not be independently verified. Both scopes retired cleanly. The desktop
readback SHA-256 is `cc904f268476b62df7b778651b8876f7e835995ee5dae6f1ea61cf463dc900e6`.
The stopped provider readback SHA-256 is
`f99d5a5ea2c75de271ff52272a24d6e536c8d2e24972383cbdbae12a1c24ac6a`.

The follow-up keeps the ordinary-user Qt window alive until the strict
compositor witness succeeds or expires, and retains a bounded trace for
independent replay of a refusal. Native forced EGL and automatic GLX
passed with both timely and deliberately delayed acknowledgments. The
two 16 KiB acknowledgment guests stopped on host-wide memory pressure
before reaching desktop checkpoints. The second trial had passed a
20-second quiet entry observation. Its stopped UART readback showed zero
desktop checkpoints, and both owner scopes retired. Readback SHA-256
`147ba26a05ec52537d58fbb014791a4d7ccb48a5d2e971ea45d23bcf9e08ca29`.

## November 29 callback retry

Nonce `3ecd71054a75387a2b96216124d49fbf` completed all three software
desktop checkpoints in the offline AArch64 16 KiB guest. Forced EGL and
automatic GLX passed with the vendor provider at entry and after
restoration. The replacement auto check held because Weston did not log the
selected X11 window's title. The retained client reported a working GLX
context and pixel, and the trace recorded a map, serial, and callback, with
the title-to-window proof still missing. CUPS submission and spool PDF,
and Qt widget AT-SPI focus, passed at every checkpoint.

QEMU exited naturally. The outer export held because the sparse source
omitted the frozen ext4 reader. Independent recovery used the pinned
reader and original read-only result disk, verified the complete Qt
journal, reproduced the desktop report and matched the 629 restored
package rows and 362 protected paths. The original outer HOLD is
retained. Recovery receipt SHA-256
`2feeb8e2f7956e8c9485c184e86f0093db4175fb846e210853cfb9e126debd30`.

The mapped-title successor `aebd652a9b0217ee2de14b91a4dcf0a3` included
and validated the frozen reader. Both preboot denials passed. The host
memory-pressure guard stopped the guest after it mounted the disposable
target, before any desktop checkpoint. Two independent scans verified
scope, container and QEMU retirement. The guarded hold readback SHA-256 is
`956e749a35965f203fe21ed4963c77e0a845900285050d4574fe3c98031ddf0c`.

Two private x86_64 controls subsequently exercised the mapped-title
producer under Qt 6.11.2. Both forced EGL and automatic GLX passed with
normal acknowledgment and with acknowledgment delayed by 0.7 seconds.
Independent replay verified all four post-map title and callback traces.
Both container runs exited zero and restored their private X11 namespaces.
The combined native readback SHA-256 is
`6c5247686058e5bfa2b26c3d1b83e720ce87ea30f4c69af65b133d58bd0d2e22`.

## November 29 lower-memory ARM64 run

Nonce `5827e35f027f5b2737e2f2f5fa422022` completed all three Asahi629
checkpoints in emulated AArch64 with 16 KiB pages. The selected QEMU
profile used 3,072 MiB of guest RAM and `cache=none` on writable scratch.
The original host guard stayed in force. The actor peaked at
4,284,878,848 bytes with zero actor swap, limit and OOM events.

Independent stopped readback verified forced EGL and automatic GLX
against six post-map Weston title and frame callback traces. AT-SPI focus
passed at all three checkpoints. CUPS accepted every job and the pinned
spool PDFs measured 8,114, 8,207 and 8,172 bytes in checkpoint order.
The stopped provider receipt verified the original 629 package rows and
362 protected paths. QEMU exited naturally and both retirement scans
found the container and guest absent.

| Retained evidence | SHA-256 |
| --- | --- |
| Independent desktop readback | `0ce0fe64cb6af37e42e7c9d180ffef4a5a027dfc852450ba66279cdab8eb5804` |
| Stopped provider receipt | `45215a97a58ff2b8a1d832a629c087d9ca1642a5d99d56d6c60debe12b4e1c8c` |
| Owned terminal | `0f9d94188cb5361297ca5c97c0306fef96dd0e8708d520fd4173ea858c54e414` |
| UART | `0c9a80920cf2d8aee9d568ebe2b43440e771402104ee2386907adbb84491b6df` |
