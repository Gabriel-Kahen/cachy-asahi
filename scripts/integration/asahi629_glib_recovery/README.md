# Asahi629 GLib serial recovery rehearsal

This offline AArch64 QEMU rehearsal uses 16 KiB pages and a pinned generic
R132 kernel. It tests the signed vendor GLib upgrade from 2.88.3-1 to
2.90.1-1 and the exact signed inverse. Both transactions leave the other
package rows and protected platform files intact.

The steps below describe the December 1 run. A fresh run needs current TEST
media, a new reviewed operand selection and new one-use authority.

1. Use `rebind.py` to stage the selected public TEST transport and a fresh
   nonce. The staged runner and both authority templates are unissued.
2. Run the exact-command cold and warm denial replays under the host owner
   guard, then issue A only after independent verification and admission.
   `run_forward.py` retains the stopped candidate root after the signed
   upgrade and provisions the serial recovery launcher without credentials.
3. Run `owner_capture.py` and `observe.py A` after natural retirement.
   The reader checks the signed transaction, all 629 package rows and 362
   protected paths before sealing the raw candidate.
4. Stage fresh B inputs and issue a separate owner and nonce. `cold_actor.py`
   reflinks the sealed A root, verifies the copy, starts the installed
   systemd, and conducts two local logins on `ttyAMA0`. The exact
   `user-light` session class and `tty` type match the pinned systemd
   behavior for the fixture's dynamic-range UID. The first session applies
   the inverse. The second session verifies restored GLib and retires the
   fixture. The actor redacts the private serial credential.
5. Run `owner_capture.py` and `observe.py B` after natural retirement.
   The independent reader verifies the signatures, UART and QMP events,
   the restored package and platform state, the four account file
   preimages, and the continued integrity of the sealed A image.

On December 1, 2026 both guest lifetimes passed. A completed the upgrade
and powered off. B logged in as session `c1`, applied the signed inverse,
logged out and verified the restored state from session `c2`. Stopped
readback verified 629 restored package rows, all 362 protected paths, an
unchanged A seal and removal of the recovery fixture. Both owners retired
naturally with two absence observations. Desktop qualification on the GLib
candidate, normal Asahi firmware/EFI boot, and physical M2 recovery remain open.

| Retained evidence | SHA-256 |
| --- | --- |
| Exact A QEMU command | `ed758b5f64193849066fd81626de61cc13351f1fe7913bbcb8508a2f60b970a4` |
| Stopped A seal receipt | `e7230d56f127e016a17e1290f44af19ef373daf8ba7c16db8020d919fad52165` |
| B redacted stopped transcript | `b23809637bb94e68c830c21ca94791785be352bc664989a80594e3e4cef68e1e` |
| B stopped verification receipt | `d3dddfa5ca340dd648ad6aa1177e2a4d00139d294a45ccedd84bcc25aaa61aad` |

Replay retained receipts with their original sealed source. The tracked
forward guest removes one whitespace-only line's indentation.

Run source controls with `python3 -B -m unittest discover -s
scripts/integration/asahi629_glib_recovery` from the repository root.
To include the selected public packet and Preview checks, set
`CACHY_ASAHI_GLIB_CONTROL_PACKET` to the verified public packet directory
and `CACHY_ASAHI_GLIB_CONTROL_PREVIEW` to the verified Preview manifest.
