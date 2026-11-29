# Qt Asahi629 private-queue print probe

This client paints one page through Qt Print Support using a named native
CUPS queue. It requires Qt 6.12.0 and runs as UID and GID 65534 without
supplementary groups. Build it against the installed Qt provider in the
disposable target root.

```sh
c++ -std=c++17 -fPIC -Wall -Wextra -Werror print_probe.cpp -o print-probe \
    $(pkg-config --cflags --libs Qt6Widgets Qt6PrintSupport)
```

Build the independent observer against the guest libcups.

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror observe.c -o observe \
    $(cups-config --cflags --libs)
```

Run the supervisor as root in the selected offline guest with the signed
CUPS fixture available. Use root-owned compiled client and observer paths.

```sh
python3 -I -B run.py --guest-nonce "$guest_nonce" --checkpoint vendor \
    --client "$build_dir/print-probe" --observer "$build_dir/observe"
```

The private Unix scheduler accepts jobs on a paused `file:/dev/null`
queue. The independent observer checks the exact queue, submitter, title,
ID and job state. The supervisor verifies custody of the compiled programs
and the PDF through their open descriptors. Reading may advance access time
on the target filesystem. It retires the daemon before inspecting the
programs again. Repeat on fresh fixtures at replacement and restoration.

A November 28 isolated x86_64 control submitted a real job using Qt 6.11.2
and CUPS 2.4.20-2. It verified pending job 1 as `nobody`, an 8,315-byte PDF
spool, and normal scheduler retirement.

## November 28 Asahi629 results

Two stopped AArch64 16 KiB guest replays verified native Qt painting and
CUPS submission under vendor Qt 6.12.0-3, TEST-signed Qt 6.12.0-4, and
restored vendor Qt 6.12.0-3. At every checkpoint the independent observer
identified job 1 as pending on `qt629-private`, submitted by `nobody`.
The six retained PDFs matched the observed spool hashes and contained
the exact nonce and checkpoint title. Each private scheduler exited
cleanly, with its process group absent on two observations. Both stopped
provider receipts verified restoration of the original 629-package lock
and all 362 protected paths.

These results cover submission and spooling on a paused local raw queue.
Filter execution, output to a printer, and physical M2 printing remain
untested. [Stopped desktop receipts](../qt629_desktop_trial/README.md#november-28-installed-checkpoints)

## November 28 fixture preflight

The first eight-package set prepared against the captured Asahi629 package
database. Its `libcupsfilters` required `libjxl.so.0.13`, which the installed
package does not supply. The selected alternative uses the archived,
ALARM-signed `libcupsfilters 2.2.1.r32.gd49e9284-1` with the retained
`libjxl.so.0.12`. It again prepared eight additions with zero removals or
questions. The existing `libcups 2:2.4.20-1` satisfied the newer daemon's
declared requirement. A static audit of 29 AArch64 ELF objects found every
required linker path and interpreter and zero installed-file collisions.
It also checked the selected imports against the exact signed operands.
The installed probe used the two-archive fixture below for the paused raw
queue.

| Retained evidence | SHA-256 |
| --- | --- |
| Selected archive and detached signature checks | `1c6409af5b8f728690d18d58f4a0a6035c2c9458662c31529c34424ad6359ecb` |
| Actual-database prepare-only receipt | `841fb23476a21288b005b3e306c5cbae6a7be32aa952f6b2dc62bd517a097648` |
| Static linker and selected symbol audit | `e06cb6c37e4536d2255923ba569dcd2b73bbdd768025390dc4e48d2fa57d3383` |

## Minimal signed runtime fixture

For the paused raw queue, stage only the pinned CUPS 2.4.20-2 scheduler,
local admin helpers, MIME rules, and libpaper 2.2.8-1. Keep the original
ALARM-signed archives and adjacent detached signatures together.

```sh
python3 -I -B fixture.py --archive-directory "$reviewed_media" \
    --public-key "$alarm_key" --destination "$private_fixture"
python3 -I -B run.py --guest-nonce "$guest_nonce" --checkpoint vendor \
    --client "$build_dir/print-probe" --observer "$build_dir/observe" \
    --fixture-dir "$private_fixture"
```

The supervisor checks the staged file bytes and links again before starting
the scheduler. It uses the installed libcups and existing target libraries.
Both AArch64 guests staged these signed archives in private scratch and
kept the installed inventory at 629 entries without adding CUPS packages.
