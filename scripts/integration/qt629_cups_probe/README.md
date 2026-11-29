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
ID and job state. The supervisor validates the PDF spool and retires the
daemon. Repeat on fresh fixtures at replacement and restoration.

A November 28 isolated x86_64 control submitted a real job using Qt 6.11.2
and CUPS 2.4.20-2. It verified pending job 1 as `nobody`, an 8,315-byte PDF
spool, and normal scheduler retirement. Exact Asahi629 provider coverage
remains open.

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
The next guest needs to check real loader resolution, queue setup and job
submission with this private fixture.

| Retained evidence | SHA-256 |
| --- | --- |
| Selected archive and detached signature checks | `1c6409af5b8f728690d18d58f4a0a6035c2c9458662c31529c34424ad6359ecb` |
| Actual-database prepare-only receipt | `841fb23476a21288b005b3e306c5cbae6a7be32aa952f6b2dc62bd517a097648` |
| Static linker and selected symbol audit | `e06cb6c37e4536d2255923ba569dcd2b73bbdd768025390dc4e48d2fa57d3383` |
