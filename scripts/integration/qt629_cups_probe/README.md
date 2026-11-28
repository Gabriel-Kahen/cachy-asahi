# Qt Asahi629 private-queue print probe

This client paints one page through Qt Print Support using a named native
CUPS queue. It requires Qt 6.12.0 and runs as UID and GID 65534 without
supplementary groups. Build it against the installed Qt provider in the
disposable target root.

```sh
c++ -std=c++17 -fPIC -Wall -Wextra -Werror print_probe.cpp -o print-probe \
    $(pkg-config --cflags --libs Qt6Widgets Qt6PrintSupport)
```

The fixture supervisor must establish the `qt629-private` queue and bind
its owned server to the root-owned `/run/qt629-cups/cups.sock`. The parent
directory is root-owned and writable only by its owner. The supervisor
supplies a fresh private runtime and home directory for the user. Run the
client under a bounded timeout with a minimal environment and the selected
nonce and checkpoint:

```sh
env -i HOME="$fixture_home" XDG_RUNTIME_DIR="$fixture_runtime" \
    LC_ALL=C CUPS_SERVER=/run/qt629-cups/cups.sock \
    /usr/bin/timeout --kill-after=2s 15s ./print-probe "qt629-$nonce-$checkpoint"
```

`QT629_PRINT_PAINTED` confirms the client completed native painting. The
independent queue observer must also verify a new CUPS job with the exact
title, queue, ordinary user and checkpoint, and record the bounded spool
payload before retiring the daemon. The guest receipt needs both pieces
of evidence. The existing signed [Asahi629 lifecycle](../qt612_r132_replacement/PARITY-TRIAL.md#verified-installed-lifecycle-on-november-28)
verified rendering. The private queue job remains open.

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
