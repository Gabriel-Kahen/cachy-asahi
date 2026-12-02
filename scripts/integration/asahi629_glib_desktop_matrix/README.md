# Asahi629 GLib desktop and service checkpoints

This offline verifier and pair of fixtures target the unapproved vendor
Asahi629 lock, SHA-256 `3aeb313b24962fc55b50864f0e5409e8264d5cd30e708cbfa17859128da4fad7`.
The 629-row inventory differs from the December 1 ScreenCast baseline only
in `glib2 2.88.3-1 → 2.90.1-1`. It carries vendor Qt Base `6.12.0-3`,
GTK `1:4.24.1-1`, JBIG `2.1-8` and TIFF `4.7.2-1`.

The November 28 temporary candidate exercised GTK TIFF and the PipeWire
mSBC plugin loader. It verified the vendor viewer's installed bytes and
ownership. The December 1 stopped ScreenCast receipt exercised vendor
Qt `6.12.0-3` and GLib `2.88.3-1`, including the real picker, a 1280×800
frame, session closure and the same Documents FUSE mount through the
session. The [December 2 Qt matrix](../../../docs/validation/asahi629-documents-screencast-20261201.md)
also passed ScreenCast with project Qt `6.12.0-4` on GLib `2.88.3-1`.
ScreenCast on candidate GLib remains open. The November 29 project Qt
result includes CUPS and AT-SPI on the earlier GLib composition. The
project TIFF archive lacks `tiffgt`.

## Checkpoints on the exact candidate

| Checkpoint | Required witness |
| --- | --- |
| NetworkManager | Start vendor `networkmanager 1.58.1-1` on an owned SYSTEM bus with DNS handling, connectivity checks, and automatic profiles disabled. Check the private socket peer, then query `org.freedesktop.NetworkManager` owner and PID before and after the commands. Query its `Version` and `GetDevices` on the private bus, then `org.freedesktop.NetworkManager.Device.Interface` for each returned path. Compare the sole `lo` result with the kernel and with `nmcli -t -f DEVICE,TYPE device status`. Record `nmcli --version`, `nmcli -g RUNNING general` and `nmcli -t -f DEVICE connection show --active`. Retire daemon and bus, and verify socket removal. This scopes daemon operation to offline discovery. |
| PipeWire | On an owned PipeWire `1:1.6.9-1` and WirePlumber `0.5.18-1` graph, check the socket peer and core version. As UID/GID 65534, connect separate named source and sink clients, observe their live active link and exact format, and read back the nonce-derived 256-frame S16LE mono fixture at 48 kHz. Retain the graph snapshot and the exact bytes sent and received. Verify process groups and socket retirement. |
| Vendor tiffgt | Query the installed `/usr/bin/tiffgt` owner, verify its bytes against the signed vendor libtiff archive and record loader success. Launch it as UID/GID 65534 with the fixture on an owned XWayland display. Verify the display socket peer, the X server's client PID for the mapped XID and the four RGB samples in the visible image area. The fixture reports top-left image coordinates. Record clean viewer and display retirement. |
| Hyprland and portals | Adapt the reviewed December 1 installed SDK and session selections to candidate GLib explicitly. Keep the existing seat, DRM, private bus, real picker, portal frame, session close and Documents FUSE checks. Observe an ordinary-user nonce-named Wayland surface on the same Hyprland PID and a completed `wl_surface.frame` callback before retirement. Export the actual guest receipt and the surface witness together. Keep vendor Qt for this exact lock. |

Use the [private NetworkManager fixture](../networkmanager_private_bus/guest.py)
for bus and process patterns, the [XWayland fixture](../qt629_xwayland_probe/run.py)
for owned display lifetimes, and the [ScreenCast probe](../qt629_portal_probe/README.md)
for seat and portal commissioning. The current ScreenCast SDK and runtime
selectors still hard-code old GLib. The December 1 source overlay also contains
the proven package-query reap correction. The coordinator and portal owner
need to bind an installed-root candidate adapter and preserve that correction
in the selected source. The NetworkManager collector emits its normalized
record directly. The PipeWire collector is described below. TIFF and
portal collectors still need wiring.

## NetworkManager collector

Stage this integration directory with its existing
`qt629_atspi_probe/run.py` and `scripts/virtual/common.py` dependencies.
After the coordinator reserves the desktop slot, use the sealed candidate's
independent readback to pin `/usr/bin/dbus-daemon` and `/usr/bin/pacman`.
Use signed package member pins if those exact archives are retained.
The collector already carries signed ALARM pins for NetworkManager, nmcli,
busctl and mount. Its candidate lock gate queries all 629 installed versions
before any mount or service action and again after retirement.

Build a JSON binding with kind `ASAHI629_NM_COLLECTOR_V1`, the run's
`nonce`, `source_revision`, `sealed_root_sha256` and a `helpers` map from
the two absolute executable paths to their `bytes` and `sha256` pins.
Bind the exact JSON bytes on the selected guest kernel command line with
`cachy_asahi_glib_desktop=<nonce>` and
`cachy_asahi_glib_desktop_binding=<binding SHA-256>`.
Keep source and binding inputs on a read-only mount outside `/run`.

The unissued guest entry below expects installed systemd as PID 1 on
AArch64 with 16 KiB pages. The collector requires distinct private mount
and network namespaces with only `lo`. Inside them it makes its ext4 root
view read-only and overlays private tmpfs directories for NM state and
runtime. It emits one JSON record with raw client replies, service logs,
peer and process retirement, and the normalized checkpoint. Capture stdout
as `networkmanager.json` on the owned result path. A failing invocation
returns nonzero and emits HOLD.

```sh
/usr/bin/unshare --mount --net --propagation private -- \
  /usr/bin/python3 -I -B "$source/scripts/integration/asahi629_glib_desktop_matrix/collect_nm.py" \
  --binding "$nm_binding" --candidate-lock "$candidate"
```

## PipeWire collector

Use the same source dependencies, sealed-root helper pins and common boot
nonce as NetworkManager. Use binding kind `ASAHI629_PW_COLLECTOR_V1` and
pin the exact JSON bytes with the separate
`cachy_asahi_glib_desktop_pw_binding=<binding SHA-256>` kernel token.
The collector rehashes the five signed PipeWire/WirePlumber executables
and both sealed-root helpers. It verifies the complete installed candidate
lock before launching and after cleanup.

This unissued guest entry emits the stopped verifier's
`pipewire.json` record on stdout. The actual guest actor should capture
the output outside the private temporary runtime.

```sh
/usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
  --inh-caps=-all --ambient-caps=-all --bounding-set=-all \
  /usr/bin/python3 -I -B "$source/scripts/integration/asahi629_glib_desktop_matrix/collect_pw.py" \
  --binding "$pw_binding" --candidate-lock "$candidate"
```

The collector refuses retained groups or any capability. It starts an
owned private D-Bus, PipeWire and WirePlumber policy runtime. It requires
server-side PID and UID/GID for both nonce-named mono endpoints, one
explicit active link, S16LE at 48 kHz at both clients, and the exact
256-frame PCM in the retained raw recorder output. The internal DSP link
is F32P. It checks the graph again after capture and verifies that the
link, endpoints, sockets and five owned groups retire. A forced retirement
produces HOLD. PipeWire 1.6.9 `pw-cat` returns 1 without a playback drain.
The verifier accepts this exit only for an endpoint it observed alive
and deliberately stopped after collecting the transfer. [PipeWire 1.6.9 source](https://raw.githubusercontent.com/PipeWire/pipewire/refs/tags/1.6.9/src/tools/pw-cat.c#L2506-L2511)

## Installed two-service entry and independent readback

`service_guest.py` and the supplied systemd unit belong on the independently
selected **disposable candidate clone**. Stage the guest entry under
`/usr/local/libexec/asahi629-desktop-services.py`, and enable
`asahi629-glib-desktop-services.service` on that clone only. This unit runs
in a dedicated cgroup and requires a separate boot selector,
`cachy_asahi_glib_desktop_services=<service.binding.json SHA-256>`.
Append it to the exact predecessor selection's kernel line. Both old
collector selections remain on that command line.

The owner presents the candidate clone as `vda`, an ext4 input disk as
read-only `vdb` (16 MiB), and a fresh ext4 result disk as writable `vdc`
(64 MiB). Derive input and result UUIDs with `service_protocol.media_uuid`
and the common nonce. Use 4 KiB ext4 blocks and the owner's already qualified
ext4 feature set. Do not copy the host-mode capsule directly onto an exposed
guest filesystem. Build its guest image with UID/GID 0 and a 0755 root and
directory tree so UID 65534 can read the immutable sources. Include the
old guest input tree, the predecessor `service-selection.json`, the new
`service.binding.json`, and the pinned `service_protocol.py` under the
selected integration source path.

After binding both media, the entry checks all three units are masked and
inactive. It checks the live 629-row and 362-entry snapshots, runs
NetworkManager via private mount/network namespaces and PipeWire via
`setpriv`, and exports the two result records and final snapshots.
The nonce-bound UART marker follows fsync, both unmounts, and an empty
collector cgroup census. The unit bounds its lifetime and stops the
cgroup on failure. On success the guest requests a normal shutdown.

`service_readback.py` reopens the retired result ext4 and runs the pinned
serial-lane raw reader on the stopped **desktop clone** in candidate
mode. Supply the coordinator-selected guest binding and owner digest,
the exact UART/QMP files, the independent pre-launch clone receipt, and
the selected raw-ext4 reader source. The owner record fields are shown
in [the refusal controls](test_service_handoff.py). The join requires
both separately observed outer absences, a matching UART manifest and
one guest-originated shutdown, and revalidates both collector receipts.
It checks the frozen A path by stat only. A two-service PASS leaves
vendor TIFF and Hyprland/portal qualification open.

## Guarded host owner

`service_host.py verify` replays an unissued host packet with the
externally selected packet SHA-256. It reads pinned small files and the
selected R132 kernel and checks the frozen A path by stat. The live
`run` entry additionally needs a current coordinator-issued
`ROOT_ASAHI629_GLIB_DESKTOP_SLOT_V1` authority and its independently
selected SHA-256. The authority binds the exact packet, nonce and host
boot. Verify does not contact Docker or create run output.

The owner takes a dedicated user scope, checks the exclusive quiet
window, and uses the retained cap-zero rootless image with 4 CPUs,
6 GiB of memory, zero swap and a 256-process limit. It reuses the
previously verified admission and pressure guards. The actor uses a
same-filesystem reflink with no copy fallback, independently verifies
the exact clone before provisioning the bootstrap files, and builds the
selected 16 MiB and 64 MiB ext4 media. It verifies the resulting inode
sets, filenames, UUIDs and input content before launching paused QEMU.
The reverse MMIO declaration order puts the root at `vda`, inputs at
`vdb` and result at `vdc`.

The owner peer-checks both private QEMU sockets and captures the UART
and QMP streams. A success requires an exact boot marker, natural guest
shutdown, successful bounded child retirement, measured capacity, and
two external scope, Docker and QEMU absences. The outer owner checks
the stopped receipt files and writes the independently selected
`owner.json` for `service_readback.py`. Keep the coordinator slot until
that separate stopped root readback completes.

### December 2 service replay

The independently read stopped AArch64 guest passed NetworkManager
`1.58.1-1` private D-Bus and loopback checks and the PipeWire
`1:1.6.9-1` and WirePlumber `0.5.18-1` 256-frame PCM round trip with
GLib `2.90.1-1`. The stopped inventory matched all 629 package rows and
362 protected entries. The dedicated guest powered off naturally and the
outer owner verified scope, container and QEMU absence twice.

Collector revision `d7079735b78fe4f7b7e9cd0e5919a99c29480bd1` handles
scalar D-Bus property replies and allows PipeWire to allocate its
shared-memory files under a 1 MiB ceiling. The independent stopped receipt
SHA-256 is `b027202de7eb1af711fd243838c19447445b3bda67b38708ce04266ed8d859e2`.
The candidate vendor TIFF/GTK and Hyprland portal checks, composition
approval and physical M2 validation remain open.

## Offline use

Supply the packet's reproduced `candidate.lock`, the exact December 1
coordinator stopped receipt and a fresh caller-owned fixture directory.

```sh
python3 -I -B checkpoint.py --candidate-lock "$candidate" reference "$dec01"
python3 -I -B checkpoint.py --candidate-lock "$candidate" tiff-fixture "$nonce" "$fixtures"
python3 -I -B checkpoint.py --candidate-lock "$candidate" pipewire-fixture "$nonce" "$fixtures"
python3 -I -B checkpoint.py --candidate-lock "$candidate" verify "$bundle" --manifest-sha256 "$stopped_manifest_sha"
python3 -B -m unittest discover -s . -p test_checkpoint.py -v
```

The reference command verifies the pinned December 1 receipt and reproduces the
19-row SDK/session comparison. Both fixture commands require the real candidate
lock and a 32-character lowercase hex nonce. They create a new file exclusively.

The verifier consumes a bundle created by an independent stopped reader. That
reader must join the owned QEMU/actor terminal observations and stopped disk
to the selected source revision and sealed root, validate the live collectors'
raw outputs and export a digest through the coordinator's evidence channel.
The verifier checks the exported bundle against that externally supplied digest.
It has no QEMU, mount, ALPM transaction, ext4 reader or run authority.

- `matrix.json` carries kind `ASAHI629_GLIB_DESKTOP_STOPPED_V1`, the actual
  `run` (nonce, kernel boot ID, machine, page size, integration source SHA and
  sealed candidate root SHA), the natural terminal exit, two independently
  observed outer absences, the 362 protected entries and a filename-to-pin map.
- `before.lock` and `after.lock` come from the live package queries.
  `stopped.lock` comes from the stopped disk. All three must match the pinned
  lock byte for byte. `before-platform.json` and `stopped-platform.json`
  contain the canonical protected filesystem inventory at those boundaries.
- `networkmanager.json`, `pipewire.json`, `tiffgt.json` and `portal.json`
  carry the identical `run`, candidate `lock` pin and a per-probe status.
  The checker validates concrete operation and lifetime evidence in each.
  [Test fixtures](test_checkpoint.py) show the normalized export shapes.
  Retain original command outputs, graph and display observations, and actual
  guest transcripts for independent review.

The source controls exercise refusal of other boots, the old GLib or project
Qt checkpoint, incorrect bytes, missing active graph and frame observations,
changed Documents mount and incomplete retirement. A future joined PASS covers
candidate software in offline AArch64 emulation with 16 KiB pages. It leaves
physical `apple,j413` and `apple,j415`, Apple boot, hardware networking and
audio, serial inverse, project Qt ScreenCast, and final approval to their
respective gates. The coordinator verifies both serial recovery lifetimes
and reserves a fresh guest slot before candidate desktop execution.
