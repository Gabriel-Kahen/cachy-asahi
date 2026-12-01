# Asahi629 Documents portal FUSE prerequisite

The Documents-only and combined ScreenCast profiles passed independent
stopped readback in offline AArch64 QEMU with 16 KiB pages. The combined
run used vendor Qt 6.12.0-3 and kept the same live Documents mount through
the ScreenCast session close.
[Dated validation and checkpoint matrix](../../../docs/validation/asahi629-documents-screencast-20261201.md)

The stock R132 kernel disables `CONFIG_FUSE_FS`. These profiles select the
pinned FUSE-enabled successor, the `cachy_asahi_qt629_fuse_probe=1` boot
marker and the trial nonce.
[Commissioning handoff and stopped readback](COMMISSIONING.md)

Run `device` as guest root before handing any device to the target. It joins
the kernel's FUSE registration, both sysfs links, and the canonical
`/dev/fuse` character node on devtmpfs. It opens and closes the node without
an ioctl or mount.

```sh
python3 -I -B probe.py --nonce "$guest_nonce" device
```

The commissioning supervisor starts the genuine selected ALARM
`/usr/lib/xdg-document-portal` as a directly owned process with its own session
and process group. Use the same private bus, mount namespace and ordinary
UID/GID as the ScreenCast probe. After the service starts, run this inside
the target as UID/GID 65534 with the existing empty capability bounds and
`NoNewPrivs`. All three PIDs must be visible in the target's procfs.

```sh
python3 -I -B probe.py --nonce "$guest_nonce" documents \
  --runtime "$private_runtime" --bus-pid "$bus_pid" \
  --documents-pid "$documents_pid" --supervisor-pid "$supervisor_pid"
```

The observer binds the running executable to exact `xdg-desktop-portal
1.22.1-2` archive member bytes. It obtains `GetMountPoint` from the expected
unique bus owner without activation and matches the exact private
`$XDG_RUNTIME_DIR/doc` path against an ordinary-user `fuse.portal` mount.
It rechecks the process lifetime, bus socket, name owner and mount
before emitting `PASS_DOCUMENTS_FUSE_READINESS_ONLY`.
[Documents method contract](https://github.com/flatpak/xdg-desktop-portal/blob/1.22.1/data/org.freedesktop.portal.Documents.xml#L49-L60)
· [FUSE mount options](https://github.com/flatpak/xdg-desktop-portal/blob/1.22.1/document-portal/document-portal-fuse.c#L3309-L3316)

The target and ordinary witness retain their existing restrictions. The
Documents-only commissioning path gives the signed
`fusermount3` member its own read-only file mount inside a recursively private
guest mount namespace. It retains `nosuid` on the surrounding target. An
owned subreaper binds the actual helper PID and start time because
libfuse calls `setsid()` for the auto-unmount helper. The stopped observer
verifies helper retirement and the mount's absence twice while the
namespace is still present. A readiness receipt records retirement and
ScreenCast as `NOT RUN`.
[Helper detachment](https://github.com/libfuse/libfuse/blob/fuse-3.18.3/util/fusermount.c#L1668-L1677)

The tests cover refusal and readiness with synthetic inputs and exercise
pidfd adoption and reaping with an ordinary detached child on Linux.
Physical M2 remains `NOT RUN`.

## November 29 FUSE-enabled reference build

The isolated x86_64 cross-build used LLVM 22.1.8 and the retained
`asahi-7.1.13-3` source archive. The source was rechecked against its original
SHA-256. The successor config enables built-in `CONFIG_FUSE_FS` and changes
the local kernel version. CUSE, virtio-fs and FUSE passthrough are disabled.
The existing 16 KiB, RTC and virtio device settings match the baseline.

Host-wide pressure stopped two compile attempts. The successful incremental
resume used a read-only source tree verified against 93,960 archive file and
symlink entries and a 4 GiB container with zero swap. `make olddefconfig`
reproduced the approved config and `make -j2 Image` completed. The isolated
actor retired with exit 0. Independent header readback verified ARM64 and
16 KiB pages.

| Retained evidence | SHA-256 |
| --- | --- |
| Kernel source archive | `874ef68d04ac8c831b90bb01a387cfabb58fceb60842c49a0d0e58bcd6c146ad` |
| Reviewed config | `b992c3c0162c48ddc3c0a3decc39118c1ec682e7b058070743b6eec6ee4a2e71` |
| 9,086,984-byte Image | `66593be99f44e4059ab15d776703d20cce2ba56714bc07cb35724f85e3a6a63f` |
