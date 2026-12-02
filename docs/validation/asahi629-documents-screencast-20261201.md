# Asahi629 Documents and ScreenCast validation

The November 29, 2026 Documents run and the December 1, 2026 ScreenCast
run passed independent stopped readback in offline QEMU TCG on AArch64
with 16 KiB pages. Both booted the FUSE-enabled
`7.1.13-generic16k-managed-gui-rtc-uiseat-fuse1` successor and ran the
Asahi629 rehearsal with TEST-signed Preview inputs and 3,072 MiB of guest RAM.

## Checkpoints

| Checkpoint | Documents | Full Hyprland ScreenCast |
| --- | --- | --- |
| November 29 Documents commissioning | **PASS**. The genuine Documents service returned a private `fuse.portal` mount and the owned helper retired. | **NOT RUN**. Documents-only guest. |
| December 1 vendor-current Asahi629 with ALARM `qt6-base 6.12.0-3` | **PASS**. The same Documents daemon and mount were observed before the request and after session closure. | **PASS**. Real picker selection and one complete 1280 × 800 PipeWire frame from synthetic output `Virtual-1`, followed by explicit session closure. |
| December 2 project Qtbase replacement `6.12.0-4` | **PASS**. The same private Documents mount stayed live through closure. | **PASS**. Picker selection, a 1280 × 800 PipeWire frame and explicit session closure. |
| December 2 restored ALARM `qt6-base 6.12.0-3` | **PASS**. The same private Documents mount stayed live through closure. | **PASS**. A second picker session captured a 1280 × 800 PipeWire frame and closed. |
| Physical M2 MacBook Air | **NOT RUN**. | **NOT RUN**. |

The December 1 checkpoint used the retained Asahi629 rollback inventory
with vendor Qt throughout. The provider replacement and restoration trials
have their own lifecycle and runtime evidence.
[Qtbase parity trial](../../scripts/integration/qt612_r132_replacement/PARITY-TRIAL.md)

## December 2 provider replacement and restoration

The corrected offline AArch64 guest ran both ScreenCast phases on a
3,072 MiB QEMU TCG guest with 16 KiB pages. The observed command matched
both denied-launch rehearsals. Independent stopped readback verified
the picker, frame and session closure at each phase, the exact 629-row
vendor inventory after rollback, and all 362 protected paths. QEMU
powered off naturally and two independent checks found no QEMU,
container or scope. The actor peaked at 4,433,797,120 bytes with zero
swap and no OOM events.

| Evidence | SHA-256 |
| --- | --- |
| Independent stopped matrix | `dbee65254d4d16835bf3fb57b3d81a9918a035e7461d3b532f4b0d366e8e50a3` |
| Project Qt captured frame | `e621cc1f950cf0ebfc253d85a282eb2ebccf660c138f8a3d3bb6a5d23813c474` |
| Restored vendor Qt captured frame | `c77214c75b6a83579a272b15a6babd96aa8f07c51594cba10c6a406ae2226fef` |
| Restored package inventory | `f335e8430a1d6f8463e95e16524cf78fc224c24fb31cf8717723370490bae9fa` |

## Observations

The Documents daemon and its adopted `fusermount3` helper exited zero in
both runs. The guest checked mount absence twice and retired private
staging. In the combined run, the ordinary-user witness matched the
Documents process lifetime, D-Bus owner, mount namespace and mount identity
across ScreenCast. The real picker was inspected unfocused, focused,
re-inspected and used to select `Virtual-1`. The frame witness matched
`CreateSession`, `SelectSources` and `Start` to one caller and recorded
session closure after reading the complete frame. The seat and owned
ScreenCast process groups retired.

Both independent readers matched the selected QEMU command to the
observed launch, the guest receipt to the UART digest, and the raw stopped
result to **629 restored package rows** and **362 protected paths**. QEMU
exited zero naturally, its process group was observed empty twice, and
two independent host checks confirmed scope, container and QEMU
retirement. The ScreenCast plan bound the exact stopped Documents receipt
before entry.

## Retained evidence digests

These SHA-256 values identify the original retained evidence bytes.

| Evidence | Documents, November 29 | ScreenCast, December 1 |
| --- | --- | --- |
| Sealed guest plan | `fa85dd409a3547a01fee99ccb50eb5f7c1f242e4da56a284f95f28588c163894` | `526e5c399e7829bde8b8ea634e588c853c10114cbf62392facaa458c6084b7da` |
| Guest portal receipt | `19d2c179ba8888e5ac8647abee106ca938173297b4dd197db0ecef2d62176dd7` | `9e864644ac649db929d1221a94df49e23f4b90012aa1fc310a8b44e2b070f887` |
| Independent stopped PASS | `0d2063fec4d9c8a3632d4cd956ef2b3a076e9dcbd894b1ad2bb67d9d44cc55f5` | `70adde5ade56d7161c32a18127dcfd85008f11c87c2073332b9d2063148b26c9` |
| Captured frame | — | `c59f80a097491e3f939fe668ef1a19bf606964ec39bc359ff2709324d3adf184` |
| Restored package inventory | `f335e8430a1d6f8463e95e16524cf78fc224c24fb31cf8717723370490bae9fa` | Same |
| Protected platform snapshot | `b4d84a4eacba5e57264bdaca91b68034e87cbd4d997975c55e1f2da3688218a7` | Same |

The shared successor Image SHA-256 is
`66593be99f44e4059ab15d776703d20cce2ba56714bc07cb35724f85e3a6a63f`.
The matching config SHA-256 is
`b992c3c0162c48ddc3c0a3decc39118c1ec682e7b058070743b6eec6ee4a2e71`.
[Documents commissioning and ScreenCast source](../../scripts/integration/qt629_portal_fuse_probe/README.md)
