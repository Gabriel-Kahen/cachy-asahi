# Documents-only guest commissioning

The commissioning entry point runs as a dedicated root process in the
nonce-selected offline AArch64 16 KiB guest. Enter after the Asahi629 rollback
inventory is verified and while the target API mounts are active. The caller
must verify the selected source files against the sealed code map on
read-only `/trial-code`. Execute the supervisor as its own process with a
60-second budget so its subreaper owns only the children of this diagnostic.

```sh
lane=/trial-code/scripts/integration/qt629_portal_fuse_probe
/usr/bin/python3 -I -B "$lane/commission.py" \
  --kind qt629-r132-documents-v1 --nonce "$guest_nonce" \
  --probe-sha256 "$reviewed_probe_sha256" --atspi-sha256 "$reviewed_atspi_sha256"
```

The source selection includes `capsule.py`, `commission.py`, `lifetime.py`,
`probe.py`, `receipt.py` and the selected AT-SPI helper. The process
verifies the kernel release, boot markers, guest mount policy, FUSE device
and installed AArch64 package member bytes before granting mount authority.

The supervisor uses a new, recursively private mount namespace and keeps
`/trial-scratch` nosuid. It shadows target `/dev`, `/run` and `/tmp` with bounded
nosuid tmpfs mounts and stages an ordinary-user character node matching the
validated guest FUSE device. The only suid mount is a read-only, nodev bind
of the signed root:root mode-4755 `/usr/bin/fusermount3` member onto itself.
The bus has no activation directories. The pinned PermissionStore and the
Documents witness start with NoNewPrivs, empty capabilities and no
supplementary groups. Documents starts with the same UID/GID 65534,
NoNewPrivs clear, empty inheritable, permitted, effective and ambient sets,
and a bounding set of `CAP_SYS_ADMIN | CAP_DAC_READ_SEARCH | CAP_SETUID` for its helper.
The helper's live proc credentials and executable inode must match that
authority. The helper needs this search capability to look up the mode-0700
runtime after regaining its root fsuid. CAP_SETUID is required to restore
the real UID after the pinned libfuse mtab writability check. The private
`/run` starts without a mount table update file.

The supervisor and the ordinary witness independently require the same
mount ID and device and join it to the Documents owner and startup time.
The supervisor identifies the detached helper from the guest PPID
census and pins its PID, start ticks, session, executable and mount
namespace before signalling Documents. Documents must exit on TERM with
status zero. The supervisor adopts and reaps the exact helper with exit
zero and checks its absence and the complete pre-Documents mount snapshot
twice while retaining the namespace. A forced cleanup produces a hold. The
supervisor then confirms that all four private staging mounts retired.
The result `PASS_DOCUMENTS_FUSE_COMMISSIONING` covers this lifecycle.
[Documents FUSE setup and shutdown](https://github.com/flatpak/xdg-desktop-portal/blob/1.22.1/document-portal/document-portal-fuse.c)
and [libfuse helper lifetime](https://github.com/libfuse/libfuse/blob/fuse-3.18.3/util/fusermount.c).

The dedicated guest, signed inputs and fixed argv define the scope of this
test. The service identities share UID 65534. The capability and NoNewPrivs
rules apply to their own execution.

## ScreenCast follow-up after a live Documents pass

Use a separately sealed FUSE-enabled ScreenCast selection. Keep the genuine
Documents daemon, its helper and the PermissionStore running on the same
private bus and in the same namespace through frontend startup, picker
selection, frame witness and session close. Gate frontend startup on the
positive Documents mount and owner observations and recheck them after the
session closes. The frontend and witnesses keep NoNewPrivs, empty capability
bounds and no supplementary groups. The frontend queries GetMountPoint
during initialization and can continue if the call fails.
[Frontend Documents initialization](https://github.com/flatpak/xdg-desktop-portal/blob/1.22.1/src/xdp-context.c).

Reapply the independently pinned virtio GPU and keyboard, seat and GBM
checks. Require real picker roles and initial/focused/selected observations,
one complete PipeWire frame of the selected synthetic mode, the nonce-bound
request sequence and the session-close receipt. Stop the frontend and
backend first, then prove Documents and helper retirement with the namespace
and bus still live, and finally retire the rest of the owned session.
[ScreenCast diagnostic](../qt629_portal_probe/README.md).

## Actor and stopped evidence

The portal actors select the alternate Asahi629 worker and AT-SPI helper
from `frozen/`. The source map pins both files. The actor stages their
exact bytes under the existing guest names `asahi-guest.py` and
`scripts/integration/qt629_atspi_probe/run.py`. Legacy rehearsal and
Qt replacement selectors keep their own stock worker and source pins.

`documents_actor.py` and `screencast_actor.py` take a case of `cold`,
`warm` or `live` and the SHA-256 of the mounted case binding. The host
orchestrator supplies the read-only source, preparation, input and
authority mounts and the disposable output directory. Cold and warm
replays deny the exact live QEMU command. Live entry requires a fresh
one-use authority and the existing host pressure and retirement guards.
ScreenCast also requires the exact stopped Documents PASS. The retained
TEST manifest pin identifies a specific reviewed transport. A future run
requires a current reviewed TEST transport and a separately sealed input
selection.

Run `stopped_readback.py` for Documents or `screencast_readback.py` for the
combined profile. Each takes `--live`, `--authority` and the separately
selected `--authority-sha256`, `--preparation-sha256` and
`--owner-terminal-sha256`. The reader reopens the sealed source and exact
raw result and checks the selected host runtime for retirement.
[Retained acceptance digests](../../../docs/validation/asahi629-documents-screencast-20261201.md)
