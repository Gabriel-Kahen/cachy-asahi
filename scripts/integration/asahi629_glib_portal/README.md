# Candidate GLib Wayland and ScreenCast qualification

This integration target selects the stopped A candidate with GLib `2.90.1-1`,
vendor Qt `6.12.0-3` and the exact 629-package and 362-entry platform locks.
QEMU boots the pinned FUSE-enabled AArch64 16 KiB Image with a separate read-only
control root. The session uses a disposable writable reflink of the candidate
as its chroot. It shares one private Documents service and mount with the
ordinary-user Hyprland, AT-SPI, PipeWire and portal session.

The source projector binds the frozen AT-SPI, subreaper, picker and ScreenCast
sources to the candidate SDK. It compiles all four witnesses against the
installed candidate packages. The native Wayland witness checks the compositor
socket peer, acknowledges an xdg-shell configure, commits a named SHM surface,
and requires `wl_surface.enter` and `wl_surface.frame` on the unique `Virtual-1`
output in current 1280×800 mode. The same live client requires a Wayland
round trip after portal session closure. Any leave or change in the output,
socket peer or client invalidates the two-transcript version 2 receipt. The existing
ScreenCast witness independently verifies CreateSession, SelectSources, Start,
a complete 1280×800 PipeWire frame and session closure.

The UART includes nonce-bound startup diagnostics with the backend and
frontend bus-owner queries, owned process exits, the native frame marker,
and portal process log tails. The record gives each stream's byte length
and retained offset with its unmodified bytes encoded in base64. Readiness
windows and receipt acceptance are unchanged by diagnostic collection.
The parent drains these streams into fixed-size buffers. The compositor,
portal and picker inherit the normal guest file limits for Wayland SHM.
The services acquire their names and expose the frontend ScreenCast interface
before the native witness maps. The UART also retains one bounded backend
`Properties.GetAll` probe before and after that mapping for startup diagnosis.

## Prepare and check the owner

Run from the selected source tree. Each path selects an existing reviewed input.
The service run supplies the package and platform locks and independently
stopped service evidence. The Preview directory supplies only two signed vendor
archives for the control interpreter. The guest uses its selected installed
candidate packages for the actual session.

```sh
lane=scripts/integration/asahi629_glib_portal
python3 -I -B "$lane/selection.py" \
  --root "$sealed_candidate" --observation "$candidate_observation" \
  --control "$cold_control_raw" --kernel "$fuse_image" --config "$fuse_config" \
  --device-help "$reviewed_qemu_device_help" --documents "$documents_stopped_pass" \
  --service "$stopped_service_directory" --preview "$verified_preview_directory" \
  --output "$stage"

python3 -I -B "$lane/owner.py" stage-owner --staged "$stage" \
  --preparation-sha256 "$preparation_sha" --donor "$stopped_screencast_owner_source"
python3 -I -B "$lane/owner.py" check-cold --staged "$stage" \
  --preparation-sha256 "$preparation_sha" --donor "$stopped_screencast_owner_source"
```

`check-cold` validates the owner arguments, input roles, the complete QEMU
vector and the independently retained cold control image bytes without starting
the container. When the coordinator selects the local actor
slot, `owner.py cold` assembles and retires the media without booting a guest.
Use the staged `cold-binding.UNISSUED.json` and its digest with
`--binding` and `--binding-sha256`, and supply a fresh `--output` directory.
The 6 GiB rootless container has zero swap, no devices or network, and no
capabilities. Its only writable bind mount is the run output. QEMU, when
authorized, selects 3 GiB of guest memory and uses cache-none scratch I/O.

### Re-attest the retained disk after a remount

The historical observation binds a specific device and inode. If the
filesystem is remounted with a different device number, first re-attest
the unchanged read-only inode against the whole-file SHA-256 in that
observation. This is a cache-discarding read of the complete 16 GiB
candidate and requires a separate local read slot.

```sh
python3 -I -B "$lane/rebind.py" --root "$candidate" \
  --observation "$historical_observation" --receipt "$rebind"
```

Keep the historical observation and obtain independent review of the new
receipt and its SHA-256. Pass both `--candidate-rebind "$rebind"` and
`--candidate-rebind-sha256 "$approved_rebind_sha"` to the fresh
`selection.py` invocation. The preparation binds the historical evidence
and the exact re-attestation. It also checks the current device, inode,
size, link count, read-only mode, and modification and change times.
The actor still hashes the exact disposable clone before QEMU. Live
requires its own authority.

## Run and verify

`owner.py live` requires the same preparation and donor, the separately issued
coordinator binding, its digest and a fresh run directory. The grant schema has
`kind` set to `ASAHI629_CANDIDATE_GLIB_PORTAL_OWNER_GRANT_V1`, `issuer` set to
`Root`, `phase` set to `live`, the selection nonce, the preparation byte/digest
pair, `qemu_sha256`, and integer `not_before` and `not_after` Unix seconds.
Assemble the selected run only inside the serialized guarded slot.

After natural exit and two observations of the absent owner scope, container
and QEMU, the independent verifier opens the exact stopped result filesystem,
checks the matching UART result digest, validates both frame witnesses and
reacquires the canonical candidate state from the retained stopped reflink.

```sh
python3 -I -B "$lane/stopped.py" --staged "$stage" --run "$run" \
  --packet "$reviewed_glib_packet_directory" --receipt "$receipt" \
  --preparation-sha256 "$preparation_sha" --owner-sha256 "$owner_terminal_sha"
```

An independent PASS covers the virtual Documents, Wayland and ScreenCast
checks. Physical M2 remains `NOT RUN` and permanent composition remains
`UNAPPROVED` in the evidence envelope.

`selection.py --profile screencast-only` schedules the original three witness
roles and a distinct `PASS_STOPPED_CANDIDATE_GLIB_SCREENCAST_ONLY` receipt.
That profile checks ordinary-user portal capture, picker, closure, shared
Documents, retirement and the stopped candidate inventory. The combined
profile includes the extra independently authenticated native mapping proof.
Both preserve the first and last bounded picker readiness observation and
the original picker timeout and required accessibility states. The combined
profile waits for the after-close round trip on the existing authenticated
Wayland connection for at most six seconds. A stalled callback retains its
object ID and socket queue observations in the failure detail.

`selection.py --profile native-only` qualifies the native Virtual-1 surface
with the same candidate chroot, Wayland and DRM stack. The ordinary native
client observes enter, frame and a same-peer `OBSERVATION_SYNC` round trip.
The native client's six-second sync deadline retains its release, request,
flush and callback observations. If it holds, the client reports the exact
callback ID and the kernel send and receive queue measurements on that
connection. The compositor log tail includes Wayland server requests and
events. These diagnostics can distinguish a request left in the socket from
one that reached the server dispatcher. The verifier requires natural client and
compositor exit, two observations of absent Wayland and IPC socket paths,
and the unchanged stopped candidate.
The exact result is `PASS_STOPPED_CANDIDATE_GLIB_NATIVE_WAYLAND_ONLY`.
The separate combined coexistence check requires its own stopped receipt.

### December 3 diagnostic run

The native-only projection passed the owner replay with QEMU blocked.
The live run started the exact ARM64 guest and mounted the input and
candidate filesystems. Sustained host memory pressure stopped the owner
before the Wayland diagnostic emitted a frame or sync marker.

Independent stopped custody verified the launch arguments, actor absence
and clean empty result filesystem. The original sealed candidate retained
its identity. The interrupted scratch filesystem needs journal recovery
and is retained with the held evidence. The custody receipt SHA-256 is
`6e1ab295fbae8c815e5a865c723e2300d50936b4b0c183fa176e6b77c184789d`.
Server dispatch and callback delivery remain open.

### December 10 source validation

Both Wayland witness projections passed private socket controls with
libwayland 1.26.0 and the selected xdg-shell protocol. The previous combined
client remained blocked seven seconds after release while the server was
paused. The bounded replacement held at six seconds in both the unread
request and read-without-callback cases. The ordinary frame and callback
acceptance checks and the ScreenCast-only projection are unchanged.

The retained candidate's device changed from 44 to 41 while its inode,
size and link count still matched the historical observation. The
read-only whole-file pass matched the historical 16 GiB digest and
left the original stat identity and observation bytes unchanged.
Additional controls rejected changed file bytes and timestamps, a wrong
inode and an unapproved receipt. Fresh staging requires reviewed TEST
media, a fresh nonce and the normal guarded slot with at least 23 GiB
free. Native guest sync and combined picker registration remain open.
