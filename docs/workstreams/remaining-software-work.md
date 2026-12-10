# Remaining software work

Reviewed December 10, 2026 against `main` at `a22f7cbcd46afb0512eec4eb24c635947eb89306`.
Use this list to plan work for the existing-Asahi overlay and the full port.
The [November 27 audit](remaining-development-audit-20261127.md) preserves
the earlier evidence and decisions.

## Next engineering work

### Make native Wayland and ScreenCast work in the same session

- **Open.** On Asahi629 with GLib `2.90.1-1` and vendor Qt `6.12.0-3`,
  the isolated ScreenCast run passed with live Documents, the real Qt picker,
  a 1280 × 800 PipeWire frame and explicit session closure. Adding a native
  Wayland window produced a compositor frame, then the picker stayed alive
  without registering with AT-SPI. In a separate native-only run, a flushed
  `wl_display.sync` request received no callback by the six-second deadline.
- **Next.** The bounded wait passed private Wayland protocol controls in both
  profiles. The retained candidate matched its full SHA-256 after a host
  remount. Once the owner resource floor and fresh TEST transport are
  satisfied, verify the native round trip, then trace AT-SPI picker
  registration with the same client mapped in the combined run.
- **Done when** one ordinary-user session records the native frame, picker
  selection, complete PipeWire frame, explicit portal closure and a native
  Wayland round trip after closure. Independent stopped readback must verify
  Documents continuity, 629 package rows, 362 protected entries and retirement.
  [Portal lane](../../scripts/integration/asahi629_glib_portal/README.md)
  · [Candidate composition evidence](supported-composition-maintenance.md#december-2-retained-candidate-runtime)

### Qualify First Login UI 0.2.0-3 on native ARM64

- **Waiting on runner and input access.** The exact recipe, 629-package base,
  632-package build profile and 636-package graphical profile are pinned. The
  December 2 intake verified public routes for 619 base package/signature pairs
  and all 13 staging items. The other ten exact vendor pairs are held locally.
  The December 3 staged desktop-entry rehearsal passed on x86_64. Native
  reproducibility, the native desktop journey and signed lifecycle remain open.
- **Next.** The hosted ARM64 probe passed ordinary-user namespace creation
  on the host and recorded an explicit refusal inside default Docker. Provide
  a compliant native executor and read-only access to the ten retained pairs.
  The standalone graphical journey also needs an independently approved
  immutable 636-package root and the exact UI archive. Native builds and the
  signed ALPM lifecycle require their own runs.
- **Done when** independent readback verifies byte-identical builds and their
  complete checks. Record the signed UI package lifecycle and a separate
  ordinary-user journey launched from the installed desktop entry, covering
  activation, removal, recovery and preservation of user edits.
  [Native provisioning](../../scripts/ci/first-login-ui03-native/README.md)
  · [Desktop-entry driver](../../scripts/integration/first_login_desktop_entry/README.md)

### Complete the installed Asahi629 updater and recovery exercise

- **Open.** An emulated ARM64/16 KiB run passed the installed updater forward
  and a separate signed Pacman payload inverse, restoring the exact 633 package
  rows and 362 protected paths. The installed recovery companion passed its
  database-only inverse and a separate post-commit interruption test. The
  scoped V3 source verifies actual NetworkManager, Perl and Python files,
  journals its signed payload inverse under one ALPM lock, and independently
  reads back the stopped root.
- **Next.** Use a fresh guarded ARM64/16 KiB run with the corrected checkpoint,
  signed update and recovery repositories, and exact updater-equipped lock.
  Qualify the V3 inverse with natural retirement. A separately versioned
  installed companion, interrupted payload recovery, and a post-recovery
  boot and session need their own receipts.
- **Done when** stopped readback independently verifies the installed results
  against the package, journal and protected-path expectations, and the
  recovered system boots and reaches the expected ordinary-user session.
  [Updater preflight and attempts](../../scripts/update/ASAHI629_PREFLIGHT.md)

### Select and qualify the supported composition

- **Choose the GLib, Qt and TIFF providers.** The GLib `2.90.1-1` candidate
  passed scoped serial rollback and separate service, GTK, vendor `tiffgt` and
  isolated ScreenCast checks. The signed JBIG/TIFF swap and restoration passed
  with a temporary compatible GLib. Resolve the combined-session work above
  and qualify the viewer-enabled project TIFF `4.7.2-1.3` source successor
  on AArch64 through a signed swap and inverse. Review the selected Qt
  archive and its exact replacement and rollback set. Verify that the recovery
  console still works when the inverse restores the original GTK/GIO mismatch.
  [Composition and GLib evidence](supported-composition-maintenance.md)
  · [JBIG/TIFF lifecycle](../../scripts/integration/jbig_tiff_asahi629/README.md#november-28-verified-lifecycle)
- **Resolve exact source and distribution gaps.** Recover the final ALARM
  AArch64 recipes for Perl `5.42.3-1` and Python `3.14.8-1` and match their
  hashes to the signed `.BUILDINFO`, or select and qualify separately sourced
  replacements. Finish source and license review for the chosen inventory,
  including inherited packages and the vendor-delivery decision for Widevine.
  If selecting project FDK, complete the corresponding source delivery and
  rights review, refresh its TEST signature, and check the PipeWire codec and
  provider lifecycle on the selected Asahi set.
  [Source and composition decisions](supported-composition-maintenance.md)
  · [Maintenance source audit](supported-composition-update-sources.md)
- **Done when** there is an approved lock with explicit provider bindings,
  exact source and recovery inputs, and signed install, maintenance and inverse
  receipts for that selection. The current Asahi629 proposal is unapproved.
  [Supported-composition workstream](supported-composition.md)

## Stable overlay and full-port software

- **Stable overlay.** Freeze the release source, package hashes, dependency and
  recovery locks. The four Preview shell archives have recorded native build
  pairs. Assemble the exact raw records for the approved release scope and
  finish distribution review. Rehearse the
  project-signed immutable HTTPS generation with a fresh recipient, including
  trust enrollment, previous-generation recovery and withdrawal. Production
  promotion also requires named signing custodians, exercised offline key
  recovery and revocation, an approved origin and authenticated trust channel,
  and release-bound physical receipts for J413 and J415.
  [Production handoff](../release/production-handoff.md)
  · [Stable gate](../release/interface.md#stable-gate-envelope-version-1)
- **Full ARM port.** Complete the maintained signed ARM package closure and
  rebuild pipeline, the applicable CachyOS tools and desktop defaults, and
  the maintained Asahi boot, kernel, graphics, audio and firmware set. Wire the
  fresh installation path through first usable login, signed updates and
  managed recovery. Qualify one integrated release and a subsequent stable
  release. Physical boot, recovery, graphics and power/performance measurement
  have their own exact-machine evidence gates.
  [Full-port coverage](full-port-release-coverage.md)
  · [Roadmap](../roadmap.md#full-arm-port-m5m9)

The baseline already includes the Qt 6.12.0-4 replacement and vendor-restoration
ScreenCast runs, the December 2 GLib single-feature checks and the hosted
composed repository restage and publication rehearsal. Reuse those receipts
for their recorded inputs and scope.
[Qt and portal validation](../validation/asahi629-documents-screencast-20261201.md)
· [Hosted TEST workflow](https://github.com/Gabriel-Kahen/cachy-asahi/actions/runs/46234429934)
