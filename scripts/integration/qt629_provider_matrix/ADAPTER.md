# Qt ScreenCast guest adapter

The adapter runs inside the existing Qt parity transaction. It selects a
fresh FUSE supervisor after each commit and observed inventory, with the
original Asahi629 GLib 2.88.3-1 inventory. Boot and Documents still use the
guest nonce. The picker request, frame and ScreenCast receipt use the
derived nonce for that phase. The original vendor scope and receipt kind
remain available to the historical reader.

The two supervisors share the existing guest deadline and each uses the
existing ScreenCast timeout and output cap. If the bounded supervisor
exits normally and its result fails validation, the replacement probe
holds and the signed inverse can run. An unverified supervisor exit or
cleanup holds the clone for discard before any further package commit.
If retirement becomes uncertain after vendor restoration, the disposition
retains the last verified vendor inventory and the existing restored Qt
runtime report pin.

## Joined runner prerequisites

The guest adapter is ready to call from a separately reviewed TEST runner.
The stock Qt controller and the one-checkpoint FUSE actor currently select
different frozen worker, plan and result role sets. The coordinator still
needs to assemble and review their joined execution profile.

1. Stage the frozen portal worker context with the Qt after-rollback
   dispatch and retained media verification path. The worker calls
   `guest_entry.run_checkpoint(T, O, G, selected, deadline=deadline)`
   while the target API mounts and disposable trust homes remain active.
   Pass the already active guest worker deadline. The existing worker
   loaders reject mixed shapes.
2. Seal `qt_provider_screencast` as the exact return from
   `checkpoints.plan_selection(boot_nonce, CAPSULE.DOCUMENTS_STOPPED)`
   in the same plan as `qt_replacement` and its reviewed parity profile.
   Stage the normal parity and Weston source/media closure, the complete
   portal worker `SCREENCAST_CODE` closure with its frozen AT-SPI alias,
   and the pinned `guest_adapter.py` and `checkpoints.py`. The adapter
   validates the full FUSE boot markers before the Qt transaction. Keep
   the prior stopped Documents admission, FUSE successor and exact guarded
   3,072 MiB profile in the owner plan. The owner retains QEMU launch
   and authority issuance.
3. Extend PID 1 export and stopped bundle allowlists with the exact leaves
   `replacement-screencast.json` and `restoration-screencast.json`. Cap
   each at 16 KiB. A fully successful guest returns both pins in the
   `qt_checkpoint.qt_provider_screencast` mapping. A HOLD may have only
   the earlier accepted leaves. Retain the signed transaction journal and
   the existing Weston/runtime evidence.
4. Independently reopen the sealed plan, journal and raw stopped media.
   Check each evidence pin against the checkpoint owner, corresponding
   observed lock and transaction order. Validate each leaf with
   `screencast_receipt.validate(..., phase_provider=PROVIDERS[phase],
   boot_nonce=plan["nonce"])` using the phase request nonce for the receipt,
   then apply `checkpoints.attribute`. Require the existing outer process
   retirement checks. The standalone vendor stopped reader still validates
   its original one-checkpoint profile.

See [the matrix handoff](README.md) for exact retained source and trust
inputs and the coordinator's guarded admission sequence.
