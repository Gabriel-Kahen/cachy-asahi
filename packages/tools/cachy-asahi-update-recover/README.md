# cachy-asahi-update-recover 0.1.0-1

Experimental operator companion for the exact Asahi629 maintenance inverse. It
runs from the operator environment or a private relocated package prefix. The
selected target is a separate disposable ALPM database under a private
workspace. The companion adds no package to that target's 633-row inventory.

The command uses the fixed libalpm 16 ABI supplied by pacman and isolated
GnuPG public verification. It requires Python 3.14 or later and util-linux
for the mapped namespace invocation. The command has no hooks, services,
global trust configuration or source-checkout dependency.

```sh
unshare --user --map-root-user --net -- cachy-asahi-update-recover apply-db-only \
  --workspace "$WORKSPACE" --root "$WORKSPACE/root" \
  --stage "$STAGE" --stage-sha256 "$STAGE_SHA256" --preview "$PREVIEW" \
  --protected-reference "$PROTECTED_REFERENCE" --observed-protected "$OBSERVED_PROTECTED" \
  --checkpoint "$CHECKPOINT" --checkpoint-sha256 "$CHECKPOINT_SHA256"
```

Use an owned workspace containing only the isolated target. Keep the selected
read-only inputs outside this workspace. The command accepts only
the exact signed candidate and predecessor workflow, with a current TEST
generation and a separately pinned verified checkpoint. Reports and the
durable transaction journal belong to the isolated workspace. Preserve any
interrupted journal and reconcile its recorded database state before preparing
a fresh rehearsal.

The payload includes the launcher, the local MIT source files enumerated by
runtime-pins.json, this documentation and the MIT license. The launcher runs
with isolated Python, verifies the exact private runtime directory and
checksum-pinned manifest, then loads only the fixed inverse entrypoint.
Historically shared planner helpers are delivered as pinned source. The
supported entrypoint is the installed command above. Package removal owns
only the installed files and leaves disposable operator workspaces under the
operator's control.

The source pack is rebuilt deterministically with the finite source list and
the commit selected in runtime-pins.json. Run from a copy of this recipe
directory to keep an existing revision immutable.

```sh
python3 -I -B build_runtime.py generate --recipe "$PWD" --checkout "$CHECKOUT" \
  --revision "$FULL_SELECTED_SOURCE_COMMIT"
updpkgsums
makepkg --verifysource --nosign
makepkg --cleanbuild --check --nosign
```

The recipe checks a relocated private prefix and refuses modified manifests,
source, symlinked and hardlinked runtime nodes, writable runtime directories
and foreign bytecode. A successful package build and database rehearsal
qualify only an operator tool in an isolated database. Package payload
rollback, hooks, boot and session recovery, and physical M2 validation need
separate execution.
