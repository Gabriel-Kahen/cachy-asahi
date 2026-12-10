# Native preflight recovery source registration

The canonical Source for `installer-preflight` is commit
`a113f522e6f17ac86daf82193442485e88b69316`. The archive tag retains that
commit as the direct parent of archive tip `d60a851b3548abd940c0dcbdfacf152629a6532c`.
Use the Source commit for the registered launcher. Its canonical consumer path is
`scripts/ci/development/packet.lock.json`. This directory retains a
byte-identical copy of the packet.
[Installer preflight source archive](https://github.com/Gabriel-Kahen/cachy-asahi/tree/archive/installer-preflight-source-2026-12-03)

| Item | SHA-256 |
| --- | --- |
| Registered packet | `6892cec93380a9773ecd8b4905227fa5aefb4b3796f68271025166d7a6d5d7e3` |
| Bootstrap-encoded source rows | `8cc7c63286f41b54d95472b487cd334f6c02f02769d3cd042478b4b1c8916e68` |
| Captured Session issuer | `4d14aa2dd78a793f923f77123833ea5cd06c743002d73f742e2490aedd20518b` |
| Receiver | `fe2becb4fe6c22e50903ab390db5a79aae311b7284fc71bf4b1c4b79e99824c4` |
| Tool profile | `b7fbd65e357e132949432fb00e765a05e3c76ea29a41d1df93413870d9fd1ed8` |
| Receiver runtime | `8a7cd5e73cf383b2d81ad577b8513c6fd7d49f9fd2572961c73ae9d289cab821` |
| Builder input lock | `3c16c37d1b12cc84a88572e82ab8ad59e7f3b5ed0d08f09ddf72a69f4711d650` |
| Builder inventory (341 packages) | `89bdb06fea1862b5a6e02b77a4b98f6e04755b02327d875a716bd792929f3a4f` |

The Source commit derives from `bcf0cee981ee4b7f7b082f636922c859dc7e0abc`.
Its 265-row source map changes only the Session issuer from `c380e278f` and
the bridge and two tests from `aeab1fb35`. It preserves all 159 original
source rows, 125 generated fixture rows, and 12 metadata pins. The historical
`packet-installer-preflight.lock.json` retains SHA-256 `59f4d6ec…`.

The original [trusted launcher](../../../.github/bootstrap/development-launcher.py)
selects the composition and checks the canonical packet digest. The
[bootstrap](../../../.github/bootstrap/development-bootstrap.py) checks the
Root-selected source rows and metadata against the peer selection. The
[packet verifier](../../ci/development/packet.py) checks tracked blobs and
modes at the exact Source commit. The [controller](../../ci/development/controller.py)
and [Session issuer](../../ci/development/repository_handoff.py) validate and
register the exact `native_install_preflight.run` callback. The bridge then
checks the receiver, runtime, profile, and builder pins.

## Read the archive without a checkout

If the canonical Source is in the local Git object store, run the
read-only inspector from the repository root.

```sh
python3 -I -B scripts/install/native_preflight_registration/inspect_archive.py
python3 -I -B scripts/install/native_preflight_registration/test_registration.py ArchiveAudit
```

The inspector verifies all 265 selected Git source modes and blob hashes,
the 12 metadata pins, and the canonical packet at the fixed commit.
It also accepts `--repository /absolute/bare/repository`. When the
exact annotated tag is available in that repository, add `--verify-tag`
to check its object, archive tip and exact Source parent. Git must have
the objects locally. The inspector does not fetch or run the archived
launcher. Treat its receipt as source verification for A03 and A15.

## Source registration controls

From the repository root, fetch the canonical Source into the local Git
object store before running the focused controls.

```sh
git fetch --no-tags origin a113f522e6f17ac86daf82193442485e88b69316
TMPDIR=/home/gabe/.cache python3 -B scripts/install/native_preflight_registration/test_registration.py
```

The Source commit has passed source registration checks. Hosted use still
requires a real peer Data commit, an external Root plan with CLI and Git pins,
and a workflow at the Source commit wired to the original trusted launcher.
The frozen development workflow and the separately maintained composition
have their own entry contracts. No run grant or Docker, guest, ABI, or
hardware result is established by this registration.

The full controller suite has one inherited early-entry assertion failure.
The same test fails at the frozen parent. All 25 installer-specific controller
controls pass.

## Hosted source-only check

The [workflow](../../../.github/workflows/native-preflight-source-registration.yml)
checks out the canonical Source SHA at depth one, authenticates the packet and
its 265 Git rows, and runs 11 cleanup models and 37 receiver controls on
Python 3.14. The job summary records the Source SHA, packet digest, and each
step outcome.

Run the workflow from the default branch for a manual source check. It also
checks pull requests that change the registration or its workflow. Both routes
fetch the same canonical Source by SHA. GitHub Actions needs read access to the
canonical repository.
