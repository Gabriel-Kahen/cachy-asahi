# Private M2 Air Preview 1 shell trial receipt

Copy this into the trial evidence directory for one physical unit. Complete
each row with the observed result, exit status, and private evidence filename.
Preserve failures and their diagnostics. Use a new receipt for another Air.

- Date/time and operator pseudonym
- Independent reviewer and review date
- Opaque unit pseudonym, Air size, expected and observed device-tree ID
- Asahi distribution and release, kernel, page size, and boot/mount facts
- Operator source revision, public tag commit and verified kit or download digest
- Backup identifier and location, restore verification, known-good boot/console path
- Effective local package signature policy and four package SHA-256 values
- Pacman log excerpt for the trial window and evidence file SHA-256 manifest

| Observation | Result | Evidence |
| --- | --- | --- |
| Prerequisites and exact install plan | NOT RUN | `before.json`, `before-check.json` |
| Install and exact inventory addition | NOT RUN | `package-install.log`, `installed.json`, `installed-check.json` |
| Shell preview, activation and preserved edits after deactivation | NOT RUN | `exercise.log` in the disposable account |
| Exact removal plan | NOT RUN | `pre-remove.json`, `remove-plan.json` |
| Removal and exact original inventory restoration | NOT RUN | `package-remove.log`, `removed.json`, `removed-check.json` |
| Saved Fish/Zsh edits and fresh shells after removal | NOT RUN | `after-removal.log` in the disposable account |
| Normal Asahi boot, login and console after removal | NOT RUN | Before/after boot, kernel and root files, `normal-boot.log`, operator observation |
| Accelerated graphics, protected audio and repeated resume | NOT RUN | Per-model follow-up on the reviewed platform version set |
| Signed update and actual boot/session recovery | NOT RUN | Per-model follow-up under the exact-machine recovery procedure |

Record missing prerequisites or a policy hold here. Retain the available raw
capture and the reason the trial stopped. Share a sanitized record after
review. Keep host identifiers, local paths, user/session details and backup
details private.
