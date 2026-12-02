# First M2 Air shell overlay trial

Use the first available eligible physical M2 Air with an existing, working
Asahi Arch Linux ARM installation, AArch64 and 16 KiB pages. The trial covers
the four unsigned shell packages from [Overlay Preview 1](../overlay-preview-1.md),
one ordinary user's configuration lifecycle, and an optional normal boot after
removal.

| Air | Set `model_id` | Model record |
| --- | --- | --- |
| 13-inch M2 (2022), Mac14,2 / J413AP | `apple,j413` | [13-inch record](../../validation/m2-air-13.md) |
| 15-inch M2 (2023), Mac14,15 / J415AP | `apple,j415` | [15-inch record](../../validation/m2-air-15.md) |

Use a new private evidence directory and a distinct opaque unit pseudonym for
each Air. Record the date, operator, unit, expected model, existing Asahi
installation, verified backup location and restore procedure, and how to
reach the known-good Asahi boot or console. Confirm the backup and access
before changing packages. Pause other package transactions. Arrange a
separate disposable ordinary account, with unused Fish and Zsh config paths,
before capturing the package baseline.

## Verify the starting point

Work from a reviewed operator checkout or verified offline kit. The public
tag for the package and checksum bytes is
`565e10bfe7ef00b0528881dfba08e0f0fe50721c`. The operator tooling has its own
revision. Set `expected_revision` to the reviewed operator commit from the
coordinator and compare it before running any stage. Use Bash from the
operator source root. Set `operator` and `model_id` as above.

Fish, Zsh, coreutils, diffutils (`cmp`), GnuPG, pacman/pacman-conf, Python
3.11 or newer and util-linux (`findmnt`) must already be available.
The retained Minimal image lacked Fish and Zsh. If a prerequisite is missing,
record a preflight hold. Resume after the base owner prepares the normal,
reviewed Asahi base and start with a fresh baseline.

```bash
umask 077
set -o pipefail
test -n "$operator" &&
case "$model_id" in apple,j413|apple,j415) true ;; *) false ;; esac &&
source_revision=$(
  if [[ -f OPERATOR_SOURCE_REVISION ]]; then
    cat OPERATOR_SOURCE_REVISION
  elif command -v git >/dev/null; then
    git rev-parse HEAD
  elif [[ -f .git/HEAD ]]; then
    cat .git/HEAD
  else
    exit 2
  fi
) &&
[[ $source_revision =~ ^[0-9a-f]{40}$ && $source_revision == "$expected_revision" ]] &&
trial=$(mktemp -d "$(cd "$HOME" && pwd -P)/cachy-asahi-shell-trial.XXXXXXXX") &&
printf '%s\n' "$source_revision" > "$trial/source-revision" &&
printf '%s\n' "$trial"
```

Set `packet` to the absolute path of
`cachy-asahi-shell-overlay-candidate-20261129.tar.gz` from the verified kit.
Continue only after the archive and member checks succeed.

```bash
printf '%s  %s\n' 00ee5b5fb595ac052a24689a317f518d29e035db2fa460d607febf6f18778a97 "$packet" |
  sha256sum --strict --check - &&
tar -xzf "$packet" -C "$trial" &&
kit="$trial/cachy-asahi-shell-overlay-candidate" &&
(cd "$kit" && sha256sum --strict --check SHA256SUMS) &&
pkgdir="$kit/packages"
```

Alternatively, use the [verified public downloads](../overlay-preview-1.md#download-and-verify)
and set `pkgdir` to the absolute download directory. At preflight the checker
verifies all four exact package hashes again and requires an effective
optional local signature policy. If the system requires signatures, record a
hold and ask the coordinator for a separately authenticated signed handoff and
reviewed signed procedure. Keep the installed pacman policy and trust intact.
[Signing handoff](../production-handoff.md)

## Capture, review and install

Run the following from the same ordinary operator shell. A failed command
holds the trial. Preserve diagnostics, the current state, and the recovery
access. Use fresh output names for a supervised retry.

```bash
capture() {
  python3 -I -B scripts/hardware/preview_shell_trial.py --phase capture \
    --operator "$operator" --output "$trial/$1.json"
}
check() {
  python3 -I -B scripts/hardware/preview_shell_trial.py --model-id "$model_id" "$@"
}
cat /proc/sys/kernel/random/boot_id > "$trial/boot-before" &&
uname -r > "$trial/kernel-before" &&
findmnt -rn -o SOURCE,FSTYPE --target / > "$trial/root-before" &&
capture before &&
check --phase before --baseline "$trial/before.json" \
  --packages "$pkgdir" --output "$trial/before-check.json" &&
cat "$trial/before-check.json"
```

Review the receipt and the interactive pacman summary. Each must list exactly
First Login `0.1.0-3`, Fish config `0.1.0-2`, Setup `0.3.0-1` and Zsh
config `0.1.0-1`. Record the package transcript while keeping stdin attached
to the terminal. Decline confirmation if pacman shows an unexpected prompt,
dependency or package. If an unexpected hook appears after confirmation,
let pacman finish, retain the transcript and hold before the shell exercise.

```bash
archives=(
  "$pkgdir/cachy-asahi-first-login-0.1.0-3-any.pkg.tar.xz"
  "$pkgdir/cachy-asahi-fish-config-0.1.0-2-any.pkg.tar.xz"
  "$pkgdir/cachy-asahi-setup-0.3.0-1-any.pkg.tar.xz"
  "$pkgdir/cachy-asahi-zsh-config-0.1.0-1-any.pkg.tar.xz"
)
test -t 0 && test ! -e "$trial/package-install.log" &&
(sudo /usr/bin/pacman -U -- "${archives[@]}" 2>&1 | tee "$trial/package-install.log") &&
capture installed &&
check --phase installed --baseline "$trial/installed.json" --before "$trial/before.json" \
  --output "$trial/installed-check.json"
```

## Exercise the disposable account

From the separate disposable user's Bash session, set `disposable_user` to
the account selected for this trial. Run the tool from the verified kit or
checkout available to that account. Set `user_check` to its absolute path
ending in `scripts/hardware/preview_shell_user.sh`. If the operator's checkout
is private, use an independently checksum-verified copy of the script in the
disposable account. Keep the two evidence directories private.

```bash
umask 077
set -o pipefail
shell_logs=$(mktemp -d "$(cd "$HOME" && pwd -P)/cachy-asahi-shell-logs.XXXXXXXX") &&
printf '%s\n' "$shell_logs" &&
bash "$user_check" exercise "$disposable_user" 2>&1 | tee "$shell_logs/exercise.log"
```

This records inspection, a dry-run that preserves both original files,
activation, fresh Fish and Zsh startup, and deactivation preserving later
user edits. If the exercise fails, retain the packages, files and Setup
journal. Follow the exact printed commands after reviewing
[First Login recovery](../../first-login.md). Resolve cleanup before package
removal.

## Review removal and record restoration

Return to the ordinary operator shell after the shell exercise passes. Save
and inspect the checked removal plan. It must list the same four packages.

```bash
capture pre-remove &&
check --phase remove-plan --baseline "$trial/pre-remove.json" --before "$trial/before.json" \
  --output "$trial/remove-plan.json" &&
cat "$trial/remove-plan.json"
```

```bash
names=(cachy-asahi-first-login cachy-asahi-fish-config cachy-asahi-setup cachy-asahi-zsh-config)
test -t 0 && test ! -e "$trial/package-remove.log" &&
(sudo /usr/bin/pacman -R -- "${names[@]}" 2>&1 | tee "$trial/package-remove.log") &&
capture removed &&
check --phase removed --baseline "$trial/removed.json" --before "$trial/before.json" \
  --output "$trial/removed-check.json"
```

In the same disposable account, use the existing `shell_logs` and run the
post-removal check. A successful check compares both saved edits byte for byte
and starts fresh Fish and Zsh sessions.

```bash
test -d "$shell_logs" && test ! -e "$shell_logs/after-removal.log" &&
(bash "$user_check" verify "$disposable_user" 2>&1 | tee "$shell_logs/after-removal.log")
```

If exercising a normal boot after removal, save the evidence and reboot via
the same known-good Asahi path. Record login and console access. In the new
ordinary operator session, set `trial` to its recorded absolute path and run
the following. A matched kernel and root plus a changed boot ID support a
normal boot observation. Actual recovery has its own exercise.

```bash
umask 077
(
  set -euo pipefail
  set -C
  cat /proc/sys/kernel/random/boot_id > "$trial/boot-after"
  uname -r > "$trial/kernel-after"
  findmnt -rn -o SOURCE,FSTYPE --target / > "$trial/root-after"
  test -s "$trial/boot-before" && test -s "$trial/boot-after"
  if cmp -s "$trial/boot-before" "$trial/boot-after"; then
    printf '%s\n' 'Expected a different boot ID after reboot.' >&2
    exit 2
  fi
  cmp "$trial/kernel-before" "$trial/kernel-after"
  cmp "$trial/root-before" "$trial/root-after"
  printf '%s\n' 'Boot ID changed and kernel/root match the preflight.'
) > "$trial/normal-boot.log" 2>&1
```

Record PASS, FAIL or NOT RUN for preflight, install, shell exercise, removal
plan, removal/inventory restoration, post-removal shell check and normal
boot using the [private trial receipt](m2-shell-trial-receipt.md). Link each
result to its log/JSON and record the exit status and reason.
Keep the raw captures, package transcripts, disposable account logs, backup
details and pacman log excerpt for the trial window private. Preserve each
original file and its SHA-256 for review before making a sanitized record. A
boot ID links the scoped receipts within one boot. The reviewer confirms the
actual unit, operator, and reported observations.

## Later qualification on each Air size

Repeat the first shell trial on the other size using its own device-tree ID,
private directory, baseline, logs and review. Independently qualify each unit
against the [frozen acceptance contract](../../acceptance.md) and
[hardware record](../../hardware-validation.md) with a selected compatible
Asahi base and exact candidate. Each remains NOT RUN until observed.

| Area | Evidence from each unit |
| --- | --- |
| Accelerated graphics and login | Capture exact kernel, Mesa, Hyprland and Aquamarine plus DRM/renderer and compositor evidence in a real user session. Verify the renderer uses the Apple GPU and the desktop, browser/video, display scaling, brightness and input work. Perform three cold boots and graphical logins. |
| Audio and protection | Record the model's actual Asahi audio configuration, PipeWire, WirePlumber, outputs, routing and speaker-protection service status. Verify speaker protection before a controlled speaker check. Exercise headset and microphone. |
| Lock and resume | Record ten lock/unlock checks and twenty lid-close resumes, ten on battery and ten on AC. Verify application state survives every resume and check display, input, network and audio against the baseline. |
| Overlay lifecycle | Exercise five install/remove/reinstall cycles each on fresh and existing configurations, including preserved edits. For supported external-display modes, record five connect/reconnect checks. |
| Update and recovery | Retain the signed predecessor, candidate and protected boot/runtime artifacts. Exercise the compatible signed full upgrade, download and transaction interruption, session failure, retained rollback and actual Asahi boot recovery on the same unit. Verify restored boot, session, package and user configuration state. Follow [the exact-machine recovery procedure](../recovery.md#exact-machine-recovery-exercise). |

The coordinator assigns each unit's operator and independent reviewer, selects
the later compatible base and signed release inputs, and owns shared acceptance
records and integration. Physical recovery, final-system performance, production
trust and stable promotion remain separate milestones.
