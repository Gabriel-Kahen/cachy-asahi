# First M2 Air shell overlay trial

This trial exercises the four Overlay Preview 1 shell packages on one working
Asahi Arch Linux ARM installation. Use a physical M2 Air with 16 KiB pages.
Record the actual model, date, operator and repository revision. Report the
package, shell, and boot observations separately for that machine.

## Prepare the machine and inputs

Use the working Asahi login to collect evidence and a separate disposable
ordinary account to exercise Fish and Zsh. Confirm access to the known-good
Asahi boot or console and a verified backup that can be restored. Record the
backup or snapshot ID, location, and verified recovery procedure privately.
Pause other package transactions until the trial ends. Fish, Zsh, coreutils,
GnuPG, pacman, and Python 3.11 or newer must already be available.

Start from a reviewed checkout and use Bash in the ordinary operator account.
Keep the new evidence directory outside the checkout and record its path for
use after reboot.

```bash
umask 077
set -o pipefail
trial=$(mktemp -d "$HOME/cachy-asahi-shell-trial.XXXXXXXX") &&
printf '%s\n' "$trial" &&
git rev-parse HEAD > "$trial/source-revision"
```

Set `packet` to the absolute path of the four-package signing handoff archive
`cachy-asahi-shell-overlay-candidate-20261129.tar.gz`.

```bash
printf '%s  %s\n' 00ee5b5fb595ac052a24689a317f518d29e035db2fa460d607febf6f18778a97 "$packet" |
  sha256sum --strict --check - &&
tar -xzf "$packet" -C "$trial" &&
kit="$trial/cachy-asahi-shell-overlay-candidate" &&
(cd "$kit" && sha256sum --strict --check SHA256SUMS) &&
pkgdir="$kit/packages"
```

The alternate source of the same four package bytes is the [verified GitHub
preview download](../overlay-preview-1.md#download-and-verify). If using it,
point `pkgdir` to the absolute download directory. The test installs only the
four explicit filenames below.

Keep the effective pacman signature policy. Stop at preflight if any trial
package is already installed or if local policy requires signed archives and
an authorized signer is unavailable. The handoff and public archives are
unsigned. The check below covers the unsigned trial. A signed trial needs a
separately reviewed set with independently authenticated release signatures
and the system's existing trust policy. [Signing handoff](../production-handoff.md)

## Capture and install

Set `operator` to the operator's pseudonym. Run the checkpoints from the same
ordinary operator account at the repository root. Stop at any failed check and
record its output. The install and removal require separate, reviewed pacman
confirmations as an administrator.

```bash
capture() {
  python3 -I -B scripts/hardware/capture-baseline.py --operator "$operator" \
    --execution-context physical --require-m2-air --output "$trial/$1.json"
}
cat /proc/sys/kernel/random/boot_id > "$trial/boot-before" &&
uname -r > "$trial/kernel-before" &&
findmnt -rn -o SOURCE,FSTYPE --target / > "$trial/root-before" &&
capture before &&
  python3 -I -B scripts/hardware/preview_shell_trial.py --phase before \
    --baseline "$trial/before.json" --packages "$pkgdir" --output "$trial/before-check.json" &&
  cat "$trial/before-check.json"
```

Continue only after the before check succeeds. Recheck the displayed plan
before confirming. It must contain exactly Fish
config `0.1.0-2`, Zsh config `0.1.0-1`, Setup `0.3.0-1`, and First Login
`0.1.0-3`. Package installation is separate from user activation.

```bash
archives=(
  "$pkgdir/cachy-asahi-fish-config-0.1.0-2-any.pkg.tar.xz"
  "$pkgdir/cachy-asahi-zsh-config-0.1.0-1-any.pkg.tar.xz"
  "$pkgdir/cachy-asahi-setup-0.3.0-1-any.pkg.tar.xz"
  "$pkgdir/cachy-asahi-first-login-0.1.0-3-any.pkg.tar.xz"
)
sudo pacman -U -- "${archives[@]}" && capture installed &&
  python3 -I -B scripts/hardware/preview_shell_trial.py --phase installed \
    --baseline "$trial/installed.json" --before "$trial/before.json" \
    --output "$trial/installed-check.json"
```

## Exercise the disposable account

Open a separate Bash session as the disposable ordinary user and use its
default configuration paths. Begin with unused `config.fish` and `.zshrc`
paths so the fixture never overwrites an existing file. Keep the account's
output and observations private.

```bash
unset XDG_CONFIG_HOME XDG_STATE_HOME ZDOTDIR
fish_config="$HOME/.config/fish/config.fish"
zsh_config="$HOME/.zshrc"
(
  set -euo pipefail
  umask 077
  test "$(id -u)" -ne 0
  [[ ! -L "$HOME/.config" && ! -L "$HOME/.config/fish" ]]
  [[ ! -e "$fish_config" && ! -L "$fish_config" ]]
  [[ ! -e "$zsh_config" && ! -L "$zsh_config" ]]
  mkdir -p "$HOME/.config/fish"
  (set -C; printf '%s\n' '# original Fish trial setting' > "$fish_config" &&
    printf '%s\n' '# original Zsh trial setting' > "$zsh_config")
  cachy-asahi-first-login inspect
  cachy-asahi-first-login activate --components fish zsh
  printf '%s\n' '# original Fish trial setting' | cmp - "$fish_config"
  printf '%s\n' '# original Zsh trial setting' | cmp - "$zsh_config"
  cachy-asahi-first-login activate --components fish zsh --apply
  fish -ic 'type -q caa_mcd; and type -q caa_ll'
  zsh -ic '(( $+functions[compdef] ))'
  printf '%s\n' '# later Fish trial edit' >> "$fish_config"
  printf '%s\n' '# later Zsh trial edit' >> "$zsh_config"
  cachy-asahi-setup remove --components fish zsh
  cachy-asahi-setup remove --components fish zsh --apply
)
```

In the same disposable session, this check must pass both before and after
package removal.

```bash
printf '%s\n' '# original Fish trial setting' '# later Fish trial edit' | cmp - "$fish_config" &&
printf '%s\n' '# original Zsh trial setting' '# later Zsh trial edit' | cmp - "$zsh_config" &&
fish -ic 'not type -q caa_mcd; and not type -q caa_ll' &&
zsh -ic 'print -r -- "fresh zsh after deactivation"'
```

If Setup reports interruption or conflicting edits, keep the packages, edits,
and journal available. Follow the exact printed commands after reviewing the
[First Login recovery procedure](../../first-login.md). Continue to package
removal after cleanup is resolved.

## Remove and verify

Return to the operator's Bash session. Preview removal and check that it lists
exactly the same four versions. After confirming removal, compare the full
inventory with the original capture. In the disposable account, compare both
configuration files again and record a fresh Fish and Zsh startup.

```bash
names=(cachy-asahi-first-login cachy-asahi-setup cachy-asahi-fish-config cachy-asahi-zsh-config)
pacman -R --print-format '%n %v' -- "${names[@]}"
```

```bash
sudo pacman -R -- "${names[@]}" && capture removed &&
  python3 -I -B scripts/hardware/preview_shell_trial.py --phase removed \
    --baseline "$trial/removed.json" --before "$trial/before.json" \
    --output "$trial/removed-check.json"
```

If exercising a normal post-removal boot, save the evidence, reboot through
the same known-good Asahi path, and record login and console access. In the
new session, set `trial` again to the recorded path and verify that the boot ID
changed while the kernel and root mount match the baseline.

```bash
cat /proc/sys/kernel/random/boot_id > "$trial/boot-after" &&
uname -r > "$trial/kernel-after" &&
findmnt -rn -o SOURCE,FSTYPE --target / > "$trial/root-after" &&
test -s "$trial/boot-before" && test -s "$trial/boot-after" &&
  ! cmp -s "$trial/boot-before" "$trial/boot-after" &&
  cmp "$trial/kernel-before" "$trial/kernel-after" &&
  cmp "$trial/root-before" "$trial/root-after"
```

Keep raw captures, package logs, and snapshot details private for review.
Record `PASS`, `FAIL`, or `NOT RUN` for each stage. Record boot recovery as
`NOT RUN` unless the recovery procedure was exercised. Full platform
acceptance, another M2 model, and release signing have separate evidence.
[Hardware acceptance record](../../hardware-validation.md)
