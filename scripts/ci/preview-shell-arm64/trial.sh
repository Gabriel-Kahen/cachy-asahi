#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
export LC_ALL=C.UTF-8 TZ=UTC
umask 022

[[ $(uname -m) == aarch64 && $(getconf PAGESIZE) == 4096 && $(id -u) == 0 ]]
[[ $(ls -A /sys/class/net) == lo ]]
[[ $(cat /sys/fs/cgroup/memory.max) == 805306368 ]]
[[ $(cat /sys/fs/cgroup/memory.swap.max) == 0 ]]
[[ $(cat /sys/fs/cgroup/cpu.max) == '100000 100000' ]]
printf 'architecture=%s\npage_size=%s\n' "$(uname -m)" "$(getconf PAGESIZE)"
for field in memory.max memory.swap.max cpu.max; do
    printf '%s %s\n' "$field" "$(cat "/sys/fs/cgroup/$field")"
done

readonly work=$(mktemp -d /tmp/preview-shell-arm64.XXXXXXXX)
readonly vendor_keys="$work/vendor-keys" preview_keys="$work/preview-keys"
readonly vendor_conf="$work/vendor.conf" preview_conf="$work/preview.conf"
install -d -m 0700 -- "$vendor_keys" "$preview_keys"
trap 'gpgconf --homedir "$vendor_keys" --kill all; gpgconf --homedir "$preview_keys" --kill all' EXIT

config() {
    cat > "$1" <<CFG
[options]
Architecture = aarch64
GPGDir = $2
SigLevel = Required TrustedOnly
LocalFileSigLevel = Required TrustedOnly
CFG
}
config "$vendor_conf" "$vendor_keys"
config "$preview_conf" "$preview_keys"
pc() { pacman --config "$preview_conf" "$@"; }
inventory() { pacman -Q | LC_ALL=C sort; }
snapshot() {
    inventory > "$work/$1.lock"
    find /var/lib/pacman/local -type f -print0 | LC_ALL=C sort -z |
        xargs -0 sha256sum > "$work/$1.files"
}

(cd /input/seed && sha256sum --strict --check supplement.sha256)
(cd /input/signed && sha256sum --strict --check ../preview.sha256)
pacman-key --gpgdir "$vendor_keys" --init
pacman-key --gpgdir "$vendor_keys" --populate archlinuxarm
pacman --config "$vendor_conf" -U --noconfirm -- \
    /input/seed/fish-4.9.3-1-aarch64.pkg.tar.xz /input/seed/zsh-5.9.2-1-aarch64.pkg.tar.xz
[[ $(pacman -Q fish zsh) == $'fish 4.9.3-1\nzsh 5.9.2-1' ]]
pacman -T 'python>=3.11' fish zsh coreutils diffutils gnupg
pacman -Q fish zsh python pacman gnupg coreutils
sha256sum /etc/pacman.conf > "$work/global-pacman.sha256"

readonly -a names=(cachy-asahi-first-login cachy-asahi-fish-config cachy-asahi-setup cachy-asahi-zsh-config)
readonly -a packages=(/input/signed/cachy-asahi-first-login-0.1.0-3-any.pkg.tar.xz
    /input/signed/cachy-asahi-fish-config-0.1.0-2-any.pkg.tar.xz /input/signed/cachy-asahi-setup-0.3.0-1-any.pkg.tar.xz
    /input/signed/cachy-asahi-zsh-config-0.1.0-1-any.pkg.tar.xz)
for name in "${names[@]}"; do
    if pacman -Q -- "$name"; then exit 1; fi
done
printf '%s\n' 'cachy-asahi-first-login 0.1.0-3' 'cachy-asahi-fish-config 0.1.0-2' \
    'cachy-asahi-setup 0.3.0-1' 'cachy-asahi-zsh-config 0.1.0-1' > "$work/expected-additions.lock"

useradd --create-home --shell /usr/bin/bash preview
as_preview() {
    runuser -u preview -- env -i HOME=/home/preview USER=preview LOGNAME=preview \
        PATH=/usr/bin LANG=C.UTF-8 TERM=xterm "$@"
}
readonly fish_config=/home/preview/.config/fish/config.fish zsh_config=/home/preview/.zshrc
as_preview mkdir -p /home/preview/.config/fish
as_preview tee "$fish_config" >/dev/null <<< '# original fish config'
as_preview tee "$zsh_config" >/dev/null <<< '# original zsh config'
sha256sum "$fish_config" "$zsh_config" > "$work/original-config.sha256"
snapshot baseline
sha256sum "$work/baseline.lock" "$work/baseline.files"
cat "$work/baseline.lock" "$work/expected-additions.lock" | LC_ALL=C sort > "$work/expected-installed.lock"
pacman -Dk

reject() {
    local check=$1 diagnostic=$2 archive=$3
    if pc -U --noconfirm -- "$archive" > "$work/$check.log" 2>&1; then
        cat "$work/$check.log"
        return 1
    fi
    cat "$work/$check.log"
    grep -Eiq -- "$diagnostic" "$work/$check.log"
    snapshot "$check"
    cmp "$work/baseline.lock" "$work/$check.lock"
    cmp "$work/baseline.files" "$work/$check.files"
    printf 'REFUSED_UNCHANGED %s\n' "$check"
}

readonly reference=${packages[1]##*/}
read -r fingerprint < /input/TEST-FINGERPRINT
[[ $fingerprint =~ ^[0-9A-F]{40}$ ]]
pacman-conf --config "$preview_conf" SigLevel LocalFileSigLevel
pacman-key --gpgdir "$preview_keys" --init
reject unknown-key 'key.*unknown|unknown.*key|public key|unknown trust|required key missing from keyring' "/input/signed/$reference"
pacman-key --gpgdir "$preview_keys" --add /input/TEST-PUBLIC.gpg
pacman-key --gpgdir "$preview_keys" --lsign-key "$fingerprint"
reject unsigned 'missing required signature|missing PGP signature|package missing.*signature' "/input/unsigned/$reference"
reject tampered 'invalid.*PGP signature|signature.*invalid|bad signature' "/input/tampered/$reference"

pc -U --print-format '%n %v' -- "${packages[@]}" | LC_ALL=C sort > "$work/install-preview.lock"
cmp "$work/install-preview.lock" "$work/expected-additions.lock"
cat "$work/install-preview.lock"
install_overlay() {
    pc -U --noconfirm -- "${packages[@]}"
    inventory | cmp - "$work/expected-installed.lock"
    pacman -Dk
}
install_overlay
sha256sum --check "$work/original-config.sha256"
as_preview cachy-asahi-first-login inspect
as_preview cachy-asahi-first-login activate --components fish zsh
sha256sum --check "$work/original-config.sha256"
as_preview cachy-asahi-first-login activate --components fish zsh --apply
as_preview fish -ic 'type -q caa_mcd; and type -q caa_ll'
as_preview zsh -ic '(( $+functions[compdef] ))'
as_preview tee -a "$fish_config" >/dev/null <<< '# later fish edit'
as_preview tee -a "$zsh_config" >/dev/null <<< '# later zsh edit'
as_preview cachy-asahi-setup remove --components fish zsh
as_preview cachy-asahi-setup remove --components fish zsh --apply

remove_overlay() {
    pc -R --print-format '%n %v' -- "${names[@]}" | LC_ALL=C sort > "$work/remove-preview.lock"
    cmp "$work/remove-preview.lock" "$work/expected-additions.lock"
    pc -R --noconfirm -- "${names[@]}"
    inventory | cmp - "$work/baseline.lock"
    [[ ! -e /usr/bin/cachy-asahi-setup && ! -e /usr/bin/cachy-asahi-first-login ]]
    [[ ! -e /usr/share/cachy-asahi/fish/config.fish && ! -e /usr/share/cachy-asahi/zsh/config.zsh ]]
    printf '%s\n' '# original fish config' '# later fish edit' | cmp - "$fish_config"
    printf '%s\n' '# original zsh config' '# later zsh edit' | cmp - "$zsh_config"
    pacman -Dk
}
remove_overlay
install_overlay
remove_overlay
snapshot final
cmp "$work/baseline.lock" "$work/final.lock"
cmp "$work/baseline.files" "$work/final.files"
sha256sum --check "$work/global-pacman.sha256"
sha256sum "$work/final.lock" "$work/final.files"
cat /sys/fs/cgroup/memory.events
awk '$1 ~ /^(max|oom|oom_kill|oom_group_kill)$/ && $2 != 0 {fail=1} END {exit fail}' /sys/fs/cgroup/memory.events
printf 'actor_memory_peak_bytes=%s\n' "$(cat /sys/fs/cgroup/memory.peak)"
printf 'PASS_NATIVE_ARM4K_PREVIEW_SHELL_LIFECYCLE\n'
