#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Public UI experiment only. The full provisioning path uses base-container.sh.
set -euo pipefail
export LC_ALL=C
umask 022
[[ $(uname -m) == aarch64 && $(id -u) == 0 && $(stat -f -c %T /tmp) == tmpfs ]]
[[ $BUILD_UID =~ ^[1-9][0-9]{0,8}$ && $BUILD_GID =~ ^[1-9][0-9]{0,8}$ ]]
[[ $MEDIA_SHA256 =~ ^[0-9a-f]{64}$ ]]
cd /inputs
printf '%s  SHA256SUMS\n' "$MEDIA_SHA256" | sha256sum --strict --check
sha256sum --strict --check --quiet SHA256SUMS
mkdir -p /target/var/lib/pacman /tmp/hooks /tmp/preview /tmp/cache
install -dm700 /tmp/trust /tmp/signer
trap 'gpgconf --homedir /tmp/trust --kill all; gpgconf --homedir /tmp/signer --kill all' EXIT
while read -r hook; do
    [[ $hook =~ ^[A-Za-z0-9_.@+-]+\.hook$ ]]
    ln -s /dev/null "/tmp/hooks/$hook"
done < hooks
gpg --batch --homedir /tmp/trust --import alarm.gpg
gpg --batch --homedir /tmp/signer --pinentry-mode loopback --passphrase '' \
    --quick-generate-key 'Cachy-Asahi public UI03 bootstrap TEST only' ed25519 cert,sign 1d
fp=$(gpg --batch --homedir /tmp/signer --with-colons --list-keys | awk -F: '$1=="fpr"{print $10}')
[[ $fp =~ ^[A-F0-9]{40}$ ]]
gpg --batch --homedir /tmp/signer --export "$fp" | gpg --batch --homedir /tmp/trust --import -
printf '%s:6:\n' 68B3537F39A313B3E574D06777193F152BDBE6A6 "$fp" | gpg --batch --homedir /tmp/trust --import-ownertrust
cat >/tmp/pacman.conf <<'CONF'
[options]
Architecture = aarch64
SigLevel = Required TrustedOnly
LocalFileSigLevel = Required TrustedOnly
GPGDir = /tmp/trust
HookDir = /tmp/hooks
CacheDir = /tmp/cache
LogFile = /tmp/pacman.log
CONF
alpm() { pacman --config /tmp/pacman.conf --root /target --dbpath /target/var/lib/pacman --noconfirm --noscriptlet "$@"; }
vendor=()
for f in /inputs/packages/*.pkg.tar.{xz,zst}; do
    [[ -f $f ]] || continue
    if [[ ${f##*/} == cachy-asahi-* ]]; then
        cp "$f" /tmp/preview/
        gpg --batch --homedir /tmp/signer --local-user "$fp" --detach-sign "/tmp/preview/${f##*/}"
    else
        vendor+=("$f")
    fi
done
[[ ${#vendor[@]} == 286 ]]
alpm -U "${vendor[@]}"
cp -a /target/var/lib/pacman/local /target/vendor-local
alpm -U /tmp/preview/*.pkg.tar.xz
pacman --config /tmp/pacman.conf --root /target --dbpath /target/var/lib/pacman -Q | sort | cmp installed.lock -
chroot /target /usr/bin/ldconfig
# The masked sysusers hook normally provisions pacman's download account.
chroot /target /usr/bin/systemd-sysusers /usr/lib/sysusers.d/alpm.conf
chroot /target /usr/bin/getent passwd alpm
chroot /target /usr/bin/glib-compile-schemas /usr/share/glib-2.0/schemas
chroot /target /usr/bin/groupadd -g "$BUILD_GID" ui03-builder
chroot /target /usr/bin/useradd -M -l -u "$BUILD_UID" -g "$BUILD_GID" -s /usr/bin/bash ui03-builder
test ! -e /target/etc/pacman.d/gnupg
test ! -s /target/etc/machine-id
