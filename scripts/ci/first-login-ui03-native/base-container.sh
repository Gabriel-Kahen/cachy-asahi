#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Package-only root construction inside the native BuildKit worker.
set -euo pipefail
umask 022
export LC_ALL=C
[[ $(uname -m) == aarch64 && $(id -u) == 0 && $(stat -f -c %T /tmp) == tmpfs ]]
[[ ${BUILD_UID:?} =~ ^[1-9][0-9]{0,8}$ && ${BUILD_GID:?} =~ ^[1-9][0-9]{0,8}$ ]]
[[ ${MEDIA_SHA256:?} =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$MEDIA_SHA256" /inputs/SHA256SUMS | sha256sum --strict --check
(cd /inputs && sha256sum --strict --check --quiet SHA256SUMS)
mkdir /target
mkdir -p /target/var/lib/pacman /tmp/hooks /tmp/preview /tmp/cache
install -dm700 /tmp/trust /tmp/signer
trap 'gpgconf --homedir /tmp/trust --kill all; gpgconf --homedir /tmp/signer --kill all' EXIT
while read -r hook; do
    [[ $hook =~ ^[A-Za-z0-9_.@+-]+\.hook$ ]]
    ln -s /dev/null "/tmp/hooks/$hook"
done < /inputs/hooks

gpg --batch --homedir /tmp/trust --import /inputs/alarm.gpg /inputs/community.gpg
gpg --batch --homedir /tmp/signer --pinentry-mode loopback --passphrase '' \
    --quick-generate-key 'Cachy-Asahi UI03 private bootstrap TEST only' ed25519 cert,sign 1d
fingerprint=$(gpg --batch --homedir /tmp/signer --with-colons --list-keys |
    awk -F: '$1=="fpr"{print $10}')
[[ $fingerprint =~ ^[A-F0-9]{40}$ ]]
gpg --batch --homedir /tmp/signer --export "$fingerprint" |
    gpg --batch --homedir /tmp/trust --import -
printf '%s\n' '68B3537F39A313B3E574D06777193F152BDBE6A6:6:' \
    '12CE6799A94A3F1B5DDFFE88F576553597FB8FEB:6:' "$fingerprint:6:" |
    gpg --batch --homedir /tmp/trust --import-ownertrust
while read -r package; do
    [[ $package == cachy-asahi-*.pkg.tar.* && $package != */* ]]
    cp "/inputs/packages/$package" /tmp/preview/
    gpg --batch --homedir /tmp/signer --local-user "$fingerprint" --detach-sign "/tmp/preview/$package"
done < /inputs/projects

cat > /tmp/pacman.conf <<'CONF'
[options]
Architecture = aarch64
SigLevel = Required TrustedOnly
LocalFileSigLevel = Required TrustedOnly
GPGDir = /tmp/trust
HookDir = /tmp/hooks
CacheDir = /tmp/cache
LogFile = /tmp/pacman.log
CONF
archives=()
while read -r package; do
    [[ $package != */* && $package == *.pkg.tar.* ]]
    if [[ -f /tmp/preview/$package ]]; then
        archives+=("/tmp/preview/$package")
    else
        archives+=("/inputs/packages/$package")
    fi
done < /inputs/packages.list
[[ ${#archives[@]} == 629 ]]
pacman --config /tmp/pacman.conf --root /target --dbpath /target/var/lib/pacman \
    --noconfirm --noscriptlet -U "${archives[@]}"
pacman --config /tmp/pacman.conf --root /target --dbpath /target/var/lib/pacman -Q |
    sort | cmp /base.lock -
chroot /target /usr/bin/ldconfig
# The masked sysusers hook normally provisions pacman's download account.
chroot /target /usr/bin/systemd-sysusers /usr/lib/sysusers.d/alpm.conf
chroot /target /usr/bin/getent passwd alpm
chroot /target /usr/bin/glib-compile-schemas /usr/share/glib-2.0/schemas
chroot /target /usr/bin/groupadd -g "$BUILD_GID" ui03-builder
chroot /target /usr/bin/useradd -M -l -u "$BUILD_UID" -g "$BUILD_GID" -s /usr/bin/bash ui03-builder
# Transfer only a newly installed root with locked accounts and no generated identity.
awk -F: '$2 !~ /^[!*]/ {bad=1} END{exit bad}' /target/etc/shadow
test ! -s /target/etc/machine-id
test ! -e /target/etc/pacman.d/gnupg
test -z "$(find /target/home /target/root -mindepth 1 -name .ssh -print)"
test -z "$(find /target/etc/ssh -name 'ssh_host_*_key' -print)"
