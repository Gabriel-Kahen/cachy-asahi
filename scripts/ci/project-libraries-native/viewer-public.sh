#!/bin/bash
# SPDX-License-Identifier: MIT
# Inside the disposable native ARM64 BuildKit stage only.
set -euo pipefail
export LC_ALL=C
umask 022
[[ $(uname -m) == aarch64 && $(id -u) == 0 && $(stat -f -c %T /tmp) == tmpfs ]]
[[ ${BUILD_UID:?} =~ ^[1-9][0-9]*$ && ${BUILD_GID:?} =~ ^[1-9][0-9]*$ ]]
mkdir -p /target/var/lib/pacman /tmp/cache /tmp/hooks
mkdir -m700 /tmp/trust
trap 'gpgconf --homedir /tmp/trust --kill all' EXIT
while read -r hook; do
    [[ $hook =~ ^[A-Za-z0-9_.@+-]+\.hook$ ]]
    ln -s /dev/null "/tmp/hooks/$hook"
done < /media/hooks
gpg=(gpg --batch --homedir /tmp/trust)
"${gpg[@]}" --import /media/alarm.gpg
printf '68B3537F39A313B3E574D06777193F152BDBE6A6:6:\n' | "${gpg[@]}" --import-ownertrust
archives=(/media/*.pkg.tar.xz)
[[ ${#archives[@]} == 186 ]]
if [[ -n ${TEST_SIGNER:-} ]]; then
    [[ $TEST_SIGNER =~ ^[0-9A-F]{40}$ ]]
    "${gpg[@]}" --import /media/project/TEST-public.gpg
    printf '%s:6:\n' "$TEST_SIGNER" | "${gpg[@]}" --import-ownertrust
    shopt -s nullglob
    archives+=(/media/project/cachy-asahi-jbigkit-2.2-1.1-aarch64.pkg.tar.*[tz])
    [[ ${#archives[@]} == 187 ]]
fi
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
alpm() { pacman --config /tmp/pacman.conf --root /target --dbpath /target/var/lib/pacman --noconfirm "$@"; }
alpm -U --noscriptlet "${archives[@]}"
alpm -Q | sort | diff -u /expected.lock -
chroot /target /usr/bin/ldconfig
chroot /target /usr/bin/groupadd -g "$BUILD_GID" viewer-builder
chroot /target /usr/bin/useradd -M -l -u "$BUILD_UID" -g "$BUILD_GID" -s /usr/bin/bash viewer-builder
# The disabled sysusers hook normally provisions pacman's DownloadUser.
# Keep the vendor config and initialize just its signed system account.
chroot /target /usr/bin/systemd-sysusers /usr/lib/sysusers.d/alpm.conf
chroot /target /usr/bin/id alpm
chroot /target /usr/bin/pacman -Q | sort | diff -u /expected.lock -
