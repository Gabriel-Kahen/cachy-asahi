#!/bin/bash
# SPDX-License-Identifier: MIT
# Run only in a fresh offline container from the exact public builder image.
set -euo pipefail
export LC_ALL=C
[[ -f /.dockerenv && $(uname -m) == aarch64 && $(id -u) == 0 && $1 =~ ^[0-9A-F]{40}$ ]]
cd /tmp
cp /trial/roundtrip.c /tmp/roundtrip.c
chmod 0644 /tmp/roundtrip.c
mkdir -m700 trust
mkdir hooks cache unsigned
trap 'gpgconf --homedir /tmp/trust --kill all' EXIT
while read -r hook; do
    [[ $hook =~ ^[A-Za-z0-9_.@+-]+\.hook$ ]]
    ln -s /dev/null "hooks/$hook"
done < /trial/hooks
gpg=(gpg --batch --homedir /tmp/trust)
"${gpg[@]}" --import /trial/TEST-public.gpg
printf '%s:6:\n' "$1" | "${gpg[@]}" --import-ownertrust
cat >pacman.conf <<'CONF'
[options]
Architecture = aarch64
SigLevel = Required TrustedOnly
LocalFileSigLevel = Required TrustedOnly
GPGDir = /tmp/trust
HookDir = /tmp/hooks
CacheDir = /tmp/cache
LogFile = /tmp/pacman.log
CONF
alpm() { pacman --config /tmp/pacman.conf --noconfirm "$@"; }
inventory() { alpm -Q | sort | diff -u "/trial/$1.lock" -; }
inventory base
jbig=/trial/$2
tiff=/trial/$3
cp "$tiff" unsigned/
if alpm -U --noscriptlet "$jbig" "unsigned/$3" > refused.log 2>&1; then
    echo 'Unsigned TIFF accepted' >&2
    exit 1
fi
grep -F 'missing required signature' refused.log
inventory base
packages=(cachy-asahi-jbigkit cachy-asahi-libtiff)
for pass in 1 2; do
    alpm -U --noscriptlet "$jbig" "$tiff"
    ldconfig
    inventory installed
    alpm -Qk "${packages[@]}"
    [[ $(alpm -Qoq /usr/bin/tiffgt) == cachy-asahi-libtiff ]]
    [[ $(alpm -Qoq /usr/lib/libtiff.so.6) == cachy-asahi-libtiff ]]
    [[ $(alpm -Qoq /usr/lib/libjbig.so.2.2) == cachy-asahi-jbigkit ]]
    printf '%s  /usr/bin/tiffgt\n' "$4" | sha256sum -c -
    setpriv --reuid=viewer-builder --regid=viewer-builder --clear-groups \
        /bin/bash -euo pipefail -c '
        [[ $(id -u) != 0 ]]
        work=$(mktemp -d)
        cd "$work"
        tiffgt -h >help 2>&1
        grep -F "usage: tiffgt [options] file.tif" help
        gcc -Wall -Wextra -Werror /tmp/roundtrip.c -ltiff -o roundtrip
        ./roundtrip trial.tif
        tiffinfo trial.tif > info
        grep -Eq "^  Image Width: 32 Image Length: 4$" info
        grep -F "Compression Scheme: ISO JBIG" info
    '
    alpm -Qlq "${packages[@]}" >owned
    grep -Fxq /usr/bin/tiffgt owned
    alpm -R --nosave --noscriptlet "${packages[@]}"
    ldconfig
    inventory base
    while read -r path; do
        case "$path" in
            */) continue ;;
            /usr/*) [[ ! -e $path && ! -L $path ]] ;;
            *) exit 1 ;;
        esac
    done < owned
    echo "Signed viewer lifecycle pass $pass"
done
echo NATIVE_VIEWER_LIFECYCLE_PASSED
