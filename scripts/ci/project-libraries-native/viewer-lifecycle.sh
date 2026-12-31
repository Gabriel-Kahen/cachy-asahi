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
install_display() {
    "${gpg[@]}" --import /trial/display/alarm.gpg
    printf '68B3537F39A313B3E574D06777193F152BDBE6A6:6:\n' | "${gpg[@]}" --import-ownertrust
    alpm -U --noscriptlet /trial/display/media/*.pkg.tar.xz
    ldconfig
    inventory display/display
    mkdir -m1777 /tmp/.X11-unix
}
if [[ ${5:-} == --swap ]]; then
    install_display
    alpm -U --noscriptlet --asdeps /trial/display/vendor/*.pkg.tar.xz
    inventory display/vendor
    # The direct libalpm backend masks hooks at its standard local override.
    mkdir -p /etc/pacman.d/hooks
    cp -P /tmp/hooks/*.hook /etc/pacman.d/hooks/
    python -I -B /trial/viewer_swap.py "$4"
    inventory display/vendor
    alpm -R --noscriptlet --nosave jbigkit libtiff
    inventory display/display
    echo NATIVE_VIEWER_SWAP_PASSED
    exit 0
fi
cp "$tiff" unsigned/
if alpm -U --noscriptlet "$jbig" "unsigned/$3" > refused.log 2>&1; then
    echo 'Unsigned TIFF accepted' >&2
    exit 1
fi
grep -F 'missing required signature' refused.log
inventory base
packages=(cachy-asahi-jbigkit cachy-asahi-libtiff)
before=base
after=installed
for pass in 1 2 3; do
    if [[ $pass == 3 ]]; then
        install_display
        before=display/display
        after=display/frame
    fi
    alpm -U --noscriptlet "$jbig" "$tiff"
    ldconfig
    inventory "$after"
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
    if [[ $pass == 3 ]]; then
        setpriv --reuid=viewer-builder --regid=viewer-builder --clear-groups \
            python -I -B /trial/display/viewer-frame.py
    fi
    alpm -Qlq "${packages[@]}" >owned
    grep -Fxq /usr/bin/tiffgt owned
    alpm -R --nosave --noscriptlet "${packages[@]}"
    ldconfig
    inventory "$before"
    while read -r path; do
        case "$path" in
            */) continue ;;
            /usr/*) [[ ! -e $path && ! -L $path ]] ;;
            *) exit 1 ;;
        esac
    done < owned
    echo "Signed viewer lifecycle pass $pass"
done
comm -13 /trial/base.lock /trial/display/display.lock | cut -d' ' -f1 > fixture-names
mapfile -t fixtures < fixture-names
[[ ${#fixtures[@]} == 18 ]]
alpm -R --nosave --noscriptlet "${fixtures[@]}"
ldconfig
inventory base
echo NATIVE_VIEWER_LIFECYCLE_PASSED
