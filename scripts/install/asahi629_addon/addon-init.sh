#!/bin/bash
# SPDX-License-Identifier: MIT
# PID 1 on the disposable installed Asahi629 clone.
set -Eeuo pipefail
umask 077
export PATH=/usr/bin:/bin LC_ALL=C
base=/run/asahi629-addon
nonce=unknown

poweroff() {
    local work_root=$1 owner_nonce=$2 outcome=$3 m
    trap - ERR INT HUP TERM
    set +e
    if [[ $outcome == PASS ]]; then
        rm -- /usr/lib/cachy-asahi-addon-init || outcome=HOLD
    fi
    sync || outcome=HOLD
    for m in "$work_root/out" "$work_root/in" "$work_root/work" /tmp /run /dev/pts; do
        if mountpoint -q -- "$m"; then umount -n -- "$m" || outcome=HOLD; fi
    done
    sync || outcome=HOLD
    mount -n -o remount,ro /dev/vda / || outcome=HOLD
    printf 'ASAHI629-ADDON %s %s\n' "$owner_nonce" "$outcome"
    /usr/bin/systemctl --force --force poweroff
    while :; do sleep 60; done
}
hold() {
    printf 'Asahi629 add-on bootstrap held at line %s\n' "$1" >&2
    poweroff "$base" "$nonce" HOLD
}
trap 'hold "$LINENO"' ERR INT HUP TERM
[[ $$ == 1 && $# == 0 && $EUID == 0 ]]
mount -n -t proc -o nosuid,nodev,noexec proc /proc
read -r -a cmdline < /proc/cmdline
nonce= plan= worker= input= result=
for arg in "${cmdline[@]}"; do
    case "$arg" in
        asahi_addon_nonce=*) [[ ! $nonce ]]; nonce=${arg#*=} ;;
        asahi_addon_plan=*) [[ ! $plan ]]; plan=${arg#*=} ;;
        asahi_addon_guest=*) [[ ! $worker ]]; worker=${arg#*=} ;;
        asahi_addon_input=*) [[ ! $input ]]; input=${arg#*=} ;;
        asahi_addon_result=*) [[ ! $result ]]; result=${arg#*=} ;;
    esac
done
uuid='^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
[[ $nonce =~ ^[0-9a-f]{32}$ && $plan =~ ^[0-9a-f]{64}$ && $worker =~ ^[0-9a-f]{64}$
   && $input =~ $uuid && $result =~ $uuid && $input != "$result" ]]
[[ $(uname -m) == aarch64 && $(getconf PAGESIZE) == 16384 ]]
if ! mountpoint -q /dev; then mount -n -t devtmpfs -o nosuid devtmpfs /dev; fi
[[ ! -L /dev/pts ]]
mkdir -p -m 0755 /dev/pts
mount -n -t devpts -o nosuid,noexec,mode=620,ptmxmode=666,gid=5 devpts /dev/pts
mount -n -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
mount -n -t tmpfs -o mode=0755,nosuid,nodev,noexec,size=64m tmpfs /run
mount -n -t tmpfs -o mode=1777,nosuid,nodev,noexec,size=64m tmpfs /tmp
mkdir -m 0755 "$base" "$base/in" "$base/out" "$base/work"
mount -n -t tmpfs -o mode=0700,nosuid,nodev,noexec,size=32m tmpfs "$base/work"
[[ -b /dev/vda && $(blockdev --getsize64 /dev/vda) == 17179869184 ]]
[[ $(blkid -p -s UUID -o value /dev/vda) == 725346d2-f127-47bc-b464-9dd46155e8d6 ]]
[[ $(findmnt -nro MAJ:MIN /) == "$(lsblk -dnro MAJ:MIN /dev/vda)" ]]
# The pinned reversed MMIO order assigns vdb to inputs and vdc to results.
input_device=/dev/vdb
result_device=/dev/vdc
[[ -b $input_device && -b $result_device ]]
[[ $(blkid -p -s UUID -o value "$input_device") == "$input" ]]
[[ $(blkid -p -s UUID -o value "$result_device") == "$result" ]]
[[ $(blockdev --getro "$input_device") == 1 && $(blockdev --getro "$result_device") == 0 ]]
[[ $(blockdev --getsize64 "$input_device") == 16777216 && $(blockdev --getsize64 "$result_device") == 67108864 ]]
mount -n -t ext4 -o ro,noload,nosuid,nodev,noexec "$input_device" "$base/in"
mount -n -t ext4 -o rw,nosuid,nodev,noexec "$result_device" "$base/out"
guest="$base/in/guest.py"
[[ $(sha256sum "$guest") == "$worker  $guest" ]]
/usr/bin/python3 -I -B "$guest" "$nonce" "$plan" "$worker"
# Re-exec PID 1 so Bash closes the bootstrap script before unlinking it.
exec /usr/bin/bash --noprofile --norc -c "$(declare -f poweroff)
poweroff \"\$@\"" addon-shutdown "$base" "$nonce" PASS
