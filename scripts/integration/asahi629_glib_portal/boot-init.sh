#!/bin/bash
# SPDX-License-Identifier: MIT
# PID 1 in the exact read-only control root. The candidate is chrooted only.
set -Eeuo pipefail
umask 077
export PATH=/usr/bin:/bin LC_ALL=C TZ=UTC

nonce=unknown
phase=platform
mounted=()
lane=scripts/integration/asahi629_glib_portal

poweroff_guest() {
    /usr/bin/systemctl --force --force poweroff || :
    while :; do sleep 60; done
}

hold() {
    trap - ERR HUP INT TERM
    set +e
    for ((i=${#mounted[@]} - 1; i >= 0; i--)); do umount -n -- "${mounted[i]}"; done
    printf 'ASAHI629_GLIB_PORTAL %s HOLD %s\n' "$nonce" "$phase"
    poweroff_guest
}

trap hold ERR HUP INT TERM

own_mount() {
    local at=${!#}
    mount -n "$@"
    mounted+=("$at")
}

pick_value() {
    local term result= count=0
    for term in "${boot_args[@]}"; do
        if [[ ${term%%=*} == "$1" ]]; then
            result=${term#*=}
            count=$((count + 1))
        fi
    done
    [[ $count == 1 && $result =~ $2 ]] || return 1
    printf '%s' "$result"
}

uuid_for() {
    local sha
    sha=$(printf '%s:%s' "$nonce" "$1" | sha256sum)
    printf '%s-%s-%s-%s-%s' "${sha:0:8}" "${sha:8:4}" "${sha:12:4}" "${sha:16:4}" "${sha:20:12}"
}

disk_for() {
    local expected=$1 ro=$2 size=$3 device actual
    local -a matched=()
    for device in /dev/vda /dev/vdb /dev/vdc; do
        [[ -b $device && ! -L $device ]] || continue
        actual=$(blkid -p -s UUID -o value -- "$device") || continue
        [[ $actual != "$expected" ]] || matched+=("$device")
    done
    [[ ${#matched[@]} == 1 ]] || return 1
    device=${matched[0]}
    [[ $(blockdev --getro "$device") == "$ro" && $(blockdev --getsize64 "$device") == "$size" ]] || return 1
    printf '%s' "$device"
}

[[ $$ == 1 && $# == 0 && $EUID == 0 ]]
mount -n -t proc -o nosuid,nodev,noexec proc /proc
read -r -a boot_args < /proc/cmdline
nonce=$(pick_value cachy_overlay583_nonce '^[0-9a-f]{32}$')
plan=$(pick_value cachy_overlay583_plan '^[0-9a-f]{64}$')
worker=$(pick_value cachy_overlay583_worker '^[0-9a-f]{64}$')
[[ $(uname -m) == aarch64 && $(getconf PAGESIZE) == 16384 ]]
[[ $(findmnt -nro FSTYPE,OPTIONS --mountpoint /) =~ ^ext4[[:space:]]ro(,|$) ]]
if ! mountpoint -q /dev; then mount -n -t devtmpfs -o nosuid devtmpfs /dev; fi
mount -n -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
mount -n -t tmpfs -o mode=0755,nosuid,nodev,noexec,size=32m tmpfs /run

phase=storage
input_uuid=$(uuid_for OV583_INPUT)
result_uuid=$(uuid_for OV583_RESULT)
for ((attempt=0; attempt<50; attempt++)); do
    if input=$(disk_for "$input_uuid" 1 2147483648) &&
       scratch=$(disk_for 725346d2-f127-47bc-b464-9dd46155e8d6 0 17179869184) &&
       result=$(disk_for "$result_uuid" 0 67108864); then
        break
    fi
    sleep 0.2
done
[[ $attempt -lt 50 && $input != "$scratch" && $input != "$result" && $scratch != "$result" ]]

own_mount -t ext4 -o ro,noload,nosuid,nodev "$input" /trial-media
[[ -d /trial-media/code && ! -L /trial-media/code ]]
own_mount --bind /trial-media/code /trial-code
mount -n -o remount,bind,ro,nosuid,nodev,noexec /trial-code
own_mount -t ext4 -o rw,nosuid,nodev "$scratch" /trial-scratch
for at in dev proc run sys tmp etc; do
    [[ -d /trial-scratch/$at && ! -L /trial-scratch/$at ]]
done
own_mount -t tmpfs -o mode=0755,nosuid,noexec,size=16m tmpfs /trial-scratch/dev
mknod --mode=0666 /trial-scratch/dev/null c 1 3
[[ -c /trial-scratch/dev/null && $(stat -c '%u:%g:%a:%t:%T' /trial-scratch/dev/null) == 0:0:666:1:3 ]]
own_mount -t proc -o ro,nosuid,nodev,noexec proc /trial-scratch/proc
own_mount -t tmpfs -o mode=0755,nosuid,nodev,noexec,size=16m tmpfs /trial-scratch/run
own_mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /trial-scratch/sys

phase=portal
printf '%s  %s\n' "$plan" /trial-code/plan.json "$worker" "/trial-code/$lane/guest.py" |
    sha256sum --status -c -
LD_LIBRARY_PATH=/trial-media/runtime/usr/lib \
    /trial-media/runtime/usr/bin/python3.14 -I -B "/trial-code/$lane/guest.py" "$nonce" "$plan"

phase=export
own_mount -t ext4 -o rw,nosuid,nodev,noexec "$result" /trial-export
report=/run/asahi629-glib-portal.json
[[ -f $report && ! -L $report && $(stat -c '%u:%g:%a:%h' -- "$report") == 0:0:600:1 ]]
size=$(stat -c '%s' "$report")
[[ $size =~ ^[1-9][0-9]{0,4}$ && $size -le 32768 ]]
mkdir -m 0700 /trial-export/evidence
head -c "$((size + 1))" "$report" > /trial-export/evidence/candidate-portal.json
[[ $(stat -c '%s' /trial-export/evidence/candidate-portal.json) == "$size" ]]
digest=$(sha256sum /trial-export/evidence/candidate-portal.json)
phase=retirement
sync
for ((i=${#mounted[@]} - 1; i >= 0; i--)); do
    umount -n -- "${mounted[i]}"
    unset 'mounted[i]'
done
printf 'ASAHI629_GLIB_PORTAL %s PASS %s\n' "$nonce" "${digest%% *}"
poweroff_guest
