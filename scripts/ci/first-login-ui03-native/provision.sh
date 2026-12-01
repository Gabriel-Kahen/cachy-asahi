#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
export LC_ALL=C

readonly scope=${1:?expected build or gui}
readonly base=${2:?expected independently reviewed base image ID}
readonly stage=${3:?expected absolute staged input path}
readonly output=${4:?expected fresh absolute evidence directory}
readonly slice="$(cd -- "$(dirname -- "$0")" && pwd -P)"
readonly target=/ui03-tools/scripts/ci/first-login-ui03-native
readonly label=org.cachy-asahi.first-login-ui03-owner
[[ $scope == build || $scope == gui ]]
[[ $base =~ ^sha256:[0-9a-f]{64}$ && $stage == /* && $output == /* ]]
[[ $(uname -m) == aarch64 && $(id -u) != 0 ]] || {
    echo 'Expected a native AArch64 host and ordinary controller account' >&2
    exit 2
}
for path in "$stage" "$slice"; do
    [[ $path != *','* && $path != *$'\n'* && $(realpath -e -- "$path") == "$path" ]]
done
[[ $(timeout 20 docker info --format '{{.Architecture}}') =~ ^(aarch64|arm64)$ ]]
[[ $(timeout 20 docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}} {{len .Config.Volumes}}' "$base") == "linux/arm64 $base 0" ]]
python3 -I -B "$slice/contract.py" verify "$scope" "$stage"
mkdir -- "$output"

read -r nonce < /proc/sys/kernel/random/uuid
readonly actor="ui03-$scope-$nonce" tag="cachy-asahi-first-login-ui03:$scope-$nonce"
cid= image= submitted=0 committed=0
containers() { timeout 12 docker container ls -aq --no-trunc --filter "name=^/$actor$"; }

finish() {
    local status=$? failed=0 found identity recovered
    trap - EXIT
    if (( submitted )); then
        if ! found=$(containers); then
            failed=1
        elif [[ -n $found ]]; then
            if [[ $found =~ ^[0-9a-f]{64}$ && ( -z $cid || $cid == "$found" ) ]] &&
                identity=$(timeout 12 docker inspect --format "{{.Name}} {{index .Config.Labels \"$label\"}} {{.Image}}" "$found") &&
                [[ $identity == "/$actor $actor $base" ]]; then
                if (( status == 0 )); then
                    timeout 12 docker container rm "$found" >> "$output/cleanup.log" 2>&1 || failed=1
                else
                    timeout 12 docker container rm -f "$found" >> "$output/cleanup.log" 2>&1 || failed=1
                fi
            else
                failed=1
            fi
        fi
        [[ -n $cid ]] || failed=1
        for check in 1 2; do
            if found=$(containers) && [[ -z $found ]]; then
                printf 'owned_container_absent=%s\n' "$check" >> "$output/cleanup.log"
            else
                failed=1
            fi
        done
    fi
    if (( committed && (status || failed) )); then
        # On a lost commit reply, use the fresh tag only after checking its owner label.
        if recovered=$(timeout 12 docker image inspect --format "{{.Id}} {{index .Config.Labels \"$label\"}}" "$tag") &&
            [[ $recovered =~ ^(sha256:[0-9a-f]{64})\ $actor$ ]] &&
            [[ -z $image || ${BASH_REMATCH[1]} == "$image" ]]; then
            timeout 12 docker image rm --no-prune "${BASH_REMATCH[1]}" >> "$output/cleanup.log" 2>&1 || failed=1
        else
            failed=1
        fi
    fi
    printf 'actor_exit=%s\ncleanup_exit=%s\n' "$status" "$failed" >> "$output/cleanup.log"
    if (( status || failed )); then exit 1; fi
    mv -- "$output/image.pending" "$output/image-id"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

[[ -z $(containers) ]]
submitted=1
cid=$(timeout 25 docker create --pull=never --platform linux/arm64 --name "$actor" --label "$label=$actor" \
    --network none --cpus 1 --memory 1g --memory-swap 1g --pids-limit 128 --no-healthcheck \
    --security-opt no-new-privileges --user 0:0 --entrypoint /usr/bin/python3 \
    --tmpfs /tmp:rw,nosuid,nodev,exec,size=256m \
    --mount "type=bind,src=$slice,dst=$target,readonly" \
    --mount "type=bind,src=$stage,dst=/ui03-input,readonly" \
    "$base" -I -B "$target/contract.py" provision "$scope")
[[ $cid =~ ^[0-9a-f]{64}$ ]]
profile=$(timeout 20 docker inspect --format '{{.Image}} {{.HostConfig.NetworkMode}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.NanoCpus}} {{.HostConfig.PidsLimit}} {{.HostConfig.Privileged}} {{range .Mounts}}{{if eq .Type "bind"}}{{.Destination}}:{{.RW}} {{end}}{{end}}' "$cid")
[[ $profile == "$base none 1073741824 1073741824 1000000000 128 false "* ]]
for destination in "$target" /ui03-input; do [[ $profile == *"$destination:false "* ]]; done
printf '%s\n' "$profile" > "$output/actor-profile.txt"
timeout --kill-after=8 210 docker start --attach "$cid" 2>&1 | tee "$output/provision.log"
[[ $(timeout 20 docker inspect --format '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}' "$cid") == 'exited 0 false' ]]
grep -Fxq "PASS_UI03_NATIVE_PROVISION_${scope^^}" "$output/provision.log"
committed=1
image=$(timeout 50 docker commit --pause=false --change "LABEL $label=$actor" \
    --change 'ENTRYPOINT []' --change 'CMD ["/bin/bash"]' "$cid" "$tag")
[[ $image =~ ^sha256:[0-9a-f]{64}$ ]]
[[ $(timeout 20 docker image inspect --format "{{.Os}}/{{.Architecture}} {{.Id}} {{index .Config.Labels \"$label\"}}" "$tag") == "linux/arm64 $image $actor" ]]
printf '%s\n' "$image" > "$output/image.pending"
printf 'scope=%s\nbase=%s\ncontainer=%s\nimage=%s\nimage_tag=%s\n' "$scope" "$base" "$cid" "$image" "$tag" > "$output/provenance.txt"
sha256sum "$slice/base.lock" "$slice/$scope.lock" "$stage/$scope.json" >> "$output/provenance.txt"
