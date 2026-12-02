#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
export LC_ALL=C DOCKER_BUILDKIT=1
context=${1:?expected staged context}
input_sha=${2:?expected reviewed inputs/SHA256SUMS SHA-256}
output=${3:?expected fresh evidence directory}
slice=$(cd -- "$(dirname -- "$0")" && pwd -P)
seed=ghcr.io/menci/archlinuxarm@sha256:d2064fd353031cebad94bbc16dd3d5b30c77b8f68314d49b66d2784b7d65637b
seed_id=sha256:f80130fa7055713d9ed52c75a2237134ebf84af7a939d256007097736d652964
[[ $(uname -m) == aarch64 && $(id -u) != 0 && $context == /* && $output == /* ]]
[[ $input_sha =~ ^[0-9a-f]{64}$ && -z ${BUILDX_BUILDER:-} && -z ${BUILDKIT_HOST:-} ]]
socket=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
[[ $socket == unix://* && ${DOCKER_HOST:-$socket} == "$socket" ]]
[[ $(docker buildx inspect | awk '$1 == "Driver:" { print $2 }') == docker ]]
[[ $(docker info --format '{{.Architecture}}') =~ ^(aarch64|arm64)$ ]]
[[ $(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' "$seed") == "linux/arm64 $seed_id" ]]
for file in base.Dockerfile base.lock base-container.sh; do cmp "$slice/$file" "$context/$file"; done
printf '%s  %s\n' "$input_sha" "$context/inputs/SHA256SUMS" | sha256sum --strict --check
mkdir -- "$output"
timeout --kill-after=15 1800 docker build --network=none --pull=false --no-cache --platform=linux/arm64 \
    --build-arg "BUILD_UID=$(id -u)" --build-arg "BUILD_GID=$(id -g)" \
    --build-arg "MEDIA_SHA256=$input_sha" --iidfile "$output/image.pending" \
    --file "$context/base.Dockerfile" "$context" | tee "$output/build.log"
image=$(cat "$output/image.pending")
[[ $image =~ ^sha256:[0-9a-f]{64}$ ]]
[[ $(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' "$image") == "linux/arm64 $image" ]]
timeout 30 docker run --rm --pull=never --network=none --read-only --cap-drop=ALL \
    --security-opt no-new-privileges --user "$(id -u):$(id -g)" --entrypoint /usr/bin/pacman \
    "$image" -Q | sort > "$output/base.lock"
cmp "$slice/base.lock" "$output/base.lock"
mv -- "$output/image.pending" "$output/image-id"
