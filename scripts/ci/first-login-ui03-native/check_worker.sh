#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
export LC_ALL=C

refuse() {
    printf 'UI03 worker refused: %s\n' "$1" >&2
    exit 2
}

[[ $# -eq 0 || ( $# -eq 1 && $1 == --buildkit ) ]] ||
    refuse 'usage: check_worker.sh [--buildkit]'
[[ $(uname -m) == aarch64 && $(id -u) != 0 ]] ||
    refuse 'an ordinary user on a native AArch64 host is required'
socket=$(timeout 10 docker context inspect --format '{{.Endpoints.docker.Host}}')
[[ $socket == unix:///* && ${DOCKER_HOST:-$socket} == "$socket" && -S ${socket#unix://} ]] ||
    refuse 'the Docker daemon must use the selected local Unix socket'
server=$(timeout 15 docker info --format '{{.OSType}} {{.Architecture}} {{.MemoryLimit}} {{.SwapLimit}} {{.CPUCfsQuota}} {{.PidsLimit}}')
[[ $server =~ ^linux\ (aarch64|arm64)\ true\ true\ true\ true$ ]] ||
    refuse 'native Linux Docker must enforce memory, swap, CPU quota and PID limits'
if [[ ${1:-} == --buildkit ]]; then
    [[ -z ${BUILDX_BUILDER:-} && -z ${BUILDKIT_HOST:-} ]] ||
        refuse 'an external BuildKit selection is set'
    driver=$(timeout 15 docker buildx inspect | awk '$1 == "Driver:" { print $2 }')
    [[ $driver == docker ]] || refuse 'the local Docker BuildKit driver is required'
fi
