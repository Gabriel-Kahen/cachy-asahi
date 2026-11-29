#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
export LC_ALL=C

readonly base_image=ghcr.io/menci/archlinuxarm@sha256:d2064fd353031cebad94bbc16dd3d5b30c77b8f68314d49b66d2784b7d65637b
readonly base_id=sha256:f80130fa7055713d9ed52c75a2237134ebf84af7a939d256007097736d652964
readonly upstream=https://ca.us.mirror.archlinuxarm.org/aarch64/extra
readonly release=https://github.com/Gabriel-Kahen/cachy-asahi/releases/download/overlay-preview-1
readonly tagged_checksums=https://raw.githubusercontent.com/Gabriel-Kahen/cachy-asahi/565e10bfe7ef00b0528881dfba08e0f0fe50721c/docs/release/overlay-preview-1/SHA256SUMS
readonly slice="$(cd -- "$(dirname -- "$0")" && pwd)"
readonly repo="$(cd -- "$slice/../../.." && pwd)"
readonly output=${1:?Expected a new absolute output directory}
readonly checksum_file="$repo/docs/release/overlay-preview-1/SHA256SUMS"
readonly seed_checksums="$repo/scripts/ci/first-login-v4-native-pair/supplement.sha256"
readonly -a package_files=(cachy-asahi-first-login-0.1.0-3-any.pkg.tar.xz
    cachy-asahi-fish-config-0.1.0-2-any.pkg.tar.xz cachy-asahi-setup-0.3.0-1-any.pkg.tar.xz
    cachy-asahi-zsh-config-0.1.0-1-any.pkg.tar.xz)

[[ ${GITHUB_ACTIONS:-} == true && ${GITHUB_REPOSITORY:-} == Gabriel-Kahen/cachy-asahi && ${RUNNER_ARCH:-} == ARM64 ]]
[[ $(uname -m) == aarch64 && $(getconf PAGESIZE) == 4096 && $output == /* ]]
[[ ${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:?} =~ ^[0-9]+-[0-9]+$ ]]
mkdir -- "$output"
readonly input="$output/input" evidence="$output/evidence"
mkdir -p -- "$input"/{seed,signed,unsigned,tampered} "$evidence"
readonly signer_home="$output/test-signing-home" verify_home="$output/test-verification-home"
mkdir -- "$signer_home" "$verify_home"
read -r nonce < /proc/sys/kernel/random/uuid
readonly owner="preview-shell-arm64-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-${nonce}"
readonly label=org.cachy-asahi.preview-shell-arm64-owner
submitted=0

cleanup() {
    local status=$? failed=0 listed id identity
    trap - EXIT
    if (( submitted )); then
        if listed=$(docker container ls -aq --no-trunc --filter "name=^/$owner$"); then
            if [[ -n $listed ]]; then
                id=$listed
                if [[ $id =~ ^[0-9a-f]{64}$ ]] &&
                    identity=$(docker inspect --format "{{.Name}} {{index .Config.Labels \"$label\"}} {{.Image}}" "$id") &&
                    [[ $identity == "/$owner $owner $base_id" ]]; then
                    docker rm --force "$id" >> "$evidence/retirement.log" 2>&1 || failed=1
                else
                    failed=1
                fi
            fi
            for attempt in 1 2; do
                if listed=$(docker container ls -aq --no-trunc --filter "name=^/$owner$") && [[ -z $listed ]] &&
                    listed=$(docker container ls -aq --no-trunc --filter "label=$label=$owner") && [[ -z $listed ]]; then
                    printf 'owned_container_absent=%s\n' "$attempt" >> "$evidence/retirement.log"
                else
                    failed=1
                fi
            done
        else
            failed=1
        fi
    fi
    gpgconf --homedir "$signer_home" --kill all || failed=1
    gpgconf --homedir "$verify_home" --kill all || failed=1
    rm -rf -- "$signer_home" "$verify_home" || failed=1
    [[ ! -e $signer_home && ! -e $verify_home ]] || failed=1
    printf 'actor_exit=%s\ncleanup_exit=%s\n' "$status" "$failed" > "$evidence/result.txt"
    if (( status == 0 && failed != 0 )); then exit "$failed"; fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fetch() {
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --max-time 45 --max-filesize "$1" --output "$2" "$3"
}
fetch 16384 "$evidence/tagged-SHA256SUMS" "$tagged_checksums"
cmp -- "$checksum_file" "$evidence/tagged-SHA256SUMS"
sha256sum --strict --status -c <<< "c188dffd43e485c2478f2bd1b0665d6fe6fb0b511c90383d0a1f5878d7f88575  $checksum_file"
for name in "${package_files[@]}"; do
    awk -v name="$name" '$2 == name { print; count++ } END { if (count != 1) exit 1 }' "$checksum_file" >> "$input/preview.sha256"
    fetch 65536 "$input/signed/$name" "$release/$name"
done
(cd -- "$input/signed" && sha256sum --strict --check ../preview.sha256) | tee "$evidence/package-verification.log"
cp -- "$input/preview.sha256" "$evidence/preview.sha256"
sha256sum --strict --status -c <<< "5186a43784995c8701422bef93d79e10487a7a9443f00fdc7e3306817e64dc20  $seed_checksums"
cp -- "$seed_checksums" "$input/seed/supplement.sha256"
while read -r digest name; do
    [[ $digest =~ ^[a-f0-9]{64}$ && $name =~ ^(fish-4\.9\.3-1|zsh-5\.9\.2-1)-aarch64\.pkg\.tar\.xz(\.sig)?$ ]]
    fetch 4194304 "$input/seed/$name" "$upstream/$name"
done < "$seed_checksums"
(cd -- "$input/seed" && sha256sum --strict --check supplement.sha256) | tee "$evidence/vendor-inputs-verification.log"

gpg --homedir "$signer_home" --batch --pinentry-mode loopback --passphrase '' \
    --quick-generate-key 'Cachy-Asahi native ARM4K shell lifecycle TEST only' ed25519 cert,sign 1d
fingerprint=$(gpg --homedir "$signer_home" --batch --with-colons --list-keys | awk -F: '$1=="fpr"{print $10}')
[[ $fingerprint =~ ^[0-9A-F]{40}$ ]]
printf '%s\n' "$fingerprint" > "$input/TEST-FINGERPRINT"
gpg --homedir "$signer_home" --batch --export "$fingerprint" > "$input/TEST-PUBLIC.gpg"
for name in "${package_files[@]}"; do
    archive="$input/signed/$name"
    gpg --homedir "$signer_home" --batch --pinentry-mode loopback --passphrase '' \
        --local-user "$fingerprint" --detach-sign "$archive"
    receipt=$(gpgv --homedir "$verify_home" --keyring "$input/TEST-PUBLIC.gpg" --status-fd 1 "$archive.sig" "$archive" 2>&1)
    grep -F -- "VALIDSIG $fingerprint " <<< "$receipt" >> "$evidence/TEST-signatures.log"
    printf '%s\n' "$name" >> "$evidence/TEST-signatures.log"
done
reference=cachy-asahi-fish-config-0.1.0-2-any.pkg.tar.xz
cp -- "$input/signed/$reference" "$input/unsigned/$reference"
xz -dc -- "$input/signed/$reference" | xz --check=crc32 > "$input/tampered/$reference"
if cmp -s -- "$input/signed/$reference" "$input/tampered/$reference"; then exit 1; fi
cp -- "$input/signed/$reference.sig" "$input/tampered/$reference.sig"
cp -- "$slice/trial.sh" "$input/trial.sh"
# The offline actor needs the public certificate only.
gpgconf --homedir "$signer_home" --kill all
rm -rf -- "$signer_home"

printf 'source=%s\nbase=%s\nbase_config=%s\n' "${GITHUB_SHA:?}" "$base_image" "$base_id" > "$evidence/source.txt"
docker pull --platform linux/arm64 "$base_image" | tee "$evidence/pull.log"
[[ $(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' "$base_image") == "linux/arm64 $base_id" ]]
submitted=1
id=$(docker create --platform linux/arm64 --name "$owner" --label "$label=$owner" \
    --network none --cpus 1 --memory 768m --memory-swap 768m --pids-limit 128 \
    --security-opt no-new-privileges --entrypoint /bin/bash --user 0:0 \
    --mount "type=bind,src=$input,dst=/input,readonly" "$base_image" /input/trial.sh)
[[ $id =~ ^[0-9a-f]{64}$ ]]
profile=$(docker inspect --format '{{.Image}} {{.HostConfig.NetworkMode}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.NanoCpus}} {{.HostConfig.Privileged}} {{range .Mounts}}{{.Destination}}:{{.RW}}{{end}}' "$id")
[[ $profile == "$base_id none 805306368 805306368 1000000000 false /input:false" ]]
printf '%s\n' "$profile" > "$evidence/actor-profile.txt"
docker start --attach "$id" 2>&1 | tee "$evidence/lifecycle.log"
[[ $(docker inspect --format '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}' "$id") == 'exited 0 false' ]]
grep -Fxq 'PASS_NATIVE_ARM4K_PREVIEW_SHELL_LIFECYCLE' "$evidence/lifecycle.log"
