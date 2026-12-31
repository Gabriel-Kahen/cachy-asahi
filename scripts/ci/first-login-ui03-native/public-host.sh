#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
export LC_ALL=C
slice=scripts/ci/first-login-ui03-native
recipe=packages/tools/cachy-asahi-first-login-ui03
journey=scripts/integration/first_login_desktop_entry
[[ $RUNNER_ARCH == ARM64 && $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
[[ $(git rev-parse "HEAD:$recipe") == e4c2127bba783dc59282241e6cddb91eefabf8e2 ]]
[[ $(git rev-parse "HEAD:$journey") == 95f1da51f8d3975e57631d904ca7575aea031525 ]]
bash "$slice/check_worker.sh" --buildkit
work="$RUNNER_TEMP/ui03"
mkdir -m700 "$work"
mkdir "$work"/{out,source,root,installed}
git archive HEAD "$recipe" "$journey" "$slice" scripts/build scripts/checks scripts/port/arm-rust-toolchain-inputs/alarm-public.gpg | tar -xf - -C "$work/source"
cd "$work/source"
pin=$(python3 -I -B "$slice/public_profile.py" "$work/context")
[[ $pin == 86afd890ae367b0522c8d6e32b8708c7833e9b38f7797f904900eec7f3402213 ]]
cp "$work/context/inputs/installed.lock" "$work/out/"
printf '%s\n' "$GITHUB_SHA" "$pin" "$(uname -m)" "$(getconf PAGESIZE)" > "$work/out/environment"
docker buildx build --network none --platform linux/arm64 --no-cache --progress plain \
    --build-arg "BUILD_UID=$(id -u)" --build-arg "BUILD_GID=$(id -g)" --build-arg "MEDIA_SHA256=$pin" \
    --output "type=tar,dest=$work/root.tar" -f "$work/context/public.Dockerfile" "$work/context"
sha256sum "$work/root.tar" >> "$work/out/environment"
bsdtar --no-same-owner -xf "$work/root.tar" -C "$work/root"

# Match the repository's static job on the ephemeral Ubuntu runner. Restore
# the original setting on every exit, including a failed namespace probe.
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted ]]
prior=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)
[[ $prior == 0 || $prior == 1 ]]
trap 'sudo sysctl -w "kernel.apparmor_restrict_unprivileged_userns=$prior"' EXIT
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
bwrap --unshare-all --ro-bind / / --dev /dev --proc /proc -- bwrap --unshare-all --ro-bind / / -- true
sandbox=(/usr/bin/bwrap --die-with-parent --new-session --unshare-all --cap-drop ALL
    --ro-bind "$work/root" / --proc /proc --dev /dev --tmpfs /run --tmpfs /tmp
    --ro-bind "$work/source" /tmp/source --ro-bind "$work/preview" /tmp/preview
    --chdir /tmp/source --clearenv --setenv HOME /tmp --setenv PATH /usr/bin:/bin --setenv LANG C.UTF-8)
for lane in a b; do
    mkdir "$work/out/$lane"
    timeout 240 "${sandbox[@]}" --bind "$work/out/$lane" /tmp/out -- /usr/bin/bash -eu -o pipefail -c '
        [[ $(uname -m) == aarch64 && $(id -u) != 0 ]]
        readlink /proc/self/ns/user
        LC_ALL=C pacman -Q | LC_ALL=C sort > /tmp/out/actual.lock
        cp -r "$1" /tmp/recipe
        cd /tmp/recipe
        makepkg --printsrcinfo | diff -u .SRCINFO -
        SOURCE_DATE_EPOCH=1796141501 PKGEXT=.pkg.tar.xz makepkg --check --noconfirm
        cp ./*.pkg.tar.* /tmp/out/
    ' build "$recipe" 2>&1 | tee "$work/out/$lane/build.log"
    cmp "$work/out/installed.lock" "$work/out/$lane/actual.lock"
    grep -q '^Ran 38 tests in ' "$work/out/$lane/build.log"
    grep -q '^Ran 6 tests in ' "$work/out/$lane/build.log"
    [[ $(grep -cx OK "$work/out/$lane/build.log") == 2 ]]
    if grep -Ei 'skipped|FAILED|expected failure' "$work/out/$lane/build.log"; then exit 1; fi
done
archives=("$work"/out/a/cachy-asahi-first-login-ui-0.2.0-3-any.pkg.tar.*)
[[ ${#archives[@]} == 1 ]]
archive=${archives[0]##*/}
cmp "$work/out/a/$archive" "$work/out/b/$archive"
hash=$(sha256sum "$work/out/a/$archive" | cut -d' ' -f1)
echo "$hash  $archive" | tee "$work/out/archive.sha256"
sandbox+=(--ro-bind "$work/out/a" /tmp/build)
timeout 150 "${sandbox[@]}" --bind "$work/installed" /tmp/installed --ro-bind "$work/root/vendor-local" /var/lib/pacman/local -- \
    /usr/bin/python3 -I -B "$slice/host_lifecycle.py" --desktop-install /tmp/preview "/tmp/build/$archive" "$hash" 2>&1 | tee "$work/out/lifecycle.log"
# The host has already bound the Git tree. The read-only snapshot inside
# this namespace contains no Git database or runner credentials.
{ cat "$work/out/installed.lock"; echo 'cachy-asahi-first-login-ui 0.2.0-3'; } | sort > "$work/expected"
grep -Fx "$(sha256sum "$work/expected" | cut -d' ' -f1)  expected" "$work/out/lifecycle.log"
sandbox+=(--ro-bind "$work/installed/usr" /tmp/installed/usr)
for mode in journey installed; do
timeout 150 "${sandbox[@]}" -- /usr/bin/python3 -I -B - "$slice" "$archive" "$hash" "$mode" <<'PYTHON' | tee "$work/out/$mode.json"
import json, os, sys
from pathlib import Path
from runpy import run_path
sys.path.insert(0, sys.argv[1])
from host_gui import JOURNEY, REPO, verify_journey, require
require(os.uname().machine == 'aarch64' and os.geteuid() != 0 and __debug__, 'Native ordinary user required')
archive = Path('/tmp/build') / sys.argv[2]
driver = run_path(str(REPO / JOURNEY / 'run.py'))
installed = Path('/tmp/installed') if sys.argv[4] == 'installed' else None
result = driver['run_journey'](Path('/tmp/preview'), archive, installed=installed)
verify_journey(result, archive, sys.argv[3])
if installed:
    result['payload'] = 'private signed ALPM installation'
print(json.dumps(result, indent=2))
PYTHON
done
echo PASS_NATIVE_UI03_PUBLIC_SUBSET_ONLY
