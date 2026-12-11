#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# Checks gpu/patches as what it is, a series of commits for each source, apart from the APK's
# build, which sees only what the whole series leaves:
#   series    the patches apply to the pinned commits in working copies of this check's own
#             (build/gpu-patches, cloned where missing), and read as scripts/gpu-sources.sh
#             save would write them: a patch edited by hand, or left behind by a save not
#             committed, fails here
#   commits   each commit of the two series compiles by itself, tests included (cargo check):
#             metal2vulkan's translator and runtime, and reims-vgpu's Vulkan and graphics
#             crates, the ones a Linux host builds with no window system and no NDK. A
#             reims-vgpu commit is checked against metal2vulkan's whole series, which its
#             build takes from beside it.
#
#   scripts/test-gpu-patches.sh [series] [commits]     both where none is named
#
# The toolchains are the ones the sources' rust-toolchain.toml files name (rustup installs
# them). IDROID_GPU_CHECK names another directory than build/gpu-patches.
set -eu
. "$(dirname "$0")/../gpu/env.sh"
SRC=${IDROID_GPU_CHECK:-$REPO/build/gpu-patches}
[ $# -gt 0 ] || set -- series commits
sources() { IDROID_GPU_SRC=$SRC "$REPO/scripts/gpu-sources.sh" "$@"; }

series() {
    mkdir -p "$SRC"
    # Twice: the first clones or brings a kept copy up to the patches, the second says whether
    # what is there now reads as them.
    sources reims-vgpu metal2vulkan
    sources reims-vgpu metal2vulkan
    # And a save changes no file: what is committed is what the commits give, byte for byte
    # but for a hunk's function name, which a save leaves as it was written.
    sources save reims-vgpu metal2vulkan
    if [ -n "$(git -C "$REPO" status --porcelain -- gpu/patches)" ]; then
        echo "test-gpu-patches.sh: a save changes gpu/patches:" >&2
        git -C "$REPO" status --short -- gpu/patches >&2
        exit 1
    fi
}

# commits NAME PACKAGE...: cargo check of the packages and their tests at each commit of NAME's
# series, the working copy back on its branch at the end.
commits() {
    local name=$1 dir=$SRC/$1 n=0 failed=0 c
    shift
    for c in $(git -C "$dir" rev-list --reverse refs/idroid/base..idroid); do
        n=$((n + 1))
        git -C "$dir" checkout -q --detach "$c"
        if (cd "$dir" && CARGO_TARGET_DIR=$SRC/target-$name cargo check -q --tests \
            $(printf -- '-p %s ' "$@")) > "$SRC/check.log" 2>&1; then
            printf '%s %2d ok    %s\n' "$name" "$n" "$(git -C "$dir" log -1 --format=%s)"
        else
            printf '%s %2d FAIL  %s\n' "$name" "$n" "$(git -C "$dir" log -1 --format=%s)"
            grep -E -A12 '^error' "$SRC/check.log" | head -60
            failed=1
        fi
    done
    git -C "$dir" checkout -q idroid
    return $failed
}

status=0
for what in "$@"; do
    case $what in
    series) series ;;
    commits)
        for name in reims-vgpu metal2vulkan; do
            if [ ! -d "$SRC/$name/.git" ]; then
                echo "test-gpu-patches.sh: no $SRC/$name (the series check makes it)" >&2
                exit 1
            fi
        done
        commits metal2vulkan metal2vulkan metal2vulkan-runtime || status=1
        commits reims-vgpu reims-vgpu-vulkan reims-vgpu-graphics || status=1
        ;;
    *)
        echo "test-gpu-patches.sh: $what is neither series nor commits" >&2
        exit 2
        ;;
    esac
done
exit $status
