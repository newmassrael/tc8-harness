#!/usr/bin/env bash
# Removes the CMake build tree <dir> when it was configured in another build
# environment, so the next configure starts it afresh. Run it in the environment
# (scripts/tc8-env run).
#
# A tree belongs to the environment that configured it: its cache names that
# environment's compiler by store path, and its binaries find their libraries by
# store path too. After nix/image.lock moves to a new image those paths are gone,
# and CMake refuses the tree ("is not a full path to an existing compiler tool")
# instead of configuring it again. A tree whose cached compiler exists here is left
# alone, so an incremental build stays incremental.
#
# Usage: scripts/discard-foreign-build-tree.sh <dir>
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <build-dir>" >&2; exit 2; }
dir=$1
cache="$dir/CMakeCache.txt"
[ -f "$cache" ] || exit 0

compiler=$(sed -n 's/^CMAKE_CXX_COMPILER:[A-Z]*=//p' "$cache")
if [ -n "$compiler" ] && [ ! -x "$compiler" ]; then
    echo "discard-foreign-build-tree: $dir was configured with $compiler, which this environment does not have; removing it" >&2
    rm -rf "$dir"
fi
