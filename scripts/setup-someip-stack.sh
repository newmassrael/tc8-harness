#!/usr/bin/env bash
# Builds the SOME/IP middleware stack the ETS mock DUT links (Boost, the patched
# vsomeip, the two CommonAPI runtimes and the two CommonAPI code generators) from its
# one declaration, third_party/someip-stack.json, and prints the prefix it is in.
#
# Usage:
#   scripts/setup-someip-stack.sh               build the stack, or reuse the one already
#                                               built from the same inputs; print its prefix
#   scripts/setup-someip-stack.sh key           print the key the prefix is named after
#   scripts/setup-someip-stack.sh prefix        print that prefix without building anything
#   scripts/setup-someip-stack.sh --prefix DIR  build into DIR instead (a container image,
#                                               a host-wide install); DIR is not reused
#
# Then configure with the prefix it printed:
#   cmake -S . -B build -DCMAKE_PREFIX_PATH="$(scripts/setup-someip-stack.sh)"
#
# WHY THIS EXISTS. Every stack component used to come from somewhere different: the
# hosted CI job built CommonAPI 3.2.0 inline in its workflow, the self-hosted smoke
# runner took CommonAPI 3.2.4, Boost 1.75 and the generators from whatever its host
# had in /usr/local, and a developer installed them by hand. Nothing said which
# version was meant, so the two CI lanes tested different stacks without anyone
# noticing, and when the smoke runner moved to a host that had never been given those
# /usr/local pieces, every smoke run died at configure (2026-12-09 to 2026-12-21).
# Now the declaration names each component by an immutable identity (a sha256 or a
# commit), this script is the one recipe that builds it, CMake refuses any other
# version (cmake/tc8_someip_stack.cmake), and a host only has to provide the tools
# below.
#
# WHERE IT GOES. In the default mode the prefix is named after a key: the sha256 of
# everything the build reads (the declaration, this recipe and setup-vsomeip.sh, the
# vsomeip source commit, the patch series and any extra layer, the extra vsomeip
# configure arguments, the compilers, the C library and the machine). The same inputs
# always name the same prefix, a changed input names a new one, and a finished prefix
# is made read-only and never modified, so a build cannot half-overwrite a stack
# another build is using. The root is
#   ${TC8_SOMEIP_STACK_ROOT:-${XDG_CACHE_HOME:-~/.cache}/tc8-harness/someip-stack}
# No root privilege is needed. Prefixes not used for TC8_SOMEIP_STACK_KEEP_DAYS (30)
# are removed when a later run finishes.
#
# HOST REQUIREMENTS (checked first, by name): a C and C++ compiler, cmake, make, git,
# curl, tar, unzip, sha256sum, flock, quilt, python3, and a Java runtime (8 or newer),
# which the CommonAPI code generators run on.
#
# OEM seams: TC8_VSOMEIP_SRC, TC8_EXTRA_VSOMEIP_PATCHES and TC8_EXTRA_VSOMEIP_CMAKE_ARGS
# are setup-vsomeip.sh's and pass through unchanged. All three are part of the key.
set -euo pipefail

# Everything but the prefix goes to stderr, so "$(scripts/setup-someip-stack.sh)" is
# exactly the prefix.
exec 3>&1 1>&2

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DECL="$REPO_ROOT/third_party/someip-stack.json"
JOBS="${CMAKE_BUILD_PARALLEL_LEVEL:-4}"

die() { echo "setup-someip-stack: error: $*" >&2; exit 1; }
log() { echo "setup-someip-stack: $*" >&2; }

mode=build
explicit_prefix=""
case "${1:-}" in
    "") ;;
    key|prefix) mode="$1" ;;
    --prefix)
        [[ -n "${2:-}" ]] || die "--prefix needs a directory"
        explicit_prefix="$2"
        ;;
    -h|--help) sed -n '2,15p' "$0" >&3; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
esac

[[ -f "$DECL" ]] || die "declaration not found: $DECL"
command -v python3 >/dev/null || die "python3 is required (it reads $DECL)"

# decl <component> <field>: one field of the declaration; a list prints one item a line.
# A field the component does not have is an error, except through decl_optional.
decl() {
    python3 -I - "$DECL" "$1" "$2" "${3:-required}" <<'PY'
import json, sys
path, component, field, need = sys.argv[1:]
entry = json.load(open(path))[component]
if field not in entry:
    if need == "required":
        sys.exit(f"{path}: {component} has no {field}")
    sys.exit(0)
value = entry[field]
print("\n".join(value) if isinstance(value, list) else value)
PY
}
decl_optional() { decl "$1" "$2" optional; }

# hash_tree <dir>: one digest over every file's relative path and content.
hash_tree() {
    (cd "$1" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum) | sha256sum | cut -d' ' -f1
}

first_line() { "$@" 2>&1 | sed -n 1p; }

vsomeip_source_commit() {
    if [[ -n "${TC8_VSOMEIP_SRC:-}" ]]; then
        git -C "$TC8_VSOMEIP_SRC" rev-parse HEAD
    else
        [[ -e "$REPO_ROOT/third_party/vsomeip/.git" ]] \
            || die "third_party/vsomeip is not initialised; run: git submodule update --init --recursive"
        git -C "$REPO_ROOT/third_party/vsomeip" rev-parse HEAD
    fi
}

# The manifest is the list of inputs; the key is its digest. It is also written into
# the finished prefix, so a prefix says what it was built from.
manifest() {
    echo "declaration $(sha256sum < "$DECL" | cut -d' ' -f1)"
    echo "recipe $(cat "$0" "$SCRIPT_DIR/setup-vsomeip.sh" | sha256sum | cut -d' ' -f1)"
    echo "vsomeip-source $(vsomeip_source_commit)"
    echo "patches $(hash_tree "$REPO_ROOT/patches")"
    local extra
    IFS=':' read -ra extra <<< "${TC8_EXTRA_VSOMEIP_PATCHES:-}"
    for d in "${extra[@]}"; do
        [[ -n "$d" ]] || continue
        [[ -d "$d" ]] || die "TC8_EXTRA_VSOMEIP_PATCHES entry is not a directory: $d"
        echo "vsomeip-extra-patches $(hash_tree "$d")"
    done
    echo "vsomeip-cmake-args ${TC8_EXTRA_VSOMEIP_CMAKE_ARGS:-}"
    echo "cc $(first_line "${CC:-cc}" --version)"
    echo "cxx $(first_line "${CXX:-c++}" --version)"
    echo "libc $(first_line ldd --version)"
    echo "machine $(uname -m)"
}

stack_root="${TC8_SOMEIP_STACK_ROOT:-${XDG_CACHE_HOME:-$HOME/.cache}/tc8-harness/someip-stack}"

if [[ "$mode" != build || -z "$explicit_prefix" ]]; then
    manifest_text="$(manifest)"
    key="$(printf '%s\n' "$manifest_text" | sha256sum | cut -c1-20)"
fi
case "$mode" in
    key) echo "$key" >&3; exit 0 ;;
    prefix) echo "$stack_root/$key" >&3; exit 0 ;;
esac

# ---------------------------------------------------------------------------------------
# Host requirements, all named at once rather than one failure at a time.
missing=()
for tool in cmake make git curl tar unzip sha256sum flock quilt java; do
    command -v "$tool" >/dev/null || missing+=("$tool")
done
command -v "${CC:-cc}" >/dev/null || missing+=("${CC:-cc} (C compiler)")
command -v "${CXX:-c++}" >/dev/null || missing+=("${CXX:-c++} (C++ compiler)")
if ((${#missing[@]})); then
    die "missing on this host: ${missing[*]} (java: any runtime 8 or newer, for the CommonAPI generators)"
fi
java -version >/dev/null 2>&1 || die "java is on PATH but does not run: $(first_line java -version)"

case "$(uname -m)" in
    x86_64) generator_platform=linux-x86_64 ;;
    i?86) generator_platform=linux-x86 ;;
    *) die "the declared CommonAPI generators ship launchers for x86 Linux only, not $(uname -m)" ;;
esac

# ---------------------------------------------------------------------------------------
fetch_verified() {  # <url> <sha256> <dest>
    curl -fsSL --retry 3 -o "$3" "$1"
    echo "$2  $3" | sha256sum -c --quiet - || die "sha256 mismatch for $1"
}

fetch_commit() {  # <git url> <commit> <dest dir>
    git init -q "$3"
    git -C "$3" fetch -q --depth 1 "$1" "$2"
    git -C "$3" checkout -q --detach FETCH_HEAD
    [[ "$(git -C "$3" rev-parse HEAD)" == "$2" ]] || die "$1 did not give commit $2"
}

build_boost() {  # <prefix> <work>
    local version url sha libs
    version="$(decl boost version)"; url="$(decl boost url)"; sha="$(decl boost sha256)"
    libs="$(decl boost libraries | paste -sd, -)"
    log "Boost $version ($libs)"
    fetch_verified "$url" "$sha" "$2/boost.tar.gz"
    tar -xzf "$2/boost.tar.gz" -C "$2"
    (cd "$2/boost_${version//./_}" \
        && ./bootstrap.sh --prefix="$1" --with-libraries="$libs" \
        && ./b2 -j"$JOBS" -d0 variant=release link=shared threading=multi install)
}

# apply_series <patch dir> <source tree>: the patches the dir's `series` lists, in order.
apply_series() {
    local patch
    while IFS= read -r patch || [[ -n "$patch" ]]; do
        patch="${patch%%#*}"
        patch="${patch//[[:space:]]/}"
        [[ -n "$patch" ]] || continue
        log "  applying $patch"
        git -C "$2" apply "$1/$patch"
    done < "$1/series"
}

build_commonapi_runtime() {  # <component> <prefix> <work>
    local src="$3/$1" patches
    log "$1 $(decl "$1" version)"
    fetch_commit "$(decl "$1" git)" "$(decl "$1" commit)" "$src"
    patches="$(decl_optional "$1" patches)"
    [[ -z "$patches" ]] || apply_series "$REPO_ROOT/$patches" "$src"
    # $ORIGIN: the runtimes find each other and libvsomeip3 in their own directory, so
    # the prefix needs no ld.so configuration (setup-vsomeip.sh does the same).
    # CMAKE_POLICY_VERSION_MINIMUM: both runtimes declare cmake_minimum_required(2.8.12),
    # which CMake 4 refuses outright ("Compatibility with CMake < 3.5 has been removed");
    # this variable is CMake's own answer for such a project, and older CMake ignores it.
    # The package registry, both ways: CommonAPI's build calls export(PACKAGE), which
    # writes an entry into ~/.cmake/packages naming this temporary build tree, and every
    # later find_package of any project on the account consults those entries.
    # shellcheck disable=SC2016  # $ORIGIN is for the linker, not the shell
    cmake -S "$src" -B "$src/build" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$2" \
        -DCMAKE_PREFIX_PATH="$2" \
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
        -DCMAKE_EXPORT_NO_PACKAGE_REGISTRY=ON \
        -DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF \
        -DCMAKE_INSTALL_RPATH='$ORIGIN'
    cmake --build "$src/build" -j"$JOBS"
    cmake --install "$src/build"
}

install_generator() {  # <component> <program name> <prefix> <work>
    local dir="$3/share/$2"
    log "$1 $(decl "$1" version)"
    fetch_verified "$(decl "$1" url)" "$(decl "$1" sha256)" "$4/$2.zip"
    mkdir -p "$dir" "$3/bin"
    unzip -q "$4/$2.zip" -d "$dir"
    chmod +x "$dir/$2-$generator_platform"
    # A wrapper rather than a link: left alone, the Eclipse launcher writes into the
    # caller's home twice, a workspace (~/.commonapi-generator) and, because a finished
    # prefix is read-only, a configuration area (~/.eclipse/<install hash>), both shared
    # by every build on the account and outside any build tree. Each run gets its own
    # instead: -data for the workspace, and -configuration on a copy of the install's
    # configuration (config.ini and the bundle list, a few kilobytes). Removed after.
    cat > "$3/bin/$2" <<EOF
#!/bin/sh
# $2 $(decl "$1" version) from third_party/someip-stack.json (scripts/setup-someip-stack.sh).
install="\$(dirname "\$(readlink -f "\$0")")/../share/$2"
workspace="\$(mktemp -d)" || exit 1
cp -R "\$install/configuration" "\$workspace/configuration" && chmod -R u+w "\$workspace/configuration" \\
    || { rm -rf "\$workspace"; exit 1; }
"\$install/$2-$generator_platform" -configuration "\$workspace/configuration" -data "\$workspace/data" "\$@"
status=\$?
rm -rf "\$workspace"
exit \$status
EOF
    chmod +x "$3/bin/$2"
    # The Eclipse launcher answers -v with its version; checking it here proves the
    # launcher, the plug-ins and the Java runtime work together before anything uses them.
    local out
    out="$("$3/bin/$2" -v 2>&1)" || die "$2 -v failed: $out"
    grep -qF "$(decl "$1" version)" <<< "$out" || die "$2 -v did not report $(decl "$1" version): $out"
}

work=""
trap '[[ -z "$work" ]] || rm -rf "$work"' EXIT

build_stack() {  # <prefix>
    local prefix="$1"
    work="$(mktemp -d)"
    mkdir -p "$prefix"
    build_boost "$prefix" "$work"
    log "vsomeip (setup-vsomeip.sh)"
    "$SCRIPT_DIR/setup-vsomeip.sh" "$prefix"
    build_commonapi_runtime commonapi_core_runtime "$prefix" "$work"
    build_commonapi_runtime commonapi_someip_runtime "$prefix" "$work"
    install_generator commonapi_core_generator commonapi-core-generator "$prefix" "$work"
    install_generator commonapi_someip_generator commonapi-someip-generator "$prefix" "$work"
}

if [[ -n "$explicit_prefix" ]]; then
    mkdir -p "$explicit_prefix"
    explicit_prefix="$(cd "$explicit_prefix" && pwd)"
    build_stack "$explicit_prefix"
    log "done: $explicit_prefix"
    echo "$explicit_prefix" >&3
    exit 0
fi

# ---------------------------------------------------------------------------------------
# Keyed mode. One lock per key: a second build of the same key waits and then reuses the
# first one's prefix; builds of different keys run side by side.
prefix="$stack_root/$key"
mkdir -p "$stack_root"
exec 9>"$stack_root/$key.lock"
flock 9

make_writable() { chmod -R u+w "$1" 2>/dev/null || true; }

if [[ -f "$prefix/.complete" ]]; then
    log "reusing $prefix"
else
    if [[ -e "$prefix" ]]; then
        log "removing an unfinished build at $prefix"
        make_writable "$prefix"
        rm -rf "$prefix"
    fi
    log "building into $prefix (key $key)"
    build_stack "$prefix"
    printf '%s\n' "$manifest_text" > "$prefix/.manifest"
    chmod -R a-w "$prefix"
    # Written last: its presence is what makes a prefix finished, and its mtime is the
    # prefix's last use (see the sweep below).
    chmod u+w "$prefix"
    : > "$prefix/.complete"
    chmod a-w "$prefix"
fi
touch "$prefix/.complete"
flock -u 9

# Remove prefixes unused for KEEP_DAYS, and unfinished ones older than a day, unless a
# build holds their lock right now.
keep_days="${TC8_SOMEIP_STACK_KEEP_DAYS:-30}"
for other in "$stack_root"/*/; do
    other="${other%/}"
    [[ "$other" == "$prefix" ]] && continue
    other_key="$(basename "$other")"
    if [[ -f "$other/.complete" ]]; then
        [[ -n "$(find "$other/.complete" -mtime +"$keep_days" -print)" ]] || continue
    else
        [[ -n "$(find "$other" -maxdepth 0 -mtime +1 -print)" ]] || continue
    fi
    (
        exec 8>"$stack_root/$other_key.lock"
        flock -n 8 || exit 0
        log "removing $other (unused)"
        make_writable "$other"
        rm -rf "$other"
        rm -f "$stack_root/$other_key.lock"
    )
done

echo "$prefix" >&3
