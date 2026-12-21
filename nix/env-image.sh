# env-image: the image of the tc8-harness build environment, from its recipe to the
# lock that names it. Run it as scripts/tc8-env image <command>, which runs it from the
# repository root with the installed Nix or, where none is, in the nixos/nix image
# nix/image.lock names.
#
#   recipe     print the image's recipe: the hash part of its Nix store path, which
#              changes exactly when something the image is built from changes
#   bundle D   write the source of every store path the image holds into directory D
#   publish    build the image and its source and push both under the recipe's tag,
#              the source first (as <recipe>-source), unless the registry holds them
#   pin        write the digest published for the current recipe into nix/image.lock
#   check      fail unless nix/image.lock names the current recipe and the registry
#              holds the locked digest under that recipe's tag
#
# publish logs in to the registry when REGISTRY_USER and REGISTRY_TOKEN are set; the
# other commands read it anonymously, which a public repository allows.

[ -f flake.nix ] || { echo "env-image: run it from the repository root" >&2; exit 1; }
lock=nix/image.lock
system=x86_64-linux
# The repository, with its submodules, as git holds it. shallow=1: a CI checkout and a
# build machine's copy hold only recent history, and Nix otherwise refuses a shallow
# repository to count its commits, which nothing here reads.
flake="git+file://$PWD?shallow=1&submodules=1"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
auth=()
oras_auth=()

die() {
    echo "env-image: $*" >&2
    exit 1
}

# Column <n> of the lock's one line for <key>.
lock_field() {
    awk -v key="$1" -v col="$2" '
        $1 == key { value = $col; count++ }
        END { if (count != 1) exit 1; print value }' "$lock" \
        || die "$lock does not hold exactly one line for $1"
}

# The recipe names what the image is built from only while no derivation of the image
# reads the whole tree, as passing flake.nix's `self` would make every one do: then
# every commit would name a new image. Refused when one does.
recipe() {
    local out drv tree
    tree="$(nix flake metadata --json "$flake" | jq -r .path)"
    drv="$(nix eval --raw "$flake#packages.$system.image.drvPath")"
    nix derivation show --recursive "$drv^*" > "$work/recipe-graph.json"
    if jq -e --arg tree "${tree#/nix/store/}" '[.. | strings | select(contains($tree))] | length > 0' \
        "$work/recipe-graph.json" > /dev/null; then
        die "a derivation of the image reads the whole tree ($tree), so every commit would name a new image"
    fi
    out="$(nix eval --raw "$flake#packages.$system.image.outPath")"
    out="${out#/nix/store/}"
    echo "${out%%-*}"
}

login() {
    [ -n "${REGISTRY_USER:-}" ] || return 0
    [ -n "${REGISTRY_TOKEN:-}" ] || die "REGISTRY_USER is set without REGISTRY_TOKEN"
    printf '%s' "$REGISTRY_TOKEN" | skopeo login --authfile "$work/auth.json" \
        --username "$REGISTRY_USER" --password-stdin "$1"
    auth=(--authfile "$work/auth.json")
    oras_auth=(--registry-config "$work/auth.json")
}

# The digest the registry holds under <reference>, or nothing when it holds no such
# tag. Any other failure (the network, a refused login) stops the script, so an
# unreachable registry is never read as a missing tag.
registry_digest() {
    if skopeo inspect --raw "${auth[@]}" "docker://$1" > "$work/manifest" 2> "$work/inspect.err"; then
        skopeo manifest-digest "$work/manifest"
        return
    fi
    case "$(cat "$work/inspect.err")" in
        *"manifest unknown"* | *"MANIFEST_UNKNOWN"* | *"name unknown"* | *"NAME_UNKNOWN"*) return 0 ;;
    esac
    die "cannot read $1: $(cat "$work/inspect.err")"
}

# The source of every store path the image holds: for each derivation with an output
# in the image, the files it reads from the store directly (its builder scripts and
# patches, the directories this repository passes it) and the outputs of the
# fixed-output derivations it reads (the archives and checkouts a build fetches).
# Each source is one .tar.gz in <dir>, named after its store path; index.tsv maps every
# image path to its sources. The build instructions, nixpkgs at the pinned revision
# and this repository, are in it as well.
bundle() {
    local dir="$1" closure imgdrv deriver name
    mkdir -p "$dir"
    closure="$(nix build --no-link --print-out-paths "$flake#packages.$system.image-closure")"
    imgdrv="$(nix eval --raw "$flake#packages.$system.image.drvPath")"
    nix derivation show --recursive "$imgdrv^*" > "$work/graph.json"
    sed 's|^/nix/store/||' "$closure/store-paths" > "$work/held"

    # Lines: <image path> TAB <source path> TAB <fixed-output derivation, or ->.
    jq -r --rawfile held "$work/held" '
        def base: ltrimstr("/nix/store/");
        def outpaths($d): [$d.outputs | to_entries[] | (.value.path // $d.env[.key] // empty) | base];
        def fixed($d): [$d.outputs[] | has("hash")] | any;
        ($held | split("\n") | map(select(length > 0) | {(.): true}) | add) as $in_image
        | .derivations as $drvs
        | $drvs | to_entries[] | .value as $d
        | [outpaths($d)[] | select($in_image[.])] as $mine
        | select($mine | length > 0)
        | ([$d.inputs.srcs[] | base | [., "-"]]
           + [$d.inputs.drvs | keys[] as $k | ($drvs[$k] // empty)
              | select(fixed(.)) | outpaths(.)[] | [., $k]]) as $sources
        | $mine[] as $p | $sources[] | [$p, .[0], .[1]] | @tsv
    ' "$work/graph.json" > "$work/pairs"

    # Every path the image holds is some derivation's output in the graph, or a file
    # added to the store as it is (a script nixpkgs copies in by its path), which no
    # derivation builds and which is its own source. Anything else would leave a
    # source out of the bundle unseen.
    jq -r '.derivations as $drvs | $drvs[] | . as $d
        | $d.outputs | to_entries[] | (.value.path // $d.env[.key] // empty)
        | ltrimstr("/nix/store/")' "$work/graph.json" | sort -u > "$work/produced"
    sort -u "$work/held" > "$work/held.sorted"
    comm -23 "$work/held.sorted" "$work/produced" > "$work/added"
    while IFS= read -r name; do
        deriver="$(nix-store --query --deriver "/nix/store/$name")"
        [ "$deriver" = unknown-deriver ] \
            || die "no derivation in the image's graph produces $name, which $deriver built"
        printf '%s\t%s\t-\n' "$name" "$name" >> "$work/pairs"
    done < "$work/added"

    # The fetched sources are not in the store until fetched: a substituted output
    # never needed them.
    awk -F '\t' '$3 != "-" { print "/nix/store/" $3 "^*" }' "$work/pairs" | sort -u > "$work/fetch"
    if [ -s "$work/fetch" ]; then
        xargs nix build --no-link < "$work/fetch"
    fi

    nix flake archive --json "$flake" > "$work/archive.json"
    jq -r '"(build instructions)\t" + (.path | ltrimstr("/nix/store/")) + "\t-",
           "(build instructions)\t" + (.inputs.nixpkgs.path | ltrimstr("/nix/store/")) + "\t-"' \
        "$work/archive.json" >> "$work/pairs"

    {
        printf '# The source of every store path the image holds.\n'
        printf '# <image path> TAB <source>, one line per pair; each source is <source>.tar.gz here.\n'
        awk -F '\t' '{ print $1 "\t" $2 }' "$work/pairs" | sort -u
    } > "$dir/index.tsv"
    awk -F '\t' '{ print $2 }' "$work/pairs" | sort -u > "$work/sources"
    while IFS= read -r name; do
        tar --sort=name --mtime=@1 --owner=0 --group=0 --numeric-owner \
            -C /nix/store -cf - "$name" | gzip -n > "$dir/$name.tar.gz"
    done < "$work/sources"
    echo "env-image: $(wc -l < "$work/sources") sources for $(wc -l < "$work/held") store paths, $(du -sh "$dir" | cut -f1) in $dir"
}

publish() {
    local repo tag image digest
    repo="$(lock_field "$system" 3)"
    tag="$(recipe)"
    login "${repo%%/*}"
    printf '%s\n' '{"default": [{"type": "insecureAcceptAnything"}]}' > "$work/policy.json"

    digest="$(registry_digest "$repo:$tag")"
    if [ -n "$digest" ]; then
        [ -n "$(registry_digest "$repo:$tag-source")" ] \
            || die "$repo:$tag is published without $repo:$tag-source"
        echo "env-image: $repo:$tag is already published as $digest"
        return
    fi

    image="$(nix build --no-link --print-out-paths "$flake#packages.$system.image")"
    bundle "$work/source"
    # The source first, so that the image is never published without it.
    (
        cd "$work/source" || exit 1
        oras push "${oras_auth[@]}" --artifact-type application/vnd.tc8-harness.env-source.v1 \
            "$repo:$tag-source" index.tsv:text/tab-separated-values ./*.tar.gz
    )
    skopeo copy --policy "$work/policy.json" "${auth[@]}" "docker-archive:$image" "docker://$repo:$tag"
    digest="$(registry_digest "$repo:$tag")"
    [ -n "$digest" ] || die "$repo:$tag was pushed but the registry does not hold it"
    echo "env-image: published $repo:$tag as $digest; run pin and commit nix/image.lock"
}

pin() {
    local repo tag digest
    repo="$(lock_field "$system" 3)"
    tag="$(recipe)"
    digest="$(registry_digest "$repo:$tag")"
    [ -n "$digest" ] \
        || die "$repo:$tag is not published: the env-image workflow publishes it once this tree is on main"
    awk -v key="$system" -v tag="$tag" -v digest="$digest" \
        '$1 == key { $2 = tag; $4 = digest } { print }' "$lock" > "$work/lock"
    cat "$work/lock" > "$lock"
    echo "env-image: $lock: $system $tag $repo $digest"
}

check() {
    local repo tag locked digest published
    repo="$(lock_field "$system" 3)"
    locked="$(lock_field "$system" 2)"
    digest="$(lock_field "$system" 4)"
    tag="$(recipe)"
    [ "$locked" = "$tag" ] \
        || die "$lock names the environment $locked, but this tree builds $tag: once the env-image workflow has published $tag, run 'scripts/tc8-env image pin' and commit $lock"
    published="$(registry_digest "$repo:$tag")"
    [ "$published" = "$digest" ] \
        || die "$lock pins $repo:$tag to $digest, but the registry holds ${published:-nothing} under that tag"
    echo "env-image: $lock names this tree's environment, $repo:$tag as $digest"
}

case "${1:-}" in
    recipe) recipe ;;
    bundle)
        [ $# -eq 2 ] || die "usage: env-image bundle <dir>"
        bundle "$2"
        ;;
    publish) publish ;;
    pin) pin ;;
    check) check ;;
    *) die "usage: env-image recipe | bundle <dir> | publish | pin | check" ;;
esac
