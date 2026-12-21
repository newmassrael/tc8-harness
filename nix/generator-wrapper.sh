#!@shell@
# @program@ @version@ (third_party/someip-stack.json), run on the pinned Java runtime
# through the archive's Equinox launcher jar. Left to its defaults, Eclipse keeps a
# workspace and a configuration area in the caller's home, shared by every build on the
# account; this run gets its own, removed when it ends. The configuration area starts
# as a copy of the install's (config.ini and the bundle list, a few kilobytes).
workspace="$(@coreutils@/bin/mktemp -d)" || exit 1
trap '@coreutils@/bin/rm -rf "$workspace"' EXIT
@coreutils@/bin/cp -R "@install@/configuration" "$workspace/configuration" || exit 1
@coreutils@/bin/chmod -R u+w "$workspace/configuration" || exit 1
@java@/bin/java -Xms768m -Xmx1024m -jar "@launcher@" \
    -install "@install@" \
    -configuration "$workspace/configuration" \
    -data "$workspace/data" \
    "$@"
