#!/bin/sh
# `inject-tree` on an overlay root: the deferred directory pass must not depend on a directory's
# `st_ino`.
#
# On an overlay whose upper and lower layers are on different filesystems (the instance roots the
# helper builds) with xino disabled, overlayfs hands every directory a non-persistent inode number
# from a per-mount counter (`ovl_map_ino` -> `ovl_next_ino`). If the overlay inode is evicted from
# the cache between the member pass and the final pass, the same path reports a different
# `(st_dev, st_ino)` and the old code failed with
#   ginux-image: inject-tree: destination changed during injection: ...
# (exit 75) although nothing was replaced.
#
# The smallest tree that reaches a deferred directory is one directory and one file. As root the
# test pauses the injector after it has written the tree (it is blocked reading the trailing
# zeros), drops the inode caches, and completes the stream: before the fix the final pass reopened
# the path, saw the new non-persistent number, and failed; now the mode and time are applied
# through the descriptor kept since creation.
#
# Without root the same cache eviction is forced by a memory cgroup (systemd-run --user) and a
# larger tree; the injector runs in a user namespace that maps the workload uid 65534, so it takes
# its real drop-privilege path. Exit 77 when the host cannot provide the overlay, the cgroup, or
# the uid mapping.
#
# usage: test-inject-tree-overlay.sh GINUX_IMAGE
set -eu

usage() {
    printf '%s\n' 'usage: test-inject-tree-overlay.sh GINUX_IMAGE' >&2
    exit 64
}
notice() {
    printf '%s\n' "$*" >&2
    exit 77
}
fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}
pass() {
    printf 'PASS: %s\n' "$*"
}

MTIME=1700000000
# A tree this size forces inode eviction with the memory cap below; the directory under test is
# written first so it is the first inode the pressure evicts.
FILLERS=10000
MEMORY_MAX=48M

# The second entry point, run inside the mount namespace (and, without root, the memory cgroup).
if test "${1-}" = --inner; then
    shift
    mode=$1
    image=$2
    tar=$3
    work=$4
    lower=$work/lower
    upper=$work/upper
    merged=$work/merged
    err=$work/err

    mkdir -p "$lower" "$upper" "$merged"
    mount -t tmpfs tmpfs "$upper" 2>/dev/null ||
        notice 'cannot mount a tmpfs upper layer'
    # The injector drops to uid 65534; the root and the upper layer must let it write.
    chown 65534:65534 "$lower" "$upper"
    mkdir -p "$upper/up" "$upper/work"
    chown 65534:65534 "$upper/up"
    mount -t overlay overlay -o \
        "lowerdir=$lower,upperdir=$upper/up,workdir=$upper/work,redirect_dir=off,metacopy=off,index=off,xino=off,nosuid" \
        "$merged" 2>/dev/null ||
        notice 'cannot mount an overlay root (no overlay support)'

    status=0
    if test "$mode" = root; then
        # Keep the writer open after the whole archive: the injector consumes the end-of-archive
        # block, blocks in the trailing check, and has released every directory descriptor.
        mkfifo "$work/pipe"
        "$image" inject-tree "$merged" 1000000 1000 4096 /inputs/x \
            <"$work/pipe" >"$work/out" 2>"$err" &
        pid=$!
        exec 9>"$work/pipe"
        cat "$tar" >&9
        tries=0
        # The file below the directory means the directory member was fully processed and its
        # descriptor closed.
        while ! test -e "$upper/up/inputs/x/a/f"; do
            tries=$((tries + 1))
            test "$tries" -lt 200 || fail 'the injector did not create the tree'
            sleep 0.05
        done
        # The injector is now blocked reading the trailing zeros; the directory inode is unused.
        sleep 0.2
        echo 2 >/proc/sys/vm/drop_caches 2>/dev/null ||
            notice 'cannot drop the inode caches'
        exec 9>&-
        wait "$pid" || status=$?
    else
        "$image" inject-tree "$merged" 1000000000 1000000 4096 /inputs/x \
            <"$tar" >"$work/out" 2>"$err" || status=$?
    fi

    if test "$status" -ne 0; then
        fail "inject-tree exited $status: $(cat "$err")"
    fi
    base=$merged/inputs/x
    test "$(stat -c %a "$base/a")" = 755 ||
        fail "directory mode is $(stat -c %a "$base/a"), not 755"
    test "$(stat -c %Y "$base/a")" = "$MTIME" ||
        fail "directory time is $(stat -c %Y "$base/a"), not $MTIME"
    test "$(cat "$base/a/f")" = x || fail 'the file below the directory is missing'
    pass 'directory mode and time are applied without reopening the overlay path'
    exit 0
fi

test "$#" -eq 1 || usage
test -x "$1" || {
    printf '%s\n' "$1: not an executable" >&2
    exit 64
}
image=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
script_dir=$(cd "$(dirname "$0")" && pwd)
script=$script_dir/$(basename "$0")

grep -qw overlay /proc/filesystems 2>/dev/null ||
    notice 'this host has no overlay filesystem'

work=$(mktemp -d "${TMPDIR:-/tmp}/ginux-inject-overlay.XXXXXX") ||
    notice 'cannot make a work directory'
trap 'rm -rf --one-file-system "$work"' 0 HUP INT TERM

uid=$(id -u)
fillers=0
test "$uid" -eq 0 || fillers=$FILLERS
tar=$work/tree.tar
python3 - "$tar" "$fillers" <<'EOF' || notice 'cannot write the test tar'
import io
import sys
import tarfile

out, fillers = sys.argv[1], int(sys.argv[2])
with tarfile.open(out, "w", format=tarfile.GNU_FORMAT) as archive:
    def directory(name):
        member = tarfile.TarInfo(name)
        member.type = tarfile.DIRTYPE
        member.mode = 0o755
        member.mtime = 1700000000
        archive.addfile(member)

    def file(name):
        member = tarfile.TarInfo(name)
        member.size = 1
        member.mode = 0o644
        member.mtime = 1700000000
        archive.addfile(member, io.BytesIO(b"x"))

    # The directory under test first: the final pass visits it first as well.
    directory("a/")
    file("a/f")
    for index in range(fillers):
        directory("d%06d/" % index)
        file("d%06d/f" % index)
EOF

if test "$uid" -eq 0; then
    unshare -m true 2>/dev/null || notice 'cannot create a mount namespace'
    unshare -m sh "$script" --inner root "$image" "$tar" "$work"
    exit $?
fi

# Unprivileged: a memory cgroup forces the eviction, and a user namespace maps uid 65534 so the
# injector runs its real privilege drop.
command -v systemd-run >/dev/null 2>&1 || notice 'systemd-run is needed without root'
command -v newuidmap >/dev/null 2>&1 || notice 'newuidmap is needed without root'
command -v newgidmap >/dev/null 2>&1 || notice 'newgidmap is needed without root'
unshare --help 2>&1 | grep -q -- '--map-users' ||
    notice 'unshare has no --map-users'

user=$(id -un)
subuid=$(awk -F: -v u="$user" '$1 == u { print $2 ":" $3; exit }' /etc/subuid)
subgid=$(awk -F: -v u="$user" '$1 == u { print $2 ":" $3; exit }' /etc/subgid)
test -n "$subuid" && test -n "$subgid" ||
    notice 'the user has no subordinate uid/gid range for the workload uid'
uid_start=${subuid%%:*}
uid_count=${subuid##*:}
gid_start=${subgid%%:*}
gid_count=${subgid##*:}
test "$uid_count" -gt 65534 && test "$gid_count" -gt 65534 ||
    notice 'the subordinate range cannot map uid/gid 65534'

systemd-run --user --scope -q -p "MemoryMax=$MEMORY_MAX" -- true 2>/dev/null ||
    notice 'a memory-capped user scope is not available'

status=0
systemd-run --user --scope -q -p "MemoryMax=$MEMORY_MAX" -- \
    unshare --user --map-users="0:$uid:1" --map-users="65534:$((uid_start + 65534)):1" \
    --map-groups="0:$(id -g):1" --map-groups="65534:$((gid_start + 65534)):1" -m \
    sh "$script" --inner pressure "$image" "$tar" "$work" || status=$?
exit "$status"
