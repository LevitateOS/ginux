#!/bin/sh
# Overlay roots and capped work storage (design 09, REC-20 and REC-14).
#
# usage (as root): test-overlay-root.sh GINUX_RUNTIME GINUX_CLI GINUX_IMAGE HELPER OVERLAY_FIXTURE
#
# OVERLAY_FIXTURE is tests/fixtures/overlay-fixture.c built freestanding
# (`make build-overlay-fixture`). Everything lives in private state roots
# under /var/lib; nothing touches /var/lib/ginux. Cases:
#
#  1. create, inject (sealed), start, extract and delete on an overlay root;
#  2. two instances of one image at once, each with its own upper layer;
#  3. a workload reads 16 bytes from /dev/zero and /dev/urandom (no nodev);
#  4. an image with an extra device node (dev/sda) gives a prepared base with
#     only the five nodes prepare-root makes;
#  5. a workload that writes past its cap gets ENOSPC, and status reports the
#     work space full;
#  6. three instances whose caps together exceed the free space of a small
#     state file system: the second is clamped with the notice, the third is
#     refused (75) with the message, and --work-overcommit lets it in;
#  7. delete after the helper of a running instance was killed leaves no
#     mount and no loop device;
#  8. the sweep leaves an instance alone while its owner process lives and
#     removes it once the owner is killed; it also releases the staging of a
#     killed import;
#  9. prune --keep removes the tree of a digest not kept and leaves a tree a
#     live instance uses;
# 10. a reboot simulation (every mount of the instance undone): start, inject
#     and extract refuse with 65 and the message, delete succeeds.
#
# Exit 77 when the host has no overlay or loop-device support (the helper's
# notice line); the existing test-multi-instance.sh and
# test-instance-suite.sh are run separately and must pass unchanged.
set -eu

if test "$#" -ne 5 || test "$(id -u)" -ne 0; then
    printf '%s\n' 'usage (as root): test-overlay-root.sh GINUX_RUNTIME GINUX_CLI GINUX_IMAGE HELPER OVERLAY_FIXTURE' >&2
    exit 64
fi
scripts=$(cd "$(dirname "$0")" && pwd)
repository=$(dirname "$scripts")

work=$(mktemp -d /var/lib/ginux-overlay-test.XXXXXX)
chmod 755 "$work"
# The workload drops to uid 65534 and must be able to execute the copies.
mkdir -m 755 "$work/bin"
install -m 755 "$1" "$work/bin/ginux-runtime"
install -m 755 "$3" "$work/bin/ginux-image"
install -m 755 "$4" "$work/bin/ginux-helper"
cli=$(realpath "$2")
fixture=$(realpath "$5")
# sudo resets the environment; the wrapper restores the tool paths.
cat >"$work/bin/helper-wrapper" <<EOF
#!/bin/sh
GINUX_RUNTIME='$work/bin/ginux-runtime'
GINUX_IMAGE_TOOL='$work/bin/ginux-image'
export GINUX_RUNTIME GINUX_IMAGE_TOOL
exec '$work/bin/ginux-helper' "\$@"
EOF
chmod 755 "$work/bin/helper-wrapper"
GINUX_INSTANCE_HELPER=$work/bin/helper-wrapper
export GINUX_INSTANCE_HELPER

state=$work/state
small=$work/small
failures=0
background=

cleanup() {
    for pid in $background; do kill -9 "$pid" 2>/dev/null || true; done
    for root in "$state" "$small/state"; do
        for instance in "$root"/instances/*; do
            test -d "$instance" || continue
            "$GINUX_INSTANCE_HELPER" --protocol 1 --state-root "$root" --run-root "$root/run" \
                stop "$(basename "$instance")" >/dev/null 2>&1 || true
            "$GINUX_INSTANCE_HELPER" --protocol 1 --state-root "$root" --run-root "$root/run" \
                delete "$(basename "$instance")" >/dev/null 2>&1 || true
        done
    done
    grep -F " $work/" /proc/self/mounts | awk '{ print $2 }' | sort -r |
        while read -r mount; do umount -l "$mount" 2>/dev/null || true; done
    for image in "$work"/small.img $(find "$work" -name work.img 2>/dev/null); do
        for loop in $(losetup -n -O NAME -j "$image" 2>/dev/null); do
            losetup -d "$loop" 2>/dev/null || true
        done
    done
    rm -rf --one-file-system "$work"
}
trap cleanup 0 HUP INT TERM

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    failures=$((failures + 1))
}

pass() {
    printf 'PASS: %s\n' "$*"
}

check() {
    label=$1
    shift
    if "$@"; then pass "$label"; else fail "$label"; fi
}

# STATE ARGUMENTS...: the CLI on a private state root.
ginux_on() {
    root=$1
    shift
    "$cli" --state-root "$root" "$@"
}

ginux() {
    ginux_on "$state" "$@"
}

# STATE ARGUMENTS...: the helper itself, for the verbs the CLI does not pass
# (import --owner/--work-overcommit, prune).
helper_on() {
    root=$1
    shift
    "$GINUX_INSTANCE_HELPER" --protocol 1 --state-root "$root" --run-root "$root/run" "$@"
}

# PID: no such process, or one that only waits to be reaped.
process_gone() {
    test -d "/proc/$1" || return 0
    test "$(awk '{ sub(/.*\) /, ""); print $1 }' "/proc/$1/stat" 2>/dev/null || true)" = Z
}

instance_mounts() {
    grep -F " $1/" /proc/self/mounts | awk '{ print $2 }' || true
}

no_mounts_left() {
    test -z "$(instance_mounts "$1")"
}

no_loop_left() {
    test -z "$(losetup -n -O BACK-FILE 2>/dev/null | grep -F "$1/" || true)"
}

status_field() {
    ginux_on "$1" status "$2" --format json | python3 -c '
import json, sys
value = json.load(sys.stdin)
for key in sys.argv[1].split("."):
    value = value.get(key) if isinstance(value, dict) else None
print("null" if value is None else value)' "$3"
}

set_scenario() {
    printf '%s' "$3" >"$1/instances/$2/root/scenario"
}

# The image: the fixture as /usr/bin/bash, a file to extract, and an extra
# device node the prepared base must not keep.
image_dir=$work/image
mkdir "$image_dir"
manifest=$(python3 "$scripts/oci-test-layout.py" "$image_dir" \
    dir:bin:755 dir:etc:755 dir:usr:755 dir:usr/bin:755 dir:dev:755 dir:out:755 \
    "file:usr/bin/bash:755:$fixture" text:scenario:644:w text:out/hello.txt:644:hello \
    char:dev/sda:8:0)
reference="local/overlay-test@sha256:$manifest"

# The recipe: the native template naming the image, with room for the
# workload's files and devices.
recipe() {
    sed -e "s|^root = .*|root = \"$reference\"|" -e 's|^init = .*|init = "/usr/bin/bash"|' \
        -e "s|^\\[storage\\]\$|[storage]\\nwork_max_bytes = $1|" \
        "$repository/config/instance-gate5.toml"
    printf '%s\n' '[contract.filesystem]' 'read = ["/"]' 'write = ["/"]' 'create = ["/"]' \
        '[contract.devices]' 'read = ["/dev/zero", "/dev/urandom"]'
}

mkdir -p "$state"
chmod 755 "$state"
ginux import-image "$image_dir/layout.tar" >"$work/import-image.out"
check 'import-image prints the manifest digest' \
    test "$(cat "$work/import-image.out")" = "sha256:$manifest"
recipe 1073741824 >"$work/recipe-1g.toml"
recipe 268435456 >"$work/recipe-256m.toml"

# 1. Create, inject, start, extract, delete.
ginux import one "$work/recipe-1g.toml" >/dev/null 2>"$work/one.err"
if grep -Fq 'storage is not capped on this host' "$work/one.err"; then
    printf 'SKIP: %s\n' "$(cat "$work/one.err")" >&2
    exit 77
fi
one=$state/instances/one
check '1: the root is a mount point' mountpoint -q "$one/root"
check '1: the work image is mounted' mountpoint -q "$one/scratch"
check '1: the storage record names the digest, the cap and the requested cap' \
    test "$(cat "$one/storage")" = "overlay $manifest 1073741824 1073741824"
check '1: the prepared base exists' test -d "$state/cache/prepared/sha256/$manifest"
check '1: import leaves cache open to other users' \
    test "$(stat -c '%a' "$state/cache")" = 755
check '1: the prepared bases are root-only' \
    test "$(stat -c '%a' "$state/cache/prepared")" = 700
check '1: the work image is sparse and root-only' \
    test "$(stat -c '%a %u' "$one/work.img")" = '600 0'
mkdir -p "$work/inject/sub"
printf 'sealed input\n' >"$work/inject/sub/note"
chmod 644 "$work/inject/sub/note"
tar -C "$work/inject" -cf "$work/inject.tar" sub
check '1: inject --seal' ginux inject one --input "$work/inject.tar" --into /inputs --seal
check '1: sealed member is root-owned without write bits' \
    test "$(stat -c '%u:%g %a' "$one/root/inputs/sub/note")" = '0:0 444'
check '1: sealed PATH is root-owned without write bits' \
    test "$(stat -c '%u:%g %a' "$one/root/inputs")" = '0:0 555'
set_scenario "$state" one w
printf 'upper only\n' >"$one/root/upper-only"
check '1: start --wait exits 0' ginux start one --wait
check '1: extract /out' ginux extract one --output "$work/one-out.tar" /out
check '1: the extracted archive holds out/hello.txt' \
    sh -c "tar -tf '$work/one-out.tar' | grep -qx 'out/hello.txt'"
check '1: a write into the root stays out of the prepared base' \
    test ! -e "$state/cache/prepared/sha256/$manifest/upper-only"
check '1: delete' ginux delete one
check '1: no mount left after delete' no_mounts_left "$one"
check '1: no loop device left after delete' no_loop_left "$one"
check '1: the instance is gone' test ! -e "$one"

# 2. Two instances of one image at once.
ginux import two-a "$work/recipe-256m.toml" >/dev/null 2>&1
ginux import two-b "$work/recipe-256m.toml" >/dev/null 2>&1
printf 'only in a\n' >"$state/instances/two-a/root/marker"
check '2: a write in one upper layer is not seen by the other' \
    test ! -e "$state/instances/two-b/root/marker"
set_scenario "$state" two-a p
set_scenario "$state" two-b w
ginux start two-a --wait &
running=$!
background="$background $running"
sleep 2
check '2: the second instance runs while the first does' ginux start two-b --wait
kill -INT "$running" 2>/dev/null || true
wait "$running" 2>/dev/null || true
ginux delete two-a >/dev/null 2>&1 || { ginux stop two-a >/dev/null 2>&1 || true; ginux delete two-a; }
check '2: delete the second' ginux delete two-b

# 3. Devices on the overlay root.
ginux import devices "$work/recipe-256m.toml" >/dev/null 2>&1
set_scenario "$state" devices d
check '3: /dev/zero and /dev/urandom read 16 bytes each' ginux start devices --wait
ginux delete devices >/dev/null

# 4. The prepared base keeps only the five device nodes.
nodes=$(find "$state/cache/prepared/sha256/$manifest/dev" -mindepth 1 -maxdepth 1 \
    \( -type c -o -type b \) -printf '%f\n' | LC_ALL=C sort | tr '\n' ' ')
check "4: only console null random urandom zero in the base (found: $nodes)" \
    test "$nodes" = 'console null random urandom zero '

# 5. Writing past the cap.
ginux import full "$work/recipe-256m.toml" >/dev/null 2>&1
set_scenario "$state" full f
set +e
ginux start full --wait
code=$?
set -e
check "5: the workload got ENOSPC (exit $code)" test "$code" -eq 28
free=$(status_field "$state" full work.free_bytes)
check "5: status reports the work space full (free_bytes $free)" test "$free" -lt 16777216
check '5: status reports the cap' test "$(status_field "$state" full work.max_bytes)" = 268435456
check '5: status reports the requested cap' \
    test "$(status_field "$state" full work.requested_bytes)" = 268435456
inodes=$(status_field "$state" full work.free_inodes)
check "5: status reports the free inodes ($inodes)" test "$inodes" -gt 0
ginux delete full >/dev/null

# 6. Caps beyond the free space, on a small state file system.
mkdir -m 755 "$small" "$small/state"
truncate -s 3G "$work/small.img"
mkfs.ext4 -q -m 0 "$work/small.img"
mount -o loop "$work/small.img" "$small/state"
chmod 755 "$small/state"
ginux_on "$small/state" import-image "$image_dir/layout.tar" >/dev/null
check '6: the first 1 GiB run fits' ginux_on "$small/state" import c1 "$work/recipe-1g.toml"
ginux_on "$small/state" import c2 "$work/recipe-1g.toml" >/dev/null 2>"$work/c2.err" || true
check '6: the second run is clamped with the notice' grep -Fq "the run's work space is " "$work/c2.err"
check '6: status shows the clamp (max_bytes below requested_bytes)' \
    test "$(status_field "$small/state" c2 work.max_bytes)" -lt \
    "$(status_field "$small/state" c2 work.requested_bytes)"
set +e
ginux_on "$small/state" import c3 "$work/recipe-1g.toml" >/dev/null 2>"$work/c3.err"
code=$?
set -e
check "6: the third run is refused with 75 (exit $code)" test "$code" -eq 75
check '6: the refusal names the free space and the way forward' \
    grep -Fq 'or run again with --work-overcommit.' "$work/c3.err"
check '6: --work-overcommit lets the third run in' \
    helper_on "$small/state" import c3 "$work/recipe-1g.toml" --work-overcommit
for name in c1 c2 c3; do ginux_on "$small/state" delete "$name" >/dev/null 2>&1 || true; done
umount "$small/state"

# 7. Delete after a killed helper.
ginux import killed "$work/recipe-256m.toml" >/dev/null 2>&1
set_scenario "$state" killed p
setsid "$cli" --state-root "$state" start killed --wait &
running=$!
background="$background $running"
sleep 2
pkill -9 -s "$running" 2>/dev/null || kill -9 "$running" 2>/dev/null || true
wait "$running" 2>/dev/null || true
ginux stop killed >/dev/null 2>&1 || true
check '7: delete after a killed helper' ginux delete killed
check '7: no mount left' no_mounts_left "$state/instances/killed"
check '7: no loop device left' no_loop_left "$state/instances/killed"

# 8. The sweep.
sleep 3600 &
owner=$!
background="$background $owner"
owner_start=$(awk '{ sub(/.*\) /, ""); split($0, f, " "); print f[20] }' "/proc/$owner/stat")
helper_on "$state" import owned "$work/recipe-256m.toml" --owner "$owner" "$owner_start" >/dev/null
helper_on "$state" list >/dev/null 2>"$work/sweep-alive.err"
check '8: the sweep leaves an instance alone while its owner lives' test -d "$state/instances/owned"
kill -9 "$owner"
wait "$owner" 2>/dev/null || true
helper_on "$state" list >/dev/null 2>"$work/sweep-dead.err"
check '8: the sweep deletes it once the owner is gone' test ! -e "$state/instances/owned"
check '8: the sweep says so' grep -Fq 'Deleted the instance owned: its owner process is gone.' \
    "$work/sweep-dead.err"
check '8: no mount left by the sweep' no_mounts_left "$state/instances/owned"
# The staging of an import whose helper is killed. The import must be caught
# between the mount of its staging and its final rename, so the helper is
# stopped the moment both are seen, then killed. helper_on is a shell
# function, so the background job is a subshell and not the helper: the
# process to kill is the one the staging's own importer file names
# ("PID STARTTIME"), the one the sweep of another helper checks.
# Only a mount point counts as a staging mount: the options of the overlay of
# an imported instance keep naming its old .create: directory for good.
staging_mounted() {
    awk -v prefix="$1/" 'index($2, prefix) == 1 { found = 1 } END { exit !found }' /proc/self/mounts
}

# Sets caught_pid and caught_dir to a staging that is mounted and names its importer.
catch_staging() {
    caught_pid=
    caught_dir=
    for importer_file in "$state"/instances/.create:*/importer; do
        test -f "$importer_file" || continue
        candidate=${importer_file%/importer}
        staging_mounted "$candidate" || continue
        caught_pid=$(awk '{ print $1 }' "$importer_file" 2>/dev/null || true)
        caught_dir=$candidate
    done
}

descendants() {
    for child in $(pgrep -P "$1" 2>/dev/null || true); do
        printf '%s\n' "$child"
        descendants "$child"
    done
}

caught_pid=
caught_dir=
caught_mounted=
for attempt in $(seq 1 20); do
    helper_on "$state" import staged "$work/recipe-256m.toml" >/dev/null 2>&1 &
    importer=$!
    background="$background $importer"
    polls=0
    while test "$polls" -lt 20000; do
        catch_staging
        test -n "$caught_pid" && break
        kill -0 "$importer" 2>/dev/null || break
        polls=$((polls + 1))
    done
    if test -n "$caught_pid"; then
        background="$background $caught_pid"
        kill -STOP "$caught_pid" 2>/dev/null || true
        if kill -0 "$caught_pid" 2>/dev/null && test -d "$caught_dir" && staging_mounted "$caught_dir"; then
            caught_mounted=yes
            break
        fi
        kill -CONT "$caught_pid" 2>/dev/null || true
    fi
    # The import got through first: reap it, remove the instance, try again.
    wait "$importer" 2>/dev/null || true
    helper_on "$state" delete staged >/dev/null 2>&1 || true
    caught_pid=
done
check '8: the staging of an import is caught, mounted, naming its importer' test -n "$caught_pid"
check '8: the staging was mounted when its importer died' test "$caught_mounted" = yes
if test -n "$caught_pid"; then
    children=$(descendants "$caught_pid")
    background="$background $children"
    kill -9 "$caught_pid" 2>/dev/null || true
    for _ in $(seq 1 100); do
        process_gone "$caught_pid" && break
        sleep 0.1
    done
    check '8: the killed importer is gone' process_gone "$caught_pid"
    # Its children (mount, mkfs, the image tools) may outlive it. Wait for
    # them before the sweep: one that still mounts into the staging after the
    # sweep would be a weakness of the sweep.
    for child in $children; do
        if ! process_gone "$child"; then
            printf 'NOTE: child %s (%s) of the killed importer outlived it\n' "$child" \
                "$(cat "/proc/$child/comm" 2>/dev/null || true)"
        fi
        for _ in $(seq 1 100); do
            process_gone "$child" && break
            sleep 0.1
        done
        check "8: child $child of the killed importer finished before the sweep" process_gone "$child"
    done
fi
kill -9 "$importer" 2>/dev/null || true
wait "$importer" 2>/dev/null || true
helper_on "$state" list >/dev/null 2>&1
check '8: the sweep releases the staging of a killed import' \
    sh -c "! awk -v prefix='$state/instances/.create:' 'index(\$2, prefix) == 1 { found = 1 } END { exit !found }' /proc/self/mounts && ! ls -d '$state'/instances/.create:* >/dev/null 2>&1"
helper_on "$state" delete staged >/dev/null 2>&1 || true

# 9. prune --keep.
other_dir=$work/other
mkdir "$other_dir"
other=$(python3 "$scripts/oci-test-layout.py" "$other_dir" \
    dir:bin:755 dir:usr:755 dir:usr/bin:755 "file:usr/bin/bash:755:$fixture" text:scenario:644:w)
ginux import-image "$other_dir/layout.tar" >/dev/null
sed "s|$manifest|$other|" "$work/recipe-256m.toml" >"$work/recipe-other.toml"
ginux import other "$work/recipe-other.toml" >/dev/null 2>&1
ginux delete other >/dev/null
ginux import live "$work/recipe-256m.toml" >/dev/null 2>&1
check '9: prune --keep with no digest kept' helper_on "$state" prune --keep
check '9: the tree of the digest not kept and not used is gone' \
    test ! -e "$state/cache/prepared/sha256/$other"
check '9: the tree a live instance uses stays' test -d "$state/cache/prepared/sha256/$manifest"
check '9: the live instance still works' ginux start live --wait

# 10. Reboot simulation.
for mount in $(instance_mounts "$state/instances/live" | sort -r); do umount "$mount"; done
for name in start inject extract; do
    case $name in
        start) set -- start live --wait ;;
        inject) set -- inject live --input "$work/inject.tar" --into /more ;;
        extract) set -- extract live --output "$work/reboot.tar" /out ;;
    esac
    set +e
    ginux "$@" >/dev/null 2>"$work/reboot-$name.err"
    code=$?
    set -e
    check "10: $name after a reboot exits 65 (exit $code)" test "$code" -eq 65
    check "10: $name names the restart" \
        grep -Fq "storage is not mounted (the computer restarted); delete it and run again" \
        "$work/reboot-$name.err"
done
check '10: delete after a reboot' ginux delete live
check '10: the instance is gone' test ! -e "$state/instances/live"

if test "$failures" -ne 0; then
    printf 'test-overlay-root: %s failure(s)\n' "$failures" >&2
    exit 1
fi
printf '%s\n' 'test-overlay-root: PASS'
