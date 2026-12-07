#!/bin/sh
# Root preparation must never follow a link the image put in the root (R14).
#
# usage (as root): test-prepare-root-symlinks.sh GINUX_RUNTIME GINUX_IMAGE HELPER
#
# Five images each carry one link that points out of the root:
#
#   etc/resolv.conf -> /tmp/canary      etc/shadow -> /tmp/canary2
#   usr/lib64 -> /tmp/canarydir         run -> /tmp/r         dev -> /tmp/d
#
# Each image is imported through the helper (overlay root or, on a host
# without overlay mounts, the expanded fallback; the helper's notice line says
# which), and its root is also prepared directly with `ginux-image
# prepare-root --base` and then `prepare-root` with --resolv and --allocator.
# Every step must either fail with exit 65 or keep every write inside the
# root, and every canary must stay byte-for-byte and owner-for-owner the same.
# Run it once against the helper of the fork's pin (2dfc377b) first: it must
# fail there.
set -eu

if test "$#" -ne 3 || test "$(id -u)" -ne 0; then
    printf '%s\n' 'usage (as root): test-prepare-root-symlinks.sh GINUX_RUNTIME GINUX_IMAGE HELPER' >&2
    exit 64
fi
scripts=$(cd "$(dirname "$0")" && pwd)
repository=$(dirname "$scripts")
runtime=$(realpath "$1")
image_tool=$(realpath "$2")
helper=$(realpath "$3")

for canary in /tmp/canary /tmp/canary2 /tmp/canarydir /tmp/r /tmp/d; do
    if test -e "$canary" || test -L "$canary"; then
        printf '%s exists already; remove it before this test\n' "$canary" >&2
        exit 1
    fi
done

# Every level of a private state root must be root-owned and not group- or
# other-writable, so the test lives under /var/lib, not /tmp.
work=$(mktemp -d /var/lib/ginux-prepare-root-test.XXXXXX)
chmod 755 "$work"
state=$work/state
run=$work/run
failures=0
cleanup() {
    for instance in "$state"/instances/*; do
        test -d "$instance" || continue
        GINUX_RUNTIME=$runtime GINUX_IMAGE_TOOL=$image_tool \
            "$helper" --protocol 1 --state-root "$state" --run-root "$run" \
            delete "$(basename "$instance")" >/dev/null 2>&1 || true
    done
    grep -F " $work/" /proc/self/mounts | awk '{ print $2 }' | sort -r |
        while read -r mount; do umount -l "$mount" 2>/dev/null || true; done
    rm -rf --one-file-system "$work"
    rm -rf /tmp/canary /tmp/canary2 /tmp/canarydir /tmp/r /tmp/d
}
trap cleanup 0 HUP INT TERM

helper_call() {
    GINUX_RUNTIME=$runtime GINUX_IMAGE_TOOL=$image_tool \
        "$helper" --protocol 1 --state-root "$state" --run-root "$run" "$@"
}

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    failures=$((failures + 1))
}

pass() {
    printf 'PASS: %s\n' "$*"
}

make_canaries() {
    rm -rf /tmp/canary /tmp/canary2 /tmp/canarydir /tmp/r /tmp/d
    printf 'canary one\n' >/tmp/canary
    printf 'canary two\n' >/tmp/canary2
    chmod 644 /tmp/canary /tmp/canary2
    mkdir -m 755 /tmp/canarydir /tmp/r /tmp/d
    printf 'inside the canary directory\n' >/tmp/canarydir/file
    chmod 644 /tmp/canarydir/file
}

# Names, owners, modes, sizes and contents of every canary, links not followed.
canary_record() {
    find /tmp/canary /tmp/canary2 /tmp/canarydir /tmp/r /tmp/d \
        -printf '%p %y %U:%G %m %s\n' 2>&1 | LC_ALL=C sort
    find /tmp/canary /tmp/canary2 /tmp/canarydir /tmp/r /tmp/d -type f \
        -exec sha256sum {} + 2>&1 | LC_ALL=C sort
}

# CASE NAME, LINK PATH, LINK TARGET: the image members with that one link.
image_members() {
    link_path=$1
    target=$2
    for directory in etc usr usr/bin usr/lib64 usr/lib64/ginux run dev proc sys bin; do
        case $directory in
            "$link_path"|"$link_path"/*) continue ;;
        esac
        printf 'dir:%s:755\n' "$directory"
    done
    case $link_path in
        etc/shadow) ;;
        *) printf 'text:etc/shadow:640:root:!::0:::::\n' ;;
    esac
    printf 'text:etc/passwd:644:root:x:0:0::/root:/bin/sh\n'
    printf 'link:%s:%s\n' "$link_path" "$target"
}

# The allocator library prepare-root copies in: any readable file will do.
allocator=$work/libginux_allocator.so
printf 'not a real library\n' >"$allocator"
resolv=$work/resolv.conf
printf 'nameserver 192.0.2.1\n' >"$resolv"

template=$repository/config/instance-gate5.toml
index=0
for case in \
    'etc/resolv.conf /tmp/canary' \
    'etc/shadow /tmp/canary2' \
    'usr/lib64 /tmp/canarydir' \
    'run /tmp/r' \
    'dev /tmp/d'; do
    index=$((index + 1))
    set -- $case
    link_path=$1
    target=$2
    label="$link_path -> $target"
    case_directory=$work/case$index
    mkdir "$case_directory"
    # shellcheck disable=SC2046
    manifest=$(python3 "$scripts/oci-test-layout.py" "$case_directory" \
        $(image_members "$link_path" "$target"))

    make_canaries
    before=$(canary_record)

    # Import through the helper.
    if ! helper_call import-image <"$case_directory/layout.tar" >"$case_directory/import-image.out" \
        2>"$case_directory/import-image.err"; then
        fail "$label: import-image failed: $(cat "$case_directory/import-image.err")"
        continue
    fi
    reference="local/prepare-root-test@sha256:$manifest"
    sed -e "s|^root = .*|root = \"$reference\"|" -e 's|^init = .*|init = "/usr/bin/bash"|' \
        "$template" >"$case_directory/config.toml"
    name=prepare-root-$index
    set +e
    helper_call import "$name" "$case_directory/config.toml" \
        >"$case_directory/import.out" 2>"$case_directory/import.err"
    status=$?
    set -e
    if grep -Fq 'storage is not capped on this host' "$case_directory/import.err"; then
        mode=expanded
    else
        mode=overlay
    fi
    root=$state/instances/$name/root
    case $status in
        0)
            # Kept inside the root: the link is still a link to the same text
            # (never written through), or was replaced inside the root.
            if test -L "$root/$link_path" &&
                test "$(readlink "$root/$link_path")" != "$target"; then
                fail "$label ($mode): import changed the link's target"
            fi
            pass "$label ($mode): import exited 0"
            ;;
        65) pass "$label ($mode): import refused the image (65)" ;;
        *) fail "$label ($mode): import exited $status: $(cat "$case_directory/import.err")" ;;
    esac
    after=$(canary_record)
    if test "$before" = "$after"; then
        pass "$label ($mode): every canary unchanged after import"
    else
        fail "$label ($mode): a canary changed after import"
        printf '%s\n' "$before" >"$case_directory/before"
        printf '%s\n' "$after" >"$case_directory/after"
        diff -u "$case_directory/before" "$case_directory/after" >&2 || true
    fi
    helper_call delete "$name" >/dev/null 2>&1 || true

    # The image tool on its own, on an expanded copy of the same image.
    make_canaries
    before=$(canary_record)
    direct=$case_directory/direct
    mkdir -m 755 "$direct"
    tar -C "$direct" -xpf "$case_directory/layout/blobs/sha256/$(python3 -c '
import json, sys
manifest = json.load(open(sys.argv[1]))
print(manifest["layers"][0]["digest"].split(":", 1)[1])' \
        "$case_directory/layout/blobs/sha256/$manifest")"
    set +e
    "$image_tool" prepare-root "$direct" --base >"$case_directory/base.out" 2>"$case_directory/base.err"
    base_status=$?
    instance_status=skipped
    if test "$base_status" -eq 0; then
        "$image_tool" prepare-root "$direct" --resolv "$resolv" --allocator "$allocator" \
            >"$case_directory/files.out" 2>"$case_directory/files.err"
        instance_status=$?
    fi
    set -e
    for result in "base:$base_status" "instance files:$instance_status"; do
        step=${result%%:*}
        code=${result#*:}
        case $code in
            0|skipped) pass "$label: prepare-root ($step) exited $code" ;;
            65) pass "$label: prepare-root ($step) refused the root (65)" ;;
            *) fail "$label: prepare-root ($step) exited $code: $(cat "$case_directory"/*.err)" ;;
        esac
    done
    if test "$base_status" -eq 0 && test -L "$direct/$link_path" &&
        test "$(readlink "$direct/$link_path")" != "$target"; then
        fail "$label: prepare-root changed the link's target"
    fi
    after=$(canary_record)
    if test "$before" = "$after"; then
        pass "$label: every canary unchanged after prepare-root"
    else
        fail "$label: a canary changed after prepare-root"
        printf '%s\n' "$before" >"$case_directory/before-direct"
        printf '%s\n' "$after" >"$case_directory/after-direct"
        diff -u "$case_directory/before-direct" "$case_directory/after-direct" >&2 || true
    fi
done

# A needed directory that is a link is refused with exit 65 and the reason.
direct=$work/refusal
mkdir -m 755 "$direct" "$direct/etc"
ln -s /tmp/r "$direct/run"
make_canaries
set +e
"$image_tool" prepare-root "$direct" --base >/dev/null 2>"$work/refusal.err"
status=$?
set -e
if test "$status" -eq 65 && grep -Fq 'a symbolic link at /run where a directory is needed' "$work/refusal.err"; then
    pass 'a link where a directory is needed: exit 65 with the reason'
else
    fail "a link where a directory is needed: exit $status: $(cat "$work/refusal.err")"
fi
test -z "$(ls -A /tmp/r)" || fail 'prepare-root wrote into /tmp/r'

if test "$failures" -ne 0; then
    printf 'test-prepare-root-symlinks: %s failure(s)\n' "$failures" >&2
    exit 1
fi
printf '%s\n' 'test-prepare-root-symlinks: PASS'
