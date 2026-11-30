#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Loop-mounted btrfs TMPDIR for the privileged runner's btrfs group.
#
# Usage: scripts/ci/prepare-btrfs-tmpdir.sh IMG MNT
#        scripts/ci/prepare-btrfs-tmpdir.sh --teardown IMG MNT
#
# Prepare makes a 256M btrfs image at IMG, loop-mounts it at MNT, verifies
# the mount really is btrfs, writes an ownership marker on the mount and
# prints MNT (and only MNT) to stdout. It refuses when MNT is already a
# mountpoint or a non-empty directory. Teardown unmounts MNT (lazily on
# a busy first attempt) and removes both paths; it is idempotent.
# Teardown only removes mounts and directories this tool created and
# recorded: a mounted MNT comes down only with a matching marker, an
# unmounted MNT is removed only when empty (rmdir, never rm -rf), and
# IMG is removed only when a plain file. Needs root, mkfs.btrfs (apt:
# btrfs-progs), loop devices and btrfs support in the running kernel.
#
# Exit codes: 0 done; 77 a prerequisite is missing or the mount cannot be
# provided (stderr is one reason line); 1 teardown refused (not this
# tool's mount or data); 2 bad usage.
set -uo pipefail

PROG=${0##*/}
MARKER=.p11-btrfs-tmpdir
MARKER_MAGIC="p11scope-btrfs-tmpdir v1"
CREATED_MARKER=.p11-created-dir
CREATED_MAGIC="p11scope-created-dir v1"

# rmdir_if_ours DIR: remove DIR only when this tool created it (the
# pre-mount creation marker says so) and it is empty. Returns 1 when
# the directory stays (pre-existing or non-empty); never removes
# anything else. A user file that happens to share the marker name
# but not its magic does not count.
rmdir_if_ours() {
    local dir=$1 magic
    [ -n "$dir" ] && [ "$dir" != "/" ] || return 1
    [ -f "$dir/$CREATED_MARKER" ] || return 1
    magic=$(cat "$dir/$CREATED_MARKER" 2>/dev/null || true)
    [ "$magic" = "$CREATED_MAGIC" ] || return 1
    rm -f "$dir/$CREATED_MARKER" || return 1
    rmdir "$dir" 2>/dev/null
}

teardown() {
    local img=$1 mnt=$2 marker_line1 marker_line2
    if [ -z "$img" ] || [ -z "$mnt" ] || [ "$mnt" = "/" ]; then
        echo "$PROG: refusing teardown with an empty or root path" >&2
        exit 2
    fi
    if command -v mountpoint >/dev/null 2>&1 && mountpoint -q "$mnt" 2>/dev/null; then
        # Mounted: only this tool's own mount comes down. The marker,
        # written by setup after verifying btrfs, proves ownership and
        # records the image the mount was made from.
        marker_line1=$(sed -n '1p' "$mnt/$MARKER" 2>/dev/null || true)
        marker_line2=$(sed -n '2p' "$mnt/$MARKER" 2>/dev/null || true)
        if [ "$marker_line1" != "$MARKER_MAGIC" ] || [ "$marker_line2" != "img=$img" ]; then
            echo "$PROG: refusing teardown: $mnt is mounted but not this tool's btrfs mount" >&2
            exit 1
        fi
        if ! umount "$mnt" 2>/dev/null; then
            umount -l "$mnt" 2>/dev/null || true
        fi
        if command -v mountpoint >/dev/null 2>&1 && mountpoint -q "$mnt" 2>/dev/null; then
            echo "$PROG: $mnt is still mounted; leaving $img for a human" >&2
            exit 1
        fi
    fi
    # Unmounted: only an empty directory this tool created and a plain
    # image file go away. Anything else (someone's data, a non-file
    # image) is refused loudly, never removed. A pre-existing mount
    # point is left alone: using it was allowed, deleting it is not.
    if [ -e "$img" ] && [ ! -f "$img" ]; then
        echo "$PROG: refusing teardown: $img is not a plain file" >&2
        exit 1
    fi
    if [ ! -e "$mnt" ]; then
        :
    elif [ ! -f "$mnt/$CREATED_MARKER" ]; then
        echo "$PROG: leaving pre-existing $mnt" >&2
    elif rmdir_if_ours "$mnt"; then
        :
    else
        echo "$PROG: refusing teardown: $mnt is not this tool's empty directory" >&2
        exit 1
    fi
    rm -f "$img"
}

self_test() {
    work=$(mktemp -d "${TMPDIR:-/tmp}/p11-btrfs-selftest-XXXXXX") || exit 2
    trap 'rm -rf "$work"' EXIT INT TERM
    pass=0; fail=0
    # rmdir_if_ours removes an own empty dir...
    mkdir -p "$work/own" && echo "$CREATED_MAGIC" >"$work/own/$CREATED_MARKER"
    if rmdir_if_ours "$work/own" && [ ! -e "$work/own" ]; then pass=$((pass + 1));
    else fail=$((fail + 1)); echo "self-test FAIL: own dir not removed"; fi
    # ...keeps a pre-existing dir without the marker...
    mkdir -p "$work/pre"
    if rmdir_if_ours "$work/pre"; then fail=$((fail + 1)); echo "self-test FAIL: pre-existing dir removed";
    elif [ -d "$work/pre" ]; then pass=$((pass + 1));
    else fail=$((fail + 1)); echo "self-test FAIL: pre-existing dir mangled"; fi
    # ...keeps a dir whose marker file is not ours...
    mkdir -p "$work/spoof" && echo "someone else" >"$work/spoof/$CREATED_MARKER"
    if rmdir_if_ours "$work/spoof"; then fail=$((fail + 1)); echo "self-test FAIL: spoofed marker honored";
    elif [ -d "$work/spoof" ]; then pass=$((pass + 1));
    else fail=$((fail + 1)); echo "self-test FAIL: spoofed dir mangled"; fi
    # ...and keeps an own dir that gained data.
    mkdir -p "$work/data" && echo "$CREATED_MAGIC" >"$work/data/$CREATED_MARKER" \
        && echo x >"$work/data/file"
    if rmdir_if_ours "$work/data"; then fail=$((fail + 1)); echo "self-test FAIL: non-empty own dir removed";
    elif [ -d "$work/data" ]; then pass=$((pass + 1));
    else fail=$((fail + 1)); echo "self-test FAIL: own data dir mangled"; fi
    # Full teardown CLI on a pre-existing empty mount point: the dir
    # stays, the plain image goes, exit 0.
    mkdir -p "$work/mnt" && touch "$work/img"
    if "$0" --teardown "$work/img" "$work/mnt" >/dev/null 2>&1 \
        && [ -d "$work/mnt" ] && [ ! -e "$work/img" ]; then pass=$((pass + 1));
    else fail=$((fail + 1)); echo "self-test FAIL: teardown pre-existing"; fi
    # Full teardown CLI on an own-marked empty dir: both go, exit 0.
    mkdir -p "$work/mnt2" && echo "$CREATED_MAGIC" >"$work/mnt2/$CREATED_MARKER" \
        && touch "$work/img2"
    if "$0" --teardown "$work/img2" "$work/mnt2" >/dev/null 2>&1 \
        && [ ! -e "$work/mnt2" ] && [ ! -e "$work/img2" ]; then pass=$((pass + 1));
    else fail=$((fail + 1)); echo "self-test FAIL: teardown own"; fi
    echo "self-test: pass=$pass fail=$fail"
    [ "$fail" -eq 0 ]
}

if [ "${1:-}" = "--self-test" ]; then
    shift; [ $# -eq 0 ] || { echo "usage: $PROG --self-test" >&2; exit 2; }
    self_test; exit $?
fi

if [ "${1:-}" = "--teardown" ]; then
    [ $# -eq 3 ] || { echo "usage: $PROG --teardown IMG MNT" >&2; exit 2; }
    teardown "$2" "$3"
    exit 0
fi

if [ $# -ne 2 ]; then
    echo "usage: $PROG IMG MNT" >&2
    exit 2
fi
img=$1
mnt=$2

# State conflicts are checked before privilege: mounting over an
# occupied or dirty directory would shadow someone's data (or stack a
# mount), and teardown only takes down mounts this tool recorded.
if [ -e "$mnt" ] && [ -n "$(ls -A "$mnt" 2>/dev/null)" ]; then
    echo "$mnt exists and is not empty; teardown only removes what this tool created" >&2
    exit 77
fi
if command -v mountpoint >/dev/null 2>&1 && mountpoint -q "$mnt" 2>/dev/null; then
    echo "$mnt is already a mountpoint" >&2
    exit 77
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root (loop-mounts a btrfs image)" >&2
    exit 77
fi
if ! command -v mkfs.btrfs >/dev/null 2>&1; then
    echo "mkfs.btrfs not found (install btrfs-progs)" >&2
    exit 77
fi
if [ -e "$img" ] && [ ! -f "$img" ]; then
    echo "image path exists and is not a file: $img" >&2
    exit 77
fi
rm -f "$img"
if ! truncate -s 256M "$img" 2>/dev/null; then
    echo "cannot create a 256M image at $img" >&2
    exit 77
fi
if ! mkfs.btrfs -q -f "$img" >/dev/null 2>&1; then
    rm -f "$img"
    echo "mkfs.btrfs could not format $img" >&2
    exit 77
fi
made_mnt=0
[ -e "$mnt" ] || made_mnt=1
mkdir -p "$mnt" || { rm -f "$img"; echo "cannot create $mnt" >&2; exit 77; }
if [ "$made_mnt" = 1 ]; then
    echo "$CREATED_MAGIC" >"$mnt/$CREATED_MARKER" 2>/dev/null || {
        rm -f "$img"
        rmdir "$mnt" 2>/dev/null || true  # ours: made_mnt=1 above
        echo "cannot write the creation marker on $mnt" >&2; exit 77; }
fi
if ! mount -o loop "$img" "$mnt" 2>/dev/null; then
    rm -f "$img"
    rmdir_if_ours "$mnt" || true
    echo "cannot loop-mount btrfs (no loop device or no btrfs in this kernel)" >&2
    exit 77
fi
fstype=$(stat -f -c %T "$mnt" 2>/dev/null || true)
if [ "$fstype" != "btrfs" ]; then
    umount "$mnt" 2>/dev/null || umount -l "$mnt" 2>/dev/null || true
    rm -f "$img"
    rmdir_if_ours "$mnt" || true
    echo "mounted $mnt but it is $fstype, not btrfs" >&2
    exit 77
fi
# Ownership record for teardown: the magic proves this tool made the
# mount, the image line binds this mount to its image file.
if ! {
    echo "$MARKER_MAGIC"
    echo "img=$img"
} >"$mnt/$MARKER" 2>/dev/null; then
    umount "$mnt" 2>/dev/null || umount -l "$mnt" 2>/dev/null || true
    rm -f "$img"
    rmdir_if_ours "$mnt" || true
    echo "cannot write the ownership marker on $mnt" >&2
    exit 77
fi
echo "$mnt"
