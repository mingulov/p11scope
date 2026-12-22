#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# vng-disk-transport.sh — attached-disk result transport for virtme-ng
# guests whose kernel has no 9p (the Rocky vendor kernels).
#
# Sourced once per driver, never executed:
#   . "$SCRIPT_DIR/ci/vng-disk-transport.sh"
#
# vng carries --rwdir over virtio-9p-pci. A guest kernel without 9p
# (neither builtin nor module) boots fine but can never mount the
# share: the guest runs silently, writes nothing observable, and trips
# VNG_BOOT_TIMEOUT. Microvm (which might share over virtiofs) is no
# fallback: it fails outright on some hosts for these kernels. The
# transport that always works is an attached qcow2 disk (`vng --disk`,
# plain virtio-blk): the guest mounts it on /mnt, runs its cells, and
# the host reads the disk back read-only over qemu-nbd after the
# guest exits — never concurrently with it.
#
# Contract, shared by every vng driver with a Rocky leg:
# - vng_disk_create IMG SIZE_MB creates a qcow2 image and formats it
#   ext4 through qemu-nbd with an explicit format (never mkfs the
#   image file: that destroys the qcow2 magic, and vng passes no
#   format, so raw probing then restricts block-0 writes).
# - The guest mounts the disk with $VNG_DISK_GUEST_ENTER
#   (modprobe loop, mount /dev/vda on /mnt, cd there). Exactly one
#   --disk is attached, so the device is deterministically /dev/vda;
#   any mount failure exits 2 with INNER-MOUNT-FAIL, never silently.
#   /mnt must exist in the guest (the guest root is read-only outside
#   the virtme overlays, so drivers must not mkdir under /).
# - vng_disk_syncback IMG OUTDIR NAME... copies top-level files and
#   directories from the disk (guest already exited) into OUTDIR,
#   read-only (ro,norecovery), re-owning them to the invoking user.
#   Evidence is root-owned; a plain cp fails Permission denied.
# - Every guest command that writes to the disk must leave it clean:
#   end with $VNG_DISK_GUEST_LEAVE (cd /; sync; umount /mnt; a failed
#   umount exits 2 with INNER-UMOUNT-FAIL). The host reads the disk
#   back read-only with norecovery, so a disk the guest never unmounted
#   can fail to mount or read stale.
# - vng_disk_cleanup detaches any held nbd device; drivers trap it on
#   EXIT. One guest at a time: nbd devices nbd0..nbd3 are taken
#   first-free, and parallel drivers on one host would race.
#
# Privilege: qemu-nbd attach/detach and the readback mount need root;
# every privileged call goes through `sudo -n` (passwordless sudo on
# CI runners and lane hosts). A missing sudo, nbd device or tool
# fails with a named error, never a silent skip.
#
# Apt prerequisites (installed by the calling workflow, not here):
# qemu-utils (qemu-img, qemu-nbd), e2fsprogs (mkfs.ext4).
VNG_DISK_GUEST_ENTER='modprobe loop 2>/dev/null; mount /dev/vda /mnt || { echo INNER-MOUNT-FAIL; exit 2; }; cd /mnt'

VNG_DISK_GUEST_LEAVE='cd /; sync; umount /mnt || { echo INNER-UMOUNT-FAIL; exit 2; }'

# Currently held nbd device, if any. Drivers trap vng_disk_cleanup.
VNG_DISK_NBD=""

vng_disk_cleanup() {
    if [ -n "$VNG_DISK_NBD" ]; then
        sudo -n qemu-nbd -d "$VNG_DISK_NBD" 2>/dev/null || true
    fi
    VNG_DISK_NBD=""
}

# Wait until the attached device $1 reports a size. `qemu-nbd -c` returns
# before the kernel has set it, and mkfs or mount then sees an empty device.
# After 10 s without a size, detach it and fail naming the cause.
vng_disk_ready() {
    _vng_try=0
    while [ "$_vng_try" -lt 50 ]; do
        _vng_size=$(sudo -n blockdev --getsize64 "$1" 2>/dev/null) || _vng_size=0
        [ "${_vng_size:-0}" -gt 0 ] && return 0
        _vng_try=$((_vng_try + 1))
        sleep 0.2
    done
    echo "vng-disk-transport: $1 reports no size 10 s after the attach" >&2
    sudo -n qemu-nbd -d "$1" >/dev/null 2>&1 || true
    return 1
}

# Attach $1 (an image path) read-write ($2 empty) or read-only ($2=r)
# to the first free nbd device and print it. Fails naming the cause.
vng_disk_attach() {
    _vng_img=$1
    _vng_ro=${2:-}
    command -v qemu-nbd >/dev/null || { echo "vng-disk-transport: qemu-nbd not on PATH" >&2; return 1; }
    sudo -n true 2>/dev/null || { echo "vng-disk-transport: passwordless sudo is required for qemu-nbd" >&2; return 1; }
    # The nbd module usually autoloads on first use; a best-effort
    # probe keeps kernels without autoload working too.
    sudo -n modprobe nbd 2>/dev/null || true
    for _vng_n in 0 1 2 3; do
        if [ -z "$_vng_ro" ]; then
            if sudo -n qemu-nbd -f qcow2 -c "/dev/nbd$_vng_n" "$_vng_img" 2>/dev/null; then
                vng_disk_ready "/dev/nbd$_vng_n" || return 1
                printf '%s' "/dev/nbd$_vng_n"
                return 0
            fi
        else
            if sudo -n qemu-nbd -r -f qcow2 -c "/dev/nbd$_vng_n" "$_vng_img" 2>/dev/null; then
                vng_disk_ready "/dev/nbd$_vng_n" || return 1
                printf '%s' "/dev/nbd$_vng_n"
                return 0
            fi
        fi
    done
    echo "vng-disk-transport: no free nbd device (nbd0..nbd3 busy)" >&2
    return 1
}

vng_disk_detach() {
    sudo -n qemu-nbd -d "$1" 2>/dev/null || {
        echo "vng-disk-transport: failed to detach $1" >&2
        return 1
    }
}

# vng_disk_create IMG SIZE_MB — see the header contract.
vng_disk_create() {
    _vng_img=$1
    _vng_mb=$2
    command -v qemu-img >/dev/null || { echo "vng-disk-transport: qemu-img not on PATH" >&2; return 1; }
    case "$_vng_mb" in
        ""|*[!0-9]*) echo "vng-disk-transport: size must be a megabyte count: $_vng_mb" >&2; return 1 ;;
    esac
    rm -f "$_vng_img"
    qemu-img create -f qcow2 "$_vng_img" "${_vng_mb}M" >/dev/null || {
        echo "vng-disk-transport: disk create failed: $_vng_img" >&2
        return 1
    }
    VNG_DISK_NBD=$(vng_disk_attach "$_vng_img") || return 1
    if ! _vng_err=$(sudo -n mkfs.ext4 -q -F "$VNG_DISK_NBD" 2>&1); then
        echo "vng-disk-transport: disk mkfs failed: $_vng_img ($VNG_DISK_NBD: $_vng_err)" >&2
        vng_disk_cleanup
        return 1
    fi
    vng_disk_cleanup
}

# vng_disk_syncback IMG OUTDIR NAME... — see the header contract.
# OUTDIR must exist. Each NAME is one top-level entry on the disk.
vng_disk_syncback() {
    _vng_img=$1
    _vng_out=$2
    shift 2
    [ -d "$_vng_out" ] || { echo "vng-disk-transport: output dir not found: $_vng_out" >&2; return 1; }
    for _vng_name in "$@"; do
        case "$_vng_name" in
            ""|*/*) echo "vng-disk-transport: syncback needs top-level names: $_vng_name" >&2; return 1 ;;
        esac
    done
    VNG_DISK_NBD=$(vng_disk_attach "$_vng_img" r) || return 1
    _vng_mnt=$_vng_out/.vng-syncmnt
    mkdir -p "$_vng_mnt"
    # One attempt, no retry: a mount failure on an attached device is a
    # real failure and is reported once, with the mount error.
    if ! _vng_err=$(sudo -n mount -o ro,norecovery "$VNG_DISK_NBD" "$_vng_mnt" 2>&1); then
        echo "vng-disk-transport: readback mount failed: $_vng_img ($VNG_DISK_NBD: $_vng_err)" >&2
        vng_disk_cleanup
        rmdir "$_vng_mnt" 2>/dev/null || true
        return 1
    fi
    _vng_rc=0
    _vng_uid=$(id -u)
    _vng_gid=$(id -g)
    for _vng_name in "$@"; do
        if sudo -n cp -r "$_vng_mnt/$_vng_name" "$_vng_out/$_vng_name" 2>/dev/null \
            && sudo -n chown -R "$_vng_uid:$_vng_gid" "$_vng_out/$_vng_name" 2>/dev/null; then
            :
        else
            echo "vng-disk-transport: syncback copy failed: $_vng_name" >&2
            _vng_rc=1
        fi
    done
    sudo -n umount "$_vng_mnt" 2>/dev/null || _vng_rc=1
    vng_disk_cleanup
    rmdir "$_vng_mnt" 2>/dev/null || _vng_rc=1
    return "$_vng_rc"
}
