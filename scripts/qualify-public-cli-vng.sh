#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# qualify-public-cli-vng.sh [--append TEXT] KERNEL P11SCOPE OUTDIR — run scripts/qualify-public-cli.sh as root
# inside a virtme-ng guest booted on KERNEL (a mainline tag such as v6.1.188, or a vmlinuz path),
# then the least-privilege cell (scripts/ci/minimal-setcap.sh: the observer as the unprivileged
# `nobody` user with exactly the minimal setcap set, no sudo, no CAP_SYS_ADMIN), then, on mainline
# kernels, the nested-call cell (scripts/ci/nest-verify-keysize.sh) and the inventory cases for
# containers of one image (scripts/ci/shared-image-file.py), also for a user without root
# (scripts/ci/overlay-without-root.py).
# The guest shares the host rootfs read-only and hides /tmp and /var/tmp, so the binary and
# OUTDIR must live under /home. Take the VM lane lock around this script.
# Rocky vendor kernels (rocky-<distro>-<kver>) boot the cached vmlinuz
# resolved by scripts/ci/vng-rocky-kernel.sh and report over the
# attached-disk transport (scripts/ci/vng-disk-transport.sh) because
# these kernels have no 9p: the guest mounts /dev/vda on /mnt and the
# host syncs the disk back after the guest exits. Rocky legs also always
# disable microvm (no virtio-mmio in 5.14; microvm is MMIO-only, so the
# guest would boot blind and die silent). --append TEXT appends kernel
# command-line arguments to the guest boot (e.g. --append fips=1 for a
# FIPS-mode run); empty by default.
# The vng invocation runs under scripts/ci/vng-boot-watch.sh (console to
# OUTDIR/vng-console.log, diagnostics to OUTDIR/vng-boot-diag.log): host
# KVM is probed (advisory: a denied open only selects TCG) before
# the boot, and a guest that prints nothing and
# writes no uname.txt within VNG_BOOT_TIMEOUT_S (default 300) trips
# VNG_BOOT_TIMEOUT instead of hanging to the job timeout. Disk legs
# never produce the host-side marker (results sync back after the
# guest exits); the guest's console echo is the liveness signal.
# MODULE, when set, is forwarded to the guest (a provider path under /home or /usr).
# Rocky legs set P11SCOPE_ALLOW_ROCKY_F1_GAP=1 for the guest qualify run
# (the F1 carve-out allowance); mainline legs never set it.
# Every guest qualify run sets P11SCOPE_VNG_GUEST=1: guest-only cells
# (mounts change in guests, never on hosts) run only with the marker.
# Exit codes: the guest's qualify exit (0 qualifies, 1 fails, 2 is the
# documented nonqualifying smoke); 1 when vng itself fails, when the results
# are missing, or when the minimal-setcap, the nested-call or the shared-image leg fails (such a
# failure dominates even a nonqualifying-smoke qualify exit).
# P11SCOPE_STARTUP_BOUND_S, when set, is forwarded for the startup-to-capturing cell.
set -u
VNG_APPEND=""
while [ $# -gt 0 ]; do
    case "$1" in
        --append)
            [ $# -ge 2 ] || { echo "qualify-public-cli-vng.sh: --append needs a value" >&2; exit 1; }
            VNG_APPEND=$2
            shift 2
            ;;
        --append=*)
            VNG_APPEND=${1#--append=}
            shift
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "qualify-public-cli-vng.sh: unknown option $1" >&2
            exit 1
            ;;
        *)
            break
            ;;
    esac
done
[ $# -eq 3 ] || { echo "usage: qualify-public-cli-vng.sh [--append TEXT] KERNEL P11SCOPE OUTDIR" >&2; exit 1; }
K=$1; BIN=$(realpath -e "$2"); OUT=$3
REPO=$(cd "$(dirname "$0")/.." && pwd)
WATCH="$REPO/scripts/ci/vng-boot-watch.sh"
[ -x "$WATCH" ] || { echo "qualify-public-cli-vng.sh: boot watch missing: $WATCH" >&2; exit 1; }
[ -f "$REPO/scripts/ci/vng-disk-transport.sh" ] || { echo "qualify-public-cli-vng.sh: disk transport missing: $REPO/scripts/ci/vng-disk-transport.sh" >&2; exit 1; }
. "$REPO/scripts/ci/vng-disk-transport.sh"
trap vng_disk_cleanup EXIT
case "$BIN:$OUT" in /tmp/*|/var/tmp/*|*:/tmp/*|*:/var/tmp/*) echo "binary and OUTDIR must be under /home" >&2; exit 64;; esac
# p11scope refuses -o directories writable by group/other; keep the tree owner-only.
umask 022; mkdir -p "$OUT" && chmod 755 "$OUT"; OUT=$(realpath -e "$OUT")
VNG_RUN=$K
ROCKY_DISK=0
# One vng guest boot for the resolved transport: run_qual_vng SHARE_FLAG
# SHARE_PATH GUEST_SHELL INNER_SCRIPT. Mainline legs keep their exact
# argv; Rocky legs always disable microvm (no virtio-mmio in 5.14;
# microvm is MMIO-only, so the guest would boot blind and die
# silent) and run vng verbose, so the kernel console lands in the
# console log instead of /dev/null: a young entry must never fail
# silent again. --append rides only when VNG_APPEND is non-empty.
run_qual_vng() {
    if [ "$ROCKY_DISK" -eq 1 ]; then
        if [ -n "$VNG_APPEND" ]; then
            "$WATCH" --marker "$OUT/uname.txt" --console "$OUT/vng-console.log" --diag "$OUT/vng-boot-diag.log" -- \
                vng --run "$VNG_RUN" --user root --cpus 4 --memory 4G "$1" "$2" --disable-microvm -v --append "$VNG_APPEND" --exec "$3 $4"
        else
            "$WATCH" --marker "$OUT/uname.txt" --console "$OUT/vng-console.log" --diag "$OUT/vng-boot-diag.log" -- \
                vng --run "$VNG_RUN" --user root --cpus 4 --memory 4G "$1" "$2" --disable-microvm -v --exec "$3 $4"
        fi
    elif [ -n "$VNG_APPEND" ]; then
        "$WATCH" --marker "$OUT/uname.txt" --console "$OUT/vng-console.log" --diag "$OUT/vng-boot-diag.log" -- \
            vng --run "$VNG_RUN" --user root --cpus 4 --memory 4G "$1" "$2" --append "$VNG_APPEND" --exec "$3 $4"
    else
        "$WATCH" --marker "$OUT/uname.txt" --console "$OUT/vng-console.log" --diag "$OUT/vng-boot-diag.log" -- \
            vng --run "$VNG_RUN" --user root --cpus 4 --memory 4G "$1" "$2" --exec "$3 $4"
    fi
}
case "$K" in
    rocky-*)
        ROCKY_DISK=1
        ROCKY_KIMG_OUTPUT=$("$REPO/scripts/ci/vng-rocky-kernel.sh" kimg "$K" 2>"$OUT/vng-rocky.err") || {
            echo "qualify-public-cli-vng.sh: Rocky kernel not laid out: $K (run vng-rocky-kernel.sh fetch first; see $OUT/vng-rocky.err)" >&2
            exit 1
        }
        VNG_RUN=${ROCKY_KIMG_OUTPUT#kimg=}
        if [ -z "$VNG_RUN" ] || [ ! -f "$VNG_RUN" ]; then
            echo "qualify-public-cli-vng.sh: Rocky kernel resolve failed: $K" >&2
            exit 1
        fi
        rm -f "$OUT/vng-rocky.err"
        # The guest rootfs rides virtiofs (no 9p in 5.14); without the
        # daemon vng falls back to 9p and the guest dies in a silent
        # root-mount panic (exit 255, empty console log). Refuse by
        # name instead of debugging silence.
        if ! command -v virtiofsd >/dev/null 2>&1 \
            && [ ! -x /usr/libexec/virtiofsd ] \
            && [ ! -x /usr/lib/qemu/virtiofsd ]; then
            echo "qualify-public-cli-vng.sh: rocky legs need virtiofsd on the host (this kernel has no 9p)" >&2
            exit 1
        fi
        echo "rocky kimg $VNG_RUN"
        ;;
esac
if [ "$ROCKY_DISK" -eq 1 ]; then
cat > "$OUT/inner-disk.sh" <<INNER
#!/bin/bash
# The guest root is read-only outside the virtme overlays: mount the
# results disk on the existing /mnt (mkdir under / fails there).
mount /dev/vda /mnt || { echo INNER-MOUNT-FAIL; exit 2; }
MNT=/mnt
uname -r | tee \$MNT/uname.txt
# Capture into a guest-local root-owned tmpfs: the results disk holds
# final evidence only. Evidence is copied out after the guest exits.
mkdir -p /tmp/qual && chmod 755 /tmp/qual
# Rocky F1 carve-out (controller ruling fix1): the rocky leg alone
# files the typed rocky-f1 record for the exact F1 fanotify shape on
# system/mt-system. Mainline legs (inner.sh below) never set this.
P11SCOPE_ALLOW_ROCKY_F1_GAP=1 P11SCOPE_VNG_GUEST=1 ${MODULE:+MODULE=$MODULE }${P11SCOPE_STARTUP_BOUND_S:+P11SCOPE_STARTUP_BOUND_S=$P11SCOPE_STARTUP_BOUND_S }THREADS=4 $REPO/scripts/qualify-public-cli.sh $BIN /tmp/qual/cells 2>&1 | tee \$MNT/qual.log
qual_exit=\${PIPESTATUS[0]}
echo "qual_exit=\$qual_exit" | tee -a \$MNT/qual.log
cp -r /tmp/qual/cells \$MNT/cells
# The guest's /usr is an overlay on its own layer, with one more on /usr/lib, and there a
# user without root gets no hooks on these kernels: overlay-without-root.py has that case.
unshare --mount --propagation private sh -c 'umount -l /usr && { ! mountpoint -q /usr/lib || umount -l /usr/lib; } && exec "\$@"' - $REPO/scripts/ci/run-cell-script.sh minimal-setcap $BIN /tmp/qual/minimal-cells 2>&1 | tee \$MNT/minimal.log
minimal_exit=\${PIPESTATUS[0]}
echo "minimal_exit=\$minimal_exit" | tee -a \$MNT/minimal.log
cp -r /tmp/qual/minimal-cells \$MNT/minimal-cells
# This kernel, too, can crash when hooks are taken out of a file that a container
# has changed (KI-67).
{ mkdir -m 755 /tmp/shared && mount -t tmpfs -o mode=755 tmpfs /tmp/shared &&
TMPDIR=/tmp/shared python3 -I $REPO/scripts/ci/shared-image-file.py --observer $BIN --out /tmp/shared/out changed-then-ended inventory-changed-then-killed
shared=\$?
TMPDIR=/tmp/shared python3 -I $REPO/scripts/ci/overlay-without-root.py --observer $BIN --out /tmp/shared/user && [ \$shared -eq 0 ]
} > \$MNT/shared-image.log 2>&1
echo "shared_exit=\$?" >> \$MNT/shared-image.log
$VNG_DISK_GUEST_LEAVE
echo INNER-DONE
INNER
IMG="$OUT/results.qcow2"
vng_disk_create "$IMG" 1024 || exit 1
s=$(date +%s)
run_qual_vng --disk "$IMG" bash "$OUT/inner-disk.sh"
vng_exit=$?
echo "vng_exit=$vng_exit wall=$(( $(date +%s)-s ))s"
[ "$vng_exit" -eq 0 ] || exit 1
vng_disk_syncback "$IMG" "$OUT" uname.txt qual.log cells minimal.log minimal-cells shared-image.log || exit 1
echo "kernel=$(cat "$OUT/uname.txt" 2>/dev/null) $(cat "$OUT/cells/summary.txt" 2>/dev/null)"
else
# For the nested-call leg; without it that leg fails in the guest.
case "$K" in /*) KERNEL_DIR=$(dirname "$K") ;; *) KERNEL_DIR=$HOME/.cache/virtme-ng/$K/amd64/boot ;; esac
cp "$KERNEL_DIR"/config-* "$OUT/kernel-config" 2>/dev/null || true
cat > "$OUT/inner.sh" <<INNER
#!/bin/sh
uname -r > $OUT/uname.txt
# Capture into a guest-local root-owned tmpfs: the shared 9p tree is owned by the
# host user and remaps ownership, which p11scope's -o trust and private temp-file
# identity checks rightly refuse for a root observer. Evidence is copied out after.
mkdir -p /tmp/qual && chmod 755 /tmp/qual
P11SCOPE_VNG_GUEST=1 ${MODULE:+MODULE=$MODULE }${P11SCOPE_STARTUP_BOUND_S:+P11SCOPE_STARTUP_BOUND_S=$P11SCOPE_STARTUP_BOUND_S }THREADS=4 $REPO/scripts/qualify-public-cli.sh $BIN /tmp/qual/cells > $OUT/qual.log 2>&1
echo "qual_exit=\$?" >> $OUT/qual.log
cp -r /tmp/qual/cells $OUT/cells
# The guest's /usr is an overlay on its own layer, with one more on /usr/lib, and there a
# user without root gets no hooks on these kernels: overlay-without-root.py has that case.
unshare --mount --propagation private sh -c 'umount -l /usr && { ! mountpoint -q /usr/lib || umount -l /usr/lib; } && exec "\$@"' - $REPO/scripts/ci/run-cell-script.sh minimal-setcap $BIN /tmp/qual/minimal-cells > $OUT/minimal.log 2>&1
echo "minimal_exit=\$?" >> $OUT/minimal.log
cp -r /tmp/qual/minimal-cells $OUT/minimal-cells
# Key tracking needs the running kernel's own build config, and the shared
# /boot has only the host's. /tmp is an overlay here, so this cell also shows
# that a new program's first calls into a provider on an overlay are tied to it.
{ mount -t tmpfs -o mode=755 tmpfs /boot && cp $OUT/kernel-config "/boot/config-\$(uname -r)" &&
mkdir -m 755 /tmp/nest &&
TMPDIR=/tmp/nest LOCK=/tmp/nest.lock NESTVK_UNSEEN_DRIVERS=named flock /tmp/nest.lock $REPO/scripts/ci/run-cell-script.sh nest-verify-keysize $BIN /tmp/qual/nest-cells --require nest-keysize-shaped --require nest-keysize-relayed
} > $OUT/nest.log 2>&1
echo "nest_exit=\$?" >> $OUT/nest.log
cp -r /tmp/qual/nest-cells $OUT/nest-cells
# Before Linux 6.8 maps and stat show a file on an overlay under two numbers, so
# the host kernel alone cannot show that a named library stays one library. The
# cases make overlays, which cannot lie on an overlay. Before 6.12 the kernel can
# crash when hooks are taken out of a file that a container has changed (KI-67).
{ mkdir -m 755 /tmp/shared && mount -t tmpfs -o mode=755 tmpfs /tmp/shared &&
TMPDIR=/tmp/shared python3 -I $REPO/scripts/ci/shared-image-file.py --observer $BIN --out /tmp/shared/out inventory-named inventory-prearmed inventory-first-calls inventory-keys changed-then-ended inventory-changed-then-killed
shared=\$?
TMPDIR=/tmp/shared python3 -I $REPO/scripts/ci/overlay-without-root.py --observer $BIN --out /tmp/shared/user && [ \$shared -eq 0 ]
} > $OUT/shared-image.log 2>&1
echo "shared_exit=\$?" >> $OUT/shared-image.log
INNER
s=$(date +%s)
run_qual_vng --rwdir "$OUT" sh "$OUT/inner.sh"
vng_exit=$?
echo "vng_exit=$vng_exit wall=$(( $(date +%s)-s ))s kernel=$(cat "$OUT/uname.txt" 2>/dev/null) $(cat "$OUT/cells/summary.txt" 2>/dev/null)"
[ "$vng_exit" -eq 0 ] || exit 1
fi
[ -s "$OUT/cells/summary.txt" ] || { echo "qualify-public-cli-vng: missing cells/summary.txt" >&2; exit 1; }
[ -s "$OUT/minimal-cells/results.jsonl" ] || { echo "qualify-public-cli-vng: missing minimal-cells/results.jsonl" >&2; exit 1; }
minimal_exit=$(sed -n 's/^minimal_exit=//p' "$OUT/minimal.log" 2>/dev/null | tail -n 1)
case "$minimal_exit" in
    0) ;;
    *) echo "qualify-public-cli-vng: minimal setcap leg failed (minimal_exit=$minimal_exit)" >&2; exit 1;;
esac
if [ "$ROCKY_DISK" -eq 0 ]; then
    nest_exit=$(sed -n 's/^nest_exit=//p' "$OUT/nest.log" 2>/dev/null | tail -n 1)
    case "$nest_exit" in
        0) ;;
        *) echo "qualify-public-cli-vng: nested-call leg failed (nest_exit=$nest_exit)" >&2; exit 1;;
    esac
fi
shared_exit=$(sed -n 's/^shared_exit=//p' "$OUT/shared-image.log" 2>/dev/null | tail -n 1)
grep -E '^(PASS|FAIL|AGAIN) ' "$OUT/shared-image.log" 2>/dev/null
case "$shared_exit" in
    0) ;;
    *) echo "qualify-public-cli-vng: shared-image leg failed (shared_exit=$shared_exit)" >&2; exit 1;;
esac
qual_exit=$(sed -n 's/^qual_exit=//p' "$OUT/qual.log" 2>/dev/null | tail -n 1)
case "$qual_exit" in
    0|1|2) exit "$qual_exit";;
    *) echo "qualify-public-cli-vng: missing qual_exit in qual.log" >&2; exit 1;;
esac
