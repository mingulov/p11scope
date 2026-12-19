#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Load the real observer's BPF programs inside throwaway vng guests and
# report every program's verifier cost per kernel.
#
# Usage: check-bpf-load-kernels.sh [--budgets FILE|none] [--counter-budgets FILE|none] [--expect-counter-objects 0|1] [--append TEXT] OBSERVER PROBE OUTDIR [KERNEL...]
#
# OBSERVER is the prebuilt observer under test, PROBE the verifier-stats
# probe built by `measure-verifier-headroom.py build`, OUTDIR a directory
# under /home/user/.cache/p11scope-vng/<tag>/ shared with the guests.
# Default kernels: v6.6.157 v6.12.111 v6.18.58 v7.3.1.
# v7.3.1 stays the default newest-stable; CI runs v7.4-rc3 as an extra
# matrix cell, and an -rc joins the defaults only when its final ships.
# --budgets defaults to the checked-in tests/bpf-verifier-budgets.json
# when that file exists, so a budgeted program with no probe row FAILs
# without any flag. --counter-budgets defaults to the checked-in
# tests/counter-bpf-verifier-budgets.json the same way. --budgets none
# (and --counter-budgets none) selects the budgetless load gate
# explicitly, for kernels with no recorded rows yet; without the
# sentinel the checked-in files still gate, so an unrecorded kernel
# FAILs on missing rows instead of silently skipping its budgets.
# --expect-counter-objects defaults to 1 (each counter leg is a load
# proof); 0 turns each counter leg into an exact-refusal control for a
# build that omits the counter objects (a SMALL build): the same
# command must refuse with counter-mode-unavailable-in-build, exit 1,
# load no counter programs and crash nothing. A load, a different
# outcome or a crash is FAIL, never a skip. Exits 0 only when every
# kernel passes; a timeout, a missing count or a nonzero report
# is FAIL.
#
# Rocky vendor kernels (rocky-<distro>-<kver>, e.g.
# rocky-9.9-5.14.0-741.29.1.el9_9.x86_64) join as explicit KERNEL
# arguments, never the defaults: vng boots the cached vmlinuz
# resolved by scripts/ci/vng-rocky-kernel.sh, the guest release check
# strips the distro prefix (bpf-guest-release.sh), and results travel
# on the attached-disk transport (scripts/ci/vng-disk-transport.sh)
# because these kernels have no 9p. Rocky legs also always disable
# microvm (no virtio-mmio in 5.14; microvm is MMIO-only, so the
# guest would boot blind and die silent). --append TEXT appends
# kernel command-line arguments to every guest boot (e.g.
# --append fips=1 for a FIPS-mode run); empty by default.
#
# Per kernel six throwaway guests run one command each under the probe:
# `doctor -v` (Detailed plus Inventory objects in one file, probe-K.jsonl,
# grouped by BTF id and scored as detailed; the Inventory groups in
# that file are ignored there), a bounded
# `inventory --system --capture native --provider-info` (Inventory
# object, inventory-probe-K.jsonl; the opt-in loads the keymeta Task 7
# info programs so their budget rows are measured, not missing), one
# bounded `profile --system --mode
# metrics --counter-mode <mode>` per mode (that mode's counter bank
# object, counter-<mode>-probe-K.jsonl), and one bounded `profile
# --cgroup /sys/fs/cgroup --prearm-module /bin/true` (witness object,
# witness-probe-K.jsonl, scored as prearm-witness; the cgroup scope is
# the only one that loads p11_pw_migrate; /bin/true is a universal
# identified ELF, and the load gate scores BPF loads, never verdicts,
# so no provider is needed). Separate guests because virtme
# carries --exec base64 on the kernel command line (2048 bytes); one
# combined command overflows it and the guest then silently never runs.
# Separate counter runs per mode because probe rows key programs by root
# name only while all three bank objects export the same
# p11_counter_bank_entry/p11_counter_bank_return roots: one combined run
# would collide in by_root. Before each command, the guest stages its
# kernel's /boot/config from the virtme-ng cache (the kernel round's
# cells-guest.sh pattern), so the instance hooks load the way they do on
# ordinary hosts instead of refusing on unverifiable LTO status. The
# inventory run raises the guest descriptor limit first (the guest hard
# limit is 4096, below the 4164 a 4096-endpoint Singles session needs
# with the keymeta Task 7 INFO ring: N + 4 + 64)
# and is bounded by `timeout -s INT`, passing on rc 0 (one pass
# finished) or rc 124 (bounded stop); any other exit, or a crash marker
# in its log, is FAIL. Each counter run likewise raises the descriptor
# limit and is bounded by `timeout -s INT` past its own --duration 5s.
# The probe rewrites log_level, so doctor's counter-modes footer under
# the probe is a gate artifact ("probe failed unexpectedly"), never
# product behaviour: the gate checks only the host program preflight
# line in doctor output and never scores or quotes that footer. Doctor
# runs with -v: the concise default hides Ok rows, including that line.
#
# Coverage: the 18 Detailed programs doctor loads in the guest (13
# defaults, p11_image_query, 4 instance hooks), scored from the Detailed
# BTF groups in doctor's probe file against their per-kernel per-object
# budgets, and the 15 Inventory programs the system inventory loads
# (12 usage/lifecycle plus the keymeta Task 7 info pair), scored
# against their own per-kernel per-object budgets. Doctor's file
# also holds its Inventory preflight loads under other BTF ids; those
# groups never supply Detailed coverage, so a Detailed program doctor
# stops loading is still reported missing. Both sides fail on a refused
# load, a missing probe row, or a count over budget. Per counter mode the
# 15 programs the profile run loads from that mode's counter object (the
# 13 defaults, including the sched_process_exec/exit lifecycle pair that
# loads in every counter profile run, plus the 2 bank roots), scored per
# object (counter-<mode>) against the numeric per-kernel budgets in
# tests/counter-bpf-verifier-budgets.json (a separate file with its own
# kernel set, since the main file's shape pin requires one kernel set
# for every program), so a missing program or growth FAILs. The probe
# file's 16th load (the lone Detailed return) belongs to no counter
# group and is ignored when scoring counter modes. The witness run's
# 6 (7.3: 5) p11_pw_* programs are scored as prearm-witness against
# the main budgets file (the 7.3 departure rename is an exclusive
# variant pairs there). All positive capture
# commands require Multi. Stock pre-Multi hosts use the separate combined
# check-multi-host-refusal.py control, never this load/cost campaign.
# Known gaps, not gated:
# p11_selected_bootstrap (loads only for a promoted live process, which
# needs a provider mapped in the guest), the dormant
# p11_selected_cgroup_migrate (present in the object, no load call
# site), and the lazily loaded p11_inventory_image_baseline iterator (no
# provider in the guest loads it).
set -eu

BUDGETS=""
COUNTER_BUDGETS=""
EXPECT_COUNTER_OBJECTS=1
VNG_APPEND=""
while [ $# -gt 0 ]; do
    case "$1" in
        --budgets)
            [ $# -ge 2 ] || { echo "missing value for --budgets" >&2; exit 2; }
            BUDGETS="$2"
            shift 2
            ;;
        --budgets=*)
            BUDGETS="${1#--budgets=}"
            shift
            ;;
        --counter-budgets)
            [ $# -ge 2 ] || { echo "missing value for --counter-budgets" >&2; exit 2; }
            COUNTER_BUDGETS="$2"
            shift 2
            ;;
        --counter-budgets=*)
            COUNTER_BUDGETS="${1#--counter-budgets=}"
            shift
            ;;
        --expect-counter-objects)
            [ $# -ge 2 ] || { echo "missing value for --expect-counter-objects" >&2; exit 2; }
            EXPECT_COUNTER_OBJECTS="$2"
            shift 2
            ;;
        --expect-counter-objects=*)
            EXPECT_COUNTER_OBJECTS="${1#--expect-counter-objects=}"
            shift
            ;;
        --append)
            [ $# -ge 2 ] || { echo "missing value for --append" >&2; exit 2; }
            VNG_APPEND="$2"
            shift 2
            ;;
        --append=*)
            VNG_APPEND="${1#--append=}"
            shift
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "check-bpf-load-kernels.sh: unknown option $1" >&2
            exit 2
            ;;
        *)
            break
            ;;
    esac
done
case "$EXPECT_COUNTER_OBJECTS" in
    0|1) ;;
    *) echo "check-bpf-load-kernels.sh: --expect-counter-objects must be 0 or 1" >&2; exit 2 ;;
esac
if [ $# -lt 3 ]; then
    echo "usage: check-bpf-load-kernels.sh [--budgets FILE|none] [--counter-budgets FILE|none] [--expect-counter-objects 0|1] [--append TEXT] OBSERVER PROBE OUTDIR [KERNEL...]" >&2
    exit 2
fi
OBSERVER=$1
PROBE=$2
OUTDIR=$3
shift 3
if [ $# -eq 0 ]; then
    set -- v6.6.157 v6.12.111 v6.18.58 v7.3.1
fi
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPORT="$SCRIPT_DIR/bpf-load-report.py"
# The none sentinel opts out of budget gating explicitly (kernels with
# no recorded rows yet); an empty value still auto-defaults, so a
# missing --budgets never silently drops the gate.
if [ "$BUDGETS" = none ]; then
    BUDGETS=""
    BUDGETS_NONE=1
else
    BUDGETS_NONE=0
fi
if [ "$COUNTER_BUDGETS" = none ]; then
    COUNTER_BUDGETS=""
    COUNTER_BUDGETS_NONE=1
else
    COUNTER_BUDGETS_NONE=0
fi
if [ "$BUDGETS_NONE" -eq 0 ] && [ -z "$BUDGETS" ] && [ -f "$SCRIPT_DIR/../tests/bpf-verifier-budgets.json" ]; then
    BUDGETS="$SCRIPT_DIR/../tests/bpf-verifier-budgets.json"
fi
if [ "$COUNTER_BUDGETS_NONE" -eq 0 ] && [ -z "$COUNTER_BUDGETS" ] && [ -f "$SCRIPT_DIR/../tests/counter-bpf-verifier-budgets.json" ]; then
    COUNTER_BUDGETS="$SCRIPT_DIR/../tests/counter-bpf-verifier-budgets.json"
fi

[ -f "$OBSERVER" ] || { echo "observer not found: $OBSERVER" >&2; exit 2; }
[ -f "$PROBE" ] || { echo "probe not found: $PROBE" >&2; exit 2; }
[ -d "$OUTDIR" ] || { echo "output dir not found: $OUTDIR" >&2; exit 2; }
[ -f "$REPORT" ] || { echo "report script not found: $REPORT" >&2; exit 2; }
if [ -n "$BUDGETS" ] && [ ! -f "$BUDGETS" ]; then
    echo "budgets not found: $BUDGETS" >&2
    exit 2
fi
if [ -n "$COUNTER_BUDGETS" ] && [ ! -f "$COUNTER_BUDGETS" ]; then
    echo "counter budgets not found: $COUNTER_BUDGETS" >&2
    exit 2
fi
command -v vng >/dev/null || { echo "vng not on PATH" >&2; exit 2; }

OBSERVER_SHA=$(sha256sum "$OBSERVER" | cut -d' ' -f1)
echo "# observer: $OBSERVER"
echo "# observer-sha256: $OBSERVER_SHA"
echo "# probe: $PROBE"
if [ -n "$COUNTER_BUDGETS" ]; then
    echo "# counter-budgets: $COUNTER_BUDGETS"
else
    echo "# counter-budgets: none (gate is loaded + stats + 25% headroom)"
fi
if [ -n "$BUDGETS" ]; then
    echo "# budgets: $BUDGETS"
else
    echo "# budgets: none (gate is loaded + stats + 25% headroom)"
fi

# Single-quote a path for the guest shell.
q() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# Accumulate one counter-leg refusal-control reason, like add_reason in
# the journal driver.
counter_reason() {
    if [ -z "$C_REASONS" ]; then
        C_REASONS="$1"
    else
        C_REASONS="$C_REASONS; $1"
    fi
}

# Guest release match, shared with the journal driver: sourced from
# one file, never copied per driver.
[ -f "$SCRIPT_DIR/bpf-guest-release.sh" ] || { echo "release match not found: $SCRIPT_DIR/bpf-guest-release.sh" >&2; exit 2; }
. "$SCRIPT_DIR/bpf-guest-release.sh"
# Attached-disk result transport for kernels without 9p (the Rocky
# vendor legs): sourced from one file, never copied per driver.
[ -f "$SCRIPT_DIR/ci/vng-disk-transport.sh" ] || { echo "disk transport not found: $SCRIPT_DIR/ci/vng-disk-transport.sh" >&2; exit 2; }
. "$SCRIPT_DIR/ci/vng-disk-transport.sh"
trap vng_disk_cleanup EXIT

# One vng guest boot for the resolved transport (VNG_RUN, VNG_SHARE_*
# per kernel below): run_vng LOGFILE EXEC. Mainline legs keep their
# exact argv; Rocky legs boot the cached vmlinuz with the results disk
# attached, and always disable microvm: the 5.14 vendor kernel has no
# virtio-mmio, and microvm is MMIO-only (no PCI, no 8250), so the
# guest boots blind and dies silent under it; qemu + virtiofs is the
# proven shape there. Rocky legs also run vng verbose, so the kernel
# console lands in the vng log instead of /dev/null: a young entry
# must never fail silent again. --append rides only when VNG_APPEND
# is non-empty.
run_vng() {
    if [ "$ROCKY_DISK" -eq 1 ]; then
        if [ -n "$VNG_APPEND" ]; then
            timeout -k 30 300 vng --run "$VNG_RUN" --user root --cpus 4 --memory 4G \
                "$VNG_SHARE_FLAG" "$VNG_SHARE_PATH" --disable-microvm -v --append "$VNG_APPEND" --exec "$2" < /dev/null >"$1" 2>&1
        else
            timeout -k 30 300 vng --run "$VNG_RUN" --user root --cpus 4 --memory 4G \
                "$VNG_SHARE_FLAG" "$VNG_SHARE_PATH" --disable-microvm -v --exec "$2" < /dev/null >"$1" 2>&1
        fi
    elif [ -n "$VNG_APPEND" ]; then
        timeout -k 30 300 vng --run "$VNG_RUN" --user root --cpus 4 --memory 4G \
            "$VNG_SHARE_FLAG" "$VNG_SHARE_PATH" --append "$VNG_APPEND" --exec "$2" < /dev/null >"$1" 2>&1
    else
        timeout -k 30 300 vng --run "$VNG_RUN" --user root --cpus 4 --memory 4G \
            "$VNG_SHARE_FLAG" "$VNG_SHARE_PATH" --exec "$2" < /dev/null >"$1" 2>&1
    fi
}

FAILED=0
VNG_CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/virtme-ng"
GUEST_ENV="$OUTDIR/guest-env.sh"
WORK_IMAGE="$OUTDIR/guest-work.img"
# Results disk for Rocky legs, created lazily on the first one (a
# mainline-only run must never require qemu-nbd or sudo).
DISKIMG=""
# Per-kernel transport flag, re-resolved at the top of the loop below.
ROCKY_DISK=0
if [ -e "$GUEST_ENV" ] || [ -L "$GUEST_ENV" ] || [ -e "$WORK_IMAGE" ] || [ -L "$WORK_IMAGE" ]; then
    echo "# error: guest helper/work image already exists; use a fresh output directory" >&2
    exit 2
fi
# Only this invocation owns the image. Six sequential fresh guests reuse it
# after checked unmount/detach; product temp I/O never inherits host /tmp/9p.
(umask 077; set -C; : > "$WORK_IMAGE"; truncate -s 536870912 "$WORK_IMAGE")
mkfs.ext4 -q -F "$WORK_IMAGE"
(
    umask 077
    set -C
    {
        printf 'BPF_VNG_CACHE=%s\nBPF_GUEST_IMAGE=%s\n' "$(q "$VNG_CACHE")" "$(q "$WORK_IMAGE")"
        cat <<'GUEST_ENV_EOF'
umask 022
BPF_GUEST_LOOP=
BPF_GUEST_MOUNTED=0
BPF_GUEST_TMP=
BPF_GUEST_TMP_OWNED=0
bpf_guest_cleanup() {
    BPF_GUEST_RC=$?
    trap - 0
    cd / || BPF_GUEST_RC=1
    if [ "$BPF_GUEST_TMP_OWNED" = 1 ]; then
        rm -rf --one-file-system -- "$BPF_GUEST_TMP" || BPF_GUEST_RC=1
    fi
    if [ "$BPF_GUEST_MOUNTED" = 1 ]; then
        umount /var/tmp || BPF_GUEST_RC=1
    fi
    if [ -n "$BPF_GUEST_LOOP" ]; then
        losetup -d "$BPF_GUEST_LOOP" || BPF_GUEST_RC=1
    fi
    exit "$BPF_GUEST_RC"
}
trap bpf_guest_cleanup 0
[ "$(id -u)" = 0 ] || return 1
K=$(uname -r)
if [ ! -r "/boot/config-$K" ]; then
    C=$(ls "$BPF_VNG_CACHE"/*/amd64/boot/config-"$K" 2>/dev/null | head -n 1)
    [ -n "$C" ] || { echo "no-kernel-config-for-$K"; return 1; }
    mount -t tmpfs -o mode=755 guestboot /boot && cp "$C" /boot/ || { echo "stage-boot-failed-$K"; return 1; }
    echo "staged-boot-config-$K"
else
    echo "boot-config-present-$K"
fi
BPF_GUEST_LOOP=$(losetup -f --show "$BPF_GUEST_IMAGE") || return 1
case "$BPF_GUEST_LOOP" in /dev/loop[0-9]*) ;; *) BPF_GUEST_LOOP=; return 1;; esac
mount -t ext4 -o nodev,nosuid "$BPF_GUEST_LOOP" /var/tmp || return 1
BPF_GUEST_MOUNTED=1
BPF_GUEST_TMP=$(mktemp -d /var/tmp/p11scope-bpf.XXXXXX) || return 1
case "$BPF_GUEST_TMP" in /var/tmp/*) ;; *) return 1;; esac
[ "$(stat -c '%u:%a' "$BPF_GUEST_TMP")" = 0:700 ] || return 1
BPF_GUEST_TMP_OWNED=1
TMPDIR=$BPF_GUEST_TMP
export TMPDIR
BPF_GUEST_READY=1
echo "guest-work-ready=ext4 uid-mode=0:700 TMPDIR=$TMPDIR"
GUEST_ENV_EOF
    } > "$GUEST_ENV"
)
# A short sourced helper fits virtme's kernel command line. Reset readiness
# before sourcing: a missing, bad or failed setup never runs the observer.
STAGE="{ BPF_GUEST_READY=0; . $(q "$GUEST_ENV") && [ x\$BPF_GUEST_READY = x1 ]; } || exit 2"
for KERNEL in "$@"; do
    echo "## kernel $KERNEL"
    # Transport resolution. Mainline legs boot the tag over --rwdir;
    # Rocky legs boot the cached vmlinuz over the results disk (no
    # 9p), with outputs synced back after each guest below.
    VNG_RUN=$KERNEL
    VNG_SHARE_FLAG=--rwdir
    VNG_SHARE_PATH=$OUTDIR
    GUEST_ENTER="cd $(q "$OUTDIR")"
    ROCKY_DISK=0
    GUEST_LEAVE=
    case "$KERNEL" in
        rocky-*)
            ROCKY_DISK=1
            ROCKY_KIMG_OUTPUT=$("$SCRIPT_DIR/ci/vng-rocky-kernel.sh" kimg "$KERNEL" --cache "$VNG_CACHE" 2>"$OUTDIR/vng-rocky-$KERNEL.err") || {
                echo "# error: Rocky kernel not laid out: $KERNEL (run vng-rocky-kernel.sh fetch first; see $OUTDIR/vng-rocky-$KERNEL.err)"
                FAILED=1
                continue
            }
            VNG_RUN=${ROCKY_KIMG_OUTPUT#kimg=}
            if [ -z "$VNG_RUN" ] || [ ! -f "$VNG_RUN" ]; then
                echo "# error: Rocky kernel resolve failed: $KERNEL"
                FAILED=1
                continue
            fi
            rm -f "$OUTDIR/vng-rocky-$KERNEL.err"
            # The guest rootfs rides virtiofs (no 9p in 5.14); without
            # the daemon vng falls back to 9p and the guest dies in a
            # silent root-mount panic (exit 255, empty vng log). Refuse
            # by name instead of debugging silence.
            if ! command -v virtiofsd >/dev/null 2>&1 \
                && [ ! -x /usr/libexec/virtiofsd ] \
                && [ ! -x /usr/lib/qemu/virtiofsd ]; then
                echo "# error: rocky legs need virtiofsd on the host (this kernel has no 9p)"
                FAILED=1
                continue
            fi
            if [ -z "$DISKIMG" ]; then
                DISKIMG="$OUTDIR/results-disk.qcow2"
                if [ -e "$DISKIMG" ] || [ -L "$DISKIMG" ]; then
                    echo "# error: results disk already exists; use a fresh output directory" >&2
                    FAILED=1
                    continue
                fi
                vng_disk_create "$DISKIMG" 1024 || {
                    echo "# error: results disk create failed on $KERNEL"
                    FAILED=1
                    continue
                }
            fi
            VNG_SHARE_FLAG=--disk
            VNG_SHARE_PATH=$DISKIMG
            GUEST_ENTER=$VNG_DISK_GUEST_ENTER
            GUEST_LEAVE="; $VNG_DISK_GUEST_LEAVE"
            echo "# rocky kimg $VNG_RUN"
            ;;
    esac
    PROBE_JSON="$OUTDIR/probe-$KERNEL.jsonl"
    DOCTOR_TXT="$OUTDIR/doctor-$KERNEL.txt"
    INV_PROBE_JSON="$OUTDIR/inventory-probe-$KERNEL.jsonl"
    INV_TXT="$OUTDIR/inventory-$KERNEL.txt"
    VNG_LOG="$OUTDIR/vng-$KERNEL.log"
    VNG_INV_LOG="$OUTDIR/vng-inv-$KERNEL.log"
    rm -f "$PROBE_JSON" "$DOCTOR_TXT" "$INV_PROBE_JSON" "$INV_TXT" "$VNG_LOG" "$VNG_INV_LOG"
    EXEC1="$GUEST_ENTER && $STAGE; LD_PRELOAD=$(q "$PROBE") P11SCOPE_VERIFIER_STATS_FD=9 $(q "$OBSERVER") doctor -v 9>$(q "probe-$KERNEL.jsonl") >$(q "doctor-$KERNEL.txt") 2>&1; echo doctor-rc=\$?; echo guest-release=\$(uname -r)$GUEST_LEAVE"
    EXEC2="$GUEST_ENTER && $STAGE; ulimit -n 65536; timeout -k 10 -s INT 20 env LD_PRELOAD=$(q "$PROBE") P11SCOPE_VERIFIER_STATS_FD=9 $(q "$OBSERVER") inventory --system --capture native --attach-backend multi --identity-backend userspace --provider-info 9>$(q "inventory-probe-$KERNEL.jsonl") >$(q "inventory-$KERNEL.txt") 2>&1; echo inventory-rc=\$?; echo guest-release=\$(uname -r)$GUEST_LEAVE"
    # Fail fast past the kernel command line: 950 raw bytes encode to
    # ~1270 base64 bytes, which still fits the 2048 budget beside
    # virtme's own arguments; past it the guest silently never runs.
    if [ "${#EXEC1}" -gt 950 ] || [ "${#EXEC2}" -gt 950 ]; then
        echo "# error: guest command exceeds the kernel-cmdline budget on $KERNEL"
        FAILED=1
        continue
    fi
    if ! run_vng "$VNG_LOG" "$EXEC1"; then
        echo "# error: vng doctor run failed or timed out on $KERNEL (see $VNG_LOG)"
        FAILED=1
        continue
    fi
    if ! grep -q '^doctor-rc=' "$VNG_LOG"; then
        echo "# error: no guest exit line on $KERNEL (see $VNG_LOG)"
        FAILED=1
        continue
    fi
    # The boot-config staging line is printed but not gated: vng's console
    # capture demonstrably garbles it (a bare `-generic` tail was observed
    # on 6.6/6.12) while the leg runs fine. The guest-work-ready record is
    # the stronger gate: guest-env.sh prints it strictly after successful
    # boot staging, loop mount and tmp checks, and every staging failure
    # returns before it (the journal driver's pattern).
    grep -aE '^(staged-boot-config|boot-config-present)-' "$VNG_LOG" | tail -1
    if ! grep -aq '^guest-work-ready=ext4 uid-mode=0:700 TMPDIR=.' "$VNG_LOG"; then
        echo "# error: guest work area never readied on $KERNEL (see $VNG_LOG)"
        FAILED=1
        continue
    fi
    GUEST_RELEASE=$(grep '^guest-release=' "$VNG_LOG" | tail -1 | cut -d= -f2)
    if release_ok "$KERNEL" "$GUEST_RELEASE"; then
        echo "# guest release $GUEST_RELEASE (expected $KERNEL)"
    else
        echo "# error: guest booted $GUEST_RELEASE, expected $KERNEL"
        FAILED=1
        continue
    fi
    if [ "$ROCKY_DISK" -eq 1 ]; then
        vng_disk_syncback "$DISKIMG" "$OUTDIR" "probe-$KERNEL.jsonl" "doctor-$KERNEL.txt" || {
            echo "# error: results syncback failed on $KERNEL"
            FAILED=1
            continue
        }
    fi
    echo "# doctor rc=$(grep '^doctor-rc=' "$VNG_LOG" | tail -1 | cut -d= -f2)"
    if [ ! -f "$DOCTOR_TXT" ] || ! grep -q 'host program preflight' "$DOCTOR_TXT"; then
        echo "# error: doctor never reached host program preflight on $KERNEL"
        FAILED=1
        continue
    fi
    grep 'host program preflight' "$DOCTOR_TXT" | head -1
    if ! run_vng "$VNG_INV_LOG" "$EXEC2"; then
        echo "# error: vng inventory run failed or timed out on $KERNEL (see $VNG_INV_LOG)"
        FAILED=1
        continue
    fi
    if ! grep -q '^inventory-rc=' "$VNG_INV_LOG"; then
        echo "# error: no inventory exit line on $KERNEL (see $VNG_INV_LOG)"
        FAILED=1
        continue
    fi
    grep -aE '^(staged-boot-config|boot-config-present)-' "$VNG_INV_LOG" | tail -1
    if ! grep -aq '^guest-work-ready=ext4 uid-mode=0:700 TMPDIR=.' "$VNG_INV_LOG"; then
        echo "# error: guest work area never readied for inventory on $KERNEL (see $VNG_INV_LOG)"
        FAILED=1
        continue
    fi
    INV_RELEASE=$(grep '^guest-release=' "$VNG_INV_LOG" | tail -1 | cut -d= -f2)
    if release_ok "$KERNEL" "$INV_RELEASE"; then
        echo "# inventory guest release $INV_RELEASE (expected $KERNEL)"
    else
        echo "# error: inventory guest booted $INV_RELEASE, expected $KERNEL"
        FAILED=1
        continue
    fi
    if [ "$ROCKY_DISK" -eq 1 ]; then
        vng_disk_syncback "$DISKIMG" "$OUTDIR" "inventory-probe-$KERNEL.jsonl" "inventory-$KERNEL.txt" || {
            echo "# error: results syncback failed on $KERNEL"
            FAILED=1
            continue
        }
    fi
    # A failed inventory command still falls through to the reports: its
    # probe rows name the refused program, and the Detailed rows from the
    # first guest stay valid. Only infrastructure failures above skip the
    # kernel; a wrong-kernel guest never reaches scoring.
    INV_RC=$(grep '^inventory-rc=' "$VNG_INV_LOG" | tail -1 | cut -d= -f2)
    case "$INV_RC" in
        0|124)
            echo "# inventory rc=$INV_RC (0 finished, 124 bounded stop)"
            ;;
        *)
            echo "# error: inventory --system exited rc=$INV_RC on $KERNEL (see $INV_TXT)"
            FAILED=1
            ;;
    esac
    if [ ! -f "$INV_TXT" ] || grep -Eqi 'panicked at|traceback|SIGSEGV|SIGABRT' "$INV_TXT"; then
        echo "# error: inventory --system crashed or left no log on $KERNEL (see $VNG_INV_LOG)"
        FAILED=1
    fi
    if [ -n "$BUDGETS" ]; then
        # No word splitting: the budgets path stays quoted in its own arm.
        if ! python3 -I "$REPORT" --budgets "$BUDGETS" --object detailed --kernel "$KERNEL" \
            --observer-sha256 "$OBSERVER_SHA" "$PROBE_JSON"; then
            FAILED=1
        fi
    else
        if ! python3 -I "$REPORT" --object detailed --kernel "$KERNEL" \
            --observer-sha256 "$OBSERVER_SHA" "$PROBE_JSON"; then
            FAILED=1
        fi
    fi
    if [ -n "$BUDGETS" ]; then
        if ! python3 -I "$REPORT" --budgets "$BUDGETS" --object inventory --kernel "$KERNEL" \
            --observer-sha256 "$OBSERVER_SHA" "$INV_PROBE_JSON"; then
            FAILED=1
        fi
    else
        if ! python3 -I "$REPORT" --object inventory --kernel "$KERNEL" \
            --observer-sha256 "$OBSERVER_SHA" "$INV_PROBE_JSON"; then
            FAILED=1
        fi
    fi
    for MODE in counts timestamps latency; do
        C_PROBE_JSON="$OUTDIR/counter-$MODE-probe-$KERNEL.jsonl"
        C_TXT="$OUTDIR/counter-$MODE-$KERNEL.txt"
        C_VNG_LOG="$OUTDIR/vng-counter-$MODE-$KERNEL.log"
        rm -f "$C_PROBE_JSON" "$C_TXT" "$C_VNG_LOG"
        EXEC_C="$GUEST_ENTER && $STAGE; ulimit -n 65536; timeout -k 10 -s INT 60 env LD_PRELOAD=$(q "$PROBE") P11SCOPE_VERIFIER_STATS_FD=9 $(q "$OBSERVER") profile --system --mode metrics --attach-backend multi --counter-mode $MODE --duration 5s 9>$(q "counter-$MODE-probe-$KERNEL.jsonl") >$(q "counter-$MODE-$KERNEL.txt") 2>&1; echo counter-rc=\$?; echo guest-release=\$(uname -r)$GUEST_LEAVE"
        if [ "${#EXEC_C}" -gt 950 ]; then
            echo "# error: counter guest command exceeds the kernel-cmdline budget on $KERNEL"
            FAILED=1
            continue
        fi
        if ! run_vng "$C_VNG_LOG" "$EXEC_C"; then
            echo "# error: vng counter-$MODE run failed or timed out on $KERNEL (see $C_VNG_LOG)"
            FAILED=1
            continue
        fi
        if ! grep -q '^counter-rc=' "$C_VNG_LOG"; then
            echo "# error: no counter exit line on $KERNEL (see $C_VNG_LOG)"
            FAILED=1
            continue
        fi
        grep -aE '^(staged-boot-config|boot-config-present)-' "$C_VNG_LOG" | tail -1
        if ! grep -aq '^guest-work-ready=ext4 uid-mode=0:700 TMPDIR=.' "$C_VNG_LOG"; then
            echo "# error: guest work area never readied for counter-$MODE on $KERNEL (see $C_VNG_LOG)"
            FAILED=1
            continue
        fi
        C_RELEASE=$(grep '^guest-release=' "$C_VNG_LOG" | tail -1 | cut -d= -f2)
        if release_ok "$KERNEL" "$C_RELEASE"; then
            echo "# counter-$MODE guest release $C_RELEASE (expected $KERNEL)"
        else
            echo "# error: counter-$MODE guest booted $C_RELEASE, expected $KERNEL"
            FAILED=1
            continue
        fi
        if [ "$ROCKY_DISK" -eq 1 ]; then
            vng_disk_syncback "$DISKIMG" "$OUTDIR" "counter-$MODE-probe-$KERNEL.jsonl" "counter-$MODE-$KERNEL.txt" || {
                echo "# error: results syncback failed on $KERNEL"
                FAILED=1
                continue
            }
        fi
        C_RC=$(grep '^counter-rc=' "$C_VNG_LOG" | tail -1 | cut -d= -f2)
        if [ "$EXPECT_COUNTER_OBJECTS" = 0 ]; then
            # Omitted-build refusal control: the same command must
            # refuse with the exact finite reason, exit 1, load no
            # counter programs and crash nothing. A load, a different
            # outcome or a crash is FAIL. (SMALL builds omit the
            # objects; release builds carry them.)
            C_REASONS=""
            if [ ! -f "$C_TXT" ] || ! grep -q 'counter-mode-unavailable-in-build: this build omits counter objects' "$C_TXT"; then
                counter_reason "exact counter-mode-unavailable-in-build refusal missing"
            fi
            case "$C_RC" in
                1) ;;
                *) counter_reason "observer exited rc=$C_RC, want 1" ;;
            esac
            C_VERDICT="unreadable:probe file missing"
            if [ -f "$C_PROBE_JSON" ]; then
                C_VERDICT=$(python3 -I - "$C_PROBE_JSON" "$REPORT" <<'PY'
import importlib.util
import sys
from pathlib import Path
probe, report_path = Path(sys.argv[1]), Path(sys.argv[2])
try:
    spec = importlib.util.spec_from_file_location("bpf_load_report", report_path)
    report = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(report)
    loads, problems = report.read_probe_file(str(probe))
except Exception as error:
    print(f"unreadable:{error}")
else:
    if problems:
        print(f"unreadable:{problems[0]}")
    else:
        true_loads = sum(1 for row in loads if row.get("loaded") is True)
        print(f"ok:{true_loads}")
PY
) || C_VERDICT="unreadable:verdict helper failed"
            fi
            case "$C_VERDICT" in
                "ok:0") ;;
                "ok:"*) counter_reason "${C_VERDICT#ok:} counter programs loaded although the build omits them" ;;
                *) counter_reason "probe rows ${C_VERDICT#unreadable:}" ;;
            esac
            if [ ! -f "$C_TXT" ] || grep -Eqi 'panicked at|traceback|SIGSEGV|SIGABRT' "$C_TXT"; then
                counter_reason "observer crashed or left no log"
            fi
            if [ -z "$C_REASONS" ]; then
                echo "# counter-$MODE $KERNEL: PASS (refused counter-mode-unavailable-in-build; no counter loads; rc=$C_RC)"
            else
                echo "# counter-$MODE $KERNEL: FAIL ($C_REASONS)"
                [ -f "$C_TXT" ] && tail -n 20 "$C_TXT" | sed 's/^/#   /'
                FAILED=1
            fi
            continue
        fi
        # A failed counter run still falls through to per-program
        # scoring like inventory does: the probe rows name the
        # refused program. Only infrastructure failures above skip
        # the mode; a wrong-kernel guest never reaches scoring.
        case "$C_RC" in
            0)
                echo "# counter-$MODE rc=0 on $KERNEL"
                ;;
            *)
                echo "# error: counter-$MODE profile exited rc=$C_RC on $KERNEL (see $C_TXT)"
                [ -f "$C_TXT" ] && tail -n 20 "$C_TXT" | sed 's/^/#   /'
                FAILED=1
                ;;
        esac
        if [ ! -f "$C_TXT" ] || grep -Eqi 'panicked at|traceback|SIGSEGV|SIGABRT' "$C_TXT"; then
            echo "# error: counter-$MODE profile crashed or left no log on $KERNEL (see $C_VNG_LOG)"
            FAILED=1
        fi
        if [ -n "$COUNTER_BUDGETS" ]; then
            # No word splitting: the budgets path stays quoted in its own arm.
            if ! python3 -I "$REPORT" --budgets "$COUNTER_BUDGETS" --object "counter-$MODE" --kernel "$KERNEL" \
                --observer-sha256 "$OBSERVER_SHA" "$C_PROBE_JSON"; then
                FAILED=1
            fi
        else
            if ! python3 -I "$REPORT" --object "counter-$MODE" --kernel "$KERNEL" \
                --observer-sha256 "$OBSERVER_SHA" "$C_PROBE_JSON"; then
                FAILED=1
            fi
        fi
    done
    W_PROBE_JSON="$OUTDIR/witness-probe-$KERNEL.jsonl"
    W_TXT="$OUTDIR/witness-$KERNEL.txt"
    W_VNG_LOG="$OUTDIR/vng-witness-$KERNEL.log"
    rm -f "$W_PROBE_JSON" "$W_TXT" "$W_VNG_LOG"
    EXEC_W="$GUEST_ENTER && $STAGE; ulimit -n 65536; timeout -k 10 -s INT 60 env LD_PRELOAD=$(q "$PROBE") P11SCOPE_VERIFIER_STATS_FD=9 $(q "$OBSERVER") profile --cgroup /sys/fs/cgroup --prearm-module /bin/true --attach-backend multi --duration 5s 9>$(q "witness-probe-$KERNEL.jsonl") >$(q "witness-$KERNEL.txt") 2>&1; echo witness-rc=\$?; echo guest-release=\$(uname -r)$GUEST_LEAVE"
    if [ "${#EXEC_W}" -gt 950 ]; then
        echo "# error: witness guest command exceeds the kernel-cmdline budget on $KERNEL"
        FAILED=1
        continue
    fi
    if ! run_vng "$W_VNG_LOG" "$EXEC_W"; then
        echo "# error: vng witness run failed or timed out on $KERNEL (see $W_VNG_LOG)"
        FAILED=1
        continue
    fi
    if ! grep -q '^witness-rc=' "$W_VNG_LOG"; then
        echo "# error: no witness exit line on $KERNEL (see $W_VNG_LOG)"
        FAILED=1
        continue
    fi
    grep -aE '^(staged-boot-config|boot-config-present)-' "$W_VNG_LOG" | tail -1
    if ! grep -aq '^guest-work-ready=ext4 uid-mode=0:700 TMPDIR=.' "$W_VNG_LOG"; then
        echo "# error: guest work area never readied for witness on $KERNEL (see $W_VNG_LOG)"
        FAILED=1
        continue
    fi
    W_RELEASE=$(grep '^guest-release=' "$W_VNG_LOG" | tail -1 | cut -d= -f2)
    if release_ok "$KERNEL" "$W_RELEASE"; then
        echo "# witness guest release $W_RELEASE (expected $KERNEL)"
    else
        echo "# error: witness guest booted $W_RELEASE, expected $KERNEL"
        FAILED=1
        continue
    fi
    if [ "$ROCKY_DISK" -eq 1 ]; then
        vng_disk_syncback "$DISKIMG" "$OUTDIR" "witness-probe-$KERNEL.jsonl" "witness-$KERNEL.txt" || {
            echo "# error: results syncback failed on $KERNEL"
            FAILED=1
            continue
        }
    fi
    W_RC=$(grep '^witness-rc=' "$W_VNG_LOG" | tail -1 | cut -d= -f2)
    # A failed witness run still falls through to per-program scoring
    # like the counter runs: the probe rows name the refused program.
    # Only infrastructure failures above skip the kernel; a
    # wrong-kernel guest never reaches scoring.
    case "$W_RC" in
        0)
            echo "# witness rc=0 on $KERNEL"
            ;;
        *)
            echo "# error: witness profile exited rc=$W_RC on $KERNEL (see $W_TXT)"
            [ -f "$W_TXT" ] && tail -n 20 "$W_TXT" | sed 's/^/#   /'
            FAILED=1
            ;;
    esac
    if [ ! -f "$W_TXT" ] || grep -Eqi 'panicked at|traceback|SIGSEGV|SIGABRT' "$W_TXT"; then
        echo "# error: witness profile crashed or left no log on $KERNEL (see $W_VNG_LOG)"
        FAILED=1
    fi
    if [ -n "$BUDGETS" ]; then
        if ! python3 -I "$REPORT" --budgets "$BUDGETS" --object prearm-witness --kernel "$KERNEL" \
            --observer-sha256 "$OBSERVER_SHA" "$W_PROBE_JSON"; then
            FAILED=1
        fi
    else
        if ! python3 -I "$REPORT" --object prearm-witness --kernel "$KERNEL" \
            --observer-sha256 "$OBSERVER_SHA" "$W_PROBE_JSON"; then
            FAILED=1
        fi
    fi
done

if [ "$FAILED" -ne 0 ]; then
    echo "# OVERALL: FAIL"
    exit 1
fi
echo "# OVERALL: PASS"
