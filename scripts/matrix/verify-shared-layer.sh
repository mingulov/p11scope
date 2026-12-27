#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Task 6: shared image-layer attach/count oracle, broad and leaf cgroup scope.
#
# Manifest-free: nothing is copied out of either container. This is the measured
# common shared-layer shape; exact counts prove that its two matching overlay
# mappings need one attach, while output must retain heuristic uncertainty.
#
# Two entry points:
#   verify-shared-layer.sh ABSENT_EVIDENCE_ROOT   receipt run: builds the
#       product from this clean checkout with the prepared toolchain;
#   P11SCOPE_BIN=/abs/p11scope verify-shared-layer.sh   direct run against a
#       prebuilt product, in a fresh private work directory
#       (P11SCOPE_MATRIX_TMPDIR, else TMPDIR, else /tmp).
set -eu
cd "$(dirname "$0")/../.."

MODULE_IN_CONTAINER=/usr/lib/softhsm/libsofthsm2.so
RUN_ID=$(date +%s%N)-$$
WORK=${P11SCOPE_RECEIPT_WORK-}
IMAGE="p11scope-matrix-shared:$RUN_ID"
NAME_A="p11scope-matrix-shared-a-$RUN_ID"
NAME_B="p11scope-matrix-shared-b-$RUN_ID"
CGROUP_PARENT="p11scope-shared-$RUN_ID.slice"
PRODUCT=
WA=
WB=
SPID=
SUPERVISOR_PID=
SUPERVISOR_STARTTIME=
ROOT_LAUNCH_PID=
ROOT_PROCESS_PID=
ROOT_PROCESS_STARTTIME=
IMAGE_CREATED=
CONTAINER_A_STARTED=
CONTAINER_B_STARTED=
. scripts/lib.sh
# shellcheck source=scripts/receipt-lib.sh
. scripts/receipt-lib.sh
RECEIPT_LABEL=shared
RECEIPT_DRIVER=scripts/matrix/verify-shared-layer.sh

receipt_retain_capture() {
    [ "$#" -eq 2 ] || return 2
    for t4_name in broad a-only b-only; do
        t4_capture=$1/$t4_name.json
        [ -f "$t4_capture" ] && [ ! -L "$t4_capture" ] && [ -s "$t4_capture" ] || return 1
    done
    cp "$1/broad.json" "$2" && cmp -s "$1/broad.json" "$2"
}

receipt_receipt_run() {
    [ "$#" -eq 1 ] || { echo "usage: $0 --self-test | ABSENT_EVIDENCE_ROOT" >&2; exit 2; }
    receipt_begin "$1" docker gcc python3 rustup sudo sha256sum git sort xargs
    P11SCOPE_RECEIPT_BODY=1 P11SCOPE_RECEIPT_WORK="$RECEIPT_ROOT/work" \
        P11SCOPE_RECEIPT_PRODUCT="$RECEIPT_ROOT/work/product" \
        P11SCOPE_PREPARED_STABLE_CARGO="$P11SCOPE_PREPARED_STABLE_CARGO" \
        P11SCOPE_PREPARED_STABLE_RUSTC="$P11SCOPE_PREPARED_STABLE_RUSTC" \
        P11SCOPE_PREPARED_BPF_CARGO="$P11SCOPE_PREPARED_BPF_CARGO" \
        P11SCOPE_PREPARED_BPF_RUSTC="$P11SCOPE_PREPARED_BPF_RUSTC" \
        /bin/sh "$0" > "$RECEIPT_ROOT/stdout.log" 2> "$RECEIPT_ROOT/stderr.log"
    receipt_retain_capture "$RECEIPT_ROOT/work" "$RECEIPT_ROOT/artifacts/capture.json" || exit 1
    cp "$RECEIPT_ROOT/stdout.log" "$RECEIPT_ROOT/artifacts/checker.log"
}

if [ "${1-}" = --self-test ]; then
    shift
    receipt_self_test shared verify-shared-layer "$@"
    exit 0
fi

if [ -z "${P11SCOPE_RECEIPT_BODY-}" ] && [ -z "${P11SCOPE_BIN-}" ]; then
    receipt_receipt_run "$@"
    exit 0
fi
[ "$#" -eq 0 ] || exit 2
. scripts/matrix/matrix-lib.sh
if [ -z "${P11SCOPE_BIN-}" ]; then
    [ -n "${P11SCOPE_PREPARED_STABLE_CARGO-}" ] \
        && [ -n "${P11SCOPE_PREPARED_STABLE_RUSTC-}" ] \
        && [ -n "${P11SCOPE_PREPARED_BPF_CARGO-}" ] \
        && [ -n "${P11SCOPE_PREPARED_BPF_RUSTC-}" ] \
        || { echo "prepared stable/BPF Cargo/rustc handoff required" >&2; exit 1; }
fi
require_non_root_caller
for tool in docker gcc python3 timeout; do
    command -v "$tool" >/dev/null || { echo "$tool required"; exit 1; }
done
sudo -n true 2>/dev/null || { echo "passwordless sudo required"; exit 1; }
if [ -n "$WORK" ]; then
    matrix_absolute_work
else
    matrix_private_work shared
fi
PRODUCT=${P11SCOPE_RECEIPT_PRODUCT:-"$WORK/product"}
mkdir -p "$WORK/shared-a" "$WORK/shared-b"

remove_owned_container() {
    timeout --signal=TERM --kill-after=5s 30s docker rm -f "$1" >/dev/null 2>&1
    ! docker inspect "$1" >/dev/null 2>&1
}

remove_owned_image() {
    timeout --signal=TERM --kill-after=5s 30s docker image rm "$1" >/dev/null 2>&1
    ! docker image inspect "$1" >/dev/null 2>&1
}

# Docker's systemd cgroup driver turns --cgroup-parent into transient slices
# (dashes nest: p11scope.slice/p11scope-shared.slice/<run>.slice/<run>-<pid>.slice)
# and leaves them active after the containers are gone. Stop the per-run
# slice this lane created, which also stops its child; never the shared parents.
remove_owned_slice() {
    ros_unit="p11scope-shared-${RUN_ID%-*}.slice"
    [ -n "$(systemctl list-units --all --plain --no-legend "$ros_unit" 2>/dev/null)" ] || return 0
    timeout --signal=TERM --kill-after=5s 30s sudo -n systemctl stop "$ros_unit"
}

cleanup() {
    CLEANUP_STATUS=$?
    trap - EXIT INT TERM
    set +e
    launcher=${SPID:-$ROOT_LAUNCH_PID}
    recorded_pid=${SUPERVISOR_PID:-$ROOT_PROCESS_PID}
    recorded_starttime=${SUPERVISOR_STARTTIME:-$ROOT_PROCESS_STARTTIME}
    if [ -n "$recorded_pid" ] && [ -n "$recorded_starttime" ]; then
        signal_verified_root_process TERM "$recorded_pid" "$recorded_starttime" \
            2>/dev/null || true
    fi
    [ -z "$launcher" ] || wait "$launcher" 2>/dev/null || true
    [ -z "$CONTAINER_A_STARTED" ] || cleanup_step remove_owned_container "$CONTAINER_A_STARTED"
    [ -z "$CONTAINER_B_STARTED" ] || cleanup_step remove_owned_container "$CONTAINER_B_STARTED"
    [ -z "$WA" ] || wait "$WA" 2>/dev/null || true
    [ -z "$WB" ] || wait "$WB" 2>/dev/null || true
    [ -z "$IMAGE_CREATED" ] || cleanup_step remove_owned_image "$IMAGE_CREATED"
    [ -z "$CONTAINER_A_STARTED$CONTAINER_B_STARTED" ] || cleanup_step remove_owned_slice
    exit "$CLEANUP_STATUS"
}
. scripts/cleanup-traps.sh

echo "=== build product + workload ==="
if ! matrix_prebuilt_product; then
    RUSTC="$P11SCOPE_PREPARED_STABLE_RUSTC" \
        P11SCOPE_PREPARED_BPF_CARGO="$P11SCOPE_PREPARED_BPF_CARGO" \
        P11SCOPE_PREPARED_BPF_RUSTC="$P11SCOPE_PREPARED_BPF_RUSTC" \
        timeout --signal=TERM --kill-after=5s 600s \
        "$P11SCOPE_PREPARED_STABLE_CARGO" build --locked --offline --release \
        --workspace --target-dir "$PRODUCT"
    P11SCOPE_EXE=$PRODUCT/release/p11scope
fi
matrix_report_product
matrix_select_timeout
timeout --signal=TERM --kill-after=5s 60s gcc -O0 -o "$WORK/harness" \
    spike/harness.c -ldl

echo "=== build and start two owned containers ==="
timeout --signal=TERM --kill-after=5s 600s docker build -q -t "$IMAGE" \
    ${P11SCOPE_MATRIX_BUILD_NETWORK:+--network "$P11SCOPE_MATRIX_BUILD_NETWORK"} \
    -f scripts/matrix/Dockerfile scripts/matrix >/dev/null
IMAGE_CREATED=$(docker image inspect -f '{{.Id}}' "$IMAGE")
rm -f "$WORK/shared-a/go" "$WORK/shared-b/go"
timeout --signal=TERM --kill-after=5s 60s docker run -d --name "$NAME_A" \
    --cgroup-parent="$CGROUP_PARENT" \
    -v "$WORK/harness:/usr/local/bin/harness:ro" \
    -v "$WORK/shared-a:/shared" "$IMAGE" >/dev/null
CONTAINER_A_STARTED=$(docker inspect -f '{{.Id}}' "$NAME_A")
timeout --signal=TERM --kill-after=5s 60s docker run -d --name "$NAME_B" \
    --cgroup-parent="$CGROUP_PARENT" \
    -v "$WORK/harness:/usr/local/bin/harness:ro" \
    -v "$WORK/shared-b:/shared" "$IMAGE" >/dev/null
CONTAINER_B_STARTED=$(docker inspect -f '{{.Id}}' "$NAME_B")
PID_A=$(timeout --signal=TERM --kill-after=5s 60s \
    docker inspect -f '{{.State.Pid}}' "$NAME_A")
PID_B=$(timeout --signal=TERM --kill-after=5s 60s \
    docker inspect -f '{{.State.Pid}}' "$NAME_B")
case $PID_A in ''|*[!0-9]*) echo "invalid container pid A: $PID_A"; exit 1 ;; esac
case $PID_B in ''|*[!0-9]*) echo "invalid container pid B: $PID_B"; exit 1 ;; esac
[ "$PID_A" -gt 0 ] && [ "$PID_B" -gt 0 ] || { echo "container pid is zero"; exit 1; }

echo "=== record the shared-layer overlay predicate ==="
PROVIDER_REAL=$(timeout --signal=TERM --kill-after=5s 60s \
    docker exec "$NAME_A" readlink -f -- "$MODULE_IN_CONTAINER")
PROVIDER_REAL_B=$(timeout --signal=TERM --kill-after=5s 60s \
    docker exec "$NAME_B" readlink -f -- "$MODULE_IN_CONTAINER")
[ "$PROVIDER_REAL" = "$PROVIDER_REAL_B" ] \
    || { echo "provider resolves differently: $PROVIDER_REAL vs $PROVIDER_REAL_B"; exit 1; }
case $PROVIDER_REAL in /*/*) ;; *) echo "invalid resolved provider path: $PROVIDER_REAL"; exit 1 ;; esac
DEVINO_A=$(sudo -n timeout --signal=TERM --kill-after=5s 60s \
    stat -Lc '%d:%i' "/proc/$PID_A/root$PROVIDER_REAL")
DEVINO_B=$(sudo -n timeout --signal=TERM --kill-after=5s 60s \
    stat -Lc '%d:%i' "/proc/$PID_B/root$PROVIDER_REAL")
INODE_A=${DEVINO_A#*:}
INODE_B=${DEVINO_B#*:}
[ "$INODE_A" = "$INODE_B" ] || {
    echo "BLOCKED: provider overlay inode differs ($DEVINO_A vs $DEVINO_B)"
    exit 1
}
echo "shared provider overlay inode: $INODE_A (host identities $DEVINO_A vs $DEVINO_B)"

echo "=== resolve and compare broad/leaf cgroups ==="
CGROUP_A_REL=$(awk -F: '$1 == "0" && $2 == "" { print $3; exit }' "/proc/$PID_A/cgroup")
CGROUP_B_REL=$(awk -F: '$1 == "0" && $2 == "" { print $3; exit }' "/proc/$PID_B/cgroup")
case $CGROUP_A_REL:$CGROUP_B_REL in /*:/*) ;; *) echo "unified container cgroups missing"; exit 1 ;; esac
CGROUP_A_PARENT=${CGROUP_A_REL%/*}
CGROUP_B_PARENT=${CGROUP_B_REL%/*}
[ "$CGROUP_A_PARENT" = "$CGROUP_B_PARENT" ] || {
    echo "shared cgroup parent differs: $CGROUP_A_PARENT vs $CGROUP_B_PARENT"
    exit 1
}
BROAD_PATH="/sys/fs/cgroup$CGROUP_A_PARENT"
LEAF_A_PATH="/sys/fs/cgroup$CGROUP_A_REL"
LEAF_B_PATH="/sys/fs/cgroup$CGROUP_B_REL"
for path in "$BROAD_PATH" "$LEAF_A_PATH" "$LEAF_B_PATH"; do
    test -d "$path" || { echo "cgroup path does not exist: $path"; exit 1; }
done

echo "=== unprivileged diagnostic: the container provider must be unreadable without privileges ==="
set +e
UNPRIV_OUT=$(timeout --signal=TERM --kill-after=5s 60s \
    "$P11SCOPE_EXE" profile \
    --cgroup "$BROAD_PATH" --mode metrics --duration 1 2>&1)
UNPRIV_RC=$?
set -e
printf '%s\n' "$UNPRIV_OUT"
[ "$UNPRIV_RC" -ne 0 ] || { echo "unprivileged profile unexpectedly succeeded"; exit 1; }
printf '%s\n' "$UNPRIV_OUT" | is_linux_permission_denial \
    || { echo "unprivileged run failed for an unexpected reason" >&2; exit 1; }

run_capture() {
    label=$1
    cgroup=$2
    multiplier=$3
    echo "--- capture: $label (scope=$cgroup) ---"
    rm -f "$WORK/shared-a/go" "$WORK/shared-b/go"
    # Both workloads map the provider first and only then block on the go-file:
    # the scan runs once, at attach time, and must find the object already there.
    timeout --signal=TERM --kill-after=5s 60s docker exec "$NAME_A" \
        /usr/local/bin/harness "$MODULE_IN_CONTAINER" /shared/go \
        > "$WORK/$label-workload-a.log" 2>&1 &
    WA=$!
    timeout --signal=TERM --kill-after=5s 60s docker exec "$NAME_B" \
        /usr/local/bin/harness "$MODULE_IN_CONTAINER" /shared/go \
        > "$WORK/$label-workload-b.log" 2>&1 &
    WB=$!
    wait_for_cgroup_provider "$LEAF_A_PATH" libsofthsm2.so
    wait_for_cgroup_provider "$LEAF_B_PATH" libsofthsm2.so
    launch_root_recorded_process "$WORK/$label.pid" "$WORK/$label.log" \
        python3 -I "$MATRIX_PTY" "$MATRIX_TIMEOUT" --foreground --signal=TERM --kill-after=35s 45s \
        "$P11SCOPE_EXE" profile \
        --cgroup "$cgroup" \
        --mode metrics --duration 30 -o "$WORK/$label.json"
    SPID=$ROOT_LAUNCH_PID
    SUPERVISOR_PID=$ROOT_PROCESS_PID
    SUPERVISOR_STARTTIME=$ROOT_PROCESS_STARTTIME
    wait_for_capture_ready "$WORK/$label.log" aggregate-only metrics
    touch "$WORK/shared-a/go" "$WORK/shared-b/go"
    if wait "$WA"; then
        WA=
    else
        status=$?
        WA=
        echo "$label workload A failed: $status"
        cat "$WORK/$label-workload-a.log" || true
        exit "$status"
    fi
    if wait "$WB"; then
        WB=
    else
        status=$?
        WB=
        echo "$label workload B failed: $status"
        cat "$WORK/$label-workload-b.log" || true
        exit "$status"
    fi
    signal_verified_root_process INT "$SUPERVISOR_PID" "$SUPERVISOR_STARTTIME"
    if wait "$SPID"; then
        SPID=
        SUPERVISOR_PID=
        SUPERVISOR_STARTTIME=
        ROOT_LAUNCH_PID=
        ROOT_PROCESS_PID=
        ROOT_PROCESS_STARTTIME=
    else
        status=$?
        SPID=
        SUPERVISOR_PID=
        SUPERVISOR_STARTTIME=
        ROOT_LAUNCH_PID=
        ROOT_PROCESS_PID=
        ROOT_PROCESS_STARTTIME=
        echo "$label profiler failed: $status"
        tail -n 30 "$WORK/$label.log" || true
        exit "$status"
    fi
    reclaim_root_output "$WORK/$label.json"
    # This runs before the count oracle: two attached copies of the one library
    # would double every count.
    python3 - "$WORK/$label.json" <<'SHARED'
import json, sys
from collections import Counter

doc = json.load(open(sys.argv[1]))
ev = doc["evidence"]
modules = doc["capture"]["modules"]
assert len(modules) == 1, modules
assert [m["sources"] for m in ev["discovery"]] == [["scan"]] * len(modules), ev["discovery"]
assert ev["attached_probes"] == 2 * ev["slots"], (ev["attached_probes"], ev["slots"])

# The kernel says that both paths of the image layer are one file, so there is
# nothing left to be unsure about.
assert ev["skipped"] == [], ev["skipped"]

# Two module entries with one digest would mean the matching provider bytes were
# attached twice. Because a uprobe is registered per kernel (inode, offset), that
# doubled every provider call in the reproduced shared-layer case.
digests = Counter(m["sha256"] for m in modules)
repeated = {digest: n for digest, n in digests.items() if n > 1}
assert not repeated, (
    f"the same provider was attached {max(repeated.values())} times "
    f"({[ (m['dev'], m['ino']) for m in modules ]}): the shared-layer count "
    "oracle requires one attach for the one file of the image layer"
)
print("one shared-layer module:", modules[0]["ino"])
SHARED
    python3 scripts/check-capture-evidence.py clean-metrics \
        "$WORK/$label.json" spike/expected.txt "$multiplier"
    python3 -I scripts/matrix/check-count-multiset.py \
        "$WORK/$label.json" spike/expected.txt "$multiplier"
}

run_capture broad "$BROAD_PATH" 2
run_capture a-only "$LEAF_A_PATH" 1
run_capture b-only "$LEAF_B_PATH" 1

echo "=== shared-layer: ALL OK ==="
