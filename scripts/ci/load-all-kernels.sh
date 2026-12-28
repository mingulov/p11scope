#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# load-all-kernels.sh INPUTS GATE1_INPUTS OUT GATE1_OUT
#
# The BPF load checks that need no installed program, one kernel after the
# other: every program load on each supported kernel, the refusal controls on
# the pre-Multi kernels, and the loader-gate object. A kernel that fails does
# not stop the others; the exit status names every failure. Every kernel writes
# to its own directory, OUT/KERNEL: the drivers refuse a used one.
#
# Needs KVM and virtme-ng; BPF_EXPECT_COUNTER_OBJECTS from the workflow.
# Run from the repository root.
set -u -o pipefail

[ $# -eq 4 ] || { echo "usage: load-all-kernels.sh INPUTS GATE1_INPUTS OUT GATE1_OUT" >&2; exit 2; }
# Absolute: the guests change into the output directory first.
IN=$(realpath -e -- "$1") && GATE1=$(realpath -e -- "$2") || exit 2
OUT=$(realpath -m -- "$3") && GATE1_OUT=$(realpath -m -- "$4") || exit 2
: "${BPF_EXPECT_COUNTER_OBJECTS:?}"

ROCKY=rocky-9.9-5.14.0-741.29.1.el9_9.x86_64
MAINLINE="v6.6.157 v6.12.111 v6.18.58 v7.3.1 v7.4"
# kernel:denial-branch ("-" for none)
REFUSAL="v6.1.188:- v5.15.221:denied"

verify_kernel() {
    local kernel=$1 dir sums
    if [ "$kernel" = "$ROCKY" ]; then
        scripts/ci/vng-rocky-kernel.sh fetch "$kernel"
        return
    fi
    vng --dry-run --run "$kernel" >/dev/null || return 1
    dir="$HOME/.cache/virtme-ng/$kernel/amd64"
    sums="$PWD/tests/fixtures/vng-kernel-sha256sums/$kernel.sums"
    (cd "$dir" && sha256sum --check "$sums") \
        || { echo "kernel integrity check failed: $kernel" >&2; return 1; }
    [ "$(cd "$dir" && ls -1q -- *.deb | wc -l)" -eq "$(wc -l < "$sums")" ] \
        || { echo "kernel deb set changed: $kernel (re-record the sums)" >&2; return 1; }
}

passed_table() {
    test -s "$1" || return 1
    grep -q '^# doctor rc=0$' "$1" || return 1
    grep -q '^# OVERALL: PASS$' "$1"
}

load_check() {
    local kernel=$1
    local budgets=()
    if [ "$kernel" = "$ROCKY" ]; then budgets=(--budgets none --counter-budgets none); fi
    mkdir "$OUT/$kernel" || return 1
    scripts/check-bpf-load-kernels.sh \
        --expect-counter-objects "$BPF_EXPECT_COUNTER_OBJECTS" "${budgets[@]}" \
        "$IN/p11scope" "$IN/verifier-stats-probe.so" "$OUT/$kernel" "$kernel" 2>&1 \
        | tee "$OUT/$kernel/table-$kernel.txt" || return 1
    passed_table "$OUT/$kernel/table-$kernel.txt"
}

refusal_check() {
    local kernel=$1 denial=$2
    local args=()
    if [ "$denial" != - ]; then args=(--libtest "$IN/lib-tests" --denial "$denial"); fi
    python3 -I scripts/check-multi-host-refusal.py "${args[@]}" \
        --expect-counter-objects "$BPF_EXPECT_COUNTER_OBJECTS" \
        "$IN/p11scope" "$OUT/refusal-$kernel" "$kernel" | tee "$OUT/table-$kernel.txt"
}

gate1_check() {
    local kernel=$1
    mkdir "$GATE1_OUT/$kernel" || return 1
    scripts/check-bpf-load-gate1.sh "$GATE1/p11scope" "$GATE1/verifier-stats-probe.so" \
        "$GATE1_OUT/$kernel" "$kernel" 2>&1 | tee "$GATE1_OUT/$kernel/table-$kernel.txt" || return 1
    passed_table "$GATE1_OUT/$kernel/table-$kernel.txt"
}

(cd "$IN" && sha256sum --check SHA256SUMS) || exit 1
(cd "$GATE1" && sha256sum --check SHA256SUMS) || exit 1
chmod +x "$IN/p11scope" "$IN/lib-tests" "$GATE1/p11scope"
mkdir -p "$OUT" "$GATE1_OUT"

failed=()
for kernel in $MAINLINE "$ROCKY"; do
    echo "=== load check: $kernel ==="
    if ! verify_kernel "$kernel"; then failed+=("download:$kernel"); continue; fi
    load_check "$kernel" || failed+=("load:$kernel")
    if [ "$kernel" != "$ROCKY" ]; then
        echo "=== gate-1 load check: $kernel ==="
        gate1_check "$kernel" || failed+=("gate1:$kernel")
    fi
done
for entry in $REFUSAL; do
    kernel=${entry%%:*}
    echo "=== refusal control: $kernel ==="
    if ! verify_kernel "$kernel"; then failed+=("download:$kernel"); continue; fi
    refusal_check "$kernel" "${entry#*:}" || failed+=("refusal:$kernel")
done

if [ ${#failed[@]} -ne 0 ]; then
    echo "load checks FAILED: ${failed[*]}" >&2
    exit 1
fi
echo "load checks: all kernels passed"
