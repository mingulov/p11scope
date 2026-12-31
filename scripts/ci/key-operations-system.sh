#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# key-operations-system.sh — 60 s linked churn: no discovery-ring loss,
# and a reported loss that equals the kernel's own number.
#
# Runs `inventory --system --capture native --key-operations --manifest`
# for DURATION seconds (default 60) beside background churn (paced
# short-lived exec+exit at about 200/s, a paced SoftHSM caller loop, one
# gated rsa-ledger run after the seal), then the same run without the
# flag as a loss-attribution twin. Rows:
#   churn-on       loss gates on the flag run (exit, ring_loss, loss
#                  gaps, complete stop, churn floors) plus peak RSS/CPU
#   churn-on-ledger  the rsa-ledger rows: compared (pass), refused on
#                  a populated report (failed, sample kept), or
#                  unavailable (expected-failure)
#   churn-twin     the same loss gates on the flag-off twin
#   loss-equals-kernel  a short window of LOSS_RATE calls, more than the
#                  observer can drain: events_lost in the report equals
#                  the sum of the kernel's EVIDENCE loss counters, read
#                  with bpftool while the observer runs (nonqualifying
#                  when the host lost nothing)
#
# Usage: flock "$LOCK" scripts/ci/key-operations-system.sh P11SCOPE OUTDIR
# OUTDIR receives results.jsonl plus per-run evidence. Exit codes: 0
# every qualified row passed; 1 a row failed or an expectation went
# stale; 2 a harness error; 77 a prerequisite is missing.
#
# Environment: MODULE (default: release-matrix-contract --select-module),
# LOCK, DURATION (default 60), SETTLE_S (default 10),
# ADMIT_TIMEOUT_S (default 120: bound on waiting for the fixture's pid
# to be admitted before its G barrier; a timeout proceeds and records),
# EXEC_FLOOR_PER_S (default 50: the vacuity floor for the exec churn —
# below this the churn proves nothing; the loop itself runs unpaced and
# the achieved rate, normally several hundred per second, is recorded),
# CALL_RATE (default 1k: gen-calls paced rate), LOSS_RATE (default 100k)
# and LOSS_SECONDS (default 6) for the loss window, FIXTURE_TIMEOUT_S
# (default 120), P11SCOPE_KEY_FIXTURE_TIMEOUT_MS (default 90000), TMPDIR.
#
# Apt prerequisites on an ubuntu-26.04 runner: gcc, softhsm2,
# libp11-kit-dev (a real pkcs11.h), python3, sudo, bpftool, flock (util-linux),
# time (GNU time: peak RSS and CPU share of the observer).
#
# Self-test-only knobs (production runs leave them unset): KEYOPS_SELFTEST_*
# (fixture/gated/gencalls binaries, oracle paths, discover stub, scenario
# control).
set -eu
cd "$(dirname "$0")/../.."
REPO=$PWD
. scripts/lib.sh
KEYOPS_NAME=key-operations-system
# shellcheck source=scripts/ci/key-operations-lib.sh
. scripts/ci/key-operations-lib.sh

LOCK=${LOCK:-/var/tmp/p11scope-ws-tmp/privileged.lock}
DURATION=${DURATION:-60}
SETTLE_S=${SETTLE_S:-10}
ADMIT_TIMEOUT_S=${ADMIT_TIMEOUT_S:-120}
EXEC_FLOOR_PER_S=${EXEC_FLOOR_PER_S:-50}
CALL_RATE=${CALL_RATE:-1k}
LOSS_RATE=${LOSS_RATE:-100k}
LOSS_SECONDS=${LOSS_SECONDS:-6}
FIXTURE_TIMEOUT_S=${FIXTURE_TIMEOUT_S:-120}
FIXTURE_ALARM_MS=${P11SCOPE_KEY_FIXTURE_TIMEOUT_MS:-90000}
SELFTEST=${KEYOPS_SELFTEST_NO_PRIV:-0}
# G is released as soon as the pid is admitted.
ADMIT_SETTLE_S=0

if [ "${1-}" = "--self-test" ]; then
    observer_control_self_test "$KEYOPS_NAME"
    exit $?
fi

[ "$#" -eq 2 ] || { echo "usage: $0 P11SCOPE OUTDIR" >&2; exit 2; }
P11SCOPE=$1 OUTDIR=$2
[ -x "$P11SCOPE" ] || { echo "usage: P11SCOPE is not executable: $P11SCOPE" >&2; exit 2; }
is_positive_int "$DURATION" || { echo "usage: DURATION is a positive integer" >&2; exit 2; }
is_non_negative_int "$SETTLE_S" || { echo "usage: SETTLE_S is a non-negative integer" >&2; exit 2; }
is_positive_int "$ADMIT_TIMEOUT_S" || { echo "usage: ADMIT_TIMEOUT_S is a positive integer" >&2; exit 2; }
is_positive_int "$EXEC_FLOOR_PER_S" || { echo "usage: EXEC_FLOOR_PER_S is a positive integer" >&2; exit 2; }
is_positive_int "$LOSS_SECONDS" || { echo "usage: LOSS_SECONDS is a positive integer" >&2; exit 2; }
is_positive_int "$FIXTURE_TIMEOUT_S" || { echo "usage: FIXTURE_TIMEOUT_S is a positive integer" >&2; exit 2; }
is_positive_int "$FIXTURE_ALARM_MS" || { echo "usage: P11SCOPE_KEY_FIXTURE_TIMEOUT_MS is a positive integer" >&2; exit 2; }
case $P11SCOPE in /*) : ;; *) P11SCOPE=$REPO/$P11SCOPE ;; esac
mkdir -p "$OUTDIR" || die "cannot create $OUTDIR"
: > "$OUTDIR/results.jsonl" || die "cannot truncate $OUTDIR/results.jsonl"

CHECKS=$REPO/scripts/ci/key_operations_checks.py
DRIVER=$REPO/scripts/ci/key_operations_fixture.py
QUALIFY=${KEYOPS_SELFTEST_QUALIFY:-$REPO/scripts/qualify-key-operations.py}
LEDGER_CHECK=${KEYOPS_SELFTEST_LEDGER_CHECK:-$REPO/scripts/key-operation-ledger.py}
GENCALLS_SRC=$REPO/tests/fixtures/joint-throughput/gen-calls.c
MANIFEST_SCRIPT_DEFAULT=$REPO/scripts/p11scope-manifest.py
MANIFEST_SCRIPT=${KEYOPS_SELFTEST_MANIFEST_SCRIPT:-${P11SCOPE_MANIFEST_SCRIPT:-$MANIFEST_SCRIPT_DEFAULT}}

keyops_work_dir system
. scripts/cleanup-traps.sh

if [ "$SELFTEST" != 1 ]; then
    keyops_require_tools
    command -v time >/dev/null || missing "GNU time"
    command -v bpftool >/dev/null || missing "bpftool"
    sudo -n true 2>/dev/null || missing "passwordless sudo"
    [ -f "$MANIFEST_SCRIPT" ] || missing "manifest script $MANIFEST_SCRIPT"
    keyops_require_lock
fi
TIME_BIN=$(command -v time) || missing "GNU time"
keyops_select_provider
keyops_ledger_fixture "${KEYOPS_SELFTEST_FIXTURE_BIN-}"
keyops_gated_anchor "${KEYOPS_SELFTEST_GATED_BIN-}"
if [ -n "${KEYOPS_SELFTEST_GENCALLS_BIN-}" ]; then
    GENCALLS=$KEYOPS_SELFTEST_GENCALLS_BIN
else
    command -v gcc >/dev/null || missing "gcc"
    gcc -O2 -Wall -Wextra -Werror -o "$BIN/gen-calls" "$GENCALLS_SRC" -ldl -lpthread \
        || die "gen-calls does not compile"
    GENCALLS=$BIN/gen-calls
fi

say "provider: $PROVIDER"
say "duration: ${DURATION}s exec floor: ${EXEC_FLOOR_PER_S}/s call rate: $CALL_RATE"

keyops_ledger_token keyops-system
keyops_select_sudo

# run_churn_window DIR: one DURATION capture with churn. Extra observer
# args follow DIR. Sets RUN_EXIT, RUN_EXECS, RUN_EXEC_RATE, RUN_CALLS,
# RUN_CALLER_EXIT, RUN_RSS_KB, RUN_CPU_PCT. Returns nonzero on harness
# failure (never on a failed gate: gates are judged by the caller).
run_churn_window() {
    dir=$1
    shift
    reap_leftovers
    mkdir -p "$dir" && chmod 0700 "$dir" || die "cell dir $dir"
    start_seed "$dir" || return 1
    rm -f "$dir/gofile" "$dir/donefile" "$dir/stopfile"
    # shellcheck disable=SC2086
    $SUDO "$TIME_BIN" -v -o "$dir/time.txt" "$P11SCOPE" inventory "$@" \
        -o "$dir/out.json" > "$dir/observer.log" 2> "$dir/observer.stderr" &
    OBSERVER_PID=$!
    wait_for_line "$dir/observer.stderr" "$SEAL_LINE" 120 || return 1
    sleep "$SETTLE_S"
    # Short-lived exec+exit churn in the background, time-bounded and
    # counted. Unpaced: a shell loop body already costs more than a
    # 1/200 s pacing sleep, so pacing would only cap the rate below the
    # target; the clock is read every 100 iterations to amortize `date`.
    # The achieved rate is recorded; the floor below guards vacuity.
    (
        exec_end=$(( $(date +%s) + DURATION ))
        exec_i=0
        while :; do
            /bin/true
            exec_i=$((exec_i + 1))
            if [ $((exec_i % 100)) -eq 0 ] && [ "$(date +%s)" -ge "$exec_end" ]; then
                break
            fi
        done
        echo "EXEC_ITERS=$exec_i"
    ) > "$dir/exec.log" 2>&1 &
    EXEC_PID=$!
    "$GENCALLS" "$PROVIDER" single "$CALL_RATE" "$DURATION" "$dir/calls.jsonl" \
        > "$dir/caller.log" 2>&1 &
    CALLER_PID=$!
    start_driver "$dir"
    sleep 2
    # Admit-sync: hold the fixture at its G barrier until a pass admits
    # its pid, so the workload lands on an admitted endpoint. A timeout
    # proceeds and records; the gates below judge vacuity, not this wait.
    sync_and_release "$dir" || return 1
    : > "$dir/stopfile"
    wait "$DRIVER_PID" 2>/dev/null || { echo "driver failed" >&2; return 1; }
    DRIVER_PID=
    # The observer stops itself at --duration; the churn ends by its own
    # clock. Reap everything with a bound (DURATION + 300 s margin).
    end=$(( $(date +%s) + DURATION + 300 ))
    while pid_alive "$OBSERVER_PID"; do
        [ "$(date +%s)" -lt "$end" ] || { echo "observer never stopped" >&2; return 1; }
        sleep 1
    done
    RUN_EXIT=0
    wait "$OBSERVER_PID" 2>/dev/null || RUN_EXIT=$?
    OBSERVER_PID=
    wait "$EXEC_PID" 2>/dev/null || true
    EXEC_PID=
    RUN_CALLER_EXIT=0
    wait "$CALLER_PID" 2>/dev/null || RUN_CALLER_EXIT=$?
    CALLER_PID=
    stop_seed
    RUN_EXECS=$(sed -n 's/^EXEC_ITERS=//p' "$dir/exec.log" | tail -n 1)
    RUN_EXECS=${RUN_EXECS:-0}
    RUN_EXEC_RATE=$(python3 -I -c "print(int('$RUN_EXECS') / int('$DURATION'))")
    RUN_CALLS=$(grep -c '"kind":"call"' "$dir/calls.jsonl" 2>/dev/null || true)
    RUN_CALLS=${RUN_CALLS:-0}
    if [ "$SELFTEST" != 1 ]; then
        reclaim_root_output "$dir/time.txt" || return 1
    fi
    RUN_RSS_KB=$(sed -n 's/.*Maximum resident set size (kbytes): //p' "$dir/time.txt" | tail -n 1)
    RUN_CPU_PCT=$(sed -n 's/.*Percent of CPU this job got: //p' "$dir/time.txt" | tail -n 1)
    RUN_RSS_KB=${RUN_RSS_KB:-unknown}
    RUN_CPU_PCT=${RUN_CPU_PCT:-unknown}
    return 0
}

# capture_kernel_loss DIR: sum ring loss over every EVIDENCE map the
# running observer owns (the maps vanish when it exits). The privileged
# lock is held, so no other observer's maps are counted.
capture_kernel_loss() {
    dir=$1
    sudo -n bpftool map show -j > "$dir/maps.json" || return 1
    ids=$(python3 -I scripts/bpf-evidence-sum.py --show "$dir/maps.json" --list-ids) || return 1
    [ -n "$ids" ] || { echo "no EVIDENCE map visible" >&2; return 1; }
    dumps=
    for id in $ids; do
        sudo -n bpftool map dump id "$id" -j > "$dir/map-$id.json" || return 1
        dumps="$dumps --dump $id=$dir/map-$id.json"
    done
    # shellcheck disable=SC2086 # work-directory paths built above
    python3 -I scripts/bpf-evidence-sum.py --show "$dir/maps.json" $dumps \
        > "$dir/kernel-loss.json"
}

# run_loss_window DIR: flood the event ring, read the kernel's loss count
# once the calls have ended, then let the observer stop and publish.
run_loss_window() {
    dir=$1
    reap_leftovers
    mkdir -p "$dir" && chmod 0700 "$dir" || die "cell dir $dir"
    start_seed "$dir" || return 1
    $SUDO "$P11SCOPE" inventory --system --capture native --key-operations \
        --manifest "$MANIFEST" --duration $((LOSS_SECONDS + 60)) \
        -o "$dir/out.json" > "$dir/observer.log" 2> "$dir/observer.stderr" &
    OBSERVER_PID=$!
    wait_for_line "$dir/observer.stderr" "$SEAL_LINE" 120 || return 1
    sleep "$SETTLE_S"
    "$GENCALLS" "$PROVIDER" single "$LOSS_RATE" "$LOSS_SECONDS" "$dir/calls.jsonl" \
        > "$dir/caller.log" 2>&1 || { echo "loss caller failed" >&2; return 1; }
    sleep 3
    pid_alive "$OBSERVER_PID" || { echo "observer exited before its maps were read" >&2; return 1; }
    capture_kernel_loss "$dir" || return 1
    RUN_EXIT=0
    wait "$OBSERVER_PID" || RUN_EXIT=$?
    OBSERVER_PID=
    stop_seed
    [ "$RUN_EXIT" -eq 0 ] || { echo "observer exit $RUN_EXIT" >&2; return 1; }
    copy_evidence "$dir" out.json || return 1
    mv "$OUTDIR/out.json" "$OUTDIR/loss-out.json" || return 1
    cp "$dir/kernel-loss.json" "$OUTDIR/loss-kernel.json"
}

FAILURES=0

# run_churn_cell NAME [observer args]: one window, its evidence kept in
# OUTDIR as NAME-*. Sets FLOW_OK and, after a complete window, RUN_*.
run_churn_cell() {
    cell=$1
    shift
    say "--- $cell ---"
    FLOW_OK=1
    if run_churn_window "$WORK/$cell" --system --capture native "$@" \
            --manifest "$MANIFEST" --duration "$DURATION"; then
        copy_evidence "$WORK/$cell" out.json ledger.jsonl observer.stderr \
            driver.log exec.log caller.log calls.jsonl time.txt admit-sync.txt || die "evidence copy failed"
        for base in out.json ledger.jsonl observer.stderr driver.log exec.log caller.log time.txt admit-sync.txt calls.jsonl; do
            mv "$OUTDIR/$base" "$OUTDIR/$cell-$base" || die "evidence rename failed"
        done
    else
        FLOW_OK=0
        # The row below points at this evidence: copy what there is.
        copy_evidence "$WORK/$cell" observer.stderr driver.stderr || true
        for base in observer.stderr driver.stderr; do
            [ ! -f "$OUTDIR/$base" ] || mv "$OUTDIR/$base" "$OUTDIR/$cell-$base"
        done
    fi
}

# judge_churn NAME: the loss gates of one complete window. Sets RING_TXT,
# ROW_PASS, ROW_QUAL and ROW_DETAIL.
judge_churn() {
    gate_fail=""
    ring_out=$(python3 -I "$CHECKS" ring-loss "$OUTDIR/$1-out.json") \
        || gate_fail="ring-loss: $ring_out"
    gap_out=$(python3 -I "$CHECKS" no-loss-gap "$OUTDIR/$1-out.json") \
        || gate_fail="${gate_fail:+$gate_fail; }gaps: $gap_out"
    stop_out=$(python3 -I "$CHECKS" stop "$RUN_EXIT" \
        "$OUTDIR/$1-observer.stderr" "$OUTDIR/$1-out.json") \
        || gate_fail="${gate_fail:+$gate_fail; }stop: $stop_out"
    exec_floor=$((EXEC_FLOOR_PER_S * DURATION))
    if [ "$RUN_EXECS" -lt "$exec_floor" ]; then
        gate_fail="${gate_fail:+$gate_fail; }exec churn shortfall: $RUN_EXECS below floor $exec_floor"
    fi
    if [ "$RUN_CALLER_EXIT" -ne 0 ] || [ "$RUN_CALLS" -le 0 ]; then
        gate_fail="${gate_fail:+$gate_fail; }caller churn failed: exit $RUN_CALLER_EXIT calls $RUN_CALLS"
    fi
    RING_TXT=$ring_out
    summary="exec $RUN_EXECS (${RUN_EXEC_RATE}/s), caller $RUN_CALLS calls; peak RSS ${RUN_RSS_KB}KB CPU ${RUN_CPU_PCT}"
    if [ -z "$gate_fail" ]; then
        ROW_PASS=1
        ROW_QUAL=qualified
        ROW_DETAIL="exit 0, $ring_out, $gap_out, $stop_out; $summary"
    else
        ROW_PASS=0
        ROW_QUAL=failed
        ROW_DETAIL="$gate_fail; $summary"
    fi
}

# The twin has no ledger comparison: it only attributes loss. Each window
# is judged before the next one overwrites RUN_*.
export KEYOPS_SELFTEST_SCENARIO=${KEYOPS_SELFTEST_SCENARIO_ON:-}
run_churn_cell churn-on --key-operations
ON_FLOW_OK=$FLOW_OK
ON_RING_TXT="flow failed"
if [ "$ON_FLOW_OK" -eq 1 ]; then
    ON_EXIT=$RUN_EXIT
    judge_churn churn-on
    ON_RING_TXT=$RING_TXT
    ON_ROW_PASS=$ROW_PASS
    ON_ROW_QUAL=$ROW_QUAL
    ON_ROW_DETAIL=$ROW_DETAIL
fi

export KEYOPS_SELFTEST_SCENARIO=${KEYOPS_SELFTEST_SCENARIO_TWIN:-}
run_churn_cell churn-twin
TWIN_FLOW_OK=$FLOW_OK
TWIN_RING_TXT="flow failed"
if [ "$TWIN_FLOW_OK" -eq 1 ]; then
    judge_churn churn-twin
    TWIN_RING_TXT=$RING_TXT
    TWIN_ROW_PASS=$ROW_PASS
    TWIN_ROW_QUAL=$ROW_QUAL
    TWIN_ROW_DETAIL=$ROW_DETAIL
fi

# Attribute an on-run ring loss against the twin, inside the row detail.
if [ "$ON_FLOW_OK" -eq 1 ] && [ "$TWIN_FLOW_OK" -eq 1 ]; then
    case "$ON_RING_TXT" in
        *"== 0"*) : ;;
        *)
            case "$TWIN_RING_TXT" in
                *"== 0"*) ON_ROW_DETAIL="$ON_ROW_DETAIL; attribution: twin clean, loss belongs to the flag run" ;;
                *) ON_ROW_DETAIL="$ON_ROW_DETAIL; attribution: twin also loses, loss is ambient or host-wide" ;;
            esac
            ;;
    esac
fi

if [ "$ON_FLOW_OK" -eq 0 ]; then
    if grep -q "journal-pair-unavailable-in-build" \
            "$OUTDIR/churn-on-observer.stderr" 2>/dev/null; then
        row churn-on 0 nonqualifying \
            "flag refused at start on this build: journal-pair-unavailable-in-build (R-58); loss gates unmeasured here"
    else
        row churn-on 0 failed "harness flow failed (see churn-on evidence)"
        FAILURES=$((FAILURES + 1))
    fi
else
    row churn-on "$ON_ROW_PASS" "$ON_ROW_QUAL" "$ON_ROW_DETAIL"
    [ "$ON_ROW_PASS" -eq 1 ] || FAILURES=$((FAILURES + 1))
fi
if [ "$TWIN_FLOW_OK" -eq 0 ]; then
    row churn-twin 0 failed "harness flow failed (see churn-twin evidence)"
    FAILURES=$((FAILURES + 1))
else
    row churn-twin "$TWIN_ROW_PASS" "$TWIN_ROW_QUAL" "$TWIN_ROW_DETAIL"
    [ "$TWIN_ROW_PASS" -eq 1 ] || FAILURES=$((FAILURES + 1))
fi

# --- churn-on-ledger ---
if [ "$ON_FLOW_OK" -eq 0 ]; then
    if grep -q "journal-pair-unavailable-in-build" \
            "$OUTDIR/churn-on-observer.stderr" 2>/dev/null; then
        row churn-on-ledger 0 nonqualifying \
            "flag refused at start on this build (R-58); no ledger to compare"
    else
        row churn-on-ledger 0 failed "flag run flow failed; no ledger to compare"
        FAILURES=$((FAILURES + 1))
    fi
elif python3 -I "$LEDGER_CHECK" "$OUTDIR/churn-on-ledger.jsonl" \
        > "$OUTDIR/churn-on-ledger-check.log" 2>&1; then
    if ! oo_line=$(python3 -I "$CHECKS" oo "$OUTDIR/churn-on-out.json"); then
        row churn-on-ledger 0 failed "observer report missing or unparsable"
        FAILURES=$((FAILURES + 1))
    else
        oo_status=${oo_line%% *}; oo_status=${oo_status#status=}
        oo_reason=${oo_line#*reason=}
        if [ "$ON_EXIT" -ne 0 ]; then
            row churn-on-ledger 0 failed \
                "observer exit $ON_EXIT with object_observations $oo_status ($oo_reason): not the pinned signature (exit 0)"
            FAILURES=$((FAILURES + 1))
        elif [ "$oo_status" = "populated" ]; then
            if python3 -I "$QUALIFY" "$OUTDIR/churn-on-ledger.jsonl" \
                    "$OUTDIR/churn-on-out.json" \
                    > "$OUTDIR/churn-on-oracle.log" 2>&1; then
                row churn-on-ledger 1 qualified "oracle compare passed"
            else
                cp "$OUTDIR/churn-on-out.json" "$OUTDIR/churn-linked-sample.json" || die "sample copy failed"
                oracle_text=$(tail -n 5 "$OUTDIR/churn-on-oracle.log" | tr '\n' ';')
                row churn-on-ledger 0 failed \
                    "oracle refused the populated linked shape: $oracle_text (sample: churn-linked-sample.json)"
                FAILURES=$((FAILURES + 1))
            fi
        # journal_unavailable stays expected-failure here, unlike the
        # stale-pin failure in key-operations-linked-control.sh: the
        # linked lane pins populated-with-an-oracle-pass, while this
        # churn cell still pins unavailable/journal_unavailable with
        # an oracle refusal as its exact signature (an oracle pass
        # goes stale below). WB4-2 forbids expected-failure without
        # an exact signature; this branch has one. When the linked
        # feed populates, move the churn pin to populated and fail
        # here like the linked lane.
        elif [ "$oo_status" = "unavailable" ] && [ "$oo_reason" = "journal_unavailable" ]; then
            if python3 -I "$QUALIFY" "$OUTDIR/churn-on-ledger.jsonl" \
                    "$OUTDIR/churn-on-out.json" \
                    > "$OUTDIR/churn-on-oracle.log" 2>&1; then
                row churn-on-ledger 0 failed \
                    "oracle unexpectedly passed on unavailable (journal_unavailable); the pinned refusal went stale"
                FAILURES=$((FAILURES + 1))
            else
                oracle_text=" oracle: $(tail -n 3 "$OUTDIR/churn-on-oracle.log" | tr '\n' ';')"
                cp "$OUTDIR/churn-on-out.json" "$OUTDIR/churn-linked-sample.json" || die "sample copy failed"
                row churn-on-ledger 1 expected-failure \
                    "product: object_observations unavailable (journal_unavailable);$oracle_text (sample: churn-linked-sample.json)"
            fi
        else
            row churn-on-ledger 0 failed \
                "object_observations $oo_status ($oo_reason) on exit $ON_EXIT: not the pinned signature (exit 0 + unavailable journal_unavailable with an oracle refusal, or populated with an oracle pass)"
            FAILURES=$((FAILURES + 1))
        fi
    fi
else
    row churn-on-ledger 0 failed "application ledger failed validation"
    FAILURES=$((FAILURES + 1))
fi

# --- loss-equals-kernel ---
say "--- loss-equals-kernel ---"
if [ "$SELFTEST" != 1 ]; then
    if run_loss_window "$WORK/loss"; then
        loss_rc=0
        loss_out=$(python3 -I "$CHECKS" kernel-loss "$OUTDIR/loss-kernel.json" \
            "$OUTDIR/loss-out.json") || loss_rc=$?
        case $loss_rc in
            0) row loss-equals-kernel 1 qualified "$loss_out" ;;
            3) row loss-equals-kernel 0 nonqualifying "$loss_out: this host lost nothing" ;;
            *) row loss-equals-kernel 0 failed "$loss_out"
               FAILURES=$((FAILURES + 1)) ;;
        esac
    else
        row loss-equals-kernel 0 failed "harness flow failed (see the loss window's logs in $WORK/loss)"
        FAILURES=$((FAILURES + 1))
    fi
    reap_leftovers
fi

say "failures: $FAILURES"
[ "$FAILURES" -eq 0 ] || exit 1
exit 0
