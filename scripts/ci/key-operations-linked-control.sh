#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# key-operations-linked-control.sh — installed linked-control cells.
#
# Six cells pin the installed `--key-operations` posture at this HEAD:
#   linked-system          --system --capture native --key-operations --manifest
#   linked-pid             same with --pid (pre-seal fixture pid)
#   flag-off-s1            the workload without --key-operations at settle 0 (--s1 oracle)
#   flag-off-s1-settle10   the same workload at settle 10: no-receipt gap diagnostic (known issue)
#   flag-without-manifest  --key-operations without --manifest (finite behavior)
#   off-build-refusal      the flag on a build without the journal object
#
# Usage: flock "$LOCK" scripts/ci/key-operations-linked-control.sh P11SCOPE OUTDIR
# The script refuses unless an ancestor holds LOCK (default
# /var/tmp/p11scope-ws-tmp/privileged.lock). P11SCOPE is the observer under
# test; the manifest script prepares the manifest. OUTDIR receives
# results.jsonl (one row per cell: cell, pass, qualification, detail),
# per-cell evidence (ledgers, observer documents, oracle transcripts) and,
# when a linked shape is refused, the kept linked sample.
#
# Exit codes: 0 every qualified cell passed (expected-failure rows matched
# their expectation); 1 a cell failed or an expectation went stale; 2 a
# harness error; 77 a prerequisite is missing.
#
# Environment: P11SCOPE_OFF (optional off-build observer for
# off-build-refusal; without it that row is nonqualifying, never pass),
# MODULE (default: release-matrix-contract --select-module), LOCK,
# SETTLE_S (default 10: settle after the seal line before the G barrier;
# flag-off-s1 always forces 0 and the settle-10 diagnostic always uses 10),
# ADMIT_TIMEOUT_S (default 120: bound on waiting for the fixture's pid
# to be admitted before its G barrier; a timeout proceeds and records),
# DURATION (default 300: observer backstop; SIGINT after done stops it),
# FIXTURE_TIMEOUT_S (default 120: gated-fixture supervisor deadline),
# P11SCOPE_KEY_FIXTURE_TIMEOUT_MS (default 90000: the fixture's own alarm),
# TMPDIR (must be a disk filesystem; private work dir for observer output).
#
# Apt prerequisites on an ubuntu-26.04 runner: gcc, softhsm2,
# libp11-kit-dev (a real pkcs11.h), python3, sudo, flock (util-linux),
# time (GNU time for the sibling system script; harmless here).
#
# Scope note: flag-off-s1 and off-build-refusal run under --pid, not
# --system. The --s1 oracle path requires a pid-scoped document with
# exactly one callers/modules/edges/instances/semantic_edges row each;
# a --system document carries every scanned process and can never
# satisfy that singleton shape, on any host. The workload is the same
# fixture; only the scope follows the oracle's contract.
#
# Self-test-only knobs (production runs leave them unset): KEYOPS_SELFTEST_*
# (fixture/gated binaries, oracle paths, discover stub, scenario control).
set -eu
cd "$(dirname "$0")/../.."
REPO=$PWD
. scripts/lib.sh
KEYOPS_NAME=key-operations-linked-control
# shellcheck source=scripts/ci/key-operations-lib.sh
. scripts/ci/key-operations-lib.sh

LOCK=${LOCK:-/var/tmp/p11scope-ws-tmp/privileged.lock}
SETTLE_S=${SETTLE_S:-10}
ADMIT_TIMEOUT_S=${ADMIT_TIMEOUT_S:-120}
ADMIT_SETTLE_S=${ADMIT_SETTLE_S:-0}
REFUSE_WAIT_S=${REFUSE_WAIT_S:-15}
NOMANIFEST_CAP_S=${NOMANIFEST_CAP_S:-60}
DURATION=${DURATION:-300}
FIXTURE_TIMEOUT_S=${FIXTURE_TIMEOUT_S:-120}
FIXTURE_ALARM_MS=${P11SCOPE_KEY_FIXTURE_TIMEOUT_MS:-90000}
SELFTEST=${KEYOPS_SELFTEST_NO_PRIV:-0}

[ "$#" -eq 2 ] || { echo "usage: $0 P11SCOPE OUTDIR" >&2; exit 2; }
P11SCOPE=$1 OUTDIR=$2
[ -x "$P11SCOPE" ] || { echo "usage: P11SCOPE is not executable: $P11SCOPE" >&2; exit 2; }
is_non_negative_int "$SETTLE_S" || { echo "usage: SETTLE_S is a non-negative integer" >&2; exit 2; }
is_positive_int "$ADMIT_TIMEOUT_S" || { echo "usage: ADMIT_TIMEOUT_S is a positive integer" >&2; exit 2; }
is_non_negative_int "$ADMIT_SETTLE_S" || { echo "usage: ADMIT_SETTLE_S is a non-negative integer" >&2; exit 2; }
is_positive_int "$REFUSE_WAIT_S" || { echo "usage: REFUSE_WAIT_S is a positive integer" >&2; exit 2; }
is_positive_int "$NOMANIFEST_CAP_S" || { echo "usage: NOMANIFEST_CAP_S is a positive integer" >&2; exit 2; }
is_positive_int "$DURATION" || { echo "usage: DURATION is a positive integer" >&2; exit 2; }
is_positive_int "$FIXTURE_TIMEOUT_S" || { echo "usage: FIXTURE_TIMEOUT_S is a positive integer" >&2; exit 2; }
is_positive_int "$FIXTURE_ALARM_MS" || { echo "usage: P11SCOPE_KEY_FIXTURE_TIMEOUT_MS is a positive integer" >&2; exit 2; }
case $P11SCOPE in /*) : ;; *) P11SCOPE=$REPO/$P11SCOPE ;; esac
mkdir -p "$OUTDIR" || die "cannot create $OUTDIR"
: > "$OUTDIR/results.jsonl" || die "cannot truncate $OUTDIR/results.jsonl"

CHECKS=$REPO/scripts/ci/key_operations_checks.py
DRIVER=$REPO/scripts/ci/key_operations_fixture.py
SIGNAL_EXEC=$REPO/scripts/ci/run_default_signals.py
QUALIFY=${KEYOPS_SELFTEST_QUALIFY:-$REPO/scripts/qualify-key-operations.py}
LEDGER_CHECK=${KEYOPS_SELFTEST_LEDGER_CHECK:-$REPO/scripts/key-operation-ledger.py}
MANIFEST_SCRIPT_DEFAULT=$REPO/scripts/p11scope-manifest.py
MANIFEST_SCRIPT=${KEYOPS_SELFTEST_MANIFEST_SCRIPT:-${P11SCOPE_MANIFEST_SCRIPT:-$MANIFEST_SCRIPT_DEFAULT}}

keyops_work_dir linked
. scripts/cleanup-traps.sh

if [ "$SELFTEST" != 1 ]; then
    keyops_require_tools
    sudo -n true 2>/dev/null || missing "passwordless sudo"
    [ -f "$MANIFEST_SCRIPT" ] || missing "manifest script $MANIFEST_SCRIPT"
    keyops_require_lock
fi
keyops_select_provider
keyops_ledger_fixture "${KEYOPS_SELFTEST_FIXTURE_BIN-}"
keyops_gated_anchor "${KEYOPS_SELFTEST_GATED_BIN-}"

say "provider: $PROVIDER"
say "fixture: $FIXTURE"

keyops_ledger_token keyops-linked
keyops_select_sudo

# stop_observer: one SIGINT, then a bounded wait; a second signal would
# cancel the joint finish, so there is exactly one. Returns 1 only when
# the observer never stops; the observer's own exit lands in
# OBSERVER_STOP_EXIT (a nonzero observer exit is a cell verdict, never a
# harness death, so this function returns 0 for it).
OBSERVER_STOP_EXIT=0
stop_observer() {
    [ -n "$OBSERVER_PID" ] || return 0
    signal_observer INT || true
    end=$(( $(date +%s) + 180 ))
    while pid_alive "$OBSERVER_PID"; do
        [ "$(date +%s)" -lt "$end" ] || { echo "observer did not stop within 180s" >&2; return 1; }
        sleep 0.5
    done
    wait "$OBSERVER_PID" 2>/dev/null
    OBSERVER_STOP_EXIT=$?
    OBSERVER_PID=
    return 0
}

# wait_driver_pid DIR: set fixture_pid once the driver has spawned it.
wait_driver_pid() {
    end=$(( $(date +%s) + 60 ))
    while ! grep -q "^pid=" "$1/driver.log" 2>/dev/null; do
        kill -0 "$DRIVER_PID" 2>/dev/null || { echo "driver died" >&2; return 1; }
        [ "$(date +%s)" -lt "$end" ] || { echo "driver never spawned" >&2; return 1; }
        sleep 0.1
    done
    fixture_pid=$(sed -n 's/^pid=//p' "$1/driver.log" | head -n 1)
}

# keep_cell_evidence CELLDIR PREFIX: copy a finished cell's evidence to
# OUTDIR under the cell's own names.
keep_cell_evidence() {
    copy_evidence "$1" out.json ledger.jsonl observer.stderr driver.log admit-sync.txt \
        || die "evidence copy failed"
    mv "$OUTDIR/out.json" "$OUTDIR/$2.json" || die "evidence rename failed"
    for base in ledger.jsonl observer.stderr driver.log admit-sync.txt; do
        mv "$OUTDIR/$base" "$OUTDIR/$2-$base" || die "evidence rename failed"
    done
}

# run_linked_flow CELLDIR OBSERVER_BIN SCOPE_ARGS: seed, observer, gated
# fixture, SIGINT after done. Prints the fixture pid when SCOPE_ARGS
# needs it (linked-pid starts its observer after the fixture spawns).
# Sets OBSERVER_EXIT. Returns nonzero on harness failure.
run_linked_flow() {
    dir=$1 observer=$2
    shift 2
    reap_leftovers
    mkdir -p "$dir" && chmod 0700 "$dir" || die "cell dir $dir"
    start_seed "$dir" || return 1
    if [ "$1" = "--pid-from-driver" ]; then
        shift
        rm -f "$dir/gofile" "$dir/donefile" "$dir/stopfile"
        start_driver "$dir"
        wait_driver_pid "$dir" || return 1
        # shellcheck disable=SC2086
        $SUDO python3 -I "$SIGNAL_EXEC" "$observer" inventory --pid "$fixture_pid" "$@" \
            -o "$dir/out.json" > "$dir/observer.log" 2> "$dir/observer.stderr" &
        OBSERVER_PID=$!
        # The fixture is already up (pre-seal); the workload must still
        # land post-attach, so seal and settle before its G barrier.
        wait_for_line "$dir/observer.stderr" "$SEAL_LINE" 120 || return 1
        sleep "$SETTLE_S"
    else
        rm -f "$dir/gofile" "$dir/donefile" "$dir/stopfile"
        # shellcheck disable=SC2086
        $SUDO python3 -I "$SIGNAL_EXEC" "$observer" inventory "$@" \
            -o "$dir/out.json" > "$dir/observer.log" 2> "$dir/observer.stderr" &
        OBSERVER_PID=$!
        wait_for_line "$dir/observer.stderr" "$SEAL_LINE" 120 || return 1
        sleep "$SETTLE_S"
        start_driver "$dir"
        sleep 2
    fi
    sync_and_release "$dir" || return 1
    stop_observer || return 1
    OBSERVER_EXIT=$OBSERVER_STOP_EXIT
    : > "$dir/stopfile"
    wait "$DRIVER_PID" 2>/dev/null || { echo "driver failed" >&2; return 1; }
    DRIVER_PID=
    stop_seed
    return 0
}

# collect_failure_evidence CELLDIR PREFIX: best-effort copy of the
# failure diagnostics (never dies: the row below must still be written).
collect_failure_evidence() {
    copy_evidence "$1" observer.stderr driver.stderr flow.stderr || true
    for file in observer.stderr driver.stderr flow.stderr; do
        [ -f "$OUTDIR/$file" ] && mv "$OUTDIR/$file" "$OUTDIR/$2-$file"
    done
    return 0
}

# flow_reason PREFIX: the flow's own last words for a failed row.
flow_reason() {
    reason=$(tail -n 2 "$OUTDIR/$1-flow.stderr" 2>/dev/null | tr '\n' ';')
    echo "${reason:-no diagnostic captured}"
}

# refused_exit: true iff the flow's observer is already dead with a
# nonzero exit (a refused start, R-58). Never waits on a live
# observer: a still-running observer is not a refusal. Reaps the dead
# observer so the next cell's reap starts clean.
refused_exit() {
    [ -n "$OBSERVER_PID" ] || return 1
    if pid_alive "$OBSERVER_PID"; then
        return 1
    fi
    if wait "$OBSERVER_PID" 2>/dev/null; then
        OBSERVER_PID=
        return 1
    fi
    OBSERVER_PID=
    return 0
}

# run_no_manifest_cell: the flag without --manifest. No fixture, no seal
# wait: since DEMO-4 the semantic lane seals from scan-discovered tables
# after an engine-changing pass (or stays unsealed when no provider is
# discovered); either way the capture is accepted. A startup refusal exits
# inside REFUSE_WAIT_S; otherwise the capture is accepted and observed
# until stderr goes quiet for SETTLE_S or NOMANIFEST_CAP_S elapses (a
# continuous scanner never idles, so the bound stops it), then one
# SIGINT stops it and the row records what the capture holds. Sets
# NOMANIFEST_MODE (accept|refuse) and NOMANIFEST_EXIT. Returns 1 on
# flow failure (the observer exits mid-observe or never stops).
run_no_manifest_cell() {
    CELLDIR=$WORK/flag-without-manifest
    reap_leftovers
    mkdir -p "$CELLDIR" && chmod 0700 "$CELLDIR" || die "cell dir $CELLDIR"
    start_seed "$CELLDIR" || die "seed failed"
    # shellcheck disable=SC2086
    $SUDO python3 -I "$SIGNAL_EXEC" "$P11SCOPE" inventory --system --capture native --key-operations \
        --duration "$DURATION" -o "$CELLDIR/out.json" \
        > "$CELLDIR/observer.log" 2> "$CELLDIR/observer.stderr" &
    OBSERVER_PID=$!
    refuse_end=$(( $(date +%s) + REFUSE_WAIT_S ))
    while pid_alive "$OBSERVER_PID"; do
        [ "$(date +%s)" -lt "$refuse_end" ] || break
        sleep 0.5
    done
    if pid_alive "$OBSERVER_PID"; then
        NOMANIFEST_MODE=accept
        settle_end=$(( $(date +%s) + NOMANIFEST_CAP_S ))
        quiet_since=$(date +%s)
        last_size=$(wc -c < "$CELLDIR/observer.stderr" 2>/dev/null || echo 0)
        while :; do
            sleep 1
            size=$(wc -c < "$CELLDIR/observer.stderr" 2>/dev/null || echo 0)
            now=$(date +%s)
            if [ "$size" != "$last_size" ]; then
                last_size=$size
                quiet_since=$now
            fi
            if ! pid_alive "$OBSERVER_PID"; then
                echo "observer exited while observing" >&2
                return 1
            fi
            [ $(( now - quiet_since )) -lt "$SETTLE_S" ] || break
            if [ "$now" -ge "$settle_end" ]; then
                echo "observe bound ${NOMANIFEST_CAP_S}s reached" >&2
                break
            fi
        done
        stop_observer || return 1
        NOMANIFEST_EXIT=$OBSERVER_STOP_EXIT
        stop_seed
        copy_evidence "$CELLDIR" out.json observer.stderr || die "evidence copy failed"
        if [ -f "$OUTDIR/out.json" ]; then
            mv "$OUTDIR/out.json" "$OUTDIR/no-manifest.json" || die "evidence rename failed"
        fi
        mv "$OUTDIR/observer.stderr" "$OUTDIR/no-manifest-observer.stderr" || die "evidence rename failed"
    else
        NOMANIFEST_MODE=refuse
        NOMANIFEST_EXIT=0
        wait "$OBSERVER_PID" 2>/dev/null || NOMANIFEST_EXIT=$?
        OBSERVER_PID=
        stop_seed
        copy_evidence "$CELLDIR" observer.stderr || die "evidence copy failed"
        mv "$OUTDIR/observer.stderr" "$OUTDIR/no-manifest-observer.stderr" || die "evidence rename failed"
    fi
    return 0
}

# run_off_build_cell: the flag on the P11SCOPE_OFF build. Runs under
# --pid like flag-off-s1, so the accept branch's --s1 gate can qualify
# (a --system document can never satisfy the singleton shape). Sets
# OFF_MODE (accept|refuse) and OFF_EXIT. Returns 1 on flow failure.
run_off_build_cell() {
    CELLDIR=$WORK/off-build-refusal
    reap_leftovers
    mkdir -p "$CELLDIR" && chmod 0700 "$CELLDIR" || die "cell dir $CELLDIR"
    start_seed "$CELLDIR" || die "seed failed"
    rm -f "$CELLDIR/gofile" "$CELLDIR/donefile" "$CELLDIR/stopfile"
    start_driver "$CELLDIR"
    wait_driver_pid "$CELLDIR" || return 1
    # shellcheck disable=SC2086
    $SUDO python3 -I "$SIGNAL_EXEC" "$P11SCOPE_OFF" inventory --pid "$fixture_pid" --capture native \
        --key-operations --manifest "$MANIFEST" --duration "$DURATION" \
        -o "$CELLDIR/out.json" \
        > "$CELLDIR/observer.log" 2> "$CELLDIR/observer.stderr" &
    OBSERVER_PID=$!
    sleep 2
    if pid_alive "$OBSERVER_PID"; then
        OFF_MODE=accept
        wait_for_line "$CELLDIR/observer.stderr" "$SEAL_LINE" 120 || return 1
        sleep "$SETTLE_S"
        sync_and_release "$CELLDIR" || return 1
        stop_observer || return 1
        OFF_EXIT=$OBSERVER_STOP_EXIT
        : > "$CELLDIR/stopfile"
        wait "$DRIVER_PID" 2>/dev/null || { echo "driver failed" >&2; return 1; }
        DRIVER_PID=
        stop_seed
        keep_cell_evidence "$CELLDIR" off-build
    else
        OFF_MODE=refuse
        OFF_EXIT=0
        wait "$OBSERVER_PID" 2>/dev/null || OFF_EXIT=$?
        OBSERVER_PID=
        [ -z "$DRIVER_PID" ] || kill -TERM "$DRIVER_PID" 2>/dev/null || true
        [ -z "$DRIVER_PID" ] || wait "$DRIVER_PID" 2>/dev/null || true
        DRIVER_PID=
        stop_seed
        copy_evidence "$CELLDIR" observer.stderr || die "evidence copy failed"
        mv "$OUTDIR/observer.stderr" "$OUTDIR/off-build-observer.stderr" || die "evidence rename failed"
    fi
    return 0
}

FAILURES=0

# --- linked-system ---
say "--- linked-system ---"
CELLDIR=$WORK/linked-system
export KEYOPS_SELFTEST_SCENARIO=${KEYOPS_SELFTEST_SCENARIO_LINKED_SYSTEM:-}
mkdir -p "$CELLDIR" && chmod 0700 "$CELLDIR" || die "cell dir $CELLDIR"
if run_linked_flow "$CELLDIR" "$P11SCOPE" --system --capture native \
        --key-operations --manifest "$MANIFEST" --duration "$DURATION" \
        2> "$CELLDIR/flow.stderr"; then
    keep_cell_evidence "$CELLDIR" linked-system
    if python3 -I "$LEDGER_CHECK" "$OUTDIR/linked-system-ledger.jsonl" \
            > "$OUTDIR/linked-system-ledger-check.log" 2>&1; then
        if ! oo_line=$(python3 -I "$CHECKS" oo "$OUTDIR/linked-system.json"); then
            row linked-system 0 failed \
                "observer report missing or unparsable on exit $OBSERVER_EXIT"
            FAILURES=$((FAILURES + 1))
        else
            oo_status=${oo_line%% *}; oo_status=${oo_status#status=}
            oo_reason=${oo_line#*reason=}
            if [ "$OBSERVER_EXIT" -ne 0 ]; then
                row linked-system 0 failed \
                    "observer exit $OBSERVER_EXIT with object_observations $oo_status ($oo_reason): not the pinned signature (exit 0)"
                FAILURES=$((FAILURES + 1))
            elif [ "$oo_status" = "populated" ]; then
                if python3 -I "$QUALIFY" "$OUTDIR/linked-system-ledger.jsonl" \
                        "$OUTDIR/linked-system.json" \
                        > "$OUTDIR/linked-system-oracle.log" 2>&1; then
                    row linked-system 1 qualified \
                        "oracle compare passed on observer exit $OBSERVER_EXIT"
                else
                    cp "$OUTDIR/linked-system.json" "$OUTDIR/linked-sample.json" || die "sample copy failed"
                    oracle_text=$(tail -n 5 "$OUTDIR/linked-system-oracle.log" | tr '\n' ';')
                    row linked-system 0 failed \
                        "oracle refused the populated linked shape: $oracle_text (sample: linked-sample.json)"
                    FAILURES=$((FAILURES + 1))
                fi
            elif [ "$oo_status" = "unavailable" ] && [ "$oo_reason" = "journal_unavailable" ]; then
                if python3 -I "$QUALIFY" "$OUTDIR/linked-system-ledger.jsonl" \
                        "$OUTDIR/linked-system.json" \
                        > "$OUTDIR/linked-system-oracle.log" 2>&1; then
                    row linked-system 0 failed \
                        "oracle unexpectedly passed on unavailable (journal_unavailable); the pinned refusal went stale"
                    FAILURES=$((FAILURES + 1))
                else
                    oracle_text=" oracle: $(tail -n 3 "$OUTDIR/linked-system-oracle.log" | tr '\n' ';')"
                    cp "$OUTDIR/linked-system.json" "$OUTDIR/linked-sample.json" || die "sample copy failed"
                    row linked-system 0 failed \
                        "object_observations unavailable (journal_unavailable) on exit $OBSERVER_EXIT is a stale pin on a linked lane;$oracle_text (sample: linked-sample.json)"
                    FAILURES=$((FAILURES + 1))
                fi
            elif [ "$oo_status" = "unavailable" ] && [ "$oo_reason" = "bootstrap_unavailable" ]; then
                gap_text=$(python3 -I - "$OUTDIR/linked-system.json" <<'EOF' || echo "gaps unreadable"
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except Exception:
    print("report unparsable")
    sys.exit(0)
gaps = doc.get("gaps") or []
if not gaps:
    print("no gaps")
else:
    parts = []
    for gap in gaps:
        if type(gap) is not dict:
            continue
        parts.append("%s/%s x%s" % (gap.get("subject"), gap.get("reason"), gap.get("repeats")))
    print("gaps: %s" % ("; ".join(parts)[:500] if parts else "no gaps"))
EOF
                )
                cp "$OUTDIR/linked-system.json" "$OUTDIR/linked-sample.json" || die "sample copy failed"
                if python3 -I "$QUALIFY" "$OUTDIR/linked-system-ledger.jsonl" \
                        "$OUTDIR/linked-system.json" \
                        > "$OUTDIR/linked-system-oracle.log" 2>&1; then
                    oracle_note="oracle unexpectedly passed"
                else
                    oracle_note="oracle: $(tail -n 3 "$OUTDIR/linked-system-oracle.log" | tr '\n' ';')"
                fi
                row linked-system 0 failed \
                    "object_observations unavailable (bootstrap_unavailable) on exit $OBSERVER_EXIT: $gap_text; $oracle_note (sample: linked-sample.json)"
                FAILURES=$((FAILURES + 1))
            else
                row linked-system 0 failed \
                    "object_observations $oo_status ($oo_reason) on exit $OBSERVER_EXIT: not the pinned signature (exit 0 + populated with an oracle pass)"
                FAILURES=$((FAILURES + 1))
            fi
        fi
    else
        row linked-system 0 failed "application ledger failed validation"
        FAILURES=$((FAILURES + 1))
    fi
else
    collect_failure_evidence "$CELLDIR" linked-system
    if grep -q "journal-pair-unavailable-in-build" \
            "$OUTDIR/linked-system-observer.stderr" 2>/dev/null \
        && [ ! -f "$CELLDIR/out.json" ] && refused_exit; then
        row linked-system 1 expected-failure \
            "flag refused at start on this build: journal-pair-unavailable-in-build (R-58; the linked comparison is unproven here)"
    else
        row linked-system 0 failed \
            "flow failed: $(flow_reason linked-system)"
        FAILURES=$((FAILURES + 1))
    fi
fi

# --- linked-pid ---
say "--- linked-pid ---"
CELLDIR=$WORK/linked-pid
export KEYOPS_SELFTEST_SCENARIO=${KEYOPS_SELFTEST_SCENARIO_LINKED_PID:-}
mkdir -p "$CELLDIR" && chmod 0700 "$CELLDIR" || die "cell dir $CELLDIR"
if run_linked_flow "$CELLDIR" "$P11SCOPE" --pid-from-driver --capture native \
        --key-operations --manifest "$MANIFEST" --duration "$DURATION" \
        2> "$CELLDIR/flow.stderr"; then
    keep_cell_evidence "$CELLDIR" linked-pid
    if ! oo_line=$(python3 -I "$CHECKS" oo "$OUTDIR/linked-pid.json"); then
        row linked-pid 0 failed "observer report missing or unparsable"
        FAILURES=$((FAILURES + 1))
    else
        oo_status=${oo_line%% *}; oo_status=${oo_status#status=}
        oo_reason=${oo_line#*reason=}
        if [ "$oo_status" = "populated" ]; then
            if python3 -I "$QUALIFY" "$OUTDIR/linked-pid-ledger.jsonl" \
                    "$OUTDIR/linked-pid.json" \
                    > "$OUTDIR/linked-pid-oracle.log" 2>&1; then
                if [ "$OBSERVER_EXIT" -ne 0 ]; then
                    row linked-pid 0 failed \
                        "observer exit $OBSERVER_EXIT with object_observations $oo_status ($oo_reason): not the pinned signature (exit 0)"
                    FAILURES=$((FAILURES + 1))
                else
                    row linked-pid 1 qualified \
                        "post-closure exec observed under --pid; oracle compare passed"
                fi
            elif [ "$OBSERVER_EXIT" -eq 0 ]; then
                oracle_text=$(tail -n 5 "$OUTDIR/linked-pid-oracle.log" | tr '\n' ';')
                row linked-pid 0 failed \
                    "post-closure exec observed under --pid but oracle refused: $oracle_text"
                FAILURES=$((FAILURES + 1))
            else
                oracle_text=$(tail -n 5 "$OUTDIR/linked-pid-oracle.log" | tr '\n' ';')
                row linked-pid 0 failed \
                    "observer exit $OBSERVER_EXIT with a refused populated shape: $oracle_text: not the pinned signature (exit 0)"
                FAILURES=$((FAILURES + 1))
            fi
        elif [ "$oo_status" = "unavailable" ] && [ "$oo_reason" = "journal_unavailable" ]; then
            row linked-pid 0 failed \
                "object_observations unavailable (journal_unavailable): stale pin on a linked lane (want bootstrap_unavailable while no Joint feed exists); the named pid exec'd before the seal and PID scope pins an existing process"
            FAILURES=$((FAILURES + 1))
        elif [ "$oo_status" = unavailable ] && [ "$oo_reason" = bootstrap_unavailable ]; then
            # The only namable pid exec'd before the seal: PID scope pins an
            # existing process, so no post-closure birth is observable there.
            # Linked lanes read bootstrap_unavailable while no Joint feed exists.
            row linked-pid 0 nonqualifying \
                "object_observations $oo_status ($oo_reason): the named pid exec'd before the seal and PID scope pins an existing process, so a post-closure exec is unobservable (linked lanes read bootstrap_unavailable while no Joint feed exists)"
        else
            row linked-pid 0 failed \
                "object_observations $oo_status/$oo_reason (linked-pid.json kept)"
            FAILURES=$((FAILURES + 1))
        fi
    fi
else
    collect_failure_evidence "$CELLDIR" linked-pid
    if grep -q "journal-pair-unavailable-in-build" \
            "$OUTDIR/linked-pid-observer.stderr" 2>/dev/null \
        && [ ! -f "$CELLDIR/out.json" ] && refused_exit; then
        row linked-pid 1 expected-failure \
            "flag refused at start on this build: journal-pair-unavailable-in-build (R-58; the pid comparison is unproven here)"
    else
        row linked-pid 0 failed \
            "flow failed: $(flow_reason linked-pid)"
        FAILURES=$((FAILURES + 1))
    fi
fi

# --- flag-off-s1 (settle 0) ---
say "--- flag-off-s1 ---"
CELLDIR=$WORK/flag-off-s1
export KEYOPS_SELFTEST_SCENARIO=${KEYOPS_SELFTEST_SCENARIO_FLAG_OFF_S1:-}
mkdir -p "$CELLDIR" && chmod 0700 "$CELLDIR" || die "cell dir $CELLDIR"
FLAG_OFF_S1_SETTLE_SAVED=$SETTLE_S
SETTLE_S=0
FLAG_OFF_S1_EFFECTIVE=$SETTLE_S
if run_linked_flow "$CELLDIR" "$P11SCOPE" --pid-from-driver --capture native \
        --manifest "$MANIFEST" --duration "$DURATION" \
        2> "$CELLDIR/flow.stderr"; then
    SETTLE_S=$FLAG_OFF_S1_SETTLE_SAVED
    keep_cell_evidence "$CELLDIR" flag-off-s1
    if ! oo_line=$(python3 -I "$CHECKS" oo "$OUTDIR/flag-off-s1.json"); then
        row flag-off-s1 0 failed "observer report missing or unparsable"
        FAILURES=$((FAILURES + 1))
    else
        oo_status=${oo_line%% *}; oo_status=${oo_status#status=}
        oo_reason=${oo_line#*reason=}
        if [ "$oo_status" = "unavailable" ] && [ -n "$oo_reason" ]; then
            if python3 -I "$QUALIFY" --s1 "$OUTDIR/flag-off-s1-ledger.jsonl" \
                    "$OUTDIR/flag-off-s1.json" \
                    > "$OUTDIR/flag-off-s1-oracle.log" 2>&1; then
                row flag-off-s1 1 qualified \
                    "--s1 compare passed at settle $FLAG_OFF_S1_EFFECTIVE; object_observations unavailable ($oo_reason)"
            else
                oracle_text=$(tail -n 5 "$OUTDIR/flag-off-s1-oracle.log" | tr '\n' ';')
                row flag-off-s1 0 failed "--s1 compare failed at settle $FLAG_OFF_S1_EFFECTIVE: $oracle_text"
                FAILURES=$((FAILURES + 1))
            fi
        else
            row flag-off-s1 0 failed \
                "object_observations reads $oo_status ($oo_reason), want unavailable with a finite reason"
            FAILURES=$((FAILURES + 1))
        fi
    fi
else
    SETTLE_S=$FLAG_OFF_S1_SETTLE_SAVED
    collect_failure_evidence "$CELLDIR" flag-off-s1
    row flag-off-s1 0 failed \
        "flow failed: $(flow_reason flag-off-s1)"
    FAILURES=$((FAILURES + 1))
fi

# --- flag-off-s1-settle10 (diagnostic, known issue) ---
say "--- flag-off-s1-settle10 ---"
CELLDIR=$WORK/flag-off-s1-settle10
export KEYOPS_SELFTEST_SCENARIO=${KEYOPS_SELFTEST_SCENARIO_FLAG_OFF_S1_SETTLE10:-}
mkdir -p "$CELLDIR" && chmod 0700 "$CELLDIR" || die "cell dir $CELLDIR"
if [ "$SELFTEST" = 1 ]; then
    DIAG_SETTLE_S=${KEYOPS_SELFTEST_DIAG_SETTLE_S:-0}
else
    DIAG_SETTLE_S=10
fi
is_non_negative_int "$DIAG_SETTLE_S" || die "diagnostic settle is not a non-negative integer"
DIAG_SETTLE_SAVED=$SETTLE_S
SETTLE_S=$DIAG_SETTLE_S
if run_linked_flow "$CELLDIR" "$P11SCOPE" --pid-from-driver --capture native \
        --manifest "$MANIFEST" --duration "$DURATION" \
        2> "$CELLDIR/flow.stderr"; then
    SETTLE_S=$DIAG_SETTLE_SAVED
    keep_cell_evidence "$CELLDIR" flag-off-s1-settle10
    if ! oo_line=$(python3 -I "$CHECKS" oo "$OUTDIR/flag-off-s1-settle10.json"); then
        row flag-off-s1-settle10 0 failed "observer report missing or unparsable"
        FAILURES=$((FAILURES + 1))
    else
        oo_status=${oo_line%% *}; oo_status=${oo_status#status=}
        oo_reason=${oo_line#*reason=}
        if [ "$oo_status" = "unavailable" ] && [ -n "$oo_reason" ]; then
            gap_count=$(python3 -I - "$OUTDIR/flag-off-s1-settle10.json" <<'EOF' || echo "unreadable"
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except Exception:
    print("unreadable")
    sys.exit(0)
total = 0
for gap in doc.get("gaps") or []:
    if type(gap) is not dict:
        continue
    if gap.get("subject") == "semantic admission refused" \
            and gap.get("reason") == "semantic_unavailable:no_receipt" \
            and type(gap.get("repeats")) is int:
        total += gap["repeats"]
print(total)
EOF
            )
            case "$gap_count" in
                ''|*[!0-9]*)
                    row flag-off-s1-settle10 0 failed \
                        "no_receipt gap count unreadable ($gap_count)"
                    FAILURES=$((FAILURES + 1))
                    ;;
                *)
                    if python3 -I "$QUALIFY" --s1 "$OUTDIR/flag-off-s1-settle10-ledger.jsonl" \
                            "$OUTDIR/flag-off-s1-settle10.json" \
                            > "$OUTDIR/flag-off-s1-settle10-oracle.log" 2>&1; then
                        oracle_note="oracle passed"
                    else
                        oracle_note="oracle: $(tail -n 3 "$OUTDIR/flag-off-s1-settle10-oracle.log" | tr '\n' ';')"
                    fi
                    row flag-off-s1-settle10 1 qualified \
                        "settle-10 diagnostic: $gap_count no_receipt admission gaps (known issue, not a failure); object_observations unavailable ($oo_reason); $oracle_note"
                    ;;
            esac
        else
            row flag-off-s1-settle10 0 failed \
                "object_observations reads $oo_status ($oo_reason), want unavailable with a finite reason"
            FAILURES=$((FAILURES + 1))
        fi
    fi
else
    SETTLE_S=$DIAG_SETTLE_SAVED
    collect_failure_evidence "$CELLDIR" flag-off-s1-settle10
    row flag-off-s1-settle10 0 failed \
        "flow failed: $(flow_reason flag-off-s1-settle10)"
    FAILURES=$((FAILURES + 1))
fi

# --- flag-without-manifest ---
say "--- flag-without-manifest ---"
export KEYOPS_SELFTEST_SCENARIO=${KEYOPS_SELFTEST_SCENARIO_NO_MANIFEST:-}
mkdir -p "$WORK/flag-without-manifest" && chmod 0700 "$WORK/flag-without-manifest" || die "cell dir"
if run_no_manifest_cell 2> "$WORK/flag-without-manifest/flow.stderr"; then
    if [ "$NOMANIFEST_MODE" = accept ]; then
        # usage.md requires only --capture and the journal build for the
        # flag, so acceptance is a recorded outcome, not a refusal miss.
        if [ "$NOMANIFEST_EXIT" -eq 0 ] && [ -f "$OUTDIR/no-manifest.json" ]; then
            passes=$(grep -o "pass [0-9][0-9]*" "$OUTDIR/no-manifest-observer.stderr" 2>/dev/null | tail -n 1)
            passes=${passes:-pass none}
            shape=$(python3 -I -c '
import json,sys
try:
    doc=json.load(open(sys.argv[1]))
except Exception as exc:
    sys.exit("invalid JSON: %s" % exc)
if not isinstance(doc,dict):
    sys.exit("not an object")
oo=doc.get("object_observations")
oo=oo if isinstance(oo,dict) else {}
def count(key):
    val=doc.get(key)
    return len(val) if isinstance(val,list) else "?"
print("keys=%s; oo=%s(%s); callers=%s; semantic_edges=%s" % (
    ",".join(sorted(doc))[:160], oo.get("status"), oo.get("reason"),
    count("callers"), count("semantic_edges")))' "$OUTDIR/no-manifest.json") || shape=""
            if [ -n "$shape" ]; then
                row flag-without-manifest 1 qualified \
                    "accepted: exit 0, $passes, $shape"
            else
                row flag-without-manifest 0 failed \
                    "accepted but the output is not a JSON object (exit 0)"
                FAILURES=$((FAILURES + 1))
            fi
        elif [ "$NOMANIFEST_EXIT" -eq 0 ]; then
            row flag-without-manifest 0 failed \
                "accepted but no output file was written (exit 0)"
            FAILURES=$((FAILURES + 1))
        else
            row flag-without-manifest 0 failed \
                "accepted but the stop failed: exit $NOMANIFEST_EXIT"
            FAILURES=$((FAILURES + 1))
        fi
    else
        if [ -f "$WORK/flag-without-manifest/out.json" ]; then
            row flag-without-manifest 0 failed \
                "refused with exit $NOMANIFEST_EXIT but an output file was opened"
            FAILURES=$((FAILURES + 1))
        elif [ "$NOMANIFEST_EXIT" -eq 0 ]; then
            row flag-without-manifest 0 failed \
                "exited 0 within ${REFUSE_WAIT_S}s without running and without output"
            FAILURES=$((FAILURES + 1))
        else
            message=$(tail -n 3 "$OUTDIR/no-manifest-observer.stderr" | tr '\n' ';')
            row flag-without-manifest 1 qualified \
                "refused before any output file opened: exit $NOMANIFEST_EXIT: $message"
        fi
    fi
else
    collect_failure_evidence "$WORK/flag-without-manifest" no-manifest
    last_pass=$(grep "pass [0-9]" "$OUTDIR/no-manifest-observer.stderr" 2>/dev/null | tail -n 1 | tr '\n' ';')
    row flag-without-manifest 0 failed \
        "flow failed: $(flow_reason no-manifest); last pass: ${last_pass:-none}"
    FAILURES=$((FAILURES + 1))
fi

# --- off-build-refusal ---
say "--- off-build-refusal ---"
if [ -z "${P11SCOPE_OFF-}" ]; then
    row off-build-refusal 0 nonqualifying \
        "no P11SCOPE_OFF observer supplied; the refusal is unproven"
else
    [ -x "$P11SCOPE_OFF" ] || die "P11SCOPE_OFF is not executable: $P11SCOPE_OFF"
    CELLDIR=$WORK/off-build-refusal
    export KEYOPS_SELFTEST_SCENARIO=${KEYOPS_SELFTEST_SCENARIO_OFF_BUILD:-}
    mkdir -p "$CELLDIR" && chmod 0700 "$CELLDIR" || die "cell dir $CELLDIR"
    if run_off_build_cell 2> "$CELLDIR/flow.stderr"; then
        if [ "$OFF_MODE" != accept ]; then
            stderr_text=$(cat "$OUTDIR/off-build-observer.stderr")
            # R-58: a refused start prints its reason on stderr, exits nonzero
            # and writes no report. The journal object is missing at build, so
            # the flag refuses the start; S1-inside-a-running-capture does not
            # apply because no capture runs.
            case "$stderr_text" in
                *journal-pair-unavailable-in-build*)
                    if [ -f "$CELLDIR/out.json" ]; then
                        row off-build-refusal 0 failed \
                            "refused start but an output file was opened (exit $OFF_EXIT)"
                        FAILURES=$((FAILURES + 1))
                    elif [ "$OFF_EXIT" -eq 0 ]; then
                        row off-build-refusal 0 failed \
                            "refused start but exit 0"
                        FAILURES=$((FAILURES + 1))
                    else
                        row off-build-refusal 1 qualified \
                            "refused start: exit $OFF_EXIT, journal-pair-unavailable-in-build, no report (R-58)"
                    fi
                    ;;
                *)
                    row off-build-refusal 0 failed \
                        "off build exited $OFF_EXIT without the journal-pair-unavailable-in-build disclosure"
                    FAILURES=$((FAILURES + 1))
                    ;;
            esac
        else
            if ! oo_line=$(python3 -I "$CHECKS" oo "$OUTDIR/off-build.json"); then
                row off-build-refusal 0 failed "observer report missing or unparsable"
                FAILURES=$((FAILURES + 1))
            else
                oo_status=${oo_line%% *}; oo_status=${oo_status#status=}
                oo_reason=${oo_line#*reason=}
                stderr_text=$(cat "$OUTDIR/off-build-observer.stderr")
                case "$stderr_text" in
                    *journal-pair-unavailable-in-build*)
                        if [ "$OFF_EXIT" -eq 0 ] && [ "$oo_status" = "unavailable" ] && [ -n "$oo_reason" ] \
                            && python3 -I "$QUALIFY" --s1 "$OUTDIR/off-build-ledger.jsonl" \
                                "$OUTDIR/off-build.json" \
                                > "$OUTDIR/off-build-oracle.log" 2>&1; then
                            row off-build-refusal 1 qualified \
                                "finite journal-pair-unavailable-in-build disclosure with a completed S1 capture (exit $OFF_EXIT)"
                        else
                            row off-build-refusal 0 failed \
                                "disclosure present but no completed S1 capture: exit $OFF_EXIT, object_observations $oo_status ($oo_reason)"
                            FAILURES=$((FAILURES + 1))
                        fi
                        ;;
                    *)
                        row off-build-refusal 0 failed \
                            "no journal-pair-unavailable-in-build disclosure on exit $OFF_EXIT"
                        FAILURES=$((FAILURES + 1))
                        ;;
                esac
            fi
        fi
    else
        collect_failure_evidence "$CELLDIR" off-build
        row off-build-refusal 0 failed \
            "flow failed: $(flow_reason off-build)"
        FAILURES=$((FAILURES + 1))
    fi
fi

say "failures: $FAILURES"
[ "$FAILURES" -eq 0 ] || exit 1
exit 0
