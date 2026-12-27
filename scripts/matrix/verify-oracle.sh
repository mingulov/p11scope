#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Phase 4 Task 7: pkcs11-check oracle diff. Every other script in this repo
# checks p11scope's capture against a workload WE wrote (spike/harness.c +
# spike/expected.txt). This is the first check against an INDEPENDENT
# implementation's own record of what it did: pkcs11-check
# (/home/user/src/m/pkcs11-check-ws/pkcs11-check), a separate,
# vendor-neutral PKCS#11 test client with its own ctypes binding and its
# own per-call CK_RV trace feature (docs/rv-trace-design.md, `--rv-trace`).
#
# Direction: oracle SUBSET-OF capture. For every (function, CK_RV) pair
# pkcs11-check's rv-trace logged, the capture must contain at least that
# many. The capture is allowed to hold MORE (bootstrap calls, pytest's own
# housekeeping) -- that is not a failure, just extra evidence. A capture
# missing a logged call IS a failure.
#
# Two documented pkcs11-check caveats shape this diff (both handled
# explicitly below, not silently filtered away):
#
# 1. rv-trace resets per test AFTER fixture bootstrap and C_Login
#    (fixtures.py's reset_call_log() sites, per docs/rv-trace-design.md
#    section 3) -- so every test's bootstrap-phase calls land in the
#    capture (p11scope sees literally everything) but never in the
#    oracle (pkcs11-check only records what happened after its own
#    reset). Because the assertion direction is oracle SUBSET-OF capture,
#    this is tolerable BY CONSTRUCTION: bootstrap calls can only ever add
#    entries on the capture side, which can never cause an oracle-side
#    key to be found missing. They show up below as informational
#    capture-only surplus, never as a failure.
# 2. `--isolation file` runs each test FILE in its own subprocess
#    (core/file_runner.py) -- many C_Initialize/C_Finalize cycles, many
#    PIDs, most of which do not exist yet when the observer attaches.
#    `--pid` cannot see any of that. This script uses --cgroup instead,
#    exactly like scripts/matrix/verify-fork-scope.sh: a systemd-run
#    --scope cgroup created before pkcs11-check is even exec'd, so every
#    subprocess it forks -- known or not at attach time -- inherits cgroup
#    membership and is captured by Task 1's descendant matching.
set -eu
if [ -z "${P11SCOPE_ORACLE_SOURCE_ONLY-}" ]; then
    cd "$(dirname "$0")/../.."
fi
. scripts/lib.sh
# shellcheck source=scripts/receipt-lib.sh
. scripts/receipt-lib.sh
RECEIPT_LABEL=oracle
RECEIPT_DRIVER=scripts/matrix/verify-oracle.sh

MODULE=${MODULE-}
PKCS11_CHECK_DIR=${PKCS11_CHECK_DIR:-$HOME/src/m/pkcs11-check-ws/pkcs11-check}
# Invoke the venv's own installed console script directly, NOT `uv run`.
# Measured directly while building this script: `uv` here is a snap
# package (/snap/bin/uv), and snap's confinement machinery (snap-confine)
# moves the process into its own systemd-managed cgroup within the same
# second it starts, independent of whatever cgroup it was launched under
# -- our target scope shows "Deactivated successfully" in the systemd
# journal almost immediately while the real work keeps running fine,
# just no longer inside the cgroup we're capturing. A plain venv
# interpreter (no snap involved) does not do this; verified it stays in
# the target cgroup for the full run. `uv sync` has already been run in
# $PKCS11_CHECK_DIR (its .venv exists) -- this script only ever reads it.
PKCS11_CHECK_BIN="$PKCS11_CHECK_DIR/.venv/bin/pkcs11-check"
WORK=${P11SCOPE_RECEIPT_WORK:-target/matrix-oracle}
PRODUCT=$WORK/target
ORACLE_WORKLOAD=$(pwd -P)/scripts/matrix/oracle-workload.sh
ORACLE_CGROUP_HELPER=$(pwd -P)/scripts/matrix/oracle-cgroup-cleanup.py
ORACLE_LIFECYCLE_FIXTURE=$(pwd -P)/tests/fixtures/oracle-lifecycle/scenarios.sh
ORACLE_SUDO_FIXTURE=$(pwd -P)/tests/fixtures/oracle-lifecycle/sudo

oracle_wait_child() {
    owc_pid=$1
    owc_starttime=$2
    owc_limit=$3
    owc_attempt=0
    while [ "$owc_attempt" -lt "$owc_limit" ]; do
        if recording_launcher_active "$owc_pid" "$owc_starttime"; then
            owc_state=live
        else
            owc_query=$?
            owc_state=${RECORDED_LAUNCHER_STATE-unknown}
            case $owc_query:$owc_state in
                1:gone|1:zombie) wait "$owc_pid"; return $? ;;
                1:replaced|2:*) return 2 ;;
                *) return 2 ;;
            esac
        fi
        owc_attempt=$((owc_attempt + 1))
        sleep 0.05
    done
    return 124
}

oracle_reap_child() {
    orc_pid=$1
    orc_starttime=$2
    orc_limit=$3
    orc_attempt=0
    while [ "$orc_attempt" -lt "$orc_limit" ]; do
        if recording_launcher_active "$orc_pid" "$orc_starttime"; then
            orc_state=live
        else
            orc_query=$?
            orc_state=${RECORDED_LAUNCHER_STATE-unknown}
            case $orc_query:$orc_state in
                1:gone|1:zombie) wait "$orc_pid" 2>/dev/null || true; return 0 ;;
                1:replaced|2:*) return 2 ;;
                *) return 2 ;;
            esac
        fi
        orc_attempt=$((orc_attempt + 1))
        sleep 0.05
    done
    return 1
}

oracle_systemd_property() {
    osp_property=$1
    timeout --signal=TERM --kill-after=2s 5s \
        systemctl show "${UNIT}.scope" --property="$osp_property" --value
}

oracle_root_matches() {
    orm_pid=$1
    orm_starttime=$2
    timeout --signal=KILL 7s /bin/sh -c '
        . "$1"
        root_process_matches_starttime "$2" "$3"
    ' sh "$(pwd -P)/scripts/lib.sh" "$orm_pid" "$orm_starttime"
}

oracle_signal_root() {
    osr_signal=$1
    osr_pid=$2
    osr_starttime=$3
    timeout --signal=KILL 7s /bin/sh -c '
        . "$1"
        signal_verified_root_process "$2" "$3" "$4"
    ' sh "$(pwd -P)/scripts/lib.sh" "$osr_signal" "$osr_pid" "$osr_starttime"
}

oracle_wait_root_record() {
    owrr_pidfile=$1
    owrr_launcher=$2
    owrr_starttime=$3
    timeout --signal=KILL 10s /bin/sh -c '
        . "$1"
        wait_root_process_record "$2" "$3" "$4"
    ' sh "$(pwd -P)/scripts/lib.sh" "$owrr_pidfile" "$owrr_launcher" "$owrr_starttime"
}

oracle_process_cgroup() {
    opc_pid=$1
    awk -F: '$1 == "0" && $2 == "" { value=$3; count++ } END { if (count == 1 && value ~ /^\//) print value; else exit 1 }' \
        "/proc/$opc_pid/cgroup" 2>/dev/null
}

oracle_authentication_values() {
    oracle_root_matches "$WORKLOAD_PID" "$WORKLOAD_STARTTIME" || return 1
    oav_member=$(oracle_process_cgroup "$WORKLOAD_PID") || return 1
    [ "$oav_member" = "$CONTROL_GROUP" ] || return 1
    oav_control=$(oracle_systemd_property ControlGroup) || return 1
    [ -n "$oav_control" ] && [ "$oav_control" = "$CONTROL_GROUP" ] || return 1
    oav_invocation=$(oracle_systemd_property InvocationID) || return 1
    [ -n "$oav_invocation" ] || return 1
    ORACLE_CURRENT_INVOCATION=$oav_invocation
}

oracle_authenticate_scope() {
    case $CONTROL_GROUP in
        /) oas_expected=/sys/fs/cgroup ;;
        /*) oas_expected=/sys/fs/cgroup$CONTROL_GROUP ;;
        *) return 1 ;;
    esac
    [ "$CGROUP_PATH" = "$oas_expected" ] || return 1
    [ -d "$CGROUP_PATH" ] && [ ! -L "$CGROUP_PATH" ] || return 1
    oracle_authentication_values || return 1
    ORACLE_INVOCATION=$ORACLE_CURRENT_INVOCATION
    exec 7< "$CGROUP_PATH" || return 1
    ORACLE_CGROUP_PATH_ID=$(stat -Lc %d:%i "$CGROUP_PATH") || {
        exec 7<&-
        return 1
    }
    ORACLE_CGROUP_FD_ID=$(stat -Lc %d:%i /proc/$$/fd/7) || {
        exec 7<&-
        return 1
    }
    [ "$ORACLE_CGROUP_PATH_ID" = "$ORACLE_CGROUP_FD_ID" ] || {
        exec 7<&-
        return 1
    }
    oracle_authentication_values && [ "$ORACLE_CURRENT_INVOCATION" = "$ORACLE_INVOCATION" ] || {
        exec 7<&-
        return 1
    }
    ORACLE_CGROUP_DEVICE=${ORACLE_CGROUP_FD_ID%%:*}
    ORACLE_CGROUP_INODE=${ORACLE_CGROUP_FD_ID#*:}
    ORACLE_CGROUP_PINNED=1
}

oracle_record_scope_facts() {
    receipt_fact authenticated_scope_path "$CGROUP_PATH"
    receipt_fact authenticated_cgroup_identity "$ORACLE_CGROUP_DEVICE:$ORACLE_CGROUP_INODE"
    receipt_fact authenticated_workload_generation "$WORKLOAD_PID:$WORKLOAD_STARTTIME"
    receipt_fact authenticated_invocation_tuple "${UNIT}.scope:$CONTROL_GROUP:$ORACLE_INVOCATION"
}

oracle_kill_cgroup() {
    [ "${ORACLE_CGROUP_PINNED-0}" = 1 ] || return 1
    timeout --signal=KILL 12s sudo -n python3 -I "$ORACLE_CGROUP_HELPER" kill \
        "$$" "$RECEIPT_RECEIPT_STARTTIME" 7 \
        "$ORACLE_CGROUP_DEVICE" "$ORACLE_CGROUP_INODE" 8
    okc_status=$?
    exec 7<&-
    ORACLE_CGROUP_PINNED=0
    return "$okc_status"
}

oracle_stop_observer() {
    [ -n "${OBSERVER_WAIT_PID-}" ] || return 0
    oso_result=0
    if oracle_root_matches "$OBSERVER_PID" "$OBSERVER_STARTTIME"; then
        oracle_signal_root TERM "$OBSERVER_PID" "$OBSERVER_STARTTIME" || oso_result=1
    fi
    if ! oracle_reap_child "$OBSERVER_WAIT_PID" "$OBSERVER_WAIT_STARTTIME" 100; then
        if oracle_root_matches "$OBSERVER_PID" "$OBSERVER_STARTTIME"; then
            oracle_signal_root KILL "$OBSERVER_PID" "$OBSERVER_STARTTIME" || oso_result=1
        else
            oso_result=1
        fi
        oracle_reap_child "$OBSERVER_WAIT_PID" "$OBSERVER_WAIT_STARTTIME" 100 || oso_result=1
    fi
    [ "$oso_result" -ne 0 ] || OBSERVER_WAIT_PID=
    return "$oso_result"
}

oracle_reap_launcher() {
    [ -n "${LAUNCHER_WAIT_PID-}" ] || return 0
    orl_result=0
    if oracle_root_matches "$LAUNCHER_PID" "$LAUNCHER_STARTTIME"; then
        oracle_signal_root TERM "$LAUNCHER_PID" "$LAUNCHER_STARTTIME" || orl_result=1
    fi
    if ! oracle_reap_child "$LAUNCHER_WAIT_PID" "$LAUNCHER_WAIT_STARTTIME" 100; then
        if oracle_root_matches "$LAUNCHER_PID" "$LAUNCHER_STARTTIME"; then
            oracle_signal_root KILL "$LAUNCHER_PID" "$LAUNCHER_STARTTIME" || orl_result=1
        else
            orl_result=1
        fi
        oracle_reap_child "$LAUNCHER_WAIT_PID" "$LAUNCHER_WAIT_STARTTIME" 100 || orl_result=1
    fi
    [ "$orl_result" -ne 0 ] || LAUNCHER_WAIT_PID=
    return "$orl_result"
}

oracle_cleanup_state() {
    ocs_result=0
    ocs_state=/proc/$$/fd/6/.pkcs11-check-isolation-state.json
    ocs_policy=/proc/$$/fd/6/.pkcs11-check-isolation-state-policy.json
    if [ -n "${STATE_FILE_ID-}" ]; then
        if [ "$(stat -Lc %d:%i "$ocs_state" 2>/dev/null)" = "$STATE_FILE_ID" ]; then
            rm -f -- "$ocs_state" || ocs_result=1
        else
            ocs_result=1
        fi
    elif [ -e "$ocs_state" ] || [ -L "$ocs_state" ]; then
        ocs_result=1
    fi
    if [ -n "${STATE_POLICY_FILE_ID-}" ]; then
        if [ "$(stat -Lc %d:%i "$ocs_policy" 2>/dev/null)" = "$STATE_POLICY_FILE_ID" ]; then
            rm -f -- "$ocs_policy" || ocs_result=1
        else
            ocs_result=1
        fi
    elif [ -e "$ocs_policy" ] || [ -L "$ocs_policy" ]; then
        ocs_result=1
    fi
    [ ! -e "$ocs_state" ] && [ ! -L "$ocs_state" ] || ocs_result=1
    [ ! -e "$ocs_policy" ] && [ ! -L "$ocs_policy" ] || ocs_result=1
    [ ! -e "$STATE_FILE" ] && [ ! -L "$STATE_FILE" ] || ocs_result=1
    [ ! -e "$STATE_POLICY_FILE" ] && [ ! -L "$STATE_POLICY_FILE" ] || ocs_result=1
    exec 6<&-
    return "$ocs_result"
}

oracle_reclaim_owned_artifacts() {
    [ "${ORACLE_ARTIFACTS_RECLAIMED-0}" = 0 ] || return 0
    ora_state=${STATE_FILE_ID:--}
    ora_policy=${STATE_POLICY_FILE_ID:--}
    timeout --signal=KILL 20s sudo -n python3 -I "$ORACLE_CGROUP_HELPER" reclaim \
        "$$" "$RECEIPT_RECEIPT_STARTTIME" 8 \
        "${RECEIPT_WORK_ID%%:*}" "${RECEIPT_WORK_ID#*:}" 6 \
        "${PKCS11_CHECK_DIR_ID%%:*}" "${PKCS11_CHECK_DIR_ID#*:}" \
        "$RECEIPT_RECEIPT_UID" "$RECEIPT_RECEIPT_GID" \
        .pkcs11-check-isolation-state.json "$ora_state" \
        .pkcs11-check-isolation-state-policy.json "$ora_policy" || return 1
    ORACLE_ARTIFACTS_RECLAIMED=1
    exec 8<&-
}

oracle_cleanup() {
    oc_result=0
    oc_quiescent=${ORACLE_PRODUCERS_QUIESCENT-0}
    if [ "${ORACLE_CGROUP_PINNED-0}" = 1 ]; then
        if oracle_kill_cgroup; then oc_quiescent=1; else oc_result=1; oc_quiescent=0; fi
    elif [ "${ORACLE_LAUNCH_ATTEMPTED-0}" = 1 ]; then
        # RuntimeMaxSec contains an unacknowledged scope, but cannot prove it gone.
        [ "$oc_quiescent" = 1 ] || oc_result=1
    fi
    oracle_stop_observer || { oc_result=1; oc_quiescent=0; }
    oracle_reap_launcher || { oc_result=1; oc_quiescent=0; }
    ORACLE_PRODUCERS_QUIESCENT=$oc_quiescent
    [ -z "${FIFO-}" ] || rm -f -- "$FIFO" || oc_result=1
    if [ "$oc_quiescent" = 1 ]; then
        oracle_reclaim_owned_artifacts || oc_result=1
    elif [ "${ORACLE_LAUNCH_ATTEMPTED-0}" = 1 ]; then
        oc_result=1
    fi
    if [ "$oc_quiescent" = 1 ]; then
        oracle_cleanup_state || oc_result=1
    else
        oc_result=1
    fi
    return "$oc_result"
}

receipt_sibling_snapshot() {
    {
        git -C "$PKCS11_CHECK_DIR" rev-parse HEAD
        git -C "$PKCS11_CHECK_DIR" rev-parse 'HEAD^{tree}'
        git -C "$PKCS11_CHECK_DIR" status --porcelain=v1 --untracked-files=no
        receipt_digest "$PKCS11_CHECK_BIN"
        "$PKCS11_CHECK_DIR/.venv/bin/python" -m pip freeze
    }
}

receipt_terminal_checks() {
    ttc_result=0
    if [ "${RECEIPT_SIBLING_BASELINE-0}" = 1 ]; then
        receipt_sibling_snapshot > "$RECEIPT_ROOT/artifacts/sibling.end.tsv" || ttc_result=1
        cmp -s "$RECEIPT_ROOT/artifacts/sibling.start.tsv" \
            "$RECEIPT_ROOT/artifacts/sibling.end.tsv" || ttc_result=1
    fi
    [ ! -e "$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state.json" ] \
        && [ ! -L "$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state.json" ] || ttc_result=1
    [ ! -e "$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state-policy.json" ] \
        && [ ! -L "$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state-policy.json" ] || ttc_result=1
    if [ "${ORACLE_BODY_COMPLETE-0}" = 1 ]; then
        [ -s "$WORK/observed.json" ] || ttc_result=1
        [ -s "$WORK/reports/report.jsonl" ] || ttc_result=1
        if [ "$ttc_result" -eq 0 ]; then
            cp "$WORK/observed.json" "$RECEIPT_ROOT/artifacts/capture.json" || ttc_result=1
            cp "$RECEIPT_ROOT/stdout.log" "$RECEIPT_ROOT/artifacts/checker.log" || ttc_result=1
        fi
    fi
    return "$ttc_result"
}

receipt_validate_receipt() {
    tvr_result=0
    receipt_check_identities || tvr_result=1
    if [ "${RECEIPT_INITIAL_STATUS-1}" -ne 77 ]; then
        [ "$(git rev-parse HEAD 2>/dev/null)" = "$RECEIPT_HEAD" ] || tvr_result=1
        [ "$(git rev-parse 'HEAD^{tree}' 2>/dev/null)" = "$RECEIPT_TREE" ] || tvr_result=1
        [ -z "$(git status --porcelain=v1 --untracked-files=all 2>/dev/null)" ] || tvr_result=1
        [ "$(receipt_digest "$RECEIPT_DRIVER" 2>/dev/null)" = "$RECEIPT_DRIVER_HASH" ] || tvr_result=1
        [ "$(receipt_digest scripts/check-capture-evidence.py 2>/dev/null)" = "$RECEIPT_CHECKER_HASH" ] || tvr_result=1
        [ "$(receipt_digest scripts/check-subset-oracle.py 2>/dev/null)" = "$RECEIPT_SUBSET_HASH" ] || tvr_result=1
        [ "$(receipt_digest "$ORACLE_WORKLOAD" 2>/dev/null)" = "$RECEIPT_WORKLOAD_HASH" ] || tvr_result=1
        [ "$(receipt_digest "$ORACLE_CGROUP_HELPER" 2>/dev/null)" = "$RECEIPT_CGROUP_HELPER_HASH" ] || tvr_result=1
        [ "$(receipt_digest "$ORACLE_LIFECYCLE_FIXTURE" 2>/dev/null)" = "$RECEIPT_LIFECYCLE_FIXTURE_HASH" ] || tvr_result=1
        [ "$(receipt_digest "$ORACLE_SUDO_FIXTURE" 2>/dev/null)" = "$RECEIPT_SUDO_FIXTURE_HASH" ] || tvr_result=1
        receipt_check_inputs || tvr_result=1
    fi
    receipt_seal_tree || tvr_result=1
    receipt_fact ended_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" || tvr_result=1
    sync -f "$RECEIPT_FACTS" "$RECEIPT_ROOT/stdout.log" "$RECEIPT_ROOT/stderr.log" 2>/dev/null || tvr_result=1
    return "$tvr_result"
}

receipt_publish_status() {
    tps_result=$1
    tps_pending=$RECEIPT_ROOT/.status.pending
    [ ! -e "$RECEIPT_ROOT/status" ] && [ ! -L "$RECEIPT_ROOT/status" ] \
        && [ ! -e "$tps_pending" ] && [ ! -L "$tps_pending" ] || return 1
    ( set -C; umask 077; printf '%s\n' "$tps_result" > "$tps_pending" ) || return 1
    chmod 600 "$tps_pending" || { rm -f -- "$tps_pending"; return 1; }
    sync -f "$tps_pending" 2>/dev/null || { rm -f -- "$tps_pending"; return 1; }
    receipt_fact terminal_status "$tps_result" || {
        rm -f -- "$tps_pending"
        return 1
    }
    sync -f "$RECEIPT_FACTS" 2>/dev/null || {
        rm -f -- "$tps_pending"
        return 1
    }
    mv "$tps_pending" "$RECEIPT_ROOT/status" || { rm -f -- "$tps_pending"; return 1; }
    sync -f "$RECEIPT_ROOT/status" "$RECEIPT_ROOT" 2>/dev/null || {
        rm -f -- "$RECEIPT_ROOT/status" "$tps_pending"
        return 1
    }
}

receipt_finalize() {
    t4_result=$?
    RECEIPT_INITIAL_STATUS=$t4_result
    trap - EXIT
    trap '' INT TERM HUP
    set +e
    oracle_cleanup || t4_result=1
    receipt_terminal_checks || t4_result=1
    receipt_validate_receipt || t4_result=1
    if ! receipt_publish_status "$t4_result"; then
        if [ -n "${RECEIPT_ROOT-}" ]; then
            rm -f -- "$RECEIPT_ROOT/status" "$RECEIPT_ROOT/.status.pending" 2>/dev/null
        fi
        t4_result=1
    fi
    exit "$t4_result"
}

receipt_install_traps() {
    trap receipt_finalize EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
}

receipt_receipt_run() {
    [ "$#" -eq 1 ] || { echo "usage: $0 --self-test | ABSENT_EVIDENCE_ROOT" >&2; exit 2; }
    receipt_open "$1"
    WORK=$RECEIPT_ROOT/work
    PRODUCT=$WORK/target
    RECEIPT_SUBSET_HASH= RECEIPT_WORKLOAD_HASH= RECEIPT_CGROUP_HELPER_HASH=
    RECEIPT_LIFECYCLE_FIXTURE_HASH= RECEIPT_SUDO_FIXTURE_HASH=
    RECEIPT_LOCK_ID= RECEIPT_SIBLING_BASELINE=0
    RECEIPT_RECEIPT_STARTTIME=$(process_starttime $$) || exit 77
    ORACLE_BODY_COMPLETE=0 ORACLE_LAUNCH_ATTEMPTED=0 ORACLE_CGROUP_PINNED=0
    ORACLE_PRODUCERS_QUIESCENT=0 ORACLE_ARTIFACTS_RECLAIMED=0
    ORACLE_CGROUP_DEVICE= ORACLE_CGROUP_INODE= ORACLE_INVOCATION=
    FIFO= LAUNCHER_WAIT_PID= LAUNCHER_WAIT_STARTTIME= LAUNCHER_PID= LAUNCHER_STARTTIME=
    OBSERVER_WAIT_PID= OBSERVER_WAIT_STARTTIME= OBSERVER_PID= OBSERVER_STARTTIME=
    WORKLOAD_PID= WORKLOAD_STARTTIME= CONTROL_GROUP= CGROUP_PATH=
    STATE_FILE=$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state.json
    STATE_POLICY_FILE=$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state-policy.json
    STATE_FILE_ID= STATE_POLICY_FILE_ID=
    receipt_install_traps
    require_non_root_caller || exit 77
    PKCS11_CHECK_DIR=$(cd "$PKCS11_CHECK_DIR" && pwd -P) || exit 77
    PKCS11_CHECK_BIN=$PKCS11_CHECK_DIR/.venv/bin/pkcs11-check
    STATE_FILE=$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state.json
    STATE_POLICY_FILE=$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state-policy.json
    exec 6< "$PKCS11_CHECK_DIR" || exit 77
    PKCS11_CHECK_DIR_ID=$(stat -Lc %d:%i /proc/$$/fd/6) || exit 77
    [ "$PKCS11_CHECK_DIR_ID" = "$(stat -Lc %d:%i "$PKCS11_CHECK_DIR")" ] || exit 77
    exec 8< "$WORK" || exit 77
    [ "$RECEIPT_WORK_ID" = "$(stat -Lc %d:%i /proc/$$/fd/8)" ] || exit 77
    RECEIPT_RECEIPT_UID=$(id -u)
    RECEIPT_RECEIPT_GID=$(id -g)
    receipt_lock
    RECEIPT_HEAD=$(git rev-parse HEAD) || exit 77; RECEIPT_TREE=$(git rev-parse 'HEAD^{tree}') || exit 77
    [ -z "$(git status --porcelain=v1 --untracked-files=all)" ] || exit 77
    RECEIPT_DRIVER_HASH=$(receipt_digest "$RECEIPT_DRIVER")
    RECEIPT_CHECKER_HASH=$(receipt_digest scripts/check-capture-evidence.py)
    RECEIPT_SUBSET_HASH=$(receipt_digest scripts/check-subset-oracle.py)
    RECEIPT_WORKLOAD_HASH=$(receipt_digest "$ORACLE_WORKLOAD")
    RECEIPT_CGROUP_HELPER_HASH=$(receipt_digest "$ORACLE_CGROUP_HELPER")
    RECEIPT_LIFECYCLE_FIXTURE_HASH=$(receipt_digest "$ORACLE_LIFECYCLE_FIXTURE")
    RECEIPT_SUDO_FIXTURE_HASH=$(receipt_digest "$ORACLE_SUDO_FIXTURE")
    receipt_record_start "$1"
    receipt_fact driver_sha256 "$RECEIPT_DRIVER_HASH"; receipt_fact checker_sha256 "$RECEIPT_CHECKER_HASH"
    receipt_fact subset_oracle_sha256 "$RECEIPT_SUBSET_HASH"
    receipt_fact workload_sha256 "$RECEIPT_WORKLOAD_HASH"
    receipt_fact cgroup_helper_sha256 "$RECEIPT_CGROUP_HELPER_HASH"
    receipt_fact lifecycle_fixture_sha256 "$RECEIPT_LIFECYCLE_FIXTURE_HASH"
    receipt_fact sudo_fixture_sha256 "$RECEIPT_SUDO_FIXTURE_HASH"
    receipt_admit_inputs python3 rustup systemd-run systemctl sudo sha256sum timeout git sort xargs
    sudo -n true >/dev/null 2>&1 || exit 77
    # Probe SoftHSM provider paths (Debian + Fedora); an explicit MODULE is
    # honored strictly. A missing prerequisite exits 77.
    if [ -z "${MODULE-}" ]; then
        if command -v python3 >/dev/null 2>&1 && MODULE_PROBED=$(python3 -I scripts/release-matrix-contract.py --select-module 2>/dev/null); then
            MODULE=$MODULE_PROBED
        else
            for candidate in /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so /usr/lib/softhsm/libsofthsm2.so /usr/lib64/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so; do
                if [ -f "$candidate" ]; then MODULE=$candidate; break; fi
            done
            unset candidate
        fi
        unset MODULE_PROBED
    fi
    [ -f "${MODULE-}" ] || exit 77
    [ ! -e "$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state.json" ] \
        && [ ! -L "$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state.json" ] || exit 77
    [ ! -e "$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state-policy.json" ] \
        && [ ! -L "$PKCS11_CHECK_DIR/.pkcs11-check-isolation-state-policy.json" ] || exit 77
    receipt_sibling_snapshot > "$RECEIPT_ROOT/artifacts/sibling.start.tsv" || exit 77
    RECEIPT_SIBLING_BASELINE=1
    oracle_body > "$RECEIPT_ROOT/stdout.log" 2> "$RECEIPT_ROOT/stderr.log"
}

if [ "${1-}" = --self-test ]; then
    shift
    receipt_self_test oracle verify-oracle "$@"
    exit 0
fi

oracle_build_product() {
    echo "=== build product ==="
    RUSTC="$P11SCOPE_PREPARED_STABLE_RUSTC" \
        P11SCOPE_PREPARED_BPF_CARGO="$P11SCOPE_PREPARED_BPF_CARGO" \
        P11SCOPE_PREPARED_BPF_RUSTC="$P11SCOPE_PREPARED_BPF_RUSTC" \
        timeout --signal=TERM --kill-after=10s 900s \
        "$P11SCOPE_PREPARED_STABLE_CARGO" build --locked --offline --release \
        --workspace --target-dir "$PRODUCT"
}

oracle_setup_token() {
    echo "=== softhsm token (private, disposable) ==="
    SOFTHSM2_CONF=$WORK/softhsm2.conf
    export SOFTHSM2_CONF
    rm -rf -- "$WORK/tokens"
    mkdir -m 700 "$WORK/tokens"
    cat > "$SOFTHSM2_CONF" <<EOF
directories.tokendir = $WORK/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
slots.mechanisms = ALL
library.reset_on_fork = false
EOF
    timeout --signal=TERM --kill-after=2s 30s \
        softhsm2-util --init-token --free --label oracle --so-pin 1234 --pin 1234 >/dev/null
}

oracle_discover() {
    echo "=== discover ==="
    timeout --signal=TERM --kill-after=5s 60s \
        "$PRODUCT/release/p11scope-discover" --module "$MODULE" -o "$WORK/manifest.json"
}

oracle_assert_initial_state_absent() {
    [ ! -e "$STATE_FILE" ] && [ ! -L "$STATE_FILE" ] || return 77
    [ ! -e "$STATE_POLICY_FILE" ] && [ ! -L "$STATE_POLICY_FILE" ] || return 77
}

oracle_launch_scope() {
    echo "=== run pkcs11-check under a cgroup scope, attach-before-run ==="
    UNIT="p11scope-oracle-$$"
    [ "$(oracle_systemd_property LoadState)" = not-found ] || {
        echo "oracle scope name is already loaded" >&2
        return 1
    }
    FIFO=$WORK/go
    rm -f -- "$FIFO" "$WORK/workload.pid" "$WORK/systemd-run.pid"
    mkfifo -m 600 "$FIFO"
    ORACLE_SYSTEMD_NO_EXPAND=
    if timeout --signal=TERM --kill-after=2s 5s systemd-run --help 2>&1 \
        | grep -q -- '--expand-environment='; then
        ORACLE_SYSTEMD_NO_EXPAND=--expand-environment=no
    fi
    ORACLE_LAUNCH_ATTEMPTED=1
    # This call requires lib.sh to authenticate its pending wrapper generation
    # before any failure-path signal; Task 8 must remain nonpass without it.
    launch_root_recorded_process "$WORK/systemd-run.pid" "$WORK/systemd-run.log" \
        systemd-run $ORACLE_SYSTEMD_NO_EXPAND --scope --unit="$UNIT" \
        --property=RuntimeMaxSec=210s -- /bin/sh "$ORACLE_WORKLOAD" \
        "$WORK/workload.pid" "$FIFO" "$PKCS11_CHECK_DIR" "$SOFTHSM2_CONF" \
        "$PKCS11_CHECK_BIN" "$MODULE" "$WORK/reports/results.json" 180
    [ -n "${ROOT_LAUNCH_STARTTIME-}" ] || {
        echo "shared launcher did not return authenticated wrapper generation" >&2
        return 1
    }
    LAUNCHER_WAIT_PID=$ROOT_LAUNCH_PID
    LAUNCHER_WAIT_STARTTIME=$ROOT_LAUNCH_STARTTIME
    LAUNCHER_PID=$ROOT_PROCESS_PID
    LAUNCHER_STARTTIME=$ROOT_PROCESS_STARTTIME
    workload_record=$(oracle_wait_root_record "$WORK/workload.pid" "$LAUNCHER_WAIT_PID" \
        "$LAUNCHER_WAIT_STARTTIME")
    set -- $workload_record
    [ "$#" -eq 2 ] || return 1
    WORKLOAD_PID=$1
    WORKLOAD_STARTTIME=$2
    CONTROL_GROUP=$(oracle_systemd_property ControlGroup)
    case $CONTROL_GROUP in
        /) CGROUP_PATH=/sys/fs/cgroup ;;
        /*) CGROUP_PATH=/sys/fs/cgroup$CONTROL_GROUP ;;
        *) return 1 ;;
    esac
}

oracle_launch_observer() {
    # The shared launcher has the same authenticated-wrapper requirement here.
    launch_root_recorded_process "$WORK/observer.pid" "$WORK/profile.log" \
        "$PRODUCT/release/p11scope" profile --manifest "$WORK/manifest.json" \
        --cgroup "$CGROUP_PATH" --mode metrics --duration 150 \
        -o "$WORK/observed.json"
    [ -n "${ROOT_LAUNCH_STARTTIME-}" ] || {
        echo "shared launcher did not return authenticated wrapper generation" >&2
        return 1
    }
    OBSERVER_WAIT_PID=$ROOT_LAUNCH_PID
    OBSERVER_WAIT_STARTTIME=$ROOT_LAUNCH_STARTTIME
    OBSERVER_PID=$ROOT_PROCESS_PID
    OBSERVER_STARTTIME=$ROOT_PROCESS_STARTTIME
    SPID=$OBSERVER_WAIT_PID
}

oracle_wait_ready() {
    wait_for_capture_ready "$WORK/profile.log" aggregate-only metrics
    oracle_root_matches "$OBSERVER_PID" "$OBSERVER_STARTTIME"
}

oracle_probe_cgroup() {
    timeout --signal=KILL 10s sudo -n python3 -I "$ORACLE_CGROUP_HELPER" probe \
        "$$" "$RECEIPT_RECEIPT_STARTTIME" 7 \
        "$ORACLE_CGROUP_DEVICE" "$ORACLE_CGROUP_INODE" 5
}

oracle_release_fifo() {
    timeout --signal=TERM --kill-after=2s 5s python3 -I - "$FIFO" <<'PY'
import os, sys
flags = os.O_WRONLY
if hasattr(os, "O_NOFOLLOW"):
    flags |= os.O_NOFOLLOW
fd = os.open(sys.argv[1], flags)
try:
    if os.write(fd, b"x") != 1:
        raise SystemExit("short FIFO write")
finally:
    os.close(fd)
PY
}

oracle_wait_clients() {
    if oracle_wait_child "$LAUNCHER_WAIT_PID" "$LAUNCHER_WAIT_STARTTIME" 3600; then
        launcher_status=0
    else
        launcher_status=$?
    fi
    if [ "$launcher_status" -ne 0 ]; then
        echo "pkcs11-check launcher failed or timed out: $launcher_status" >&2
        return "$launcher_status"
    fi
    LAUNCHER_WAIT_PID=
    if oracle_wait_child "$OBSERVER_WAIT_PID" "$OBSERVER_WAIT_STARTTIME" 3600; then
        observer_status=0
    else
        observer_status=$?
    fi
    if [ "$observer_status" -ne 0 ]; then
        echo "oracle profiler failed or timed out: $observer_status" >&2
        return "$observer_status"
    fi
    OBSERVER_WAIT_PID=
    ORACLE_PRODUCERS_QUIESCENT=1
    tail -n 15 "$WORK/profile.log"
}

oracle_record_state_ids() {
    if [ -e "$STATE_FILE" ]; then STATE_FILE_ID=$(stat -Lc %d:%i "$STATE_FILE"); fi
    if [ -e "$STATE_POLICY_FILE" ]; then
        STATE_POLICY_FILE_ID=$(stat -Lc %d:%i "$STATE_POLICY_FILE")
    fi
    [ -s "$WORK/reports/report.jsonl" ] || {
        echo "report.jsonl was not produced" >&2
        return 1
    }
}

oracle_run_subset() {
    echo "=== oracle subset-of capture ==="
    timeout --signal=TERM --kill-after=2s 60s python3 -I scripts/check-subset-oracle.py \
        "$WORK/reports/report.jsonl" "$WORK/observed.json"
}

oracle_body() {
    mkdir -p "$WORK/reports"
    chmod 700 "$WORK/reports"
    rm -f -- "$WORK/reports/report.jsonl" "$WORK/reports/results.json"
    oracle_build_product
    oracle_setup_token
    oracle_discover
    oracle_assert_initial_state_absent
    oracle_launch_scope
    oracle_authenticate_scope
    oracle_record_scope_facts
    oracle_launch_observer
    oracle_wait_ready
    oracle_probe_cgroup
    oracle_release_fifo
    oracle_wait_clients
    oracle_record_state_ids
    oracle_reclaim_owned_artifacts
    oracle_run_subset
    ORACLE_BODY_COMPLETE=1
    echo "=== oracle: ALL OK ==="
}

if [ -n "${P11SCOPE_ORACLE_SOURCE_ONLY-}" ]; then
    # bash refuses `return` in a script that is run, not sourced.
    return 0 2>/dev/null || exit 0
fi

receipt_receipt_run "$@"
