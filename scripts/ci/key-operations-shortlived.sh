#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# key-operations-shortlived.sh — short-lived callers counted, never silent.
#
# Runs `inventory --system --key-operations --module` for DURATION
# seconds beside N_CALLERS sequential SoftHSM signers (each init,
# login, one early sign, sleep, exit), then judges the two terminal
# miss gaps against a recomputation from the published records
# (scripts/ci/key_operations_shortlived_checks.py). The signers sleep
# SLEEP_MS (default 6000): their single call happens pre-admission
# and sheds, which is the miss the gaps count. True one-shot
# processes (tens of milliseconds) exit before any scan examines
# them and land in the aggregate never-scanned gap instead; see the
# known limitations. A gated seed maps the provider before the
# observer starts: with --module, zero resident mappers means zero
# attach endpoints and the semantic lane never seals. The seed idles
# (no calls) and stays live through the stop, so the oracle ignores
# it. Rows:
#   shortlived-shaped  shape and conservation: fixture callers
#                  discovered, all retired, every one either rowed
#                  or counted in a named gap (no miss required, so
#                  a future admission fix passes this row)
#   shortlived-counted gap conservation: each published gap
#                  count within [fixture, fixture+ambient], with
#                  the never-admitted and refused gaps conserved
#                  as one union the oracle cannot split per caller
#
# Usage: flock "$LOCK" scripts/ci/key-operations-shortlived.sh P11SCOPE OUTDIR
# OUTDIR receives results.jsonl plus per-run evidence. Exit codes: 0
# every qualified row passed; 1 a row failed; 2 a harness error; 77 a
# prerequisite is missing.
#
# Environment: MODULE (default: release-matrix-contract --select-module),
# LOCK, DURATION (default 90), OBSERVER_TIMEOUT_S (default 270: bound on
# waiting for the observer to exit; a timeout stops it and records exit
# 124), SETTLE_S (default 2), N_CALLERS (default 6), SLEEP_MS (default
# 6000), PIN (default 1234), TMPDIR.
#
# Apt prerequisites on an ubuntu-26.04 runner: gcc, softhsm2,
# libp11-kit-dev (a real pkcs11.h), python3, sudo, flock (util-linux).
#
# Self-test-only knobs (production runs leave them unset):
# KEYOPS_SL_SELFTEST_NO_PRIV=1 (drop root, sudo and lock checks),
# KEYOPS_SL_SELFTEST_SIGNER_BIN, KEYOPS_SL_SELFTEST_KEYGEN_BIN,
# KEYOPS_SL_SELFTEST_GATED_BIN (fake fixture binaries),
# KEYOPS_SL_SELFTEST_SCENARIO (the fake observer's canned doc).
# Suite: tests/python/test_key_operations_shortlived.py.
set -eu
cd "$(dirname "$0")/../.."
REPO=$PWD
. scripts/lib.sh
KEYOPS_NAME=key-operations-shortlived
# shellcheck source=scripts/ci/key-operations-lib.sh
. scripts/ci/key-operations-lib.sh

LOCK=${LOCK:-/var/tmp/p11scope-ws-tmp/privileged.lock}
DURATION=${DURATION:-90}
OBSERVER_TIMEOUT_S=${OBSERVER_TIMEOUT_S:-270}
SETTLE_S=${SETTLE_S:-2}
N_CALLERS=${N_CALLERS:-6}
SLEEP_MS=${SLEEP_MS:-6000}
PIN=${PIN:-1234}
SELFTEST=${KEYOPS_SL_SELFTEST_NO_PRIV:-0}

if [ "${1-}" = "--self-test" ]; then
    observer_control_self_test "$KEYOPS_NAME"
    exit $?
fi

[ "$#" -eq 2 ] || { echo "usage: $0 P11SCOPE OUTDIR" >&2; exit 2; }
P11SCOPE=$1 OUTDIR=$2
[ -x "$P11SCOPE" ] || { echo "usage: P11SCOPE is not executable: $P11SCOPE" >&2; exit 2; }
is_positive_int "$DURATION" || { echo "usage: DURATION is a positive integer" >&2; exit 2; }
is_positive_int "$OBSERVER_TIMEOUT_S" || { echo "usage: OBSERVER_TIMEOUT_S is a positive integer" >&2; exit 2; }
is_non_negative_int "$SETTLE_S" || { echo "usage: SETTLE_S is a non-negative integer" >&2; exit 2; }
is_positive_int "$N_CALLERS" || { echo "usage: N_CALLERS is a positive integer" >&2; exit 2; }
is_non_negative_int "$SLEEP_MS" || { echo "usage: SLEEP_MS is a non-negative integer" >&2; exit 2; }
case $P11SCOPE in /*) : ;; *) P11SCOPE=$REPO/$P11SCOPE ;; esac
mkdir -p "$OUTDIR" || die "cannot create $OUTDIR"
: > "$OUTDIR/results.jsonl" || die "cannot truncate $OUTDIR/results.jsonl"

CHECKS=$REPO/scripts/ci/key_operations_shortlived_checks.py
SIGNER_SRC=$REPO/tests/fixtures/shortlived-sign/shortlived-sign.c
KEYGEN_SRC=$REPO/tests/fixtures/shortlived-sign/shortlived-keygen.c

keyops_work_dir shortlived
. scripts/cleanup-traps.sh

if [ "$SELFTEST" != 1 ]; then
    keyops_require_tools
    sudo -n true 2>/dev/null || missing "passwordless sudo"
    keyops_require_lock
fi
keyops_select_provider

if [ -n "${KEYOPS_SL_SELFTEST_SIGNER_BIN-}" ]; then
    SIGNER=$KEYOPS_SL_SELFTEST_SIGNER_BIN
else
    gcc -O2 -Wall -Wextra -Werror -o "$BIN/shortlived-sign" \
        "$SIGNER_SRC" -ldl || die "shortlived-sign does not compile"
    SIGNER=$BIN/shortlived-sign
fi
if [ -n "${KEYOPS_SL_SELFTEST_KEYGEN_BIN-}" ]; then
    KEYGEN=$KEYOPS_SL_SELFTEST_KEYGEN_BIN
else
    HEADER_DIR=$(find_header_dir) || missing "no pkcs11.h (tried system dirs and cryptoki-sys vendor)"
    gcc -O2 -Wall -Wextra -Werror -I "$HEADER_DIR" -o "$BIN/shortlived-keygen" \
        "$KEYGEN_SRC" -ldl || die "shortlived-keygen does not compile"
    KEYGEN=$BIN/shortlived-keygen
fi
keyops_gated_anchor "${KEYOPS_SL_SELFTEST_GATED_BIN-}"

say "provider: $PROVIDER"
say "duration: ${DURATION}s callers: $N_CALLERS sleep: ${SLEEP_MS}ms"

if [ "$SELFTEST" != 1 ]; then
    keyops_private_token keyops-shortlived "$PIN"
    "$KEYGEN" "$PROVIDER" "$PIN" || die "keygen failed"
fi

keyops_select_sudo

dir=$WORK/run
mkdir -p "$dir" && chmod 0700 "$dir" || die "cell dir $dir"
start_seed "$dir" || die "seed anchor failed"
# shellcheck disable=SC2086
$SUDO "$P11SCOPE" inventory --system --key-operations --module "$PROVIDER" \
    --max-gaps 65536 --duration "${DURATION}s" \
    -o "$dir/out.json" > "$dir/observer.log" 2> "$dir/observer.stderr" &
OBSERVER_PID=$!
wait_for_line "$dir/observer.stderr" "$SEAL_LINE" 120 || {
    reclaim_root_output "$dir/observer.stderr" 2>/dev/null || true
    cp "$dir/observer.stderr" "$OUTDIR/observer.stderr" 2>/dev/null || true
    die "observer never sealed"
}
sleep "$SETTLE_S"
sign_fail=0
spawned=0
i=1
while [ "$i" -le "$N_CALLERS" ]; do
    if SOFTHSM2_CONF=${SOFTHSM2_CONF:-} "$SIGNER" "$PROVIDER" "$PIN" "$SLEEP_MS" \
        >> "$dir/signers.log" 2>&1; then
        spawned=$((spawned + 1))
    else
        sign_fail=$((sign_fail + 1))
    fi
    i=$((i + 1))
done
OBS_EXIT=0
obs_end=$(($(date +%s) + OBSERVER_TIMEOUT_S))
while pid_alive "$OBSERVER_PID" && [ "$(date +%s)" -lt "$obs_end" ]; do
    sleep 1
done
if pid_alive "$OBSERVER_PID"; then
    say "observer still alive after ${OBSERVER_TIMEOUT_S}s; stopping it"
    signal_observer TERM || true
    sleep 5
    if pid_alive "$OBSERVER_PID"; then
        signal_observer KILL || true
        sleep 2
    fi
    OBS_EXIT=124
fi
wrc=0
wait "$OBSERVER_PID" 2>/dev/null || wrc=$?
if [ "$OBS_EXIT" -eq 0 ]; then OBS_EXIT=$wrc; fi
OBSERVER_PID=
stop_seed
say "spawned=$spawned sign_fail=$sign_fail observer_exit=$OBS_EXIT"
if [ "$SELFTEST" != 1 ]; then
    if [ -f "$dir/out.json" ]; then
        reclaim_root_output "$dir/out.json" || die "cannot reclaim out.json"
    elif [ "$OBS_EXIT" -ne 124 ]; then
        die "cannot reclaim out.json"
    fi
    reclaim_root_output "$dir/observer.stderr" || die "cannot reclaim observer.stderr"
fi
if [ -f "$dir/out.json" ]; then
    cp "$dir/out.json" "$OUTDIR/out.json" || die "cannot copy out.json"
elif [ "$OBS_EXIT" -ne 124 ]; then
    die "cannot copy out.json"
fi
cp "$dir/observer.stderr" "$OUTDIR/observer.stderr" || die "cannot copy observer.stderr"
cp "$dir/signers.log" "$OUTDIR/signers.log" || die "cannot copy signers.log"

judge=$(python3 -I "$CHECKS" --judge "$dir/out.json" "$SIGNER" "$PROVIDER" \
    "$spawned" "$sign_fail" "$OBS_EXIT" 2> "$dir/judge.stderr") || {
    say "judge failed:"
    cat "$dir/judge.stderr" >&2
    die "judge crashed"
}
shaped_pass=$(printf '%s' "$judge" | sed -n '1p')
shaped_detail=$(printf '%s' "$judge" | sed -n '2p')
counted_pass=$(printf '%s' "$judge" | sed -n '3p')
counted_detail=$(printf '%s' "$judge" | sed -n '4p')
rc=0
if [ "$shaped_pass" = 1 ]; then
    row shortlived-shaped 1 qualified "$shaped_detail"
else
    row shortlived-shaped 0 failed "$shaped_detail"
    rc=1
fi
if [ "$counted_pass" = 1 ]; then
    row shortlived-counted 1 qualified "$counted_detail"
else
    row shortlived-counted 0 failed "$counted_detail"
    rc=1
fi
exit "$rc"
