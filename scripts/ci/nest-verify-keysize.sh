#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# nest-verify-keysize.sh — the nested verify folds at its outer call
# and its signature length completes the outer exactly once.
#
# Runs `inventory --system --key-operations --key-sizes --module`
# beside N_DRIVERS sequential nest-verify
# drivers (each settles, runs one scripted batch over a 256-byte
# signature, prints LEDGER, exits), then judges the two terminal rows
# from the observer JSON (scripts/ci/nest_verify_keysize_checks.py).
# The fixture provider (tests/fixtures/nest-verify/) implements its
# PKCS#11 3.2 C_VerifySignature / C_VerifySignatureFinal by calling
# its own exported C_Verify / C_VerifyFinal (the Firefox NSS shape:
# the outer has no length position, the inner carries the 256-byte
# V-protocol scalar), and its C_VerifyRecover by calling C_Verify (a
# kindless outer that is not a relay outer). A gated seed maps the
# provider before the observer starts: with --module, zero resident
# mappers means zero attach endpoints and the semantic lane never
# seals. The seed idles (no calls) and stays live through the stop,
# so the oracle ignores it. Rows:
#   nest-keysize-shaped  fixture callers discovered and retired, key
#                  observations live, a fixture verify row present,
#                  and verify_recover completions exactly LEDGER.
#   nest-keysize-relayed  the fixture verify rows complete exactly
#                  the LEDGER VerifySignature terminals (single- and
#                  multi-part), every one sized RSA-2048 with size
#                  completions exactly LEDGER: each suppressed inner
#                  folded at its outer (count-once) and relayed its
#                  length to it (sized once). A doubled count means
#                  an inner counted as a second application call; a
#                  missing size means the relay was lost. The
#                  verify_recover rows stay unsized (no relay).
#
# Usage: flock "$LOCK" scripts/ci/nest-verify-keysize.sh P11SCOPE OUTDIR
# OUTDIR receives results.jsonl plus per-run evidence. Exit codes: 0
# every qualified row passed; 1 a row failed; 2 a harness error; 77 a
# prerequisite is missing.
#
# The run has no fixed length: a busy or small machine can need longer
# than any constant to attach and scan. The observer is stopped once a
# scan pass that began after the last driver exited has finished.
#
# Environment: LOCK, READY_TIMEOUT_S (default 600: bound on the start of
# recording), PASS_TIMEOUT_S (default 300: bound on that last scan pass),
# OBSERVER_TIMEOUT_S (default 150: bound on waiting for the stopped
# observer to exit; a timeout kills it and records exit 124), SETTLE_S (default 2), N_DRIVERS
# (default 3), DRIVER_SETTLE_MS (default 2000: the driver's own
# post-spawn settle before its first call), N_VERIFY (default 3:
# scripted calls per driver and shape), DRIVER_POST_MS
# (default 500), NESTVK_UNSEEN_DRIVERS (default refuse: every driver's calls
# are attributed; named: a driver that ended before its scan is accepted by
# the row that names it and its exact number of calls), TMPDIR.
#
# Apt prerequisites on an ubuntu-26.04 runner: gcc, python3, sudo,
# flock (util-linux). No SoftHSM, no pkcs11.h: the fixture is
# self-contained C with its own ABI subset.
#
# Self-test-only knobs (production runs leave them unset):
# NESTVK_SELFTEST_NO_PRIV=1 (drop root, sudo and lock checks),
# NESTVK_SELFTEST_DRIVER_BIN, NESTVK_SELFTEST_GATED_BIN,
# NESTVK_SELFTEST_PROVIDER_BIN (fake fixture paths),
# NESTVK_SELFTEST_SCENARIO (the fake observer's canned doc).
# Suite: tests/python/test_nest_verify_keysize.py.
set -eu
cd "$(dirname "$0")/../.."
REPO=$PWD
. scripts/lib.sh

LOCK=${LOCK:-/var/tmp/p11scope-ws-tmp/privileged.lock}
READY_TIMEOUT_S=${READY_TIMEOUT_S:-600}
PASS_TIMEOUT_S=${PASS_TIMEOUT_S:-300}
# Without a duration the observer makes one pass and ends; this only has
# to outlast every bound above.
RUN_CAP=1h
OBSERVER_TIMEOUT_S=${OBSERVER_TIMEOUT_S:-150}
SETTLE_S=${SETTLE_S:-2}
N_DRIVERS=${N_DRIVERS:-3}
DRIVER_SETTLE_MS=${DRIVER_SETTLE_MS:-2000}
N_VERIFY=${N_VERIFY:-3}
DRIVER_POST_MS=${DRIVER_POST_MS:-500}
SEAL_LINE="p11scope: semantic lane ready"
SELFTEST=${NESTVK_SELFTEST_NO_PRIV:-0}
UNSEEN_DRIVERS=${NESTVK_UNSEEN_DRIVERS:-refuse}

is_positive_int() {
    case $1 in ''|*[!0-9]*) return 1 ;; esac
    [ "$1" -gt 0 ]
}

is_non_negative_int() {
    case $1 in ''|*[!0-9]*) return 1 ;; esac
    return 0
}

say() { echo "nest-verify-keysize: $*"; }
die() { echo "nest-verify-keysize: harness error: $*" >&2; exit 2; }
missing() { echo "nest-verify-keysize: missing prerequisite: $*" >&2; exit 77; }

# pid_alive PID: true while PID exists and has not exited. Not kill -0:
# the observer runs under sudo, whose front-end briefly holds every uid
# as root, and kill -0 from the caller then fails with EPERM although
# the observer lives (a false "observer died" with an empty stderr).
pid_alive() {
    [ -n "$1" ] || return 1
    state=$(sed -n 's/.*) \([A-Za-z]\) .*/\1/p' "/proc/$1/stat" 2>/dev/null)
    [ -n "$state" ] && [ "$state" != Z ] && [ "$state" != X ]
}

# signal_observer SIG: deliver SIG to the observer exactly once. A send
# refused with EPERM during sudo's root window was never delivered, so
# it is retried while the observer lives; one delivered signal stays one.
signal_observer() {
    [ -n "$OBSERVER_PID" ] || return 0
    tries=0
    while ! kill "-$1" "$OBSERVER_PID" 2>/dev/null; do
        pid_alive "$OBSERVER_PID" || return 0
        tries=$((tries + 1))
        [ "$tries" -lt 100 ] || { echo "could not signal observer $OBSERVER_PID with $1" >&2; return 1; }
        sleep 0.05
    done
    return 0
}

self_test_units() {
    # Real /proc liveness: self and PID 1 exist; a reaped child does not.
    pid_alive "$$" || { echo "self-test FAIL: self not alive" >&2; return 1; }
    sleep 0.05 &
    dead=$!
    wait "$dead" 2>/dev/null || true
    pid_alive "$dead" 2>/dev/null && { echo "self-test FAIL: dead pid alive" >&2; return 1; }
    pid_alive 1 || { echo "self-test FAIL: init not alive" >&2; return 1; }
    # A same-UID PID 1 is legitimate inside a container. Do not assume
    # a signal-zero probe is denied there. Simulate only its refusal in
    # a subshell while pid_alive still has to read the live process.
    (
        kill() { return 1; }
        pid_alive "$$"
    ) || { echo "self-test FAIL: signal refusal hid a live process" >&2; return 1; }
    # signal_observer: empty pid is a no-op; TERM stops a sleeper exactly once.
    OBSERVER_PID=
    signal_observer TERM || { echo "self-test FAIL: empty pid" >&2; return 1; }
    sleep 30 &
    OBSERVER_PID=$!
    signal_observer TERM || { echo "self-test FAIL: TERM undelivered" >&2; return 1; }
    sleep 0.2
    pid_alive "$OBSERVER_PID" && { echo "self-test FAIL: sleeper survived TERM" >&2; kill -KILL "$OBSERVER_PID" 2>/dev/null || true; return 1; }
    wait "$OBSERVER_PID" 2>/dev/null || true
    OBSERVER_PID=
    echo "nest-verify-keysize self-test: OK"
    return 0
}

if [ "${1-}" = "--self-test" ]; then
    self_test_units
    exit $?
fi

[ "$#" -eq 2 ] || { echo "usage: $0 P11SCOPE OUTDIR" >&2; exit 2; }
P11SCOPE=$1 OUTDIR=$2
[ -x "$P11SCOPE" ] || { echo "usage: P11SCOPE is not executable: $P11SCOPE" >&2; exit 2; }
case $UNSEEN_DRIVERS in refuse|named) ;; *) echo "usage: NESTVK_UNSEEN_DRIVERS is refuse or named" >&2; exit 2 ;; esac
is_positive_int "$READY_TIMEOUT_S" || { echo "usage: READY_TIMEOUT_S is a positive integer" >&2; exit 2; }
is_positive_int "$PASS_TIMEOUT_S" || { echo "usage: PASS_TIMEOUT_S is a positive integer" >&2; exit 2; }
is_positive_int "$OBSERVER_TIMEOUT_S" || { echo "usage: OBSERVER_TIMEOUT_S is a positive integer" >&2; exit 2; }
is_non_negative_int "$SETTLE_S" || { echo "usage: SETTLE_S is a non-negative integer" >&2; exit 2; }
is_positive_int "$N_DRIVERS" || { echo "usage: N_DRIVERS is a positive integer" >&2; exit 2; }
is_non_negative_int "$DRIVER_SETTLE_MS" || { echo "usage: DRIVER_SETTLE_MS is a non-negative integer" >&2; exit 2; }
is_positive_int "$N_VERIFY" || { echo "usage: N_VERIFY is a positive integer" >&2; exit 2; }
is_non_negative_int "$DRIVER_POST_MS" || { echo "usage: DRIVER_POST_MS is a non-negative integer" >&2; exit 2; }
case $P11SCOPE in /*) : ;; *) P11SCOPE=$REPO/$P11SCOPE ;; esac
mkdir -p "$OUTDIR" || die "cannot create $OUTDIR"
: > "$OUTDIR/results.jsonl" || die "cannot truncate $OUTDIR/results.jsonl"

CHECKS=$REPO/scripts/ci/nest_verify_keysize_checks.py
PROVIDER_SRC=$REPO/tests/fixtures/nest-verify/nest-verify-provider.c
DRIVER_SRC=$REPO/tests/fixtures/nest-verify/nest-verify-driver.c
GATED_SRC=$REPO/tests/fixtures/public-cli/gated.c

WORK=$(mktemp -d "${TMPDIR:-/tmp}/p11scope-nest-verify-keysize-XXXXXX")
chmod 0700 "$WORK"
BIN=$WORK/bin
mkdir -p "$BIN"

OBSERVER_PID=
SEED_PID=
cleanup() {
    status=$?
    trap - EXIT INT TERM
    [ -z "$SEED_PID" ] || kill -TERM "$SEED_PID" 2>/dev/null || true
    signal_observer TERM || true
    [ -z "$SEED_PID" ] || wait "$SEED_PID" 2>/dev/null || true
    [ -z "$OBSERVER_PID" ] || wait "$OBSERVER_PID" 2>/dev/null || true
    exit "$status"
}
. scripts/cleanup-traps.sh

row() {
    python3 -I - "$OUTDIR/results.jsonl" "$1" "$2" "$3" "$4" <<'EOF' || die "results write failed"
import json, sys
path, cell, passed, qual, detail = sys.argv[1:6]
row = {"cell": cell, "pass": passed == "1",
       "qualification": qual, "detail": detail}
with open(path, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(row) + "\n")
print(json.dumps(row))
EOF
}

if [ "$SELFTEST" != 1 ]; then
    command -v gcc >/dev/null || missing "gcc"
    command -v flock >/dev/null || missing "flock"
    if [ "$(id -u)" != 0 ]; then
        command -v sudo >/dev/null || missing "sudo"
        sudo -n true 2>/dev/null || missing "passwordless sudo"
    fi
    python3 -I - "$LOCK" "$$" <<'EOF' || die "run under flock $LOCK: no ancestor holds the privileged lock"
import os, sys
path, me = sys.argv[1], int(sys.argv[2])
try:
    inode = str(os.stat(path).st_ino)
except OSError:
    sys.exit(1)
holders = []
for line in open("/proc/locks"):
    fields = line.split()
    if "->" in fields:
        continue
    if (len(fields) >= 6 and fields[1] == "FLOCK" and fields[3] == "WRITE"
            and fields[5].rsplit(":", 1)[-1] == inode):
        holders.append(int(fields[4]))
chain, pid = {me}, me
while pid > 1:
    try:
        status = open(f"/proc/{pid}/status").read()
    except OSError:
        break
    pid = int(next(l.split()[1] for l in status.splitlines() if l.startswith("PPid:")))
    chain.add(pid)
sys.exit(0 if any(h in chain for h in holders) else 1)
EOF
fi

if [ -n "${NESTVK_SELFTEST_PROVIDER_BIN-}" ]; then
    PROVIDER=$NESTVK_SELFTEST_PROVIDER_BIN
else
    command -v gcc >/dev/null || missing "gcc"
    gcc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared \
        -o "$BIN/nest-verify-provider.so" "$PROVIDER_SRC" \
        || die "fixture provider does not compile"
    PROVIDER=$BIN/nest-verify-provider.so
fi
[ -f "$PROVIDER" ] || die "fixture provider is not a file: $PROVIDER"
if [ -n "${NESTVK_SELFTEST_DRIVER_BIN-}" ]; then
    DRIVER=$NESTVK_SELFTEST_DRIVER_BIN
else
    command -v gcc >/dev/null || missing "gcc"
    gcc -std=c11 -O2 -Wall -Wextra -Werror -o "$BIN/nest-verify-driver" \
        "$DRIVER_SRC" -ldl || die "driver does not compile"
    DRIVER=$BIN/nest-verify-driver
fi
if [ -n "${NESTVK_SELFTEST_GATED_BIN-}" ]; then
    GATED=$NESTVK_SELFTEST_GATED_BIN
else
    command -v gcc >/dev/null || missing "gcc"
    gcc -O1 -Wall -Wextra -Werror -I "$REPO/tests/fixtures" -o "$BIN/gated" "$GATED_SRC" -ldl \
        || die "gated anchor does not compile"
    GATED=$BIN/gated
fi

say "provider: $PROVIDER"
say "drivers: $N_DRIVERS verify-per-driver: $N_VERIFY"

# A test guest is root already, and sudo need not work there.
SUDO="sudo -n"
if [ "$SELFTEST" = 1 ] || [ "$(id -u)" = 0 ]; then SUDO=""; fi

wait_for_line() {
    end=$(( $(date +%s) + $3 ))
    while ! grep -Fq "$2" "$1" 2>/dev/null; do
        if [ -n "$OBSERVER_PID" ] && ! pid_alive "$OBSERVER_PID"; then
            echo "observer died before [$2]" >&2
            return 1
        fi
        [ "$(date +%s)" -lt "$end" ] || { echo "never saw [$2] within $3s" >&2; return 1; }
        sleep 0.2
    done
    return 0
}

# Finished scan passes so far, from the observer's own progress lines.
passes_done() {
    grep -c '^p11scope: pass [0-9]*: [0-9]* scanned (' "$1" 2>/dev/null || true
}

# A pass that finishes next may have begun before the last driver exited;
# the one after it did not.
wait_for_later_pass() {
    target=$(( $(passes_done "$1") + 2 ))
    end=$(( $(date +%s) + $2 ))
    while [ "$(passes_done "$1")" -lt "$target" ]; do
        pid_alive "$OBSERVER_PID" || { echo "observer ended before a later scan pass" >&2; return 1; }
        [ "$(date +%s)" -lt "$end" ] || { echo "no later scan pass within $2s" >&2; return 1; }
        sleep 0.2
    done
    return 0
}

start_seed() {
    "$GATED" "$PROVIDER" 0 0 "$1/gate-never" \
        > "$1/seed.log" 2>&1 &
    SEED_PID=$!
    end=$(( $(date +%s) + 60 ))
    while ! grep -q "^READY" "$1/seed.log" 2>/dev/null; do
        kill -0 "$SEED_PID" 2>/dev/null || { echo "seed died" >&2; return 1; }
        [ "$(date +%s)" -lt "$end" ] || { echo "seed never READY" >&2; return 1; }
        sleep 0.05
    done
    return 0
}

stop_seed() {
    [ -z "$SEED_PID" ] || kill -TERM "$SEED_PID" 2>/dev/null || true
    [ -z "$SEED_PID" ] || wait "$SEED_PID" 2>/dev/null || true
    SEED_PID=
}

dir=$WORK/run
mkdir -p "$dir" && chmod 0700 "$dir" || die "cell dir $dir"
start_seed "$dir" || die "seed anchor failed"
# shellcheck disable=SC2086
$SUDO "$P11SCOPE" inventory --system --key-operations --key-sizes \
    --module "$PROVIDER" --max-gaps 65536 --duration "$RUN_CAP" -v \
    -o "$dir/out.json" > "$dir/observer.log" 2> "$dir/observer.stderr" &
OBSERVER_PID=$!
wait_for_line "$dir/observer.stderr" "$SEAL_LINE" "$READY_TIMEOUT_S" || {
    reclaim_root_output "$dir/observer.stderr" 2>/dev/null || true
    cp "$dir/observer.stderr" "$OUTDIR/observer.stderr" 2>/dev/null || true
    die "observer never sealed"
}
sleep "$SETTLE_S"
driver_fail=0
spawned=0
EXPECTED=0
EXPECTED_SIG=0
# PID:CALLS of each driver, for the one loss the judge accepts by name.
LAUNCHED=
i=1
while [ "$i" -le "$N_DRIVERS" ]; do
    if "$DRIVER" "$PROVIDER" "$DRIVER_SETTLE_MS" "$N_VERIFY" \
        "$DRIVER_POST_MS" > "$dir/driver-$i.log" 2>&1; then
        ledger=$(grep -h "^LEDGER " "$dir/driver-$i.log" | tail -n 1)
        if [ -n "$ledger" ]; then
            n=$(printf '%s' "$ledger" | tr ' ' '\n' |
                sed -n 's/^verify_recover=//p' | tail -n 1)
            single=$(printf '%s' "$ledger" | tr ' ' '\n' |
                sed -n 's/^verify_signature=//p' | tail -n 1)
            multi=$(printf '%s' "$ledger" | tr ' ' '\n' |
                sed -n 's/^verify_signature_final=//p' | tail -n 1)
            n_init=$(printf '%s' "$ledger" | tr ' ' '\n' |
                sed -n 's/^verify_recover_init=//p' | tail -n 1)
            # The product counts operations (one per Init + terminal);
            # a recover without its own Init is an orphan terminal, so
            # the expectation is only valid when every recover has an Init.
            case "$n:$single:$multi:$n_init" in
            :*|*::*|*:*:|*[!0-9:]*|*:)
                say "driver $i LEDGER names no verify_recover/verify_signature/verify_signature_final count"
                driver_fail=$((driver_fail + 1)) ;;
            *)
              if [ "$n" != "$n_init" ]; then
                say "driver $i LEDGER verify_recover=$n but verify_recover_init=$n_init: orphan terminals are not operations"
                driver_fail=$((driver_fail + 1))
              else
                spawned=$((spawned + 1))
                EXPECTED=$((EXPECTED + n))
                EXPECTED_SIG=$((EXPECTED_SIG + single + multi))
                pid=$(sed -n 's/^DRIVER pid=\([0-9]*\)$/\1/p' "$dir/driver-$i.log")
                calls=$(printf '%s' "$ledger" | tr ' ' '\n' |
                    awk -F= 'NF == 2 { n += $2 } END { print n + 0 }')
                [ -z "$pid" ] || LAUNCHED="$LAUNCHED,$pid:$calls"
              fi ;;
            esac
        else
            say "driver $i printed no LEDGER"
            driver_fail=$((driver_fail + 1))
        fi
    else
        driver_fail=$((driver_fail + 1))
    fi
    i=$((i + 1))
done
OBS_EXIT=0
wait_for_later_pass "$dir/observer.stderr" "$PASS_TIMEOUT_S" ||
    {
        reclaim_root_output "$dir/observer.stderr" 2>/dev/null || true
        cp "$dir/observer.stderr" "$OUTDIR/observer.stderr" 2>/dev/null || true
        die "no scan pass after the last driver"
    }
signal_observer TERM || true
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
say "spawned=$spawned driver_fail=$driver_fail observer_exit=$OBS_EXIT expected=$EXPECTED expected_sig=$EXPECTED_SIG"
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
cat "$dir"/driver-*.log > "$OUTDIR/drivers.log" || die "cannot copy drivers.log"

[ "$UNSEEN_DRIVERS" = named ] || LAUNCHED=
judge=$(python3 -I "$CHECKS" --judge "$dir/out.json" "$DRIVER" "$PROVIDER" \
    "$spawned" "$driver_fail" "$OBS_EXIT" "$EXPECTED" "$EXPECTED_SIG" \
    "${LAUNCHED#,}" \
    2> "$dir/judge.stderr") || {
    say "judge failed:"
    cat "$dir/judge.stderr" >&2
    die "judge crashed"
}
shaped_pass=$(printf '%s' "$judge" | sed -n '1p')
shaped_detail=$(printf '%s' "$judge" | sed -n '2p')
relayed_pass=$(printf '%s' "$judge" | sed -n '3p')
relayed_detail=$(printf '%s' "$judge" | sed -n '4p')
rc=0
if [ "$shaped_pass" = 1 ]; then
    row nest-keysize-shaped 1 qualified "$shaped_detail"
else
    row nest-keysize-shaped 0 failed "$shaped_detail"
    rc=1
fi
if [ "$relayed_pass" = 1 ]; then
    row nest-keysize-relayed 1 qualified "$relayed_detail"
else
    row nest-keysize-relayed 0 failed "$relayed_detail"
    rc=1
fi
exit "$rc"
