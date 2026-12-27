#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Shared parts of the key-operation cells (key-operations-*.sh). Source it
# from the repository root, after scripts/lib.sh, with KEYOPS_NAME set to
# the cell's name. The caller defines the variables the functions read
# (OUTDIR, PROVIDER, the timeouts) before it calls them.
# shellcheck disable=SC2034 # variables set here are read by the callers

SEAL_LINE="p11scope: semantic lane ready"

# Every process a cell may own. A cell that never starts one leaves its
# variable empty, so one cleanup and one reap serve all three.
OBSERVER_PID=
DRIVER_PID=
SEED_PID=
EXEC_PID=
CALLER_PID=

is_positive_int() {
    case $1 in ''|*[!0-9]*) return 1 ;; esac
    [ "$1" -gt 0 ]
}

is_non_negative_int() {
    case $1 in ''|*[!0-9]*) return 1 ;; esac
    return 0
}

say() { echo "$KEYOPS_NAME: $*"; }
die() { echo "$KEYOPS_NAME: harness error: $*" >&2; exit 2; }
missing() { echo "$KEYOPS_NAME: missing prerequisite: $*" >&2; exit 77; }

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
    # pid_alive: self alive, reaped child dead, init alive (kill -0 on
    # init fails EPERM for non-root callers, which is the premise).
    pid_alive "$$" || { echo "self-test FAIL: self not alive" >&2; return 1; }
    sleep 0.05 &
    dead=$!
    wait "$dead" 2>/dev/null || true
    pid_alive "$dead" 2>/dev/null && { echo "self-test FAIL: dead pid alive" >&2; return 1; }
    pid_alive 1 || { echo "self-test FAIL: init not alive" >&2; return 1; }
    if [ "$(id -u)" -ne 0 ]; then
        kill -0 1 2>/dev/null && { echo "self-test FAIL: kill -0 on init unexpectedly worked" >&2; return 1; }
    fi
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
    echo "$KEYOPS_NAME self-test: OK"
    return 0
}

# keyops_work_dir TAG: set WORK and BIN. The observer refuses an output
# directory below any group- or other-writable ancestor, so every -o file
# lives under WORK and is copied to OUTDIR at the end of each cell.
keyops_work_dir() {
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/p11scope-keyops-$1-XXXXXX")
    chmod 0700 "$WORK"
    BIN=$WORK/bin
    mkdir -p "$BIN"
}

cleanup() {
    status=$?
    trap - EXIT INT TERM
    for pid in "$CALLER_PID" "$EXEC_PID" "$SEED_PID" "$DRIVER_PID"; do
        [ -z "$pid" ] || kill -TERM "$pid" 2>/dev/null || true
    done
    signal_observer TERM || true
    for pid in "$CALLER_PID" "$EXEC_PID" "$SEED_PID" "$DRIVER_PID" "$OBSERVER_PID"; do
        [ -z "$pid" ] || wait "$pid" 2>/dev/null || true
    done
    exit "$status"
}

# reap_leftovers: a failed flow returns with its family alive (the
# observer keeps BPF loaded, the seed holds its session). Reap every
# tracked child before the next one starts so a failure cannot corrupt
# it. TERM only; the one-SIGINT rule governs the observer's own stop.
reap_leftovers() {
    # A plain kill of the sudo front-end can be refused while the
    # observer lives, and the wait below would then block.
    signal_observer TERM || true
    for pid in "$DRIVER_PID" "$SEED_PID" "$EXEC_PID" "$CALLER_PID"; do
        [ -n "$pid" ] || continue
        kill -TERM "$pid" 2>/dev/null || true
    done
    for pid in "$OBSERVER_PID" "$DRIVER_PID" "$SEED_PID" "$EXEC_PID" "$CALLER_PID"; do
        [ -n "$pid" ] || continue
        wait "$pid" 2>/dev/null || true
    done
    OBSERVER_PID=
    DRIVER_PID=
    SEED_PID=
    EXEC_PID=
    CALLER_PID=
}

row() {
    # row CELL PASS QUALIFICATION DETAIL >> results.jsonl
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

keyops_require_tools() {
    command -v gcc >/dev/null || missing "gcc"
    command -v softhsm2-util >/dev/null || missing "softhsm2-util"
    command -v flock >/dev/null || missing "flock"
    command -v sudo >/dev/null || missing "sudo"
}

# keyops_require_lock: passwordless sudo is the caller's check; an ancestor
# must hold the privileged lock, because a concurrent privileged test or
# capture would corrupt these cells.
keyops_require_lock() {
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
}

# keyops_select_provider: set PROVIDER from MODULE or the release matrix.
keyops_select_provider() {
    if [ -n "${MODULE-}" ]; then
        PROVIDER=$MODULE
    else
        PROVIDER=$(python3 -I scripts/release-matrix-contract.py --select-module 2>/dev/null) \
            || missing "no SoftHSM provider (release-matrix-contract --select-module failed)"
    fi
    [ -f "$PROVIDER" ] || missing "SoftHSM provider not a file: $PROVIDER"
}

find_header_dir() {
    if [ -n "${PKCS11_HEADER_DIR-}" ]; then
        [ -f "$PKCS11_HEADER_DIR/pkcs11.h" ] && { echo "$PKCS11_HEADER_DIR"; return 0; }
        return 1
    fi
    for dir in /usr/include /usr/include/softhsm /usr/include/p11-kit-1/p11-kit; do
        [ -f "$dir/pkcs11.h" ] && { echo "$dir"; return 0; }
    done
    # The workspace build populates the cargo registry beside the P11SCOPE
    # binary build; cryptoki-sys vendors the header there.
    for header in "$HOME"/.cargo/registry/src/*/cryptoki-sys-*/vendor/pkcs11.h; do
        [ -f "$header" ] && { dirname "$header"; return 0; }
    done
    return 1
}

# keyops_ledger_fixture OVERRIDE, keyops_gated_anchor OVERRIDE: set FIXTURE
# or GATED to the self-test's fake, or compile the real one into BIN.
keyops_ledger_fixture() {
    if [ -n "$1" ]; then
        FIXTURE=$1
        return 0
    fi
    HEADER_DIR=$(find_header_dir) || missing "no pkcs11.h (tried system dirs and cryptoki-sys vendor)"
    gcc -O2 -Wall -Wextra -Werror -I "$HEADER_DIR" -o "$BIN/rsa-ledger" \
        "$REPO/tests/fixtures/key-operations/rsa-ledger.c" -ldl || die "rsa-ledger does not compile"
    FIXTURE=$BIN/rsa-ledger
}

keyops_gated_anchor() {
    if [ -n "$1" ]; then
        GATED=$1
        return 0
    fi
    command -v gcc >/dev/null || missing "gcc"
    gcc -O1 -Wall -Wextra -Werror -I "$REPO/tests/fixtures" -o "$BIN/gated" \
        "$REPO/tests/fixtures/public-cli/gated.c" -ldl \
        || die "gated anchor does not compile"
    GATED=$BIN/gated
}

# keyops_private_token LABEL PIN: a disposable SoftHSM token under WORK.
keyops_private_token() {
    export SOFTHSM2_CONF=$WORK/softhsm2.conf
    rm -rf "$WORK/tokens"
    mkdir -p "$WORK/tokens"
    cat > "$SOFTHSM2_CONF" <<EOF
directories.tokendir = $WORK/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
slots.mechanisms = ALL
library.reset_on_fork = false
EOF
    softhsm2-util --init-token --free --label "$1" --so-pin "$2" --pin "$2" \
        >/dev/null || die "token init failed"
}

# keyops_ledger_token LABEL: the token and manifest of the cells that drive
# rsa-ledger; sets MANIFEST and the fixture's environment.
keyops_ledger_token() {
    if [ "$SELFTEST" != 1 ]; then
        keyops_private_token "$1" 1234
        "$DISCOVER" --module "$PROVIDER" -o "$WORK/manifest.json" || die "discover failed"
        MANIFEST=$WORK/manifest.json
    else
        MANIFEST=${KEYOPS_SELFTEST_MANIFEST:-$WORK/manifest.json}
        [ -f "$MANIFEST" ] || echo '{"selftest": true}' > "$MANIFEST"
    fi
    export P11SCOPE_KEY_FIXTURE_PIN=1234
    export P11SCOPE_KEY_FIXTURE_TIMEOUT_MS=$FIXTURE_ALARM_MS
}

# The root observer must see the disposable token: stock sudoers
# scrubs SOFTHSM2_CONF, so preserve it like the bench script does.
keyops_select_sudo() {
    SUDO="sudo -n --preserve-env=SOFTHSM2_CONF"
    [ "$SELFTEST" != 1 ] || SUDO=""
}

# wait_for_line FILE PREFIX TIMEOUT_S: the linked-ready signal is the
# semantic seal line (SEMANTIC_SEAL_LINE, src/inventory/mod.rs); linkage
# itself is judged from the document, never from stderr.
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

# start_seed CELLDIR: hold the provider mapped so pass 0 attaches.
start_seed() {
    "$GATED" "$PROVIDER" 0 0 "$1/gate-never" > "$1/seed.log" 2>&1 &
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

copy_evidence() {
    # copy_evidence CELLDIR NAME...: hand root-owned files back, then copy.
    dir=$1; shift
    for file in "$@"; do
        [ -f "$dir/$file" ] || continue
        if [ "$SELFTEST" != 1 ]; then
            reclaim_root_output "$dir/$file" || return 1
        fi
        cp "$dir/$file" "$OUTDIR/$file" || return 1
    done
    return 0
}

# start_driver DIR: the gated rsa-ledger fixture under its supervisor.
start_driver() {
    python3 -I "$DRIVER" "$FIXTURE" "$PROVIDER" "$1/ledger.jsonl" \
        "$1/gofile" "$1/donefile" "$1/stopfile" \
        "$FIXTURE_TIMEOUT_S" > "$1/driver.log" 2> "$1/driver.stderr" &
    DRIVER_PID=$!
}

# sync_and_release DIR: with the driver spawned and settled (DRIVER_PID
# set) and the observer running, parse the fixture pid, wait for a pass
# to admit it, release its G barrier and wait for done. Returns 1 on
# flow failure. An admission timeout proceeds and records: the workload
# may still attach on demand, and the oracle/counts judge vacuity.
sync_and_release() {
    dir=$1
    fixture_pid=$(sed -n 's/^pid=//p' "$dir/driver.log" 2>/dev/null | head -n 1)
    [ -n "$fixture_pid" ] || { echo "driver never spawned the fixture" >&2; return 1; }
    admit_end=$(( $(date +%s) + ADMIT_TIMEOUT_S ))
    admitted=no
    while ! grep -Fq "admitted (pid $fixture_pid)" "$dir/observer.stderr" 2>/dev/null; do
        if ! kill -0 "$DRIVER_PID" 2>/dev/null; then
            echo "driver exited before admission" >&2
            return 1
        fi
        if ! pid_alive "$OBSERVER_PID"; then
            echo "observer exited before admission" >&2
            return 1
        fi
        if [ "$(date +%s)" -ge "$admit_end" ]; then
            break
        fi
        sleep 0.5
    done
    if grep -Fq "admitted (pid $fixture_pid)" "$dir/observer.stderr" 2>/dev/null; then
        admitted=yes
    fi
    echo "fixture pid $fixture_pid admitted before G: $admitted" | tee "$dir/admit-sync.txt" >&2
    # Admission is the manifest/module grant; the semantic receipt and the
    # pre/post-boundary gating may still be settling. ADMIT_SETTLE_S holds
    # G back so a rerun can test whether the S1 count is settle-sensitive.
    sleep "$ADMIT_SETTLE_S"
    : > "$dir/gofile"
    end=$(( $(date +%s) + FIXTURE_TIMEOUT_S ))
    while [ ! -f "$dir/donefile" ]; do
        if ! kill -0 "$DRIVER_PID" 2>/dev/null; then
            echo "driver exited before done" >&2
            cat "$dir/driver.stderr" >&2 2>/dev/null || true
            return 1
        fi
        if ! pid_alive "$OBSERVER_PID"; then
            echo "observer exited before done" >&2
            tail -n 20 "$dir/observer.stderr" >&2 2>/dev/null || true
            return 1
        fi
        [ "$(date +%s)" -lt "$end" ] || { echo "fixture never done" >&2; return 1; }
        sleep 0.2
    done
    return 0
}
