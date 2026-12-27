#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# The self-test parts read $stub, which their callers set.
# shellcheck disable=SC2154
# Parts every end-to-end cell has. Source it from the repository root. A script
# names its own cell in cell_label(); the run paths use WORK and FACTS.

# ------------------------------------------------------------------ all cells

valid_token() {
    case $1 in
        ''|*[!a-z0-9-]*|-*|*-) return 1 ;;
        *) [ "${#1}" -le 40 ] ;;
    esac
}

valid_count() {
    case $1 in
        ''|*[!0-9]*|0*) return 1 ;;
        *) [ "${#1}" -le 7 ] ;;
    esac
}

say() {
    printf '%s\n' "$1"
}

fact() {
    printf '%s\n' "$1" >>"$FACTS"
}

summarize() {
    line="SUMMARY $(cell_label) verdict=$1 reason=\"$2\""
    printf '%s\n' "$line"
    if [ -n "${FACTS-}" ]; then
        printf '%s\n' "$line" >>"$FACTS"
    fi
}

unrun() {
    summarize UNRUN "$1"
    exit 3
}

fail_cell() {
    summarize FAIL "$1"
    exit 1
}

# Exactly one complete gated JSON ledger with 6xN successes (gated.c prints
# `READY pid=` once and one `LEDGER {...}` line with complete/attempts/successful).
ledger_is() {
    python3 -I - "$1" "$2" <<'PY'
import json, sys
path, iters = sys.argv[1], int(sys.argv[2])
ledgers = []
ready = 0
with open(path, encoding="utf-8") as handle:
    for line in handle:
        if line.startswith("READY "):
            ready += 1
        elif line.startswith("LEDGER "):
            ledgers.append(json.loads(line[len("LEDGER "):]))
if ready < 1 or len(ledgers) != 1:
    raise SystemExit(f"want >=1 READY and 1 LEDGER, got {ready} and {len(ledgers)}")
ledger = ledgers[0]
if ledger.get("schema") != "p11scope/public-cli-ledger/v1":
    raise SystemExit("bad ledger schema")
if ledger.get("complete") is not True:
    raise SystemExit("ledger incomplete")
functions = ledger.get("functions")
if not isinstance(functions, list) or len(functions) != 6:
    raise SystemExit("want 6 ledger functions")
names = set()
for row in functions:
    if row.get("attempts") != iters or row.get("successful") != iters:
        raise SystemExit(f"ledger row is not 6x{iters}: {row}")
    names.add(row.get("name"))
if len(names) != 6:
    raise SystemExit("ledger function names are not distinct")
PY
}

# The line in a capture's stderr that says it is ready. An inventory capture
# has no such line, so its cell replaces this one.
CELL_READY='p11scope: capturing:'

# wait_ready NAME PID: WORK/NAME.err shows that line while PID still runs.
wait_ready() {
    i=0
    while [ "$i" -lt 360 ]; do
        if grep -q "$CELL_READY" "$WORK/$1.err" 2>/dev/null; then
            return 0
        fi
        kill -0 "$2" 2>/dev/null || break
        sleep 0.5
        i=$((i + 1))
    done
    echo "capture $1 never became ready" >&2
    cat "$WORK/$1.err" >&2
    return 1
}

wait_file_line() {
    i=0
    while [ "$i" -lt "$(($3 * 2))" ]; do
        grep -q "$2" "$1" 2>/dev/null && return 0
        sleep 0.5
        i=$((i + 1))
    done
    echo "$1 never printed $2" >&2
    return 1
}

holder_pin_ok() {
    [ "$(grep -c "FROM $HOLDER_BASE" "$HOLDER_DOCKERFILE")" -eq 2 ] \
        || { echo "holder base pin drifted" >&2; return 1; }
}

# ------------------------------------------------------- self-tests of all cells
# The callers set $stub (a fresh directory) where a function below uses it.

# st_refuses DRIVER ARGS...: each argument string is refused with exit 2.
st_refuses() {
    st_driver=$1
    shift
    for bad in "$@"; do
        status=0
        # shellcheck disable=SC2086
        sh "$0" $bad >/dev/null 2>&1 || status=$?
        [ "$status" -eq 2 ] || {
            echo "$st_driver exited $status (want 2) for: [$bad]" >&2
            exit 1
        }
    done
}

# st_help MARKER...: --help still carries these controller lines.
st_help() {
    help=$(sh "$0" --help 2>&1 || true)
    for marker in "$@"; do
        case $help in
            *"$marker"*) ;;
            *) echo "help lost its controller line: $marker" >&2; exit 1 ;;
        esac
    done
}

# One LEDGER line of the six gated functions, all with N successes. $2 is the
# `complete` flag, $3 the successes of the first function.
st_ledger_line() {
    st_line='LEDGER {"schema":"p11scope/public-cli-ledger/v1","pid":1,"complete":'$2',"functions":['
    st_ok=$3
    st_sep=
    for st_name in C_GenerateRandom C_DigestInit C_Digest C_FindObjectsInit C_FindObjects C_FindObjectsFinal; do
        st_line=$st_line$st_sep'{"name":"'$st_name'","attempts":'$1',"successful":'$st_ok'}'
        st_ok=$1
        st_sep=,
    done
    printf '%s]}\n' "$st_line"
}

# st_ledger N: the LEDGER rule takes one complete ledger of 6xN and nothing
# incomplete, short, failed, in the old format or missing.
st_ledger() {
    { echo "READY pid=1"; st_ledger_line "$1" true "$1"; } > "$stub/good.log"
    printf '%s\n' 'READY pid=1' "LEDGER iterations=$1 nonzero_rv=0" > "$stub/legacy.log"
    { echo "READY pid=1"; st_ledger_line "$1" false "$1"; } > "$stub/incomplete.log"
    printf '%s\n' "LEDGER {\"schema\":\"p11scope/public-cli-ledger/v1\",\"pid\":1,\"complete\":true,\"functions\":[{\"name\":\"C_GenerateRandom\",\"attempts\":$(($1 - 1)),\"successful\":$(($1 - 1))}]}" \
        > "$stub/short.log"
    st_ledger_line "$1" true "$(($1 - 1))" > "$stub/failed.log"
    printf '%s\n' 'READY pid=1' > "$stub/missing.log"
    PATH="$stub:$PATH" ledger_is "$stub/good.log" "$1" \
        || { echo "good LEDGER refused" >&2; exit 1; }
    for bad in legacy incomplete short failed missing; do
        if PATH="$stub:$PATH" ledger_is "$stub/$bad.log" "$1" >/dev/null 2>&1; then
            echo "bad LEDGER accepted: $bad" >&2
            exit 1
        fi
    done
}
