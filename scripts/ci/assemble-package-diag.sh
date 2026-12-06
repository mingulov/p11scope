#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Package failure diagnostics for CI package jobs.
#
# usage: assemble-package-diag.sh EVIDENCE_DIR MODE STEP_NAME OUT_DIR
#
# Stages the bounded bundle the package job retains when it fails (the
# "Retain package failure diagnostics" step): the release-body stderr
# tail (the last DIAG_STDERR_LINES lines, then the last
# DIAG_STDERR_BYTES bytes of those), the receipt facts.log (the first
# DIAG_FACTS_BYTES bytes), the terminal status (the receipt status
# file), the wrapper stage summary and receipt stage record (the
# failure class), and the failing step name. Every source read is
# guarded to readable regular non-symlink files; anything missing or
# unusable lands as the literal line "unavailable" plus a README note,
# so the bundle is always complete enough to upload. Prints only
# staged file names and byte counts, never file contents, the
# environment, or secrets. Exits 0 whenever the bundle directory is
# staged, 1 when it cannot be created, 2 on misuse.
#
# The stderr tail passes through a DIAG_STDERR_WINDOW_BYTES window
# first so no pipeline stage ever holds more than that; the window is
# observationally identical to a direct tail (the output is the same
# file suffix either way) and only bounds memory on pathological line
# lengths.
set -uo pipefail

DIAG_STDERR_LINES=400
DIAG_STDERR_BYTES=262144
DIAG_STDERR_WINDOW_BYTES=327680
DIAG_FACTS_BYTES=65536
DIAG_SMALL_BYTES=4096

[ "$#" -eq 4 ] || {
    echo "usage: assemble-package-diag.sh EVIDENCE_DIR MODE STEP_NAME OUT_DIR" >&2
    exit 2
}
evidence=$1
mode=$2
step_name=$3
out=$4

if ! mkdir -p "$out" 2>/dev/null; then
    echo "pkgdiag: cannot create output directory" >&2
    exit 1
fi

# A usable source: a readable regular file, never a symlink.
diag_readable() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ -r "$1" ]
}

diag_report() {
    # Staged name and byte count only: contents never reach stdout.
    diag_bytes=$(wc -c <"$out/$1" 2>/dev/null) || diag_bytes=0
    printf 'pkgdiag: wrote %s (%s bytes)\n' "$1" "$diag_bytes"
}

missing=""

diag_note_missing() {
    missing="$missing $1"
}

# Head-copy a small source ($1 dest, $2 source, $3 byte cap, $4 note
# name), or stage the literal unavailable line.
diag_copy_head() {
    if diag_readable "$2" && head -c "$3" -- "$2" >"$out/$1" 2>/dev/null; then
        :
    else
        printf 'unavailable\n' >"$out/$1" 2>/dev/null || true
        diag_note_missing "$4"
    fi
    diag_report "$1"
}

# Tail-copy the body stderr ($1 dest, $2 source, $3 note name): the
# last lines, then the last bytes of those.
diag_copy_tail() {
    if diag_readable "$2" \
        && tail -c "$DIAG_STDERR_WINDOW_BYTES" -- "$2" 2>/dev/null \
            | tail -n "$DIAG_STDERR_LINES" 2>/dev/null \
            | tail -c "$DIAG_STDERR_BYTES" >"$out/$1" 2>/dev/null; then
        :
    else
        printf 'unavailable\n' >"$out/$1" 2>/dev/null || true
        diag_note_missing "$3"
    fi
    diag_report "$1"
}

# A symlinked or missing receipt directory poisons every source; point
# at a path that cannot exist so each copy lands unavailable.
receipt=$evidence/receipt
if [ ! -d "$receipt" ] || [ -L "$receipt" ]; then
    receipt=$out/.no-such-receipt
fi

diag_copy_tail stderr-tail.log "$receipt/stderr.log" stderr.log
diag_copy_head facts.log "$receipt/facts.log" "$DIAG_FACTS_BYTES" facts.log
diag_copy_head status.txt "$receipt/status" "$DIAG_SMALL_BYTES" status
diag_copy_head stage.txt "$receipt/stage" "$DIAG_SMALL_BYTES" stage
diag_copy_head stage-summary.txt "$receipt/canary.summary" "$DIAG_SMALL_BYTES" canary.summary
printf 'step: %s\nmode: %s\n' "$step_name" "$mode" >"$out/step.txt" 2>/dev/null || true
diag_report step.txt
{
    printf "package failure diagnostics for '%s' (mode %s)\n" "$step_name" "$mode"
    printf 'evidence: %s\n' "$evidence"
    printf 'bounds: stderr last %s lines then last %s bytes; facts.log first %s bytes; status, stage, summary first %s bytes each\n' \
        "$DIAG_STDERR_LINES" "$DIAG_STDERR_BYTES" "$DIAG_FACTS_BYTES" "$DIAG_SMALL_BYTES"
    if [ -z "$missing" ]; then
        printf 'missing: none\n'
    else
        printf 'missing:%s\n' "$missing"
    fi
} >"$out/README.txt" 2>/dev/null || true
diag_report README.txt
exit 0
