#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Release build-and-assemble lane body for CI package jobs.
#
# usage: release-build-step.sh EVIDENCE_DIR CAPTURE_MODE PUBLIC_SUBDIR
#
# Runs only under scripts/ci/run-private.sh (refuses direct invocation):
# the release lanes read capture/trace/evidence artifacts, so this
# script's stdio must stay inside the boundary wrapper.
#
# Each stage reports its failure class to the wrapper: on a nonzero
# stage exit this script writes one RELEASE_STAGES token (see
# scripts/_canary_emit.py) to RUN_PRIVATE_STAGE_FILE, then exits with
# the stage's own code. The build stage refines its token from the
# furthest release-body header in the receipt stdout log; every other
# stage names itself. The mapping emits only fixed tokens -- the log
# line itself is never echoed -- and every report path is best effort:
# reporting can neither fail the step nor mask the stage exit code.
set -euo pipefail

[ "${RUN_PRIVATE_ACTIVE:-}" = "1" ] || {
    echo "release-build-step.sh: run only via scripts/ci/run-private.sh" >&2
    exit 2
}
[ "$#" -eq 3 ] || {
    echo "usage: release-build-step.sh EVIDENCE_DIR CAPTURE_MODE PUBLIC_SUBDIR" >&2
    exit 2
}

report_stage() {
    [ -n "${RUN_PRIVATE_STAGE_FILE:-}" ] || return 0
    printf '%s\n' "$1" >"$RUN_PRIVATE_STAGE_FILE" 2>/dev/null || true
}

build_stage_suffix() {
    build_log=$1/receipt/stdout.log
    [ -s "$build_log" ] || {
        printf ':preflight'
        return 0
    }
    build_last=$(grep -F \
        -e '=== release privacy gate ===' \
        -e '=== p11scope: dynamic-build attach correctness ===' \
        -e '=== p11scope: isolated safe-only official static build ===' \
        -e '=== p11scope-discover: dynamic glibc + dynamic musl builds ===' \
        -e '=== packaged discovery helper smoke ===' \
        -e '=== p11scope: smoke run of the packaged STATIC artifact itself ===' \
        -e '=== official static hostile-target smoke ===' \
        -e '=== dist/ ===' \
        -e '=== build-release: ALL OK ===' \
        "$build_log" 2>/dev/null | tail -n 1) || build_last=
    case "$build_last" in
        '=== release privacy gate ===') printf ':privacy-gate' ;;
        '=== p11scope: dynamic-build attach correctness ===') printf ':attach-e2e' ;;
        '=== p11scope: isolated safe-only official static build ===') printf ':static-build' ;;
        '=== p11scope-discover: dynamic glibc + dynamic musl builds ===') printf ':discover' ;;
        '=== packaged discovery helper smoke ===') printf ':helper-smoke' ;;
        '=== p11scope: smoke run of the packaged STATIC artifact itself ===') printf ':static-smoke' ;;
        '=== official static hostile-target smoke ===') printf ':hostile-smoke' ;;
        '=== dist/ ===') printf ':dist' ;;
        '=== build-release: ALL OK ===') printf ':finalize' ;;
        *) printf ':preflight' ;;
    esac
}

umask 022
evidence=$1
mode=$2
public=$3
mkdir -m 700 "$evidence"
# Plain if/else (never `if !`): the else branch observes the stage's
# own exit code, while a negated condition would report zero.
if TMPDIR="$evidence" scripts/build-release.sh \
    --capture-mode "$mode" --jobs "$BUILD_JOBS" "$evidence/receipt"; then
    :
else
    build_rc=$?
    report_stage "build$(build_stage_suffix "$evidence")"
    exit "$build_rc"
fi
if python3 -I scripts/export-source.py --output "$evidence/source.tar.gz"; then
    :
else
    source_rc=$?
    report_stage "export-source"
    exit "$source_rc"
fi
if python3 -I scripts/release-notices.py \
    --cargo-about "$RUNNER_TEMP/release-tools/cargo-about" \
    --musl-archive "$RUNNER_TEMP/release-tools/musl-1.2.5.tar.gz" \
    --output "$evidence/notices"; then
    :
else
    notices_rc=$?
    report_stage "release-notices"
    exit "$notices_rc"
fi
if python3 -I scripts/package-release.py \
    --capture-mode "$mode" --receipt "$evidence/receipt" \
    --notices "$evidence/notices" --source "$evidence/source.tar.gz" \
    --output "$evidence/$public"; then
    :
else
    package_rc=$?
    report_stage "package-release"
    exit "$package_rc"
fi
