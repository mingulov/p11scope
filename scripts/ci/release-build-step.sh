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
# the stage's own code. The build stage carries the receipt stage
# record the driver maintains; every other stage names itself. The
# reader below consumes only that record -- never log text -- and
# every report path is best effort: reporting can neither fail the
# step nor mask the stage exit code.
#
# Each stage also runs under its own coreutils timeout so a hung
# stage ends as a typed refusal instead of a silent job timeout.
# Budgets in whole seconds: build 3600, export-source 600,
# release-notices 900, package-release 900. The build budget is twice
# the step-14 green total of the reference run (29m43s in
# upgrade-cells 47240780467, almost all of it the build); per-stage
# green durations are unmeasurable because the wrapper withholds step
# output by design, so the auxiliary budgets are hang-caps with
# order-of-magnitude headroom over healthy cost rather than fitted
# margins. The typed refusal only lands if the worst case still fits
# the job, so the sum is the guarantee (asserted per package job by
# tests/python/test_release_timeout_budget.py): stages 6000s, worst
# single kill-after 120s (stages exit the step at the first failure,
# so only one TERM-to-KILL grace can trigger per run), stage
# reporting 60s, healthy setup 1200s (green setup measured 110s and
# 165s; every setup step carries its own loud hang cap, so this only
# covers setup that succeeds), failure-path upload 300s: 7680s
# accounted, 1320s margin below the 150-minute job cap. A timeout
# exits 124 (coreutils convention) with the usual staged line: for
# the build the receipt stage record names the furthest reached
# inner stage, which is the last non-private progress marker. TERM
# lets the receipt finalizer publish terminal status; SIGKILL 120s
# later ends true wedges.
# P11SCOPE_RELEASE_STEP_TIMEOUT_{BUILD,EXPORT,NOTICES,PACKAGE}
# override one budget (whole seconds 1..5400); unset, empty or
# malformed values fail closed to the default above.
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

# The typed stage record is valid iff its bytes are exactly one
# allowlisted token plus a newline: membership selects the token and
# a re-render byte-compare rejects framing variants (missing or
# extra newlines). Anything else -- missing, unreadable, symlink,
# directory, garbage, partial, multi-line -- fails closed to the
# typed unknown. The receipt logs are never consulted.
build_stage_token() {
    build_record=$1/receipt/stage
    build_token=
    if [ -f "$build_record" ] && [ ! -L "$build_record" ]; then
        build_token=$(cat "$build_record" 2>/dev/null) || build_token=
    fi
    case "$build_token" in
        build:preflight|build:privacy-gate|build:attach-e2e|build:static-build|build:discover|build:helper-smoke|build:static-smoke|build:hostile-smoke|build:dist|build:finalize)
            if printf '%s\n' "$build_token" | cmp -s - "$build_record" 2>/dev/null; then
                printf '%s' "$build_token"
            else
                printf 'build:unknown'
            fi ;;
        *) printf 'build:unknown' ;;
    esac
}

umask 022
evidence=$1
mode=$2
public=$3

# One stage budget in whole seconds: name, inherited value, default.
# Digits only (no suffixes, no signs, no whitespace, so no shell
# metacharacter can smuggle through the quoted timeout argument),
# within 1..5400. Anything else fails closed to the default with a
# private-log note; the note never reaches the uploaded summary.
release_step_timeout() {
    [ "$#" -eq 3 ] || return 1
    if case $2 in ''|*[!0-9]*) false ;; *) true ;; esac \
        && [ "$2" -ge 1 ] && [ "$2" -le 5400 ]; then
        printf '%s' "$2"
    else
        echo "release-build-step.sh: invalid $1 ($2), using default $3" >&2
        printf '%s' "$3"
    fi
}

mkdir -m 700 "$evidence"
BUILD_TIMEOUT=$(release_step_timeout P11SCOPE_RELEASE_STEP_TIMEOUT_BUILD \
    "${P11SCOPE_RELEASE_STEP_TIMEOUT_BUILD-}" 3600) || exit 2
SOURCE_TIMEOUT=$(release_step_timeout P11SCOPE_RELEASE_STEP_TIMEOUT_EXPORT \
    "${P11SCOPE_RELEASE_STEP_TIMEOUT_EXPORT-}" 600) || exit 2
NOTICES_TIMEOUT=$(release_step_timeout P11SCOPE_RELEASE_STEP_TIMEOUT_NOTICES \
    "${P11SCOPE_RELEASE_STEP_TIMEOUT_NOTICES-}" 900) || exit 2
PACKAGE_TIMEOUT=$(release_step_timeout P11SCOPE_RELEASE_STEP_TIMEOUT_PACKAGE \
    "${P11SCOPE_RELEASE_STEP_TIMEOUT_PACKAGE-}" 900) || exit 2
# Plain if/else (never `if !`): the else branch observes the stage's
# own exit code, while a negated condition would report zero. Each
# stage runs under timeout: 124 means the budget expired, and the
# stage token plus that code is the typed refusal.
if TMPDIR="$evidence" timeout --signal=TERM --kill-after=120s \
    "$BUILD_TIMEOUT" scripts/build-release.sh \
    --capture-mode "$mode" --jobs "$BUILD_JOBS" "$evidence/receipt"; then
    :
else
    build_rc=$?
    report_stage "$(build_stage_token "$evidence")"
    exit "$build_rc"
fi
if timeout --signal=TERM --kill-after=120s "$SOURCE_TIMEOUT" \
    python3 -I scripts/export-source.py \
    --output "$evidence/source.tar.gz"; then
    :
else
    source_rc=$?
    report_stage "export-source"
    exit "$source_rc"
fi
if timeout --signal=TERM --kill-after=120s "$NOTICES_TIMEOUT" \
    python3 -I scripts/release-notices.py \
    --cargo-about "$RUNNER_TEMP/release-tools/cargo-about" \
    --musl-archive "$RUNNER_TEMP/release-tools/musl-1.2.5.tar.gz" \
    --output "$evidence/notices"; then
    :
else
    notices_rc=$?
    report_stage "release-notices"
    exit "$notices_rc"
fi
if timeout --signal=TERM --kill-after=120s "$PACKAGE_TIMEOUT" \
    python3 -I scripts/package-release.py \
    --capture-mode "$mode" --receipt "$evidence/receipt" \
    --notices "$evidence/notices" --source "$evidence/source.tar.gz" \
    --output "$evidence/$public"; then
    :
else
    package_rc=$?
    report_stage "package-release"
    exit "$package_rc"
fi
