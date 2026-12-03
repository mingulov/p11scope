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
mkdir -m 700 "$evidence"
# Plain if/else (never `if !`): the else branch observes the stage's
# own exit code, while a negated condition would report zero.
if TMPDIR="$evidence" scripts/build-release.sh \
    --capture-mode "$mode" --jobs "$BUILD_JOBS" "$evidence/receipt"; then
    :
else
    build_rc=$?
    report_stage "$(build_stage_token "$evidence")"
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
