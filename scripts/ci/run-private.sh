#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Privacy boundary for canary-lane CI steps.
#
# usage: run-private.sh [--canary] SUMMARY_PATH -- COMMAND [ARGS...]
#
# The command's stdout and stderr go to a runner-local private log that is
# never uploaded (a fresh mktemp file under the runner temp dir, outside
# every upload path). Only the constant summary from _canary_emit is
# printed and written to SUMMARY_PATH (the uploaded file). Exits with the
# command's exit code, so CI still fails the step; a summary failure can
# never mask it.
#
# The failure constant follows the step kind: --canary keeps the
# canary-hits line for a wrapped canary checker, while the default
# reports only that the step failed with its output withheld. A mixed
# step (a release build that runs the canary gate among other stages)
# must not claim --canary: the wrapper sees only the exit code and
# cannot attribute the failure to the canary stage. Instead the
# wrapper exports RUN_PRIVATE_STAGE_FILE (a sibling of the private
# log, likewise never uploaded): a wrapped step may write one
# allowlisted failure-class token there, which the emitter validates
# and names in the summary. Anything else in that file still renders
# the plain withheld-output line.
#
# The wrapper owns the summary parent: it is created best-effort
# after the command exits, so emission never depends on a
# child-created directory (a pre-receipt refusal still lands its
# typed line). Parent creation can neither fail the step nor change
# the command's exit code.
set -eu

usage() {
    echo "usage: run-private.sh [--canary] SUMMARY_PATH -- COMMAND [ARGS...]" >&2
    exit 2
}

canary=""
if [ "${1:-}" = "--canary" ]; then
    canary="--canary"
    shift
fi

[ "$#" -ge 3 ] || usage
summary_path=$1
[ "${2:-}" = "--" ] || usage
shift 2
[ "$#" -ge 1 ] || usage

here=$(dirname "$0")
emit="$here/../_canary_emit.py"
logdir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/run-private"
mkdir -p "$logdir"
log=$(mktemp "$logdir/step-XXXXXX.log")
stage_file="$log.stage"

rc=0
RUN_PRIVATE_ACTIVE=1 RUN_PRIVATE_STAGE_FILE="$stage_file" "$@" >"$log" 2>&1 || rc=$?
summary_dir=$(dirname "$summary_path")
mkdir -p "$summary_dir" 2>/dev/null || true
if [ -n "$canary" ]; then
    python3 -I "$emit" emit --canary --stage-file "$stage_file" "$rc" "$summary_path" \
        || echo "run-private.sh: summary emitter failed" >&2
else
    python3 -I "$emit" emit --stage-file "$stage_file" "$rc" "$summary_path" \
        || echo "run-private.sh: summary emitter failed" >&2
fi
exit "$rc"
