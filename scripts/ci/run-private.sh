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
# cannot attribute the failure to the canary stage.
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

rc=0
RUN_PRIVATE_ACTIVE=1 "$@" >"$log" 2>&1 || rc=$?
if [ -n "$canary" ]; then
    python3 -I "$emit" emit --canary "$rc" "$summary_path" \
        || echo "run-private.sh: summary emitter failed" >&2
else
    python3 -I "$emit" emit "$rc" "$summary_path" \
        || echo "run-private.sh: summary emitter failed" >&2
fi
exit "$rc"
