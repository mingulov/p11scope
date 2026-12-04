#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# ONE bounded-retry helper for every network fetch in the release path.
#
# usage: . scripts/fetch-retry.sh (from the repo root; containers use
# /src/scripts/fetch-retry.sh), then per fetch:
#   retry_fetch STAGE ATTEMPTS SLEEP_SECS TIMEOUT_SECS -- CMD [ARGS...]
#
# STAGE names the fetch for the typed refusal (lowercase letters,
# digits and :._- only). ATTEMPTS is at least 1. SLEEP_SECS waits
# between attempts. TIMEOUT_SECS bounds each attempt, 0 disables the
# per-attempt timeout when an outer bound already covers it (the musl
# apk fetch runs under the container timeout). CMD is the fetch
# command itself; SLEEP/TIMEOUT/ATTEMPTS are whole seconds.
#
# Policy rule: commands without a competent native retry (docker
# pull, apk) take outer attempts (3/30s); commands with one (apt-get
# with Acquire::Retries, curl with --retry/--max-time/--retry-max-time)
# take attempts=1, and the function only adds the total timeout
# backstop plus the typed refusal. Nothing here weakens a native
# mechanism; the function only adds bounds and attribution.
#
# Behaviour: run CMD (under `timeout -s TERM -k 30` unless TIMEOUT
# is 0, which disables the per-attempt bound when an outer bound
# already covers the call); success is silent with status 0. A
# failed attempt prints a retry note, sleeps unless it was the last
# attempt, and retries. Exhaustion prints one typed refusal line
# naming the stage and returns the last exit status: a per-attempt
# timeout surfaces as 124 on coreutils or 143 on busybox (both mean
# SIGTERM ended the attempt), anything else is the tool's own code.
# Usage errors print usage and return 2. This file defines
# retry_fetch and nothing else, touches no caller state except the
# retry_fetch_* prefix (reserved), changes no shell options, and
# never exits (callers run under set -e; a nonzero return fails them
# loudly, which is the point).
command -v timeout >/dev/null 2>&1 || {
    echo "fetch-retry.sh: timeout(1) missing from PATH" >&2
    return 1
}

retry_fetch() {
    if [ "$#" -lt 6 ] || [ "$5" != "--" ]; then
        echo "retry_fetch usage error: want retry_fetch STAGE ATTEMPTS SLEEP TIMEOUT -- CMD... (got $# words)" >&2
        return 2
    fi
    retry_fetch_stage=$1
    retry_fetch_attempts=$2
    retry_fetch_sleep=$3
    retry_fetch_timeout=$4
    case $retry_fetch_stage in
        '' | *[!a-zA-Z0-9:._-]*)
            echo "retry_fetch usage error: bad STAGE (want [a-zA-Z0-9:._-]+)" >&2
            return 2
            ;;
    esac
    case $retry_fetch_attempts in
        '' | *[!0-9]*)
            echo "retry_fetch usage error: bad ATTEMPTS (want whole seconds >= 1)" >&2
            return 2
            ;;
    esac
    case $retry_fetch_sleep in
        '' | *[!0-9]*)
            echo "retry_fetch usage error: bad SLEEP (want whole seconds >= 0)" >&2
            return 2
            ;;
    esac
    case $retry_fetch_timeout in
        '' | *[!0-9]*)
            echo "retry_fetch usage error: bad TIMEOUT (want whole seconds >= 0)" >&2
            return 2
            ;;
    esac
    if [ "$retry_fetch_attempts" -lt 1 ] || [ "$retry_fetch_attempts" -gt 16 ]; then
        echo "retry_fetch usage error: ATTEMPTS out of range 1..16" >&2
        return 2
    fi
    if [ "$retry_fetch_sleep" -gt 600 ]; then
        echo "retry_fetch usage error: SLEEP out of range 0..600" >&2
        return 2
    fi
    if [ "$retry_fetch_timeout" -gt 5400 ]; then
        echo "retry_fetch usage error: TIMEOUT out of range 0..5400" >&2
        return 2
    fi
    shift 5
    retry_fetch_attempt=1
    retry_fetch_rc=1
    while [ "$retry_fetch_attempt" -le "$retry_fetch_attempts" ]; do
        if [ "$retry_fetch_timeout" -eq 0 ]; then
            if "$@"; then
                return 0
            else
                retry_fetch_rc=$?
            fi
        else
            if timeout -s TERM -k 30 "$retry_fetch_timeout" "$@"; then
                return 0
            else
                retry_fetch_rc=$?
            fi
        fi
        if [ "$retry_fetch_attempt" -lt "$retry_fetch_attempts" ]; then
            printf 'fetch retry: stage %s attempt %s of %s failed (exit %s); sleeping %s\n' \
                "$retry_fetch_stage" "$retry_fetch_attempt" "$retry_fetch_attempts" \
                "$retry_fetch_rc" "$retry_fetch_sleep" >&2
            sleep "$retry_fetch_sleep"
        fi
        retry_fetch_attempt=$((retry_fetch_attempt + 1))
    done
    printf 'fetch refused: stage %s (%s attempts, last exit %s)\n' \
        "$retry_fetch_stage" "$retry_fetch_attempts" "$retry_fetch_rc" >&2
    return "$retry_fetch_rc"
}
