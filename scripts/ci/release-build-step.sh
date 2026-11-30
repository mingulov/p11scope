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
set -euo pipefail

[ "${RUN_PRIVATE_ACTIVE:-}" = "1" ] || {
    echo "release-build-step.sh: run only via scripts/ci/run-private.sh" >&2
    exit 2
}
[ "$#" -eq 3 ] || {
    echo "usage: release-build-step.sh EVIDENCE_DIR CAPTURE_MODE PUBLIC_SUBDIR" >&2
    exit 2
}

umask 022
evidence=$1
mode=$2
public=$3
mkdir -m 700 "$evidence"
TMPDIR="$evidence" scripts/build-release.sh \
  --capture-mode "$mode" --jobs "$BUILD_JOBS" "$evidence/receipt"
python3 -I scripts/export-source.py --output "$evidence/source.tar.gz"
python3 -I scripts/release-notices.py \
  --cargo-about "$RUNNER_TEMP/release-tools/cargo-about" \
  --musl-archive "$RUNNER_TEMP/release-tools/musl-1.2.5.tar.gz" \
  --output "$evidence/notices"
python3 -I scripts/package-release.py \
  --capture-mode "$mode" --receipt "$evidence/receipt" \
  --notices "$evidence/notices" --source "$evidence/source.tar.gz" \
  --output "$evidence/$public"
