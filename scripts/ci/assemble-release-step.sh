#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Assemble public release assets from receipts (extracted from the
# release-preview job). Runs only under scripts/ci/run-private.sh: it
# reads release receipts, so its stdio must stay inside the wrapper.
[ "${RUN_PRIVATE_ACTIVE:-}" = "1" ] || {
    echo "assemble-release-step.sh: run only via scripts/ci/run-private.sh" >&2
    exit 2
}
set -euo pipefail
source_archive="$RUNNER_TEMP/release-evidence/source.tar.gz"
python3 -I scripts/export-source.py \
  --output "$source_archive"
python3 -I scripts/release-notices.py \
  --cargo-about "$RUNNER_TEMP/release-tools/cargo-about" \
  --musl-archive "$RUNNER_TEMP/release-tools/musl-1.2.5.tar.gz" \
  --output "$RUNNER_TEMP/release-evidence/notices"
python3 -I scripts/package-release.py \
  --receipt "$RUNNER_TEMP/release-evidence/receipt" \
  --notices "$RUNNER_TEMP/release-evidence/notices" \
  --source "$source_archive" \
  --output "$RUNNER_TEMP/release-evidence/public"
python3 -I scripts/package-release.py \
  --capture-mode p0 \
  --receipt "$RUNNER_TEMP/release-evidence/receipt-p0" \
  --notices "$RUNNER_TEMP/release-evidence/notices" \
  --source "$source_archive" \
  --output "$RUNNER_TEMP/release-evidence/public-p0"
