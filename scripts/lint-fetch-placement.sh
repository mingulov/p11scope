#!/bin/sh -eu
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Placement-lint entry point: fail if any network fetch in the release
# path runs outside retry_fetch. Ensures the pinned shfmt (building it
# once into a cache with the ambient Go toolchain), then runs the AST
# checker. Extra arguments pass through to the checker (--file/--job).
set -eu
cd "$(dirname "$0")/.."

SHFMT_VERSION=$(python3 -I scripts/lint_fetch_placement.py --print-shfmt-version)
cache_base=${XDG_CACHE_HOME:-${HOME:+$HOME/.cache}}
[ -n "$cache_base" ] || cache_base=${TMPDIR:-/tmp}/p11scope-lint-cache
SHFMT_BIN=${SHFMT_BIN:-$cache_base/shfmt-$SHFMT_VERSION/shfmt}
if [ ! -x "$SHFMT_BIN" ] || [ "$("$SHFMT_BIN" --version)" != "$SHFMT_VERSION" ]; then
    command -v go >/dev/null 2>&1 || {
        echo "lint-fetch-placement.sh: go is required to build shfmt $SHFMT_VERSION" >&2
        exit 1
    }
    mkdir -p "${SHFMT_BIN%/*}"
    GOBIN=${SHFMT_BIN%/*} go install "mvdan.cc/sh/v3/cmd/shfmt@$SHFMT_VERSION"
fi
exec python3 -I scripts/lint_fetch_placement.py --shfmt "$SHFMT_BIN" "$@"
