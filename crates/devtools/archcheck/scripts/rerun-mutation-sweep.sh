#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Rerun the mutation-sweep evidence for the rust-analyzer-backed
# resolution (lane v073-archcheck-ra): every mutant family mapped to
# the test selectors that kill it. Each group must pass; `set -e`
# stops at the first failure.
#
# Families (see the lane report for the full enumeration):
#   E  excerpt staging      -> lib excerpt::tests (helpers) + stage
#   V  moves collection     -> moves (+ stage for unreachable homes)
#   L  layers attribution   -> layers
#   A  api listing/render   -> api + ra_cases (globs, fragments)
#   T  inventory/origins    -> ra_cases + stage + api (end to end)
#   R  cfg construction     -> ra_cfg
#   contracts              -> corpus + radiff + sites + census
# Equivalent-by-construction mutants (alias placement, traversal
# orders, redundant display arms, invalid-code-only shapes) have no
# killing test by design; they are listed in the report, not here.
#
# Usage from anywhere (um790: wrap with muse/bin/p11-lock):
#   crates/devtools/archcheck/scripts/rerun-mutation-sweep.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
cd "$ROOT"
if [ -z "${TMPDIR:-}" ]; then
    export TMPDIR
    TMPDIR="$(mktemp -d)"
fi

run() {
    local label="$1"
    shift
    echo "=== sweep: $label ==="
    mise exec -- ./scripts/cargo.sh +1.99.1 test --locked \
        --manifest-path crates/devtools/archcheck/Cargo.toml "$@"
}

run "E helpers (excerpt units)" --lib excerpt::tests::
run "E staging (excerpt black box)" --test stage
run "V collection (moves)" --test moves
run "L attribution (layers)" --test layers
run "A listing (api)" --test api
run "A/T cases (ra_cases)" --test ra_cases
run "R configuration (ra_cfg)" --test ra_cfg
run "contracts (corpus)" --test corpus
run "contracts (radiff)" --test radiff
run "contracts (sites)" --test sites
run "contracts (census)" --test census
run "contracts (cargo self-host)" --test ra_cargo

echo "=== sweep: full suite (no interference) ==="
mise exec -- ./scripts/cargo.sh +1.99.1 test --locked \
    --manifest-path crates/devtools/archcheck/Cargo.toml --no-fail-fast \
    2>&1 | grep -E "test result|error|FAILED|failures:" ; test "${PIPESTATUS[0]}" -eq 0
echo "sweep evidence: all green"
