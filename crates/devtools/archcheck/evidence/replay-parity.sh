#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Replay the real-tree api/layers parity evidence for the
# rust-analyzer resolver lane: rebuilds the OLD (lane-base) and NEW
# (current HEAD) binaries, checks out the real tree at the pinned
# SHA, runs timed api+layers on both, and verifies the committed
# expectations in evidence/expected/.
#
# What this proves: the new resolver answers the real tree the way
# the report claims (api diffs exactly as listed, layers identical).
# Timings are recorded, not asserted (host-dependent); on a shared
# host the layers pair takes ~45 minutes, api ~10.
#
# Usage (um790: wrap the whole invocation with muse/bin/p11-lock):
#   crates/devtools/archcheck/evidence/replay-parity.sh [scratch-dir]
#
# Inputs (all from git, nothing ephemeral): the lane base SHA, the
# real-tree SHA, and evidence/inputs/realtree-layers.toml.
set -euo pipefail

OLD_SHA="a5ba8015a"
TREE_SHA="810cadbdb"
EXPECTED_HEAD="f5efa7f979b9ff7cbdd419c22da3310367eca331"

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
EVIDENCE="$ROOT/crates/devtools/archcheck/evidence"
SCRATCH="${1:-$(mktemp -d "${TMPDIR:-/tmp}/archcheck-parity-XXXXXX")}"
mkdir -p "$SCRATCH"
export TMPDIR="$SCRATCH/tmp"
mkdir -p "$TMPDIR"

cd "$ROOT"
if [ "$(git rev-parse HEAD)" != "$EXPECTED_HEAD" ] && [ "${PARITY_IGNORE_HEAD:-0}" != "1" ]; then
    echo "replay-parity: HEAD $(git rev-parse --short HEAD) != expected ${EXPECTED_HEAD:0:9}" >&2
    echo "replay-parity: expectations were recorded for the lane tip; set PARITY_IGNORE_HEAD=1 to run anyway" >&2
    exit 2
fi
if [ -n "$(git status --porcelain -- crates/devtools/archcheck)" ] && [ "${PARITY_IGNORE_HEAD:-0}" != "1" ]; then
    echo "replay-parity: uncommitted tool changes; commit or set PARITY_IGNORE_HEAD=1" >&2
    exit 2
fi

echo "== parity: setting up $SCRATCH"
git worktree add --detach "$SCRATCH/old" "$OLD_SHA" >&2
git worktree add --detach "$SCRATCH/tree" "$TREE_SHA" >&2
cleanup_worktrees() {
    git worktree remove --force "$SCRATCH/old" 2>/dev/null || true
    git worktree remove --force "$SCRATCH/tree" 2>/dev/null || true
}
trap cleanup_worktrees EXIT

echo "== parity: building old binary"
(cd "$SCRATCH/old" && mise exec -- ./scripts/cargo.sh +1.99.1 build --locked --manifest-path crates/devtools/archcheck/Cargo.toml --bin archcheck) >&2
OLD_BIN="$SCRATCH/old/crates/devtools/archcheck/target/debug/archcheck"
echo "== parity: building new binary"
(mise exec -- ./scripts/cargo.sh +1.99.1 build --locked --manifest-path crates/devtools/archcheck/Cargo.toml --bin archcheck) >&2
NEW_BIN="$ROOT/crates/devtools/archcheck/target/debug/archcheck"

run_timed() {
    local bin="$1" sub="$2" out="$3" timefile="$4"
    shift 4
    /usr/bin/time -v "$bin" "$sub" "$@" --json >"$out" 2>"$timefile"
}

echo "== parity: api old-vs-new (several minutes)"
run_timed "$OLD_BIN" api "$SCRATCH/old-api.json" "$SCRATCH/old-api.time" --crate "$SCRATCH/tree"
run_timed "$NEW_BIN" api "$SCRATCH/new-api.json" "$SCRATCH/new-api.time" --crate "$SCRATCH/tree"
echo "== parity: layers old-vs-new (tens of minutes)"
run_timed "$OLD_BIN" layers "$SCRATCH/old-layers.json" "$SCRATCH/old-layers.time" --src "$SCRATCH/tree/src" --table "$EVIDENCE/inputs/realtree-layers.toml"
run_timed "$NEW_BIN" layers "$SCRATCH/new-layers.json" "$SCRATCH/new-layers.time" --src "$SCRATCH/tree/src" --table "$EVIDENCE/inputs/realtree-layers.toml"

echo "== parity: verifying"
python3 -I "$EVIDENCE/check_parity.py" \
    --old-api "$SCRATCH/old-api.json" \
    --new-api "$SCRATCH/new-api.json" \
    --old-layers "$SCRATCH/old-layers.json" \
    --new-layers "$SCRATCH/new-layers.json" \
    --expected "$EVIDENCE/expected" \
    --canon "$EVIDENCE/canon_sig.py" \
    --tree-root "$SCRATCH/tree"
echo "== parity: timings (informational)"
grep -H -E "Maximum resident|Elapsed|User time" "$SCRATCH"/*.time
echo "parity evidence: all checks passed; outputs in $SCRATCH"
