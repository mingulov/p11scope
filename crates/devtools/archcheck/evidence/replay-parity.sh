#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Real-tree api/layers parity evidence for the rust-analyzer resolver
# lane: rebuilds the OLD (lane-base) and NEW (current HEAD) binaries,
# checks out the real tree at the pinned SHA, runs timed api+layers on
# both, and verifies every difference belongs to an explained class.
#
# What this proves: the new resolver answers the real tree the way the
# report claims (api diffs exactly as listed, layers identical), and a
# fresh replay reproduces the committed expectations byte for byte
# (modulo the checkout prefix). Timings are recorded, not asserted
# (host-dependent); on a shared host the layers pair takes ~45 minutes,
# api ~10.
#
# Usage (um790: wrap the whole invocation with muse/bin/p11-lock):
#   evidence/replay-parity.sh [scratch-dir]                  # full replay
#   evidence/replay-parity.sh check [tree-dir]               # verify
#     committed expected/ without building (needs a realtree checkout
#     for source grounding; creates a temporary worktree if absent)
#
# Inputs (all from git, nothing ephemeral): the lane base SHA, the
# real-tree SHA, the asserted HEAD the expectations were recorded for,
# and evidence/inputs/realtree-layers.toml.
set -euo pipefail

OLD_SHA="a5ba8015a"
TREE_SHA="810cadbdb"
# The expectations under expected/ were recorded for this HEAD by a
# full replay. Update it (to the replayed HEAD) whenever expected/ is
# regenerated; check mode refuses anything else unless
# PARITY_IGNORE_HEAD=1.
EXPECTED_HEAD="32d06dfef12555ecd4f5c774ddc2c24350695e09"

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
EVIDENCE="$ROOT/crates/devtools/archcheck/evidence"

if [ "${1:-}" = check ]; then
    TREE="${2:-}"
    if [ -z "$TREE" ]; then
        TREE="$(mktemp -d "${TMPDIR:-/tmp}/archcheck-parity-tree-XXXXXX")"
        rmdir "$TREE"
        git -C "$ROOT" worktree add --detach "$TREE" "$TREE_SHA" >&2
        trap 'git -C "$ROOT" worktree remove --force "$TREE"' EXIT
    fi
    python3 -I "$EVIDENCE/check_parity.py" \
        --realtree "$TREE" \
        --old-api "$EVIDENCE/expected/old-api.json" \
        --new-api "$EVIDENCE/expected/new-api.json" \
        --old-layers "$EVIDENCE/expected/old-layers.json" \
        --new-layers "$EVIDENCE/expected/new-layers.json"
    exit $?
fi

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
    --realtree "$SCRATCH/tree" \
    --expected "$EVIDENCE/expected"
echo "== parity: timings (informational)"
grep -H -E "Maximum resident|Elapsed|User time" "$SCRATCH"/*.time
echo "parity evidence: all checks passed; outputs in $SCRATCH"
