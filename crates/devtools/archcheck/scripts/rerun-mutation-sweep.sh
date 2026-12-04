#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Real mutation sweep over the rust-analyzer-backed resolution
# (lane v073-archcheck-ra): every mutant in
# scripts/mutation-sweep/mutants.py is applied to a pristine tree,
# the affected selector alone is run, the file is restored byte for
# byte, and the tree is validated clean. Reports killed/total with a
# per-mutant log; exits nonzero unless every mutant is KILLED.
#
# Families (one mutant per live decision; see notes.md for the
# representative policy and the dead/equivalent/out-of-class lists):
#   T  ra_tree resolution         G  ra_cfg inclusion
#   A  api listing                B  api glob/visibility
#   P  api positioning            D  api identity
#   Q  api refusal remap          X  excerpt staging
#   Y  layers attribution         Z  typed refusals
#   V  moves collection
#
# Usage from anywhere (um790: wrap with muse/bin/p11-lock):
#   crates/devtools/archcheck/scripts/rerun-mutation-sweep.sh [--all]
#   crates/devtools/archcheck/scripts/rerun-mutation-sweep.sh --mutant T22
#   crates/devtools/archcheck/scripts/rerun-mutation-sweep.sh --family B
#   crates/devtools/archcheck/scripts/rerun-mutation-sweep.sh --validate-only
#   crates/devtools/archcheck/scripts/rerun-mutation-sweep.sh --table
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
exec python3 -I "$ROOT/crates/devtools/archcheck/scripts/mutation-sweep/sweep.py" "$@"
