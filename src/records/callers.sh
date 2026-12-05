#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Caller inventory for the beside-built `records` module.
#
# Emits every site that names a mirrored old item (MIRRORS.toml), one
# `path:line:tag:item` row, sorted. `U` marks proven uses, `R` marks
# sites the probe refuses with a typed reason (`reason=...`). The
# checked-in `callers.tsv` must equal this output byte for byte
# (`records::tests::caller_inventory_is_exact`, ignored in the
# default suite). Regenerate with
# `src/records/callers.sh > src/records/callers.tsv` and review the
# diff: a new caller joins the switch list, a lost one is a bug.
# The list is the wave 4B switch list.
#
# Method: `callers_probe.py` renames every mirrored item to a unique
# probe name, rewrites resolving imports, and asks rustc. Bare uses
# error where rustc resolved them; method calls attribute through
# rustc's own E0599 (type, method) pair, so foreign same-named
# methods never match. Mentions in code rustc never checks
# (platform-off cfg, doctests, uninvoked macros, uncompiled files)
# refuse with typed reasons instead of guessing.
#
# Cargo runs through the build-queue lock when $P11_LOCK names it
# (local lanes); without it the probe shells out directly (CI).
set -euo pipefail
export LC_ALL=C

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

LOCK_ARGS=()
if [ -n "${P11_LOCK:-}" ]; then
    LOCK_ARGS=(--p11-lock "$P11_LOCK")
fi

# NOTE: the uniqueness key runs from field 3 to end of line. Rows
# carry an optional fifth field (`reason=...`), so `-k4,4` would
# silently drop same-line rows that differ only by reason.
python3 -I src/records/callers_probe.py "${LOCK_ARGS[@]}" inventory | sort -u -t: -k1,1 -k2,2n -k3
