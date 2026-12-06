#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Caller inventory for the beside-built `records` module.
#
# Emits every site that names a mirrored old item (MIRRORS.toml), one
# `path:line:tag:item` row, sorted. `U` marks proven uses, `R` marks
# sites the probe refuses with a typed reason (`:<reason>`). The
# checked-in `callers.tsv` must equal this output byte for byte
# (`records::tests::caller_inventory_is_exact`, in the default
# suite). Regenerate on this host with the whole command wrapped:
# `muse/bin/p11-lock bash src/records/callers.sh --exclusions-out
# src/records/method_exclusions.tsv > src/records/callers.tsv`
# (the wrapper holds one local slot for the nested checks and
# keeps the facts environment). In CI, where no lock exists, run
# `src/records/callers.sh` directly with the same arguments.
# Review both diffs: a new caller joins the switch list, a lost
# one is a bug. The list is the wave 4B switch list.
#
# Method: `callers_probe.py` renames every mirrored item to a unique
# probe name, rewrites resolving imports, and asks rustc. Bare uses
# error where rustc resolved them; method calls attribute through
# rustc's own E0599 (type, method) pair, so foreign same-named
# methods never match. Rust source structure (declarations, impls,
# uses, modules, patterns, cfg regions, macro spans) comes from
# real `syn` parses (`records::parse_facts`), never text scans.
# Mentions in code rustc never checks (platform-off cfg, doctests,
# uninvoked macros, uncompiled files) refuse with typed reasons
# instead of guessing. Method rows on renamed scopes cannot
# cross-check (run A suppresses them) and ship as the typed
# exclusion list instead.
#
# Do not export $P11_LOCK for the inventory: prefixing the nested
# cargo commands would route the facts dump remotely and drop
# P11_FACTS_*. The host route is the whole-script wrapper above;
# without it the probe shells out directly (CI).
set -euo pipefail
export LC_ALL=C

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

LOCK_ARGS=()
if [ -n "${P11_LOCK:-}" ]; then
    LOCK_ARGS=(--p11-lock "$P11_LOCK")
fi

# Globals (--work, --keep-work) precede the subcommand; the rest
# (e.g. --dry-run, --exclusions-out) follows `inventory`.
GLOBALS=()
REST=()
while [ $# -gt 0 ]; do
    case "$1" in
        --work)
            GLOBALS=("${GLOBALS[@]}" "$1" "$2")
            shift 2
            ;;
        --keep-work)
            GLOBALS=("${GLOBALS[@]}" "$1")
            shift
            ;;
        *)
            REST=("${REST[@]}" "$1")
            shift
            ;;
    esac
done

# NOTE: the uniqueness key runs from field 3 to end of line. Rows
# carry an optional fifth field (`:<reason>`), so `-k4,4` would
# silently drop same-line rows that differ only by reason.
python3 -I src/records/callers_probe.py "${LOCK_ARGS[@]}" "${GLOBALS[@]}" inventory "${REST[@]}" | sort -u -t: -k1,1 -k2,2n -k3
