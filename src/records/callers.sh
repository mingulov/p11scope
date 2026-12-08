#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Caller inventory for the beside-built `records` module.
#
# Stdout is the pinned artifact: `item:count` per mirrored old
# item (`MIRRORS.toml`), sorted, one row per item. `count` is the
# number of compiled use sites (union over the valid feature
# configs). Counts survive code moves (a move deletes here and
# adds there, net zero); a lost caller drops its item's count and
# a new caller raises it. The checked-in `caller_counts.tsv`
# must equal this output byte for byte
# (`records::tests::caller_counts_are_exact`, run by the
# records-inventory CI cell). Regenerate on this host with the
# whole command wrapped:
# `muse/bin/p11-lock bash src/records/callers.sh --sites-out
# /tmp/sites.tsv > src/records/caller_counts.tsv`
# (the wrapper holds one local slot for the nested checks). In
# CI, where no lock exists, run `src/records/callers.sh`
# directly with the same arguments. `--sites-out` writes the
# live `path:line:U:item` site list for the switch; it is
# generated on demand, never pinned. Review the counts diff: a
# new caller joins the switch list, a lost one is a bug.
#
# Method: `deprecated_probe.py` inserts a same-line
# `#[deprecated]` above each mirrored declaration in one
# hardlinked scratch tree (nothing is renamed, so every target
# compiles) and collects rustc's own `deprecated` diagnostics
# over the valid feature configs. Uses attribute by
# resolution: aliases, globs, methods, variants, const
# patterns and macro arguments resolve precisely, while
# shadowed locals and foreign same-named items stay silent.
# Field accesses and the items' own declaration/impl spans
# are not callers and are excluded.
set -euo pipefail
export LC_ALL=C

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

# Globals (--work, --keep-work) precede the subcommand; the
# rest (e.g. --sites-out, --only) follows `inventory`. --only
# is a debugging selector (one config): it must never write
# --sites-out (a partial union is not the site list).
GLOBALS=()
REST=()
ONLY=0
WANT_SITES=0
while [ $# -gt 0 ]; do
    case "$1" in
        --work)
            GLOBALS=("${GLOBALS[@]}" "$1" "$2")
            shift 2
            ;;
        --only)
            REST=("${REST[@]}" "$1" "$2")
            ONLY=1
            shift 2
            ;;
        --keep-work)
            GLOBALS=("${GLOBALS[@]}" "$1")
            shift
            ;;
        --sites-out)
            REST=("${REST[@]}" "$1" "$2")
            WANT_SITES=1
            shift 2
            ;;
        *)
            REST=("${REST[@]}" "$1")
            shift
            ;;
    esac
done
if [ "$ONLY" -eq 1 ] && [ "$WANT_SITES" -eq 1 ]; then
    echo "callers.sh: --only must not write --sites-out" >&2
    exit 2
fi

python3 -I src/records/deprecated_probe.py "${GLOBALS[@]}" inventory "${REST[@]}"
