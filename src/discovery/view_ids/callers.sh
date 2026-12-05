#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Caller inventory for the beside-built `view_ids` module.
#
# Emits every site that names a mirrored old method (MIRRORS.toml) or
# one of the four moved fields, one `path:line:tag:item` row, sorted.
# `D` marks declarations, `U` marks uses. A site is a (line, item)
# pair: two different items on one line yield two rows, while repeats
# of one item on its line share their single row. The checked-in
# `callers.tsv` must equal this output byte for byte
# (`view_ids::tests::caller_inventory_is_exact`); regenerate with
# `src/discovery/view_ids/callers.sh > src/discovery/view_ids/callers.tsv`
# and review the diff. The list is the component-switch list.
#
# Method: method pairs come from MIRRORS.toml in row order; the four
# field names are fixed below (fields take no mirror rows: the
# extractor addresses items, not fields). Methods match their `.name(`
# calls globally (no other type defines these names), their qualified
# `Engine::name` uses, and every bare-word mention (comments, doc
# references and string literals included); fields match by word.
# `src/discovery/view_ids.rs` is excluded: the new module is the
# replacement, not a switch caller. Nothing else is excluded — in
# particular `src/discovery/view_ids/differential.rs` is a live test
# caller of the old methods and fields, and its rows are in the list.
# Never re-add a directory-wide exclusion here: it would silently drop
# future test callers of the old owner.
#
# Recall bias (documented, review at switch): doc-comment and string
# mentions count as uses (for example the plan-text guard that names
# `allocate_view_id` in `engine_tests.rs`); a `name:` line counts as a
# field declaration (the struct declaration and the one constructor
# literal are the only shapes these four names take).
set -euo pipefail
export LC_ALL=C

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

MIRRORS="src/discovery/view_ids/MIRRORS.toml"
VIEW_IDS="src/discovery/view_ids.rs"
PATTERNS="*.rs"

OLD_FILE="src/discovery/engine.rs"
FIELDS="next_view_id retired_view_ids held_view_ids named_view_ids"

# (old_file, item) pairs in MIRRORS.toml order.
pairs=$(awk '
/^old_file = "/ { file=$0; sub(/^old_file = "/, "", file); sub(/".*$/, "", file) }
/^item = "/ { item=$0; sub(/^item = "/, "", item); sub(/".*$/, "", item); print file "|" item }
' "$MIRRORS")

# Fail closed when a mirror row yields no pair (bad spacing, quotes,
# or key order): a silently skipped item would never be scanned, and
# the regenerated list would share the blind spot with a green gate.
expected_pairs=$(grep -c '^\[\[mirrors' "$MIRRORS" || true)
actual_pairs=$(printf '%s\n' "$pairs" | awk -F'|' 'NF==2 {n++} END {print n+0}')
if [[ "$expected_pairs" -le 0 ]]; then
    echo "callers.sh: MIRRORS.toml has no [[mirrors]] rows" >&2
    exit 1
fi
if [[ "$actual_pairs" != "$expected_pairs" ]]; then
    echo "callers.sh: MIRRORS.toml has $expected_pairs rows but yielded $actual_pairs pairs" >&2
    exit 1
fi

tag_declared_or_used() {
    # $1 = identifier, $2 = matched line text. Prints D when the line
    # declares the item (a `fn`/`enum`/`struct` keyword shape, or a
    # `name:` field shape), U otherwise.
    local ident="$1" text="$2"
    if [[ "$text" =~ ^[[:space:]]*(pub([[:space:]]*\([^\)]*\))?[[:space:]]+)?(fn|enum|struct|const|static|type|trait|mod)[[:space:]]+"$ident"([^a-zA-Z0-9_]|$) ]]; then
        printf 'D'
    elif [[ "$text" =~ ^[[:space:]]+"$ident"[[:space:]]*: ]]; then
        printf 'D'
    else
        printf 'U'
    fi
}

emit_matches() {
    # $1 = item path, $2 = tag-for-all (may be empty for auto-tag),
    # rest = git grep args producing `path:line:text` (with -n).
    local item="$1" force_tag="$2"
    shift 2
    local ident="${item##*::}"
    git grep -n "$@" 2>/dev/null | while IFS= read -r hit; do
        local path="${hit%%:*}"
        local rest="${hit#*:}"
        local line="${rest%%:*}"
        local text="${rest#*:}"
        local tag="$force_tag"
        if [[ -z "$tag" ]]; then
            tag=$(tag_declared_or_used "$ident" "$text")
        fi
        printf '%s:%s:%s:%s\n' "$path" "$line" "$tag" "$item"
    done
}

out=$(mktemp)
trap 'rm -f "$out"' EXIT

while IFS='|' read -r old_file item; do
    if [[ -z "$old_file" || -z "$item" ]]; then
        echo "callers.sh: malformed pair '$old_file|$item' (item listed before its file?)" >&2
        exit 1
    fi
    name="${item##*::}"
    # Qualified uses, anywhere.
    emit_matches "$item" "U" -F -- "$item" -- "$PATTERNS" ":!$VIEW_IDS" >>"$out" || true
    # Method calls, anywhere (no other type defines these names).
    emit_matches "$item" "U" -E -- "\\.${name}\\(" -- "$PATTERNS" ":!$VIEW_IDS" >>"$out" || true
    # Bare-word mentions (comments, doc references, string literals).
    emit_matches "$item" "" -w -- "$name" -- "$PATTERNS" ":!$VIEW_IDS" >>"$out" || true
    # Declarations in the old file.
    emit_matches "$item" "D" -E -- "fn ${name}\\(" -- "$old_file" >>"$out" || true
done <<<"$pairs"

for field in $FIELDS; do
    # Bare-word hits; `name:` lines tag as declarations.
    emit_matches "Engine::${field}" "" -w -- "$field" -- "$PATTERNS" ":!$VIEW_IDS" >>"$out" || true
    # The struct declaration line, in case the word sweep missed it.
    emit_matches "Engine::${field}" "D" -E -- "^[[:space:]]+${field}:" -- "$OLD_FILE" >>"$out" || true
done

# Uniqueness covers the full row: path, numeric line, tag, and the
# complete item path through end-of-line. The item itself contains a
# colon (`Engine::<name>`), so `-k4,4` would end the key at `Engine`
# and drop distinct items that share a line; `-k4` keeps them.
sort -u -t: -k1,1 -k2,2n -k3,3 -k4 "$out"
