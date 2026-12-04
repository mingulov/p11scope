#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Caller inventory for the beside-built `records` module.
#
# Emits every site that names a mirrored old item (MIRRORS.toml), one
# `path:line:tag:item` row, sorted. `D` marks declarations, `U` marks
# uses. The checked-in `callers.tsv` must equal this output byte for
# byte (`records::tests::caller_inventory_is_exact`); regenerate with
# `src/records/callers.sh > src/records/callers.tsv` and review the
# diff. The list is the wave 4B switch list.
#
# Method: bare items match by word (`-w`) over tracked Rust files;
# `Scope::name` methods match their qualified uses globally, their
# `.name(` calls in files that name the scope, and their `fn name(`
# declarations in the old file. `src/records/` is excluded: the new
# module is the replacement, not a switch caller.
#
# Recall bias (documented, review at switch): doc-comment mentions
# count as uses; `Skipped` also matches `DecodeVerdict::Skipped` arms;
# `.code(`/`.text(`/`.state(`/`.detail(` in scope files can be another
# type's method (for example `ExitStatus::code`, `UnboundReason::code`);
# same-named `fn` items in the old file share the `D` tag (for example
# a test helper `fn code`).
# A `.name(` call in a file that never names the scope would be
# missed; Rust call sites on a `pub(crate)` type name it in practice
# (import, constructor, annotation or match).
set -euo pipefail
export LC_ALL=C

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

MIRRORS="src/records/MIRRORS.toml"
PATTERNS="*.rs"

# (old_file, item) pairs in MIRRORS.toml order.
pairs=$(awk '
/^old_file = "/ { file=$0; sub(/^old_file = "/, "", file); sub(/".*$/, "", file) }
/^item = "/ { item=$0; sub(/^item = "/, "", item); sub(/".*$/, "", item); print file "|" item }
' "$MIRRORS")

tag_declared_or_used() {
    # $1 = identifier, $2 = matched line text. Prints D when the line
    # declares the item, U otherwise.
    local ident="$1" text="$2"
    if [[ "$text" =~ ^[[:space:]]*(pub([[:space:]]*\([^\)]*\))?[[:space:]]+)?(fn|enum|struct|const|static|type|trait|mod)[[:space:]]+"$ident"([^a-zA-Z0-9_]|$) ]]; then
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
    [[ -n "$old_file" && -n "$item" ]] || continue
    if [[ "$item" == *"::"* ]]; then
        scope="${item%%::*}"
        name="${item##*::}"
        # Qualified uses, anywhere.
        emit_matches "$item" "U" -F -- "$item" -- "$PATTERNS" ':!src/records/*' >>"$out" || true
        # Method calls in files that name the scope.
        mapfile -t scope_files < <(git grep -l -w -- "$scope" -- "$PATTERNS" ':!src/records/*' 2>/dev/null || true)
        if ((${#scope_files[@]} > 0)); then
            emit_matches "$item" "U" -E -- "\\.${name}\\(" -- "${scope_files[@]}" >>"$out" || true
        fi
        # Declarations in the old file.
        emit_matches "$item" "D" -E -- "fn ${name}\\(" -- "$old_file" >>"$out" || true
    else
        # Bare item: every word hit; declarations tagged by shape.
        emit_matches "$item" "" -w -- "$item" -- "$PATTERNS" ':!src/records/*' >>"$out" || true
    fi
done <<<"$pairs"

sort -u -t: -k1,1 -k2,2n -k3,3 -k4,4 "$out"
