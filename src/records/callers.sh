#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Caller inventory for the beside-built `records` module.
#
# Emits every site that names a mirrored old item (MIRRORS.toml), one
# `path:line:tag:item` row, sorted. `D` marks declarations, `U` marks
# proven uses, `M` marks method calls whose receiver type is genuinely
# ambiguous (reviewed conservatively at the switch). The checked-in
# `callers.tsv` must equal this output byte for byte
# (`records::tests::caller_inventory_is_exact`). Regenerate with
# `src/records/callers.sh > src/records/callers.tsv` and review the
# diff. The list is the wave 4B switch list.
#
# Method: `callers_resolve.py` resolves names by meaning, not by
# spelling. Bare items go through import-aware attribution (renamed
# imports, local-definition shadowing, re-exports, qualified paths);
# `Scope::name` methods go through receiver-type resolution
# (bindings, patterns, constructors, fields, method chains, common
# adapters). A site is dropped only when resolution proves it names a
# different item or sits outside code; doc comments, strings and
# same-named foreign items are excluded. `src/records/` is excluded:
# the new module is the replacement, not a switch caller.
set -euo pipefail
export LC_ALL=C

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

# NOTE: the uniqueness key runs from field 3 to end of line. Method
# items contain `::`, so `-k4,4` would compare only the scope and
# silently drop same-line rows for different methods of one type.
python3 -I src/records/callers_resolve.py --root "$ROOT" | sort -u -t: -k1,1 -k2,2n -k3
