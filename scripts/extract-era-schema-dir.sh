#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Materialize one era's gate-6 schema file set from git history.
#
# Usage: extract-era-schema-dir.sh <rev> <outdir>
#
# Writes the 6 B2/B3 schema files at <rev> into <outdir> by basename.
# The gate consumes these delivered files (see --old-schema-dir /
# --new-schema-dir) so qualification runs work on hosts without .git;
# the gate itself never calls git. Fails closed (nonzero, no partial
# dir) when the revision or any file is missing.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: extract-era-schema-dir.sh <rev> <outdir>" >&2
  exit 2
fi
rev="$1"
out="$2"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
files=(
  docs/schema/observed-profile-v3.schema.json
  docs/schema/inventory-v1-object-observations.schema.json
  docs/schema/inventory-v1-object-observations-v2.schema.json
  docs/schema/inventory-v1-object-observations-v3.schema.json
  docs/schema/inventory-v1-object-observations-v4.schema.json
  docs/schema/inventory-v1-object-observations-v5.schema.json
)
tmp="$(mktemp -d "${TMPDIR:-/tmp}/era-schema.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
for path in "${files[@]}"; do
  git -C "$repo" show "${rev}:${path}" > "$tmp/$(basename "$path")"
done
rm -rf "$out"
mkdir -p "$(dirname "$out")"
mv "$tmp" "$out"
trap - EXIT
