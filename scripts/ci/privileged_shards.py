#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Print the privileged lib cells of one shard, spread by recorded durations.

  privileged_shards.py SELECTORS SHARD SHARDS

Longest first onto the shard with the least time so far.  A cell without a
recorded duration counts as an ordinary one.  Every shard computes the same
split from the same list; privileged-summary proves their union is the list.
"""

import json
import sys
from pathlib import Path

DURATIONS = Path(__file__).with_name("privileged-cell-seconds.json")
UNKNOWN_SECONDS = 20


def split(cells: list[str], shards: int, seconds: dict[str, float]) -> list[list[str]]:
    loads = [0.0] * shards
    out: list[list[str]] = [[] for _ in range(shards)]
    for cell in sorted(cells, key=lambda name: (-seconds.get(name, UNKNOWN_SECONDS), name)):
        at = loads.index(min(loads))
        out[at].append(cell)
        loads[at] += seconds.get(cell, UNKNOWN_SECONDS)
    return out


def main(argv: list[str]) -> int:
    selectors, shard, shards = argv
    cells = [line for line in Path(selectors).read_text(encoding="utf-8").splitlines() if line]
    if not 0 <= int(shard) < int(shards):
        raise SystemExit(f"no shard {shard} of {shards}")
    print("\n".join(split(cells, int(shards), json.loads(DURATIONS.read_text()))[int(shard)]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
