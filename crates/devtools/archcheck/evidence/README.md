<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Parity evidence: RA resolver vs hand-written oracle

This directory makes the real-tree parity claims re-runnable. It
contains the replay command, its fixed inputs, the checking tools,
and the committed expectations — not the regenerated outputs (those
live in scratch during a replay).

## Layout

- `replay-parity.sh`: builds the old binary (lane base `a5ba8015a`)
  and the new binary (current HEAD, asserted), checks out the real
  tree (`810cadbdb`), runs timed `api`/`layers` on both, and verifies
  `expected/`. Exits nonzero on any difference.
- `check_parity.py`: compares regenerated outputs against
  `expected/` (api row multisets + signature proof, layers full
  equality).
- `canon_sig.py`: proves old-vs-new signatures token-identical
  modulo two documented rendering rules (doc-comment form,
  whitespace inside string tokens). Fails loud on anything else.
- `inputs/realtree-layers.toml`: the 79-top layer table used for
  both layers runs.
- `expected/api.json`: the exact dropped-row multiset (uncompiled
  rows the new inventory correctly omits) plus the proven
  same-source count.
- `expected/layers.json`: the canonical 170-edge document both
  binaries must reproduce exactly.
- `expected/timings.txt`: recorded runtimes (informational only;
  the replay records fresh numbers without asserting them).

## What is author-run vs reproducible

Author-run once and committed: the expectations above (recorded
from the runs in the lane report). Independently reproducible:
everything else — run `replay-parity.sh` on any host with this
repository, `mise`, and a C++ toolchain; it rebuilds both binaries
from git and re-derives every claim. The layers pair dominates
runtime (~45 minutes for two debug RA loads of the real tree on a
shared host); `api` takes several minutes.

## Reading the api expectations

The new inventory lists exactly the compiled production API. Rows
only the old inventory lists are uncompiled declarations the old
resolver kept textually:

- `#[cfg(test)]` items (never compiled outside `cargo test`);
- uncompiled `#[cfg]` branches (only the enabled branch lists).

There are no new-only rows. Every surviving same-source signature
is proven token-identical by `canon_sig.py`.
