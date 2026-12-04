<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Parity evidence: RA resolver vs hand-written oracle

This directory makes the real-tree parity claims re-runnable. It
contains the replay command, its fixed inputs, the checking tools,
and the committed outputs — not scratch (a replay regenerates
everything under a scratch directory).

## Layout

- `replay-parity.sh`: full replay (rebuilds the old binary from lane
  base `a5ba8015a` and the new binary from the asserted HEAD, checks
  out the real tree `810cadbdb`, runs timed `api`/`layers` on both,
  verifies classes plus committed expectations) and `check` mode
  (verifies `expected/` without building). Exits nonzero on any
  difference.
- `check_parity.py`: class-grounded comparison — every old/new
  difference must belong to an explained class verified against the
  realtree sources (cfg(test) gating, cfg-branch duplicates,
  token-identical signatures, identical layers); with `--expected`
  it also proves the fresh outputs match the committed ones.
- `canon_sig.py`: proves old-vs-new signatures token-identical
  modulo two documented rendering rules (doc-comment form,
  whitespace inside string tokens). Fails loud on anything else.
- `inputs/realtree-layers.toml`: the 79-top layer table used for
  both layers runs.
- `expected/old-api.json`, `expected/new-api.json`,
  `expected/old-layers.json`, `expected/new-layers.json`: the full
  committed outputs (the new inventory lists exactly the compiled
  production API; rows only the old side lists are uncompiled
  declarations the old resolver kept textually).
- `logs/`: the `/usr/bin/time -v` captures (informational only;
  the replay records fresh numbers without asserting them).

## What is author-run vs reproducible

Author-run once and committed: `expected/` and `logs/` (recorded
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
