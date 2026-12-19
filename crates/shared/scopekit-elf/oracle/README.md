<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Oracle shim sources (scratch application kit)

The `src/oracle_*.rs` files beside this note are the exact test-only
harness sources used to capture `../tests/corpus/*.txt` from base
`aa0b9aaf8` (v0.8.1; first captured at `85a4fb307`, re-captured at
v0.8.1 with two import paths moved to the split engine and launch
modules). They compile only as in-crate shims (child modules use
`super::` for private items); they are never committed to product
source and never edited into `src/`. To re-apply, run
`../scripts/capture-oracle.sh` (it performs the steps below), or by hand:

1. `git archive aa0b9aaf8 | tar -x -C <scratch>`; copy
   `../tests/support/fixture.rs` to `<scratch>/src/oracle_fixture.rs`.
2. Copy each file below to the same relative path in scratch and append
   its declaration line to the target file (all scratch-only):

| File | Declare in | Declaration line |
|---|---|---|
| `src/oracle_fixture.rs` (copied from `tests/support/fixture.rs`) | `src/lib.rs` | `#[cfg(test)] mod oracle_fixture;` |
| `src/oracle_elf_needed.rs` | `src/lib.rs` | `#[cfg(test)] mod oracle_elf_needed;` |
| `src/discovery/oracle_engine_elf.rs` | `src/discovery/engine.rs` | `#[cfg(test)] #[path = "oracle_engine_elf.rs"] mod oracle_engine_elf;` |
| `src/discovery/oracle_engine_layout.rs` | `src/discovery/engine.rs` | `#[cfg(test)] #[path = "oracle_engine_layout.rs"] mod oracle_engine_layout;` |
| `src/oracle_fanotify_elf.rs` | `src/fanotify.rs` | `#[cfg(test)] #[path = "oracle_fanotify_elf.rs"] mod oracle_fanotify_elf;` |
| `src/oracle_run_elf.rs` | `src/run.rs` | `#[cfg(test)] #[path = "oracle_run_elf.rs"] mod oracle_run_elf;` |

3. In scratch (default features, through `p11-lock`, executed
   locally via `P11_LOCK_REMOTE_TEST=0` — remote output forwarding has
   truncated the stream tail):
   `cargo test -p p11scope --lib oracle_elf_ -- --nocapture`,
   three times; the sorted `ORACLE|` lines must be byte-identical
   (123 lines: 35 + 34 + 30 + 13 + 8 + 3).
4. That sorted output, split per suite with its header, is the
   committed `tests/corpus/*.txt`.
   `ORACLE_RESUME=1` reruns the capture loop against an existing
   scratch tree (setup already applied).

Case lists live in the shims; inputs are self-contained hex on each
line, so replay needs no toolchain. The `needed` limits
(`1 MiB` / `64 MiB` / `255`) are recorded in the corpus header and
replayed as `NeededLimits`.
