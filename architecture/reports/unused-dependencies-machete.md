<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Unused dependencies, cargo-machete (v0.7.3 Task 1, report)

Base: v0.7.2 tag `01aff5baf` plus this lane's guardrails (no product
changes). Tool: `cargo-machete 0.10.1` (user-local
`cargo install --locked`, this lane).

Method: `cargo-machete` from the worktree root (default analysis,
no `--with-metadata`, so no `Cargo.lock` is touched). Every hit is
reported; no dependency is removed in this lane. Each hit below was
re-checked by hand against the crate's sources.

## Findings (3, all genuine)

| Crate (manifest) | Dependency | Evidence |
|---|---|---|
| `p11scope-discover` (`crates/discover/Cargo.toml`) | `serde` 1 (derive) | `src/` and `tests/` reference only `serde_json`; no `serde::` path or `serde_derive` use anywhere in the crate |
| `kryoptic-static-embed` (`scripts/provider-matrix/static-embed/kryoptic-embed/Cargo.toml`) | `rusqlite` 0.38 (bundled) | 292-line `src/main.rs` contains zero `sqlite` references (case-insensitive) |
| `slice1b2-loader-host` (`spike/slice1b2-loader-host/Cargo.toml`) | `p11scope-manifest` (path) | `src/main.rs` uses only `std` imports; the single `p11scope-manifest` mention is a comment saying the spike keeps its own helpers |

No unused dependencies were reported for the root `p11scope` crate,
`p11scope-manifest`, `p11scope-ebpf-common`, `p11scope-bpf-multi`, or
the `crates/ebpf` workspace.

Raw output: `cargo-machete found the following unused dependencies`
with the three entries above, `Done!`.
