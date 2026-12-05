<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Curated clippy lint hit counts (v0.7.3 Task 1, report)

Base: v0.7.2 tag `01aff5baf` plus this lane's guardrails (no product
changes). Tool: `clippy 0.1.99` (rustc 1.99.1).

Method: `cargo clippy --locked --workspace --all-targets
--message-format=json` with the 28 curated lints (split-first spec
section 7: Laravel's 12, modularization 4, size/complexity 4,
outdated-usage 8) passed as command-line `-W` flags exactly as
`clippy-count-ratchet.py flags` prints them. Counts are deduplicated
per (lint, crate) by `clippy-count-ratchet.py check --json`: 10,182
raw coded diagnostics collapse to 6,411 unique hits (the lib normal
and test compiles repeat sites). Hits come only from the 5 workspace
members; no dependency and no non-curated lint appears. These counts
are recorded verbatim in `architecture/clippy-counts.toml` (140
rows); the 8 lints at zero are denied there.

Every zero-hit lint was verified to fire on a probe snippet, so the
zeros are genuine: `too_many_arguments` (301 in-code allows; sampled
site has 9 args) and `type_complexity` (15 allows) are fully
allowed, `inefficient_to_string` fires only on `&&T` receivers
(absent), and the other five outdated-usage patterns are absent.
The live name of the Laravel lint is
`clippy::return_self_not_must_use` (the old `return_self_must_use`
is an unknown lint on 1.99.1).

## Counts per (lint, crate)

| Lint | p11scope | bpf-multi | discover | ebpf-common | manifest | Total |
|---|---|---|---|---|---|---|
| `clippy::cast_lossless` | 138 | 1 | 0 | 30 | 2 | 171 |
| `clippy::cloned_instead_of_copied` | 12 | 0 | 0 | 0 | 0 | 12 |
| `clippy::format_collect` | 64 | 0 | 0 | 0 | 3 | 67 |
| `clippy::format_push_string` | 143 | 0 | 0 | 0 | 0 | 143 |
| `clippy::inefficient_to_string` | 0 | 0 | 0 | 0 | 0 | 0 |
| `clippy::needless_pass_by_value` | 177 | 0 | 3 | 0 | 0 | 180 |
| `clippy::redundant_clone` | 397 | 0 | 1 | 0 | 2 | 400 |
| `clippy::return_self_not_must_use` | 5 | 0 | 0 | 0 | 0 | 5 |
| `clippy::unnecessary_wraps` | 34 | 0 | 0 | 0 | 0 | 34 |
| `clippy::missing_errors_doc` | 164 | 7 | 3 | 4 | 28 | 206 |
| `clippy::missing_panics_doc` | 30 | 0 | 0 | 0 | 0 | 30 |
| `missing_debug_implementations` | 48 | 0 | 0 | 33 | 2 | 83 |
| `unreachable_pub` | 104 | 0 | 0 | 0 | 0 | 104 |
| `clippy::wildcard_imports` | 15 | 0 | 1 | 0 | 1 | 17 |
| `clippy::redundant_pub_crate` | 2538 | 0 | 0 | 0 | 0 | 2538 |
| `clippy::module_name_repetitions` | 20 | 0 | 2 | 2 | 7 | 31 |
| `clippy::too_many_lines` | 1666 | 1 | 9 | 25 | 7 | 1708 |
| `clippy::cognitive_complexity` | 409 | 0 | 0 | 17 | 3 | 429 |
| `clippy::too_many_arguments` | 0 | 0 | 0 | 0 | 0 | 0 |
| `clippy::type_complexity` | 0 | 0 | 0 | 0 | 0 | 0 |
| `clippy::manual_let_else` | 189 | 0 | 3 | 25 | 0 | 217 |
| `clippy::manual_div_ceil` | 0 | 0 | 0 | 0 | 0 | 0 |
| `clippy::manual_abs_diff` | 0 | 0 | 0 | 0 | 0 | 0 |
| `clippy::io_other_error` | 0 | 0 | 0 | 0 | 0 | 0 |
| `clippy::legacy_numeric_constants` | 0 | 0 | 0 | 0 | 0 | 0 |
| `clippy::unnecessary_map_or` | 0 | 0 | 0 | 0 | 0 | 0 |
| `clippy::manual_is_variant_and` | 1 | 0 | 0 | 0 | 0 | 1 |
| `clippy::uninlined_format_args` | 35 | 0 | 0 | 0 | 0 | 35 |
