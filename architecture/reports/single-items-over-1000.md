<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Single items over 1,000 lines (v0.7.3 Task 1, report)

Base: v0.7.2 tag `01aff5baf` plus this lane's guardrails (no product
changes). Tool: `rust-code-analysis-cli 0.0.25` (user-local
`cargo install --locked`, this lane).

Method: a file that holds one item larger than the 1,000-line limit
cannot be split move-only at item boundaries, so it is listed here
by name as an exception for v0.7.4. Functions come from the
per-function spans in `function-size-complexity.md` (same rca run);
every other item kind comes from `rust-code-analysis-cli -f
<const_item|static_item|macro_definition|macro_invocation|struct_item|enum_item|type_item|mod_item|impl_item>`
over the same 446 measured files (442 in-scope .rs files plus 4
out-of-scope build_support/scripts files, all under 1,000 lines, so
the over-limit item set is unchanged) (131,391 items). Inline `mod` and
`impl` blocks over the limit (117 of them, up to 40,939 lines) are
NOT exceptions: their items move out freely. The three largest
spans (the `Engine` struct, both const tables, the longest test)
were re-checked by direct read; all rca spans matched.

Result: 14 of the 213 files over 1,000 lines hold a single item
over the limit (21 exceptions: 18 distinct function sites from 19
reported spans — one is a closure nested inside another — plus 2
const tables and 1 struct);
the other 199 files split at item boundaries. Largest spans of the
remaining kinds, all under the limit: `static_item` 13 lines,
`macro_definition` 133, `macro_invocation` 406, `enum_item` 229,
`type_item` 22.

## Named exceptions (21)

Functions (19; `src/run.rs:11986` is a closure nested inside
`capture_trace`, so 18 distinct function sites):

| Lines | Location |
|---|---|
| 2386 | `src/discovery/engine_tests.rs:106519` `stop_then_read_sites_settle_before_sigstop` |
| 2118 | `tests/receipt_build_subjects.rs:3210` `discover_input_v1_candidate_only_rejects_final_review_gaps` |
| 1850 | `src/discovery/scan.rs:10078` `scan_view_examined_mode` |
| 1759 | `src/run.rs:9873` `capture_profile` |
| 1719 | `src/plan.rs:5578` `merge` |
| 1657 | `src/inventory/semantics/joint/machine.rs:3665` `advance` |
| 1632 | `tests/receipt_build_subjects.rs:5617` `bs2b_s9_fcntl_experiment_normalization_privacy_contracts` |
| 1619 | `src/discovery/engine.rs:39143` `refresh_inventory_inner` |
| 1531 | `tests/receipt_build_subjects.rs:7251` `bs2b_s9_native_ptrace_lifecycle_contracts` |
| 1348 | `src/inventory/joint_stop_races_privileged_tests.rs:4895` `seal_cell_across_stop` |
| 1346 | `src/run.rs:11937` `capture_trace` (contains a 1,295-line closure at `:11986`) |
| 1156 | `src/discovery/engine.rs:21857` `apply_candidate_inner` |
| 1125 | `src/inventory/semantics_tests.rs:9482` `automatic_exec_recovery_budget_failure_and_stop_are_finite` |
| 1118 | `src/inventory/present.rs:4985` `render_snapshot_inner` |
| 1087 | `src/key_operation_tests.rs:9787` `key_operation_schema_contract` |
| 1042 | `src/inventory/privileged_tests.rs:9732` `privileged_joint_absence_and_s1only_siblings_lp64` |
| 1024 | `src/discovery/pressure_native_tests.rs:8384` `pressure_live256_all_blocked_twin_refuses_once` |
| 1005 | `tests/receipt_build_subjects.rs:1265` `discover_input_v1_candidate_only_rejects_confirmed_green_gaps` |

Const tables (2, both in `tests/artifact_contracts.rs`):

| Lines | Location |
|---|---|
| 6034 | `:10590` `KEYOPS_UNITS` |
| 4975 | `:18336` `NFKC_FOLD` |

Struct (1):

| Lines | Location |
|---|---|
| 1246 | `src/discovery/engine.rs:481` `pub struct Engine` (855 of the lines are field doc comments; shrinking it is the post-B2 regroup work, not a move) |
