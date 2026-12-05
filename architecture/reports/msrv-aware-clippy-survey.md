<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# MSRV-aware clippy survey at rust-version 1.99 (v0.7.3 Task 1, report)

Base: v0.7.2 tag `01aff5baf` plus this lane's guardrails (no product
changes). Tool: `clippy 0.1.99` (rustc 1.99.1).

Method: `cargo clippy --locked --workspace --all-targets
--message-format=json` with `-W clippy::pedantic -W clippy::nursery`.
Clippy reads each crate's `rust-version` from its `Cargo.toml`
(`1.99` everywhere except `crates/ebpf-common` at `1.97`), so
version-aware lints fire only where the MSRV already provides the
newer API. Clippy 1.99 offers no command-line MSRV override
(`clippy-driver --help` has no msrv flag), so the MSRV-aware subset
is marked from clippy's own per-lint documentation (86 lints carry
an `msrv` configuration on the master docs page, fetched 2026-12-05;
master is close enough to 1.99.1 for this mark, and every marked
lint below demonstrably fires on 1.99.1). 31,612 raw coded
diagnostics collapse to 21,443 unique hits over 120 distinct lints,
all in the 5 workspace members; 16 of the 120 are MSRV-aware. The
Curated column marks the 28 Task-1 lints for cross-reference with
`curated-clippy-counts.md`.

Largest version-aware follow-ups after B2: `missing_const_for_fn`
(2,133), `borrow_as_ptr` (369), `use_self` (328),
`manual_let_else` (217), `map_unwrap_or` (200).

## Full pedantic+nursery table (hits | lint | curated | MSRV-aware)

| Hits | Lint | Curated | MSRV-aware |
|---|---|---|---|
| 2538 | `clippy::redundant_pub_crate` | yes |  |
| 2133 | `clippy::missing_const_for_fn` |  | yes |
| 1708 | `clippy::too_many_lines` | yes |  |
| 1668 | `clippy::doc_markdown` |  |  |
| 1665 | `clippy::unreadable_literal` |  |  |
| 1341 | `clippy::cast_possible_truncation` |  |  |
| 1306 | `clippy::assert_is_empty` |  |  |
| 633 | `clippy::items_after_statements` |  |  |
| 631 | `clippy::redundant_closure_for_method_calls` |  |  |
| 556 | `clippy::must_use_candidate` |  |  |
| 400 | `clippy::redundant_clone` | yes |  |
| 398 | `clippy::too_long_first_doc_paragraph` |  |  |
| 371 | `clippy::cast_sign_loss` |  |  |
| 369 | `clippy::borrow_as_ptr` |  | yes |
| 337 | `clippy::option_if_let_else` |  |  |
| 328 | `clippy::use_self` |  | yes |
| 296 | `clippy::used_underscore_binding` |  |  |
| 291 | `clippy::similar_names` |  |  |
| 244 | `clippy::semicolon_if_nothing_returned` |  |  |
| 220 | `clippy::single_match_else` |  |  |
| 217 | `clippy::manual_let_else` | yes | yes |
| 208 | `clippy::iter_on_single_items` |  |  |
| 206 | `clippy::missing_errors_doc` | yes |  |
| 200 | `clippy::map_unwrap_or` |  | yes |
| 180 | `clippy::needless_pass_by_value` | yes |  |
| 179 | `clippy::default_trait_access` |  |  |
| 171 | `clippy::cast_lossless` | yes |  |
| 143 | `clippy::format_push_string` | yes |  |
| 128 | `clippy::ignored_unit_patterns` |  |  |
| 128 | `clippy::explicit_iter_loop` |  |  |
| 126 | `clippy::inline_always` |  |  |
| 118 | `clippy::significant_drop_tightening` |  |  |
| 113 | `clippy::cast_possible_wrap` |  |  |
| 97 | `clippy::match_same_arms` |  |  |
| 97 | `clippy::needless_collect` |  |  |
| 89 | `clippy::struct_excessive_bools` |  |  |
| 87 | `clippy::unchecked_time_subtraction` |  | yes |
| 79 | `clippy::needless_pass_by_ref_mut` |  |  |
| 67 | `clippy::format_collect` | yes |  |
| 58 | `clippy::many_single_char_names` |  |  |
| 54 | `clippy::needless_raw_string_hashes` |  |  |
| 49 | `clippy::needless_continue` |  |  |
| 48 | `clippy::trivially_copy_pass_by_ref` |  |  |
| 48 | `clippy::cast_precision_loss` |  |  |
| 46 | `clippy::or_fun_call` |  | yes |
| 45 | `clippy::manual_assert` |  |  |
| 43 | `clippy::unnested_or_patterns` |  | yes |
| 43 | `clippy::ptr_as_ptr` |  | yes |
| 41 | `clippy::stable_sort_primitive` |  |  |
| 41 | `clippy::nonminimal_bool` |  |  |
| 39 | `clippy::if_not_else` |  |  |
| 39 | `clippy::large_types_passed_by_value` |  |  |
| 37 | `clippy::unused_self` |  |  |
| 36 | `clippy::manual_assert_eq` |  |  |
| 35 | `clippy::uninlined_format_args` | yes | yes |
| 34 | `clippy::unnecessary_wraps` | yes |  |
| 33 | `clippy::useless_let_if_seq` |  |  |
| 31 | `clippy::literal_string_with_formatting_args` |  |  |
| 30 | `clippy::missing_panics_doc` | yes |  |
| 30 | `clippy::branches_sharing_code` |  |  |
| 27 | `clippy::decimal_bitwise_operands` |  |  |
| 27 | `clippy::case_sensitive_file_extension_comparisons` |  |  |
| 26 | `clippy::range_plus_one` |  |  |
| 25 | `clippy::derive_partial_eq_without_eq` |  |  |
| 25 | `clippy::bool_to_int_with_if` |  |  |
| 22 | `clippy::large_stack_arrays` |  |  |
| 22 | `clippy::assigning_clones` |  | yes |
| 21 | `clippy::option_option` |  |  |
| 20 | `clippy::ref_option` |  |  |
| 19 | `clippy::suspicious_operation_groupings` |  |  |
| 18 | `clippy::checked_conversions` |  | yes |
| 17 | `clippy::wildcard_imports` | yes |  |
| 17 | `clippy::ref_as_ptr` |  |  |
| 17 | `clippy::match_wildcard_for_single_variants` |  |  |
| 16 | `clippy::struct_field_names` |  |  |
| 16 | `clippy::implicit_clone` |  |  |
| 15 | `clippy::fn_params_excessive_bools` |  |  |
| 15 | `clippy::collection_is_never_read` |  |  |
| 13 | `clippy::enum_glob_use` |  |  |
| 12 | `clippy::naive_bytecount` |  |  |
| 12 | `clippy::cloned_instead_of_copied` | yes | yes |
| 10 | `clippy::match_wild_err_arm` |  |  |
| 8 | `clippy::elidable_lifetime_names` |  |  |
| 7 | `clippy::tuple_array_conversions` |  | yes |
| 7 | `clippy::duration_suboptimal_units` |  |  |
| 6 | `clippy::unnecessary_semicolon` |  |  |
| 6 | `clippy::unnecessary_trailing_comma` |  |  |
| 6 | `clippy::no_effect_underscore_binding` |  |  |
| 5 | `clippy::missing_fields_in_debug` |  |  |
| 5 | `clippy::return_self_not_must_use` | yes |  |
| 5 | `clippy::set_contains_or_insert` |  |  |
| 5 | `clippy::iter_with_drain` |  |  |
| 4 | `clippy::unnecessary_debug_formatting` |  |  |
| 4 | `clippy::verbose_bit_mask` |  |  |
| 4 | `clippy::single_char_pattern` |  |  |
| 3 | `clippy::pub_underscore_fields` |  |  |
| 2 | `clippy::mut_mut` |  |  |
| 2 | `clippy::redundant_else` |  |  |
| 2 | `clippy::filter_map_next` |  | yes |
| 2 | `clippy::large_stack_frames` |  |  |
| 2 | `clippy::match_bool` |  |  |
| 2 | `clippy::comparison_chain` |  |  |
| 1 | `clippy::ptr_cast_constness` |  |  |
| 1 | `clippy::as_ptr_cast_mut` |  |  |
| 1 | `clippy::ignore_without_reason` |  |  |
| 1 | `clippy::cast_ptr_alignment` |  |  |
| 1 | `clippy::manual_bit_width` |  |  |
| 1 | `clippy::manual_is_variant_and` | yes | yes |
| 1 | `clippy::ref_option_ref` |  |  |
| 1 | `clippy::single_option_map` |  |  |
| 1 | `clippy::unnecessary_join` |  |  |
| 1 | `clippy::unused_peekable` |  |  |
| 1 | `clippy::significant_drop_in_scrutinee` |  |  |
| 1 | `clippy::search_is_some` |  |  |
| 1 | `clippy::string_lit_as_bytes` |  |  |
| 1 | `clippy::collapsible_else_if` |  |  |
| 1 | `clippy::inconsistent_struct_constructor` |  |  |
| 1 | `clippy::manual_string_new` |  |  |
| 1 | `clippy::maybe_infinite_iter` |  |  |
| 1 | `clippy::flat_map_option` |  |  |
