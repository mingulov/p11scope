<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller-inventory class closure (fix round 3)

One row per guard/test site of each failing class: the implementation
site, what guards it, and the killing test (a mutant removing the
guard fails that test). The mutation sweep below it kills each
new/changed check once. Line numbers track the round tip.

## Site table

| # | class | site (file:line) | guard | killing test |
|---|-------|------------------|-------|--------------|
| S1 | method scope loss in refusal rows | `callers_probe.py` (`item_of` + `validate_row_items`) | every R row's item is exactly a MIRRORS item; bare idents refuse | `probe_scan_pins_refusal_rows` (scoped rows), `caller_rows_name_mirrored_items` |
| S2 | refutable-pattern grammar gaps | `parse_facts.rs` (`visit_arm`/`visit_local`/`visit_expr_if`/`visit_expr_while`/`matches_args`) | syn visits every `Pat`; `let-else`/`while-let`/chains/or/struct all collect | `patterns_cover_every_refutable_context`, `probe_patterns_pin_silent_const_uses` |
| S3 | binding forms mistaken for consts | `parse_facts.rs` (`visit_pat_ident`: `by_ref`/`mutability`/`subpat` skips) | only plain idents in refutable contexts candidate | `binding_forms_are_not_const_candidates` |
| S4 | self-reporting pattern positions scanned anyway | `parse_facts.rs` (`visit_expr_range`/`visit_expr_const` clear context) | range endpoints and const blocks are occurrences, never candidates | `qualified_and_range_patterns_self_report` |
| S5 | `cfg(test)` polarity (`not(test)` compiled in lib) | `callers_probe.py` (`CfgAtoms.evaluate`: dual polarity) | predicates evaluate under test=True and test=False | scan `not(test)` pin in `probe_scan_pins_refusal_rows` |
| S6 | cfg grammar drift | `callers_probe.py` (`tokenize_cfg`/`parse_cfg_predicate`) | real tokenizer + recursive parser, strict | fixture scan cfg rows + `probe-cfg-unattached` audit |
| S7 | unattached cfg/cfg_attr/path attrs | `parse_facts.rs` (`cfg_seen`/`cfg_attrs`/`path_attrs`) + `check_cfg_audits` | every seen attr attaches or refuses | `cfg_regions_cover_every_attr_position`, minis |
| S8 | missed attribute positions | `parse_facts.rs` (per-node `node_attrs` + `AttrCensus` reconciliation) | census multiset must equal processed multiset | `pattern_attrs_form_single_regions`, `tail_macro_attrs_visit_once`, `exotic_attr_positions_form_regions`, `generic_param_attrs_form_regions` |
| S9 | use-tree entry attributes | syn rejects them (whole-file parse fails) | parse-failed fallback rows, never a silent drop | `use_tree_entry_attrs_fail_the_whole_parse`, `probe_scan_falls_back_on_unparsed_files` |
| S10 | macro opacity (defs, args, attrs) | `parse_facts.rs` (`macro_def`/`macro_call`/`attr_tokens`) + `macro_opaque_rows` + U-shadow | compiled regions row consts only (+`stringify!`), minus twins (lexical resolve), minus verified; unchecked keep all | `macros_stay_opaque_with_ident_mentions`, `probe_scan_pins_refusal_rows`, `probe_scan_shadow_drops_verified_macro_rows` |
| S11 | `impl`-holding macro expansions | `audit_macro_impls` (`item_keywords` + invocation) | compiled `impl Mirror` in macro tokens refuses | `probe_scan_refuses_impl_holding_macro_calls`, `probe_scan_refuses_impl_holding_macro_defs` |
| S12 | `matches!` arg shapes | `parse_facts.rs` (`matches_args`: structural split + guard split, or opaque fallback) | expr/guard visit, pattern parses for candidates, else conservative idents + `matches-pattern-opaque`/`matches-attr-present` | `cfg_tokens_and_opaque_matches_are_flagged`, `matches_guards_split_pattern_from_expression` |
| S13 | trait-impl method mirrors | `apply_item_renames` (`trait_text` guard) | renaming inside `impl Trait for` refuses | `probe_apply_refuses_trait_method_mirrors` |
| S14 | declaration shadowing (lexical) | `ModuleGraph.shadow_candidates` (exact module + block chain) | same-module decls shadow; twins/ambiguous refuse or miss loudly | `decls_scopes_and_kinds`, `probe_patterns_refuses_shadow_ambiguity` |
| S15 | import splice soundness | `splice_span` (verify-then-write) + collect-then-write-once | every splice checks its expected text | `probe_apply_pins_renames_verdicts_and_imports`, `use_entries_cover_every_shape` |
| S16 | same-file impl headers | `classify_impl_candidates` (plan check) | every same-file header is in the splice plan | `probe_apply_pins_renames_verdicts_and_imports` |
| S17 | broken pipe truncation | `main` (`BrokenPipeError -> 1`) | a truncated inventory never exits 0 | `probe_broken_pipe_fails_loudly` |
| S18 | handoff `&'static str` | `handoff_extract.py` (liberal type grammar) | `&'static str` extracts like `&str` | `handoff_extractor_pins_grammar_traps` |
| S19 | handoff framing (`\n` values) | `handoff_extract.py` (`handoff-control-char`) | line breaks refuse instead of unframing rows | `handoff_extractor_pins_grammar_traps` |
| S20 | handoff `\'` escape | `handoff_extract.py` (`simple` map) | `\'` unescapes | `handoff_extractor_pins_grammar_traps` |
| S21 | NUL-separated file listing | `tracked_rs_files` (`git ls-files -z`) | hermetic repo with a spaced path lists intact | `probe_files_pin_nul_separated_listing` |
| S22 | run-A/B method cross-check | `cmd_inventory` (`methods_a == expect_b`) + suppression assertion | intact-scope methods agree; mirrored scopes stay empty in A | strict `caller_inventory_is_exact` + regen review |
| S23 | excluded-method coverage | `method_exclusions.tsv` + `method_exclusions_are_call_sites` + twins | typed per-row reasons; every excluded row is call-shaped; 2 rows pinned | `method_exclusions_are_call_sites`, `probe_real_tree_twins` |
| S24 | U/R key collisions | `assert_no_u_r_collisions` | no (path, line, item) carries both tags | strict output (tripwire; survivor explained) |
| S25 | facts skew (mid-run edits) | `text_sha` + `read_root_text` | every root read verifies its hash | (killed by hash-mismatch mutant in sweep) |
| S26 | dump/in-process divergence | `facts_dump_matches_in_process` (self-spawn) | spawned dump JSON equals in-process facts | `facts_dump_matches_in_process` |
| S27 | byte-offset trust | `LineIndex::ident_offset` (verified slices) | every offset slices its identifier or unclassifies | `name_offsets_survive_multibyte_columns` |
| S28 | unreadable files | `facts_for_tree` (`read_error`) + `load_facts` refusal | read failures refuse, never skip | `parse_failures_and_read_errors_stay_loud` |
| S29 | E0599 on probe receivers (alias/glob leaks) | `attribute_errors` (`probe_scopes` strip before scope check) | probe-suffixed receivers attribute to their scope; foreign receivers still refuse | `probe_parse_pins_error_attribution` (probe shapes) |
| S30 | alias-mediated cross-check | `cmd_inventory` (direct equality + mediated subset) | direct A equals B-unmirrored; every A-alias row reappears in B; rest excluded | strict `caller_inventory_is_exact` + regen review |
| S31 | byte offsets on multibyte files | bytes-throughout probe (`read_root_text`, `splice_span`, `atomic_write_lines`, bytes regex) | syn byte offsets never meet `str` indexing | `probe_apply_pins_renames_verdicts_and_imports` (multibyte fixture lines) |
| S32 | cross-device probe trees | `link_or_copy` fallback in `make_probe_tree` | hardlinks fast path, copy fallback, never EXDEV | regen on split fs (this round) |
| S33 | qualified paths lost in macro tokens | `parse_facts.rs` (token `::` grouping into `macro_paths`) + probe segment loops | every `::` run groups as one path; segments row and audit like lone idents; foreign heads skip silently | `macro_token_paths_group_qualified_idents`, `probe_scan_rows_qualified_const_in_macro_args`, `probe_scan_refuses_qualified_impl_in_macro_calls` |
| S34 | census reconciliation unwired | `Collector::finish` (reconcile call) | census/processed surplus always surfaces as `attr-unprocessed`/`attr-double-processed` | `finish_reconciles_census_mismatches` |

## Mutation sweep

Each mutant below breaks exactly one guard; the killing test must
fail (killed) or the mutant must be proven equivalent. Only checks
new or changed in this round are swept; earlier rounds' kills are
cited, not re-run.

| # | mutant | target guard | killing test | result |
|---|--------|--------------|--------------|--------|
| P1 | scope map emits bare idents | S1 `item_of` | `probe_scan_pins_refusal_rows` | killed (by `validate_row_items`: `probe-row-item-invalid`) |
| P5 | cfg evaluates test=True only | S5 dual polarity | `probe_scan_pins_refusal_rows` | killed (`not(test)` rows appear) |
| P8 | BrokenPipe returns 0 | S17 | `probe_broken_pipe_fails_loudly` | killed |
| P9 | handoff type rejects `&'static` | S18 | `handoff_extractor_pins_grammar_traps` | killed |
| P10 | handoff control-char check dropped | S19 | `handoff_extractor_pins_grammar_traps` | killed |
| H1 | handoff `\xNN` escapes dropped | S18 | `handoff_extractor_pins_grammar_traps` | killed |
| H3 | handoff off-grammar sweep dropped | S18 | `handoff_extractor_pins_grammar_traps` | killed |
| P11 | file listing whitespace-split | S21 | `probe_files_pin_nul_separated_listing` | killed |
| P12 | imports rewritten by last segment | S15 | `probe_apply_pins_renames_verdicts_and_imports` | killed (`user.rs:3` rewrite lost) |
| P13 | E0599 scope-mismatch dropped | S29 | `probe_parse_refuses_loudly` | killed |
| P14 | unrewritten-import check dropped | S15 | `probe_parse_refuses_loudly` | killed |
| P15 | decl-shadow check skipped | S14 | `probe_patterns_pin_silent_const_uses` | killed |
| P16 | private imports hop always | S14 | `probe_resolve_denies_foreign_private_hops` | killed |
| P17 | rooted imports rewritten | S15 | `probe_apply_leaves_rooted_imports` | killed |
| P18 | unknown cfg reads False | S5 | `probe_scan_refuses_unknown_cfg_mentions` | killed (refusal lost) |
| P-strip | probe-receiver strip dropped | S29 | `probe_parse_pins_error_attribution` | killed |
| P-const | macro rows lose const filter | S10 | `probe_scan_pins_refusal_rows` | killed |
| P-stringify | stringify exception dropped | S10 | `probe_scan_pins_refusal_rows` | killed |
| P-twindrop | macro twin-drop dropped | S10 | `probe_scan_pins_refusal_rows` | killed |
| P-pathrows | macro path segments unrowed | S33 | `probe_scan_rows_qualified_const_in_macro_args` | killed |
| P-pathaudit | audit ignores path segments | S33 | `probe_scan_refuses_qualified_impl_in_macro_calls` | killed (refusal lost) |
| P6 | block-anon chain ignored | S14 | `probe_patterns_respects_block_scopes` | killed |
| P-bytes | root texts decoded to `str` | S31 | `probe_apply_computes_lines_from_byte_offsets` | killed (import on line 3, want 2) |
| P7a | decls file-unique, no marker | S15 | `probe_apply_picks_marker_decls` | killed (`declaration-ambiguous`) |
| R1 | let-else visited as plain let | S2 | `patterns_cover_every_refutable_context`, `probe_patterns_pin_silent_const_uses` | killed (line-50 row missing) |
| R2 | `if` opens no pattern context | S2 | `patterns_cover_every_refutable_context` | killed (let-chain splits; needed a chain fixture: single lets row identically through the `visit_expr_let` backstop) |
| R3 | method calls unrecorded | S1 | `occurrences_classify_calls_paths_and_skips` | killed |
| R4 | binding guards dropped | S3 | `binding_forms_are_not_const_candidates` | killed (needed mirrored-named arms) |
| R5 | matches guard unsplit | S12 | `matches_guards_split_pattern_from_expression` | killed |
| H2 | `HandoffKind::all` permuted | S18 | `handoff_port_matches_run_rs_mechanically` | killed |
| CENSUS | reconcile call dropped | S34 | `finish_reconciles_census_mismatches` | killed |
| R-path | token paths never group | S33 | `macro_token_paths_group_qualified_idents` | killed |
| DEDUPE | exclusions writer keeps duplicates | S23 | strict `caller_inventory_is_exact` | killed by demonstration (123-line mutant output vs 34-line committed; byte-equality necessarily fails; final strict run proves the fixed writer) |
| P-VALIDATE | `validate_row_items` dropped (scan) | S1 | `probe_scan_pins_refusal_rows` | SURVIVOR (executed; equivalent: output stays valid; P1 proves the tripwire fires when the mapping breaks) |
| COLLISIONS | `assert_no_u_r_collisions` dropped | S24 | strict output | SURVIVOR (by proof: 3,205 keys, 0 under both tags) |
| XCHECK | A/B equality + suppression checks dropped | S22/S30 | strict output | SURVIVOR (by proof: pre-emission guards held on the final tree; removal unobservable) |

Not swept: P7b (`decl_candidates` ignores modules — no inline-module twin
fixture; guard reviewed; glob/import/resolve tests pin adjacent behavior).
Defensive-only branches (`verbatim-item`, `attr-payload-unreadable`) are
unreachable through `parse_file` and documented, not swept.

Score: 33 killed (24 Python + 8 Rust + 1 demonstrated), 3 explained
survivors, 1 not swept.

## Notes

- The real-tree strict test (`caller_inventory_is_exact`) pins the
  assembled output byte for byte; fixture tests pin each
  mechanism; the sweep pins each guard.
- Defensive-only branches (`verbatim-item`,
  `attr-payload-unreadable`) are unreachable through `parse_file`
  and documented, not swept.
