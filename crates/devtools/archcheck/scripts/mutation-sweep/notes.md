<!-- Sweep companion: representative policy, dead/equivalent/out-of-class
     branches, and the triage log. table.md holds the live mutants. -->
# Mutation sweep notes: archcheck RA mapping

## Representative policy

One mutant per decision. A decision implemented as several sibling
arms (one match arm per item kind, one visibility check per
definition kind) is mutated on one representative arm; the sweep
proves the test pins the decision, not each arm in isolation.
Representative groups:

- `glob_public` per-kind arms (`api.rs`, `B8`): Function mutated;
  Module/Struct/Enum/Union/Const/Static/Trait/TypeAlias share the
  decision and the killing test.
- `bare.vis` stripping per item kind (`moves.rs`, `VN5`): the Fn arm
  mutated; Struct/Enum/Union/Const/Static/Type/Trait/TraitAlias
  share it (changed-path twins per kind exist as variant rows).
- Top-level kind gates in `find_item_line` (`P10`, `P17`): Fn mutated
  for the name half and the kind half; the other kind arms share the
  shape (each kills its `ra_fragment_positions…` row if flipped;
  verified by inspection, not swept).
- `impl_owner`/`simple_type_name`/`syn_simple_name` owner chains
  (`A31`, `A34`, `P16`, `P18`): last-segment decisions mutated once
  each.
- `C7` base collection (`VC7a` gate, `VC7b` allowlist leg): both
  mutants kept because the legs have distinct killers.

## Dead branches (no mutant; verified by inspection)

- `B1` (`api.rs` unknown glob scope): side passes visit real files
  only, homes come from `file_item_homes` (all in `modules`), and
  the inline stack extends homes through inline modules only
  (`visit_item_mod` pushes solely for content, `visit_block` skips
  bodies), so the scope lookup cannot miss. Defense in depth.
- `modules_of` `seen` set (`ra_tree.rs`): RA modules form a tree;
  each module has one parent, so the walk cannot revisit. Defense
  against cycles.
- `target_text` Module/Variant/Macro/Builtin arm (`api.rs`): the
  function returns `None` through `def_kind_name` first, so the
  twin arm below is unreachable.
- `find_mod_decl` descent guards, `join_path` root arm callers,
  `def_syntax`/`module_def_file_id` `None` arms (`api.rs`):
  unreachable through the single callers (`def_kind_name` filters
  upstream).
- `L02` empty-layout arm, `L08` rank fallbacks, `L14` test-None arm,
  `L18` single-world arms, `L25` empty-segments guard, `L32`
  bare-segment arm (`layers.rs`): unreachable through the current
  callers (verified per site against the three callers/filters).
- `E07`/`E26` parse skips, `E31` missing staged source
  (`excerpt.rs`): `stage_excerpt` pre-validates every text and
  stages every listed file before these run.
- `R4`–`R7` future-variant refusals (`moves.rs`): `syn::Item` (16
  variants), `ImplItem` and `ForeignItem` are exhaustively armed
  (`item_variants_have_explicit_disposition` pins the 16 by
  construction); the wildcards fire only on future syn variants.
- `C23` unresolvable handoff prefix (`moves.rs`): every `file_path`
  is a home (file-module chain) of the same tree, and every prefix
  of a home resolves in that tree, so the `None` leg is dead.
- `N9` assoc-type visibility (`moves.rs`): assoc types carry
  `bare == norm`, so stage 2 (bare-equal but norm-different) can
  never pair them; the `Vis` value never participates.
- `item_home_file` fragment arm (`ra_tree.rs`): literal includes
  are homed identically by `home_include_fragments` (same
  preconditions: expanded call plus literal); computed includes
  cannot map (the arm needs the literal too); macro-generated
  includes do not expand under RA 0.0.369 (probed: the fragment
  stays unhomed). Defense in depth.
- `find_crate` (`ra_tree.rs`): uncalled public helper; the sweep
  survived its only mutant, call-graph inspection confirmed zero
  callers, and the function was deleted.
- `collect_file` parse gate (`moves.rs`): redundant with the
  `stage_excerpt` pre-validation (`verify` always stages both
  sides first, and staging refuses unparseable files first); the
  ignore-errors mutant survived, proving the gate never fires.
  Kept as defense in depth.
- `collect_leaves` Path-arm pop (`layers.rs`): masked by
  `resolve`'s parent-walk plus top-projection — leaked prefix
  segments truncate back to the same tops, so no edge record
  distinguishes the corruption (proven by analysis; the pop stays
  for hygiene).
- `def_kind_name` Module/Variant/Macro/Builtin arms (`api.rs`):
  verified neutralized downstream — `def_syntax` and
  `module_def_file_id` return `None` for the same four kinds, so
  forcing `Some` still lists nothing (the sweep survived it).
  Double gate with the kind filter, kept.
- Base-side recipe allowlist (`moves.rs`): provably vacuous —
  base `file_at` resolves staged base files only, and
  `head_only` excludes `base_rels` by construction, so arming it
  can never match. The `None` documents intent; kept.
- `probe_base` nested arm (`excerpt.rs`): coincides with the
  parent arm on every linked shape (the inline stack extends
  regardless, and ownership equals the parent directory for all
  loaded files); it differs only for fragment sources, whose
  nested declarations do not link (probed). Dead by context; the
  fragment-nested gap is a known limitation (expansion context
  vs probe model), not pinned.
- `first_content_offset` trivia skip (`ra_tree.rs`): for real
  files the fragment-search fallback finds the same definition
  (verified by survival on module-line tests); for expansions,
  offset 0 maps to the call site anyway (verified by survival on
  the macro-module test). Unobservable in every shape; kept as
  the documented anchoring rule.
- `join_key` empty-dir arm (`excerpt.rs`): joining fires only for
  fragment-source probes (loaded files take the parent path
  directly), and fragment-nested declarations do not link, so no
  home set distinguishes the leading slash. Dead by context.
- `real_file_id` macro guard (`ra_tree.rs`): subsumed by
  `HirFileId::file_id()`, which returns `None` for macro files by
  construction (verified in `ra_ap_hir_expand` sources).
- `list_modules` empty-path else, `function_text` non-Function
  else, `emit_supplement` scope lookup miss (`api.rs`): guarded by
  construction (non-empty path above, all four callers pass
  `Function`, scopes enumerated from the same map).
- `expand_glob`/`emit_supplement` non-`ModuleDef` scope skips
  (`api.rs`): `Module::scope` yields module-item names only;
  locals, labels, generics and `Unknown` never appear at module
  scope.
- Anonymous-macro arm (`api.rs`): needs `macro` items (macro 2.0,
  unstable); unconstructible on stable.
- `syn_simple_name` qself guard (`api.rs`): qualified self types
  in fragment impls are beyond reasonable input; defensive.
- `simple_type_name`/`syn_simple_name` non-`RefType` exotic arms:
  `Box`/`dyn`/array self types name through the whole-text
  fallback; the `RefType` arm itself is pinned (`A34`, `P18`).
- `E08` edge-order tiebreak (`excerpt.rs`): one edge per probe on
  every constructible fixture (multi-edge needs duplicate
  declarations, invalid Rust); unobservable, kept deterministic.

## Equivalent mutants (no test can kill)

- Fixpoint early-break (`ra_tree.rs`): exiting at `!changed`
  equals running the bound out; timing only.
- `L28` full-join target (`layers.rs`): `resolve` walks parents
  anyway and `to_top` is the same first segment.
- `L34`-inverse (`if false`, `layers.rs`), `L37` keyword
  disjunction: `resolve_absolute` rejects anything else first.
- `L40` (`while`→`if`), `L41` (`>1`→`>=1`) (`layers.rs`): lone
  keywords resolve to `[]` and are filtered by the third conjunct.
- `C9` absolute-`join` guard (`moves.rs`): `Path::join` replaces
  on absolute paths, so the guard returns the same path.
- `relative_key` prefix elision (`excerpt.rs`): elision only
  chooses the direct-fixup mechanism over the alias mechanism;
  both link identically (aliases display as their target), so no
  home set distinguishes them. The occupied-alias interaction
  belongs to `X29`, which is swept.
- `T-Ok(None)` no-root default (`ra_tree.rs`): same decision as
  `Y13`, mutated on the caller side instead.

## Out of class (pinned by direct tests, not swept)

Check verdict logic, not mapping decisions: `moves.rs`
`paths_correspond`/`compare` stages/`is_move_only` (pinned by
`moves`/`corpus` verdict tests) and user-facing rendering
(signatures, JSON, edge samples, `Display` strings — pinned by
`api_renders…` and `display_pins_each_variant`). The layers
upward-rank and occurrence-count decisions are swept anyway
(`Y09`, `Y10`) since they sit on the attribution boundary.

## Leniencies kept (pinned, documented)

- Macro/builtin glob leniency (`B10`): names that stay glob-visible
  list rather than vanish; pinned by `ra_glob_macro_lists_lenient`.
- Narrow-list include leniency (`T11`, `T41`): includes of
  existing but unlisted files stay silent on both diagnostic arms;
  pinned by the two `…_stays_lenient` tests.
- Siteless-module fallback (`A27`): line 0 with no textual site.
  No trigger is constructible (macro expansion does not run
  inside include fragments under RA 0.0.369; probed and pinned by
  `ra_macro_module_in_fragment_has_no_site`), so the fallback has
  no mutant; it stays as the documented fail-closed floor.

## Triage log (fix1 round 2)

Probes that reshaped the sweep: `pub use *;` parses (empty glob
refuses, `B44`); `m::m` self-re-export lists (glob fixture
corrected); `impl &Engine` resolves with inner owner (`A34`,
`P18`); include-in-fragment macros do not expand (no `T39`
mutant); computed includes home as own roots only (boundary
pinned, no mutant); `A29` needed a valid `mod.rs` nesting
(the flat shape was invalid Rust and unlinked silently).
