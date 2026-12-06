<!-- Sweep companion: shared-helper policy, dead/equivalent/out-of-class
     branches, and the triage log. table.md holds the live mutants. -->
# Mutation sweep notes: archcheck RA mapping

## Shared-helper policy

One mutant per decision site. A decision implemented once in a
shared helper is mutated at the helper; every call site of the two
guarded classes (cfg liveness, import visibility) carries its own
mutant plus the killing selector, and the sweep proves each one.
Representative-only mutation is retired: fix round 2 refactored the
repeated arms into single sites (Devin fix1-#4).

Shared helpers (one implementation site each):

- `cfg_live` (`ra_cfg.rs`, `G13`, `G14`): the live/dead/refuse
  interpretation shared by all 12 textual cfg gates (8 fragment
  search sites `P19`–`P26`, 3 move-collector gates `VN16`–`VN18`,
  the api side-pass gate `B46`). Each call site keeps its own
  flip mutant and killer.
- `glob_public` (`api.rs`, `B8`): the 9 per-kind visibility arms
  collapsed into one `ModuleDef::visibility` read (arm-for-arm
  identical, verified against the `ra_ap_hir` source); the variant
  arm (`B9`) and the macro/builtin leniency (`B10`) stay explicit.
- `strip_vis` (`moves.rs`, `VN5`): the 15 per-kind clone/strip arms
  collapsed into one token-level stripper, pinned exact against a
  syn-level oracle on every shape
  (`moves::tests::strip_vis_matches_syn_strip_on_every_shape`).
- `unescape_raw` (`lib.rs`, `B35`, `X19`): the 4 per-file copies
  (`api`, `ra_tree`, `excerpt`, `expansion`) collapsed into one;
  two suites pin it.
- `target_defs`/`target_names` (`api.rs`, `B7`): the glob
  name feed split from its publicity filter so macro-generated
  glob attribution shares the resolver.

New fix-2 decision sites (each mutated with its killer): the
expansion verdict (explicit precedence `B49`, glob E0603
conjunction `B50`, contradiction refusal `B52`, plain-pub read
`B53`), the use-tree binding arms (`A35`–`A41`), the textual
`::{self}` binding (`B54`; `B45` covers the plain arm), the
trait fall-through (`P27`), and the supplement-after-globs
ordering (`B40`). The expansion-call cfg gate keeps its own
interpretation (re-parsed attributes carry no file spans, so
refusals anchor at the call) but its legs are defensive —
rust-analyzer never expands dead calls and the textual gate
refuses malformed ones first (retired `B47`/`B48`, see Dead
branches); the no-binding private default likewise (retired
`B51`).

Guards vs data: boolean/branch decisions of the guarded classes
carry mutants; pure data projections (kind-tag strings in
`item_kind_name`/`assoc_kind_name`, emitted names, line numbers)
are pinned by exact test assertions instead. Per-kind data is
covered by per-kind tests: `ra_fragment_positions_cover_every_item_kind`
asserts every fragment kind tag, the glob/visibility tests assert
every listed kind, and the kind-comparison mutants (`P10`, `P14`,
`P17`) prove the shared comparisons. The remaining
representative-shape rows outside the two classes keep their
single mutants with named killers:

- `impl_owner`/`simple_type_name`/`syn_simple_name` owner chains
  (`A31`, `A34`, `P16`, `P18`): last-segment decisions mutated once
  each.
- `C7` base collection (`VC7a` gate, `VC7b` allowlist leg): both
  mutants kept because the legs have distinct killers.

## Dead branches (no mutant; verified by inspection)

- Expansion-call cfg gate (`expansion.rs`, retired `B47`/`B48`):
  rust-analyzer never expands a cfg-dead call (probed: a dead
  `include!` of a `pub use` contributes nothing, and dead
  `macro_rules!` calls expand to nothing), so the skip leg never
  filters anything observable; and the textual `visit_item_macro`
  gate refuses malformed call cfgs in an earlier phase, so the
  expansion `None` leg is unreachable. Both legs stay as the
  fail-closed floor for other loader behaviors.
- Supplement no-binding default (`api.rs`, retired `B51`): every
  listable supplement candidate in the fixture corpus and the
  real tree carries an expanded binding (textual, glob and
  macro-generated paths all bind); the private default fires only
  for future attr/derive-generated imports. Fail-closed floor in
  the `A27` style.

- `B1` (`api.rs` unknown glob scope): side passes visit real files
  only, homes come from `file_item_homes` (all in `modules`), and
  the inline stack extends homes through inline modules only
  (`visit_item_mod` pushes solely for content, `visit_block` skips
  bodies), so the scope lookup cannot miss. Defense in depth.
- No-slot non-extern public binding (`api.rs` `sweep_scope`): a
  public binding past the slot sweep is same-crate (in `resolved`,
  refused just above), same-crate-anchored-but-broken or
  unknown-first (both refused during classification), or extern
  (`extern_only`); the refusal arm is unreachable. Fail closed if
  the classification ever grows a new public class.
- Unlocatable/pathless macro failure (`ra_tree.rs`
  `macro_error_confined`): rust-analyzer parses every file, so a
  diagnostic offset always lands in a macro call with a path;
  the `None` arms refuse (fail closed) and have no mutant.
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
- Body eager-macro leniency: rust-analyzer never surfaces
  body-position eager-macro failures, so a body `compile_error!`
  lists instead of refusing (pinned by
  `oracle_body_compile_error`, invalid fixture, no rlib probes).
  Bodies generate no items, so the inventory is unaffected;
  item-position failures always refuse (`T47`).
- Private unresolvable-import leniency (`B60`): private imports
  whose targets the loader cannot resolve (unloaded
  dependencies, genuinely broken paths) skip instead of
  refusing (pinned by `oracle_priv_broken_use`, invalid
  fixture, no rlib probes). Private imports cannot be public
  API; dependency edges stay unloaded by design, so the two
  causes are indistinguishable. Public ones always refuse.

## Triage log (fix1 round 2)

Probes that reshaped the sweep: `pub use *;` parses (empty glob
refuses, `B44`); `m::m` self-re-export lists (glob fixture
corrected); `impl &Engine` resolves with inner owner (`A34`,
`P18`); include-in-fragment macros do not expand (no `T39`
mutant); computed includes home as own roots only (boundary
pinned, no mutant); `A29` needed a valid `mod.rs` nesting
(the flat shape was invalid Rust and unlinked silently).

## Triage log (fix2)

Probes that reshaped the sweep: canon group opens are `g<[]`
with no closing bracket, and the stripper must keep outer
attributes (both caught by the `strip_vis` equivalence test
before landing); rust-analyzer keeps malformed-cfg items, so
fragment-search refusal legs are reachable (pinned by
`ra_fragment_cfg_malformed_refuses`); contradictory duplicate
imports do resolve in RA scope, so the verdict refusal is live
(pinned by `ra_macro_generated_contradicted_bindings_refuse`);
whether `$crate` survives literally into expansions decides
`A35` (live mapping vs defensive branch); fragment refusal
files now absolute-ize like listed items
(`position_refusal` callers fixed).

## Triage log (fix3)

First full sweep: 284/289 (`T21`, `B29`, `B41`, `B45`
survived; `B50` broken). `T21`: the scope sweep dropped the
only `is_block` reader, so the field died; removed the field
and the mutant, and pinned block-module absence structurally
with `oracle_block_mod` (probed: block DefMaps are unreachable
from `modules_of`, and the oracle agrees with rustc that body
items never list). `B29`: the old killer had no body imports;
re-pointed at `oracle_block_mod` (its body `pub use` refuses
as unreconciled once the visitor descends). `B41`: `use
self::*` needs no glob provenance (the declaration shadows);
extended `ra_self_glob` with `use self::inner::*`, which
resolves nowhere from the root. `B45`: the fix3 fixture swap
moved the killer off the Name arm; new `oracle_raw_use_name`
twin. `B50`: `if false` orphaned the `first` binding; the
mutant now flips the publicity predicate instead.
