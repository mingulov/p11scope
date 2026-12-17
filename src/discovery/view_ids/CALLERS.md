<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `view_ids`

Base: `810cadbdb751ea5e8ce71be73a9f28e5d1bbec4a` (v0.7.3 line tip).
Lane: `v073-beside-view-ids`.

## Method

Machine-checked inventory in two parts. `src/discovery/view_ids/callers.sh`
emits every site that names a mirrored old method (`MIRRORS.toml`) or one
of the four moved fields, one `path:line:tag:item` row, sorted; `D` marks
declarations, `U` marks uses. A row is a (line, item) site: the sort
key covers the full row, so two different items on one line yield two
rows. `src/discovery/view_ids/callers.tsv` (580 rows over 31 files,
current tree line numbers) must equal that output
byte for byte
(`view_ids::tests::caller_inventory_is_exact`). Regenerate with
`src/discovery/view_ids/callers.sh > src/discovery/view_ids/callers.tsv`
and review the diff: a new caller joins the switch list, a lost one is a
bug. The tree must be clean at base line numbers; rebase shifts lines and
the list is regenerated in the same commit. The integrator's
differential wire (one `#[path]` line in `engine.rs`, documented in
`view_ids/differential.rs`) likewise shifts the rows below it and must
regenerate this list in the same commit.

Only `src/discovery/view_ids.rs` (the replacement implementation) is
excluded from the scan. Every other `.rs` file that names an old item
is listed — including the lane's own differential harness
(`src/discovery/view_ids/differential.rs`), which is a live test
caller of the old methods and fields. Never narrow the scan with a
directory-wide exclusion: the exactness test would still pass while
real callers silently disappear.

The PORTED/SHAPE table below grounds every `MIRRORS.toml` row for
`scripts/dev/mirror-check.py`: each row's `` `path:line` `` marker sits
on the old item's declaration keyword line, and the backticked name is
the mirrored item. Three-column hostenv shape.

The four moved fields (`next_view_id`, `retired_view_ids`,
`held_view_ids`, `named_view_ids`) take no mirror rows: the extractor
addresses items, not fields. Their declaration, constructor and use
sites are in `callers.tsv` with `Engine::<field>` items instead, so the
switch lane still sees every site the regroup rewrites.

## Switch notes (component `view_ids`)

- The four fields move into `ViewIdAllocator`; the five PORTED method
  bodies delegate their plain paths to it. The two SHAPE shells
  (`allocate_view_id`, `allocate_view_id_for_newcomer`) stay on
  `Engine` and reach the allocator through the inner forwarder.
- Production callers outside `engine.rs` are six sites in
  `src/discovery/inventory.rs`, all inside `impl Engine` blocks of the
  same type; every other production use is a `self.` site inside one
  of the seven methods. All remaining rows are tests, doc references
  and two plan-text guard strings.
- Name collisions the switch must not confuse: none. No other type
  defines these method names or field names; every `name:` line for
  the four fields is the struct declaration or the one constructor
  literal.
- The ten `view_ids/differential.rs` rows are the lane's own live
  differential harness: four old-method calls, one doc mention, four
  old-field reads and one old-field write. Only the calls and the doc
  mention survive the switch unchanged; the five field rows break when
  the fields move, so the harness is retired or re-pointed at the
  switch — after which both sides would run the same allocator code
  and the comparison ends with it.
- Recall bias carried into the list on purpose: doc references such as
  `` [`Self::release_view_id`] `` and the plan-text guards at
  `engine_tests.rs:18130` and `:18134` count as uses. The switch
  rewrites code sites; comment and string mentions need no edit.

## Caller counts per file

| file | rows |
|---|---|
| `src/discovery/async_global_tests.rs` | 8 |
| `src/discovery/carried_fix3_tests.rs` | 82 |
| `src/discovery/engine.rs` | 13 |
| `src/discovery/engine/getter.rs` | 1 |
| `src/discovery/engine/initial.rs` | 5 |
| `src/discovery/engine/initial_plan.rs` | 5 |
| `src/discovery/engine/owned_watch.rs` | 4 |
| `src/discovery/engine/records.rs` | 1 |
| `src/discovery/engine/records_dispatch.rs` | 2 |
| `src/discovery/engine/refresh.rs` | 9 |
| `src/discovery/engine/scan_orch.rs` | 3 |
| `src/discovery/engine/selection.rs` | 2 |
| `src/discovery/engine/telemetry.rs` | 1 |
| `src/discovery/engine/tick.rs` | 2 |
| `src/discovery/engine/views.rs` | 33 |
| `src/discovery/engine_tests.rs` | 330 |
| `src/discovery/identity/pins_resolve.rs` | 1 |
| `src/discovery/identity/pins_retire.rs` | 1 |
| `src/discovery/inventory.rs` | 6 |
| `src/discovery/inventory_claims_tests.rs` | 10 |
| `src/discovery/inventory_coordinator.rs` | 3 |
| `src/discovery/inventory_owner_tests.rs` | 8 |
| `src/discovery/loader_ack.rs` | 1 |
| `src/discovery/o2c_deferral_tests.rs` | 1 |
| `src/discovery/pressure_native_tests.rs` | 28 |
| `src/discovery/pressure_suffix_tests.rs` | 1 |
| `src/discovery/publication_tests.rs` | 2 |
| `src/discovery/resume_arm_frame_tests.rs` | 5 |
| `src/discovery/resume_arm_tests.rs` | 1 |
| `src/discovery/trace_system_seed_tests.rs` | 1 |
| `src/discovery/view_ids/differential.rs` | 10 |

## Ported items

One row per `MIRRORS.toml` row. The marker sits on the old item's
declaration keyword line; the backticked name is the mirrored item.

| site | notes | disposition |
|---|---|---|
| `src/discovery/engine.rs:18705` `Engine::allocate_view_id_inner` | reuse pick plus mint | PORTED (`view_ids::ViewIdAllocator::allocate`) |
| `src/discovery/engine.rs:18773` `Engine::release_view_id` | free-list tail with holdback verdict | PORTED (`view_ids::ViewIdAllocator::retire_checked`) |
| `src/discovery/engine.rs:18872` `Engine::retain_view_id` | ceiling check plus floor advance | PORTED (`view_ids::ViewIdAllocator::retain`) |
| `src/discovery/engine.rs:37319` `Engine::refresh_held_view_ids` | set rebuild from committed rows | PORTED (`view_ids::ViewIdAllocator::refresh`) |
| `src/discovery/engine.rs:37343` `Engine::held_view_id_count` | held count reader | PORTED (`view_ids::ViewIdAllocator::held_count`) |
| `src/discovery/engine.rs:18695` `Engine::allocate_view_id` | wrapper stays; delegates through inner | SHAPE (shell stays on `Engine`) |
| `src/discovery/engine.rs:18755` `Engine::allocate_view_id_for_newcomer` | eviction-retry wrapper stays; delegates through inner | SHAPE (shell stays on `Engine`) |
