<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Differences between the two cgroup owners, and this crate's choice each

The lane brief names two behavior sources — `src/scope/inventory_cgroup.rs`
(the bounded walk) and `src/process/cgroup_context.rs` (the retained
endpoint backend) — and asks for every difference plus a deliberate,
documented crate behavior per difference. They are not text copies of
each other; they are the two owners of cgroup behavior (gap audit B14),
and `cgroup_context.rs` is only meaningful together with its engine
(`src/caller_metadata/acquisition.rs`) and membership parser
(`src/caller_metadata.rs`). The table below compares the two behavior
families; the crate keeps both, each at its own seam, and unifies
nothing observable.

Conventions: **Inventory** = the walk family (`inventory_cgroup.rs`);
**Context** = the endpoint family (`cgroup_context.rs` + engine +
parser). No line pins: every reference below is a file or an item
name at base `656260c35`.

| # | Aspect | Inventory | Context | Crate choice |
|---|---|---|---|---|
| D1 | Input domain | A retained cgroupfs root: directories plus `cgroup.procs` PID-list leaves | One fixed `/proc/<pid>/cgroup` hierarchy file | Two modules, each owning its grammar: `walk` (PID lists) and `membership` + `acquire` (hierarchy rows). No unified file reader. |
| D2 | PID 0 / non-numeric lines | Malformed: withholds completeness (`MalformedMembership`), keeps valid pids | No PID grammar at all (hierarchy rows, not PID lists) | Walk keeps Malformed→incomplete. (The live `scope_pids` census treats 0 as an invisible gap and drops non-numeric silently — a third, out-of-scope behavior; see below.) |
| D3 | cgroup v1 / hybrid | No v1 notion: reads `cgroup.procs` wherever the retained root points | Refuses with `HierarchyUnsupported` (no `0:` line, `0:` with controllers, or any v1 row) | Keep both: the parser refuses, the walk stays fstype-agnostic exactly like its source. No new fstype gate — a beside build adds no behavior. |
| D4 | Bound style | 8-limit policy (`CgroupWalkLimits`) + per-pass budget + `CgroupWalkState` resume cursor + `CollectionControl` (operator stop, deadline, injectable clock) | Fixed 16 KiB + 1 probe, exactly 2 reads, gate order cancel → deadline → liveness via the `MembershipSource` trait, zeroing scratch | Port both bound styles at their seams. The walk budget is a local transcription with `TODO(81-X6)` to become a `Credit` field once `scopekit-credit` joins the workspace (this lane's base has no credit crate). |
| D5 | Sampling validity | Grouped fresh-leaf reads; requested positives survive later exhaustion; group invalidation on replacement; only valid EOF answers absent | Two-read byte identity; ABA between the reads is undetected by construction; disagreement withholds everything | Port both. Different validity claims for different seams; `MUTATION.md` M24/M35 record the untestable races honestly. |
| D6 | Refusal vocabularies | `CgroupIncomplete` (16) + `CollectionOutcome` + `MembershipOutcome` | `SampleRefusal` (8) + `SampleValidity` + `NumericAbsence` | Keep both vocabularies. Unifying them would change contracts the swap lane owns. |
| D7 | Cancellation plumbing | `CollectionControl`: shared atomics, sticky first stop, deadline fork, operator-stop source | `MembershipSource` trait methods (`is_cancelled`, `deadline`, `check_original`) | Port both. The walk keeps the control; the engine keeps the trait. |
| D8 | Retained handles | Borrows a retained cgroupfs root `File` | Borrows `ProcPin` (retained `/proc` dir + task pin) | The crate takes no `ProcPin`: pins belong to the identity::process port (81-X2). The engine works over the generic trait; `RetainedCgroupSource` stays in-app. The oracle executes the verbatim backend over stub pins (see `ORACLE.md`). |
| D9 | Unsafe | `openat2` / `getdents64` / `libc::read` in the walk and streams | `#![forbid(unsafe_code)]` throughout | Unsafe stays confined to `src/walk/stream.rs` and `src/walk/discover.rs`; `src/membership.rs` and `src/acquire.rs` carry `#![forbid(unsafe_code)]`. |
| D10 | Privacy | Finite refusals (no names, paths, or PID text); never logs descendant names | Finite refusals (no paths, no errno); scratch zeroed on drop | Preserved. `api_guards` asserts every refusal `Debug` form is an exact variant name with no `/` or digits. |
| D11 | Trailing newline | Missing final `\n` accepted (line finished at EOF) | One trailing `\n` stripped; `\n\n` refused | Keep each: different file grammars, different rules. |
| D12 | Empty file | Empty `cgroup.procs` → complete scope with no members | Empty input → `Malformed` | Keep each: an empty leaf is valid; an empty hierarchy file is not a membership. |
| D13 | Change detection | Content-stamp + path revalidation (`ChangedMembership`) before new bytes join old parser state | Whole-read byte comparison (`ChangedDuringSample`); ABA between reads invisible | Keep both detectors at their seams; neither claims ABA-freedom. |
| D14 | Same-span container conflict | N/A (no container grammar) | `recognize_components` refuses when a same-start container disagrees with the pod's container | Ported as-is. Unreachable by grammar inspection (no component is both a pod stem and a runtime unit); no corpus vector covers it, and a mutant there would be equivalent. Kept because deleting a defensive check is a behavior change. |

## Deliberately out of scope

- **systemd-unit helpers** (`systemd_unit_from_cgroup_text`,
  `is_user_manager_cgroup_text`, `unified_cgroup_path`, `cg_unescape`,
  and the unit-name predicates): called by the caller registry
  (`process_identity.rs`), not by either named source. A future
  caller-metadata crate may take them.
- **`workload_label_for_cgroup_path`** and its helpers: presentation-layer
  labeling with a `presentation::runtime_label` dependency. Stays in-app.
- **`RetainedCgroupSource` / `acquire_retained_cgroup_sample`**: need
  `ProcPin`; stay in-app until 81-X2 ports identity::process. Covered
  behaviorally by `retained.txt` (verbatim backend over stub pins,
  replayed through the ported engine plus faithful test sources).
- **`scope_pids` live census** (`src/discovery/engine.rs`):
  the whole-tree walk the external review (S5/D3) flagged as unbounded
  (`read_to_string` per directory, no directory/byte/deadline
  checkpoints, PID 0 as invisible gap). That flag is the reason this
  lane exists — and the reason the crate ports the *bounded* walk
  instead: per-pass budgets, quota slices, and a resume cursor. The
  live census keeps its shape in-app; unifying the two walks is a
  swap-lane decision, not a beside-lane edit.

## Cited items

App items named above, one row each (copies of the `MIRRORS.md`
rows; the `caller_map` test resolves every copy).

```items
src/scope/inventory_cgroup.rs	CollectionControl	5481bb199f593dffc0326b3a959a51d13ac17d15299386b8d251c10116d8318f	-	ported type
src/scope/inventory_cgroup.rs	CgroupWalkLimits	26ba550b7eb9c0d84ebc2953bc718b3ea23a5abc74ec10f206376adbb3df7144	-	ported type
src/scope/inventory_cgroup.rs	CgroupIncomplete	85c65ef8ddbb83196b9e7e958ecfbf5fc91a808820d346e28a2edec414fbedc4	-	ported type
src/scope/inventory_cgroup.rs	CgroupIncomplete::MalformedMembership	edc96af242702bbaa200afbcd3920d173cb1b35169ef0f917be97494ce1ee446	-	ported variant
src/scope/inventory_cgroup.rs	CgroupIncomplete::ChangedMembership	7124618589f8afddf63ea68601cec898b502ed2c9e22fa5e09e7f16e1492082c	-	ported variant
src/scope/inventory_cgroup.rs	CollectionOutcome	34ff94533e03cbc35c5f43615b9ce1c714f99d886c8db524f7fc31ce446ebc5e	-	ported type
src/scope/inventory_cgroup.rs	MembershipOutcome	d0f7dd4fe11bcd510ae1dbc890e4fd63776793e351e194c04b441c4be7522de5	-	ported type
src/scope/inventory_cgroup.rs	CgroupWalkState	62a9e413ccade66b8b2f8ce50dc687bba8ee2f95efdf0d773249b10dc4598b0b	-	ported type
src/caller_metadata/acquisition.rs	MembershipSource	a4bd3622f3a71bf4382659a17ee52d6f21b4c0c4145446533ec8b8ced7ea13c0	-	ported type
src/caller_metadata/acquisition.rs	SampleRefusal	9c3f40f5fb463dc2eacc55cfef923c5401a7ea59cce01c7dbceb4ce7bd452923	-	ported type
src/caller_metadata/acquisition.rs	SampleRefusal::ChangedDuringSample	97162bf0abd7fb7ff4be0c6c19a53d562e4d81d86a0b8177a762f8e9e108e01f	-	ported variant
src/caller_metadata/acquisition.rs	SampleValidity	cbd92ba675ef92580dd031842f296d269c009888b32afe442241885776a19e3d	-	ported type
src/caller_metadata/acquisition.rs	NumericAbsence	45a5fdedf8550aced644c3fdfd7a4e8a2074a3e3cbc109a460ed6daf30e31444	-	ported type
src/process/cgroup_context.rs	RetainedCgroupSource	ee446a4c3a244237ca5bac8be4ebfee1340a17457233f2c15086b0fda2605cd5	-	oracle-only type
src/process/cgroup_context.rs	acquire_retained_cgroup_sample	8a77bea93d9e414bb15c5090d7cfbb2f3e3803350e71fa7e4a40340bdd78e431	-	oracle-only fn
src/caller_metadata.rs	ParseReason::Malformed	875c508aecf1c17a9d4b8c3687ce73a7c2d68a3eda0446a97f67fe26b8bc9ee6	-	ported variant
src/caller_metadata.rs	ParseReason::HierarchyUnsupported	365e699a1c5ecc902527d4edd3dea761b27de43e5e573635634e8c6d20781fdf	-	ported variant
src/caller_metadata.rs	recognize_components	24040000c222950106edf886535bb735d228997065a300b678ff1dcda8963b5f	-	ported fn
```
