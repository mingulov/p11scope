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
parser). All line references are base `656260c35`.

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
| D9 | Unsafe | `openat2` / `getdents64` / `libc::read` in the walk and streams | `#![forbid(unsafe_code)]` throughout | Unsafe stays confined to `walk/stream.rs` and `walk/discover.rs`; `membership.rs` and `acquire.rs` carry `#![forbid(unsafe_code)]`. |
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
- **`scope_pids` live census** (`src/discovery/engine.rs:3723-3868`):
  the whole-tree walk the external review (S5/D3) flagged as unbounded
  (`read_to_string` per directory, no directory/byte/deadline
  checkpoints, PID 0 as invisible gap). That flag is the reason this
  lane exists — and the reason the crate ports the *bounded* walk
  instead: per-pass budgets, quota slices, and a resume cursor. The
  live census keeps its shape in-app; unifying the two walks is a
  swap-lane decision, not a beside-lane edit.
