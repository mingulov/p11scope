<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# scopekit-cgroup

Bounded cgroup v2 walk, membership parsing, and leaf sampling —
a beside-the-app port of `src/scope/inventory_cgroup.rs` (the bounded
walk) together with the retained endpoint family
(`src/caller_metadata.rs` membership grammar,
`src/caller_metadata/acquisition.rs` engine,
`src/process/cgroup_context.rs` backend).

The application now uses this crate's membership grammar for its display
hints and for the shared path and ID checks in its workload labels. The
two-read endpoint engine also lives here. The retained proc backend
and inventory walk stay in-app. The frozen corpus and caller map still
compare the shared behavior against the original implementation.

- `DIFFS.md` — every difference between the two cgroup owners
  and this crate's deliberate behavior per difference.
- `ORACLE.md` — how parity is established (extraction, corpora,
  stability, what is not pinned).
- `CALLERS.md` — the in-app seams the swap lane repoints.
- `MUTATION.md` — the targeted mutation sweep and its log.

## Modules

- `walk` — bounded per-pass candidate walk over a retained cgroupfs
  root (8-limit policy, per-pass `CgroupWalkBudget`, `CgroupWalkState`
  resume cursor, `CollectionControl` cancellation/deadline/clock),
  plus finite-reason leaf membership reads (`sample_members`).
  Named syscall layer: `stream.rs`
  owns every libc/`openat2`/`getdents64` use; no ownership metadata is
  consulted (gap audit A30 — the walk attests presence, never trust).
- `membership` — the systemd-scope grammar parser (11 container
  recognizers + lenient system slices), `#![forbid(unsafe_code)]`.
- `acquire` — the two-read endpoint engine over the generic
  `MembershipSource` trait (fixed 16 KiB + 1 probe, 2 reads, gates in
  cancel → deadline → liveness order), `#![forbid(unsafe_code)]`.

## Design constraints

- **One collection control**: the app borrows `walk::CollectionControl` and
  its stop reasons directly; the deadline, sticky stop and worker-return latch
  have no second application implementation.
- **One candidate quota and work shape**: the app uses the shared
  `CandidateQuota` and `CgroupWork`; its walk budget and progress
  accounting remain local.
- **Bounded or it does not ship**: no unbounded directory walks.
  Per-pass budgets plus a resume cursor produce the same converged
  result as an unbounded walk
  (`sliced_walks_converge_to_the_unbounded_union_and_model`);
  per-pass traversal order stays fs-dependent and is covered by
  convergence and boundary vectors, not pinned.
- **Budgets become credits**: the walk budget is transcribed locally
  (`TODO(81-X6)`: become a `scopekit-credit` `Credit` field once that
  crate joins the workspace — this lane's base predates it).
- **Privacy is behavior**: refusals carry finite reason vocabularies
  only — no paths, no errno text, no PID bytes; scratch is zeroed.
  `api_guards` asserts refusal `Debug` forms contain no `/` or
  ASCII digits; the exact variant-name strings are not pinned.
- **`ProcPin` stays out**: retained `/proc` pins belong to the
  identity::process port (81-X2), so `RetainedCgroupSource` and
  `acquire_retained_cgroup_sample` remain in-app; the engine ports
  the generic seam and `retained.txt` proves it against the verbatim
  backend.

## Proof

- 163 differential vectors across 4 oracle corpora (see `ORACLE.md`).
- Bounded-resume property suite (`tests/property.rs`).
- Public-API guard suite (`tests/api_guards.rs`, 10 guards).
- 40-mutant targeted sweep, all killed or reasoned (`MUTATION.md`).

Run the lane gate:

```sh
mise exec -- ./scripts/cargo.sh +1.101.0 test --locked -p scopekit-cgroup --target-dir target/v081-x5-cgroup
```

Run the oracle self-check (standalone workspace, offline-safe):

```sh
mise exec -- cargo +1.101.0 run --offline --manifest-path \
  crates/shared/scopekit-cgroup/oracle/Cargo.toml -- \
  <walk|membership|acquire|retained> --check \
  crates/shared/scopekit-cgroup/tests/corpus/<area>.txt
```

## Cited items

App items named above, one row each (copies of the `MIRRORS.md`
rows; the `caller_map` test resolves every copy).

```items
src/scope/inventory_cgroup.rs	CollectionControl	5481bb199f593dffc0326b3a959a51d13ac17d15299386b8d251c10116d8318f	-	ported type
src/scope/inventory_cgroup.rs	CandidateQuota	4c410d714355ff2ae2ebb19c9a9db2051ddd4311b57e69341dc849142f0fef50	-	ported type
src/scope/inventory_cgroup.rs	CgroupWork	2bb5593c1ebcaff477eff6953631776237278a4445fa6d29224c63b459e97616	-	ported type
src/scope/inventory_cgroup.rs	CgroupWalkBudget	05da2d12fbdef8c92d8bf3d87b2c135f2441f88d7587fca7ff8b99d890508271	-	ported type
src/scope/inventory_cgroup.rs	CgroupWalkState	62a9e413ccade66b8b2f8ce50dc687bba8ee2f95efdf0d773249b10dc4598b0b	-	ported type
src/scope/inventory_cgroup.rs	sample_members	9f2cac52d55648df58bfbbccaa574e5f7b43e97cc3b4faee51c5fee8dc504042	-	ported fn
src/caller_metadata/acquisition.rs	MembershipSource	a4bd3622f3a71bf4382659a17ee52d6f21b4c0c4145446533ec8b8ced7ea13c0	-	ported type
src/process/cgroup_context.rs	RetainedCgroupSource	ee446a4c3a244237ca5bac8be4ebfee1340a17457233f2c15086b0fda2605cd5	-	oracle-only type
src/process/cgroup_context.rs	acquire_retained_cgroup_sample	8a77bea93d9e414bb15c5090d7cfbb2f3e3803350e71fa7e4a40340bdd78e431	-	oracle-only fn
```
