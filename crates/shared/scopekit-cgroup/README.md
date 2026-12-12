<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# scopekit-cgroup

Bounded cgroup v2 walk, membership parsing, and leaf sampling —
a beside-the-app port of `src/scope/inventory_cgroup.rs` (the bounded
walk) together with the retained endpoint family
(`src/caller_metadata.rs` membership grammar,
`src/caller_metadata/acquisition.rs` engine,
`src/process/cgroup_context.rs` backend).

This crate takes no app callers in this lane: it is a behavioral
reproduction proved against the in-app copies, ready for the
81 swap lane to repoint the seams listed in `CALLERS.md`.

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
  plus finite-reason leaf membership reads (`sample_members`,
  `sample_candidates_from_fd`). Named syscall layer: `stream.rs`
  owns every libc/`openat2`/`getdents64` use; no ownership metadata is
  consulted (gap audit A30 — the walk attests presence, never trust).
- `membership` — the systemd-scope grammar parser (11 container
  recognizers + lenient system slices), `#![forbid(unsafe_code)]`.
- `acquire` — the two-read endpoint engine over the generic
  `MembershipSource` trait (fixed 16 KiB + 1 probe, 2 reads, gates in
  cancel → deadline → liveness order), `#![forbid(unsafe_code)]`.

## Design constraints

- **Bounded or it does not ship**: no unbounded directory walks.
  Per-pass budgets plus a resume cursor produce the same converged
  result as an unbounded walk
  (`bounded_resume_equals_unbounded_and_iterates_limited_passes`);
  per-pass traversal order stays fs-dependent and is covered by
  convergence and boundary vectors, not pinned.
- **Budgets become credits**: the walk budget is transcribed locally
  (`TODO(81-X6)`: become a `scopekit-credit` `Credit` field once that
  crate joins the workspace — this lane's base predates it).
- **Privacy is behavior**: refusals carry finite reason vocabularies
  only — no paths, no errno text, no PID bytes; scratch is zeroed.
  `api_guards` asserts every refusal `Debug` form is an exact
  variant name with no `/` or digits.
- **`ProcPin` stays out**: retained `/proc` pins belong to the
  identity::process port (81-X2), so `RetainedCgroupSource` and
  `acquire_retained_cgroup_sample` remain in-app; the engine ports
  the generic seam and `retained.txt` proves it against the verbatim
  backend.

## Proof

- 157 differential vectors across 4 oracle corpora (see `ORACLE.md`).
- Bounded-resume property suite (`tests/properties.rs`).
- Public-API guard suite (`tests/api_guards.rs`, 10 guards).
- 46-mutant targeted sweep, all killed or reasoned (`MUTATION.md`).

Run the lane gate:

```sh
mise exec -- ./scripts/cargo.sh +1.99.1 test --locked -p scopekit-cgroup --target-dir target/v081-x5-cgroup
```

Run the oracle self-check (standalone workspace, offline-safe):

```sh
mise exec -- cargo +1.99.1 run --offline --manifest-path \
  crates/shared/scopekit-cgroup/oracle/Cargo.toml -- \
  <walk|membership|acquire|retained> --check \
  crates/shared/scopekit-cgroup/tests/corpus/<area>.txt
```
