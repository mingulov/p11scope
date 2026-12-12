<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Oracle: how parity with the in-app copies is established

The in-app owners are `pub(crate)`, so the crate's tests cannot call
them. Instead `oracle/` executes the REAL base implementations on
corpus inputs and the crate's differential tests replay the recorded
outcomes. The oracle never contains a copy of the port: every build
re-extracts the base blobs.

## Extraction (base-pinned, mechanical)

`oracle/build.rs` runs `git show 656260c35:<path>` for the four
sources (content-addressed; git verifies object hashes on read) into
`OUT_DIR`, compiled via `include!`:

| Base path | Kept lines | Cuts |
|---|---|---|
| `src/scope/inventory_cgroup.rs` | all (verbatim) | leading `//!` docs dropped (unrepresentable inside `include!`, E0753) |
| `src/caller_metadata/acquisition.rs` | all (verbatim) | `//!` docs + the lint-only `#![forbid(unsafe_code)]` (same reason; the file satisfies it) |
| `src/caller_metadata.rs` | 13–259, 424–671 | 1–12 (module docs, submodule decls unresolvable standalone), 260–423 (systemd-unit helpers, out of scope), 672–end (workload label, needs `presentation`) |
| `src/process/cgroup_context.rs` | all (verbatim) | `//!` docs only; linked against stub pins (below) |

The `caller_metadata` cut points are pinned by 11 line anchors in
`build.rs`, so a shifted base fails loudly instead of extracting the
wrong span. `P11_ORACLE_BASE` may select another base for experiments
but must resolve to the pinned commit.

The retained backend needs `ProcPin`/`PidPin`/`relative_proc_open`,
which belong to the identity::process port. The oracle links the
verbatim backend against stub pins: path mode performs a real
`openat(O_RDONLY|O_CLOEXEC|O_NOFOLLOW)` (the real flags, see
`relative_proc_open` in `src/process.rs` at base); script mode serves per-call
memfd bytes for changed-between-reads scenarios. Only the pin
primitives are stubbed; the backend wiring is the real code.

## Corpora (163 vectors, all oracle-owned outcomes)

Inputs are hand-authored and reviewable; outcomes are always
oracle-emitted. `oracle <area> --write <corpus>` fills outcomes (review
that diff, never merge blindly); `--check` verifies them and exits
nonzero naming every mismatch.

| Corpus | Vectors | Pins |
|---|---|---|
| `tests/corpus/membership.txt` | 59 | All 11 recognized grammars, v1/hybrid refusal, ambiguity, malformed battery, escapes, every limit boundary (16384/16385 bytes, 32/33 rows, 64/65 components, 255/256 bytes), canonicalization. `ilen`/`isha` prove both sides expanded the same input bytes. |
| `tests/corpus/acquire.txt` | 28 | Healthy reads, short reads, oversize boundaries (1- and 2-chunk), changed bytes/length, open/read failures, gate order (cancel → deadline → liveness), mid-read flips, zero-length, EOF short-circuit. `opens`/`reads`/`peak` prove both sides drove the same script. |
| `tests/corpus/retained.txt` | 14 | Verbatim backend over stub pins: path present/missing/dir/unreadable, v1 file, pin exited/unknown, cancel/deadline, scripted change/open-fail/oversize. |
| `tests/corpus/walk_trees.txt` | 62 | Empty/basic/dedup trees, malformed batteries, missing/dir/unreadable members, symlink escapes (outside + inside), deep chains (64 exact, 70 limited), every limit boundary exact and refused, quota slices with resume, inter-pass remove/replace/root-replace/rewrite-changed, buffered-stale withholding, all control modes plus mid-walk deadline expiry, 12 leaf-sampling phases (present/migrated/replaced/removed/exhaustion/absent-tight/absent-exact/mixed-fallback/cancelled/deep/total-carry-refuse/total-carry-exact), 500 leaves, branching, EACCES. `treesh` proves both sides built the same tree. |

Re-run from the worktree root (standalone workspace, offline-safe):

```sh
mise exec -- cargo +1.99.1 run --offline --manifest-path \
  crates/shared/scopekit-cgroup/oracle/Cargo.toml -- \
  <walk|membership|acquire|retained> --check \
  crates/shared/scopekit-cgroup/tests/corpus/<area>.txt
```

## Stability and cross-checks

- All four corpora were captured with the final oracle and re-verified
  `--check`-clean 3×; the `ORACLE|…` emission streams are byte-identical
  across runs (modulo run-specific temp paths, which never enter
  outcomes: outside link targets canonicalize to `OUT` in `treesh`).
- Extraction faithfulness was cross-checked against in-app test
  expectations without modifying or copying them: the `docker-fs` /
  `k8s-fs-burstable` / `malformed-battery` / `empty-root` oracle
  outcomes agree with the in-app asserts, and all 8 injected-cap
  reasons from `each_injected_cap_is_explicit_and_fd_peak_is_bounded`
  reproduce exactly through the oracle (see
  `tmp/muse-jobs/evidence/spark-v081-x5-cgroup/oracle-xcheck-injected-caps.txt`
  in the planning workspace).
- `treesh`/`isha`/`opens`/`reads`/`peak` pins prove the oracle and the
  crate tests consumed identical inputs before comparing outcomes, so
  the scaffolding cannot agree with itself into a false pass.

## Deliberately not pinned

- **Work units**: charging per `getdents64` call is fs/batch dependent,
  so corpora pin `units <= limit` (asserted at capture and replay),
  never the count. Exact charge boundaries are pinned behaviorally by
  tight-limit vectors (`*-exact` vs `*-refuse`), and the sweep
  verifies the kills (`MUTATION.md` M17/M19/M29).
- **Per-pass pid sets under quota**: traversal order is fs dependent;
  corpora pin per-pass (outcome, count) plus the converged union.
  Sibling-locator ambiguity uses `locset=` membership assertions.
- **Pass counts under a work quota**: same batch dependence; the
  work-slice *mechanism* (first pass slices, resume converges) is
  pinned by `work_slice_fires_and_resume_converges_on_a_fixed_tree`
  with a wide margin instead.
- **Mid-sample concurrent replacement** of a multi-chunk leaf and
  **TOCTOU symlink races**: racy production paths; the guards stay
  (same-as-source) and the sweep records them as reasoned survivors
  (`MUTATION.md` M24/M27/M35).
