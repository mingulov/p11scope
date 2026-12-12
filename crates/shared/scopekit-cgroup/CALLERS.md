<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# In-app callers (beside crate; none of these call the crate yet)

Base `656260c35`. The crate is a beside build: every entry below still
calls the in-app copy. The swap lane for x81 repoints these seams;
this table tells it where.

## Bounded walk (`inventory_cgroup.rs`)

Entry points the crate ports: `next_candidates`,
`candidate_walker_limits`, `CollectionControl`, `sample_members`,
`sample_candidates_from_fd` (types + both functions), per-pass
`budget` semantics. Line numbers at base:

| Site | What | Why it calls |
|---|---|---|
| `src/scope.rs:811,1060` | `inspect_system` | System inventory + capture-time refresh enumerate cgroup candidates |
| `src/capture/pass.rs:224,231,335` | bounded collection passes | Same-seam collection plugs the walker into capture passes |
| `src/capture/setup.rs:64,90,157,284` | setup-time inventory | Provider-root discovery shares the candidate walker |
| `src/capture/window.rs:75,273` | windowed collection | Windowed passes reuse the same walk contract |
| `src/scope/pass.rs:52,132` | scope pass driver | Phased inventory invokes the walker per phase |
| `src/scope/publication.rs:3045,3060` | publication path | Published trees walk the same candidate stream |
| `src/scope/inventory_workload.rs:1168,1249,2329,8437` (+ tests) | workload mirrors | Mirrored walkers share limits/state/controls in production-shaped code |
| `src/caller_probe/leaf_timing.rs:38,60` (`sample_latency_acceptance`) | privileged acceptance | Measures `sample_members` leaf-read cost: ~4 ms p99, payload ~1.3 ms |
| 7 test-local uses | tests + fixtures | `inventory_tests.rs`, `cgroup_provenance_tests.rs`, `cgroup_budget_tests.rs`, `cgroup_inventory_tests.rs`, `test-support/.../manifest_probe.rs`, `caller_metadata_tests.rs`, `cgroup_pinning.rs` pin walk behavior |

All walk limits, states, controls and sample outcomes consumed or
re-emitted outside `inventory_cgroup.rs` (candidate events, coverage,
`MembershipOutcome`) travel through these seams unchanged by this lane.

## Membership parser (`caller_metadata.rs`)

| Site | What | Role |
|---|---|---|
| `src/caller_metadata/acquisition.rs` | engine `acquire_cgroup_sample` | Sole production consumer of parsed membership (via `parse_cgroup_membership`) |
| `src/caller_metadata.rs:676` | `workload_label_for_cgroup_path` | Production labeling via the path recognizer (not ported; presentation seam) |
| Test scaffolds | `consumer.rs:95` `healthy`, `presentation.rs:819,831` helpers, workload/manifest test tables in 8 files | Test-only callers of parser + recognizer (not production dependencies) |

## Acquisition engine + retained backend

| Site | What | Role |
|---|---|---|
| `src/process/cgroup_context.rs` | `RetainedCgroupSource`, `acquire_retained_cgroup_sample` | Production `MembershipSource` over `ProcPin`-pinned `/proc/<pid>/cgroup` |
| `src/caller_metadata/runtime/job.rs:412` (`sample_original`) | metadata acquisition path | Calls `acquire_retained_cgroup_sample` for the original process |
| `src/caller_probe/provenance.rs:573,593,723,745` + 4 test uses | probe + test scaffolds | `acquire_endpoint_sample` over memory/scripted sources |

## Out of scope at these seams

- The systemd-unit helpers and workload labeler stay in-app (see
  `DIFFS.md`); registry and provenance callers keep using them.
- `RetainedCgroupSource` stays in-app until the identity::process port
  (81-X2); `job.rs` keeps calling it.
- The live whole-tree census `scope_pids` keeps its in-app
  implementation; walk unification is a swap-lane decision.
