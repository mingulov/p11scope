<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Provider scan implementation plan for v0.8.2

> Execute in dependency order after design review. For Superpowers execution
> use `superpowers:executing-plans` one task at a time. Checkboxes track
> implementation work. This document proposes no change to the running product.

**Goal** — Recover complete provider tables and interfaces across eligible
readable memory while accounting for every copy and every incomplete read.

**Architecture** — The ELF crate describes the held file. A single scanner
in the manifest crate decodes one admitted view. The observer retains
identity, I/O grants, scheduling and presentation. Native AArch64 supplies
the same LP64 decoder input as x86-64.

**Tech stack** — Rust 1.99.1, host edition 2024, Linux, `object`, `pkcs11-module`,
the shared Linux crates, Aya, Rust eBPF and the existing native C programs.

**Spec** — Read the [provider scan design](../specs/2026-12-17-v082-provider-scan-design.md)
alongside this plan. The four decisions, eligibility table, failure table
and baseline test counts are acceptance criteria.

## Global constraints

- Keep [v1](../../privacy/allowlist-v1.md) byte-identical and preserve
  [v2](../../privacy/allowlist-v2.md), [v3](../../privacy/allowlist-v3.md),
  the [profile schema](../../schema/observed-profile-v3.md), helper
  isolation, device domains and held-file checks.
- No new crate, capture field, production switch, per-event allocation
  or hot-path dispatch. Shared crates stay free of provider semantics.
  Respect each file's SPDX and the separate BPF workspace.
- No increase in any cap, size row, stride, timeout or constant. Use the
  active limits, including reduced test windows. One grant owner. Renew
  at existing pass boundaries. Keep new production files below the
  1,000-line row threshold. Remove or extract before adding to capped
  files. `src/discovery/scan_pass.rs` already occupies its 4,001-line row.
- Each numbered task is independently reviewable. Add the named
  tests first. Show the failing assertion or a negative control at the
  actual decision. Keep passing fixtures and checks intact. Any conflicting
  contract needs a ruling before changing it. Keep ordinary tests
  unignored. Register privileged-only tests in their curated lane.
  Never filter away failures or claim a zero-match selector.
- Before each change inventory callers, mirrors, constructors, source
  guards and downstream decisions at its actual base. After each change
  remove each new guard in turn, including each bound, and require the
  named test to fail for its stated reason. Record sites, selectors,
  killed/total and surviving cases. Restore and rerun. Commit only the
  task's tested paths. Do not mix mechanical moves with behavior changes.

## Review focus

1. A protection split preserves one placement. Repeated pages from
   independent copies can present the same addresses without one.
2. A second alias covers only the middle of a range and cannot be read.
   A complete primary still owes a gap. Test withdrawal at installation.
3. An otherwise cheap provider follows a heavily fragmented file. Credit
   spent rebuilding indexes or replaying A before B must not starve it.
4. A negative target changes, an equal-path exec adds a rival, or an
   anchor loses its witness. Each must invalidate the right decision.
5. A result can look correct after an unauthorized early fetch or an
   untested detach. Require trace, loaded membership and real controls.

---

## Order and file ownership

Round 1 provided the [eight ordinary oracles](../../../src/discovery/scan/tests/data_windows.rs)
and a private getter diagnostic. Round 2 proposed this design.
The round 3 and 4 design reviews change no code. The numbers 3–9 below are
implementation milestones. The controller authorized 3.0 through 3.2
beside the released v0.8.1 tree. Use the existing manifest ELF owner
until B3 moves it. The joined ELF crate is an entry condition for
3.3. Recheck the comparison at CK. No production activation moves forward. The existing
crate-step lane IDs below retain their original numbers. Their first
integration checkpoint belongs to v0.8.2.

| Order | Work and single writer | Boundary for this plan |
| --- | --- | --- |
| A and X | Recheck the integrated A1 credit, A2 procfs, A3 heldfile, A5 uprobe-multi, A6 device identity, T1, X5 cgroup and X6 credit API. Re-anchor A4 ELF to the bounded readers. T2/T3 and S1 handle rename, layering, hot files and engine ownership. Repoint X1 file identity to A6 before re-review. X2–X4 are process, mount and executable/authority work beside the app. | `scopekit-credit::Stride` exists. B2 below switches callers. The ELF beside build predates the ranged reader. Do not replay an old parser over the current one. No production dependency on an unjoined X implementation. |
| J1 then T4 | Integrator joins the accepted A set and rechecks every replay, manifest, edge, caller list and test. T4 owns the test-file size class. | Reconcile what already shipped once. No parallel writer to root manifests, lockfiles, architecture tables or reader inventories. |
| B batch | B1 uprobe-multi, B2 stride, B3 ELF, B4 heldfile, B5a maps and acquisition, B5b process/status, B6 host environment. | B3 owns the generic portion of `crates/manifest/src/{elf*,loader_view,ranged*}.rs`. B5a owns `maps.rs`, `scan/{acquire,witness}.rs` and the resume I/O guard. B5b owns its process readers and sibling guards. Record old behavior and prove each swap before adding regions. |
| I1 then C1–C3 then CK | Integrate B, re-record once, check shared-crate exceptions, device swap, reuse consumer and the neutral checkpoint. | Establish unchanged tests, goldens, BPF objects and performance on the accepted release base. Keep the red-oracle branch separate. Bring its commits and these documents forward onto CK after reviewing overlaps. Never merge an intentionally red default suite into the release line. |
| After CK | Rounds 3–7 build and activate the common scan. Round 8 ports the native boundary. Round 9 qualifies the assembled candidate. | Reserve the moved items against the second split. Serialize module-only, nesting and other writers of the scan, plan, attachment, BPF and CI files. Re-diff any mirror after an intervening change. |
| Later | J2 and Y1–Y4 join/swap identity and cgroup. M1b, caller repoint, engine state, records and W1–W5 follow their own checkpoints. | Hand over the adapter paths, moves, typed projections, credit sites and size rows. No wholesale identity, global record or credit conversion in this feature. |

Use the accepted v0.8.1 integration tree for the neutral work. The
reference for the feature tests is `796d42e28`. Re-establish the baseline
after the join and the first diagnostic repair. Record intentional x86 wrong-result corrections separately
from the ARM port and the neutral swaps, including any changed scan
charges, schedule or externally visible gap. Never use an ARM delta to
justify an unrelated x86 change.

### File map and verification commands

The generic scan facts should have one carrier. Reconcile the accepted
ELF crate's generic export facts with the bounded reader. Keep only the
PKCS#11 selection and decoding policy and any necessary compatibility
forwarder in the manifest crate. Do not retain two `RawScanElfFacts`
implementations.

The paths below are relative to the repository. In file lists `E/` means
`crates/shared/scopekit-elf/src/` after B3, `P/` means
`crates/manifest/src/provider_scan/`, `D/` means `src/discovery/` and
`S/` means `src/discovery/scan/`. Map the named functions through the
accepted moves at CK. If an owner moved, edit its single successor.
The function signatures below specify the proposed Rust boundary.
Lifetimes on borrowed slices are elided for readability.

Use [contributor verification](../../../CONTRIBUTING.md#verification)
and a private disk-backed `TMPDIR`. Run serially. Set `P11_LOCK` to
the workspace build lock and `SCAN_TARGET` to a separate relative target
directory per checkout and feature profile. Here are the common Bash
commands for **future implementation**.

```bash
set -euo pipefail
umask 022
export CARGO_BUILD_JOBS=2
: "${P11_LOCK:?}" "${TMPDIR:?}" "${SCAN_TARGET:?}"
scan_rust() {
  test "$(df -B1 --output=avail / | tail -1)" -ge 16106127360 || return 74
  timeout -k 30 2670 "$P11_LOCK" mise exec -- ./scripts/cargo.sh +1.99.1 "$@"
}
scan_unit() {
  local package=$1 name=$2 result status=0
  shift 2
  result=$(mktemp "$TMPDIR/scan-unit.XXXXXXXX") || return
  scan_rust test --locked --target-dir "$SCAN_TARGET" -p "$package" --lib "$@" \
    -- "$name" --exact --nocapture --test-threads=1 --format pretty --color never \
    >"$result" 2>&1 || status=$?
  cat "$result"
  if (( status )); then return "$status"; fi
  awk '/^test result:/ { summaries++ }
       /^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; / { ok++ }
       END { exit !(summaries == 1 && ok == 1) }' "$result"
}
scan_oracles() {
  local phase=$1 exit_code=0 result
  result=$(mktemp "$TMPDIR/scan-cases.XXXXXXXX")
  scan_rust test --locked --target-dir "$SCAN_TARGET" -p p11scope --lib \
    -- discovery::scan::tests::data_windows:: --format pretty --test-threads=1 \
    >"$result" 2>&1 || exit_code=$?
  cat "$result"
  python3 -I - "$phase" "$exit_code" "$result" <<'PY'
from pathlib import Path
import re, sys
phase, code, path = sys.argv[1:]
log = Path(path).read_text()
good = {"readable_controls_and_bounded_names", "complete_tables_at_either_edge",
        "no_join_across_a_hole_nonreadable_page_or_another_provider"}
red = {"table_at_every_readable_word_boundary", "interface_at_every_readable_word_boundary",
       "described_data_in_executable_views", "mixed_permissions_and_distinct_copies",
       "unreadable_copy_keeps_the_good_view_and_marks_the_scan_incomplete"}
status, failures = {"baseline": (101, red), "active": (0, set())}[phase]
expected = {name: "FAILED" if name in failures else "ok" for name in good | red}
rows = re.findall(r"^test discovery::scan::tests::data_windows::(\w+) \.\.\. (\w+)$", log, re.M)
summary = re.findall(r"^test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored;", log, re.M)
want = ("FAILED", "3", "5", "0") if failures else ("ok", "8", "0", "0")
if int(code) != status or len(rows) != 8 or dict(rows) != expected or summary != [want]:
    raise SystemExit(f"unexpected test inventory or exit {code} in {path}")
PY
}
scan_batch() {
  scan_rust fmt --all -- --check
  scan_rust check --locked --workspace --all-targets --target-dir "$SCAN_TARGET"
  scan_rust clippy --locked --workspace --all-targets --target-dir "$SCAN_TARGET" -- -D warnings
  git diff --check
}
```

For each unit below, run `scan_unit PACKAGE FULL_NAME` before and after.
Use `--features identify` as the third and fourth arguments for
`p11scope-manifest`. Require exactly one executed, no ignored. Under
each indicated prefix append the named leaf literally. Integration
targets use `scan_rust test --locked --target-dir "$SCAN_TARGET" -p p11scope --test TARGET -- --test-threads=1`
with the actual named target. For a single integration test append the
full name and `--exact` after the harness separator. Require successful
execution of all selected positives and the expected refused twins.
Run `scan_batch` at each coherent boundary and recheck
`workspace_contracts` on committed files.

## Round 3 — Pin the baseline and expose generic ELF facts

### 3.0 — Repair the diagnostic contract first, then strengthen controls

**Gate N before diagnostic acceptance.** The third residual review found
that a missing watch can pass a clean report. At the reviewed baseline,
`src/manifest_getter_privileged_tests.rs:570–575,623–634,654–686`
passes an optional snapshot. `src/manifest_getter_failure_records.rs:585–598`
accepts absence and the positive at `src/manifest_getter_read_sites_tests.rs:251–289`
overwrites it. Carry the requirement independently of the snapshot from
selection through the actual judgment. In
`required_watch_survives_the_judgment_handoff` use the real handoff
with controlled reads. Require a distinct missing-watch mismatch,
an unavailable result, an exact counted loss and a clean success.
Default, prefetched, ungated and dynamic controls need no watch.
Drop only the caller's result and require failure. Include the eight-way
selection test in the enabled roster.

**Files** — `tests/bpf_counter_pins.toml`,
`tests/bpf_atomic_scrub_contracts/{counter_pins_red,counter_pins_scan}.rs`
(scanner as an unchanged control), `crates/ebpf/src/main.rs`,
`src/manifest_getter_{read_producers_tests,read_sites_tests,failure_records_tests}.rs`,
`src/manifest_getter_{privileged_tests,failure_records}.rs`,
`.github/workflows/ci.yml` and its roster tests. Use
`S/tests.rs`, `S/tests/data_windows.rs` and a sibling
`S/tests/scope_controls.rs` for the fixture helpers. Keep T4 splits,
size rows and the eight original selectors intact.

- [ ] **First patch, before the baseline**. Reproduce
  `counter_pins_red::counter_map_accesses_are_pinned` in
  `bpf_atomic_scrub_contracts`. Require `UnknownMap` for `GETTER_READS`.
  The source visitor sees cfg-gated declarations. Add the `[[map]]`
  row for `main.rs` with `class = "counter"` and reason. Move only
  the lookup and `counter_add(value, 1)` into a feature-gated
  `#[inline(always)] fn getter_read_failed(key: u32)`. Keep key
  calculation and the call in `failed_read!`. Pin the helper's exact
  statement as `[[pin]]` with that function, file, map and
  `kind = "atomic"`, like `COUNTERS` at lines 481–487. Keep the
  existing operation pin. No scanner exemption or map reclassification.
  Add an explicit case to the literal list in
  `counter_pins_red::red_plain_rmw_on_every_counter_map`. Require
  rejection both against stale pins and after re-pinning the bad
  operation. Delete the map row and the statement pin separately.
  Run the whole target including `red_new_mention`. Commit this fix
  before other work.
- [ ] **Second patch**. Remove the unreachable list-element
  `NullOutput` marker and its marker-only condition in
  `classify_direct_interface`. Keep zero-address handling, list
  guards, checked addition and real indirect and function-list null
  sites. Update the exact site and relocated-reference inventories
  only for the removed producer. Require the remaining direct three
  markers and the indirect null cases. Reconcile actual compiled
  references by function, including `interface_entry`. Under
  `manifest_getter_failure_records::read_producers::` add
  `list_direct_address_requires_nonzero_checked_base`. Require actual
  null-base and overflow exits before the direct classifier, the
  nonzero list case reaching it, and real indirect null attribution.
  Kill lost guards and duplicate attribution separately. Add
  `getter_lookup_increments_its_own_cell`. Follow every relocated
  getter lookup on its non-null path to an atomic add of one on that
  value, allowing register moves and branch convergence. Require zero
  on the null path and no extra writer. Removing only the increment,
  changing the delta, writing another cell or restoring the dead
  marker must fail. Preserve the private key geometry, 920-byte
  discovery record, default map absence and output.
- [ ] Register the commands below in the existing CI test matrix or
  its checked script, with a separate diagnostic target and exact
  positive roster. Run the corresponding default negatives. Keep the
  ordinary workspace and privileged rosters intact. Exercise a clean
  judgment, a counted failure and an unavailable snapshot against
  the same otherwise clean public report. Remove the judgment only,
  then omit the feature. Both must fail the lane. Rerun the atomicity,
  affected BPF contract targets, workflow tests, `scan_batch` and
  `python3 -I scripts/run-python-suites.py --check`. Use the existing
  coverage/shard checks when touching workflows.

```bash
scan_rust test --locked --target-dir "$SCAN_TARGET" -p p11scope \
  --test bpf_atomic_scrub_contracts -- --test-threads=1
getter=manifest_getter_failure_records
scan_unit p11scope "$getter::tests::read_site_map_is_private_to_the_diagnostic_detailed_build"
scan_unit p11scope "$getter::read_producers::each_bounded_read_failure_has_its_own_getter_and_site"
(
  export SCAN_TARGET="${SCAN_TARGET}-getter-sites"
  scan_unit p11scope-ebpf-common getter_reads::tests::read_site_cells_cover_each_getter_and_slot_exactly_once --features getter-read-sites
  for leaf in \
    tests::read_site_map_is_private_to_the_diagnostic_detailed_build \
    tests::strict_loss_keeps_read_sites_outside_the_unchanged_profile \
    read_producers::detailed_getter_producers_reference_the_private_map \
    read_producers::list_direct_address_requires_nonzero_checked_base \
    read_producers::getter_lookup_increments_its_own_cell \
    read_sites::tests::only_a_gated_static_app_before_publication_uses_the_counters \
    read_sites::tests::required_watch_survives_the_judgment_handoff \
    read_sites::tests::requires_exactly_one_matching_fresh_map \
    read_sites::tests::exact_typed_reads_cover_the_whole_map_and_propagate_failures \
    read_sites::tests::a_missing_snapshot_or_private_loss_cannot_pass_a_clean_public_report
  do
    scan_unit p11scope "$getter::$leaf" --features getter-read-sites
  done
)
```

- [ ] **Fixture patch**. Add the two ordinary leaves under
  `discovery::scan::tests::scope_controls::`.
  `code_and_fill_never_supply_records` stages individually viable
  relocated records in instruction bytes and trusted fill. Keep the
  expected data record and its name independent. Compare the exact
  permitted and requested spans and results. Its positive twin
  classifies only the decoy span as valid data and requires the extra
  record and its correct referent. `every_break_has_a_readable_twin`
  pairs each of the 32 negatives with the identical crossing restored
  to one readable placement. Require the intended table or interface
  on the positive side and the precise missing result on the other.
  A decoder that never joins must fail this test. Keep these tests
  separate from `data_windows::`. Run on the old path first, recording
  the failing positive assertions as ordinary reds on the isolated
  feature branch. No skip, changed expected result or release merge.
  Repeat on the structural path at 6.3 and through production at 7.3.
- [ ] Pin these validation sites in the review inventory now. At 6.3
  kill the single-map test at `S/decode.rs:1701–1748` on both the
  fresh and recollected paths (`S/bracket.rs:1683,2072`). Kill its
  non-X empty predicate at `S/decode.rs:1768–1784` and the old
  eligibility fingerprint at `S/bracket.rs:1561–1618,2184,2427`
  and `S/cache.rs:1472–1514,1551–1613` independently. Use
  `split_support_survives_recollection` and
  `new_executable_piece_invalidates_empty_and_cursor` below.
  Record results before accepting any combined check.

### 3.1 — Separate the comparison from the correction

**Files** — Reuse `S/tests/{data_windows,resume_matrix,proof_meter}.rs`,
`tests/discovery_scan.rs`, `tests/workspace_contracts.rs` and the existing
diagnostic. No new behavior in this task.

- [ ] Run `scan_oracles baseline` against the joined baseline with the two
  test commits and the 3.0 carry fixes. Require the precise five failures and three passes in
  the design, covering 1,370 and 74 cases. Save each distinct wrong
  result. A compile error or a different failure needs investigation.
  The wrapper checks only the harness roster and exit code. Confirm the
  fixture assertions separately. Expect 1,084 missing rows and 240 false
  prefixes in the first red leaf, 16 lost links, 6 missing rows, 16 missing
  rows plus 4 lost links, then 4 false completions. Check 3.0's two
  extra controls separately. Only the specified positive failures are
  expected before activation. Use `scan_oracles active` after the switch.
- [ ] Run `scan_unit p11scope discovery::scan::tests::resume_matrix::resume_matrix_split_matches_roomy_and_discards_on_identity_change`
  and the `discovery_scan`, `workspace_contracts` and
  `manifest_pinning` targets. Also run `scan_unit p11scope` for the
  `discovery::scan::tests::` leaves
  `raw_metadata_preserves_a_real_elf_zero_fill_table_in_the_last_file_page`,
  `module_with_only_executable_mappings_keeps_its_no_table_row` and
  `replay_pass_publishes_the_extended_table_after_a_writable_tail_change`.
  Repeat those after activation. Compare with CK. Record baseline work,
  bytes, caller inventory and the default 2,112-slot x86 getter pairs.
- [ ] Resolve the replay request at
  `S/tests/resume_matrix.rs:1035–1045` before changing its semantics.
  Preserve the 68-slot prefix, changed-prefix and unconfirmed twins.
  `tests/discovery_scan.rs:144–169,286,533,648` also embeds a single
  non-X mapping assumption. Keep that independent oracle for its original
  inputs. Add a separate per-piece oracle for new layouts. Do not edit
  the original assertion if an existing fixture violates it.

### 3.1a — Reserve and transfer the original open

**Files** — `D/{handle_table,inventory,inventory_coordinator,scan_pass}.rs`,
`D/identity/{scanned_bind,scanned_bind_modules,manifest_pin_read}.rs`,
`D/engine/{initial_plan,scan_orch,views,retire}.rs`,
`src/inspect_system/{collect,inventory_cgroup,identity}.rs`, `src/fd_budget.rs`,
`S/{acquire,bracket,witness,cache,budget}.rs` and new
`D/handle_table/pending.rs` and `S/tests/file_input.rs`.

**Interface** — Extend `Filing::Acquire` to lend the same owner to
scan and pin in sequence. `begin_pending` reserves a private row,
`resume` checks the generation and borrows the open, `promote` consumes
the lease with proven metadata, and cancel/drop releases it. The
collector moves the owner with its retained work. Keep the existing
engine, collector, inspect and scratch domains separate.

- [ ] Add `discovery::scan::tests::file_input::pending_open_obeys_handle_and_fd_limits`
  at the scan-and-pin boundary. Inject a cut before proof. With two
  slots and one trusted reservation, park A, try distinct B, then use
  the trusted slot. Assert the exact peak of two, one scan row, no
  lender for A, a named table refusal and no speculative open of B.
  Move to the next collector pass, finish A on its original file,
  consume the row once, drop its last pin and run an eligible follower.
  Prove the later B retry too. Independently lower only FD headroom
  with ample table space. Cross the reserve by one including a parked
  mount and local opens. Check the different stop, zero new opens and
  exact debit before and after transfer. A one-shot reports loss.
- [ ] Vary upper/lower selection, path replacement after the cut,
  reserve change, final stamp failure, cancellation, eviction of a
  completed receipt, lost owner, dropped handoff and teardown. Check
  the actual open identity through the second maps read and promotion,
  exact closes and old-generation refusal after reuse. Require a
  current lower or a specific veto, no substitute pathname. Contrast
  a proven duplicate at capacity with equal unproved candidates.
  Hide a raw file in a cursor, lend a pending row, re-open by name,
  recycle the upper, double-file, double-charge or release early in
  turn. Check both occupancy **and** the fake file owner's independent
  open/close trace. Require the corresponding assertion each time.
- [ ] Implement the pending state and consuming handoff against the
  existing proof worker. Test the owner seam first with a yielding
  input and selection result. At 3.2 repeat through the parser, at
  4.1 through lower selection and at 6.3 through the real bracket.
  Keep a bounded ready queue for independent work and preserve the
  named unpaid suffix. Exercise admission with and without a reserve
  sample, sharing, failed promotion and trusted demand. Do not trim
  unresolved cursors to make space.
- [ ] Run the new leaf and `discovery::handle_table::tests::` leaves
  `preopen_fast_path_defers_without_opening_when_full`,
  `shared_acquire_carries_resident_mapped_and_relends`,
  `copy_up_pair_files_two_rows` and `nonunique_inode_files_never_share`.
  Run affected pin-budget and collector tests, `scan_batch` and a
  lifecycle review before depending on persistence. Commit custody
  separately from file parsing.

### 3.2 — Charge the held-file input before any header

**Gate I before starting 3.2.** The 3.1a transfer seam alone cannot
qualify a collector. `src/inspect_system/assemble.rs:436–452` and
`inventory_cgroup.rs:1153–1159,1237–1245` rely on dropping a per-pass
table. Repeating the additive hold at `D/handle_table.rs:394–410`
can strand every seat. Subtracting saturated totals can lose another
phase's protection (`D/inventory_coordinator.rs:2728–2776`). The
facts transfer in `D/inventory_coordinator/window.rs:665–745` and
`S/budget.rs:910–950` can accept the same owner after job invalidation
(`src/inspect_system/inventory_cgroup.rs:82–117,379–417`).
Replace the demand of each phase once, clamp only available space and
require both the issuing owner and the still-current job for leases.

**Answer to Gate I.** Keep continuity opt-in until 7.3. A coordinator
that opts in owns one table beside its retained facts. Take both only
after scope and policy validation. Move the table into the same worker
closure as the request. The worker uses that table for count and member
filing and returns it in the collection. The coordinator accepts a
single return for the outstanding ticket. A second request cannot
manufacture new capacity during the loan. A discarded job releases
its files and leaves a detectable lost ticket. A one-shot collector
keeps its existing per-pass table.

Keep the count manifest, semantic manifest and pre-arm demands
separate. Replace each phase’s outstanding demand, including zero.
Subtract the demands from availability with saturation there alone.
Prune dead rows before evaluating new demand. Reconcile only the excess
unfinished rows when demand grows, preserve the oldest work and record
each cancelled subject as a lost reservation. A confirmed share spends
one row regardless of how many phases use it. Use cumulative admission
counters for the original open and report pass deltas.

Bind the ticket to the coordinator and the issued job fence. Check
both at return and before reuse, including a parked job invalidated
between passes. Check cancellation and freshness around every loan
and before promotion. Reject stale work even under an identical root.
Close once and report the loss while retaining independently validated
file facts. Row identifiers and the job fence retire on exhaustion.
Do not infer authority from a row number, an FD number or a nonce.

`collector_returns_only_current_leases` runs the real collector and
publication boundary. Assert three unchanged passes, replacement by
zero and oversized demand, shared trusted holds, exact deltas, waits,
closes and the first distinct follower. Kill repeated addition, early
clamping, owner-only return, unchecked reuse, exchanged tickets with
equal local counters and both exhaustion errors separately. Require
the loss and close before another borrow can run.

**Files** — B3 successors of `E/{elf,elf_tables,elf_snapshot,elf_rawscan,ranged,ranged_walk,io_capped}.rs`,
the B4 held-read and EOF owners, `S/{cache,budget,cache/proof_charge}.rs`,
`D/scan_pass.rs`, `src/process/metered_io.rs`, the 3.1a pin-input
owners and `S/tests/file_input.rs`. Keep unrelated consumers
on their existing adapters.

**Interface** — The observer owns `FileInput` over a held file and
existing grant. `FileBuild::advance(input, work) -> FileStep` is
generic in the ELF owner. Save the original proof meter, stamp,
owned parse state and next range. The screening result can later
supply the winning region builder without a new header parse.

- [ ] Add `discovery::scan::tests::file_input::every_attempt_settles_once`,
  `failed_got_name_cannot_authorize_anchor` and
  `fallback_resumes_without_new_allowance`. Exercise the real observer
  adapter plus a scripted positioned input. Compare typed sequences of
  requests, permits, returned bytes, logical charges, hash debit,
  terminal reason and next-object progress. Start with one byte left.
- [ ] Drive snapshot, early probe, ranged, scattered, retention,
  positioned names and fallback through short then error, interrupted
  retry, EOF, over-retention decline, terminal denial, and genuine fast
  path decline followed by a paid fallback. Cut inside each, then
  resume. Compare to the same uninterrupted inputs. Remove the header
  permit, restore a direct name read, lose a partial count, clear an
  unknown GOT exclusion and reset the meter separately. Require each
  test to reach its mutated site. Include a credible anchored table.
- [ ] Add `discovery::scan::tests::file_input::zero_credit_finishes_only_exact_stable_eof`.
  Trace at the native call boundary below the supplied reader,
  including `src/process/metered_io.rs` and the scan pin/hash input.
  Compare an exactly funded final byte, a file one byte longer at
  opening and growth before the final stamp. With no remaining data
  allowance require **zero** additional data calls in all three,
  paid metadata and respectively verified EOF, the actual limit and
  changed file. Add shrink, failed final stamp and early zero.
  Reintroduce just `eof_at` or omit either stamp. Check two interrupted
  attempts followed by a short success and the interruption limit
  with every attempt separately admitted. Force a hidden retry.
  Keep the standalone `eof_probe_reads_one_byte_outside_any_allowance`
  contracts with their surviving owners through B4.
- [ ] Add `discovery::scan::tests::file_input::scan_pin_resumes_without_a_free_prefix_read`.
  Use an object larger than one window, exact owner and changing
  stamp twins. Check byte-for-byte digest and exported facts against
  the uninterrupted result, charged retained state and no native
  reread below the frontier. Lose only the retained digest or file
  bytes and require precise refusal, never offset-only permission.
  Restore the free prefix at `D/identity/manifest_pin_read.rs:70–84`
  on the scan path and require a trace failure. Keep the existing
  `discovery::identity::tests::whole_file_hash_resumes_past_one_window_instead_of_restarting`
  and the independent manifest batch budget unchanged.
- [ ] Implement the design ledger at the first possible call, keeping
  logical header gates, physical bytes and hash proof separate. Never
  precharge estimated table bytes as moved bytes. Limit retries and
  forbid fallback on a denied call. Wire both raw and snapshot adapters
  in this task and exercise them end to end. Where a new refusal can
  affect a live grant, hold that activation for the atomic switch in
  7.3. Never expose a new loss to a consumer that assumes completion.
- [ ] Run all six file-input leaves and the proof-meter leaves below. Compare
  every unchanged success and explain changed charges or refusals.
  Keep typed failure and source-guard inventories current. Review and
  commit this boundary before region work.

### 3.3 — Classify loaded regions in the joined ELF crate

**Files** — Add `E/{regions,region_tests}.rs`. Modify `E/lib.rs`, the B3
owners of `loader_view.rs`, `elf_rawscan.rs`, `elf_tables.rs`,
`ranged.rs`, `ranged_walk.rs` and `elf_snapshot.rs`. Update
`crates/manifest/src/elf.rs` only at the facts adapter. Recheck
`crates/shared/scopekit-elf/{CALLERS.md,MIRRORS.toml}`.

**Interface** — `FileBuild::regions(page: PageSize, work: &mut Credit<C>) -> RegionStep`
advances the selected open's validated headers under checked geometry.
Borrow only inside one step. Use the joined credit API with clock `C`. Return a
yield with an owned position, a typed format failure or complete
`RegionFacts` with the partition, unresolved ranges and anchor exclusions.
Keep proof-byte accounting in the original per-open meter. Keep provider
vocabulary in the manifest adapter.

- [ ] Under `scopekit-elf` prefix `region_tests::` add
  `reader_forms_agree`, `claims_are_local_to_each_load` and
  `layout_rejects_wrap_and_page_aliases`. Use fixed expected spans for
  empty, sectionless, multi-load, short, poisoned and partially overlapping
  claims. Test each data header, zero fill, non-allocated sections,
  conflicting instructions, linker fill and the 4/16/64 KiB geometry
  matrix. Check exact file and virtual clipping, overlapping LOAD file
  intervals with distinct virtual translations retained, a stop during
  ordering and every refusal.
- [ ] Run each leaf. Demonstrate that losing only one ranged non-LOAD
  claim changes the expected partition. A missing symbol alone gives no
  behavioral evidence.
- [ ] Implement the checked endpoint sweep and feed both parsers to it.
  Carry actual file length across retention fallback. Charge successful
  and failed proof arms once. Keep sorted lookup of competing LOADs.
  Return facts only on the accepted bounded
  route. Retain the charged partial index under the file stamp and
  geometry when yielding. Never save borrowed input across passes.
  Keep the existing export, version and anchor decisions.
- [ ] Rerun the three leaves, the ELF crate's differential corpus and
  `hostile_inputs_elf`, `elf_table_caps`. Run
  `scan_rust test --locked --target-dir "$SCAN_TARGET" -p p11scope-manifest --features identify --test elf --test scattered --test flood_consumers --test overcap --test hash_authority -- --test-threads=1`.
  Require parity outside the new facts, including error text and refusal
  accounting. Run the four `discovery::scan::tests::proof_meter::`
  leaves `scan_cache_err_arm_debits_refusal_hash_spend`,
  `scan_cache_snapshot_arm_debits_refusal_hash_spend`,
  `scan_cache_snapshot_arm_refuses_a_work_ceiling_charge` and
  `proof_charge_debits_both_legs_and_latches_a_refusal`. Commit the
  facts and tests.

## Round 4 — Bind ranges, project occurrences and bound reads

### 4.1 — Return evidence for the selected original

**Gate L before activating binding.** Each adapter starts a new counter
at `S/acquire.rs:1377–1387,1581–1592`. Construction at `D/scan.rs:1029`
and `S/bracket.rs:654,687–694` can renew the eight attempts allowed by
`D/overlay_witness.rs:35–43,691–696`. Own spending on the deep request
across groups and resumes. In `binding_attempts_survive_adapter_recreation`
spend seven, then the eighth (success and failure), cut and reconstruct
through the production constructor at 6.3. The next eligible query, also
in a second group, must report exhaustion with zero dispatch and no stale
grant. Keep the zero-query collection veto and a fresh-request success.
Reset only on resume to kill the guard.

**Files** — `D/{identity,overlay_witness,kernel_identity,sweep_attribution}.rs`,
`D/identity/{file_proofs_identity,file_proofs_keys}.rs`, `S/{acquire,witness,bracket,cache}.rs`.
Add `D/identity/range_bindings.rs` and `S/tests/range_bindings.rs`.
Use `S/tests.rs`, `D/d4_overlay_cells.rs` and the 3.1a handle owner.
Keep the existing pin, capability and witness owners.

**Interface** — `bind_ranges(group, winner, view, grant) -> Bindings`
returns an explicitly scoped `WholeKey` or the ordered range verdicts
in the design. Keep held and mapped device domains separate. Pass only
the range verdicts to the structural scanner. At 4.1 call the real
binding operation with scripted phase inputs and inspect its grants
and refusals. Run the existing full-scan fixtures on their unchanged
path. The new decoder and closing bracket first use the scripts end
to end in 6.3. Production policy and withdrawal follow at 7.3.

- [ ] Add `discovery::scan::tests::range_bindings::winner_must_bind_each_range`
  and `binding_is_renewed_on_close_and_replay`. Put a skipped middle
  range under a nonunique key, a missing held proof, two colliding
  Btrfs maps keys and mixed overlay originals in both orders. Exercise
  table, triple, own anchor, name and dependency. Prove a second
  conflicting witness after a successful upper and after lower selection.
- [ ] Remove one binding or reuse the first answer. Require the exact
  refused range, no unauthorized read, old stranger refusal or named
  gap, and independent valid rows. Test an all-ordinary key-wide fast
  path via `MappedFile::key_is_identity` with matching stamp and zero
  witness calls, scope refusal and witness exhaustion. Substitute
  `may_retain` alone on Btrfs and require failure. A missing
  executable proof cannot approve data.
- [ ] Obtain the fixture ruling for both
  `discovery::scan::tests::examined_scan_lower_proven_arm_threads_the_caller_budget`
  and `discovery::scan::tests::examined_scan_lower_proven_arm_resolves_the_proven_lower_file`.
  Today `S/tests.rs:11436–11462,11514–11551,11581–11690` consumes
  one answer per call and asserts totals of one and two. Preserve
  those counts **for selection**, the one incremental lower resolve,
  chosen identity and rejection of the upper. Measure later charges
  separately. Keep the two-query ceiling of the selection-only
  `D/d4_overlay_cells.rs:5272–5342` helper unchanged.
- [ ] Add `discovery::scan::tests::range_bindings::overlay_phases_use_the_actual_winner`.
  Supply exact finite scripts for selection/opening, close and
  retained replay opening/close. Use the same one executable batch
  as selection for opening. Expect `[1,1,1,1]` held and `[2,1,1,1]`
  lower. Assert phase, ordered ranges, actual open, unused answers
  zero, shared debit and distinct lower identity. Change only the
  close answer, then only the replay answer. Omit a middle verdict
  and contradict a second range without changing the first. Start
  with seven attempts spent and one winning held query. Closing must
  refuse without a ninth call. Keep the collection veto at zero.
  Prove the vector **before** its aggregate. Force reuse of a first
  result, an aggregate-only result and a reset at close separately.
- [ ] Add `executable_join_cannot_clear_unbound_data` in the same
  module. Require joined executable, zero reads and zero kernel
  calls for ambiguous non-X data, its specific typed loss, unfinished
  coverage and an independent eligible range. In 6.3 use a described
  executable range that supplies a real table and matching interface
  through successful close and replay. The close-only and replay-only
  changes must withhold that approval. At 7.3 check the actual grant,
  withdrawal and `PARTIAL`. An early data refusal cannot pass the
  executable positive. The old substring check in
  `unscoped_scan_with_proven_witness_joins_without_gap` only checks
  the join. Keep its meaning and seek a ruling before changing any
  conflicting reason. Never suppress the new data loss to pass it.
- [ ] Prepare deterministic held **and** per-range answers at the
  `ScanIo` boundary for `BracketFixture` and `BigMappingFixture`
  (`S/tests.rs:715–739,891–944,20010–20039,20062–20120`).
  Keep FD and mapped identities independent. Use a valid unique
  positive and a positive requiring actual per-range lookup. Script
  every contributing piece and dependency by phase, including name
  and target. Add `synthetic_binding_is_independent_of_image`.
  With fixed image remove just one required answer under a nonunique
  key. Expect the binding refusal and zero affected reads. Assert all
  positive requests consumed. Keep a real filesystem control and
  change no production fallback. Seek the fixture ruling before edits.
  At 6.3 vary only image continuity with binding still successful.
- [ ] Implement the strong binding beside the old group screen. Use
  only existing authorized executable-range queries. Keep unproved
  data out of the reader. Batch queries, including the winning lower,
  and rebind on use. Preserve pass-local kernel evidence, the original
  pin fallback contract and module publication with a named gap.
- [ ] Run all five binding leaves, the three 3.1a/4.1 open and lower
  controls and `discovery::scan::tests::` leaves
  `k1_guard_data_range_needs_no_witness`,
  `k1_guard_fresh_upper_joins_through_one_witness_query`,
  `unscoped_scan_with_proven_witness_joins_without_gap`,
  `cgroup_scoped_scan_publishes_overlay_module_with_unproven_gap` and
  `cgroup_scoped_unproven_witness_completes_its_decode_cursor`.
  Assert cursor scheduling ends while coverage remains incomplete in
  the scoped refusal. Review identity and privacy before wiring reads.

### 4.2 — Own the ordered plan

**Files** — Add `crates/manifest/src/provider_scan.rs`,
`P/{pieces,copies,pieces_tests}.rs`. Wire `crates/manifest/src/lib.rs`
under `identify`. The integrator owns any necessary
`crates/manifest/Cargo.toml`, `Cargo.lock` and
`architecture/crates.toml` dependency rows. Check both workspaces.
Use the accepted ELF and procfs edges. The observer retains credit.

**Interface** — `Scan::begin(subject, facts, target, request, checkpoint)
-> Result<Scan<'a>, Refusal>`. `Subject` borrows the complete view index,
the selected group including unresolved ranges, `Bindings` and export
facts. `Target` carries validated machine, layout and page size. A private
`Piece` preserves mapping, actual interval and translation candidates.
`placement(span, work)` checks the entire support and can yield.

- [ ] Add `provider_scan::pieces_tests::copies_never_pay_for_each_other`,
  `projection_uses_address_order`, `one_placement_for_the_whole_span` and
  `ordinary_unreadable_is_still_owed` in `p11scope-manifest`. Use fixed
  expected intersections and a tiny independent interval model. Test
  adjacent repeated offsets and the compatible reversed-LOAD twin,
  three pieces with pairwise-only intersections, two widths, both cuts
  of the triple, late anchor, partial aliases and disjoint addresses.
- [ ] Make otherwise identical ordinary sectionless bytes readable,
  then inaccessible beside a good copy. Repeat for the actual last
  file-backed zero page. Require `UnreadableCopy` with no reads from
  that occurrence. Drop the whole described range to get `MissingExtent`.
  Test a deliberate partial alias and a partial group separately.
  Require no invented debt on code, trusted fill, actual holes outside
  claims or the valid no-LOAD executable-only control.
- [ ] Implement the file-union check and lazy address projection.
  Mutate each independently. Drop placement, check neighbors only, force
  consecutive file offsets, and filter unreadable data early. Require
  false rows, missing rows or incorrect typed coverage respectively.
  Repeat through actual decoding and replay in rounds 5–7.
- [ ] Declare `D/load_count.rs` in `D/mod.rs` with a single
  interruptible sorted sweep over executable file intervals, independent
  of PKCS#11. Test `discovery::load_count::tests::exec_multiplicity_matches_reference`
  with duplicate starts, nested intervals, touching endpoints, data-only
  aliases and exhaustion. Check both consumers against the original
  count. Only a completed count has a minimum of one.
- [ ] Run all four pieces leaves with `scan_unit p11scope-manifest`
  and `--features identify`, then the multiplicity leaf and the two
  existing `discovery::scan::tests::` leaves
  `double_load_detector_fires_only_on_duplicate_executable_coverage`
  and `same_file_load_count_counts_distinct_executable_instances`.
  Run `scan_rust check --locked --target-dir "$SCAN_TARGET" -p p11scope-manifest --no-default-features`
  and `scan_rust check --locked --target-dir "$SCAN_TARGET" -p p11scope-discover`.
  Verify the helper has no observer dependency. Commit the projection.

### 4.3 — Make a read require admission

**Files** — Add `P/{window,window_tests}.rs`, extend
`crates/manifest/src/provider_scan.rs`. Keep the scripted reader here.
Round 6 connects target reads to the grant adapter from 3.2.

**Interface** — `Access::read(&mut self, request: ReadRequest<'_>,
dst: &mut [u8]) -> Result<usize, ReadFault>` consumes one approved
request. Private construction limits it to a purpose, proven slice and
remaining allowance. The adapter obtains and consumes a fresh
`IoPermit` immediately before the single underlying call, including any
retry. The `Spend::spend(&mut self, work: Work) -> Result<(), Stop>`
part of `Access` reserves each paid step.
`window(&mut self, at: Address, need: Need,
access: &mut impl Access) -> Window<'_>` distinguishes ready, genuine end
and a typed interruption. The reusable scratch is at most `READ_CHUNK`.

- [ ] Add `provider_scan::window_tests::partition_matches_unsplit`,
  `absolute_lattice_and_anchor_lookback` and `each_read_needs_a_permit`.
  Assert every byte cut, three pieces, no invented zero word, hard gap,
  unaligned start, checked last address, stop-before-call, zero read,
  short positive and error. The recorded request must never cross an
  unapproved byte. Use an independent expected read ledger.
- [ ] Run the three leaves against a buffer-local model and remove one
  permit or one margin as negative controls. Check the first divergence.
- [ ] Implement absolute alignment, a sliding buffer with both
  `104 * word_bytes` margins, and exact ownership of trigger starts.
  Bound read-ahead by paid work. Settle actual bytes even on error.
  Keep a hard end separate from unresolved placement and a renewable cut.
- [ ] Rerun all three leaves and the pieces tests. Require 840/420-byte
  maximum table extents, 24/12-byte triples, no duplicate bulk reads
  and no uncharged retry. Commit the bounded reader.

## Round 5 — Decode both record types in the manifest crate

**Files** — Add `P/{tables,interfaces,dependencies,decode_tests}.rs`.
Extract the structural parts of `S/decode.rs`, `S/cache.rs` and
`S/witness.rs`. Keep application scoring, transport and cardinality
policy behind adapters. Keep the existing observer path for differential
testing until the switch. No second permanent implementation.

**Interface** — `Scan::advance(&mut self, access: &mut impl Access) -> Step`
yields `More`, `Yield(Stop, Pending)` or `Done(Pending)`.
`Pending` owns rows, private causes, dependencies and the checkpoint.
`Access::admit(&mut self, item: Admission<'_>) -> Result<Repeat, Stop>`
keeps logical cardinality separate from per-occurrence work. A repeat
still pays decode and I/O charges.

### 5.1 — Retain and compare the reason for every candidate

- [ ] In `p11scope-manifest` under `provider_scan::decode_tests::` add
  `full_row_beats_boundary_prefix`, `anchor_and_header_have_distinct_owners`,
  `ordinal_index_matches_expansion`, `ranking_retains_derivation`
  and `only_final_winners_suppress_overlaps`. Check 67/68/92/104 slots,
  all-null rejection, foreign dependency, strict tail, same-offset
  ordinals, zero runs and actual addresses under relocation.
- [ ] Pin `Direct` versus `Anchored`, declared, offered and usable
  extents and actual supporting pieces. Use an unknown-major anchor at
  ordinal 103, an independent extension of a valid 2.x prefix and a
  direct 2.41 future-minor prefix against a longer weak rival. Change
  only the anchor, owner, exclusion or support. At this step check
  derivation and re-ranking on the same recorded inputs only.
  Remove proof kind and infer it from walk as separate faults.
  Staged and completed receipt replay requires 6.3.
- [ ] For A–B–C, with A and C disjoint and C above B above A, require
  exactly A at index 0 and C at 1 in the final address-to-index map,
  with B absent. Check the distinct indices before any links. Permute
  insertion order and cuts. Show early pruning by B fails. Include
  same-start ties and distinct simultaneous addresses. Test the
  aliased-export budget. Charge retention and every conflict visit.
- [ ] Implement a single decision and ranker. Delay pruning until
  justified by settled winners. Share the reverse definition index,
  keep negative resolutions and preserve live and exact-width checks.
  Rerun all five leaves. Review and commit ranking and provenance.

### 5.2 — Resolve triples and names once

- [ ] In the same module add `early_triple_survives_late_table`,
  `name_is_not_a_fourth_word`, `name_failure_is_not_a_split` and
  `deferred_reads_choose_sparse_or_streaming`. Test target before and
  after, removed winner, both word cuts, both widths and flags 0/1.
  Require no fabricated final zero. Preserve unknown flag bits at
  full target width. Check the mixed middle page.
- [ ] Assert typed classification, requested ranges, remaining debt,
  pending retry input and exact association eligibility for null, foreign, bounded split,
  bounded non-NUL, short progress to NUL, zero, I/O error and exhausted
  credit. Distinguish an unavailable proof from an ineligible address.
  Mutate zero to bounded end and read the next mapping independently.
- [ ] Link A and C to indices 0 and 1, with no B link, for every
  5.1 order. Remove B's competitor as a positive twin. Check
  `only_final_winners_suppress_overlaps` here with actual triples.
- [ ] For `deferred_reads_choose_sparse_or_streaming` keep hint
  space left. Require one clipped interval for overlapping and
  touching triples. For two separated triples with a one-word gap,
  require two calls and zero bytes from the gap. Alternate these groups
  and count union visits, request extents, words, lookups, calls
  and settled charges. Dense hints that fit must still use the
  ordered hint path. Distinguish it by visits and first unpaid
  source even if the reads coincide with a full pass. Now deny one
  hint, requiring the one-way suffix fallback. Cut inside its first
  triple, resume exactly and require the same final links. Check no
  matches and a late winner. No early name reads or admission.
  Mutate to one call per overlapping hint, fill every gap, force a
  dense fallback while space remains, reset on renewal and admit a
  loser separately. No price-only path exists. At the interval owner,
  with one piece and ample room, use triple starts at word indices
  0, 1, 4 and 8. Require reads of `[0,7)` and `[8,11)` words, four
  lookups, two calls, 80 LP64 or 40 ia32 bytes. The returned
  byte charges alone are three or two collection units respectively.
  Deny the second request once and check that word 8 remains owed.
- [ ] Implement the chosen traversal, link remap and bounded names.
  Re-run the four leaves, then
  `scan_rust test --locked --target-dir "$SCAN_TARGET" -p p11scope-manifest --features identify --lib -- provider_scan:: --test-threads=1`.
  Verify exact membership and refused twins. Commit the interface path.

## Round 6 — Prove progress and closing before activation

### 6.1 — Keep the active cursor working and charge the adapter

**Files** — `P/{checkpoint,progress_tests}.rs`, `D/{scan,scan_pass}.rs`,
`S/{budget,acquire,cache,provider_access}.rs`, new
`D/scan_pass/ordering.rs` and `S/tests/provider_budget.rs`.
Keep the existing observer payload and call sites compiling. Extract
generic indexing and storage over the payload, with the old cursor as
the production instantiation. Build the new `Checkpoint` instantiation
in adapter tests until the single switch. No live dual write or permanent
compatibility decoder. Run checks with and without test configuration.

**Interface** — `Checkpoint::{retained_bytes,progress}`, a checked
`reserve(bytes)` and the step API. `ProviderAccess` borrows the memory
reader, existing budget and operation counter. Use the same admitted
call boundary as file input. Preserve the source guards for metered
system calls, counting every real owner after the moves.

- [ ] Add `discovery::scan::tests::provider_budget::each_path_pays_actual_calls`.
  Through the actual adapter, charge bulk, replay, final comparison,
  deferred sparse, deferred streaming and name calls. Inject a short
  return then stop, partial error, refused allowance, clock expiry,
  zero and retry. Compare every typed leg to the design ledger, including
  the independent collection hook and permit consumption. Force bypass
  at `S/cache.rs:1354–1388` and a second permit debit separately. A
  17-byte deferred return and 17-byte ELF snapshot must differ as specified.
- [ ] Add `oldest_index_visits_each_cursor_once` and
  `nonproviders_build_no_regions` under the same prefix. Require a
  constant number of full store passes independent of group count,
  at most one scheduling visit per stored cursor, one lookup per group,
  no comparison-time lookup and direct staged lookup. Check multiple
  views, reused PIDs, completed cursors, ties, update, removal, cut and
  eviction. Count region and ordinal builds, parse and clone counts
  under cold/warm nonprovider and rejected upper workloads. Confirm
  zero cross-view target reuse and no nonunique-key hits.
- [ ] Implement the grant and pass indexes, including paid construction,
  staged results, stable sorting and size accounting. Mutate the lookup
  into the comparator and build regions before screening separately.
  Run all three leaves, the round 3 resume matrix and the existing
  `discovery::scan::tests::` leaves `resume_io_sites_admit_every_syscall`,
  `replay_read_is_one_metered_pread_per_debit`,
  `inventory_snapshot_read_charges_the_window_not_collection_work` and
  `record_decode_cursor_reclaims_dead_then_oldest_completed_never_live_unfinished`.
  Also run `inventory_decoder_retains_513_candidates_and_charges_repeats_across_windows`
  and `per_object_shortfall_refuses_reads_without_stopping_the_pass`
  under the same prefix. Require unchanged accounting on unaffected routes.
  Commit progress and adapter changes.

### 6.2 — Show finite progress under renewal

**Files** — `P/{checkpoint,progress_tests,validation}.rs`,
`D/scan_pass.rs` and its extracted history owner,
`S/{provider_access,budget,cache}.rs`, `S/tests/provider_budget.rs` and
`src/inventory/cgroup_runtime_tests.rs`.

- [ ] Add `provider_scan::progress_tests::every_cut_converges_or_names_the_limit`,
  `fragmented_first_subject_yields` and `retention_charges_every_field`.
  Cut before, on and after a sort, zero run, ordinal, slot, dependency,
  name, fallback, closure and eviction. Include an exactly sufficient
  grant, an impossible fresh grant and a per-object refusal.
- [ ] Add `discovery::scan::tests::provider_budget::two_rows_two_links_one_grant`.
  Run the real progress and debit owner over validated and unvalidated
  cursors with an **injected** exact image guard and closing result.
  Debit both through the normal seam. This tests scheduling only.
  Give each window room for one table and its entries, one interface
  and enough work and bytes for the final comparisons. Require the exact three-window validation trace in the
  design, a cut at closing, nonzero paid comparisons, unchanged final
  rows and links, and a small follower. Replace only A while B waits.
  Invalidate A’s decision and withhold publication in the staged
  result. Installed withdrawal follows in 7.1. Repeat with no room
  for the indivisible final check and with no file key. Require one
  precise loss and forward scheduling. The real bracket and Inventory
  wiring follow at 6.3.
- [ ] Add `inventory::cgroup_runtime_tests::validation_alone_earns_progress`.
  Feed committed scanner positions into the real resume history and
  snapshot decision. Keep sweep positions, retained count and layout
  constant while validation advances. Check renewal through closing,
  then no renewal for repeated cut, rollback, alternating layout,
  completed revisit or history refusal. Cover pre-selection parse and
  ordering progress too. A separate request ID cannot buy a pass.
  Restore the old `CoveredFrontier::passed_by` test alone and require
  the two-row sequence to stall. Run this with the existing
  `inventory::cgroup_runtime_tests::` leaves
  `cgroup_snapshot_resume_converges_across_healthy_multi_pass_advance`,
  `cgroup_snapshot_resume_refuses_recurring_layout_cycles` and
  `cgroup_snapshot_resume_keeps_evicted_completions_covered`.
- [ ] Implement separate acquisition, validation and publication.
  Preserve paid substeps under a pinned episode. Force replay from A,
  skip a comparison, charge a comparison as a new decode and reuse a
  first-window approval. Require independent failures. Rerun these
  leaves and `inventory_decoder_retains_513_candidates_and_charges_repeats_across_windows`.
  Confirm real repeats still pay. Commit progress separately.

### 6.3 — Close every decisive dependency under the right image

**Gate K before starting 6.3.** Pinning follows scanning at
`D/engine/initial_plan.rs:1650–1665,1791–1813`. The final file stamp
at `D/identity/scanned_bind_modules.rs:878–919` cannot validate an earlier
mapping decision. Finish resumable pin work before the last paid close.
`last_hash_yield_precedes_final_close` must trace that order, cut the
multi-window digest, change just one mapping or revoke the image with
unchanged bytes and stamp, and require the precise loss, no stale grant,
no free prefix and one release. An unchanged twin publishes once.
At 3.2 separate partial digest ownership by open and purpose. The file
key at `S/cache.rs:158–163` and `D/scan_pass.rs:2037–2077` is shared by
`D/identity/{manifest_pin_read.rs:59–155,scanned_bind_modules.rs:852–897}`.
`scan_partial_cannot_advance_manifest` interleaves both opens of one
file and cancels one. Require independent offsets and reuse only of a
fully checked inspection. Recheck L here through a new adapter.

**Files** — Add `P/{validation,validation_tests}.rs`. Use
`S/{bracket,cache,decode}.rs` at the adapter and the existing
`S/tests/{resume_matrix,proof_meter}.rs` as controls. Connect the existing inputs at
`D/{inventory,inventory/image_guard,inventory_coordinator/native_owner,inventory_coordinator/exec_stash}.rs`,
`src/process.rs` and `D/engine/{scan_orch,refresh,views}.rs`. Carry
request identity at scheduler entry. No new query outside its scope.

**Interface** — `Scan::close(pending: Pending, closing_view: ClosingView<'_>,
access: &mut impl Access) -> Validation`. `ClosingView` carries a second
map index, the exact subject proof and generation verdict.
`Validation` separates checked, unconfirmed and changed outcomes.
Only checked results may supply a complete receipt.

- [ ] Add `provider_scan::validation_tests::closing_checks_each_piece`,
  `forced_rescan_rejects_stale_completeness` and
  `replay_reproves_triple_and_target`. Change only an interior mapping,
  X, a target, a name or flags. Insert a second table with unchanged
  maps. Keep a clean copy. Cover positive and empty results, simultaneous
  stop and proved change, first held and subsequent unheld scans.
- [ ] Add `negative_resolution_changes_the_winner` and
  `same_path_exec_cancels_the_set` in the same module. Leave all good
  rows unchanged. Change only a missing or non-X external pointer of
  a discarded second table, a path/pin result or the 3.x refuting
  tail. For carried work, change just the decisive source slot under
  unchanged maps too. Check fresh, staged and completed paths with and
  without a concurrent stop. Require an unrelated mapping change to pass,
  including a split negative interval that still gives the same answer.
- [ ] Check a rival behind the frontier after equal-path exec with equal
  maps and an unchanged first table. Exercise exact, changed, foreign
  and unavailable guard results and the route without a guard. A
  continuation may keep paid work. A new request must sweep. Force
  PID-only continuity, reuse a cached match, lose the negative index
  and close only the first range as separate negatives.
- [ ] Replace the one-mapping `retain_tables` check with paid spans.
  Rebind the group and dependencies on replay and close. Close over
  additions even for positive results. Compare a real readable extension
  with a prefix ending at a hole, checking requested and returned lengths
  separately. Honor the 3.1 ruling. Test actual scanner paths through
  `S/tests/provider_budget.rs` under
  `discovery::scan::tests::provider_budget::image_route_controls_resume`.
  Assert the authorized guard call count and its revocation behavior.
- [ ] Keep `discovery::scan::tests::` leaves
  `p2_bracket_interface_descriptor_and_name_mapping` (one name read),
  `confirmed_empty_replay_keeps_its_row`,
  `rival_table_beyond_the_per_object_leg_is_found_on_the_next_pass`
  and `large_empty_reproof_completion_files_its_row`. Explicitly
  distinguish a scripted continuous image from a missing production
  proof. For the 12 MiB fixtures under 8 MiB legs, use a positive
  scoped check on every required boundary through the real adapter
  and a missing-proof twin. Preserve the completion assertions.
  Resolve any fixture evidence conflict before changing inputs.
  No bypass for a test build.
- [ ] In `discovery::scan::tests::provider_budget::` add
  `split_support_survives_recollection`. Close a valid split table
  fresh, from partial state and from a completed receipt. Delete just
  the second piece on recheck. Require exact rows and loss, including
  refusal on a genuinely changed span. Add
  `new_executable_piece_invalidates_empty_and_cursor`. Add a described
  RX occurrence only at closing, then separately only on resume under
  an unchanged ordinary fingerprint. The empty verdict must fail or
  reopen as appropriate. Demand the new contribution on fresh scan.
  Mutate each dependency and fingerprint site listed in 3.0 here.
- [ ] Add `provider_scan::validation_tests::derivation_survives_every_replay`
  using 5.1's derivations. Repeat `only_final_winners_suppress_overlaps`
  through staged and completed replay, with actual A/C links and
  no B. Repeat the 5.2 name debts
  and the 3.0 scope controls. Require paid, non-restarting progress.
- [ ] Run `two_rows_two_links_one_grant` through the **wired**
  Inventory adapter, bracket and image owner on the staged path as
  `discovery::scan::tests::provider_budget::wired_three_windows_require_current_image`.
  Use the 6.2 trace including actual guard, binding, comparison and
  closing costs. Replace only the exact guard result with no proof,
  then revoke it between passes. Require `ImageUnconfirmed` or the
  specific change with no cross-window set grant, while the independent
  small follower still runs. This assertion must fail on an injected
  unconditional pass. Repeat through the selected producer in 7.3.
- [ ] Rerun `pending_open_obeys_handle_and_fd_limits` and all 4.1
  scripts with the joined bracket. For
  `synthetic_binding_is_independent_of_image` keep the successful
  identities unchanged. Assert the exact mapping-change refusal after
  **one** name read, the rival visible and cursor finished on pass
  two, and the empty case's actual absence row at completion within
  its existing six passes. Never count an earlier identity refusal
  as a pass. Include the missing-binding and missing-image twins
  separately. Preserve the scripted x86 machine and 4 KiB page
  geometry even when run on a host with different page size.
- [ ] Exercise the complete/unvalidated branches of
  `discovery::scan::tests::resume_matrix::` using
  `readable_v32_prefix_with_unmapped_extension_replays_the_prefix`,
  `unreadable_tail_of_a_full_v32_row_keeps_the_cursor_unchanged`,
  `inconclusive_replay_reads_keep_the_carried_cursor` and
  `a_short_replay_read_charges_its_returned_bytes`. Rerun all validation
  leaves and `scan_batch`. Review the privacy, proof and budget boundary
  before activating. Commit validation separately.

## Round 7 — Prove withdrawal, then activate on x86

### 7.1 — Carry proof to the installed policy before the switch

**Files** — `D/{scan,engine,identity}.rs`, `D/engine/{carried,views,initial,initial_plan,tick,loader,loader_arm,retire,records}.rs`,
`D/inventory_coordinator/{semantics,publication}.rs`, `src/plan.rs`,
`src/plan/{build_lower,build_pieces,build_entries,merge,plan_extend,plan_retire,plan_rebuild,plan_shed,plan_validate}.rs`
and `src/attach/{links,session,retire,probes_single}.rs`. Check
`S/{decode,witness,cache}.rs` and the moved scan owners too.
Add `src/plan/provider_basis_tests.rs` under
`plan` and `D/engine/provider_scan_tests.rs` under `discovery::engine`.
Update constructors and all index moves with the assessment.

**Interface** — `apply_scan(validation, module) -> ScanAssessment` keeps
the providing view, occurrence and basis per row. `merge(incoming,
relation)` requires an explicit relation, including retirement.
`CheckedRow`, `CheckedLink` and `CheckedSet` reach lowering.
`MetadataCarry` is single-purpose permission for a previously installed
basis. Check the 3.1a owner and generation at every handoff. Preserve
the actual registration through cleanup. A reused number grants nothing.
Implement and review 7.1 in three increments, current layout, copy
reconciliation and session withdrawal. Keep the tests with each step.

- [ ] Add `plan::provider_basis_tests::adverse_debt_withdraws_after_extend_exact`
  and `closed_link_is_independent_of_unrelated_loss`. Start with 68
  verified semantic slots. Keep every name, pin and target unchanged.
  Add only an unreadable ordinary alias, then separately an unchecked
  close with a retained exact link. Inspect actual rebuilt and extended
  slots, indices, standard membership, authorization and exact
  new/replace/retire sets. Require 68 replacements into count-only for
  the otherwise sole basis and no other delta. Preserve a genuinely
  closed link with unrelated loss and a real metadata-only restore.
- [ ] In `discovery::engine::provider_scan_tests::` add
  `same_address_tail_loss_withdraws_despite_fresh_link`. Hold a
  3.2 header, full readable extent, 68 own slots, getter, address
  and genuinely reclosed exact association fixed. Change only the
  anonymous target at ordinal 68 from non-X to X. Keep unrelated
  debt to force incomplete union in both examinations. Require the
  historical bit true, current layout false, current association
  still present, all 68 slots withdrawn to descriptor zero through
  merge, exact extension and actual installation. Include first sight
  without proof, newly proved and stable positives. With no getter or
  link and full export corroboration assert the public walk drops
  from `full` to `known_prefix`. At carrier reduction check separately
  that an old positive alone cannot cover the remaining current
  claim. Reinstate the historical OR **only at each consumer**.
  Check initial inventory, plan entries, both promotion predicates,
  layout shape/core, scoring, tick copies, lowering and installation.
  Retain `incomplete_rescan_unions_the_extension_proof` unchanged
  unless the owner rules otherwise. Make three identical-address
  requests, then recheck twice within one of them. Keep one history
  row while superseded completion tokens fail. Change just the
  decision generation under that same request, deliver the earlier
  completion last and verify both layout and association consumers
  reject stale support. Count actual row visits. Checking a set for
  every slot must fail the cost assertion. Change an unrelated row
  separately and retain the independent checked association.
- [ ] Add `copies_need_retirement_before_remap` and
  `agreeing_tables_do_not_transfer_links`. Under the existing
  `discovery::engine::tests::` prefix resolve and rerun **all seven**
  contracts below before changing merge. Keep the existing single
  remap ruling too. Until then keep new expectations on separate
  controlled inputs. A failure of an existing assertion needs a
  recorded decision before changing that fixture.

| Existing leaf | Decision and positive control |
| --- | --- |
| `merge_ownership_direct_multi_row_link_drops_on_superseded_mapping` | Two simultaneous addresses in one input have no retirement. Both own links survive. |
| `merge_ownership_direct_multi_row_union_grants_no_linkage` | Preserve a sole actual referent. The unlinked sibling never inherits its basis. |
| `merge_ownership_e1_refresh_multi_row_link_drops` | Drive `inventory_candidate` with both current addresses. Resolve the retained 0x0800 independently. |
| `merge_ownership_e4_lowered_multi_row_link_drops` | Repeat through `apply_pinned_lowered_module` and inspect committed state. |
| `merge_ownership_direct_repeated_remap_coalesces_unlinked_history` | For genuine remaps supply an actual retirement for each move. |
| `merge_ownership_e1_repeated_refresh_coalesces_history` | Same positive retirement evidence through refresh. |
| `merge_ownership_e4_repeated_lowering_coalesces_history` | Same evidence through committed lowering. |

- [ ] On **each** of direct, owned refresh and committed lowering,
  permute 0x1000 and 0x2000 and test both linked, only first linked,
  only second linked and neither. Assert the address behind each final
  link, never its index alone. Check each contributor, actual target
  deduplication, and count-only after retiring the only basis. For a
  shared physical target inspect the source before final reduction.
  Keep a 0x0800 survivor with its own proof, remove only on proved
  retirement, or retain separately with affected grants denied when
  unknown. For repeated actual moves require one current occurrence,
  its fresh layout and links, and one coalesced unlinked history row.
  Require the no-retirement twin to reject address rewrite. Test
  agreeing views with different associations, later agreement after
  contradiction, pure live and independent manifest sources. Kill
  offset-only matching and link transfer at each boundary.
- [ ] Add `discovery::engine::provider_scan_tests::replacement_withdraws_the_installed_basis`
  across the engine's apply seam and the session's actual owner checks.
  Start with an installed semantic registration. Remove its last basis
  while keeping pin, names and numeric slot. Inspect the original
  links, pins/ticket, active plan, actual descriptor and evidence
  acceptance before mutation, at every return and after settlement.
  Offer a later sample, a queued sample and a stale completion after
  slot reuse. Exercise compaction, pin migration and index recycling.
  Require no semantic acceptance after loss. Exercise successful
  downgrade, retirement and a surviving independent basis separately.
- [ ] Force a pending original, failed original detach and refusal
  before safe removal, then generation loss before and after new
  installation, failed switch clear, attach error, partial pair and
  failed cleanup. Exercise `replace_targets` directly with native
  ownership blocking and with an old slot link. At the real caller
  assert the pending return precedes replacement and a clean detach
  leaves no original link. Do not simulate an impossible old link
  after successful detach to cover the early return. Require proved
  deactivation and synchronization or a named terminal session stop
  before further use, with ownership retained until cleanup. Prove
  ordinary count-only or inactive status on clean failure, safe
  recovery respecting freeze and no restart of a stopped session.
  Remove just the fence, release the ticket early, skip the postcheck,
  restore the old grant on failure or trust only the plan bit. Each
  must fail independently.
- [ ] Force the old assumed-finished permission, link on presence alone,
  cross-view OR, offset-only rewrite and stale descriptor carry one at
  a time. Exercise initial plans, exact rebuild, inventory reduction
  and attachment. Rerun all six new leaves and `plan::tests::`
  `unfinished_rescan_of_verified_table_keeps_semantics_without_replace`,
  `unfinished_rescan_with_consistent_rename_replaces_only_renamed_slot`,
  `unfinished_first_scan_grants_nothing` and `tail_excision_remaps_standard_layout_basis`.
  Under `discovery::engine::tests::` run
  `remapped_legacy_prefix_carries_only_the_fresh_extension_proof`,
  `remap_match_yields_to_the_exact_live_match`,
  `metadata_restoration_carries_decode_attempt_provenance` and
  `a_generation_lost_before_replacement_leaves_the_detached_targets_inactive`.
- [ ] Resolve the inputs of `src/plan/tests.rs:943–986,1170–1262`
  and `D/engine_tests.rs:45063–45196` before migration. Preserve the
  68-slot carry, the consistent rename's 67 kept and one replaced, and
  the single remap with fresh tail proof when retirement is proved.
  Supply the real metadata restore or retirement event only with the
  required fixture ruling. Add the no-proof twins. Completion false or
  an address change alone cannot synthesize either event.
- [ ] Review the typed consumer path on real producer-shaped inputs
  before activation. Keep it beside the old path in tests until 7.3
  when a live producer cannot supply the evidence yet. Commit the
  preparatory interfaces and tests. Switch producers and consumers
  atomically. No temporary production default that treats missing
  proof as verified.

### 7.2 — Carry losses to retry and presentation

**Files** — `D/engine/{scan_orch,initial_plan,views,owned_watch,refresh,carried,tick,loader}.rs`,
`D/inventory_coordinator/semantics.rs`, `src/plan/{build_lower,build_pieces}.rs`,
`src/inspect_system/{assemble,collect,inventory_cgroup}.rs`,
`src/run/{seal,launch_exec}.rs`, `src/render/verdict.rs`,
`src/records/{skip,catalogue}.rs`, `src/records/{CALLERS.md,MIRRORS.toml,caller_counts.tsv}`
and `architecture/gap-catalogue.json`. Extend
`D/engine/provider_scan_tests.rs` from 7.1. Update
`docs/{usage,known-limitations}.md` with the exact observable limits.

**Interface** — `ScanAssessment::merge(&mut self, incoming: &Self,
relation: Relation)` distinguishes same subject, live-only addition,
different view, replacement and retirement.
`ScanAssessment::losses(&self)` iterates typed, subject-bound causes.
Convert into the existing public vocabulary only after decisions.

- [ ] Add `discovery::engine::provider_scan_tests::suppression_cannot_finish_a_scan`,
  `independent_view_cannot_clear_loss` and `only_own_retry_retracts_absence`.
  Include a marker in a pathname, an unhinted getter, resource stop,
  misleading sibling text, metadata carry, same and changed layouts,
  disagreement then agreement, pure live growth and both merge orders.
  Assert that repeated causes fold by subject, distinct causes survive
  the same public redaction and exhausted history remains incomplete.
- [ ] Run those leaves. Remove one cause, grant from an agreeing sibling
  or reclassify by message text. Require three independent failures.
- [ ] Prepare typed results into the initial, live, inventory, empty-plan,
  retry, backstop and render decisions. Retain the unchanged authority
  gates and public schema. Reconcile the beside records, caller inventory,
  gap catalogue and source readers. Preserve module-only bypass.
- [ ] Rerun the new leaves plus `discovery::engine::tests::` leaves
  `table_gap_backstop_names_unproven_unstopped_decodes`,
  `table_gap_backstop_skips_stopped_or_refused_decodes`,
  `owed_table_gap_retracts_only_its_own_absence_rows` and
  `live_union_preserves_finished_scan_without_new_static_table`.
  Run `artifact_contracts` selectors
  `documented_scan_operation_cap_matches_the_code` and
  `release_docs_keep_turnover_pause_scan_and_fold_truth`.
  Run `scan_batch`. Commit the loss handling and review the typed
  route end to end before connecting production.

### 7.3 — Switch all producers and consumers together

**Gate H before starting 7.3.** Deliver adverse evidence to the current
owner synchronously before discarding a candidate. Retain cleanup or
stop if withdrawal cannot complete. Refresh (`D/engine/scan_orch.rs:743–793`),
loader (`D/engine/loader_arm.rs:2088–2156`), inventory
(`D/inventory.rs:1018–1059`) and early apply exits
(`D/engine/records.rs:499–540`) can all bypass detach. In 7.1–7.2 add
`discarded_candidate_still_withdraws`. Lose A's sole basis, then make
B wait at pin, fail inventory postcheck or hit each early exit. Require
zero candidate commits, normal gap and retry, retained cleanup and no
new or queued acceptance for A. Keep queued-only and independent positives.
Moving withdrawal into successful apply must fail.

**Gate J before starting 7.3.** Equal indices can skip replacement at
`src/plan/plan_extend.rs:199–230,257–278`, while reproduced commits can
skip projection at `D/engine/records.rs:1970–2017,2090–2133`. Loader
equality (`D/engine/loader.rs:617–652`) conveys no new authority.
Rebind support at the owner on successful recheck even on an empty
physical delta. In 7.1–7.2 add `empty_delta_rebinds_installed_support`.
Keep descriptor, slot, open and request equal, with and without deferred
publication. Require zero changes to registrations, generation B installed,
late A refused and loss of B withdrawing the last basis. Repeat with
set-only support, one rotated contributor, an independent link and
wrong phase and purpose. Skip only the empty-delta update to kill it.

**Gate M before performance acceptance.** Reaping on misses and the
equal-key walk at `D/handle_table.rs:50–59,275–298,357–381,465–584`
can visit 499,500 predecessors at 1,000 residents. Equal FD keys need
not permit lending in the maps domain
(`D/identity/file_proofs_identity.rs:29–49,122–127,202–204`). Index
only possible lenders by full and routing keys, reject static mismatches
before stat, recheck and charge candidates, and amortize stale cleanup.
`nonlenders_do_not_multiply_probes` varies Btrfs nonlenders independently
of mappings and bytes. Require no sharing and bounded visits, metadata
calls and reaps. Include a real lender, death after refusal, repeated
full misses and a small follower. Restore the equal-key walk and
per-miss pruning separately. Each must break the visit bound.

**Files** — `D/{scan,scan_pass}.rs`, `S/{bracket,acquire,budget,cache,decode,witness,provider_access}.rs`,
`D/{identity,sweep_attribution}.rs`, new `S/tests/provider_coverage.rs`
and a new `tests/provider_scan_partitions.rs`. Include all required
consumer wiring from 7.1–7.2. Keep the round 1 module
and existing fixture oracle. Update the split-source inventory and
corresponding caller tables in the same change.

**Interface** — Consume `Validation` through one observer conversion
`apply_scan(validation: Validation, module: &mut ScannedModule) -> ScanAssessment`.
`ScanAssessment` carries the private subject, typed losses, confirmation
and attempt/stop/finished decisions through reconciliation.

- [ ] Add `discovery::scan::tests::provider_coverage::all_routes_share_the_plan`
  and `discovery::scan::tests::provider_coverage::occurrence_read_ledger`.
  Compare direct, held, lower, cached,
  getter, hint and unhinted routes. Exercise the independent oracle in
  the `provider_scan_partitions` target against predeclared per-piece
  expected rows, including the mixed middle page and unreadable alias.
  Run `ordinary_and_zero_tail_through_projector` under the same unit
  prefix on the actual last-page fixture, both readable and unreadable.
  Include the no-LOAD control and no-read assertions.
- [ ] Add `discovery::scan::tests::provider_coverage::incompatible_seam_never_publishes`.
  Repeat the 4.2 placement matrix through actual fresh, continued and
  completed paths. Assert no joined table, late anchor, trusted short
  prefix or triple across the bad seam, the exact typed loss and an
  independently valid sibling. The differently ordered compatible
  LOADs must still succeed. Bypass placement only at each call site.
  Also add `failed_name_reaches_retry_without_a_grant` in that module.
  Keep the table unchanged and verify name class, link basis, bounded
  request count, typed loss, retry and public verdict after 7.1–7.2.
  Treat zero and error as clean bounded end in turn to kill each guard.
- [ ] Add `discovery::scan::tests::provider_coverage::map_growth_is_charged_once`.
  Increase mappings per subject with fixed eligible bytes, then eligible
  copies with fixed file bytes. Compare typed counts for opening and
  closing rows, projection work, calls, bytes, examined starts, retained
  state, scheduling and readiness of a following small provider. Remove
  one debit and reintroduce the per-export map walk as separate negatives.
  Require the design's bounds, no increase in caps and identical useful
  coverage at completion.
- [ ] In `tests/provider_scan_partitions.rs` require
  `native_provider_layouts_match_declared_rows`. Add controlled
  ordinary and packed provider fixtures to this integration target.
  Cover normal, read, table, interface, name, RX, mixed, mixed-copy,
  interface-copy and unreadable-copy modes. Compare observed rows,
  indices and exact projected loss to fixture declarations. Add a
  native default-link build separate from explicit linker controls and
  record its actual LOADs. Run on x86 now and on ARM in 8.6. A synthetic
  width result cannot replace either.
- [ ] Re-run `scan_oracles baseline` before the switch. Match each baseline
  failure. Check the new tests observe real decoder inputs on both
  ordinary and executable data.
- [ ] Switch the store payload, any held 3.2 changes and typed
  consumers together. Route fresh, partial, replay and negative scans
  through the new APIs. Replace the old per-mapping loops, the duplicate
  multiplicity walk
  at `S/bracket.rs:1368` and `D/sweep_attribution.rs:995`, and the
  repeated data filter. Both multiplicity callers must refuse an
  inconclusive count. Keep thin compatibility functions only
  where existing callers or guards require them. Leave a single attempt
  producer and restore. Delete displaced production rules,
  old cursor instantiation and test-only transition adapters.
- [ ] Run `scan_oracles active`. Require **8 passed, 0 failed, 0 ignored**
  and all 1,444 fixture cases. Run all six new leaves,
  `table_decode_attempted_has_a_single_producer` under the existing
  scan prefix, and the `discovery_scan`, `provider_scan_partitions`
  and `manifest_pinning` targets. Check no code/padding read and no
  false clean result. Commit the switch on the feature branch.
- [ ] Repeat 3.0 and 3.1a, the 4.1 phase scripts, the 6.3
  `wired_three_windows_require_current_image` positive and no-proof
  twin, both validation controls and 7.1–7.2 through production.
  Require the exact 68-slot withdrawal, real metadata-only restore,
  fresh link after tail loss, unlinked walk, all seven copy controls
  with their approved inputs and every refusal boundary. Verify
  `executable_join_cannot_clear_unbound_data` at final projection.
  Run the scoped and unscoped overlay controls. On a qualified host
  require the session and identity campaigns from
  `scripts/run-privileged-lib-tests.sh:422–456,578–595,1168–1184,1213–1226`.
  Use exact retirement, quarantine, downgrade, reattach, witness,
  Btrfs identity and overlay selectors with the campaign flags.
  Repeat on the native FULL candidate in 8.6. A fallback or missing
  host prerequisite cannot pass a positive.
  Run `scan_batch` and the design's busy-host comparison. Require
  independent x86 review before taking this as the port baseline.
- [ ] Intentional x86 corrections to carry in the activation record,
  apart from the ARM port and the neutral swaps. Corrupt section-name
  table: the staged file reader refuses the object with the typed name
  fault (a name table that is not a string table, a name index past the
  table, an unterminated name, a final byte outside the file), where the
  synchronous reader accepts or declines into a contiguous parse that
  accepts. `staged_refuses_a_corrupt_name_table_that_the_synchronous_reader_accepts`
  (`crates/manifest/src/elf/file_build/pairing_tests.rs`) pins every case of
  both sides. At the switch either keep this refusal as the one rule and
  update that table, or restore the synchronous behaviour; the choice
  is recorded here, never left as drift.

## Round 8 — Selectively port the native ARM64 boundary

This is option C. Review the donor `5f5649b74` by function and license.
Take the useful target leaves, fixtures and contracts. Leave its second
sweep, completion flags and old ELF reader behind. Keep one writer for
shared build, BPF and CI files. Prepare the runner and negative controls
first. Keep ARM builds under review on the feature branch. Only the
assembled, measured candidate in 8.7 can enable the support claim.
Keep x86 and ia32 gates throughout. No production bypass or new feature
switch for tests. Keep each change buildable on the supported x86
host. Use the model and separately buildable components for early
ARM checks. If native integration depends on a later component, hold
the dependent acceptance open and require it in 8.6. A partial build
never counts as the native proof.

### 8.1 — Prepare measurement and refusal controls

**Files** — `scripts/{check-bpf-load-kernels.sh,bpf-load-report.py,measure-verifier-headroom.py,record-verifier-budgets.py,check-entry-object.py}`,
`scripts/native/verifier-stats-probe.c`,
`scripts/{build-task-storage-reader.sh,build-task-storage-canary.sh,verify-canaries.sh}`,
`tests/python/{test_bpf_kernels_contract,test_bpf_kernels_omission,test_bpf_load_report,test_task_storage_canary}.py`.
Use the active suite registration and native syscall ABI on each host.

- [ ] Add `test_native_aya_membership_and_headroom` in
  `test_bpf_kernels_contract.py`. Match machine, feature profile,
  observer, native probe, kernel, actual relocated Aya load records,
  full root identities, auxiliary roles and budgets. Check real doctor
  and Inventory commands in `check-bpf-load-kernels.sh:423–424` plus
  the required Detailed and Journal sets. Distinguish objects that load
  privately. Never infer membership from filenames or a total count.
- [ ] Make omissions, duplicate or wrong root, misclassified auxiliary,
  missing BTF or stats, wrong ABI, unrelated binary, failed load,
  missing role and over-budget mutants fail independently. Test the
  95%-of-limit ceiling in the headroom tool and the next instruction.
  Separately enforce the kernel runner's 25% headroom default and
  each applicable per-program budget in `bpf-load-report.py`. Demand actual
  processed counts. Keep all existing x86 checks.
- [ ] Port measurement, workload and canary tooling before relying on
  verifier output. Verify the native probe and reader target flags,
  task storage seed, provider and helper machines. Preserve guest command
  limits and the existing x86 guest matrix. Require the native ARM
  runner to test its actual kernel. A guest label cannot qualify it.
- [ ] Run the four Python suites through the registered runner under
  the lock. Run the measurement self-checks, then the x86 live positive
  and refusal controls. Review and commit the gate. The ARM load proof
  follows on the candidate after 8.2–8.5.

### 8.2 — Admit one target throughout the process

**Files** — Add `src/target_abi.rs` with declaration in `src/lib.rs`,
test sibling `src/target_abi_tests.rs` declared as `target_abi::tests`.
Update `build.rs`, the joined
ELF classification and loader-view owners, `crates/manifest/src/elf.rs`,
`crates/discover/src/isolation.rs`, `src/{process,doctor}.rs`,
`src/run/launch_exec.rs`, `D/engine/{loader,loader_arm,selection}.rs`,
`D/{pause,elf_needed}.rs` and `S/cache.rs` where they select a target.
Test native admission and refusal in `crates/manifest/tests/elf.rs`,
`crates/discover/tests/{cli,fixture_provider}.rs` and
`tests/launcher_chain.rs`. Include `crates/discover/tests/isolation_live.rs`.

**Interface** — `admit_target(host: Machine, image: ImageAbi, page:
PageSize) -> Result<Target, AbiRefusal>`. The observer policy consumes
generic ELF facts. Only the validated layout and geometry reach
`Scan::begin`. A helper validates its own native ABI independently of
observer launch policy.

- [ ] Add `target_abi::tests::every_route_agrees_on_machine_and_class`,
  `exact_acquired_checks_image_before_words`,
  `launch_sniff_matches_full_admission` and
  `page_is_independent_of_word_size`. Enumerate little/big endian,
  ELF32/ELF64, i386, x86-64, ARM32, AArch64 and unknown. Cover both
  hosts. Exercise the exact acquired route at `D/engine/selection.rs:1708–1715`
  with native AArch64 success and wrong-class refusal before reading
  one target word. Include held, cached, lower, loader and helper.
- [ ] Exercise below, at and above the launch cap and a growing file
  taking the sniff after stat. Keep script behavior. Force independent
  class and machine acceptance, restore the x86-only match in selection
  alone and use host width for compat. Each must fail.
- [ ] Port target, process creation and loader register leaves. Pass
  the pre-fork checked page size to layout, pinning and calibration.
  Test 4/16/64 KiB inputs, failure and a layout plain only at 4 KiB.
  Keep offline classification separate from live admission. Require
  helper isolation on native ELF. Preserve x86 model inputs on ARM
  without an override in production.
- [ ] Run all four units, `scan_oracles active`, `launcher_chain` and
  `scan_rust test --locked --target-dir "$SCAN_TARGET" -p p11scope-discover --test cli --test fixture_provider --test isolation_live -- --test-threads=1`
  on suitable native hosts. Require `isolation_healthy_sparse_lazy_provider_matches_trusted`
  on a Landlock-enabled kernel. Add `isolation::tests::isolation_unavailable_refuses_before_load`
  in `isolation.rs` with a controlled unavailable-fence input. Run it
  with `scan_unit p11scope-discover` and the full selector. Prove refusal
  without running the provider. Keep a real unavailable-host result
  separate. Review and commit target admission.

### 8.3 — Preserve named argument access

**Files** — `build.rs`, `crates/ebpf-common/{build.rs,Cargo.toml,src/lib.rs,src/object_policy.rs,src/object_flow.rs,src/object_wire.rs}`
(the common build script is new),
`crates/ebpf/{Cargo.toml,src/main.rs,src/image_bank_proof.rs,src/inventory.rs,src/journal_roots.rs}`,
new `crates/ebpf-common/src/argument_access_tests.rs`,
`src/key_operation_tests.rs` and
`tests/{object_producer_activation,object_producer_owner_store,bpf_map_contracts}.rs`.
Keep both BPF crates on edition 2021 and preserve both lockfile contracts.

- [ ] Add `argument_access_tests::fetch_trace_matches_every_action`
  to `p11scope-ebpf-common`. Use independent expected traces by function,
  exact row shape, ABI, build and query from the design. Give each
  argument a distinct source. Test unmarked, count-only, disabled,
  missing, rejected ABI, invalid function, action, guard, input, result,
  template and find fields. Generic 7 and all 8/9 must have zero reads.
- [ ] Require one private pair and one unwrap index-7 fetch on their
  admitted rows **in both builds**. Require both KEM results on positive
  FULL rows, zero result on an encapsulation query or unavailable output
  and zero KEM input and result acquisitions in P0. Keep authorized S1
  accounting and FULL query input separate. Remove only the P0 pair
  fetch, then unwrap, then allow KEM in P0. Move the FULL fetch before
  the query or action guard with the same outputs. Each mutation fails.
- [ ] Require the explicit v3 X7 source decision before enabling those
  leaves. Put fixed reads behind the last applicable guard. Test native
  x86 default, ARM and deliberately mismatched host/child configuration.
  Verify actual compiled paths in Detailed and Journal for FULL and P0.
  Re-run the unit with and without `--features stub-object-attributes`
  in separate targets, all three integrations and `artifact_contracts`
  selectors `selection_transport_never_carries_name_bytes` and
  `live_discovery_bpf_classification_is_exact_and_output_only`.
  The observer's P0 feature selects the BPF child. Select the common
  crate feature explicitly in its own test. Keep the existing
  `object_flow::tests::` leaves `kem_entry_p0_gate_refuses_before_any_fetch`,
  `kem_entry_query_shape_retains_no_result_pointer` and
  `kem_build_flavor_precedes_acquisition`. Verify the actual child
  build features, including Journal, in both modes.
  Compare x86 maps, sections and relocations under equivalent features.
  Review privacy and code generation. No verifier claim yet.

### 8.4 — Bind every iterator writer to the reservation

**Files** — `crates/ebpf/native/{vma_identity.c,vma_identity.h,vma_identity_harness.c}`,
`src/attach/identity_iter.rs`, `src/attach/identity_iter/{records,probe,loader,geometry_tests}.rs`,
`D/{kernel_identity,kernel_identity_tests,overlay_witness}.rs` and
`tests/identity_iter_standalone.rs`.

- [ ] Add `attach::identity_iter::geometry_tests::every_writer_requires_its_reservation`
  and `discovery::kernel_identity::tests::retarget_and_size_use_reserved_slots`.
  Verify actual capacity versus occupancy at reserve, install, parent
  before fork, calibration, initial write, member rewrite, reset and
  maximum record length. Cover 4/16/64 KiB, query failure, zero,
  disabled, spare page, short, unaligned, overflow, wrong backing,
  partly populated, last slot and one past. Preserve x86 roomy acceptance.
- [ ] Implement one checked constructor carrying reservation and used
  slots separately. Remove independent divisions at `D/kernel_identity.rs`
  lines 597, 1300, 1914 and 2472. Validate every config update including
  stale-generation calibration. The kernel checks the same active shape.
  Failed writes invalidate the binding. Keep map layout unchanged.
- [ ] Restore a fixed stride in each division separately, swap installed
  count for capacity, accept an extra ARM page and substitute 4096 on
  failure. Check both new leaves, the native harness and
  `identity_iter_standalone`. Review before qualifying the kernel route.

### 8.5 — Verify actual installation, detach and return

**Files** — `src/attach/{instance,instance_tests,prearm_witness}.rs`,
`src/manifest_getter_privileged_tests.rs`,
`src/{uretprobe_hazard,doctor,render,render/verdict}.rs`,
`scripts/qualify-return-probe-admission.py`,
`scripts/matrix/{verify-uretprobe-seccomp.sh,uretprobe-seccomp-harness.c}`
and `tests/python/test_return_probe_admission.py`.

- [ ] Add `uretprobe_hazard::tests::exit_zero_without_a_return_is_unproven`.
  Check mechanism × status × confinement × override, missing hooks,
  zero and matched returns, doctor advice and terminal drain. Keep raw
  wait-status classification separate from the final joined verdict.
  The syscall-specific experiment remains x86-only.
- [ ] Make one native test helper check original, fully armed and restored
  instruction states, endpoint ownership and full width. Call it in
  both getter readiness and
  `attach::instance_tests::privileged_instance_nonleader_exec_detaches_without_misrouting`.
  Require the initial joined call at the expected file offset and
  proof of the new mapping. Leave a controlled link installed at the
  detach assertion. It must fail there. Omit an installation, shorten
  the read and restore the old one-byte test as separate negatives.
- [ ] Run the new unit, the registered return-admission suite, all
  eight getter cells and the detach selector. Preserve both x86 drain
  negatives. Require the ARM unproven verdict even on a clean join.
  Review the return proof separately from native reader approval.

### 8.6 — Measure the candidate before activation

**Files** — New `src/native_abi_privileged_tests.rs` under `src/lib.rs`,
`D/kernel_identity_tests.rs`,
`tests/fixtures/abi-execution/named-results.c` alongside the call ledger,
`scripts/{run-privileged-lib-tests.sh,privileged_verdict.py}`,
`tests/{ignored-tests,privileged-campaign}.json`, staging in
`.github/workflows/privileged-tests.yml` and
`tests/python/{test_privileged_tests_workflow,test_privileged_verdict}.py`.
Use the collectors accepted in 8.1. Require the candidate to pass
every pending native check from 8.1–8.5 before activation.

- [ ] Require the 7.3 native layout test against the actual platform
  linker and the 8.2 enabled helper test and separate refusal. Repeat
  the ABI matrix through the integrated binaries. A foreign image
  selected by the exact path must refuse before any target word.
- [ ] Add and curate three leaves under `native_abi_privileged_tests::`
  in the same commit, updating every affected floor, shard and
  membership check. No blanket architecture exception.
  `privileged_result_pointer_calls_and_refusals` must invoke actual
  named signatures with an independent fixture ledger. Require pair
  and unwrap in FULL and P0, KEM positives only in FULL, a query,
  count-only and opt-out controls. A slot-count fixture alone fails.
- [ ] `privileged_native_return_proves_a_join` must join the known
  call and return and fail with only the return removed.
  `privileged_aya_program_inventory_and_headroom` must exercise actual
  loads in both profiles against 8.1 and detect a missing root,
  unavailable stats and over-budget program. Record exact per-root
  results. Pass the approved, prebuilt native collector and its digest
  through the curated test runner to this test only. Use test inputs
  `P11SCOPE_VERIFIER_PROBE` and `P11SCOPE_VERIFIER_PROBE_SHA256`, checked
  against the staged candidate before invocation. Do not trust an
  arbitrary path and digest supplied by the same caller. Keep the
  inputs out of the product. A missing or mismatched input fails
  the cell. Update every curated caller, including CI staging, with
  the cell in this task.
  Review on native x86 and ARM before proceeding.
- [ ] Reconcile the 47 failures in the historical native run at
  `a39df7729` by **full selector** against the candidate list. For
  each require a passing result, a proved architecture-specific
  replacement and retained original-host positive, or an open failure.
  Verify both sides of any renaming. No family-wide waiver. Run
  `discovery::kernel_identity::tests::auto_kernel_custody_holds_anchors_to_cap`
  alone under quiet conditions and with its batch. Add
  `discovery::kernel_identity::tests::anchor_cap_positive_reaches_capacity`
  using the same custody path. Pair a controlled available census with
  the actual host census. Require a typed held-to-cap outcome in the
  positive using the real census, in both quiet and batch runs.
  Check actual branch, cap, next refusal and cleanup. The existing
  census-refusal twin proves only the refusal. A held count above
  capacity or missing positive blocks activation.

### 8.7 — Require native CI and activate the reviewed candidate

**Files** — `.github/workflows/{ci,privileged-tests,bpf-kernels}.yml`,
`docs/{development,usage,known-limitations}.md` and the inventories
and runner tests from 8.1 and 8.6. Enable only the reviewed target.

- [ ] Plant omitted-cell, skipped positive, zero-selection, wrong
  architecture, profile and revision cases in the workflow tests.
  Require a failure for each. Check the full native build and actual
  jobs on a controller-approved candidate before declaring support.
- [ ] Require native Linux ARM CI on a runner with verified capacity.
  The [standard GitHub ARM label](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
  `ubuntu-24.04-arm` lists 14 GB of storage. That specification does
  not establish 15 GiB free for a workspace build. Check actual disk,
  native machine, BTF, permissions and available slots in advance.
  Select a larger or already approved dedicated runner when necessary.
  Missing prerequisites fail the affected gate. Keep x86 and ia32 jobs.
- [ ] Split native build and test from privileged checks within the
  concurrency limit. The first job must run format, check, clippy,
  the full ordinary ARM suite, both decoder widths in the model and a
  native default-link provider. The privileged job must match that SHA
  and feature profile, cover actual loads, the three new proofs, eight
  getter cases, identity, lifecycle, known calls and SoftHSM continuity.
  Require the separate P0 load and named-result matrix. Compare actual
  cells to the expected inventory. Keep real deployment-kernel
  qualification separate.
- [ ] Run `python3 -I scripts/run-python-suites.py --check`
  and `python3 -I scripts/run-python-suites.py test_privileged_tests_workflow.py test_privileged_verdict.py test_task_storage_canary.py test_bpf_kernels_contract.py`
  under the build lock. Include `test_return_probe_admission.py`,
  `test_bpf_kernels_omission.py` and `test_bpf_load_report.py` in the
  second command. Require all seven suites and the curated inventory.
  Commit the activation and CI gates together.

## Round 9 — Converge on one candidate

**Files** — Verify the assembled tree, the workflow files, qualification
inventories and operator documentation above. No new feature work.

- [ ] Run `scan_batch`, `scan_oracles active`, affected crates and both
  normal and `getter-read-sites` diagnostic tests on the restored
  commit. For the diagnostic use a separate `SCAN_TARGET` and
  `scan_unit p11scope manifest_getter_failure_records::tests::strict_loss_keeps_read_sites_outside_the_unchanged_profile --features getter-read-sites`.
  Run the same leaf in the default build and
  `scan_unit p11scope-ebpf-common getter_reads::tests::read_site_cells_cover_each_getter_and_slot_exactly_once --features getter-read-sites`.
  Match v1 and v2 bytes to the baseline. Verify no changed
  budget, exception, unrelated golden, hidden omission or stale mirror.
- [ ] Repeat the quiet performance comparison on the integrated tree.
  Keep the v0.8.0 crate comparison and the independent feature comparison
  to CK. Apply the design's median and exact-rate gates. Size system scale
  through `plan::build_from_sources_for_policy` with `AdmissionPolicy::Inventory`.
  Compare identical selected processes and linked providers, cold
  and warm, under ordinary, split, duplicate, many-map and stopped
  conditions. Compare actual cursor visits, discarded-file region builds,
  hint density, fallback calls, dependency visits and comparison costs.
  Require charged progress or a precise refusal, bounded
  memory and unchanged success for an unrelated small provider.
- [ ] Require exact-revision CI for the whole workspace including every
  shared crate, all contracts and shards, curated privileged jobs,
  BPF kernel matrix and native ARM. Inspect per-cell results and
  per-program verifier budgets. Verify default and separate-link native
  providers, known calls, identity, live getter pairs, return, lifecycle,
  canaries, helper refusal/positive and drain status on real hosts.
  Keep the original strict getter failure open until explained and
  independently cleared.
- [ ] Run the full independent review line on the combined change.
  Recheck every affected neighbor after corrections. Record residual
  limits, tested kernel/page combinations and operator-visible deltas.
  Release only after the combined candidate passes. Hand the actual
  file and call-site inventory to later crate and split work.
