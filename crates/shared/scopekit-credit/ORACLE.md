<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Independent oracle: method and coverage

Finding: differential tests must not compare a re-implementation with
itself. The corpora in `tests/corpus/` are therefore backed by an
independent oracle: the REAL base implementations executed on the
corpus inputs.

## Method

Base `656260c35` is extracted to scratch (`git archive`, never
committed) with a temporary in-crate test-only harness:

- one `#[cfg(test)]` shim per privacy domain (a child module sees its
  parent's privates), each with `oracle_<case>` tests that read the
  corpus inputs, execute the real functions, and print
  `ORACLE|<case>|<input>|<outcome>` lines;
- central `src/oracle_common.rs` (input loader, emitter, `LeafBudget`
  and `UnboundedProbeBudget` oracles);
- no production behavior changed anywhere: all shims are `#[cfg(test)]`
  and the scratch tree is deleted after capture.

Shim files (all scratch-only): `oracle_common.rs`,
`semantics_objects/oracle_slices.rs`,
`attach/inventory/oracle_capture.rs`,
`attach/inventory/oracle_activation.rs`,
`process/oracle_leader_exit.rs`,
`discovery/oracle_count_eligibility.rs`,
`discovery/oracle_coordinator.rs` (holder + stride),
`inventory/semantics/joint/oracle_machine.rs`,
`scope/oracle_cgroup.rs`, `discovery/oracle_scan_pass.rs`,
`inventory/oracle_provider_info.rs`, `process/oracle_metered_io.rs`,
`inventory/diff/oracle_input.rs`, `run/oracle_run_ready.rs`,
`inventory/oracle_cert.rs`.

Run: `cargo test -p p11scope --lib oracle_ -- --nocapture` in scratch
(through `p11-lock`; the lib-test route). The run is executed three
times and the sorted `ORACLE|` lines must be byte-identical (this
guards the timing-sensitive paths); `tests/corpus/oracle.txt` is the
committed capture.

Base history: the capture was first taken at `85a4fb307` and the shims
re-anchored to `656260c35` after the M1 split (only the drain-tick
shim moved declaration files, to `src/run/account_tick.rs`). Every
oracle-pinned item is token-identical between the two bases — modulo
`fn` → `pub(super) fn` visibility on `cert_unit` and `ReadyBudget` —
so the committed capture equals a fresh capture at `656260c35`. `scripts/merge_oracle.py --check` diffs oracle
against recorded corpora field by field (any mismatch means the
transcription or the oracle is wrong — investigate, never merge
blindly); `--write` replaces recorded outcomes with oracle outcomes.

## Per-case coverage

FULL = every verdict/state/constant/sample field executed; SKIP lines
are time-travel vectors real `Instant::now()` cannot execute (their
comparison semantics are pinned by the T-free past/now/future
vectors); sample fields marked keep stay transcription-counted.

| Corpus | Oracle source | Coverage |
|---|---|---|
| leaf | real `LeafBudget::{new,try_charge,try_charge_n,spent,remaining}` | FULL |
| slice | real `slice/pay/left/spent` + `SCOPED_RECOVERY_SLICE == 64` assert | FULL |
| retry | real `new/poll/charge/visit/window_open/spent` with a counting scripted clock + allowance-64 assert | FULL incl. samples |
| scrub | real `per_poll/expired`, real `ops_remaining` field, counting scripted clock + 257 assert | FULL incl. samples (the 2-line gate combination is cited, `activation.rs:738`) |
| leader | real `new/spend` with past/now/future deadlines + `for_commit` (128/+2ms) and `for_final_exit_proof` (1024/+20ms) asserts | T-free vectors FULL; T-lines SKIP; `n` kept |
| recovery | real `new/remaining/visit/spend/limit_visits/query` | FULL |
| holder | real pool incl. reservation/deferral counters + `1024*64 == 65536` assert | FULL |
| stride | real `new/spend_within/unit` with a counting stop + stride-64 assert | FULL incl. polls |
| cert | real `cert_unit` with a counting stop | FULL incl. polls |
| joint | real `available/spend` with past/now/future deadlines | T-free vectors FULL; T-lines SKIP; `s` kept |
| cgroup | real `charge()` + `work_units == 1<<20` assert | FULL |
| scanpass | real `from_limits` + `set_work_ceiling_for_test` + `charge_work` incl. sticky latch + 16Mi assert | FULL (terminal bit stays policy) |
| fold | real `InfoJoin` tables + `enqueue_fold` + `fold_step` (per-pass visits) + 64 assert | FULL |
| rows64 | real `find_line` on fixed 16-byte-row fixtures (never-matching find) + `CHUNK_BYTES`/`MAX_ROW_BYTES`/64 asserts | FULL (rows counter reconstructed, see below) |
| parse | real `ParseBudget::node` | FULL |
| ready | real `tick()` + `exhausted()` with backdated starts + 16384/50ms asserts | FULL (3x stability-verified) |
| unpaced | real `UnboundedProbeBudget::{expired,spend}` | FULL (verdicts only; neither side counts) |
| retained | pattern (`while remaining > 0` + deadline break, `src/inventory/capture.rs:3633-3638`, seal `-= 1` sites) | INSPECTION (5 lines, cited) |
| cadence | pattern (`*budget < cost` gate + `-= cost`, `semantic_capture.rs:3187-3191`) | INSPECTION (3 lines, cited) |
| intake | pattern (`.take(64)` + deadline break, `src/discovery/member_stop.rs:785-790`) | INSPECTION (cited) |
| work | patterns (`work == 0`, `min`, `<=`, `plan/conservative_drain.rs:44`, `src/discovery/inventory_coordinator.rs:2947`, `semantic_capture.rs:2311`) | INSPECTION (single expressions, cited) |

Rows-counter reconstruction (`rows64`): the real loop counts a row,
then gates, then calls `find`, so exactly one counted row can go
unfound — the row whose gate refused. With the chunk-aligned fixture
the refusal site is provable from observables: done or
examined == total leaves rows as-is; otherwise examined == 63 mod 64
identifies the gate row (+1); open/read refusals happen at chunk
starts. The oracle implements exactly this rule (commented with the
proof in `oracle_metered_io.rs`).

## Reproduction

The `oracle/` directory beside this file commits the exact shim
sources plus a line-by-line application table (`oracle/README.md`),
so the capture is reproducible without the (deleted) scratch tree:

1. `git archive 656260c35 | tar -x -C <scratch>`; copy
   `crates/shared/scopekit-credit/tests/corpus/*.txt` to
   `<scratch>/oracle_inputs/`.
2. Apply the shims per `oracle/README.md` (all scratch-only).
3. `cargo test -p p11scope --lib oracle_ -- --nocapture`, three times;
   `diff` the sorted `ORACLE|` lines (must be byte-identical).
4. From the crate dir, `python3 -I scripts/merge_oracle.py --check
   tests/corpus/oracle.txt` (must be clean) then `--write` with the same
   capture path. The join is keyed by (case, input), so the committed
   sorted capture `tests/corpus/oracle.txt` is itself directly
   checkable, and the `api_guards::oracle_merge_check_is_clean` test
   pins that on every run.
