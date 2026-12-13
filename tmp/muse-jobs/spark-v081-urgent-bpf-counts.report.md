# v081-urgent-bpf-counts lane report

Outcome: both controller findings fixed, whole classes closed, one commit.
Commit `1ec8b2272cdad22c843d07aa4cdeb537ef726180` on branch
`task/v081-urgent-bpf-counts` (base `7c26b49bd`):
`bpf: use atomic counter adds and scrub the length stash at exit` (17 files).

## Finding 1: lost per-CPU evidence counts -> shared atomic path

- `crates/ebpf/src/inventory.rs` (`USAGE_EVIDENCE`) and
  `crates/ebpf/src/inventory_callers.rs` (`CALLER_EVIDENCE`) now bump via
  the shared `counter_add` instead of plain load/`saturating_add`/store.
- Class sweep over every map-value counter update in `crates/ebpf` (Rust
  and native) converted the remaining plain read-modify-write sites to
  the shared atomic per language (`__sync_fetch_and_add`,
  `__sync_fetch_and_or`, file-local `pw_add`): `member_stop.c`,
  `prearm_witness.c`, `selected_detailed.c`,
  `selected_detailed_baseline.c`, `image_bank_proof.c` (2 sites + 1 OR).
- Pin: `tests/bpf_atomic_scrub_contracts.rs` (12 tests) fails on any
  plain read-modify-write of a map value and on any unnamed atomic path.
  14/14 new-check mutants killed.
- Binary proof (base `7c26b49bd` vs tip objects, same toolchain): the 12
  (Inventory) and 14 (Callers) saturating bump sites in uprobe/uretprobe
  now emit `lock xadd` (several tail-shared into one xadd); zero
  saturating adds and zero plain map stores remain in either flavor;
  unrelated functions keep identical xadd counts. Net code effect:
  Inventory uprobe -752 / uretprobe -136, Callers uprobe -848 /
  uretprobe -136, Detailed `.text` 0 / `iter/task` +8 (bootstrap visits
  atomic). Overflow semantics moves saturating -> wrapping per the
  mandated policy; a 2^64 evidence counter is unreachable and live vng
  gates assert the counts.
- Residual disclosed for routing: `INFO_START` is a different inventory
  object/family needing new endpoint-domain sweep infrastructure; it is
  explicitly pinned, not silently dropped.

## Finding 2: EVIDENCE_START never cleaned -> scrub with START

- Native `remove_start` (`crates/ebpf/native/task_owner.c`, extern in
  `task_owner.h`) now retires `EVIDENCE_START` with its `START`, after
  successful `START` deletion: every START removal path (returns,
  exit/exec sweep, collisions) passes through it. Absent (-2) is
  healthy; real deletion failures poison loudly without changing the
  START custody verdict; failed removals keep both rows for retry.
  Journal-gated exactly like its siblings (`P11SCOPE_OBJECT_JOURNAL`,
  not inventory-only), mirroring the Rust `p11scope_journal_roots` gate.
- Lifecycle comment in `crates/ebpf/src/main.rs` updated.
- Pin: the same contract test file carries the per-call start-map scrub
  table (START, OBJECT_START, JOURNAL_START, EVIDENCE_START) and fails
  when a thread-keyed start map lacks exit+exec scrubbing.
- No map-capacity constant raised; none touched.

## Proof

- Offline: new 12/12 contract tests; 17+ neighbor/integration targets
  green; standalone suites 168 tests OK; matcher suite 104 tests OK.
- BPF verifier load: main vng gate PASS on 4 kernels; journal gate PASS
  after re-recording only the two measured `v7.0.14` budget rows (+15%
  margin; pre-existing staleness proven by a baseline v7.0.14 leg with a
  +167-state lane delta). `v7.4-rc3` rows cannot be re-recorded locally
  (kernel unavailable); left untouched.
- Goldens in the same commit with reason: `tests/bpf-verifier-budgets.json`
  (two measured rows) and the noninterference record (new cumulative
  v0.6.0-anchored transition 23, `identical: []`, no sections
  added/removed). The transition was measured with the repo harness run
  locally under CI-identical `--work` and `RUSTUP_HOME` paths with the
  pinned release toolchains, and the harness's own matcher was run
  against the saved evidence objects: all three objects
  `allowed-change`, matching exactly this lane. The record-only amend
  keeps BPF inputs identical to the measured tree (verified by diff).
  Note: the v0.7.3 repin record is not an ancestor of this base (625
  main-line commits between); the cumulative shape absorbs that plus
  this lane, as designed.
- Final gates on the assembled candidate via `p11-lock`: fmt, check,
  clippy clean; lib 14648 passed with 1 environmental FD-headroom flake
  (passes isolated, unrelated discovery area); `artifact_contracts` 391
  passed with `stopped_canary_capture_lifecycle` timing out for
  pre-existing host slowness (untouched base needs 370 s for that suite
  vs its 300 s guard; zero shared inputs with this lane, proven by file
  closure and a passing base run); two other contract cases flaked once
  under load and passed on re-run. Python suite registry check covers
  all 254 suites.

## Notes and deviations

- Mid-lane Cargo runs used `mise exec` directly; final gates used
  `p11-lock` as instructed. No harm observed.
- `member-stop` has no vng load leg; covered by build plus contract tests.
- The `/home/runner` toolchain/path mirror used for CI-identical
  measurement lives outside the repo and is disposable.

ROUND-1 TIP: 1ec8b2272cdad22c843d07aa4cdeb537ef726180 (superseded by fix round 1 below)

---

# Fix round 1 appendix (draft; numbers pending: NI transition 24, budgets, final gates)

Branch `task/v081-urgent-bpf-counts`, on top of `1ec8b2272`.
Reviews: Devin (6 blocking), spark/T1 + ember (CHANGES REQUIRED), savant
(CHANGES REQUIRED, 2 blocking + 5 non-blocking). Controller rulings 1-6
all addressed; every Cargo/BPF build in this round went through
`muse/bin/p11-lock` (the one exception: the mutation sweep executes the
prebuilt contract binary directly, which is binary execution, not a
Cargo run; the binary was built through the lock).

## Corrections to round-1 claims (spark F2/F4, ember F2, savant 4)

- "Every START removal path passes through remove_start" was false:
  `object_rollback_insert` deletes START directly. The `remove_start`
  custody comment now reads "all removals except the pre-stash insert
  rollback", and `object_rollback_insert` documents why no stash can
  exist there (stash is inserted strictly after START insert plus side
  allocation; this rollback undoes a just-inserted START during side
  allocation; prior keys' stashes retired with their STARTs). The
  start-map op table pins the exact three START delete sites
  structurally, so the qualification is machine-checked.
- "A failed removal keeps both rows for retry" was false: the stash
  delete runs after START retired, so a real stash failure orphans the
  stash row. The comment now states the orphan-on-failure disposition
  (poison loud; heals via same-key re-entry overwrite or stop scrub).
  Order kept deliberately: the stash is a cache and must never fail a
  good completion. See Decisions.
- The lib-gate paragraph conflated two failures (spark F4.1); this
  round's gate section below names each failure with its log line.
- This round names every golden/pin update (spark F4.3, savant 5):
  [BUDGETS + NI TRANSITION PENDING].

## Ruling 1: structural atomicity checks

`tests/bpf_atomic_scrub_contracts.rs` (1,656 lines, failing the size
ratchet: savant 2) is split into `tests/bpf_atomic_scrub_contracts/`
(7 modules) plus two typed TOMLs. Checks are structural and fail
closed (spark F1, ember F1, Devin 3):

- Rust: a syn walker tracks every `get_ptr_mut`/`get_mut` result and
  every `*mut` deref through aliases, helpers (call edges + summaries),
  pointer methods, paren/grouped forms, temps, closures and nested
  modules. Each mutable map-value access must be the shared atomic path
  (`counter_add`, `counter_max`, `atomic_xadd`/`atomic_cxchg`) or an
  allowlisted non-counter write; anything else is a violation.
- C: a small tokenizer + taint scanner tracks every map lookup result
  (helpers 1/131, lookup-likes, ptr-returners, all macro-expanded)
  written through, including member/index/paren/cast-deref/compound
  forms across split lines. Sinks are the `__sync_*` family plus the
  pinned CAS-loop macros (`IMAGE_SAT_CAS`, `GATE_SAT_CAS`, `pw_add`
  family); anything else needs a one-line allow.
- 192 sites (91 sink, 101 allow-via), 101 allows in 4 roles: owned 65,
  claimed 15, idempotent 9, last-wins 12. Full tables:
  | # | lang | file | function | via |
|---|---|---|---|---|
| 0 | c | counter_bank_proof.c | bump_evidence | `sink:__sync_fetch_and_add` |
| 1 | c | counter_bank_proof.c | fault | `sink:__sync_fetch_and_or` |
| 2 | c | counter_bank_proof.c | increment | `sink:__sync_val_compare_and_swap` |
| 3 | c | counter_bank_proof.c | unhealthy | `allow:c-counter-bank-proof-unhealthy-cell` |
| 4 | c | counter_bank_timing.c | bank_add | `sink:__sync_val_compare_and_swap` |
| 5 | c | counter_bank_timing.c | bank_max | `sink:__sync_val_compare_and_swap` |
| 6 | c | counter_bank_timing.c | bump_evidence | `sink:__sync_fetch_and_add` |
| 7 | c | counter_bank_timing.c | fault | `sink:__sync_fetch_and_or` |
| 8 | c | counter_bank_timing.c | unhealthy | `allow:c-counter-bank-timing-unhealthy-cell` |
| 9 | c | image_bank_proof.c | bank_cookie_for_a | `sink:__sync_val_compare_and_swap` |
| 10 | c | image_bank_proof.c | bank_cookie_for_b | `sink:__sync_val_compare_and_swap` |
| 11 | c | image_bank_proof.c | bank_decrement | `sink:__sync_fetch_and_sub` |
| 12 | c | image_bank_proof.c | bank_enter_fail | `allow:c-image-bank-proof-bank-enter-fail-account-start_insert_errno` |
| 13 | c | image_bank_proof.c | bank_increment | `sink:__sync_fetch_and_add` |
| 14 | c | image_bank_proof.c | bank_index_a | `sink:__sync_val_compare_and_swap` |
| 15 | c | image_bank_proof.c | bank_index_b | `sink:__sync_val_compare_and_swap` |
| 16 | c | image_bank_proof.c | bank_write | `allow:c-image-bank-proof-bank-write-record-exec_id` |
| 17 | c | image_bank_proof.c | bank_write | `allow:c-image-bank-proof-bank-write-record-seq` |
| 18 | c | image_bank_proof.c | bank_write | `allow:c-image-bank-proof-bank-write-record-state` |
| 19 | c | image_bank_proof.c | bank_write | `allow:c-image-bank-proof-bank-write-record-state-2` |
| 20 | c | image_bank_proof.c | bank_write | `sink:__sync_val_compare_and_swap` |
| 21 | c | image_bank_proof.c | p11_bank_enter_a | `allow:c-image-bank-proof-p11-bank-enter-a-account-obs_cookie` |
| 22 | c | image_bank_proof.c | p11_bank_enter_a | `allow:c-image-bank-proof-p11-bank-enter-a-account-obs_ip` |
| 23 | c | image_bank_proof.c | p11_bank_enter_a | `allow:c-image-bank-proof-p11-bank-enter-a-account-stash_cookie` |
| 24 | c | image_bank_proof.c | p11_bank_enter_a | `allow:c-image-bank-proof-p11-bank-enter-a-account-stash_ip` |
| 25 | c | image_bank_proof.c | p11_bank_enter_b | `allow:c-image-bank-proof-p11-bank-enter-b-account-obs_cookie` |
| 26 | c | image_bank_proof.c | p11_bank_enter_b | `allow:c-image-bank-proof-p11-bank-enter-b-account-obs_ip` |
| 27 | c | image_bank_proof.c | p11_bank_enter_b | `allow:c-image-bank-proof-p11-bank-enter-b-account-stash_cookie` |
| 28 | c | image_bank_proof.c | p11_bank_enter_b | `allow:c-image-bank-proof-p11-bank-enter-b-account-stash_ip` |
| 29 | c | image_bank_proof.c | p11_bank_query_cover | `allow:c-image-bank-proof-p11-bank-query-cover-ctl-failed` |
| 30 | c | image_bank_proof.c | p11_bank_query_cover | `sink:__sync_fetch_and_add` |
| 31 | c | image_bank_proof.c | p11_bank_query_cover | `sink:__sync_fetch_and_or` |
| 32 | c | image_bank_proof.c | p11_bank_ref | `allow:c-image-bank-proof-p11-bank-ref-account-obs_cookie` |
| 33 | c | image_bank_proof.c | p11_bank_ref | `allow:c-image-bank-proof-p11-bank-ref-account-obs_ip` |
| 34 | c | image_identity.c | cookie_for | `sink:__sync_val_compare_and_swap` |
| 35 | c | image_identity.c | identity_add | `sink:IMAGE_SAT_CAS` |
| 36 | c | image_identity.c | identity_add | `sink:__sync_fetch_and_add` |
| 37 | c | image_identity.c | identity_help_fold | `sink:__sync_val_compare_and_swap` |
| 38 | c | image_identity.c | identity_help_reprepare | `allow:c-image-identity-identity-help-reprepare-select-folded` |
| 39 | c | image_identity.c | identity_help_reprepare | `sink:__sync_val_compare_and_swap` |
| 40 | c | image_identity.c | identity_report_loss | `sink:IMAGE_SAT_CAS` |
| 41 | c | image_identity.c | identity_report_loss | `sink:__sync_fetch_and_add` |
| 42 | c | image_identity.c | identity_sat_inc | `sink:IMAGE_SAT_CAS` |
| 43 | c | image_identity.c | identity_sat_inc | `sink:__sync_fetch_and_add` |
| 44 | c | image_identity.c | p11_image_bank_cut | `sink:__sync_val_compare_and_swap` |
| 45 | c | image_identity_query.c | image_fail | `sink:__sync_val_compare_and_swap` |
| 46 | c | image_identity_query.c | image_index | `sink:__sync_val_compare_and_swap` |
| 47 | c | image_identity_query.c | image_write | `allow:c-image-identity-query-image-write-IMG_STORE` |
| 48 | c | image_identity_query.c | image_write | `allow:c-image-identity-query-image-write-IMG_STORE-2` |
| 49 | c | image_identity_query.c | image_write | `allow:c-image-identity-query-image-write-IMG_STORE-3` |
| 50 | c | image_identity_query.c | image_write | `allow:c-image-identity-query-image-write-IMG_STORE-4` |
| 51 | c | image_identity_query.c | image_write | `sink:__sync_val_compare_and_swap` |
| 52 | c | image_identity_query.c | p11_image_query | `allow:c-image-identity-query-p11-image-query-IMG_STORE` |
| 53 | c | image_identity_query.c | p11_image_query | `sink:__sync_fetch_and_add` |
| 54 | c | instance_epoch.c | inst_add | `sink:__sync_fetch_and_add` |
| 55 | c | instance_epoch.c | inst_calibrate | `allow:c-instance-epoch-inst-calibrate-calib-dev` |
| 56 | c | instance_epoch.c | inst_calibrate | `allow:c-instance-epoch-inst-calibrate-calib-ino` |
| 57 | c | instance_epoch.c | inst_calibrate | `allow:c-instance-epoch-inst-calibrate-calib-vm_start` |
| 58 | c | instance_epoch.c | inst_claim | `sink:__sync_val_compare_and_swap` |
| 59 | c | instance_epoch.c | inst_fault | `sink:__sync_val_compare_and_swap` |
| 60 | c | instance_epoch.c | inst_set_flags | `sink:__sync_val_compare_and_swap` |
| 61 | c | instance_epoch.c | inst_sticky | `sink:__sync_val_compare_and_swap` |
| 62 | c | instance_epoch.c | marker_latch | `sink:__sync_lock_test_and_set` |
| 63 | c | instance_epoch.c | p11_instance_exec | `allow:c-instance-epoch-p11-instance-exec-rec-exec_attach_gen` |
| 64 | c | instance_epoch.c | p11_instance_exec | `sink:__sync_val_compare_and_swap` |
| 65 | c | instance_epoch.c | p11_instance_exec_birth | `allow:c-instance-epoch-p11-instance-exec-birth-rec-exec_attach_gen` |
| 66 | c | journal_marker.c | p11_journal_marker_dirty | `sink:__sync_lock_test_and_set` |
| 67 | c | journal_marker.c | p11_journal_marker_publish | `sink:__sync_val_compare_and_swap` |
| 68 | c | journal_marker.c | p11_journal_marker_reserve | `sink:__sync_fetch_and_add` |
| 69 | c | journal_marker.c | p11_journal_marker_reserve | `sink:__sync_lock_test_and_set` |
| 70 | c | journal_marker.c | p11_journal_marker_reserve | `sink:__sync_val_compare_and_swap` |
| 71 | c | loader_gate.c | gate_claim_row | `sink:__sync_val_compare_and_swap` |
| 72 | c | loader_gate.c | gate_hit_tail | `allow:c-loader-gate-gate-hit-tail-row-disposition` |
| 73 | c | loader_gate.c | gate_hit_tail | `allow:c-loader-gate-gate-hit-tail-row-last_gen` |
| 74 | c | loader_gate.c | gate_peak_raise | `sink:GATE_SAT_CAS` |
| 75 | c | loader_gate.c | gate_report_loss | `sink:GATE_SAT_CAS` |
| 76 | c | loader_gate.c | gate_report_loss | `sink:__sync_fetch_and_add` |
| 77 | c | loader_gate.c | gate_retained_drop | `sink:GATE_SAT_CAS` |
| 78 | c | loader_gate.c | gate_sat_inc | `sink:GATE_SAT_CAS` |
| 79 | c | loader_gate.c | gate_sat_inc | `sink:__sync_fetch_and_add` |
| 80 | c | loader_gate.c | gate_sat_inc | `sink:__sync_fetch_and_sub` |
| 81 | c | loader_gate.c | p11_loader_gate_ack | `allow:c-loader-gate-p11-loader-gate-ack-row-acked` |
| 82 | c | loader_gate.c | p11_loader_gate_ack | `allow:c-loader-gate-p11-loader-gate-ack-row-disposition` |
| 83 | c | loader_gate.c | p11_loader_gate_ack | `allow:c-loader-gate-p11-loader-gate-ack-row-state` |
| 84 | c | loader_gate.c | p11_loader_gate_ack | `sink:__sync_val_compare_and_swap` |
| 85 | c | loader_gate.c | p11_loader_gate_admit | `allow:c-loader-gate-p11-loader-gate-admit-row-disposition` |
| 86 | c | loader_gate.c | p11_loader_gate_admit | `allow:c-loader-gate-p11-loader-gate-admit-row-last_gen` |
| 87 | c | loader_gate.c | p11_loader_gate_cutover | `sink:__sync_val_compare_and_swap` |
| 88 | c | loader_gate.c | p11_loader_gate_hit | `allow:c-loader-gate-p11-loader-gate-hit-row-disposition` |
| 89 | c | loader_gate.c | p11_loader_gate_hit | `allow:c-loader-gate-p11-loader-gate-hit-row-last_gen` |
| 90 | c | member_stop.c | ms_count | `sink:__sync_fetch_and_add` |
| 91 | c | object_journal.c | mint_once | `sink:__sync_fetch_and_add` |
| 92 | c | object_journal.c | mint_once | `sink:__sync_fetch_and_or` |
| 93 | c | object_journal.c | mint_once | `sink:__sync_val_compare_and_swap` |
| 94 | c | object_journal.c | p11_journal_combined_remove | `allow:c-object-journal-p11-journal-combined-remove-row-phase` |
| 95 | c | object_journal.c | p11_journal_combined_remove | `allow:c-object-journal-p11-journal-combined-remove-row-sequence` |
| 96 | c | object_journal.c | p11_journal_combined_remove | `allow:c-object-journal-p11-journal-combined-remove-row-thread` |
| 97 | c | object_journal.c | p11_journal_mint_thread | `sink:__sync_fetch_and_add` |
| 98 | c | object_journal.c | p11_journal_next_sequence | `allow:c-object-journal-p11-journal-next-sequence-owner-journal_sequence` |
| 99 | c | object_journal.c | p11_journal_remove | `allow:c-object-journal-p11-journal-remove-found-phase` |
| 100 | c | object_journal.c | p11_journal_remove | `allow:c-object-journal-p11-journal-remove-found-sequence` |
| 101 | c | object_journal.c | p11_journal_remove | `allow:c-object-journal-p11-journal-remove-found-thread` |
| 102 | c | object_journal.c | p11_journal_settle_prepare | `allow:c-object-journal-p11-journal-settle-prepare-row-phase` |
| 103 | c | object_journal.c | p11_journal_settle_prepare | `allow:c-object-journal-p11-journal-settle-prepare-row-sequence` |
| 104 | c | object_journal.c | p11_journal_settle_prepare | `allow:c-object-journal-p11-journal-settle-prepare-row-thread` |
| 105 | c | object_journal.c | p11_journal_thread | `allow:c-object-journal-p11-journal-thread-owner-journal_thread` |
| 106 | c | object_journal.c | producer_loss | `sink:__sync_fetch_and_add` |
| 107 | c | prearm_witness.c | pw_add | `sink:__sync_fetch_and_add` |
| 108 | c | prearm_witness.c | pw_busy_dec | `sink:__sync_fetch_and_sub` |
| 109 | c | prearm_witness.c | pw_busy_inc | `sink:__sync_fetch_and_add` |
| 110 | c | prearm_witness.c | pw_depart_one | `allow:c-prearm-witness-pw-depart-one-e-stuck` |
| 111 | c | prearm_witness.c | pw_depart_one | `sink:__sync_fetch_and_add` |
| 112 | c | prearm_witness.c | pw_depart_one | `sink:__sync_val_compare_and_swap` |
| 113 | c | prearm_witness.c | pw_or | `sink:__sync_fetch_and_or` |
| 114 | c | prearm_witness.c | pw_torn_one | `sink:__sync_val_compare_and_swap` |
| 115 | c | prearm_witness.c | pw_unmap_one | `allow:c-prearm-witness-pw-unmap-one-cell` |
| 116 | c | prearm_witness.c | pw_unmap_one | `allow:c-prearm-witness-pw-unmap-one-slotrec-hits` |
| 117 | c | prearm_witness.c | pw_unmap_one | `allow:c-prearm-witness-pw-unmap-one-slotrec-i_ino` |
| 118 | c | prearm_witness.c | pw_unmap_one | `allow:c-prearm-witness-pw-unmap-one-slotrec-s_dev` |
| 119 | c | prearm_witness.c | pw_walk_finalize | `sink:__sync_val_compare_and_swap` |
| 120 | c | prearm_witness.c | pw_walk_one | `allow:c-prearm-witness-pw-walk-one-r-count` |
| 121 | c | prearm_witness.c | pw_walk_one | `allow:c-prearm-witness-pw-walk-one-r-map_count` |
| 122 | c | prearm_witness.c | pw_walk_one | `allow:c-prearm-witness-pw-walk-one-r-map_count-2` |
| 123 | c | prearm_witness.c | pw_walk_one | `allow:c-prearm-witness-pw-walk-one-r-member` |
| 124 | c | prearm_witness.c | pw_walk_one | `allow:c-prearm-witness-pw-walk-one-r-member-2` |
| 125 | c | prearm_witness.c | pw_walk_one | `allow:c-prearm-witness-pw-walk-one-r-mm` |
| 126 | c | prearm_witness.c | pw_walk_one | `allow:c-prearm-witness-pw-walk-one-r-mm-2` |
| 127 | c | prearm_witness.c | pw_walk_one | `allow:c-prearm-witness-pw-walk-one-r-start_seq` |
| 128 | c | prearm_witness.c | pw_walk_one | `allow:c-prearm-witness-pw-walk-one-r-task` |
| 129 | c | prearm_witness.c | pw_walk_one | `allow:c-prearm-witness-pw-walk-one-r-task-2` |
| 130 | c | root_affiliation.c | p11_root_current_exit | `sink:__sync_val_compare_and_swap` |
| 131 | c | root_affiliation.c | root_fail | `sink:__sync_fetch_and_add` |
| 132 | c | root_affiliation.c | root_fail | `sink:__sync_fetch_and_or` |
| 133 | c | root_affiliation.c | root_refund | `sink:__sync_val_compare_and_swap` |
| 134 | c | root_affiliation.c | root_reserve | `sink:__sync_val_compare_and_swap` |
| 135 | c | selected_detailed.c | p11_selected_bootstrap | `allow:c-selected-detailed-p11-selected-bootstrap-ctl-emitted` |
| 136 | c | selected_detailed.c | p11_selected_bootstrap | `allow:c-selected-detailed-p11-selected-bootstrap-ctl-failed` |
| 137 | c | selected_detailed.c | p11_selected_bootstrap | `sink:__sync_fetch_and_add` |
| 138 | c | selected_detailed.c | selected_close | `sink:__sync_val_compare_and_swap` |
| 139 | c | selected_detailed.c | selected_state | `sink:__sync_val_compare_and_swap` |
| 140 | c | selected_detailed_baseline.c | p11_inventory_image_baseline | `allow:c-selected-detailed-baseline-p11-inventory-image-baseline-ctl-failed` |
| 141 | c | selected_detailed_baseline.c | p11_inventory_image_baseline | `sink:__sync_fetch_and_add` |
| 142 | c | task_owner.c | begin_owned_start | `allow:c-task-owner-begin-owned-start-cell-cookie` |
| 143 | c | task_owner.c | begin_owned_start | `allow:c-task-owner-begin-owned-start-cell-exec` |
| 144 | c | task_owner.c | begin_owned_start | `allow:c-task-owner-begin-owned-start-cell-marker` |
| 145 | c | task_owner.c | begin_owned_start | `allow:c-task-owner-begin-owned-start-cell-ts` |
| 146 | c | task_owner.c | begin_owned_start | `allow:c-task-owner-begin-owned-start-owner-start_count` |
| 147 | c | task_owner.c | count | `sink:__sync_fetch_and_add` |
| 148 | c | task_owner.c | directory_clear | `allow:c-task-owner-directory-clear-owner-discovery_cookies` |
| 149 | c | task_owner.c | directory_clear | `allow:c-task-owner-directory-clear-owner-occupied` |
| 150 | c | task_owner.c | directory_clear | `allow:c-task-owner-directory-clear-owner-selection_domains` |
| 151 | c | task_owner.c | object_rollback_insert | `allow:c-task-owner-object-rollback-insert-owner-start_count` |
| 152 | c | task_owner.c | object_scrub_side | `allow:c-task-owner-object-scrub-side-words` |
| 153 | c | task_owner.c | object_side_alloc | `allow:c-task-owner-object-side-alloc-side-action` |
| 154 | c | task_owner.c | object_side_alloc | `allow:c-task-owner-object-side-alloc-side-descriptor_index` |
| 155 | c | task_owner.c | object_side_alloc | `allow:c-task-owner-object-side-alloc-side-entry_ns` |
| 156 | c | task_owner.c | object_side_alloc | `allow:c-task-owner-object-side-alloc-side-exec_id` |
| 157 | c | task_owner.c | object_side_alloc | `allow:c-task-owner-object-side-alloc-side-phase` |
| 158 | c | task_owner.c | object_side_alloc | `allow:c-task-owner-object-side-alloc-side-task_cookie` |
| 159 | c | task_owner.c | p11_owner_cleanup | `sink:__sync_val_compare_and_swap` |
| 160 | c | task_owner.c | p11_owner_discovery_insert | `allow:c-task-owner-p11-owner-discovery-insert-owner-discovery_cookies` |
| 161 | c | task_owner.c | p11_owner_discovery_insert | `allow:c-task-owner-p11-owner-discovery-insert-owner-occupied` |
| 162 | c | task_owner.c | p11_owner_discovery_insert | `allow:c-task-owner-p11-owner-discovery-insert-owner-selection_domains` |
| 163 | c | task_owner.c | p11_owner_lease | `allow:c-task-owner-p11-owner-lease-owner-flags` |
| 164 | c | task_owner.c | p11_owner_lease | `allow:c-task-owner-p11-owner-lease-owner-journal_sequence` |
| 165 | c | task_owner.c | p11_owner_lease | `allow:c-task-owner-p11-owner-lease-owner-journal_thread` |
| 166 | c | task_owner.c | p11_owner_lease | `allow:c-task-owner-p11-owner-lease-owner-original_pid_tgid` |
| 167 | c | task_owner.c | p11_owner_lease | `allow:c-task-owner-p11-owner-lease-words` |
| 168 | c | task_owner.c | p11_owner_start_insert | `allow:c-task-owner-p11-owner-start-insert-owner-start_count` |
| 169 | c | task_owner.c | poison | `sink:__sync_fetch_and_or` |
| 170 | c | task_owner.c | refund_local | `sink:__sync_fetch_and_add` |
| 171 | c | task_owner.c | release_empty | `allow:c-task-owner-release-empty-owner-flags` |
| 172 | c | task_owner.c | release_empty | `allow:c-task-owner-release-empty-owner-original_pid_tgid` |
| 173 | c | task_owner.c | release_empty | `allow:c-task-owner-release-empty-owner-selection_domains` |
| 174 | c | task_owner.c | remove_start | `allow:c-task-owner-remove-start-owner-start_count` |
| 175 | c | task_owner.c | reserve_local | `sink:__sync_fetch_and_add` |
| 176 | c | vma_identity.c | p11_anchor_vma | `allow:c-vma-identity-p11-anchor-vma-cell` |
| 177 | c | vma_identity.c | p11_anchor_vma | `allow:c-vma-identity-p11-anchor-vma-cell-2` |
| 178 | rust | inventory.rs | bump_usage_evidence | `sink:counter_add` |
| 179 | rust | inventory.rs | mark_usage | `sink:core::intrinsics::atomic_cxchg` |
| 180 | rust | inventory_callers.rs | bump_evidence | `sink:counter_add` |
| 181 | rust | inventory_info.rs | bump_info_evidence | `sink:counter_add` |
| 182 | rust | main.rs | account_return | `allow:rust-max-best-effort` |
| 183 | rust | main.rs | bump_discovery_counter | `sink:counter_add` |
| 184 | rust | main.rs | bump_evidence | `sink:counter_add` |
| 185 | rust | main.rs | bump_produced | `sink:counter_add` |
| 186 | rust | main.rs | counter_add | `allow:rust-health-sticky-add` |
| 187 | rust | main.rs | counter_add | `sink:core::intrinsics::atomic_cxchg` |
| 188 | rust | main.rs | counter_add | `sink:core::intrinsics::atomic_xadd` |
| 189 | rust | main.rs | counter_max | `allow:rust-health-sticky-max` |
| 190 | rust | main.rs | finish_discovery_record | `sink:core::intrinsics::atomic_cxchg` |
| 191 | rust | main.rs | rv_count_add | `sink:counter_add` |
, | id | lang | file | function | shape | rhs | role | reason |
|---|---|---|---|---|---|---|---|
| c-counter-bank-proof-unhealthy-cell | c | counter_bank_proof.c | unhealthy | `deref_store` | `lit:1` | owned | per-CPU sticky health cell: each CPU writes only its own cell |
| c-counter-bank-timing-unhealthy-cell | c | counter_bank_timing.c | unhealthy | `deref_store` | `lit:1` | owned | per-CPU sticky health cell: each CPU writes only its own cell |
| c-image-bank-proof-bank-enter-fail-account-start_insert_errno | c | image_bank_proof.c | bank_enter_fail | `member_store:account.start_insert_errno` | `ident:rc` | last-wins | last-wins diagnostic errno publish (any value is a true recent errno) |
| c-image-bank-proof-bank-write-record-exec_id | c | image_bank_proof.c | bank_write | `member_store:record.exec_id` | `ident:exec_id` | claimed | seqlock-protected single-writer publish (CAS-acquired odd seq) |
| c-image-bank-proof-bank-write-record-seq | c | image_bank_proof.c | bank_write | `member_store:record.seq` | `binop:+` | claimed | seqlock-protected single-writer publish (CAS-acquired odd seq) |
| c-image-bank-proof-bank-write-record-state | c | image_bank_proof.c | bank_write | `member_store:record.state` | `ident:IMG_POISONED` | claimed | seqlock-protected single-writer publish (CAS-acquired odd seq) |
| c-image-bank-proof-bank-write-record-state-2 | c | image_bank_proof.c | bank_write | `member_store:record.state` | `ident:IMG_READY` | claimed | seqlock-protected single-writer publish (CAS-acquired odd seq) |
| c-image-bank-proof-p11-bank-enter-a-account-obs_cookie | c | image_bank_proof.c | p11_bank_enter_a | `member_store:account.obs_cookie` | `ident:observed` | last-wins | last-wins observation publish (no in-kernel readers; proof accounting) |
| c-image-bank-proof-p11-bank-enter-a-account-obs_ip | c | image_bank_proof.c | p11_bank_enter_a | `member_store:account.obs_ip` | `ident:ip` | last-wins | last-wins observation publish (no in-kernel readers; proof accounting) |
| c-image-bank-proof-p11-bank-enter-a-account-stash_cookie | c | image_bank_proof.c | p11_bank_enter_a | `member_store:account.stash_cookie` | `ident:observed` | last-wins | last-wins observation publish (no in-kernel readers; proof accounting) |
| c-image-bank-proof-p11-bank-enter-a-account-stash_ip | c | image_bank_proof.c | p11_bank_enter_a | `member_store:account.stash_ip` | `ident:ip` | last-wins | last-wins observation publish (no in-kernel readers; proof accounting) |
| c-image-bank-proof-p11-bank-enter-b-account-obs_cookie | c | image_bank_proof.c | p11_bank_enter_b | `member_store:account.obs_cookie` | `ident:observed` | last-wins | last-wins observation publish (no in-kernel readers; proof accounting) |
| c-image-bank-proof-p11-bank-enter-b-account-obs_ip | c | image_bank_proof.c | p11_bank_enter_b | `member_store:account.obs_ip` | `ident:ip` | last-wins | last-wins observation publish (no in-kernel readers; proof accounting) |
| c-image-bank-proof-p11-bank-enter-b-account-stash_cookie | c | image_bank_proof.c | p11_bank_enter_b | `member_store:account.stash_cookie` | `ident:observed` | last-wins | last-wins observation publish (no in-kernel readers; proof accounting) |
| c-image-bank-proof-p11-bank-enter-b-account-stash_ip | c | image_bank_proof.c | p11_bank_enter_b | `member_store:account.stash_ip` | `ident:ip` | last-wins | last-wins observation publish (no in-kernel readers; proof accounting) |
| c-image-bank-proof-p11-bank-query-cover-ctl-failed | c | image_bank_proof.c | p11_bank_query_cover | `member_store:ctl.failed` | `lit:1` | idempotent | sticky failure flag: all writers store 1 |
| c-image-bank-proof-p11-bank-ref-account-obs_cookie | c | image_bank_proof.c | p11_bank_ref | `member_store:account.obs_cookie` | `ident:cookie` | last-wins | last-wins observation publish (no in-kernel readers; proof accounting) |
| c-image-bank-proof-p11-bank-ref-account-obs_ip | c | image_bank_proof.c | p11_bank_ref | `member_store:account.obs_ip` | `ident:ip` | last-wins | last-wins observation publish (no in-kernel readers; proof accounting) |
| c-image-identity-identity-help-reprepare-select-folded | c | image_identity.c | identity_help_reprepare | `index_store:select.folded` | `lit:0` | idempotent | idempotent wait-free helping zero (all writers store 0) |
| c-image-identity-query-image-write-IMG_STORE | c | image_identity_query.c | image_write | `macro_store:IMG_STORE` | `ident:IMG_POISONED` | claimed | seqlock-protected single-writer publish (CAS-acquired odd seq) |
| c-image-identity-query-image-write-IMG_STORE-2 | c | image_identity_query.c | image_write | `macro_store:IMG_STORE` | `ident:exec_id` | claimed | seqlock-protected single-writer publish (CAS-acquired odd seq) |
| c-image-identity-query-image-write-IMG_STORE-3 | c | image_identity_query.c | image_write | `macro_store:IMG_STORE` | `ident:IMG_READY` | claimed | seqlock-protected single-writer publish (CAS-acquired odd seq) |
| c-image-identity-query-image-write-IMG_STORE-4 | c | image_identity_query.c | image_write | `macro_store:IMG_STORE` | `binop:+` | claimed | seqlock-protected single-writer publish (CAS-acquired odd seq) |
| c-image-identity-query-p11-image-query-IMG_STORE | c | image_identity_query.c | p11_image_query | `macro_store:IMG_STORE` | `lit:1` | idempotent | sticky failure flag: all writers store 1 |
| c-instance-epoch-inst-calibrate-calib-dev | c | instance_epoch.c | inst_calibrate | `member_store:calib.dev` | `ident:dev` | owned | calibration fill for the configured tid only (single-threaded by gate) |
| c-instance-epoch-inst-calibrate-calib-ino | c | instance_epoch.c | inst_calibrate | `member_store:calib.ino` | `ident:ino` | owned | calibration fill for the configured tid only (single-threaded by gate) |
| c-instance-epoch-inst-calibrate-calib-vm_start | c | instance_epoch.c | inst_calibrate | `member_store:calib.vm_start` | `ident:start` | owned | calibration fill for the configured tid only (single-threaded by gate) |
| c-instance-epoch-p11-instance-exec-rec-exec_attach_gen | c | instance_epoch.c | p11_instance_exec | `member_store:rec.exec_attach_gen` | `deref` | owned | exec-path record publish (exec serializes writers) |
| c-instance-epoch-p11-instance-exec-birth-rec-exec_attach_gen | c | instance_epoch.c | p11_instance_exec_birth | `member_store:rec.exec_attach_gen` | `ident:gen` | owned | exec-path record publish (exec serializes writers) |
| c-loader-gate-gate-hit-tail-row-disposition | c | loader_gate.c | gate_hit_tail | `member_store:row.disposition` | `ident:LOADER_GATE_DISP_NONE` | claimed | claim-guarded row publish (CAS-claim winner is single writer) |
| c-loader-gate-gate-hit-tail-row-last_gen | c | loader_gate.c | gate_hit_tail | `member_store:row.last_gen` | `ident:gen` | claimed | claim-guarded row publish (CAS-claim winner is single writer) |
| c-loader-gate-p11-loader-gate-ack-row-acked | c | loader_gate.c | p11_loader_gate_ack | `member_store:row.acked` | `lit:0` | idempotent | idempotent pre-clear before the reclaim CAS linearization point |
| c-loader-gate-p11-loader-gate-ack-row-disposition | c | loader_gate.c | p11_loader_gate_ack | `member_store:row.disposition` | `ident:LOADER_GATE_DISP_NONE` | idempotent | idempotent pre-clear before the reclaim CAS linearization point |
| c-loader-gate-p11-loader-gate-ack-row-state | c | loader_gate.c | p11_loader_gate_ack | `member_store:row.state` | `ident:LOADER_GATE_EMPTY` | claimed | post-CAS reclaim publish (CAS winner is single writer) |
| c-loader-gate-p11-loader-gate-admit-row-disposition | c | loader_gate.c | p11_loader_gate_admit | `member_store:row.disposition` | `ident:LOADER_GATE_DISP_NONE` | claimed | claim-guarded row publish (CAS-claim winner is single writer) |
| c-loader-gate-p11-loader-gate-admit-row-last_gen | c | loader_gate.c | p11_loader_gate_admit | `member_store:row.last_gen` | `ident:generation` | claimed | claim-guarded row publish (CAS-claim winner is single writer) |
| c-loader-gate-p11-loader-gate-hit-row-disposition | c | loader_gate.c | p11_loader_gate_hit | `member_store:row.disposition` | `ident:LOADER_GATE_DISP_NONE` | claimed | claim-guarded row publish (CAS-claim winner is single writer) |
| c-loader-gate-p11-loader-gate-hit-row-last_gen | c | loader_gate.c | p11_loader_gate_hit | `member_store:row.last_gen` | `ident:generation` | claimed | claim-guarded row publish (CAS-claim winner is single writer) |
| c-object-journal-p11-journal-combined-remove-row-phase | c | object_journal.c | p11_journal_combined_remove | `member_store:row.phase` | `lit:0` | owned | owned-row scrub before delete (per-thread key, single writer) |
| c-object-journal-p11-journal-combined-remove-row-sequence | c | object_journal.c | p11_journal_combined_remove | `member_store:row.sequence` | `lit:0` | owned | owned-row scrub before delete (per-thread key, single writer) |
| c-object-journal-p11-journal-combined-remove-row-thread | c | object_journal.c | p11_journal_combined_remove | `member_store:row.thread` | `lit:0` | owned | owned-row scrub before delete (per-thread key, single writer) |
| c-object-journal-p11-journal-next-sequence-owner-journal_sequence | c | object_journal.c | p11_journal_next_sequence | `member_incr:owner.journal_sequence` | `none` | owned | single-owner task-cell sequence (sequential nesting only) |
| c-object-journal-p11-journal-remove-found-phase | c | object_journal.c | p11_journal_remove | `member_store:found.phase` | `lit:0` | owned | owned-row scrub before delete (per-thread key, single writer) |
| c-object-journal-p11-journal-remove-found-sequence | c | object_journal.c | p11_journal_remove | `member_store:found.sequence` | `lit:0` | owned | owned-row scrub before delete (per-thread key, single writer) |
| c-object-journal-p11-journal-remove-found-thread | c | object_journal.c | p11_journal_remove | `member_store:found.thread` | `lit:0` | owned | owned-row scrub before delete (per-thread key, single writer) |
| c-object-journal-p11-journal-settle-prepare-row-phase | c | object_journal.c | p11_journal_settle_prepare | `member_store:row.phase` | `lit:0` | owned | owned-row scrub before delete (per-thread key, single writer) |
| c-object-journal-p11-journal-settle-prepare-row-sequence | c | object_journal.c | p11_journal_settle_prepare | `member_store:row.sequence` | `member:row.phase` | owned | owned-row scrub before delete (per-thread key, single writer) |
| c-object-journal-p11-journal-settle-prepare-row-thread | c | object_journal.c | p11_journal_settle_prepare | `member_store:row.thread` | `member:row.sequence` | owned | owned-row scrub before delete (per-thread key, single writer) |
| c-object-journal-p11-journal-thread-owner-journal_thread | c | object_journal.c | p11_journal_thread | `member_store:owner.journal_thread` | `ident:ticket` | owned | single-owner task-cell publish |
| c-prearm-witness-pw-depart-one-e-stuck | c | prearm_witness.c | pw_depart_one | `member_store:e.stuck` | `lit:1` | idempotent | sticky stuck flag after CAS exhaustion |
| c-prearm-witness-pw-unmap-one-cell | c | prearm_witness.c | pw_unmap_one | `deref_store` | `ident:calib_mm` | owned | calibration fill for the configured tid only (single-threaded by gate) |
| c-prearm-witness-pw-unmap-one-slotrec-hits | c | prearm_witness.c | pw_unmap_one | `member_store:slotrec.hits` | `lit:1` | owned | calibration fill for the configured tid only (single-threaded by gate) |
| c-prearm-witness-pw-unmap-one-slotrec-i_ino | c | prearm_witness.c | pw_unmap_one | `member_store:slotrec.i_ino` | `member:key.i_ino` | owned | calibration fill for the configured tid only (single-threaded by gate) |
| c-prearm-witness-pw-unmap-one-slotrec-s_dev | c | prearm_witness.c | pw_unmap_one | `member_store:slotrec.s_dev` | `member:key.s_dev` | owned | calibration fill for the configured tid only (single-threaded by gate) |
| c-prearm-witness-pw-walk-one-r-count | c | prearm_witness.c | pw_walk_one | `member_store:r.count` | `lit:0` | owned | single-threaded walk state (read-syscall context) |
| c-prearm-witness-pw-walk-one-r-map_count | c | prearm_witness.c | pw_walk_one | `member_store:r.map_count` | `lit:0` | owned | single-threaded walk state (read-syscall context) |
| c-prearm-witness-pw-walk-one-r-map_count-2 | c | prearm_witness.c | pw_walk_one | `member_store:r.map_count` | `ident:map_count` | owned | single-threaded walk state (read-syscall context) |
| c-prearm-witness-pw-walk-one-r-member | c | prearm_witness.c | pw_walk_one | `member_store:r.member` | `lit:0` | owned | single-threaded walk state (read-syscall context) |
| c-prearm-witness-pw-walk-one-r-member-2 | c | prearm_witness.c | pw_walk_one | `member_store:r.member` | `ident:member` | owned | single-threaded walk state (read-syscall context) |
| c-prearm-witness-pw-walk-one-r-mm | c | prearm_witness.c | pw_walk_one | `member_store:r.mm` | `lit:0` | owned | single-threaded walk state (read-syscall context) |
| c-prearm-witness-pw-walk-one-r-mm-2 | c | prearm_witness.c | pw_walk_one | `member_store:r.mm` | `ident:mm` | owned | single-threaded walk state (read-syscall context) |
| c-prearm-witness-pw-walk-one-r-start_seq | c | prearm_witness.c | pw_walk_one | `member_store:r.start_seq` | `deref-binop:&` | owned | single-threaded walk state (read-syscall context) |
| c-prearm-witness-pw-walk-one-r-task | c | prearm_witness.c | pw_walk_one | `member_store:r.task` | `lit:0` | owned | single-threaded walk state (read-syscall context) |
| c-prearm-witness-pw-walk-one-r-task-2 | c | prearm_witness.c | pw_walk_one | `member_store:r.task` | `ident:task` | owned | single-threaded walk state (read-syscall context) |
| c-selected-detailed-p11-selected-bootstrap-ctl-emitted | c | selected_detailed.c | p11_selected_bootstrap | `member_store:ctl.emitted` | `lit:1` | idempotent | sticky flag: all writers store 1 |
| c-selected-detailed-p11-selected-bootstrap-ctl-failed | c | selected_detailed.c | p11_selected_bootstrap | `member_store:ctl.failed` | `lit:1` | idempotent | sticky flag: all writers store 1 |
| c-selected-detailed-baseline-p11-inventory-image-baseline-ctl-failed | c | selected_detailed_baseline.c | p11_inventory_image_baseline | `member_store:ctl.failed` | `lit:1` | idempotent | sticky failure flag: all writers store 1 |
| c-task-owner-begin-owned-start-cell-cookie | c | task_owner.c | begin_owned_start | `deref_store` | `member:seed.task_cookie` | owned | fresh own-thread START row field publish (this transaction owns the key) |
| c-task-owner-begin-owned-start-cell-exec | c | task_owner.c | begin_owned_start | `deref_store` | `member:seed.exec_id` | owned | fresh own-thread START row field publish (this transaction owns the key) |
| c-task-owner-begin-owned-start-cell-marker | c | task_owner.c | begin_owned_start | `deref_store` | `member:seed.object_required` | owned | fresh own-thread START row field publish (this transaction owns the key) |
| c-task-owner-begin-owned-start-cell-ts | c | task_owner.c | begin_owned_start | `deref_store` | `ternary` | owned | fresh own-thread START row field publish (this transaction owns the key) |
| c-task-owner-begin-owned-start-owner-start_count | c | task_owner.c | begin_owned_start | `member_incr:owner.start_count` | `none` | owned | single-owner task-cell count (sequential nesting only) |
| c-task-owner-directory-clear-owner-discovery_cookies | c | task_owner.c | directory_clear | `index_store:owner.discovery_cookies` | `lit:0` | owned | single-owner task-cell directory clear |
| c-task-owner-directory-clear-owner-occupied | c | task_owner.c | directory_clear | `member_compound:owner.occupied` | `complex` | owned | single-owner task-cell directory clear |
| c-task-owner-directory-clear-owner-selection_domains | c | task_owner.c | directory_clear | `member_compound:owner.selection_domains` | `complex` | owned | single-owner task-cell directory clear |
| c-task-owner-object-rollback-insert-owner-start_count | c | task_owner.c | object_rollback_insert | `member_incr:owner.start_count` | `none` | owned | single-owner task-cell count (sequential nesting only) |
| c-task-owner-object-scrub-side-words | c | task_owner.c | object_scrub_side | `index_store:words` | `lit:0` | owned | owned-row zero before delete |
| c-task-owner-object-side-alloc-side-action | c | task_owner.c | object_side_alloc | `member_store:side.action` | `ident:action` | owned | owned fresh-row init (this thread owns the key) |
| c-task-owner-object-side-alloc-side-descriptor_index | c | task_owner.c | object_side_alloc | `member_store:side.descriptor_index` | `ident:index` | owned | owned fresh-row init (this thread owns the key) |
| c-task-owner-object-side-alloc-side-entry_ns | c | task_owner.c | object_side_alloc | `member_store:side.entry_ns` | `call:start_u64` | owned | owned fresh-row init (this thread owns the key) |
| c-task-owner-object-side-alloc-side-exec_id | c | task_owner.c | object_side_alloc | `member_store:side.exec_id` | `call:start_u64` | owned | owned fresh-row init (this thread owns the key) |
| c-task-owner-object-side-alloc-side-phase | c | task_owner.c | object_side_alloc | `member_store:side.phase` | `ident:OBJECT_PHASE_ENTRY` | owned | owned fresh-row init (this thread owns the key) |
| c-task-owner-object-side-alloc-side-task_cookie | c | task_owner.c | object_side_alloc | `member_store:side.task_cookie` | `call:start_u64` | owned | owned fresh-row init (this thread owns the key) |
| c-task-owner-p11-owner-discovery-insert-owner-discovery_cookies | c | task_owner.c | p11_owner_discovery_insert | `index_store:owner.discovery_cookies` | `member:key.cookie` | owned | single-owner task-cell directory insert |
| c-task-owner-p11-owner-discovery-insert-owner-occupied | c | task_owner.c | p11_owner_discovery_insert | `member_compound:owner.occupied` | `ident:bit` | owned | single-owner task-cell directory insert |
| c-task-owner-p11-owner-discovery-insert-owner-selection_domains | c | task_owner.c | p11_owner_discovery_insert | `member_compound:owner.selection_domains` | `ident:bit` | owned | single-owner task-cell directory insert |
| c-task-owner-p11-owner-lease-owner-flags | c | task_owner.c | p11_owner_lease | `member_store:owner.flags` | `ident:OWNER_LEASED` | owned | single-owner lease init (current-task-only writers) |
| c-task-owner-p11-owner-lease-owner-journal_sequence | c | task_owner.c | p11_owner_lease | `member_store:owner.journal_sequence` | `ident:journal_sequence` | owned | single-owner lease init (current-task-only writers) |
| c-task-owner-p11-owner-lease-owner-journal_thread | c | task_owner.c | p11_owner_lease | `member_store:owner.journal_thread` | `ident:journal_thread` | owned | single-owner lease init (current-task-only writers) |
| c-task-owner-p11-owner-lease-owner-original_pid_tgid | c | task_owner.c | p11_owner_lease | `member_store:owner.original_pid_tgid` | `call:owner_pid_tgid` | owned | single-owner lease init (current-task-only writers) |
| c-task-owner-p11-owner-lease-words | c | task_owner.c | p11_owner_lease | `index_store:words` | `lit:0` | owned | single-owner lease init (current-task-only writers) |
| c-task-owner-p11-owner-start-insert-owner-start_count | c | task_owner.c | p11_owner_start_insert | `member_incr:owner.start_count` | `none` | owned | single-owner task-cell count (sequential nesting only) |
| c-task-owner-release-empty-owner-flags | c | task_owner.c | release_empty | `member_store:owner.flags` | `lit:0` | owned | single-owner lease release (clear on return) |
| c-task-owner-release-empty-owner-original_pid_tgid | c | task_owner.c | release_empty | `member_store:owner.original_pid_tgid` | `lit:0` | owned | single-owner lease release (clear on return) |
| c-task-owner-release-empty-owner-selection_domains | c | task_owner.c | release_empty | `member_store:owner.selection_domains` | `lit:0` | owned | single-owner lease release (clear on return) |
| c-task-owner-remove-start-owner-start_count | c | task_owner.c | remove_start | `member_incr:owner.start_count` | `none` | owned | single-owner task-cell count (sequential nesting only) |
| c-vma-identity-p11-anchor-vma-cell | c | vma_identity.c | p11_anchor_vma | `deref_store` | `ident:addr` | owned | conflict-guarded slot publish (contested installs withheld) |
| c-vma-identity-p11-anchor-vma-cell-2 | c | vma_identity.c | p11_anchor_vma | `deref_store` | `binop:+` | owned | conflict-guarded slot publish (contested installs withheld) |
| rust-max-best-effort | rust | main.rs | account_return | `deref_member_store:stats.max_ns` | `ident:delta` | last-wins | best-effort racy max on the ordinary path (documented in account_return) |
| rust-health-sticky-add | rust | main.rs | counter_add | `method_write:write_volatile` | `lit:1` | owned | per-CPU sticky health cell: each CPU writes only its own cell |
| rust-health-sticky-max | rust | main.rs | counter_max | `method_write:write_volatile` | `lit:1` | owned | per-CPU sticky health cell: each CPU writes only its own cell |
.
- Every evasion form from the three reviews ships as a RED control
  (`red::`, 20 snippet tests), including Devin's three exact mutants
  (alias, helper, field self-RMW) and savant's macro form.
- Mutation sweep over the new checks, decided from the typed records:
  one mutant per record (192 sites, 101 allows, 6 maps, 29 ops,
  17 links, 2 parammaps) plus 14 real-tree source mutants (reverts of
  every production conversion, Devin's three shapes, temp/split-line C
  forms, retargeted/wrong-key/dropped scrub mutants): **370/370 KILLED with expected signals (allow: 101, link: 19, map: 7, op: 33, parammap: 2, site: 192, src: 16), rerun green on the tip. Full per-mutant log: lane evidence sweep/results.tsv.** Tree verified clean after. Driver: lane evidence `sweep/sweep-contracts.py`.

## Production conversions (savant 1)

- `image_identity_query.c`: `ctl->visits` and `ctl->emitted`
  (`IMG_STORE(READ+1)` plain volatile RMW on the shared
  `IMAGE_QUERY_CTL`) converted to `__sync_fetch_and_add`, matching the
  neighboring control maps and the converted
  `selected_detailed[_baseline].c` twins.

## Ruling 2: start maps, INFO_START scrubbed

- `INFO_START` is now scrubbed at exit AND exec: new
  `scrub_info_exit(pid_tgid)` in `inventory_info.rs` replays the
  thread's tracked live set (`INFO_LIVE`: the entry pushes the
  stashed endpoint, the return pops on row deletion, the drain
  replays the set and retires the row), called mandatorily from
  `sched_process_exec_impl` and `sched_process_exit_impl` next to
  `p11_owner_cleanup`. The scrub covers both inventory flavors (the
  callers flavor implies `inventory-only`; the P0 stub build omits the
  module and the calls together). The first shape (a runtime-bound
  sweep over the endpoint capacity) measured ~400k verifier states
  and was replaced: the const-depth replay costs ~100.
- Full class table (7 maps, mechanical enumeration pinned):
  ## Maps
| map | lang | key | disposition | note |
|---|---|---|---|---|
| START | rust | StartKey | scrubbed | defined in Rust, swept natively: exit/exec cleanup retires every live row through remove_start |
| OBJECT_START | rust | StartKey | scrubbed | subordinate side row: retires with its START, plus an orphan sweep for rows that outlived it |
| JOURNAL_START | c | owner_start_key | scrubbed | native journal side row: every START removal settles (and deletes) it |
| EVIDENCE_START | rust | StartKey | scrubbed | journal length stash (journal builds only): retires with its START like its OBJECT_START sibling |
| INFO_START | rust | StartKey | scrubbed | info-call stash (FULL inventory only): exit/exec roots replay the thread's tracked live set |
| INFO_LIVE | rust | StartKey | scrubbed | per-thread live info slots shadowing INFO_START rows: push mirrors the stash insert, pop mirrors the return's row deletion, the exit/exec drain and the stopped scrub retire the row |
| INSTANCE_START | c | instance_start_key | lru | LRU_HASH by design: orphaned rows are kernel-reclaimed; evicted live entries read as absent and never join |

## Ops
| map | kind | file | function | key |
|---|---|---|---|---|
| EVIDENCE_START | delete | journal_roots.rs | program::length_trailer_for_return | `key` |
| EVIDENCE_START | delete | journal_roots.rs | program::stash_length_entry | `key` |
| EVIDENCE_START | delete | main.rs | length_return_abandon | `key` |
| EVIDENCE_START | delete | task_owner.c | remove_start | `key` |
| EVIDENCE_START | insert | journal_roots.rs | program::stash_length_entry | `key` |
| INFO_START | delete | inventory_info.rs | p11_info_return | `&key` |
| INFO_START | delete | inventory_info.rs | scrub_info_exit | `&slot_key` |
| INFO_START | delete | inventory_info.rs | stash_info_entry | `&key` |
| INFO_START | insert | inventory_info.rs | stash_info_entry | `&key` |
| INFO_LIVE | delete | inventory_info.rs | live_pop | `&key` |
| INFO_LIVE | delete | inventory_info.rs | scrub_info_exit | `&key` |
| INFO_LIVE | insert | inventory_info.rs | live_pop | `&key` |
| INFO_LIVE | insert | inventory_info.rs | live_push | `&key` |
| INSTANCE_START | delete | instance_epoch.c | p11_instance_entry | `& k` |
| INSTANCE_START | delete | instance_epoch.c | p11_instance_return | `& k` |
| INSTANCE_START | insert | instance_epoch.c | p11_instance_entry | `& k` |
| JOURNAL_START | delete | object_journal.c | p11_journal_settle_prepare | `key` |
| JOURNAL_START | delete | object_journal.c | producer_unwind | `key` |
| JOURNAL_START | insert | object_journal.c | p11_journal_side_insert | `key` |
| JOURNAL_START | insert | object_journal.c | side_advance | `key` |
| OBJECT_START | delete | task_owner.c | object_side_alloc | `key` |
| OBJECT_START | delete | task_owner.c | object_side_delete | `key` |
| OBJECT_START | delete | task_owner.c | owner_cleanup_orphan_callback | `& context -> key` |
| OBJECT_START | insert | task_owner.c | object_side_alloc | `key` |
| START | delete | image_bank_proof.c | p11_bank_complete | `& key` |
| START | delete | task_owner.c | object_rollback_insert | `key` |
| START | delete | task_owner.c | remove_start | `key` |
| START | insert | image_bank_proof.c | p11_bank_enter_a | `& key` |
| START | insert | image_bank_proof.c | p11_bank_enter_b | `& key` |
| START | insert | task_owner.c | begin_owned_start | `key` |
| START | insert | task_owner.c | p11_owner_start_insert | `key` |
| param:map | delete | object_journal.c | p11_journal_remove | `key` |
| param:map | delete | object_journal.c | p11_journal_side_remove | `key` |

## Delete links
| map | file | function | covers | role |
|---|---|---|---|---|
| EVIDENCE_START | journal_roots.rs | program::length_trailer_for_return | return | return consume: copy the stash row, then delete it unconditionally |
| EVIDENCE_START | journal_roots.rs | program::stash_length_entry | entry | entry hygiene: delete stale rows on mask-zero and adapter-refusal paths before insert |
| EVIDENCE_START | main.rs | length_return_abandon | return | bailed-return hygiene: an abandoned stash row is never trusted |
| EVIDENCE_START | task_owner.c | remove_start | return, exit, exec | retires with its START on every removal path, including the exit/exec sweep |
| INFO_START | inventory_info.rs | p11_info_return | return | return consume, including silent deletes for out-of-scope and revoked rows |
| INFO_START | inventory_info.rs | scrub_info_exit | exit, exec | exit/exec drain replaying the thread's INFO_LIVE set, retiring the set row (Rust map the native cleanup cannot see) |
| INFO_START | inventory_info.rs | stash_info_entry | entry | entry hygiene: delete the row when the adapter refuses it |
| INFO_LIVE | inventory_info.rs | live_pop | return | return hygiene: retire the set row when the pop empties it |
| INFO_LIVE | inventory_info.rs | scrub_info_exit | exit, exec | exit/exec drain: retire the set row after replaying it |
| INSTANCE_START | instance_epoch.c | p11_instance_entry | entry | entry hygiene: stale and failed-update rows removed so the return sees absence |
| INSTANCE_START | instance_epoch.c | p11_instance_return | return | return consume of the call's entry |
| JOURNAL_START | object_journal.c | p11_journal_settle_prepare | return, exit, exec | START-coupled retire from remove_start: publishes the abandon record, then deletes the row |
| JOURNAL_START | object_journal.c | producer_unwind | entry | BEGIN-failure unwind of the just-inserted journal row |
| OBJECT_START | task_owner.c | object_side_alloc | entry | H7-E2 readback-miss rollback of the just-inserted side row by this live transaction key |
| OBJECT_START | task_owner.c | object_side_delete | return, exit, exec | subordinate retire with its START via object_side_for_remove |
| OBJECT_START | task_owner.c | owner_cleanup_orphan_callback | exit, exec | exit/exec orphan sweep for side rows that outlived their START |
| START | image_bank_proof.c | p11_bank_complete | return | bank-proof return consume (P11SCOPE_IMAGE_BANK_PROOF experiment object only); no exit/exec leg: bank rows hold no owner lease, so p11_owner_cleanup early-returns without sweeping them |
| START | task_owner.c | object_rollback_insert | entry | entry rollback: uninsert the START row this transaction just inserted when its side row fails |
| START | task_owner.c | remove_start | return, exit, exec | sole START retirement: return wrappers, collision paths, and the exit/exec slot sweep all pass here |

## Param targets
| file | function | param | maps | reason |
|---|---|---|---|---|
| object_journal.c | p11_journal_remove | map | JOURNAL_START | no BPF caller in C or Rust; exercised only by the native fixture with the JOURNAL_START mirror (tests/fixtures/object-journal/journal_owner_tests.c) |
| object_journal.c | p11_journal_side_remove | map | JOURNAL_START | BPF callers are the fixture-driven combined_* roots only, forwarding txn->journal_map, which the fixture binds to the JOURNAL_START mirror |
. Every delete (19 links) carries a role and
  lifecycle covers; every scrubbed map's union covers exit and exec.
- Known gap (new finding, experiment scope): in the
  `P11SCOPE_IMAGE_BANK_PROOF` experiment object, bank START rows hold
  no owner lease, so `p11_owner_cleanup` early-returns and a thread
  exiting mid-bank-call leaks its row (exit cover only poisons; the
  key then fails PRESENT on TID recycle). Pinned honestly as
  return-only covers. Not fixed in this lane: needs a design decision
  (owner lease on bank enter vs bank-aware sweep leg); ember scoped
  the bank object out of the lane. Production objects are unaffected
  (the flag is never set there).

## Ruling 3: key pin + behavior

- Structural key pin: every delete key must equal an insert key of the
  same map modulo reference shape (33 ops; two justified
  `extra_keys` exceptions: the orphan sweep cursor, same key value
  through the sweep context; the INFO drain's `&slot_key`, replaying
  the insert-recorded live set). A synthetic wrong-key RED control plus a
  real-tree wrong-key mutant both fail as required.
- Behavior test (ember F2's ask): the journal fixture now plants a
  stash row and asserts it absent after both the return path and
  `p11_owner_cleanup` (the exit/exec path): present before, absent
  after, in all three fixture builds. No new vng test: the
  mid-call-exit path is exactly `p11_owner_cleanup`, which the fixture
  drives directly.

## Ruling 4: verifier budgets

All 14 cells below were written by `scripts/record-verifier-budgets.py
--update` from verbatim script-output rows; no hand edits. Per-cell
BUD-1 check (pin at most 75% of the 1,000,000 limit) passed inside
the recorder.

Round-0 carry: the two `v7.0.14` journal cells
(`p11_entry_journal` 369972 -> 452891 from measured 393818;
`p11_entry_journal_length` 397066 -> 484973 from measured 421715)
were accepted by the controller on a base-vs-head lane delta of
+167 states (staleness, not lane cost).

`v7.4-rc3` journal refresh (ordered by ruling 4; the kernel is
available locally now, unlike round 0). Head measurements (journal
gate, PASS under old cells):

| program | base 774 | head | old cell | new cell |
|---|---|---|---|---|
| journal-gate1/p11_entry_journal | 308472 | 308657 | 354743 | 354956 |
| journal-gate1/p11_entry_journal_length | 316423 | 316607 | 363886 | 364099 |

Lane delta +185/+184 states (x 1.15 = +213/+213 re-pin): the INFO_START
scrub loop inlined into the entry roots. Old cells were base-era pins
(base x 1.15 exactly); the refresh keeps them tracking head.

Inventory exec/exit: the endpoint-capacity sweep measured ~401K /
~413K states (20x over the base-era 9K / 23K cells) — a
runtime-bound loop the verifier cannot bound, NOT staleness. A 20x
lane delta fails ruling 4, risks the 5.15 verifier (bpf_loop,
5.17+, is unavailable there), and poisons the shared exit path
every future scrub lands on. SUPERSEDED, not re-recorded: the
scrub now replays a per-thread live-slot set (`INFO_LIVE`, depth
7, push mirrors stash insert / pop mirrors row deletion /
const-bound drain), with entry/return/exit protocol unit tests,
stopped-scrub parity, and contract pins. Remeasurement below is
against the live-set build.

Base-vs-head (clean base observer, same probe, same kernels;
all T2 era):

| program | base 774 | head | lane delta |
|---|---|---|---|
| journal-gate1/p11_entry_journal v7.4-rc3 | 290164 | 290349 | +185 |
| journal-gate1/p11_entry_journal_length v7.4-rc3 | 298115 | 298299 | +184 |
| inventory/sched_process_exec v7.0.14 | 19945 | 20043 | +98 |
| inventory/sched_process_exit v7.0.14 | 19396 | 19495 | +99 |
| inventory/p11_info_entry_lp64 v6.12.111 | 1486 | 2023 | +537 |
| inventory/p11_info_return v6.6.157 | 14220 | 15121 | +901 |

The journal pair's +185/+184 is the round-0 entry-path atomics
(CAS retry) in the length-stash roots; the exec/exit pair's
+98/+99 is the const-bound live-set drain; the info pair's
+537/+901 is the outlined push/pop subprogram calls. All small,
all explained, all loading with 70-99% headroom.

Script re-record (4 cells, `record-verifier-budgets.py --update`
from verbatim gate rows, BUD-1 checked inside the recorder):

| cell | old | new |
|---|---|---|
| inventory/p11_info_entry_lp64 v6.12.111 | 1951 | 2327 |
| inventory/p11_info_return v6.6.157 | 14964 | 17390 |
| journal-gate1/p11_entry_journal v7.4-rc3 | 354743 | 333902 |
| journal-gate1/p11_entry_journal_length v7.4-rc3 | 363886 | 343044 |

The two info cells rise to head x 1.15 (the old v6.6 return cell
had only 5% margin over base — stale-tight). The two journal
cells move DOWN to head x 1.15 (the old cells were T1-era pins);
8% margin remains over a T1-style measurement, so the refresh is
safe across toolchain eras. Rerun gates: default kernels 6/6
PASS, journal v7.4 PASS, gate1 6/6 PASS, journal 6/6 PASS.

Note: the first base build ran with `P11SCOPE_LOADER_GATE=1`
(30x `task_newtask`, 12x detailed counts — a different BPF
variant, invalid for comparison). The head builds (gate unset)
match the NI-harness authoritative objects section-for-section,
so all head evidence stands; only the base leg is rebuilt.

T2 measurement toolchain (all ruling-4 legs): rustc 1.99.1
(58cf8f9c3 2026-10-13), nightly-2026-05-20 rustc
1.97.0-nightly (e50aa6fba 2026-05-19), bpf-linker 0.10.4,
clang-18 18.1.8. Same-source rebuilds are byte-identical
(inventory objects at 08:07 vs 08:30 match). The earlier T1 era
(01:27 builds) measured the journal entry roots ~6% higher for
identical BPF source (host toolchain variance overnight —
same-source rebuilds within T2 are stable); every base-vs-head
comparison below uses same-era T2 builds, the 15% cell margins
absorb the observed ±6% inter-era variance, and NI transition 25
pins the shape under the pinned harness independently.

## Ruling 5: noninterference

Transition 24 recorded in `scripts/bpf-noninterference-allowed.json`
(cumulative v0.6.0-anchored; `identical: []`, no sections added or
removed), measured with the repo harness and proven by the harness's
own matcher: `ALLOWED CHANGE (urgent BPF counts fix round 1):
105497f4... vs 2d9a304e8: all three objects differ as recorded`.

Transition 25 supersedes it for the live-set tip (same file,
cumulative v0.6.0-anchored; `identical: []`, no sections added or
removed): inventory exec/exit move +240/+232 to +24/+24 (sweep to
const-depth drain), maps +140 to +168 (the one new `INFO_LIVE`
map), uretprobe +9400 to +9536 (callers +10280 to +10448: the
outlined push/pop calls); detailed code sections byte-identical to
transition 24. Proven by the harness's own matcher: `ALLOWED
CHANGE (urgent BPF counts fix round 1: INFO live-set drain):
105497f4... vs 934a7711...: all three objects differ as recorded`.

Measurement note: the v0.6.0 baseline build flaked twice in five
harness runs (one byte in callers `.debug_str`, then -336/-1/-25
in detailed debug sections; candidate builds byte-stable every
time; tool receipts identical). The record pins the stable
majority shape (the flaked runs' code sections still matched;
only debug bytes moved). The matcher proof below is against a
clean-baseline run.
Both sides built with identical tools (harness guards verified;
cargo-installed bpf-linker 0.10.4 as in CI). First harness attempt
failed the tool-identity guard when a mise `bpf-linker` shim vanished
mid-build (another lane's mise operation on the shared host); rerun
with `~/.cargo/bin` first on PATH.

Fix-round code deltas vs transition 23 (all other code sections,
including `.text`/uprobe/uretprobe/maps in every object, are
byte-identical across the two transitions, proving confinement):

- Detailed `iter/task`: +8 to -8 (-16). The two
  `image_identity_query.c` `IMG_STORE(READ+1)` plain volatile RMWs
  (`visits`, `emitted`) are now single `__sync_fetch_and_add` insns,
  -8 bytes each.
- Inventory `raw_tp/sched_process_exec` +240 /
  `raw_tp/sched_process_exit` +232, `.relraw_tp/*` +32 each: the new
  INFO_START scrub loop, inlined into both roots.
- Callers `raw_tp/*` +240/+232 identical: the callers flavor implies
  `inventory-only`, so the same scrub covers its INFO_START.
- Callers `iter/task` stays -8: that delta is round-1's
  `selected_detailed_baseline.c` atomic conversion (Devin 5's
  unexplained -8), untouched this round. It is the baseline twin of
  the converted `selected_detailed.c` sites: the same saturating
  per-CPU bumps now use the shared `counter_add` XADD, several
  tail-shared into one xadd, which is why the section shrank instead
  of growing. No other callers code section moved in either round.
- BTF/debug/rel growth tracks the new scrub function; residual +-5
  string-table wiggles are linker layout consequences.

Direct 7c26b49bd-to-tip code shape (round-1 direct plus the
fix-round marginal above; no new builds: the transition-to-transition
equality on every other code section proves nothing else moved):

- Detailed `iter/task`: -8 (+8 round 1, -16 fix round).
- Inventory uprobe -752 / uretprobe -136 (round 1, unchanged),
  exec +240 / exit +232 (fix round).
- Callers uprobe -848 / uretprobe -136 (round 1, unchanged),
  exec +240 / exit +232 (fix round).

## Decisions

- Stash-before-vs-after START (ember F2): kept the order (stash is a
  cache; never fail a good completion over it) and corrected the
  comment to the orphan-on-failure disposition, instead of moving the
  delete before START (which would make a near-unreachable persistent
  stash failure wedge START retirement and fail cleanups/returns).
- Bank exit leak: documented + pinned, not fixed (experiment object,
  needs a design decision; production unaffected).
- Param-map resolution collects the UNION over caller chains
  (fail-closed direction: every map an op may touch is recorded);
  callee matching is by name across files (BPF helpers are shared).
- `covers` taxonomy is exactly {return, exit, exec, entry}: asserted
  by the loader; the exit+exec union per scrubbed map is
  machine-checked, with mechanical wiring pins underneath (cleanup
  passes both callbacks; callback calls remove_start; both Rust roots
  call scrub_info_exit + p11_owner_cleanup).
- Sweep driver lives in lane evidence, not the repo: it mutates the
  tree in place (reverted per mutant, cleanliness asserted), which
  must never run in CI.
- INFO scrub shape (new): per-thread live-slot set instead of a
  capacity sweep. The sweep measured +393k verifier states (a
  runtime bound the verifier cannot bound) and risked the 5.15
  verifier (bpf_loop needs 5.17+); the live set replays at most 7
  tracked slots for ~100 states. Depth 7 is 3.5x over the observed
  proxy nesting (2); deeper nests degrade to usage-only with the
  insert-failure evidence (the kind-0 precedent), never a silent
  leak. Push/pop are outlined subprograms (verified once) using
  copy-mutate-insert (the structural scanner admits no in-place
  method writes on map values). The stopped scrub retires live
  sets beside stash rows so no per-thread set survives into
  transferred state. Overflow past depth 7 and the nested-overwrite
  residual are protocol-unit-tested in ebpf-common.
- Verifier budgets: 4 cells re-pinned by the recorder from T2 head
  measurements (2 info cells up to head x 1.15; 2 journal v7.4
  cells down to head x 1.15 — the old cells were T1-era pins).
  The T1/T2 inter-era variance (~6% on the journal roots,
  byte-identical source) is documented with its guards: every
  base-vs-head comparison uses same-era builds, 15% margins absorb
  it, and the NI transition pins the shape under the pinned
  harness.

## Final gates

- `fmt --all -- --check`: clean.
- `check --locked --workspace --all-targets`: clean.
- `test --locked --workspace --all-targets`: two full runs, both
  red in the `-p p11scope --lib` binary only. Run 1: 14648 passed /
  1 failed (`doctor::tests::no_bpf_program_link_or_map_survives_
  a_doctor_probe`, +2 process bpf fds across the probe window).
  Run 2: 14647 passed / 2 failed (the same doctor test plus
  `discovery::scan::tests::mem_esrch_mid_scan_takes_the_exited_
  path_not_unavailable`, a /proc-vs-pidfd timing assertion). Both
  failing tests live in files the lane never touched (`git diff
  base..HEAD` shows no `src/doctor*` or `src/discovery*` change;
  the lane's lib diff is manifest rows plus a doc comment — no new
  BPF loads, threads, or timing in the lib binary). Both green in
  isolation (2/2, 0.99 s) and the doctor test greens 15/15 in a
  doctor-only loop. `probe()` takes no lock while sibling probe
  tests share the process, and the scan test asserts a /proc race
  window — both consistent with cross-test noise under the loaded
  full-workspace run (1468 s wall, all targets in parallel), not
  with a lane regression. Quiet-lane diagnosis: the exact failing
  binary (`-p p11scope --lib`) rerun alone still fails the same two
  tests (14647/2, 1803 s), so it is not full-workspace load — it is
  systematic under full-binary parallelism. Mechanism (by
  inspection): the fd test asserts a process-global
  `/proc/self/fd` bpf-fd count around its own `probe()`, while six
  sibling tests call the real BPF-loading `probe()` on parallel
  threads with no serial/mutex anywhere in `src/doctor.rs`
  (7 call sites); a sibling mid-probe at sample time is the +2.
  Control: the same binary on untouched base `7c26b49bd` is ALSO
  red — 14648 passed / 1 failed, the failure a third
  timing-sensitive test
  (`inventory_coordinator::tests::detection_clock_failure_takes_
  the_gap_fallback_explicitly`, a clock assertion). Three different
  failing sets across four full-binary runs (head run 1: doctor;
  head run 2 + lib-only: doctor + scan; base: clock-fallback),
  every one green in isolation, none in a lane-touched file. The
  full-lib gate is red on base: pre-existing cross-test
  timing/fd-count interference, not a lane regression. Serializing
  the probe tests (or scoping the fd count) is follow-up work
  outside this lane; this lane touches no unrelated files.
- `clippy --locked --workspace --all-targets -- -D warnings`: clean
  (exit 0, 5m05s).
- `bpf_atomic_scrub_contracts`: 56/56. `inventory_bpf_contracts`:
  14/14. `inventory_caller_bpf_contracts`: 1/1.
  `attach::inventory` lib: 270 passed / 73 ignored.
  ebpf-common live-set protocol: 4/4.
- Mutation sweep over the typed records: 370/370 KILLED on the tip.
- vng (T2 observers, same probe): default kernels 6/6 PASS;
  journal-gate1 6/6 PASS; detailed-gate1 6/6 PASS; journal v7.4
  re-verified against the lowered cells. Base legs (clean base,
  same probe): journal v7.4, inventory v7.0.14/v6.6.157/v6.12.111.
- NI transition 25: matcher-proven ALLOWED CHANGE.
- Python suites: no new or renamed suites (only table rows in
  existing suites); `run-python-suites.py --check` clean
  (254 suites covered: 203 runs here, 52 driven, 0 excluded).

## Fix round 2

CURATED 54af33018

- Step 1 (controller 10:55 note): curated
  `attach::inventory::activation::privileged_tests::info_stop_
  scrubs_real_info_live_and_leaves_the_map_empty` in its own
  commit — `tests/ignored-tests.json` site row (reason matches
  the `#[ignore]` string), `DEFAULT_TESTS` in
  `scripts/run-privileged-lib-tests.sh` at the runner position
  after the INFO_START twin, `tests/privileged-campaign.json`
  `default_floor` 299 → 300 with the cell at the matching
  position, plus the regenerated `scripts/dev/class-closure-
  table.md` (123 pure +3 line shifts, no other row touched).
  Proof: `scripts/check-ignored-tests.py` green (414 sites
  match; DEFAULT_TESTS=299) and
  `test_privileged_tests_workflow.py` green via the runner
  (173 tests, 132 s, shell sweep 6/6).

- Step 2 (controller 07:50/08:20 notes): the exec-churn
  wrong-count regression. The cell
  `inventory::privileged_tests::privileged_native_lane_system_
  exec_churn_lp64` demands `records >= 1.9 * execs` with no
  counted loss; at tip `2d9a304e8` it failed 3/3 on fedora
  (27030/23281/25052 records for ~20000 execs) and 1/1 on
  sm1 (13896/19999) with `ring_loss=0, malformed=0`.
  Controller base `19fb4534d` (my base plus test-only commits)
  passes 3/3, so the delta is this lane. Cause, by code
  inspection: at `2d9a304e8` the exit AND exec roots ran
  `scrub_info_exit`, a loop of up to `endpoint_capacity`
  `INFO_START.remove()` calls — and the native lane's
  `USAGE_CONFIG` capacity is the default budget of 32768, so
  every system-wide thread exit/exec (before scope gating)
  burned ~32768 map deletes (~3 ms). At 1000 churn/s that
  saturates CPUs; the ring drain starves in bursts and
  `reserve_discovery()` fails, which `emit_lifecycle` drops
  SILENTLY (`let Some ... else return`, no counter). Hence
  missing records with zero counted loss, rate-dependent
  (the 100/s phase passed) and CPU-dependent (12-CPU local
  passes at 2.3x, 5-CPU fedora 1.2x, sm1 0.69x). The +393k
  verifier-state blowup measured for that shape is the same
  loop (32768 x ~12 states). No userspace changed, so the
  counting side is identical — the loss is purely the
  probe-cost/starvation mechanism.
- On `f21e56552`/`934a77119`: NOT written to fix this cell.
  Both predate my first sight of any controller note (fix1
  READY missed them all); they replace the sweep with the
  const-depth live-slot drain to fix the verifier blowup.
  But they mechanically remove the O(32768) exit cost (drain
  is O(7)), so the current head is expected to pass the cell
  again. Proof: fedora 3/3 PASS on head `0500d8eee` via
  `tmp/controller/rerun-cell.sh` (evidence
  `tmp/muse-jobs/evidence/rerun-privileged_native_lane_system_
  exec_churn_lp64-1635/`), exact counts 40032/40033/40033
  lifecycle records for 20000 execs (2.000x, zero loss) —
  against 27030/23281/25052 at `2d9a304e8`. Local twin also
  passes (2.5x under load1=22). No count loosened; the bar
  is unchanged. Task dir cleaned on fedora.
- Exact selector for the controller rerun (as in
  `tmp/controller/rerun-cell.sh`):
  `inventory::privileged_tests::privileged_native_lane_system_exec_churn_lp64`,
  via `scripts/run-privileged-lib-tests.sh <bindir>/p11scope-lib
  <outdir> <selector>` under `lane-run.sh shared bpf` with
  `P11SCOPE_E2E_OBSERVER` / `P11SCOPE_DISCOVER_BIN` set.
- Step 3 (controller 16:55 note, BLOCKING): the sm1 campaign
  failed the activation cells on the census `(20, 15)` vs
  `(19, 15)` — INFO_LIVE is the 20th map and no pin moved.
  Fixed in `5498bd10d`. Site table: the three numeric pins
  (`inventory/privileged_tests.rs` Global 19→20 and Callers
  26→27, `activation/privileged_tests.rs` both arms) moved
  with their comments (four→five INFO maps); already current
  from fix1 — the `inventory_maps` manifest row (+callers
  validation inherits it), `check-bpf-map-defs.py`
  INVENTORY_MAPS, `inventory_bpf_contracts.rs`; programs
  unchanged (15 FULL / 12 P0, no new roots); P0 counts
  unchanged (stub omits info); no doc map listings exist.
  Memory cost of INFO_LIVE: preallocated BPF hash, 16 B key
  + 32 B value x 1024 + buckets ≈ 100 KiB kernel memory per
  loaded FULL Inventory session (computed from the pinned
  geometry), P0 carries none. Verified locally with a
  rebuilt head binary: Global
  `..._stop_with_owned_calls_in_progress` PASS (35.75 s)
  and Callers
  `..._caller_preparation_freezes_native_maps_and_publishes_binding`
  PASS (1.29 s). Controller: please rerun the campaign.
