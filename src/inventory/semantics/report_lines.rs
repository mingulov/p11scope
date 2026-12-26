//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

use super::*;

/// Aggregate gap reason for per-reason scan-refusal counts: the total
/// plus sorted `label=count` pairs, plus an `(N not settled: ledger
/// full)` note when `overflow` refusals counted past the
/// settle-ledger cap. `None` when nothing was refused. Counts only;
/// no pids, paths or payloads.
pub(crate) fn scan_refusals_gap_reason_with_overflow(
    counts: &[u64; 12],
    overflow: u64,
) -> Option<String> {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return None;
    }
    let mut parts: Vec<String> = counts
        .iter()
        .enumerate()
        .filter(|(_, count)| **count > 0)
        .map(|(index, count)| format!("{}={count}", SCAN_REFUSAL_LABELS[index]))
        .collect();
    parts.sort();
    let mut reason = format!("{total} scan refusals ({})", parts.join(" "));
    if overflow > 0 {
        reason.push_str(&format!(" ({overflow} not settled: ledger full)"));
    }
    Some(reason)
}

/// One stderr stop line for the semantic lane: lifetime collected,
/// joined and shed call counts, lost EVENTS records, bound and
/// refused call counts. Joined calls are those the report's rows count;
/// calls the report did not take end the line. Collected covers drained
/// records only, so collected == joined + shed + not accepted holds with
/// any loss; kernel ring loss
/// rides the separate `lost` term in records, never folded into
/// shed. The tail carries the busy-host cost: kernel hook recursion
/// misses, fault eras (each re-proves every live instance) and instance
/// IDs minted. Counts only; no identities, paths or payloads.
#[allow(clippy::too_many_arguments)] // One flat counts-only line.
pub(crate) fn semantic_stop_line(
    collected: u64,
    joined: u64,
    shed: u64,
    lost: u64,
    bindings: u64,
    refused: u64,
    hook_misses: u64,
    eras: u64,
    instances: u64,
    not_accepted: u64,
    no_key_operation: u64,
) -> String {
    format!(
        "p11scope: semantic calls: collected {collected}, joined {joined}, \
         shed {shed}, lost {lost}, bindings {bindings}, refused {refused}, \
         hook misses {hook_misses}, eras {eras}, instances {instances}, \
         calls not accepted {not_accepted}, of them no key operation {no_key_operation}"
    )
}

/// One stderr line naming the run's latched coverage-failure cause:
/// which trigger fired, the failing read and its kind, and the latch
/// time. Emitted beside the stop line only when the run latched;
/// healthy runs disclose nothing. Finite trigger labels, errno
/// detail and the latch time; no identities, paths or payloads.
/// One stderr line naming a lane's latched coverage cause. The
/// line carries the lane's domain (the `domain=` closed
/// vocabulary shared with gap reasons), so two lanes latched in
/// one run print distinguishable lines. Domains are per-run
/// minted counters: no pids, paths or payloads.
pub(crate) fn semantic_coverage_failed_line(
    domain: NativeDomainId,
    cause: &CoverageFailureCause,
) -> String {
    format!("p11scope: semantic coverage failed: domain={domain:?} {cause}")
}

/// One stderr line for the diagnostic settlement-latency summary:
/// cumulative samples with p50/p99/max in ms, overflow past the 10 s
/// buckets, and unknown-timestamp samples. Percentiles print `-`
/// without samples. Counts only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the stop line only while the
/// diagnostic toggle enables recording, never a contract.
pub(crate) fn settlement_latency_line(
    summary: &crate::discovery::caller_registry::SettlementLatencySummary,
) -> String {
    fn ms(value: Option<u64>) -> String {
        value.map_or_else(|| "-".to_string(), |ms| format!("{ms}ms"))
    }
    format!(
        "p11scope: settlement latency: samples={} p50={} p99={} max={}ms overflow={} \
         unknown_ts={} (1ms buckets, entry-based)",
        summary.samples,
        ms(summary.p50_ms),
        ms(summary.p99_ms),
        summary.max_ms,
        summary.overflow,
        summary.unknown_ts,
    )
}

/// One stderr line for the diagnostic admitted-mint summary: continued
/// observations that reported `AdmittedFirst`, receipts that
/// attached the birth, applied Joint feeds, and the mark funnel
/// (mark attempts, duplicate refusals, cap refusals, admissions
/// that found no binding for their image). Counts only; no
/// identities, paths or payloads. Diagnostic-only: printed
/// beside the stop line only while stage timings are requested,
/// never a contract.
pub(crate) fn admitted_mints_line(
    reported: u64,
    attached: u64,
    feeds: u64,
    marks_attempted: u64,
    marks_refused_dup: u64,
    marks_refused_cap: u64,
    admission_binding_miss: u64,
) -> String {
    format!(
        "p11scope: admitted mints: reported={reported} attached={attached} feeds={feeds} \
         marks_attempted={marks_attempted} marks_refused_dup={marks_refused_dup} \
         marks_refused_cap={marks_refused_cap} admission_binding_miss={admission_binding_miss}"
    )
}

/// One stderr line for the diagnostic birth-capacity summary:
/// the first birth-registration `Capacity` arm plus the table
/// sizes then (`none`/0 when no registration ever refused
/// capacity). One frozen label and counts only; no identities,
/// paths or payloads. Diagnostic-only: printed beside the stop
/// line only while stage timings are requested, never a contract.
pub(crate) fn joint_births_line(
    first_arm: &str,
    records: u64,
    grants: u64,
    negatives: u64,
) -> String {
    format!(
        "p11scope: joint births: first_capacity_arm={first_arm} \
         records={records} grants={grants} negatives={negatives}"
    )
}

/// One stderr line for the diagnostic Joint-void summary (Task 0 plus
/// the scope-round split): stream breaks by recording side (dispose vs
/// ingest), seals voided through a failed audit, the re-sync total they
/// should match, seal endings refused at the void-fence check, per-key
/// gauges (total, refused, tainted, pending), the audit-void split by
/// sub-cause (the eight buckets sum to `void_audit`), the router's
/// skip-only fault eras, and the voids that ended at least one Joint
/// feed. Counts only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the stop line only when verbose text
/// is requested, never a contract and never in reports.
#[allow(clippy::too_many_arguments)] // One line, two call sites, like joint_taints_line.
pub(crate) fn joint_voids_line(
    break_dispose: u64,
    break_ingest: u64,
    void_audit: u64,
    void_resync: u64,
    seal_below_fence: u64,
    keys_total: u64,
    keys_refused: u64,
    keys_tainted: u64,
    keys_pending: u64,
    audit_fault_changed_chain: u64,
    audit_fault_changed_reread: u64,
    audit_h3_loss: u64,
    audit_discarded: u64,
    audit_malformed: u64,
    audit_counter_unprovable: u64,
    audit_fault_unreadable: u64,
    audit_resource_unavailable: u64,
    audit_fault_absorbed_chain: u64,
    audit_fault_absorbed_reread: u64,
    skip_eras: u64,
    voids_ended_joint_feed: u64,
) -> String {
    format!(
        "p11scope: joint voids: break_dispose={break_dispose} \
         break_ingest={break_ingest} void_audit={void_audit} \
         void_resync={void_resync} seal_below_fence={seal_below_fence} \
         keys_total={keys_total} keys_refused={keys_refused} \
         keys_tainted={keys_tainted} keys_pending={keys_pending} \
         audit_fault_changed_chain={audit_fault_changed_chain} \
         audit_fault_changed_reread={audit_fault_changed_reread} \
         audit_h3_loss={audit_h3_loss} audit_discarded={audit_discarded} \
         audit_malformed={audit_malformed} \
         audit_counter_unprovable={audit_counter_unprovable} \
         audit_fault_unreadable={audit_fault_unreadable} \
         audit_resource_unavailable={audit_resource_unavailable} \
         audit_fault_absorbed_chain={audit_fault_absorbed_chain} \
         audit_fault_absorbed_reread={audit_fault_absorbed_reread} \
         skip_eras={skip_eras} voids_ended_joint_feed={voids_ended_joint_feed}"
    )
}

/// One stderr line for the terminal retained-decoder count: the
/// single EVENTS drain's malformed-record total (`unknown` without a
/// drain), plus whether that count is unprovable (absent or
/// saturated). Counts only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the Joint-void summary only when
/// verbose text is requested, never a contract and never in reports.
/// The audit-void split above explains the selected cause; this line
/// proves the decoder invariant (zero malformed records).
pub(crate) fn joint_decoder_line(raw_malformed: Option<u64>) -> String {
    match raw_malformed {
        Some(total) if total != u64::MAX => {
            format!(
                "p11scope: joint decoder: raw_malformed={total} \
                 raw_malformed_unprovable=0"
            )
        }
        Some(_) => {
            format!(
                "p11scope: joint decoder: raw_malformed={} \
                 raw_malformed_unprovable=1",
                u64::MAX
            )
        }
        None => "p11scope: joint decoder: raw_malformed=unknown \
             raw_malformed_unprovable=1"
            .to_string(),
    }
}

/// One stderr line for the diagnostic Joint re-entry summary: new
/// keys bound past void-fenced siblings, fresh incarnations minted
/// for dead fenced bindings, fenced taint quarantines lifted, and
/// quarantines ended on new object proof. Counts only; no
/// identities, paths or payloads. Diagnostic-only: printed beside
/// the Joint-void summary only when verbose text is requested, never
/// a contract and never in reports.
pub(crate) fn joint_reentry_line(
    sibling_binds: u64,
    incarnations: u64,
    taint_lifts: u64,
    quarantine_ends: u64,
    uses_quorums: u64,
) -> String {
    format!(
        "p11scope: joint re-entry: sibling_binds={sibling_binds} \
         incarnations={incarnations} taint_lifts={taint_lifts} \
         quarantine_ends={quarantine_ends} uses_quorums={uses_quorums}"
    )
}

/// One stderr line for the diagnostic birth-funnel summary: sighting
/// receipts minted carrying a birth, births installed, and every
/// silent gate's dropped offers. Offers formed minus births
/// installed must equal silent drops plus terminal birth gaps plus
/// pending re-offers (deferred gaps are transient delay notices);
/// anything else is silent loss. Counts only; no identities, paths
/// or payloads. Diagnostic-only: printed beside the stop line only
/// while stage timings are requested, never a contract.
pub(crate) fn joint_birth_funnel_line(
    formed: u64,
    cooled: u64,
    installed: u64,
    funnel: &crate::discovery::engine::inventory_coordinator::semantics::JointBirthFunnel,
    oversized: u64,
    stashed: u64,
    merge_refused: u64,
) -> String {
    format!(
        "p11scope: joint birth funnel: formed={formed} cooled={cooled} installed={installed} \
         unlinked={} prepare_owner={} prepare_cursor={} \
         prepare_entry={} prepare_capacity_count={} prepare_capacity_bytes={} \
         prepare_duplicate={} skip_no_grant={} skip_empty={} abandoned_prepared={} \
         storage_refused={} s1_finalize={} dropped_ended_domain={} \
         dropped_foreign_session={} dropped_backpressure={} dropped_no_lane={} \
         dropped_abandoned={} undecided_at_finish={} resource_ledger={} resource_table={} \
         reoffer_armed={} reoffer_exhausted={} reoffer_declined={} reoffer_ttl_exhausted={} \
         reoffer_oversized={} retry_unarmed_at_cap={} rearm_unarmed={} oversized={oversized} \
         stash_shed={stashed} merge_refused={merge_refused}",
        funnel.unlinked,
        funnel.prepare_owner,
        funnel.prepare_cursor,
        funnel.prepare_entry,
        funnel.prepare_capacity_count,
        funnel.prepare_capacity_bytes,
        funnel.prepare_duplicate,
        funnel.skip_no_grant,
        funnel.skip_empty,
        funnel.abandoned_prepared,
        funnel.storage_refused,
        funnel.s1_finalize,
        funnel.dropped_ended_domain,
        funnel.dropped_foreign_session,
        funnel.dropped_backpressure,
        funnel.dropped_no_lane,
        funnel.dropped_abandoned,
        funnel.undecided_at_finish,
        funnel.resource.ledger,
        funnel.resource.table,
        funnel.reoffer_armed,
        funnel.reoffer_exhausted,
        funnel.reoffer_declined,
        funnel.reoffer_ttl_exhausted,
        funnel.reoffer_oversized,
        funnel.retry_unarmed_at_cap,
        funnel.rearm_unarmed,
    )
}

/// One stderr line for the diagnostic seal-bootstrap summary:
/// which bootstrap check refused a seal, by arm, plus retained
/// takes that succeeded across same-instance drift and
/// take-refresh keys re-scanned by cadence sweeps. Counts only;
/// no identities, paths or payloads. Diagnostic-only: printed
/// beside the Joint-void summary only when verbose text is
/// requested, never a contract. Variant detail lists nonzero slots
/// only (`-` when the bucket is empty).
pub(crate) fn joint_bootstraps_line(
    counts: &crate::semantics_objects::journal::SealBootstrapCounts,
    take_drift_tolerated: u64,
    take_refresh: crate::semantic_capture::TakeRefreshCounts,
) -> String {
    use crate::semantics_objects::journal::SealBootstrapCounts;
    fn detail(slots: &[u64], name: fn(usize) -> Option<&'static str>) -> String {
        let mut parts = Vec::new();
        for (index, count) in slots.iter().enumerate() {
            if *count == 0 {
                continue;
            }
            match name(index) {
                Some(label) => parts.push(format!("{label}:{count}")),
                None => parts.push(format!("slot{index}:{count}")),
            }
        }
        if parts.is_empty() {
            "-".to_string()
        } else {
            parts.join(",")
        }
    }
    format!(
        "p11scope: joint seal bootstraps: take_failed={} \
         take_drift_tolerated={} take_refresh_scans={} take_refresh_yields={} take_refresh_dropped={} \
         take_refresh_deferred={} take_refresh_restarts={} late_reads={} reverify_failed={} covers_failed={} pin_failed={} \
         other_failed={} take_detail={} reverify_detail={}",
        counts.take_failed_total(),
        take_drift_tolerated,
        take_refresh.scans,
        take_refresh.yields,
        take_refresh.dropped,
        take_refresh.deferred,
        take_refresh.restarts,
        take_refresh.late_reads,
        counts.reverify_failed_total(),
        counts.covers_failed,
        counts.pin_failed,
        counts.other_failed,
        detail(&counts.take_failed, SealBootstrapCounts::take_arm_name),
        detail(
            &counts.reverify_failed,
            SealBootstrapCounts::reverify_arm_name
        ),
    )
}

/// One stderr line for the diagnostic seal-stage summary: which
/// gate refused, waited or passed each seal, plus current staging
/// gauges. Counts only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the Joint-void summary only when
/// verbose text is requested, never a contract and never in reports.
pub(crate) fn joint_seal_stages_line(
    counts: &crate::semantics_objects::journal::SealStageCounts,
) -> String {
    format!(
        "p11scope: joint seal stages: domain_tainted={} image_tainted={} \
         drain_mismatch={} domain_ended={} closure_stale={} frontier_regression={} \
         below_fence={} unbound_staging={} attribution_pending={} claim_unmatched={} \
         fresh_birth_no_history={} floors_past_frontier={} abandon_return_pending={} \
         refused_return_pending={} h3_pending={} model_refused={} sealed={} \
         stopped={} adapter_invalidated={} resource_unavailable={} cut_exhausted={} \
         open_staged={} refused_staged={} claims_held={}",
        counts.domain_tainted,
        counts.image_tainted,
        counts.drain_mismatch,
        counts.domain_ended,
        counts.closure_stale,
        counts.frontier_regression,
        counts.below_fence,
        counts.unbound_staging,
        counts.attribution_pending,
        counts.claim_unmatched,
        counts.fresh_birth_no_history,
        counts.floors_past_frontier,
        counts.abandon_return_pending,
        counts.refused_return_pending,
        counts.h3_pending,
        counts.model_refused,
        counts.success,
        counts.stopped,
        counts.adapter_invalidated,
        counts.resource_unavailable,
        counts.cut_exhausted,
        counts.open_staged,
        counts.refused_staged,
        counts.claims_held,
    )
}

/// One stderr line for the diagnostic audit-subject summary:
/// staging marks committed, ingested-quantum audits run, and audit
/// refusals split by whether a running re-arm had happened yet.
/// Counts only; no identities, paths or payloads. Diagnostic-only:
/// printed beside the Joint-void summary only when verbose text is
/// requested, never a contract. The additive `joint_audit_subjects`
/// JSON key carries the same counts.
pub(crate) fn joint_audit_subjects_line(
    marks: u64,
    audits: u64,
    refusals_before_first_rearm: u64,
    refusals_after_first_rearm: u64,
) -> String {
    format!(
        "p11scope: joint audit subjects: marks={marks} audits={audits} \
         refusals_before_first_rearm={refusals_before_first_rearm} \
         refusals_after_first_rearm={refusals_after_first_rearm}"
    )
}

/// One stderr line for the diagnostic audit-refusal code: the audit
/// step's internal preflight refusal (`Resource`, `H3Undisposed`,
/// ...) at the latched phase, plus which subject check disagreed
/// with a mark when the code is the subject check
/// (`DispositionMismatch`). Frozen labels only; no identities, paths
/// or payloads. Diagnostic-only: printed beside the re-arm note or
/// the stop gap only when verbose text or capture diagnostics are
/// requested, never a contract and never in reports. Absent when the
/// refusal came from the native construction instead of the audit
/// itself.
pub(crate) fn joint_audit_refusal_line(code: &str, phase: &str, detail: Option<&str>) -> String {
    match detail {
        Some(check) => {
            format!("p11scope: joint audit refusal: code={code} at {phase} check={check}")
        }
        None => format!("p11scope: joint audit refusal: code={code} at {phase}"),
    }
}

/// One stderr line for the diagnostic ingest-taint summary:
/// contradiction counts by kind, other taint causes, total
/// events, and the first taint's cause. Counts and one frozen
/// label only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the stop line only while stage
/// timings are requested, never a contract.
#[allow(clippy::too_many_arguments)] // One line, one call site, like semantic_stop_line.
pub(crate) fn joint_taints_line(
    duplicate_begin: u64,
    terminal_before_begin: u64,
    duplicate_terminal: u64,
    sequence_regression: u64,
    no_end_completed: u64,
    end_begin_mismatch: u64,
    call_and_end: u64,
    ambiguous_return: u64,
    floor_exhausted: u64,
    refused_overflow: u64,
    unclosed_endpoint: u64,
    negative_only_invalidated: u64,
    sighting_failure: u64,
    other_caller_refused: u64,
    claim_ambiguity: u64,
    claim_unmatched: u64,
    unclaimed_invalidation: u64,
    events: u64,
    first_cause: &str,
) -> String {
    format!(
        "p11scope: joint taints: duplicate_begin={duplicate_begin} \
         terminal_before_begin={terminal_before_begin} \
         duplicate_terminal={duplicate_terminal} \
         sequence_regression={sequence_regression} \
         no_end_completed={no_end_completed} \
         end_begin_mismatch={end_begin_mismatch} \
         call_and_end={call_and_end} ambiguous_return={ambiguous_return} \
         floor_exhausted={floor_exhausted} refused_overflow={refused_overflow} \
         unclosed_endpoint={unclosed_endpoint} \
         negative_only_invalidated={negative_only_invalidated} \
         sighting_failure={sighting_failure} \
         other_caller_refused={other_caller_refused} \
         claim_ambiguity={claim_ambiguity} claim_unmatched={claim_unmatched} \
         unclaimed_invalidation={unclaimed_invalidation} events={events} \
         first_cause={first_cause}"
    )
}

/// One stderr line for the diagnostic joint-seal summary: seal
/// attempts by progress kind plus refusal count and the latest
/// refusal label, with the deliver-side record (active-seal
/// delivery outcomes, progress sums, entry snapshots, the
/// failure-path record and the early/other-arm count). Counts and
/// frozen labels only; no identities, paths or payloads.
/// Diagnostic-only: printed beside the stop line only while stage
/// timings are requested, never a contract.
#[allow(clippy::too_many_arguments)] // One line, one call site, like semantic_stop_line.
pub(crate) fn joint_seals_line(
    attempts: u64,
    local_pending: u64,
    await_future_input: u64,
    delivery_ready: u64,
    complete: u64,
    refused: u64,
    last_refusal: &str,
    d_complete: u64,
    d_yielded: u64,
    d_held: u64,
    d_replayed: u64,
    d_disposed: u64,
    d_entry_zero: u64,
    d_entry_exhausted: u64,
    f_visits: u64,
    f_cleared: u64,
    f_progress: u64,
    f_retried: u64,
    f_stuck: u64,
    f_last_gap: &str,
    d_other: u64,
) -> String {
    format!(
        "p11scope: joint seals: attempts={attempts} local_pending={local_pending} \
         await_future_input={await_future_input} delivery_ready={delivery_ready} \
         complete={complete} refused={refused} last_refusal={last_refusal} \
         d_complete={d_complete} d_yielded={d_yielded} d_held={d_held} \
         d_replayed={d_replayed} d_disposed={d_disposed} \
         d_entry_zero={d_entry_zero} d_entry_exhausted={d_entry_exhausted} \
         f_visits={f_visits} f_cleared={f_cleared} f_progress={f_progress} \
         f_retried={f_retried} f_stuck={f_stuck} f_last_gap={f_last_gap} d_other={d_other}"
    )
}
