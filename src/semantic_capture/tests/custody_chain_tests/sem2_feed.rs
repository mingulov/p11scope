//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! sem-2: disclosure collateral for the system-scale semantic feed.
//!
//! Pins the finite scan-refusal vocabulary, the per-reason counting,
//! the aggregate scan-refusal gap text (with its no-refusal negative
//! control), the lane's shed-call accumulation beside the unrouted
//! gap, and the exact stop-line format.

use super::sem1_feed::{
    WORKLOAD_MAIN, admit_mapped, enqueue_live_like, semantic_gap_subjects, settle_aggregates,
    workload_scene,
};
use super::*;
use crate::attach::image_query::ImageQueryRefusal;
use crate::discovery::instances::UnknownReason;
use crate::inventory_semantics::{
    SCAN_REFUSAL_LABELS, admitted_mints_line, count_scan_refusals, image_query_refusal_index,
    image_query_refusal_label, joint_audit_refusal_line, joint_audit_subjects_line,
    joint_birth_funnel_line, joint_births_line, joint_decoder_line, joint_seal_stages_line,
    joint_seals_line, joint_taints_line, joint_voids_line, scan_refusals_gap_reason,
    semantic_stop_line,
};

#[test]
fn unknown_reason_labels_are_finite_and_distinct() {
    use UnknownReason as U;
    let labeled = [
        (U::ForeignDomain, "foreign_domain"),
        (U::AuthorityExhausted, "authority_exhausted"),
        (U::InvalidImage, "invalid_image"),
        (U::Unstamped, "unstamped"),
        (U::NoFile, "no_file"),
        (U::SharedMm, "shared_mm"),
        (U::Overflow, "overflow"),
        (U::LocalFault, "local_fault"),
        (U::Straddle, "straddle"),
        (U::FaultEra, "fault_era"),
        (U::Sticky, "sticky"),
        (U::CoverageFault, "coverage_fault"),
        (U::Unobserved, "unobserved"),
        (U::Evicted, "evicted"),
        (U::IpOutside, "ip_outside"),
        (U::NotExecutable, "not_executable"),
        (U::OffsetMismatch, "offset_mismatch"),
        (U::Unpartitionable, "unpartitionable"),
        (U::InstanceCapacity, "instance_capacity"),
        (U::RangeCapacity, "range_capacity"),
        (U::PendingCapacity, "pending_capacity"),
        (U::BindingCapacity, "binding_capacity"),
        (U::Retired, "retired"),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (reason, expected) in labeled {
        assert_eq!(reason.label(), expected);
        assert!(seen.insert(expected), "duplicate label {expected}");
    }
}

#[test]
fn scan_refusal_vocabulary_is_finite_and_stable() {
    let refusals = [
        ImageQueryRefusal::Policy,
        ImageQueryRefusal::Coverage,
        ImageQueryRefusal::Custody,
        ImageQueryRefusal::Deadline,
        ImageQueryRefusal::Capacity,
        ImageQueryRefusal::Exhausted,
        ImageQueryRefusal::Stream,
        ImageQueryRefusal::Unknown,
        ImageQueryRefusal::Unstable,
        ImageQueryRefusal::Empty,
        ImageQueryRefusal::Fence,
        ImageQueryRefusal::Present,
    ];
    let labels: Vec<&str> = refusals
        .iter()
        .map(|refusal| image_query_refusal_label(*refusal))
        .collect();
    assert_eq!(
        labels.as_slice(),
        &[
            "policy",
            "coverage",
            "custody",
            "deadline",
            "capacity",
            "exhausted",
            "stream",
            "unknown",
            "unstable",
            "empty",
            "fence",
            "present"
        ]
    );
    // Index and label agree, and every slot is reached exactly once.
    let mut seen = [false; 12];
    for refusal in refusals {
        let index = image_query_refusal_index(refusal);
        assert_eq!(
            SCAN_REFUSAL_LABELS[index],
            image_query_refusal_label(refusal)
        );
        assert!(!seen[index], "duplicate slot for {refusal:?}");
        seen[index] = true;
    }
    assert!(seen.iter().all(|seen| *seen));
}

#[test]
fn scan_refusal_counting_matches_report_entries() {
    let mut counts = [0u64; 12];
    count_scan_refusals(&mut counts, &[]);
    assert_eq!(counts, [0; 12]);
    count_scan_refusals(
        &mut counts,
        &[
            ImageQueryRefusal::Unknown,
            ImageQueryRefusal::Custody,
            ImageQueryRefusal::Unknown,
        ],
    );
    let mut expected = [0u64; 12];
    expected[image_query_refusal_index(ImageQueryRefusal::Unknown)] = 2;
    expected[image_query_refusal_index(ImageQueryRefusal::Custody)] = 1;
    assert_eq!(counts, expected);
}

#[test]
fn scan_refusals_gap_names_per_reason_counts() {
    let mut scene = workload_scene();
    // The live 12-style shape: every refresh scan refused.
    let mut counts = [0u64; 12];
    count_scan_refusals(
        &mut counts,
        &[
            ImageQueryRefusal::Unknown,
            ImageQueryRefusal::Unknown,
            ImageQueryRefusal::Unknown,
            ImageQueryRefusal::Unknown,
            ImageQueryRefusal::Unknown,
            ImageQueryRefusal::Unknown,
            ImageQueryRefusal::Unknown,
            ImageQueryRefusal::Unknown,
            ImageQueryRefusal::Unknown,
            ImageQueryRefusal::Unknown,
            ImageQueryRefusal::Custody,
            ImageQueryRefusal::Custody,
        ],
    );
    scene.scene.coordinator.record_scan_refusals_gap(&counts);
    // Gaps stage until commit, as in the production stop sequence.
    scene.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        semantic_gap_subjects(&scene),
        vec![(
            "semantic scan refused".to_string(),
            "12 scan refusals (custody=2 unknown=10)".to_string()
        )]
    );
}

#[test]
fn scan_refusals_gap_absent_without_refusals() {
    let mut scene = workload_scene();
    scene.scene.coordinator.record_scan_refusals_gap(&[0; 12]);
    scene.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        semantic_gap_subjects(&scene).is_empty(),
        "no refusals means no refusal gap"
    );
}

#[test]
fn shed_calls_accumulate_beside_unrouted_gap() {
    let mut scene = workload_scene();
    let pid = std::process::id();
    let _caller = admit_mapped(&mut scene, pid);
    // The unbound shape (as in sem1_feed): eligible records expire
    // with no target, then shed at finalization.
    let pin = std::sync::Arc::new(
        scene
            .scene
            .coordinator
            .adapter()
            .live_pin(pid)
            .unwrap()
            .1
            .try_clone()
            .unwrap(),
    );
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .targets
        .insert(pid, (pin, image(7)));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    scene.h0.0.borrow_mut().io.targets.clear();
    assert_eq!(scene.lane.shed_calls_disclosed(), 0);
    let batch = scene.lane.tick(&[]).unwrap();
    scene.publish(batch);
    assert_eq!(
        scene
            .scene
            .coordinator
            .registry()
            .instance_semantic_occupied(),
        0,
        "unbound calls materialize nothing"
    );
    assert_eq!(scene.lane.shed_calls_disclosed(), 2);
    // Settle: accumulated sheds disclose before the row assertion.
    settle_aggregates(&mut scene);
    assert_eq!(
        semantic_gap_subjects(&scene),
        vec![(
            "semantic calls unrouted".to_string(),
            "2 calls shed without a route (unobserved=2) with 0 bindings".to_string()
        )]
    );
}

#[test]
fn semantic_stop_line_format_is_exact() {
    assert_eq!(
        semantic_stop_line(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        "p11scope: semantic calls: collected 0, joined 0, shed 0, lost 0, bindings 0, refused 0, \
         hook misses 0, eras 0, instances 0, calls not accepted 0, of them no key operation 0"
    );
    // The live run's shape: burst collected, nothing joined, every
    // refresh scan refused.
    assert_eq!(
        semantic_stop_line(68, 0, 68, 0, 0, 12, 2318, 41, 3, 0, 0),
        "p11scope: semantic calls: collected 68, joined 0, shed 68, lost 0, bindings 0, refused 12, \
         hook misses 2318, eras 41, instances 3, calls not accepted 0, of them no key operation 0"
    );
    assert_eq!(scan_refusals_gap_reason(&[0; 12]), None);
}

#[test]
fn admitted_mints_line_format_is_exact() {
    assert_eq!(
        admitted_mints_line(0, 0, 0, 0, 0, 0, 0),
        "p11scope: admitted mints: reported=0 attached=0 feeds=0 \
         marks_attempted=0 marks_refused_dup=0 marks_refused_cap=0 \
         admission_binding_miss=0"
    );
    assert_eq!(
        admitted_mints_line(3, 1, 1, 4, 5, 6, 7),
        "p11scope: admitted mints: reported=3 attached=1 feeds=1 \
         marks_attempted=4 marks_refused_dup=5 marks_refused_cap=6 \
         admission_binding_miss=7"
    );
}

#[test]
fn joint_seals_line_format_is_exact() {
    assert_eq!(
        joint_seals_line(
            0, 0, 0, 0, 0, 0, "none", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, "none", 0
        ),
        "p11scope: joint seals: attempts=0 local_pending=0 await_future_input=0 \
         delivery_ready=0 complete=0 refused=0 last_refusal=none \
         d_complete=0 d_yielded=0 d_held=0 d_replayed=0 d_disposed=0 \
         d_entry_zero=0 d_entry_exhausted=0 \
         f_visits=0 f_cleared=0 f_progress=0 f_retried=0 f_stuck=0 \
         f_last_gap=none d_other=0"
    );
    assert_eq!(
        joint_seals_line(
            12,
            3,
            7,
            1,
            1,
            2,
            "Capacity",
            4,
            5,
            6,
            70,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
            15,
            "h3_pending",
            16
        ),
        "p11scope: joint seals: attempts=12 local_pending=3 await_future_input=7 \
         delivery_ready=1 complete=1 refused=2 last_refusal=Capacity \
         d_complete=4 d_yielded=5 d_held=6 d_replayed=70 d_disposed=8 \
         d_entry_zero=9 d_entry_exhausted=10 \
         f_visits=11 f_cleared=12 f_progress=13 f_retried=14 f_stuck=15 \
         f_last_gap=h3_pending d_other=16"
    );
}

#[test]
fn joint_seal_stages_line_format_is_exact() {
    use crate::semantics_objects::journal::SealStageCounts;
    assert_eq!(
        joint_seal_stages_line(&SealStageCounts::default()),
        "p11scope: joint seal stages: domain_tainted=0 image_tainted=0 \
         drain_mismatch=0 domain_ended=0 closure_stale=0 frontier_regression=0 \
         below_fence=0 unbound_staging=0 attribution_pending=0 claim_unmatched=0 \
         fresh_birth_no_history=0 floors_past_frontier=0 abandon_return_pending=0 \
         refused_return_pending=0 h3_pending=0 model_refused=0 sealed=0 \
         stopped=0 adapter_invalidated=0 resource_unavailable=0 cut_exhausted=0 \
         open_staged=0 refused_staged=0 claims_held=0"
    );
    assert_eq!(
        joint_seal_stages_line(&SealStageCounts {
            domain_tainted: 1,
            image_tainted: 2,
            drain_mismatch: 3,
            domain_ended: 4,
            closure_stale: 5,
            frontier_regression: 6,
            below_fence: 7,
            unbound_staging: 8,
            attribution_pending: 9,
            claim_unmatched: 10,
            fresh_birth_no_history: 11,
            floors_past_frontier: 12,
            abandon_return_pending: 13,
            refused_return_pending: 14,
            h3_pending: 15,
            model_refused: 16,
            success: 17,
            stopped: 18,
            adapter_invalidated: 19,
            resource_unavailable: 20,
            cut_exhausted: 21,
            open_staged: 22,
            refused_staged: 23,
            claims_held: 24,
        }),
        "p11scope: joint seal stages: domain_tainted=1 image_tainted=2 \
         drain_mismatch=3 domain_ended=4 closure_stale=5 frontier_regression=6 \
         below_fence=7 unbound_staging=8 attribution_pending=9 claim_unmatched=10 \
         fresh_birth_no_history=11 floors_past_frontier=12 abandon_return_pending=13 \
         refused_return_pending=14 h3_pending=15 model_refused=16 sealed=17 \
         stopped=18 adapter_invalidated=19 resource_unavailable=20 cut_exhausted=21 \
         open_staged=22 refused_staged=23 claims_held=24"
    );
}

#[test]
fn joint_taints_line_format_is_exact() {
    assert_eq!(
        joint_taints_line(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, "none"),
        "p11scope: joint taints: duplicate_begin=0 terminal_before_begin=0 \
         duplicate_terminal=0 sequence_regression=0 no_end_completed=0 \
         end_begin_mismatch=0 call_and_end=0 ambiguous_return=0 \
         floor_exhausted=0 refused_overflow=0 unclosed_endpoint=0 \
         negative_only_invalidated=0 sighting_failure=0 \
         other_caller_refused=0 claim_ambiguity=0 claim_unmatched=0 \
         unclaimed_invalidation=0 events=0 first_cause=none"
    );
    assert_eq!(
        joint_taints_line(
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
            15,
            16,
            17,
            104,
            "duplicate_begin"
        ),
        "p11scope: joint taints: duplicate_begin=1 terminal_before_begin=2 \
         duplicate_terminal=3 sequence_regression=4 no_end_completed=5 \
         end_begin_mismatch=6 call_and_end=7 ambiguous_return=8 \
         floor_exhausted=9 refused_overflow=10 unclosed_endpoint=11 \
         negative_only_invalidated=12 sighting_failure=13 \
         other_caller_refused=14 claim_ambiguity=15 claim_unmatched=16 \
         unclaimed_invalidation=17 events=104 first_cause=duplicate_begin"
    );
}

#[test]
fn joint_births_line_format_is_exact() {
    assert_eq!(
        joint_births_line("none", 0, 0, 0),
        "p11scope: joint births: first_capacity_arm=none records=0 grants=0 negatives=0"
    );
    assert_eq!(
        joint_births_line("fits", 4096, 1, 2),
        "p11scope: joint births: first_capacity_arm=fits records=4096 grants=1 negatives=2"
    );
}

#[test]
fn joint_birth_funnel_line_format_is_exact() {
    use crate::discovery::engine::inventory_coordinator::semantics::JointBirthFunnel;

    let funnel = JointBirthFunnel::default();
    assert_eq!(
        joint_birth_funnel_line(0, 0, 0, &funnel, 0, 0, 0),
        "p11scope: joint birth funnel: formed=0 cooled=0 installed=0 unlinked=0 \
         prepare_owner=0 prepare_cursor=0 prepare_entry=0 prepare_capacity_count=0 \
         prepare_capacity_bytes=0 prepare_duplicate=0 skip_no_grant=0 skip_empty=0 \
         abandoned_prepared=0 storage_refused=0 s1_finalize=0 dropped_ended_domain=0 \
         dropped_foreign_session=0 dropped_backpressure=0 dropped_no_lane=0 \
         dropped_abandoned=0 undecided_at_finish=0 resource_ledger=0 resource_table=0 \
         reoffer_armed=0 reoffer_exhausted=0 reoffer_declined=0 reoffer_ttl_exhausted=0 \
         reoffer_oversized=0 retry_unarmed_at_cap=0 rearm_unarmed=0 oversized=0 stash_shed=0 merge_refused=0"
    );
    let funnel = JointBirthFunnel {
        prepare_entry: 3,
        skip_no_grant: 1,
        reoffer_armed: 2,
        reoffer_exhausted: 4,
        reoffer_oversized: 5,
        retry_unarmed_at_cap: 7,
        rearm_unarmed: 6,
        ..JointBirthFunnel::default()
    };
    assert_eq!(
        joint_birth_funnel_line(10, 1, 6, &funnel, 0, 2, 1),
        "p11scope: joint birth funnel: formed=10 cooled=1 installed=6 unlinked=0 \
         prepare_owner=0 prepare_cursor=0 prepare_entry=3 prepare_capacity_count=0 \
         prepare_capacity_bytes=0 prepare_duplicate=0 skip_no_grant=1 skip_empty=0 \
         abandoned_prepared=0 storage_refused=0 s1_finalize=0 dropped_ended_domain=0 \
         dropped_foreign_session=0 dropped_backpressure=0 dropped_no_lane=0 \
         dropped_abandoned=0 undecided_at_finish=0 resource_ledger=0 resource_table=0 \
         reoffer_armed=2 reoffer_exhausted=4 reoffer_declined=0 reoffer_ttl_exhausted=0 \
         reoffer_oversized=5 retry_unarmed_at_cap=7 rearm_unarmed=6 oversized=0 stash_shed=2 merge_refused=1"
    );
}

#[test]
fn joint_voids_line_format_is_exact() {
    assert_eq!(
        joint_voids_line(
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ),
        "p11scope: joint voids: break_dispose=0 break_ingest=0 void_audit=0 \
         void_resync=0 seal_below_fence=0 keys_total=0 keys_refused=0 \
         keys_tainted=0 keys_pending=0 audit_fault_changed_chain=0 \
         audit_fault_changed_reread=0 audit_h3_loss=0 audit_discarded=0 \
         audit_malformed=0 audit_counter_unprovable=0 audit_fault_unreadable=0 \
         audit_resource_unavailable=0 audit_fault_absorbed_chain=0 \
         audit_fault_absorbed_reread=0 skip_eras=0 voids_ended_joint_feed=0"
    );
    assert_eq!(
        joint_voids_line(
            3, 5, 7, 11, 13, 17, 2, 4, 6, 19, 23, 29, 31, 37, 41, 43, 47, 61, 67, 53, 59
        ),
        "p11scope: joint voids: break_dispose=3 break_ingest=5 void_audit=7 \
         void_resync=11 seal_below_fence=13 keys_total=17 keys_refused=2 \
         keys_tainted=4 keys_pending=6 audit_fault_changed_chain=19 \
         audit_fault_changed_reread=23 audit_h3_loss=29 audit_discarded=31 \
         audit_malformed=37 audit_counter_unprovable=41 audit_fault_unreadable=43 \
         audit_resource_unavailable=47 audit_fault_absorbed_chain=61 \
         audit_fault_absorbed_reread=67 skip_eras=53 voids_ended_joint_feed=59"
    );
}

#[test]
fn joint_decoder_line_format_is_exact() {
    assert_eq!(
        joint_decoder_line(Some(0)),
        "p11scope: joint decoder: raw_malformed=0 raw_malformed_unprovable=0"
    );
    assert_eq!(
        joint_decoder_line(Some(3)),
        "p11scope: joint decoder: raw_malformed=3 raw_malformed_unprovable=0"
    );
    assert_eq!(
        joint_decoder_line(None),
        "p11scope: joint decoder: raw_malformed=unknown raw_malformed_unprovable=1"
    );
    assert_eq!(
        joint_decoder_line(Some(u64::MAX)),
        format!(
            "p11scope: joint decoder: raw_malformed={} raw_malformed_unprovable=1",
            u64::MAX
        )
    );
}

#[test]
fn joint_audit_subjects_line_format_is_exact() {
    assert_eq!(
        joint_audit_subjects_line(0, 0, 0, 0),
        "p11scope: joint audit subjects: marks=0 audits=0 \
         refusals_before_first_rearm=0 refusals_after_first_rearm=0"
    );
    assert_eq!(
        joint_audit_subjects_line(7, 11, 3, 5),
        "p11scope: joint audit subjects: marks=7 audits=11 \
         refusals_before_first_rearm=3 refusals_after_first_rearm=5"
    );
}

#[test]
fn joint_audit_refusal_line_format_is_exact() {
    assert_eq!(
        joint_audit_refusal_line("Resource", "Auditing", None),
        "p11scope: joint audit refusal: code=Resource at Auditing"
    );
    assert_eq!(
        joint_audit_refusal_line("H3Undisposed", "Auditing", None),
        "p11scope: joint audit refusal: code=H3Undisposed at Auditing"
    );
    assert_eq!(
        joint_audit_refusal_line("DispositionMismatch", "Auditing", Some("ledger")),
        "p11scope: joint audit refusal: code=DispositionMismatch at Auditing check=ledger"
    );
    assert_eq!(
        joint_audit_refusal_line("DispositionMismatch", "Audited", Some("origin_frontier")),
        "p11scope: joint audit refusal: code=DispositionMismatch at Audited check=origin_frontier"
    );
}
