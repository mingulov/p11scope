//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics/joint.rs

use super::*;
use crate::attach::capture::NativeDomainId;
use crate::discovery::caller_registry::RegistryLimits;

fn unlinked_producers() -> SessionDrainProducers {
    SessionDrainProducers::test_pair_unlinked(
        NativeDomainId::mint(),
        crate::events::EventsDomain::test_standin(0xc011),
    )
}

fn linked_producers() -> SessionDrainProducers {
    SessionDrainProducers::test_pair(
        NativeDomainId::mint(),
        crate::events::EventsDomain::test_standin(0xc011),
    )
}

/// The association-allocation guard overflows closed: exact small
/// reservations, `None` past `usize`, so the capacity-bytes gate
/// fails closed instead of under-reserving.
#[test]
fn allocation_bytes_overflow_fails_closed() {
    use crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
    assert_eq!(allocation_bytes::<u8>(0), Some(0));
    assert_eq!(
        allocation_bytes::<u8>(4),
        Some(4 + OWNED_ALLOCATION_PADDING)
    );
    assert_eq!(allocation_bytes::<BirthAssociation>(usize::MAX), None);
    assert_eq!(
        allocation_bytes::<BirthAssociation>(usize::MAX / size_of::<BirthAssociation>() + 1),
        None
    );
}

fn empty_registry() -> CallerRegistry {
    CallerRegistry::new(RegistryLimits::new(8, 8, 8, 8, 8, 8).expect("limits"))
}

/// A birth-bearing receipt with no admission entry refuses
/// `NoAdmission`, and a sighting retry additionally defers for
/// re-offer (a fresh instance re-attempts the birth) instead of
/// silently stranding the wait; other receipts defer nothing.
#[test]
fn retry_without_admission_defers_for_reoffer() {
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    let deferred = retry_without_admission_deferral(true, image, 3)
        .expect("retries re-offer for a fresh instance");
    assert_eq!(deferred.image, image);
    assert_eq!(deferred.file, 3);
    assert!(
        !deferred.transient_pressure,
        "a receipt retry is stuck proof, not pressure"
    );
    assert!(
        retry_without_admission_deferral(false, image, 3).is_none(),
        "plain receipts defer nothing"
    );
}

#[test]
fn unlinked_producers_bar_joint_births() {
    let mut registry = empty_registry();
    let producers = unlinked_producers();
    let disposition = refuse_unlinked_joint_births(&mut registry, &producers)
        .expect("unlinked births bar at once");
    assert_eq!(disposition.installed, 0, "no grant staged");
    assert!(
        !registry.journal_linked(),
        "the lane latches its producers' linkage"
    );
    assert_eq!(
        registry.staged_scope_gaps_for_test(),
        [(
            "per-key tracking is off; this capture keeps S1 mechanisms and API results".to_string(),
            "joint_journal_unavailable".to_string()
        )],
        "one lane disclosure"
    );
    registry.publish();
    assert_eq!(registry.gaps().len(), 1);
    assert_eq!(registry.gap_repeats(), &[1]);
}

#[test]
fn linked_producers_do_not_bar_joint_births() {
    let mut registry = empty_registry();
    let producers = linked_producers();
    assert!(
        refuse_unlinked_joint_births(&mut registry, &producers).is_none(),
        "linked lanes run the birth path"
    );
    assert!(registry.journal_linked());
    assert!(registry.staged_scope_gaps_for_test().is_empty());
}

/// The Births phase consults the unlinked guard after the admission
/// preamble (whose refusals stand unchanged) and before any birth
/// work: no grant staged, no marker word read (the consume closure
/// never runs), no per-birth gap. The stray-grant backstop in
/// `apply_instance` covers any grant that still arrives.
#[test]
fn prepare_joint_births_calls_the_unlinked_guard_first() {
    let production = crate::test_support::split_sources::production(
        "src/discovery/inventory_coordinator/semantics/joint.rs",
    );
    let start = production
        .find("pub(crate) fn prepare_joint_births(")
        .expect("Births phase present");
    let end = production[start..]
        .find("pub(crate) fn joint_absence_parts(")
        .expect("next phase follows the Births phase");
    let body = &production[start..start + end];
    let guard = body
        .find("refuse_unlinked_joint_births")
        .expect("the Births phase consults the unlinked guard");
    for anchor in [
        "reserve_for_current",
        "consume(&mut offer",
        "disclose_s1_birth_refusal",
    ] {
        let work = body
            .find(anchor)
            .unwrap_or_else(|| panic!("birth-work anchor present: {anchor}"));
        assert!(
            guard < work,
            "the guard runs before any birth work ({anchor})"
        );
    }
    for anchor in [
        "validate_owner",
        "ForeignCapture",
        "births_decided",
        "claim_cursor",
    ] {
        let admitted = body
            .find(anchor)
            .unwrap_or_else(|| panic!("admission anchor present: {anchor}"));
        assert!(
            admitted < guard,
            "the guard runs after the admission preamble ({anchor})"
        );
    }
}

/// Association-capacity call-site pin: the batch-wide
/// `BirthAssociation` table is precharged
/// (`allocation_bytes`), budget-reserved, then
/// `try_reserve_exact`ed; an allocation failure defers the
/// whole batch with the
/// `joint_birth_deferred_association_capacity` /
/// `joint_birth_association_capacity` tokens through
/// `defer_batch_outcome` (never a silent drop), and the
/// precharged-capacity assert follows (never an
/// over-capacity table). The `try_reserve_exact` arm is
/// allocation-failure-only, so direct injection is
/// impossible: the controller accepts this pin plus the
/// shared healthy-prepare path (every successful
/// `prepare_joint_births` with births runs this allocation;
/// e.g. `joint_loss_window_repeat_decision_observes_nothing`
/// drives it directly) as the twin standard. Any reorder,
/// retoken or removal fails loudly here.
#[test]
fn prepare_joint_births_pins_association_capacity_site() {
    let production = crate::test_support::split_sources::production(
        "src/discovery/inventory_coordinator/semantics/joint.rs",
    );
    let start = production
        .find("pub(crate) fn prepare_joint_births(")
        .expect("Births phase present");
    let end = production[start..]
        .find("pub(crate) fn joint_absence_parts(")
        .expect("next phase follows the Births phase");
    let body = &production[start..start + end];
    let bytes = body
        .find("allocation_bytes::<BirthAssociation>(count)")
        .expect("the association table is precharged");
    let reserved = body
        .find("reserve.reserve(bytes)")
        .expect("the reservation precedes the allocation");
    let table = body
        .find("association.try_reserve_exact(count)")
        .expect("the batch-wide association table is fallibly allocated");
    let deferred = body
        .find("\"joint_birth_deferred_association_capacity\"")
        .expect("the deferral token is pinned");
    let cause = body
        .find("\"joint_birth_association_capacity\"")
        .expect("the loss cause is pinned");
    let capped = body
        .find("association.capacity() <= count")
        .expect("the precharged-capacity assert follows");
    assert!(
        bytes < reserved && reserved < table,
        "precharge, reserve, then allocate"
    );
    assert!(
        table < deferred && deferred < cause && cause < capped,
        "a failed allocation defers with both tokens before the capacity assert"
    );
}

/// F4 unit twin: the peek mirrors the staging guard exactly — a
/// custody-refused input is invisible to the peek (so the pre-grant
/// disclosure cannot fire for it) and stages exactly its custody
/// refusal, sealing no admission.
#[test]
fn stage_peek_skips_custody_refused_input() {
    use crate::discovery::caller_registry::instance_input::{
        AdmittedInstanceCall, InstanceKey, JointRegistrationWindow,
    };
    use crate::discovery::caller_registry::{CallerId, ModuleKey};
    use crate::discovery::instances::InstanceId;
    use crate::semantics_edge::SemanticCall;
    use p11scope_ebpf_common::ImageIdentity;

    let domain = NativeDomainId::mint();
    let caller = CallerId(7);
    let key = InstanceKey::scripted(
        domain,
        ImageIdentity {
            task_cookie: 101,
            exec_id: 1,
        },
        InstanceId::from_raw(1),
        ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 2,
            ino: 3,
            sha256: None,
        },
    );
    let input = AdmittedInstanceCall::scripted(
        key,
        caller,
        1,
        SemanticCall {
            function: "C_Initialize".into(),
            ..SemanticCall::default()
        },
    );
    let mut batch = PreparedSemanticBatch::new(
        domain,
        vec![PreparedAdmission::new((Some(caller), 1, Ok(input)))],
        Vec::new(),
        JointRegistrationWindow::scripted_empty(),
        PreparedH3 {
            negatives: Vec::new(),
            staged_positions: Vec::new(),
            awaiting_floor: None,
            shed_floor: None,
            exhausted: false,
        },
    );
    batch.dispose_claims_s1();
    assert!(
        batch.stage_peek(|_, _| false).is_some(),
        "no pending exit: the peek stages the admission"
    );
    assert!(
        batch.stage_peek(|_, _| true).is_none(),
        "a pending exit hides the input from the peek, so no D1 gap can stage"
    );
    let mut registry = empty_registry();
    let mut seal_admission = None;
    assert!(batch.stage_next(&mut registry, &mut seal_admission, |_, _| true));
    assert!(seal_admission.is_none(), "a refusal seals no admission");
    registry.publish();
    let gaps: Vec<(String, String)> = registry
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    assert_eq!(
        gaps,
        vec![("semantic input refused".to_string(), "custody".to_string())],
        "exactly the custody refusal stages"
    );
}

/// Direct `stage_next` twin for the H3 disposal partition: a disposed
/// count-only setup refusal keeps the shed floor (its position is
/// already staged), every other refusal sheds its own position as a
/// loss barrier, the lowest one wins, and each refusal still stages
/// its named gap for its caller.
#[test]
fn stage_next_sheds_only_genuine_refusals() {
    use crate::discovery::caller_registry::instance_input::{
        ConversionRefusal, JointRegistrationWindow,
    };
    use crate::discovery::caller_registry::{CALLS_WITHOUT_ROW_SUBJECT, CallerId};

    fn batch(
        domain: NativeDomainId,
        entries: &[(u64, ConversionRefusal)],
    ) -> PreparedSemanticBatch {
        PreparedSemanticBatch::new(
            domain,
            entries
                .iter()
                .map(|(token, refusal)| {
                    PreparedAdmission::new((Some(CallerId(7)), *token, Err(*refusal)))
                })
                .collect(),
            Vec::new(),
            JointRegistrationWindow::scripted_empty(),
            PreparedH3 {
                negatives: Vec::new(),
                staged_positions: Vec::new(),
                awaiting_floor: None,
                shed_floor: None,
                exhausted: false,
            },
        )
    }
    /// (caller, subject, reason) of one staged gap.
    type StagedGap = (Option<CallerId>, String, String);
    fn staged(entries: &[(u64, ConversionRefusal)]) -> (Option<u64>, Vec<StagedGap>) {
        let domain = NativeDomainId::mint();
        let mut batch = batch(domain, entries);
        batch.dispose_claims_s1();
        let mut registry = empty_registry();
        let mut seal_admission = None;
        for _ in entries {
            assert!(batch.stage_next(&mut registry, &mut seal_admission, |_, _| false));
        }
        assert!(!batch.stage_next(&mut registry, &mut seal_admission, |_, _| false));
        assert!(seal_admission.is_none(), "refusals seal no admission");
        let gaps = registry
            .staged_gaps_for_test()
            .into_iter()
            .map(|gap| (gap.caller, gap.subject, gap.reason))
            .collect();
        // Each real loss is counted for its process; a setup call is none.
        registry.stage_settled_aggregates();
        registry.publish();
        let missing: Vec<_> = registry
            .settled_gaps_for_test()
            .iter()
            .filter(|gap| gap.subject == CALLS_WITHOUT_ROW_SUBJECT)
            .map(|gap| gap.reason.clone())
            .collect();
        let refused = |reason| entries.iter().filter(|(_, why)| *why == reason).count();
        let slot = "1 calls: the function they called could not be matched to a key operation";
        assert_eq!(
            missing.iter().any(|row| row == slot),
            refused(ConversionRefusal::Slot) == 1
        );
        let setup = refused(ConversionRefusal::CountOnlyIrrelevant);
        assert_eq!(missing.is_empty(), setup == entries.len());
        assert_eq!(registry.calls_refused_by_rule(domain), setup as u64);
        (batch.into_h3().shed_floor, gaps)
    }
    let gap = |reason: &str| {
        (
            Some(CallerId(7)),
            "semantic input refused".to_string(),
            reason.to_string(),
        )
    };

    // Disposed entries alone: no loss barrier, still named.
    assert_eq!(
        staged(&[
            (5, ConversionRefusal::CountOnlyIrrelevant),
            (3, ConversionRefusal::CountOnlyIrrelevant),
        ]),
        (None, vec![gap("slot"), gap("slot")]),
        "a disposed count-only setup call keeps the shed floor"
    );
    // A genuine refusal sheds its own position; a lower disposed
    // position never lowers the floor.
    assert_eq!(
        staged(&[
            (5, ConversionRefusal::CountOnlyIrrelevant),
            (9, ConversionRefusal::Slot),
            (3, ConversionRefusal::CountOnlyIrrelevant),
        ]),
        (Some(9), vec![gap("slot"), gap("slot"), gap("slot")]),
        "only the genuine loss sets the floor"
    );
    // Several losses: the lowest position is the barrier.
    assert_eq!(
        staged(&[
            (12, ConversionRefusal::Coverage),
            (4, ConversionRefusal::Custody),
            (2, ConversionRefusal::CountOnlyIrrelevant),
        ]),
        (Some(4), vec![gap("coverage"), gap("custody"), gap("slot")]),
        "the lowest loss is the barrier"
    );
}

/// Re-offer outcomes count beside their gaps: an armed re-offer
/// (the lane evicted and re-minted) and an exhausted one (the
/// original refusal lands final) each increment exactly once.
/// The pair explains at a glance whether deferred births retry
/// or strand.
#[test]
fn birth_reoffer_outcomes_count_armed_and_exhausted() {
    use crate::attach::Scope;
    use crate::discovery::caller_registry::OsProcessSource;
    use crate::discovery::hooks::HookRegistry;

    let mut coordinator = InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    coordinator.note_birth_reoffer_armed();
    assert_eq!(
        coordinator.joint_birth_funnel().reoffer_armed,
        1,
        "an armed re-offer counts"
    );
    assert_eq!(
        coordinator.joint_birth_funnel().reoffer_exhausted,
        0,
        "nothing exhausted yet"
    );
    coordinator.disclose_birth_reoffer_exhausted(&BirthReoffer {
        caller: None,
        image,
        file: 3,
        reason: "joint_birth_no_admission".into(),
        transient_pressure: false,
    });
    let funnel = coordinator.joint_birth_funnel();
    assert_eq!(
        (funnel.reoffer_armed, funnel.reoffer_exhausted),
        (1, 1),
        "an exhausted re-offer counts beside its final gap"
    );
}

/// Birth pin: once a birth's governing admission resolves its
/// proof, a predecessor's call defers the birth (with a re-offer)
/// before any binding, reservation or native work, so the
/// successor's birth never binds the dead key. The predicate itself
/// is pinned by `joint_quarantine_end_birth_defers_on_a_predecessor_call`.
#[test]
fn birth_defers_on_a_predecessor_first_call() {
    let production = crate::test_support::split_sources::production(
        "src/discovery/inventory_coordinator/semantics/joint.rs",
    );
    let start = production
        .find("pub(crate) fn prepare_joint_births(")
        .expect("the birth step is present");
    let body = &production[start..];
    let proof = body
        .find("let proof = match batch.entries[entry].claim {")
        .expect("the governing proof resolves");
    let defer = proof
        + body[proof..]
            .find("if batch.entries[entry].defers_birth(adapter) {")
            .expect("a predecessor's call defers the birth");
    let named = defer
        + body[defer..]
            .find("BirthRefusal::PredecessorFirst")
            .expect("the deferral is named");
    let reoffered = named
        + body[named..]
            .find("association[first].deferred = Some(")
            .expect("the deferral re-offers");
    let binding = proof
        + body[proof..]
            .find("self.semantic_bindings.get(input.journal_binding().3)")
            .expect("the binding lookup follows");
    assert!(
        defer < named && named < reoffered && reoffered < binding,
        "a predecessor's call defers the birth before any binding work"
    );
}

/// r17: 60 consecutive loss-passes emit a cadence row naming the
/// window's real causes; the 61st starts a fresh window.
#[test]
fn loss_window_rows_every_sixty_loss_passes() {
    let mut window = JointLossWindow::default();
    let pred = "joint_birth_predecessor_first".to_string();
    let cap = "joint_birth_registration_Capacity".to_string();
    for pass in 1..LOSS_WINDOW_ROW_EVERY {
        assert!(
            window.observe(0, 2, &[pred.clone(), cap.clone()]).is_none(),
            "pass {pass}: silent accumulation"
        );
    }
    let row = window
        .observe(0, 2, &[pred.clone(), cap.clone()])
        .expect("pass 60 rows");
    assert!(
        row.reason.contains("predecessor_Capacity"),
        "honest cause tokens: {}",
        row.reason
    );
    assert!(row.reason.contains("w=1"), "first window: {}", row.reason);
    assert!(row.reason.contains("n=120"), "flow count: {}", row.reason);
    assert!(
        window.observe(0, 1, std::slice::from_ref(&pred)).is_none(),
        "fresh window accumulates again"
    );
}

/// r17: a short outage flushes one row when it ends (install or
/// clean pass), so sparse loss is named too — never only the
/// 60-cadence.
#[test]
fn loss_window_flushes_short_outages_on_end() {
    let mut window = JointLossWindow::default();
    let taint = "joint_birth_claim_ImageTainted".to_string();
    assert!(window.observe(0, 1, std::slice::from_ref(&taint)).is_none());
    assert!(window.observe(0, 1, std::slice::from_ref(&taint)).is_none());
    let row = window.observe(1, 0, &[]).expect("install flushes");
    assert!(row.reason.contains("Tainted"), "cause kept: {}", row.reason);
    assert!(row.reason.contains("w=1"), "{}", row.reason);
    assert!(row.reason.contains("n=2"), "{}", row.reason);
    assert!(
        window.observe(1, 0, &[]).is_none(),
        "nothing pending rows nothing"
    );
    assert!(window.observe(0, 1, std::slice::from_ref(&taint)).is_none());
    let row = window.observe(0, 0, &[]).expect("clean pass flushes");
    assert!(
        row.reason.contains("n=1"),
        "singleton named: {}",
        row.reason
    );
}

/// r17: mixed passes (installs AND refusals) flush the pending
/// outage, then start a fresh one with the current refusals.
#[test]
fn loss_window_mixed_pass_flushes_then_restarts() {
    let mut window = JointLossWindow::default();
    let pred = "joint_birth_predecessor_first".to_string();
    let cap = "joint_birth_registration_Capacity".to_string();
    assert!(window.observe(0, 1, std::slice::from_ref(&pred)).is_none());
    assert!(window.observe(0, 1, std::slice::from_ref(&pred)).is_none());
    let row = window
        .observe(1, 1, std::slice::from_ref(&cap))
        .expect("mixed pass flushes pending");
    assert!(row.reason.contains("predecessor"), "{}", row.reason);
    assert!(!row.reason.contains("Capacity"), "{}", row.reason);
    assert!(row.reason.contains("n=2"), "{}", row.reason);
    let row = window.observe(0, 0, &[]).expect("fresh outage flushes");
    assert!(row.reason.contains("Capacity"), "{}", row.reason);
    assert!(!row.reason.contains("predecessor"), "{}", row.reason);
    assert!(row.reason.contains("w=2"), "second window: {}", row.reason);
}

/// r17: windows whose causes lack oracle vocabulary still row
/// (typed `other`), so the stretch is timestamped even when
/// its causes need the extended vocabulary.
#[test]
fn loss_window_other_causes_still_row() {
    let mut window = JointLossWindow::default();
    let nadm = "joint_birth_no_admission".to_string();
    assert!(window.observe(0, 1, std::slice::from_ref(&nadm)).is_none());
    let row = window.observe(0, 0, &[]).expect("flush rows");
    assert!(row.reason.contains("other"), "{}", row.reason);
    assert!(row.reason.contains("n=1"), "{}", row.reason);
}

/// Every capacity-class spelling rows as Capacity: the
/// `Capacity` token, the lowercase `capacity` spellings, and
/// `Storage`. Exhaustion spellings stay `other` (future
/// vocabulary work, not this fix).
#[test]
fn loss_window_capacity_family_rows_capacity() {
    for cause in [
        "joint_birth_registration_Capacity",
        "joint_birth_install_Capacity",
        "semantic_resource_capacity",
        "joint_birth_association_capacity",
        "joint_birth_registration_Storage",
        "joint_birth_install_Storage",
    ] {
        let mut window = JointLossWindow::default();
        assert!(
            window.observe(0, 1, &[cause.to_string()]).is_none(),
            "{cause} accumulates"
        );
        let row = window.observe(1, 0, &[]).expect("mixed closes");
        assert!(
            row.reason.contains("Capacity") && !row.reason.contains("other"),
            "{cause} rows as Capacity: {}",
            row.reason
        );
    }
    for cause in [
        "joint_birth_claim_KeysExhausted",
        "joint_birth_claim_ClaimsExhausted",
    ] {
        let mut window = JointLossWindow::default();
        assert!(window.observe(0, 1, &[cause.to_string()]).is_none());
        let row = window.observe(1, 0, &[]).expect("mixed closes");
        assert!(
            row.reason.contains("other"),
            "{cause} stays other: {}",
            row.reason
        );
    }
}

/// The single accounting point is pinned: exactly one
/// `observe_births_pass_outcome` call in production, inside
/// `decide_joint_births` (Ok exits and terminal refusals state
/// their accounting in the disposition; owner refusals
/// re-raise). A new observe call anywhere else fails here
/// first. The three deferral exits still share one outcome
/// builder, and exactly one disposition carries no accounting
/// (the already-decided repeat, which is not a pass): a
/// second `pass: None` is a silent exit and fails here.
#[test]
fn births_epilogue_call_sites_are_pinned() {
    let production = crate::test_support::split_sources::production(
        "src/discovery/inventory_coordinator/semantics/joint.rs",
    );
    let calls = production
        .matches("Self::observe_births_pass_outcome(")
        .count();
    assert_eq!(calls, 1, "one accounting point, found {calls}");
    let body = crate::test_support::split_sources::item_inner(
        "src/discovery/inventory_coordinator/semantics/joint.rs",
        "InventoryCoordinator::decide_joint_births",
    );
    assert!(
        body.contains("Self::observe_births_pass_outcome("),
        "the accounting point sits inside the wrapper"
    );
    assert_eq!(
        production
            .matches("fn observe_births_pass_outcome(")
            .count(),
        1,
        "one epilogue definition"
    );
    let defer_calls = production.matches("Self::defer_batch_outcome(").count();
    assert_eq!(defer_calls, 3, "three deferral exits, found {defer_calls}");
    let nones = production.matches("pass: None").count();
    assert_eq!(
        nones, 1,
        "one non-pass disposition (the repeat), found {nones}"
    );
}

/// Marks-counter pin: the staging disposition's diagnostic
/// counter counts only dispositions whose `consume_for` reports
/// a committed mark. A released-tainted disposition consumes
/// without marking, so its report must leave the counter
/// unchanged — the increment stays gated on the report.
#[test]
fn staging_marks_counter_counts_only_reported_marks() {
    let production = crate::test_support::split_sources::production(
        "src/discovery/inventory_coordinator/semantics/joint.rs",
    );
    let start = production
        .find("pub(crate) fn stage_next_prepared_admission_with_disposition(")
        .expect("the staging disposition step is present");
    let end = production[start..]
        .find("pub(crate) fn finish_prepared_semantic_batch(")
        .expect("the next step follows the staging disposition step");
    let body = &production[start..start + end];
    let report = body
        .find("let marked = ingested")
        .expect("the disposition's mark report is bound");
    let gate = report
        + body[report..]
            .find("if marked {")
            .expect("the report gates the counter");
    let counted = gate
        + body[gate..]
            .find("self.joint_audit.subject_marked();")
            .expect("the counter increment follows its gate");
    assert!(
        report < gate && gate < counted,
        "the marks counter counts only dispositions that reported a mark"
    );
}

/// Batch-wide deferral re-offers an upgrade-eligible S1Only birth:
/// the key's held grant flips `held_feed_is_not_s1only` to true
/// (the grant exception), but the per-key path would NOT call it
/// a healthy duplicate (`is_healthy_duplicate` also requires
/// `!joint_upgrade_eligible`), so skipping it strands the birth
/// silently. A genuinely Joint-held key still skips: its healthy
/// duplicate is final. The re-offer set is the exact typed
/// record: the upgrade key present, the Joint key absent.
#[test]
fn batch_deferral_reoffers_upgrade_eligible_s1only_birth() {
    use crate::discovery::caller_registry::instance_input::{
        AdmittedInstance, AdmittedInstanceCall, InstanceKey, RegistryInstanceId,
    };
    use crate::discovery::caller_registry::{CallerId, ModuleKey};
    use crate::discovery::identity::PinnedObjectId;
    use crate::discovery::identity::test_fixture;
    use crate::discovery::instances::InstanceId;
    use crate::semantic_capture::{CurrentPartitionReceipt, Endpoint};
    use crate::semantics_edge::SemanticCall;
    use crate::semantics_key_use::FeedMode;
    use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity;
    use crate::semantics_objects::journal::tests::AttestationFixture;
    use crate::semantics_objects::journal::{
        BirthKind, BootstrapReceipt, JournalAdapter, JournalBirthCut, JournalLimits,
        SessionClosureGrant,
    };
    use p11scope_ebpf_common::ImageIdentity;
    use std::sync::Arc;

    const MECHANISM: u64 = 0x40;
    const RV_OK: u64 = 0;

    fn facts() -> SemanticCall {
        use p11scope_ebpf_common::capture;
        SemanticCall {
            function: "C_Sign".into(),
            rv: RV_OK,
            session: 7,
            mechanism: MECHANISM,
            capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
            ..SemanticCall::default()
        }
    }

    fn grant() -> BootstrapReceipt {
        let mut fixture = AttestationFixture::new(ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        });
        let mut adapter = JournalAdapter::new(JournalLimits::policy());
        let closure = SessionClosureGrant::observe(fixture.attachment());
        let _ = adapter.install_closure_grant(&closure);
        let admitted = fixture.admit_function("C_SignInit");
        let proof = adapter.attest_key(&admitted).expect("key attests");
        BootstrapReceipt::scripted(
            proof,
            BirthKind::ExecMarker,
            0,
            fixture.attachment().generation(),
        )
    }

    let domain = NativeDomainId::mint();
    let caller = CallerId(7);
    let module = ModuleKey::Physical {
        dev_major: 1,
        dev_minor: 2,
        ino: 3,
        sha256: None,
    };
    let mut registry = empty_registry();
    registry.note_journal_linked(true);
    registry.scripted_module_edge(module.clone(), caller);

    // The bug scene: registered S1Only (its sighting pass carried
    // no birth), then its first call's grant arrives late. The
    // grant exception flips the held probe, but the key stays
    // upgrade-eligible, so the per-key path would proceed.
    let upgrade_image = ImageIdentity {
        task_cookie: 101,
        exec_id: 1,
    };
    let upgrade_router = InstanceId::from_raw(1);
    let upgrade_key = InstanceKey::scripted(domain, upgrade_image, upgrade_router, module.clone());
    registry.note_instance(AdmittedInstance::scripted(upgrade_key.clone(), caller));
    registry.publish();
    assert_eq!(
        registry.feed_mode_for_test(RegistryInstanceId::from_raw(0)),
        Some(FeedMode::S1Only),
        "sighted without a birth"
    );
    assert!(
        registry.install_joint_receipt(upgrade_key.clone(), grant()),
        "the late grant installs"
    );
    let upgrade_input = AdmittedInstanceCall::scripted(upgrade_key.clone(), caller, 1, facts());
    assert!(
        registry.held_feed_is_not_s1only(&upgrade_input),
        "the held grant flips the S1Only read (the trap)"
    );

    // The healthy twin: grant first, then registration drains Joint.
    let joint_image = ImageIdentity {
        task_cookie: 102,
        exec_id: 1,
    };
    let joint_router = InstanceId::from_raw(2);
    let joint_key = InstanceKey::scripted(domain, joint_image, joint_router, module);
    assert!(
        registry.install_joint_receipt(joint_key.clone(), grant()),
        "the twin grant installs"
    );
    registry.note_instance(AdmittedInstance::scripted(joint_key.clone(), caller));
    registry.publish();
    assert_eq!(
        registry.feed_mode_for_test(RegistryInstanceId::from_raw(1)),
        Some(FeedMode::Joint),
        "drained with a receipt on a linked journal"
    );
    let joint_input = AdmittedInstanceCall::scripted(joint_key, caller, 2, facts());
    assert!(
        registry.held_feed_is_not_s1only(&joint_input),
        "a Joint-held key reads held"
    );

    // One birth-bearing receipt per key plus its matching entry.
    let pins = test_fixture::real_scan_pin(
        &std::env::current_exe().unwrap(),
        None,
        1,
        "held-test-image",
    );
    let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
    let receipt = |image: ImageIdentity, router: InstanceId, file: u32, quantum: u64| {
        let mut receipt = CurrentPartitionReceipt::scripted(
            domain,
            image,
            Arc::new(crate::process::PidPin::test_proc_only(4321)),
            Endpoint {
                object: PinnedObjectId(0),
                file_slot: file,
                offset: 0x1200,
            },
            0,
            watched.share(),
            crate::attach::image_query::CompleteEpochs {
                local: 0,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            0,
            vec![router],
        );
        receipt.attach_birth_for_test(
            1,
            JournalBirthCut::for_test(domain, 1, 1),
            RawQuantumIdentity::for_test(quantum),
        );
        receipt
    };
    let batch = PreparedSemanticBatch::new(
        domain,
        vec![
            PreparedAdmission::new((Some(caller), 1, Ok(upgrade_input))),
            PreparedAdmission::new((Some(caller), 2, Ok(joint_input))),
        ],
        vec![
            receipt(upgrade_image, upgrade_router, 3, 11),
            receipt(joint_image, joint_router, 5, 12),
        ],
        crate::discovery::caller_registry::instance_input::JointRegistrationWindow::scripted_empty(
        ),
        PreparedH3 {
            negatives: Vec::new(),
            staged_positions: Vec::new(),
            awaiting_floor: None,
            shed_floor: None,
            exhausted: false,
        },
    );
    assert_eq!(
        birth_reoffer_keys(&registry, &batch),
        vec![(upgrade_image, 3)],
        "the upgrade-eligible birth re-offers; the Joint duplicate stays final"
    );
}

/// D3: the entry-binding index keys every usable input by its
/// journal binding, keeps duplicate bindings as multi-entry
/// buckets in entry order (the old scan evaluated each), and
/// skips refused/missing inputs exactly as the scan did.
#[test]
fn batch_entry_binding_index_keeps_every_input() {
    use crate::discovery::caller_registry::instance_input::{
        AdmittedInstanceCall, ConversionRefusal, InstanceKey,
    };
    use crate::discovery::caller_registry::{CallerId, ModuleKey};
    use crate::discovery::instances::InstanceId;
    use crate::semantics_edge::SemanticCall;
    use p11scope_ebpf_common::ImageIdentity;

    let domain = NativeDomainId::mint();
    let caller = CallerId(7);
    let module = ModuleKey::Physical {
        dev_major: 1,
        dev_minor: 2,
        ino: 3,
        sha256: None,
    };
    let image_a = ImageIdentity {
        task_cookie: 101,
        exec_id: 1,
    };
    let image_b = ImageIdentity {
        task_cookie: 102,
        exec_id: 1,
    };
    let key_a = InstanceKey::scripted(domain, image_a, InstanceId::from_raw(1), module.clone());
    let key_b = InstanceKey::scripted(domain, image_b, InstanceId::from_raw(2), module);
    let input = |key: InstanceKey, ordinal: u64| {
        AdmittedInstanceCall::scripted(key, caller, ordinal, SemanticCall::default())
    };
    let batch = PreparedSemanticBatch::new(
        domain,
        vec![
            PreparedAdmission::new((Some(caller), 1, Ok(input(key_a.clone(), 1)))),
            // Duplicate binding, later entry: the bucket keeps
            // both in entry order.
            PreparedAdmission::new((Some(caller), 2, Ok(input(key_a.clone(), 2)))),
            PreparedAdmission::new((Some(caller), 3, Ok(input(key_b.clone(), 3)))),
            // Refused and missing inputs stay out of the index.
            PreparedAdmission::new((Some(caller), 4, Err(ConversionRefusal::Slot))),
            PreparedAdmission {
                caller: Some(caller),
                token: 5,
                input: None,
                claim: None,
            },
        ],
        Vec::new(),
        crate::discovery::caller_registry::instance_input::JointRegistrationWindow::scripted_empty(
        ),
        PreparedH3 {
            negatives: Vec::new(),
            staged_positions: Vec::new(),
            awaiting_floor: None,
            shed_floor: None,
            exhausted: false,
        },
    );
    let index = index_batch_entries(&batch);
    assert_eq!(index.len(), 2, "two bindings index; refused/missing skip");
    let bucket_a = index
        .get(&(domain, 101, 1, InstanceId::from_raw(1)))
        .expect("binding A indexes");
    assert_eq!(
        bucket_a.len(),
        2,
        "the duplicate binding keeps both entries"
    );
    let entry_input = |n: usize| {
        batch.entries[n]
            .input
            .as_ref()
            .expect("scripted input")
            .as_ref()
            .expect("usable input")
    };
    assert!(
        std::ptr::eq(bucket_a[0], entry_input(0)),
        "bucket order is entry order (first)"
    );
    assert!(
        std::ptr::eq(bucket_a[1], entry_input(1)),
        "bucket order is entry order (second)"
    );
    let bucket_b = index
        .get(&(domain, 102, 1, InstanceId::from_raw(2)))
        .expect("binding B indexes");
    assert_eq!(bucket_b.len(), 1, "the single binding holds one entry");
}
