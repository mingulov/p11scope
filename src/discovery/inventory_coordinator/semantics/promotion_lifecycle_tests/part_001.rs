use crate::discovery::caller_registry::{
    ImageAuthority, ModuleKey, OsProcessSource, RegistryLimits,
};
use crate::discovery::hooks::HookRegistry;
use crate::fixture_guard::DieWithParent as _;
use crate::inventory_promotion::lifecycle::SessionNativeCompletion;
use crate::inventory_promotion::{PromotionPair, PromotionRefusal};
use crate::inventory_semantics::AttestedSemanticLane;
use crate::inventory_semantics::SemanticBatch;
use p11scope_ebpf_common::ImageIdentity;
use std::collections::{BTreeMap, BTreeSet};

fn image() -> ImageIdentity {
    ImageIdentity {
        task_cookie: 41,
        exec_id: 42,
    }
}

fn pin() -> Arc<PidPin> {
    Arc::new(PidPin::open(std::process::id()).expect("the test process pins itself"))
}

fn domain() -> NativeDomainId {
    NativeDomainId::try_mint().expect("test domain mints")
}

fn module_key(ino: u64) -> ModuleKey {
    ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, ino), Some(format!("sha-{ino}")))
}

fn binding(caller: u32, dom: NativeDomainId) -> SemanticCallerBinding {
    SemanticCallerBinding::scripted(
        CallerId(caller),
        module_key(100 + caller as u64),
        dom,
        image(),
        pin(),
    )
}

fn coordinator() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .expect("test coordinator builds")
}

fn charged(coordinator: &InventoryCoordinator<OsProcessSource>) -> usize {
    coordinator
        .registry
        .semantic_resource_snapshot()
        .charged_bytes
}

#[test]
fn install_capacity_into_empty_set_moves_storage_and_lease() {
    let mut coordinator = coordinator();
    let before = charged(&coordinator);
    let capacity = coordinator
        .reserve_promotion_install()
        .expect("capacity reserves");
    let reserved = charged(&coordinator);
    assert!(
        reserved > before,
        "the reservation charges before install: {before} -> {reserved}"
    );
    coordinator.semantic_bindings.cursor = 5;
    coordinator
        .semantic_bindings
        .install_capacity(capacity)
        .expect("empty set installs");
    let set = &coordinator.semantic_bindings;
    assert_eq!(set.capacity_for_test(), 1);
    assert_eq!(set.index.capacity(), 3);
    // 7168, not MAX_INSTANCES: hashbrown bucket rounding, matching
    // the reservation-side assertion.
    assert_eq!(set.admission_images.capacity(), 7168);
    assert_eq!(set.cursor, 0, "install resets the fair-turn cursor");
    assert!(set.refresh_cursor.is_none());
    assert!(
        set.install_lease.is_some(),
        "the storage lease moves with the storage"
    );
    assert_eq!(
        charged(&coordinator),
        reserved,
        "install moves the charge, never duplicates or refunds it"
    );
}

#[test]
fn install_capacity_refuses_occupied_set_untouched() {
    let mut coordinator = coordinator();
    coordinator
        .semantic_bindings
        .insert_for_test(binding(7, domain()))
        .expect("scripted binding inserts");
    let before = charged(&coordinator);
    let capacity = coordinator
        .reserve_promotion_install()
        .expect("capacity reserves");
    let reserved = charged(&coordinator);
    let returned = coordinator
        .semantic_bindings
        .install_capacity(capacity)
        .expect_err("occupied set refuses");
    assert_eq!(coordinator.semantic_bindings.len(), 1);
    assert!(
        coordinator.semantic_bindings.get(CallerId(7)).is_some(),
        "refused install keeps the retained binding"
    );
    assert!(coordinator.semantic_bindings.install_lease.is_none());
    drop(returned);
    assert_eq!(
        charged(&coordinator),
        before,
        "the refused capacity refunds by drop: {reserved} -> {}",
        charged(&coordinator)
    );
}

#[test]
#[allow(clippy::result_large_err)] // The closure must return the real install result, large Err included.
fn install_capacity_charges_zero_allocations() {
    let mut coordinator = coordinator();
    let capacity = coordinator
        .reserve_promotion_install()
        .expect("capacity reserves");
    let (installed, allocs, bytes) = crate::test_alloc::count_allocs_during(|| {
        coordinator.semantic_bindings.install_capacity(capacity)
    });
    installed.expect("empty set installs");
    assert_eq!(
        (allocs, bytes),
        (0, 0),
        "install moves storage, never grows"
    );
}

#[test]
fn retire_domain_removes_only_the_retired_domain() {
    let mut set = SemanticBindingSet::new();
    let a = domain();
    let b = domain();
    set.insert_for_test(binding(1, a)).unwrap();
    set.insert_for_test(binding(2, a)).unwrap();
    set.insert_for_test(binding(3, b)).unwrap();
    set.admission_images.insert(
        CallerId(1),
        SemanticAdmissionHistory {
            domain: a,
            image: image(),
            incarnation: 1,
            generation: crate::inspect_system::MemberGeneration {
                start_time: None,
                exe: None,
            },
            pin: pin(),
            initial_scope_cut: false,
            pending_gap: None,
        },
    );
    set.admission_images.insert(
        CallerId(3),
        SemanticAdmissionHistory {
            domain: b,
            image: image(),
            incarnation: 1,
            generation: crate::inspect_system::MemberGeneration {
                start_time: None,
                exe: None,
            },
            pin: pin(),
            initial_scope_cut: false,
            pending_gap: None,
        },
    );
    let removed = set.retire_domain(a);
    assert_eq!(removed, vec![CallerId(1), CallerId(2)]);
    assert_eq!(set.len(), 1);
    assert!(set.get(CallerId(3)).is_some(), "B's binding survives");
    assert_eq!(set.index.get(&CallerId(3)), Some(&0), "index rebuilt");
    assert!(!set.admission_images.contains_key(&CallerId(1)));
    assert!(set.admission_images.contains_key(&CallerId(3)));
    assert!(set.retire_domain(a).is_empty(), "second retire is a no-op");
}

#[test]
fn retire_joint_domain_refuses_foreign_completion() {
    let mut coordinator = coordinator();
    let foreign = domain();
    let before = charged(&coordinator);
    let (completion, err) = coordinator
        .retire_joint_domain(SessionNativeCompletion::scripted(foreign))
        .expect_err("nothing live retires nothing");
    assert_eq!(err, JointRetireRefusal::NotLiveDomain);
    assert_eq!(completion.domain(), foreign);
    assert!(coordinator.semantic_finalizer.is_none());
    assert!(coordinator.joint_domain.refused_semantic_domains.is_empty());
    assert_eq!(charged(&coordinator), before);
}

#[test]
fn retire_joint_domain_refuses_pending_work() {
    let mut coordinator = coordinator();
    let a = domain();
    let mut finalizer = SessionFinalizerState::new(a);
    finalizer.pending_drop = Some((7, false));
    coordinator.semantic_finalizer = Some(finalizer);
    let (completion, err) = coordinator
        .retire_joint_domain(SessionNativeCompletion::scripted(a))
        .expect_err("pending work stays live");
    assert_eq!(err, JointRetireRefusal::PendingWork);
    assert_eq!(completion.domain(), a, "the refusal hands the proof back");
    let state = coordinator.semantic_finalizer.as_ref().expect("kept");
    assert_eq!(state.pending_drop, Some((7, false)));
    assert!(coordinator.joint_domain.refused_semantic_domains.is_empty());
}

#[test]
fn retire_joint_domain_carries_void_counters() {
    // Task 0: retiring the live domain replaces the joint owner, but
    // the diagnostic void counters are run-global (never reset): the
    // new owner shows the old owner's counts. The seed below uses the
    // carry itself, but the assertion compares against literals, so
    // a retire that dropped the counters reads zeros and fails.
    let mut coordinator = coordinator();
    let a = domain();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(a));
    let carried = crate::semantics_objects::journal::JointVoidCounts {
        break_dispose: 3,
        break_ingest: 5,
        void_audit: 7,
        void_resync: 11,
        seal_below_fence: 13,
        audit_fault_changed_chain: 17,
        audit_fault_changed_reread: 19,
        audit_h3_loss: 23,
        audit_discarded: 29,
        audit_malformed: 31,
        audit_counter_unprovable: 37,
        audit_fault_unreadable: 41,
        audit_resource_unavailable: 43,
        audit_fault_absorbed_chain: 53,
        audit_fault_absorbed_reread: 59,
        voids_ended_joint_feed: 47,
    };
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .carry_joint_void_counts(&carried);
    coordinator
        .retire_joint_domain(SessionNativeCompletion::scripted(a))
        .expect("quiescent A retires");
    let after = coordinator.joint_capture().adapter().joint_void_diagnosis();
    assert_eq!(
        (
            after.break_dispose,
            after.break_ingest,
            after.void_audit,
            after.void_resync,
            after.seal_below_fence
        ),
        (3, 5, 7, 11, 13),
        "retirement carries the Task 0 void counters to the new owner"
    );
    assert_eq!(
        (
            after.audit_fault_changed_chain,
            after.audit_fault_changed_reread,
            after.audit_h3_loss,
            after.audit_discarded,
            after.audit_malformed,
            after.audit_counter_unprovable,
            after.audit_fault_unreadable,
            after.audit_resource_unavailable,
            after.audit_fault_absorbed_chain,
            after.audit_fault_absorbed_reread,
            after.voids_ended_joint_feed,
        ),
        (17, 19, 23, 29, 31, 37, 41, 43, 53, 59, 47),
        "retirement carries the scope-round void counters to the new owner"
    );
}

#[test]
fn disclose_audit_void_gaps_drains_once_and_merges_chain_reread() {
    // Scope-round drain pin: the drain discloses one gap per void
    // above its baseline (the two FaultChanged site buckets merge
    // into the one fault_changed gap), and a second drain with no
    // new voids discloses nothing. Every bucket carries a
    // distinct count, so a copy-paste mutant in the reason match
    // (reading a sibling bucket) fails its own reason's count.
    let mut coordinator = coordinator();
    let carried = crate::semantics_objects::journal::JointVoidCounts {
        break_dispose: 0,
        break_ingest: 0,
        void_audit: 77,
        void_resync: 0,
        seal_below_fence: 0,
        audit_fault_changed_chain: 2,
        audit_fault_changed_reread: 3,
        audit_h3_loss: 5,
        audit_discarded: 7,
        audit_malformed: 11,
        audit_counter_unprovable: 13,
        audit_fault_unreadable: 17,
        audit_resource_unavailable: 19,
        audit_fault_absorbed_chain: 0,
        audit_fault_absorbed_reread: 0,
        voids_ended_joint_feed: 0,
    };
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .carry_joint_void_counts(&carried);
    coordinator.disclose_audit_void_gaps();
    let staged = coordinator.registry().staged_scope_gaps_for_test();
    for (reason, expected) in [
        ("joint_void_fault_changed_history_loss", 2 + 3),
        ("joint_void_h3_loss_history_loss", 5),
        ("joint_void_discarded_history_loss", 7),
        ("joint_void_malformed_history_loss", 11),
        ("joint_void_counter_unprovable_history_loss", 13),
        ("joint_void_fault_unreadable_history_loss", 17),
        ("joint_void_resource_unavailable_history_loss", 19),
    ] {
        assert_eq!(
            staged.iter().filter(|(_, staged)| staged == reason).count(),
            expected,
            "{reason} discloses exactly its bucket: {staged:?}"
        );
    }
    assert_eq!(
        staged.len(),
        2 + 3 + 5 + 7 + 11 + 13 + 17 + 19,
        "no more and no fewer gaps than the buckets hold: {staged:?}"
    );
    coordinator.disclose_audit_void_gaps();
    let restaged = coordinator.registry().staged_scope_gaps_for_test();
    assert_eq!(
        restaged.len(),
        staged.len(),
        "a second drain with no new voids discloses nothing"
    );
}

#[test]
fn disclose_audit_void_gaps_stays_quiet_when_unlinked() {
    // S1-only lanes re-sync without fencing voids (breaks and
    // re-syncs are linked-only), so no audit-void reason or
    // sub-cause may disclose Joint history-loss scope gaps on an
    // unlinked lane: with zero Joint feeds there is no Joint
    // history to lose, and the quiet privileged cells fail on any
    // `loss` reason.
    use crate::semantics_objects::journal::{AUDIT_VOID_GAPS, JointVoidCounts, JournalGap};

    let mut all_buckets = JointVoidCounts {
        void_audit: 77,
        ..Default::default()
    };
    for gap in AUDIT_VOID_GAPS {
        let cases: Vec<(&str, JointVoidCounts)> = match gap {
            JournalGap::FaultChanged => {
                all_buckets.audit_fault_changed_chain = 2;
                all_buckets.audit_fault_changed_reread = 3;
                vec![
                    (
                        "audit_fault_changed_chain",
                        JointVoidCounts {
                            void_audit: 2,
                            audit_fault_changed_chain: 2,
                            ..Default::default()
                        },
                    ),
                    (
                        "audit_fault_changed_reread",
                        JointVoidCounts {
                            void_audit: 3,
                            audit_fault_changed_reread: 3,
                            ..Default::default()
                        },
                    ),
                ]
            }
            JournalGap::H3Loss => {
                all_buckets.audit_h3_loss = 5;
                vec![(
                    "audit_h3_loss",
                    JointVoidCounts {
                        void_audit: 5,
                        audit_h3_loss: 5,
                        ..Default::default()
                    },
                )]
            }
            JournalGap::Discarded => {
                all_buckets.audit_discarded = 7;
                vec![(
                    "audit_discarded",
                    JointVoidCounts {
                        void_audit: 7,
                        audit_discarded: 7,
                        ..Default::default()
                    },
                )]
            }
            JournalGap::Malformed => {
                all_buckets.audit_malformed = 11;
                vec![(
                    "audit_malformed",
                    JointVoidCounts {
                        void_audit: 11,
                        audit_malformed: 11,
                        ..Default::default()
                    },
                )]
            }
            JournalGap::CounterUnprovable => {
                all_buckets.audit_counter_unprovable = 13;
                vec![(
                    "audit_counter_unprovable",
                    JointVoidCounts {
                        void_audit: 13,
                        audit_counter_unprovable: 13,
                        ..Default::default()
                    },
                )]
            }
            JournalGap::FaultUnreadable => {
                all_buckets.audit_fault_unreadable = 17;
                vec![(
                    "audit_fault_unreadable",
                    JointVoidCounts {
                        void_audit: 17,
                        audit_fault_unreadable: 17,
                        ..Default::default()
                    },
                )]
            }
            JournalGap::ResourceUnavailable => {
                all_buckets.audit_resource_unavailable = 19;
                vec![(
                    "audit_resource_unavailable",
                    JointVoidCounts {
                        void_audit: 19,
                        audit_resource_unavailable: 19,
                        ..Default::default()
                    },
                )]
            }
            other => unreachable!("unexpected AUDIT_VOID_GAPS variant: {other:?}"),
        };
        for (subcause, carried) in cases {
            let mut coordinator = coordinator();
            coordinator.note_journal_linked(false);
            coordinator
                .joint_capture_mut()
                .adapter_mut()
                .carry_joint_void_counts(&carried);
            coordinator.disclose_audit_void_gaps();
            let staged = coordinator.registry().staged_scope_gaps_for_test();
            assert!(
                staged.is_empty(),
                "an unlinked lane discloses no audit-void gaps for {gap:?} ({subcause}): {staged:?}"
            );
        }
    }

    let mut coordinator = coordinator();
    coordinator.note_journal_linked(false);
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .carry_joint_void_counts(&all_buckets);
    coordinator.disclose_audit_void_gaps();
    let staged = coordinator.registry().staged_scope_gaps_for_test();
    assert!(
        staged.is_empty(),
        "an unlinked lane discloses no audit-void gaps across all buckets combined: {staged:?}"
    );
}

#[test]
fn disclose_audit_void_gaps_swallows_unlinked_then_discloses_only_new_void_when_linked() {
    // Swallow-then-link contract: draining while unlinked advances
    // the disclosed baseline without emitting scope gaps, so when
    // the lane later becomes linked and one new void arrives, only
    // that new void is disclosed. An early-return mutant that skips
    // advancing the baseline while unlinked leaks the prior voids.
    use crate::semantics_objects::journal::JointVoidCounts;

    let mut coordinator = coordinator();
    coordinator.note_journal_linked(false);
    let mut carried = JointVoidCounts {
        void_audit: 8,
        audit_h3_loss: 5,
        audit_discarded: 3,
        ..Default::default()
    };
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .carry_joint_void_counts(&carried);
    coordinator.disclose_audit_void_gaps();
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .is_empty(),
        "unlinked drain must disclose no gaps"
    );

    coordinator.note_journal_linked(true);
    carried.void_audit += 1;
    carried.audit_h3_loss += 1;
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .carry_joint_void_counts(&carried);
    coordinator.disclose_audit_void_gaps();
    let staged = coordinator.registry().staged_scope_gaps_for_test();
    assert_eq!(
        staged.len(),
        1,
        "swallow-then-link must disclose only the single new void: {staged:?}"
    );
    assert_eq!(
        staged[0].1, "joint_void_h3_loss_history_loss",
        "the disclosed gap must be the new H3Loss void only: {staged:?}"
    );

    coordinator.disclose_audit_void_gaps();
    assert_eq!(
        coordinator.registry().staged_scope_gaps_for_test().len(),
        1,
        "a follow-up drain with no new voids discloses nothing"
    );
}

#[test]
fn retire_joint_domain_disposes_refused_drop_shadow_without_positives() {
    // Terminal loss stays disposable: a refused domain's drop
    // shadow retires instead of stranding, without restoring
    // positives. Fails pre-fix refusing PendingWork forever.
    let mut coordinator = coordinator();
    let a = domain();
    let mut finalizer = SessionFinalizerState::new(a);
    finalizer.pending_drop = Some((7, false));
    coordinator.semantic_finalizer = Some(finalizer);
    coordinator.joint_domain.refused_semantic_domains.insert(a);
    assert!(
        !coordinator.joint_domain_has_pending_work(a),
        "a refused shadow needs no lane"
    );
    coordinator
        .retire_joint_domain(SessionNativeCompletion::scripted(a))
        .expect("the refused shadow disposes");
    assert!(coordinator.semantic_finalizer.is_none());
    assert!(coordinator.joint_domain.refused_semantic_domains.contains(&a));
    coordinator.stage_semantic_batch(crate::inventory_semantics::SemanticBatch::scripted(
        a,
        Vec::new(),
        1,
    ));
    assert!(
        coordinator.semantic_finalizer.is_none(),
        "no positive authority returns"
    );
}

#[test]
fn retire_joint_domain_still_holds_staged_quantum_when_refused() {
    // Staged quanta still need their audited drop before disposal,
    // even for refused domains: only the terminal shadow is
    // disposable, never an unpublished batch.
    let mut coordinator = coordinator();
    let a = domain();
    let mut finalizer = SessionFinalizerState::new(a);
    finalizer.pending_semantic =
        Some(crate::inventory_semantics::SemanticBatch::scripted(a, Vec::new(), 1).into());
    coordinator.semantic_finalizer = Some(finalizer);
    coordinator.joint_domain.refused_semantic_domains.insert(a);
    assert!(
        coordinator.joint_domain_has_pending_work(a),
        "a staged quantum still needs its lane"
    );
    let (completion, err) = coordinator
        .retire_joint_domain(SessionNativeCompletion::scripted(a))
        .expect_err("an unpublished batch stays live");
    assert_eq!(err, JointRetireRefusal::PendingWork);
    assert_eq!(completion.domain(), a);
}

#[test]
fn retire_joint_domain_retires_namespace_and_replaces_owner() {
    let mut coordinator = coordinator();
    let a = domain();
    let b = domain();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(a));
    coordinator
        .semantic_bindings
        .insert_for_test(binding(1, a))
        .unwrap();
    coordinator
        .semantic_bindings
        .insert_for_test(binding(3, b))
        .unwrap();
    coordinator.semantic_tail.proven_images.insert((a, 9), 9);
    coordinator.semantic_tail.proven_images.insert((b, 9), 9);
    coordinator.semantic_tail.tail_uncertain.insert(CallerId(1));
    coordinator.semantic_tail.complete_scanned.insert(CallerId(1));
    let clean = charged(&coordinator);
    coordinator
        .joint_capture
        .ledger_mut()
        .charge_h8open(0, 100)
        .expect("old ledger charges");
    let dirty = charged(&coordinator);
    assert!(
        dirty > clean,
        "the old ledger holds charges: {clean} -> {dirty}"
    );
    coordinator
        .retire_joint_domain(SessionNativeCompletion::scripted(a))
        .expect("quiescent A retires");
    assert!(coordinator.semantic_finalizer.is_none());
    assert!(coordinator.joint_domain.refused_semantic_domains.contains(&a));
    assert!(coordinator.semantic_bindings.get(CallerId(1)).is_none());
    assert!(coordinator.semantic_bindings.get(CallerId(3)).is_some());
    assert!(!coordinator.semantic_tail.proven_images.contains_key(&(a, 9)));
    assert!(coordinator.semantic_tail.proven_images.contains_key(&(b, 9)));
    assert!(!coordinator.semantic_tail.tail_uncertain.contains(&CallerId(1)));
    assert!(!coordinator.semantic_tail.complete_scanned.contains(&CallerId(1)));
    assert_eq!(
        charged(&coordinator),
        clean,
        "the replaced owner's exact charges refund, nothing else moves"
    );
    // A stays refused; B stages into the fresh namespace.
    coordinator.stage_semantic_batch(SemanticBatch::scripted(a, Vec::new(), 1));
    assert!(
        coordinator
            .semantic_finalizer
            .as_ref()
            .is_none_or(|state| state.pending_semantic.is_none()),
        "A never stages again"
    );
    coordinator.stage_semantic_batch(SemanticBatch::scripted(b, Vec::new(), 2));
    assert!(
        coordinator
            .semantic_finalizer
            .as_ref()
            .is_some_and(|state| state.domain == b && state.pending_semantic.is_some()),
        "B stages into a fresh namespace"
    );
}

/// One scripted slot forms a shell lane: no Session, maps or
/// cursor, and no joint frame until the test seam sets one.
fn shell_lane() -> AttestedSemanticLane {
    use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
    use crate::plan::{AttachPlan, Slot};
    use p11scope_ebpf_common::SlotSemantics;
    let slot = Slot {
        index: 0,
        descriptor_index: 0,
        object: PinnedObjectId(7),
        object_path: "joint-retire-test".into(),
        file_offset: 0x1000,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: SlotSemantics::COUNT_ONLY,
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: Vec::new(),
    };
    let plan = AttachPlan::from_slots(vec![slot]);
    let subset = AttestedSubset::scripted(plan, PinnedObjects::empty(), BTreeMap::new());
    AttestedSemanticLane::start(
        subset,
        &Scope::Pid(std::process::id()),
        BackendSelection::Auto,
    )
    .expect("one scripted slot forms a shell lane")
}

#[test]
fn retire_joint_domain_with_lane_refuses_h3_pending_and_returns_completion() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    let mut coordinator = coordinator();
    let a = domain();
    let lane = shell_lane();
    assert!(!lane.has_joint_frame(), "a shell lane starts frameless");
    let mut finalizer = SessionFinalizerState::new(a);
    finalizer.h3_pending = Some(H3DispositionEvidence::genesis());
    coordinator.semantic_finalizer = Some(finalizer);
    assert!(
        !coordinator.joint_domain_has_pending_work(a),
        "h3 evidence does not hold the shared wind-down gate"
    );
    let (completion, err) = coordinator
        .retire_joint_domain_with_lane(&lane, SessionNativeCompletion::scripted(a))
        .expect_err("h3 evidence stays live");
    assert_eq!(err, JointRetireRefusal::PendingWork);
    assert_eq!(completion.domain(), a, "the refusal hands the proof back");
    assert!(
        coordinator
            .semantic_finalizer
            .as_ref()
            .is_some_and(|state| state.h3_pending.is_some()),
        "the evidence stays staged"
    );
    assert!(coordinator.joint_domain.refused_semantic_domains.is_empty());
    // Drain the evidence; the retained proof retires on retry.
    coordinator
        .semantic_finalizer
        .as_mut()
        .expect("kept")
        .h3_pending = None;
    coordinator
        .retire_joint_domain_with_lane(&lane, completion)
        .expect("drained evidence retires");
    assert!(coordinator.semantic_finalizer.is_none());
    assert!(coordinator.joint_domain.refused_semantic_domains.contains(&a));
}

#[test]
fn retire_joint_domain_with_lane_refuses_staged_h9() {
    let mut coordinator = coordinator();
    let a = domain();
    let lane = shell_lane();
    assert!(!lane.has_joint_frame(), "a shell lane starts frameless");
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(a));
    coordinator
        .joint_capture
        .ledger_mut()
        .charge(7, 64)
        .expect("one h9 entry stages");
    assert_eq!(coordinator.joint_capture.ledger().staged(), 1);
    assert!(
        coordinator.joint_domain_has_pending_work(a),
        "a staged h9 entry needs its lane"
    );
    let (completion, err) = coordinator
        .retire_joint_domain_with_lane(&lane, SessionNativeCompletion::scripted(a))
        .expect_err("staged h9 stays live");
    assert_eq!(err, JointRetireRefusal::PendingWork);
    assert_eq!(completion.domain(), a, "the refusal hands the proof back");
    assert_eq!(
        coordinator.joint_capture.ledger().staged(),
        1,
        "the staged entry survives the refusal"
    );
    assert!(coordinator.semantic_finalizer.is_some(), "namespace kept");
    assert!(coordinator.joint_domain.refused_semantic_domains.is_empty());
    // Drain the ledger; the retained proof retires on retry.
    coordinator.joint_capture.ledger_mut().release(7, 64);
    assert_eq!(coordinator.joint_capture.ledger().staged(), 0);
    coordinator
        .retire_joint_domain_with_lane(&lane, completion)
        .expect("a drained ledger retires");
    assert!(coordinator.semantic_finalizer.is_none());
    assert!(coordinator.joint_domain.refused_semantic_domains.contains(&a));
}

#[test]
fn retire_joint_domain_with_lane_refuses_retained_joint_frame() {
    let mut coordinator = coordinator();
    let a = domain();
    let mut lane = shell_lane();
    lane.set_test_joint_frame(true);
    assert!(lane.has_joint_frame(), "the seam retains a frame");
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(a));
    assert!(
        !coordinator.joint_domain_has_pending_work(a),
        "the frame lives on the lane, not the coordinator"
    );
    let (completion, err) = coordinator
        .retire_joint_domain_with_lane(&lane, SessionNativeCompletion::scripted(a))
        .expect_err("a retained frame stays live");
    assert_eq!(err, JointRetireRefusal::PendingWork);
    assert_eq!(completion.domain(), a, "the refusal hands the proof back");
    assert!(coordinator.semantic_finalizer.is_some(), "namespace kept");
    assert!(coordinator.joint_domain.refused_semantic_domains.is_empty());
    // Drop the frame; the retained proof retires on retry.
    lane.set_test_joint_frame(false);
    coordinator
        .retire_joint_domain_with_lane(&lane, completion)
        .expect("a frameless lane retires");
    assert!(coordinator.semantic_finalizer.is_none());
    assert!(coordinator.joint_domain.refused_semantic_domains.contains(&a));
}

#[test]
fn retire_joint_domain_with_lane_retires_when_drained() {
    let mut coordinator = coordinator();
    let a = domain();
    let lane = shell_lane();
    assert!(!lane.has_joint_frame(), "a shell lane starts frameless");
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(a));
    assert_eq!(coordinator.joint_capture.ledger().staged(), 0);
    assert!(!coordinator.joint_domain_has_pending_work(a));
    coordinator
        .retire_joint_domain_with_lane(&lane, SessionNativeCompletion::scripted(a))
        .expect("a drained domain retires");
    assert!(coordinator.semantic_finalizer.is_none());
    assert!(coordinator.joint_domain.refused_semantic_domains.contains(&a));
}

/// Admit the test process itself through the real adapter path
/// (/proc reads, no fixtures): reconcile, apply, then resolve.
fn admit_self(coordinator: &mut InventoryCoordinator<OsProcessSource>) -> CallerId {
    let pid = std::process::id();
    let observed = BTreeSet::from([pid]);
    let events =
        coordinator
            .adapter_mut()
            .reconcile(&observed, &mut |_| ImageAuthority::ScanPinned, 100);
    coordinator.apply_reconcile_events(&events, 100);
    coordinator
        .adapter()
        .live_id(pid)
        .expect("the live test process admits")
}

/// Install one admitted caller's semantic state the way a healthy
/// H0 admission leaves it: a binding through the production
/// insert (real budget enforcement) plus its accepted-scan
/// history, each holding the given pidfd custody.
fn install_admitted(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    caller: CallerId,
    domain: NativeDomainId,
    cookie: u64,
    module_ino: u64,
    binding_pin: Arc<PidPin>,
    history_pin: Arc<PidPin>,
) {
    let image = ImageIdentity {
        task_cookie: cookie,
        exec_id: 1,
    };
    coordinator
        .semantic_bindings
        .insert(SemanticCallerBinding::scripted(
            caller,
            module_key(module_ino),
            domain,
            image,
            binding_pin,
        ))
        .expect("each cycle's binding fits the recycled budget");
    coordinator.semantic_bindings.admission_images.insert(
        caller,
        SemanticAdmissionHistory {
            domain,
            image,
            incarnation: 1,
            generation: crate::inspect_system::MemberGeneration {
                start_time: None,
                exe: None,
            },
            pin: history_pin,
            initial_scope_cut: false,
            pending_gap: None,
        },
    );
}

/// Retire one caller through exec transition and fold it through
/// the real publication fold. Returns the fold receipt's retired
/// count.
fn retire_and_fold(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    caller: CallerId,
    now_ns: u64,
) -> u64 {
    coordinator
        .adapter_mut()
        .exec_transition_scoped(caller, now_ns);
    coordinator.note_rendered_callers(&[caller]);
    coordinator.retire_rendered_callers(now_ns, None).retired
}
