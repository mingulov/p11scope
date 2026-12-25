#[test]
fn joint_prior_sealed_fixture_keeps_nonempty_original_two_domain_effects() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let before = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .project();
    let receipts = fixture.receipts();
    fixture.scene.drain.source_mut().push_record(vec![1, 2, 3]);
    let raw = fixture.scene.prepare(0);
    let ingested = raw
        .ingest(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("original malformed collection: {reason:?}"));
    assert!(claim_and_finish(&mut fixture.scene, &ingested).is_empty());
    let before_audit = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .project();
    for object in &before.objects {
        assert_eq!(
            before_audit.object(object.id).unwrap().lifetime,
            Lifetime::Live
        );
    }
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        (1, true)
    );
    let frame = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    let failure = frame
        .failure_for_test()
        .expect("actual original broad loss");
    assert_eq!(
        failure.gap,
        crate::semantics_objects::journal::JournalGap::Malformed
    );
    assert!(
        receipts
            .iter()
            .all(|receipt| failure.affects_domain(receipt.domain()))
    );
    for object in &before.objects {
        assert!(
            failure.effects.effects.iter().any(|effect| matches!(
                effect,
                ObjectEffect::Retired { object: affected, reason: ObjectGap::OutcomeLost }
                    if *affected == object.id
            )),
            "audit Voided must retain each original OutcomeLost retirement: {:?}",
            failure.effects
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .model()
                .project()
                .object(object.id)
                .unwrap()
                .lifetime,
            Lifetime::Retired(ObjectGap::OutcomeLost)
        );
    }
    assert!(!failure.effects.effects.is_empty());
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        (2, false)
    );
    let original_effects = failure.effects.clone();
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    let cut = fixture.scene.drain.consumption_cut().unwrap();
    let reserve = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_storage_reserver();
    let next = RawJointQuantum::collect_bounded_with_adapter(
        &mut fixture.scene.drain,
        &publish_object_descriptors(),
        64,
        None,
        &BirthFault,
        &fixture.scene.producers,
        |bytes| reserve.reserve(bytes),
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut(),
    );
    assert!(matches!(
        next,
        Err(RawQuantumRefusal::Cut(
            crate::semantics_objects::journal::BirthCutRefusal::Gap
        ))
    ));
    assert!(
        fixture
            .scene
            .drain
            .consumption_cut()
            .unwrap()
            .same_boundary(&cut)
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .consumed_frontier()
            == frame.frontier()
    );
    assert_eq!(failure.effects, original_effects);
    assert!(
        receipts
            .iter()
            .all(|receipt| failure.affects_domain(receipt.domain()))
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below(),
        0
    );
}

use crate::attach::{BirthObservationRefusal, BirthRowError, BirthRowReader};
use crate::discovery::caller_registry::instance_input::{JointFeedTarget, RegistryInstanceId};
use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
use crate::semantics_objects::journal::SessionBirthEvidence;
use crate::semantics_objects::journal::joint_audit::{
    IngestedJointQuantum, JointBirthEvidenceSource, QuantumSealProgress,
};
use std::cell::Cell;

/// Reads the genuine retained native row through the same verifier. Refusal
/// substitutes only the row I/O leaf, never a birth value or target counter.
struct NativeFrameBirths<'a> {
    h0: &'a SharedH0,
    attached: &'a crate::attach::AttachedSemanticSet,
    retained: &'a mut [(CallerId, RetainedBirthWitness, NativeBirthRows)],
    seen: Vec<(
        RegistryInstanceId,
        CallerId,
        ImageIdentity,
        crate::semantics_objects::ObjectDomain,
    )>,
    unreadable: bool,
}

struct UnreadableRows<'a>(&'a mut NativeBirthRows);
impl BirthRowReader for UnreadableRows<'_> {
    fn read_marker_row(&mut self) -> Result<p11scope_ebpf_common::InstanceRecord, BirthRowError> {
        Err(BirthRowError::Unreadable)
    }
    fn read_admission_control(
        &mut self,
    ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, BirthRowError> {
        self.0.read_admission_control()
    }
}

impl JointBirthEvidenceSource for NativeFrameBirths<'_> {
    fn take_for(
        &mut self,
        target: &JointFeedTarget,
        binding: &SemanticCallerBinding,
        _cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<SessionBirthEvidence, BirthObservationRefusal> {
        assert_eq!(target.caller(), binding.caller());
        let (_, witness, rows) = self
            .retained
            .iter_mut()
            .find(|(caller, witness, _)| {
                *caller == binding.caller()
                    && witness.receipt().domain() == target.bootstrap().domain()
            })
            .expect("the selected typed target names its own original binding/witness");
        self.seen.push((
            target.id(),
            binding.caller(),
            binding.image(),
            target.bootstrap().domain(),
        ));
        let mut h0 = self.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *h0;
        if self.unreadable {
            witness.fresh_evidence_with(
                io,
                &mut UnreadableRows(rows),
                capture,
                self.attached,
                binding,
            )
        } else {
            witness.fresh_evidence_with(io, rows, capture, self.attached, binding)
        }
    }
    fn read_pass_over(&self) -> bool {
        self.h0.0.borrow().capture.read_pass_over()
    }
}

struct RefuseOneBirth<'a> {
    inner: NativeFrameBirths<'a>,
    refused: Option<CallerId>,
}
impl JointBirthEvidenceSource for RefuseOneBirth<'_> {
    fn take_for(
        &mut self,
        target: &JointFeedTarget,
        binding: &SemanticCallerBinding,
        cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<SessionBirthEvidence, BirthObservationRefusal> {
        self.inner.unreadable = self.refused == Some(target.caller());
        self.inner.take_for(target, binding, cut)
    }
    fn read_pass_over(&self) -> bool {
        self.inner.read_pass_over()
    }
}

/// Fail every birth-evidence take with a scripted final refusal:
/// the capture-ended sibling twin's stand-in (no stop needed; the
/// refusal alone must route the fallback).
struct FailTakesAlways {
    refusal: BirthObservationRefusal,
}
impl JointBirthEvidenceSource for FailTakesAlways {
    fn take_for(
        &mut self,
        _target: &JointFeedTarget,
        _binding: &SemanticCallerBinding,
        _cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<SessionBirthEvidence, BirthObservationRefusal> {
        Err(self.refusal)
    }
    fn read_pass_over(&self) -> bool {
        false
    }
}

/// Every take of the first target asked for runs out of time; the others
/// are served.
struct CutTakesOf<'a> {
    inner: NativeFrameBirths<'a>,
    slow: Option<crate::discovery::caller_registry::instance_input::RegistryInstanceId>,
    cuts: usize,
}
impl JointBirthEvidenceSource for CutTakesOf<'_> {
    fn take_for(
        &mut self,
        target: &JointFeedTarget,
        binding: &SemanticCallerBinding,
        cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<SessionBirthEvidence, BirthObservationRefusal> {
        if *self.slow.get_or_insert(target.id()) == target.id() {
            self.cuts += 1;
            return Err(BirthObservationRefusal::TakeDeadline);
        }
        self.inner.take_for(target, binding, cut)
    }
    fn read_pass_over(&self) -> bool {
        self.inner.read_pass_over()
    }
}

/// Fail one birth-evidence take with partition contention, then
/// serve native takes: the transient-take twin's stand-in.
struct FailTakeOnce<'a> {
    inner: NativeFrameBirths<'a>,
    fail: bool,
}
impl JointBirthEvidenceSource for FailTakeOnce<'_> {
    fn take_for(
        &mut self,
        target: &JointFeedTarget,
        binding: &SemanticCallerBinding,
        cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<SessionBirthEvidence, BirthObservationRefusal> {
        if self.fail {
            self.fail = false;
            return Err(BirthObservationRefusal::CurrentPartition);
        }
        self.inner.take_for(target, binding, cut)
    }
    fn read_pass_over(&self) -> bool {
        self.inner.read_pass_over()
    }
}

/// Only the native leaf is substituted. Capture, stash, witnesses and frame
/// remain the originals from the real collection/admission path above.
struct HeldCommitNative<'a> {
    io: &'a mut HeldIo,
    rows: Vec<(
        crate::semantics_objects::ObjectDomain,
        &'a mut NativeBirthRows,
    )>,
    reads: &'a Cell<(usize, usize)>,
}

impl crate::inventory_semantics::JointNativeIo for HeldCommitNative<'_> {
    fn recheck_birth(
        &mut self,
        witness: &RetainedBirthWitness,
        capture: &SemanticCapture,
        attached: &crate::attach::AttachedSemanticSet,
        binding: &SemanticCallerBinding,
        _cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<SessionBirthEvidence, BirthObservationRefusal> {
        let (births, faults) = self.reads.get();
        self.reads.set((births + 1, faults));
        let (_, rows) = self
            .rows
            .iter_mut()
            .find(|(domain, _)| *domain == witness.receipt().domain())
            .ok_or(BirthObservationRefusal::BindingMismatch)?;
        witness.fresh_evidence_with(self.io, *rows, capture, attached, binding)
    }

    fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
        use crate::semantics_objects::journal::FaultReadError;
        use std::sync::atomic::Ordering;
        let (births, faults) = self.reads.get();
        self.reads.set((births, faults + 1));
        let epoch = self.io.script.fault_cell.load(Ordering::SeqCst);
        if epoch > u64::from(u32::MAX) {
            Err(FaultReadError::Saturated)
        } else {
            Ok(epoch)
        }
    }
}

fn with_held_commit_io<R>(
    h0: &SharedH0,
    attached: &crate::attach::AttachedSemanticSet,
    retained: &mut [(CallerId, RetainedBirthWitness, NativeBirthRows)],
    reads: &Cell<(usize, usize)>,
    hold_native_read: bool,
    inspect: impl for<'io> FnOnce(crate::inventory_semantics::JointCommitIo<'io>) -> R,
) -> Result<R, SemanticRefusal> {
    let mut owned =
        h0.0.try_borrow_mut()
            .map_err(|_| SemanticRefusal::Unavailable)?;
    // One whole-owner borrow is split once, before either native reader is
    // constructed. No callback tries to borrow the SharedH0 again.
    let HeldH0 {
        capture,
        io,
        stash,
        collected_producers,
        ..
    } = &mut *owned;
    let producers = collected_producers
        .as_ref()
        .ok_or(SemanticRefusal::Unavailable)?;
    let (mut witnesses, rows): (Vec<_>, Vec<_>) = retained
        .iter_mut()
        .map(|(_, witness, rows)| (&*witness, (witness.receipt().domain(), rows)))
        .unzip();
    witnesses.sort_unstable_by_key(|witness| witness.receipt().domain());
    let mut native = HeldCommitNative { io, rows, reads };
    let native = RefCell::new(&mut native);
    // This holds the exact native cell, not the Capture/stash. Its only use
    // is the direct read-preflight refusal twin below.
    let hold = hold_native_read.then(|| native.borrow_mut());
    let result = crate::inventory_semantics::with_joint_commit_io_for_test(
        capture, stash, producers, attached, &witnesses, &native, inspect,
    );
    drop(hold);
    result
}

#[test]
fn joint_commit_io_shares_capture_and_fresh_native_reads() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use std::sync::atomic::Ordering;
    for move_fault in [false, true] {
        let (mut fixture, original) = CanonicalFanoutScene::first_publication_with_functions(
            1,
            &["C_CreateObject", "C_SignInit"],
            PublicationReceipts::All,
        );
        let identity = original.identity();
        let old_revision = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision();
        let h0 = fixture.scene.real.h0.clone();
        let fault_cell = h0.0.borrow().io.script.fault_cell.clone();
        let reads = Cell::new((0, 0));
        let mut frame = Some(original);
        let mut fault_moved = false;
        let mut published = false;
        for _ in 0..256 {
            let mut remaining = 1;
            let CanonicalFanoutScene {
                scene,
                attached,
                births,
                ..
            } = &mut fixture;
            let progress = with_held_commit_io(&h0, attached, births, &reads, false, |io| {
                scene.real.scene.coordinator.commit_joint_batch_with_io(
                    io,
                    &scene.producers,
                    &mut frame,
                    &mut remaining,
                    crate::clock::now(),
                )
            })
            .expect("one disjoint borrow of the original H0 owner")
            .expect("the real publication uses the same scoped readers");
            if let JointCommitProgress::Published(receipt) = progress {
                assert!(frame.is_none());
                assert_eq!(receipt.registry_published, old_revision + 1);
                published = true;
                break;
            }
            fixture.assert_publication_hidden(old_revision);
            assert!(frame.as_ref().unwrap().identity() == identity);
            if move_fault && !fault_moved && fixture.feeds().iter().any(|feed| feed.reduced == 1) {
                assert!(
                    fixture
                        .scene
                        .real
                        .scene
                        .coordinator
                        .joint_capture()
                        .model()
                        .project()
                        .objects
                        .iter()
                        .any(|object| object.lifetime == Lifetime::Live)
                );
                // The next scope must reread the native cell, rather than
                // reuse the initial audit's clean scalar.
                fault_cell.store(1, Ordering::SeqCst);
                fault_moved = true;
            }
        }
        assert!(published, "bounded same-frame service must finish");
        assert!(reads.get().0 != 0 && reads.get().1 != 0);
        if move_fault {
            assert!(fault_moved);
            // The re-read observes the move and absorbs it: feeds stay
            // Joint with reduced work, objects stay live, no void.
            let diagnosis = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .joint_void_diagnosis();
            assert_eq!(
                (
                    diagnosis.audit_fault_absorbed_chain,
                    diagnosis.audit_fault_absorbed_reread,
                    diagnosis.void_audit
                ),
                (0, 1, 0),
                "the re-read absorbs the moved cell as reread"
            );
            assert!(fixture.feeds().iter().all(|feed| {
                feed.reduced == 1 && feed.staged == 0 && !feed.degraded && !feed.fallback
            }));
            assert!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .model()
                    .project()
                    .objects
                    .iter()
                    .all(|object| object.lifetime == Lifetime::Live)
            );
        } else {
            assert!(fixture.feeds().iter().all(|feed| {
                feed.reduced == 1 && feed.staged == 0 && !feed.degraded && !feed.fallback
            }));
        }
        fixture.scene.assert_claims(&[]);
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger()
                .roles_for_test()[..4],
            [0, 0, 0, 0]
        );
    }
}

/// Absorb dedupe twin: one moved cell counts exactly one absorb no
/// matter how many budgeted commit iterations re-observe it — at
/// budget 1, 2 and unlimited alike. Retried seals absorb silently;
/// the count must not depend on the metering budget.
#[test]
fn joint_commit_io_absorb_counts_distinct_move_once_per_budget() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use std::sync::atomic::Ordering;
    for budget in [1usize, 2, usize::MAX] {
        let (mut fixture, original) = CanonicalFanoutScene::first_publication_with_functions(
            1,
            &["C_CreateObject", "C_SignInit"],
            PublicationReceipts::All,
        );
        let h0 = fixture.scene.real.h0.clone();
        let fault_cell = h0.0.borrow().io.script.fault_cell.clone();
        let reads = Cell::new((0, 0));
        let mut frame = Some(original);
        // Move before the first seal: the frame-pinned audit predates it,
        // so every iteration's seal re-observes the same move.
        fault_cell.store(1, Ordering::SeqCst);
        let mut published = false;
        for _ in 0..256 {
            let mut remaining = budget;
            let CanonicalFanoutScene {
                scene,
                attached,
                births,
                ..
            } = &mut fixture;
            let progress = with_held_commit_io(&h0, attached, births, &reads, false, |io| {
                scene.real.scene.coordinator.commit_joint_batch_with_io(
                    io,
                    &scene.producers,
                    &mut frame,
                    &mut remaining,
                    crate::clock::now(),
                )
            })
            .expect("one disjoint borrow of the original H0 owner")
            .expect("the real publication uses the same scoped readers");
            if let JointCommitProgress::Published(_) = progress {
                published = true;
                break;
            }
        }
        assert!(published, "budget {budget}: bounded commit must finish");
        let diagnosis = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .joint_void_diagnosis();
        assert_eq!(
            (
                diagnosis.audit_fault_absorbed_chain,
                diagnosis.audit_fault_absorbed_reread,
                diagnosis.void_audit
            ),
            (0, 1, 0),
            "budget {budget}: one move counts one reread absorb, no void"
        );
    }
}

#[test]
fn joint_commit_io_foreign_and_busy_reads_preserve_originals() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::semantics_objects::journal::FaultReadError;
    let snapshot = |fixture: &CanonicalFanoutScene| {
        let coordinator = &fixture.scene.real.scene.coordinator;
        (
            coordinator.registry().published_revision(),
            fixture.feeds(),
            coordinator.joint_capture().ledger().roles_for_test(),
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
        )
    };
    let (mut fixture, original) = CanonicalFanoutScene::first_publication_with_functions(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
    );
    let identity = original.identity();
    let h0 = fixture.scene.real.h0.clone();
    let reads = Cell::new((0, 0));
    let mut frame = Some(original);
    let before = snapshot(&fixture);
    let foreign = crate::attach::SessionDrainProducers::test_pair(
        fixture.scene.producers.native_domain(),
        EventsDomain::test_standin(fixture.scene.producers.events_id()),
    );
    let mut remaining = 1;
    let CanonicalFanoutScene {
        scene,
        attached,
        births,
        ..
    } = &mut fixture;
    assert!(
        with_held_commit_io(&h0, attached, births, &reads, false, |io| {
            scene.real.scene.coordinator.commit_joint_batch_with_io(
                io,
                &foreign,
                &mut frame,
                &mut remaining,
                crate::clock::now(),
            )
        })
        .unwrap()
        .is_err()
    );
    assert_eq!(
        reads.get(),
        (0, 0),
        "foreign allocation refuses before native I/O"
    );
    assert_eq!(remaining, 1);
    assert!(frame.as_ref().unwrap().identity() == identity);
    assert_eq!(snapshot(&fixture), before);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        0
    );
    // Apply the actual originals with no delivery allowance, so typed target
    // selection is available for the direct read-preflight controls.
    let mut zero = 0;
    let CanonicalFanoutScene {
        scene,
        attached,
        births,
        ..
    } = &mut fixture;
    assert!(matches!(
        with_held_commit_io(&h0, attached, births, &reads, false, |io| {
            scene.real.scene.coordinator.commit_joint_batch_with_io(
                io,
                &scene.producers,
                &mut frame,
                &mut zero,
                crate::clock::now(),
            )
        })
        .unwrap()
        .unwrap(),
        JointCommitProgress::Pending
    ));
    let targets = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_feed_targets()
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 2);
    let before = snapshot(&fixture);
    for busy in [true, false] {
        let CanonicalFanoutScene {
            scene,
            attached,
            births,
            ..
        } = &mut fixture;
        with_held_commit_io(&h0, attached, births, &reads, busy, |mut io| {
            let (births, fault) = io.native_checks();
            let bindings = scene.real.scene.coordinator.semantic_bindings();
            let own = bindings.get(targets[0].caller()).unwrap();
            let other = bindings.get(targets[1].caller()).unwrap();
            assert!(matches!(
                births.take_for(
                    &targets[0],
                    other,
                    crate::semantics_objects::journal::SealCut::scripted(0, 0)
                ),
                Err(BirthObservationRefusal::BindingMismatch)
            ));
            assert_eq!(
                reads.get(),
                (0, 0),
                "foreign binding never reaches native I/O"
            );
            if busy {
                assert_eq!(fault.fault_epoch(), Err(FaultReadError::Unreadable));
                // Borrow contention names itself; the refusal still
                // precedes either native read and still retries.
                assert!(matches!(
                    births.take_for(
                        &targets[0],
                        own,
                        crate::semantics_objects::journal::SealCut::scripted(0, 0)
                    ),
                    Err(BirthObservationRefusal::SessionBorrowed)
                ));
                assert_eq!(
                    reads.get(),
                    (0, 0),
                    "busy cell refuses before either native read"
                );
            } else {
                assert_eq!(fault.fault_epoch(), Ok(0));
                assert!(
                    births
                        .take_for(
                            &targets[0],
                            own,
                            crate::semantics_objects::journal::SealCut::scripted(0, 0)
                        )
                        .is_ok()
                );
            }
        })
        .unwrap();
        assert_eq!(snapshot(&fixture), before);
        assert!(frame.as_ref().unwrap().identity() == identity);
    }
    assert_eq!(reads.get(), (1, 1));
}

#[test]
fn joint_commit_io_pending_continuation_keeps_original_stash() {
    let PendingH3Scene {
        mut fixture,
        mut frame,
        child_c: _child_c,
        ..
    } = pending_h3_from_stash(false, &BirthFault);
    let coordinator = &fixture.scene.real.scene.coordinator;
    let before = (
        fixture.feeds(),
        coordinator.joint_capture().ledger().roles_for_test(),
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test(),
        coordinator
            .joint_capture()
            .adapter()
            .retained_starts_for_test(),
    );
    assert_eq!(before.1[..4], [0, 3, 0, 1]);
    let h0 = fixture.scene.real.h0.clone();
    assert_eq!(h0.0.borrow().stash.min_outcome_position(), Some(4));
    let reads = Cell::new((0, 0));
    let CanonicalFanoutScene {
        scene,
        attached,
        births,
        ..
    } = &mut fixture;
    with_held_commit_io(&h0, attached, births, &reads, false, |io| {
        let mut ports = scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        assert_eq!(
            frame.defer_pending_h3_with_view(&mut ports, io.continuation()),
            Ok(QuantumSealProgress::AwaitFutureInput)
        );
        frame
            .finish_pending_h3_with_view(&mut ports, io.continuation())
            .unwrap_or_else(|(_, reason)| {
                panic!("same producer-owned stash remains available: {reason:?}")
            });
    })
    .unwrap();
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(
        (
            fixture.feeds(),
            coordinator.joint_capture().ledger().roles_for_test(),
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            coordinator
                .joint_capture()
                .adapter()
                .retained_starts_for_test(),
        ),
        before
    );
    assert_eq!(h0.0.borrow().stash.min_outcome_position(), Some(4));
    assert_eq!(coordinator.reference_h3_acknowledged_below(), 0);
    assert_eq!(
        reads.get(),
        (0, 0),
        "pending custody neither seals nor invents a native recheck"
    );
}

#[derive(Debug, PartialEq, Eq)]
struct FeedState {
    id: RegistryInstanceId,
    caller: CallerId,
    reduced: u64,
    staged: usize,
    disposed: u64,
    degraded: bool,
    fallback: bool,
}

struct FrameFault {
    epoch: Cell<u64>,
    reads: Cell<usize>,
}
impl FrameFault {
    fn clean() -> Self {
        Self {
            epoch: Cell::new(0),
            reads: Cell::new(0),
        }
    }
}
impl crate::semantics_objects::journal::FaultEpoch for FrameFault {
    fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
        self.reads.set(self.reads.get() + 1);
        Ok(self.epoch.get())
    }
}
