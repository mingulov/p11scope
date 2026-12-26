
impl<I: crate::inventory_semantics::LaneTestIo> crate::inventory_semantics::LaneTestIo
    for PublishStashLossStub<I>
{
    fn length_stash_insert_loss(&mut self) -> Option<u64> {
        self.stash_insert_loss.pop_front()
    }

    fn length_stash_mismatch_loss(&mut self) -> Option<u64> {
        self.stash_mismatch_loss.pop_front()
    }

    fn coverage_failure_cause(&self) -> Option<crate::semantic_capture::CoverageFailureCause> {
        self.inner.coverage_failure_cause()
    }

    fn stash_pending_floor(&self) -> Option<u64> {
        self.inner.stash_pending_floor()
    }

    fn inspect_pending_h3(
        &self,
        inspect: &mut dyn FnMut(
            &crate::semantic_capture::SemanticCapture,
            &crate::inventory_semantics::RefreshReceiptStash,
            &crate::attach::SessionDrainProducers,
        ),
    ) {
        self.inner.inspect_pending_h3(inspect)
    }

    fn semantic_published(&mut self) {
        self.inner.semantic_published()
    }

    fn begin_terminal_cleanup(&mut self) -> anyhow::Result<()> {
        self.inner.begin_terminal_cleanup()
    }

    fn finish_terminal_cleanup(
        &mut self,
        second_signal: &dyn Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<()> {
        self.inner.finish_terminal_cleanup(second_signal, out)
    }

    fn poll_terminal_detach(
        &mut self,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<crate::attach::ProducerDetachProgress> {
        self.inner.poll_terminal_detach(out)
    }

    fn tick_targets(&mut self, pins: &[std::sync::Arc<crate::process::PidPin>]) {
        self.inner.tick_targets(pins)
    }

    fn service_live_discovery(&mut self) {
        self.inner.service_live_discovery()
    }

    fn collection_saturated(&self) -> bool {
        self.inner.collection_saturated()
    }

    fn retained_registration_ns(&self, image: p11scope_ebpf_common::ImageIdentity) -> Option<u64> {
        self.inner.retained_registration_ns(image)
    }

    fn validate_attachment(
        &mut self,
        subset: &crate::inventory_semantics::AttestedSubset,
        judged: crate::attach::JudgedFiles,
    ) -> Result<(), crate::inventory_semantics::SemanticRefusal> {
        self.inner.validate_attachment(subset, judged)
    }

    fn take_refresh_receipt(
        &mut self,
        pin: &std::sync::Arc<crate::process::PidPin>,
        slot: u32,
    ) -> Option<crate::semantic_capture::CurrentPartitionReceipt> {
        self.inner.take_refresh_receipt(pin, slot)
    }

    fn stash_admission_evidence(
        &mut self,
        receipts: Vec<crate::semantic_capture::CurrentPartitionReceipt>,
        outcomes: Vec<crate::semantic_capture::TickOutcome>,
    ) {
        self.inner.stash_admission_evidence(receipts, outcomes)
    }

    fn physical_gaps(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        gaps: &mut Vec<crate::semantic_capture::PhysicalSemanticGap>,
    ) -> Option<
        Result<
            crate::inventory_semantics::SemanticBatch,
            crate::inventory_semantics::SemanticRefusal,
        >,
    > {
        self.inner.physical_gaps(domain, gaps)
    }

    fn validate_collected_preparation(
        &self,
        raw: &crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Result<(), crate::inventory_semantics::SemanticRefusal> {
        self.inner.validate_collected_preparation(raw)
    }

    fn physical_gaps_collected(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        gaps: &mut Vec<crate::semantic_capture::PhysicalSemanticGap>,
        raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Option<
        Result<
            crate::inventory_semantics::SemanticBatch,
            crate::inventory_semantics::SemanticRefusal,
        >,
    > {
        self.inner.physical_gaps_collected(domain, gaps, raw)
    }

    fn begin_read_pass(&self) {
        self.inner.begin_read_pass();
    }

    fn receipt_pass_over(&self) -> bool {
        self.inner.receipt_pass_over()
    }

    fn validate_current(
        &mut self,
        receipt: &crate::semantic_capture::CurrentPartitionReceipt,
        report: &mut crate::semantic_capture::TickReport,
    ) -> Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
        self.inner.validate_current(receipt, report)
    }

    fn tick(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.inner.tick(domain)
    }

    fn refresh(
        &mut self,
        pin: std::sync::Arc<crate::process::PidPin>,
        slot: u32,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<crate::process::PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.inner.refresh(pin, slot)
    }

    fn refresh_collected(
        &mut self,
        pin: std::sync::Arc<crate::process::PidPin>,
        slot: u32,
        raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &crate::semantics_objects::journal::JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<crate::process::PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.inner
            .refresh_collected(pin, slot, raw, adapter, producers)
    }

    fn has_pending_evidence(&self) -> bool {
        self.inner.has_pending_evidence()
    }

    fn finish(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> crate::inventory_semantics::SemanticBatch {
        self.inner.finish(domain)
    }

    fn quiescent(&mut self) -> bool {
        self.inner.quiescent()
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        self.inner.positions()
    }

    fn drain_events_to(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        self.inner.drain_events_to(stop, quantum)
    }

    fn drain_discovery_to(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        self.inner.drain_discovery_to(stop, quantum)
    }
}

/// Scripts both loss counters over a faithful H0 and counts every
/// substituted counter read: the budget twins observe how many loss
/// lookups each machine slice performs, counting the two stash
/// lookups independently. Every other seam delegates to the scene's
/// shared H0 unchanged.
struct PublishCountedLossStub<I> {
    inner: I,
    ring_loss: std::collections::VecDeque<u64>,
    stash_insert_loss: std::collections::VecDeque<u64>,
    stash_mismatch_loss: std::collections::VecDeque<u64>,
    ring_polls: std::rc::Rc<std::cell::Cell<usize>>,
    stash_insert_polls: std::rc::Rc<std::cell::Cell<usize>>,
    stash_mismatch_polls: std::rc::Rc<std::cell::Cell<usize>>,
}

impl<I: crate::inventory_semantics::LaneTestIo> crate::inventory_semantics::LaneTestIo
    for PublishCountedLossStub<I>
{
    fn events_ring_loss(&mut self) -> Option<u64> {
        self.ring_polls.set(self.ring_polls.get() + 1);
        self.ring_loss.pop_front()
    }

    fn length_stash_insert_loss(&mut self) -> Option<u64> {
        self.stash_insert_polls
            .set(self.stash_insert_polls.get() + 1);
        self.stash_insert_loss.pop_front()
    }

    fn length_stash_mismatch_loss(&mut self) -> Option<u64> {
        self.stash_mismatch_polls
            .set(self.stash_mismatch_polls.get() + 1);
        self.stash_mismatch_loss.pop_front()
    }

    fn coverage_failure_cause(&self) -> Option<crate::semantic_capture::CoverageFailureCause> {
        self.inner.coverage_failure_cause()
    }

    fn stash_pending_floor(&self) -> Option<u64> {
        self.inner.stash_pending_floor()
    }

    fn inspect_pending_h3(
        &self,
        inspect: &mut dyn FnMut(
            &crate::semantic_capture::SemanticCapture,
            &crate::inventory_semantics::RefreshReceiptStash,
            &crate::attach::SessionDrainProducers,
        ),
    ) {
        self.inner.inspect_pending_h3(inspect)
    }

    fn semantic_published(&mut self) {
        self.inner.semantic_published()
    }

    fn begin_terminal_cleanup(&mut self) -> anyhow::Result<()> {
        self.inner.begin_terminal_cleanup()
    }

    fn finish_terminal_cleanup(
        &mut self,
        second_signal: &dyn Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<()> {
        self.inner.finish_terminal_cleanup(second_signal, out)
    }

    fn poll_terminal_detach(
        &mut self,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<crate::attach::ProducerDetachProgress> {
        self.inner.poll_terminal_detach(out)
    }

    fn tick_targets(&mut self, pins: &[std::sync::Arc<crate::process::PidPin>]) {
        self.inner.tick_targets(pins)
    }

    fn service_live_discovery(&mut self) {
        self.inner.service_live_discovery()
    }

    fn collection_saturated(&self) -> bool {
        self.inner.collection_saturated()
    }

    fn retained_registration_ns(&self, image: p11scope_ebpf_common::ImageIdentity) -> Option<u64> {
        self.inner.retained_registration_ns(image)
    }

    fn validate_attachment(
        &mut self,
        subset: &crate::inventory_semantics::AttestedSubset,
        judged: crate::attach::JudgedFiles,
    ) -> Result<(), crate::inventory_semantics::SemanticRefusal> {
        self.inner.validate_attachment(subset, judged)
    }

    fn take_refresh_receipt(
        &mut self,
        pin: &std::sync::Arc<crate::process::PidPin>,
        slot: u32,
    ) -> Option<crate::semantic_capture::CurrentPartitionReceipt> {
        self.inner.take_refresh_receipt(pin, slot)
    }

    fn stash_admission_evidence(
        &mut self,
        receipts: Vec<crate::semantic_capture::CurrentPartitionReceipt>,
        outcomes: Vec<crate::semantic_capture::TickOutcome>,
    ) {
        self.inner.stash_admission_evidence(receipts, outcomes)
    }

    fn physical_gaps(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        gaps: &mut Vec<crate::semantic_capture::PhysicalSemanticGap>,
    ) -> Option<
        Result<
            crate::inventory_semantics::SemanticBatch,
            crate::inventory_semantics::SemanticRefusal,
        >,
    > {
        self.inner.physical_gaps(domain, gaps)
    }

    fn validate_collected_preparation(
        &self,
        raw: &crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Result<(), crate::inventory_semantics::SemanticRefusal> {
        self.inner.validate_collected_preparation(raw)
    }

    fn physical_gaps_collected(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        gaps: &mut Vec<crate::semantic_capture::PhysicalSemanticGap>,
        raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Option<
        Result<
            crate::inventory_semantics::SemanticBatch,
            crate::inventory_semantics::SemanticRefusal,
        >,
    > {
        self.inner.physical_gaps_collected(domain, gaps, raw)
    }

    fn begin_read_pass(&self) {
        self.inner.begin_read_pass();
    }

    fn receipt_pass_over(&self) -> bool {
        self.inner.receipt_pass_over()
    }

    fn validate_current(
        &mut self,
        receipt: &crate::semantic_capture::CurrentPartitionReceipt,
        report: &mut crate::semantic_capture::TickReport,
    ) -> Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
        self.inner.validate_current(receipt, report)
    }

    fn tick(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.inner.tick(domain)
    }

    fn refresh(
        &mut self,
        pin: std::sync::Arc<crate::process::PidPin>,
        slot: u32,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<crate::process::PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.inner.refresh(pin, slot)
    }

    fn refresh_collected(
        &mut self,
        pin: std::sync::Arc<crate::process::PidPin>,
        slot: u32,
        raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &crate::semantics_objects::journal::JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<crate::process::PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.inner
            .refresh_collected(pin, slot, raw, adapter, producers)
    }

    fn has_pending_evidence(&self) -> bool {
        self.inner.has_pending_evidence()
    }

    fn finish(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> crate::inventory_semantics::SemanticBatch {
        self.inner.finish(domain)
    }

    fn quiescent(&mut self) -> bool {
        self.inner.quiescent()
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        self.inner.positions()
    }

    fn drain_events_to(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        self.inner.drain_events_to(stop, quantum)
    }

    fn drain_discovery_to(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        self.inner.drain_discovery_to(stop, quantum)
    }
}

/// The strict s1only gate stages a mechanism-bearing modeled call whose
/// native BEGIN is entry-time (MECH_NONE, no mechanism capture) while its S1
/// admission is return-time (mechanism value): the default producer never
/// reads the mechanism word at entry, so exact fingerprint equality would
/// refuse every such call that retains its native original first (live
/// 10k-single lane death at the first C_GenerateKey staging).
#[test]
fn joint_machine_strict_s1only_stages_entry_time_begin_with_return_time_mechanism() {
    use crate::semantics_objects::journal::{EndpointClass, endpoint_class};
    use p11scope_ebpf_common::object_journal::decode_journal_record;
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    use p11scope_ebpf_common::{MECH_NONE, capture};
    assert_eq!(
        endpoint_class(crate::kinds::function_id("C_GenerateKey").unwrap()),
        Some(EndpointClass::ModeledAffecting)
    );
    // Refused births keep the feed S1Only; the pushed native rows stay
    // healthy, so the admission carries a joint resource: the strict gate.
    let mut scene = MachineScene::with_initial_files_and_functions(
        1,
        &[0],
        &[
            "C_CreateObject",
            "C_SignInit",
            "C_SignUpdate",
            "C_SignFinal",
            "C_GetSessionInfo",
            "C_GenerateKey",
        ],
        true,
    );
    scene.native.fail_births = true;
    let pid = std::process::id();
    // Production shape: an entry-time BEGIN carries no mechanism while the
    // END's event (hence the S1 admission) carries the returned value. The
    // END needs a real object tail: absent tails ride only non-object
    // functions, and C_GenerateKey is modeled.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_GENERATE;
    let (mut begin, _) = scene.scene.encoded(pid, 0, "C_GenerateKey", 1);
    begin[112..120].copy_from_slice(&MECH_NONE.to_le_bytes());
    let mut end = end_bytes(&begin, OBJECT_ACTION_GENERATE, 0, ENTRY_NS + 10);
    // A successful generation mints its key: the tail result word the
    // CREATE-only forge leaves zero.
    end[424..432].copy_from_slice(&0x9090_9090_9090_9090u64.to_le_bytes());
    end[506] = 1;
    let base = end.len() - 608;
    let mech_at = base + core::mem::offset_of!(p11scope_ebpf_common::Event, mechanism);
    end[mech_at..mech_at + 8].copy_from_slice(&0x350u64.to_le_bytes());
    let cap_at = base + core::mem::offset_of!(p11scope_ebpf_common::Event, capture);
    let capture_value = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    end[cap_at..cap_at + 4].copy_from_slice(&capture_value.to_le_bytes());
    let descriptors = publish_object_descriptors();
    assert!(
        matches!(
            decode_journal_record(&begin, &descriptors),
            Some(p11scope_ebpf_common::object_journal::JournalRecord::Begin(
                _
            ))
        ),
        "the entry-time BEGIN still decodes"
    );
    let event = match decode_journal_record(&end, &descriptors) {
        Some(p11scope_ebpf_common::object_journal::JournalRecord::End(end)) => {
            end.payload_base().event
        }
        other => panic!("the patched END decodes: {other:?}"),
    };
    assert_eq!(
        (event.mechanism, event.capture),
        (0x350, capture_value),
        "the END event carries the returned mechanism"
    );
    scene.scene.drain.source_mut().push_record(begin.to_vec());
    scene.scene.drain.source_mut().push_record(end.to_vec());
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("strict-entry-time-mechanism", None);
    assert_eq!(
        scene.machine.staging_detail_for_test(),
        None,
        "successful Staging retains no refusal"
    );
    assert_eq!(
        scene.scene.real.scene.coordinator.registry().joint_feeds(),
        0,
        "zero Joint feeds: the keygen staged through the strict S1Only gate"
    );
    let api: u64 = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .filter_map(|record| record.api_returns)
        .sum();
    assert_eq!(api, 1, "the keygen stages its S1 facts");
}

/// The machine publish path polls the EVENTS ring-loss counter like
/// the plain commit path: a rise discloses exactly once even though
/// both poll sites read the same cumulative counter.
#[test]
fn joint_machine_publish_discloses_events_ring_loss_rise() {
    let mut scene = MachineScene::new(1);
    scene.native.fail_births = true;
    let h0 = scene.scene.real.h0.clone();
    scene
        .scene
        .real
        .lane
        .install_test_io(Box::new(PublishRingLossStub {
            inner: h0,
            ring_loss: std::collections::VecDeque::from([9, 9, 9]),
        }));
    let pid = std::process::id();
    for (seq, name) in (1u64..).zip([
        "C_CreateObject",
        "C_SignInit",
        "C_SignUpdate",
        "C_SignFinal",
    ]) {
        scene.scene.push(pid, 0, name, seq);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("m1-ring-loss", None);
    // M1 stages one named gap at publish; the counts land immediately.
    let staged: Vec<_> = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "native capture events lost")
        .collect();
    assert_eq!(
        staged,
        [(
            "native capture events lost".to_string(),
            "the EVENTS ring was full; the kernel refused records \
             before the drain could read them \
             (kernel reserve failures; exact count in events_lost)"
                .to_string(),
        )],
        "a rise stages one named gap at machine publish"
    );
    let lane = &scene.scene.real.lane;
    let summary = lane.semantic_summary();
    assert_eq!(
        (
            lane.shed_calls_disclosed(),
            lane.events_ring_loss_disclosed(),
            summary.unrouted_returns,
            summary.events_lost
        ),
        (0, 9, 0, 9),
        "the disclosed delta counts exactly once across poll sites"
    );
    // And it surfaces through the production final commit, never stuck staged.
    let real = &mut scene.scene.real;
    let (lane, scene) = (&mut real.lane, &mut real.scene);
    scene
        .coordinator
        .commit_batch_with_semantics(false, Some(lane))
        .expect("the production final commit publishes the staged gap");
    let coordinator = &scene.coordinator;
    let gaps: Vec<_> = coordinator
        .registry()
        .gaps()
        .iter()
        .zip(coordinator.registry().gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == "native capture events lost")
        .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
        .collect();
    assert_eq!(gaps.len(), 1, "the staged gap surfaces: {gaps:?}");
    assert_eq!(gaps[0].1, 1, "a single rise surfaces once: {gaps:?}");
}

/// The machine publish path polls the length-stash counters beside
/// the EVENTS ring loss: a stash rise discloses at publish instead
/// of waiting for the next tick, stop or plain commit.
#[test]
fn joint_machine_publish_discloses_length_stash_loss_rise() {
    let mut scene = MachineScene::new(1);
    scene.native.fail_births = true;
    let h0 = scene.scene.real.h0.clone();
    scene
        .scene
        .real
        .lane
        .install_test_io(Box::new(PublishStashLossStub {
            inner: h0,
            stash_insert_loss: std::collections::VecDeque::from([3, 3, 3]),
            stash_mismatch_loss: std::collections::VecDeque::from([1, 1, 1]),
        }));
    let pid = std::process::id();
    for (seq, name) in (1u64..).zip([
        "C_CreateObject",
        "C_SignInit",
        "C_SignUpdate",
        "C_SignFinal",
    ]) {
        scene.scene.push(pid, 0, name, seq);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("m1-stash-loss", None);
    // The stash rise stages one named gap at publish; the counts land immediately.
    let staged: Vec<_> = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "key sizes lost some lengths")
        .collect();
    assert_eq!(
        staged,
        [(
            "key sizes lost some lengths".to_string(),
            "the length stash dropped retention (a full map or a \
             stale row; exact counts in the semantic capture summary)"
                .to_string(),
        )],
        "a stash rise stages one named gap at machine publish"
    );
    let lane = &scene.scene.real.lane;
    let summary = lane.semantic_summary();
    assert_eq!(
        (
            lane.length_stash_loss_disclosed(),
            summary.length_insert_failures,
            summary.length_stash_mismatches
        ),
        ((3, 1), 3, 1),
        "the disclosed stash delta counts exactly once at publish"
    );
    // And it surfaces through the production final commit, never stuck staged.
    let real = &mut scene.scene.real;
    let (lane, scene) = (&mut real.lane, &mut real.scene);
    scene
        .coordinator
        .commit_batch_with_semantics(false, Some(lane))
        .expect("the production final commit publishes the staged gap");
    let coordinator = &scene.coordinator;
    let gaps: Vec<_> = coordinator
        .registry()
        .gaps()
        .iter()
        .zip(coordinator.registry().gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == "key sizes lost some lengths")
        .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
        .collect();
    assert_eq!(gaps.len(), 1, "the staged gap surfaces: {gaps:?}");
    assert_eq!(gaps[0].1, 1, "a single rise surfaces once: {gaps:?}");
}

/// A running publication that exhausts its slice must not read the
/// native loss counters past its budget: the publish slice performs
/// zero loss lookups, and the budgeted resume polls disclose exactly
/// once before completion is exposed, without republishing (codex
/// fix3 residual).
#[test]
fn joint_machine_publish_budgets_loss_polls_on_the_resume() {
    let mut scene = MachineScene::new(1);
    scene.native.fail_births = true;
    let h0 = scene.scene.real.h0.clone();
    let ring_polls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let stash_insert_polls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let stash_mismatch_polls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    scene
        .scene
        .real
        .lane
        .install_test_io(Box::new(PublishCountedLossStub {
            inner: h0,
            ring_loss: std::collections::VecDeque::from([9, 9, 9]),
            stash_insert_loss: std::collections::VecDeque::from([3, 3, 3]),
            stash_mismatch_loss: std::collections::VecDeque::from([1, 1, 1]),
            ring_polls: std::rc::Rc::clone(&ring_polls),
            stash_insert_polls: std::rc::Rc::clone(&stash_insert_polls),
            stash_mismatch_polls: std::rc::Rc::clone(&stash_mismatch_polls),
        }));
    let pid = std::process::id();
    for (seq, name) in (1u64..).zip([
        "C_CreateObject",
        "C_SignInit",
        "C_SignUpdate",
        "C_SignFinal",
    ]) {
        scene.scene.push(pid, 0, name, seq);
    }
    scene.machine.begin_commit(true).unwrap();
    let lookups = || ring_polls.get() + stash_insert_polls.get() + stash_mismatch_polls.get();
    let mut publish_call = None;
    let mut first_lookup_call = None;
    let mut published = 0;
    for call in 0..512 {
        let before = lookups();
        let progress = scene
            .service(1)
            .expect("one-action running slices serve until publish");
        let after = lookups();
        assert!(
            after - before <= 1,
            "one action buys at most one loss lookup (call {call})"
        );
        if phase_of(&scene) == "PublishedLossPoll" && publish_call.is_none() {
            publish_call = Some(call);
        }
        if after != before && first_lookup_call.is_none() {
            first_lookup_call = Some(call);
        }
        if matches!(
            progress,
            crate::inventory_semantics::JointServiceProgress::Published
        ) {
            published += 1;
            break;
        }
    }
    assert_eq!(published, 1, "the single demand publishes once");
    let publish_call = publish_call.expect("the commit publishes through the post-publish phase");
    let first_lookup_call = first_lookup_call.expect("the resume polls the loss counters");
    assert!(
        first_lookup_call > publish_call,
        "zero loss lookups on the exhausted publish slice"
    );
    assert_eq!(
        (
            ring_polls.get(),
            stash_insert_polls.get(),
            stash_mismatch_polls.get()
        ),
        (1, 1, 1),
        "the resume polls each counter exactly once"
    );
    // Each rise stages one named gap at publish; the counts land immediately.
    let staged: Vec<_> = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| {
            subject == "native capture events lost" || subject == "key sizes lost some lengths"
        })
        .collect();
    assert_eq!(
        staged,
        [
            (
                "native capture events lost".to_string(),
                "the EVENTS ring was full; the kernel refused records \
                 before the drain could read them \
                 (kernel reserve failures; exact count in events_lost)"
                    .to_string(),
            ),
            (
                "key sizes lost some lengths".to_string(),
                "the length stash dropped retention (a full map or a \
                 stale row; exact counts in the semantic capture summary)"
                    .to_string(),
            ),
        ],
        "each rise stages one named gap on the budgeted resume"
    );
    let lane = &scene.scene.real.lane;
    let summary = lane.semantic_summary();
    assert_eq!(
        (
            lane.shed_calls_disclosed(),
            lane.events_ring_loss_disclosed(),
            summary.unrouted_returns,
            summary.events_lost
        ),
        (0, 9, 0, 9),
        "the disclosed ring delta counts exactly once on the resume"
    );
    assert_eq!(
        (
            lane.length_stash_loss_disclosed(),
            summary.length_insert_failures,
            summary.length_stash_mismatches
        ),
        ((3, 1), 3, 1),
        "the disclosed stash delta counts exactly once on the resume"
    );
    // A settled publication stays settled: further passes stay
    // Pending, poll nothing more and disclose nothing twice.
    for _ in 0..3 {
        assert!(
            matches!(
                scene.service(1).expect("settled passes stay servable"),
                crate::inventory_semantics::JointServiceProgress::Pending
            ),
            "no second publication past completion"
        );
    }
    assert_eq!(
        (
            ring_polls.get(),
            stash_insert_polls.get(),
            stash_mismatch_polls.get()
        ),
        (1, 1, 1),
        "no lookup repeats past completion"
    );
    let staged: Vec<_> = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| {
            subject == "native capture events lost" || subject == "key sizes lost some lengths"
        })
        .collect();
    assert_eq!(
        staged.len(),
        2,
        "no gap repeats past completion: {staged:?}"
    );
}
