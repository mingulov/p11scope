impl JointBirthHarness {
    fn new() -> Self {
        use crate::semantics_objects::journal::{
            JournalLimits, SessionClosureGrant, StagingLedger,
        };
        let image = ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        };
        let fixture =
            crate::semantics_objects::journal::tests::AttestationFixture::new_with_quiet_function(
                image,
            );
        let mut io = ScriptIo::with_paths(
            fixture.domain(),
            &fixture.provider_path(),
            std::path::Path::new("/usr/bin/false"),
        );
        io.pin = fixture.binding().pin();
        io.local = 1;
        io.current_image = image;
        io.output_image = Some(image);
        io.endpoints = Some(
            ["C_CreateObject", "C_GetSessionInfo"]
                .into_iter()
                .map(|name| fixture.endpoint_for(name))
                .collect(),
        );
        io.scan_ranges = Some(vec![MapRange::new(0x7000_0000, 0x7000_6000, 0, true)]);
        let capture = capture(&io);
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let mut adapter = JournalAdapter::with_ledger(
            JournalLimits::policy(),
            StagingLedger::with_resources(pool.reserver()),
        );
        assert!(adapter.install_closure_grant(&SessionClosureGrant::observe(fixture.attachment())));
        let events = crate::events::EventsDomain::test_standin(0xb101);
        let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
        let drain = crate::events::EventDrain::over_domain(
            crate::events::ScriptedRecords::records([], 64),
            events,
        );
        Self {
            fixture,
            io,
            capture,
            pool,
            adapter,
            drain,
            producers,
            caller: None,
            rows: p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        }
    }
    fn ordinary(&self, child: ImageIdentity, local_advance: u32, global: u32) -> EventRecord {
        let (slot, endpoint) = self.fixture.endpoint_for("C_GetSessionInfo");
        let pid = u64::from(self.io.pin.pid());
        let stamp = p11scope_ebpf_common::InstanceStamp {
            flags: p11scope_ebpf_common::instance::STAMP_VALID,
            file_slot_plus1: endpoint.file_slot as u16 + 1,
            epoch: self.io.local + local_advance,
            global,
            fault: 0,
        };
        EventRecord {
            event: p11scope_ebpf_common::Event {
                event_type: event_type::CALL,
                image: self.io.current_image,
                child_image: child,
                pid_tgid: (pid << 32) | pid,
                ts_ns: 100,
                duration_ns: 10,
                slot,
                session: 1,
                ..Default::default()
            },
            continuity: p11scope_ebpf_common::InstanceContinuity {
                entry_stamp: stamp,
                return_stamp: stamp,
                entry_ip: 0x7000_0000 + endpoint.offset,
            },
        }
    }
    fn push_ordinary(&mut self, child: ImageIdentity) {
        let bytes = crate::events::record_bytes(&self.ordinary(child, 0, 0));
        self.drain.source_mut().push_record(bytes);
    }
    fn push_create(&mut self, sequence: u64) {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes, function_id,
        };
        let (slot, endpoint) = self.fixture.endpoint_for("C_CreateObject");
        let thread = if self.caller.is_some() { 2 } else { 1 };
        let mut begin = begin_bytes(thread, sequence, function_id("C_CreateObject"), 0);
        let pid = u64::from(self.io.pin.pid());
        begin[24..32].copy_from_slice(&((pid << 32) | pid).to_le_bytes());
        begin[32..40].copy_from_slice(&self.io.current_image.task_cookie.to_le_bytes());
        begin[40..48].copy_from_slice(&self.io.current_image.exec_id.to_le_bytes());
        begin[56..64].copy_from_slice(&(0x7000_0000 + endpoint.offset).to_le_bytes());
        begin[64..68].copy_from_slice(&self.io.local.to_le_bytes());
        begin[68..72].copy_from_slice(&self.io.global.to_le_bytes());
        begin[72..76].fill(0);
        begin[76..78].copy_from_slice(&1u16.to_le_bytes());
        begin[104..108].copy_from_slice(&slot.to_le_bytes());
        let end = end_bytes(
            &begin,
            p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 100,
        );
        self.drain.source_mut().push_record(begin.to_vec());
        self.drain.source_mut().push_record(end.to_vec());
    }
    /// One BEGIN of the bound caller's own image whose return has not
    /// arrived yet (a held call in flight at the quantum's close).
    fn push_open_create(&mut self, sequence: u64) {
        use crate::semantics_objects::journal::tests::{begin_bytes, function_id};
        let (slot, endpoint) = self.fixture.endpoint_for("C_CreateObject");
        let thread = if self.caller.is_some() { 2 } else { 1 };
        let mut begin = begin_bytes(thread, sequence, function_id("C_CreateObject"), 0);
        let pid = u64::from(self.io.pin.pid());
        begin[24..32].copy_from_slice(&((pid << 32) | pid).to_le_bytes());
        begin[32..40].copy_from_slice(&self.io.current_image.task_cookie.to_le_bytes());
        begin[40..48].copy_from_slice(&self.io.current_image.exec_id.to_le_bytes());
        begin[56..64].copy_from_slice(&(0x7000_0000 + endpoint.offset).to_le_bytes());
        begin[64..68].copy_from_slice(&self.io.local.to_le_bytes());
        begin[68..76].fill(0);
        begin[76..78].copy_from_slice(&1u16.to_le_bytes());
        begin[104..108].copy_from_slice(&slot.to_le_bytes());
        self.drain.source_mut().push_record(begin.to_vec());
    }
    fn collect(&mut self) -> crate::semantics_objects::journal::joint_driver::RawJointQuantum {
        crate::semantics_objects::journal::joint_driver::RawJointQuantum::collect_bounded_with_adapter(
                &mut self.drain, &self.rows, 4_096, None, &BirthFault, &self.producers,
                |bytes| self.pool.reserve(bytes), &mut self.adapter,
            ).expect("original bounded collection")
    }
    fn route(
        &mut self,
        raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> (
        TickReport,
        crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) {
        let mut report = self.capture.tick_collected_with(&mut self.io, raw).unwrap();
        let mut calls = report
            .take_outcomes()
            .into_iter()
            .filter_map(|outcome| match outcome {
                TickOutcome::Call(call) => Some(call),
                _ => None,
            });
        let call = calls.next().expect("one actual completed call");
        assert!(calls.next().is_none());
        let admitted = self.fixture.admit_collected_for(call, self.caller);
        (report, admitted)
    }
    fn ingest(
        &mut self,
        raw: crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> (
        crate::semantics_objects::journal::JournalCollection,
        JournalDomainProof,
    ) {
        let proof = self
            .adapter
            .bind_admitted_key(admitted)
            .expect("binding does not claim before START ingestion");
        let grant = crate::semantics_objects::journal::SessionDrainGrant::observe(
            &self.producers,
            admitted,
        )
        .unwrap();
        self.adapter.bind_session_drain(&grant).unwrap();
        let collection = raw
            .ingest(&mut self.adapter, &self.producers, &grant)
            .unwrap_or_else(|(_, reason)| panic!("raw ingest: {reason:?}"))
            .into_collection_for_birth_test();
        assert_eq!(
            self.adapter.attest_key(admitted).unwrap(),
            proof,
            "claim follows genuine START ingestion"
        );
        (collection, proof)
    }
    fn absence(&mut self) -> CommittedAbsenceBirth {
        use crate::attach::image_query::acquire_test_absence;
        let (slot, endpoint) = self.fixture.endpoint_for("C_GetSessionInfo");
        let proof = acquire_test_absence(
            self.io.domain,
            self.io.current_image,
            endpoint.file_slot,
            CompleteEpochs {
                local: u64::from(self.io.local),
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            vec![scopekit_procfs::maps::MapEntry {
                start: 0x4000,
                end: 0x5000,
                file_offset: 0,
                permissions: *b"r-xp",
                device: scopekit_procfs::maps::Device { major: 8, minor: 2 },
                inode: 1001,
                raw_path: None,
            }],
            self.fixture.attachment().generation(),
            vec![self.io.watched[0].object_key()],
            crate::discovery::instances::MappedFileIdentity {
                dev: 0x801,
                ino: 999,
            },
            |_, _| panic!("no watched-provider mapping"),
            self.capture.router.fence(),
        )
        .expect("genuine provider-free acquisition before appearance");
        let before = self.drain.consumption_cut().unwrap();
        let after = self.drain.consumption_cut().unwrap();
        self.capture
            .commit_absence_with(
                &mut self.io,
                proof,
                before,
                after,
                self.fixture.binding_for_collected(self.caller),
                self.fixture.attachment(),
                slot,
                &mut self.adapter,
                &self.producers,
            )
            .unwrap()
    }
    fn birth(
        &mut self,
        mut report: TickReport,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        proof: &JournalDomainProof,
        absence: Option<CommittedAbsenceBirth>,
        rows: &mut impl crate::attach::BirthRowReader,
    ) -> RetainedBirthWitness {
        assert!(report.observations.contains(&ObserveOutcome::New));
        let candidate = report
            .take_current()
            .pop()
            .unwrap()
            .into_birth_candidate()
            .unwrap_or_else(|_| panic!("actual New candidate"));
        self.capture
            .validate_birth_candidate(&mut self.io, &candidate, false)
            .unwrap();
        self.capture
            .finish_birth(
                candidate,
                absence,
                admitted,
                self.fixture.binding_for_collected(self.caller),
                self.fixture.attachment(),
                proof,
                &self.adapter,
                rows,
            )
            .unwrap()
    }
    fn seal(
        &mut self,
        collection: crate::semantics_objects::journal::JournalCollection,
        witness: &RetainedBirthWitness,
        rows: &mut impl crate::attach::BirthRowReader,
        model: &mut crate::semantics_objects::ObjectSemantics,
    ) -> usize {
        use crate::semantics_objects::journal::{
            BirthEvidenceSource, H3DispositionEvidence, JournalAuditReceipt, ScriptedH3Source,
        };
        struct Fresh<'a, R> {
            witness: &'a RetainedBirthWitness,
            io: &'a mut ScriptIo,
            capture: &'a SemanticCapture,
            fixture: &'a crate::semantics_objects::journal::tests::AttestationFixture,
            caller: Option<crate::discovery::caller_registry::CallerId>,
            rows: &'a mut R,
        }
        impl<R: crate::attach::BirthRowReader> BirthEvidenceSource for Fresh<'_, R> {
            fn take_birth_evidence(
                &mut self,
 _cut: crate::semantics_objects::journal::SealCut,
            ) -> Result<
                crate::semantics_objects::journal::SessionBirthEvidence,
                crate::attach::BirthObservationRefusal,
            > {
                self.witness.fresh_evidence_with(
                    self.io,
                    self.rows,
                    self.capture,
                    self.fixture.attachment(),
                    self.fixture.binding_for_collected(self.caller),
                )
            }
        }
        let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(
            collection.h0_allocated_below,
        ));
        let audit = JournalAuditReceipt::collect(
            &collection,
            &mut h3,
            self.fixture.attachment().generation(),
        );
        let frontier = self.adapter.consumed_frontier();
        let mut source = Fresh {
            witness,
            io: &mut self.io,
            capture: &self.capture,
            fixture: &self.fixture,
            caller: self.caller,
            rows,
        };
        self.adapter
            .seal(
                model,
                &audit,
                witness.receipt(),
                frontier,
                &mut source,
                &BirthFault,
            )
            .expect("actual retained birth seals")
            .prefix
            .settled()
            .len()
    }
}

#[test]
fn joint_ingested_raw_keeps_original_frontier_and_admission() {
    use crate::semantics_objects::journal::SessionDrainGrant;
    use crate::semantics_objects::journal::joint_driver::{IngestedRaw, RawQuantumRefusal};

    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (_, admitted) = harness.route(&mut raw);
    harness.adapter.bind_admitted_key(&admitted).unwrap();
    let grant = SessionDrainGrant::observe(&harness.producers, &admitted).unwrap();
    harness.adapter.bind_session_drain(&grant).unwrap();
    let ingested: IngestedRaw = raw
        .ingest(&mut harness.adapter, &harness.producers, &grant)
        .unwrap_or_else(|(_, reason)| panic!("actual raw ingest: {reason:?}"));
    let first_frontier = harness.adapter.consumed_frontier();
    assert!(ingested.matches_admission(&admitted));
    assert!(ingested.frontier() == first_frontier);
    assert_eq!(
        ingested.validate_owner(&harness.adapter, &harness.producers),
        Ok(())
    );
    let foreign = crate::attach::SessionDrainProducers::test_pair(
        harness.producers.native_domain(),
        crate::events::EventsDomain::test_standin(harness.producers.events_id()),
    );
    assert_eq!(
        ingested.validate_owner(&harness.adapter, &foreign),
        Err(RawQuantumRefusal::ForeignCapture)
    );

    harness.push_create(2);
    let mut next_raw = harness.collect();
    let (_, next_admitted) = harness.route(&mut next_raw);
    assert!(
        !ingested.matches_admission(&next_admitted),
        "a later original from the same owner cannot borrow the earlier allocation's proof"
    );
    let next_ingested: IngestedRaw = next_raw
        .ingest(&mut harness.adapter, &harness.producers, &grant)
        .unwrap_or_else(|(_, reason)| panic!("next actual raw ingest: {reason:?}"));
    assert!(next_ingested.matches_admission(&next_admitted));
    assert!(ingested.frontier() == first_frontier);
    assert_eq!(
        ingested.validate_owner(&harness.adapter, &harness.producers),
        Err(RawQuantumRefusal::StaleFrontier)
    );
    assert_eq!(
        next_ingested.validate_owner(&harness.adapter, &harness.producers),
        Ok(())
    );
}

#[test]
fn joint_raw_negative_preserves_sealed_domain_loss_effects() {
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawDisposeReason};
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    use crate::semantics_objects::journal::{AttestationRefusal, JournalGap};
    use crate::semantics_objects::{Lifetime, ObjectEffect, ObjectGap};

    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (collection, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let (row, control, _) =
        publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let mut model = crate::semantics_objects::ObjectSemantics::new();
    assert_eq!(harness.seal(collection, &witness, &mut rows, &mut model), 1);
    let domain = witness.receipt().domain();
    let before = model.project();
    assert_eq!(
        before.objects.len(),
        1,
        "the actual CREATE established history"
    );
    let object = before.objects[0].id;
    assert_eq!(before.objects[0].lifetime, Lifetime::Live);
    let settled_census = harness.adapter.ledger().census();

    harness.push_create(2);
    let mut raw = harness.collect();
    let (_, next_admitted) = harness.route(&mut raw);
    let mut owner = JointCaptureOwner::from_existing_parts_for_test(harness.adapter, model);
    let negative = raw
        .dispose_without_ingest(
            &mut owner,
            &harness.producers,
            RawDisposeReason::NoAdmission,
        )
        .unwrap_or_else(|(_, reason)| panic!("original unclaimed disposition: {reason:?}"));
    let failure = negative
        .failure()
        .expect("affecting original requires loss");
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    assert!(failure.affects_domain(domain));
    assert!(
        failure.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Retired { object: affected, reason: ObjectGap::Loss }
                if *affected == object
        )),
        "original model effects remain with the negative receipt"
    );
    assert_eq!(
        owner.model().project().object(object).unwrap().lifetime,
        Lifetime::Retired(ObjectGap::Loss)
    );
    assert_eq!(
        owner.adapter_mut().bind_admitted_key(&next_admitted),
        Err(AttestationRefusal::ImageTainted),
        "discarded object input cannot later acquire the old domain's authority"
    );
    assert_eq!(owner.ledger().census(), settled_census);
}

/// A raw quantum disposed before any journal key exists (the process's
/// own calls arriving while it is still unbound, as with a browser
/// launched right after the observer) must not refuse that process's
/// image forever: nothing is provably another caller's against an empty
/// binding set. The disposed interval is still lost (a named failure
/// rides the disposition), but the image itself is not tainted, so the
/// binding that arrives later can still enter Joint above the fence.
#[test]
fn joint_pre_key_raw_disposal_does_not_taint_the_callers_own_image() {
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawDisposeReason};

    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (_report, admitted) = harness.route(&mut raw);
    let image = (
        harness.io.current_image.task_cookie,
        harness.io.current_image.exec_id,
    );
    let mut owner = JointCaptureOwner::from_existing_parts_for_test(
        harness.adapter,
        crate::semantics_objects::ObjectSemantics::new(),
    );
    let negative = raw
        .dispose_without_ingest(
            &mut owner,
            &harness.producers,
            RawDisposeReason::NoAdmission,
        )
        .unwrap_or_else(|(_, reason)| panic!("pre-key disposition: {reason:?}"));
    assert!(
        negative.failure().is_some(),
        "the disposed affecting original is still a named loss, never hidden"
    );
    assert!(
        owner.adapter().voids_through_for_test(negative.frontier()),
        "the disposed interval is fenced: no later seal can certify across it"
    );
    assert!(
        !owner.adapter().image_tainted_for_test(image),
        "no binding existed to prove this image another caller's"
    );
    assert!(
        !owner.adapter().image_sighted_for_test(image),
        "records disposed before any key existed are fenced loss, not a \
         sighting the later exec birth must answer for"
    );
    assert!(
        owner.adapter_mut().bind_admitted_key(&admitted).is_ok(),
        "the later binding of the same process is not refused"
    );
}

/// Ruling O6-2b (live deferrals wp7 stop0 on a busy host): the first
/// pre-grant quantum closed by the publication request still holds the
/// caller's own BEGIN in flight (the held waiter). Before, the pre-key
/// disposal tainted that image permanently: Joint never started and no
/// gap named the loss. Now the open call is counted, named loss
/// (`pregrant_nonadmission`, exact count), the image is quarantined
/// only up to the disposal's fence, and the next admission binds.
#[test]
fn joint_pre_key_raw_disposal_with_an_open_call_recovers_at_the_next_bind() {
    use crate::semantics_objects::journal::JournalGap;
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawDisposeReason};

    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    harness.push_open_create(2);
    let mut raw = harness.collect();
    let (_report, admitted) = harness.route(&mut raw);
    let image = (
        harness.io.current_image.task_cookie,
        harness.io.current_image.exec_id,
    );
    let mut owner = JointCaptureOwner::from_existing_parts_for_test(
        harness.adapter,
        crate::semantics_objects::ObjectSemantics::new(),
    );
    let negative = raw
        .dispose_without_ingest(
            &mut owner,
            &harness.producers,
            RawDisposeReason::NoAdmission,
        )
        .unwrap_or_else(|(_, reason)| panic!("pre-key disposition: {reason:?}"));
    assert_eq!(
        negative.failure().map(|failure| failure.gap),
        Some(JournalGap::PregrantNonAdmission),
        "the open call's loss is named"
    );
    assert_eq!(
        negative.pregrant_losses(),
        &[1],
        "one image, its exact open-call count"
    );
    assert!(
        owner.adapter().voids_through_for_test(negative.frontier()),
        "the disposed interval is fenced"
    );
    assert!(
        owner.adapter().image_tainted_for_test(image),
        "the image is quarantined until fresh proof"
    );
    assert!(
        owner.adapter().taint_lifts_at_fence_for_test(image),
        "the quarantine is never permanent"
    );
    assert!(
        owner.adapter_mut().bind_admitted_key(&admitted).is_ok(),
        "the next admission binds: the image re-enters Joint"
    );
    assert!(
        !owner.adapter().image_tainted_for_test(image),
        "the bind lifts the quarantine"
    );
}

/// Twin: once a journal key exists, a NoAdmission disposal keeps its
/// localized loss semantics — the disposed image is tainted and a later
/// bind of it refuses. The pre-key fence above must not broaden into
/// forgiving disposed affecting records under a live binding set.
#[test]
fn joint_raw_disposal_with_a_bound_key_still_taints_the_disposed_image() {
    use crate::semantics_objects::journal::AttestationRefusal;
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawDisposeReason};

    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (_report, admitted) = harness.route(&mut raw);
    let (_collection, _proof) = harness.ingest(raw, &admitted);
    harness.push_create(2);
    let mut raw = harness.collect();
    let (_report, next_admitted) = harness.route(&mut raw);
    let image = (
        harness.io.current_image.task_cookie,
        harness.io.current_image.exec_id,
    );
    let mut owner = JointCaptureOwner::from_existing_parts_for_test(
        harness.adapter,
        crate::semantics_objects::ObjectSemantics::new(),
    );
    let negative = raw
        .dispose_without_ingest(
            &mut owner,
            &harness.producers,
            RawDisposeReason::NoAdmission,
        )
        .unwrap_or_else(|(_, reason)| panic!("bound disposition: {reason:?}"));
    assert!(negative.failure().is_some(), "the loss stays named");
    assert!(
        owner.adapter().image_tainted_for_test(image),
        "a live binding set keeps the localized refusal"
    );
    assert_eq!(
        owner.adapter_mut().bind_admitted_key(&next_admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn joint_unlocalized_raw_loss_retains_all_sealed_domains_and_effects() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    use crate::semantics_objects::journal::JournalGap;
    use crate::semantics_objects::journal::joint_driver::{
        JointCaptureOwner, RawDisposeReason, RawJointQuantum,
    };
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    use crate::semantics_objects::{Lifetime, ObjectEffect, ObjectGap};

    let child = OwnedStoppedChild::new();
    let mut harness = JointBirthHarness::new();
    let mut model = crate::semantics_objects::ObjectSemantics::new();
    let publisher = NativePublisher::build();
    let mut domains = Vec::new();
    for second in [false, true] {
        if second {
            let image = ImageIdentity {
                task_cookie: 72,
                exec_id: 0,
            };
            let caller = harness.fixture.bind_collected_image(child.id(), image);
            harness.caller = Some(caller);
            harness.io.pin = harness.fixture.binding_for_collected(Some(caller)).pin();
            harness.io.current_image = image;
            harness.io.output_image = Some(image);
        }
        harness.push_create(1);
        let mut raw = harness.collect();
        let (report, admitted) = harness.route(&mut raw);
        let (collection, proof) = harness.ingest(raw, &admitted);
        let (row, control, _) =
            publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
        let mut rows = NativeBirthRows { row, control };
        let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
        domains.push(witness.receipt().domain());
        assert_eq!(harness.seal(collection, &witness, &mut rows, &mut model), 1);
    }
    assert_ne!(domains[0], domains[1]);
    let before = model.project();
    assert_eq!(before.objects.len(), 2);
    assert!(
        before
            .objects
            .iter()
            .all(|object| object.lifetime == Lifetime::Live)
    );
    harness.drain.source_mut().push_record(vec![1, 2, 3]);
    let raw = harness.collect();
    // A genuine later input stays behind the now-unprovable stream.
    harness.push_create(2);
    let cut = harness.drain.consumption_cut().unwrap();
    let mut owner = JointCaptureOwner::from_existing_parts_for_test(harness.adapter, model);
    let negative = raw
        .dispose_without_ingest(
            &mut owner,
            &harness.producers,
            RawDisposeReason::TerminalLoss,
        )
        .unwrap_or_else(|(_, reason)| panic!("actual malformed disposition: {reason:?}"));
    let failure = negative.failure().unwrap();
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert!(domains.iter().all(|domain| failure.affects_domain(*domain)));
    for object in &before.objects {
        assert!(
            failure.effects.effects.iter().any(|effect| matches!(
                effect,
                ObjectEffect::Retired { object: affected, reason: ObjectGap::Loss }
                    if *affected == object.id
            )),
            "every original domain's loss effects survive"
        );
        assert_eq!(
            owner.model().project().object(object.id).unwrap().lifetime,
            Lifetime::Retired(ObjectGap::Loss)
        );
    }
    let effects = failure.effects.effects.len();
    let frontier = negative.frontier();
    let next = RawJointQuantum::collect_bounded_with_adapter(
        &mut harness.drain,
        &harness.rows,
        4_096,
        None,
        &BirthFault,
        &harness.producers,
        |bytes| harness.pool.reserve(bytes),
        owner.adapter_mut(),
    );
    // The linked lane re-syncs on a fresh stream above a fence over the
    // lost window: the named gap stays disclosed, every original domain
    // stays retired as lossy (no silent recovery), and no later birth can
    // name a cut inside the voided interval.
    assert!(
        next.is_ok(),
        "the linked lane re-syncs after the disclosed loss: {:?}",
        next.as_ref().err()
    );
    assert!(
        owner.adapter().voids_through_for_test(frontier),
        "the lost window is voided"
    );
    assert!(
        !harness.drain.consumption_cut().unwrap().same_boundary(&cut),
        "the re-synced collect consumes the queued original"
    );
    for object in &before.objects {
        assert_eq!(
            owner.model().project().object(object.id).unwrap().lifetime,
            Lifetime::Retired(ObjectGap::Loss),
            "the affected window stays lossy after the re-sync"
        );
    }
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert_eq!(failure.effects.effects.len(), effects);
    assert!(
        domains.iter().all(|domain| failure.affects_domain(*domain)),
        "the negative retains its original union across later attempts"
    );
}

#[test]
fn joint_birth_witness_uses_actual_new_once() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::New]);
    let (collection, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let (row, control, _) =
        publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    assert!(Arc::ptr_eq(
        &witness.candidate.receipt.pin,
        &harness.fixture.binding().pin()
    ));
    let mut model = crate::semantics_objects::ObjectSemantics::new();
    assert_eq!(harness.seal(collection, &witness, &mut rows, &mut model), 1);
    harness.io.now += Duration::from_secs(3);
    assert!(harness.io.now > witness.candidate.receipt.deadline);
    harness.push_create(2);
    let mut raw = harness.collect();
    let (mut report, admitted) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    // The later call re-arms a Continued candidate, but finishing it
    // refuses: the sealed marker is already published, so the first
    // birth stays the only seal.
    let rebirth = report
        .take_current()
        .pop()
        .unwrap()
        .into_birth_candidate()
        .expect("the later call re-arms a Continued candidate");
    assert!(
        harness
            .capture
            .finish_birth(
                rebirth,
                None,
                &admitted,
                harness.fixture.binding_for_collected(harness.caller),
                harness.fixture.attachment(),
                &proof,
                &harness.adapter,
                &mut rows,
            )
            .is_err(),
        "the sealed birth refuses its duplicate"
    );
    let (collection, _) = harness.ingest(raw, &admitted);
    assert_eq!(harness.seal(collection, &witness, &mut rows, &mut model), 1);
    assert_eq!(
        harness.capture.router.instances_minted(),
        1,
        "successive seals never observe again"
    );
    let foreign = capture(&harness.io);
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &foreign,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err()
    );
    harness.io.receipt_epochs = Some(CompleteEpochs {
        local: 2,
        global: 0,
        fault: 0,
        sticky: 0,
        record_flags: 0,
    });
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err()
    );
}

/// A birth sealed once (positive control), ready for take twins to
/// drift, race or break its witness.
fn birth_sealed_witness() -> (
    JointBirthHarness,
    RetainedBirthWitness,
    crate::semantics_objects::journal::tests::NativeBirthRows,
) {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (collection, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let (row, control, _) =
        publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let mut model = crate::semantics_objects::ObjectSemantics::new();
    assert_eq!(harness.seal(collection, &witness, &mut rows, &mut model), 1);
    (harness, witness, rows)
}

/// A retained take survives unattributable global churn: the scan
/// appends a same-partition continuation past the birth, and the
/// take validates against current truth instead of failing the
/// stale receipt forever. The tolerance is counted.
#[test]
fn joint_retained_take_tolerates_same_instance_global_drift() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("same-instance drift tolerates");
    assert_eq!(harness.capture.take_drift_tolerated(), 1);
}

/// A retained take refuses a genuine remap: the local move mints
/// new partitions, so the birth is dead (`WitnessStale`) and only
/// a fresh birth can attribute again. Nothing is tolerated.
#[test]
fn joint_retained_take_refuses_remapped_partitions_as_stale() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.local = 2;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::New]);
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a remap breaks the birth");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::WitnessStale
    );
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
}
