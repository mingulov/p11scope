
/// Retained twin: a mark through an older allocation agrees with the
/// audit. The first quantum's admission still owns its exact physical
/// H8 entry when the second quantum ingests, so the seam admits it as
/// retained, the disposition marks it exactly once, and the audit
/// check reports no disagreement.
#[test]
fn joint_retained_older_allocation_mark_agrees_with_audit() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let older = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .unwrap()
        .clone();
    let (ingested1, _proof, grant) = fixture.ingest_with_grant(raw1);
    assert!(
        ingested1.matches_admission(&older),
        "the older admission is the first quantum's own"
    );
    // The second quantum ingests over the same grant without a second
    // prepared batch (the first is still pending): its identity is
    // newer, while the older entry stays open and unclaimed. The tick
    // delivers H0 into the raw; its batch is discarded, since staging
    // would backpressure on the still-pending first batch.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.collect_with_fault(&BirthFault);
    fixture.real.h0.0.borrow_mut().collected = Some(raw2);
    let _batch2 = fixture.real.tick();
    let raw2 = fixture
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .expect("the tick returns the collected raw");
    let ingested2 = raw2
        .ingest(
            fixture
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
            &fixture.producers,
            &grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("the second quantum ingests: {reason:?}"));
    assert!(
        !ingested2.matches_admission(&older),
        "the older admission belongs to the first allocation"
    );
    assert!(
        ingested2.matches_retained_admission(
            &older,
            fixture.real.scene.coordinator.joint_capture().adapter()
        ),
        "the older admission still owns its exact H8 entry"
    );
    {
        let coordinator = &mut fixture.real.scene.coordinator;
        let (_, owner) = coordinator.prepared_joint_parts().unwrap();
        ingested2
            .disposition_s1only_original(owner.adapter_mut(), &fixture.producers, &older)
            .expect("the retained admission marks")
            .consume_for(&older)
            .expect("the mark commits");
    }
    {
        let coordinator = &mut fixture.real.scene.coordinator;
        let (_, owner) = coordinator.prepared_joint_parts().unwrap();
        let refusal = match ingested2.disposition_s1only_original(
            owner.adapter_mut(),
            &fixture.producers,
            &older,
        ) {
            Ok(_) => panic!("the retained entry is already marked"),
            Err(refusal) => refusal,
        };
        assert_eq!(
            refusal,
            RawQuantumRefusal::DispositionMismatch,
            "the retained entry is marked exactly once"
        );
    }
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_s1only_mismatch_detail(ingested2.frontier()),
        None,
        "the retained mark agrees with the audit check"
    );
}

/// Label twin: the audit check names its disagreement. After two
/// quanta, a current-allocation mark agrees at the newer frontier;
/// at the older frontier the same state reports the end check, whose
/// ordinal the older frontier still bounds.
#[test]
fn joint_audit_subject_check_names_the_frontier_disagreement() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, _proof) = fixture.ingest(raw1);
    let frontier1 = ingested1.frontier();
    audit_handoff::claim_and_finish(&mut fixture, &ingested1);
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let current = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .unwrap()
        .clone();
    let (ingested2, _proof2) = fixture.ingest(raw2);
    let frontier2 = ingested2.frontier();
    assert!(
        ingested2.matches_admission(&current),
        "the second admission is the second quantum's own"
    );
    {
        let coordinator = &mut fixture.real.scene.coordinator;
        let (_, owner) = coordinator.prepared_joint_parts().unwrap();
        ingested2
            .disposition_s1only_original(owner.adapter_mut(), &fixture.producers, &current)
            .expect("the current admission marks")
            .consume_for(&current)
            .expect("the mark commits");
    }
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_s1only_mismatch_detail(frontier2),
        None,
        "the mark agrees with the audit check"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_s1only_mismatch_detail(frontier1),
        Some("end_frontier"),
        "the older frontier names its check"
    );
}

/// Counter twin: audits count every call and refusals split by the
/// first running re-arm. Two undisposed audits with a re-arm note
/// between them count 2 audits, 1 refusal before and 1 after.
#[test]
fn joint_audit_subject_counters_split_refusals_by_first_rearm() {
    let mut fixture = JointScene::for_audit(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw = fixture.prepare(1);
    let (ingested, _proof) = fixture.ingest(raw);
    let attached = audit_handoff::attachment(&mut fixture);
    let (ingested, reason) = match fixture.real.scene.coordinator.audit_ingested_quantum(
        ingested,
        &fixture.producers,
        &attached,
        &BirthFault,
    ) {
        Err(refusal) => refusal,
        Ok(_) => panic!("the pre-claim audit refuses undisposed"),
    };
    assert_eq!(
        reason,
        RawQuantumRefusal::H3Undisposed,
        "the pre-claim audit refuses undisposed"
    );
    fixture.real.scene.coordinator.note_joint_running_rearm();
    let (_ingested, reason) = match fixture.real.scene.coordinator.audit_ingested_quantum(
        ingested,
        &fixture.producers,
        &attached,
        &BirthFault,
    ) {
        Err(refusal) => refusal,
        Ok(_) => panic!("the second audit refuses the same way"),
    };
    assert_eq!(
        reason,
        RawQuantumRefusal::H3Undisposed,
        "the second audit refuses the same way"
    );
    let diagnosis = fixture
        .real
        .scene
        .coordinator
        .joint_audit_subject_diagnosis();
    assert_eq!(diagnosis.marks, 0, "no staging mark ran");
    assert_eq!(diagnosis.audits, 2, "both audits count");
    assert_eq!(
        diagnosis.refusals_before_first_rearm, 1,
        "the first refusal predates the re-arm"
    );
    assert_eq!(
        diagnosis.refusals_after_first_rearm, 1,
        "the second refusal follows it"
    );
}

impl JointScene {
    fn new(providers: usize) -> Self {
        Self::from_held(
            HeldProviders::with_functions(
                providers,
                &["C_SignInit", "C_SignUpdate", "C_SignFinal"],
            ),
            None,
        )
    }

    fn for_audit(providers: usize) -> Self {
        let (held, attached) = HeldProviders::with_attachment(
            providers,
            &["C_SignInit", "C_SignUpdate", "C_SignFinal"],
        );
        Self::from_held(held, Some(attached))
    }

    fn from_held(held: HeldProviders, attach: Option<AttestedSubset>) -> Self {
        let real = RealScene::from_held(held);
        let attached = attach.map(|subset| {
            crate::attach::seal_test_attachment(
                subset,
                real.lane.domain(),
                real.lane.subset().pins(),
            )
        });
        let events = EventsDomain::test_standin(0xb301);
        let producers = SessionDrainProducers::test_pair(real.lane.domain(), events.clone());
        Self {
            real,
            producers,
            // Test-only wire: 8,192 records, so saturation tests can
            // stage multi-quantum backlogs (matches the ScriptedRecords
            // ring window; production EVENTS is 32 MiB).
            drain: EventDrain::over_domain(ScriptedRecords::records([], 8192), events),
            attached,
        }
    }

    fn bind(&mut self, pid: u32, image: ImageIdentity, files: &[u32]) -> CallerId {
        let caller = self.real.bind(pid, image, files[0] as usize);
        self.admit_providers(pid, caller, files);
        caller
    }

    /// The table of keys is full from now on.
    fn no_more_keys(&mut self) {
        let coordinator = &mut self.real.scene.coordinator;
        let adapter = coordinator.joint_capture_mut().adapter_mut();
        adapter.no_more_keys_for_test();
    }

    fn admit_providers(&mut self, pid: u32, caller: CallerId, files: &[u32]) {
        for file in files {
            let candidate = self
                .real
                .scene
                .coordinator
                .prepare_legacy_semantic_candidate(caller, self.real.lane.domain())
                .expect("the actual caller retains its original custody");
            assert!(Arc::ptr_eq(
                &candidate.pin(),
                &self.real.h0.0.borrow().io.targets[&pid].0,
            ));
            let slot = self.real.h0.0.borrow().io.slot(*file, "C_SignInit");
            let prepared = self
                .real
                .lane
                .prepare_caller_admission(
                    candidate.pin(),
                    slot,
                    &self.real.modules[*file as usize].0,
                    |bytes| {
                        self.real
                            .scene
                            .coordinator
                            .registry()
                            .reserve_semantic_storage(bytes)
                    },
                )
                .expect("actual H0 receipt and retained provider validate");
            let (receipt, result) = self
                .real
                .scene
                .coordinator
                .consume_semantic_admission(candidate, prepared, None);
            self.real.lane.deliver_admission_receipt(receipt);
            result.expect("the real provider admission consumer accepts this exact file");
            let endpoint = self.real.h0.0.borrow().io.endpoint(slot).unwrap();
            assert!(
                self.real
                    .scene
                    .coordinator
                    .semantic_bindings()
                    .get(caller)
                    .unwrap()
                    .provider_for_endpoint(endpoint)
                    .is_some(),
                "the positive uses actual provider authority, not the legacy reference fallback"
            );
        }
    }

    fn push(&mut self, pid: u32, file: u32, name: &str, sequence: u64) {
        let (begin, end) = self.encoded(pid, file, name, sequence);
        self.drain.source_mut().push_record(begin.to_vec());
        self.drain.source_mut().push_record(end.to_vec());
    }

    /// One original pair for a modeled object function whose END needs
    /// its real object tail (absent tails ride only non-object
    /// functions). Only the two fixture functions used by the
    /// unclaimable-disposal negatives are shaped here.
    fn push_object(&mut self, pid: u32, file: u32, name: &str, sequence: u64) {
        use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_DESTROY, OBJECT_ACTION_GENERATE};
        let (mut begin, _) = self.encoded(pid, file, name, sequence);
        let end = match name {
            "C_DestroyObject" => {
                begin[88..96].copy_from_slice(&0x5151u64.to_le_bytes());
                begin[126] = 1;
                end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 10)
            }
            "C_GenerateKey" => {
                let mut end = end_bytes(&begin, OBJECT_ACTION_GENERATE, 0, ENTRY_NS + 10);
                // A successful generation mints its key: the result
                // word and status the CREATE-only forge leaves zero.
                end[424..432].copy_from_slice(&0x9090_9090_9090_9090u64.to_le_bytes());
                end[506] = 1;
                end
            }
            other => panic!("unsupported object fixture {other}"),
        };
        self.drain.source_mut().push_record(begin.to_vec());
        self.drain.source_mut().push_record(end.to_vec());
    }

    /// One original pair for a modeled object function carrying an
    /// explicit return code. The disposal return-class negatives pose
    /// handle and session errors here.
    fn push_object_with_rv(&mut self, pid: u32, file: u32, name: &str, sequence: u64, rv: u64) {
        let (begin, end) = self.encoded_with_rv(pid, file, name, sequence, rv);
        self.drain.source_mut().push_record(begin.to_vec());
        self.drain.source_mut().push_record(end.to_vec());
    }

    /// One original physical pair; future-END tests retain these bytes only
    /// on the fixture stack until the same cursor actually receives END.
    ///
    /// The BEGIN carries the production entry-time words: the safe entry
    /// leaves a mechanism-bearing call at `MECH_NONE` with no mechanism
    /// capture state, and a call with no session argument
    /// (`C_Initialize`, `C_OpenSession`, `C_CloseAllSessions`,
    /// `C_Finalize`) at the absent word 0 with status 0. The END (and
    /// the H0 original decoded from it) carries the return rewrites of
    /// `capture_return_facts`: the mechanism VALUE, `SESSION_NONE` for a
    /// sessionless call and the returned `C_OpenSession` handle.
    fn encoded(&self, pid: u32, file: u32, name: &str, sequence: u64) -> ([u8; 224], [u8; 632]) {
        self.encoded_with_rv(pid, file, name, sequence, 0)
    }

    fn encoded_with_rv(
        &self,
        pid: u32,
        file: u32,
        name: &str,
        sequence: u64,
        rv: u64,
    ) -> ([u8; 224], [u8; 632]) {
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_PAIR;
        use p11scope_ebpf_common::{MECH_NONE, SESSION_NONE};
        let held = self.real.h0.0.borrow();
        let io = &held.io;
        let image = io.targets[&pid].1;
        let slot = io.slot(file, name);
        let endpoint = io.endpoint(slot).unwrap();
        let (base, epoch, _) = io.scan_input(file);
        let init = name == "C_SignInit";
        let pair = name == "C_GenerateKeyPair";
        let input0 = match name {
            "C_SignInit" => Some((9, 1)),
            "C_GetAttributeValue" => Some((0x6161, 1)),
            _ => None,
        };
        // The mechanism read at return (CKM_RSA_PKCS_KEY_PAIR_GEN is 0).
        let returned_mechanism = match name {
            "C_SignInit" => Some(0x000d_u64),
            "C_GenerateKeyPair" => Some(0),
            _ => None,
        };
        let sessionless = matches!(
            name,
            "C_Initialize" | "C_OpenSession" | "C_CloseAllSessions" | "C_Finalize"
        );
        let mut begin = begin_bytes_shaped(
            u64::from(pid),
            sequence,
            function_id(name),
            0,
            (image.task_cookie, image.exec_id),
            if sessionless { 0 } else { 7 },
            if returned_mechanism.is_some() {
                MECH_NONE
            } else {
                0
            },
            capture::OUTPUT_NON_NULL | capture::MECHANISM_NONE,
            input0,
            None,
            0,
        );
        if sessionless {
            // H7 absent session: word 0, status 0.
            begin[125] = 0;
        }
        begin[24..32].copy_from_slice(&((u64::from(pid) << 32) | u64::from(pid)).to_le_bytes());
        begin[48..56].copy_from_slice(&(sequence * 1_000).to_le_bytes());
        begin[56..64].copy_from_slice(&(base + endpoint.offset).to_le_bytes());
        begin[64..68].copy_from_slice(&epoch.to_le_bytes());
        begin[68..72].fill(0);
        begin[72..76].copy_from_slice(&(io.script.last_health.fault as u32).to_le_bytes());
        begin[76..78].copy_from_slice(&((file + 1) as u16).to_le_bytes());
        begin[104..108].copy_from_slice(&slot.to_le_bytes());
        // The original END retains this START's exact physical interval.
        let end = if name == "C_CreateObject" {
            end_bytes(
                &begin,
                p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE,
                rv,
                ENTRY_NS + 10,
            )
        } else if init {
            end_bytes(&begin, OBJECT_ACTION_ACCESS, rv, ENTRY_NS + 10)
        } else if pair {
            let mut end = end_bytes(&begin, OBJECT_ACTION_PAIR, rv, ENTRY_NS + 10);
            // Two VALUE result handles (public, private), distinct per call.
            end[424..432].copy_from_slice(&(0x9100 + 2 * sequence).to_le_bytes());
            end[432..440].copy_from_slice(&(0x9101 + 2 * sequence).to_le_bytes());
            end[506] = 1;
            end[507] = 1;
            end
        } else if name == "C_GetAttributeValue" {
            end_bytes_getattr(&begin, rv, ENTRY_NS + 10, &[])
        } else {
            end_bytes_absent(&begin, rv, ENTRY_NS + 10)
        };
        // The return rewrites at the END event's session (24 + 32),
        // mechanism (24 + 48) and capture (24 + 280) offsets. A failed
        // return cannot gain the mechanism value.
        let mut end = end;
        if let Some(mechanism) = returned_mechanism
            && p11scope_ebpf_common::return_allows_mechanism(rv)
        {
            end[72..80].copy_from_slice(&mechanism.to_le_bytes());
            end[304..308].copy_from_slice(
                &(capture::OUTPUT_NON_NULL | capture::MECHANISM_VALUE).to_le_bytes(),
            );
        }
        if sessionless {
            let returned =
                if name == "C_OpenSession" && p11scope_ebpf_common::return_allows_mechanism(rv) {
                    7
                } else {
                    SESSION_NONE
                };
            end[56..64].copy_from_slice(&returned.to_le_bytes());
        }
        (begin, end)
    }

    fn prepare(&mut self, count: usize) -> RawJointQuantum {
        self.prepare_with_fault(count, &BirthFault)
    }

    fn prepare_with_fault(
        &mut self,
        count: usize,
        fault: &impl crate::semantics_objects::journal::FaultEpoch,
    ) -> RawJointQuantum {
        let raw = self.collect_with_fault(fault);
        assert_eq!(
            raw.h0_input(self.real.lane.domain(), 64).unwrap().0.len(),
            count
        );
        self.real.h0.0.borrow_mut().collected = Some(raw);
        let batch = self.real.tick();
        self.prepare_batch(batch, count);
        self.real.h0.0.borrow_mut().collected.take().unwrap()
    }

    fn collect_with_fault(
        &mut self,
        fault: &impl crate::semantics_objects::journal::FaultEpoch,
    ) -> RawJointQuantum {
        let reserve = self
            .real
            .scene
            .coordinator
            .registry()
            .semantic_storage_reserver();
        RawJointQuantum::collect_bounded_with_adapter(
            &mut self.drain,
            &publish_object_descriptors(),
            64,
            None,
            fault,
            &self.producers,
            |bytes| reserve.reserve(bytes),
            self.real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
        )
        .expect("actual persistent cursor collection")
    }

    fn prepare_batch(&mut self, batch: SemanticBatch, count: usize) {
        assert_eq!(self.real.h0.0.borrow().last_calls.len(), count);
        self.real.scene.coordinator.stage_semantic_batch(batch);
        self.real
            .scene
            .coordinator
            .prepare_staged_semantic_batch(&mut self.real.lane, None)
            .unwrap();
        assert_eq!(
            self.real
                .scene
                .coordinator
                .prepared_semantic_batch()
                .unwrap()
                .admissions()
                .count(),
            count,
            "every physical original survived actual H0 and current receipt validation"
        );
    }

    fn ingest(&mut self, raw: RawJointQuantum) -> (IngestedRaw, JournalDomainProof) {
        let (ingested, proof, _) = self.ingest_with_grant(raw);
        (ingested, proof)
    }

    fn ingest_with_grant(
        &mut self,
        raw: RawJointQuantum,
    ) -> (IngestedRaw, JournalDomainProof, SessionDrainGrant) {
        let (prepared, owner) = self.real.scene.coordinator.prepared_joint_parts().unwrap();
        let before = owner.adapter().invocation_claims_for_test();
        let input = prepared.next_admission().unwrap();
        let proof = owner.adapter_mut().bind_admitted_key(input).unwrap();
        let grant = SessionDrainGrant::observe(&self.producers, input).unwrap();
        owner.adapter_mut().bind_session_drain(&grant).unwrap();
        let ingested = raw
            .ingest(owner.adapter_mut(), &self.producers, &grant)
            .unwrap_or_else(|(_, reason)| panic!("original ingestion: {reason:?}"));
        assert_eq!(
            owner.adapter().invocation_claims_for_test(),
            before,
            "initial key binding and original raw ingestion grant no invocation claims"
        );
        (ingested, proof, grant)
    }

    fn assert_claims(&self, expected: &[(u64, JournalDomainProof)]) {
        let (count, originals) = self
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test();
        assert_eq!(count, expected.len(), "canonical adapter claim census");
        assert_eq!(
            originals.as_slice(),
            expected,
            "actual stored original ordinals and keys"
        );
    }

    fn finish(&mut self, count: usize, maximum: u64) {
        for _ in 0..count {
            assert!(
                self.real
                    .scene
                    .coordinator
                    .stage_next_prepared_admission(false, true)
            );
        }
        assert!(
            !self
                .real
                .scene
                .coordinator
                .stage_next_prepared_admission(false, true)
        );
        assert!(
            self.real
                .scene
                .coordinator
                .finish_prepared_semantic_batch(&self.real.lane)
        );
        assert!(
            !self
                .real
                .scene
                .coordinator
                .finish_prepared_semantic_batch(&self.real.lane)
        );
        assert!(matches!(
            self.real.scene.coordinator.take_h3_disposition(),
            H3DispositionEvidence::Clean { staged_max, pending_floor: None } if staged_max == maximum
        ));
        self.real
            .scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut self.real.lane))
            .unwrap();
    }
}

#[test]
fn joint_prepared_all_originals_claim_after_actual_ingest_once() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    for (sequence, function) in ["C_SignInit", "C_SignUpdate", "C_SignUpdate", "C_SignFinal"]
        .into_iter()
        .enumerate()
    {
        fixture.push(pid, 0, function, sequence as u64 + 1);
    }
    let raw = fixture.prepare(4);
    fixture.assert_claims(&[]);
    let originals: Vec<_> = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .map(|input| (input.h0_ordinal(), input.s1_facts().function.clone()))
        .collect();
    assert_eq!(
        originals,
        [
            (1, "C_SignInit"),
            (2, "C_SignUpdate"),
            (3, "C_SignUpdate"),
            (4, "C_SignFinal")
        ]
        .map(|(at, name)| (at, name.to_owned()))
    );
    assert!(
        !fixture
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission(false, true)
    );
    assert!(
        !fixture
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.real.lane)
    );
    assert!(matches!(
        fixture.real.scene.coordinator.take_h3_disposition(),
        H3DispositionEvidence::Clean {
            staged_max: 0,
            pending_floor: None
        }
    ));
    let (ingested, proof) = fixture.ingest(raw);
    fixture.assert_claims(&[]);
    for ordinal in 1..=4 {
        let (actual, claim) = fixture
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&fixture.producers, &ingested)
            .unwrap()
            .expect("one original claim");
        assert_eq!(actual, ordinal);
        assert_eq!(claim, Ok(proof));
        fixture.assert_claims(
            &(1..=ordinal)
                .map(|original| (original, proof))
                .collect::<Vec<_>>(),
        );
        assert!(
            !fixture
                .real
                .scene
                .coordinator
                .finish_prepared_semantic_batch(&fixture.real.lane)
        );
        if ordinal != 4 {
            assert!(
                !fixture
                    .real
                    .scene
                    .coordinator
                    .stage_next_prepared_admission(false, true),
                "no original stages before all sibling claim decisions"
            );
        }
    }
    for _ in 0..2 {
        assert!(
            fixture
                .real
                .scene
                .coordinator
                .claim_next_prepared_admission(&fixture.producers, &ingested)
                .unwrap()
                .is_none()
        );
        fixture.assert_claims(
            &(1..=4)
                .map(|original| (original, proof))
                .collect::<Vec<_>>(),
        );
    }
    fixture.finish(4, 4);
    assert_eq!(
        operation_edge_rows(&fixture.real.scene),
        vec![(Some(4), 0, false, 1, 1)]
    );
}
