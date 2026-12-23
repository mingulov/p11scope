
impl Scene {
    fn new(image: ImageIdentity) -> Self {
        Self::new_with_limits(image, JournalLimits::policy())
    }

    fn new_with_limits(image: ImageIdentity, limits: JournalLimits) -> Self {
        let descriptors = publish_object_descriptors();
        assert!(verify_object_descriptors(&descriptors));
        let mut scene = Self {
            adapter: JournalAdapter::new(limits),
            model: ObjectSemantics::new(),
            descriptors,
            fixture: AttestationFixture::new(image),
            retained_events: crate::events::EventsDomain::test_standin(7),
            pending_claims: VecDeque::new(),
            paired_admissions: BTreeMap::new(),
        };
        // The Session sealed before journal work: the adapter
        // starts under the observed closure.
        scene.install_observed_closure();
        scene
    }

    fn attest(&mut self) -> JournalDomainProof {
        self.attest_session_function(SESSION, "C_CreateObject")
    }

    /// This scene's sealed attachment: the closure generation's
    /// observed source for installs, grants and audits.
    fn attachment(&self) -> &crate::attach::AttachedSemanticSet {
        self.fixture.attachment()
    }

    /// The observed closure generation all scene seals run under.
    fn closure_generation(&self) -> u64 {
        self.attachment().generation()
    }

    /// Install the observed closure grant: every seal helper runs
    /// under the sealed attachment's generation, never a supplied
    /// integer. Best-effort (a newer installed generation stays:
    /// stale-closure tests rely on the refusal that follows).
    fn install_observed_closure(&mut self) {
        let grant = SessionClosureGrant::observe(self.attachment());
        let _ = self.adapter.install_closure_grant(&grant);
    }

    /// Attest `n` admissions for one key: every staged call needs
    /// its H3 admission claim, and counts accumulate per
    /// fingerprint. Each admission carries a distinct H0 token.
    fn attest_calls(&mut self, n: usize) -> JournalDomainProof {
        assert!(n > 0, "attest at least one call");
        let mut proof = self.attest();
        for _ in 1..n {
            proof = self.attest();
        }
        proof
    }

    /// Attest one admission for a chosen function: the staged
    /// call's H3-routed return for that function's fingerprint.
    fn attest_function(&mut self, name: &str) -> JournalDomainProof {
        self.attest_session_function(SESSION, name)
    }

    /// Attest `n` admissions for a chosen function.
    fn attest_function_n(&mut self, name: &str, n: usize) -> JournalDomainProof {
        assert!(n > 0, "attest at least one call");
        let mut proof = self.attest_function(name);
        for _ in 1..n {
            proof = self.attest_function(name);
        }
        proof
    }

    /// Attest one admission for a chosen session word and function.
    fn attest_session_function(&mut self, session: u64, name: &str) -> JournalDomainProof {
        // Bind the key separately from the paired physical invocation.
        // Zero-duration binding grants no journal call claim.
        let admitted = self.fixture.admit_session_function(session, name);
        let proof = self.adapter.attest_key(&admitted).expect("key attests");
        self.pending_claims.push_back((name.into(), session));
        proof
    }

    /// Build paired original inputs before normal routed admission.
    /// H8 algorithm fixtures deliberately substitute the I/O here;
    /// this is not the N1a production-ingress acceptance driver.
    fn prepare_claims(&mut self) {
        let image = (self.fixture.image.task_cookie, self.fixture.image.exec_id);
        if self.adapter.is_tainted(image) {
            return;
        }
        let mut inputs: Vec<(u64, u32, Event)> = self
            .adapter
            .staged.open
            .values()
            .filter(|entry| entry.image == image && entry.converted_ticket.is_none())
            .map(|entry| {
                let event = entry
                    .end
                    .map(|end| end.end.payload_base().event)
                    .unwrap_or_else(|| original_for_validated_begin(&entry.begin));
                (entry.begin_ordinal, entry.function, event)
            })
            .collect();
        inputs.extend(
            self.adapter
                .staged.refused
                .iter()
                .filter(|entry| entry.image == image)
                .map(|entry| {
                    (
                        entry.cut,
                        entry.function,
                        Event {
                            ts_ns: entry.entry_ns + 100,
                            duration_ns: 100,
                            pid_tgid: entry.pid_tgid,
                            session: entry.session,
                            slot_id: entry.slot_id,
                            mechanism: entry.mechanism,
                            flags: entry.flags,
                            slot: entry.slot,
                            user_type: entry.user_type,
                            capture: entry.capture,
                            image: ImageIdentity {
                                task_cookie: image.0,
                                exec_id: image.1,
                            },
                            ..Event::default()
                        },
                    )
                }),
        );
        self.admit_paired_inputs(inputs);
    }

    fn admit_paired_inputs(&mut self, mut inputs: Vec<(u64, u32, Event)>) {
        inputs.sort_by_key(|input| input.0);
        for (cut, function, event) in inputs {
            if self.paired_admissions.contains_key(&cut) {
                continue;
            }
            let Some(index) = self.pending_claims.iter().position(|(name, session)| {
                function_id(name) == function && *session == event.session
            }) else {
                continue;
            };
            let (name, _) = self
                .pending_claims
                .remove(index)
                .expect("selected fixture input");
            let admitted = self.fixture.admit_original_event(&name, event);
            self.adapter
                .attest_key(&admitted)
                .expect("paired input admits");
            self.paired_admissions.insert(cut, admitted.h0_ordinal());
        }
    }

    /// Explicit scripted wire inputs are paired before routed H0
    /// admission and collection. This is an algorithm/drain fixture,
    /// not the outstanding N1a production single-cursor driver.
    fn prepare_record_claims(&mut self, records: &[Vec<u8>]) {
        let decoded: Vec<_> = records
            .iter()
            .enumerate()
            .filter_map(|(index, bytes)| {
                decode_journal_record(bytes, &self.descriptors)
                    .map(|record| (self.adapter.stream.consumed_through + index as u64 + 1, record))
            })
            .collect();
        let inputs = decoded
            .iter()
            .filter_map(|(cut, record)| {
                let JournalRecord::Begin(begin) = record else {
                    return None;
                };
                if (begin.image_cookie(), begin.image_exec())
                    != (self.fixture.image.task_cookie, self.fixture.image.exec_id)
                {
                    return None;
                }
                let event = decoded
                    .iter()
                    .find_map(|(_, record)| {
                        let JournalRecord::End(end) = record else {
                            return None;
                        };
                        (end.thread() == begin.thread() && end.sequence() == begin.sequence())
                            .then(|| end.payload_base().event)
                    })
                    .unwrap_or_else(|| original_for_validated_begin(begin));
                Some((*cut, begin.descriptor() - 1, event))
            })
            .collect();
        self.admit_paired_inputs(inputs);
    }

    fn admit_other_end(
        &mut self,
        other: &mut AttestationFixture,
        name: &str,
        end: &[u8],
    ) -> JournalDomainProof {
        let JournalRecord::End(end) = decode_journal_record(end, &self.descriptors).unwrap() else {
            panic!("paired END")
        };
        // These algorithm fixtures model one H0 allocator across
        // two admitted callers. Advance the input allocator before
        // normal admission; no admitted identity is rewritten.
        other.next_token = other.next_token.max(self.fixture.next_token);
        let admitted = other.admit_original_event(name, end.payload_base().event);
        self.fixture.next_token = other.next_token;
        self.adapter
            .attest_key(&admitted)
            .expect("paired sibling return attests")
    }

    /// This scene's retained drain producers: its fixture's
    /// minted native domain plus its retained test EVENTS domain.
    fn producers(&self) -> crate::attach::SessionDrainProducers {
        crate::attach::SessionDrainProducers::test_pair(
            self.fixture.domain(),
            self.retained_events.clone(),
        )
    }

    /// Mint the Session's drain↔domain association from its own
    /// retained producer pair plus an admission. The joint tick
    /// calls the same mint in production.
    fn mint_drain_grant(&mut self) -> SessionDrainGrant {
        let admitted = self.fixture.admit();
        SessionDrainGrant::observe(&self.producers(), &admitted)
            .expect("the scene's own admission mints")
    }

    /// Session authority binds this scene's retained drain to the
    /// attested native domain, before any collection: the joint
    /// tick's bind step. The domain must have attested first.
    fn bind_session_drain(&mut self) {
        let grant = self.mint_drain_grant();
        self.adapter
            .bind_session_drain(&grant)
            .expect("session drain binds");
    }

    fn ingest(&mut self, bytes: &[u8]) -> JournalDisposition {
        use p11scope_ebpf_common::object_journal::decode_journal_record;
        let record = decode_journal_record(bytes, &self.descriptors).expect("test bytes decode");
        self.adapter.ingest_any(JournalIngestItem::Journal(record))
    }

    fn ingest_ordinary(&mut self, event: Event) -> JournalDisposition {
        let decoded = crate::events::DecodedEventRecord {
            joint_resource: None,
            base: crate::semantic_capture::event_record_with_routing(
                event,
                InstanceStamp::default(),
                0,
            ),
            object: None,
        };
        self.adapter
            .ingest_any(JournalIngestItem::Ordinary(decoded))
    }

    /// Lower-level ordinal/chain algorithm input only. The actual H0
    /// admission/cut acceptance is exercised by the retained-birth rig.
    fn ingest_algorithm_quiet(&mut self, event: Event) -> JournalDisposition {
        let decoded = crate::events::DecodedEventRecord {
            joint_resource: None,
            base: crate::semantic_capture::event_record_with_routing(
                event,
                InstanceStamp::default(),
                0,
            ),
            object: None,
        };
        self.adapter
            .ingest_any_from_raw(JournalIngestItem::Ordinary(decoded), None, true)
    }

    fn audit(&mut self) -> JournalAuditReceipt {
        self.prepare_claims();
        JournalAuditReceipt::scripted(
            7,
            7,
            None,
            0,
            H3DispositionEvidence::scripted_clean(self.fixture.next_token),
            self.closure_generation(),
        )
    }

    fn seal(&mut self, bootstrap: &BootstrapReceipt) -> Result<SealSuccess, SealFailure> {
        self.install_observed_closure();
        let frontier = self.adapter.consumed_frontier();
        let audit = self.audit();
        let fresh = SessionBirthEvidence::scripted_for_receipt(bootstrap);
        self.seal_explicit(&audit, bootstrap, frontier, fresh)
    }

    /// One seal under an explicit fault epoch: for post-void
    /// resumptions, whose cumulative baseline advanced past the
    /// default steady epoch.
    fn seal_at(
        &mut self,
        bootstrap: &BootstrapReceipt,
        epoch: u64,
    ) -> Result<SealSuccess, SealFailure> {
        self.install_observed_closure();
        self.prepare_claims();
        let frontier = self.adapter.consumed_frontier();
        let audit = JournalAuditReceipt::scripted(
            epoch,
            epoch,
            None,
            0,
            H3DispositionEvidence::scripted_clean(self.fixture.next_token),
            self.closure_generation(),
        );
        let fresh = SessionBirthEvidence::scripted_for_receipt(bootstrap);
        self.seal_explicit(&audit, bootstrap, frontier, fresh)
    }

    /// One seal against an explicit audit: the seal-time native
    /// cell reads the audited epoch (a steady collection), so only
    /// the audit's own evidence decides. Tests pinning seal-time
    /// moves call the adapter directly with their own cell.
    fn seal_explicit(
        &mut self,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        fresh: SessionBirthEvidence,
    ) -> Result<SealSuccess, SealFailure> {
        self.install_observed_closure();
        self.prepare_claims();
        let cell = ScriptedFaultCell::steady(audit.fault_after);
        let mut births = ScriptedBirthSource::once(fresh);
        self.adapter.seal(
            &mut self.model,
            audit,
            bootstrap,
            frontier,
            &mut births,
            &cell,
        )
    }

    fn bootstrap(&self, proof: JournalDomainProof, birth_cut: u64) -> BootstrapReceipt {
        BootstrapReceipt::scripted(
            proof,
            BirthKind::ExecMarker,
            birth_cut,
            self.closure_generation(),
        )
    }

    /// One production collection over scripted ring bytes: the real
    /// dispatch poll, real decode, real malformed accounting and the
    /// scripted fault cell. Binds the scene drain first (the joint
    /// tick's bind step; idempotent across collections). The drain
    /// runs over this scene's own retained EVENTS identity.
    fn collect_records(
        &mut self,
        records: Vec<Vec<u8>>,
        fault: &impl FaultEpoch,
    ) -> JournalCollection {
        self.bind_session_drain();
        self.prepare_record_claims(&records);
        let bound = records.len();
        let mut drain = crate::events::EventDrain::over_test_domain(
            crate::events::ScriptedRecords::records(records, bound),
            self.retained_events.id(),
        );
        self.adapter.collect_from_drain(
            &mut drain,
            &self.descriptors,
            Some(bound),
            fault,
            self.fixture.h0_allocated_below(),
        )
    }

    /// One seal from a real collection: H3 disposition covers the
    /// consumed frontier, closure observed from the attachment.
    fn seal_collected(
        &mut self,
        bootstrap: &BootstrapReceipt,
        collection: &JournalCollection,
    ) -> Result<SealSuccess, SealFailure> {
        let h3 = H3DispositionEvidence::scripted_clean(self.fixture.next_token);
        let mut source = ScriptedH3Source::once(h3);
        let audit =
            JournalAuditReceipt::collect(collection, &mut source, self.closure_generation());
        let frontier = self.adapter.consumed_frontier();
        let fresh = SessionBirthEvidence::scripted_for_receipt(bootstrap);
        self.seal_explicit(&audit, bootstrap, frontier, fresh)
    }

    /// One bounded dispatch drain to a stop: the real proven-Q poll
    /// with both consumers ingesting in delivery order.
    fn drain_bounded_to<S: crate::events::BoundedRecordSource>(
        &mut self,
        drain: &mut crate::events::EventDrain<S>,
        stop: usize,
    ) -> anyhow::Result<(bool, bool)> {
        let staged = std::cell::RefCell::new(Vec::new());
        let outcome = crate::events::poll_dispatched_records_to_position(
            drain,
            stop,
            None,
            &self.descriptors,
            |decoded| {
                staged
                    .borrow_mut()
                    .push(JournalIngestItem::Ordinary(decoded));
                std::ops::ControlFlow::Continue(())
            },
            |record| {
                staged.borrow_mut().push(JournalIngestItem::Journal(record));
                std::ops::ControlFlow::Continue(())
            },
        )?;
        for item in staged.take() {
            self.adapter.ingest_any(item);
        }
        Ok(outcome)
    }
}

/// The scripted equivalent of the session's mmapable fault cell:
/// steady, sequenced (for mid-tick changes) or failing reads, with
/// the production saturation rule mirrored exactly.
struct ScriptedFaultCell {
    values: Vec<u64>,
    at: std::cell::Cell<usize>,
    fail: bool,
}

impl ScriptedFaultCell {
    fn steady(epoch: u64) -> Self {
        Self {
            values: vec![epoch],
            at: std::cell::Cell::new(0),
            fail: false,
        }
    }

    fn sequence(values: Vec<u64>) -> Self {
        Self {
            values,
            at: std::cell::Cell::new(0),
            fail: false,
        }
    }

    fn failing() -> Self {
        Self {
            values: vec![0],
            at: std::cell::Cell::new(0),
            fail: true,
        }
    }
}

impl FaultEpoch for ScriptedFaultCell {
    fn fault_epoch(&self) -> Result<u64, FaultReadError> {
        if self.fail {
            return Err(FaultReadError::Unreadable);
        }
        let index = self.at.get().min(self.values.len() - 1);
        self.at.set(self.at.get() + 1);
        let epoch = self.values[index];
        if epoch > u64::from(u32::MAX) {
            return Err(FaultReadError::Saturated);
        }
        Ok(epoch)
    }
}

/// A scripted ring that goes BUSY on schedule through the real reader
/// seams: `busy_after` injects one live-path stall (the poll ends with
/// the cursor held, like Aya's BUSY skip) after that many records,
/// and `pending_before` injects that many bounded-path Pending
/// outcomes before items flow.
struct BusyScript {
    queue: std::collections::VecDeque<Vec<u8>>,
    taken: usize,
    busy_after: Option<usize>,
    busy_done: bool,
    pending_before: usize,
    discarded: u64,
    /// (taken count, bump): when `taken` reaches the count mid-poll
    /// the reader reports the bump as freshly consumed discards,
    /// modelling the Aya reader's counting consume.
    discard_bump: Option<(usize, u64)>,
    discard_bumped: bool,
}

impl BusyScript {
    fn new(records: Vec<Vec<u8>>) -> Self {
        Self {
            queue: records.into(),
            taken: 0,
            busy_after: None,
            busy_done: false,
            pending_before: 0,
            discarded: 0,
            discard_bump: None,
            discard_bumped: false,
        }
    }
}

impl crate::events::RecordSource for BusyScript {
    fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
        if !self.busy_done && self.busy_after == Some(self.taken) {
            self.busy_done = true;
            return None;
        }
        let item = self.queue.pop_front()?;
        self.taken += 1;
        if !self.discard_bumped
            && let Some((at, bump)) = self.discard_bump
            && at == self.taken
        {
            self.discard_bumped = true;
            self.discarded += bump;
        }
        Some(item)
    }

    fn discarded(&self) -> u64 {
        self.discarded
    }
}

impl crate::events::BoundedRecordSource for BusyScript {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        aya::maps::ring_buf::RingBufPositions {
            consumer: self.taken * 8,
            producer: (self.taken + self.queue.len()) * 8,
            capacity: 4096,
        }
    }

    fn consumer(&self) -> usize {
        self.taken * 8
    }

    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> anyhow::Result<crate::events::BoundedRecord<impl std::ops::Deref<Target = [u8]> + '_>>
    {
        if self.pending_before > 0 {
            self.pending_before -= 1;
            return Ok(crate::events::BoundedRecord::Pending);
        }
        if self.taken * 8 == stop {
            return Ok(crate::events::BoundedRecord::Reached);
        }
        match self.queue.pop_front() {
            Some(item) => {
                self.taken += 1;
                Ok(crate::events::BoundedRecord::Item(item))
            }
            None => Ok(crate::events::BoundedRecord::Pending),
        }
    }
}

fn image_default() -> ImageIdentity {
    ImageIdentity {
        task_cookie: COOKIE,
        exec_id: EXEC,
    }
}

/// Test-only H3 seal verdict for coordinator drop twins: seal one
/// attested begin/end pair against caller-supplied H3 evidence at
/// the given H0 watermark and report the typed outcome: the seal
/// gap, the H3-loss acknowledgement, the void fence, and the
/// per-key degrade delta (`OutcomeLost` model gaps added by this
/// seal). Both below-watermark outcomes refuse, so the helper
/// always returns a failure tuple; a sealing receipt is a twin
/// bug, never a pass.
pub(crate) fn seal_h3_verdict_for_test(
    h3: H3DispositionEvidence,
    h0_below: u64,
) -> (JournalGap, Option<u64>, Option<u64>, u64) {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let audit =
        JournalAuditReceipt::scripted_h0(7, 7, None, 0, h3, scene.closure_generation(), h0_below);
    let failure = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 evidence below the watermark refuses the seal");
    let degraded = scene.model.project().gap(super::ObjectGap::OutcomeLost) - before;
    (failure.gap, failure.h3_voided, failure.fence, degraded)
}

#[test]
fn object_journal_neutral_vocabulary_is_finite() {
    // Exactly the 41 frozen names, distinct and in plan order.
    assert_eq!(NEUTRAL_S1_FUNCTIONS.len(), 41);
    let mut sorted = NEUTRAL_S1_FUNCTIONS;
    sorted.sort_unstable();
    for pair in sorted.windows(2) {
        assert_ne!(pair[0], pair[1], "neutral names are distinct");
    }
    assert_eq!(NEUTRAL_S1_FUNCTIONS[0], "C_DigestInit");
    assert_eq!(NEUTRAL_S1_FUNCTIONS[40], "C_VerifySignatureFinal");

    for name in NEUTRAL_S1_FUNCTIONS {
        // Exact accepted catalog/descriptor agreement for every name.
        let id = crate::kinds::function_id(name)
            .unwrap_or_else(|| panic!("{name} resolves in the catalog"));
        assert!(
            crate::kinds::descriptor(name).is_some(),
            "{name} has an accepted capture descriptor"
        );
        // No object row: object descriptors retain precedence, so no
        // neutral name may collide with the object policy.
        assert!(
            crate::kinds::object_descriptor(name).is_none(),
            "{name} carries no object descriptor"
        );
        assert!(is_neutral_function(id), "{name} classifies neutral");
    }

    // Prefix-similar and neighboring functions are not neutral by
    // analogy: key-bearing Inits (object), DigestKey (object), Find
    // lifecycle, token init, wrap and message-Init neighbors.
    for name in [
        "C_SignInit",
        "C_SignRecoverInit",
        "C_VerifyInit",
        "C_VerifyRecoverInit",
        "C_EncryptInit",
        "C_DecryptInit",
        "C_MessageSignInit",
        "C_MessageVerifyInit",
        "C_VerifySignatureInit",
        "C_DigestKey",
        "C_FindObjectsInit",
        "C_FindObjects",
        "C_InitToken",
        "C_WrapKey",
        "C_UnwrapKey",
        "C_DeriveKey",
        "C_OpenSession",
        "C_CloseSession",
        "C_Login",
        "C_GetInfo",
        "C_GetFunctionList",
        "C_GenerateRandom",
        "C_SeedRandom",
    ] {
        let id = crate::kinds::function_id(name)
            .unwrap_or_else(|| panic!("{name} resolves in the catalog"));
        assert!(!is_neutral_function(id), "{name} is not neutral");
    }
    // Unknown ordinals are not neutral.
    assert!(!is_neutral_function(u32::MAX));
    assert!(!is_neutral_function(10_000));

    // Object precedence is structural: every object-policy function
    // classifies through the object arm first (checked again by the
    // model's classifier test), so neutral membership can never shadow
    // a key-bearing call.
    for name in [
        "C_CreateObject",
        "C_DestroyObject",
        "C_GetAttributeValue",
        "C_SetAttributeValue",
        "C_SignInit",
        "C_DigestKey",
    ] {
        let id = crate::kinds::function_id(name).expect("catalog");
        assert!(
            p11scope_ebpf_common::object_policy::object_descriptor(id).is_some(),
            "{name} keeps its object row"
        );
        assert!(!is_neutral_function(id));
    }
}

#[test]
fn abandonment_disposable_reads_are_pure_object_reads() {
    // Fix7: per-call abandonment disposal covers neutral S1 plus
    // exactly three pure-read object calls. Each read keeps its
    // object row (query actions only), stays modeled and
    // non-neutral; operation-establishing, operation-feeding,
    // operation-importing and mutating calls never dispose.
    use p11scope_ebpf_common::object_policy::ObjectAction;

    assert_eq!(DISPOSABLE_ABANDONMENT_READS.len(), 3);
    let mut sorted = DISPOSABLE_ABANDONMENT_READS;
    sorted.sort_unstable();
    for pair in sorted.windows(2) {
        assert_ne!(pair[0], pair[1], "disposable reads are distinct");
    }
    for (name, action) in [
        ("C_GetAttributeValue", ObjectAction::GetAttributes),
        ("C_GetObjectSize", ObjectAction::Access),
        ("C_WrapKey", ObjectAction::Access),
    ] {
        let id = crate::kinds::function_id(name).expect("catalog");
        let descriptor = crate::kinds::object_descriptor(name).expect("object row");
        assert_eq!(descriptor.action, action, "{name} keeps its query action");
        assert!(
            crate::semantics_objects::state::is_modeled_function(id),
            "{name} stays modeled"
        );
        assert!(!is_neutral_function(id), "{name} stays non-neutral");
        assert!(
            abandonment_disposes_per_call(id),
            "{name} disposes per-call"
        );
    }
    // Neutral members still dispose through the same predicate.
    let sign = crate::kinds::function_id("C_Sign").expect("catalog");
    assert!(abandonment_disposes_per_call(sign));
    // Operation-establishing, operation-feeding,
    // operation-importing and mutating calls keep dooming.
    for name in [
        "C_SignInit",
        "C_EncryptInit",
        "C_DigestKey",
        "C_SetOperationState",
        "C_CreateObject",
        "C_DestroyObject",
        "C_CopyObject",
        "C_SetAttributeValue",
        "C_GenerateKey",
        "C_UnwrapKey",
        "C_DeriveKey",
        "C_FindObjects",
        "C_OpenSession",
        "C_Login",
    ] {
        let id = crate::kinds::function_id(name).expect("catalog");
        assert!(
            !abandonment_disposes_per_call(id),
            "{name} keeps whole-key doom"
        );
    }
    assert!(!abandonment_disposes_per_call(u32::MAX));
    assert!(!abandonment_disposes_per_call(10_000));
}

#[test]
fn object_journal_abandon_reason_matrix_is_finite() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_ABI_REFUSED, JOURNAL_REASON_ENTRY_COLLISION, JOURNAL_REASON_EXEC_EXIT,
        JOURNAL_REASON_IDENTITY_REFUSED, JOURNAL_REASON_INSERT_FAILED,
        JOURNAL_REASON_PARTIAL_TRANSACTION, JOURNAL_REASON_SCOPE_LOST, JOURNAL_REASON_STOP_CLEANUP,
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
    };
    // Eight unbounded reasons, one bounded-witness candidate, in frozen
    // code order; every code has a finite wire label.
    let unbounded = [
        (JOURNAL_REASON_ENTRY_COLLISION, 1u32),
        (JOURNAL_REASON_INSERT_FAILED, 2),
        (JOURNAL_REASON_SCOPE_LOST, 3),
        (JOURNAL_REASON_ABI_REFUSED, 4),
        (JOURNAL_REASON_IDENTITY_REFUSED, 5),
        (JOURNAL_REASON_EXEC_EXIT, 6),
        (JOURNAL_REASON_STOP_CLEANUP, 7),
        (JOURNAL_REASON_PARTIAL_TRANSACTION, 8),
    ];
    for (code, expected) in unbounded {
        assert_eq!(code, expected);
        assert_eq!(
            abandon_disposition(code),
            Some(AbandonDisposition::UnboundedInvalidation)
        );
        assert!(
            p11scope_ebpf_common::object_journal::reason_name(code).is_some(),
            "reason {code} has a finite label"
        );
    }
    assert_eq!(JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, 9);
    assert_eq!(
        abandon_disposition(JOURNAL_REASON_SYNC_RETURN_RESULT_LOST),
        Some(AbandonDisposition::BoundedWitnessCandidate)
    );
    // Unknown codes have neither disposition nor label.
    for code in [0u32, 10, 99, u32::MAX] {
        assert_eq!(abandon_disposition(code), None);
        assert_eq!(
            p11scope_ebpf_common::object_journal::reason_name(code),
            None
        );
    }
}

const RV_FAILED: u64 = 0x07;

fn rv_pending() -> u64 {
    pkcs11_types::CkRv::PENDING.0
}

fn has_effect(effects: &ObjectEffects, want: &str) -> bool {
    effects.effects.iter().any(|effect| match effect {
        ObjectEffect::Created { .. } => want == "created",
        ObjectEffect::Referenced { .. } => want == "referenced",
        ObjectEffect::FirstObserved { .. } => want == "first-observed",
        ObjectEffect::Destroyed { .. } => want == "destroyed",
        ObjectEffect::Retired { .. } => want == "retired",
        ObjectEffect::Unresolved { .. } => want == "unresolved",
        ObjectEffect::Gap { .. } => want == "gap",
        _ => false,
    })
}
