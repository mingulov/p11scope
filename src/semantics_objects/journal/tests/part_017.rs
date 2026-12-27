
#[test]
fn object_journal_ingest_break_void_fences_every_domain() {
    // Keyrows C1 twin 2: the reshaped void fences the consumed
    // history on EVERY key — registered and unregistered — and
    // records the loss on every model-held domain, without
    // refusing any key. Old proofs stay dead across the re-sync:
    // a seal on the pre-void birth refuses below the fence.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    // A second provider instance on the same image: its own
    // admission authority, hence a distinct key. It attests
    // before any seal converts (a later attestation would meet
    // a sealed image) and never seals (unregistered).
    let mut other = AttestationFixture::new(image_default());
    let unregistered = scene
        .adapter
        .attest_key(&other.admit_session(0x2222_2222_2222_2222))
        .expect("second key attests");
    assert_ne!(
        proof.key, unregistered.key,
        "the twin covers two distinct keys"
    );
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal registers");
    let consumed = scene.adapter.stream.consumed_through;
    let failure = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    assert_eq!(failure.gap, JournalGap::IngestBreakLoss);
    assert_eq!(failure.fence, Some(consumed));
    for (who, key) in [
        ("registered", proof.key),
        ("unregistered", unregistered.key),
    ] {
        let state = scene.adapter.domains.keys.get(&key).expect("fenced key");
        assert_eq!(state.void_fence, consumed, "{who} key fenced");
        assert!(!state.refused, "{who} key not refused");
    }
    assert!(
        scene.adapter.domains.keys[&proof.key].bootstraps.is_empty(),
        "the void clears pinned bootstraps"
    );
    let producers = scene.producers();
    assert!(scene.adapter.bind_resource_producers(&producers));
    let cut = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records(Vec::<Vec<u8>>::new(), 1),
        scene.retained_events.clone(),
    )
    .consumption_cut()
    .expect("an idle drain names its cut");
    scene
        .adapter
        .resolve_birth_cut(&cut, &producers)
        .expect("the linked lane re-syncs");
    assert_eq!(
        scene.adapter.domains.keys[&proof.key].void_fence, consumed,
        "the fence survives the re-sync"
    );
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("the pre-void birth refuses below the fence");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
}

/// Owner-backed harness for scoped-void twins: the real
/// JointCaptureOwner (pool-backed ledger, real preflight) with a
/// standalone attestation fixture and descriptors, so birth/seal
/// setup runs against the owner's own adapter/model and the void
/// runs through the production owner path.
struct OwnerHarness {
    owner: super::joint_driver::JointCaptureOwner,
    pool: crate::semantics_edge::resources::SemanticResourcePool,
    fixture: AttestationFixture,
    descriptors:
        [p11scope_ebpf_common::object_wire::ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
    pending_claims: VecDeque<(String, u64)>,
    paired_admissions: BTreeMap<u64, u64>,
}

impl OwnerHarness {
    fn new(image: ImageIdentity) -> Self {
        Self::new_with_limits(image, JournalLimits::policy())
    }

    fn new_with_limits(image: ImageIdentity, limits: JournalLimits) -> Self {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let descriptors = publish_object_descriptors();
        assert!(verify_object_descriptors(&descriptors));
        let pool = SemanticResourcePool::default();
        let owner = super::joint_driver::JointCaptureOwner::new(limits, pool.reserver());
        let mut harness = Self {
            owner,
            pool,
            fixture: AttestationFixture::new(image),
            descriptors,
            pending_claims: VecDeque::new(),
            paired_admissions: BTreeMap::new(),
        };
        harness.install_observed_closure();
        harness
    }

    fn closure_generation(&self) -> u64 {
        self.fixture.attachment().generation()
    }

    fn install_observed_closure(&mut self) {
        let grant = SessionClosureGrant::observe(self.fixture.attachment());
        let _ = self.owner.adapter_mut().install_closure_grant(&grant);
    }

    fn attest(&mut self) -> JournalDomainProof {
        let admitted = self
            .fixture
            .admit_session_function(SESSION, "C_CreateObject");
        let proof = self
            .owner
            .adapter_mut()
            .attest_key(&admitted)
            .expect("key attests");
        self.pending_claims
            .push_back(("C_CreateObject".into(), SESSION));
        proof
    }

    fn prepare_claims(&mut self) {
        let image = (self.fixture.image.task_cookie, self.fixture.image.exec_id);
        if self.owner.adapter().is_tainted(image) {
            return;
        }
        let mut inputs: Vec<(u64, u32, Event)> = self
            .owner
            .adapter()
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
            self.owner
                .adapter()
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
            self.owner
                .adapter_mut()
                .attest_key(&admitted)
                .expect("paired input admits");
            self.paired_admissions.insert(cut, admitted.h0_ordinal());
        }
    }

    fn ingest(&mut self, bytes: &[u8]) -> JournalDisposition {
        let record = decode_journal_record(bytes, &self.descriptors).expect("test bytes decode");
        self.owner
            .adapter_mut()
            .ingest_any(JournalIngestItem::Journal(record))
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
        self.owner
            .adapter_mut()
            .ingest_any(JournalIngestItem::Ordinary(decoded))
    }

    fn ingest_quiet(&mut self, event: Event) -> JournalDisposition {
        let decoded = crate::events::DecodedEventRecord {
            joint_resource: None,
            base: crate::semantic_capture::event_record_with_routing(
                event,
                InstanceStamp::default(),
                0,
            ),
            object: None,
        };
        self.owner.adapter_mut().ingest_any_from_raw(
            JournalIngestItem::Ordinary(decoded),
            None,
            true,
        )
    }

    /// One seal with paired claims for staged history: the birth
    /// receipt verifies (or re-verifies) against retained truth.
    fn seal_empty(&mut self, bootstrap: &BootstrapReceipt) -> Result<SealSuccess, SealFailure> {
        self.install_observed_closure();
        self.prepare_claims();
        let frontier = self.owner.adapter().consumed_frontier();
        let audit = JournalAuditReceipt::scripted(
            7,
            7,
            None,
            0,
            H3DispositionEvidence::scripted_clean(self.fixture.next_token),
            self.closure_generation(),
        );
        let cell = ScriptedFaultCell::steady(audit.fault_after);
        let mut births =
            ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(bootstrap));
        let (adapter, model) = self.owner.parts();
        adapter.seal(&mut *model, &audit, bootstrap, frontier, &mut births, &cell)
    }
}

#[test]
fn scoped_void_keeps_disjoint_attach_birth_authority() {
    // A sealed AttachObserved receipt on a healthy image survives
    // an unrelated scoped void (stuck session plus shed unbound
    // barrier) through the real owner. The scoped path leaves the
    // healthy key's fence and the global void cut alone, so
    // re-verification must succeed; a stream-wide watermark would
    // refuse it as AttachHistoryBroken.
    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    let shape = begin_bytes(1, 1, create, 0);
    let mut affecting = ordinary_for(&shape, 0);
    affecting.slot = 99;
    affecting.target_function = sign;
    harness.ingest_ordinary(affecting);
    let proof = harness.attest();
    // A second provider instance on the same image: its own
    // admission authority, hence a distinct key (same-image
    // sessions separate by caller/router). It attests before any
    // seal converts (a later attestation would meet a sealed
    // image) and never seals.
    let mut stuck_fixture = AttestationFixture::new(image_default());
    let stuck_admitted = stuck_fixture.admit_session_function(SESSION, "C_CreateObject");
    let stuck_proof = harness
        .owner
        .adapter_mut()
        .attest_key(&stuck_admitted)
        .expect("stuck key attests");
    assert_ne!(
        proof.key, stuck_proof.key,
        "the twin covers two distinct keys"
    );
    let begin = begin_bytes(1, 1, create, 0);
    harness.ingest(&begin);
    harness.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let birth = BootstrapReceipt::attest(
        harness.owner.adapter(),
        &SessionBirthGrant::scripted(
            proof,
            BirthKind::AttachObserved,
            1,
            harness.closure_generation(),
        ),
    )
    .expect("pre-existing image births as attach-observed");
    harness.seal_empty(&birth).expect("healthy receipt seals");
    let fence_before = harness
        .owner
        .adapter()
        .domains.keys
        .get(&proof.key)
        .expect("healthy key")
        .void_fence;
    assert_eq!(
        harness.owner.adapter().voided_through_for_test(),
        0,
        "nothing voided before the scoped break"
    );
    // An unbound barrier the scoped void sheds.
    let barrier_image = (NAMELESS, EXEC + 2);
    let barrier = begin_bytes_image(1, 9, create, 0, barrier_image);
    harness.ingest(&barrier);
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the unbound BEGIN bars seals before the void"
    );
    // Direct fixture ingests mark the stream broken; the watchdog
    // scenario models a linked lane with its stream position
    // intact, so clear the flag before the scoped break.
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = stuck_proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert_eq!(
        harness
            .owner
            .adapter()
            .domains.keys
            .get(&proof.key)
            .expect("healthy key")
            .void_fence,
        fence_before,
        "the healthy key fence stays put across the scoped void"
    );
    assert_eq!(
        harness.owner.adapter().voided_through_for_test(),
        0,
        "the global void cut stays put across the scoped void"
    );
    assert!(
        !harness.owner.adapter().has_seal_barrier(),
        "the scoped void sheds the unbound barrier"
    );
    // The stuck key carries the scoped evidence in its own fence:
    // a below-fence birth refuses while the healthy receipt seals.
    assert_eq!(
        BootstrapReceipt::attest(
            harness.owner.adapter(),
            &SessionBirthGrant::scripted(
                stuck_proof,
                BirthKind::AttachObserved,
                0,
                harness.closure_generation(),
            ),
        ),
        Err(BirthRefusal::BelowVoidFence),
        "the stuck key refuses below its scoped fence"
    );
    harness
        .seal_empty(&birth)
        .expect("the unchanged receipt re-verifies after the scoped void");
}

#[test]
fn scoped_void_keeps_disjoint_absence_birth_authority() {
    // AbsenceAppearance arm: a sealed absence receipt on a healthy
    // image survives an unrelated scoped void through the real
    // owner, like the attach arm above.
    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let shape = begin_bytes(1, 1, create, 0);
    let mut seen = ordinary_for(&shape, 0);
    seen.slot = 99;
    harness.ingest_quiet(seen);
    let proof = harness.attest();
    // A second provider instance on the same image: its own
    // admission authority, hence a distinct key (same-image
    // sessions separate by caller/router). It attests before any
    // seal converts (a later attestation would meet a sealed
    // image) and never seals.
    let mut stuck_fixture = AttestationFixture::new(image_default());
    let stuck_admitted = stuck_fixture.admit_session_function(SESSION, "C_CreateObject");
    let stuck_proof = harness
        .owner
        .adapter_mut()
        .attest_key(&stuck_admitted)
        .expect("stuck key attests");
    assert_ne!(
        proof.key, stuck_proof.key,
        "the twin covers two distinct keys"
    );
    let begin = begin_bytes(1, 1, create, 0);
    harness.ingest(&begin);
    harness.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let birth = BootstrapReceipt::attest(
        harness.owner.adapter(),
        &SessionBirthGrant::scripted(
            proof,
            BirthKind::AbsenceAppearance,
            1,
            harness.closure_generation(),
        ),
    )
    .expect("observed quiet life births as absence");
    harness.seal_empty(&birth).expect("healthy receipt seals");
    let fence_before = harness
        .owner
        .adapter()
        .domains.keys
        .get(&proof.key)
        .expect("healthy key")
        .void_fence;
    // An unbound barrier the scoped void sheds.
    let barrier_image = (NAMELESS, EXEC + 2);
    let barrier = begin_bytes_image(1, 9, create, 0, barrier_image);
    harness.ingest(&barrier);
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the unbound BEGIN bars seals before the void"
    );
    // Direct fixture ingests mark the stream broken; the watchdog
    // scenario models a linked lane with its stream position
    // intact, so clear the flag before the scoped break.
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = stuck_proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert_eq!(
        harness
            .owner
            .adapter()
            .domains.keys
            .get(&proof.key)
            .expect("healthy key")
            .void_fence,
        fence_before,
        "the healthy key fence stays put across the scoped void"
    );
    assert_eq!(
        harness.owner.adapter().voided_through_for_test(),
        0,
        "the global void cut stays put across the scoped void"
    );
    assert!(
        !harness.owner.adapter().has_seal_barrier(),
        "the scoped void sheds the unbound barrier"
    );
    harness
        .seal_empty(&birth)
        .expect("the unchanged receipt re-verifies after the scoped void");
}

#[test]
fn scoped_break_is_retried_after_temporary_pool_refusal() {
    // A scoped void the pool cannot pay for yet keeps its pending
    // break for retry: the refused tick applies nothing (no fence,
    // no wipe) and the next tick, once payable, voids exactly
    // once. Dropping the scope on refusal would let collection
    // resume without the owed fence, wipe or failure.
    use super::joint_driver::{JointVoidScope, RawQuantumRefusal};

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let proof = harness.attest();
    let barrier_image = (NAMELESS, EXEC + 2);
    let barrier = begin_bytes_image(1, 9, create, 0, barrier_image);
    harness.ingest(&barrier);
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the unbound BEGIN bars seals before the void"
    );
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let bound = harness
        .owner
        .void_storage_bound_for_test()
        .expect("finite void bound");
    let snapshot = harness.pool.snapshot();
    let room = snapshot.limit_bytes - snapshot.charged_bytes;
    assert!(room >= bound, "the pool could pay before the hold");
    let hold = harness
        .pool
        .reserver()
        .reserve(room - (bound - 1))
        .expect("the hold leaves the void unpaid");
    let refused = harness.owner.void_ingest_break();
    assert!(
        matches!(refused, Err(RawQuantumRefusal::Resource(_))),
        "the unpaid void refuses with its pool shortage, got {refused:?}"
    );
    assert_eq!(
        harness
            .owner
            .adapter()
            .domains.keys
            .get(&proof.key)
            .expect("stuck key")
            .void_fence,
        0,
        "the refused void fences nothing"
    );
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the refused void wipes nothing"
    );
    drop(hold);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the retried void applies once the pool can pay"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the retried void takes the scoped branch"
    );
    assert!(
        harness
            .owner
            .adapter()
            .domains.keys
            .get(&proof.key)
            .expect("stuck key")
            .void_fence
            > 0,
        "the retried void fences its stuck key"
    );
    assert!(
        !harness.owner.adapter().has_seal_barrier(),
        "the retried void sheds the barrier"
    );
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(false),
        "the void applies exactly once"
    );
}

#[test]
fn a_scoped_void_leaves_the_abandoned_call_of_another_process() {
    // A collision ABANDON on an unbound open is already
    // evidence of a provider effect with no known end. The scoped
    // void is about other processes: it must not erase that
    // evidence, or this process could begin a history past it.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    harness.ingest(&begin);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    harness.owner.adapter_mut().stream.stream_broken = false;
    // No stuck rows survive to name (their history went with the
    // rows).
    harness.owner.break_scoped_after_running_abandon(&[]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    let mut records = harness.owner.adapter().staged.open.values();
    let kept = records.next().expect("the record stays");
    assert_eq!(kept.image, (COOKIE, EXEC));
    assert!(kept.abandon.is_some(), "with its abandonment");
    // The next audit finds a record that nobody can ask for any more.
    let adapter = harness.owner.adapter_mut();
    adapter.refuse_left_over((COOKIE, EXEC));
    let admitted = harness.fixture.admit();
    assert_eq!(
        harness.owner.adapter_mut().attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted),
        "the abandoned image never begins a history"
    );
}

/// The same process gains its key before that audit: the abandoned call is
/// older than the history, and the seal refuses.
#[test]
fn a_history_begun_over_an_abandoned_call_never_seals() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, function_id("C_CreateObject"), 0);
    scene.ingest(&begin);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    scene.ingest(&abandon);
    let proof = scene.attest();
    let bootstrap = scene.bootstrap(proof, 2);
    let outcome = scene.seal(&bootstrap);
    outcome.expect_err("no key is told over the abandoned call");
}

/// One process with keys under two of its programs, and another process.
struct LostCallHarness {
    harness: OwnerHarness,
    own: [JournalDomainProof; 2],
    other: JournalDomainProof,
    _fixtures: Vec<AttestationFixture>,
}

impl LostCallHarness {
    fn new() -> Self {
        let mut harness = OwnerHarness::new(image_default());
        let mut fixtures = Vec::new();
        let mut attest = |task_cookie, exec_id| {
            let mut fixture = AttestationFixture::new(ImageIdentity {
                task_cookie,
                exec_id,
            });
            let admitted = fixture.admit_session_function(SESSION, "C_CreateObject");
            fixtures.push(fixture);
            let adapter = harness.owner.adapter_mut();
            let proof = adapter.attest_key(&admitted).expect("key attests");
            adapter.domains.keys.edit().get_mut(&proof.key).unwrap().model_registered = true;
            proof
        };
        let own = attest(COOKIE, EXEC);
        let other = attest(COOKIE + 1, EXEC);
        // The program it ran after its exec.
        let mut second = own;
        second.key.exec += 1;
        second.key.router += 1;
        let adapter = harness.owner.adapter_mut();
        assert!(adapter.domains.insert_key(second.key));
        let keys = adapter.domains.keys.edit();
        keys.get_mut(&second.key).unwrap().model_registered = true;
        let own = [own, second];
        Self {
            harness,
            own,
            other,
            _fixtures: fixtures,
        }
    }

    fn fence(&self, proof: &JournalDomainProof) -> u64 {
        self.harness.owner.adapter().domains.keys.get(&proof.key).unwrap().void_fence
    }

    /// The process loses a call; one unit of work at a time.
    fn lose_a_call(&mut self) {
        let owner = &mut self.harness.owner;
        owner.adapter_mut().end_histories_of(COOKIE);
        for _ in 0..1_000 {
            assert!(owner.lost_calls_open());
            let (done, spent) = owner.poll_lost_call_ends(1).unwrap();
            assert!(spent <= 1);
            if done {
                assert!(!owner.lost_calls_open());
                return;
            }
        }
        panic!("the ends stand still");
    }
}

/// The lost call may have run in any program of its process, and its record is
/// the last one read. A record nobody can name stays: it still bars.
#[test]
fn a_lost_call_ends_all_keys_of_its_process_at_the_last_record_read() {
    let mut scene = LostCallHarness::new();
    let create = function_id("C_CreateObject");
    for sequence in 1..=3 {
        let image = (NAMELESS, EXEC + 2);
        scene.harness.ingest(&begin_bytes_image(1, sequence, create, 0, image));
    }
    scene.lose_a_call();
    let adapter = scene.harness.owner.adapter();
    let read = adapter.stream.consumed_through();
    assert_eq!(read, 3);
    assert!(adapter.has_seal_barrier(), "the nameless record still bars");
    assert_eq!(scene.own.each_ref().map(|proof| scene.fence(proof)), [read; 2]);
    assert_eq!(scene.fence(&scene.other), 0);
}

/// Another process was voided and no frame has told that yet. Both ends are
/// told by the next frame.
#[test]
fn a_lost_call_keeps_the_untold_end_of_another_process() {
    let mut scene = LostCallHarness::new();
    let create = function_id("C_CreateObject");
    let key = scene.other.key;
    let owner = &mut scene.harness.owner;
    owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(owner.void_ingest_break(), Ok(true));
    let told = owner.pending_void_for_test().unwrap();
    let (first, ended) = (told.fence, told.effects.effects.len());
    let of_the_other = SealFailureScope::AffectedDomains(vec![scene.other.domain()]);
    assert_eq!(told.scope, of_the_other);
    let nameless = begin_bytes_image(1, 1, create, 0, (NAMELESS, EXEC + 2));
    scene.harness.ingest(&nameless);
    scene.lose_a_call();
    let told = scene.harness.owner.pending_void_for_test().unwrap();
    let all = scene.own.iter().chain([&scene.other]);
    let mut all: Vec<_> = all.map(JournalDomainProof::domain).collect();
    all.sort();
    assert_eq!(told.scope, SealFailureScope::AffectedDomains(all));
    assert_eq!(told.gap, JournalGap::H3Loss);
    assert!(told.fence > first);
    assert!(told.effects.effects.len() >= ended);
}

#[test]
fn scoped_preserve_keeps_unclaimed_sibling_on_shared_image() {
    // Two collision abandonments name only the stuck key on a
    // shared image; a live sibling key claims neither shape.
    // Preservation must doom exactly the stuck key against the
    // original liveness basis: the second abandonment must not
    // see the first doom's refusal and retire the healthy
    // sibling as a sole survivor, nor taint the shared image.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let stuck_first = harness.attest();
    let stuck_proof = harness.attest();
    assert_eq!(
        stuck_first.key, stuck_proof.key,
        "the twin pairs two claims on one stuck key"
    );
    let mut sibling_fixture = AttestationFixture::new(image_default());
    let sibling_admitted = sibling_fixture.admit_session_function(SESSION, "C_CreateObject");
    let sibling_proof = harness
        .owner
        .adapter_mut()
        .attest_key(&sibling_admitted)
        .expect("sibling key attests");
    assert_ne!(
        stuck_proof.key, sibling_proof.key,
        "the twin covers two distinct keys"
    );
    for sequence in [1u64, 2] {
        let mut begin = begin_bytes(1, sequence, create, 0);
        put_u64(&mut begin, 80, SESSION);
        assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
        let abandon = abandon_bytes(1, sequence, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
        assert_eq!(
            harness.ingest(&abandon),
            JournalDisposition::AbandonStaged,
            "the collision abandonment stages"
        );
    }
    harness.prepare_claims();
    let image = (COOKIE, EXEC);
    assert!(
        harness.owner.adapter().key_is_live(stuck_proof.key),
        "precondition: the stuck key is live before the void"
    );
    assert!(
        harness.owner.adapter().key_is_live(sibling_proof.key),
        "precondition: the sibling key is live before the void"
    );
    let live = harness.owner.adapter().live_keys_for_image(image);
    assert_eq!(live.len(), 2, "precondition: both keys share liveness");
    let abandoned: Vec<StagedShape> = harness
        .owner
        .adapter()
        .staged.open
        .values()
        .filter(|entry| entry.abandon.is_some())
        .map(shape_of_entry)
        .collect();
    assert_eq!(abandoned.len(), 2, "precondition: two abandonments stage");
    for shape in &abandoned {
        let naming: Vec<JournalDomainKey> = harness
            .owner
            .adapter()
            .claimants_naming(shape)
            .map(|m| {
                m.iter()
                    .filter(|(key, ordinals)| !ordinals.is_empty() && live.contains(key))
                    .map(|(key, _)| *key)
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            naming,
            vec![stuck_proof.key],
            "precondition: the abandoned shape names only the stuck key"
        );
    }
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = stuck_proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert!(
        harness.owner.adapter().proof_refused_for_test(stuck_proof),
        "the stuck key keeps its abandonment refusal"
    );
    assert!(
        !harness
            .owner
            .adapter()
            .proof_refused_for_test(sibling_proof),
        "the unclaimed sibling stays unrefused"
    );
    assert!(
        !harness.owner.adapter().image_tainted_for_test(image),
        "attributed abandonments never taint their shared image"
    );
}

#[test]
fn scoped_preserve_dooms_sole_live_key() {
    // One live key faces its own collision abandonment: the
    // sole survivor is doomed without consulting claims, and
    // the attributed image never taints.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let proof = harness.attest();
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    assert!(
        harness.owner.adapter().key_is_live(proof.key),
        "precondition: the key is live before the void"
    );
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert!(
        harness.owner.adapter().proof_refused_for_test(proof),
        "the sole key keeps its abandonment refusal"
    );
    assert!(
        !harness
            .owner
            .adapter()
            .image_tainted_for_test((COOKIE, EXEC)),
        "an attributed abandonment never taints its image"
    );
}
