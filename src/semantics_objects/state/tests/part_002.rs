
    // Finding 6 (retirement twin): the consuming seam rejects
    // borrowing a replacement view. A KEM call begins and ends
    // against the live input, joining the original; then a real
    // admitted destroy+create pair retires the original and reuses
    // the equal handle for a new object. Every call travels the
    // real admitted entry/return route in serial order, so no
    // overlap confound exists anywhere; the seam is then consulted
    // with the resulting frozen pending call and live bindings,
    // and it reports StaleOrigin instead of borrowing the
    // replacement. A later use agrees with the current view. The
    // conservative overlap refusal stays covered by item 17.
    #[test]
    fn replacement_view_is_rejected_at_join() {
        use crate::kinds::function_id;
        use crate::semantics_objects::journal::StagingLedger;
        use crate::semantics_objects::{
            CallKey, CompleteInputPrefix, CompletedFact, HandleInput, MechanismEvidence,
            ObjectDomain, ObjectEffect, ObjectHandle, ObjectSemantics, OriginFact, RefCut,
            ResultSlot, SessionHandle, SlotScope,
        };
        use pkcs11_types::CkRv;
        let domain = ObjectDomain::reference(1, 1, 1, 1, 1);
        let mut model = ObjectSemantics::new();
        model.register_domain(domain).expect("domain registers");
        let mut ledger = StagingLedger::new();
        let session = SessionHandle::new(7).unwrap();
        let input = ObjectHandle::new(0xA11CE).unwrap();
        let output = ObjectHandle::new(0xB0B).unwrap();
        let output2 = ObjectHandle::new(0xB0C).unwrap();
        let scope = SlotScope::reference_known(3, 1);
        let origin = |cut: u64, key: u64, function: u32, inputs| OriginFact {
            domain,
            cut: RefCut::reference(cut),
            key: CallKey::reference(key),
            entry_ns: 100 + cut,
            function,
            session: HandleInput::Value(session),
            inputs,
            requested: [None, None],
            entry_mechanism: MechanismEvidence::Value(0x17),
            scope,
            entry_output: crate::semantics_objects::OutputEvidence::NonNull,
            thread: cut,
        };
        let completed = |cut: u64, results| CompletedFact {
            cut: RefCut::reference(cut),
            end_ns: 200 + cut,
            rv: CkRv::OK.0,
            return_mechanism: MechanismEvidence::Value(0x17),
            results,
            session_out: HandleInput::Value(session),
            found: crate::semantics_objects::FindResult::NotCaptured,
            attributes: None,
            thread: cut,
        };
        let settle_to = |model: &mut ObjectSemantics, ledger: &mut StagingLedger, cut: u64| {
            model.settle(
                CompleteInputPrefix::reference(
                    domain,
                    RefCut::reference(cut),
                    &[],
                    Some(RefCut::reference(0)),
                ),
                ledger,
            )
        };
        let create = function_id("C_CreateObject").unwrap();
        let destroy = function_id("C_DestroyObject").unwrap();
        let encap = function_id("C_EncapsulateKey").unwrap();
        // Create the input and settle it: the end first-observes
        // session 7 and mints the original view.
        let token = model
            .begin(
                origin(1, 11, create, [HandleInput::Absent, HandleInput::Absent]),
                &mut ledger,
            )
            .expect("create begins");
        model.complete(
            token,
            completed(2, [ResultSlot::Handle(input), ResultSlot::NotCaptured]),
            &mut ledger,
        );
        settle_to(&mut model, &mut ledger, 2);
        let created: Vec<_> = model.project().objects.iter().map(|view| view.id).collect();
        assert_eq!(created.len(), 1, "one input view exists");
        let original = created[0];
        // The KEM call runs against the live input and joins the
        // original: its authority is real, not staged.
        let kem = model
            .begin(
                origin(
                    3,
                    13,
                    encap,
                    [HandleInput::Value(input), HandleInput::Absent],
                ),
                &mut ledger,
            )
            .expect("KEM begins");
        // Freeze the applied begin directly: settle runs the same
        // production application, but it also prunes a call once
        // its completion applies with no overlap left, so the
        // applied snapshot would be unobservable afterwards.
        // apply_begin is deterministic over admitted state -- the
        // same session, bindings and bootstrap settle would read.
        model.state.apply_begin(kem);
        let frozen = model.state.pending[&kem].clone();
        assert_eq!(
            frozen.snapshot.inputs[0],
            OriginState::Settled(original),
            "the KEM snapshot binds the original input"
        );
        model.complete(
            kem,
            completed(4, [ResultSlot::Handle(output), ResultSlot::NotCaptured]),
            &mut ledger,
        );
        let use_effects = settle_to(&mut model, &mut ledger, 4);
        assert!(
            use_effects.effects.iter().any(|effect| matches!(
                effect,
                ObjectEffect::Referenced { object, .. } if *object == original
            )),
            "the KEM use joins the original input"
        );
        assert!(
            !use_effects
                .effects
                .iter()
                .any(|effect| matches!(effect, ObjectEffect::Unresolved { .. })),
            "the KEM use resolves cleanly"
        );
        // A real admitted destroy retires the original; a real
        // admitted recreate reuses the equal handle.
        let goodbye = model
            .begin(
                origin(
                    5,
                    14,
                    destroy,
                    [HandleInput::Value(input), HandleInput::Absent],
                ),
                &mut ledger,
            )
            .expect("destroy begins");
        model.complete(
            goodbye,
            completed(6, [ResultSlot::NotCaptured, ResultSlot::NotCaptured]),
            &mut ledger,
        );
        let recreate = model
            .begin(
                origin(7, 16, create, [HandleInput::Absent, HandleInput::Absent]),
                &mut ledger,
            )
            .expect("recreate begins");
        model.complete(
            recreate,
            completed(8, [ResultSlot::Handle(input), ResultSlot::NotCaptured]),
            &mut ledger,
        );
        settle_to(&mut model, &mut ledger, 8);
        // Non-vacuity: the equal handle now binds a replacement
        // while the frozen KEM snapshot still names the original.
        let incarnation = frozen.snapshot.session.expect("KEM session settled");
        let replacement = match model.state.domains[&domain]
            .bindings
            .get(&(incarnation, input))
            .copied()
        {
            Some(Binding::View(id)) => {
                assert_ne!(id, original, "the equal handle names a new object");
                id
            }
            other => panic!("the recreate must rebind the equal handle, got {other:?}"),
        };
        // The seam: original-origin against replacement-view
        // rejects with StaleOrigin and joins nothing.
        let mut effects = ObjectEffects::default();
        let joined = model
            .state
            .join_input(&frozen, kem, 0, incarnation, &mut effects);
        assert_eq!(
            joined,
            Err(ObjectGap::StaleOrigin),
            "the seam rejects borrowing the replacement view"
        );
        assert!(
            effects.effects.is_empty(),
            "the rejected join records no effects of its own"
        );
        // Agreement control: a later use after the dust settles
        // joins the current (replacement) view cleanly.
        let later = model
            .begin(
                origin(
                    9,
                    18,
                    encap,
                    [HandleInput::Value(input), HandleInput::Absent],
                ),
                &mut ledger,
            )
            .expect("later use begins");
        model.complete(
            later,
            completed(10, [ResultSlot::Handle(output2), ResultSlot::NotCaptured]),
            &mut ledger,
        );
        let later_effects = settle_to(&mut model, &mut ledger, 10);
        assert!(
            later_effects.effects.iter().any(|effect| matches!(
                effect,
                ObjectEffect::Referenced { object, .. } if *object == replacement
            )),
            "agreement joins the current view"
        );
        assert!(
            !later_effects
                .effects
                .iter()
                .any(|effect| matches!(effect, ObjectEffect::Unresolved { .. })),
            "agreement resolves cleanly"
        );
        // Final ledger: the original keeps exactly its real use and
        // stays retired; the replacement carries exactly the
        // agreement use.
        let views = model.project().objects;
        let stale = views
            .iter()
            .find(|view| view.id == original)
            .expect("the original view survives");
        assert!(
            !matches!(stale.lifetime, Lifetime::Live),
            "the original view stays retired"
        );
        assert_eq!(stale.references, 1, "the original keeps its real use");
        assert_eq!(stale.key_uses, 1, "the original counts its real use");
        let current = views
            .iter()
            .find(|view| view.id == replacement)
            .expect("the replacement view survives");
        assert!(
            matches!(current.lifetime, Lifetime::Live),
            "the replacement view stays live"
        );
        assert_eq!(current.references, 1, "the replacement carries one use");
        assert_eq!(current.key_uses, 1, "the replacement counts one key use");
    }

    // F6: a Settled snapshot whose binding changed before the END
    // freezes Unproven(StaleOrigin), never the replacement.
    #[test]
    fn deferred_mint_stale_binding_yields_unproven() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        fx.next_key += 1;
        fx.next_token += 1;
        let token = CallToken(fx.next_token);
        let call = PendingCall {
            domain: fx.domain,
            key: CallKey::reference(fx.next_key),
            begin: 10,
            begin_thread: 10,
            entry_ns: 100,
            function: target,
            kind: CallKind::Object(ObjectAction::Access),
            session: HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            inputs: [
                HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
                HandleInput::Absent,
            ],
            requested: [None, None],
            derive_protocol: DeriveResultProtocol::Unavailable,
            entry_mechanism: MechClass::Value,
            entry_output: OutputEvidence::NotCaptured,
            scope: SlotScope::Unknown,
            completion: Some(Completion {
                cut: 11,
                end_thread: 11,
                end_ns: 110,
                rv: CkRv::PENDING.0,
                return_mechanism: MechanismEvidence::NotCaptured,
                results: [ResultSlot::NotCaptured, ResultSlot::NotCaptured],
                session_out: HandleInput::Absent,
                found: FindResult::NotCaptured,
                attributes: None,
                malformed: false,
            }),
            fenced: false,
            begin_applied: false,
            end_applied: false,
            snapshot: EMPTY_SNAPSHOT,
        };
        fx.state.pending.insert(token, call);
        fx.state.apply_begin(token);
        assert_eq!(
            fx.state.pending[&token].snapshot.inputs[0],
            OriginState::Settled(fx.object),
            "begin settles the input"
        );
        // The binding changes before the END (close/destroy/recreate).
        fx.state.set_binding(
            fx.domain,
            fx.session,
            ObjectHandle::new(DKEY).unwrap(),
            None,
        );
        let mut effects = ObjectEffects::default();
        let mut ledger = super::super::journal::StagingLedger::new();
        fx.state.apply_end(token, &mut effects, &mut ledger);
        assert!(DeferredFixture::minted(&effects, token), "mint effect");
        let record = fx
            .state
            .deferred_pending
            .get(&(fx.session, target))
            .expect("record stored");
        assert_eq!(
            record.inputs[0],
            DeferredInput::Unproven(ObjectGap::StaleOrigin)
        );
    }

    // F3: an Unknown/NoSession resolution mints the effect but stores
    // no record (no incarnation key exists): permanently unknown.
    #[test]
    fn deferred_mint_unknown_session_stores_nothing() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let (token, effects) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(0x0BAD).unwrap()),
            HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
            target,
        );
        assert!(DeferredFixture::minted(&effects, token), "mint effect");
        assert!(
            fx.state.deferred_pending.is_empty(),
            "no incarnation, no record"
        );
        assert_eq!(fx.state.usage().deferred_origins, 0);
        assert!(
            fx.state.redeem_deferred(token).is_none(),
            "nothing to redeem"
        );
    }

    // Duplicate PENDING for a live (session, target): first wins, the
    // second joins nothing (AmbiguousOutcome), no second record.
    #[test]
    fn deferred_mint_duplicate_key_keeps_first() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let session = HandleInput::Value(SessionHandle::new(DSESSION).unwrap());
        let input = HandleInput::Value(ObjectHandle::new(DKEY).unwrap());
        let (first, _) = fx.pending_access(session, input, target);
        let (second, effects) = fx.pending_access(session, input, target);
        assert!(!DeferredFixture::minted(&effects, second), "no second mint");
        assert!(
            effects.effects.contains(&ObjectEffect::Unresolved {
                call: second,
                reason: ObjectGap::AmbiguousOutcome,
            }),
            "second join stays unknown"
        );
        assert_eq!(fx.state.deferred_pending.len(), 1);
        assert_eq!(
            fx.state.deferred_pending[&(fx.session, target)].ticket,
            first
        );
    }

    // D1: object death marks frozen inputs lost; redeem skips them.
    #[test]
    fn deferred_death_object_marks_lost() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let (token, _) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
            target,
        );
        let mut effects = ObjectEffects::default();
        fx.state.destroy_view(token, fx.object, &mut effects);
        let record = fx
            .state
            .deferred_pending
            .get(&(fx.session, target))
            .expect("record survives object death");
        assert!(
            matches!(record.inputs[0], DeferredInput::Frozen { lost: true, .. }),
            "frozen input lost"
        );
        let redeemed = fx
            .state
            .redeem_deferred(token)
            .expect("consumption still runs once");
        assert!(
            !redeemed
                .effects
                .iter()
                .any(|e| matches!(e, ObjectEffect::Referenced { .. })),
            "lost inputs yield no receipt"
        );
        assert!(fx.state.deferred_pending.is_empty());
    }

    // D2: acting-session death disposes the record on both tables.
    #[test]
    fn deferred_death_session_disposes() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let (token, _) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
            target,
        );
        fx.state
            .detach_deferred(fx.session, target, 42)
            .expect("detaches while live");
        assert_eq!(fx.state.usage().deferred_origins, 1);
        let mut effects = ObjectEffects::default();
        fx.state
            .close_session(fx.session, None, Some(token), &mut effects);
        assert!(
            fx.state.deferred_pending.is_empty() && fx.state.deferred_detached.is_empty(),
            "acting-session death disposes deferred custody"
        );
        assert!(
            fx.state.redeem_deferred(token).is_none(),
            "no redeem after session death"
        );
    }

    // D2 (holder): a non-origin holder's death floats the id (holder
    // None, joinable); the origin record survives.
    #[test]
    fn deferred_death_holder_floats() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let (token, _) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
            target,
        );
        fx.state
            .detach_deferred(fx.session, target, 42)
            .expect("detaches while live");
        let joiner = fx
            .state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 1).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("joiner session opens");
        assert!(fx.state.join_deferred_holder(fx.domain, target, 42, joiner));
        let mut effects = ObjectEffects::default();
        fx.state
            .close_session(joiner, None, Some(token), &mut effects);
        let detached = fx
            .state
            .deferred_detached
            .get(&(fx.domain, known_scope(0, 0), target, AsyncValue::from(42)))
            .expect("record survives holder death");
        assert_eq!(detached.holder, None, "holder floats, still joinable");
        assert_eq!(detached.origin.ticket, token);
    }

    // D3: domain end disposes every deferred record of the domain.
    #[test]
    fn deferred_death_domain_disposes() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let (token, _) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
            target,
        );
        assert_eq!(fx.state.usage().deferred_origins, 1);
        let mut effects = ObjectEffects::default();
        let mut ledger = super::super::journal::StagingLedger::new();
        fx.state
            .end_domain(fx.domain, ObjectGap::Finalize, &mut effects, &mut ledger);
        assert!(
            fx.state.deferred_pending.is_empty() && fx.state.deferred_detached.is_empty(),
            "domain end disposes deferred custody"
        );
        assert!(
            fx.state.redeem_deferred(token).is_none(),
            "no redeem after domain end"
        );
    }

    // R2-D3-7: one domain holds at most 256 deferred records;
    // oldest-first eviction disposes the rest with evidence.
    #[test]
    fn deferred_pressure_evicts_oldest_first() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let mut first_session = None;
        for index in 0..257u64 {
            let word = 1000 + index;
            let session = fx
                .state
                .alloc_session(
                    fx.domain,
                    SessionHandle::new(word).unwrap(),
                    SessionOrigin::Opened,
                    SlotScope::reference_known(0, 0),
                )
                .expect("session opens");
            if index == 0 {
                first_session = Some(session);
            }
            fx.pending_access(
                HandleInput::Value(SessionHandle::new(word).unwrap()),
                HandleInput::Absent,
                target,
            );
        }
        assert_eq!(fx.state.deferred_pending.len(), 256);
        assert_eq!(fx.state.usage().deferred_origins, 256);
        assert!(
            !fx.state
                .deferred_pending
                .contains_key(&(first_session.unwrap(), target)),
            "oldest evicted first"
        );
        assert_eq!(fx.state.gaps.get(&ObjectGap::PendingCapacity), Some(&1));
    }

    // Mixed pending/detached oldest-first order (§§2.2/3.8): detach
    // re-queues the record behind still-pending elders, exactly like
    // S1 — queue A, queue B, detach A, then 255 pendings evicts B on
    // both sides, never the detached A.
    #[test]
    fn deferred_mixed_pending_detached_eviction_matches_s1_order() {
        use crate::semantics_edge::{EdgeSemantics, SemanticCall};

        // S1 reference: the same trace on the real edge reducer.
        let mut edge = EdgeSemantics::default();
        let s1_target = crate::kinds::function_id("C_SignInit").unwrap();
        let s1_call = |function: &str, session: u64, rv: u64| SemanticCall {
            function: function.into(),
            session,
            rv,
            ..SemanticCall::default()
        };
        edge.observe(&s1_call("C_OpenSession", 7, CkRv::OK.0));
        edge.observe(&s1_call("C_SignInit", 7, CkRv::PENDING.0));
        edge.observe(&s1_call("C_SignInit", 8, CkRv::PENDING.0));
        let mut get_id = s1_call("C_AsyncGetID", 7, CkRv::OK.0);
        get_id.target_function = s1_target;
        get_id.async_value = 42;
        edge.observe(&get_id);
        for index in 0..255u64 {
            edge.observe(&s1_call("C_SignInit", 1000 + index, CkRv::PENDING.0));
        }
        // S1 evicts the still-pending B (255 new pendings survive, the
        // detached A survives): the order the model must match.
        assert_eq!(edge.resource_usage().pending_calls, 255);
        assert_eq!(edge.resource_usage().detached_calls, 1);
        assert_eq!(edge.evidence().async_evictions, 1);

        // Model twin: A on the fixture session, B on a second session.
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let (token_a, effects_a) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Absent,
            target,
        );
        assert!(DeferredFixture::minted(&effects_a, token_a));
        let session_b = fx
            .state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 1).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("B session opens");
        let (token_b, effects_b) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION + 1).unwrap()),
            HandleInput::Absent,
            target,
        );
        assert!(DeferredFixture::minted(&effects_b, token_b));
        fx.state
            .detach_deferred(fx.session, target, 42)
            .expect("A detaches");
        let seq_a = fx.state.deferred_detached
            [&(fx.domain, known_scope(0, 0), target, AsyncValue::from(42))]
            .origin
            .sequence;
        let seq_b = fx.state.deferred_pending[&(session_b, target)].sequence;
        assert!(
            seq_a > seq_b,
            "detached A re-queues behind still-pending B (S1 GetID order)"
        );
        for index in 0..255u64 {
            let word = 1000 + index;
            fx.state
                .alloc_session(
                    fx.domain,
                    SessionHandle::new(word).unwrap(),
                    SessionOrigin::Opened,
                    SlotScope::reference_known(0, 0),
                )
                .expect("session opens");
            fx.pending_access(
                HandleInput::Value(SessionHandle::new(word).unwrap()),
                HandleInput::Absent,
                target,
            );
        }
        assert_eq!(fx.state.deferred_pending.len(), 255);
        assert_eq!(fx.state.deferred_detached.len(), 1);
        assert!(
            !fx.state.deferred_pending.contains_key(&(session_b, target)),
            "model evicts B, the oldest still-pending record"
        );
        assert!(
            fx.state.deferred_detached.contains_key(&(
                fx.domain,
                known_scope(0, 0),
                target,
                AsyncValue::from(42),
            )),
            "model keeps the detached A"
        );
        assert_eq!(fx.state.gaps.get(&ObjectGap::PendingCapacity), Some(&1));
        assert_eq!(
            (
                edge.resource_usage().pending_calls,
                edge.resource_usage().detached_calls
            ),
            (
                fx.state.deferred_pending.len(),
                fx.state.deferred_detached.len()
            ),
            "model and S1 retain the same survivor shape"
        );
    }

    // Charge-before-insert (§§2.2/3.8): each deferred record holds
    // a real shared-budget charge for its whole lifetime. An
    // exhausted shared pool refuses the mint with counted evidence —
    // no record, no sequence advance, no growth. Exhaustion is pinned
    // at the pool, never at a ledger-local byte cap, so the refusal
    // exercises the actual shared budget; disposing one record then
    // releases its charge and admits the previously refused mint.
    #[test]
    fn deferred_mint_exhausted_budget_refuses_without_growth() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let pool = SemanticResourcePool::default();
        let mut ledger = super::super::journal::StagingLedger::with_resources(pool.reserver());
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let (token_a, effects_a) = fx.pending_access_with_ledger(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
            target,
            &mut ledger,
        );
        assert!(DeferredFixture::minted(&effects_a, token_a));
        let one = ledger.charged_bytes();
        assert!(one > 0, "the mint holds a real shared-budget charge");
        fx.state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 1).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("B session opens");
        let (token_b, effects_b) = fx.pending_access_with_ledger(
            HandleInput::Value(SessionHandle::new(DSESSION + 1).unwrap()),
            HandleInput::Absent,
            target,
            &mut ledger,
        );
        assert!(DeferredFixture::minted(&effects_b, token_b));
        assert_eq!(fx.state.usage().deferred_origins, 2);
        let full = ledger.charged_bytes();
        assert_eq!(full, 2 * one, "two mints hold real shared-budget charges");
        pool.reference_set_limit(pool.snapshot().charged_bytes);
        fx.state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 2).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("C session opens");
        let sequence_before = fx.state.deferred_sequence;
        let (token_c, effects_c) = fx.pending_access_with_ledger(
            HandleInput::Value(SessionHandle::new(DSESSION + 2).unwrap()),
            HandleInput::Absent,
            target,
            &mut ledger,
        );
        assert!(
            !DeferredFixture::minted(&effects_c, token_c),
            "exhausted mint stores no record"
        );
        assert!(
            effects_c.effects.contains(&ObjectEffect::Unresolved {
                call: token_c,
                reason: ObjectGap::PendingCapacity,
            }),
            "exhausted mint counts capacity evidence"
        );
        assert_eq!(fx.state.usage().deferred_origins, 2);
        assert_eq!(ledger.charged_bytes(), full, "refused mint grows nothing");
        assert_eq!(
            fx.state.deferred_sequence, sequence_before,
            "refused mint advances nothing"
        );
        assert_eq!(fx.state.gaps.get(&ObjectGap::PendingCapacity), Some(&1));
        // Disposing A through session invalidation releases its pool
        // charge eagerly: the ledger drops to B's charge alone, and
        // the previously refused mint is admitted on retry.
        fx.state.invalidate(
            AffectedScope::Session(fx.domain, SessionHandle::new(DSESSION).unwrap()),
            ObjectGap::DeviceLoss,
            &mut ledger,
        );
        assert_eq!(fx.state.usage().deferred_origins, 1);
        assert_eq!(
            ledger.charged_bytes(),
            one,
            "disposing A releases its shared-pool charge"
        );
        let (token_d, effects_d) = fx.pending_access_with_ledger(
            HandleInput::Value(SessionHandle::new(DSESSION + 2).unwrap()),
            HandleInput::Absent,
            target,
            &mut ledger,
        );
        assert!(
            DeferredFixture::minted(&effects_d, token_d),
            "the released charge admits the refused mint on retry"
        );
        assert_eq!(fx.state.usage().deferred_origins, 2);
        assert_eq!(ledger.charged_bytes(), full);
    }

    // The charge moves with the record across detach/Join (same
    // origin ticket, no recharge) and releases on consumption,
    // readmitting one remint under a capped budget.
    #[test]
    fn deferred_charge_moves_with_record_and_releases_on_consume() {
        let mut fx = DeferredFixture::new();
        let mut ledger = super::super::journal::StagingLedger::new();
        let target = fx.target("C_SignInit");
        let (token_a, effects_a) = fx.pending_access_with_ledger(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
            target,
            &mut ledger,
        );
        assert!(DeferredFixture::minted(&effects_a, token_a));
        fx.state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 1).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("B session opens");
        let (token_b, effects_b) = fx.pending_access_with_ledger(
            HandleInput::Value(SessionHandle::new(DSESSION + 1).unwrap()),
            HandleInput::Absent,
            target,
            &mut ledger,
        );
        assert!(DeferredFixture::minted(&effects_b, token_b));
        let full = ledger.charged_bytes();
        assert!(full > 0, "two mints hold real shared-budget charges");
        assert_eq!(
            ledger.roles_for_test()[2],
            2,
            "both charges sit in the Model role"
        );
        ledger.set_byte_limit(full);
        fx.state
            .detach_deferred(fx.session, target, 42)
            .expect("A detaches");
        assert_eq!(
            ledger.charged_bytes(),
            full,
            "detach moves the charge, never doubles it"
        );
        assert_eq!(ledger.roles_for_test()[2], 2);
        let joiner = fx
            .state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 2).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("joiner session opens");
        assert!(fx.state.join_deferred_holder(fx.domain, target, 42, joiner));
        assert_eq!(
            ledger.charged_bytes(),
            full,
            "join moves the charge, never doubles it"
        );
        assert!(fx.state.redeem_deferred(token_a).is_some());
        fx.state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 3).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("C session opens");
        let (token_c, effects_c) = fx.pending_access_with_ledger(
            HandleInput::Value(SessionHandle::new(DSESSION + 3).unwrap()),
            HandleInput::Absent,
            target,
            &mut ledger,
        );
        assert!(
            DeferredFixture::minted(&effects_c, token_c),
            "consuming A frees its charge for one remint"
        );
        assert_eq!(fx.state.usage().deferred_origins, 2);
        assert_eq!(ledger.charged_bytes(), full);
        assert_eq!(ledger.roles_for_test()[2], 2);
    }

    // Session-death disposal releases the record's charge: a remint
    // fits under the same cap the disposed record filled.
    #[test]
    fn deferred_disposal_releases_budget_for_remint() {
        let mut fx = DeferredFixture::new();
        let mut ledger = super::super::journal::StagingLedger::new();
        let target = fx.target("C_SignInit");
        let (token_a, effects_a) = fx.pending_access_with_ledger(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
            target,
            &mut ledger,
        );
        assert!(DeferredFixture::minted(&effects_a, token_a));
        let one = ledger.charged_bytes();
        assert!(one > 0, "the mint holds a real shared-budget charge");
        ledger.set_byte_limit(one);
        let mut effects = ObjectEffects::default();
        fx.state
            .close_session(fx.session, None, Some(token_a), &mut effects);
        assert_eq!(fx.state.usage().deferred_origins, 0);
        fx.state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 1).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("B session opens");
        let (token_b, effects_b) = fx.pending_access_with_ledger(
            HandleInput::Value(SessionHandle::new(DSESSION + 1).unwrap()),
            HandleInput::Absent,
            target,
            &mut ledger,
        );
        assert!(
            DeferredFixture::minted(&effects_b, token_b),
            "disposing A frees its charge for one remint"
        );
        assert_eq!(fx.state.usage().deferred_origins, 1);
        assert_eq!(ledger.charged_bytes(), one);
    }
