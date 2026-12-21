
    // Pool-backed disposal twin driver (607b-F3 round 2): mint one
    // deferred origin against the shared pool, pin the pool at its
    // charged baseline, dispose the record through `dispose`, then
    // require the dead charge released AND a subsequent pool
    // admission granted. While the queued ticket lingers, the dead
    // charge denies the intervening admission.
    fn disposal_releases_for_admission(
        dispose: impl FnOnce(&mut DeferredFixture, &mut super::super::journal::StagingLedger),
    ) {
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
        pool.reference_set_limit(pool.snapshot().charged_bytes);
        dispose(&mut fx, &mut ledger);
        assert_eq!(fx.state.usage().deferred_origins, 0);
        let admit = usize::try_from(one).expect("test charge fits");
        assert!(
            pool.reserver().reserve(admit).is_ok(),
            "the released charge admits an intervening pool reservation"
        );
        assert_eq!(
            ledger.charged_bytes(),
            0,
            "disposal releases the dead charge eagerly"
        );
    }

    // Session disposal through invalidation flushes the queued
    // release before returning: no dead charge lingers to deny the
    // next admission.
    #[test]
    fn deferred_session_invalidation_releases_charge_for_admission() {
        disposal_releases_for_admission(|fx, ledger| {
            fx.state.invalidate(
                AffectedScope::Session(fx.domain, SessionHandle::new(DSESSION).unwrap()),
                ObjectGap::DeviceLoss,
                ledger,
            );
        });
    }

    // Domain disposal through removal-class invalidation (the
    // end-domain path) flushes the queued release before returning.
    #[test]
    fn deferred_domain_removal_invalidation_releases_charge_for_admission() {
        disposal_releases_for_admission(|fx, ledger| {
            fx.state
                .invalidate(AffectedScope::Domain(fx.domain), ObjectGap::Exec, ledger);
        });
    }

    // Domain disposal through loss-class invalidation (the
    // clear-and-void path) flushes the queued release before
    // returning.
    #[test]
    fn deferred_domain_loss_invalidation_releases_charge_for_admission() {
        disposal_releases_for_admission(|fx, ledger| {
            fx.state
                .invalidate(AffectedScope::Domain(fx.domain), ObjectGap::Loss, ledger);
        });
    }

    /// I3 for model rows: the resumable domain retirement charges at
    /// most its budget per poll, yields across polls when the domain
    /// holds more rows than one credit, and produces exactly the atomic
    /// disposal's effects, gaps and residual usage (both kinds, several
    /// row counts and per-poll budgets).
    /// I3 on model rows nested under one session: every tombstone the
    /// session holds and every deferred origin it owns is its own leaf,
    /// so no poll clears or disposes more rows than the units it debited
    /// (one-unit and full-credit polls, abandon and void).
    #[test]
    fn domain_retirement_charges_each_session_tombstone_and_deferred_record() {
        let domain = ObjectDomain::reference(1, 1, 1, 1, 1);
        for per_poll in [1usize, 64] {
            for abandon in [true, false] {
                let mut state = ModelState::new(ObjectLimits::policy());
                state.populate_session_tombstones_for_test(domain, 97, 97);
                assert_eq!(state.tombstones, 97);
                let mut ledger = super::super::journal::StagingLedger::new();
                let mut retirement = if abandon {
                    DomainRetirement::abandon(domain)
                } else {
                    DomainRetirement::void(domain, RefCut::reference(40_000))
                };
                let mut effects = ObjectEffects::default();
                let mut polls = 0usize;
                loop {
                    let (tombs, deferred) = (state.tombstones, state.deferred_pending.len());
                    let mut units = per_poll;
                    let done = state.retire_domain_step(
                        &mut retirement,
                        &mut ledger,
                        &mut effects,
                        &mut units,
                    );
                    let debited = per_poll - units;
                    let cleared = tombs - state.tombstones;
                    let disposed = deferred - state.deferred_pending.len();
                    assert!(
                        cleared + disposed <= debited,
                        "per_poll={per_poll} abandon={abandon} poll {polls}: \
                         {cleared} tombstones and {disposed} deferred records \
                         under {debited} units"
                    );
                    polls += 1;
                    assert!(polls < 100_000, "the retirement terminates");
                    if done {
                        break;
                    }
                }
                assert_eq!(state.tombstones, 0, "every tombstone clears");
                assert!(
                    state.deferred_pending.is_empty(),
                    "the dead session's deferred origins dispose"
                );
                assert_eq!(
                    effects
                        .effects
                        .iter()
                        .filter(|effect| matches!(effect, ObjectEffect::SessionEnded { .. }))
                        .count(),
                    1,
                    "the one session ends once"
                );
            }
        }
    }

    #[test]
    fn domain_retirement_cursor_matches_atomic_and_bounds_each_poll() {
        let domain = ObjectDomain::reference(1, 1, 1, 1, 1);
        for rows in [0usize, 1, 63, 64, 65, 97] {
            for per_poll in [1usize, 7, 64] {
                for abandon in [true, false] {
                    let build = || {
                        let mut state = ModelState::new(ObjectLimits::policy());
                        state.populate_domain_rows_for_test(domain, rows);
                        state
                    };
                    let upper = RefCut::reference(40_000);
                    let mut atomic = build();
                    let mut ledger = super::super::journal::StagingLedger::new();
                    let expected = if abandon {
                        atomic.abandon_domain(domain, &mut ledger)
                    } else {
                        atomic.outcome_lost(LostOutcome::Voided(domain, upper), &mut ledger)
                    };
                    let mut sliced = build();
                    let mut ledger = super::super::journal::StagingLedger::new();
                    let mut retirement = if abandon {
                        DomainRetirement::abandon(domain)
                    } else {
                        DomainRetirement::void(domain, upper)
                    };
                    let mut effects = ObjectEffects::default();
                    let mut polls = 0usize;
                    loop {
                        let before = sliced.test_retire_units();
                        let mut units = per_poll;
                        let done = sliced.retire_domain_step(
                            &mut retirement,
                            &mut ledger,
                            &mut effects,
                            &mut units,
                        );
                        let spent = sliced.test_retire_units() - before;
                        assert!(spent <= per_poll, "a poll charges at most its credit");
                        assert_eq!(spent, per_poll - units, "every row is debited");
                        polls += 1;
                        assert!(polls < 100_000, "the retirement terminates");
                        if done {
                            break;
                        }
                        assert_eq!(units, 0, "a poll yields only on an empty credit");
                    }
                    assert!(retirement.done());
                    let rows_total = if abandon { 4 * rows } else { 2 * rows };
                    if rows_total + 2 > per_poll {
                        assert!(polls > 1, "rows={rows} per_poll={per_poll}: yields");
                    }
                    assert_eq!(
                        effects.effects, expected.effects,
                        "rows={rows} abandon={abandon}"
                    );
                    assert_eq!(sliced.gaps, atomic.gaps);
                    assert_eq!(sliced.project().usage, atomic.project().usage);
                    let (a, b) = (&atomic.domains[&domain], &sliced.domains[&domain]);
                    assert_eq!(
                        (a.bootstrap, a.initialized, a.fence_floor, a.generation),
                        (b.bootstrap, b.initialized, b.fence_floor, b.generation)
                    );
                    assert!(b.bindings.is_empty() && b.live_sessions.is_empty());
                    // An abandonment releases every ticket; a void keeps them.
                    assert_eq!(b.keys.len(), if abandon { 0 } else { rows });
                }
            }
        }
    }

    // Domain abandonment flushes the queued release before
    // returning: no dead charge lingers to deny the next admission.
    #[test]
    fn deferred_domain_abandonment_releases_charge_for_admission() {
        disposal_releases_for_admission(|fx, ledger| {
            fx.state.abandon_domain(fx.domain, ledger);
        });
    }

    // Session disposal on the production close path (C_CloseSession
    // end replay) flushes the queued release before returning: no
    // dead charge lingers to deny the next admission.
    #[test]
    fn deferred_close_session_end_releases_charge_for_admission() {
        disposal_releases_for_admission(|fx, ledger| {
            fx.close_session_with_ledger(
                HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
                ledger,
            );
        });
    }

    // Oldest-first eviction releases the evicted record's charge:
    // 258 mints under a 257-charge cap hold exactly 256 live charges.
    #[test]
    fn deferred_eviction_releases_its_charge() {
        let mut fx = DeferredFixture::new();
        let mut ledger = super::super::journal::StagingLedger::new();
        let target = fx.target("C_SignInit");
        let (token_first, effects_first) = fx.pending_access_with_ledger(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Absent,
            target,
            &mut ledger,
        );
        assert!(DeferredFixture::minted(&effects_first, token_first));
        let one = ledger.charged_bytes();
        assert!(one > 0, "the mint holds a real shared-budget charge");
        ledger.set_byte_limit(257 * one);
        let mut first_loop_session = None;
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
                first_loop_session = Some(session);
            }
            let (token, effects) = fx.pending_access_with_ledger(
                HandleInput::Value(SessionHandle::new(word).unwrap()),
                HandleInput::Absent,
                target,
                &mut ledger,
            );
            assert!(
                DeferredFixture::minted(&effects, token),
                "mint {index} fits: eviction frees each overflow charge"
            );
        }
        assert_eq!(fx.state.usage().deferred_origins, 256);
        assert_eq!(
            ledger.charged_bytes(),
            256 * one,
            "every evicted record released its charge"
        );
        assert_eq!(ledger.roles_for_test()[2], 256);
        assert!(
            !fx.state
                .deferred_pending
                .contains_key(&(fx.session, target)),
            "oldest (fixture session) evicted first"
        );
        assert!(
            !fx.state
                .deferred_pending
                .contains_key(&(first_loop_session.unwrap(), target)),
            "second-oldest evicted second"
        );
        assert_eq!(fx.state.gaps.get(&ObjectGap::PendingCapacity), Some(&2));
    }

    // The occupancy estimate counts both deferred maps, like every
    // other retained structure. Measured across consumption (which
    // removes exactly one entry per map and touches no other
    // counted structure), so setup growth cannot leak into the delta.
    #[test]
    fn deferred_state_estimate_counts_deferred_maps() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let (token_a, effects_a) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Absent,
            target,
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
        let (token_b, effects_b) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION + 1).unwrap()),
            HandleInput::Absent,
            target,
        );
        assert!(DeferredFixture::minted(&effects_b, token_b));
        fx.state
            .detach_deferred(fx.session, target, 42)
            .expect("A detaches");
        let pending_entry = size_of::<((SessionIncarnation, u32), DeferredOrigin)>();
        let detached_entry = size_of::<(
            (ObjectDomain, KnownScope, u32, AsyncValue),
            DetachedDeferred,
        )>();
        let live = fx.state.estimate();
        assert_eq!(
            live.deferred_origins,
            pending_entry + detached_entry,
            "the deferred component names its bytes"
        );
        assert!(fx.state.redeem_deferred(token_a).is_some());
        assert!(fx.state.redeem_deferred(token_b).is_some());
        let consumed = fx.state.estimate();
        assert_eq!(consumed.deferred_origins, 0);
        assert_eq!(
            live.occupied_bytes - consumed.occupied_bytes,
            pending_entry + detached_entry,
            "occupied_bytes counts both deferred maps"
        );
    }

    // Full custody chain: mint → detach → join → redeem once with the
    // origin ticket and frozen inputs; no second redeem.
    #[test]
    fn deferred_detach_join_redeem_chain() {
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
        assert!(fx.state.deferred_pending.is_empty());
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
        let detached = fx.state.deferred_detached
            [&(fx.domain, known_scope(0, 0), target, AsyncValue::from(42))];
        assert_eq!(detached.holder, Some(joiner));
        assert_eq!(detached.origin.ticket, token);
        assert_eq!(detached.origin.session, Some(fx.session));
        let redeemed = fx
            .state
            .redeem_deferred(token)
            .expect("live record redeems once");
        let refs: Vec<_> = redeemed
            .effects
            .iter()
            .filter_map(|effect| match effect {
                ObjectEffect::Referenced {
                    call,
                    object,
                    key_use,
                    input,
                    metadata,
                    label,
                    key_type: _,
                    attribution_valid,
                    first_observed: _,
                } => Some((
                    *call,
                    *object,
                    *key_use,
                    *input,
                    *metadata,
                    *label,
                    *attribution_valid,
                )),
                _ => None,
            })
            .collect();
        assert_eq!(refs.len(), 1, "one frozen input redeems one reference");
        let (call, object, key_use, input, metadata, label, valid) = refs[0];
        assert_eq!(call, token, "origin ticket, never the completion's");
        assert_eq!(object, fx.object);
        assert!(key_use);
        assert_eq!(input, Some(0), "holes stay holes");
        let view = fx.state.objects[&fx.object].clone();
        assert_eq!(metadata, ModelState::metadata_flags_of(&view));
        assert_eq!(label, Some(super::KeyLabel::Aes { value_len: 16 }));
        assert!(valid);
        assert!(fx.state.deferred_detached.is_empty());
        assert!(
            fx.state.redeem_deferred(token).is_none(),
            "removal is the once-token"
        );
    }

    // U-4 + first-wins: an occupied detached key refuses the second
    // mint, and an Unknown slot scope refuses to detach at all.
    #[test]
    fn deferred_detach_refuses_occupied_and_unknown_slot() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let (first, _) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Value(ObjectHandle::new(DKEY).unwrap()),
            target,
        );
        fx.state
            .detach_deferred(fx.session, target, 42)
            .expect("first detaches");
        let other = fx
            .state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 1).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("second session opens");
        let (second, _) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION + 1).unwrap()),
            HandleInput::Absent,
            target,
        );
        let sequence_before_refusals = fx.state.deferred_sequence;
        assert_eq!(
            fx.state.detach_deferred(other, target, 42),
            Err(DeferredRefusal::Occupied),
            "same-key remint refuses, first intact"
        );
        assert_eq!(
            fx.state.deferred_sequence, sequence_before_refusals,
            "refused detach advances no sequence"
        );
        assert_eq!(
            fx.state.deferred_detached
                [&(fx.domain, known_scope(0, 0), target, AsyncValue::from(42),)]
                .origin
                .ticket,
            first
        );
        assert!(
            fx.state.deferred_pending.contains_key(&(other, target)),
            "refused mint keeps its pending"
        );
        assert!(fx.state.redeem_deferred(second).is_some());
        // Unknown slot scope: no exact detached key exists.
        let floating = fx
            .state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 2).unwrap(),
                SessionOrigin::FirstObserved,
                SlotScope::Unknown,
            )
            .expect("unknown-scope session opens");
        fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION + 2).unwrap()),
            HandleInput::Absent,
            target,
        );
        // The floating mint above advanced the sequence; the refused
        // detach below must not.
        let sequence_before_unknown_slot = fx.state.deferred_sequence;
        assert_eq!(
            fx.state.detach_deferred(floating, target, 43),
            Err(DeferredRefusal::UnknownSlot)
        );
        assert_eq!(
            fx.state.deferred_sequence, sequence_before_unknown_slot,
            "refused detach advances no sequence"
        );
    }

    // Two known slots, the same target and the same id: each slot's
    // detach succeeds (S1 keys detached ids by slot), and each
    // record redeems once under its own origin ticket.
    #[test]
    fn deferred_detach_scopes_same_id_by_known_slot() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let (first, _) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Absent,
            target,
        );
        fx.state
            .detach_deferred(fx.session, target, 42)
            .expect("first slot detaches");
        let other = fx
            .state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 1).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(1, 0),
            )
            .expect("second session opens");
        let (second, effects) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION + 1).unwrap()),
            HandleInput::Absent,
            target,
        );
        assert!(
            DeferredFixture::minted(&effects, second),
            "second slot mints its own origin"
        );
        fx.state
            .detach_deferred(other, target, 42)
            .expect("second slot detaches the same id");
        assert_eq!(
            fx.state.deferred_detached.len(),
            2,
            "each scope holds its own record"
        );
        assert!(fx.state.redeem_deferred(first).is_some());
        assert!(fx.state.redeem_deferred(second).is_some());
    }

    // Join resolves under the joiner's own scope: a foreign-scope or
    // unknown-scope joiner moves nothing, while a same-scope joiner
    // takes custody.
    #[test]
    fn deferred_join_resolves_under_joiner_scope() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let (first, _) = fx.pending_access(
            HandleInput::Value(SessionHandle::new(DSESSION).unwrap()),
            HandleInput::Absent,
            target,
        );
        fx.state
            .detach_deferred(fx.session, target, 42)
            .expect("slot detaches");
        let foreign = fx
            .state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 1).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(1, 0),
            )
            .expect("foreign-scope session opens");
        assert!(
            !fx.state
                .join_deferred_holder(fx.domain, target, 42, foreign),
            "a foreign-scope join moves nothing"
        );
        assert_eq!(fx.detached_holder(first), Some(fx.session));
        let floating = fx
            .state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 2).unwrap(),
                SessionOrigin::FirstObserved,
                SlotScope::Unknown,
            )
            .expect("unknown-scope session opens");
        assert!(
            !fx.state
                .join_deferred_holder(fx.domain, target, 42, floating),
            "an unknown-scope join moves nothing"
        );
        assert_eq!(fx.detached_holder(first), Some(fx.session));
        let joiner = fx
            .state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 3).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("same-scope session opens");
        assert!(
            fx.state.join_deferred_holder(fx.domain, target, 42, joiner),
            "a same-scope join takes custody"
        );
        assert_eq!(fx.detached_holder(first), Some(joiner));
    }

    // Cancel → re-init → complete: a session cancel disposes the
    // session's deferred records, so the re-init mints fresh and the
    // completion redeems the new origin — the same record S1
    // consumes. Without disposal the model would redeem the stale
    // origin against the new completion.
    #[test]
    fn deferred_session_cancel_disposes_for_remint() {
        use crate::semantics_edge::{EdgeSemantics, EffectOrigin, OperationEffect, SemanticCall};

        // Model side: mint A, cancel, re-mint B, redeem B only.
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let mut ledger = super::super::journal::StagingLedger::new();
        let session = HandleInput::Value(SessionHandle::new(DSESSION).unwrap());
        let (token_a, effects_a) =
            fx.pending_access_with_ledger(session, HandleInput::Absent, target, &mut ledger);
        assert!(
            DeferredFixture::minted(&effects_a, token_a),
            "first origin mints"
        );
        fx.session_cancel_with_ledger(session, CkRv::OK.0, &mut ledger);
        assert!(
            !fx.state
                .deferred_pending
                .contains_key(&(fx.session, target)),
            "cancel disposes the pending origin"
        );
        let (token_b, effects_b) =
            fx.pending_access_with_ledger(session, HandleInput::Absent, target, &mut ledger);
        assert!(
            DeferredFixture::minted(&effects_b, token_b),
            "re-init mints fresh after cancel"
        );
        assert_ne!(token_a, token_b);
        assert_eq!(
            fx.state.deferred_pending[&(fx.session, target)].ticket,
            token_b,
            "the live record is the re-minted origin"
        );
        assert!(fx.state.redeem_deferred(token_a).is_none());
        assert!(fx.state.redeem_deferred(token_b).is_some());

        // S1 side: the same script consumes the re-minted origin.
        let mut edge = EdgeSemantics::default();
        let mut pending_a = SemanticCall {
            function: "C_SignInit".into(),
            rv: CkRv::PENDING.0,
            session: DSESSION,
            ts_ns: 100,
            ..SemanticCall::default()
        };
        edge.observe(&pending_a);
        let cancel = SemanticCall {
            function: "C_SessionCancel".into(),
            rv: CkRv::OK.0,
            session: DSESSION,
            flags: crate::semantics::KNOWN_CANCEL_FLAGS,
            ts_ns: 200,
            ..SemanticCall::default()
        };
        edge.observe(&cancel);
        pending_a.ts_ns = 300;
        edge.observe(&pending_a);
        let complete = SemanticCall {
            function: "C_AsyncComplete".into(),
            rv: CkRv::OK.0,
            session: DSESSION,
            target_function: target,
            ts_ns: 400,
            ..SemanticCall::default()
        };
        let origin = EffectOrigin {
            function: "C_AsyncComplete".into(),
            session: DSESSION,
            ts_ns: 400,
        };
        let mut sink = Vec::new();
        edge.observe_with_effects(&complete, &origin, &mut sink);
        assert_eq!(sink.len(), 1, "the completion replays exactly one start");
        match &sink[0] {
            OperationEffect::Started {
                origin, category, ..
            } => {
                assert_eq!(*category, "sign");
                assert_eq!(
                    origin.ts_ns, 300,
                    "S1 consumes the re-minted origin, like the model"
                );
            }
            other => panic!("expected the replayed start, got {other:?}"),
        }
    }

    // Cancel disposal is selective: another session's origins, an
    // operation-less origin (no cancel flag names it, on either
    // tracker) and a failed cancel's target all survive.
    #[test]
    fn deferred_session_cancel_keeps_foreign_and_operation_less_origins() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let mut ledger = super::super::journal::StagingLedger::new();
        let session = HandleInput::Value(SessionHandle::new(DSESSION).unwrap());
        fx.state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 1).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("second session opens");
        let other_handle = HandleInput::Value(SessionHandle::new(DSESSION + 1).unwrap());
        let (token_a, effects_a) =
            fx.pending_access_with_ledger(session, HandleInput::Absent, target, &mut ledger);
        assert!(DeferredFixture::minted(&effects_a, token_a));
        let (token_b, effects_b) =
            fx.pending_access_with_ledger(other_handle, HandleInput::Absent, target, &mut ledger);
        assert!(DeferredFixture::minted(&effects_b, token_b));
        fx.session_cancel_with_ledger(session, CkRv::OK.0, &mut ledger);
        assert!(
            !fx.state
                .deferred_pending
                .contains_key(&(fx.session, target)),
            "the cancelled session's origin is disposed"
        );
        assert!(
            fx.state.redeem_deferred(token_b).is_some(),
            "another session's origin survives the cancel"
        );

        // An operation-less origin survives even a full cancel.
        let size_target = fx.target("C_GetObjectSize");
        let (token_size, effects_size) =
            fx.pending_access_with_ledger(session, HandleInput::Absent, size_target, &mut ledger);
        assert!(
            DeferredFixture::minted(&effects_size, token_size),
            "operation-less origin mints"
        );
        fx.session_cancel_with_ledger(session, CkRv::OK.0, &mut ledger);
        assert!(
            fx.state.redeem_deferred(token_size).is_some(),
            "no cancel flag names an operation-less origin"
        );

        // A failed cancel disposes nothing.
        let (token_c, effects_c) =
            fx.pending_access_with_ledger(session, HandleInput::Absent, target, &mut ledger);
        assert!(DeferredFixture::minted(&effects_c, token_c));
        fx.session_cancel_with_ledger(session, CkRv::GENERAL_ERROR.0, &mut ledger);
        assert!(
            fx.state.redeem_deferred(token_c).is_some(),
            "a failed cancel disposes nothing"
        );
    }

    // Detached disposal follows the holder, like S1: cancelling the
    // holding session removes the record, while cancelling a
    // non-holding origin session keeps it.
    #[test]
    fn deferred_session_cancel_disposes_by_holder() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_SignInit");
        let mut ledger = super::super::journal::StagingLedger::new();
        let session = HandleInput::Value(SessionHandle::new(DSESSION).unwrap());
        let joiner = fx
            .state
            .alloc_session(
                fx.domain,
                SessionHandle::new(DSESSION + 1).unwrap(),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("joiner session opens");
        let joiner_handle = HandleInput::Value(SessionHandle::new(DSESSION + 1).unwrap());

        // Holder == origin: cancelling the session removes the record.
        let (token_a, _) =
            fx.pending_access_with_ledger(session, HandleInput::Absent, target, &mut ledger);
        fx.state
            .detach_deferred(fx.session, target, 42)
            .expect("origin detaches");
        fx.session_cancel_with_ledger(session, CkRv::OK.0, &mut ledger);
        assert!(fx.state.deferred_detached.is_empty());
        assert!(fx.state.redeem_deferred(token_a).is_none());

        // Joined away: cancelling the origin keeps the holder's record.
        let (token_b, _) =
            fx.pending_access_with_ledger(session, HandleInput::Absent, target, &mut ledger);
        fx.state
            .detach_deferred(fx.session, target, 42)
            .expect("re-detach succeeds after disposal");
        assert!(
            fx.state.join_deferred_holder(fx.domain, target, 42, joiner),
            "same-scope join takes custody"
        );
        fx.session_cancel_with_ledger(session, CkRv::OK.0, &mut ledger);
        assert_eq!(fx.state.deferred_detached.len(), 1);
        assert_eq!(fx.detached_holder(token_b), Some(joiner));
        fx.session_cancel_with_ledger(joiner_handle, CkRv::OK.0, &mut ledger);
        assert!(fx.state.deferred_detached.is_empty());
        assert!(fx.state.redeem_deferred(token_b).is_none());
    }

    // Mint-before-dispatch ordering: a destroy-PENDING freezes its
    // target first, then the existing Pending arm retires it — the
    // record survives with the input lost (D1), never rebound.
    #[test]
    fn deferred_mint_destroy_pending_freezes_then_loses() {
        let mut fx = DeferredFixture::new();
        let target = fx.target("C_DestroyObject");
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
            kind: CallKind::Object(ObjectAction::Destroy),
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
        let mut effects = ObjectEffects::default();
        let mut ledger = super::super::journal::StagingLedger::new();
        fx.state.apply_end(token, &mut effects, &mut ledger);
        assert!(DeferredFixture::minted(&effects, token), "mint effect");
        let record = fx
            .state
            .deferred_pending
            .get(&(fx.session, target))
            .expect("record stored");
        assert!(
            matches!(
                record.inputs[0],
                DeferredInput::Frozen {
                    lost: true,
                    key_use: false,
                    ..
                }
            ),
            "destroy freezes no key use and loses immediately"
        );
    }
