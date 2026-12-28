
    /// A waiting call taken in steps leaves what one taken at once leaves,
    /// at the 256/257 boundary and on duplicate/unroutable inputs: same
    /// maps, counters, evidence and effect order, one leaf per visit, with the Unknown end's visit + terminal kept
    /// atomic across yields.
    #[test]
    fn pending_admission_in_steps_leaves_the_expected_state() {
        use crate::semantics_objects::journal::LeafBudget;
        fn pending(session: u64, ts: u64) -> SemanticCall {
            SemanticCall {
                function: "C_SignUpdate".into(),
                rv: CkRv::PENDING.0,
                session,
                ts_ns: ts,
                ..SemanticCall::default()
            }
        }
        fn snapshot(edge: &EdgeSemantics) -> (usize, usize, usize, usize, u64, u64, u64, u64, u64) {
            (
                edge.active.len(),
                edge.pending.len(),
                edge.detached.len(),
                edge.open.len(),
                edge.completed,
                edge.cancelled,
                edge.unknown,
                edge.orphans,
                edge.evidence.async_evictions,
            )
        }
        for shape in ["evict", "duplicate", "unroutable"] {
            let mut direct_edge = EdgeSemantics::default();
            direct_edge.observe(&init("C_SignInit", 1, RSA_PSS, 100));
            for session in 1..=256u64 {
                direct_edge.observe(&pending(session, 100 + session));
            }
            let head = match shape {
                "evict" => pending(257, 400),
                "duplicate" => pending(1, 400),
                // Session-less OPEN_SESSION PENDING: gate-passed with a
                // known descriptor (so the peek routes Pending), but
                // unroutable at queue time.
                _ => call("C_OpenSession", SESSION_NONE, CkRv::PENDING.0, 400),
            };
            let origin = EffectOrigin {
                function: head.function.clone(),
                session: head.session,
                ts_ns: head.ts_ns,
            };
            let mut direct_effects = Vec::new();
            direct_edge.observe_with_effects(&head, &origin, &mut direct_effects);
            let mut cursor_edge = EdgeSemantics::default();
            cursor_edge.observe(&init("C_SignInit", 1, RSA_PSS, 100));
            for session in 1..=256u64 {
                cursor_edge.observe(&pending(session, 100 + session));
            }
            let mut cursor = PendingAdmissionCursor::new(head);
            let mut cursor_effects = Vec::new();
            cursor_edge.reset_test_edge_reads_for_test();
            let (mut total_spent, mut total_reads, mut stalls, mut polls) = (0, 0, 0, 0);
            let mut units = 1usize;
            loop {
                cursor_edge.reset_test_edge_reads_for_test();
                let mut gate = LeafBudget::new(units);
                let done = cursor_edge.poll_pending_admission_step(
                    &mut cursor,
                    &mut cursor_effects,
                    &mut gate,
                );
                assert_eq!(
                    gate.spent(),
                    cursor_edge.test_edge_reads_for_test(),
                    "{shape} poll {polls}: every read debited"
                );
                total_spent += gate.spent();
                total_reads += cursor_edge.test_edge_reads_for_test();
                if done {
                    break;
                }
                if gate.spent() == 0 {
                    stalls += 1;
                    units = 2;
                } else {
                    units = 1;
                }
                polls += 1;
                assert!(polls < 100_000, "{shape}: the admission must complete");
            }
            if shape == "evict" {
                assert_eq!(
                    stalls, 1,
                    "the atomic Unknown end stalls a 1-unit gate once"
                );
                assert_eq!(
                    (total_spent, total_reads),
                    (264, 264),
                    "route + capture + insert + 257-visit scan + victim removal + \
                     liveness + visit + terminal"
                );
            } else {
                assert_eq!(
                    (total_spent, total_reads),
                    (1, 1),
                    "{shape}: one routed lookup"
                );
                assert_eq!(stalls, 0, "{shape}: no atomic end stalls");
            }
            // The machine of session 1 ends with its thrown-out call; the two
            // refused calls end nothing.
            let ends: Vec<_> = cursor_effects
                .iter()
                .map(|effect| match effect {
                    OperationEffect::Ended { id, outcome, origin, .. } => {
                        (id.0, *outcome, origin.session, origin.ts_ns)
                    }
                    _ => panic!("{shape}: only ends"),
                })
                .collect();
            let (expected_ends, left) = match shape {
                "evict" => (
                    vec![(1, OperationOutcome::Unknown, 1, 101)],
                    (0, 256, 0, 0, 0, 0, 1, 0, 1),
                ),
                "duplicate" => (vec![], (1, 256, 0, 0, 0, 0, 0, 1, 0)),
                _ => (vec![], (1, 256, 0, 0, 0, 0, 0, 1, 0)),
            };
            assert_eq!(ends, expected_ends, "{shape}: what ended");
            assert_eq!(snapshot(&cursor_edge), left, "{shape}: what is left");
            assert_eq!(
                cursor_edge.evidence.async_duplicates,
                u64::from(shape == "duplicate"),
                "{shape}"
            );
            assert_eq!(cursor_effects, direct_effects, "{shape}: terminals match");
            assert_eq!(
                snapshot(&cursor_edge),
                snapshot(&direct_edge),
                "{shape}: maps match"
            );
            assert_eq!(
                cursor_edge.evidence, direct_edge.evidence,
                "{shape}: evidence matches"
            );
        }
    }

    /// A one-unit retire reads only after its grant and retains the
    /// charged visit across yields: the first unit takes the entry,
    /// the terminal waits for later credit, and the resume ends the
    /// machine with its exact terminal and custody.
    #[test]
    fn budgeted_retire_one_unit_retains_charged_visit_across_yield() {
        use crate::semantics_objects::journal::LeafBudget;
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_OpenSession", 7, CkRv::OK.0, 100));
        edge.observe(&init("C_SignInit", 7, RSA_PSS, 110));
        assert_eq!(edge.active.len(), 1);
        let origin = EffectOrigin {
            function: "C_CloseSession".into(),
            session: 7,
            ts_ns: 120,
        };
        let mut cursor = EdgeRetireCursor::new(
            EdgeRetireScope::Session {
                session: 7,
                end_unknown: false,
                post: SessionPost::Close,
            },
            origin,
        );
        let mut effects = Vec::new();
        edge.reset_test_edge_reads_for_test();
        let mut gate = LeafBudget::new(1);
        assert!(
            !edge.poll_retire_step(&mut cursor, &mut effects, &mut gate),
            "one unit cannot finish visit + terminal"
        );
        assert_eq!(gate.spent(), 1, "the visit charges first");
        assert_eq!(
            edge.test_edge_reads_for_test(),
            1,
            "exactly the charged visit reads"
        );
        assert_eq!(edge.active.len(), 1, "the machine survives the yield");
        assert!(effects.is_empty(), "no terminal before its credit");
        edge.reset_test_edge_reads_for_test();
        let mut gate = LeafBudget::new(64);
        assert!(
            edge.poll_retire_step(&mut cursor, &mut effects, &mut gate),
            "the resume completes without re-reading the visit"
        );
        assert_eq!(
            edge.test_edge_reads_for_test(),
            gate.spent(),
            "every later read is debited"
        );
        assert_eq!(edge.active.len(), 0);
        assert_eq!(edge.open.len(), 0);
        assert_eq!(effects.len(), 1, "exactly one terminal");
        match &effects[0] {
            OperationEffect::Ended { outcome, .. } => {
                assert_eq!(*outcome, OperationOutcome::Cancelled)
            }
            _ => panic!("the retired machine ends Cancelled"),
        }
        assert_eq!(edge.cancelled, 1);
        assert_eq!(edge.evidence.unmatched_closes, 0);
    }

    /// An empty scan still consumes its lookups: each phase's
    /// next-entry read charges before it happens, so a retire over
    /// an empty edge debits exactly its lookups and completes.
    #[test]
    fn budgeted_retire_empty_scan_consumes_its_lookups() {
        use crate::semantics_objects::journal::LeafBudget;
        let mut edge = EdgeSemantics::default();
        let origin = EffectOrigin {
            function: "C_CloseSession".into(),
            session: 9,
            ts_ns: 120,
        };
        let mut cursor = EdgeRetireCursor::new(
            EdgeRetireScope::Session {
                session: 9,
                end_unknown: false,
                post: SessionPost::Close,
            },
            origin,
        );
        let mut effects = Vec::new();
        edge.reset_test_edge_reads_for_test();
        let mut gate = LeafBudget::new(64);
        assert!(
            edge.poll_retire_step(&mut cursor, &mut effects, &mut gate),
            "an empty retire completes"
        );
        assert_eq!(
            gate.spent(),
            3,
            "active + pending lookups and the open forget"
        );
        assert_eq!(
            edge.test_edge_reads_for_test(),
            3,
            "each lookup reads exactly once"
        );
        assert!(effects.is_empty());
        assert_eq!(edge.evidence.unmatched_closes, 1);
    }

    /// Retire mutations debit their keyed lookup: a Slot CLOSE_ALL
    /// retire over one doomed pending, one floated detached id and
    /// one removed open debits exactly two empty active scans plus
    /// visit + decision + removal + terminal per mutated phase
    /// (14 units, 14 reads).
    #[test]
    fn budgeted_retire_mutations_debit_their_lookup() {
        use crate::semantics_objects::journal::LeafBudget;
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_OpenSession", 7, CkRv::OK.0, 90));
        let slot = edge.open.get(&7).expect("session 7 open").slot;
        let sign_id = crate::kinds::function_id("C_Sign").unwrap();
        let mut pending = op("C_Sign", 7, 100);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        let mut get_id = call("C_AsyncGetID", 7, CkRv::OK.0, 110);
        get_id.target_function = sign_id;
        get_id.async_value = 42;
        edge.observe(&get_id);
        let mut pending_unowned = op("C_Sign", 8, 120);
        pending_unowned.rv = CkRv::PENDING.0;
        edge.observe(&pending_unowned);
        assert_eq!(edge.active.len(), 0);
        assert_eq!(edge.pending.len(), 1);
        assert_eq!(edge.detached.len(), 1);
        assert_eq!(edge.open.len(), 1);
        let origin = EffectOrigin {
            function: "C_CloseAllSessions".into(),
            session: 7,
            ts_ns: 130,
        };
        let mut cursor = EdgeRetireCursor::new(
            EdgeRetireScope::Slot {
                slot,
                close_all: true,
                reach: u64::MAX,
            },
            origin,
        );
        let mut effects = Vec::new();
        edge.reset_test_edge_reads_for_test();
        let mut gate = LeafBudget::new(64);
        assert!(
            edge.poll_retire_step(&mut cursor, &mut effects, &mut gate),
            "the small retire completes in one credit"
        );
        assert_eq!(
            gate.spent(),
            14,
            "two empty active scans + visit/decision/removal/terminal per mutated phase"
        );
        assert_eq!(
            edge.test_edge_reads_for_test(),
            14,
            "every charged lookup reads exactly once"
        );
        assert!(effects.is_empty(), "no machine terminals here");
        assert_eq!(edge.pending.len(), 0, "the doomed pending drops");
        assert_eq!(edge.detached.len(), 1, "the owned id floats");
        assert!(
            edge.detached.values().all(|id| id.owner.is_none()),
            "floating clears the owner"
        );
        assert_eq!(edge.open.len(), 0, "the owned open unbinds");
    }

    /// A Selected retire drops (not floats) its matching detached
    /// id, and the drop debits its keyed lookup: one empty active
    /// scan plus one empty pending scan plus visit + value + drop.
    #[test]
    fn budgeted_retire_detached_drop_debits_its_lookup() {
        use crate::semantics_objects::journal::LeafBudget;
        // Session-cancel flag selecting the SIGN operation (mirrors
        // the private CKF_SIGN in `semantics`).
        const CKF_SIGN: u64 = 0x0000_0800;
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_OpenSession", 2, CkRv::OK.0, 90));
        let sign_id = crate::kinds::function_id("C_Sign").unwrap();
        let mut pending = op("C_Sign", 2, 100);
        pending.rv = CkRv::PENDING.0;
        edge.observe(&pending);
        let mut get_id = call("C_AsyncGetID", 2, CkRv::OK.0, 110);
        get_id.target_function = sign_id;
        get_id.async_value = 42;
        edge.observe(&get_id);
        assert_eq!(edge.active.len(), 0);
        assert_eq!(edge.pending.len(), 0);
        assert_eq!(edge.detached.len(), 1);
        let origin = EffectOrigin {
            function: "C_SessionCancel".into(),
            session: 2,
            ts_ns: 120,
        };
        let mut cursor = EdgeRetireCursor::new(
            EdgeRetireScope::Selected {
                session: 2,
                flags: CKF_SIGN,
                ambiguous: false,
            },
            origin,
        );
        let mut effects = Vec::new();
        edge.reset_test_edge_reads_for_test();
        let mut gate = LeafBudget::new(64);
        assert!(
            edge.poll_retire_step(&mut cursor, &mut effects, &mut gate),
            "the small retire completes in one credit"
        );
        assert_eq!(
            gate.spent(),
            5,
            "empty active + empty pending scans plus visit/value/drop"
        );
        assert_eq!(
            edge.test_edge_reads_for_test(),
            5,
            "every charged lookup reads exactly once"
        );
        assert!(effects.is_empty(), "detached drops are silent");
        assert_eq!(edge.detached.len(), 0, "the matching id drops");
    }

    #[test]
    fn oldest_waiting_call_that_makes_room_may_be_one_known_by_its_id() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_OpenSession", 1, CkRv::OK.0, 10));
        let pending = |session, ts_ns| call("C_Sign", session, CkRv::PENDING.0, ts_ns);
        edge.observe(&pending(1, 20));
        let mut get_id = call("C_AsyncGetID", 1, CkRv::OK.0, 30);
        get_id.target_function = crate::kinds::function_id("C_Sign").unwrap();
        get_id.async_value = 42;
        edge.observe(&get_id);
        assert_eq!((edge.pending.len(), edge.detached.len()), (0, 1));
        for session in 2..2 + MAX_EDGE_PENDING as u64 {
            edge.observe(&pending(session, 40));
        }
        assert_eq!(
            (edge.pending.len(), edge.detached.len()),
            (MAX_EDGE_PENDING, 0)
        );
    }

    #[test]
    fn answered_waiting_call_is_not_asked_again_about_its_run() {
        // It lasted so long that, counted back from its completion, it began
        // before the session that joined it was opened.
        // With a memory pool: the estimate must not ask about the run either.
        let resources = super::resources::SemanticResourcePool::default();
        let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
        let mut observe = |call: &SemanticCall| {
            edge.observe_with_resources(call).unwrap();
        };
        observe(&call("C_OpenSession", 1, CkRv::OK.0, 20));
        let mut pending = init("C_SignInit", 1, RSA_PSS, 1600);
        pending.rv = CkRv::PENDING.0;
        pending.duration_ns = 1500;
        observe(&pending);
        let target = crate::kinds::function_id("C_SignInit").unwrap();
        let mut get_id = call("C_AsyncGetID", 1, CkRv::OK.0, 1700);
        get_id.target_function = target;
        get_id.async_value = 42;
        observe(&get_id);
        observe(&call("C_OpenSession", 2, CkRv::OK.0, 1800));
        let mut join = call("C_AsyncJoin", 2, CkRv::OK.0, 1900);
        join.target_function = target;
        join.async_value = 42;
        observe(&join);
        let mut complete = call("C_AsyncComplete", 2, CkRv::OK.0, 2000);
        complete.target_function = target;
        observe(&complete);
        assert_eq!(
            (edge.active.len(), edge.started(), edge.unknown()),
            (1, 1, 0)
        );
    }
