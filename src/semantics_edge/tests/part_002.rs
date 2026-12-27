
    /// A run of the library with random calls; with `restarted`, a second start
    /// follows, whose sessions stand beside those of the first run.
    fn seed_run(edge: &mut EdgeSemantics, seed: u64, restarted: bool) {
        edge.observe(&call("C_Initialize", SESSION_NONE, CkRv::OK.0, 50));
        seed_edge(edge, seed);
        if restarted {
            edge.observe(&call("C_Initialize", SESSION_NONE, CkRv::OK.0, 9_000));
            for session in 1..=3 {
                edge.observe(&call("C_OpenSession", session, CkRv::OK.0, 9_100));
                edge.observe(&init("C_SignInit", session, RSA_PSS, 9_200));
            }
        }
    }

    /// Budgeted retire cursors match synchronous observe exactly:
    /// same end maps, counters, evidence and effect order, one leaf
    /// per visit/terminal/drop/unbind, over random seeds and every
    /// retiring call shape (All, Session, Slot, Selected, Pending).
    #[test]
    fn budgeted_retire_matches_synchronous_observe() {
        use crate::semantics_objects::journal::LeafBudget;
        for (seed, late) in (0..30u64).flat_map(|seed| [(seed, false), (seed, true)]) {
            for mut retiring in retiring_calls() {
                if late {
                    // It began before the second start.
                    retiring.duration_ns = retiring.ts_ns - 8_000;
                }
                let origin = EffectOrigin {
                    function: retiring.function.clone(),
                    session: retiring.session,
                    ts_ns: retiring.ts_ns,
                };
                let mut sync_edge = EdgeSemantics::default();
                seed_run(&mut sync_edge, seed, late);
                let mut sync_effects = Vec::new();
                sync_edge.observe_with_effects(&retiring, &origin, &mut sync_effects);
                let mut budgeted_edge = EdgeSemantics::default();
                seed_run(&mut budgeted_edge, seed, late);
                let mut budgeted_effects = Vec::new();
                match budgeted_edge.would_retire_scope(&retiring) {
                    RetirePeek::NoOp | RetirePeek::Bounded => {
                        budgeted_edge.observe_with_effects(
                            &retiring,
                            &origin,
                            &mut budgeted_effects,
                        );
                    }
                    RetirePeek::Pending => {
                        let mut cursor = budgeted_edge.start_pending_admission(retiring.clone());
                        let mut polls = 0;
                        loop {
                            let mut gate = LeafBudget::new(3);
                            if budgeted_edge.poll_pending_admission_step(
                                &mut cursor,
                                &mut budgeted_effects,
                                &mut gate,
                            ) {
                                break;
                            }
                            assert!(
                                gate.spent() <= 3,
                                "seed {seed}: poll spent {} above 3",
                                gate.spent()
                            );
                            polls += 1;
                            assert!(polls < 100_000, "seed {seed}: admission must complete");
                        }
                    }
                    RetirePeek::All {
                        count_reconciliations,
                    } => {
                        budgeted_edge.note_end_of_run(&retiring);
                        let mut cursor = budgeted_edge.start_budgeted_invalidation(
                            false,
                            Some(&origin),
                            count_reconciliations,
                        );
                        let mut polls = 0;
                        loop {
                            let mut gate = LeafBudget::new(2);
                            if budgeted_edge.poll_invalidation_step(
                                &mut cursor,
                                &mut budgeted_effects,
                                &mut gate,
                            ) {
                                break;
                            }
                            assert!(
                                gate.spent() <= 2,
                                "seed {seed}: poll spent {} above 2",
                                gate.spent()
                            );
                            polls += 1;
                            assert!(polls < 100_000, "seed {seed}: retire must complete");
                        }
                    }
                    RetirePeek::Subset(scope) => {
                        budgeted_edge.note_end_of_run(&retiring);
                        let mut cursor = budgeted_edge.start_budgeted_retire(scope, &origin);
                        let mut polls = 0;
                        loop {
                            let mut gate = LeafBudget::new(7);
                            if budgeted_edge.poll_retire_step(
                                &mut cursor,
                                &mut budgeted_effects,
                                &mut gate,
                            ) {
                                break;
                            }
                            assert!(
                                gate.spent() <= 7,
                                "seed {seed}: poll spent {} above 7",
                                gate.spent()
                            );
                            polls += 1;
                            assert!(polls < 100_000, "seed {seed}: retire must complete");
                        }
                    }
                }
                assert_eq!(
                    budgeted_effects, sync_effects,
                    "seed {seed} {}: effects match",
                    retiring.function
                );
                assert_eq!(
                    (
                        budgeted_edge.active.len(),
                        budgeted_edge.pending.len(),
                        budgeted_edge.detached.len(),
                        budgeted_edge.open.len()
                    ),
                    (
                        sync_edge.active.len(),
                        sync_edge.pending.len(),
                        sync_edge.detached.len(),
                        sync_edge.open.len()
                    ),
                    "seed {seed} {}: end maps match",
                    retiring.function
                );
                assert_eq!(
                    (
                        budgeted_edge.completed,
                        budgeted_edge.cancelled,
                        budgeted_edge.failed,
                        budgeted_edge.unknown
                    ),
                    (
                        sync_edge.completed,
                        sync_edge.cancelled,
                        sync_edge.failed,
                        sync_edge.unknown
                    ),
                    "seed {seed} {}: counters match",
                    retiring.function
                );
                assert_eq!(
                    budgeted_edge.run, sync_edge.run,
                    "seed {seed} {}: the same run of the library",
                    retiring.function
                );
                assert_eq!(
                    budgeted_edge.evidence, sync_edge.evidence,
                    "seed {seed} {}: evidence matches",
                    retiring.function
                );
            }
        }
    }

    /// Budgeted pending admission matches synchronous queueing
    /// exactly at the 256/257 boundary and on duplicate/unroutable
    /// inputs: same maps, counters, evidence and effect order, one
    /// leaf per visit, with the Unknown end's visit + terminal kept
    /// atomic across yields.
    #[test]
    fn budgeted_pending_admission_matches_synchronous_queue() {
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
            let mut sync_edge = EdgeSemantics::default();
            sync_edge.observe(&init("C_SignInit", 1, RSA_PSS, 100));
            for session in 1..=256u64 {
                sync_edge.observe(&pending(session, 100 + session));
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
            let mut sync_effects = Vec::new();
            sync_edge.observe_with_effects(&head, &origin, &mut sync_effects);
            let mut cursor_edge = EdgeSemantics::default();
            cursor_edge.observe(&init("C_SignInit", 1, RSA_PSS, 100));
            for session in 1..=256u64 {
                cursor_edge.observe(&pending(session, 100 + session));
            }
            let mut cursor = cursor_edge.start_pending_admission(head);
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
            assert_eq!(cursor_effects, sync_effects, "{shape}: terminals match");
            assert_eq!(
                snapshot(&cursor_edge),
                snapshot(&sync_edge),
                "{shape}: maps match"
            );
            assert_eq!(
                cursor_edge.evidence, sync_edge.evidence,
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
        let mut cursor = edge.start_budgeted_retire(
            EdgeRetireScope::Session {
                session: 7,
                end_unknown: false,
                post: SessionPost::Close,
            },
            &origin,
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
        let mut cursor = edge.start_budgeted_retire(
            EdgeRetireScope::Session {
                session: 9,
                end_unknown: false,
                post: SessionPost::Close,
            },
            &origin,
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
        let mut cursor = edge.start_budgeted_retire(
            EdgeRetireScope::Slot {
                slot,
                close_all: true,
                reach: u64::MAX,
            },
            &origin,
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
        let mut cursor = edge.start_budgeted_retire(
            EdgeRetireScope::Selected {
                session: 2,
                flags: CKF_SIGN,
                ambiguous: false,
            },
            &origin,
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
