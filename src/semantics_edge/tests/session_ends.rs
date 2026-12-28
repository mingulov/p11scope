    // What each call that ends sessions or operations leaves behind, with fixed
    // expected values, and that the size of the steps changes nothing.

    const CKF_ENCRYPT: u64 = 0x0000_0100;
    const CKF_SIGN: u64 = 0x0000_0800;
    const CKF_UNKNOWN: u64 = 1 << 40;

    /// Two slots, eight sessions, live operations, waiting calls and async
    /// ids. With `restarted` the library is started again at 9,000, and three
    /// numbers get sessions of the second run.
    fn busy_edge(seed: u64, restarted: bool) -> EdgeSemantics {
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_Initialize", SESSION_NONE, CkRv::OK.0, 50));
        let mut state = seed.wrapping_add(0x1234_5678_9abc_def1);
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33
        };
        let update = crate::kinds::function_id("C_SignUpdate").unwrap();
        for index in 0..80 {
            let session = 1 + next() % 8;
            let ts = 100 + index * 10;
            let seen = match next() % 12 {
                0..=2 => SemanticCall {
                    slot_id: session % 2,
                    ..call("C_OpenSession", session, CkRv::OK.0, ts)
                },
                3 | 4 => init("C_SignInit", session, RSA_PSS, ts),
                5 | 6 => init("C_EncryptInit", session, AES_GCM, ts),
                7 => call("C_CloseSession", session, CkRv::OK.0, ts),
                8 => call("C_EncryptUpdate", session, CkRv::PENDING.0, ts),
                9 | 10 => call("C_SignUpdate", session, CkRv::PENDING.0, ts),
                _ => SemanticCall {
                    target_function: update,
                    async_value: index,
                    ..call("C_AsyncGetID", session, CkRv::OK.0, ts)
                },
            };
            edge.observe(&seen);
        }
        if restarted {
            edge.observe(&call("C_Initialize", SESSION_NONE, CkRv::OK.0, 9_000));
            for session in 1..=3 {
                edge.observe(&call("C_OpenSession", session, CkRv::OK.0, 9_100));
                edge.observe(&init("C_SignInit", session, RSA_PSS, 9_200));
            }
        }
        edge
    }

    /// `maps`: open sessions, operations, waiting calls, async ids, those of
    /// them without a session. `counts`: completed, cancelled, failed, unknown,
    /// orphans, dropped. `evidence`: as [`EdgeEvidence::counters`].
    const LEFT: &str = "
finalize: maps [0, 0, 0, 0, 0] counts [0, 428, 0, 318, 317, 0] evidence [506, 0, 0, 0, 0, 0, 143, 0, 102] effects 142 order f2a8649ea21ceaa9
finalize, late: maps [90, 116, 19, 13, 13] counts [0, 359, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 73 order caca145d2d52c145
finalize refused: maps [176, 142, 114, 17, 10] counts [0, 286, 0, 318, 317, 0] evidence [506, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
finalize refused, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
not initialized: maps [0, 0, 0, 0, 0] counts [0, 428, 0, 318, 317, 0] evidence [536, 0, 0, 0, 0, 0, 143, 0, 102] effects 142 order 23272e1dba963a81
not initialized, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 347, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
close: maps [154, 121, 97, 17, 11] counts [0, 307, 0, 318, 317, 0] evidence [506, 0, 0, 0, 0, 0, 143, 0, 110] effects 21 order 88af9d50a140da66
close, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
close unseen: maps [176, 142, 114, 17, 10] counts [0, 286, 0, 318, 317, 0] evidence [506, 0, 0, 0, 0, 0, 143, 0, 132] effects 0 order 0000000000000000
close unseen, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 132] effects 0 order 0000000000000000
close all slot 0: maps [86, 40, 31, 17, 13] counts [0, 349, 0, 357, 317, 0] evidence [506, 0, 0, 0, 0, 0, 143, 0, 102] effects 102 order 112593bdba956dcc
close all slot 0, late: maps [135, 116, 16, 17, 15] counts [0, 333, 0, 387, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 73 order a750d562d650f5cb
close all slot 1: maps [90, 63, 49, 17, 14] counts [0, 326, 0, 357, 317, 0] evidence [506, 0, 0, 0, 0, 0, 143, 0, 102] effects 79 order 642f37e8424e9ae4
close all slot 1, late: maps [158, 137, 39, 17, 15] counts [0, 312, 0, 387, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 52 order c67df90df209d9ae
login: maps [176, 92, 75, 17, 13] counts [0, 336, 0, 318, 317, 0] evidence [506, 0, 0, 0, 23, 0, 143, 0, 102] effects 50 order 137c019a0a693992
login, late: maps [203, 79, 44, 17, 15] counts [0, 396, 0, 361, 317, 0] evidence [582, 0, 0, 0, 24, 0, 143, 0, 102] effects 110 order 8bb57797978a7c43
login locked: maps [176, 116, 88, 17, 14] counts [0, 312, 0, 318, 317, 0] evidence [506, 0, 0, 0, 19, 0, 143, 0, 102] effects 26 order edfa7f6b4355457d
login locked, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
login context: maps [176, 142, 114, 17, 10] counts [0, 286, 0, 318, 317, 0] evidence [506, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
login context, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
logout: maps [176, 116, 88, 17, 14] counts [0, 312, 0, 318, 317, 0] evidence [506, 0, 0, 0, 19, 0, 143, 0, 102] effects 26 order edfa7f6b4355457d
logout, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
cancel sign: maps [176, 134, 104, 16, 10] counts [0, 294, 0, 318, 317, 0] evidence [506, 0, 0, 0, 0, 0, 143, 0, 102] effects 8 order ba611331a32d8f36
cancel sign, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
cancel sign and unknown: maps [176, 134, 104, 16, 10] counts [0, 294, 0, 318, 317, 0] evidence [506, 0, 30, 0, 0, 0, 143, 0, 102] effects 8 order ba611331a32d8f36
cancel sign and unknown, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
cancel two failed: maps [176, 121, 97, 16, 10] counts [0, 307, 0, 318, 317, 0] evidence [506, 30, 0, 0, 0, 0, 143, 0, 102] effects 21 order 88af9d50a140da66
cancel two failed, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
cancel one failed: maps [176, 142, 114, 17, 10] counts [0, 286, 0, 318, 317, 0] evidence [506, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
cancel one failed, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
cancel unknown refused: maps [176, 142, 114, 17, 10] counts [0, 286, 0, 318, 317, 0] evidence [506, 0, 30, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
cancel unknown refused, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
set state: maps [176, 123, 114, 17, 10] counts [0, 305, 0, 318, 317, 0] evidence [506, 0, 0, 30, 0, 0, 143, 0, 102] effects 19 order 9a699fee6172def1
set state, late: maps [203, 170, 74, 17, 13] counts [0, 305, 0, 361, 317, 0] evidence [582, 0, 0, 30, 0, 0, 143, 0, 102] effects 19 order 9a699fee6172def1
session closed: maps [155, 120, 98, 17, 10] counts [0, 308, 0, 318, 317, 0] evidence [531, 0, 0, 0, 0, 0, 143, 0, 102] effects 22 order 9bcfe733f40daf3a
session closed, late: maps [182, 167, 58, 17, 13] counts [0, 308, 0, 361, 317, 0] evidence [607, 0, 0, 0, 0, 0, 143, 0, 102] effects 22 order 9bcfe733f40daf3a
handle invalid: maps [157, 133, 103, 17, 10] counts [0, 295, 0, 318, 317, 0] evidence [528, 0, 0, 0, 0, 0, 143, 0, 102] effects 9 order 1d82bc8e20400bcd
handle invalid, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 347, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
open used number: maps [181, 123, 98, 17, 11] counts [0, 286, 0, 337, 317, 0] evidence [535, 0, 0, 0, 0, 0, 143, 0, 102] effects 19 order 1e2475c60184635e
open used number, late: maps [208, 170, 58, 17, 14] counts [0, 286, 0, 380, 317, 0] evidence [611, 0, 0, 0, 0, 0, 143, 0, 102] effects 19 order 1e2475c60184635e
open new number: maps [206, 142, 114, 17, 10] counts [0, 286, 0, 318, 317, 0] evidence [506, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
open new number, late: maps [233, 189, 74, 17, 13] counts [0, 286, 0, 361, 317, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
pending: maps [176, 142, 138, 17, 10] counts [0, 286, 0, 318, 323, 0] evidence [506, 0, 0, 0, 0, 0, 149, 0, 102] effects 0 order 0000000000000000
pending, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 347, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
pending open: maps [176, 142, 114, 17, 10] counts [0, 286, 0, 318, 347, 0] evidence [506, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
pending open, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 347, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
operation gone: maps [176, 138, 114, 17, 10] counts [0, 286, 0, 322, 317, 0] evidence [510, 0, 0, 0, 0, 0, 143, 0, 102] effects 4 order 0279d27c0c1531eb
operation gone, late: maps [203, 189, 74, 17, 13] counts [0, 286, 0, 361, 347, 0] evidence [582, 0, 0, 0, 0, 0, 143, 0, 102] effects 0 order 0000000000000000
";

    fn ending_calls() -> Vec<(&'static str, SemanticCall)> {
        let at = |function, session, rv: CkRv| call(function, session, rv.0, 10_000);
        let cancel = |flags, rv| SemanticCall {
            flags,
            ..at("C_SessionCancel", 2, rv)
        };
        vec![
            ("finalize", at("C_Finalize", SESSION_NONE, CkRv::OK)),
            ("finalize refused", at("C_Finalize", SESSION_NONE, CkRv::FUNCTION_FAILED)),
            ("not initialized", at("C_Sign", 3, CkRv::CRYPTOKI_NOT_INITIALIZED)),
            ("close", at("C_CloseSession", 2, CkRv::OK)),
            ("close unseen", at("C_CloseSession", 77, CkRv::OK)),
            ("close all slot 0", at("C_CloseAllSessions", SESSION_NONE, CkRv::OK)),
            (
                "close all slot 1",
                SemanticCall {
                    slot_id: 1,
                    ..at("C_CloseAllSessions", SESSION_NONE, CkRv::OK)
                },
            ),
            ("login", at("C_Login", 4, CkRv::OK)),
            ("login locked", at("C_Login", 3, CkRv::PIN_LOCKED)),
            (
                "login context",
                SemanticCall {
                    user_type: 2,
                    ..at("C_Login", 4, CkRv::OK)
                },
            ),
            ("logout", at("C_Logout", 3, CkRv::OK)),
            ("cancel sign", cancel(CKF_SIGN, CkRv::OK)),
            ("cancel sign and unknown", cancel(CKF_SIGN | CKF_UNKNOWN, CkRv::OK)),
            (
                "cancel two failed",
                cancel(CKF_SIGN | CKF_ENCRYPT, CkRv::OPERATION_CANCEL_FAILED),
            ),
            ("cancel one failed", cancel(CKF_SIGN, CkRv::OPERATION_CANCEL_FAILED)),
            ("cancel unknown refused", cancel(CKF_UNKNOWN, CkRv::FUNCTION_FAILED)),
            ("set state", at("C_SetOperationState", 5, CkRv::OK)),
            ("session closed", at("C_Sign", 6, CkRv::SESSION_CLOSED)),
            ("handle invalid", at("C_Sign", 3, CkRv::SESSION_HANDLE_INVALID)),
            ("open used number", at("C_OpenSession", 7, CkRv::OK)),
            ("open new number", at("C_OpenSession", 99, CkRv::OK)),
            ("pending", at("C_SignUpdate", 3, CkRv::PENDING)),
            ("pending open", at("C_OpenSession", SESSION_NONE, CkRv::PENDING)),
            ("operation gone", at("C_Sign", 3, CkRv::OPERATION_NOT_INITIALIZED)),
        ]
    }

    /// Everything one call can change, summed over the seeds.
    #[derive(Default)]
    struct Left {
        maps: [usize; 5],
        counts: [u64; 6],
        evidence: [u64; 9],
        effects: usize,
        order: u64,
    }

    impl Left {
        fn add(&mut self, edge: &EdgeSemantics, effects: &[OperationEffect]) {
            let floating = edge.detached.values().filter(|id| id.owner.is_none()).count();
            for (sum, value) in self.maps.iter_mut().zip([
                edge.open.len(),
                edge.active.len(),
                edge.pending.len(),
                edge.detached.len(),
                floating,
            ]) {
                *sum += value;
            }
            for (sum, value) in self.counts.iter_mut().zip([
                edge.completed,
                edge.cancelled,
                edge.failed,
                edge.unknown,
                edge.orphans,
                edge.dropped,
            ]) {
                *sum += value;
            }
            for (sum, (.., value)) in self.evidence.iter_mut().zip(edge.evidence.counters()) {
                *sum += value;
            }
            self.effects += effects.len();
            for effect in effects {
                let OperationEffect::Ended { id, outcome, origin, .. } = effect else {
                    panic!("an end tells only ends");
                };
                // Which operation, how and by what, in this order.
                for part in [id.0, *outcome as u64, origin.session, origin.ts_ns] {
                    self.order = (self.order ^ part).wrapping_mul(0x0100_0000_01b3);
                }
            }
        }

        fn row(&self, name: &str) -> String {
            format!(
                "{name}: maps {:?} counts {:?} evidence {:?} effects {} order {:016x}",
                self.maps, self.counts, self.evidence, self.effects, self.order
            )
        }
    }

    /// The call in steps of at most `units`, as the disposal takes it.
    fn end_in_steps(
        edge: &mut EdgeSemantics,
        call: &SemanticCall,
        origin: &EffectOrigin,
        units: usize,
        effects: &mut Vec<OperationEffect>,
    ) {
        use crate::semantics_objects::journal::LeafBudget;
        let start = edge.begin(call, origin, &mut LeafBudget::new(units));
        let mut cursor = match start.expect("enough to decide") {
            CallStart::InSteps(cursor) => cursor,
            CallStart::Nothing | CallStart::AtOnce => {
                edge.observe_with_effects(call, origin, effects);
                return;
            }
        };
        for _ in 0..100_000 {
            let mut gate = LeafBudget::new(units);
            let done = edge.poll_work(&mut cursor, effects, &mut gate);
            assert!(gate.spent() <= units);
            if done {
                return;
            }
        }
        panic!("{} must end", call.function);
    }

    #[test]
    fn ending_calls_leave_the_expected_state_in_steps_of_any_size() {
        for units in [None, Some(2), Some(3), Some(7), Some(64)] {
            let mut rows = Vec::new();
            for (name, call) in ending_calls() {
                for late in [false, true] {
                    let mut call = call.clone();
                    if late {
                        // It began before the second start.
                        call.duration_ns = call.ts_ns - 8_000;
                    }
                    let origin = EffectOrigin::from(&call);
                    let mut left = Left::default();
                    for seed in 0..30 {
                        let mut edge = busy_edge(seed, late);
                        let calls = edge.calls;
                        let mut effects = Vec::new();
                        match units {
                            None => {
                                edge.observe_with_effects(&call, &origin, &mut effects);
                            }
                            Some(units) => {
                                end_in_steps(&mut edge, &call, &origin, units, &mut effects);
                            }
                        }
                        assert_eq!(edge.calls, calls + 1, "{name}: counted once");
                        left.add(&edge, &effects);
                    }
                    rows.push(left.row(&format!("{name}{}", if late { ", late" } else { "" })));
                }
            }
            let rows = rows.join("\n");
            assert!(rows == LEFT.trim(), "steps of {units:?} leave:\n{rows}");
        }
    }

    /// An answer that the session or the library is gone holds for every call,
    /// also for one that asks about a waiting call: the session ends, and an
    /// async id of it can still be joined by another.
    #[test]
    fn a_refused_async_call_ends_what_the_library_says_is_gone() {
        let update = crate::kinds::function_id("C_SignUpdate").unwrap();
        for function in ["C_AsyncComplete", "C_AsyncGetID", "C_AsyncJoin"] {
            for rv in [
                CkRv::SESSION_CLOSED,
                CkRv::SESSION_HANDLE_INVALID,
                CkRv::CRYPTOKI_NOT_INITIALIZED,
            ] {
                let library = rv == CkRv::CRYPTOKI_NOT_INITIALIZED;
                let asked = |function, value, rv: CkRv, ts| SemanticCall {
                    target_function: update,
                    async_value: value,
                    ..call(function, 7, rv.0, ts)
                };
                for units in [None, Some(2)] {
                    let mut edge = EdgeSemantics::default();
                    for session in [7, 8] {
                        edge.observe(&call("C_OpenSession", session, CkRv::OK.0, 90));
                        edge.observe(&init("C_SignInit", session, RSA_PSS, 100));
                    }
                    edge.observe(&call("C_SignUpdate", 7, CkRv::PENDING.0, 110));
                    edge.observe(&asked("C_AsyncGetID", 42, CkRv::OK, 120));
                    let refused = asked(function, 42, rv, 200);
                    let origin = EffectOrigin::from(&refused);
                    let mut effects = Vec::new();
                    match units {
                        None => {
                            edge.observe_with_effects(&refused, &origin, &mut effects);
                        }
                        Some(units) => {
                            end_in_steps(&mut edge, &refused, &origin, units, &mut effects);
                        }
                    }
                    let what = format!("{function} {rv} in steps of {units:?}");
                    let ended = if library { 2 } else { 1 };
                    assert_eq!(edge.open.len(), 2 - ended, "{what}: sessions");
                    assert_eq!(edge.active.len(), 2 - ended, "{what}: operations");
                    assert_eq!(
                        (edge.cancelled, edge.orphans, effects.len()),
                        (ended as u64, 0, ended),
                        "{what}"
                    );
                    assert_eq!(edge.evidence.state_reconciliations, 1, "{what}");
                    let owners: Vec<_> = edge.detached.values().map(|id| id.owner).collect();
                    let left = if library { vec![] } else { vec![None] };
                    assert_eq!(owners, left, "{what}: the async id floats");
                }
            }
        }
    }

    /// A login is judged by the row of its session: that read is paid for.
    #[test]
    fn a_login_is_not_judged_without_credit() {
        use crate::semantics_objects::journal::LeafBudget;
        let edge = busy_edge(1, false);
        edge.reset_test_edge_reads_for_test();
        let login = call("C_Login", 4, CkRv::OK.0, 10_000);
        assert!(edge.work_of(&login, &mut LeafBudget::new(0)).is_none());
        assert_eq!(edge.test_edge_reads_for_test(), 0);
        let mut gate = LeafBudget::new(1);
        assert!(edge.work_of(&login, &mut gate).is_some());
        assert_eq!((gate.spent(), edge.test_edge_reads_for_test()), (1, 1));
    }

    /// Work in steps is all that its call does, so no such call may also
    /// start, continue or complete an operation.
    #[test]
    fn a_call_that_ends_sessions_has_no_operation_of_its_own() {
        use crate::semantics_objects::journal::LeafBudget;
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_OpenSession", 7, CkRv::OK.0, 90));
        let mut ending = 0;
        for field in pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
            .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS)
        {
            let answered = call(field.name, 7, CkRv::OK.0, 100);
            let work = edge.work_of(&answered, &mut LeafBudget::new(1)).unwrap();
            if matches!(work, CallWork::Nothing | CallWork::AtOnce(_)) {
                continue;
            }
            ending += 1;
            let descriptor = crate::kinds::descriptor(field.name).unwrap();
            assert_eq!(
                (descriptor.operations, descriptor.direct, descriptor.transition),
                (0, direct::NONE, transition::NONE),
                "{}",
                field.name
            );
        }
        assert_eq!(ending, 9, "open, close, close all, finalize, logins, cancel, state");
    }

    /// `C_SignInit` that began at `began` and returned long afterwards.
    fn slow_sign_init(began: u64) -> SemanticCall {
        SemanticCall {
            duration_ns: 900 - began,
            ..init("C_SignInit", 7, RSA_PSS, 900)
        }
    }

    #[test]
    fn a_call_from_before_the_end_of_the_library_starts_nothing_after_it() {
        for (began, live) in [(150, false), (250, true)] {
            let mut edge = EdgeSemantics::default();
            edge.observe(&call("C_Initialize", SESSION_NONE, CkRv::OK.0, 50));
            edge.observe(&call("C_Finalize", SESSION_NONE, CkRv::OK.0, 200));
            edge.observe(&slow_sign_init(began));
            assert_eq!(edge.has_live_operations(), live, "began at {began}");
        }
    }

    /// The library was ended and started by two threads, and the return of the
    /// end comes last. Then all that began before that start is over, and the
    /// next end is one of the new run.
    #[test]
    fn a_late_end_of_the_library_separates_the_runs_once() {
        let finalize = |began, ts| SemanticCall {
            duration_ns: ts - began,
            ..call("C_Finalize", SESSION_NONE, CkRv::OK.0, ts)
        };
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_Initialize", SESSION_NONE, CkRv::OK.0, 50));
        edge.observe(&SemanticCall {
            duration_ns: 50,
            ..call("C_Initialize", SESSION_NONE, CkRv::OK.0, 300)
        });
        edge.observe(&call("C_OpenSession", 7, CkRv::OK.0, 350));
        edge.observe(&finalize(200, 400));
        assert_eq!(edge.open.len(), 1, "the session of the new run stays");
        edge.observe(&SemanticCall {
            session: 8,
            ..slow_sign_init(240)
        });
        assert!(!edge.has_live_operations(), "a call of the run before");
        edge.observe(&finalize(290, 950));
        assert_eq!(edge.open.len(), 0, "only one end was late");
    }

    #[test]
    fn after_a_loss_no_end_of_the_library_is_taken_for_a_late_one() {
        let mut edge = EdgeSemantics::default();
        edge.observe(&call("C_Initialize", SESSION_NONE, CkRv::OK.0, 50));
        edge.observe(&call("C_Initialize", SESSION_NONE, CkRv::OK.0, 300));
        edge.invalidate();
        edge.observe(&call("C_OpenSession", 7, CkRv::OK.0, 350));
        edge.observe(&SemanticCall {
            duration_ns: 200,
            ..call("C_Finalize", SESSION_NONE, CkRv::OK.0, 400)
        });
        assert_eq!(edge.open.len(), 0);
    }

    #[test]
    fn a_session_over_the_limit_is_counted_as_dropped() {
        let mut edge = EdgeSemantics::default();
        for session in 1..=MAX_EDGE_SESSIONS as u64 + 1 {
            edge.observe(&call("C_OpenSession", session, CkRv::OK.0, 100 + session));
        }
        assert_eq!((edge.open.len(), edge.dropped), (MAX_EDGE_SESSIONS, 1));
    }
