    // One thread restarts the library while a call of another thread has not
    // returned yet.

    fn at(mut ev: Event, begin: u64, end: u64) -> Event {
        ev.ts_ns = end;
        ev.duration_ns = end - begin;
        ev
    }

    /// The new run has an open session 7 and signs in it; then the old call
    /// returns. The session and the signature of the new run stay as they are,
    /// and the other library of the process is not looked at.
    #[test]
    fn a_late_call_leaves_the_sessions_of_the_new_run_alone() {
        let p = plan(&[
            "C_Initialize",
            "C_Finalize",
            "C_OpenSession",
            "C_SignInit",
            "C_SignFinal",
            "C_CloseSession",
        ]);
        for (name, rv, orphans) in [
            ("C_SignFinal", CkRv::OK, 1),
            ("C_SignFinal", CkRv::CRYPTOKI_NOT_INITIALIZED, 1),
            ("C_SignFinal", CkRv::SESSION_HANDLE_INVALID, 1),
            ("C_SignInit", CkRv::OK, 0),
            ("C_CloseSession", CkRv::OK, 0),
            ("C_OpenSession", CkRv::OK, 0),
            ("C_Finalize", CkRv::CRYPTOKI_NOT_INITIALIZED, 0),
        ] {
            let mut state = State::new(&p);
            state.observe(&at(event(&p, "C_Initialize", SESSION_NONE, 0), 10, 20));
            state.observe(&at(open(&p, 7, 1), 30, 40));
            state.observe(&at(event(&p, "C_Finalize", SESSION_NONE, 0), 60, 70));
            state.observe(&at(event(&p, "C_Initialize", SESSION_NONE, 0), 80, 90));
            state.observe(&at(open(&p, 7, 1), 100, 110));
            state.observe(&at(mechanism(&p, "C_SignInit", 7, 0x101, 0), 120, 130));
            let late = match name {
                "C_OpenSession" => open(&p, 7, 1),
                "C_SignInit" => mechanism(&p, name, 7, 0x202, 0),
                _ => event(&p, name, 7, rv.0),
            };
            state.observe(&at(late, 50, 140));
            assert_eq!(state.open.len(), 1, "{name} {rv:?}");
            assert_eq!(state.active_ops.len(), 1, "{name} {rv:?}");
            assert_eq!(state.unmatched_closes, 0, "{name} {rv:?}");
            assert_eq!(state.orphan_ops(), orphans, "{name} {rv:?}");
            state.observe(&at(event(&p, "C_SignFinal", 7, 0), 150, 160));
            assert_eq!(state.mechanisms()[&0x101].calls, 2, "{name} {rv:?}");
            assert_eq!(state.orphan_ops(), orphans, "{name} {rv:?}");
            let calls: u64 = state.cgroups().values().map(|row| row.calls).sum();
            assert_eq!(calls, 8, "each call is counted: {name} {rv:?}");
            assert_eq!(state.state_keys, state.retained_dynamic_keys());
        }
    }

    /// The start returns before the end that came before it: that end does not
    /// close what the new run has opened. The next end does.
    #[test]
    fn an_end_that_returns_after_the_next_start_closes_nothing_new() {
        let p = plan(&["C_Initialize", "C_Finalize", "C_OpenSession"]);
        let mut state = State::new(&p);
        let end = || event(&p, "C_Finalize", SESSION_NONE, 0);
        state.observe(&at(event(&p, "C_Initialize", SESSION_NONE, 0), 10, 20));
        state.observe(&at(event(&p, "C_Initialize", SESSION_NONE, 0), 40, 50));
        state.observe(&at(open(&p, 7, 1), 60, 70));
        state.observe(&at(end(), 30, 80));
        assert_eq!(state.open.len(), 1);
        state.observe(&at(end(), 90, 100));
        assert!(state.open.is_empty());
    }

    /// The old run had three sessions, the new one opens one. The end of the
    /// old run returns after the start and closes its own sessions only.
    #[test]
    fn a_late_end_closes_the_sessions_of_its_own_run() {
        let p = plan(&["C_Initialize", "C_Finalize", "C_OpenSession"]);
        let mut state = State::new(&p);
        let call = |name| event(&p, name, SESSION_NONE, 0);
        state.observe(&at(call("C_Initialize"), 10, 20));
        for session in 1..=3 {
            state.observe(&at(open(&p, session, 1), 20 + session, 30 + session));
        }
        state.observe(&at(call("C_Initialize"), 50, 60));
        state.observe(&at(open(&p, 1, 1), 65, 70));
        state.observe(&at(call("C_Finalize"), 40, 80));
        let s = state.sessions();
        assert_eq!((s.opened, s.closed), (4, 3));
        assert_eq!(state.state_keys, state.retained_dynamic_keys());
        // The second end is one of the new run.
        state.observe(&at(call("C_Finalize"), 45, 90));
        assert!(state.open.is_empty());
    }

    /// The start returns before the end that came first. A call of the old run
    /// that returns even before that end leaves the new session alone.
    #[test]
    fn a_late_call_before_the_late_end_leaves_the_new_session_alone() {
        let p = plan(&[
            "C_Initialize",
            "C_Finalize",
            "C_OpenSession",
            "C_SignInit",
            "C_SignFinal",
            "C_CloseSession",
            "C_CloseAllSessions",
        ]);
        for (name, rv) in [
            ("C_SignFinal", CkRv::OK),
            ("C_SignFinal", CkRv::SESSION_HANDLE_INVALID),
            ("C_CloseSession", CkRv::OK),
            ("C_CloseAllSessions", CkRv::OK),
            ("C_OpenSession", CkRv::OK),
        ] {
            let mut state = State::new(&p);
            state.observe(&at(event(&p, "C_Initialize", SESSION_NONE, 0), 10, 20));
            state.observe(&at(open(&p, 7, 1), 30, 40));
            state.observe(&at(event(&p, "C_Initialize", SESSION_NONE, 0), 80, 90));
            state.observe(&at(open(&p, 7, 1), 100, 110));
            state.observe(&at(mechanism(&p, "C_SignInit", 7, 0x101, 0), 120, 130));
            let late = match name {
                "C_OpenSession" => open(&p, 7, 1),
                "C_CloseAllSessions" => Event {
                    slot_id: 1,
                    ..event(&p, name, SESSION_NONE, 0)
                },
                _ => event(&p, name, 7, rv.0),
            };
            state.observe(&at(late, 50, 140));
            state.observe(&at(event(&p, "C_Finalize", SESSION_NONE, 0), 60, 150));
            assert_eq!(state.open.len(), 1, "{name} {rv:?}");
            assert_eq!(state.active_ops.len(), 1, "{name} {rv:?}");
            assert_eq!(state.unmatched_closes, 0, "{name} {rv:?}");
        }
    }

    /// A thread asks for a session by an old number while another one is just
    /// getting that number for a new session. Being told that there is none says
    /// nothing about the new one.
    #[test]
    fn a_refusal_from_before_the_session_was_open_does_not_close_it() {
        let p = plan(&["C_OpenSession", "C_SignFinal", "C_SignInit"]);
        for (begin, left) in [(105, 1), (111, 0)] {
            let mut state = State::new(&p);
            state.observe(&at(open(&p, 7, 1), 100, 110));
            state.observe(&at(mechanism(&p, "C_SignInit", 7, 0x101, 0), 112, 115));
            let refusal = event(&p, "C_SignFinal", 7, CkRv::SESSION_HANDLE_INVALID.0);
            state.observe(&at(refusal, begin, 120));
            assert_eq!(state.open.len(), left, "{begin}");
            assert_eq!(state.active_ops.len(), left, "{begin}");
        }
    }

    /// What is remembered of the runs goes with the program.
    #[test]
    fn the_runs_of_a_library_are_freed_with_the_program() {
        let p = plan(&["C_Initialize", "C_Finalize", "C_OpenSession"]);
        for exec in [false, true] {
            let mut state = State::new(&p);
            state.observe(&at(event(&p, "C_Initialize", SESSION_NONE, 0), 10, 20));
            assert_eq!(state.runs.len(), 1);
            let gone: BTreeSet<ProcessKey> = state.runs.keys().map(|(owner, _)| *owner).collect();
            if exec {
                state.retire_processes_for_exec(&gone);
            } else {
                state.retire_processes(&gone);
            }
            assert!(state.runs.is_empty());
            assert_eq!(state.state_keys, state.retained_dynamic_keys());
        }
    }
