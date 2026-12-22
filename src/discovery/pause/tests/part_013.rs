    impl FakeIo {
        /// The scripted start times for one sample, read after its states.
        fn scripted_starts(&mut self) -> Result<BTreeMap<u32, u64>, String> {
            if let Some(starts) = self.starts.pop_front() {
                return starts;
            }
            // Unscripted tasks date at tick zero, matching the default test
            // baseline; a scripted birth dates against the scripted attach.
            Ok(self.last_states.keys().map(|tid| (*tid, 0)).collect())
        }
    }

    /// Looks owed after an arm run while the armed pause is idle, and wait
    /// while a hook has the child.
    #[test]
    fn an_idle_armed_service_makes_the_owed_looks() {
        for (key, looks) in [(PAUSE_ARMED, 1), (PAUSE_REQUESTED, 0)] {
            let mut io = FakeIo {
                authorization: Some(key),
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.armed = true;
            coordinator.ring_loss_baseline = io.fallback_ring_loss;
            let _ = coordinator.service(&mut io);
            let made = io.events.iter().filter(|event| **event == "look").count();
            assert_eq!(made, looks, "{key}: {:?}", io.events);
        }
    }

    /// The real adapter gives such a look its live frame.
    #[test]
    fn the_session_adapter_serves_an_owed_look() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::armed_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        engine.owe_look_for_test(owner);
        assert!(engine.owes_a_look());
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.look_after_arms(&mut None).expect("the look is served")
        });
        assert!(!engine.owes_a_look());
    }
