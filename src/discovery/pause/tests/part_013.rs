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

    /// p11-kit's proxy loads its modules inside one getter call. Each stop
    /// that shows something new keeps the chain going, so the getter's return
    /// is held after any number of modules.
    #[test]
    fn stops_that_show_a_new_provider_do_not_use_up_the_chain() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        for stop in 0..3 * usize::from(MAX_SUCCESSORS_PER_ARM) {
            assert!(coordinator.is_armed(), "stop {stop}");
            // One of a module's three stops shows it.
            io.providers_known += usize::from(stop % 3 == 0);
            queue_next_stop(&mut io);
            coordinator.service(&mut io).unwrap();
        }
        assert!(coordinator.is_armed(), "the getter's return is held");
        assert_eq!(coordinator.counters().partial, 0);
    }

    /// The end of the chain stays: a provider that comes and goes, or a getter
    /// that hands out the same table each time, shows nothing new.
    #[test]
    fn a_provider_seen_before_does_not_prolong_the_chain() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.providers_known = 2;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        let mut stops = 1;
        while coordinator.is_armed() {
            io.providers_known = if stops % 2 == 0 { 2 } else { 0 };
            queue_next_stop(&mut io);
            coordinator.service(&mut io).unwrap();
            stops += 1;
            assert!(stops <= usize::from(MAX_SUCCESSORS_PER_ARM) + 1);
        }
        assert_eq!(stops, usize::from(MAX_SUCCESSORS_PER_ARM) + 1);
        assert_eq!(io.authorization, None, "no key is left behind");
    }
