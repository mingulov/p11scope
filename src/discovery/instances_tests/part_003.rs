
    /// A `New`/`AdmittedFirst` sighting offers only with a routed
    /// call: unobserved keys, unarmed keys and armed-but-call-less
    /// keys all wait; only an armed key with a call offers.
    #[test]
    fn birth_sighting_offers_only_with_a_routed_call() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert!(
            !r.birth_sighting_may_offer(identity, FILE),
            "unseen keys wait"
        );
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(
            !r.birth_sighting_may_offer(identity, FILE),
            "a call-less sighting waits"
        );
        assert!(
            !r.birth_sighting_may_offer(identity, 7),
            "another file waits"
        );
        r.note_routed_call(identity, FILE, Some(Q::scripted(5)));
        assert!(
            r.birth_sighting_may_offer(identity, FILE),
            "the first call opens the sighting offer"
        );
        r.end_birth_retry(identity, FILE);
        assert!(
            !r.birth_sighting_may_offer(identity, FILE),
            "a consumed retry offers no more"
        );
        r.retire_image(identity);
        r.note_routed_call(identity, FILE, Some(Q::scripted(6)));
        assert!(
            !r.birth_sighting_may_offer(identity, FILE),
            "a retired key offers nothing"
        );
    }

    /// Re-offer budgets resume per pass (owner rule): three spends
    /// block the fourth until a pass repays one, full repayment
    /// restores exactly three (never credit), and repaid entries
    /// leave the map at zero.
    #[test]
    fn reoffer_budgets_resume_one_spend_per_pass() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        for _ in 0..3 {
            r.observe(seal(domain(), identity, 1, 0, r.fence()));
            assert!(r.evict_for_birth_reoffer(identity, FILE));
        }
        r.observe(seal(domain(), identity, 1, 0, r.fence()));
        assert!(
            !r.evict_for_birth_reoffer(identity, FILE),
            "three spends block the fourth"
        );
        r.resume_reoffer_budgets();
        assert!(
            r.evict_for_birth_reoffer(identity, FILE),
            "one pass repays one spend"
        );
        r.observe(seal(domain(), identity, 1, 0, r.fence()));
        assert!(
            !r.evict_for_birth_reoffer(identity, FILE),
            "the repaid spend blocks again at three outstanding"
        );
        r.resume_reoffer_budgets();
        r.resume_reoffer_budgets();
        r.resume_reoffer_budgets();
        r.resume_reoffer_budgets();
        for _ in 0..3 {
            r.observe(seal(domain(), identity, 1, 0, r.fence()));
            assert!(r.evict_for_birth_reoffer(identity, FILE));
        }
        r.observe(seal(domain(), identity, 1, 0, r.fence()));
        assert!(
            !r.evict_for_birth_reoffer(identity, FILE),
            "full repayment restores exactly three, never credit"
        );
        // Repaid entries leave the map: with a two-key budget table,
        // two spent keys block a third key's first spend until a pass
        // repays them out of the table.
        let mut capped = InstanceRouter::new(
            domain(),
            RouterLimits {
                observed_keys: 2,
                ..RouterLimits::default()
            },
        );
        for cookie in [COOKIE + 20, COOKIE + 21] {
            let key = image(cookie, 10);
            capped.observe(seal(domain(), key, 1, 0, capped.fence()));
            assert!(capped.evict_for_birth_reoffer(key, FILE));
        }
        let third = image(COOKIE + 22, 10);
        capped.observe(seal(domain(), third, 1, 0, capped.fence()));
        assert!(
            !capped.evict_for_birth_reoffer(third, FILE),
            "two spent entries clog the two-key table"
        );
        capped.resume_reoffer_budgets();
        assert!(
            capped.evict_for_birth_reoffer(third, FILE),
            "repaid entries leave the map instead of clogging the cap"
        );
    }

    /// Ticks route before they scan, so a first call lands before the
    /// first arming scan: the call pre-arms the retry, the sighting
    /// keeps it (never resets it), and the sighting offers with the
    /// waiting call.
    #[test]
    fn routed_call_before_first_sighting_pre_arms_the_retry() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.note_routed_call(identity, FILE, Some(Q::scripted(7)));
        assert!(
            !r.birth_sighting_may_offer(identity, FILE),
            "an unobserved key offers nothing yet"
        );
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(
            r.birth_sighting_may_offer(identity, FILE),
            "the sighting keeps the pre-armed call"
        );
        assert!(
            r.note_birth_offer(identity, FILE, Q::scripted(7)),
            "the waiting call's quantum offers"
        );
        assert!(!r.birth_retry_armed(identity, FILE));
    }

    /// A transiently refused birth is re-offered by evicting the
    /// key's observation: the minted mark clears, the eviction
    /// loss names the old instance, and the next scan mints a
    /// fresh instance that can carry a new birth. The re-offer
    /// budget is bounded per key; once spent, the key keeps its
    /// observation and minted mark (the refusal stays final).
    #[test]
    fn birth_reoffer_evicts_and_remints_within_budget() {
        let mut r = router();
        assert_eq!(
            r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
            ObserveOutcome::New
        );
        let first = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
        r.mark_admitted(image(COOKIE, 0), FILE);
        assert_eq!(
            r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
            ObserveOutcome::AdmittedFirst
        );
        r.note_minted(image(COOKIE, 0), FILE);
        assert_eq!(r.admitted_mint_counts().1, 1);
        // Unknown keys are never re-offered.
        assert!(!r.evict_for_birth_reoffer(image(0x99, 0), FILE));
        assert!(r.evict_for_birth_reoffer(image(COOKIE, 0), FILE));
        assert_eq!(
            r.admitted_mint_counts().1,
            0,
            "the re-offer clears the minted mark"
        );
        let losses = r.take_observation_losses();
        assert_eq!(losses.len(), 1, "the eviction loss is disclosed");
        assert_eq!(losses[0].ids, vec![first]);
        // The eviction arms exactly one birth cooldown, consumed
        // by the first re-observation.
        assert!(r.take_birth_reoffer_cooldown(image(COOKIE, 0), FILE));
        assert!(!r.take_birth_reoffer_cooldown(image(COOKIE, 0), FILE));
        assert_eq!(
            r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
            ObserveOutcome::New,
            "the next scan re-mints after the re-offer eviction"
        );
        let second = joined(r.route(call(2, stamp(2, 0, 0), ip_in(BASE_A))));
        assert_ne!(first, second, "the re-offered key gets a fresh instance");
        // The budget is bounded: further re-offers eventually
        // refuse and then leave the observation untouched.
        let mut evictions = 1;
        while r.evict_for_birth_reoffer(image(COOKIE, 0), FILE) {
            evictions += 1;
            assert!(evictions <= 8, "the re-offer budget must be small");
            assert_eq!(
                r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
                ObserveOutcome::New
            );
        }
        let kept = joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A))));
        assert_eq!(
            r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
            ObserveOutcome::Continued,
            "an exhausted budget evicts nothing"
        );
        assert_eq!(
            joined(r.route(call(4, stamp(2, 0, 0), ip_in(BASE_A)))),
            kept,
            "the retained instance survives budget exhaustion"
        );
    }

    /// Retirement frees the birth re-offer budget: `retire_image`
    /// drops its image's spent counts and cooldowns, and task
    /// retirement drops every exec of its cookie, so new keys
    /// keep re-offering instead of wedging on dead entries.
    #[test]
    fn retirement_frees_birth_reoffer_budget_for_new_keys() {
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                observed_keys: 4,
                ..RouterLimits::default()
            },
        );
        // Fill the budget table: four keys observed and re-offered once each.
        for (cookie, exec) in [(1, 0), (2, 0), (2, 1), (3, 0)] {
            let key = image(cookie, exec);
            let outcome = if exec == 0 {
                r.observe_legacy(observation_for(cookie, 2, load(BASE_A))).0
            } else {
                r.observe(seal(domain(), key, 2, 0, 0)).0
            };
            assert_eq!(outcome, ObserveOutcome::New);
            assert!(
                r.evict_for_birth_reoffer(key, FILE),
                "the first re-offer arms"
            );
        }
        let stuck = image(4, 0);
        assert_eq!(
            r.observe_legacy(observation_for(4, 2, load(BASE_A))).0,
            ObserveOutcome::New
        );
        assert!(
            !r.evict_for_birth_reoffer(stuck, FILE),
            "a full budget table refuses the new key"
        );
        assert!(
            !r.take_birth_reoffer_cooldown(stuck, FILE),
            "the refused re-offer arms no cooldown"
        );
        assert_eq!(
            r.observe_legacy(observation_for(4, 2, load(BASE_A))).0,
            ObserveOutcome::Continued,
            "the refused re-offer evicts nothing"
        );
        // Site 1: retiring the image frees exactly its key.
        r.retire_image(image(1, 0));
        assert!(
            !r.take_birth_reoffer_cooldown(image(1, 0), FILE),
            "retirement drops the dead cooldown"
        );
        assert!(
            r.evict_for_birth_reoffer(stuck, FILE),
            "the freed slot re-offers the new key"
        );
        // Site 2: retiring the task frees every exec of its cookie.
        let next = image(5, 0);
        assert_eq!(
            r.observe_legacy(observation_for(5, 2, load(BASE_A))).0,
            ObserveOutcome::New
        );
        assert!(
            !r.evict_for_birth_reoffer(next, FILE),
            "the table is full again"
        );
        r.retire_process(2);
        assert!(
            !r.take_birth_reoffer_cooldown(image(2, 0), FILE)
                && !r.take_birth_reoffer_cooldown(image(2, 1), FILE),
            "task retirement drops every exec cooldown"
        );
        assert!(
            r.evict_for_birth_reoffer(next, FILE),
            "task retirement frees the budget for the new key"
        );
        let last = image(6, 0);
        assert_eq!(
            r.observe_legacy(observation_for(6, 2, load(BASE_A))).0,
            ObserveOutcome::New
        );
        assert!(
            r.evict_for_birth_reoffer(last, FILE),
            "the second exec's slot frees too"
        );
    }
