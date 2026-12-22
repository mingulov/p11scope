    use super::*;
    use crate::attach::image_query::{CompleteEpochs, ImageScanProof, acquire_test_scan};

    fn seal(
        owner: NativeDomainId,
        identity: ImageIdentity,
        local: u64,
        fault: u64,
        fence: u64,
    ) -> ImageScanProof {
        acquire_test_scan(
            owner,
            identity,
            FILE,
            CompleteEpochs {
                local,
                global: 0,
                fault,
                sticky: 0,
                record_flags: 0,
            },
            load(BASE_A),
            fence,
        )
        .expect("nonempty stable acquisition")
    }

    fn facts(
        token: u64,
        owner: NativeDomainId,
        identity: ImageIdentity,
        local: u32,
        fault: u32,
    ) -> CallFacts {
        CallFacts {
            token,
            domain: owner,
            image: identity,
            entry: stamp(local, 0, fault),
            ret: stamp(local, 0, fault),
            ip: EntryIp::new(ip_in(BASE_A)),
            attached_offset: Some(TEXT),
        }
    }

    #[test]
    fn stable_full_image_seal_joins_nonempty_supported_load() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, 0)).0,
            ObserveOutcome::New
        );
        let first = joined(r.route(facts(1, domain(), identity, 1, 0)));
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, 0)).0,
            ObserveOutcome::Continued
        );
        assert_eq!(joined(r.route(facts(2, domain(), identity, 1, 0))), first);
        assert_eq!(r.instances_minted(), 1);
        assert_eq!(r.ranges_retained(), 3);
    }

    #[test]
    fn same_cookie_exec_images_never_share_instance() {
        let mut r = router();
        let old = image(COOKIE, 10);
        let successor = image(COOKIE, 11);
        r.observe(seal(domain(), old, 1, 0, 0));
        let old_id = joined(r.route(facts(1, domain(), old, 1, 0)));
        assert_eq!(
            r.observe(seal(domain(), successor, 1, 0, 0)).0,
            ObserveOutcome::New
        );
        let new_id = joined(r.route(facts(2, domain(), successor, 1, 0)));
        assert_ne!(old_id, new_id);
        assert_eq!(joined(r.route(facts(3, domain(), old, 1, 0))), old_id);
    }

    /// Wide-ticket boundaries (ADR identity-design P1.2): the ledger spans
    /// the full 262,144 budget; past-the-end still reads retired.
    #[test]
    fn retirement_ledger_covers_wide_tickets_to_the_budget_end() {
        assert_eq!(RetirementLedger::index(200_000), Some(199_999));
        assert_eq!(RetirementLedger::index(262_144), Some(262_143));
        let mut ledger = RetirementLedger::new();
        let edge = ImageKey {
            cookie: 262_144,
            exec: 3,
        };
        assert!(!ledger.retired(edge));
        ledger.retire_image(edge);
        assert!(ledger.retired(edge));
        ledger.retire_task(200_000);
        assert!(ledger.retired(ImageKey {
            cookie: 200_000,
            exec: 0
        }));
        assert_eq!(RetirementLedger::index(262_145), None);
        assert!(ledger.retired(ImageKey {
            cookie: 262_145,
            exec: 0
        }));
        assert_eq!(RetirementLedger::index(0), None);
    }

    #[test]
    fn retired_exec_allows_same_cookie_successor() {
        let mut r = router();
        let old = image(COOKIE, 10);
        let successor = image(COOKIE, 11);
        r.observe(seal(domain(), old, 1, 0, 0));
        let old_id = joined(r.route(facts(1, domain(), old, 1, 0)));
        assert_eq!(r.route(facts(2, domain(), old, 2, 0)), Route::Pending);
        assert_eq!(r.route(facts(3, domain(), successor, 2, 0)), Route::Pending);
        assert_eq!(
            r.retire_image(old),
            vec![(2, Route::Unknown(UnknownReason::Retired))],
        );
        assert_eq!(r.pending_len(), 1);
        let (outcome, resolved) = r.observe(seal(domain(), successor, 2, 0, r.fence()));
        assert_eq!(outcome, ObserveOutcome::New);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].0, 3);
        let successor_id = joined(resolved[0].1);
        assert_ne!(successor_id, old_id);
        assert_eq!(
            joined(r.route(facts(4, domain(), successor, 2, 0))),
            successor_id
        );
    }

    #[test]
    fn old_scan_after_exec_never_revives() {
        let mut r = router();
        let old = image(COOKIE, 10);
        let successor = image(COOKIE, 11);
        r.observe(seal(domain(), old, 1, 0, 0));
        let old_id = joined(r.route(facts(1, domain(), old, 1, 0)));
        let cached = seal(domain(), old, 1, 0, r.fence());
        r.retire_image(old);
        assert_eq!(r.observe(cached).0, ObserveOutcome::Retired);
        assert_eq!(
            r.route(facts(2, domain(), old, 1, 0)),
            Route::Unknown(UnknownReason::Retired)
        );
        assert_eq!(
            r.observe(seal(domain(), successor, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert_ne!(joined(r.route(facts(3, domain(), successor, 1, 0))), old_id);
        assert_eq!(
            r.observe(seal(domain(), old, 1, 0, r.fence())).0,
            ObserveOutcome::Retired
        );
    }

    #[test]
    fn equal_cookie_foreign_domain_refuses() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.observe(seal(domain(), identity, 1, 0, 0));
        let own_id = joined(r.route(facts(1, domain(), identity, 1, 0)));
        let before = (
            r.instances_minted(),
            r.ranges_retained(),
            r.pending_len(),
            r.counters().joined,
        );
        let foreign = NativeDomainId::mint();
        assert_ne!(foreign, domain());
        assert_eq!(
            r.route(facts(2, foreign, identity, 1, 0)),
            Route::Unknown(UnknownReason::ForeignDomain)
        );
        assert_eq!(
            (
                r.instances_minted(),
                r.ranges_retained(),
                r.pending_len(),
                r.counters().joined
            ),
            before
        );
        assert_eq!(joined(r.route(facts(3, domain(), identity, 1, 0))), own_id);
    }

    #[test]
    fn out_of_range_file_stamp_refuses_before_pending_capacity() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.observe(seal(domain(), identity, 1, 0, 0));
        let own_id = joined(r.route(facts(1, domain(), identity, 1, 0)));
        let mut invalid = facts(2, domain(), identity, 1, 0);
        invalid.entry.file_slot_plus1 = (instance::FILE_SLOTS + 1) as u16;
        invalid.ret = invalid.entry;
        assert_eq!(r.route(invalid), Route::Unknown(UnknownReason::NoFile));
        assert_eq!(r.pending_len(), 0);
        assert_eq!(r.instances_minted(), 1);
        assert_eq!(joined(r.route(facts(3, domain(), identity, 1, 0))), own_id);
    }

    #[test]
    fn foreign_domain_seal_never_resolves_pending() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(r.route(facts(1, domain(), identity, 1, 0)), Route::Pending);
        let foreign = NativeDomainId::mint();
        let before = r.counters();
        assert_eq!(
            r.observe(seal(foreign, identity, 1, 0, r.fence())),
            (ObserveOutcome::ForeignDomain, Vec::new()),
        );
        assert_eq!(r.instances_minted(), 0);
        assert_eq!(r.ranges_retained(), 0);
        assert_eq!(r.pending_len(), 1);
        assert_eq!(r.counters(), before);
        let (outcome, resolved) = r.observe(seal(domain(), identity, 1, 0, r.fence()));
        assert_eq!(outcome, ObserveOutcome::New);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].0, 1);
        assert_eq!(
            joined(r.route(facts(2, domain(), identity, 1, 0))),
            joined(resolved[0].1)
        );
    }

    #[test]
    fn retirement_eviction_cannot_reopen_ended_image() {
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                retired_cookies: 1,
                ..RouterLimits::default()
            },
        );
        let ended = image(COOKIE, 10);
        let successor = image(COOKIE, 11);
        let other = image(COOKIE + 1, 3);
        r.observe(seal(domain(), ended, 1, 0, 0));
        r.observe(seal(domain(), other, 1, 0, 0));
        joined(r.route(facts(1, domain(), other, 1, 0)));
        // This old seal already reads the next kernel fault. Its original
        // router fence still predates the audit and may never be restamped.
        let cached = seal(domain(), ended, 1, 1, r.fence());
        r.retire_image(ended);
        r.retire_image(image(COOKIE + 2, 1));
        r.audit(1, 0, 0);
        assert_eq!(r.observe(cached).0, ObserveOutcome::StaleEra);
        assert_eq!(
            r.observe(seal(domain(), ended, 1, 1, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.route(facts(2, domain(), ended, 1, 1)),
            Route::Unknown(UnknownReason::Retired)
        );
        assert_eq!(
            r.observe(seal(domain(), successor, 1, 1, r.fence())).0,
            ObserveOutcome::New
        );
        joined(r.route(facts(3, domain(), successor, 1, 1)));
        assert_eq!(
            r.observe(seal(domain(), other, 1, 1, r.fence())).0,
            ObserveOutcome::New
        );
        joined(r.route(facts(4, domain(), other, 1, 1)));
    }

    #[test]
    fn retirement_overflow_never_poisons_an_unrelated_fresh_cookie() {
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                retired_cookies: 1,
                ..RouterLimits::default()
            },
        );
        let ended = image(COOKIE, 1_000_000);
        let fresh = image(COOKIE + 1, 0);
        r.observe(seal(domain(), ended, 1, 0, 0));
        joined(r.route(facts(1, domain(), ended, 1, 0)));
        r.retire_image(ended);
        r.retire_image(image(COOKIE + 2, 2));
        r.audit(1, 0, 0);
        assert_eq!(
            r.observe(seal(domain(), ended, 1, 1, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.observe(seal(domain(), fresh, 1, 1, r.fence())).0,
            ObserveOutcome::New
        );
        joined(r.route(facts(2, domain(), fresh, 1, 1)));
    }

    #[test]
    fn retirement_overflow_preserves_another_cookies_low_exec_successor() {
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                retired_cookies: 1,
                ..RouterLimits::default()
            },
        );
        let high = image(COOKIE, 1_000_000);
        let old = image(COOKIE + 1, 3);
        let successor = image(COOKIE + 1, 4);
        r.observe(seal(domain(), old, 1, 0, 0));
        let old_id = joined(r.route(facts(1, domain(), old, 1, 0)));
        r.retire_image(high);
        r.retire_image(old);
        r.audit(1, 0, 0);
        assert_eq!(
            r.observe(seal(domain(), high, 1, 1, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.observe(seal(domain(), old, 1, 1, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.observe(seal(domain(), successor, 1, 1, r.fence())).0,
            ObserveOutcome::New
        );
        assert_ne!(joined(r.route(facts(2, domain(), successor, 1, 1))), old_id);
    }

    #[test]
    fn task_retirement_keeps_never_observed_pending_until_counted_refusal() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(r.route(facts(1, domain(), identity, 1, 0)), Route::Pending);
        // The task retired before any scan admitted it: the call stays
        // pending instead of shedding as retired.
        assert_eq!(r.retire_process(COOKIE), Vec::new());
        assert_eq!(r.pending_len(), 1);
        assert!(
            !r.unknown_counts().contains_key(&UnknownReason::Retired),
            "nothing sheds at retirement: {:?}",
            r.unknown_counts()
        );
        // The retirement still marks: late observations refuse and
        // newcomers fail fast.
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.route(facts(2, domain(), identity, 1, 0)),
            Route::Unknown(UnknownReason::Retired)
        );
        // The kept call ends as a counted unobserved refusal, never retired.
        assert_eq!(
            r.expire_image(identity),
            vec![(1, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert_eq!(r.pending_len(), 0);
    }

    #[test]
    fn task_retirement_sheds_observed_keys_and_keeps_never_observed_keys() {
        let mut r = router();
        let old = image(COOKIE, 10);
        r.observe(seal(domain(), old, 1, 0, 0));
        // Newer epochs on the observed key: pending, admitted key.
        assert_eq!(r.route(facts(1, domain(), old, 2, 0)), Route::Pending);
        // Never-observed exec of the same task: pending, unadmitted key.
        let successor = image(COOKIE, 11);
        assert_eq!(r.route(facts(2, domain(), successor, 2, 0)), Route::Pending);
        // Never-observed file of the admitted image: pending, unadmitted key.
        let mut other_file = facts(3, domain(), old, 2, 0);
        other_file.entry.file_slot_plus1 = (FILE + 2) as u16;
        other_file.ret = other_file.entry;
        assert_eq!(r.route(other_file), Route::Pending);
        // Only the admitted key's pending sheds as retired.
        assert_eq!(
            r.retire_process(COOKIE),
            vec![(1, Route::Unknown(UnknownReason::Retired))]
        );
        assert_eq!(r.pending_len(), 2);
        // The kept calls end as counted unobserved refusals.
        assert_eq!(
            r.expire_image(successor),
            vec![(2, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert_eq!(
            r.expire_image(old),
            vec![(3, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert_eq!(r.pending_len(), 0);
    }

    #[test]
    fn image_retirement_keeps_never_observed_pending_but_still_marks() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(r.route(facts(1, domain(), identity, 1, 0)), Route::Pending);
        // No observation exists: the pending call stays instead of shedding.
        assert_eq!(r.retire_image(identity), Vec::new());
        assert_eq!(r.pending_len(), 1);
        // The retirement still marks: the image can never be admitted late.
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.route(facts(2, domain(), identity, 1, 0)),
            Route::Unknown(UnknownReason::Retired)
        );
        // The kept call ends as a counted unobserved refusal.
        assert_eq!(
            r.expire_image(identity),
            vec![(1, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert_eq!(r.pending_len(), 0);
    }

    #[test]
    fn image_retirement_sheds_observed_key_pending_and_keeps_never_observed_file() {
        let mut r = router();
        let old = image(COOKIE, 10);
        r.observe(seal(domain(), old, 1, 0, 0));
        assert_eq!(r.route(facts(1, domain(), old, 2, 0)), Route::Pending);
        let mut other_file = facts(2, domain(), old, 2, 0);
        other_file.entry.file_slot_plus1 = (FILE + 2) as u16;
        other_file.ret = other_file.entry;
        assert_eq!(r.route(other_file), Route::Pending);
        assert_eq!(
            r.retire_image(old),
            vec![(1, Route::Unknown(UnknownReason::Retired))]
        );
        assert_eq!(r.pending_len(), 1);
        assert_eq!(
            r.expire_image(old),
            vec![(2, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert_eq!(r.pending_len(), 0);
    }

    #[test]
    fn pending_expiry_and_retirement_are_image_scoped() {
        let mut r = router();
        let old = image(COOKIE, 10);
        let successor = image(COOKIE, 11);
        let other = image(COOKIE + 1, 2);
        for (token, identity) in [(1, old), (2, successor), (3, other)] {
            assert_eq!(
                r.route(facts(token, domain(), identity, 1, 0)),
                Route::Pending
            );
        }
        assert_eq!(
            r.expire_image(old),
            vec![(1, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert!(r.expire_image(old).is_empty());
        assert_eq!(r.pending_len(), 2);
        let (_, successor_calls) = r.observe(seal(domain(), successor, 1, 0, 0));
        assert_eq!(successor_calls.len(), 1);
        assert_eq!(successor_calls[0].0, 2);
        joined(successor_calls[0].1);
        let (_, other_calls) = r.observe(seal(domain(), other, 1, 0, 0));
        assert_eq!(other_calls.len(), 1);
        assert_eq!(other_calls[0].0, 3);
        joined(other_calls[0].1);
        assert_eq!(r.pending_len(), 0);
    }

    #[test]
    fn sealed_original_fence_cannot_be_restamped() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.observe(seal(domain(), identity, 1, 0, 0));
        joined(r.route(facts(1, domain(), identity, 1, 0)));
        let cached = seal(domain(), identity, 1, 1, r.fence());
        r.audit(1, 0, 0);
        assert_eq!(r.fence(), 1);
        assert_eq!(r.observe(cached).0, ObserveOutcome::StaleEra);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 1, r.fence())).0,
            ObserveOutcome::New
        );
        joined(r.route(facts(2, domain(), identity, 1, 1)));
    }

    #[test]
    fn exhausted_fence_never_reuses_zero_authority() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.observe(seal(domain(), identity, 1, 0, 0));
        joined(r.route(facts(1, domain(), identity, 1, 0)));
        let cached_zero = seal(domain(), identity, 1, 1, 0);
        r.standing.fence = u64::MAX;
        r.audit(1, 0, 0);
        assert_eq!(
            r.fence(),
            u64::MAX,
            "exhaustion must not wrap the retained authority"
        );
        assert_eq!(r.observe(cached_zero).0, ObserveOutcome::StaleEra);
        assert_eq!(
            r.route(facts(2, domain(), identity, 1, 1)),
            Route::Unknown(UnknownReason::AuthorityExhausted)
        );
    }

    #[test]
    fn fault_outside_stamp_width_permanently_refuses() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.observe(seal(domain(), identity, 1, 0, 0));
        joined(r.route(facts(1, domain(), identity, 1, 0)));
        r.audit(u64::from(u32::MAX) + 1, 0, 0);
        assert_eq!(
            r.route(facts(2, domain(), identity, 1, 0)),
            Route::Unknown(UnknownReason::AuthorityExhausted)
        );
        r.audit(0, 0, 0);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::StaleEra
        );
        assert_eq!(
            r.route(facts(3, domain(), identity, 1, 0)),
            Route::Unknown(UnknownReason::AuthorityExhausted)
        );
    }

    #[test]
    fn decreasing_fault_never_reopens_a_completed_era() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.audit(1, 0, 0);
        r.observe(seal(domain(), identity, 1, 1, r.fence()));
        joined(r.route(facts(1, domain(), identity, 1, 1)));
        r.audit(0, 0, 0);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::StaleEra
        );
        assert_eq!(
            r.route(facts(2, domain(), identity, 1, 0)),
            Route::Unknown(UnknownReason::AuthorityExhausted)
        );
    }

    /// A known image whose first admitted call lands mints one birth
    /// quantum on its next observation: the setup slice sights the
    /// image but its inputs refuse admission, so without this the run
    /// slices (admitted) observe Known forever and no birth installs.
    #[test]
    fn first_admitted_observation_mints_once() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Continued
        );
        r.mark_admitted(identity, FILE);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::AdmittedFirst,
            "first observation after admission mints"
        );
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Continued,
            "the admitted mint happens once"
        );
    }

    /// The retry offers only in the quantum of the key's first routed
    /// call, whichever of that call and the key's observation comes
    /// first in it. Call-less observations offer nothing but stay
    /// armed: an idle offer could never match an input.
    #[test]
    fn birth_retry_offers_once_per_quantum_until_the_first_call() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(
            !r.note_birth_offer(identity, FILE, Q::scripted(1)),
            "a call-less sighting offers nothing"
        );
        assert!(
            r.birth_retry_armed(identity, FILE),
            "a call-less sighting stays armed"
        );
        assert!(
            !r.note_birth_offer(identity, FILE, Q::scripted(1)),
            "no offer in the same quantum either"
        );
        assert!(
            !r.note_birth_offer(identity, FILE, Q::scripted(2)),
            "a quiet later quantum offers nothing"
        );
        assert!(
            r.birth_retry_armed(identity, FILE),
            "quiet quanta keep the retry armed"
        );
        // Call first, then the observation, in quantum 3: one offer, then over.
        r.note_routed_call(identity, FILE, Some(Q::scripted(3)));
        assert!(r.birth_retry_armed(identity, FILE));
        assert!(
            r.note_birth_offer(identity, FILE, Q::scripted(3)),
            "the first call's quantum"
        );
        assert!(!r.birth_retry_armed(identity, FILE), "the retry ends");
        assert!(!r.note_birth_offer(identity, FILE, Q::scripted(4)));

        // Observation first, then the call, in one quantum: the
        // observation waits, the call's quantum offers.
        let other = image(COOKIE + 2, 10);
        r.observe(seal(domain(), other, 1, 0, r.fence()));
        assert!(!r.note_birth_offer(other, FILE, Q::scripted(5)));
        assert!(r.birth_retry_armed(other, FILE));
        r.note_routed_call(other, FILE, Some(Q::scripted(5)));
        assert!(r.birth_retry_armed(other, FILE));
        assert!(
            r.note_birth_offer(other, FILE, Q::scripted(5)),
            "the call's quantum offers after the wait"
        );
        assert!(!r.birth_retry_armed(other, FILE));

        // A first call with no later observation in its quantum: the
        // next quantum is past its first record, so no offer.
        let late = image(COOKIE + 3, 10);
        r.observe(seal(domain(), late, 1, 0, r.fence()));
        assert!(!r.note_birth_offer(late, FILE, Q::scripted(6)));
        r.note_routed_call(late, FILE, Some(Q::scripted(7)));
        assert!(!r.note_birth_offer(late, FILE, Q::scripted(8)));
        assert!(!r.birth_retry_armed(late, FILE));

        // A call outside any collected quantum ends the retry.
        let bare = image(COOKIE + 4, 10);
        r.observe(seal(domain(), bare, 1, 0, r.fence()));
        r.note_routed_call(bare, FILE, None);
        assert!(!r.birth_retry_armed(bare, FILE));
    }

    /// A voided image re-arms its birth retry for a reseed: after the
    /// first birth consumed the retry, re-arming waits for the
    /// reseed's first call and offers one more birth in its quantum;
    /// unknown and retired images re-arm nothing.
    #[test]
    fn reseed_rearms_birth_retry_for_observed_images_only() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        r.end_birth_retry(identity, FILE);
        assert!(!r.birth_retry_armed(identity, FILE));
        assert_eq!(r.rearm_image_for_reseed(identity), 1);
        assert!(r.birth_retry_armed(identity, FILE));
        assert!(
            !r.note_birth_offer(identity, FILE, Q::scripted(99)),
            "the re-armed retry waits for the reseed call"
        );
        assert!(r.birth_retry_armed(identity, FILE));
        r.note_routed_call(identity, FILE, Some(Q::scripted(100)));
        assert!(
            r.note_birth_offer(identity, FILE, Q::scripted(100)),
            "the reseed call's quantum offers one more birth"
        );
        // A live retry restarts fresh under a reseed: the dead
        // incarnation's waiting call never spends the new one's offer.
        let waiting = image(COOKIE + 9, 10);
        assert_eq!(
            r.observe(seal(domain(), waiting, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        r.note_routed_call(waiting, FILE, Some(Q::scripted(101)));
        assert_eq!(r.rearm_image_for_reseed(waiting), 1);
        assert!(
            !r.note_birth_offer(waiting, FILE, Q::scripted(101)),
            "the reseed drops the dead incarnation's waiting call"
        );
        assert!(r.birth_retry_armed(waiting, FILE));
        r.note_routed_call(waiting, FILE, Some(Q::scripted(102)));
        assert!(
            r.note_birth_offer(waiting, FILE, Q::scripted(102)),
            "the reseeded key offers with its own new call"
        );
        assert_eq!(
            r.rearm_image_for_reseed(image(0x99, 0)),
            0,
            "an unknown image re-arms nothing"
        );
        r.retire_image(identity);
        assert_eq!(
            r.rearm_image_for_reseed(identity),
            0,
            "a retired image re-arms nothing"
        );
    }

    /// A key sighted `New` keeps its birth armed across quiet passes
    /// and across admission, so the pass holding its first call can
    /// still birth it; the outcome itself stays `Continued`. Only the
    /// offer consumes the retry; retirement ends it.
    #[test]
    fn sighted_key_stays_armed_across_admission_until_its_offer() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert!(!r.birth_retry_armed(identity, FILE), "unseen key");
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        for pass in 0..3 {
            assert!(r.birth_retry_armed(identity, FILE), "quiet pass {pass}");
            assert_eq!(
                r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
                ObserveOutcome::Continued
            );
        }
        assert!(!r.birth_retry_armed(identity, 7), "another file is unarmed");
        r.mark_admitted(identity, FILE);
        assert!(
            r.birth_retry_armed(identity, FILE),
            "admission keeps the retry for its offer"
        );
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::AdmittedFirst,
            "the admitted mark keeps its existing one-shot path"
        );
        assert!(
            r.birth_retry_armed(identity, FILE),
            "the admitted mint does not consume the retry"
        );
        r.note_routed_call(identity, FILE, Some(Q::scripted(9)));
        assert!(
            r.note_birth_offer(identity, FILE, Q::scripted(9)),
            "the first call's quantum offers"
        );
        assert!(!r.birth_retry_armed(identity, FILE), "the offer ends it");

        let other = image(COOKIE + 1, 10);
        assert_eq!(
            r.observe(seal(domain(), other, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(r.birth_retry_armed(other, FILE));
        r.retire_image(other);
        assert!(
            !r.birth_retry_armed(other, FILE),
            "retirement ends the retry"
        );
    }

    /// A remint is a new incarnation: a call the dead incarnation
    /// routed cannot spend the new one's offer (its stale quantum
    /// ends the kept retry), and the new incarnation's own call
    /// pre-arms fresh and offers.
    #[test]
    fn remint_rearms_a_fresh_birth_retry() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(!r.note_birth_offer(identity, FILE, Q::scripted(1)));
        // The old incarnation routes a call in a quantum that did not
        // observe it: its retry keeps that quantum as the first call.
        r.note_routed_call(identity, FILE, Some(Q::scripted(2)));
        assert!(r.birth_retry_armed(identity, FILE));
        assert_eq!(
            r.observe(seal(domain(), identity, 2, 0, r.fence())).0,
            ObserveOutcome::New,
            "a moved local epoch remints"
        );
        assert!(
            !r.note_birth_offer(identity, FILE, Q::scripted(3)),
            "the dead incarnation's stale quantum offers nothing"
        );
        assert!(
            !r.birth_retry_armed(identity, FILE),
            "the stale quantum ends the kept retry"
        );
        r.note_routed_call(identity, FILE, Some(Q::scripted(4)));
        assert!(
            r.note_birth_offer(identity, FILE, Q::scripted(4)),
            "the new incarnation offers its own birth with its call"
        );
        assert!(!r.birth_retry_armed(identity, FILE));
    }

    /// A consumed retry birth mints: the same-quantum admission mark
    /// is cancelled, so the next observation stays Continued instead
    /// of arming a second admitted mint that the Joint drain would
    /// refuse for the now-Joint key.
    #[test]
    fn consumed_retry_birth_mints_and_cancels_same_quantum_mark() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        // Same-quantum order: the admission marks, then the retry
        // birth is consumed.
        r.mark_admitted(identity, FILE);
        r.end_birth_retry(identity, FILE);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Continued,
            "the consumed retry already minted: no second admitted mint"
        );
        // Later admissions stay plain continuations (at most one mint).
        r.mark_admitted(identity, FILE);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Continued,
            "the key stays minted"
        );
    }

    /// Eviction ends an evicted key's retry; a re-sighted key arms
    /// fresh.
    #[test]
    fn eviction_ends_the_evicted_keys_birth_retry() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                observed_keys: 1,
                ..RouterLimits::default()
            },
        );
        let first = image(COOKIE, 10);
        let second = image(COOKIE + 1, 10);
        r.observe(seal(domain(), first, 1, 0, r.fence()));
        r.note_routed_call(first, FILE, Some(Q::scripted(2)));
        assert!(r.birth_retry_armed(first, FILE));
        assert_eq!(
            r.observe(seal(domain(), second, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(!r.birth_retry_armed(first, FILE), "eviction ends the retry");
        assert!(r.birth_retry_armed(second, FILE));
        r.observe(seal(domain(), first, 1, 0, r.fence()));
        assert!(
            !r.note_birth_offer(first, FILE, Q::scripted(3)),
            "the re-sighted key waits for its call"
        );
        assert!(r.birth_retry_armed(first, FILE));
        r.note_routed_call(first, FILE, Some(Q::scripted(3)));
        assert!(
            r.note_birth_offer(first, FILE, Q::scripted(3)),
            "the re-sighted key offers fresh with its call"
        );
    }
