    use super::*;

    fn initial_pair(capture: &mut SemanticCapture, io: &mut ScriptIo) -> TickReport {
        io.semantic_call("C_SignInit", 0, 0);
        io.semantic_call("C_Sign", 0, 0);
        let report = capture.tick_with(io).unwrap();
        assert_eq!(report.calls().count(), 2);
        assert!(
            report
                .calls()
                .all(|call| matches!(call.route(), Route::Joined(_)))
        );
        assert!(
            report
                .outcomes()
                .iter()
                .all(|item| !matches!(item, TickOutcome::Invalidation(_)))
        );
        assert_eq!(capture.router.ranges_retained(), 2);
        report
    }

    fn id(route: Route) -> InstanceId {
        let Route::Joined(id) = route else {
            panic!("nonempty supported join required")
        };
        id
    }

    fn gap(capture: &SemanticCapture) -> PhysicalSemanticGap {
        let binding = &capture.bindings[&1];
        PhysicalSemanticGap::test_episode(binding.domain, binding.image, binding.pin.clone())
    }

    fn barrier(report: &TickReport) -> &Invalidation {
        report
            .outcomes()
            .iter()
            .find_map(|outcome| match outcome {
                TickOutcome::Invalidation(value)
                    if matches!(value.scope(), InvalidationScope::FaultEra) =>
                {
                    Some(value)
                }
                _ => None,
            })
            .expect("one producer-visible fault barrier")
    }

    #[test]
    fn native_semantic_current_receipt_requires_original_pin_and_accepted_scan() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        let mut report = initial_pair(&mut capture, &mut io);
        let joined = id(report.calls().next().unwrap().route());
        assert_eq!(
            report.current.len(),
            1,
            "accepted complete first scan must yield registration authority"
        );
        let mut receipt = report.current.pop().unwrap();
        assert_eq!(receipt.domain(), io.domain);
        assert_eq!(receipt.image(), io.current_image);
        assert_eq!(receipt.instances(), &[joined]);
        assert!(receipt.endpoint() == io.endpoint(0).unwrap());
        assert!(Arc::ptr_eq(receipt.original_pin(), &io.pin));
        assert!(Arc::ptr_eq(
            &receipt.watched.retirement_lease(),
            &io.watched[0].retirement_lease()
        ));
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Ok(())
        );

        io.fail_file = Some(0);
        io.semantic_call("C_Sign", 0, 0);
        let cached = capture.tick_with(&mut io).unwrap();
        assert_eq!(
            cached.calls().next().unwrap().route(),
            Route::Joined(joined)
        );
        assert!(
            cached.current().is_empty(),
            "a refused fresh scan cannot grant a cached Joined call currency"
        );
        assert_eq!(cached.scan_refusals, vec![ImageQueryRefusal::Unstable]);
        let (owned_cached, no_receipts) = cached.into_parts();
        assert_eq!(owned_cached.len(), 1);
        assert!(no_receipts.is_empty());
        io.fail_file = None;
        let refresh = capture
            .refresh_with(&mut io, receipt.pin.clone(), 0)
            .unwrap();
        assert_eq!(refresh.collected_calls, 0);
        assert_eq!(refresh.current.len(), 1, "fresh no-call scan can register");

        let original_domain = receipt.domain;
        receipt.domain = NativeDomainId::mint();
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Domain)
        );
        receipt.domain = original_domain;
        let original_pin = receipt.pin.clone();
        receipt.pin = Arc::new(PidPin::open(original_pin.pid()).unwrap());
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Custody)
        );
        receipt.pin = original_pin;
        receipt.image.exec_id += 1;
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Custody)
        );
        receipt.image.exec_id -= 1;
        receipt.endpoint.file_slot = 1;
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Attachment)
        );
        assert_eq!(capture.router.instances_minted(), 1);
        assert_eq!(io.raises, 0);
        receipt.endpoint.file_slot = 0;
        capture.stop();
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Stopped)
        );
    }

    // NOTE (birth-offer gating): a call-less New scan is unreachable
    // through ticks (scan jobs schedule only from awaiting calls, and
    // awaiting calls record first-call first; refresh jobs target
    // existing bindings, so they never pose a first sighting
    // either). The scan-site sighting wire itself is pinned by
    // direct `accept_scan` twins below
    // (`scan_site_call_less_new_scan_offers_no_birth` +
    // `scan_site_first_call_new_scan_offers_birth`); its probe,
    // `birth_sighting_may_offer`, is twinned at the router
    // (`birth_sighting_offers_only_with_a_routed_call`), and the
    // acceptance lane verifies quiet keys stay silent (no idle
    // NoAdmission rows).

    /// Scan-site sighting wire (M10): a call-less New scan with an
    /// armed birth cut offers no birth — the wire (not the cut)
    /// withholds it. Dropping `&& sighting_may_offer` forms the
    /// birth and fails this test.
    #[test]
    fn scan_site_call_less_new_scan_offers_no_birth() {
        use crate::attach::image_query::{CompleteEpochs, acquire_test_scan};
        use crate::discovery::instances::MapRange;
        use crate::semantics_objects::journal::JournalBirthCut;
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let domain = NativeDomainId::mint();
        let mut io = ScriptIo::small(domain);
        let mut capture = super::capture(&io);
        let endpoint = io.endpoint(0).expect("slot 0 scripted");
        let image = ImageIdentity {
            task_cookie: 0x51,
            exec_id: 7,
        };
        let fence = capture.router.fence();
        let proof = acquire_test_scan(
            io.domain,
            image,
            endpoint.file_slot,
            CompleteEpochs {
                local: 2,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            vec![MapRange::new(0x1000, 0x2000, 0, true)],
            fence,
        )
        .expect("stable acquisition");
        let job = ScanJob {
            image,
            endpoint,
            slot: 0,
            pin: io.pin.clone(),
            deadline: io.now + Duration::from_secs(60),
            birth_cut: Some((JournalBirthCut::for_test(domain, 1, 1), Q::scripted(5))),
        };
        let mut report = TickReport::default();
        capture.accept_scan(&mut io, proof, &job, fence, &mut report);
        assert_eq!(report.observations, vec![ObserveOutcome::New]);
        assert_eq!(report.current.len(), 1, "the scan forms its receipt");
        assert!(
            report.current[0].birth.is_none(),
            "a call-less sighting offers no birth"
        );
        assert_eq!(
            capture.birth_offers_formed, 0,
            "no offer counted without a call"
        );
    }

    /// Twin: the same armed New scan after its first routed call
    /// offers the birth through the wire (the probe opens, the cut
    /// carries it).
    #[test]
    fn scan_site_first_call_new_scan_offers_birth() {
        use crate::attach::image_query::{CompleteEpochs, acquire_test_scan};
        use crate::discovery::instances::MapRange;
        use crate::semantics_objects::journal::JournalBirthCut;
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let domain = NativeDomainId::mint();
        let mut io = ScriptIo::small(domain);
        let mut capture = super::capture(&io);
        let endpoint = io.endpoint(0).expect("slot 0 scripted");
        let image = ImageIdentity {
            task_cookie: 0x51,
            exec_id: 7,
        };
        capture
            .router
            .note_routed_call(image, endpoint.file_slot, Some(Q::scripted(5)));
        let fence = capture.router.fence();
        let proof = acquire_test_scan(
            io.domain,
            image,
            endpoint.file_slot,
            CompleteEpochs {
                local: 2,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            vec![MapRange::new(0x1000, 0x2000, 0, true)],
            fence,
        )
        .expect("stable acquisition");
        let job = ScanJob {
            image,
            endpoint,
            slot: 0,
            pin: io.pin.clone(),
            deadline: io.now + Duration::from_secs(60),
            birth_cut: Some((JournalBirthCut::for_test(domain, 1, 1), Q::scripted(5))),
        };
        let mut report = TickReport::default();
        capture.accept_scan(&mut io, proof, &job, fence, &mut report);
        assert_eq!(report.observations, vec![ObserveOutcome::New]);
        assert_eq!(report.current.len(), 1, "the scan forms its receipt");
        assert!(
            report.current[0].birth.is_some(),
            "the first call opens the sighting offer"
        );
        assert_eq!(
            capture.birth_offers_formed, 1,
            "one offer counted with its call"
        );
    }

    /// Every scan pass repays one re-offer spend per key: three
    /// spends block until the next tick, which re-opens exactly one.
    #[test]
    fn scan_pass_resumes_spent_reoffer_budgets() {
        use crate::attach::image_query::{CompleteEpochs, acquire_test_scan};
        use crate::discovery::instances::MapRange;
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        let domain = io.domain;
        let image = io.current_image;
        let fence = capture.router.fence();
        let proof = || {
            acquire_test_scan(
                domain,
                image,
                0,
                CompleteEpochs {
                    local: 1,
                    global: 0,
                    fault: 0,
                    sticky: 0,
                    record_flags: 0,
                },
                vec![MapRange::new(0x1000, 0x2000, 0, true)],
                fence,
            )
            .unwrap()
        };
        for _ in 0..3 {
            let scan = proof();
            capture.router.observe(scan);
            assert!(capture.reoffer_birth_for(image, 0));
        }
        let scan = proof();
        capture.router.observe(scan);
        assert!(
            !capture.reoffer_birth_for(image, 0),
            "three spends block the fourth"
        );
        io.semantic_call("C_Sign", 0, 0);
        capture.tick_with(&mut io).unwrap();
        assert!(
            capture.reoffer_birth_for(image, 0),
            "the scan pass repays one spend"
        );
    }
    #[test]
    fn joined_refresh_rotates_after_refusal_with_one_shared_scan_slot() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        for file in [0, 1] {
            io.semantic_call("C_SignInit", file, 0);
            io.semantic_call("C_Sign", file, 0);
        }
        let initial = capture.tick_with(&mut io).unwrap();
        assert_eq!(initial.current().len(), 2);
        let original = [0, 1].map(|file| {
            id(initial
                .calls()
                .find(|call| call.endpoint().unwrap().file_slot == file)
                .unwrap()
                .route())
        });
        assert_ne!(original[0], original[1]);
        assert_eq!(capture.router.instances_minted(), 2);
        capture.limits.scans = 1;

        for (refused_file, selected_file) in [(Some(0), 0), (None, 1), (None, 0)] {
            io.fail_file = refused_file;
            let prior_attempts = io.attempted_files.len();
            let next_token = capture.next_token;
            for file in [0, 1] {
                io.semantic_call("C_SignInit", file, 0);
                io.semantic_call("C_Sign", file, 0);
            }
            let mut report = capture.tick_with(&mut io).unwrap();
            assert_eq!(report.scans, 1, "Pending and Joined share the scan cap");
            assert_eq!(&io.attempted_files[prior_attempts..], &[selected_file]);
            assert_eq!(report.calls().count(), 4);
            for call in report.calls() {
                let file = call.endpoint().unwrap().file_slot as usize;
                assert_eq!(call.route(), Route::Joined(original[file]));
            }
            assert_eq!(capture.next_token, next_token + 4);
            assert!(capture.awaiting.is_empty());
            assert!(capture.jobs.is_empty());
            assert_eq!(capture.router.pending_len(), 0);
            assert_eq!(capture.router.instances_minted(), 2);
            if refused_file.is_some() {
                assert_eq!(report.scan_refusals, vec![ImageQueryRefusal::Unstable]);
                assert!(report.current().is_empty());
            } else {
                assert!(report.scan_refusals.is_empty());
                assert_eq!(report.current().len(), 1);
                let receipt = report.current.pop().unwrap();
                assert_eq!(receipt.endpoint().file_slot, selected_file);
                assert_eq!(receipt.instances(), &[original[selected_file as usize]]);
                assert_eq!(
                    capture.validate_current_with(&mut io, &receipt, &mut report),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn pending_scan_keeps_its_deadline_and_precedes_joined_refresh() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        let initial = initial_pair(&mut capture, &mut io);
        let joined = id(initial.calls().next().unwrap().route());

        capture.limits.scans = 1;
        io.fail_file = Some(1);
        io.semantic_call("C_SignInit", 1, 0);
        let pending = capture.tick_with(&mut io).unwrap();
        assert_eq!(pending.scans, 1);
        assert!(pending.calls().next().is_none());
        assert_eq!(capture.awaiting.len(), 1);
        let original_deadline = capture.jobs[0].deadline;
        let original_token = *capture.awaiting.keys().next().unwrap();

        capture.limits.scans = 2;
        let prior_attempts = io.attempted_files.len();
        io.semantic_call("C_Sign", 0, 0);
        let mut later = capture.tick_with(&mut io).unwrap();
        assert_eq!(
            later.scans, 2,
            "one Pending and one Joined scan share the cap"
        );
        assert_eq!(&io.attempted_files[prior_attempts..], &[1, 0]);
        assert_eq!(later.scan_refusals, vec![ImageQueryRefusal::Unstable]);
        assert_eq!(later.calls().count(), 1);
        assert_eq!(later.calls().next().unwrap().route(), Route::Joined(joined));
        assert_eq!(later.current().len(), 1);
        let receipt = later.current.pop().unwrap();
        assert_eq!(receipt.endpoint().file_slot, 0);
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut later),
            Ok(())
        );
        assert_eq!(capture.jobs.len(), 1);
        assert_eq!(capture.jobs[0].deadline, original_deadline);
        assert_eq!(
            capture.awaiting.keys().copied().collect::<Vec<_>>(),
            vec![original_token]
        );
    }

    #[test]
    fn native_semantic_receipt_expires_before_finalization() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        let mut report = initial_pair(&mut capture, &mut io);
        let held_route = report.calls().next().unwrap().route();
        let receipt = report.current.pop().expect("accepted original receipt");
        let now = io.now;
        io.now = receipt.deadline;
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Deadline)
        );
        io.now = now;
        io.local = 1; // Actual epoch I/O changes before any subsequent observation.
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Epoch)
        );
        let original_pin = io.pin.clone();
        let mut newer = capture.refresh_with(&mut io, original_pin, 0).unwrap();
        assert_eq!(newer.current.len(), 1);
        let new_receipt = newer.current.pop().unwrap();
        assert_ne!(new_receipt.instances(), receipt.instances());
        assert_eq!(
            capture.validate_current_with(&mut io, &new_receipt, &mut newer),
            Ok(())
        );
        assert_eq!(
            report.calls().next().unwrap().route(),
            held_route,
            "owned history is not restamped"
        );
        assert!(newer.outcomes().iter().any(|item| matches!(item,
                TickOutcome::Invalidation(value) if matches!(value.scope(), InvalidationScope::InstancesRetired { ids, .. } if ids == receipt.instances()))));

        io.local = 0;
        let original_pin = io.pin.clone();
        let historical = capture.refresh_with(&mut io, original_pin, 0).unwrap();
        assert_eq!(historical.observations, vec![ObserveOutcome::Continued]);
        assert!(
            historical.current.is_empty(),
            "a retained historical epoch cannot mint current authority"
        );
        io.semantic_call("C_Sign", 0, 0);
        let late = capture.tick_with(&mut io).unwrap();
        assert_eq!(late.calls().next().unwrap().route(), held_route);
        assert!(late.current.is_empty());
        for epoch in 2..=5 {
            io.local = epoch;
            let pin = io.pin.clone();
            assert_eq!(
                capture.refresh_with(&mut io, pin, 0).unwrap().current.len(),
                1
            );
        }
        io.local = 0;
        io.semantic_call("C_Sign", 0, 0);
        assert_eq!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Unknown(UnknownReason::Evicted)
        );
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Partition)
        );
        // A partition refusal never strands the caller: the next
        // refresh at the live epoch mints a fresh receipt that validates
        // (the per-pass retry a deferred or refused admission relies on).
        io.local = 5;
        let pin = io.pin.clone();
        let mut retried = capture.refresh_with(&mut io, pin, 0).unwrap();
        let fresh = retried.current.pop().expect("the retry mints a receipt");
        assert_eq!(
            capture.validate_current_with(&mut io, &fresh, &mut retried),
            Ok(())
        );
        capture.router.retire_image(receipt.image);
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Partition)
        );
    }

    #[test]
    fn refresh_receipt_survives_realistic_pass_interval_into_next_tick() {
        use crate::inventory_semantics::{
            RefreshReceiptStash, merge_stash_into_report, stash_refresh_report,
        };

        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        let pin = io.pin.clone();
        let minted_at = io.now;
        let mut refresh = capture.refresh_with(&mut io, pin, 0).unwrap();
        assert_eq!(
            refresh.current().len(),
            1,
            "the accepted refresh mints one receipt"
        );
        // The quiet provider's proof waits the normal pass interval
        // for the next tick batch (1s passes; the scan slice is only
        // 50ms), carried by the real lane stash through the shared
        // production round-trip.
        let mut stash = RefreshReceiptStash::new();
        let (images, shed) = stash_refresh_report(&mut stash, &mut refresh);
        assert_eq!(shed, 0);
        assert_eq!(images.len(), 1);
        io.now += Duration::from_secs(1);
        let mut tick = capture.tick_with(&mut io).unwrap();
        assert!(
            tick.calls().next().is_none(),
            "the quiet tick routes no calls"
        );
        assert_eq!(merge_stash_into_report(&mut stash, &mut tick), 0);
        assert_eq!(tick.current().len(), 1);
        assert_eq!(
            tick.current()[0].deadline,
            minted_at + capture.limits.pending_for,
            "a refresh receipt stays provable across the normal pass interval"
        );
        let mut scratch = TickReport::default();
        assert_eq!(
            capture.validate_current_with(&mut io, &tick.current()[0], &mut scratch),
            Ok(()),
            "the stashed quiet proof validates at the next tick"
        );
    }

    #[test]
    fn stashed_take_refresh_shed_round_trips_into_next_tick() {
        use crate::inventory_semantics::{
            RefreshReceiptStash, merge_stash_into_report, stash_refresh_report,
        };

        let mut stash = RefreshReceiptStash::new();
        let mut report = TickReport {
            take_refresh_shed: 3,
            take_refresh_stale: 5,
            ..Default::default()
        };
        let (_, shed) = stash_refresh_report(&mut stash, &mut report);
        assert_eq!(shed, 0);
        assert_eq!(report.take_refresh_shed, 0, "the stash takes the shed");
        assert_eq!(
            report.take_refresh_stale, 0,
            "the stash takes the stale count"
        );
        let mut tick = TickReport::default();
        assert_eq!(merge_stash_into_report(&mut stash, &mut tick), 0);
        assert_eq!(
            tick.take_refresh_shed, 3,
            "the next tick inherits the stashed shed"
        );
        assert_eq!(
            tick.take_refresh_stale, 5,
            "the next tick inherits the stashed stale count"
        );
    }

    #[test]
    fn refresh_outcomes_reach_next_tick_instead_of_dropping() {
        use crate::inventory_semantics::{
            RefreshReceiptStash, merge_stash_into_report, stash_refresh_report,
        };

        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        let pin = io.pin.clone();
        // The second refresh supersedes the first image on the same
        // pin: H0 retires the prior image with an invalidation.
        let first = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
        assert_eq!(first.current().len(), 1);
        io.output_image = Some(ImageIdentity {
            task_cookie: 2,
            exec_id: 1,
        });
        let mut second = capture.refresh_with(&mut io, pin, 0).unwrap();
        assert_eq!(second.current().len(), 1);
        assert!(
            second.outcomes().iter().any(|item| matches!(
                item,
                TickOutcome::Invalidation(value)
                    if matches!(value.scope(), InvalidationScope::ImageRetired(_))
            )),
            "the superseding refresh must carry its invalidation: {:?}",
            second.outcomes()
        );
        // The shared round-trip preserves the outcomes beside the
        // receipts into the next tick batch.
        let mut stash = RefreshReceiptStash::new();
        let (images, shed) = stash_refresh_report(&mut stash, &mut second);
        assert_eq!(shed, 0);
        assert_eq!(images.len(), 1);
        let mut tick = capture.tick_with(&mut io).unwrap();
        assert_eq!(merge_stash_into_report(&mut stash, &mut tick), 0);
        assert_eq!(tick.current().len(), 1);
        assert!(
            tick.outcomes().iter().any(|item| matches!(
                item,
                TickOutcome::Invalidation(value)
                    if matches!(value.scope(), InvalidationScope::ImageRetired(_))
            )),
            "the stashed invalidation must reach the tick batch: {:?}",
            tick.outcomes()
        );
    }

    #[test]
    fn refresh_disclosure_quadrant_survives_stash_roundtrip_into_batch() {
        use crate::discovery::instances::{InstanceId, RELOAD_NOT_EXCLUDED_LABEL};
        use crate::inventory_semantics::{
            RefreshReceiptStash, SemanticBatch, merge_stash_into_report, stash_refresh_report,
        };

        // A refresh scan that discloses: router identities drain once,
        // so the stash must take the quadrant beside the receipts and
        // outcomes instead of dropping it.
        let mut refresh = TickReport::default();
        refresh.reload_not_excluded.push(ReloadNotExcludedReport {
            label: RELOAD_NOT_EXCLUDED_LABEL,
            image: ImageIdentity {
                task_cookie: 0x51,
                exec_id: 7,
            },
            file_slot: 3,
            ids: vec![InstanceId::from_raw(1)],
        });
        refresh.continued_across_global = 4;
        refresh.joined_across_global = 2;
        let mut stash = RefreshReceiptStash::new();
        let (_, shed) = stash_refresh_report(&mut stash, &mut refresh);
        assert_eq!(shed, 0);
        assert!(
            refresh.reload_not_excluded.is_empty(),
            "the stash takes the drained quadrant"
        );
        let mut tick = TickReport::default();
        assert_eq!(merge_stash_into_report(&mut stash, &mut tick), 0);
        assert_eq!(
            tick.reload_not_excluded.len(),
            1,
            "the stashed disclosure must reach the tick batch"
        );
        assert_eq!(tick.reload_not_excluded[0].file_slot, 3);
        assert_eq!(
            tick.reload_not_excluded[0].ids,
            vec![InstanceId::from_raw(1)]
        );
        assert_eq!(tick.continued_across_global, 4);
        assert_eq!(tick.joined_across_global, 2);
        let batch = SemanticBatch::from_tick_report(NativeDomainId::mint(), tick, Vec::new(), 100)
            .expect("the merged quadrant respects lane bounds");
        assert_eq!(batch.reload_not_excluded().len(), 1);
        assert_eq!(batch.continued_across_global(), 4);
        assert_eq!(batch.joined_across_global(), 2);
    }

    #[test]
    fn stashed_disclosure_union_caps_without_growth_and_maxes_counts() {
        use crate::discovery::instances::{InstanceId, MAX_INSTANCES, RELOAD_NOT_EXCLUDED_LABEL};

        let disclosure = |cookie: u64| ReloadNotExcludedReport {
            label: RELOAD_NOT_EXCLUDED_LABEL,
            image: ImageIdentity {
                task_cookie: cookie,
                exec_id: 7,
            },
            file_slot: 3,
            ids: vec![InstanceId::from_raw(cookie + 1)],
        };
        // The prepaid shape: an exactly capped union must absorb an
        // over-bound merge without growing past the cap it was given.
        let mut tick = TickReport::default();
        tick.reload_not_excluded.reserve_exact(MAX_INSTANCES);
        for cookie in 0..MAX_INSTANCES as u64 {
            tick.reload_not_excluded.push(disclosure(cookie));
        }
        assert_eq!(
            tick.reload_not_excluded.capacity(),
            MAX_INSTANCES,
            "the twin needs exact prepaid capacity, like the collected accumulator"
        );
        tick.continued_across_global = 4;
        tick.joined_across_global = 2;
        let shed = tick.merge_stashed_disclosures(vec![disclosure(10_000)], 6, 1);
        assert_eq!(shed, 1);
        assert_eq!(tick.reload_not_excluded.len(), MAX_INSTANCES);
        assert_eq!(
            tick.reload_not_excluded.capacity(),
            MAX_INSTANCES,
            "the union must shed the incoming tail, never grow past the cap"
        );
        assert_eq!(tick.reload_not_excluded[0].image.task_cookie, 0);
        assert_eq!(
            tick.reload_not_excluded[MAX_INSTANCES - 1]
                .image
                .task_cookie,
            MAX_INSTANCES as u64 - 1,
            "the union keeps the kept side in order"
        );
        assert_eq!(tick.continued_across_global, 6);
        assert_eq!(tick.joined_across_global, 2);
    }

    #[test]
    fn disclosure_overflow_shed_stays_out_of_the_refused_endpoint_total() {
        use crate::discovery::instances::{InstanceId, MAX_INSTANCES, RELOAD_NOT_EXCLUDED_LABEL};
        use crate::inventory_semantics::{RefreshReceiptStash, stash_refresh_report};

        // A disclosure-only overflow: 4097 identities through a
        // 4096-capped stash. The shed identity is disclosure loss,
        // never a refused endpoint, so the refused-endpoints total
        // stays zero on every push.
        let mut stash = RefreshReceiptStash::new();
        for cookie in 0..=MAX_INSTANCES as u64 {
            let mut refresh = TickReport::default();
            refresh.reload_not_excluded.push(ReloadNotExcludedReport {
                label: RELOAD_NOT_EXCLUDED_LABEL,
                image: ImageIdentity {
                    task_cookie: cookie,
                    exec_id: 7,
                },
                file_slot: 3,
                ids: vec![InstanceId::from_raw(cookie + 1)],
            });
            let (_, shed) = stash_refresh_report(&mut stash, &mut refresh);
            assert_eq!(
                shed, 0,
                "disclosure-identity shed is not a refused endpoint (push {cookie})"
            );
        }
        assert_eq!(
            stash.disclosure_shed(),
            1,
            "the shed identity counts on the carried disclosure shed"
        );
    }

    #[test]
    fn stashed_disclosure_shed_hands_off_into_the_next_tick_report() {
        use crate::discovery::instances::{InstanceId, MAX_INSTANCES, RELOAD_NOT_EXCLUDED_LABEL};
        use crate::inventory_semantics::{
            RefreshReceiptStash, SemanticBatch, merge_stash_into_report, stash_refresh_report,
        };

        // The same disclosure-only overflow as the neighbor twin: 4097
        // identities through a 4096-capped stash, one carried shed.
        let mut stash = RefreshReceiptStash::new();
        for cookie in 0..=MAX_INSTANCES as u64 {
            let mut refresh = TickReport::default();
            refresh.reload_not_excluded.push(ReloadNotExcludedReport {
                label: RELOAD_NOT_EXCLUDED_LABEL,
                image: ImageIdentity {
                    task_cookie: cookie,
                    exec_id: 7,
                },
                file_slot: 3,
                ids: vec![InstanceId::from_raw(cookie + 1)],
            });
            let (_, shed) = stash_refresh_report(&mut stash, &mut refresh);
            assert_eq!(shed, 0, "disclosure shed is never a refused endpoint");
        }
        assert_eq!(stash.disclosure_shed(), 1);
        // The handoff: the carried shed rides the next tick report's
        // own disclosure shed, never the refused-endpoint total, and
        // the batch constructor carries it to the staged batch.
        let mut tick = TickReport::default();
        let refused = merge_stash_into_report(&mut stash, &mut tick);
        assert_eq!(
            refused, 0,
            "the handoff carries no refused endpoints: {refused}"
        );
        assert_eq!(
            tick.reload_shed, 1,
            "the stashed shed must reach the tick report"
        );
        let batch = SemanticBatch::from_tick_report(NativeDomainId::mint(), tick, Vec::new(), 130)
            .expect("the handed-off tick respects lane bounds");
        assert_eq!(
            batch.reload_shed(),
            1,
            "the staged batch must carry the handed-off shed"
        );
    }

    #[test]
    fn quiet_report_treats_snapshots_and_shed_as_content() {
        use crate::discovery::instances::{InstanceId, RELOAD_NOT_EXCLUDED_LABEL};

        assert!(TickReport::default().is_quiet(), "empty is quiet");
        let continued = TickReport {
            continued_across_global: 4,
            ..Default::default()
        };
        assert!(
            !continued.is_quiet(),
            "a nonzero continued snapshot is evidence, never quiet"
        );
        let joined = TickReport {
            joined_across_global: 2,
            ..Default::default()
        };
        assert!(
            !joined.is_quiet(),
            "a nonzero joined snapshot is evidence, never quiet"
        );
        let shed = TickReport {
            reload_shed: 1,
            ..Default::default()
        };
        assert!(
            !shed.is_quiet(),
            "a nonzero carried shed is evidence, never quiet"
        );
        let mut disclosed = TickReport::default();
        disclosed.reload_not_excluded.push(ReloadNotExcludedReport {
            label: RELOAD_NOT_EXCLUDED_LABEL,
            image: ImageIdentity {
                task_cookie: 0x51,
                exec_id: 7,
            },
            file_slot: 3,
            ids: vec![InstanceId::from_raw(1)],
        });
        assert!(
            !disclosed.is_quiet(),
            "a disclosure is evidence, never quiet"
        );
    }

    #[test]
    fn reload_report_debug_redacts_image_cookies() {
        use crate::discovery::instances::{InstanceId, RELOAD_NOT_EXCLUDED_LABEL};

        let report = ReloadNotExcludedReport {
            label: RELOAD_NOT_EXCLUDED_LABEL,
            image: ImageIdentity {
                task_cookie: 123_456_789,
                exec_id: 987_654_321,
            },
            file_slot: 3,
            ids: vec![InstanceId::from_raw(1)],
        };
        let rendered = format!("{report:?}");
        assert!(
            rendered.contains("instance_reload_not_excluded"),
            "the redaction must keep the label: {rendered}"
        );
        assert!(
            !rendered.contains("123456789") && !rendered.contains("987654321"),
            "cookies must not print: {rendered}"
        );
    }

    #[test]
    fn drained_receipt_expires_inside_quiescence_wait_but_validates_promptly() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.call_image(1, 1, 0);
        let tick = capture.tick_with(&mut io).unwrap();
        assert_eq!(
            tick.current().len(),
            1,
            "the drained call mints its receipt"
        );
        let receipt = &tick.current()[0];
        let mut scratch = TickReport::default();
        // A prompt terminal commit (inside `on_batch` during the
        // drain) validates while the receipt is fresh.
        assert_eq!(
            capture.validate_current_with(&mut io, receipt, &mut scratch),
            Ok(())
        );
        // Buffered through a full quiescence wait, the 2s pending
        // window expires inside the 5s stop budget.
        io.now += Duration::from_secs(5);
        assert_eq!(
            capture.validate_current_with(&mut io, receipt, &mut scratch),
            Err(CurrentReceiptRefusal::Deadline)
        );
    }
