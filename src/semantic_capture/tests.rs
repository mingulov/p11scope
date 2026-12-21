//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tests of the actual capture transport and joint custody.

use super::*;
use crate::attach::image_query::{CompleteEpochs, acquire_test_scan};
use crate::discovery::instances::MapRange;
use crate::fixture_guard::DieWithParent as _;
use p11scope_ebpf_common::{InstanceStamp, instance};

mod current_receipts_tests {
    //! SPDX-License-Identifier: GPL-3.0-or-later
    //! Shared production orchestration with substituted I/O, never proof decisions.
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

    #[test]
    fn native_semantic_receipt_revalidates_readback_and_postscan_health() {
        // Exercise the actual Session readback decision, alongside the shared
        // capture's I/O-failure paths; no injected boolean may seal a receipt.
        use crate::attach::{CapturePolicy, semantic_receipt_readback_test};
        let descriptors = crate::kinds::DESCRIPTORS.to_vec();
        assert_eq!(
            semantic_receipt_readback_test(CapturePolicy::Allowlisted, Ok(descriptors.clone())),
            Ok(())
        );
        assert_eq!(
            semantic_receipt_readback_test(CapturePolicy::AggregateOnly, Ok(descriptors.clone())),
            Err(CurrentReceiptRefusal::Attachment)
        );
        assert_eq!(
            semantic_receipt_readback_test(
                CapturePolicy::Allowlisted,
                Err(anyhow::anyhow!("readback I/O"))
            ),
            Err(CurrentReceiptRefusal::Attachment)
        );
        let mut truncated = descriptors.clone();
        truncated.pop();
        assert_eq!(
            semantic_receipt_readback_test(CapturePolicy::Allowlisted, Ok(truncated)),
            Err(CurrentReceiptRefusal::Attachment)
        );
        let mut changed = descriptors;
        let positive = changed
            .iter()
            .position(|descriptor| *descriptor != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY)
            .expect("nonempty non-count descriptor inventory");
        changed[positive] = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
        assert_eq!(
            semantic_receipt_readback_test(CapturePolicy::Allowlisted, Ok(changed)),
            Err(CurrentReceiptRefusal::Attachment)
        );
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        let mut report = initial_pair(&mut capture, &mut io);
        let receipt = report.current.pop().expect("accepted original receipt");
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Ok(())
        );
        for (query_refusal, refusal) in [
            (ImageQueryRefusal::Unknown, CurrentReceiptRefusal::Epoch),
            (ImageQueryRefusal::Unstable, CurrentReceiptRefusal::Epoch),
            (ImageQueryRefusal::Deadline, CurrentReceiptRefusal::Deadline),
            (ImageQueryRefusal::Custody, CurrentReceiptRefusal::Custody),
        ] {
            let classified = crate::attach::semantic_receipt_query_refusal_test(query_refusal);
            assert_eq!(
                classified, refusal,
                "temporary current-proof refusal is not missed coverage"
            );
            io.receipt_refusal = Some(classified);
            io.health.extend([Ok(io.last_health), Ok(io.last_health)]);
            assert_eq!(
                capture.validate_current_with(&mut io, &receipt, &mut report),
                Err(refusal)
            );
            assert!(
                io.health.is_empty(),
                "post-read audit still runs after finite refusal"
            );
            assert!(!capture.image_failed && !capture.exhausted);
            io.receipt_refusal = None;
            assert_eq!(
                capture.validate_current_with(&mut io, &receipt, &mut report),
                Ok(())
            );
        }
        for query_refusal in [ImageQueryRefusal::Coverage, ImageQueryRefusal::Stream] {
            let classified = crate::attach::semantic_receipt_query_refusal_test(query_refusal);
            assert_eq!(classified, CurrentReceiptRefusal::Audit);
            let mut failed_io = ScriptIo::new(NativeDomainId::mint());
            let mut failed_capture = super::capture(&failed_io);
            let mut failed_report = initial_pair(&mut failed_capture, &mut failed_io);
            let failed_receipt = failed_report.current.pop().unwrap();
            failed_io.receipt_refusal = Some(classified);
            failed_io
                .health
                .extend([Ok(failed_io.last_health), Ok(failed_io.last_health)]);
            assert_eq!(
                failed_capture.validate_current_with(
                    &mut failed_io,
                    &failed_receipt,
                    &mut failed_report
                ),
                Err(CurrentReceiptRefusal::Audit)
            );
            assert!(
                failed_io.health.is_empty(),
                "both surrounding audits succeed"
            );
            assert!(
                failed_capture.image_failed,
                "actual receipt read failure stays permanent"
            );
            failed_io.receipt_refusal = None;
            assert_eq!(
                failed_capture.validate_current_with(
                    &mut failed_io,
                    &failed_receipt,
                    &mut failed_report
                ),
                Err(CurrentReceiptRefusal::Audit)
            );
            let fault = u32::try_from(failed_io.last_health.fault).unwrap();
            failed_io.semantic_call("C_SignInit", 0, fault);
            let retry = failed_capture.tick_with(&mut failed_io).unwrap();
            assert!(retry.current.is_empty());
            assert_eq!(
                retry.calls().next().unwrap().route(),
                Route::Unknown(UnknownReason::CoverageFault)
            );
            assert_eq!(failed_capture.router.instances_minted(), 1);
        }
        io.current_image.exec_id += 1;
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Epoch)
        );
        io.current_image.exec_id -= 1;
        for epochs in [
            CompleteEpochs {
                local: 1,
                ..receipt.epochs
            },
            CompleteEpochs {
                global: 1,
                ..receipt.epochs
            },
            CompleteEpochs {
                fault: 1,
                ..receipt.epochs
            },
            CompleteEpochs {
                sticky: 1,
                ..receipt.epochs
            },
            CompleteEpochs {
                record_flags: 1,
                ..receipt.epochs
            },
        ] {
            io.receipt_epochs = Some(epochs);
            assert_eq!(
                capture.validate_current_with(&mut io, &receipt, &mut report),
                Err(CurrentReceiptRefusal::Epoch)
            );
        }
        io.receipt_epochs = None;
        io.attachment_refusal = Some(CurrentReceiptRefusal::Attachment);
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Attachment)
        );
        io.attachment_refusal = None;
        io.receipt_refusal = Some(CurrentReceiptRefusal::Epoch);
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Epoch)
        );
        io.receipt_refusal = None;
        io.health
            .extend([Ok(io.last_health), Err(scripted_health_error())]);
        assert_eq!(
            capture.validate_current_with(&mut io, &receipt, &mut report),
            Err(CurrentReceiptRefusal::Audit)
        );
        assert!(capture.image_failed, "post-read health loss is permanent");
        io.last_health.fault += 1;
        let original_pin = io.pin.clone();
        let retry = capture.refresh_with(&mut io, original_pin, 0).unwrap();
        assert!(retry.current.is_empty());
        assert_eq!(capture.router.instances_minted(), 1);

        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        io.health
            .extend([Ok(io.last_health), Err(scripted_health_error())]);
        io.semantic_call("C_SignInit", 0, 0);
        let failed = capture.tick_with(&mut io).unwrap();
        assert!(failed.current.is_empty());
        assert_eq!(
            failed.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::CoverageFault)
        );
        assert_eq!(capture.router.instances_minted(), 0);
    }

    #[test]
    fn native_semantic_physical_cut_fences_unread_and_inflight() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        let history = initial_pair(&mut capture, &mut io);
        let old_id = id(history.calls().next().unwrap().route());
        let last_position = history
            .calls()
            .filter_map(RoutedCall::position)
            .max()
            .unwrap();
        io.semantic_call("C_SignInit", 0, 0); // Completed, still unread EVENTS record.
        io.semantic_call("C_SignInit", 0, 0); // Entry was before the cut, return after it.
        io.records
            .back_mut()
            .unwrap()
            .base
            .continuity
            .return_stamp
            .fault = 1;
        let queued = io.records.len();
        let episode = gap(&capture);
        let cut = capture
            .apply_physical_gaps_with(&mut io, vec![episode])
            .unwrap();
        assert_eq!(
            io.raises, 1,
            "genuine physical gap must reach producer fault cell"
        );
        assert_eq!(capture.continuity_cuts(), 1);
        assert_eq!(barrier(&cut).domain(), io.domain);
        assert!(barrier(&cut).position().unwrap() > last_position);
        assert_eq!(cut.calls().count(), 0);
        assert_eq!(
            io.records.len(),
            queued,
            "cut neither drains EVENTS nor changes completed physical records"
        );
        assert_eq!(
            history.calls().next().unwrap().route(),
            Route::Joined(old_id)
        );
        let old = capture.tick_with(&mut io).unwrap();
        let routes: Vec<_> = old.calls().map(RoutedCall::route).collect();
        assert_eq!(
            routes,
            vec![
                Route::Unknown(UnknownReason::FaultEra),
                Route::Unknown(UnknownReason::Straddle)
            ]
        );
        assert_eq!(capture.router.instances_minted(), 1);
        io.semantic_call("C_SignInit", 0, 1);
        io.semantic_call("C_Sign", 0, 1);
        let fresh = capture.tick_with(&mut io).unwrap();
        assert_eq!(fresh.calls().count(), 2);
        assert!(
            fresh
                .calls()
                .all(|call| matches!(call.route(), Route::Joined(new) if new != old_id))
        );
        assert_eq!(capture.router.instances_minted(), 2);
    }

    #[test]
    fn native_semantic_physical_cut_coalesces_and_exhausts() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        initial_pair(&mut capture, &mut io);
        let first = gap(&capture);
        let repeat = first.test_repeat();
        let another_episode = gap(&capture);
        let other_repeat = another_episode.test_repeat();
        let cut = capture
            .apply_physical_gaps_with(&mut io, vec![first, another_episode])
            .unwrap();
        assert_eq!(
            io.raises, 1,
            "distinct new gaps in one publication coalesce"
        );
        assert_eq!(
            cut.outcomes()
                .iter()
                .filter(|item| matches!(item, TickOutcome::Invalidation(_)))
                .count(),
            1
        );
        assert_eq!(capture.continuity_cuts(), 1);
        let repeated = capture
            .apply_physical_gaps_with(&mut io, vec![repeat.test_repeat(), other_repeat])
            .unwrap();
        assert!(repeated.outcomes().is_empty());
        assert_eq!(io.raises, 1);
        io.semantic_call("C_SignInit", 0, 1);
        let healthy = capture.tick_with(&mut io).unwrap();
        assert!(matches!(
            healthy.calls().next().unwrap().route(),
            Route::Joined(_)
        ));
        capture
            .apply_physical_gaps_with(&mut io, vec![repeat])
            .unwrap();
        assert_eq!(
            io.raises, 1,
            "H0 scan alone cannot reset physical uncertainty"
        );
        // Only Task3's completed physical recovery can mint this successor episode.
        let successor = gap(&capture);
        capture
            .apply_physical_gaps_with(&mut io, vec![successor])
            .unwrap();
        assert_eq!(io.raises, 2);
        assert_eq!(capture.continuity_cuts(), 2);
    }

    #[test]
    fn native_semantic_physical_cut_requires_returned_token_readback_and_preserves_cas() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        initial_pair(&mut capture, &mut io);
        io.concurrent_raise = true;
        let episode = gap(&capture);
        let cut = capture
            .apply_physical_gaps_with(&mut io, vec![episode])
            .unwrap();
        assert_eq!(capture.continuity_cuts(), 1);
        assert_eq!(io.fault_cell.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(
            capture.fault, 2,
            "readback newer than returned userspace token is another loss"
        );
        assert!(barrier(&cut).position().is_some());
        io.semantic_call("C_SignInit", 0, 2);
        assert!(matches!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Joined(_)
        ));

        for refusal in 0..3 {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = super::capture(&io);
            initial_pair(&mut capture, &mut io);
            let episode = gap(&capture);
            let repeat = episode.test_repeat();
            match refusal {
                0 => io.raise_fails = true,
                1 => io
                    .health
                    .extend([Ok(io.last_health), Err(scripted_health_error())]),
                2 => io.health.extend([Ok(io.last_health), Ok(io.last_health)]), // stale readback below CAS result
                _ => unreachable!(),
            }
            capture
                .apply_physical_gaps_with(&mut io, vec![episode])
                .unwrap();
            assert!(
                capture.image_failed || capture.exhausted,
                "write/read/token failure permanently refuses"
            );
            let raises = io.raises;
            io.raise_fails = false;
            io.last_health.fault = 3;
            capture
                .apply_physical_gaps_with(&mut io, vec![repeat])
                .unwrap();
            assert_eq!(io.raises, raises, "permanent failure never retries the CAS");
            io.semantic_call("C_SignInit", 0, 3);
            let failed = capture.tick_with(&mut io).unwrap();
            assert!(failed.calls().all(|call| matches!(
                call.route(),
                Route::Unknown(UnknownReason::CoverageFault | UnknownReason::AuthorityExhausted)
            )));
            assert_eq!(capture.router.instances_minted(), 1);
        }
    }

    #[test]
    fn native_semantic_physical_cut_counter_and_position_exhaustion_never_reopen() {
        for ordinal in [false, true] {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = super::capture(&io);
            initial_pair(&mut capture, &mut io);
            let episode = gap(&capture);
            if ordinal {
                capture.next_token = u64::MAX;
            } else {
                io.last_health.fault = u64::from(u32::MAX);
            }
            let failed = capture
                .apply_physical_gaps_with(&mut io, vec![episode])
                .unwrap();
            assert!(
                capture.exhausted,
                "unrepresentable cut or negative position is permanent"
            );
            assert!(
                failed
                    .outcomes()
                    .iter()
                    .any(|item| matches!(item, TickOutcome::Invalidation(value)
                    if matches!(value.scope(), InvalidationScope::AuthorityExhausted)))
            );
            if !ordinal {
                assert_eq!(
                    io.fault_cell.load(std::sync::atomic::Ordering::SeqCst),
                    u64::from(u32::MAX) + 1
                );
                assert_eq!(capture.continuity_cuts(), 0);
            }
            let minted = capture.router.instances_minted();
            io.last_health.fault = u64::from(u32::MAX);
            io.semantic_call("C_SignInit", 0, u32::MAX);
            assert_eq!(
                capture
                    .tick_with(&mut io)
                    .unwrap()
                    .calls()
                    .next()
                    .unwrap()
                    .route(),
                Route::Unknown(UnknownReason::AuthorityExhausted)
            );
            assert_eq!(capture.router.instances_minted(), minted);
        }
    }

    #[test]
    fn native_semantic_physical_cut_prevalidates_all_gaps_and_costs_healthy_sibling() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = super::capture(&io);
        let first = initial_pair(&mut capture, &mut io);
        let first_id = id(first.calls().next().unwrap().route());
        io.semantic_call("C_SignInit", 1, 0);
        io.semantic_call("C_Sign", 1, 0);
        let sibling = capture.tick_with(&mut io).unwrap();
        let sibling_id = id(sibling.calls().next().unwrap().route());
        assert_ne!(first_id, sibling_id);
        assert_eq!(capture.router.ranges_retained(), 4);
        let valid = gap(&capture);
        let foreign = PhysicalSemanticGap::test_episode(
            NativeDomainId::mint(),
            io.current_image,
            io.pin.clone(),
        );
        assert!(
            capture
                .apply_physical_gaps_with(&mut io, vec![valid, foreign])
                .is_err()
        );
        assert_eq!(
            io.raises, 0,
            "validate entire publication before any mutation"
        );
        let rival = PhysicalSemanticGap::test_episode(
            io.domain,
            io.current_image,
            Arc::new(PidPin::open(io.pin.pid()).unwrap()),
        );
        let valid = gap(&capture);
        assert!(
            capture
                .apply_physical_gaps_with(&mut io, vec![valid, rival])
                .is_err()
        );
        assert_eq!(capture.router.ranges_retained(), 4);
        assert_eq!(capture.router.instances_minted(), 2);
        let episode = gap(&capture);
        let cut = capture
            .apply_physical_gaps_with(&mut io, vec![episode])
            .unwrap();
        assert_eq!(io.raises, 1);
        assert_eq!(barrier(&cut).domain(), io.domain);
        io.semantic_call("C_Sign", 1, 0);
        assert_eq!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Unknown(UnknownReason::FaultEra)
        );
        io.semantic_call("C_SignInit", 0, 1);
        io.semantic_call("C_Sign", 0, 1);
        io.semantic_call("C_SignInit", 1, 1);
        io.semantic_call("C_Sign", 1, 1);
        let recovery = capture.tick_with(&mut io).unwrap();
        assert_eq!(recovery.calls().count(), 4);
        assert!(recovery.calls().all(
                |call| matches!(call.route(), Route::Joined(new) if new != first_id && new != sibling_id)
            ));
        assert_eq!(capture.router.instances_minted(), 4);
    }
}

struct ScriptIo {
    domain: NativeDomainId,
    now: Instant,
    records: VecDeque<DecodedEventRecord>,
    event_drain: Option<crate::events::EventDrain<crate::events::ScriptedRecords>>,
    health: VecDeque<Result<Health, HealthReadError>>,
    last_health: Health,
    pin: Arc<PidPin>,
    fail_cookie: Option<u64>,
    fail_file: Option<u32>,
    /// Refuse this many upcoming scans (any file) with Unstable,
    /// then scan normally: scripts one deferral pass ahead of a
    /// minting retry through an already-installed lane I/O.
    fail_next_scans: usize,
    attempts: Vec<(u64, Instant)>,
    attempted_files: Vec<u32>,
    raises: usize,
    raise_fails: bool,
    local: u32,
    /// Scripted global epoch for call stamps, scans and receipt
    /// re-reads: bumping this past a birth simulates the
    /// unattributable global churn live takes must tolerate.
    global: u32,
    output_image: Option<ImageIdentity>,
    output_file: Option<u32>,
    scan_advance: Duration,
    receipt_advance: Duration,
    collection_status: CollectionStatus,
    /// Extra records `collect` serves past its limit: scripts a
    /// collector that over-delivers (the over-limit legacy drain).
    over_deliver: usize,
    extra_range: bool,
    watched: [RetainedInventoryTarget; 2],
    attachment_refusal: Option<CurrentReceiptRefusal>,
    receipt_refusal: Option<CurrentReceiptRefusal>,
    receipt_epochs: Option<CompleteEpochs>,
    /// Scripted health drift introduced BY the receipt read: applied
    /// to `last_health` after the returned epochs are fixed, so only
    /// the post-receipt recheck can observe it. `None` (every existing
    /// test) keeps byte-identical behavior.
    receipt_health_drift: Option<Health>,
    /// Typed proof-side operation counts: every `endpoint` and
    /// `retained_attachment` call. Latch-refusal rows assert zero.
    endpoint_uses: std::cell::Cell<usize>,
    retained_uses: std::cell::Cell<usize>,
    current_image: ImageIdentity,
    endpoints: Option<BTreeMap<u32, Endpoint>>,
    scan_ranges: Option<Vec<MapRange>>,
    fault_cell: Arc<std::sync::atomic::AtomicU64>,
    concurrent_raise: bool,
    storage_null: Option<u64>,
    /// Native-call spy for the budgeted cadence twins: every
    /// substituted native leaf counts here, so a twin can hold the
    /// leaves done against the credits spent.
    spy: NativeSpy,
    /// Cadence twins pose production's empty target slice: a cadence
    /// step must never resolve its pin through `target`.
    targets_absent: bool,
    /// Scripted clock costs of the storage, health and custody
    /// leaves (scan cost is `scan_advance`): a service deadline can
    /// pass during any of them, exactly as a real call overruns it.
    storage_advance: Duration,
    health_advance: Duration,
    custody_advance: Duration,
    /// Scripted attachment registry revision: moving it between
    /// cadence passes poses a changed link table.
    attachment_revision: u64,
    /// Units the scripted static-side walk visits before it finds
    /// both sides (more than one stride by default).
    side_walk_units: usize,
    /// Scripted clock cost of each descriptor lookup a readback
    /// stride starts: the service deadline can pass mid-stride.
    readback_advance: Duration,
    /// Native operations one scripted health read performs (the live
    /// read is a continuity audit of several reads); each one costs
    /// `health_advance` and counts in the spy.
    health_ops: usize,
    /// A native storage_null miss landing right after the next scan
    /// returns (its counter, then its global bump): consumed once.
    after_scan: Option<(Option<u64>, u32)>,
}

/// Counts of substituted native leaves (and leaf units) a capture
/// step performed. Interior mutability because some leaves read
/// through shared borrows.
#[derive(Default)]
struct NativeSpy {
    storage: std::cell::Cell<usize>,
    health: std::cell::Cell<usize>,
    /// Whole retained-attachment readbacks (descriptor table, static
    /// sides and file identity in one call).
    attachment: std::cell::Cell<usize>,
    /// Strided descriptor readbacks and the entries they compared.
    readback_strides: std::cell::Cell<usize>,
    readback_entries: std::cell::Cell<usize>,
    readback_max_stride: std::cell::Cell<usize>,
    /// Static-side walk strides and the units they visited.
    side_strides: std::cell::Cell<usize>,
    side_units: std::cell::Cell<usize>,
    side_max_stride: std::cell::Cell<usize>,
    /// Final retained-target file-identity checks.
    target_checks: std::cell::Cell<usize>,
    custody: std::cell::Cell<usize>,
    target: std::cell::Cell<usize>,
}
impl NativeSpy {
    fn bump(cell: &std::cell::Cell<usize>, by: usize) {
        cell.set(cell.get() + by);
    }
    /// Native leaves (one map/stat/pidfd call or one bounded stride)
    /// so far, scans excluded (the caller adds its scan attempts).
    fn leaves(&self) -> usize {
        self.storage.get()
            + self.health.get()
            // One whole readback pays its descriptor lookups, its
            // static-side walk and its identity check together.
            + self.attachment.get() * 3
            + self.readback_strides.get()
            + self.side_strides.get()
            + self.target_checks.get()
            + self.custody.get()
    }
}
impl ScriptIo {
    fn new(domain: NativeDomainId) -> Self {
        let path = std::env::current_exe().unwrap();
        Self::with_paths(domain, &path, std::path::Path::new("/usr/bin/true"))
    }

    fn small(domain: NativeDomainId) -> Self {
        Self::with_paths(
            domain,
            std::path::Path::new("/usr/bin/true"),
            std::path::Path::new("/usr/bin/false"),
        )
    }

    fn with_paths(
        domain: NativeDomainId,
        path: &std::path::Path,
        sibling_path: &std::path::Path,
    ) -> Self {
        let pins = crate::discovery::identity::test_fixture::real_scan_pin(
            path,
            None,
            1,
            "held-test-image",
        );
        let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
        let sibling = crate::discovery::identity::test_fixture::real_scan_pin(
            sibling_path,
            None,
            2,
            "held-sibling-image",
        )
        .retain_inventory_target(PinnedObjectId(0))
        .unwrap();
        assert_ne!(
            watched.object_key(),
            sibling.object_key(),
            "sibling must be a distinct physical file"
        );
        Self {
            domain,
            now: Instant::now(),
            records: VecDeque::new(),
            event_drain: None,
            health: VecDeque::new(),
            last_health: Health {
                fault: 0,
                sticky: 0,
            },
            pin: Arc::new(PidPin::open(std::process::id()).unwrap()),
            fail_cookie: None,
            fail_file: None,
            fail_next_scans: 0,
            attempts: Vec::new(),
            attempted_files: Vec::new(),
            raises: 0,
            raise_fails: false,
            local: 0,
            global: 0,
            output_image: None,
            output_file: None,
            scan_advance: Duration::ZERO,
            receipt_advance: Duration::ZERO,
            collection_status: CollectionStatus::Complete,
            over_deliver: 0,
            extra_range: false,
            watched: [watched, sibling],
            attachment_refusal: None,
            receipt_refusal: None,
            receipt_epochs: None,
            receipt_health_drift: None,
            endpoint_uses: std::cell::Cell::new(0),
            retained_uses: std::cell::Cell::new(0),
            current_image: ImageIdentity {
                task_cookie: 1,
                exec_id: 1,
            },
            endpoints: None,
            scan_ranges: None,
            fault_cell: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            concurrent_raise: false,
            storage_null: None,
            spy: NativeSpy::default(),
            targets_absent: false,
            storage_advance: Duration::ZERO,
            health_advance: Duration::ZERO,
            custody_advance: Duration::ZERO,
            attachment_revision: 0,
            side_walk_units: 130,
            readback_advance: Duration::ZERO,
            health_ops: 1,
            after_scan: None,
        }
    }
    fn call_image(&mut self, cookie: u64, exec_id: u64, fault: u32) {
        self.call(cookie, fault);
        self.records.back_mut().unwrap().base.event.image.exec_id = exec_id;
    }
    fn call(&mut self, cookie: u64, fault: u32) {
        let stamp = InstanceStamp {
            flags: instance::STAMP_VALID,
            file_slot_plus1: 1,
            fault,
            epoch: self.local,
            global: self.global,
        };
        self.records.push_back(DecodedEventRecord {
            joint_resource: None,
            base: EventRecord {
                event: p11scope_ebpf_common::Event {
                    event_type: event_type::CALL,
                    image: ImageIdentity {
                        task_cookie: cookie,
                        exec_id: 1,
                    },
                    pid_tgid: u64::from(self.pin.pid()) << 32,
                    ..Default::default()
                },
                continuity: p11scope_ebpf_common::InstanceContinuity {
                    entry_stamp: stamp,
                    return_stamp: stamp,
                    entry_ip: 0x2200,
                },
            },
            object: None,
        });
    }
    fn semantic_call(&mut self, name: &str, file: u32, fault: u32) {
        self.call(1, fault);
        let record = self.records.back_mut().unwrap();
        // Native function selection belongs to the retained attach slot;
        // target_function is a different, captured API argument.
        let function_slot = match name {
            "C_SignInit" => 0,
            "C_Sign" => 1,
            _ => panic!("fixture endpoint not retained"),
        };
        record.base.event.slot = file * 2 + function_slot;
        record.base.continuity.entry_stamp.file_slot_plus1 = (file + 1) as u16;
        record.base.continuity.return_stamp.file_slot_plus1 = (file + 1) as u16;
        record.base.continuity.entry_ip +=
            u64::from(file) * 0x4000 + u64::from(function_slot) * 0x100;
    }
}
impl ScriptIo {
    /// Advance the scripted capture clock (retention horizons,
    /// deadlines). Wall-clock registration stamps are unaffected.
    pub(crate) fn advance_now(&mut self, by: Duration) {
        self.now += by;
    }
}
impl CaptureIo for ScriptIo {
    fn domain(&self) -> Option<NativeDomainId> {
        Some(self.domain)
    }
    fn now(&self) -> Instant {
        self.now
    }
    fn collect(&mut self, limit: usize) -> Collection {
        if let Some(drain) = self.event_drain.as_mut() {
            return collect_event_prefix(drain, None, limit);
        }
        Collection {
            records: (0..limit + self.over_deliver)
                .filter_map(|_| self.records.pop_front())
                .collect(),
            status: std::mem::replace(&mut self.collection_status, CollectionStatus::Complete),
            quantum_exhausted: false,
        }
    }
    fn health(&mut self) -> Result<Health, HealthReadError> {
        for _ in 0..self.health_ops {
            NativeSpy::bump(&self.spy.health, 1);
            self.now += self.health_advance;
        }
        let result = self.health.pop_front().unwrap_or(Ok(self.last_health));
        if let Ok(health) = result {
            self.last_health = health;
        }
        result
    }
    fn raise_fault(&mut self) -> Result<u64, ()> {
        self.raises += 1;
        if self.raise_fails {
            return Err(());
        }
        use std::sync::atomic::Ordering;
        self.fault_cell
            .store(self.last_health.fault, Ordering::SeqCst);
        let raised = crate::attach::raise_fault_test_cell(&self.fault_cell).map_err(|_| ())?;
        if self.concurrent_raise {
            let cell = self.fault_cell.clone();
            std::thread::spawn(move || crate::attach::raise_fault_test_cell(&cell).unwrap())
                .join()
                .unwrap();
        }
        self.last_health.fault = self.fault_cell.load(Ordering::SeqCst);
        Ok(raised)
    }
    fn retained_attachment(
        &self,
        slot: u32,
    ) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal> {
        NativeSpy::bump(&self.spy.attachment, 1);
        self.retained_uses.set(self.retained_uses.get() + 1);
        self.scripted_target(slot)
    }
    fn receipt_state(
        &mut self,
        _: &Arc<PidPin>,
        _: ImageIdentity,
        endpoint: Endpoint,
        _: u32,
        _: Instant,
    ) -> Result<ReceiptState, CurrentReceiptRefusal> {
        self.now += self.receipt_advance;
        if let Some(refusal) = self.receipt_refusal {
            return Err(refusal);
        }
        let epochs = self.receipt_epochs.unwrap_or(CompleteEpochs {
            local: u64::from(self.local),
            global: u64::from(self.global),
            fault: self.last_health.fault,
            sticky: self.last_health.sticky,
            record_flags: 0,
        });
        if let Some(drift) = self.receipt_health_drift {
            self.last_health = drift;
        }
        Ok(ReceiptState {
            image: self.current_image,
            epochs,
            watched: self.watched[endpoint.file_slot as usize].share(),
        })
    }
    fn endpoint(&self, slot: u32) -> Option<Endpoint> {
        self.endpoint_uses.set(self.endpoint_uses.get() + 1);
        if let Some(endpoints) = &self.endpoints {
            return endpoints.get(&slot).copied();
        }
        (slot < 4).then_some(Endpoint {
            object: PinnedObjectId(slot / 2),
            file_slot: slot / 2,
            offset: 0x1200 + u64::from(slot % 2) * 0x100,
        })
    }
    fn target(&self, _: u32) -> Option<Arc<PidPin>> {
        NativeSpy::bump(&self.spy.target, 1);
        (!self.targets_absent).then(|| self.pin.clone())
    }
    fn scan(
        &mut self,
        job: &ScanJob,
        deadline: Instant,
        fence: u64,
        _: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        self.attempts.push((job.image.task_cookie, deadline));
        self.attempted_files.push(job.endpoint.file_slot);
        self.now += self.scan_advance;
        if self.fail_next_scans > 0 {
            self.fail_next_scans -= 1;
            return Err(ImageQueryRefusal::Unstable);
        }
        if self.fail_cookie == Some(job.image.task_cookie)
            || self.fail_file == Some(job.endpoint.file_slot)
        {
            return Err(ImageQueryRefusal::Unstable);
        }
        let base = u64::from(job.endpoint.file_slot) * 0x4000;
        let mut ranges = vec![
            MapRange::new(base + 0x1000, base + 0x2000, 0, false),
            MapRange::new(base + 0x2000, base + 0x3000, 0x1000, true),
        ];
        if let Some(original) = &self.scan_ranges {
            ranges = original.clone();
        }
        if self.extra_range {
            ranges.push(MapRange::new(0x4000, 0x5000, 0, false));
        }
        self.current_image = self.output_image.unwrap_or(job.image);
        let epochs_global = self.global;
        if let Some((storage, global)) = self.after_scan.take() {
            self.storage_null = storage;
            self.global = global;
        }
        acquire_test_scan(
            self.domain,
            self.output_image.unwrap_or(job.image),
            self.output_file.unwrap_or(job.endpoint.file_slot),
            CompleteEpochs {
                local: u64::from(self.local),
                global: u64::from(epochs_global),
                fault: self.last_health.fault,
                sticky: 0,
                record_flags: 0,
            },
            ranges,
            fence,
        )
    }
    fn scan_selected(
        &mut self,
        pin: &Arc<PidPin>,
        endpoint: Endpoint,
        deadline: Instant,
        fence: u64,
        current: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        let job = ScanJob {
            image: self.output_image.unwrap_or(ImageIdentity {
                task_cookie: 1,
                exec_id: 1,
            }),
            endpoint,
            slot: endpoint.file_slot * 2,
            pin: pin.clone(),
            deadline,
            birth_cut: None,
        };
        self.scan(&job, deadline, fence, current)
    }
    fn storage_null(&mut self) -> Option<u64> {
        NativeSpy::bump(&self.spy.storage, 1);
        self.now += self.storage_advance;
        self.storage_null
    }
    fn custody(&mut self, pin: &Arc<PidPin>) -> bool {
        NativeSpy::bump(&self.spy.custody, 1);
        self.now += self.custody_advance;
        pin.still_the_same()
    }
    fn attachment_revision(&self) -> u64 {
        self.attachment_revision
    }
    fn attachment_readback_len(&self) -> u32 {
        p11scope_ebpf_common::MAX_DESCRIPTORS
    }
    fn attachment_readback_stride(
        &mut self,
        _start: u32,
        len: u32,
        deadline: Instant,
    ) -> Result<u32, CurrentReceiptRefusal> {
        NativeSpy::bump(&self.spy.readback_strides, 1);
        let mut read = 0;
        while read < len && self.now < deadline {
            NativeSpy::bump(&self.spy.readback_entries, 1);
            self.now += self.readback_advance;
            read += 1;
        }
        let max = self.spy.readback_max_stride.get().max(read as usize);
        self.spy.readback_max_stride.set(max);
        match self.attachment_refusal {
            Some(refusal) => Err(refusal),
            None => Ok(read),
        }
    }
    fn health_stride(&mut self, walk: &mut HealthWalk) -> HealthStep {
        NativeSpy::bump(&self.spy.health, 1);
        self.now += self.health_advance;
        walk.step += 1;
        if (walk.step as usize) < self.health_ops {
            return HealthStep::More;
        }
        let result = self.health.pop_front().unwrap_or(Ok(self.last_health));
        match result {
            Ok(health) => {
                self.last_health = health;
                HealthStep::Read {
                    fault: health.fault,
                    sticky: health.sticky,
                }
            }
            Err(_) => HealthStep::Failed,
        }
    }
    fn attachment_sides_stride(&self, _slot: u32, walk: &mut SidesWalk, units: usize) -> SidesStep {
        NativeSpy::bump(&self.spy.side_strides, 1);
        let used = units.min(self.side_walk_units.saturating_sub(walk.offset));
        NativeSpy::bump(&self.spy.side_units, used);
        let max = self.spy.side_max_stride.get().max(used);
        self.spy.side_max_stride.set(max);
        walk.offset += used;
        if walk.offset >= self.side_walk_units {
            walk.entry = true;
            walk.ret = true;
            SidesStep::Found
        } else {
            SidesStep::More
        }
    }
    fn attachment_target(
        &self,
        slot: u32,
    ) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal> {
        NativeSpy::bump(&self.spy.target_checks, 1);
        self.scripted_target(slot)
    }
}
impl ScriptIo {
    fn scripted_target(&self, slot: u32) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal> {
        if let Some(refusal) = self.attachment_refusal {
            return Err(refusal);
        }
        let file = self
            .endpoint(slot)
            .ok_or(CurrentReceiptRefusal::Attachment)?
            .file_slot;
        self.watched
            .get(file as usize)
            .map(RetainedInventoryTarget::share)
            .ok_or(CurrentReceiptRefusal::Attachment)
    }
}
fn capture(io: &ScriptIo) -> SemanticCapture {
    SemanticCapture::in_domain(io.domain, TickLimits::default()).unwrap()
}

/// One scripted health-read failure for tests that only need the
/// failure, not its kind: the fault-cell read fails with EIO.
fn scripted_health_error() -> HealthReadError {
    HealthReadError::FaultCell(MapCellError {
        errno: Some(libc::EIO),
    })
}

// Only the role-bookkeeping tests use this substituted native I/O. The
// actual collected leaf stamps the report; it grants no admission/birth.
pub(super) fn deliver_collected_raw_for_resource_test(
    raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    domain: NativeDomainId,
) -> TickReport {
    let mut io = ScriptIo::small(domain);
    let mut capture = capture(&io);
    let report = capture.tick_collected_with(&mut io, raw).unwrap();
    assert!(report.awaiting_floor().is_none());
    report
}

struct BirthFault;
impl crate::semantics_objects::journal::FaultEpoch for BirthFault {
    fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
        Ok(0)
    }
}

struct JointBirthHarness {
    fixture: crate::semantics_objects::journal::tests::AttestationFixture,
    io: ScriptIo,
    capture: SemanticCapture,
    pool: crate::semantics_edge::resources::SemanticResourcePool,
    adapter: JournalAdapter,
    drain: crate::events::EventDrain<crate::events::ScriptedRecords>,
    producers: crate::attach::SessionDrainProducers,
    caller: Option<crate::discovery::caller_registry::CallerId>,
    rows: [p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
        p11scope_ebpf_common::MAX_DESCRIPTORS as usize],
}
impl JointBirthHarness {
    fn new() -> Self {
        use crate::semantics_objects::journal::{
            JournalLimits, SessionClosureGrant, StagingLedger,
        };
        let image = ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        };
        let fixture =
            crate::semantics_objects::journal::tests::AttestationFixture::new_with_quiet_function(
                image,
            );
        let mut io = ScriptIo::with_paths(
            fixture.domain(),
            &fixture.provider_path(),
            std::path::Path::new("/usr/bin/false"),
        );
        io.pin = fixture.binding().pin();
        io.local = 1;
        io.current_image = image;
        io.output_image = Some(image);
        io.endpoints = Some(
            ["C_CreateObject", "C_GetSessionInfo"]
                .into_iter()
                .map(|name| fixture.endpoint_for(name))
                .collect(),
        );
        io.scan_ranges = Some(vec![MapRange::new(0x7000_0000, 0x7000_6000, 0, true)]);
        let capture = capture(&io);
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let mut adapter = JournalAdapter::with_ledger(
            JournalLimits::policy(),
            StagingLedger::with_resources(pool.reserver()),
        );
        assert!(adapter.install_closure_grant(&SessionClosureGrant::observe(fixture.attachment())));
        let events = crate::events::EventsDomain::test_standin(0xb101);
        let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
        let drain = crate::events::EventDrain::over_domain(
            crate::events::ScriptedRecords::records([], 64),
            events,
        );
        Self {
            fixture,
            io,
            capture,
            pool,
            adapter,
            drain,
            producers,
            caller: None,
            rows: p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        }
    }
    fn ordinary(&self, child: ImageIdentity, local_advance: u32, global: u32) -> EventRecord {
        let (slot, endpoint) = self.fixture.endpoint_for("C_GetSessionInfo");
        let pid = u64::from(self.io.pin.pid());
        let stamp = p11scope_ebpf_common::InstanceStamp {
            flags: p11scope_ebpf_common::instance::STAMP_VALID,
            file_slot_plus1: endpoint.file_slot as u16 + 1,
            epoch: self.io.local + local_advance,
            global,
            fault: 0,
        };
        EventRecord {
            event: p11scope_ebpf_common::Event {
                event_type: event_type::CALL,
                image: self.io.current_image,
                child_image: child,
                pid_tgid: (pid << 32) | pid,
                ts_ns: 100,
                duration_ns: 10,
                slot,
                session: 1,
                ..Default::default()
            },
            continuity: p11scope_ebpf_common::InstanceContinuity {
                entry_stamp: stamp,
                return_stamp: stamp,
                entry_ip: 0x7000_0000 + endpoint.offset,
            },
        }
    }
    fn push_ordinary(&mut self, child: ImageIdentity) {
        let bytes = crate::events::record_bytes(&self.ordinary(child, 0, 0));
        self.drain.source_mut().push_record(bytes);
    }
    fn push_create(&mut self, sequence: u64) {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes, function_id,
        };
        let (slot, endpoint) = self.fixture.endpoint_for("C_CreateObject");
        let thread = if self.caller.is_some() { 2 } else { 1 };
        let mut begin = begin_bytes(thread, sequence, function_id("C_CreateObject"), 0);
        let pid = u64::from(self.io.pin.pid());
        begin[24..32].copy_from_slice(&((pid << 32) | pid).to_le_bytes());
        begin[32..40].copy_from_slice(&self.io.current_image.task_cookie.to_le_bytes());
        begin[40..48].copy_from_slice(&self.io.current_image.exec_id.to_le_bytes());
        begin[56..64].copy_from_slice(&(0x7000_0000 + endpoint.offset).to_le_bytes());
        begin[64..68].copy_from_slice(&self.io.local.to_le_bytes());
        begin[68..72].copy_from_slice(&self.io.global.to_le_bytes());
        begin[72..76].fill(0);
        begin[76..78].copy_from_slice(&1u16.to_le_bytes());
        begin[104..108].copy_from_slice(&slot.to_le_bytes());
        let end = end_bytes(
            &begin,
            p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 100,
        );
        self.drain.source_mut().push_record(begin.to_vec());
        self.drain.source_mut().push_record(end.to_vec());
    }
    /// One BEGIN of the bound caller's own image whose return has not
    /// arrived yet (a held call in flight at the quantum's close).
    fn push_open_create(&mut self, sequence: u64) {
        use crate::semantics_objects::journal::tests::{begin_bytes, function_id};
        let (slot, endpoint) = self.fixture.endpoint_for("C_CreateObject");
        let thread = if self.caller.is_some() { 2 } else { 1 };
        let mut begin = begin_bytes(thread, sequence, function_id("C_CreateObject"), 0);
        let pid = u64::from(self.io.pin.pid());
        begin[24..32].copy_from_slice(&((pid << 32) | pid).to_le_bytes());
        begin[32..40].copy_from_slice(&self.io.current_image.task_cookie.to_le_bytes());
        begin[40..48].copy_from_slice(&self.io.current_image.exec_id.to_le_bytes());
        begin[56..64].copy_from_slice(&(0x7000_0000 + endpoint.offset).to_le_bytes());
        begin[64..68].copy_from_slice(&self.io.local.to_le_bytes());
        begin[68..76].fill(0);
        begin[76..78].copy_from_slice(&1u16.to_le_bytes());
        begin[104..108].copy_from_slice(&slot.to_le_bytes());
        self.drain.source_mut().push_record(begin.to_vec());
    }
    fn collect(&mut self) -> crate::semantics_objects::journal::joint_driver::RawJointQuantum {
        crate::semantics_objects::journal::joint_driver::RawJointQuantum::collect_bounded_with_adapter(
                &mut self.drain, &self.rows, 4_096, None, &BirthFault, &self.producers,
                |bytes| self.pool.reserve(bytes), &mut self.adapter,
            ).expect("original bounded collection")
    }
    fn route(
        &mut self,
        raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> (
        TickReport,
        crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) {
        let mut report = self.capture.tick_collected_with(&mut self.io, raw).unwrap();
        let mut calls = report
            .take_outcomes()
            .into_iter()
            .filter_map(|outcome| match outcome {
                TickOutcome::Call(call) => Some(call),
                _ => None,
            });
        let call = calls.next().expect("one actual completed call");
        assert!(calls.next().is_none());
        let admitted = self.fixture.admit_collected_for(call, self.caller);
        (report, admitted)
    }
    fn ingest(
        &mut self,
        raw: crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> (
        crate::semantics_objects::journal::JournalCollection,
        JournalDomainProof,
    ) {
        let proof = self
            .adapter
            .bind_admitted_key(admitted)
            .expect("binding does not claim before START ingestion");
        let grant = crate::semantics_objects::journal::SessionDrainGrant::observe(
            &self.producers,
            admitted,
        )
        .unwrap();
        self.adapter.bind_session_drain(&grant).unwrap();
        let collection = raw
            .ingest(&mut self.adapter, &self.producers, &grant)
            .unwrap_or_else(|(_, reason)| panic!("raw ingest: {reason:?}"))
            .into_collection_for_birth_test();
        assert_eq!(
            self.adapter.attest_key(admitted).unwrap(),
            proof,
            "claim follows genuine START ingestion"
        );
        (collection, proof)
    }
    fn absence(&mut self) -> CommittedAbsenceBirth {
        use crate::attach::image_query::acquire_test_absence;
        let (slot, endpoint) = self.fixture.endpoint_for("C_GetSessionInfo");
        let proof = acquire_test_absence(
            self.io.domain,
            self.io.current_image,
            endpoint.file_slot,
            CompleteEpochs {
                local: u64::from(self.io.local),
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            vec![p11scope_manifest::maps::MapEntry {
                start: 0x4000,
                end: 0x5000,
                file_offset: 0,
                permissions: *b"r-xp",
                device: p11scope_manifest::maps::Device { major: 8, minor: 2 },
                inode: 1001,
                raw_path: None,
            }],
            self.fixture.attachment().generation(),
            vec![self.io.watched[0].object_key()],
            crate::discovery::instances::MappedFileIdentity {
                dev: 0x801,
                ino: 999,
            },
            |_, _| panic!("no watched-provider mapping"),
            self.capture.router.fence(),
        )
        .expect("genuine provider-free acquisition before appearance");
        let before = self.drain.consumption_cut().unwrap();
        let after = self.drain.consumption_cut().unwrap();
        self.capture
            .commit_absence_with(
                &mut self.io,
                proof,
                before,
                after,
                self.fixture.binding_for_collected(self.caller),
                self.fixture.attachment(),
                slot,
                &mut self.adapter,
                &self.producers,
            )
            .unwrap()
    }
    fn birth(
        &mut self,
        mut report: TickReport,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        proof: &JournalDomainProof,
        absence: Option<CommittedAbsenceBirth>,
        rows: &mut impl crate::attach::BirthRowReader,
    ) -> RetainedBirthWitness {
        assert!(report.observations.contains(&ObserveOutcome::New));
        let candidate = report
            .take_current()
            .pop()
            .unwrap()
            .into_birth_candidate()
            .unwrap_or_else(|_| panic!("actual New candidate"));
        self.capture
            .validate_birth_candidate(&mut self.io, &candidate, false)
            .unwrap();
        self.capture
            .finish_birth(
                candidate,
                absence,
                admitted,
                self.fixture.binding_for_collected(self.caller),
                self.fixture.attachment(),
                proof,
                &self.adapter,
                rows,
            )
            .unwrap()
    }
    fn seal(
        &mut self,
        collection: crate::semantics_objects::journal::JournalCollection,
        witness: &RetainedBirthWitness,
        rows: &mut impl crate::attach::BirthRowReader,
        model: &mut crate::semantics_objects::ObjectSemantics,
    ) -> usize {
        use crate::semantics_objects::journal::{
            BirthEvidenceSource, H3DispositionEvidence, JournalAuditReceipt, ScriptedH3Source,
        };
        struct Fresh<'a, R> {
            witness: &'a RetainedBirthWitness,
            io: &'a mut ScriptIo,
            capture: &'a SemanticCapture,
            fixture: &'a crate::semantics_objects::journal::tests::AttestationFixture,
            caller: Option<crate::discovery::caller_registry::CallerId>,
            rows: &'a mut R,
        }
        impl<R: crate::attach::BirthRowReader> BirthEvidenceSource for Fresh<'_, R> {
            fn take_birth_evidence(
                &mut self,
            ) -> Result<
                crate::semantics_objects::journal::SessionBirthEvidence,
                crate::attach::BirthObservationRefusal,
            > {
                self.witness.fresh_evidence_with(
                    self.io,
                    self.rows,
                    self.capture,
                    self.fixture.attachment(),
                    self.fixture.binding_for_collected(self.caller),
                )
            }
        }
        let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(
            collection.h0_allocated_below,
        ));
        let audit = JournalAuditReceipt::collect(
            &collection,
            &mut h3,
            self.fixture.attachment().generation(),
        );
        let frontier = self.adapter.consumed_frontier();
        let mut source = Fresh {
            witness,
            io: &mut self.io,
            capture: &self.capture,
            fixture: &self.fixture,
            caller: self.caller,
            rows,
        };
        self.adapter
            .seal(
                model,
                &audit,
                witness.receipt(),
                frontier,
                &mut source,
                &BirthFault,
            )
            .expect("actual retained birth seals")
            .prefix
            .settled()
            .len()
    }
}

#[test]
fn joint_ingested_raw_keeps_original_frontier_and_admission() {
    use crate::semantics_objects::journal::SessionDrainGrant;
    use crate::semantics_objects::journal::joint_driver::{IngestedRaw, RawQuantumRefusal};

    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (_, admitted) = harness.route(&mut raw);
    harness.adapter.bind_admitted_key(&admitted).unwrap();
    let grant = SessionDrainGrant::observe(&harness.producers, &admitted).unwrap();
    harness.adapter.bind_session_drain(&grant).unwrap();
    let ingested: IngestedRaw = raw
        .ingest(&mut harness.adapter, &harness.producers, &grant)
        .unwrap_or_else(|(_, reason)| panic!("actual raw ingest: {reason:?}"));
    let first_frontier = harness.adapter.consumed_frontier();
    assert!(ingested.matches_admission(&admitted));
    assert!(ingested.frontier() == first_frontier);
    assert_eq!(
        ingested.validate_owner(&harness.adapter, &harness.producers),
        Ok(())
    );
    let foreign = crate::attach::SessionDrainProducers::test_pair(
        harness.producers.native_domain(),
        crate::events::EventsDomain::test_standin(harness.producers.events_id()),
    );
    assert_eq!(
        ingested.validate_owner(&harness.adapter, &foreign),
        Err(RawQuantumRefusal::ForeignCapture)
    );

    harness.push_create(2);
    let mut next_raw = harness.collect();
    let (_, next_admitted) = harness.route(&mut next_raw);
    assert!(
        !ingested.matches_admission(&next_admitted),
        "a later original from the same owner cannot borrow the earlier allocation's proof"
    );
    let next_ingested: IngestedRaw = next_raw
        .ingest(&mut harness.adapter, &harness.producers, &grant)
        .unwrap_or_else(|(_, reason)| panic!("next actual raw ingest: {reason:?}"));
    assert!(next_ingested.matches_admission(&next_admitted));
    assert!(ingested.frontier() == first_frontier);
    assert_eq!(
        ingested.validate_owner(&harness.adapter, &harness.producers),
        Err(RawQuantumRefusal::StaleFrontier)
    );
    assert_eq!(
        next_ingested.validate_owner(&harness.adapter, &harness.producers),
        Ok(())
    );
}

#[test]
fn joint_raw_negative_preserves_sealed_domain_loss_effects() {
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawDisposeReason};
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    use crate::semantics_objects::journal::{AttestationRefusal, JournalGap};
    use crate::semantics_objects::{Lifetime, ObjectEffect, ObjectGap};

    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (collection, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let (row, control, _) =
        publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let mut model = crate::semantics_objects::ObjectSemantics::new();
    assert_eq!(harness.seal(collection, &witness, &mut rows, &mut model), 1);
    let domain = witness.receipt().domain();
    let before = model.project();
    assert_eq!(
        before.objects.len(),
        1,
        "the actual CREATE established history"
    );
    let object = before.objects[0].id;
    assert_eq!(before.objects[0].lifetime, Lifetime::Live);
    let settled_census = harness.adapter.ledger().census();

    harness.push_create(2);
    let mut raw = harness.collect();
    let (_, next_admitted) = harness.route(&mut raw);
    let mut owner = JointCaptureOwner::from_existing_parts_for_test(harness.adapter, model);
    let negative = raw
        .dispose_without_ingest(
            &mut owner,
            &harness.producers,
            RawDisposeReason::NoAdmission,
        )
        .unwrap_or_else(|(_, reason)| panic!("original unclaimed disposition: {reason:?}"));
    let failure = negative
        .failure()
        .expect("affecting original requires loss");
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    assert!(failure.affects_domain(domain));
    assert!(
        failure.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Retired { object: affected, reason: ObjectGap::Loss }
                if *affected == object
        )),
        "original model effects remain with the negative receipt"
    );
    assert_eq!(
        owner.model().project().object(object).unwrap().lifetime,
        Lifetime::Retired(ObjectGap::Loss)
    );
    assert_eq!(
        owner.adapter_mut().bind_admitted_key(&next_admitted),
        Err(AttestationRefusal::ImageTainted),
        "discarded object input cannot later acquire the old domain's authority"
    );
    assert_eq!(owner.ledger().census(), settled_census);
}

/// A raw quantum disposed before any journal key exists (the process's
/// own calls arriving while it is still unbound, as with a browser
/// launched right after the observer) must not refuse that process's
/// image forever: nothing is provably another caller's against an empty
/// binding set. The disposed interval is still lost (a named failure
/// rides the disposition), but the image itself is not tainted, so the
/// binding that arrives later can still enter Joint above the fence.
#[test]
fn joint_pre_key_raw_disposal_does_not_taint_the_callers_own_image() {
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawDisposeReason};

    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (_report, admitted) = harness.route(&mut raw);
    let image = (
        harness.io.current_image.task_cookie,
        harness.io.current_image.exec_id,
    );
    let mut owner = JointCaptureOwner::from_existing_parts_for_test(
        harness.adapter,
        crate::semantics_objects::ObjectSemantics::new(),
    );
    let negative = raw
        .dispose_without_ingest(
            &mut owner,
            &harness.producers,
            RawDisposeReason::NoAdmission,
        )
        .unwrap_or_else(|(_, reason)| panic!("pre-key disposition: {reason:?}"));
    assert!(
        negative.failure().is_some(),
        "the disposed affecting original is still a named loss, never hidden"
    );
    assert!(
        owner.adapter().voids_through_for_test(negative.frontier()),
        "the disposed interval is fenced: no later seal can certify across it"
    );
    assert!(
        !owner.adapter().image_tainted_for_test(image),
        "no binding existed to prove this image another caller's"
    );
    assert!(
        !owner.adapter().image_sighted_for_test(image),
        "records disposed before any key existed are fenced loss, not a \
         sighting the later exec birth must answer for"
    );
    assert!(
        owner.adapter_mut().bind_admitted_key(&admitted).is_ok(),
        "the later binding of the same process is not refused"
    );
}

/// Ruling O6-2b (live deferrals wp7 stop0 on a busy host): the first
/// pre-grant quantum closed by the publication request still holds the
/// caller's own BEGIN in flight (the held waiter). Before, the pre-key
/// disposal tainted that image permanently: Joint never started and no
/// gap named the loss. Now the open call is counted, named loss
/// (`pregrant_nonadmission`, exact count), the image is quarantined
/// only up to the disposal's fence, and the next admission binds.
#[test]
fn joint_pre_key_raw_disposal_with_an_open_call_recovers_at_the_next_bind() {
    use crate::semantics_objects::journal::JournalGap;
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawDisposeReason};

    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    harness.push_open_create(2);
    let mut raw = harness.collect();
    let (_report, admitted) = harness.route(&mut raw);
    let image = (
        harness.io.current_image.task_cookie,
        harness.io.current_image.exec_id,
    );
    let mut owner = JointCaptureOwner::from_existing_parts_for_test(
        harness.adapter,
        crate::semantics_objects::ObjectSemantics::new(),
    );
    let negative = raw
        .dispose_without_ingest(
            &mut owner,
            &harness.producers,
            RawDisposeReason::NoAdmission,
        )
        .unwrap_or_else(|(_, reason)| panic!("pre-key disposition: {reason:?}"));
    assert_eq!(
        negative.failure().map(|failure| failure.gap),
        Some(JournalGap::PregrantNonAdmission),
        "the open call's loss is named"
    );
    assert_eq!(
        negative.pregrant_losses(),
        &[1],
        "one image, its exact open-call count"
    );
    assert!(
        owner.adapter().voids_through_for_test(negative.frontier()),
        "the disposed interval is fenced"
    );
    assert!(
        owner.adapter().image_tainted_for_test(image),
        "the image is quarantined until fresh proof"
    );
    assert!(
        owner.adapter().taint_lifts_at_fence_for_test(image),
        "the quarantine is never permanent"
    );
    assert!(
        owner.adapter_mut().bind_admitted_key(&admitted).is_ok(),
        "the next admission binds: the image re-enters Joint"
    );
    assert!(
        !owner.adapter().image_tainted_for_test(image),
        "the bind lifts the quarantine"
    );
}

/// Twin: once a journal key exists, a NoAdmission disposal keeps its
/// localized loss semantics — the disposed image is tainted and a later
/// bind of it refuses. The pre-key fence above must not broaden into
/// forgiving disposed affecting records under a live binding set.
#[test]
fn joint_raw_disposal_with_a_bound_key_still_taints_the_disposed_image() {
    use crate::semantics_objects::journal::AttestationRefusal;
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawDisposeReason};

    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (_report, admitted) = harness.route(&mut raw);
    let (_collection, _proof) = harness.ingest(raw, &admitted);
    harness.push_create(2);
    let mut raw = harness.collect();
    let (_report, next_admitted) = harness.route(&mut raw);
    let image = (
        harness.io.current_image.task_cookie,
        harness.io.current_image.exec_id,
    );
    let mut owner = JointCaptureOwner::from_existing_parts_for_test(
        harness.adapter,
        crate::semantics_objects::ObjectSemantics::new(),
    );
    let negative = raw
        .dispose_without_ingest(
            &mut owner,
            &harness.producers,
            RawDisposeReason::NoAdmission,
        )
        .unwrap_or_else(|(_, reason)| panic!("bound disposition: {reason:?}"));
    assert!(negative.failure().is_some(), "the loss stays named");
    assert!(
        owner.adapter().image_tainted_for_test(image),
        "a live binding set keeps the localized refusal"
    );
    assert_eq!(
        owner.adapter_mut().bind_admitted_key(&next_admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn joint_unlocalized_raw_loss_retains_all_sealed_domains_and_effects() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    use crate::semantics_objects::journal::JournalGap;
    use crate::semantics_objects::journal::joint_driver::{
        JointCaptureOwner, RawDisposeReason, RawJointQuantum,
    };
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    use crate::semantics_objects::{Lifetime, ObjectEffect, ObjectGap};

    let child = OwnedStoppedChild::new();
    let mut harness = JointBirthHarness::new();
    let mut model = crate::semantics_objects::ObjectSemantics::new();
    let publisher = NativePublisher::build();
    let mut domains = Vec::new();
    for second in [false, true] {
        if second {
            let image = ImageIdentity {
                task_cookie: 72,
                exec_id: 0,
            };
            let caller = harness.fixture.bind_collected_image(child.id(), image);
            harness.caller = Some(caller);
            harness.io.pin = harness.fixture.binding_for_collected(Some(caller)).pin();
            harness.io.current_image = image;
            harness.io.output_image = Some(image);
        }
        harness.push_create(1);
        let mut raw = harness.collect();
        let (report, admitted) = harness.route(&mut raw);
        let (collection, proof) = harness.ingest(raw, &admitted);
        let (row, control, _) =
            publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
        let mut rows = NativeBirthRows { row, control };
        let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
        domains.push(witness.receipt().domain());
        assert_eq!(harness.seal(collection, &witness, &mut rows, &mut model), 1);
    }
    assert_ne!(domains[0], domains[1]);
    let before = model.project();
    assert_eq!(before.objects.len(), 2);
    assert!(
        before
            .objects
            .iter()
            .all(|object| object.lifetime == Lifetime::Live)
    );
    harness.drain.source_mut().push_record(vec![1, 2, 3]);
    let raw = harness.collect();
    // A genuine later input stays behind the now-unprovable stream.
    harness.push_create(2);
    let cut = harness.drain.consumption_cut().unwrap();
    let mut owner = JointCaptureOwner::from_existing_parts_for_test(harness.adapter, model);
    let negative = raw
        .dispose_without_ingest(
            &mut owner,
            &harness.producers,
            RawDisposeReason::TerminalLoss,
        )
        .unwrap_or_else(|(_, reason)| panic!("actual malformed disposition: {reason:?}"));
    let failure = negative.failure().unwrap();
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert!(domains.iter().all(|domain| failure.affects_domain(*domain)));
    for object in &before.objects {
        assert!(
            failure.effects.effects.iter().any(|effect| matches!(
                effect,
                ObjectEffect::Retired { object: affected, reason: ObjectGap::Loss }
                    if *affected == object.id
            )),
            "every original domain's loss effects survive"
        );
        assert_eq!(
            owner.model().project().object(object.id).unwrap().lifetime,
            Lifetime::Retired(ObjectGap::Loss)
        );
    }
    let effects = failure.effects.effects.len();
    let frontier = negative.frontier();
    let next = RawJointQuantum::collect_bounded_with_adapter(
        &mut harness.drain,
        &harness.rows,
        4_096,
        None,
        &BirthFault,
        &harness.producers,
        |bytes| harness.pool.reserve(bytes),
        owner.adapter_mut(),
    );
    // The linked lane re-syncs on a fresh stream above a fence over the
    // lost window: the named gap stays disclosed, every original domain
    // stays retired as lossy (no silent recovery), and no later birth can
    // name a cut inside the voided interval.
    assert!(
        next.is_ok(),
        "the linked lane re-syncs after the disclosed loss: {:?}",
        next.as_ref().err()
    );
    assert!(
        owner.adapter().voids_through_for_test(frontier),
        "the lost window is voided"
    );
    assert!(
        !harness.drain.consumption_cut().unwrap().same_boundary(&cut),
        "the re-synced collect consumes the queued original"
    );
    for object in &before.objects {
        assert_eq!(
            owner.model().project().object(object.id).unwrap().lifetime,
            Lifetime::Retired(ObjectGap::Loss),
            "the affected window stays lossy after the re-sync"
        );
    }
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert_eq!(failure.effects.effects.len(), effects);
    assert!(
        domains.iter().all(|domain| failure.affects_domain(*domain)),
        "the negative retains its original union across later attempts"
    );
}

#[test]
fn joint_birth_witness_uses_actual_new_once() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::New]);
    let (collection, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let (row, control, _) =
        publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    assert!(Arc::ptr_eq(
        &witness.candidate.receipt.pin,
        &harness.fixture.binding().pin()
    ));
    let mut model = crate::semantics_objects::ObjectSemantics::new();
    assert_eq!(harness.seal(collection, &witness, &mut rows, &mut model), 1);
    harness.io.now += Duration::from_secs(3);
    assert!(harness.io.now > witness.candidate.receipt.deadline);
    harness.push_create(2);
    let mut raw = harness.collect();
    let (mut report, admitted) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    // The later call re-arms a Continued candidate, but finishing it
    // refuses: the sealed marker is already published, so the first
    // birth stays the only seal.
    let rebirth = report
        .take_current()
        .pop()
        .unwrap()
        .into_birth_candidate()
        .expect("the later call re-arms a Continued candidate");
    assert!(
        harness
            .capture
            .finish_birth(
                rebirth,
                None,
                &admitted,
                harness.fixture.binding_for_collected(harness.caller),
                harness.fixture.attachment(),
                &proof,
                &harness.adapter,
                &mut rows,
            )
            .is_err(),
        "the sealed birth refuses its duplicate"
    );
    let (collection, _) = harness.ingest(raw, &admitted);
    assert_eq!(harness.seal(collection, &witness, &mut rows, &mut model), 1);
    assert_eq!(
        harness.capture.router.instances_minted(),
        1,
        "successive seals never observe again"
    );
    let foreign = capture(&harness.io);
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &foreign,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err()
    );
    harness.io.receipt_epochs = Some(CompleteEpochs {
        local: 2,
        global: 0,
        fault: 0,
        sticky: 0,
        record_flags: 0,
    });
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err()
    );
}

/// A birth sealed once (positive control), ready for take twins to
/// drift, race or break its witness.
fn birth_sealed_witness() -> (
    JointBirthHarness,
    RetainedBirthWitness,
    crate::semantics_objects::journal::tests::NativeBirthRows,
) {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (collection, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let (row, control, _) =
        publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let mut model = crate::semantics_objects::ObjectSemantics::new();
    assert_eq!(harness.seal(collection, &witness, &mut rows, &mut model), 1);
    (harness, witness, rows)
}

/// A retained take survives unattributable global churn: the scan
/// appends a same-partition continuation past the birth, and the
/// take validates against current truth instead of failing the
/// stale receipt forever. The tolerance is counted.
#[test]
fn joint_retained_take_tolerates_same_instance_global_drift() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("same-instance drift tolerates");
    assert_eq!(harness.capture.take_drift_tolerated(), 1);
}

/// A retained take refuses a genuine remap: the local move mints
/// new partitions, so the birth is dead (`WitnessStale`) and only
/// a fresh birth can attribute again. Nothing is tolerated.
#[test]
fn joint_retained_take_refuses_remapped_partitions_as_stale() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.local = 2;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::New]);
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a remap breaks the birth");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::WitnessStale
    );
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
}

/// A retained take refuses a changed live image as stale: the
/// process under the pin is no longer the birth's image, which
/// never heals, so the birth is dead (`WitnessStale`).
#[test]
fn joint_retained_take_refuses_changed_live_image_as_stale() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.current_image = ImageIdentity {
        task_cookie: 72,
        exec_id: 0,
    };
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a changed image breaks the birth");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::WitnessStale
    );
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
}

/// A retained take refused under another capture names the drift:
/// the witness outlived its capture (`CaptureDrift`), so no take
/// under this capture can validate it.
#[test]
fn joint_retained_take_names_foreign_capture_drift() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let foreign = capture(&harness.io);
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &foreign,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a foreign capture refuses the take");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::CaptureDrift
    );
}

/// A retained take that outruns its scan slice names the deadline
/// (`TakeDeadline`): unknown, not negative.
#[test]
fn joint_retained_take_names_scan_slice_deadline() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.receipt_advance = Duration::from_millis(51);
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("an overrun take refuses");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::TakeDeadline
    );
}

/// A retained take whose live epochs raced past the receipt names
/// the race (`EpochDrift`): the next tick re-takes against current
/// truth.
#[test]
fn joint_retained_take_names_live_epoch_race() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.receipt_epochs = Some(CompleteEpochs {
        local: 1,
        global: 5,
        fault: 0,
        sticky: 0,
        record_flags: 0,
    });
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a raced take refuses");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
}

/// Every native receipt-state refusal maps through the take to its
/// own sub-cause: custody and attachment keep their owners, epoch
/// and deadline name the take condition, and a failed read stays
/// unclassified (`CurrentPartition`).
#[test]
fn joint_retained_take_maps_receipt_state_refusals() {
    use crate::attach::BirthObservationRefusal as TakeRefusal;
    let cases = [
        (CurrentReceiptRefusal::Custody, TakeRefusal::CustodyLost),
        (
            CurrentReceiptRefusal::Attachment,
            TakeRefusal::AttachmentMismatch,
        ),
        (CurrentReceiptRefusal::Epoch, TakeRefusal::EpochDrift),
        (CurrentReceiptRefusal::Deadline, TakeRefusal::TakeDeadline),
        (CurrentReceiptRefusal::Audit, TakeRefusal::CurrentPartition),
    ];
    for (posed, expected) in cases {
        let (mut harness, witness, mut rows) = birth_sealed_witness();
        harness.io.receipt_refusal = Some(posed);
        let refusal = witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .expect_err("a refused read refuses the take");
        assert_eq!(refusal, expected, "receipt {posed:?} maps through the take");
    }
}

/// A take that races live truth requests a partition refresh for
/// its key, so the next tick re-observes it and the retried take
/// validates.
#[test]
fn joint_raced_take_requests_partition_refresh() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.receipt_epochs = Some(CompleteEpochs {
        local: 1,
        global: 5,
        fault: 0,
        sticky: 0,
        record_flags: 0,
    });
    let receipt = &witness.candidate.receipt;
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    assert!(
        !harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file)
    );
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a raced take refuses");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "a raced take queues its key for refresh"
    );
}

/// A refresh requested by a raced take re-observes the key on the
/// next tick even with no new calls: the scan appends the
/// continuation the frozen router missed, and the retried take
/// validates against current truth.
#[test]
fn joint_partition_refresh_recovers_raced_take() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    // Global churn with no new call: the router never re-observes,
    // so live truth runs ahead of the frozen scan.
    harness.io.global = 1;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead of the scan races the take");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    let scans_before = harness.io.attempts.len();
    let mut raw = harness.collect();
    let report = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick still refreshes");
    assert!(
        harness.io.attempts.len() > scans_before,
        "the refresh re-observes the key"
    );
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the retried take validates against current truth");
    assert_eq!(harness.capture.take_drift_tolerated(), 1);
}

/// Partition refresh interests deduplicate per key and stay
/// bounded: a repeat request renews, and beyond the pending cap
/// interests drop silently.
#[test]
fn joint_partition_refresh_interests_dedup_and_cap() {
    let (harness, _, _) = birth_sealed_witness();
    let image = ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    harness.capture.request_partition_refresh(image, 0, 1, 100);
    harness.capture.request_partition_refresh(image, 0, 2, 200);
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "a repeat request renews one key"
    );
    assert!(harness.capture.has_refresh_interest_for_test(71, 0, 0));
    // Re-arm the per-pass creation budget while filling: the cap (not
    // the budget) is what this test pins.
    for (i, cookie) in
        (1000..(1000 + 2 * crate::discovery::instances::MAX_PENDING as u64)).enumerate()
    {
        if i % crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM == 0 {
            harness.capture.begin_refresh_interest_pass();
        }
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        crate::discovery::instances::MAX_PENDING,
        "interests stay capped"
    );
}

/// Interests are admitted by budget unit: the pass reports its queued
/// depth and resets the post-snapshot counter; fresh keys up to the
/// headroom create, past it they refuse with a typed pending count;
/// re-requests of queued keys take no unit.
#[test]
fn joint_refresh_interest_admission_spends_per_pass_budget() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    let (harness, _, _) = birth_sealed_witness();
    for cookie in 0..7u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    assert_eq!(harness.capture.begin_refresh_interest_pass(), 7);
    for cookie in 100..100 + REFRESH_POST_SNAPSHOT_HEADROOM as u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        7 + REFRESH_POST_SNAPSHOT_HEADROOM,
        "headroom creates all land"
    );
    // Re-requests of queued keys take no unit: still refused past it.
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 0,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 9_999,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        7 + REFRESH_POST_SNAPSHOT_HEADROOM,
        "the over-budget key never queues"
    );
    assert_eq!(
        harness.capture.take_refresh_counts().dropped,
        1,
        "the refusal is a counted gap"
    );
    let mut report = TickReport::default();
    harness.capture.drain_pending_shed(&mut report);
    assert_eq!(
        report.take_refresh_shed, 1,
        "the refusal feeds the typed shed total"
    );
    let mut again = TickReport::default();
    harness.capture.drain_pending_shed(&mut again);
    assert_eq!(
        again.take_refresh_shed, 0,
        "each refusal discloses exactly once"
    );
    assert_eq!(
        harness.capture.begin_refresh_interest_pass(),
        7 + REFRESH_POST_SNAPSHOT_HEADROOM,
        "the next pass re-measures and re-arms"
    );
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 9_999,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        7 + REFRESH_POST_SNAPSHOT_HEADROOM + 1,
        "a fresh pass admits again"
    );
}

/// An ingress refusal discloses through the next tick report: fill
/// the headroom, drain it, refuse one more against the spent budget,
/// tick, and the typed shed carries exactly that refusal (the tick
/// flush call-site twin).
#[test]
fn joint_refresh_ingress_refusal_flushes_through_tick() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    let (mut harness, _, _) = birth_sealed_witness();
    harness.capture.begin_refresh_interest_pass();
    for cookie in 0..REFRESH_POST_SNAPSHOT_HEADROOM as u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    let mut raw = harness.collect();
    harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick drains");
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "precondition: queue drained"
    );
    // The budget is spent (no re-arm): one more request refuses with
    // an empty queue behind it.
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 9_999,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the over-budget request never queues"
    );
    let mut raw = harness.collect();
    let report = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick drains");
    assert_eq!(
        report.take_refresh_shed, 1,
        "the tick carries exactly the refused interest"
    );
}

/// An ingress refusal discloses through the next cadence report too:
/// refuse after draining, with nothing queued, and the sweep's
/// report still carries it (the sweep flush call-site twin).
#[test]
fn joint_refresh_ingress_refusal_flushes_through_sweep() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    let (mut harness, _, _) = birth_sealed_witness();
    harness.capture.begin_refresh_interest_pass();
    for cookie in 0..REFRESH_POST_SNAPSHOT_HEADROOM as u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    let mut raw = harness.collect();
    harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick drains");
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "precondition: queue drained"
    );
    // The budget is spent (no re-arm): one more request refuses with
    // an empty queue behind it.
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 9_999,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.take_refresh_shed, 1,
        "the sweep carries the refused interest"
    );
}

/// Stop discloses its queued interests: everything still queued
/// counts into the stop report's typed shed, and the queue is empty
/// afterwards — nothing lingers uncounted past stop.
#[test]
fn joint_take_refresh_stop_counts_queued_interests() {
    let (mut harness, _, _) = birth_sealed_witness();
    for cookie in 0..3u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        3,
        "precondition: three queued"
    );
    let report = harness.capture.stop();
    assert_eq!(
        report.take_refresh_stale, 3,
        "queued interests all count as stale at stop"
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "stop clears the queue"
    );
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "nothing waits past stop"
    );
}

/// Stop discloses its held interest too: a cadence-picked interest
/// counts alongside the queued remainder.
#[test]
fn joint_take_refresh_stop_counts_held_interest() {
    let (mut harness, witness, _) = raced_refresh_witness();
    let receipt = &witness.candidate.receipt;
    let cookie = receipt.image.task_cookie;
    for extra in 1..=2u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie + extra,
                exec_id: receipt.image.exec_id,
            },
            receipt.endpoint.file_slot,
            receipt.attachment_slot,
            receipt.pin.pid(),
        );
    }
    let queued_before = harness.capture.refresh_interest_count_for_test();
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 1;
    let sweep = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(sweep.take_refresh_shed, 0, "the pick refuses nothing yet");
    assert_eq!(sweep.take_refresh_stale, 0, "the pick drops nothing yet");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        queued_before - 1,
        "exactly one interest left the queue"
    );
    assert!(
        harness.capture.take_refresh_held.is_some(),
        "the missing interest is held, not dropped"
    );
    let report = harness.capture.stop();
    assert_eq!(
        report.take_refresh_stale, queued_before as u32,
        "held plus queued interests all count as stale at stop"
    );
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "nothing waits past stop"
    );
}

/// Post-stop creation is refused at ingress and the refusal discloses
/// through the production stop path: a stopped capture can never
/// drain, so requests fail closed instead of queueing into a dead
/// end, and a repeat stop carries the pending refusal (both stop
/// arms run the shared terminal drain).
#[test]
fn joint_take_refresh_post_stop_request_refuses_typed() {
    let (mut harness, _, _) = birth_sealed_witness();
    let first = harness.capture.stop();
    assert_eq!(
        first.take_refresh_shed, 0,
        "nothing pending at the terminal stop"
    );
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "nothing queues past stop"
    );
    let second = harness.capture.stop();
    assert_eq!(
        second.take_refresh_shed, 1,
        "the repeat stop discloses the post-stop refusal"
    );
    let third = harness.capture.stop();
    assert_eq!(
        third.take_refresh_shed, 0,
        "each refusal discloses exactly once"
    );
}

/// LOOP-RULE coverage: every [`PendingShedSides`] field drains through
/// the terminal routine into the stop report. Posed through an
/// exhaustive destructure (no `..`), the same shape as the drain: a
/// new side-counter field breaks compilation here until this twin
/// poses and counts it, and the `-D warnings` gate turns an unposed
/// (unused) binding into an error. Gutting the drain breaks the
/// value assert below, since the pose bypasses the drain.
#[test]
fn joint_pending_shed_drain_covers_every_side_counter() {
    use super::PendingShedSides;
    use std::sync::atomic::Ordering;
    let (mut harness, _, _) = birth_sealed_witness();
    let mut posed = 0u32;
    {
        let PendingShedSides { ingress_shed } = &harness.capture.pending_shed;
        ingress_shed.store(1, Ordering::Relaxed);
        posed += 1;
    }
    let report = harness.capture.stop();
    assert_eq!(
        report.take_refresh_shed, posed,
        "every posed side unit discloses through the terminal stop"
    );
    let again = harness.capture.stop();
    assert_eq!(
        again.take_refresh_shed, 0,
        "the terminal drain consumes what it carries"
    );
}

/// A final-quantum birth revalidation refused at admission (spent
/// pass budget, empty queue so no cadence sweep can rescue it)
/// discloses through the production stop report: the terminal drain
/// runs before invalidation. The review's reachable shape, end to
/// end through `stop()`.
#[test]
fn joint_stop_report_carries_refused_final_revalidation() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    // Spend the pass budget, then drain: the queue is empty with the
    // budget at 64 behind it, as after earlier interests drain.
    harness.capture.begin_refresh_interest_pass();
    for cookie in 100..100 + REFRESH_POST_SNAPSHOT_HEADROOM as u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    let drained = harness.capture.take_refresh_interests();
    assert_eq!(
        drained.len(),
        REFRESH_POST_SNAPSHOT_HEADROOM,
        "earlier interests drain first"
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the queue is empty behind the spent budget"
    );
    // The final-quantum revalidation races live truth; admission
    // refuses its fresh key against the spent budget.
    harness.io.receipt_epochs = Some(CompleteEpochs {
        local: 1,
        global: 5,
        fault: 0,
        sticky: 0,
        record_flags: 0,
    });
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a raced take refuses");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the refused key never queues"
    );
    let report = harness.capture.stop();
    assert_eq!(
        report.take_refresh_shed, 1,
        "the terminal stop discloses the refused revalidation"
    );
}

/// Pending shed disclosure wakes the cadence predicate even with an
/// empty queue, so a mid-run refusal earns a sweep report instead of
/// waiting for stop; the terminal stop drain stays the backstop.
#[test]
fn joint_pending_shed_wakes_cadence_predicate() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    let (mut harness, _, _) = birth_sealed_witness();
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "an idle capture rests"
    );
    harness.capture.begin_refresh_interest_pass();
    for cookie in 0..REFRESH_POST_SNAPSHOT_HEADROOM as u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    let _ = harness.capture.take_refresh_interests();
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 9_999,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the queue is empty behind the refusal"
    );
    assert!(
        harness.capture.has_queued_take_refresh(),
        "pending shed is cadence work"
    );
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.take_refresh_shed, 1,
        "the shed-only sweep carries the refusal"
    );
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "the predicate rests once disclosure lands"
    );
}

/// Defensive twin: a sweep that meets a stopped capture with a held
/// interest still counts the drop. Unreachable through public flow
/// (stop clears the hold first); the pose proves the branch.
#[test]
fn joint_take_refresh_stopped_sweep_counts_posed_hold() {
    let (mut harness, witness, _) = raced_refresh_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 1;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(
        harness.capture.take_refresh_held.is_some(),
        "one interest picked and held"
    );
    harness.capture.stopped = true;
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.take_refresh_stale, 1,
        "the defensive branch counts its stale drop"
    );
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "the hold is gone"
    );
}

/// Predicate twin for the two requeue shed sites (tick drain and
/// cadence release): a full queue and a contended lock both refuse.
/// The call sites themselves are unreachable single-threaded (the
/// drain empties the queue and nothing refills it before the
/// requeue; cadence holds at most one interest outside a 1024-slot
/// queue), so this pins the predicate the increments hang on.
#[test]
fn joint_take_refresh_requeue_refuses_full_or_contended_queue() {
    let (harness, _, _) = birth_sealed_witness();
    let interest = RefreshInterest {
        image: ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        attachment_slot: 1,
        pid: 100,
    };
    {
        let mut queue = harness.capture.refresh_interests.lock().unwrap();
        for cookie in 0..crate::discovery::instances::MAX_PENDING as u64 {
            queue.queued.insert((cookie, 0, 0), interest);
        }
    }
    assert!(
        !harness
            .capture
            .requeue_refresh_interest((999_999, 0, 0), interest),
        "a full queue refuses the requeue"
    );
    {
        let _held = harness.capture.refresh_interests.lock().unwrap();
        assert!(
            !harness
                .capture
                .requeue_refresh_interest((999_998, 0, 0), interest),
            "a contended queue refuses the requeue"
        );
    }
}

/// A stale refresh interest drops silently: an attachment slot
/// that no longer resolves never reaches the scan.
#[test]
fn joint_partition_refresh_drops_stale_slot() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        99,
        receipt.pin.pid(),
    );
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 1);
    let scans_before = harness.io.attempts.len();
    let mut raw = harness.collect();
    harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick drains");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the drain consumes the interest"
    );
    assert_eq!(
        harness.io.attempts.len(),
        scans_before,
        "a stale slot never scans"
    );
}

/// A stale refresh interest sheds counted: the drain consumes it
/// and carries one unit to the batch's shed count for the stage gap.
#[test]
fn joint_partition_refresh_stale_slot_sheds_counted() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        99,
        receipt.pin.pid(),
    );
    let mut raw = harness.collect();
    let report = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick drains");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the drain consumes the interest"
    );
    assert_eq!(
        report.take_refresh_stale, 1,
        "the stale interest sheds one counted unit"
    );
}

/// Carried take-drain shed breaks tick quiet: shed is evidence, so a
/// shed-only report still stages instead of skipping as quiet.
#[test]
fn joint_take_refresh_shed_breaks_tick_quiet() {
    let report = TickReport {
        take_refresh_shed: 1,
        ..Default::default()
    };
    assert!(!report.is_quiet(), "carried shed is evidence, never quiet");
    assert!(
        TickReport::default().is_quiet(),
        "control: an empty report stays quiet"
    );
}

/// Carried stale interests break tick quiet too: the note must still
/// disclose, so a stale-only report stages instead of skipping.
#[test]
fn joint_take_refresh_stale_breaks_tick_quiet() {
    let report = TickReport {
        take_refresh_stale: 1,
        ..Default::default()
    };
    assert!(
        !report.is_quiet(),
        "carried stale interests are evidence, never quiet"
    );
    assert!(
        TickReport::default().is_quiet(),
        "control: an empty report stays quiet"
    );
}

/// A refresh scan offers no birth: with the retry armed (as after
/// a reseed re-arm), the refresh continuation carries no birth
/// cut, and the next real sighting still births.
#[test]
fn joint_partition_refresh_offers_no_birth() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.global = 1;
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .is_err(),
        "live ahead of the scan races the take"
    );
    harness.capture.rearm_image_for_reseed(ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    });
    let mut raw = harness.collect();
    let mut report = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick still refreshes");
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    let receipts = report.take_current();
    assert!(
        !receipts.is_empty(),
        "the refresh scan publishes its receipt"
    );
    for receipt in receipts {
        assert!(
            receipt.into_birth_candidate().is_err(),
            "a refresh scan offers no birth"
        );
    }
    harness.io.global = 2;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (mut report, _) = harness.route(&mut raw);
    let candidate = report
        .take_current()
        .pop()
        .expect("a current receipt for the sighting")
        .into_birth_candidate();
    assert!(
        candidate.is_ok(),
        "the offer survived the refresh for its real sighting"
    );
}

/// A cadence step re-observes a take-raced key without a tick:
/// the seal stalled in Audited queues the interest, the step
/// scans it, the router follows current truth, and the retried
/// take validates. The step counts its scans beside the
/// seal-bootstrap arms.
#[test]
fn joint_take_refresh_sweep_recovers_raced_take() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    // Global churn with no new call: the router never re-observes,
    // so live truth runs ahead of the frozen scan.
    harness.io.global = 1;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead of the scan races the take");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert_eq!(harness.capture.take_refresh_scans(), 0);
    let scans_before = harness.io.attempts.len();
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(
        harness.io.attempts.len() > scans_before,
        "the sweep re-observes the key without a tick"
    );
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    assert_eq!(
        harness.capture.take_refresh_scans(),
        1,
        "the sweep counts its scans"
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the sweep drains the interest"
    );
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the retried take validates against current truth");
    assert_eq!(harness.capture.take_drift_tolerated(), 1);
}

/// A stale cadence-step interest drops silently (charged): an
/// attachment slot that no longer resolves never reaches the
/// scan, and the step still consumes the interest.
#[test]
fn joint_take_refresh_sweep_drops_stale_slot() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        99,
        receipt.pin.pid(),
    );
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 1);
    let scans_before = harness.io.attempts.len();
    let mut budget = 10;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 9, "the rejected lookup still spends its credit");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the step consumes the interest"
    );
    assert_eq!(
        harness.io.attempts.len(),
        scans_before,
        "a stale slot never scans"
    );
    assert_eq!(harness.capture.take_refresh_scans(), 0);
    assert!(
        report.observations.is_empty(),
        "no scan means no observation"
    );
}

/// A cadence step preserves its unscanned interest for the next
/// pass: with the cap at one and two queued keys, exactly one
/// scans and the other stays queued instead of dropping.
#[test]
fn joint_take_refresh_sweep_preserves_unscanned_for_next_pass() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let sibling = harness
        .io
        .endpoints
        .as_ref()
        .expect("scripted endpoints")
        .iter()
        .find(|(_, endpoint)| endpoint.file_slot == 1)
        .map(|(slot, _)| *slot);
    let sibling_slot = match sibling {
        Some(slot) => slot,
        None => {
            // Plan numbering owns the low slots (the receipt's own
            // endpoint among them): take a free slot instead of a
            // hardcoded one that could overwrite it.
            let endpoints = harness.io.endpoints.as_ref().expect("scripted endpoints");
            let mut slot = endpoints
                .keys()
                .max()
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            if slot == receipt.attachment_slot {
                slot = slot.saturating_add(1);
            }
            let endpoint = crate::semantic_capture::Endpoint {
                object: crate::discovery::identity::PinnedObjectId(1),
                file_slot: 1,
                offset: 0x1200,
            };
            harness
                .io
                .endpoints
                .as_mut()
                .expect("scripted endpoints")
                .insert(slot, endpoint);
            slot
        }
    };
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    harness
        .capture
        .request_partition_refresh(receipt.image, 1, sibling_slot, receipt.pin.pid());
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 2);
    harness.capture.limits.scans = 1;
    let scans_before = harness.io.attempts.len();
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(budget < 64, "the step spends its credits");
    assert_eq!(
        harness.io.attempts.len(),
        scans_before + 1,
        "the step stops at the shared scan cap"
    );
    assert_eq!(report.scans, 1);
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "the unscanned interest stays for the next pass"
    );
    // The next eligible step scans the queued key.
    budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 1, "the next pass resumes the queue");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the resume drains the queue"
    );
}

/// A cadence step with no queued interests scans nothing,
/// spends nothing and counts nothing: stalled seals that never
/// raced a take keep their behavior exactly.
#[test]
fn joint_take_refresh_sweep_no_interests_no_scan() {
    let (mut harness, _, _) = birth_sealed_witness();
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 0);
    let scans_before = harness.io.attempts.len();
    let mut budget = 10;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 10, "an idle step spends nothing");
    assert_eq!(
        harness.io.attempts.len(),
        scans_before,
        "no interests means no scan"
    );
    assert_eq!(harness.capture.take_refresh_scans(), 0);
    assert!(
        report.observations.is_empty() && report.scans == 0,
        "an idle step reports nothing"
    );
}

/// A cadence step spends one credit per pass: with two queued
/// keys and one credit, exactly one scans and the other stays
/// for the next credited pass.
#[test]
fn joint_take_refresh_sweep_budgeted_single_step_per_pass() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let sibling = harness
        .io
        .endpoints
        .as_ref()
        .expect("scripted endpoints")
        .iter()
        .find(|(_, endpoint)| endpoint.file_slot == 1)
        .map(|(slot, _)| *slot);
    let sibling_slot = match sibling {
        Some(slot) => slot,
        None => {
            // Plan numbering owns the low slots (the receipt's own
            // endpoint among them): take a free slot instead of a
            // hardcoded one that could overwrite it.
            let endpoints = harness.io.endpoints.as_ref().expect("scripted endpoints");
            let mut slot = endpoints
                .keys()
                .max()
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            if slot == receipt.attachment_slot {
                slot = slot.saturating_add(1);
            }
            let endpoint = crate::semantic_capture::Endpoint {
                object: crate::discovery::identity::PinnedObjectId(1),
                file_slot: 1,
                offset: 0x1200,
            };
            harness
                .io
                .endpoints
                .as_mut()
                .expect("scripted endpoints")
                .insert(slot, endpoint);
            slot
        }
    };
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    harness
        .capture
        .request_partition_refresh(receipt.image, 1, sibling_slot, receipt.pin.pid());
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 2);
    let scans_before = harness.io.attempts.len();
    // One credit buys one leaf: the pick and its storage read. The
    // cursor holds the picked key; the other stays queued.
    let mut budget = 1;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 0, "the step spends its one credit");
    assert_eq!(report.scans, 0, "one credit cannot buy a scan");
    assert_eq!(harness.io.attempts.len(), scans_before);
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "the second key stays queued while the cursor holds the first"
    );
    assert!(harness.capture.has_queued_take_refresh());
    // An exhausted credit resumes nothing.
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 0, "an exhausted credit scans nothing");
    assert_eq!(harness.io.attempts.len(), scans_before);
    // A credited pass resumes the held key and finishes only it.
    budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 1, "the resumed key scans once");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "at most one interest starts per pass"
    );
    budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 1, "the next pass takes the other key");
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "the resume drains the queue"
    );
}

/// An exhausted credit preserves every interest with zero new
/// I/O: the step returns before the storage read, audit,
/// endpoint lookup and scan.
#[test]
fn joint_take_refresh_sweep_exhausted_budget_preserves_without_io() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 1);
    let scans_before = harness.io.attempts.len();
    harness.io.spy = NativeSpy::default();
    let mut budget = 0;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 0, "an exhausted step spends nothing more");
    assert_eq!(report.scans, 0, "an exhausted credit scans nothing");
    assert_eq!(
        harness.io.spy.leaves(),
        0,
        "an exhausted credit reads no storage, health, attachment or custody"
    );
    assert_eq!(
        harness.io.attempts.len(),
        scans_before,
        "an exhausted credit does zero new I/O"
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "an exhausted credit preserves the interest"
    );
    assert_eq!(harness.capture.take_refresh_scans(), 0);
}

/// A past service deadline preserves every interest with zero
/// new I/O, exactly as an exhausted credit does.
#[test]
fn joint_take_refresh_sweep_past_deadline_preserves_without_io() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 1);
    let scans_before = harness.io.attempts.len();
    harness.io.spy = NativeSpy::default();
    let mut budget = 10;
    let deadline = harness.io.now();
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 10, "a past deadline spends nothing");
    assert_eq!(report.scans, 0, "a past deadline scans nothing");
    assert_eq!(
        harness.io.spy.leaves(),
        0,
        "a past deadline reads no storage, health, attachment or custody"
    );
    assert_eq!(
        harness.io.attempts.len(),
        scans_before,
        "a past deadline does zero new I/O"
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "a past deadline preserves the interest"
    );
}

/// A cadence scan clamps its window to the service deadline:
/// the attempt never runs past the machine's remaining budget
/// window.
#[test]
fn joint_take_refresh_sweep_clamps_scan_to_service_deadline() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_millis(1);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 1, "the clamped step still attempts its key");
    let (_, attempt_deadline) = harness
        .io
        .attempts
        .last()
        .copied()
        .expect("one scan attempt");
    assert!(
        attempt_deadline <= deadline,
        "the attempt window clamps to the service deadline"
    );
}

/// Race the sealed birth's take against global churn, so its key is
/// queued for a cadence refresh that has real work to do (the frozen
/// router missed a continuation).
fn raced_refresh_witness() -> (
    JointBirthHarness,
    RetainedBirthWitness,
    crate::semantics_objects::journal::tests::NativeBirthRows,
) {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.global = 1;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead of the scan races the take");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness.capture.has_queued_take_refresh(),
        "precondition: the raced take queued its key"
    );
    // Count only the cadence's own leaves from here.
    harness.io.spy = NativeSpy::default();
    harness.io.attempts.clear();
    (harness, witness, rows)
}

/// Native leaves the scripted I/O performed so far, scans included.
fn cadence_leaves(io: &ScriptIo) -> usize {
    io.spy.leaves() + io.attempts.len()
}

/// Fill the capture with more than one stride of table entries the
/// cadence must not walk under one credit: pending records awaiting a
/// join and non-current bindings of other tasks.
fn seed_tables_past_stride(harness: &mut JointBirthHarness, entries: u64) {
    for index in 0..entries {
        harness.io.call(1_000 + index, 0);
        let record = harness.io.records.pop_back().expect("scripted call");
        harness.capture.awaiting.insert(
            u64::MAX / 2 + index,
            Awaiting {
                record,
                endpoint: None,
                collected_origin: None,
            },
        );
        harness.capture.bindings.insert(
            1_000 + index,
            TaskBinding {
                domain: harness.capture.router.domain(),
                image: ImageIdentity {
                    task_cookie: 1_000 + index,
                    exec_id: 0,
                },
                pin: Arc::new(PidPin::open(std::process::id()).unwrap()),
                current: false,
            },
        );
    }
}

/// Every native leaf of a cadence refresh is paid for before it runs:
/// one credit per pass never buys more than one storage read, health
/// read, readback or side stride, custody check or scan, yet the
/// cursor still converges, re-observes the key and lets the retried
/// take validate. The pin comes from the key's canonical binding, so
/// production's empty target slice is posed and never consulted.
#[test]
fn joint_take_refresh_cadence_pays_each_native_leaf_first() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    harness.io.targets_absent = true;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut observations = Vec::new();
    let mut passes = 0;
    while harness.capture.has_queued_take_refresh() {
        passes += 1;
        assert!(passes <= 64, "the cursor converges one credit at a time");
        let before = cadence_leaves(&harness.io);
        let mut budget = 1;
        let report =
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
        let spent = 1 - budget;
        let leaves = cadence_leaves(&harness.io) - before;
        assert!(
            leaves <= spent,
            "pass {passes}: {leaves} native leaves on {spent} credit"
        );
        observations.extend(report.observations);
    }
    assert!(
        harness.io.spy.readback_max_stride.get() <= 64
            && harness.io.spy.side_max_stride.get() <= 64,
        "no stride reads more than one credit's entries"
    );
    assert_eq!(observations, vec![ObserveOutcome::Continued]);
    assert_eq!(harness.capture.take_refresh_scans(), 1);
    assert_eq!(
        harness.io.spy.target.get(),
        0,
        "the cadence never resolves its pin through the tick's targets"
    );
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the retried take validates against current truth");
}

/// A healthy cadence refresh does no whole-table work under one
/// credit: with more than a stride of pending records and bindings,
/// no pass walks more entries than its credits pay for, and the
/// already-bound key refreshes without the pin's binding walk.
#[test]
fn joint_take_refresh_cadence_walks_no_table_past_its_credit() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    seed_tables_past_stride(&mut harness, 100);
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut observations = Vec::new();
    let mut passes = 0;
    while harness.capture.has_queued_take_refresh() {
        passes += 1;
        assert!(passes <= 64, "the cursor converges");
        let before = harness.capture.walk_units_for_test;
        let mut budget = 1;
        let report =
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
        let spent = 1 - budget;
        let walked = harness.capture.walk_units_for_test - before;
        assert!(
            walked <= 64 * spent,
            "pass {passes}: walked {walked} entries on {spent} credit"
        );
        observations.extend(report.observations);
    }
    assert_eq!(observations, vec![ObserveOutcome::Continued]);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the retried take validates against current truth");
}

/// A cadence health read that sees the fault era move does no table
/// work and applies nothing: with a populated pending queue it emits
/// no invalidation or resolution, withholds all evidence, keeps the
/// key, and leaves the move to the next tick's audit.
#[test]
fn joint_take_refresh_cadence_defers_moved_fault_to_the_tick() {
    let (mut harness, _, _) = raced_refresh_witness();
    seed_tables_past_stride(&mut harness, 100);
    harness.io.health.push_back(Ok(Health {
        fault: 1,
        sticky: 0,
    }));
    let walked = harness.capture.walk_units_for_test;
    let scans = harness.io.attempts.len();
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(
        report.outcomes.is_empty(),
        "a moved era is not applied by the cadence"
    );
    assert!(report.current.is_empty() && report.observations.is_empty());
    assert_eq!(harness.io.attempts.len(), scans, "no scan after a move");
    assert_eq!(
        harness.capture.walk_units_for_test, walked,
        "no table walk under the cadence credit"
    );
    assert!(
        harness.capture.has_queued_take_refresh(),
        "the key waits for a later step"
    );
}

/// A failed cadence health read does no table work either: no
/// coverage failure is applied from the cadence, nothing is emitted,
/// and the key waits.
#[test]
fn joint_take_refresh_cadence_defers_failed_health_to_the_tick() {
    let (mut harness, _, _) = raced_refresh_witness();
    seed_tables_past_stride(&mut harness, 100);
    harness.io.health.push_back(Err(scripted_health_error()));
    let walked = harness.capture.walk_units_for_test;
    let raises = harness.io.raises;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(report.outcomes.is_empty(), "no coverage failure from here");
    assert_eq!(harness.io.raises, raises, "no fault raise from here");
    assert_eq!(harness.capture.walk_units_for_test, walked);
    assert!(harness.capture.has_queued_take_refresh());
}

/// A scan that runs past the service window starts no post-scan
/// audit: the health read is not started after the window closed, the
/// result yields no positive evidence, and the key is kept for a later
/// step that recovers it.
#[test]
fn joint_take_refresh_cadence_starts_no_audit_after_the_window() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    harness.io.scan_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.io.attempts.len(), 1, "the window opened one scan");
    assert_eq!(
        harness.io.spy.health.get(),
        1,
        "only the pre-scan health read ran; none started after the window"
    );
    assert!(report.current.is_empty() && report.observations.is_empty());
    assert!(report.scan_refusals.contains(&ImageQueryRefusal::Deadline));
    assert!(
        harness.capture.has_queued_take_refresh(),
        "a service yield keeps the key"
    );
    harness.io.scan_advance = Duration::ZERO;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut observations = Vec::new();
    for _ in 0..8 {
        if !harness.capture.has_queued_take_refresh() {
            break;
        }
        let mut budget = 64;
        observations.extend(
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline)
                .observations,
        );
    }
    assert_eq!(observations, vec![ObserveOutcome::Continued]);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the later step recovers the take");
}

/// The storage reads bracket the scan they gate: each is paid and
/// window-checked like any leaf, and a pre-scan sample that overruns
/// the service window dispatches no scan and commits nothing.
#[test]
fn joint_take_refresh_cadence_yields_after_a_slow_storage_read() {
    let (mut harness, _, _) = raced_refresh_witness();
    harness.io.storage_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.io.spy.custody.get(), 1, "custody precedes it");
    assert_eq!(harness.io.spy.storage.get(), 1);
    assert!(harness.io.attempts.is_empty(), "no scan after it");
    assert!(report.observations.is_empty(), "nothing commits after it");
    assert!(harness.capture.has_queued_take_refresh(), "the key waits");
}

/// A health read that overruns the window starts no custody check or
/// scan, and keeps the key.
#[test]
fn joint_take_refresh_cadence_yields_after_a_slow_health_read() {
    let (mut harness, _, _) = raced_refresh_witness();
    harness.io.health_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.io.spy.health.get(), 1);
    assert_eq!(harness.io.spy.custody.get(), 0, "no custody check after it");
    assert!(harness.io.attempts.is_empty(), "no scan after it");
    assert!(harness.capture.has_queued_take_refresh(), "the key waits");
}

/// A custody check that overruns the window dispatches no scan, and
/// keeps the key.
#[test]
fn joint_take_refresh_cadence_yields_after_a_slow_custody_check() {
    let (mut harness, _, _) = raced_refresh_witness();
    harness.io.custody_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        harness.io.spy.custody.get(),
        1,
        "custody runs through the seam"
    );
    assert!(harness.io.attempts.is_empty(), "no scan after it");
    assert!(harness.capture.has_queued_take_refresh(), "the key waits");
}

/// The cadence refreshes only the key's canonical binding: an interest
/// naming a moved exec generation of the bound task never scans and
/// is consumed.
#[test]
fn joint_take_refresh_cadence_refuses_a_mismatched_binding() {
    let (mut harness, witness, _) = birth_sealed_witness();
    harness.io.targets_absent = true;
    let receipt = &witness.candidate.receipt;
    let moved = ImageIdentity {
        task_cookie: receipt.image.task_cookie,
        exec_id: receipt.image.exec_id + 1,
    };
    harness.io.spy = NativeSpy::default();
    harness.io.attempts.clear();
    harness.capture.request_partition_refresh(
        moved,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(
        harness.io.attempts.is_empty(),
        "a moved generation never scans"
    );
    assert_eq!(harness.io.spy.storage.get(), 0, "nor reads anything");
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "the stale interest is consumed"
    );
    assert_eq!(
        harness.capture.take_refresh_counts().dropped,
        1,
        "the consumed interest is a counted gap"
    );
    assert_eq!(
        report.take_refresh_stale, 1,
        "the stale pick joins the typed stale total"
    );
}

/// A binding that moves mid-cadence drops its interest at the custody
/// gate: custody never runs, nothing scans, and the loss joins the
/// typed shed total.
#[test]
fn joint_take_refresh_cadence_counts_custody_stage_binding_move_as_shed() {
    let (mut harness, _, _) = raced_refresh_witness();
    let deadline = harness.io.now() + Duration::from_secs(10);
    // Pick, health and the first readback stride: safely short of the
    // custody gate with the interest still held.
    let mut budget = 3;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.take_refresh_shed, 0, "nothing refused yet");
    assert_eq!(report.take_refresh_stale, 0, "nothing dropped yet");
    assert_eq!(harness.io.spy.custody.get(), 0, "custody not yet run");
    assert!(harness.io.attempts.is_empty(), "no scan yet");
    assert!(
        harness.capture.has_queued_take_refresh(),
        "interest still held"
    );
    harness.io.endpoints = Some(std::collections::BTreeMap::new());
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        harness.io.spy.custody.get(),
        0,
        "custody never runs for a moved binding"
    );
    assert!(
        harness.io.attempts.is_empty(),
        "the moved binding never scans"
    );
    assert_eq!(harness.capture.take_refresh_counts().dropped, 1);
    assert_eq!(
        report.take_refresh_stale, 1,
        "the moved binding joins the typed stale total"
    );
}

/// Lost custody drops its interest at the custody gate even though
/// the binding still resolves: the dead pin fails custody, and the
/// loss joins the typed shed total.
#[test]
fn joint_take_refresh_cadence_counts_lost_custody_as_shed() {
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let cookie = receipt.image.task_cookie;
    // Drain any setup-queued interests first so the custody run and
    // the drop below belong to this test's interest alone.
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "precondition: setup interests drained"
    );
    let mut child = ChildGuard(
        std::process::Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let child_pid = child.0.id();
    let dead = std::sync::Arc::new(crate::process::PidPin::open(child_pid).unwrap());
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(!dead.still_the_same(), "precondition: the pin is dead");
    harness.capture.bindings.get_mut(&cookie).unwrap().pin = dead;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        child_pid,
    );
    harness.io.spy = NativeSpy::default();
    harness.io.attempts.clear();
    let dropped_before = harness.capture.take_refresh_counts().dropped;
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        harness.io.spy.custody.get(),
        1,
        "custody ran and refused the dead pin"
    );
    assert!(
        harness.io.attempts.is_empty(),
        "nothing scans without custody"
    );
    assert_eq!(
        harness.capture.take_refresh_counts().dropped,
        dropped_before + 1
    );
    assert_eq!(
        report.take_refresh_stale, 1,
        "the custody loss joins the typed stale total"
    );
}

/// A binding that moves after custody drops its interest at the scan
/// gate: the scan never runs, and the loss joins the typed shed total.
#[test]
fn joint_take_refresh_cadence_counts_scan_stage_binding_move_as_shed() {
    let (mut harness, _, _) = raced_refresh_witness();
    let deadline = harness.io.now() + Duration::from_secs(10);
    // Pick through the pre-scan storage sample: held at the scan
    // gate with custody done and no scan yet.
    let mut budget = 9;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.take_refresh_shed, 0, "nothing refused yet");
    assert_eq!(report.take_refresh_stale, 0, "nothing dropped yet");
    assert_eq!(
        harness.io.spy.custody.get(),
        1,
        "custody ran, so the hold sits at the scan gate"
    );
    assert!(harness.io.attempts.is_empty(), "no scan yet");
    assert!(
        harness.capture.has_queued_take_refresh(),
        "interest still held"
    );
    harness.io.endpoints = Some(std::collections::BTreeMap::new());
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        harness.io.spy.custody.get(),
        1,
        "no second custody run past the drop"
    );
    assert!(
        harness.io.attempts.is_empty(),
        "the moved binding never scans"
    );
    assert_eq!(harness.capture.take_refresh_counts().dropped, 1);
    assert_eq!(
        report.take_refresh_stale, 1,
        "the moved binding joins the typed stale total"
    );
}

/// Drive the cadence with `budget` credits per pass until the
/// refresh work drains, collecting observations.
fn drain_cadence(harness: &mut JointBirthHarness, budget: usize) -> Vec<ObserveOutcome> {
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut observations = Vec::new();
    for _ in 0..64 {
        if !harness.capture.has_queued_take_refresh() {
            return observations;
        }
        let mut credits = budget;
        observations.extend(
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut credits, deadline)
                .observations,
        );
    }
    panic!("the cadence did not converge");
}

/// A strided attachment proof resumes only under the link-registry
/// revision it started under: a moved registry restarts the readback
/// (counted) instead of finishing a mixed walk.
#[test]
fn joint_take_refresh_cadence_restarts_proof_on_moved_attachment() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    let deadline = harness.io.now() + Duration::from_secs(10);
    // Pick, health and the first readback stride.
    let mut budget = 3;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.io.spy.readback_strides.get(), 1);
    harness.io.attachment_revision += 1;
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued]
    );
    assert_eq!(
        harness.io.spy.readback_strides.get(),
        3,
        "the readback restarted from its first stride"
    );
    assert_eq!(harness.capture.take_refresh_counts().restarts, 1);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the re-proven refresh recovers the take");
}

/// A scan carried across a service yield commits only against the
/// router it was taken against: a foreign router change in between
/// withholds it (counted) and the key re-scans.
#[test]
fn joint_take_refresh_cadence_withholds_scan_after_foreign_router_change() {
    let (mut harness, _, _) = raced_refresh_witness();
    let deadline = harness.io.now() + Duration::from_secs(10);
    // Pick, health, two readback strides, three side strides, custody,
    // the pre-scan storage sample and the scan: the post-scan audit
    // waits for the next pass.
    let mut budget = 10;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 1);
    assert!(report.observations.is_empty());
    assert_eq!(harness.io.attempts.len(), 1);
    // Any other entry's mutable use of the router.
    harness.capture.router.note_storage_null(None);
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued],
        "only the re-scan is observed"
    );
    assert_eq!(harness.io.attempts.len(), 2, "the stale scan re-ran");
    assert_eq!(harness.capture.take_refresh_counts().restarts, 1);
}

/// An unproven attachment readback still re-observes the key for the
/// router but withholds the receipt, as the tick does.
#[test]
fn joint_take_refresh_cadence_withholds_receipt_on_failed_readback() {
    let (mut harness, _, _) = raced_refresh_witness();
    harness.io.attachment_refusal = Some(CurrentReceiptRefusal::Attachment);
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    assert!(
        report.current.is_empty(),
        "no receipt without the attachment"
    );
    assert_eq!(
        harness.io.spy.target_checks.get(),
        0,
        "no identity check for an unproven attachment"
    );
}

/// A storage_null move that lands between the pick and a resumed
/// scan still splits the load: the Q1(b) sample is tied to the scan
/// that supplies the epochs, never to an earlier pass.
#[test]
fn joint_take_refresh_cadence_splits_on_a_storage_move_after_the_pick() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let old_ids = receipt.ids.clone();
    let (domain, image, file) = (receipt.domain, receipt.image, receipt.endpoint.file_slot);
    harness.io.storage_null = Some(5);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    harness.io.global = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead of the scan races the take");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    let deadline = harness.io.now() + Duration::from_secs(10);
    // The pick alone: the interest is held, nothing scanned yet.
    let attempts = harness.io.attempts.len();
    let mut budget = 1;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 0, "the pick spent the credit");
    assert_eq!(harness.io.attempts.len(), attempts, "no cadence scan yet");
    assert!(harness.capture.has_queued_take_refresh(), "the key is held");
    // The native miss arm counts storage_null, then globalizes.
    harness.io.storage_null = Some(6);
    harness.io.global = 3;
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::New],
        "the resumed refresh mints past the storage move"
    );
    let new_ids = harness
        .capture
        .router
        .current_instances(domain, image, file);
    assert_ne!(old_ids, new_ids, "the mint moves to a different ID");
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("the old witness is stale after the mint");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::WitnessStale
    );
}

/// A storage_null miss that lands after the scan but before the
/// post-scan sample cannot be attributed to the scan's epochs: the
/// bracket withholds that proof (counted), and the re-scan mints from
/// post-move truth, so no later scan continues an instance minted
/// from the pre-move proof.
#[test]
fn joint_take_refresh_cadence_withholds_a_scan_bracketing_a_storage_move() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let (domain, image, file) = (receipt.domain, receipt.image, receipt.endpoint.file_slot);
    harness.io.storage_null = Some(5);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    harness.io.global = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead of the scan races the take");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    // The cadence scan seals global 2; the miss then counts storage
    // and globalizes before the post-scan sample.
    harness.io.after_scan = Some((Some(6), 3));
    let restarts = harness.capture.take_refresh_counts().restarts;
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::New],
        "only the post-move re-scan is observed"
    );
    assert_eq!(
        harness.capture.take_refresh_counts().restarts,
        restarts + 1,
        "the bracketed proof is a counted withhold"
    );
    // A later refresh at the post-move epochs matches the minted entry
    // itself: nothing continued across the move.
    harness.capture.request_partition_refresh(
        image,
        file,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued]
    );
    assert_eq!(
        harness
            .capture
            .router
            .partition_back_taint(domain, image, file),
        Some((false, false)),
        "no global-only continuation from a pre-move proof"
    );
}

/// An unreadable pre-scan sample never hides a counter move the
/// post-scan sample proves: the readable sample gates the
/// observation, so it fails closed and mints.
#[test]
fn joint_take_refresh_cadence_mints_on_a_move_after_an_unreadable_pre_sample() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.storage_null = Some(5);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    harness.io.global = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead of the scan races the take");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    // The pre-scan read fails; the counter reads 6 after the scan.
    harness.io.storage_null = None;
    harness.io.after_scan = Some((Some(6), 2));
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::New],
        "the proven move since the last observation mints"
    );
}

/// A refresh interest the tick drains but never reaches (its scan
/// quota went to pending work) stays queued for a later tick, which
/// re-observes it.
#[test]
fn joint_take_refresh_survives_a_saturated_tick() {
    let (mut harness, witness, _) = raced_refresh_witness();
    let receipt = &witness.candidate.receipt;
    let key = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    let scans = harness.capture.limits.scans;
    harness.capture.limits.scans = 0;
    let report = harness.capture.tick_with(&mut harness.io).unwrap();
    assert_eq!(report.scans, 0, "the saturated tick scans nothing");
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(key.0, key.1, key.2),
        "the unreached interest is kept"
    );
    harness.capture.limits.scans = scans;
    let report = harness.capture.tick_with(&mut harness.io).unwrap();
    assert_eq!(report.scans, 1, "the next tick re-observes the key");
    assert!(
        !harness
            .capture
            .has_refresh_interest_for_test(key.0, key.1, key.2),
        "the attempt consumes the interest"
    );
    assert_eq!(harness.capture.take_refresh_counts().dropped, 0);
}

/// Scan ranges padded past one stride, the call's executable range
/// last, so each routing decision compares them all.
fn padded_ranges(padding: u64) -> Vec<MapRange> {
    let mut ranges: Vec<MapRange> = (0..padding)
        .map(|index| {
            let start = 0x1000_0000 + index * 0x2000;
            MapRange::new(start, start + 0x1000, 0x10_0000 + index * 0x1000, false)
        })
        .collect();
    ranges.push(MapRange::new(0x7000_0000, 0x7000_6000, 0, true));
    ranges
}

/// Route `rows` genuine pending calls for the harness key, stamped at
/// the scripted epochs (newer than any observation, so they wait).
fn seed_pending_joins(harness: &mut JointBirthHarness, rows: u64) {
    let (_, endpoint) = harness.fixture.endpoint_for("C_CreateObject");
    let stamp = InstanceStamp {
        flags: instance::STAMP_VALID,
        file_slot_plus1: endpoint.file_slot as u16 + 1,
        epoch: harness.io.local,
        global: harness.io.global,
        fault: 0,
    };
    let domain = harness.capture.router.domain();
    let image = harness.io.current_image;
    for token in 0..rows {
        let route = harness.capture.router.route(CallFacts {
            token: 0x5000_0000 + token,
            domain,
            image,
            entry: stamp,
            ret: stamp,
            ip: EntryIp::new(0x7000_0000 + endpoint.offset),
            attached_offset: Some(endpoint.offset),
        });
        assert_eq!(route, Route::Pending, "the call waits for a scan");
    }
}

/// The cadence observation pays for its joins' range and partition
/// work, not only for the rows: with genuine pending calls whose range
/// sits behind more than a stride of others, no pass compares more
/// than its credits buy, an underpaid accept yields with its stage
/// kept, and a later pass with enough credit resolves every call.
#[test]
fn joint_take_refresh_cadence_pays_the_join_range_work_first() {
    let (mut harness, _, _) = raced_refresh_witness();
    harness.io.scan_ranges = Some(padded_ranges(69));
    harness.io.global = 2;
    seed_pending_joins(&mut harness, 64);
    assert_eq!(harness.capture.router.pending_len(), 64);
    let joined = harness.capture.router.counters().joined;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut observations = Vec::new();
    for pass in 0..8 {
        let before = harness.capture.router.join_units_for_test();
        let mut budget = 64;
        let report =
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
        let spent = 64 - budget;
        let units = harness.capture.router.join_units_for_test() - before;
        assert!(
            units <= 64 * spent,
            "pass {pass}: {units} join units on {spent} credit"
        );
        observations.extend(report.observations);
    }
    assert!(
        observations.is_empty(),
        "a 64-credit pass never buys this join"
    );
    assert_eq!(harness.capture.router.pending_len(), 64, "every call waits");
    assert!(harness.capture.has_queued_take_refresh(), "the key is held");
    assert_eq!(harness.io.attempts.len(), 1, "the held scan is not re-run");
    let before = harness.capture.router.join_units_for_test();
    let mut budget = 1024;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    let spent = 1024 - budget;
    let units = harness.capture.router.join_units_for_test() - before;
    assert!(units <= 64 * spent, "{units} join units on {spent} credit");
    assert_eq!(report.observations, vec![ObserveOutcome::New]);
    assert_eq!(harness.capture.router.pending_len(), 0);
    assert_eq!(
        harness.capture.router.counters().joined - joined,
        64,
        "every pending call joins exactly once"
    );
}

/// A join too large for any cadence pass is left to the tick, which
/// re-observes every queued interest: the cadence commits nothing,
/// compares nothing, counts the deferral and keeps the interest
/// queued, then idles until the tick has run.
#[test]
fn joint_take_refresh_cadence_hands_an_oversized_join_to_the_tick() {
    let (mut harness, witness, _) = raced_refresh_witness();
    let receipt = &witness.candidate.receipt;
    let key = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    harness.io.scan_ranges = Some(padded_ranges(69));
    harness.io.global = 2;
    seed_pending_joins(
        &mut harness,
        crate::discovery::instances::MAX_PENDING as u64,
    );
    let deadline = harness.io.now() + Duration::from_secs(10);
    let before = harness.capture.router.join_units_for_test();
    let mut observations = Vec::new();
    for _ in 0..4 {
        let mut budget = 4096;
        observations.extend(
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline)
                .observations,
        );
    }
    assert!(observations.is_empty(), "the cadence commits nothing");
    assert_eq!(
        harness.capture.router.join_units_for_test(),
        before,
        "nor compares anything"
    );
    assert_eq!(harness.capture.take_refresh_counts().deferred, 1);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(key.0, key.1, key.2),
        "the interest waits for the tick"
    );
    let leaves = cadence_leaves(&harness.io);
    let mut budget = 4096;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(cadence_leaves(&harness.io), leaves, "idle until the tick");
    // A receiving tick whose scan quota is spent keeps the handoff.
    let scans = harness.capture.limits.scans;
    harness.capture.limits.scans = 0;
    harness.capture.tick_with(&mut harness.io).unwrap();
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(key.0, key.1, key.2),
        "a saturated tick never loses the handed-off interest"
    );
    harness.capture.limits.scans = scans;
}

/// A descriptor readback stride starts no lookup after the service
/// window closes, even mid-stride, and the next pass resumes at the
/// first unread entry instead of re-reading the table.
#[test]
fn joint_take_refresh_cadence_starts_no_lookup_after_the_window() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    harness.io.readback_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        harness.io.spy.readback_entries.get(),
        1,
        "no lookup starts after the window"
    );
    assert!(harness.io.attempts.is_empty(), "no scan after it");
    assert!(harness.capture.has_queued_take_refresh(), "the key waits");
    harness.io.readback_advance = Duration::ZERO;
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued]
    );
    assert_eq!(
        harness.io.spy.readback_entries.get(),
        p11scope_ebpf_common::MAX_DESCRIPTORS as usize,
        "the readback resumed at the first unread entry"
    );
    assert_eq!(harness.capture.take_refresh_counts().restarts, 0);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the resumed refresh recovers the take");
}

/// The cadence health read is several native operations (a continuity
/// audit): each one is paid and window-checked on its own, so none
/// starts after the window closes, and the next pass resumes the read.
#[test]
fn joint_take_refresh_cadence_starts_no_health_op_after_the_window() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    harness.io.health_ops = 7;
    harness.io.health_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        harness.io.spy.health.get(),
        1,
        "no health operation starts after the window"
    );
    assert_eq!(harness.io.spy.custody.get(), 0);
    assert!(harness.io.attempts.is_empty());
    harness.io.health_advance = Duration::ZERO;
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued]
    );
    assert_eq!(
        harness.io.spy.health.get(),
        14,
        "the pre- and post-scan reads each ran once, resumed not restarted"
    );
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the resumed refresh recovers the take");
}

/// A refresh request refused at ingress (a full queue or a contended
/// lock) is a counted gap; a renewal of a queued key at capacity is
/// not refused.
#[test]
fn joint_take_refresh_cadence_counts_requests_refused_at_ingress() {
    let (mut harness, witness, _) = raced_refresh_witness();
    let receipt = &witness.candidate.receipt;
    let pid = receipt.pin.pid();
    let capture = &harness.capture;
    let dropped = capture.take_refresh_counts().dropped;
    let max = crate::discovery::instances::MAX_PENDING;
    let request = |cookie: u64| {
        capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            0,
            pid,
        );
    };
    // Re-arm the per-pass creation budget while filling: the cap (not
    // the budget) is what this test pins.
    for (i, cookie) in (0..(max - capture.refresh_interest_count_for_test()) as u64).enumerate() {
        if i % crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM == 0 {
            capture.begin_refresh_interest_pass();
        }
        request(10_000 + cookie);
    }
    assert_eq!(capture.refresh_interest_count_for_test(), max);
    request(10_000);
    assert_eq!(
        capture.take_refresh_counts().dropped,
        dropped,
        "a renewal at capacity is kept"
    );
    request(10_000 + max as u64);
    assert_eq!(
        capture.take_refresh_counts().dropped,
        dropped + 1,
        "a request past the cap is a counted gap"
    );
    {
        let _held = capture.refresh_interests.lock().unwrap();
        request(10_000);
    }
    assert_eq!(
        capture.take_refresh_counts().dropped,
        dropped + 2,
        "a contended request is a counted gap"
    );
    // Both ingress refusals (past-cap and contended) also feed the
    // typed pending side: the terminal stop discloses exactly the two
    // refusals as shed, plus the queued max as stale.
    let report = harness.capture.stop();
    assert_eq!(
        report.take_refresh_shed, 2,
        "ingress refusals disclose typed through stop"
    );
    assert_eq!(
        report.take_refresh_stale, max as u32,
        "queued interests disclose as stale through stop"
    );
}

/// A post-scan health read that moved discards the paid scan: nothing
/// is observed, the deferral is counted, the interest is requeued, and
/// the cadence does no further I/O before the tick's audit.
#[test]
fn joint_take_refresh_cadence_defers_a_moved_post_scan_audit() {
    let (mut harness, _, _) = raced_refresh_witness();
    let steady = harness.io.last_health;
    harness.io.health.push_back(Ok(steady));
    harness.io.health.push_back(Ok(Health {
        fault: steady.fault + 1,
        sticky: 0,
    }));
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.io.attempts.len(), 1, "the scan ran");
    assert_eq!(harness.io.spy.health.get(), 2);
    assert!(report.observations.is_empty() && report.current.is_empty());
    assert!(report.outcomes.is_empty());
    assert_eq!(harness.capture.take_refresh_counts().deferred, 1);
    assert!(harness.capture.has_queued_take_refresh(), "requeued");
    let leaves = cadence_leaves(&harness.io);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(cadence_leaves(&harness.io), leaves, "idle until the tick");
}

/// A deferred cadence resumes only after the tick's audit has applied
/// the health it deferred: before, a pass does no I/O; after, the key
/// re-observes and the take validates.
#[test]
fn joint_take_refresh_cadence_resumes_after_the_tick_audit() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    harness.io.health.push_back(Err(scripted_health_error()));
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.capture.take_refresh_counts().deferred, 1);
    let leaves = cadence_leaves(&harness.io);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        cadence_leaves(&harness.io),
        leaves,
        "blocked before the audit"
    );
    let mut report = TickReport::default();
    assert!(
        harness.capture.audit(&mut harness.io, &mut report),
        "the tick audit applies the steady health"
    );
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued]
    );
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the resumed refresh recovers the take");
}

/// A retained take refuses live ahead of an untainted scan: the
/// advance is too new for any observation, so the take races
/// (and queues its refresh) instead of trusting unscanned truth.
#[test]
fn joint_retained_take_refuses_live_ahead_of_untainted_scan() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    assert_eq!(
        harness
            .capture
            .router
            .partition_back_taint(receipt.domain, receipt.image, file),
        Some((false, false)),
        "the mint observation is untainted"
    );
    assert_eq!(
        harness
            .capture
            .router
            .partition_back_taint(NativeDomainId::mint(), receipt.image, file),
        None,
        "a foreign domain has no standing"
    );
    harness.io.global = 1;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead of an untainted scan races");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "the first advance queues its refresh"
    );
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
}

/// A retained take refuses live with a moved local word even past
/// a tainted scan and an advanced global: a local move means this
/// process remapped, so the take races for the refresh scan to
/// prove it.
#[test]
fn joint_retained_take_refuses_live_with_moved_local() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    harness.io.global = 2;
    harness.io.local = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a moved local word races the take");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
}

/// A retained take refuses live ahead across a recorded absence:
/// the tainted scan plus a proven unmapped window mints on
/// re-observation, so the pre-scan take races and the old witness
/// stays stale after the mint.
#[test]
fn joint_retained_take_refuses_live_ahead_with_recorded_absence() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let old_ids = receipt.ids.clone();
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    let (domain, image) = (receipt.domain, receipt.image);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    assert_eq!(
        harness
            .capture
            .router
            .partition_back_taint(domain, image, file),
        Some((true, false)),
        "the continuation taints the scan"
    );
    harness.capture.router.note_proven_absence(image, file);
    harness.io.global = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead across a recorded absence races");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "the raced take queues its refresh"
    );
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.observations,
        vec![ObserveOutcome::New],
        "the refresh mints past the absence"
    );
    let new_ids = harness
        .capture
        .router
        .current_instances(domain, image, file);
    assert_ne!(old_ids, new_ids, "the mint moves to a different ID");
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("the old witness is stale after the mint");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::WitnessStale
    );
}

/// A retained take refuses live ahead across a proven storage_null
/// move: the counter proves an unattributed hook event between the
/// tainted scan and live, so the take races and the refresh mints.
#[test]
fn joint_retained_take_refuses_live_ahead_with_moved_storage_null() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let old_ids = receipt.ids.clone();
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    let (domain, image) = (receipt.domain, receipt.image);
    harness.io.storage_null = Some(5);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    assert_eq!(
        harness
            .capture
            .router
            .partition_back_taint(domain, image, file),
        Some((true, false)),
        "the continuation taints the scan"
    );
    harness.io.storage_null = Some(6);
    harness.io.global = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead across a storage move races");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "the raced take queues its refresh"
    );
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.observations,
        vec![ObserveOutcome::New],
        "the refresh mints past the storage move"
    );
    let new_ids = harness
        .capture
        .router
        .current_instances(domain, image, file);
    assert_ne!(old_ids, new_ids, "the mint moves to a different ID");
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("the old witness is stale after the mint");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::WitnessStale
    );
}

/// A retained take refuses live ahead when the mapping changed
/// under the advance: the take carries no ranges, so it cannot
/// rule out a remap and races for the refresh scan to prove it.
#[test]
fn joint_retained_take_refuses_live_ahead_with_changed_ranges() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let old_ids = receipt.ids.clone();
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    let (domain, image) = (receipt.domain, receipt.image);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    harness.io.scan_ranges = Some(vec![MapRange::new(0x8000_0000, 0x8000_6000, 0, true)]);
    harness.io.global = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead across a remap races");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "the raced take queues its refresh"
    );
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.observations,
        vec![ObserveOutcome::New],
        "the refresh mints past the remap"
    );
    let new_ids = harness
        .capture
        .router
        .current_instances(domain, image, file);
    assert_ne!(old_ids, new_ids, "the mint moves to a different ID");
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("the old witness is stale after the mint");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::WitnessStale
    );
}

/// Healthy global churn still recovers through refresh: the
/// pre-scan take races (live ahead of the tainted scan), the
/// sweep re-proves the same instance, and the retried take
/// validates against current truth.
#[test]
fn joint_retained_take_refresh_recovers_healthy_global_churn() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let old_ids = receipt.ids.clone();
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    let (domain, image) = (receipt.domain, receipt.image);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    harness.io.global = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead of the scan races for refresh");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "the raced take queues its refresh"
    );
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.observations,
        vec![ObserveOutcome::Continued],
        "the refresh re-proves the same instance"
    );
    let new_ids = harness
        .capture
        .router
        .current_instances(domain, image, file);
    assert_eq!(old_ids, new_ids, "healthy churn keeps the same ID");
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the retried take validates against current truth");
    assert_eq!(harness.capture.take_drift_tolerated(), 1);
}

#[test]
fn joint_absence_birth_requires_prior_negative_and_quiet_sighting() {
    actual_absence_birth_fixture();
}

#[test]
fn joint_native_freshness_alone_cannot_authorize_absence_birth() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (mut report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, proof) = harness.ingest(quiet, &admitted);
    let cut = harness
        .adapter
        .resolve_birth_cut(
            &harness.drain.consumption_cut().unwrap(),
            &harness.producers,
        )
        .unwrap();
    assert!(
        harness
            .adapter
            .quiet_sighting_at(harness.io.current_image, &cut)
    );
    // This already-present provider has no committed absence or later
    // appearance. The native probe can return freshness evidence only.
    // Generation 0: the task predates the closure.
    let publisher = NativePublisher::build();
    let (row, control, _) = publisher.publish_stamped(&["0", "0", "0", "0", "1"], 0);
    let mut rows = NativeBirthRows { row, control };
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::AbsenceAppearance,
    )
    .expect("honest native freshness is available without birth authority");
    let candidate = report
        .take_current()
        .pop()
        .unwrap()
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("actual first H0 New candidate"));
    harness
        .capture
        .validate_birth_candidate(&mut harness.io, &candidate, false)
        .unwrap();
    let birth = harness.capture.finish_birth(
        candidate,
        None,
        &admitted,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &proof,
        &harness.adapter,
        &mut rows,
    );
    // DEMO-4 contract change: freshness still cannot authorize an
    // absence (or exec) birth — the already-present provider instead
    // births as attach-observed, which claims nothing before its
    // cut. (Previously this refused MarkerNotReady and the feed
    // stayed S1Only for the whole capture.)
    let birth = birth.expect("attach-observed birth for the already-present provider");
    assert_eq!(
        birth.receipt().birth(),
        BirthKind::AttachObserved,
        "native freshness and a quiet stream cut authorize no absence or exec claim"
    );
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (mut report, admitted) = harness.route(&mut quiet);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    // The quiet call re-arms a Continued candidate, but freshness
    // still cannot authorize an absence birth: it finishes only as
    // attach-observed, which claims nothing (no prior negative, no
    // absence).
    let renewed = report
        .take_current()
        .pop()
        .unwrap()
        .into_birth_candidate()
        .expect("the quiet call re-arms a Continued candidate");
    let publisher = NativePublisher::build();
    let (row, control, _) =
        publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
    let mut rows = NativeBirthRows { row, control };
    let rebirth = harness
        .capture
        .finish_birth(
            renewed,
            None,
            &admitted,
            harness.fixture.binding_for_collected(harness.caller),
            harness.fixture.attachment(),
            &proof,
            &harness.adapter,
            &mut rows,
        )
        .expect("the quiet rebirth finishes attach-observed");
    assert_eq!(
        rebirth.receipt().birth(),
        crate::semantics_objects::journal::BirthKind::AttachObserved,
        "an already-present quiet provider cannot renew actual H0 novelty"
    );
    quiet.classify_ordinary(&admitted).unwrap();
    harness.ingest(quiet, &admitted);
}

/// DEMO-4 late attach at the H0 seam: the same already-present
/// provider whose exec-marker birth refuses above (unpublished
/// marker, no committed absence) births as attach-observed from
/// its first New candidate — the witness proves custody, image
/// and cut under the live closure, and claims nothing before the
/// cut. ExecMarker observation itself still refuses closed (the
/// twins around this test pin that).
#[test]
fn joint_attach_birth_for_already_present_provider() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (mut report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    // Generation 0: the exec hook never stamped this task — it
    // predates the closure (the already-running browser).
    let (row, control, _) = publisher.publish_stamped(&["0", "0", "0", "0", "1"], 0);
    let mut rows = NativeBirthRows { row, control };
    let candidate = report
        .take_current()
        .pop()
        .unwrap()
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("actual first H0 New candidate"));
    harness
        .capture
        .validate_birth_candidate(&mut harness.io, &candidate, false)
        .unwrap();
    let witness = harness
        .capture
        .finish_birth(
            candidate,
            None,
            &admitted,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &proof,
            &harness.adapter,
            &mut rows,
        )
        .expect("an already-present provider births as attach-observed");
    assert_eq!(
        witness.receipt().birth(),
        crate::semantics_objects::journal::BirthKind::AttachObserved
    );
}

/// Shed-then-bind (browser-bootstrap): a fresh exec whose READY marker
/// is stamped under the sealed closure, but whose pre-bind calls were
/// already sighted below the birth cut. Exec novelty breaks, yet the
/// birth succeeds as attach-observed at the same cut — pre-cut history
/// stays first-observed / not attributed — instead of refusing and
/// leaving the feed S1Only forever. Only lifted images fall back: the
/// same shape without the shed-taint lift still refuses.
#[test]
fn joint_shed_then_bind_birth_falls_back_to_attach_observed() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    for lifted in [true, false] {
        let mut harness = JointBirthHarness::new();
        let image = harness.io.current_image;
        if lifted {
            // Model the finalizer's shed-taint-then-lift: tainted on its
            // pre-bind sheds (no key yet, so the refusal lands), lifted
            // when it binds. Ingest below then sights normally.
            harness
                .adapter
                .refuse_other_caller_image((image.task_cookie, image.exec_id));
            harness
                .adapter
                .untaint_shed_image((image.task_cookie, image.exec_id));
            assert!(
                harness
                    .adapter
                    .shed_taint_lifted((image.task_cookie, image.exec_id)),
                "the lift is recorded for the fallback"
            );
        }
        // Quantum 1: the new image's first calls ingest (sighted) before
        // any birth is offered — the shed-then-bind shape. No birth yet.
        harness.push_create(1);
        let mut first = harness.collect();
        let (_first_report, first_admitted) = harness.route(&mut first);
        harness.ingest(first, &first_admitted);
        // The image binds between quanta: its next observation mints an
        // admitted-first birth above the sighted history.
        let (_, endpoint) = harness.fixture.endpoint_for("C_CreateObject");
        harness
            .capture
            .router
            .mark_admitted(image, endpoint.file_slot);
        harness.push_create(2);
        let mut second = harness.collect();
        let (mut report, admitted) = harness.route(&mut second);
        assert!(
            report.observations.contains(&ObserveOutcome::AdmittedFirst),
            "the bound image mints its admitted-first birth: {:?}",
            report.observations
        );
        let (_, proof) = harness.ingest(second, &admitted);
        let publisher = NativePublisher::build();
        let sealed = harness.fixture.attachment().generation();
        let (row, control, _) = publisher.publish_stamped(&["0", "0"], sealed);
        let mut rows = NativeBirthRows { row, control };
        let candidate = report
            .take_current()
            .pop()
            .unwrap()
            .into_birth_candidate()
            .unwrap_or_else(|_| panic!("admitted-first birth candidate"));
        harness
            .capture
            .validate_birth_candidate(&mut harness.io, &candidate, false)
            .unwrap();
        let birth = harness.capture.finish_birth(
            candidate,
            None,
            &admitted,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &proof,
            &harness.adapter,
            &mut rows,
        );
        if lifted {
            let witness =
                birth.expect("a novelty-broken fresh exec still births as attach-observed");
            assert_eq!(
                witness.receipt().birth(),
                crate::semantics_objects::journal::BirthKind::AttachObserved,
                "pre-cut sheds stay unattributed; later history tracks"
            );
        } else {
            assert!(
                matches!(
                    birth,
                    Err(crate::attach::BirthObservationRefusal::AbsenceHistory)
                ),
                "without the lift the novelty break still refuses"
            );
        }
    }
}

/// v0.7.0 issue 1 (observe level): a task stamped under this closure
/// whose marker word is DIRTY (a watched call was refused or lost, so
/// the scope-gap root dirtied it) can never exec-birth — DIRTY sticks
/// for the task's life — but it births as attach-observed, which
/// claims nothing before the cut and counts the lost prefix as
/// not-attributed. The DIRTY word passes through into the evidence
/// (later seals re-check it against the same rule).
#[test]
fn joint_retained_attach_birth_accepts_dirty_marker() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0", "1"], sealed);
    assert_eq!(
        row.journal_bootstrap,
        p11scope_ebpf_common::journal_marker::MARKER_DIRTY,
        "the publisher dumped a genuinely dirtied row"
    );
    let mut rows = NativeBirthRows { row, control };
    let evidence = crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::AttachObserved,
    )
    .expect("a DIRTY row births as attach-observed");
    assert_eq!(
        evidence.marker_word(),
        p11scope_ebpf_common::journal_marker::MARKER_DIRTY,
        "the DIRTY word passes through for the seal re-check"
    );
}

/// v0.7.0 issue 1 (finish level): the same DIRTY-stamped task at the
/// H0 seam — its exec-marker birth refuses MarkerNotReady, but the
/// stronger exec/absence proof can never land later (DIRTY sticks for
/// life and absence needs an unpublished marker), so the birth falls
/// back to attach-observed instead of staying S1Only forever.
#[test]
fn joint_dirty_marker_exec_birth_falls_back_to_attach_observed() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (mut report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let sealed = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0", "1"], sealed);
    let mut rows = NativeBirthRows { row, control };
    let candidate = report
        .take_current()
        .pop()
        .unwrap()
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("actual first H0 New candidate"));
    harness
        .capture
        .validate_birth_candidate(&mut harness.io, &candidate, false)
        .unwrap();
    let witness = harness
        .capture
        .finish_birth(
            candidate,
            None,
            &admitted,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &proof,
            &harness.adapter,
            &mut rows,
        )
        .expect("a DIRTY-stamped task births as attach-observed");
    assert_eq!(
        witness.receipt().birth(),
        crate::semantics_objects::journal::BirthKind::AttachObserved
    );
}

/// v0.7.0 issue 1 (negative controls): the DIRTY fallback changes
/// nothing else — a READY word naming another exec, a corrupt word,
/// and a DIRTY row stamped past the closure still keep the closed
/// exec refusal (a later candidate may still land the stronger proof,
/// or native truth is from the future).
#[test]
fn joint_stamped_but_unready_rows_keep_closed_exec_refusal() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let publisher = NativePublisher::build();
    // READY naming another exec, corrupt words, and DIRTY stamped
    // past the closure: none of these falls back.
    let cases: Vec<(Vec<String>, u64, &str)> = vec![
        (vec!["9".into(), "0".into()], 0, "READY naming another exec"),
        (vec!["0".into(), "0".into()], 0, "corrupt word"),
        (
            vec!["0".into(), "0".into(), "1".into()],
            1,
            "DIRTY past the closure",
        ),
    ];
    for (args, gen_bump, what) in cases {
        let mut harness = JointBirthHarness::new();
        harness.push_ordinary(ImageIdentity::default());
        let mut quiet = harness.collect();
        let (mut report, admitted) = harness.route(&mut quiet);
        quiet.classify_ordinary(&admitted).unwrap();
        let (_, proof) = harness.ingest(quiet, &admitted);
        let sealed = harness.fixture.attachment().generation();
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (mut row, control, _) = publisher.publish_stamped(&arg_refs, sealed + gen_bump);
        if what == "corrupt word" {
            row.journal_bootstrap = 3;
        }
        let mut rows = NativeBirthRows { row, control };
        let candidate = report
            .take_current()
            .pop()
            .unwrap()
            .into_birth_candidate()
            .unwrap_or_else(|_| panic!("actual first H0 New candidate"));
        harness
            .capture
            .validate_birth_candidate(&mut harness.io, &candidate, false)
            .unwrap();
        assert!(
            matches!(
                harness.capture.finish_birth(
                    candidate,
                    None,
                    &admitted,
                    harness.fixture.binding(),
                    harness.fixture.attachment(),
                    &proof,
                    &harness.adapter,
                    &mut rows,
                ),
                Err(crate::attach::BirthObservationRefusal::MarkerNotReady)
                    | Err(crate::attach::BirthObservationRefusal::GenerationMismatch)
            ),
            "{what}: the closed exec refusal stands"
        );
    }
}

#[test]
fn joint_exec_marker_birth_without_publication_refuses_closed() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    // Live marker state: no BPF root publishes (contract-pinned
    // inactive until slice B authorizes the transactions), so the
    // bootstrap word reads Unpublished and the observed-call birth
    // refuses closed. The machine S1-discloses this refusal; slice B
    // flips this pin to a witness assertion (live R16 cells are its
    // acceptance).
    let publisher = NativePublisher::build();
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    let mut rows = NativeBirthRows { row, control };
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    assert!(
        matches!(
            crate::attach::observe_retained_birth(
                &mut rows,
                harness.fixture.binding(),
                harness.fixture.attachment(),
                &binding,
                BirthKind::ExecMarker,
            ),
            Err(crate::attach::BirthObservationRefusal::MarkerNotReady)
        ),
        "an unpublished bootstrap marker cannot authorize an observed-call birth"
    );
}

#[test]
fn joint_refused_exec_marker_row_stays_unready_and_stage1_continues() {
    // 6.05 step 1(c), marker half: a collection-window EXEC the ticket
    // path refused leaves the marker row un-READY-able — every
    // un-READY native row state (unpublished, DIRTY, READY naming
    // another exec) refuses the ExecMarker birth with MarkerNotReady —
    // while the ordinary S1 stream still classifies Continued. The
    // exec half of this twin lives in the inventory_coordinator tests
    // (a_refused_collection_exec_leaves_no_birth_path_and_keeps_stage1_useful):
    // the refused EXEC mints nothing.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    // Every dumped row comes from the real marker leaves; only the argv
    // parameters are injected.
    for (args, what) in [
        (["0", "0", "0", "0", "1"], "unpublished"),
        (["0", "0", "1", "0", "1"], "DIRTY"),
        (["9", "0", "0", "9", "0"], "READY naming another exec"),
    ] {
        let (row, control, _) = publisher.publish(&args);
        let mut rows = NativeBirthRows { row, control };
        assert!(
            matches!(
                crate::attach::observe_retained_birth(
                    &mut rows,
                    harness.fixture.binding(),
                    harness.fixture.attachment(),
                    &binding,
                    BirthKind::ExecMarker,
                ),
                Err(crate::attach::BirthObservationRefusal::MarkerNotReady)
            ),
            "{what}: a refused EXEC leaves no READY-able marker row"
        );
    }
    // The same unpublished row still issues absence freshness: the
    // refusal above is the row state, not a dead harness.
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    let mut rows = NativeBirthRows { row, control };
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::AbsenceAppearance,
    )
    .expect("the unpublished row issues absence freshness");
    // S1 intact: the next ordinary observation still continues.
    harness.push_ordinary(ImageIdentity::default());
    let mut next = harness.collect();
    let (report, admitted) = harness.route(&mut next);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    next.classify_ordinary(&admitted).unwrap();
    harness.ingest(next, &admitted);
}

/// 6.05 step 2 failure-injecting birth-row reader: a missing side reads
/// back unreadable (map error, absent row). Only the ERROR is injected;
/// a present side carries real published bytes.
struct UnreadableSideRows {
    row: Option<p11scope_ebpf_common::InstanceRecord>,
    control: Option<p11scope_ebpf_common::JournalAdmissionControl>,
}
impl crate::attach::BirthRowReader for UnreadableSideRows {
    fn read_marker_row(
        &mut self,
    ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
        self.row.ok_or(crate::attach::BirthRowError::Unreadable)
    }
    fn read_admission_control(
        &mut self,
    ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError> {
        self.control.ok_or(crate::attach::BirthRowError::Unreadable)
    }
}

#[test]
fn joint_retained_exec_birth_wrong_era_refuses_and_correct_era_mints() {
    // 6.05 step 2 mint gate (wrong era): a READY marker stamped under
    // another closure refuses the retained ExecMarker birth with
    // GenerationMismatch; the same READY row stamped under the sealed
    // closure mints. Every row comes from the real marker leaves; only
    // the argv parameters (exec, admits, stamp) are injected.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let wrong = sealed.wrapping_add(1);
    assert_ne!(wrong, sealed, "the wrong era differs");
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], wrong);
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        crate::attach::observe_retained_birth(
            &mut rows,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &binding,
            BirthKind::ExecMarker,
        ),
        Err(crate::attach::BirthObservationRefusal::GenerationMismatch),
        "READY under another closure cannot mint this closure's birth"
    );
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], sealed);
    let mut rows = NativeBirthRows { row, control };
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("the same READY row stamped under the sealed closure mints");
}

#[test]
fn joint_retained_exec_birth_map_pressure_refuses_and_below_cap_mints() {
    // 6.05 step 2 mint gate (map pressure): a latched admission row
    // refuses with LatchTripped and a spent cap refuses with
    // SpentExhausted; one permit below the cap still mints. The latch
    // trips natively (admit/exec mismatch admits nothing); the cap
    // spends 2^24 real admits.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    use p11scope_ebpf_common::journal_marker::MARKER_ADMIT_CAP;
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let (row, control, wins) = publisher.publish_stamped(&["0", "1", "0", "1"], sealed);
    assert_eq!(wins, 0, "mismatch admits nothing");
    assert_eq!(control.failed, 1, "mismatch trips the latch natively");
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        crate::attach::observe_retained_birth(
            &mut rows,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &binding,
            BirthKind::ExecMarker,
        ),
        Err(crate::attach::BirthObservationRefusal::LatchTripped)
    );
    let (row, control, wins) = publisher.publish_stamped(&["0", "16777216"], sealed);
    assert_eq!(wins, MARKER_ADMIT_CAP);
    assert_eq!((control.spent, control.failed), (MARKER_ADMIT_CAP, 0));
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        crate::attach::observe_retained_birth(
            &mut rows,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &binding,
            BirthKind::ExecMarker,
        ),
        Err(crate::attach::BirthObservationRefusal::SpentExhausted)
    );
    let (row, control, wins) = publisher.publish_stamped(&["0", "16777215"], sealed);
    assert_eq!(wins, MARKER_ADMIT_CAP - 1);
    let mut rows = NativeBirthRows { row, control };
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("one permit below the cap mints");
}

#[test]
fn joint_retained_exec_birth_unread_identity_refuses_and_empty_map_infers_no_flag() {
    // 6.05 step 2 mint gate (unread identity) and negative twin: an
    // unreadable marker or control row refuses with RowUnreadable. The
    // ordinary empty-map case — a process that never mutated watched
    // state has no PROC_EPOCH row — infers no marker flag: it refuses
    // instead of minting a birth with a defaulted word.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let (good_row, good_control, _) = publisher.publish_stamped(&["0", "0"], sealed);
    let mut rows = UnreadableSideRows {
        row: None,
        control: Some(good_control),
    };
    assert_eq!(
        crate::attach::observe_retained_birth(
            &mut rows,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &binding,
            BirthKind::ExecMarker,
        ),
        Err(crate::attach::BirthObservationRefusal::RowUnreadable),
        "the ordinary empty map infers no marker flag"
    );
    let mut rows = UnreadableSideRows {
        row: Some(good_row),
        control: None,
    };
    assert_eq!(
        crate::attach::observe_retained_birth(
            &mut rows,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &binding,
            BirthKind::ExecMarker,
        ),
        Err(crate::attach::BirthObservationRefusal::RowUnreadable),
        "an unreadable control row infers no admission"
    );
    let mut rows = NativeBirthRows {
        row: good_row,
        control: good_control,
    };
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("readable rows mint");
}

#[test]
fn joint_retained_exec_birth_invalid_marker_shapes_refuse() {
    // 6.05 step 2 mint gate (failed exec): marker words the native
    // publisher never emits (low bits 11, low bits 00 with high bits
    // set) refuse with MarkerNotReady. Step 1(c) covers unpublished,
    // DIRTY and READY-naming-another-exec; these are the corrupt shapes.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let (mut row, control, _) = publisher.publish_stamped(&["0", "0"], sealed);
    for word in [3u64, 4, 7, u64::MAX] {
        row.journal_bootstrap = word;
        let mut rows = NativeBirthRows { row, control };
        assert_eq!(
            crate::attach::observe_retained_birth(
                &mut rows,
                harness.fixture.binding(),
                harness.fixture.attachment(),
                &binding,
                BirthKind::ExecMarker,
            ),
            Err(crate::attach::BirthObservationRefusal::MarkerNotReady),
            "corrupt word {word:#x} cannot mint"
        );
    }
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], sealed);
    let mut rows = NativeBirthRows { row, control };
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("the uncorrupted row mints");
}

#[test]
fn joint_retained_exec_marker_flip_mints_and_retains_across_rereads() {
    // 6.05 step 2 leader-row retention and flip: a READY row mints on
    // the first observe (flip) and still mints on a reread (retained,
    // not consumed); a DIRTY row refuses on every reread (live
    // stickiness). Retention is the row's own stability, not a cache.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], sealed);
    let mut first = NativeBirthRows { row, control };
    let evidence = crate::attach::observe_retained_birth(
        &mut first,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("the first observe mints the flip");
    let mut second = NativeBirthRows { row, control };
    let again = crate::attach::observe_retained_birth(
        &mut second,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("a reread still mints: the row is retained, not consumed");
    assert_eq!(
        evidence.marker_word(),
        again.marker_word(),
        "retention rereads the same flipped word"
    );
    let (dirty_row, dirty_control, _) = publisher.publish_stamped(&["0", "0", "1"], sealed);
    assert_eq!(
        dirty_row.journal_bootstrap,
        p11scope_ebpf_common::journal_marker::MARKER_DIRTY
    );
    for reread in 0..2 {
        let mut rows = NativeBirthRows {
            row: dirty_row,
            control: dirty_control,
        };
        assert_eq!(
            crate::attach::observe_retained_birth(
                &mut rows,
                harness.fixture.binding(),
                harness.fixture.attachment(),
                &binding,
                BirthKind::ExecMarker,
            ),
            Err(crate::attach::BirthObservationRefusal::MarkerNotReady),
            "DIRTY stays refused on reread {reread}"
        );
    }
}

pub(super) fn actual_absence_birth_fixture() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (quiet_report, admitted) = harness.route(&mut quiet);
    assert!(quiet_report.observations.contains(&ObserveOutcome::New));
    quiet
        .classify_ordinary(&admitted)
        .expect("only real canonical C_GetSessionInfo admission narrows history");
    assert!(
        quiet.classify_ordinary(&admitted).is_err(),
        "classification cannot replay"
    );
    harness.ingest(quiet, &admitted);
    harness.io.local = 2;
    let negative = harness.absence();
    assert!(
        harness
            .adapter
            .quiet_sighting_at(harness.io.current_image, &negative.cut)
    );
    harness.io.local = 3;
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (collection, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, Some(negative), &mut rows);
    assert_eq!(
        witness.receipt().birth_cut(),
        1,
        "quiet ordinal <= genuine cut < affecting BEGIN ordinal 2"
    );
    assert_eq!(
        harness.capture.router.instances_minted(),
        2,
        "old quiet incarnation never upgrades"
    );
    assert_eq!(
        harness.seal(
            collection,
            &witness,
            &mut rows,
            &mut crate::semantics_objects::ObjectSemantics::new()
        ),
        1
    );
}

#[test]
fn joint_quiet_classification_rejects_foreign_repeated_and_child_positions() {
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut first = harness.collect();
    let (_, first_admitted) = harness.route(&mut first);
    // A second real H0 allocator in the same domain restarts at ordinal1;
    // exact allocation provenance still rejects the identical wire bytes.
    let mut foreign_capture = capture(&harness.io);
    let mut foreign_adapter = JournalAdapter::with_ledger(
        crate::semantics_objects::journal::JournalLimits::policy(),
        crate::semantics_objects::journal::StagingLedger::with_resources(harness.pool.reserver()),
    );
    let foreign_events = crate::events::EventsDomain::test_standin(0xb101);
    let foreign_producers =
        crate::attach::SessionDrainProducers::test_pair(harness.io.domain, foreign_events.clone());
    let foreign_ordinary_record = harness.ordinary(ImageIdentity::default(), 0, 0);

    let mut foreign_drain = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records(
            [crate::events::record_bytes(&foreign_ordinary_record)],
            1,
        ),
        foreign_events,
    );
    let mut foreign_raw = crate::semantics_objects::journal::joint_driver::RawJointQuantum::collect_bounded_with_adapter(&mut foreign_drain, &harness.rows, 4_096, None, &BirthFault, &foreign_producers, |bytes| harness.pool.reserve(bytes), &mut foreign_adapter).unwrap();
    let mut foreign_report = foreign_capture
        .tick_collected_with(&mut harness.io, &mut foreign_raw)
        .unwrap();
    let call = match foreign_report.take_outcomes().pop().unwrap() {
        TickOutcome::Call(call) => call,
        _ => panic!("call"),
    };
    let foreign_admitted = harness.fixture.admit_collected(call);
    assert_eq!(first_admitted.h0_ordinal(), foreign_admitted.h0_ordinal());
    assert!(first.classify_ordinary(&foreign_admitted).is_err());
    assert!(foreign_raw.classify_ordinary(&first_admitted).is_err());
    first.classify_ordinary(&first_admitted).unwrap();
    harness.ingest(first, &first_admitted);
    let child = ImageIdentity {
        task_cookie: 72,
        exec_id: 0,
    };
    harness.push_ordinary(child);
    let mut second = harness.collect();
    let (_, second_admitted) = harness.route(&mut second);
    assert!(second_admitted.h0_ordinal() > first_admitted.h0_ordinal());
    assert!(
        second.classify_ordinary(&first_admitted).is_err(),
        "consumed same-shaped admission is foreign"
    );
    second.classify_ordinary(&second_admitted).unwrap();
    harness.ingest(second, &second_admitted);
    let cut = harness
        .adapter
        .resolve_birth_cut(
            &harness.drain.consumption_cut().unwrap(),
            &harness.producers,
        )
        .unwrap();
    assert!(
        harness
            .adapter
            .quiet_sighting_at(harness.io.current_image, &cut)
    );
    assert!(
        !harness.adapter.quiet_sighting_at(child, &cut),
        "fork-child sighting always affects"
    );
}

#[test]
fn joint_birth_cut_requires_original_stream_prefix() {
    let mut harness = JointBirthHarness::new();
    let initial = harness.drain.consumption_cut().unwrap();
    let mut raw = harness.collect();
    harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .unwrap();
    // Unobserved movement is refused before the next collection consumes.
    harness.push_ordinary(ImageIdentity::default());
    harness.drain.poll(Some(1), |_| ControlFlow::Continue(()));
    let remaining = harness.drain.source().remaining();
    assert!(crate::semantics_objects::journal::joint_driver::RawJointQuantum::collect_bounded_with_adapter(&mut harness.drain, &harness.rows, 4_096, None, &BirthFault, &harness.producers, |bytes| harness.pool.reserve(bytes), &mut harness.adapter).is_err());
    assert_eq!(harness.drain.source().remaining(), remaining);
    let foreign = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records([], 0),
        crate::events::EventsDomain::test_standin(harness.producers.events_id()),
    );
    assert!(
        harness
            .adapter
            .resolve_birth_cut(&foreign.consumption_cut().unwrap(), &harness.producers)
            .is_err()
    );
    assert!(
        harness
            .adapter
            .resolve_birth_cut(&initial, &harness.producers)
            .is_ok(),
        "original boundary itself remains historical, never remapped to later movement"
    );
}

#[test]
fn joint_birth_witness_refuses_replaced_custody_provider_native_and_fence() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let closure = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], closure);
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let native = harness.io.domain;
    harness.io.domain = NativeDomainId::mint();
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err()
    );
    harness.io.domain = native;
    let original_pin = harness.capture.bindings.get_mut(&71).unwrap().pin.clone();
    harness.capture.bindings.get_mut(&71).unwrap().pin =
        Arc::new(PidPin::open(original_pin.pid()).unwrap());
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err(),
        "same PID and scalar identity cannot replace the original Arc"
    );
    harness.capture.bindings.get_mut(&71).unwrap().pin = original_pin;
    let other = harness.io.watched[1].share();
    let original = std::mem::replace(&mut harness.io.watched[0], other);
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err()
    );
    harness.io.watched[0] = original;
    let (wrong, control, _) = publisher.publish_stamped(&["0", "0"], closure + 1);
    let mut wrong_rows = NativeBirthRows {
        row: wrong,
        control,
    };
    assert_eq!(
        witness.fresh_evidence_with(
            &mut harness.io,
            &mut wrong_rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding()
        ),
        Err(crate::attach::BirthObservationRefusal::GenerationMismatch)
    );
    // The bounded window is measured on the fixture clock: advance it past
    // the scan slice instead of sleeping on the wall clock.
    harness.io.receipt_advance = harness.capture.limits.scan_slice + Duration::from_millis(1);
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err(),
        "fresh native reads share one bounded window"
    );
    harness.io.receipt_advance = Duration::ZERO;
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_ok(),
        "a later fresh read retains the original birth, not a renewed New"
    );
    harness.capture.audit_health(
        Health {
            fault: 1,
            sticky: 0,
        },
        &mut TickReport::default(),
    );
    harness.io.last_health.fault = 1;
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err(),
        "an original fence never follows a fault-era move"
    );
}

/// A fault-era move invalidates the retained partition receipt for
/// good: the recheck names the stale witness, not a contended
/// attempt, so delivery falls back promptly instead of retrying a
/// take that can never succeed.
#[test]
fn joint_birth_witness_stale_fence_refuses_witness_stale() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let closure = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], closure);
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let fence_before = harness.capture.router.fence();
    harness.capture.audit_health(
        Health {
            fault: 1,
            sticky: 0,
        },
        &mut TickReport::default(),
    );
    harness.io.last_health.fault = 1;
    assert_ne!(
        harness.capture.router.fence(),
        fence_before,
        "precondition: the fault-era move advanced the router fence"
    );
    assert_eq!(
        witness.fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding()
        ),
        Err(crate::attach::BirthObservationRefusal::WitnessStale),
        "a stale receipt fence is a definitive negative about the retained witness"
    );
}

/// A recheck that misses its bounded window stays a contended
/// attempt: only the witness comparison is definitive, so deadline
/// misses keep retrying.
#[test]
fn joint_birth_witness_deadline_refuses_take_deadline() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let closure = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], closure);
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    harness.io.receipt_advance = harness.capture.limits.scan_slice + Duration::from_millis(1);
    assert_eq!(
        witness.fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding()
        ),
        Err(crate::attach::BirthObservationRefusal::TakeDeadline),
        "a missed window stays a contended attempt"
    );
}

/// Round 13 ruling 1: the capture's three never-clearing latches
/// (stopped, spent authority, failed coverage) are final take
/// refusals, each with its own variant, so delivery falls back at
/// once instead of retrying them as contention. Stop outranks the
/// others; a clean capture still takes (control).
/// The production absence acquisition runs its final-latch preflight
/// before any session drain, cut or proof read: a later fallible read
/// must never mask Stopped/AuthorityExhausted/CoverageFailed as
/// `StreamCut` or `CurrentPartition`. The port takes a live `Session`
/// (privileged), so this pins its body order like the drain-linkage
/// contract does; the latch table below pins the gate's outcomes.
#[test]
fn production_absence_acquisition_preflights_final_latches_first() {
    let source = include_str!("../semantic_capture.rs");
    let start = source
        .find("pub(crate) fn acquire_absence_birth(")
        .expect("production acquisition present");
    let end = source[start..]
        .find("fn absence_acquire_gate(")
        .expect("the gate follows the acquisition");
    let body = &source[start..start + end];
    let gate = body
        .find("self.absence_acquire_gate()?;")
        .expect("the acquisition calls its preflight");
    let first_session = body
        .find("session.")
        .expect("the acquisition reads its session");
    let commit = body
        .find("self.commit_absence_with(")
        .expect("the acquisition commits");
    assert!(
        gate < first_session && gate < commit,
        "the latch preflight precedes every session read and the commit"
    );
    assert_eq!(
        body.matches("self.absence_acquire_gate()?;").count(),
        1,
        "the acquisition carries exactly one latch preflight"
    );
    // Every fallible mapping in the acquisition body runs after the
    // preflight, so no drain, cut or proof failure can mask a final
    // latch refusal as retryable contention.
    for marker in [
        "Refusal::StreamCut",
        "Refusal::CurrentPartition",
        "Refusal::AttachmentMismatch",
    ] {
        for (at, _) in body.match_indices(marker) {
            assert!(
                gate < at,
                "the latch preflight precedes every {marker} mapping"
            );
        }
    }
    let gate_body = &source[start + end..];
    let gate_end = gate_body.find("\n    }\n").expect("gate body ends");
    assert!(
        gate_body[..gate_end].contains("self.capture_ended_refusal()?;"),
        "the preflight checks the three final latches"
    );
}

/// The live birth path validates the candidate (final latches first)
/// before any native row read, revalidates after the rows, and only
/// then checks the scan deadline; the production recheck twin keeps
/// the same order. The behavioural latch tests run against the
/// substituted-I/O twin, so this pins the production order against
/// drift. Both production ports take a live `Session` (privileged).
#[test]
fn production_consume_birth_validates_before_row_reads() {
    let source = include_str!("../semantic_capture.rs");
    for (name, end_marker, validator) in [
        (
            "pub(crate) fn consume_birth(",
            "pub(crate) fn validate_current(",
            "validate_birth_candidate(",
        ),
        (
            "pub(crate) fn fresh_evidence(",
            "fn fresh_evidence_with(",
            "revalidate_for_take(",
        ),
    ] {
        let start = source
            .find(name)
            .unwrap_or_else(|| panic!("{name} present"));
        let end = source[start..]
            .find(end_marker)
            .expect("the next item follows the production port");
        let body = &source[start..start + end];
        let validates: Vec<_> = body.match_indices(validator).collect();
        assert_eq!(
            validates.len(),
            2,
            "{name} validates before and after the row reads"
        );
        let rows = body
            .find("LiveBirthRows")
            .expect("the production port reads rows");
        assert!(
            validates[0].0 < rows,
            "{name} validates before any row read"
        );
        assert!(
            rows < validates[1].0,
            "{name} revalidates after the row reads"
        );
        assert_eq!(
            body.matches("LiveBirthRows").count(),
            1,
            "{name} reads rows once"
        );
        let deadline = body
            .find("Instant::now() >= deadline")
            .expect("the production port checks the scan deadline");
        assert!(
            validates[1].0 < deadline,
            "{name} checks the deadline after the revalidation"
        );
    }
}

#[test]
fn joint_birth_witness_capture_latches_refuse_finally() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let closure = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], closure);
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let mut outcomes = Vec::new();
    for (stopped, exhausted, image_failed) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
        (true, true, true),
        (false, true, true),
    ] {
        harness.capture.stopped = stopped;
        harness.capture.exhausted = exhausted;
        harness.capture.image_failed = image_failed;
        let taken = witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .map(|_| ());
        let gate = harness.capture.absence_acquire_gate();
        outcomes.push(((stopped, exhausted, image_failed), taken, gate));
    }
    harness.capture.stopped = false;
    harness.capture.exhausted = false;
    harness.capture.image_failed = false;
    assert_eq!(
        outcomes,
        vec![
            ((false, false, false), Ok(()), Ok(())),
            (
                (true, false, false),
                Err(Refusal::Stopped),
                Err(Refusal::Stopped)
            ),
            (
                (false, true, false),
                Err(Refusal::AuthorityExhausted),
                Err(Refusal::AuthorityExhausted)
            ),
            (
                (false, false, true),
                Err(Refusal::CoverageFailed),
                Err(Refusal::CoverageFailed)
            ),
            (
                (true, true, true),
                Err(Refusal::Stopped),
                Err(Refusal::Stopped)
            ),
            (
                (false, true, true),
                Err(Refusal::AuthorityExhausted),
                Err(Refusal::AuthorityExhausted)
            ),
        ],
        "each latch names its own final refusal; stop outranks the rest"
    );
    for refusal in [
        Refusal::Stopped,
        Refusal::AuthorityExhausted,
        Refusal::CoverageFailed,
    ] {
        assert!(refusal.capture_ended(), "{refusal:?} is a capture end");
    }
    assert!(
        !Refusal::CurrentPartition.capture_ended(),
        "contention is never a capture end"
    );
    assert!(!Refusal::RetainedWitnessMismatch.capture_ended());
}

/// The absence gate refuses a busy H0 owner (an awaited record or a
/// queued scan job) as contention, but the three final latches
/// outrank busyness: an ended capture refuses finally even with
/// queued work, and an idle healthy capture admits.
#[test]
fn joint_birth_absence_gate_busy_refuses_current_partition() {
    use crate::attach::BirthObservationRefusal as Refusal;
    let mut harness = JointBirthHarness::new();
    let mut outcomes = Vec::new();
    // busy: 0 = idle, 1 = a queued scan job, 2 = an awaited record.
    for (busy, stopped, exhausted, image_failed) in [
        (0, false, false, false),
        (1, false, false, false),
        (2, false, false, false),
        (1, true, false, false),
        (2, true, false, false),
        (1, false, true, false),
        (2, false, true, false),
        (1, false, false, true),
        (2, false, false, true),
        (1, true, true, true),
    ] {
        harness.capture.stopped = stopped;
        harness.capture.exhausted = exhausted;
        harness.capture.image_failed = image_failed;
        harness.capture.jobs.clear();
        harness.capture.awaiting.clear();
        // The gate only tests emptiness, never the queued content.
        if busy == 1 {
            harness.capture.jobs.push_back(ScanJob {
                image: harness.io.current_image,
                endpoint: Endpoint {
                    object: PinnedObjectId(0),
                    file_slot: 0,
                    offset: 0,
                },
                slot: 0,
                pin: harness.io.pin.clone(),
                deadline: harness.io.now,
                birth_cut: None,
            });
        }
        if busy == 2 {
            harness.io.call(1, 0);
            let record = harness.io.records.pop_front().expect("scripted record");
            harness.capture.awaiting.insert(
                7,
                Awaiting {
                    record,
                    endpoint: None,
                    collected_origin: None,
                },
            );
        }
        outcomes.push((
            (busy, stopped, exhausted, image_failed),
            harness.capture.absence_acquire_gate().map(|_| ()),
        ));
    }
    assert_eq!(
        outcomes,
        vec![
            ((0, false, false, false), Ok(())),
            ((1, false, false, false), Err(Refusal::CurrentPartition)),
            ((2, false, false, false), Err(Refusal::CurrentPartition)),
            ((1, true, false, false), Err(Refusal::Stopped)),
            ((2, true, false, false), Err(Refusal::Stopped)),
            ((1, false, true, false), Err(Refusal::AuthorityExhausted)),
            ((2, false, true, false), Err(Refusal::AuthorityExhausted)),
            ((1, false, false, true), Err(Refusal::CoverageFailed)),
            ((2, false, false, true), Err(Refusal::CoverageFailed)),
            ((1, true, true, true), Err(Refusal::Stopped)),
        ],
        "busyness contends; an ended capture refuses finally even when busy"
    );
}

/// The birth validation checks the three final latches before any
/// fallible read: a refused attachment read, a refused receipt read
/// or a failed health read must not mask
/// Stopped/AuthorityExhausted/CoverageFailed as contention. Every
/// native row read and every attachment read is a proof-side
/// operation, so a latch refusal performs none while a healthy take
/// reads both rows; on a healthy capture the original fault surfaces.
#[test]
fn joint_birth_validate_checks_final_latches_before_fallible_reads() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    use std::cell::Cell;
    struct CountedRows<'a> {
        inner: &'a mut NativeBirthRows,
        reads: &'a Cell<usize>,
        fail_control: bool,
    }
    impl crate::attach::BirthRowReader for CountedRows<'_> {
        fn read_marker_row(
            &mut self,
        ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
            self.reads.set(self.reads.get() + 1);
            crate::attach::BirthRowReader::read_marker_row(self.inner)
        }
        fn read_admission_control(
            &mut self,
        ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError>
        {
            self.reads.set(self.reads.get() + 1);
            if self.fail_control {
                return Err(crate::attach::BirthRowError::Unreadable);
            }
            crate::attach::BirthRowReader::read_admission_control(self.inner)
        }
    }
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let closure = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], closure);
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let reads = Cell::new(0usize);
    let mut outcomes = Vec::new();
    // fault: 0 = healthy io, 1 = the receipt read is refused,
    // 2 = the health read fails, 3 = the attachment read is refused.
    // A refused attachment read counts its endpoint probe once; the
    // refused retained call never reaches its own endpoint lookup.
    for (stopped, exhausted, image_failed, fault) in [
        (true, false, false, 1),
        (false, true, false, 1),
        (false, false, true, 1),
        (true, false, false, 2),
        (false, true, false, 2),
        (false, false, true, 2),
        (true, false, false, 3),
        (false, true, false, 3),
        (false, false, true, 3),
        (false, false, false, 1),
        (false, false, false, 2),
        (false, false, false, 3),
        (false, false, false, 0),
    ] {
        harness.capture.stopped = stopped;
        harness.capture.exhausted = exhausted;
        harness.capture.image_failed = image_failed;
        harness.io.receipt_refusal = None;
        harness.io.attachment_refusal = None;
        harness.io.health.clear();
        harness.io.last_health = Health {
            fault: 0,
            sticky: 0,
        };
        match fault {
            1 => harness.io.receipt_refusal = Some(CurrentReceiptRefusal::Partition),
            2 => harness.io.health.push_back(Err(scripted_health_error())),
            3 => harness.io.attachment_refusal = Some(CurrentReceiptRefusal::Attachment),
            _ => {}
        }
        reads.set(0);
        harness.io.endpoint_uses.set(0);
        harness.io.retained_uses.set(0);
        let taken = witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut CountedRows {
                    inner: &mut rows,
                    reads: &reads,
                    fail_control: false,
                },
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .map(|_| ());
        outcomes.push((
            (stopped, exhausted, image_failed, fault),
            taken,
            reads.get(),
            harness.io.endpoint_uses.get(),
            harness.io.retained_uses.get(),
        ));
    }
    assert_eq!(
        outcomes,
        vec![
            ((true, false, false, 1), Err(Refusal::Stopped), 0, 0, 0),
            (
                (false, true, false, 1),
                Err(Refusal::AuthorityExhausted),
                0,
                0,
                0
            ),
            (
                (false, false, true, 1),
                Err(Refusal::CoverageFailed),
                0,
                0,
                0
            ),
            ((true, false, false, 2), Err(Refusal::Stopped), 0, 0, 0),
            (
                (false, true, false, 2),
                Err(Refusal::AuthorityExhausted),
                0,
                0,
                0
            ),
            (
                (false, false, true, 2),
                Err(Refusal::CoverageFailed),
                0,
                0,
                0
            ),
            ((true, false, false, 3), Err(Refusal::Stopped), 0, 0, 0),
            (
                (false, true, false, 3),
                Err(Refusal::AuthorityExhausted),
                0,
                0,
                0
            ),
            (
                (false, false, true, 3),
                Err(Refusal::CoverageFailed),
                0,
                0,
                0
            ),
            (
                (false, false, false, 1),
                Err(Refusal::CurrentPartition),
                0,
                2,
                1
            ),
            (
                (false, false, false, 2),
                Err(Refusal::CurrentPartition),
                0,
                0,
                0
            ),
            (
                (false, false, false, 3),
                Err(Refusal::AttachmentMismatch),
                0,
                1,
                1
            ),
            ((false, false, false, 0), Ok(()), 2, 6, 2),
        ],
        "a latch refusal precedes every fallible read and performs no proof-side operation"
    );
    // A healthy take with an unreadable control row surfaces the
    // original row error after reading both rows; only the first
    // validation's attachment reads happened.
    harness.capture.stopped = false;
    harness.capture.exhausted = false;
    harness.capture.image_failed = false;
    harness.io.receipt_refusal = None;
    harness.io.attachment_refusal = None;
    harness.io.health.clear();
    harness.io.last_health = Health {
        fault: 0,
        sticky: 0,
    };
    reads.set(0);
    harness.io.endpoint_uses.set(0);
    harness.io.retained_uses.set(0);
    let failed_rows = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut CountedRows {
                inner: &mut rows,
                reads: &reads,
                fail_control: true,
            },
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .map(|_| ());
    assert_eq!(
        (
            failed_rows,
            reads.get(),
            harness.io.endpoint_uses.get(),
            harness.io.retained_uses.get()
        ),
        (Err(Refusal::RowUnreadable), 2, 3, 1),
        "the original row error surfaces after both rows are read"
    );
}

/// The validation performs both health checks in each validation:
/// a scripted health failure refuses as contention. The scripted
/// queue pops once per check (first validation, recheck, second
/// validation), so the failure lands on the second validation's
/// first check: this pins the count of health checks per validation,
/// not the recheck's position; the steady queue is the control. The
/// receipt-drift test below pins the post-receipt recheck's position.
#[test]
fn joint_birth_recheck_after_reads_catches_health_drift() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let closure = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], closure);
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let mut outcomes = Vec::new();
    for script in [
        [
            Ok(Health {
                fault: 0,
                sticky: 0,
            }),
            Ok(Health {
                fault: 0,
                sticky: 0,
            }),
            Err(scripted_health_error()),
        ],
        [
            Ok(Health {
                fault: 0,
                sticky: 0,
            }),
            Ok(Health {
                fault: 0,
                sticky: 0,
            }),
            Ok(Health {
                fault: 0,
                sticky: 0,
            }),
        ],
    ] {
        harness.io.health.clear();
        harness.io.last_health = Health {
            fault: 0,
            sticky: 0,
        };
        harness.io.health.extend(script);
        let taken = witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .map(|_| ());
        outcomes.push(taken);
    }
    assert_eq!(
        outcomes,
        vec![Err(Refusal::CurrentPartition), Ok(())],
        "a health drift after the reads refuses; steady health takes"
    );
}

/// The validation re-verifies capture health after the receipt read:
/// a drift introduced BY the receipt read itself refuses as
/// contention before any row is read. The drift lands after the
/// first check, so only the post-receipt recheck can catch it; the
/// empty health queue (every check reads `last_health`) keeps the
/// drift positional instead of count-based. The steady run is the
/// control.
#[test]
fn joint_birth_recheck_catches_receipt_read_health_drift() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    use std::cell::Cell;
    struct CountedRows<'a> {
        inner: &'a mut NativeBirthRows,
        reads: &'a Cell<usize>,
    }
    impl crate::attach::BirthRowReader for CountedRows<'_> {
        fn read_marker_row(
            &mut self,
        ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
            self.reads.set(self.reads.get() + 1);
            crate::attach::BirthRowReader::read_marker_row(self.inner)
        }
        fn read_admission_control(
            &mut self,
        ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError>
        {
            self.reads.set(self.reads.get() + 1);
            crate::attach::BirthRowReader::read_admission_control(self.inner)
        }
    }
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let closure = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], closure);
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let reads = Cell::new(0usize);
    let mut outcomes = Vec::new();
    for drift in [
        Some(Health {
            fault: 1,
            sticky: 0,
        }),
        None,
    ] {
        harness.io.health.clear();
        harness.io.last_health = Health {
            fault: 0,
            sticky: 0,
        };
        harness.io.receipt_health_drift = drift;
        reads.set(0);
        let taken = witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut CountedRows {
                    inner: &mut rows,
                    reads: &reads,
                },
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .map(|_| ());
        outcomes.push((taken, reads.get()));
    }
    assert_eq!(
        outcomes,
        vec![(Err(Refusal::CurrentPartition), 0), (Ok(()), 2)],
        "a drift during the receipt read refuses before any row read; steady health takes"
    );
}

/// The production commit with scripted fixtures, returning the
/// refusal instead of unwrapping: the same arguments
/// `JointBirthHarness::absence` commits.
fn try_commit_absence(
    harness: &mut JointBirthHarness,
) -> Result<CommittedAbsenceBirth, crate::attach::BirthObservationRefusal> {
    use crate::attach::image_query::acquire_test_absence;
    let (slot, endpoint) = harness.fixture.endpoint_for("C_GetSessionInfo");
    let proof = acquire_test_absence(
        harness.io.domain,
        harness.io.current_image,
        endpoint.file_slot,
        CompleteEpochs {
            local: u64::from(harness.io.local),
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        vec![p11scope_manifest::maps::MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: p11scope_manifest::maps::Device { major: 8, minor: 2 },
            inode: 1001,
            raw_path: None,
        }],
        harness.fixture.attachment().generation(),
        vec![harness.io.watched[0].object_key()],
        crate::discovery::instances::MappedFileIdentity {
            dev: 0x801,
            ino: 999,
        },
        |_, _| panic!("no watched-provider mapping"),
        harness.capture.router.fence(),
    )
    .expect("genuine provider-free acquisition before appearance");
    let before = harness.drain.consumption_cut().unwrap();
    let after = harness.drain.consumption_cut().unwrap();
    harness.capture.commit_absence_with(
        &mut harness.io,
        proof,
        before,
        after,
        harness.fixture.binding_for_collected(harness.caller),
        harness.fixture.attachment(),
        slot,
        &mut harness.adapter,
        &harness.producers,
    )
}

/// The absence commit checks the three final latches before any
/// attachment read: a refused attachment read or a failed health
/// read must not mask Stopped/AuthorityExhausted/CoverageFailed as
/// contention. A latch refusal performs no attachment read at all;
/// on a healthy capture the original fault surfaces, and the quiet
/// fixture commits.
#[test]
fn joint_birth_commit_checks_final_latches_before_attachment_reads() {
    use crate::attach::BirthObservationRefusal as Refusal;
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (quiet_report, admitted) = harness.route(&mut quiet);
    assert!(quiet_report.observations.contains(&ObserveOutcome::New));
    quiet
        .classify_ordinary(&admitted)
        .expect("only real canonical C_GetSessionInfo admission narrows history");
    harness.ingest(quiet, &admitted);
    harness.io.local = 2;
    let mut outcomes = Vec::new();
    // fault: 0 = healthy io, 1 = the attachment read is refused,
    // 2 = the health read fails.
    for (stopped, exhausted, image_failed, fault) in [
        (true, false, false, 0),
        (false, true, false, 0),
        (false, false, true, 0),
        (true, false, false, 1),
        (false, true, false, 1),
        (false, false, true, 1),
        (true, false, false, 2),
        (false, true, false, 2),
        (false, false, true, 2),
        (false, false, false, 0),
        (false, false, false, 1),
        (false, false, false, 2),
    ] {
        harness.capture.stopped = stopped;
        harness.capture.exhausted = exhausted;
        harness.capture.image_failed = image_failed;
        harness.io.attachment_refusal = None;
        harness.io.health.clear();
        harness.io.last_health = Health {
            fault: 0,
            sticky: 0,
        };
        match fault {
            1 => harness.io.attachment_refusal = Some(CurrentReceiptRefusal::Attachment),
            2 => harness.io.health.push_back(Err(scripted_health_error())),
            _ => {}
        }
        harness.io.endpoint_uses.set(0);
        harness.io.retained_uses.set(0);
        let taken = try_commit_absence(&mut harness).map(|_| ());
        outcomes.push((
            (stopped, exhausted, image_failed, fault),
            taken,
            harness.io.endpoint_uses.get(),
            harness.io.retained_uses.get(),
        ));
    }
    assert_eq!(
        outcomes,
        vec![
            ((true, false, false, 0), Err(Refusal::Stopped), 0, 0),
            (
                (false, true, false, 0),
                Err(Refusal::AuthorityExhausted),
                0,
                0
            ),
            ((false, false, true, 0), Err(Refusal::CoverageFailed), 0, 0),
            ((true, false, false, 1), Err(Refusal::Stopped), 0, 0),
            (
                (false, true, false, 1),
                Err(Refusal::AuthorityExhausted),
                0,
                0
            ),
            ((false, false, true, 1), Err(Refusal::CoverageFailed), 0, 0),
            ((true, false, false, 2), Err(Refusal::Stopped), 0, 0),
            (
                (false, true, false, 2),
                Err(Refusal::AuthorityExhausted),
                0,
                0
            ),
            ((false, false, true, 2), Err(Refusal::CoverageFailed), 0, 0),
            ((false, false, false, 0), Ok(()), 2, 1),
            (
                (false, false, false, 1),
                Err(Refusal::AttachmentMismatch),
                1,
                1
            ),
            (
                (false, false, false, 2),
                Err(Refusal::CurrentPartition),
                0,
                0
            ),
        ],
        "the commit refuses finally before any attachment read"
    );
}

#[test]
fn joint_birth_recheck_measures_the_window_on_the_test_clock() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let closure = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], closure);
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    // Plant the descheduling a parallel run inflicts: wall time passes
    // mid-recheck while every observed fact stays coherent. The test-only
    // recheck is bounded by the fixture clock, not the wall clock.
    struct StalledRows<'a>(&'a mut NativeBirthRows);
    impl crate::attach::BirthRowReader for StalledRows<'_> {
        fn read_marker_row(
            &mut self,
        ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
            std::thread::sleep(Duration::from_millis(60));
            crate::attach::BirthRowReader::read_marker_row(self.0)
        }
        fn read_admission_control(
            &mut self,
        ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError>
        {
            crate::attach::BirthRowReader::read_admission_control(self.0)
        }
    }
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut StalledRows(&mut rows),
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_ok(),
        "a descheduled-but-coherent recheck succeeds on the frozen test clock"
    );
}

#[test]
fn joint_birth_cut_cannot_bridge_busy_discard_or_malformed_movement() {
    use crate::events::{BoundedRecord, BoundedRecordSource, EventDrain, RecordSource};
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::cell::Cell;
    use std::rc::Rc;
    struct GapSource {
        queue: VecDeque<Vec<u8>>,
        cursor: usize,
        mode: Rc<Cell<u8>>,
        discarded: u64,
    }
    impl RecordSource for GapSource {
        fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
            if let Some(record) = self.queue.pop_front() {
                self.cursor += 8;
                return Some(record);
            }
            match self.mode.get() {
                1 => {
                    self.mode.set(0);
                    self.cursor += 8;
                    Some(vec![0])
                }
                2 => {
                    self.mode.set(0);
                    self.cursor += 8;
                    self.discarded += 1;
                    None
                }
                _ => None,
            }
        }
        fn discarded(&self) -> u64 {
            self.discarded
        }
    }
    impl BoundedRecordSource for GapSource {
        fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
            aya::maps::ring_buf::RingBufPositions {
                consumer: self.cursor,
                producer: self.cursor + 8 * (self.queue.len() + usize::from(self.mode.get() != 0)),
                capacity: 4096,
            }
        }
        fn consumer(&self) -> usize {
            self.cursor
        }
        fn bounded_record(
            &mut self,
            stop: usize,
        ) -> anyhow::Result<BoundedRecord<impl std::ops::Deref<Target = [u8]> + '_>> {
            if self.cursor == stop {
                return Ok(BoundedRecord::Reached);
            }
            let record = self.next_record().map(|record| record.to_vec());
            Ok(match record {
                Some(record) => BoundedRecord::Item(record),
                None if self.cursor == stop => BoundedRecord::Reached,
                None => BoundedRecord::Pending,
            })
        }
    }
    for mode in 1..=3 {
        let mut harness = JointBirthHarness::new();
        let events = harness.drain.consumption_cut().unwrap().events().clone();
        let switch = Rc::new(Cell::new(0));
        let ordinary = harness.ordinary(ImageIdentity::default(), 0, 0);

        let source = GapSource {
            queue: VecDeque::from([crate::events::record_bytes(&ordinary)]),
            cursor: 0,
            mode: switch.clone(),
            discarded: 0,
        };
        let mut drain = EventDrain::over_domain(source, events);
        let mut quiet = RawJointQuantum::collect_bounded_with_adapter(
            &mut drain,
            &harness.rows,
            4_096,
            None,
            &BirthFault,
            &harness.producers,
            |bytes| harness.pool.reserve(bytes),
            &mut harness.adapter,
        )
        .unwrap();
        let (_, admitted) = harness.route(&mut quiet);
        quiet.classify_ordinary(&admitted).unwrap();
        harness.ingest(quiet, &admitted);
        let original = harness
            .adapter
            .resolve_birth_cut(&drain.consumption_cut().unwrap(), &harness.producers)
            .unwrap();
        switch.set(mode);
        let stop = (mode == 3).then_some(16);
        let mut raw = RawJointQuantum::collect_bounded_with_adapter(
            &mut drain,
            &harness.rows,
            4_096,
            stop,
            &BirthFault,
            &harness.producers,
            |bytes| harness.pool.reserve(bytes),
            &mut harness.adapter,
        )
        .unwrap();
        let report = harness
            .capture
            .tick_collected_with(&mut harness.io, &mut raw)
            .unwrap();
        assert_eq!(report.calls().count(), 0);
        let (audit, _) = harness.ingest(raw, &admitted);
        assert!(audit.counter_error || audit.malformed_delta != 0 || audit.discarded_delta != 0);
        assert!(
            !harness.adapter.accepts_birth_cut(&original),
            "no clean prefix after mode {mode}"
        );
        switch.set(0);
        assert!(
            harness
                .adapter
                .resolve_birth_cut(&drain.consumption_cut().unwrap(), &harness.producers)
                .is_err(),
            "later healthy reads cannot heal the missing stream at mode {mode}"
        );
    }
}

#[test]
fn joint_birth_recheck_keeps_pending_original_for_actual_h0_publication() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let (row, control, _) =
        publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let mut pending_record = harness.ordinary(ImageIdentity::default(), 0, 0);
    pending_record.event.image.task_cookie = 72;
    harness
        .drain
        .source_mut()
        .push_record(crate::events::record_bytes(&pending_record));
    harness.io.fail_cookie = Some(72);
    let mut pending_raw = harness.collect();
    let pending = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut pending_raw)
        .unwrap();
    let position = pending.awaiting_floor().expect("original pending position");
    assert_eq!(pending.calls().count(), 0);
    assert_eq!(harness.capture.awaiting.len(), 1);
    harness.io.last_health.fault = 1;
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err()
    );
    assert!(
        harness.capture.awaiting.contains_key(&position),
        "a birth read must not consume pending originals into a temporary report"
    );
    let mut resolved = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut pending_raw)
        .unwrap();
    assert_eq!(
        resolved.calls().count(),
        1,
        "actual H0 publishes the original exactly once"
    );
    let call = resolved.calls().next().unwrap();
    assert_eq!(call.position(), Some(position));
    assert_eq!(
        crate::events::record_bytes(call.record()),
        crate::events::record_bytes(&pending_record)
    );
    assert!(
        resolved
            .take_outcomes()
            .iter()
            .any(TickOutcome::is_invalidation)
    );
    assert!(harness.capture.awaiting.is_empty());
}

/// H7 slice D activation: mixed ordinary/lifecycle/object records flow
/// through the session's single retained cursor; a delayed object CALL
/// keeps its exact validated payload and original position once; a
/// no-call tick resolves it; malformed suffix and partial/extra-length
/// twins disclose loss without positive object facts; bare Event
/// consumers are unchanged; stop drains without duplicating the call.
#[test]
fn object_producer_full_record_mixed_cursor_and_pending() {
    use crate::discovery::caller_registry::instance_input::CallEvidence;
    use crate::events::{
        EventDrain, ScriptedRecords, decode, poll_object_records_to_position, record_bytes,
    };
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_CREATE, OBJECT_LAYOUT_LP64, ObjectAttributeListWire, ObjectAttributeWire,
        ObjectCallWire, publish_object_descriptors,
    };

    let descriptors = publish_object_descriptors();
    let function = crate::kinds::function_id("C_CreateObject").expect("Create ordinal");
    assert_eq!(function, 20);
    let index = function + 1;
    assert_eq!(descriptors[index as usize].action, OBJECT_ACTION_CREATE);

    // One exact validated Create tail: observed result handle plus a
    // classified request cell, an inspected request list and empty
    // remainder.
    let tail = ObjectCallWire {
        version: 1,
        bytes: 240,
        descriptor_index: index,
        flags: 0,
        layout: OBJECT_LAYOUT_LP64,
        action: OBJECT_ACTION_CREATE,
        entry_derive: 0,
        reserved0: 0,
        input_handles: [0, 0],
        result_handles: [0xA11CE, 0],
        find_handles: [0; 8],
        input_status: [0, 0],
        result_status: [1, 0],
        find_status: [0; 8],
        find_len: 0,
        find_flags: 0,
        find_valid: 0,
        reserved1: 0,
        requested: [
            ObjectAttributeListWire {
                cells: [
                    ObjectAttributeWire {
                        kind: 1,
                        status: 1,
                        value: 3,
                    },
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                ],
                inspected: 1,
                flags: 1,
                reserved: 0,
            },
            ObjectAttributeListWire::default(),
        ],
        result_attributes: ObjectAttributeListWire::default(),
        reserved2: 0,
    };
    assert_eq!(std::mem::size_of::<ObjectCallWire>(), 240);
    let tail_bytes: [u8; 240] = unsafe { std::mem::transmute(tail) };
    assert!(
        p11scope_ebpf_common::object_wire::validate_object_tail(
            &tail_bytes,
            &descriptors[index as usize]
        ),
        "the scripted tail must validate against its frozen row"
    );

    // Base records reuse the exact routing fixtures; the lifecycle
    // record differs only in its non-CALL type.
    let domain = NativeDomainId::mint();
    let mut io = ScriptIo::new(domain);
    let mut capture = capture(&io);
    io.call(1, 0);
    io.call(1, 0);
    io.call(1, 0);
    let ordinary = io.records.pop_front().expect("ordinary base").base;
    let object_base = io.records.pop_front().expect("object base").base;
    let mut lifecycle = io.records.pop_front().expect("lifecycle base").base;
    lifecycle.event.event_type = p11scope_ebpf_common::event_type::FORK;

    // The single cursor delivers alternating 368/608-byte records in
    // order with no second drain: ordinary, lifecycle, object.
    let mut object_record = record_bytes(&object_base);
    object_record.extend_from_slice(&tail_bytes);
    assert_eq!(object_record.len(), 368 + 240);
    let script = vec![
        record_bytes(&ordinary),
        record_bytes(&lifecycle),
        object_record,
    ];
    let mut drain = EventDrain::over(ScriptedRecords::records(script, 3));
    let mut decoded = Vec::new();
    assert!(
        !drain.poll_object_records(None, &descriptors, |record| {
            decoded.push(record);
            ControlFlow::Continue(())
        }),
        "the scripted source ends after its three records"
    );
    assert_eq!(decoded.len(), 3);
    assert!(decoded[0].object.is_none());
    assert!(decoded[1].object.is_none());
    let carried = decoded[2].object.as_ref().expect("validated object tail");
    assert_eq!(carried.tail_bytes(), &tail_bytes);
    assert_eq!(carried.descriptor_index(), index);
    assert_eq!(drain.malformed(), 0);

    // Malformed suffix (valid prefix, corrupt tail) and
    // partial/extra-length twins disclose loss; nothing decodes.
    let mut bad_suffix = record_bytes(&object_base);
    let mut bad_tail = tail_bytes;
    bad_tail[0] = 2;
    bad_suffix.extend_from_slice(&bad_tail);
    let mut twins = vec![
        bad_suffix,
        vec![9u8; 367],
        vec![9u8; 369],
        vec![9u8; 607],
        vec![9u8; 609],
    ];
    // A truncated valid object record is partial, not a prefix decode.
    twins.push(record_bytes(&object_base)[..367].to_vec());
    let mut spoiled = EventDrain::over(ScriptedRecords::records(twins, 6));
    let mut spoiled_count = 0;
    assert!(
        !spoiled.poll_object_records(None, &descriptors, |_| {
            spoiled_count += 1;
            ControlFlow::Continue(())
        }),
        "the spoiled script ends"
    );
    assert_eq!(spoiled_count, 0);
    assert_eq!(spoiled.malformed(), 6);

    // Bare Event consumers are unchanged: 368 decodes, every other
    // selected form refuses without a tail read.
    assert!(decode(&record_bytes(&ordinary)).is_some());
    let mut full = record_bytes(&object_base);
    full.extend_from_slice(&tail_bytes);
    assert!(decode(&full).is_none());
    assert!(decode(&vec![9u8; 607]).is_none());
    assert!(decode(&vec![9u8; 609]).is_none());

    // The delayed object CALL: a failing scan parks it in Pending
    // with its payload; the no-call tick resolves it exactly once
    // with its original collection position.
    io.records.extend(decoded);
    io.fail_file = Some(0);
    let parked = capture.tick_with(&mut io).unwrap();
    assert_eq!(parked.collected_calls, 2);
    assert_eq!(
        parked.calls().count(),
        0,
        "failing scans park both calls in Pending"
    );
    assert!(
        parked
            .outcomes()
            .iter()
            .any(|item| matches!(item, TickOutcome::Other(_))),
        "the lifecycle record still reports while calls wait"
    );
    assert_eq!(capture.awaiting.len(), 2);
    io.fail_file = None;
    let resolved = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        resolved.collected_calls, 0,
        "the no-call tick collects none"
    );
    let joined: Vec<_> = resolved.calls().collect();
    assert_eq!(joined.len(), 2, "both parked calls resolve once");
    let object = joined
        .iter()
        .find(|call| call.record().event.event_type == event_type::CALL && call.token() == Some(3))
        .expect("the object CALL resolves at its original position");
    assert_eq!(object.token(), Some(3));
    // A quiet tick emits nothing further: no duplicate delivery.
    let quiet = capture.tick_with(&mut io).unwrap();
    assert_eq!(quiet.calls().count(), 0);
    assert!(capture.awaiting.is_empty());

    // The owned H3 routed call converts move-only with its exact
    // validated payload; the position is the original cursor order.
    let owned: Vec<_> = resolved.into_outcomes().into_iter().collect();
    let mut evidence = None;
    for outcome in owned {
        if let TickOutcome::Call(call) = outcome
            && call.token() == Some(3)
        {
            evidence = CallEvidence::from_routed(call);
        }
    }
    let evidence = evidence.expect("object CALL converts to evidence");
    assert_eq!(evidence.token(), 3);
    assert_eq!(
        evidence
            .object_tail()
            .expect("evidence carries the tail")
            .tail_bytes(),
        &tail_bytes
    );

    // A malformed collection discloses loss and forbids positives.
    io.collection_status = CollectionStatus::Malformed;
    io.call(1, 0);
    let failed = capture.tick_with(&mut io).unwrap();
    assert!(
        failed
            .calls()
            .all(|call| !matches!(call.route(), Route::Joined(_))),
        "malformed collection forbids positive routes"
    );

    // Stop drains once: Stopped is disclosed, nothing is duplicated.
    let stopped = capture.stop();
    assert!(
        stopped.outcomes().iter().any(|item| matches!(
            item,
            TickOutcome::Invalidation(value)
                if matches!(value.scope(), InvalidationScope::Stopped)
        )),
        "stop discloses Stopped"
    );
    assert!(capture.awaiting.is_empty());

    // The stop-time bounded cursor delivers the 608-byte form intact.
    let mut terminal = EventDrain::over(ScriptedRecords::records([full], 1));
    let mut terminal_decoded = Vec::new();
    // The Q stop stands after the one record (8 scripted bytes).
    let (post_q, backlog) =
        poll_object_records_to_position(&mut terminal, 8, None, &descriptors, |record| {
            terminal_decoded.push(record);
            ControlFlow::Continue(())
        })
        .expect("bounded stop drain");
    assert!(!post_q && !backlog);
    assert_eq!(terminal_decoded.len(), 1);
    assert_eq!(
        terminal_decoded[0]
            .object
            .as_ref()
            .expect("stop drain keeps the tail")
            .tail_bytes(),
        &tail_bytes
    );
}
fn stash_watched() -> RetainedInventoryTarget {
    let pins = crate::discovery::identity::test_fixture::real_scan_pin(
        &std::env::current_exe().unwrap(),
        None,
        1,
        "held-test-image",
    );
    pins.retain_inventory_target(PinnedObjectId(0)).unwrap()
}
fn merge_receipt(
    domain: NativeDomainId,
    cookie: u64,
    watched: &RetainedInventoryTarget,
) -> CurrentPartitionReceipt {
    CurrentPartitionReceipt::scripted(
        domain,
        ImageIdentity {
            task_cookie: cookie,
            exec_id: 1,
        },
        Arc::new(PidPin::test_proc_only(4321)),
        Endpoint {
            object: PinnedObjectId(0),
            file_slot: 0,
            offset: 0x1200,
        },
        0,
        watched.share(),
        CompleteEpochs {
            local: 0,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        0,
        Instant::now() + Duration::from_secs(60),
        Vec::new(),
    )
}
#[test]
fn merge_stashed_current_appends_fresh_first() {
    let domain = NativeDomainId::mint();
    let watched = stash_watched();
    let mut report = TickReport::scripted(
        Vec::new(),
        vec![
            merge_receipt(domain, 1, &watched),
            merge_receipt(domain, 2, &watched),
        ],
    );
    let stashed = vec![
        merge_receipt(domain, 3, &watched),
        merge_receipt(domain, 4, &watched),
    ];
    assert_eq!(report.merge_stashed_current(stashed), 0);
    let cookies: Vec<u64> = report
        .current()
        .iter()
        .map(|receipt| receipt.image().task_cookie)
        .collect();
    assert_eq!(
        cookies,
        vec![1, 2, 3, 4],
        "fresh receipts first, stashed appended"
    );
}
#[test]
fn merge_stashed_current_truncates_to_batch_capacity() {
    let domain = NativeDomainId::mint();
    let watched = stash_watched();
    let mut report = TickReport::scripted(Vec::new(), vec![merge_receipt(domain, 0, &watched)]);
    let stashed: Vec<_> = (1..=MAX_INSTANCES as u64)
        .map(|cookie| merge_receipt(domain, cookie, &watched))
        .collect();
    assert_eq!(report.merge_stashed_current(stashed), 1);
    assert_eq!(report.current().len(), MAX_INSTANCES);
    assert_eq!(
        report.current()[0].image().task_cookie,
        0,
        "the fresh receipt survives truncation"
    );
}
#[test]
fn merge_stashed_outcomes_sheds_calls_before_invalidations() {
    let domain = NativeDomainId::mint();
    let call = || {
        let stamp = InstanceStamp::default();
        TickOutcome::Call(RoutedCall::scripted(
            domain,
            DecodedEventRecord {
                joint_resource: None,
                base: event_record_with_routing(
                    p11scope_ebpf_common::Event::default(),
                    stamp,
                    0x2200,
                ),
                object: None,
            },
            Route::Unknown(UnknownReason::PendingCapacity),
            None,
            Some(1),
        ))
    };
    let invalidation = TickOutcome::Invalidation(Invalidation {
        domain,
        scope: InvalidationScope::FaultEra,
        position: Some(1025),
    });
    assert!(invalidation.is_invalidation());
    assert!(!call().is_invalidation());
    let mut report = TickReport::scripted((0..MAX_INSTANCES).map(|_| call()).collect(), Vec::new());
    assert_eq!(report.merge_stashed_outcomes(vec![invalidation]), 1);
    assert_eq!(report.outcomes().len(), MAX_INSTANCES);
    assert!(
        report
            .outcomes()
            .iter()
            .any(|outcome| matches!(outcome, TickOutcome::Invalidation(_))),
        "the merged invalidation survives a full batch: a call sheds instead"
    );
}

#[test]
fn dropped_batch_shed_counts_unjoined_calls_by_route() {
    // A dropped batch sheds its unjoined calls by route: Unknown under
    // their reason label, Pending under `pending`. Joined calls are
    // already counted in joined and must not shed; invalidations carry
    // no calls.
    let domain = NativeDomainId::mint();
    let call = |route, token| {
        let stamp = InstanceStamp::default();
        TickOutcome::Call(RoutedCall::scripted(
            domain,
            DecodedEventRecord {
                joint_resource: None,
                base: event_record_with_routing(
                    p11scope_ebpf_common::Event::default(),
                    stamp,
                    0x2200,
                ),
                object: None,
            },
            route,
            None,
            Some(token),
        ))
    };
    let outcomes = vec![
        call(Route::Joined(InstanceId::from_raw(1)), 1),
        call(Route::Joined(InstanceId::from_raw(1)), 2),
        call(Route::Unknown(UnknownReason::Unobserved), 3),
        call(Route::Unknown(UnknownReason::Unobserved), 4),
        call(Route::Unknown(UnknownReason::Evicted), 5),
        call(Route::Pending, 6),
        TickOutcome::Invalidation(Invalidation {
            domain,
            scope: InvalidationScope::FaultEra,
            position: Some(1025),
        }),
    ];
    assert_eq!(
        unjoined_shed_counts(&outcomes),
        BTreeMap::from([("evicted", 1), ("pending", 1), ("unobserved", 2),]),
        "joined calls and invalidations shed nothing"
    );
    assert!(
        unjoined_shed_counts(&[]).is_empty(),
        "an empty drop sheds nothing"
    );
}

#[test]
fn tick_report_carries_disposition_inputs() {
    // C5: each tick stamps its allocation watermark and
    // route-waiting floor for the finalizer's disposition evidence.
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 2);
    assert_eq!(report.allocated_below(), capture.next_token);
    assert!(capture.next_token > 1);
    assert_eq!(report.awaiting_floor(), None);
    assert_eq!(report.shed_floor(), None);
    assert!(!report.exhausted());
    // A scan-waiting call holds its allocated position in
    // awaiting: the floor names it while the watermark advances
    // past it.
    capture.limits.scans = 1;
    io.fail_file = Some(1);
    io.semantic_call("C_SignInit", 1, 0);
    let pending = capture.tick_with(&mut io).unwrap();
    assert_eq!(capture.awaiting.len(), 1);
    let token = *capture.awaiting.keys().next().unwrap();
    assert_eq!(pending.awaiting_floor(), Some(token));
    assert_eq!(pending.allocated_below(), capture.next_token);
    assert!(capture.next_token > token);
}

#[test]
fn terminal_stop_report_carries_actual_h0_watermark() {
    let mut capture =
        SemanticCapture::in_domain(NativeDomainId::mint(), TickLimits::default()).unwrap();
    let before = capture.next_token;
    let report = capture.stop();
    assert_eq!(report.outcomes().len(), 1);
    assert_eq!(report.outcomes()[0].position(), Some(before));
    assert_eq!(capture.next_token, before + 1);
    assert_eq!(report.allocated_below(), capture.next_token);
    assert_eq!(report.awaiting_floor(), None);
    assert!(!report.exhausted());

    let repeated = capture.stop();
    assert!(repeated.outcomes().is_empty());
    assert_eq!(repeated.allocated_below(), capture.next_token);
    assert_eq!(capture.next_token, before + 1);
}

fn retained_joint_quantum(
    io: &mut ScriptIo,
) -> (
    crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    crate::events::EventDrain<crate::events::ScriptedRecords>,
    crate::semantics_edge::resources::SemanticResourcePool,
) {
    use crate::events::{EventDrain, EventsDomain, ScriptedRecords, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let limit = records.len();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        ScriptedRecords::records(
            records
                .into_iter()
                .chain([crate::events::event_bytes(&Default::default())]),
            limit,
        ),
        events,
    );
    let pool = SemanticResourcePool::default();
    let quantum = RawJointQuantum::collect(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        limit,
        &Fault,
        &producers,
        |bytes| pool.reserve(bytes),
    )
    .unwrap_or_else(|reason| panic!("actual retained ordinary collection: {reason:?}"));
    (quantum, drain, pool)
}

#[test]
fn joint_collected_leaf_lifecycle_preserves_capacity_then_routes_later_call_once() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::{RawJointQuantum, RawQuantumRefusal};
    struct Arriving(std::rc::Rc<std::cell::RefCell<VecDeque<Vec<u8>>>>);
    impl RecordSource for Arriving {
        fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
            self.0.borrow_mut().pop_front()
        }
    }
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_Sign", 0, 0);
    let call = io.records.pop_front().unwrap();
    let mut lifecycle = call.base;
    lifecycle.event.event_type = event_type::FORK;
    let queue = std::rc::Rc::new(std::cell::RefCell::new(VecDeque::from([record_bytes(
        &lifecycle,
    )])));
    let events = EventsDomain::test_standin(47);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(Arriving(queue.clone()), events);
    let pool = SemanticResourcePool::default();
    let rows = p11scope_ebpf_common::object_wire::publish_object_descriptors();
    let mut quantum =
        RawJointQuantum::collect(&mut drain, &rows, 4_096, &Fault, &producers, |bytes| {
            pool.reserve(bytes)
        })
        .unwrap();
    let capacities = quantum.retained_capacities();
    let charged = pool.snapshot().charged_bytes;
    let first = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert_eq!(first.collected_calls, 0);
    assert!(
        first.outcomes().iter().any(
            |outcome| matches!(outcome, TickOutcome::Other(other) if other.position == Some(1))
        )
    );
    assert_eq!(quantum.pending_h0_records(), 0);
    assert_eq!(quantum.retained_capacities(), capacities);
    // Wait longer than the later H0 pending policy: no provider deadline
    // is created by a lifecycle-only input or empty raw continuation.
    io.now += Duration::from_secs(3);
    assert_eq!(
        quantum
            .continue_collect(&mut drain, &rows, 1_024, &Fault, &producers)
            .unwrap()
            .attempted,
        0
    );
    queue
        .borrow_mut()
        .extend([record_bytes(&call.base), record_bytes(&call.base)]);
    assert_eq!(
        quantum
            .continue_collect(&mut drain, &rows, 1, &Fault, &producers)
            .unwrap()
            .attempted,
        1
    );
    let returned = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert_eq!(returned.collected_calls, 1);
    let routed = returned.calls().next().unwrap();
    assert_eq!(routed.position(), Some(2));
    assert!(matches!(routed.route(), Route::Joined(_)));
    assert_eq!(quantum.retained_capacities(), capacities);
    assert_eq!(pool.snapshot().charged_bytes, charged);
    assert_eq!(
        quantum.continue_collect(&mut drain, &rows, 1, &Fault, &producers),
        Err(RawQuantumRefusal::H0Active)
    );
    assert_eq!(queue.borrow().len(), 1);
    let empty = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert_eq!(empty.collected_calls, 0);
    assert!(empty.calls().next().is_none());
    assert_eq!(queue.borrow().len(), 1);
    assert_eq!(quantum.retained_capacities(), capacities);
    assert_eq!(pool.snapshot().charged_bytes, charged);
}

#[test]
fn joint_collected_leaf_routes_original_records_without_second_collection() {
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let (mut quantum, drain, pool) = retained_joint_quantum(&mut io);
    let held = pool.snapshot().charged_bytes;
    // Today's collect leaf would consume this unrelated record. The new
    // leaf must leave it queued and route only the original cursor values.
    io.semantic_call("C_Sign", 1, 0);
    let report = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert_eq!(report.calls().count(), 2);
    assert!(report.calls().all(|call| {
        call.endpoint().unwrap().file_slot == 0 && matches!(call.route(), Route::Joined(_))
    }));
    assert_eq!(
        report.calls().map(RoutedCall::position).collect::<Vec<_>>(),
        vec![Some(1), Some(2)]
    );
    assert_eq!(report.allocated_below(), capture.next_token);
    assert_eq!(io.records.len(), 1);
    assert_eq!(drain.source().remaining(), 1);
    assert_eq!(pool.snapshot().charged_bytes, held);
}

fn joint_collected_pending_case(expire: bool) {
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.limits.scans = 0;
    io.semantic_call("C_SignInit", 0, 0);
    let (mut quantum, drain, pool) = retained_joint_quantum(&mut io);
    let held = pool.snapshot().charged_bytes;
    let pending = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert_eq!(capture.awaiting.len(), 1);
    assert_eq!(pending.awaiting_floor(), Some(1));
    assert_eq!(pending.allocated_below(), 2);
    assert_eq!(pending.calls().count(), 0);
    capture.limits.scans = 1;
    io.semantic_call("C_Sign", 1, 0);
    if expire {
        io.now += capture.limits.pending_for;
    }
    let resolved = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert!(capture.awaiting.is_empty());
    assert_eq!(resolved.calls().count(), 1);
    let call = resolved.calls().next().unwrap();
    assert_eq!(call.position(), Some(1));
    assert_eq!(call.endpoint().unwrap().file_slot, 0);
    if expire {
        assert_eq!(call.route(), Route::Unknown(UnknownReason::Unobserved));
    } else {
        assert!(matches!(call.route(), Route::Joined(_)));
    }
    assert_eq!(resolved.awaiting_floor(), None);
    assert_eq!(resolved.allocated_below(), 2);
    assert_eq!(io.records.len(), 1);
    assert_eq!(drain.source().remaining(), 1);
    assert_eq!(pool.snapshot().charged_bytes, held);
}

#[test]
fn joint_collected_leaf_pending_success_keeps_original_quantum() {
    joint_collected_pending_case(false);
}

#[test]
fn joint_collected_leaf_pending_timeout_keeps_original_quantum() {
    joint_collected_pending_case(true);
}

#[test]
fn joint_collected_leaf_foreign_quantum_is_nonconsuming() {
    let mut source = ScriptIo::small(NativeDomainId::mint());
    source.semantic_call("C_SignInit", 0, 0);
    let (mut quantum, drain, _pool) = retained_joint_quantum(&mut source);
    let mut foreign_io = ScriptIo::small(NativeDomainId::mint());
    let mut foreign = capture(&foreign_io);
    foreign_io.semantic_call("C_Sign", 1, 0);
    assert!(
        foreign
            .tick_collected_with(&mut foreign_io, &mut quantum)
            .is_err()
    );
    assert_eq!(foreign.next_token, 1);
    assert!(foreign.awaiting.is_empty());
    assert_eq!(foreign_io.records.len(), 1);
    assert_eq!(quantum.pending_h0_records(), 1);
    assert_eq!(drain.source().remaining(), 1);
    let mut actual = capture(&source);
    let report = actual
        .tick_collected_with(&mut source, &mut quantum)
        .unwrap();
    assert_eq!(report.calls().count(), 1);
    assert!(matches!(
        report.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
}

#[test]
fn joint_collected_leaf_pending_fault_preserves_original_call_position() {
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.limits.scans = 0;
    io.semantic_call("C_SignInit", 0, 0);
    let (mut quantum, drain, pool) = retained_joint_quantum(&mut io);
    let held = pool.snapshot().charged_bytes;
    let pending = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert_eq!(pending.awaiting_floor(), Some(1));
    io.last_health.fault = 1;
    io.semantic_call("C_Sign", 1, 1);
    let lost = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert!(capture.awaiting.is_empty());
    assert_eq!(lost.calls().count(), 1);
    let call = lost.calls().next().unwrap();
    assert_eq!(call.position(), Some(1));
    assert_eq!(call.route(), Route::Unknown(UnknownReason::FaultEra));
    assert_eq!(lost.awaiting_floor(), None);
    assert_eq!(io.records.len(), 1);
    assert_eq!(drain.source().remaining(), 1);
    assert_eq!(pool.snapshot().charged_bytes, held);
}

#[test]
fn collected_transient_discard_fails_its_quantum_then_recovers() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// One lost reservation behind genuine records, like ring pressure:
    /// the drain reports the loss only after the queued bytes.
    struct DiscardingRecords {
        queue: VecDeque<Vec<u8>>,
        discarded: u64,
    }
    impl RecordSource for DiscardingRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            if let Some(record) = self.queue.pop_front() {
                return Some(record);
            }
            self.discarded = 1;
            None
        }
        fn discarded(&self) -> u64 {
            self.discarded
        }
    }
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    // Prime: a healthy quantum binds and joins, fault era 0.
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let (mut primed, _, _) = retained_joint_quantum(&mut io);
    let joined = capture.tick_collected_with(&mut io, &mut primed).unwrap();
    assert_eq!(joined.calls().count(), 2);
    assert!(
        joined
            .calls()
            .all(|call| matches!(call.route(), Route::Joined(_)))
    );
    // Failed quantum: one genuine call behind one discarded reservation.
    io.semantic_call("C_Sign", 0, 0);
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        DiscardingRecords {
            queue: records.into(),
            discarded: 0,
        },
        events,
    );
    let pool = SemanticResourcePool::default();
    let mut failed = RawJointQuantum::collect(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        4_096,
        &Fault,
        &producers,
        |bytes| pool.reserve(bytes),
    )
    .unwrap();
    let shed = capture.tick_collected_with(&mut io, &mut failed).unwrap();
    assert_eq!(shed.calls().count(), 1);
    assert_eq!(
        shed.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert!(
        shed.outcomes().iter().any(|outcome| matches!(
            outcome,
            TickOutcome::Invalidation(loss)
                if matches!(loss.scope(), InvalidationScope::CoverageFailed)
        )),
        "the failed quantum discloses its coverage loss"
    );
    // Recovery: the next healthy quantum audits, re-scans, and joins.
    // Its call carries the unchanged era: a bounded loss raises nothing,
    // so production post-loss records keep era 0 (BPF stamps the live cell).
    io.semantic_call("C_Sign", 0, 0);
    let (mut healed, _, _) = retained_joint_quantum(&mut io);
    let recovered = capture.tick_collected_with(&mut io, &mut healed).unwrap();
    assert!(
        !capture.image_failed,
        "a bounded per-quantum loss must not latch coverage"
    );
    assert_eq!(recovered.calls().count(), 1);
    assert!(
        matches!(recovered.calls().next().unwrap().route(), Route::Joined(_)),
        "the post-loss quantum joins against a fresh observation"
    );
}

#[test]
fn first_failed_quantum_audit_latches_the_failing_audit_only() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// One lost reservation behind genuine records, like ring pressure:
    /// the drain reports the loss only after the queued bytes.
    struct DiscardingRecords {
        queue: VecDeque<Vec<u8>>,
        discarded: u64,
    }
    impl RecordSource for DiscardingRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            if let Some(record) = self.queue.pop_front() {
                return Some(record);
            }
            self.discarded = 1;
            None
        }
        fn discarded(&self) -> u64 {
            self.discarded
        }
    }
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    // Healthy first: nothing latches.
    io.semantic_call("C_SignInit", 0, 0);
    let (mut primed, _, _) = retained_joint_quantum(&mut io);
    capture.tick_collected_with(&mut io, &mut primed).unwrap();
    assert!(
        capture.first_failed_quantum_audit_for_test().is_none(),
        "a healthy quantum must not latch a failure audit"
    );
    // Failed quantum: the latch fires with the failing audit.
    io.semantic_call("C_Sign", 0, 0);
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        DiscardingRecords {
            queue: records.into(),
            discarded: 0,
        },
        events,
    );
    let pool = SemanticResourcePool::default();
    let mut failed = RawJointQuantum::collect(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        4_096,
        &Fault,
        &producers,
        |bytes| pool.reserve(bytes),
    )
    .unwrap();
    capture.tick_collected_with(&mut io, &mut failed).unwrap();
    let audit = capture
        .first_failed_quantum_audit_for_test()
        .expect("a failed quantum latches its audit");
    assert_eq!(audit.discarded_delta, 1);
    assert_eq!(audit.malformed_delta, 0);
    assert!(!audit.counter_error);
    assert!(audit.fault_error.is_none());
    // Recovery: a later healthy quantum must not overwrite the latch.
    io.semantic_call("C_Sign", 0, 1);
    let (mut healed, _, _) = retained_joint_quantum(&mut io);
    capture.tick_collected_with(&mut io, &mut healed).unwrap();
    let audit = capture
        .first_failed_quantum_audit_for_test()
        .expect("the first failure sticks");
    assert_eq!(
        audit.discarded_delta, 1,
        "later healthy quanta must not overwrite the first failure"
    );
}

#[test]
fn collected_bounded_loss_sheds_scoped_without_fault_raise_then_recovers() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// One lost reservation behind genuine records, like ring pressure:
    /// the drain reports the loss only after the queued bytes.
    struct DiscardingRecords {
        queue: VecDeque<Vec<u8>>,
        discarded: u64,
    }
    impl RecordSource for DiscardingRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            if let Some(record) = self.queue.pop_front() {
                return Some(record);
            }
            self.discarded = 1;
            None
        }
        fn discarded(&self) -> u64 {
            self.discarded
        }
    }
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    // Prime: a healthy quantum binds and joins, fault era 0.
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let (mut primed, _, _) = retained_joint_quantum(&mut io);
    let joined = capture.tick_collected_with(&mut io, &mut primed).unwrap();
    assert_eq!(joined.calls().count(), 2);
    assert!(
        joined
            .calls()
            .all(|call| matches!(call.route(), Route::Joined(_)))
    );
    assert_eq!(io.raises, 0, "a healthy quantum raises nothing");
    // Failed quantum: one genuine call behind one discarded reservation.
    // The bounded loss sheds scoped (this tick only) WITHOUT a global
    // fault raise: short-lived churn must not void every joint domain.
    io.semantic_call("C_Sign", 0, 0);
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        DiscardingRecords {
            queue: records.into(),
            discarded: 0,
        },
        events,
    );
    let pool = SemanticResourcePool::default();
    let mut failed = RawJointQuantum::collect(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        4_096,
        &Fault,
        &producers,
        |bytes| pool.reserve(bytes),
    )
    .unwrap();
    let shed = capture.tick_collected_with(&mut io, &mut failed).unwrap();
    assert_eq!(shed.calls().count(), 1);
    assert_eq!(
        shed.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert!(
        shed.outcomes().iter().any(|outcome| matches!(
            outcome,
            TickOutcome::Invalidation(loss)
                if matches!(loss.scope(), InvalidationScope::CoverageFailed)
        )),
        "the failed quantum discloses its coverage loss"
    );
    assert_eq!(
        io.raises, 0,
        "a bounded per-quantum loss must not raise the global fault"
    );
    assert!(
        !capture.image_failed,
        "a bounded per-quantum loss must not latch coverage"
    );
    // Recovery: the next healthy quantum audits, re-scans, and joins.
    // Its call carries the unchanged era: a bounded loss raises nothing,
    // so production post-loss records keep era 0 (BPF stamps the live cell).
    io.semantic_call("C_Sign", 0, 0);
    let (mut healed, _, _) = retained_joint_quantum(&mut io);
    let recovered = capture.tick_collected_with(&mut io, &mut healed).unwrap();
    assert_eq!(recovered.calls().count(), 1);
    assert!(
        matches!(recovered.calls().next().unwrap().route(), Route::Joined(_)),
        "the post-loss quantum joins against a fresh observation"
    );
    assert_eq!(io.raises, 0, "recovery raises nothing either");
}

#[test]
fn collected_permanent_failure_still_raises_fault() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// A producer-protocol violation: the reader counter is saturated,
    /// so no lost-history bound can be established from this audit.
    struct SaturatedRecords {
        queue: VecDeque<Vec<u8>>,
    }
    impl RecordSource for SaturatedRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            self.queue.pop_front()
        }
        fn discarded(&self) -> u64 {
            u64::MAX
        }
    }
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let (mut primed, _, _) = retained_joint_quantum(&mut io);
    let joined = capture.tick_collected_with(&mut io, &mut primed).unwrap();
    assert_eq!(joined.calls().count(), 2);
    assert_eq!(io.raises, 0, "a healthy quantum raises nothing");
    // Unbounded failure: no lost-history bound is provable, so the
    // permanent path still raises the global fault and latches.
    io.semantic_call("C_Sign", 0, 0);
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        SaturatedRecords {
            queue: records.into(),
        },
        events,
    );
    let pool = SemanticResourcePool::default();
    let mut failed = RawJointQuantum::collect(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        4_096,
        &Fault,
        &producers,
        |bytes| pool.reserve(bytes),
    )
    .unwrap();
    let shed = capture.tick_collected_with(&mut io, &mut failed).unwrap();
    assert_eq!(shed.calls().count(), 1);
    assert!(
        capture.image_failed,
        "an unbounded failure latches coverage permanently"
    );
    assert!(
        io.raises >= 1,
        "an unbounded failure still raises the global fault"
    );
}

#[test]
fn collected_counter_error_stays_a_permanent_coverage_failure() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// A producer-protocol violation: the reader counter is saturated,
    /// so no lost-history bound can be established from this audit.
    struct SaturatedRecords {
        queue: VecDeque<Vec<u8>>,
    }
    impl RecordSource for SaturatedRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            self.queue.pop_front()
        }
        fn discarded(&self) -> u64 {
            u64::MAX
        }
    }
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    // Prime: a healthy quantum binds and joins, fault era 0.
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let (mut primed, _, _) = retained_joint_quantum(&mut io);
    let joined = capture.tick_collected_with(&mut io, &mut primed).unwrap();
    assert_eq!(joined.calls().count(), 2);
    assert!(
        joined
            .calls()
            .all(|call| matches!(call.route(), Route::Joined(_)))
    );
    // Failed quantum: one genuine call behind a saturated counter.
    io.semantic_call("C_Sign", 0, 0);
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        SaturatedRecords {
            queue: records.into(),
        },
        events,
    );
    let pool = SemanticResourcePool::default();
    let mut failed = RawJointQuantum::collect(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        4_096,
        &Fault,
        &producers,
        |bytes| pool.reserve(bytes),
    )
    .unwrap();
    let shed = capture.tick_collected_with(&mut io, &mut failed).unwrap();
    assert_eq!(shed.calls().count(), 1);
    assert_eq!(
        shed.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert!(
        shed.outcomes().iter().any(|outcome| matches!(
            outcome,
            TickOutcome::Invalidation(loss)
                if matches!(loss.scope(), InvalidationScope::CoverageFailed)
        )),
        "the failed quantum discloses its coverage loss"
    );
    assert!(
        capture.image_failed,
        "an unprovable counter must latch coverage: a producer-protocol \
         violation must not clear after one tick"
    );
    // No recovery: the next healthy quantum still sheds, exactly as
    // under permanent coverage failure.
    io.semantic_call("C_Sign", 0, 1);
    let (mut healed, _, _) = retained_joint_quantum(&mut io);
    let refused = capture.tick_collected_with(&mut io, &mut healed).unwrap();
    assert_eq!(refused.calls().count(), 1);
    assert_eq!(
        refused.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault),
        "the post-loss quantum must not join once the counter error latched coverage"
    );
}

#[test]
fn collected_fault_read_error_stays_a_permanent_coverage_failure() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::FaultReadError;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// The fault cell reads once (the drain bracket opens at era 0),
    /// then fails: fault eras are unprovable from here on.
    struct FailingFault {
        reads: Cell<u32>,
        error: FaultReadError,
    }
    impl crate::semantics_objects::journal::FaultEpoch for FailingFault {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            let reads = self.reads.get();
            self.reads.set(reads + 1);
            if reads == 0 { Ok(0) } else { Err(self.error) }
        }
    }
    struct QueueRecords {
        queue: VecDeque<Vec<u8>>,
    }
    impl RecordSource for QueueRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            self.queue.pop_front()
        }
    }
    for error in [FaultReadError::Unreadable, FaultReadError::Saturated] {
        let mut io = ScriptIo::small(NativeDomainId::mint());
        let mut capture = capture(&io);
        // Prime: a healthy quantum binds and joins, fault era 0.
        io.semantic_call("C_SignInit", 0, 0);
        io.semantic_call("C_Sign", 0, 0);
        let (mut primed, _, _) = retained_joint_quantum(&mut io);
        let joined = capture.tick_collected_with(&mut io, &mut primed).unwrap();
        assert_eq!(joined.calls().count(), 2);
        assert!(
            joined
                .calls()
                .all(|call| matches!(call.route(), Route::Joined(_))),
            "{error:?}: the prime joins"
        );
        assert_eq!(io.raises, 0, "{error:?}: a healthy quantum raises nothing");
        // Failed quantum: one genuine call behind a fault-cell read
        // error. Fault eras are unprovable, so the permanent path
        // still raises the global fault and latches.
        io.semantic_call("C_Sign", 0, 0);
        let records: Vec<_> = io
            .records
            .drain(..)
            .map(|record| record_bytes(&record.base))
            .collect();
        let events = EventsDomain::test_standin(0xef01);
        let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
        let mut drain = EventDrain::over_domain(
            QueueRecords {
                queue: records.into(),
            },
            events,
        );
        let pool = SemanticResourcePool::default();
        let fault = FailingFault {
            reads: Cell::new(0),
            error,
        };
        let mut failed = RawJointQuantum::collect(
            &mut drain,
            &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
            4_096,
            &fault,
            &producers,
            |bytes| pool.reserve(bytes),
        )
        .unwrap();
        assert_eq!(
            failed.collection_audit_for_test().fault_error,
            Some(error),
            "{error:?}: the audit records the fault read error"
        );
        let shed = capture.tick_collected_with(&mut io, &mut failed).unwrap();
        assert_eq!(shed.calls().count(), 1);
        assert_eq!(
            shed.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::CoverageFault)
        );
        assert!(
            shed.outcomes().iter().any(|outcome| matches!(
                outcome,
                TickOutcome::Invalidation(loss)
                    if matches!(loss.scope(), InvalidationScope::CoverageFailed)
            )),
            "the failed quantum discloses its coverage loss"
        );
        assert!(
            capture.image_failed,
            "{error:?}: an unreadable fault cell must latch coverage permanently"
        );
        assert!(
            io.raises >= 1,
            "{error:?}: an unreadable fault cell still raises the global fault"
        );
        // No recovery: the next healthy quantum still sheds, exactly as
        // under permanent coverage failure.
        io.semantic_call("C_Sign", 0, 1);
        let (mut healed, _, _) = retained_joint_quantum(&mut io);
        let refused = capture.tick_collected_with(&mut io, &mut healed).unwrap();
        assert_eq!(refused.calls().count(), 1);
        assert_eq!(
            refused.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::CoverageFault),
            "{error:?}: the post-loss quantum must not join once the fault error latched coverage"
        );
    }
}

#[test]
fn merge_stash_records_shed_floor_and_exhaustion() {
    // C5: merged-overflow sheds record their minimum position; a
    // shed outcome without a position records exhaustion.
    let domain = NativeDomainId::mint();
    let call = |token: Option<u64>| {
        let stamp = InstanceStamp::default();
        TickOutcome::Call(RoutedCall::scripted(
            domain,
            DecodedEventRecord {
                joint_resource: None,
                base: event_record_with_routing(
                    p11scope_ebpf_common::Event::default(),
                    stamp,
                    0x2200,
                ),
                object: None,
            },
            Route::Unknown(UnknownReason::PendingCapacity),
            None,
            token,
        ))
    };
    let mut report = TickReport::scripted(
        (0..MAX_INSTANCES)
            .map(|n| call(Some(100 + n as u64)))
            .collect(),
        Vec::new(),
    );
    assert_eq!(
        report.merge_stashed_outcomes(vec![call(Some(200)), call(Some(201))]),
        2
    );
    assert_eq!(report.shed_floor(), Some(100));
    assert!(!report.exhausted());
    // A full invalidation batch sheds the stashed positive: an
    // unpositioned shed records exhaustion.
    let invalidation = || {
        TickOutcome::Invalidation(Invalidation {
            domain,
            scope: InvalidationScope::FaultEra,
            position: Some(300),
        })
    };
    let mut report = TickReport::scripted(
        (0..MAX_INSTANCES).map(|_| invalidation()).collect(),
        Vec::new(),
    );
    assert_eq!(report.merge_stashed_outcomes(vec![call(None)]), 1);
    assert!(report.exhausted());
}
fn retain_scripted_event_cursor(io: &mut ScriptIo) {
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| crate::events::record_bytes(&record.base))
        .collect();
    let bound = records.len();
    io.event_drain = Some(crate::events::EventDrain::over(
        crate::events::ScriptedRecords::records(records, bound),
    ));
}

#[test]
fn live_discovery_read_error_is_sticky_until_h0_consumes_the_events_prefix() {
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    io.call(1, 0);
    retain_scripted_event_cursor(&mut io);
    capture.service_live_discovery_with(|| anyhow::bail!("owned DISCOVERY unavailable"));
    capture.service_live_discovery_with(|| Ok(None));
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert!(report.outcomes().iter().any(|outcome| matches!(
        outcome,
        TickOutcome::Invalidation(loss) if matches!(loss.scope(), InvalidationScope::CoverageFailed)
    )));
    assert_eq!(io.event_drain.as_ref().unwrap().source().remaining(), 0);
}

#[test]
fn live_discovery_malformed_is_sticky_until_h0_consumes_the_events_prefix() {
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    io.call(1, 0);
    retain_scripted_event_cursor(&mut io);
    let mut discovery = crate::events::DiscoveryDrain::over(
        crate::events::ScriptedRecords::records(vec![vec![0]], 1),
    );
    capture.service_live_discovery_with(|| Ok(discovery.dequeue()));
    capture.service_live_discovery_with(|| Ok(None));
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert_eq!(discovery.source().remaining(), 0);
    assert_eq!(io.event_drain.as_ref().unwrap().source().remaining(), 0);
}

fn prime(capture: &mut SemanticCapture, io: &mut ScriptIo) -> Route {
    io.call(1, 0);
    let report = capture.tick_with(io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(capture.router.ranges_retained(), 2);
    assert!(matches!(
        report.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    report.calls().next().unwrap().route()
}
#[test]
fn healthy_nonempty_tick_and_cached_join_use_one_instance() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let joined = prime(&mut capture, &mut io);
    io.call(1, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(report.calls().next().unwrap().route(), joined);
    let call = report.calls().next().unwrap();
    assert_eq!(call.position(), call.token());
    assert_eq!(call.domain(), io.domain);
    let endpoint = call.endpoint().expect("retained owned endpoint");
    assert_eq!(endpoint.file_slot, 0);
    assert_eq!(endpoint.offset, 0x1200);
    assert_eq!(capture.router.instances_minted(), 1);
}
#[test]
fn exit_tick_collected_call_joins_before_terminal_retirement() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let joined = prime(&mut capture, &mut io);
    // The primed task exits before this tick: swap its binding pin
    // for one on an exited process, so the terminal sweep retires
    // it in the same tick that collects the call below.
    let mut child = std::process::Command::new("/usr/bin/true")
        .spawn()
        .expect("spawn true");
    let pid = child.id();
    let exited_pin = Arc::new(PidPin::test_pidfd_only(pid));
    child.wait().expect("reap true");
    assert!(
        exited_pin.wait_ready(Some(Duration::ZERO)).unwrap_or(false),
        "exited pin must read ready"
    );
    capture.bindings.get_mut(&1).expect("primed binding").pin = exited_pin;
    io.call(1, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(
        report.calls().next().unwrap().route(),
        joined,
        "an already-collected call must join before the exit retires its image"
    );
}
#[test]
fn exit_tick_keeps_never_scanned_key_pending_until_expiry() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    // A second key of the same task never scans: its job keeps failing.
    io.fail_file = Some(1);
    io.semantic_call("C_Sign", 1, 0);
    let pending_tick = capture.tick_with(&mut io).unwrap();
    assert!(
        pending_tick.calls().next().is_none(),
        "the unscanned key stays pending"
    );
    assert_eq!(capture.router.pending_len(), 1);
    // The task exits before the key's first scan admits it: swap its
    // binding pin for one on an exited process.
    let mut child = std::process::Command::new("/usr/bin/true")
        .spawn()
        .expect("spawn true");
    let pid = child.id();
    let exited_pin = Arc::new(PidPin::test_pidfd_only(pid));
    child.wait().expect("reap true");
    assert!(
        exited_pin.wait_ready(Some(Duration::ZERO)).unwrap_or(false),
        "exited pin must read ready"
    );
    capture.bindings.get_mut(&1).expect("primed binding").pin = exited_pin;
    let exit_tick = capture.tick_with(&mut io).unwrap();
    assert!(
        exit_tick.outcomes().iter().any(|o| matches!(
            o,
            TickOutcome::Invalidation(i)
                if matches!(i.scope(), InvalidationScope::TaskRetired(1))
        )),
        "the exit still retires the task"
    );
    assert!(
        exit_tick.calls().next().is_none(),
        "a never-scanned key stays pending across retirement, never sheds as retired"
    );
    assert_eq!(capture.router.pending_len(), 1);
    // Past its job deadline the kept call ends as a counted refusal.
    io.advance_now(Duration::from_secs(3));
    let shed_tick = capture.tick_with(&mut io).unwrap();
    let shed: Vec<_> = shed_tick.calls().collect();
    assert_eq!(shed.len(), 1);
    assert_eq!(shed[0].route(), Route::Unknown(UnknownReason::Unobserved));
}
/// A call shaped like `ScriptIo::semantic_call` for any cookie: the
/// endpoint slot, file stamps and entry IP moved to `file` (C_Sign
/// shape), so the scan ranges prove it like the fixture's own file.
fn call_file(io: &mut ScriptIo, cookie: u64, file: u32) {
    io.call(cookie, 0);
    let record = io.records.back_mut().unwrap();
    record.base.event.slot = file * 2 + 1;
    record.base.continuity.entry_stamp.file_slot_plus1 = (file + 1) as u16;
    record.base.continuity.return_stamp.file_slot_plus1 = (file + 1) as u16;
    record.base.continuity.entry_ip += u64::from(file) * 0x4000 + 0x100;
}
#[test]
fn bound_held_key_scans_once_its_pin_arrives() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    // Every process counts as post-attach: pin-less calls hold for the
    // imminent binding instead of shedding.
    capture.retention_attach_ticks = Some(0);
    prime(&mut capture, &mut io);
    // A second key of the bound task holds pin-less: no job queued.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    assert!(capture.jobs.is_empty());
    // The pin arrives with no new calls: the held key still scans.
    io.targets_absent = false;
    let admitted = capture.tick_with(&mut io).unwrap();
    let joined: Vec<_> = admitted.calls().collect();
    assert_eq!(joined.len(), 1);
    assert!(
        matches!(joined[0].route(), Route::Joined(_)),
        "a bound held key scans once its pin arrives, without waiting for new calls"
    );
}
#[test]
fn bound_held_requeue_is_bounded_per_pass_and_resumes() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention_attach_ticks = Some(0);
    capture.limits.scans = 1;
    // Bind two tasks under distinct pins (one pin per task, as the
    // coordinator's custody Arcs arrive).
    let pin_a = io.pin.clone();
    let pin_b = Arc::new(PidPin::open(std::process::id()).unwrap());
    io.pin = pin_a.clone();
    io.call(1, 0);
    let primed = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        primed.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    io.pin = pin_b.clone();
    io.call(2, 0);
    let primed = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        primed.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    assert_eq!(capture.bindings.len(), 2);
    // Hold one more key per task pin-less.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    call_file(&mut io, 2, 1);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 2);
    assert!(capture.jobs.is_empty());
    io.targets_absent = false;
    // One admission per pass (the scan bound), resuming across passes;
    // each pass serves its key's own pin.
    io.pin = pin_a.clone();
    let first = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        first
            .calls()
            .filter(|call| matches!(call.route(), Route::Joined(_)))
            .count(),
        1,
        "the first pass admits one held key"
    );
    assert_eq!(capture.router.pending_len(), 1);
    io.pin = pin_b.clone();
    let second = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        second
            .calls()
            .filter(|call| matches!(call.route(), Route::Joined(_)))
            .count(),
        1,
        "the resume pass admits the remaining held key"
    );
    assert_eq!(capture.router.pending_len(), 0);
    assert_eq!(
        first.scans + second.scans,
        2,
        "each held key scans exactly once (no double queueing)"
    );
}
#[test]
fn held_requeue_skips_retired_keys_and_admits_live_ones() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention_attach_ticks = Some(0);
    // Bind two tasks under distinct pins (one pin per task, as the
    // coordinator's custody Arcs arrive).
    let pin_b = Arc::new(PidPin::open(std::process::id()).unwrap());
    prime(&mut capture, &mut io);
    io.pin = pin_b.clone();
    io.call(2, 0);
    let primed = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        primed.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    assert_eq!(capture.bindings.len(), 2);
    // A second key of each bound task holds pin-less.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    call_file(&mut io, 2, 1);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 2);
    // Task 1 exits before its held key scans: swap its binding pin for
    // one on an exited process.
    let mut child = std::process::Command::new("/usr/bin/true")
        .spawn()
        .expect("spawn true");
    let pid = child.id();
    let exited_pin = Arc::new(PidPin::test_pidfd_only(pid));
    child.wait().expect("reap true");
    assert!(
        exited_pin.wait_ready(Some(Duration::ZERO)).unwrap_or(false),
        "exited pin must read ready"
    );
    capture.bindings.get_mut(&1).expect("primed binding").pin = exited_pin;
    io.targets_absent = false;
    let exit_tick = capture.tick_with(&mut io).unwrap();
    assert!(
        exit_tick.outcomes().iter().any(|o| matches!(
            o,
            TickOutcome::Invalidation(i)
                if matches!(i.scope(), InvalidationScope::TaskRetired(1))
        )),
        "the exit still retires the task"
    );
    // The live task's held key scans and joins; the retired task's held
    // key stays pending with no wasted scan job.
    assert!(
        exit_tick
            .calls()
            .any(|call| call.image().task_cookie == 2 && matches!(call.route(), Route::Joined(_))),
        "the live held key joins once its pin arrives"
    );
    assert_eq!(capture.router.pending_len(), 1);
    assert!(
        capture.jobs.is_empty(),
        "no scan job is queued for a retired held key"
    );
}
#[test]
fn held_requeue_admits_bound_key_when_bindings_full() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention_attach_ticks = Some(0);
    prime(&mut capture, &mut io);
    // A second key of the bound task holds pin-less.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    // Bindings fill while the key waits (another task binds): the
    // bound key still requeues, since the accept path skips its
    // bindings check for an already-bound task.
    capture.limits.bindings = 1;
    io.targets_absent = false;
    let admitted = capture.tick_with(&mut io).unwrap();
    let joined: Vec<_> = admitted.calls().collect();
    assert_eq!(joined.len(), 1);
    assert!(
        matches!(joined[0].route(), Route::Joined(_)),
        "a bound held key is not starved by a full bindings table"
    );
}
#[test]
fn held_requeue_ignores_never_bound_keys() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention_attach_ticks = Some(0);
    // A never-bound task's burst holds pin-less.
    io.targets_absent = true;
    io.call(1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    // The pin arrives, but no binding proves the pin-to-task link (pid
    // reuse, exec): the burst stays held, never scanned under it.
    io.targets_absent = false;
    let unbound = capture.tick_with(&mut io).unwrap();
    assert!(
        unbound.calls().next().is_none(),
        "a never-bound burst is never scanned under a late pin"
    );
    assert_eq!(capture.router.pending_len(), 1);
    assert!(
        capture.jobs.is_empty(),
        "no scan job is queued for a never-bound held key"
    );
}
#[test]
fn held_requeue_advances_past_unbound_dud_to_bound_tail() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention_attach_ticks = Some(0);
    capture.limits.scans = 1;
    prime(&mut capture, &mut io);
    // A never-bound dud (lower token) plus a bound tail (higher token)
    // hold pin-less.
    io.targets_absent = true;
    io.call(99, 0);
    io.semantic_call("C_Sign", 1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 2);
    assert!(capture.jobs.is_empty());
    assert_eq!(held.held_requeue_skips[HELD_REQUEUE_SKIP_UNBOUND], 1);
    // Pins still absent: the pass resumes past the dud and names the
    // tail's pin-less wait. The transient wait does not advance the
    // cursor, so the next pass retries the tail.
    let absent = capture.tick_with(&mut io).unwrap();
    assert!(absent.calls().next().is_none());
    assert_eq!(absent.held_requeue_skips[HELD_REQUEUE_SKIP_NO_PIN], 1);
    assert_eq!(absent.held_requeue_skips[HELD_REQUEUE_SKIP_UNBOUND], 0);
    // First pass with pins: the tail (retried past the dud) joins.
    io.targets_absent = false;
    let first = capture.tick_with(&mut io).unwrap();
    let joined: Vec<_> = first.calls().collect();
    assert_eq!(joined.len(), 1);
    assert!(
        matches!(joined[0].route(), Route::Joined(_)),
        "a serviceable tail behind a dud joins once its pin arrives"
    );
    assert_eq!(capture.router.pending_len(), 1);
    assert_eq!(first.held_requeue_skips[HELD_REQUEUE_SKIP_UNBOUND], 0);
    // The dud is still skipped by name on later passes.
    let second = capture.tick_with(&mut io).unwrap();
    assert!(second.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    assert_eq!(second.held_requeue_skips[HELD_REQUEUE_SKIP_UNBOUND], 1);
}
#[test]
fn held_requeue_serves_victim_behind_four_duds_at_default_bound() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention_attach_ticks = Some(0);
    assert_eq!(capture.limits.scans, 4);
    prime(&mut capture, &mut io);
    // Four never-bound duds (lower tokens) plus a bound victim hold
    // pin-less. The cursor is reset to the pass start so the first
    // pass meets the duds before the victim (the adversarial order).
    io.targets_absent = true;
    io.call(10, 0);
    io.call(11, 0);
    io.call(12, 0);
    io.call(13, 0);
    io.semantic_call("C_Sign", 1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 5);
    capture.held_requeue_cursor = 0;
    io.targets_absent = false;
    // First pass spends its whole budget on duds; the victim waits.
    let first = capture.tick_with(&mut io).unwrap();
    assert!(first.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 5);
    assert_eq!(first.held_requeue_skips[HELD_REQUEUE_SKIP_UNBOUND], 4);
    // Second pass resumes past the duds: the victim joins.
    let second = capture.tick_with(&mut io).unwrap();
    let joined: Vec<_> = second.calls().collect();
    assert_eq!(joined.len(), 1);
    assert!(
        matches!(joined[0].route(), Route::Joined(_)),
        "a victim behind a full bound of duds joins on the resume pass"
    );
    assert_eq!(capture.router.pending_len(), 4);
}
#[test]
fn held_requeue_skips_retired_rebound_exec_and_admits_live() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention_attach_ticks = Some(0);
    // Bind two tasks under distinct pins.
    let pin_a = io.pin.clone();
    let pin_c = Arc::new(PidPin::open(std::process::id()).unwrap());
    io.pin = pin_a.clone();
    io.call(1, 0);
    let primed = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        primed.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    io.pin = pin_c.clone();
    io.call(3, 0);
    let primed = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        primed.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    assert_eq!(capture.bindings.len(), 2);
    // A second key of each task holds pin-less, jobless.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    call_file(&mut io, 3, 1);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 2);
    assert!(capture.jobs.is_empty());
    // Task 1 exec-rebinds away from its held key: the router retires
    // the old exec image (the held key is never-observed, so it stays
    // pending under the hold) while the cookie stays bound under the
    // successor. This is the accept path's rebind outcome
    // (`retire_image` plus a successor binding); set up directly so the
    // held key stays jobless, isolating the gate's case (a key queued
    // before retirement would skip as already-queued instead).
    let old = ImageIdentity {
        task_cookie: 1,
        exec_id: 1,
    };
    let shed = capture.router.retire_image(old);
    assert!(shed.is_empty(), "never-observed held calls stay pending");
    capture.bindings.get_mut(&1).expect("primed binding").image = ImageIdentity {
        task_cookie: 1,
        exec_id: 2,
    };
    assert!(
        capture.router.is_image_retired(old),
        "the old exec is retired while its cookie stays bound"
    );
    assert!(capture.bindings.contains_key(&1));
    assert_eq!(capture.router.pending_len(), 2);
    // Final pass with pins: the retired old-exec key gets no job while
    // the live key joins; only the live key scans.
    io.targets_absent = false;
    io.pin = pin_c.clone();
    let admitted = capture.tick_with(&mut io).unwrap();
    assert!(
        admitted
            .calls()
            .any(|call| call.image().task_cookie == 3 && matches!(call.route(), Route::Joined(_))),
        "the live held key joins"
    );
    assert_eq!(
        admitted.scans, 1,
        "only the live key scans (no slot waste on the retired key)"
    );
    assert_eq!(
        admitted.held_requeue_skips[HELD_REQUEUE_SKIP_RETIRED], 1,
        "the retired rebound key is counted by name"
    );
    assert!(
        capture.jobs.is_empty(),
        "no scan job is queued for a retired rebound key"
    );
}
#[test]
fn held_requeue_counts_key_with_queued_job() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention_attach_ticks = Some(0);
    prime(&mut capture, &mut io);
    // A new key queues its job while the scan bound is zero, so the
    // job waits unscanned.
    capture.limits.scans = 0;
    io.semantic_call("C_Sign", 1, 0);
    let queued = capture.tick_with(&mut io).unwrap();
    assert!(queued.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    assert_eq!(capture.jobs.len(), 1);
    // Next pass the requeue names the already-queued key and the sweep
    // scans it.
    capture.limits.scans = 4;
    let scanned = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        scanned.held_requeue_skips[HELD_REQUEUE_SKIP_HAS_JOB], 1,
        "an already-queued key is counted by name, not requeued"
    );
    assert!(
        scanned
            .calls()
            .any(|call| matches!(call.route(), Route::Joined(_))),
        "the queued key joins on the next sweep"
    );
    assert_eq!(capture.router.pending_len(), 0);
}
#[test]
fn held_requeue_skips_endpointless_key_and_serves_next() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention_attach_ticks = Some(0);
    capture.limits.scans = 1;
    prime(&mut capture, &mut io);
    // A bound tail holds pin-less.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    // Seed an endpoint-less dud ahead of the tail in token order (a
    // defensive path: collection sheds endpoint-less calls, so only a
    // directly seeded entry reaches the requeue without one).
    let tail_token = *capture.awaiting.keys().next().unwrap();
    assert!(tail_token > 0);
    io.call(99, 0);
    let record = io.records.pop_back().expect("scripted call");
    capture.awaiting.insert(
        tail_token - 1,
        Awaiting {
            record,
            endpoint: None,
            collected_origin: None,
        },
    );
    io.targets_absent = false;
    // First pass names the endpoint-less dud; the tail waits.
    let first = capture.tick_with(&mut io).unwrap();
    assert!(first.calls().next().is_none());
    assert_eq!(first.held_requeue_skips[HELD_REQUEUE_SKIP_NO_ENDPOINT], 1);
    // Second pass resumes past it: the tail joins.
    let second = capture.tick_with(&mut io).unwrap();
    let joined: Vec<_> = second.calls().collect();
    assert_eq!(joined.len(), 1);
    assert!(matches!(joined[0].route(), Route::Joined(_)));
}
#[test]
fn pump_miss_invalidates_before_next_semantic_join_even_when_raise_fails() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    io.raise_fails = true;
    io.health.push_back(Err(scripted_health_error()));
    io.call(1, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert_eq!(io.raises, 1);
    io.last_health.fault = 1;
    io.call(1, 1);
    assert_eq!(
        capture
            .tick_with(&mut io)
            .unwrap()
            .calls()
            .next()
            .unwrap()
            .route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
}
#[test]
fn postscan_fault_rejects_original_fence_then_fresh_call_succeeds() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.health.extend([
        Ok(Health {
            fault: 0,
            sticky: 0,
        }),
        Ok(Health {
            fault: 1,
            sticky: 0,
        }),
    ]);
    io.call(1, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::FaultEra)
    );
    assert_eq!(capture.router.instances_minted(), 0);
    io.call(1, 1);
    let report = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        report.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
}
#[test]
fn unstable_job_cannot_starve_a_healthy_peer() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.fail_cookie = Some(1);
    io.call(1, 0);
    io.call(2, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert!(
        report
            .calls()
            .any(|r| r.image().task_cookie == 2 && matches!(r.route(), Route::Joined(_)))
    );
    assert_eq!(
        io.attempts.iter().map(|a| a.0).collect::<Vec<_>>(),
        vec![1, 2]
    );
}
#[test]
fn original_deadline_expires_on_empty_batch_once() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.fail_cookie = Some(1);
    io.call(1, 0);
    assert!(capture.tick_with(&mut io).unwrap().calls().next().is_none());
    let deadline = capture.jobs[0].deadline;
    io.now = deadline;
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::Unobserved)
    );
    assert!(capture.tick_with(&mut io).unwrap().calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 0);
}
#[test]
fn token_exhaustion_refuses_without_wrap_or_duplicate_outcome() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.next_token = u64::MAX;
    io.call(1, 0);
    io.call(2, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 2);
    assert!(
        report
            .calls()
            .all(|r| r.route() == Route::Unknown(UnknownReason::AuthorityExhausted))
    );
    assert_eq!(capture.next_token, u64::MAX);
    assert_eq!(capture.router.instances_minted(), 0);
}
#[test]
fn deadline_overflow_is_ordinary_permanent_refusal() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.limits.pending_for = Duration::MAX;
    io.call(1, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::AuthorityExhausted)
    );
    assert_eq!(capture.router.instances_minted(), 0);
}
#[test]
fn stop_drains_pending_once_without_late_authority() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.fail_cookie = Some(1);
    io.call(1, 0);
    assert!(capture.tick_with(&mut io).unwrap().calls().next().is_none());
    let stopped = capture.stop();
    assert_eq!(stopped.calls().count(), 1);
    assert_eq!(
        stopped.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::Unobserved)
    );
    assert!(capture.stop().calls().next().is_none());
}
#[test]
fn foreign_session_refuses_before_collection_or_state_mutation() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.domain = NativeDomainId::mint();
    io.call(1, 0);
    assert!(capture.tick_with(&mut io).is_err());
    assert_eq!(io.records.len(), 1);
    assert_eq!(capture.next_token, 1);
    assert_eq!(capture.router.instances_minted(), 0);
}
#[test]
fn refresh_checks_owning_session_and_endpoint_before_scan() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let owner = io.domain;
    io.domain = NativeDomainId::mint();
    assert!(capture.refresh_with(&mut io, pin.clone(), 0).is_err());
    assert!(io.attempts.is_empty());
    io.domain = owner;
    let refused = capture.refresh_with(&mut io, pin.clone(), 99).unwrap();
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Coverage]);
    assert!(io.attempts.is_empty());
    let healthy = capture.refresh_with(&mut io, pin, 0).unwrap();
    assert_eq!(healthy.observations, vec![ObserveOutcome::New]);
    assert_eq!(capture.router.instances_minted(), 1);
    assert_eq!(capture.router.ranges_retained(), 2);
    assert!(healthy.outcomes().is_empty());
}
#[test]
fn refresh_requires_pre_and_post_health_and_original_fence() {
    for before in [true, false] {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        let pin = io.pin.clone();
        if before {
            io.health.push_back(Err(scripted_health_error()));
        } else {
            io.health.extend([
                Ok(io.last_health),
                Ok(Health {
                    fault: 1,
                    sticky: 0,
                }),
            ]);
        }
        let report = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
        assert_eq!(report.scans, usize::from(!before));
        assert!(report.observations.is_empty());
        assert!(capture.bindings.is_empty());
        assert_eq!(capture.router.instances_minted(), 0);
        assert!(
            report
                .outcomes()
                .iter()
                .any(|o| matches!(o, TickOutcome::Invalidation(_)))
        );
        if !before {
            let fresh = capture.refresh_with(&mut io, pin, 0).unwrap();
            assert_eq!(fresh.observations, vec![ObserveOutcome::New]);
            assert_eq!(capture.router.ranges_retained(), 2);
        }
    }
}
#[test]
fn admission_deferral_refusals_clear_when_the_retry_mints_a_receipt() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    // Pass 1: the session has not learned the slot's endpoint yet, so
    // no scan runs and no receipt is minted (the ordering miss).
    io.endpoints = Some(std::collections::BTreeMap::new());
    let missed = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(missed.scans, 0);
    assert_eq!(missed.scan_refusals, vec![ImageQueryRefusal::Coverage]);
    assert!(
        missed.current().is_empty(),
        "no receipt, so admission defers"
    );
    ledger.count_refresh(&pin, 0, &missed, &mut total, &mut counts);
    assert_eq!(total, 1, "an unsettled deferral still counts mid-run");
    // Pass 2: the endpoint is learned but the scan itself refuses
    // (the live pre-cookie shape), still with no receipt.
    io.endpoints.as_mut().unwrap().insert(
        0,
        Endpoint {
            object: PinnedObjectId(0),
            file_slot: 0,
            offset: 0x1200,
        },
    );
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(refused.scans, 1);
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    assert!(
        refused.current().is_empty(),
        "no receipt, so admission defers"
    );
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 2, "both unsettled deferrals count mid-run");
    // Pass 3: the retry mints the receipt, so the endpoint is admitted
    // and neither transient refusal stays a refused endpoint.
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.observations, vec![ObserveOutcome::New]);
    assert_eq!(admitted.current().len(), 1, "the retry mints the receipt");
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(
        total, 0,
        "a minted receipt settles every earlier deferral refusal for the endpoint"
    );
    assert_eq!(counts, [0; 12], "per-reason counts settle with the total");
}
#[test]
fn admission_deferral_refusals_stay_counted_and_named_without_a_receipt() {
    use crate::inventory_semantics::{AdmissionRefusalLedger, scan_refusals_gap_reason};

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    // One ordering miss (slot 99 is never learned) and one scan-ran
    // refusal (slot 0), with no successful retry for either endpoint.
    let missed = capture.refresh_with(&mut io, pin.clone(), 99).unwrap();
    assert_eq!(missed.scans, 0);
    assert_eq!(missed.scan_refusals, vec![ImageQueryRefusal::Coverage]);
    ledger.count_refresh(&pin, 99, &missed, &mut total, &mut counts);
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(refused.scans, 1);
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 2, "never-admitted endpoints stay refused");
    assert_eq!(
        scan_refusals_gap_reason(&counts),
        Some("2 scan refusals (coverage=1 unstable=1)".to_string()),
        "the refusals stay named per reason"
    );
    // A later receipt for slot 0 settles only slot 0: the never-learned
    // slot 99 stays counted and named.
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin, 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    ledger.count_refresh(
        &admitted.current()[0].original_pin().clone(),
        0,
        &admitted,
        &mut total,
        &mut counts,
    );
    assert_eq!(total, 1, "only the admitted endpoint settles");
    assert_eq!(
        scan_refusals_gap_reason(&counts),
        Some("1 scan refusals (coverage=1)".to_string()),
        "the never-admitted endpoint stays named"
    );
}
#[test]
fn scan_refusal_gap_reason_names_unsettled_ledger_overflow() {
    use crate::inventory_semantics::{count_scan_refusals, scan_refusals_gap_reason_with_overflow};

    // Failure twin: a run that hit the settle-ledger cap names its
    // unsettled share on the stop scan-refusal gap.
    let mut counts = [0u64; 12];
    count_scan_refusals(
        &mut counts,
        &[ImageQueryRefusal::Coverage, ImageQueryRefusal::Unstable],
    );
    assert_eq!(
        scan_refusals_gap_reason_with_overflow(&counts, 3),
        Some("2 scan refusals (coverage=1 unstable=1) (3 not settled: ledger full)".to_string()),
        "hitting the ledger cap stays visible on the stop gap"
    );
}
#[test]
fn scan_refusal_gap_reason_unchanged_without_ledger_overflow() {
    use crate::inventory_semantics::{
        count_scan_refusals, scan_refusals_gap_reason, scan_refusals_gap_reason_with_overflow,
    };

    // Healthy twin: no overflow means the historical reason, byte
    // for byte.
    let mut counts = [0u64; 12];
    count_scan_refusals(
        &mut counts,
        &[ImageQueryRefusal::Coverage, ImageQueryRefusal::Unstable],
    );
    assert_eq!(
        scan_refusals_gap_reason_with_overflow(&counts, 0),
        scan_refusals_gap_reason(&counts),
        "zero overflow keeps the historical reason"
    );
    assert_eq!(
        scan_refusals_gap_reason_with_overflow(&counts, 0),
        Some("2 scan refusals (coverage=1 unstable=1)".to_string()),
        "zero overflow carries no suffix"
    );
}
#[test]
fn admission_deferral_refusals_never_settle_without_a_start_time() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    // Pidfd custody whose `/proc` start time was unreadable at open:
    // the pin is valid custody, but its generation is unprovable, so
    // its refusals must stay counted rather than settle against a
    // same-pid mint that may belong to another generation.
    let pin = Arc::new(PidPin::test_pidfd_only(std::process::id()));
    assert_eq!(pin.start_time(), None, "the pin carries no start time");
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    assert!(refused.current().is_empty());
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 1);
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1, "the retry mints the receipt");
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(
        total, 1,
        "a mint under an unprovable generation never settles: the refusal stays counted"
    );
}
#[test]
fn admission_deferral_mint_never_settles_another_tasks_refusals() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let other = Arc::new(PidPin::test_proc_only(999_999));
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    // The other task's slot-0 scan refuses; this task then mints its
    // own slot-0 receipt. Only a same-task mint may settle.
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, other.clone(), 0).unwrap();
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    ledger.count_refresh(&other, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 1);
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(
        total, 1,
        "one task's mint leaves the other task's same-slot refusals counted"
    );
}
#[test]
fn admission_deferral_refusals_settle_through_an_adopted_custody_arc() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 1);
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    // The live retry counts the mint through the custody Arc H0
    // retained, not necessarily the Arc the refusals were counted
    // under: a fresh pin for the same task must still settle.
    let adopted = Arc::new(PidPin::open(pin.pid()).unwrap());
    assert!(
        !Arc::ptr_eq(&adopted, &pin),
        "the mint is counted through a different custody Arc"
    );
    ledger.count_refresh(&adopted, 0, &admitted, &mut total, &mut counts);
    assert_eq!(total, 0, "same task identity settles across custody Arcs");
    assert_eq!(counts, [0; 12]);
}
#[test]
fn admission_deferral_refusals_count_fresh_after_a_settle_and_remint() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    io.fail_file = None;
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(total, 0, "the first mint settles");
    // Evicted and refreshed again: a fresh refusal counts fresh, and
    // a remint settles it in turn.
    io.fail_file = Some(0);
    let refused = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(refused.scan_refusals, vec![ImageQueryRefusal::Unstable]);
    ledger.count_refresh(&pin, 0, &refused, &mut total, &mut counts);
    assert_eq!(total, 1, "post-settle refusals count fresh");
    io.fail_file = None;
    let readmitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(readmitted.current().len(), 1);
    ledger.count_refresh(&pin, 0, &readmitted, &mut total, &mut counts);
    assert_eq!(total, 0, "the remint settles the fresh refusal");
    assert_eq!(counts, [0; 12]);
}
#[test]
fn admission_deferral_ledger_forgets_exited_tasks_without_unsettling_counts() {
    use crate::inventory_semantics::AdmissionRefusalLedger;

    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let other = Arc::new(PidPin::test_proc_only(999_999));
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    // Two unsettled endpoints for this task (slots 0 and 99) and one
    // for the other task, counted from refusal reports.
    let refused_report = |ledger: &mut AdmissionRefusalLedger,
                          pin: &PidPin,
                          slot: u32,
                          total: &mut u64,
                          counts: &mut [u64; 12]| {
        let mut report = TickReport::default();
        report.scan_refusals.push(ImageQueryRefusal::Unstable);
        ledger.count_refresh(pin, slot, &report, total, counts);
    };
    refused_report(&mut ledger, &pin, 0, &mut total, &mut counts);
    refused_report(&mut ledger, &pin, 99, &mut total, &mut counts);
    refused_report(&mut ledger, &other, 0, &mut total, &mut counts);
    assert_eq!(total, 3);
    assert_eq!(ledger.tracked_endpoints(), 3);
    // A start-less pin names no provable generation: forgetting
    // through it must not drop another generation's entries.
    ledger.forget_task(&PidPin::test_pidfd_only(pin.pid()));
    assert_eq!(ledger.tracked_endpoints(), 3);
    // The task exits before ever minting: its entries are pruned so
    // churned tasks cannot grow the ledger, but its refusals stay
    // counted — it was never admitted.
    ledger.forget_task(&pin);
    assert_eq!(ledger.tracked_endpoints(), 1, "only the other task stays");
    assert_eq!(total, 3, "pruning never un-counts a refusal");
    // Even a later same-pid mint cannot settle the pruned share.
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(total, 3, "pruned entries stay counted, never hidden");
}
#[test]
fn admission_deferral_ledger_is_capped_with_counted_overflow() {
    use crate::inventory_semantics::{AdmissionRefusalLedger, MAX_UNSETTLED_ADMISSION_ENDPOINTS};

    assert_eq!(MAX_UNSETTLED_ADMISSION_ENDPOINTS, 16_448);
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let pin = io.pin.clone();
    let mut ledger = AdmissionRefusalLedger::default();
    let mut total = 0u64;
    let mut counts = [0u64; 12];
    let refuse = |ledger: &mut AdmissionRefusalLedger,
                  pin: &PidPin,
                  total: &mut u64,
                  counts: &mut [u64; 12]| {
        let mut report = TickReport::default();
        report.scan_refusals.push(ImageQueryRefusal::Unstable);
        ledger.count_refresh(pin, 0, &report, total, counts);
    };
    // One tracked endpoint for the real task, then churned tasks up
    // to the cap.
    refuse(&mut ledger, &pin, &mut total, &mut counts);
    for index in 0..MAX_UNSETTLED_ADMISSION_ENDPOINTS - 1 {
        let churned = PidPin::test_proc_only(1_000_000 + index as u32);
        refuse(&mut ledger, &churned, &mut total, &mut counts);
    }
    assert_eq!(
        ledger.tracked_endpoints(),
        MAX_UNSETTLED_ADMISSION_ENDPOINTS
    );
    assert_eq!(ledger.overflow_refusals(), 0);
    assert_eq!(total, MAX_UNSETTLED_ADMISSION_ENDPOINTS as u64);
    // Past the cap, a new endpoint's refusals still count (and stay
    // named per reason) but are not tracked for settling: the named,
    // counted overflow degrades to over-counting, never hiding.
    let past_cap = PidPin::test_proc_only(2_000_000);
    refuse(&mut ledger, &past_cap, &mut total, &mut counts);
    assert_eq!(
        ledger.tracked_endpoints(),
        MAX_UNSETTLED_ADMISSION_ENDPOINTS
    );
    assert_eq!(ledger.overflow_refusals(), 1);
    assert_eq!(total, MAX_UNSETTLED_ADMISSION_ENDPOINTS as u64 + 1);
    // Refusals for an already-tracked endpoint keep tracking at the
    // cap, and a mint for a tracked endpoint still settles and frees
    // its slot for a new endpoint.
    refuse(&mut ledger, &pin, &mut total, &mut counts);
    assert_eq!(ledger.overflow_refusals(), 1);
    let admitted = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
    assert_eq!(admitted.current().len(), 1);
    ledger.count_refresh(&pin, 0, &admitted, &mut total, &mut counts);
    assert_eq!(
        total, MAX_UNSETTLED_ADMISSION_ENDPOINTS as u64,
        "the tracked endpoint's two refusals settle; the overflow one stays"
    );
    assert_eq!(
        ledger.tracked_endpoints(),
        MAX_UNSETTLED_ADMISSION_ENDPOINTS - 1
    );
    let fresh = PidPin::test_proc_only(2_000_001);
    refuse(&mut ledger, &fresh, &mut total, &mut counts);
    assert_eq!(
        ledger.tracked_endpoints(),
        MAX_UNSETTLED_ADMISSION_ENDPOINTS
    );
    assert_eq!(ledger.overflow_refusals(), 1, "the freed slot tracks again");
}
fn decoded_prefix_survives_failure(status: CollectionStatus) {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    io.call(1, 0);
    io.records.push_back(DecodedEventRecord {
        joint_resource: None,
        base: EventRecord {
            event: p11scope_ebpf_common::Event {
                event_type: u32::MAX,
                session: 0xfeed_1234_5678_9abc,
                ..Default::default()
            },
            ..Default::default()
        },
        object: None,
    });
    io.collection_status = status;
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.collected_calls, 1);
    assert_eq!(report.calls().count(), 1);
    let call = report.calls().next().unwrap();
    assert_eq!(call.route(), Route::Unknown(UnknownReason::CoverageFault));
    assert_eq!(call.position(), Some(2));
    let other = report
        .outcomes()
        .iter()
        .find_map(|o| match o {
            TickOutcome::Other(other) => Some(other),
            _ => None,
        })
        .unwrap();
    assert_eq!(other.position(), Some(3));
    assert_eq!(other.record().event.session, 0xfeed_1234_5678_9abc);
    let loss = report
        .outcomes()
        .iter()
        .find_map(|o| match o {
            TickOutcome::Invalidation(loss) => Some(loss),
            _ => None,
        })
        .unwrap();
    assert!(matches!(loss.scope(), InvalidationScope::CoverageFailed));
    assert_eq!(loss.domain(), io.domain);
    assert_eq!(loss.position(), Some(4));
    assert!(matches!(report.outcomes()[0], TickOutcome::Invalidation(_)));
    assert_eq!(report.scans, 0);
    assert_eq!(capture.router.instances_minted(), 1);
    assert!(capture.tick_with(&mut io).unwrap().outcomes().is_empty());
    io.last_health.fault = 1;
    io.call(1, 1);
    let later = capture.tick_with(&mut io).unwrap();
    assert_eq!(later.calls().count(), 1);
    assert_eq!(
        later.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert_eq!(later.scans, 0);
    assert_eq!(capture.router.instances_minted(), 1);
}
#[test]
fn malformed_collection_preserves_decoded_calls_and_other_once() {
    decoded_prefix_survives_failure(CollectionStatus::Malformed);
}
#[test]
fn partial_read_error_preserves_decoded_calls_and_other_once() {
    // Session currently fails to obtain its cursor before reading any
    // prefix. This I/O seam also preserves prefixes of future read errors.
    decoded_prefix_survives_failure(CollectionStatus::ReadError);
}
#[test]
fn unchanged_epoch_range_appearance_emits_exact_owned_file_loss() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    io.extra_range = true;
    let pin = io.pin.clone();
    let report = capture.refresh_with(&mut io, pin, 0).unwrap();
    assert_eq!(report.observations, vec![ObserveOutcome::CoverageFault]);
    let loss = report
        .outcomes()
        .iter()
        .find_map(|o| match o {
            TickOutcome::Invalidation(loss) => Some(loss),
            _ => None,
        })
        .unwrap();
    assert_eq!(loss.domain(), io.domain);
    assert!(
        matches!(loss.scope(), InvalidationScope::File { image, file_slot }
            if *image == (ImageIdentity { task_cookie: 1, exec_id: 1 }) && *file_slot == 0)
    );
    io.call(1, 0);
    assert_eq!(
        capture
            .tick_with(&mut io)
            .unwrap()
            .calls()
            .next()
            .unwrap()
            .route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert_eq!(capture.router.instances_minted(), 1);
}
mod authority_controls {
    use super::*;
    struct ChildGuard(std::process::Child);
    impl ChildGuard {
        fn spawn() -> (Self, Arc<PidPin>) {
            let child = Self(
                std::process::Command::new("sleep")
                    .arg("30")
                    .die_with_parent()
                    .spawn()
                    .unwrap(),
            );
            let pin = Arc::new(PidPin::open(child.0.id()).unwrap());
            (child, pin)
        }
        fn end(&mut self) {
            self.0.kill().unwrap();
            self.0.wait().unwrap();
        }
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    #[test]
    fn binding_capacity_is_once_only_and_keeps_existing_live_join() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        capture.limits.bindings = 1;
        let joined = prime(&mut capture, &mut io);
        io.call(2, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert_eq!(report.calls().count(), 1);
        assert_eq!(
            report.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::BindingCapacity)
        );
        assert_eq!(capture.bindings.len(), 1);
        assert_eq!(capture.router.pending_len(), 0);
        assert!(capture.jobs.is_empty());
        assert!(capture.tick_with(&mut io).unwrap().calls().next().is_none());
        io.call(1, 0);
        assert_eq!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            joined
        );
    }
    #[test]
    fn proven_original_death_releases_capacity_after_permanent_retirement() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let (mut child, pin) = ChildGuard::spawn();
        io.pin = pin.clone();
        let mut capture = capture(&io);
        capture.limits.bindings = 1;
        prime(&mut capture, &mut io);
        child.end();
        assert!(pin.wait_ready(Some(Duration::ZERO)).unwrap());
        let report = capture.tick_with(&mut io).unwrap();
        assert!(
            report
                .outcomes()
                .iter()
                .any(|o| matches!(o, TickOutcome::Invalidation(i)
                if matches!(i.scope(), InvalidationScope::TaskRetired(1))))
        );
        assert!(capture.bindings.is_empty());
        io.pin = Arc::new(PidPin::open(std::process::id()).unwrap());
        io.call(2, 0);
        assert!(matches!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Joined(_)
        ));
        io.call(1, 0);
        assert_eq!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Unknown(UnknownReason::Retired)
        );
        assert_eq!(capture.bindings.len(), 1);
    }
    #[test]
    fn nonready_binding_preserves_the_original_pin_and_cached_positive() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        let joined = prime(&mut capture, &mut io);
        for _ in 0..3 {
            assert!(capture.tick_with(&mut io).unwrap().outcomes().iter().all(|o|
                    !matches!(o, TickOutcome::Invalidation(i) if matches!(i.scope(), InvalidationScope::TaskRetired(_)))));
        }
        assert!(Arc::ptr_eq(&capture.bindings[&1].pin, &io.pin));
        io.call(1, 0);
        assert_eq!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            joined
        );
    }
    #[test]
    fn terminal_quota_rotates_past_a_live_prefix_on_empty_batches() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        capture.limits.terminal_reads = 1;
        prime(&mut capture, &mut io);
        let (mut child, pin) = ChildGuard::spawn();
        io.pin = pin;
        io.call(2, 0);
        assert!(matches!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Joined(_)
        ));
        child.end();
        let a = capture.tick_with(&mut io).unwrap();
        let b = capture.tick_with(&mut io).unwrap();
        assert!(
            a.outcomes()
                .iter()
                .chain(b.outcomes())
                .any(|o| matches!(o, TickOutcome::Invalidation(i)
                if matches!(i.scope(), InvalidationScope::TaskRetired(2))))
        );
        assert!(capture.bindings.contains_key(&1));
        assert!(!capture.bindings.contains_key(&2));
    }
    #[test]
    fn live_binding_is_never_replaced_by_a_new_pin() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        prime(&mut capture, &mut io);
        let original = io.pin.clone();
        io.pin = Arc::new(PidPin::open(std::process::id()).unwrap());
        io.local = 1;
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert!(
            !report
                .calls()
                .any(|r| matches!(r.route(), Route::Joined(_)))
        );
        assert!(Arc::ptr_eq(&capture.bindings[&1].pin, &original));
        assert_eq!(capture.router.instances_minted(), 1);
    }
    #[test]
    fn scan_identity_and_file_mismatch_cannot_mint_or_bind() {
        for file in [false, true] {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            if file {
                io.output_file = Some(1);
            } else {
                io.output_image = Some(ImageIdentity {
                    task_cookie: 2,
                    exec_id: 1,
                });
            }
            io.call(1, 0);
            let report = capture.tick_with(&mut io).unwrap();
            assert!(
                !report
                    .calls()
                    .any(|r| matches!(r.route(), Route::Joined(_)))
            );
            assert_eq!(capture.router.instances_minted(), 0);
            assert!(capture.bindings.is_empty());
        }
    }
    #[test]
    fn scan_slice_is_bounded_and_coalescing_keeps_original_deadline() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.fail_cookie = Some(1);
        io.call(1, 0);
        capture.tick_with(&mut io).unwrap();
        let original = capture.jobs[0].deadline;
        assert!(io.attempts[0].1 <= io.now.checked_add(capture.limits.scan_slice).unwrap());
        io.now += Duration::from_millis(1);
        io.call(1, 0);
        capture.tick_with(&mut io).unwrap();
        assert_eq!(capture.jobs.len(), 1);
        assert_eq!(capture.jobs[0].deadline, original);
        assert_eq!(capture.awaiting.len(), 2);
    }
    #[test]
    fn noncall_record_is_preserved_in_the_single_private_stream() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.records.push_back(DecodedEventRecord {
            joint_resource: None,
            base: EventRecord {
                event: p11scope_ebpf_common::Event {
                    event_type: u32::MAX,
                    image: ImageIdentity {
                        task_cookie: 9,
                        exec_id: 99,
                    },
                    session: 0xfeed_1234_5678_9abc,
                    ..Default::default()
                },
                ..Default::default()
            },
            object: None,
        });
        let report = capture.tick_with(&mut io).unwrap();
        let other = report
            .outcomes()
            .iter()
            .find_map(|o| match o {
                TickOutcome::Other(r) => Some(r),
                _ => None,
            })
            .expect("one retained noncall");
        assert_eq!(other.domain(), io.domain);
        assert_eq!(other.position(), Some(1));
        assert_eq!(other.record().event.session, 0xfeed_1234_5678_9abc);
        let debug = format!("{report:?}");
        assert!(!debug.contains("feed") && !debug.contains("183693"));
    }
    #[test]
    fn audit_invalidation_precedes_calls_and_keeps_pending_token_original() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.fail_cookie = Some(1);
        io.call(1, 0);
        capture.tick_with(&mut io).unwrap();
        let pending_token = *capture.awaiting.keys().next().unwrap();
        io.health.push_back(Err(scripted_health_error()));
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert!(matches!(report.outcomes()[0], TickOutcome::Invalidation(_)));
        let tokens: Vec<_> = report.calls().map(|r| r.token()).collect();
        assert_eq!(tokens, vec![Some(pending_token), Some(pending_token + 1)]);
        assert!(report.calls().all(|r| r.domain() == io.domain
            && r.route() == Route::Unknown(UnknownReason::CoverageFault)));
    }
    #[test]
    fn shared_positions_do_not_alias_invalidations_and_collected_calls() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        prime(&mut capture, &mut io);
        io.health.push_back(Err(scripted_health_error()));
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        let invalidation = report
            .outcomes()
            .iter()
            .find_map(|o| match o {
                TickOutcome::Invalidation(i) => Some(i),
                _ => None,
            })
            .unwrap();
        assert_eq!(report.calls().next().unwrap().token(), Some(2));
        assert_eq!(invalidation.position(), Some(3));
        assert_ne!(
            invalidation.position(),
            report.calls().next().unwrap().token()
        );
    }
    #[test]
    fn late_scan_result_cannot_consume_or_bind_after_its_slice() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.scan_advance = capture.limits.scan_slice + Duration::from_millis(1);
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert!(
            !report
                .calls()
                .any(|r| matches!(r.route(), Route::Joined(_)))
        );
        assert_eq!(capture.router.instances_minted(), 0);
        assert!(capture.bindings.is_empty());
        assert_eq!(capture.jobs.len(), 1);
    }

    #[test]
    fn initial_pending_positive_does_not_invent_a_loss_barrier() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.call(1, 0);
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert_eq!(report.calls().count(), 2);
        assert!(
            report
                .calls()
                .all(|call| matches!(call.route(), Route::Joined(_)))
        );
        assert!(
            !report
                .outcomes()
                .iter()
                .any(|o| matches!(o, TickOutcome::Invalidation(_)))
        );
        assert_eq!(capture.router.instances_minted(), 1);
    }
    #[test]
    fn accepted_epoch_change_retires_only_prior_ids_and_keeps_late_history() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        let Route::Joined(old) = prime(&mut capture, &mut io) else {
            unreachable!()
        };
        io.local = 1;
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        let Route::Joined(new) = report.calls().next().unwrap().route() else {
            panic!("new epoch joins")
        };
        assert_ne!(new, old);
        let retired = report
            .outcomes()
            .iter()
            .find_map(|outcome| match outcome {
                TickOutcome::Invalidation(change) => match change.scope() {
                    InvalidationScope::InstancesRetired {
                        image,
                        file_slot,
                        ids,
                    } => Some((*image, *file_slot, ids)),
                    _ => None,
                },
                _ => None,
            })
            .expect("exact previous partitions retired");
        assert_eq!(
            retired.0,
            ImageIdentity {
                task_cookie: 1,
                exec_id: 1
            }
        );
        assert_eq!(retired.1, 0);
        assert_eq!(retired.2, &vec![old]);
        assert!(!retired.2.contains(&new));
        assert!(matches!(report.outcomes()[0], TickOutcome::Invalidation(_)));
        // Delivery after the boundary can still be a historical native call;
        // the explicit ended ID prevents consumers treating it as current.
        io.local = 0;
        io.call(1, 0);
        assert_eq!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Joined(old)
        );
    }
    #[test]
    fn observation_eviction_emits_exact_old_ids_as_typed_loss() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        *capture.router = InstanceRouter::new(
            io.domain,
            RouterLimits {
                observed_keys: 1,
                ..Default::default()
            },
        );
        let Route::Joined(old) = prime(&mut capture, &mut io) else {
            unreachable!()
        };
        io.call(2, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert!(
            report
                .calls()
                .any(|r| matches!(r.route(), Route::Joined(id) if id != old))
        );
        assert!(
            report
                .outcomes()
                .iter()
                .any(|o| matches!(o, TickOutcome::Invalidation(change)
                if matches!(change.scope(), InvalidationScope::InstancesRetired { image, ids, .. }
                    if image.task_cookie == 1 && ids == &vec![old])))
        );
    }

    mod successor_controls {
        use super::*;
        #[test]
        fn same_original_pin_cross_cookie_successor_retires_images_once() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            io.call_image(1, 1_000_000, 0);
            let first = capture.tick_with(&mut io).unwrap();
            let Route::Joined(old) = first.calls().next().unwrap().route() else {
                panic!("old nonempty positive")
            };
            io.local = 1;
            io.fail_cookie = Some(1);
            io.call_image(1, 1_000_000, 0);
            assert!(capture.tick_with(&mut io).unwrap().calls().next().is_none());
            io.local = 0;
            io.call_image(2, 0, 0);
            let report = capture.tick_with(&mut io).unwrap();
            let images: Vec<_> = report
                .outcomes()
                .iter()
                .filter_map(|outcome| match outcome {
                    TickOutcome::Invalidation(i) => match i.scope() {
                        InvalidationScope::ImageRetired(image) => Some(*image),
                        _ => None,
                    },
                    _ => None,
                })
                .collect();
            assert_eq!(
                images,
                vec![ImageIdentity {
                    task_cookie: 1,
                    exec_id: 1_000_000
                }]
            );
            assert!(report.calls().any(|call| call.image().task_cookie == 1
                && call.route() == Route::Unknown(UnknownReason::Retired)));
            assert!(report.calls().any(|call| call.image().task_cookie == 2
                && matches!(call.route(), Route::Joined(id) if id != old)));
            assert!(
                report
                    .outcomes()
                    .iter()
                    .all(|outcome| !matches!(outcome, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::TaskRetired(_))))
            );
            assert_eq!(capture.bindings.len(), 2);
            assert!(Arc::ptr_eq(
                &capture.bindings[&1].pin,
                &capture.bindings[&2].pin
            ));
            io.call_image(2, 0, 0);
            let again = capture.tick_with(&mut io).unwrap();
            assert!(
                again
                    .calls()
                    .any(|call| matches!(call.route(), Route::Joined(_)))
            );
            assert!(
                again
                    .outcomes()
                    .iter()
                    .all(|outcome| !matches!(outcome, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::ImageRetired(_))))
            );
        }
        #[test]
        fn same_cookie_forward_exec_never_rolls_back_to_an_old_proof() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            io.call_image(1, 2, 0);
            assert!(
                capture
                    .tick_with(&mut io)
                    .unwrap()
                    .calls()
                    .any(|r| matches!(r.route(), Route::Joined(_)))
            );
            io.call_image(1, 3, 0);
            let forward = capture.tick_with(&mut io).unwrap();
            assert!(forward.outcomes().iter().any(|o| matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::ImageRetired(image) if image.exec_id == 2))));
            assert_eq!(capture.bindings.len(), 1);
            assert_eq!(capture.bindings[&1].image.exec_id, 3);
            io.local = 1;
            io.call_image(1, 2, 0);
            let old = capture.tick_with(&mut io).unwrap();
            assert!(!old.calls().any(|r| matches!(r.route(), Route::Joined(_))));
            assert_eq!(capture.bindings[&1].image.exec_id, 3);
            assert!(old.outcomes().iter().all(|o| !matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::ImageRetired(image) if image.exec_id == 3))));
        }
        #[test]
        fn equal_pid_different_arc_cannot_retire_another_cookie_binding() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            prime(&mut capture, &mut io);
            let original = io.pin.clone();
            io.pin = Arc::new(PidPin::open(original.pid()).unwrap());
            assert!(!Arc::ptr_eq(&original, &io.pin));
            io.call_image(2, 0, 0);
            let report = capture.tick_with(&mut io).unwrap();
            assert!(report.outcomes().iter().all(|o| !matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::ImageRetired(_) | InvalidationScope::TaskRetired(_)))));
            assert!(Arc::ptr_eq(&capture.bindings[&1].pin, &original));
            assert_eq!(
                capture.bindings[&1].image,
                ImageIdentity {
                    task_cookie: 1,
                    exec_id: 1
                }
            );
        }
        #[test]
        fn ready_aliases_consume_only_the_terminal_association_quota() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let (mut child, pin) = ChildGuard::spawn();
            io.pin = pin;
            let mut capture = capture(&io);
            capture.limits.terminal_reads = 1;
            io.call_image(1, 8, 0);
            assert!(
                capture
                    .tick_with(&mut io)
                    .unwrap()
                    .calls()
                    .any(|r| matches!(r.route(), Route::Joined(_)))
            );
            io.call_image(2, 0, 0);
            assert!(
                capture
                    .tick_with(&mut io)
                    .unwrap()
                    .calls()
                    .any(|r| matches!(r.route(), Route::Joined(_)))
            );
            assert_eq!(capture.bindings.len(), 2);
            child.end();
            let first = capture.tick_with(&mut io).unwrap();
            assert_eq!(
                first
                    .outcomes()
                    .iter()
                    .filter(|o| matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::TaskRetired(_))))
                    .count(),
                1
            );
            assert_eq!(capture.bindings.len(), 1);
            let second = capture.tick_with(&mut io).unwrap();
            assert_eq!(
                second
                    .outcomes()
                    .iter()
                    .filter(|o| matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::TaskRetired(_))))
                    .count(),
                1
            );
            assert!(capture.bindings.is_empty());
            io.pin = Arc::new(PidPin::open(std::process::id()).unwrap());
            io.last_health.fault = 1;
            io.call_image(1, 99, 1);
            io.call_image(2, 99, 1);
            let old = capture.tick_with(&mut io).unwrap();
            assert_eq!(old.calls().count(), 2);
            assert!(
                old.calls()
                    .all(|r| r.route() == Route::Unknown(UnknownReason::Retired))
            );
        }
        #[test]
        fn failed_postscan_health_cannot_promote_or_retire_a_binding() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            prime(&mut capture, &mut io);
            io.health.extend([
                Ok(Health {
                    fault: 0,
                    sticky: 0,
                }),
                Err(scripted_health_error()),
            ]);
            io.call_image(2, 0, 0);
            let report = capture.tick_with(&mut io).unwrap();
            assert_eq!(capture.bindings.len(), 1);
            assert_eq!(
                capture.bindings[&1].image,
                ImageIdentity {
                    task_cookie: 1,
                    exec_id: 1
                }
            );
            assert!(
                report
                    .calls()
                    .all(|r| r.route() == Route::Unknown(UnknownReason::CoverageFault))
            );
            assert!(report.outcomes().iter().all(|o| !matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::ImageRetired(_) | InvalidationScope::TaskRetired(_)))));
        }
        #[test]
        fn exec_zero_is_a_nonempty_positive_identity() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            io.call_image(1, 0, 0);
            let report = capture.tick_with(&mut io).unwrap();
            assert!(
                report
                    .calls()
                    .any(|r| matches!(r.route(), Route::Joined(_)))
            );
            assert_eq!(capture.router.ranges_retained(), 2);
            assert_eq!(capture.bindings[&1].image.exec_id, 0);
        }
    }
}

mod custody_chain_tests {
    //! One custody Arc through H0 refresh, coordinator binding, tick and
    //! receipt validation: H0's `ptr_eq` gates refuse any re-duplication.
    use super::*;
    use crate::attach::BackendSelection;
    use crate::attach::Scope;
    use crate::attach::capture::{
        CaptureHealth, CapturePhase, CookieQuery, DiscoveryBatch, DomainCookie, ExecCoverage,
        ExtendReceipt, ScopeCustody, WitnessBatch, WitnessRow,
    };
    use crate::discovery::caller_registry::{
        AdmissionState, CallerId, ImageAuthority, ModuleInfo, ModuleKey, OsProcessSource,
        RegistryLimits, now_ns,
    };
    use crate::discovery::engine::inventory_coordinator::{InventoryCoordinator, NativeBatch};
    use crate::discovery::hooks::HookRegistry;
    use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
    use crate::discovery::native_binding::NativeIdentity;
    use crate::inventory_semantics::{
        AttestedSemanticLane, LaneDrainOutcome, LaneTestIo, RefreshReceiptStash, SemanticBatch,
        SemanticRefusal, effective_refresh_custody, merge_stash_into_report, stash_refresh_report,
        tick_collected_with_stash_merge,
    };
    use std::collections::HashMap;

    mod semantic_validation;

    #[derive(Default)]
    struct ChainIdentity {
        answers: HashMap<(u32, NativeDomainId), CookieQuery>,
    }

    impl NativeIdentity<PidPin> for ChainIdentity {
        fn owner_image(
            &mut self,
            _pid: u32,
        ) -> Option<crate::discovery::native_binding::BoundImage> {
            None
        }

        fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
            self.answers
                .get(&(pin.pid(), domain))
                .cloned()
                .unwrap_or(CookieQuery::NoCookie)
        }
    }

    std::thread_local! {
        static SIGHT_NS: std::cell::Cell<u64> = const { std::cell::Cell::new(1_005) };
    }

    fn sight_clock() -> Option<u64> {
        SIGHT_NS.with(|clock| Some(clock.get()))
    }

    struct CustodyScene {
        coordinator: InventoryCoordinator<OsProcessSource>,
        identity: ChainIdentity,
        detailed: NativeDomainId,
        module: ModuleKey,
    }

    impl CustodyScene {
        fn new() -> Self {
            let mut coordinator = InventoryCoordinator::new(
                Scope::Pid(std::process::id()),
                HookRegistry::builtin(),
                Vec::new(),
                vec![],
                OsProcessSource,
                RegistryLimits::default_limits(),
            )
            .unwrap();
            let detailed = NativeDomainId::mint();
            coordinator.note_extend_receipt(
                &ExtendReceipt {
                    activated_roots: true,
                    exec_coverage: Some(ExecCoverage::scripted(detailed, 0)),
                    ..ExtendReceipt::default()
                },
                crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
            );
            coordinator.set_semantic_binding_clock(sight_clock);
            let pins = operation_pins();
            let pin = pins.pinned().next().unwrap();
            let module = ModuleKey::physical(
                pin.key.device.major,
                pin.key.device.minor,
                pin.key.inode,
                Some(pin.sha256.to_owned()),
                pin.path,
            );
            Self {
                coordinator,
                identity: ChainIdentity::default(),
                detailed,
                module,
            }
        }

        fn admit(&mut self, pid: u32, at_ns: u64) -> CallerId {
            // Mint-or-existing, like production reconcile: demand
            // admission may already have minted this pid from pushed
            // calls during publication, and a raw second admit would
            // refuse a live caller the scene legitimately holds.
            if let Some(live) = self.coordinator.adapter().live_id(pid) {
                return live;
            }
            self.coordinator
                .adapter_mut()
                .admit(pid, ImageAuthority::ScanPinned, at_ns)
                .unwrap()
        }

        fn map(&mut self, caller: CallerId, pid: u32, at_ns: u64) {
            let info = ModuleInfo {
                path: "/task3/provider.so".into(),
                key: self.module.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("task3".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(1),
                admission_reasons: Vec::new(),
            };
            self.coordinator
                .registry_mut()
                .note_mapping(caller, pid, info, at_ns);
            self.coordinator.commit_batch(false).unwrap();
        }

        fn answer(&mut self, pid: u32, domain: NativeDomainId, ticket: u64) {
            self.identity.answers.insert(
                (pid, domain),
                CookieQuery::Cookie(DomainCookie::scripted(domain, ticket)),
            );
        }

        fn witness_read(&mut self, domain: NativeDomainId, rows: Vec<WitnessRow>, at_ns: u64) {
            let batch = WitnessBatch {
                domain,
                phase: CapturePhase::Active,
                rows,
                integrity: Vec::new(),
                integrity_total: 0,
                visited: 0,
                sweep_completed: true,
                sweeps_completed: 1,
                row_bound_reached: false,
                deadline_reached: false,
                read_failures: Vec::new(),
                unrecorded_rows: 0,
                sweep_gaps: false,
                counts: Vec::new(),
                refresh_sweep_completed: true,
                refresh_sweep_gaps: false,
                refresh_deadline_reached: false,
                refresh_sweeps_completed: 1,
                seen_rows: 0,
                pair_limit: 65_536,
                health: CaptureHealth {
                    discovery_counters: Some([0; 5]),
                    ..CaptureHealth::default()
                },
                health_regression: None,
                health_unproven: None,
                health_baseline_ns: 0,
                health_read_ns: at_ns,
                rows_anchor_ns: at_ns + 1,
                rows_read_ns: at_ns + 1,
                counts_read_ns: at_ns + 1,
                changed_objects: Vec::new(),
                custody: ScopeCustody::System,
                custody_proven_ns: None,
                lifecycle_proven_ns: u64::MAX,
                lifecycle_loss: None,
                unsettled: false,
            };
            self.coordinator.stage_native(
                NativeBatch::Witness(Box::new(batch)),
                &mut self.identity,
                at_ns + 2,
            );
        }

        fn drain(&mut self, domain: NativeDomainId, at_ns: u64) {
            let batch = DiscoveryBatch::scripted(domain, Vec::new(), at_ns);
            self.coordinator.stage_native(
                NativeBatch::Lifecycle(batch),
                &mut self.identity,
                at_ns + 1,
            );
        }

        fn bind_image(
            &mut self,
            domain: NativeDomainId,
            rows: Vec<(u64, u64, u32, u64)>,
            at_ns: u64,
        ) {
            let rows = rows
                .into_iter()
                .map(|(ticket, exec, tgid, t0)| {
                    WitnessRow::scripted(
                        domain,
                        ticket,
                        exec,
                        AttachObjectId::scripted(0),
                        EndpointId(0),
                        tgid,
                        t0,
                    )
                })
                .collect();
            self.witness_read(domain, rows, at_ns);
            self.drain(domain, at_ns + 10);
            self.witness_read(domain, Vec::new(), at_ns + 20);
            self.coordinator.commit_batch(false).unwrap();
        }
    }

    fn operation_pins() -> crate::discovery::identity::PinnedObjects {
        static PINS: std::sync::OnceLock<
            std::sync::Mutex<crate::discovery::identity::PinnedObjects>,
        > = std::sync::OnceLock::new();
        PINS.get_or_init(|| {
            std::sync::Mutex::new({
                use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
                // A small owned fixture, not the test binary: instrumented
                // builds exceed the object limit and refuse every pin.
                let path = crate::discovery::identity::test_fixture::small_owned_object();
                let file = open_object(path).unwrap();
                let inspected = inspect_file(&file).unwrap();
                let mapping = mapping_file_key(&file).unwrap();
                let key = p11scope_manifest::maps::ObjectKey {
                    device: p11scope_manifest::maps::Device {
                        major: mapping.device_major,
                        minor: mapping.device_minor,
                    },
                    inode: mapping.inode,
                };
                crate::discovery::identity::test_fixture::real_scan_pin(
                    path,
                    Some(key),
                    mapping.mount_id,
                    inspected.identity.sha256.as_deref().unwrap(),
                )
            })
        })
        .lock()
        .unwrap()
        .clone()
    }

    /// Scripted descriptors over a real held file, aligned
    /// to `ScriptIo::endpoint` so real routed Init/Sign calls convert.
    fn operation_subset()
    -> crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset {
        use crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset;
        use crate::discovery::identity::PinnedObjectId;
        let slot = |index: u32, name: &str, offset: u64| crate::plan::Slot {
            index,
            descriptor_index: crate::kinds::function_id(name).unwrap() + 1,
            object: PinnedObjectId(0),
            object_path: "/operation-probe.so".into(),
            file_offset: offset,
            names: vec![name.into()],
            aliased: false,
            semantics: crate::kinds::descriptor(name).unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: true,
            module_ids: vec![crate::plan::ModuleId(0)],
        };
        let plan = crate::plan::AttachPlan::from_slots(vec![
            slot(0, "C_SignInit", 0x1200),
            slot(1, "C_Sign", 0x1300),
        ]);
        AttestedSubset::scripted(
            plan,
            operation_pins(),
            std::collections::BTreeMap::from([(
                PinnedObjectId(0),
                std::collections::BTreeSet::from([0, 1]),
            )]),
        )
    }

    /// H0 engagement observed through substituted lane I/O:
    /// serviced tick count, deepest `awaiting` occupancy on any
    /// tick, cumulative scan file attempts, and cumulative
    /// FaultEra-routed calls. Shared by handle so a drain test
    /// can prove its fault setup engaged after the lane owns the
    /// I/O. Scalar folds, never per-tick vectors: the instrument
    /// allocates nothing run-length-dependent inside a measured
    /// drain, so prompt-drain no-accumulation equalities still
    /// compare the drain, not the instrument. Recording only; H0
    /// decisions never read it.
    #[derive(Default)]
    struct H0Engagement {
        ticks: usize,
        awaiting_max: usize,
        attempted_files: Vec<u32>,
        faultera_total: usize,
        events_consumer: usize,
        discovery_consumer: usize,
    }

    /// Tests-only substituted H0 I/O behind a lane: the real H0
    /// decisions (refresh/tick/validate/stop) through `ScriptIo`,
    /// with the production stash/merge/batch helpers. Installed
    /// into a shell lane so tests drive the production
    /// stage→finalize→commit path without a live Session.
    struct H0TestIo {
        capture: SemanticCapture,
        io: ScriptIo,
        discovery: Option<crate::events::DiscoveryDrain<crate::events::ScriptedRecords>>,
        stash: RefreshReceiptStash,
        engagement: std::rc::Rc<std::cell::RefCell<H0Engagement>>,
        attempted_drained: usize,
        last_refresh_deadline: Option<Instant>,
        /// Counting parts of the last refresh (scan refusals plus
        /// minted (original pin, slot) pairs), taken by the lane's
        /// shared admission counting entry.
        last_refresh_counts: Option<crate::inventory_semantics::RefreshCounts>,
        /// Clock advance applied at the start of every tick:
        /// quiescence tests age receipts per serviced quantum.
        tick_advance: Duration,
        /// Merge/stash shed disclosed while driving (the lane owns
        /// this counter in production).
        shed: u64,
        /// Serviced quanta after which the substituted producer
        /// quiesces; each tick counts one.
        quiesce_after: usize,
        serviced: usize,
    }

    impl H0TestIo {
        fn new(domain: NativeDomainId) -> Self {
            let io = ScriptIo::new(domain);
            let capture = capture(&io);
            Self {
                capture,
                io,
                discovery: None,
                stash: RefreshReceiptStash::new(),
                engagement: std::rc::Rc::new(std::cell::RefCell::new(H0Engagement::default())),
                attempted_drained: 0,
                last_refresh_deadline: None,
                last_refresh_counts: None,
                tick_advance: Duration::ZERO,
                shed: 0,
                quiesce_after: 0,
                serviced: 0,
            }
        }
    }

    impl LaneTestIo for H0TestIo {
        fn coverage_failure_cause(&self) -> Option<CoverageFailureCause> {
            self.capture.coverage_failure_cause()
        }

        fn service_live_discovery(&mut self) {
            use crate::events::BoundedRecordSource;
            if let Some(discovery) = self.discovery.as_mut() {
                self.capture
                    .service_live_discovery_with(|| Ok(discovery.dequeue()));
                self.engagement.borrow_mut().discovery_consumer = discovery.source().consumer();
            }
        }

        fn validate_current(
            &mut self,
            receipt: &CurrentPartitionReceipt,
            report: &mut TickReport,
        ) -> Result<(), CurrentReceiptRefusal> {
            self.capture
                .validate_current_with(&mut self.io, receipt, report)
        }

        fn tick(&mut self, domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal> {
            self.io.now += self.tick_advance;
            self.serviced += 1;
            let mut report = self
                .capture
                .tick_with(&mut self.io)
                .map_err(|_| SemanticRefusal::Unavailable)?;
            {
                let mut engagement = self.engagement.borrow_mut();
                engagement.ticks += 1;
                if let Some(drain) = self.io.event_drain.as_ref() {
                    use crate::events::BoundedRecordSource;
                    engagement.events_consumer = drain.source().consumer();
                }
                engagement.awaiting_max = engagement.awaiting_max.max(self.capture.awaiting.len());
                engagement.attempted_files.extend(
                    self.io.attempted_files[self.attempted_drained..]
                        .iter()
                        .copied(),
                );
                self.attempted_drained = self.io.attempted_files.len();
                engagement.faultera_total += report
                    .calls()
                    .filter(|call| call.route() == Route::Unknown(UnknownReason::FaultEra))
                    .count();
            }
            self.shed = self
                .shed
                .saturating_add(merge_stash_into_report(&mut self.stash, &mut report));
            SemanticBatch::from_tick_report(domain, report, Vec::new(), now_ns())
        }

        fn refresh(
            &mut self,
            pin: Arc<PidPin>,
            slot: u32,
        ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
            let mut report = self
                .capture
                .refresh_with(&mut self.io, pin.clone(), slot)
                .map_err(|_| SemanticRefusal::Unavailable)?;
            self.last_refresh_deadline = report.current().first().map(|receipt| receipt.deadline);
            self.last_refresh_counts = Some((
                report.scan_refusals.clone(),
                report
                    .current()
                    .iter()
                    .map(|receipt| (receipt.original_pin().clone(), receipt.attachment_slot()))
                    .collect(),
            ));
            let effective = effective_refresh_custody(&report, pin);
            let (images, shed) = stash_refresh_report(&mut self.stash, &mut report);
            self.shed = self.shed.saturating_add(shed);
            Ok((images, effective))
        }

        fn take_refresh_counts(&mut self) -> Option<crate::inventory_semantics::RefreshCounts> {
            self.last_refresh_counts.take()
        }

        fn has_pending_evidence(&self) -> bool {
            !self.stash.is_empty()
        }

        fn finish(&mut self, domain: NativeDomainId) -> SemanticBatch {
            let report = self.capture.stop();
            SemanticBatch::from_tick_report(domain, report, Vec::new(), now_ns())
                .expect("H0 stop batches respect lane bounds")
        }

        fn quiescent(&mut self) -> bool {
            self.serviced >= self.quiesce_after
        }

        fn positions(&mut self) -> Option<[(usize, usize); 2]> {
            Some([(0, 0), (0, 0)])
        }

        fn drain_events_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome::default()
        }

        fn drain_discovery_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome::default()
        }
    }

    /// A coordinator scene bound to a lane's own domain: the bind
    /// proof runs in the lane's domain exactly as in production, so
    /// the lane's receipts finalize against the stored binding.
    struct LaneScene {
        scene: CustodyScene,
        lane: AttestedSemanticLane,
    }

    fn bound_lane_scene(image: ImageIdentity) -> LaneScene {
        let lane = AttestedSemanticLane::start(
            operation_subset(),
            &Scope::Pid(std::process::id()),
            BackendSelection::Auto,
        )
        .expect("shell lane starts");
        let domain = lane.domain();
        let mut scene = CustodyScene::new();
        scene.coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(domain, 0)),
                ..ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        let pid = std::process::id();
        let caller = scene.admit(pid, 50);
        scene.map(caller, pid, 60);
        scene.answer(pid, domain, image.task_cookie);
        scene.bind_image(
            domain,
            vec![(image.task_cookie, image.exec_id, pid, 100)],
            1_000,
        );
        let pin = Arc::new(
            scene
                .coordinator
                .adapter()
                .live_pin(pid)
                .and_then(|(_, pin)| pin.try_clone().ok())
                .unwrap(),
        );
        scene
            .coordinator
            .bind_semantic_caller_with_pin(
                caller,
                scene.module.clone(),
                domain,
                image,
                &mut scene.identity,
                pin,
            )
            .unwrap();
        LaneScene { scene, lane }
    }

    type HeldBatchFingerprint = (
        NativeDomainId,
        u64,
        usize,
        Vec<(Option<u64>, String, Vec<u8>)>,
        Vec<usize>,
    );

    fn held_batch_fingerprint(batch: &SemanticBatch) -> HeldBatchFingerprint {
        (
            batch.domain(),
            batch.observed_ns(),
            batch.outcomes().as_ptr() as usize,
            batch
                .outcomes()
                .iter()
                .map(|outcome| {
                    let record = match outcome {
                        TickOutcome::Call(call) => crate::events::record_bytes(call.record()),
                        TickOutcome::Other(other) => crate::events::record_bytes(other.record()),
                        TickOutcome::Invalidation(_) => Vec::new(),
                    };
                    (outcome.position(), format!("{outcome:?}"), record)
                })
                .collect(),
            batch
                .current_receipts()
                .iter()
                .map(|receipt| Arc::as_ptr(receipt.original_pin()) as usize)
                .collect(),
        )
    }

    fn discovery_records(
        count: usize,
    ) -> crate::events::DiscoveryDrain<crate::events::ScriptedRecords> {
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
        record.pid_tgid = (7u64 << 32) | 7;
        record.hook_ts_ns = 1;
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&record as *const p11scope_ebpf_common::DiscoveryRecord).cast::<u8>(),
                std::mem::size_of_val(&record),
            )
        }
        .to_vec();
        crate::events::DiscoveryDrain::over(crate::events::ScriptedRecords::records(
            vec![bytes; count],
            count,
        ))
    }

    fn discovery_service_while_batch_is_staged(positive: bool) {
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        let mut fixture = bound_lane_scene(image);
        let domain = fixture.lane.domain();
        let mut h0 = H0TestIo::new(domain);
        h0.capture.limits.records = 1;
        h0.io.output_image = Some(image);
        h0.discovery = Some(discovery_records(600));
        if positive {
            let pin = fixture
                .scene
                .coordinator
                .semantic_bindings()
                .find_by_image(domain, image)
                .unwrap()
                .pin();
            h0.refresh(pin, 0).unwrap();
            h0.io.call_image(7, 1, 0);
            h0.io.call_image(7, 1, 0);
            // Keep the original positive quantum in the production staged slot.
            crate::inventory::fail_next_classic_commit_for_test("retain original positive batch");
        }
        retain_scripted_event_cursor(&mut h0.io);
        let engagement = h0.engagement.clone();
        fixture.lane.install_test_io(Box::new(h0));
        let mut first = None;
        let mut first_consumer = 0;
        let mut ticks = 0;
        fixture.lane = crate::inventory::classic_semantic_ticks_for_test(
            &mut fixture.scene.coordinator,
            fixture.lane,
            2,
            |coordinator, _, staged| {
                assert!(staged, "the original quantum stays staged");
                let batch = coordinator
                    .pending_semantic_batch_for_test()
                    .expect("the actual original collected batch remains owned");
                let fingerprint = held_batch_fingerprint(batch);
                assert_eq!(batch.is_empty(), !positive);
                if positive {
                    assert!(batch.outcomes().iter().any(|outcome| matches!(
                        outcome, TickOutcome::Call(call) if matches!(call.route(), Route::Joined(_))
                    )));
                }
                let observed = engagement.borrow();
                assert_eq!(
                    observed.ticks, 1,
                    "held publication forbids another EVENTS collection"
                );
                assert_eq!(observed.events_consumer, if positive { 8 } else { 0 });
                if let Some(first) = first.as_ref() {
                    assert_eq!(
                        &fingerprint, first,
                        "same positions, records, receipts and allocation"
                    );
                    assert_eq!(
                        observed.discovery_consumer,
                        first_consumer + 2048,
                        "the held-batch hook services another bounded256 discovery records"
                    );
                } else {
                    first = Some(fingerprint);
                    first_consumer = observed.discovery_consumer;
                }
                ticks += 1;
            },
        );
        assert_eq!(ticks, 2);
        fixture
            .scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut fixture.lane))
            .unwrap();
        let returns: u64 = fixture
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|row| row.api_returns)
            .sum();
        assert_eq!(
            returns,
            u64::from(positive),
            "the original call publishes exactly once"
        );
        assert!(
            fixture
                .scene
                .coordinator
                .pending_semantic_batch_for_test()
                .is_none()
        );
    }

    #[test]
    fn live_discovery_progresses_while_positive_batch_is_staged() {
        discovery_service_while_batch_is_staged(true);
    }

    #[test]
    fn live_discovery_progresses_while_empty_batch_is_staged() {
        discovery_service_while_batch_is_staged(false);
    }

    #[test]
    fn live_discovery_service_keeps_joint_gated_and_finished_readers_owned() {
        for state in ["joint", "gated", "finished"] {
            let mut fixture = bound_lane_scene(ImageIdentity {
                task_cookie: 7,
                exec_id: 1,
            });
            let mut h0 = H0TestIo::new(fixture.lane.domain());
            h0.discovery = Some(discovery_records(1));
            h0.io.call_image(7, 1, 0);
            retain_scripted_event_cursor(&mut h0.io);
            let engagement = h0.engagement.clone();
            fixture.lane.install_test_io(Box::new(h0));
            match state {
                "joint" => fixture.lane.set_test_joint_machine(true),
                "gated" => fixture.lane.request_semantic_stop(),
                "finished" => {
                    assert!(fixture.lane.finish_semantic_stop().is_some());
                }
                _ => unreachable!(),
            }
            fixture.lane.service_live_discovery();
            let observed = engagement.borrow();
            assert_eq!(observed.discovery_consumer, 0, "{state}");
            assert_eq!(observed.events_consumer, 0, "{state}");
            assert_eq!(observed.ticks, 0, "{state}");
        }
    }

    /// Published semantic edge rows: (api returns, historical-only
    /// returns, lossy, started, completed).
    fn operation_edge_rows(scene: &CustodyScene) -> Vec<(Option<u64>, u64, bool, u64, u64)> {
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|row| {
                let started = row.semantics.as_ref().map(|s| s.started()).unwrap_or(0);
                let completed = row.semantics.as_ref().map(|s| s.completed()).unwrap_or(0);
                (
                    row.api_returns,
                    row.historical_only_returns,
                    row.lossy,
                    started,
                    completed,
                )
            })
            .collect()
    }

    #[test]
    fn refresh_bind_tick_validate_share_one_custody_arc() {
        let mut scene = CustodyScene::new();
        let pid = std::process::id();
        let caller = scene.admit(pid, 50);
        scene.map(caller, pid, 60);
        let detailed = scene.detailed;
        let module = scene.module.clone();
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        scene.answer(pid, detailed, 7);
        scene.bind_image(detailed, vec![(7, 1, pid, 100)], 1_000);
        // The production refresh pin: one duplication off the live pin,
        // given to H0's refresh (inventory/mod.rs `bind_semantic_callers`).
        let pin: Arc<PidPin> = Arc::new(
            scene
                .coordinator
                .adapter()
                .live_pin(pid)
                .and_then(|(_, pin)| pin.try_clone().ok())
                .unwrap(),
        );
        // H0 serves this pin's targets through the same Arc.
        let mut io = ScriptIo::new(NativeDomainId::mint());
        io.pin = pin.clone();
        let mut capture = capture(&io);
        let refresh = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
        assert_eq!(
            refresh.current().len(),
            1,
            "the accepted refresh scan mints one receipt"
        );
        let refreshed = refresh.current()[0].original_pin().clone();
        assert!(
            Arc::ptr_eq(&refreshed, &pin),
            "H0 retains the exact refresh Arc"
        );
        // The binding stores the passed Arc, never a re-duplication.
        scene
            .coordinator
            .bind_semantic_caller_with_pin(
                caller,
                module,
                detailed,
                image,
                &mut scene.identity,
                pin.clone(),
            )
            .unwrap();
        let bound = scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .unwrap()
            .pin();
        assert!(
            Arc::ptr_eq(&bound, &pin),
            "the stored binding shares the refresh Arc"
        );
        // The refresh receipt validates through the retained Arc.
        let mut scratch = TickReport::default();
        assert_eq!(
            capture.validate_current_with(&mut io, &refresh.current()[0], &mut scratch),
            Ok(())
        );
        // A fresh-image tick scans through the binding pin: the minted
        // receipt shares it and validates.
        io.call_image(2, 1, 0);
        let tick = capture.tick_with(&mut io).unwrap();
        assert!(
            tick.calls()
                .any(|call| matches!(call.route(), crate::discovery::instances::Route::Joined(_))),
            "the tick serves the fresh image"
        );
        assert_eq!(tick.current().len(), 1);
        assert!(
            Arc::ptr_eq(tick.current()[0].original_pin(), &bound),
            "the tick receipt shares the binding Arc"
        );
        assert_eq!(
            capture.validate_current_with(&mut io, &tick.current()[0], &mut scratch),
            Ok(())
        );
    }

    #[test]
    fn lane_admission_refresh_settles_deferral_refusals_at_the_counting_site() {
        // Through the lane's own refresh (the production counting
        // site in `refresh_candidate_with_custody_inner`), not the
        // ledger directly: a refused pass counts, the minting retry
        // settles it, and a never-learned endpoint stays counted.
        let mut lane = AttestedSemanticLane::start(
            operation_subset(),
            &Scope::Pid(std::process::id()),
            BackendSelection::Auto,
        )
        .expect("shell lane starts");
        let domain = lane.domain();
        let mut h0 = H0TestIo::new(domain);
        let pin = h0.io.pin.clone();
        h0.io.fail_next_scans = 1;
        lane.install_test_io(Box::new(h0));
        lane.refresh_candidate_with_custody(pin.clone(), 99)
            .expect("the unlearned slot refreshes without a receipt");
        let (total, _) = lane.admission_scan_refusals_for_test();
        assert_eq!(total, 1, "the unlearned endpoint counts at the lane");
        lane.refresh_candidate_with_custody(pin.clone(), 0)
            .expect("the refused scan refreshes without a receipt");
        let (total, _) = lane.admission_scan_refusals_for_test();
        assert_eq!(total, 2, "the scan refusal counts at the lane");
        lane.refresh_candidate_with_custody(pin, 0)
            .expect("the retry refreshes");
        let (total, counts) = lane.admission_scan_refusals_for_test();
        assert_eq!(
            total, 1,
            "the lane counting site settles slot 0 on mint; slot 99 stays refused"
        );
        assert_eq!(
            crate::inventory_semantics::scan_refusals_gap_reason(&counts),
            Some("1 scan refusals (coverage=1)".to_string()),
            "only the never-admitted endpoint stays named"
        );
    }

    #[test]
    fn failed_bind_retry_reuses_h0_retained_arc_through_production_loop() {
        let mut lane = AttestedSemanticLane::start(
            operation_subset(),
            &Scope::Pid(std::process::id()),
            BackendSelection::Auto,
        )
        .expect("shell lane starts");
        let domain = lane.domain();
        let mut scene = CustodyScene::new();
        scene.coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(domain, 0)),
                ..ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        let pid = std::process::id();
        let caller = scene.admit(pid, 50);
        scene.map(caller, pid, 60);
        let module = scene.module.clone();
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        // H0 shares the bind domain exactly as a live lane would;
        // the scan proves the same image the coordinator proof
        // expects.
        let mut h0 = H0TestIo::new(domain);
        h0.io.output_image = Some(image);
        lane.install_test_io(Box::new(h0));
        let targets = vec![(caller, pid, 0u32, module)];
        let mut passed: Vec<Arc<PidPin>> = Vec::new();
        let mut minted: Vec<(Vec<ImageIdentity>, Arc<PidPin>)> = Vec::new();
        // The production bind loop over the lane's own refresh: the
        // refresh closure records each pass's offered pin and the
        // images plus effective custody Arc the lane reports.
        macro_rules! drive_pass {
            () => {{
                let mut refresh = |pin: Arc<PidPin>, slot: u32| {
                    passed.push(pin.clone());
                    let report = lane.refresh_candidate_with_custody(pin, slot)?;
                    minted.push((report.0.clone(), report.1.clone()));
                    Ok(report)
                };
                crate::inventory::bind_semantic_candidates(
                    &mut scene.coordinator,
                    domain,
                    &mut scene.identity,
                    &targets,
                    &mut refresh,
                );
            }};
        }
        // Pass N: the refresh accepts (H0 retains Arc A) but the
        // coordinator proof refuses without identity evidence.
        drive_pass!();
        assert!(
            scene.coordinator.semantic_bindings().get(caller).is_none(),
            "pass N binds nothing without identity evidence"
        );
        assert_eq!(passed.len(), 1);
        assert_eq!(minted[0].0, vec![image]);
        assert!(
            Arc::ptr_eq(&minted[0].1, &passed[0]),
            "H0 retains the exact pass-N refresh Arc"
        );
        // Pass N+1: identity evidence arrives; the retry duplicates
        // a fresh Arc B but must bind through H0's retained Arc A.
        scene.answer(pid, domain, 7);
        scene.bind_image(domain, vec![(7, 1, pid, 100)], 1_000);
        drive_pass!();
        assert_eq!(passed.len(), 2);
        assert!(
            !Arc::ptr_eq(&passed[0], &passed[1]),
            "each pass duplicates its pin fresh: the retry really offers Arc B"
        );
        assert_eq!(minted.len(), 2);
        assert_eq!(minted[1].0, vec![image]);
        assert!(
            Arc::ptr_eq(&minted[1].1, &passed[0]),
            "the retry receipt carries the retained Arc"
        );
        let bound = scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .expect("the retry binds after an accepted-refresh/failed-bind pass")
            .pin();
        assert!(
            Arc::ptr_eq(&bound, &passed[0]),
            "the retry binding shares H0's retained Arc A, not the fresh duplicate"
        );
        // The retry receipt finalizes through the lane: the next
        // tick stages the stashed retry proof and the commit
        // registers it against the retained Arc.
        let batch = {
            let bindings = scene
                .coordinator
                .semantic_bindings_mut()
                .bindings_for_tick();
            lane.tick(bindings).unwrap()
        };
        assert!(
            !batch.is_empty(),
            "the tick batch carries the stashed retry proof"
        );
        scene.coordinator.stage_semantic_batch(batch);
        scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut lane))
            .unwrap();
        let gaps: Vec<(String, String)> = scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect();
        assert!(
            !gaps.iter().any(|gap| gap.0 == "semantic receipt refused"),
            "the retry proof validates through the retained Arc: {gaps:?}"
        );
        assert_eq!(
            scene.coordinator.registry().instances().count(),
            1,
            "the retry receipt registers one instance at commit"
        );
    }

    /// Stash overflow preserves the fault-era invalidation: with
    /// 1024 pending calls, the next audit emits the FaultEra
    /// invalidation first and resolves all 1024 calls behind it, so
    /// the refresh report holds 1025 outcomes against the 1024-item
    /// stash. The shed outcome must be a call, never the
    /// invalidation: the merged batch finalizes the exact
    /// H0-minted loss boundary through the production commit.
    #[test]
    fn stash_overflow_preserves_fault_era_invalidation_at_1024_pending() {
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        let mut fixture = bound_lane_scene(image);
        let domain = fixture.lane.domain();
        let mut h0 = H0TestIo::new(domain);
        h0.io.output_image = Some(image);
        // Image 7 never scans: every record parks Pending.
        h0.io.fail_cookie = Some(image.task_cookie);
        for _ in 0..MAX_PENDING {
            h0.io.call(image.task_cookie, 0);
        }
        let parked = h0.tick(domain).unwrap();
        assert!(
            parked.is_empty(),
            "all 1024 records park pending with no scan to resolve them"
        );
        // The fault era moves: the next audit invalidates first,
        // then resolves every pending call behind it.
        h0.io.health.push_back(Ok(Health {
            fault: 1,
            sticky: 0,
        }));
        let pin: Arc<PidPin> = Arc::new(
            fixture
                .scene
                .coordinator
                .adapter()
                .live_pin(std::process::id())
                .and_then(|(_, pin)| pin.try_clone().ok())
                .unwrap(),
        );
        let (images, _effective) = h0.refresh(pin, 0).unwrap();
        assert!(images.is_empty());
        assert_eq!(
            h0.shed, 1,
            "1025 outcomes against the 1024-item stash shed exactly one"
        );
        fixture.lane.install_test_io(Box::new(h0));
        // The next lane tick merges the stashed evidence and the
        // pass commit finalizes it: H2 must see the exact
        // H0-minted FaultEra boundary, not a refusal count.
        let batch = {
            let bindings = fixture
                .scene
                .coordinator
                .semantic_bindings_mut()
                .bindings_for_tick();
            fixture.lane.tick(bindings).unwrap()
        };
        assert!(
            !batch.is_empty(),
            "the tick batch carries the stashed overflow evidence"
        );
        fixture.scene.coordinator.stage_semantic_batch(batch);
        fixture
            .scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut fixture.lane))
            .unwrap();
        assert_eq!(
            fixture.lane.take_last_conversion_barrier(),
            Some(MAX_PENDING as u64 + 1),
            "the FaultEra invalidation survives the stash: its position fences conversion"
        );
    }

    /// Quiet registration end to end through the production lane
    /// and finalizer: a no-call refresh proves the quiet provider's
    /// partition, the proof waits the normal 1s pass schedule, the
    /// next lane tick stages it, and the pass commit finalizes it
    /// into one registration. Past the receipt window the same
    /// proof refuses through the audited path and registers
    /// nothing.
    #[test]
    fn quiet_refresh_registers_through_next_tick_batch() {
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        for buffered in [false, true] {
            let mut fixture = bound_lane_scene(image);
            let domain = fixture.lane.domain();
            let mut h0 = H0TestIo::new(domain);
            h0.io.output_image = Some(image);
            let pin: Arc<PidPin> = Arc::new(
                fixture
                    .scene
                    .coordinator
                    .adapter()
                    .live_pin(std::process::id())
                    .and_then(|(_, pin)| pin.try_clone().ok())
                    .unwrap(),
            );
            // The production refresh: one accepted no-call scan,
            // stashed for the next tick batch.
            let (images, _effective) = h0.refresh(pin, 0).unwrap();
            assert_eq!(images, vec![image]);
            assert_eq!(h0.shed, 0);
            assert!(h0.has_pending_evidence());
            // The normal pass schedule (1s) or past the receipt
            // window (3s > 2s pending): only timing differs.
            h0.io.now += Duration::from_secs(if buffered { 3 } else { 1 });
            fixture.lane.install_test_io(Box::new(h0));
            // The next tick batch through the lane, finalized by
            // the pass commit beside the physical evidence.
            let batch = {
                let bindings = fixture
                    .scene
                    .coordinator
                    .semantic_bindings_mut()
                    .bindings_for_tick();
                fixture.lane.tick(bindings).unwrap()
            };
            assert!(
                !batch.is_empty(),
                "the tick batch carries the stashed quiet proof"
            );
            fixture.scene.coordinator.stage_semantic_batch(batch);
            fixture
                .scene
                .coordinator
                .commit_batch_with_semantics(false, Some(&mut fixture.lane))
                .unwrap();
            let gaps: Vec<(String, String)> = fixture
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .map(|gap| (gap.subject.clone(), gap.reason.clone()))
                .collect();
            if buffered {
                assert_eq!(
                    fixture.scene.coordinator.registry().instances().count(),
                    0,
                    "an expired proof registers nothing"
                );
                assert!(
                    gaps.contains(&(
                        "semantic receipt refused".to_string(),
                        "deadline".to_string()
                    )),
                    "the expired proof refuses through the audited path: {gaps:?}"
                );
                continue;
            }
            assert!(
                !gaps.iter().any(|gap| gap.0 == "semantic receipt refused"),
                "the fresh proof validates: {gaps:?}"
            );
            assert_eq!(
                fixture.scene.coordinator.registry().instances().count(),
                1,
                "the quiet proof registers one instance at commit"
            );
        }
    }

    /// Drive a quiet refresh receipt through ClassicDriver using
    /// H0's actual minting, stash merge and receipt validator. The
    /// original proof clock ages before the driver stages it.
    fn classic_tick_with_aged_refresh(remaining: Duration) -> CustodyScene {
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        let mut fixture = bound_lane_scene(image);
        let domain = fixture.lane.domain();
        let pin = fixture
            .scene
            .coordinator
            .semantic_bindings()
            .find_by_image(domain, image)
            .unwrap()
            .pin();
        let mut h0 = H0TestIo::new(domain);
        h0.io.output_image = Some(image);
        h0.capture.limits.pending_for = Duration::from_secs(2);
        let staged_at = Instant::now();
        h0.io.now = staged_at - (Duration::from_secs(2) - remaining);
        let (images, retained) = h0.refresh(pin.clone(), 0).unwrap();
        assert_eq!(images, vec![image]);
        assert!(Arc::ptr_eq(&retained, &pin));
        assert!(h0.has_pending_evidence());
        assert_eq!(
            h0.last_refresh_deadline
                .unwrap()
                .saturating_duration_since(staged_at),
            remaining,
            "the original H0 receipt has the selected lifetime at staging"
        );
        // Aging preserves the minted deadline: no re-proof or new
        // receipt is supplied by this no-call tick.
        h0.io.now = staged_at;
        fixture.lane.install_test_io(Box::new(h0));
        let _lane = crate::inventory::classic_semantic_tick_for_test(
            &mut fixture.scene.coordinator,
            fixture.lane,
        );
        fixture.scene
    }

    #[test]
    fn short_lived_refresh_receipt_commits_through_classic_driver() {
        for (remaining, expected_instances) in
            [(Duration::from_millis(300), 1), (Duration::ZERO, 0)]
        {
            let scene = classic_tick_with_aged_refresh(remaining);
            assert_eq!(
                scene.coordinator.registry().instances().count(),
                expected_instances,
                "original remaining={remaining:?}: registration follows real H0 validation"
            );
            let refusals: Vec<&str> = scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .filter(|gap| gap.subject == "semantic receipt refused")
                .map(|gap| gap.reason.as_str())
                .collect();
            if remaining.is_zero() {
                assert_eq!(refusals, vec!["deadline"]);
            } else {
                assert!(
                    refusals.is_empty(),
                    "fresh receipt refuses nothing: {refusals:?}"
                );
            }
        }
    }

    #[test]
    fn longer_lived_refresh_receipt_commits_through_classic_driver() {
        // Above the old 1s threshold, publication still must be
        // prompt: later tick scheduling cannot guarantee the
        // remaining original receipt window will survive.
        let scene = classic_tick_with_aged_refresh(Duration::from_millis(1_500));
        assert_eq!(scene.coordinator.registry().instances().count(), 1);
        assert!(
            scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .all(|gap| gap.subject != "semantic receipt refused")
        );
    }

    /// Terminal drain through production with real H0 receipts
    /// under delayed quiescence: Q arrives after 4 servicing
    /// quanta, each aging H0 1s (4s total, past the 2s receipt
    /// window). Every drained batch commits promptly in its own
    /// quantum through the production drain and receipt finalizer,
    /// so the drained Init/Sign pair validates fresh and completes
    /// one operation. Both orders run: a receipt minted by the
    /// drain itself, and a refresh receipt stashed before the stop
    /// (flushed by the drain's pre-flush).
    #[test]
    fn prompt_drain_commits_complete_operation_under_delayed_quiescence() {
        use crate::discovery::caller_registry::instance_input::InstanceReason;

        for prestashed in [false, true] {
            let image = ImageIdentity {
                task_cookie: 7,
                exec_id: 1,
            };
            let mut fixture = bound_lane_scene(image);
            let domain = fixture.lane.domain();
            let mut h0 = H0TestIo::new(domain);
            h0.io.output_image = Some(image);
            h0.io.semantic_call("C_SignInit", 0, 0);
            h0.io.records.back_mut().unwrap().base.event.image = image;
            h0.io.semantic_call("C_Sign", 0, 0);
            h0.io.records.back_mut().unwrap().base.event.image = image;
            if prestashed {
                // A quiet refresh proves the partition before the
                // stop; its proof waits stashed for the pre-flush.
                let pin: Arc<PidPin> = Arc::new(
                    fixture
                        .scene
                        .coordinator
                        .adapter()
                        .live_pin(std::process::id())
                        .and_then(|(_, pin)| pin.try_clone().ok())
                        .unwrap(),
                );
                let (images, _effective) = h0.refresh(pin, 0).unwrap();
                assert_eq!(images, vec![image]);
                assert!(h0.has_pending_evidence());
            }
            // Delayed quiescence: Q after 4 quanta of the 5s stop
            // budget, each quantum aging H0 1s. The 4s total passes
            // the 2s receipt window: only prompt per-quantum
            // commits validate fresh.
            assert!(
                Duration::from_secs(4) < crate::run::STOP_QUIESCE_BUDGET,
                "the delayed quiescence fits the stop budget"
            );
            h0.tick_advance = Duration::from_secs(1);
            h0.quiesce_after = 4;
            fixture.lane.install_test_io(Box::new(h0));
            let summary = fixture.lane.run_semantic_drain_committing(
                &mut fixture.scene.coordinator,
                &[],
                Instant::now,
            );
            assert!(summary.quiesced, "prestashed={prestashed}: quiesces");
            assert!(
                summary.final_drain,
                "prestashed={prestashed}: drains exactly to Q"
            );
            assert!(
                !summary.semantic_loss,
                "prestashed={prestashed}: no semantic loss"
            );
            assert_eq!(
                summary.drain_batches, 1,
                "prestashed={prestashed}: exactly the Init/Sign quantum commits"
            );
            // H0 stops once, after every drained batch published;
            // the terminal Finish batch commits separately.
            let finish = fixture.lane.finish_semantic_stop().unwrap();
            fixture.scene.coordinator.stage_semantic_batch(finish);
            fixture
                .scene
                .coordinator
                .commit_batch_with_semantics(false, Some(&mut fixture.lane))
                .unwrap();
            let gaps: Vec<(String, String)> = fixture
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .map(|gap| (gap.subject.clone(), gap.reason.clone()))
                .collect();
            assert!(
                !gaps.iter().any(|gap| gap.0 == "semantic receipt refused"),
                "prestashed={prestashed}: the drained proof validates: {gaps:?}"
            );
            assert_eq!(
                operation_edge_rows(&fixture.scene),
                vec![(Some(2), 0, true, 1, 1)],
                "prestashed={prestashed}: the drained Init/Sign pair completes one operation; \
                     the terminal stop discloses lossy"
            );
            let reasons: Vec<InstanceReason> = fixture
                .scene
                .coordinator
                .registry()
                .instance_semantic_edges()
                .next()
                .unwrap()
                .reasons
                .iter()
                .copied()
                .collect();
            assert_eq!(
                reasons,
                vec![InstanceReason::SemanticLoss, InstanceReason::CaptureStopped],
                "prestashed={prestashed}: only the terminal stop fences the completed \
                     operation (boundary plus cause)"
            );
        }
    }

    /// Prompt commitment retains no batches across quanta: the SAME
    /// 2600-record population drains through the production committing
    /// drain over 4 vs 16 serviced quanta. The population mixes 2400
    /// completing file-0 Init/Sign pairs at zero fault (genuine
    /// completions, so the run is not vacuous), 100 max-stamp-fault
    /// file-0 calls (fault outcomes on the completing path), and 100
    /// max-stamp-fault file-1 calls. Stamp fault routes before scan
    /// queueing, so both fault cohorts resolve as FaultEra outcomes
    /// on the collecting ticks: nothing parks in `awaiting`, and the
    /// configured file-1 scan fault is never attempted. The
    /// engagement asserts pin this disposition (200 FaultEra routes,
    /// completing-path scans only) so the coverage claim stays
    /// honest. At the 1024-record tick limit the population
    /// commits as exactly 3 batches (1024/1024/552) in both runs;
    /// the extra 12 empty quanta retain nothing — live requested
    /// bytes, pool charges and completed operations are identical,
    /// proving serviced quanta never accumulate batches.
    #[test]
    fn prompt_drain_many_quanta_retain_no_batches() {
        struct Run {
            live_bytes: usize,
            peak_bytes: usize,
            cumulative_requested_bytes: usize,
            allocation_requests: usize,
            pool_charged_delta: usize,
            completed: u64,
        }

        let mut runs = Vec::new();
        for quanta in [4usize, 16usize] {
            let image = ImageIdentity {
                task_cookie: 7,
                exec_id: 1,
            };
            let mut fixture = bound_lane_scene(image);
            let domain = fixture.lane.domain();
            let mut h0 = H0TestIo::new(domain);
            h0.io.output_image = Some(image);
            // Held calls: file-1 scans fail, so these stay in
            // `awaiting` across every serviced quantum, at max fault.
            h0.io.fail_file = Some(1);
            for index in 0..100 {
                let name = if index % 2 == 0 {
                    "C_SignInit"
                } else {
                    "C_Sign"
                };
                h0.io.semantic_call(name, 1, u32::MAX);
                h0.io.records.back_mut().unwrap().base.event.image = image;
            }
            // Max-fault outcomes on the completing path.
            for index in 0..100 {
                let name = if index % 2 == 0 {
                    "C_SignInit"
                } else {
                    "C_Sign"
                };
                h0.io.semantic_call(name, 0, u32::MAX);
                h0.io.records.back_mut().unwrap().base.event.image = image;
            }
            // Genuine completions at zero fault: 1200 Init/Sign pairs.
            for index in 0..2400 {
                let name = if index % 2 == 0 {
                    "C_SignInit"
                } else {
                    "C_Sign"
                };
                h0.io.semantic_call(name, 0, 0);
                h0.io.records.back_mut().unwrap().base.event.image = image;
            }
            // 16 quanta age 1.6s: inside the 2s receipt window, so
            // prompt commits validate fresh in both runs.
            h0.tick_advance = Duration::from_millis(100);
            h0.quiesce_after = quanta;
            let engagement = h0.engagement.clone();
            fixture.lane.install_test_io(Box::new(h0));
            let pool_before = fixture
                .scene
                .coordinator
                .registry()
                .semantic_resource_snapshot();
            let (summary, peak, allocs, requested) = crate::test_alloc::counted_peak_during(|| {
                fixture.lane.run_semantic_drain_committing(
                    &mut fixture.scene.coordinator,
                    &[],
                    Instant::now,
                )
            });
            assert!(!peak.incomplete, "quanta={quanta}: peak tracked");
            assert!(summary.quiesced, "quanta={quanta}: quiesces");
            assert_eq!(
                summary.drain_batches, 3,
                "quanta={quanta}: 2600 records commit as 3 batches"
            );
            let pool_after = fixture
                .scene
                .coordinator
                .registry()
                .semantic_resource_snapshot();
            let rows = operation_edge_rows(&fixture.scene);
            assert_eq!(rows.len(), 1, "quanta={quanta}: one edge row");
            let started = rows[0].3;
            let completed = rows[0].4;
            assert!(
                completed > 0,
                "quanta={quanta}: genuine pairs complete; the run is not vacuous"
            );
            // Fault engagement: both max-stamp cohorts
            // fault-route through the real router (200 FaultEra
            // outcomes, all on the collecting ticks), while scans
            // run only on the completing file-0 path (one per
            // collecting tick). Stamp fault routes before scan
            // queueing, so the configured file-1 scan fault is
            // never attempted and nothing parks in `awaiting` —
            // the disposition below pins what the fault setup
            // really covers, not just what it configures.
            let engagement = engagement.borrow();
            println!(
                "H3_MEM_PROMPT_DRAIN_ENGAGEMENT {{\"quanta\": {quanta}, \
                     \"started\": {started}, \"completed\": {completed}, \
                     \"ticks\": {}, \"awaiting_max\": {}, \
                     \"attempted_files\": {:?}, \
                     \"faultera_total\": {}}}",
                engagement.ticks,
                engagement.awaiting_max,
                engagement.attempted_files,
                engagement.faultera_total,
            );
            assert_eq!(
                engagement.faultera_total, 200,
                "quanta={quanta}: both max-stamp cohorts fault-route"
            );
            assert_eq!(
                engagement.attempted_files,
                vec![0, 0, 0],
                "quanta={quanta}: scans run only on the completing path"
            );
            runs.push((
                quanta,
                Run {
                    live_bytes: peak.live_bytes,
                    peak_bytes: peak.peak_bytes,
                    cumulative_requested_bytes: requested,
                    allocation_requests: allocs,
                    pool_charged_delta: pool_after
                        .charged_bytes
                        .saturating_sub(pool_before.charged_bytes),
                    completed,
                },
            ));
        }
        let (short_quanta, short) = &runs[0];
        let (long_quanta, long) = &runs[1];
        assert_eq!(
            (long.live_bytes, long.pool_charged_delta, long.completed),
            (short.live_bytes, short.pool_charged_delta, short.completed),
            "the extra {} serviced quanta retain nothing",
            long_quanta - short_quanta
        );
        assert!(
            long.peak_bytes >= long.live_bytes
                && long.cumulative_requested_bytes >= long.peak_bytes,
            "peak labels order: cumulative >= peak >= live"
        );
        for (quanta, run) in &runs {
            println!(
                "H3_MEM_PROMPT_DRAIN {{\"quanta\": {quanta}, \
                     \"drain_batches\": 3, \
                     \"peak_live_retained_bytes\": {}, \
                     \"peak_transient_bytes\": {}, \
                     \"cumulative_requested_bytes\": {}, \
                     \"allocation_requests\": {}, \
                     \"pool_charged_delta_bytes\": {}, \
                     \"completed\": {}}}",
                run.live_bytes,
                run.peak_bytes - run.live_bytes,
                run.cumulative_requested_bytes,
                run.allocation_requests,
                run.pool_charged_delta,
                run.completed,
            );
        }
    }
}

/// B17 W1 capture-level disclosure twins: the semantic-capture report must
/// name a global-only continuation with `instance_reload_not_excluded` and
/// stay silent on a same-triple refresh. The label assertions read the
/// produced report's evidence rendering, so they fail while the drain is
/// unwired and pass once the adapter publishes the disclosure.
mod b17_capture_disclosure {
    use super::*;

    const BASE: u64 = 0x7f00_0000_0000;
    const TEXT_OFF: u64 = 0x2000;
    const COOKIE: u64 = 0x51;

    fn ranges() -> Vec<MapRange> {
        vec![
            MapRange::new(BASE, BASE + 0x1000, 0, false),
            MapRange::new(BASE + 0x1000, BASE + 0x3000, 0x1000, true),
            MapRange::new(BASE + 0x3000, BASE + 0x4000, 0x3000, false),
        ]
    }

    fn image() -> ImageIdentity {
        ImageIdentity {
            task_cookie: COOKIE,
            exec_id: 7,
        }
    }

    fn fixture() -> (SemanticCapture, ScriptIo, Endpoint) {
        let domain = NativeDomainId::mint();
        let io = ScriptIo::small(domain);
        let capture = capture(&io);
        let endpoint = io.endpoint(0).expect("slot 0 scripted");
        (capture, io, endpoint)
    }

    fn scan(
        capture: &mut SemanticCapture,
        io: &mut ScriptIo,
        endpoint: Endpoint,
        local: u64,
        global: u64,
    ) -> TickReport {
        let fence = capture.router.fence();
        let proof = acquire_test_scan(
            io.domain,
            image(),
            endpoint.file_slot,
            CompleteEpochs {
                local,
                global,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            ranges(),
            fence,
        )
        .expect("stable acquisition");
        let job = ScanJob {
            image: image(),
            endpoint,
            slot: 0,
            pin: io.pin.clone(),
            deadline: io.now + Duration::from_secs(60),
            birth_cut: None,
        };
        let mut report = TickReport::default();
        capture.accept_scan(io, proof, &job, fence, &mut report);
        report
    }

    fn stamp(local: u32, global: u32) -> InstanceStamp {
        InstanceStamp {
            epoch: local,
            global,
            fault: 0,
            file_slot_plus1: 1,
            flags: instance::STAMP_VALID,
        }
    }

    fn route(capture: &mut SemanticCapture, token: u64, local: u32, global: u32) -> Route {
        let domain = capture.router.domain();
        capture.router.route(CallFacts {
            token,
            domain,
            image: image(),
            entry: stamp(local, global),
            ret: stamp(local, global),
            ip: EntryIp::new(BASE + TEXT_OFF),
            attached_offset: Some(TEXT_OFF),
        })
    }

    fn joined(route: Route) -> InstanceId {
        match route {
            Route::Joined(id) => id,
            other => panic!("expected a join, got {other:?}"),
        }
    }

    #[test]
    fn b17_capture_report_publishes_reload_disclosure() {
        let (mut capture, mut io, endpoint) = fixture();
        let first = scan(&mut capture, &mut io, endpoint, 2, 0);
        assert_eq!(first.observations, vec![ObserveOutcome::New]);
        let id = joined(route(&mut capture, 1, 2, 0));
        let second = scan(&mut capture, &mut io, endpoint, 2, 1);
        assert_eq!(second.observations, vec![ObserveOutcome::Continued]);
        assert_eq!(joined(route(&mut capture, 2, 2, 1)), id);
        assert_eq!(
            second.reload_not_excluded.len(),
            1,
            "one identity disclosed"
        );
        assert_eq!(
            second.reload_not_excluded[0].label, RELOAD_NOT_EXCLUDED_LABEL,
            "the frozen finite label"
        );
        assert_eq!(
            second.reload_not_excluded[0].label,
            "instance_reload_not_excluded"
        );
        assert_eq!(second.reload_not_excluded[0].image, image());
        assert_eq!(second.reload_not_excluded[0].file_slot, endpoint.file_slot);
        assert_eq!(second.reload_not_excluded[0].ids, vec![id]);
        assert_eq!(second.continued_across_global, 1);
        assert_eq!(second.joined_across_global, 0);
        let evidence = format!("{:?}", second);
        assert!(
            evidence.contains("instance_reload_not_excluded"),
            "global-only continuation must disclose, got: {evidence}"
        );
        // A same-triple refresh over the tainted entry continues without
        // re-yielding the disclosure; the joined counter now shows the
        // tainted join.
        let third = scan(&mut capture, &mut io, endpoint, 2, 1);
        assert_eq!(third.observations, vec![ObserveOutcome::Continued]);
        assert!(third.reload_not_excluded.is_empty(), "no re-yield");
        assert_eq!(third.continued_across_global, 1);
        assert_eq!(third.joined_across_global, 1);
        let refresh = format!("{:?}", third);
        assert!(
            !refresh.contains("instance_reload_not_excluded"),
            "refresh must not re-yield, got: {refresh}"
        );
    }

    #[test]
    fn b17_capture_report_silent_on_same_triple_refresh() {
        let (mut capture, mut io, endpoint) = fixture();
        let first = scan(&mut capture, &mut io, endpoint, 2, 0);
        assert_eq!(first.observations, vec![ObserveOutcome::New]);
        let id = joined(route(&mut capture, 1, 2, 0));
        let second = scan(&mut capture, &mut io, endpoint, 2, 0);
        assert_eq!(second.observations, vec![ObserveOutcome::Continued]);
        assert_eq!(joined(route(&mut capture, 2, 2, 0)), id);
        assert!(second.reload_not_excluded.is_empty(), "nothing undecidable");
        assert_eq!(second.continued_across_global, 0);
        assert_eq!(second.joined_across_global, 0);
        let evidence = format!("{:?}", second);
        assert!(
            !evidence.contains("instance_reload_not_excluded"),
            "same-triple refresh must stay silent, got: {evidence}"
        );
    }
}

/// B17 W2 wire twins: the disclosure quadrant must travel from the
/// capture report through the batch and the coordinator ledger into the
/// v3 profile-lane evidence render. One artifact carries the churned
/// identity's IDs plus the capture counts, with the clean control
/// identity of the same capture absent from the key; a clean-only
/// capture omits the key entirely (absent, never zero).
mod b17_wire_projection {
    use super::*;
    use crate::attach::{BackendSelection, Scope};
    use crate::discovery::caller_registry::{OsProcessSource, RegistryLimits};
    use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
    use crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset;
    use crate::discovery::hooks::HookRegistry;
    use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
    use crate::inventory_semantics::{AttestedSemanticLane, SemanticBatch};
    use std::collections::{BTreeMap, BTreeSet};

    const BASE: u64 = 0x7f00_0000_0000;
    const TEXT_OFF: u64 = 0x2000;
    const CHURNED: ImageIdentity = ImageIdentity {
        task_cookie: 0x51,
        exec_id: 7,
    };
    const CLEAN: ImageIdentity = ImageIdentity {
        task_cookie: 0x52,
        exec_id: 9,
    };

    fn ranges() -> Vec<MapRange> {
        vec![
            MapRange::new(BASE, BASE + 0x1000, 0, false),
            MapRange::new(BASE + 0x1000, BASE + 0x3000, 0x1000, true),
            MapRange::new(BASE + 0x3000, BASE + 0x4000, 0x3000, false),
        ]
    }

    fn fixture() -> (SemanticCapture, ScriptIo, Endpoint) {
        let domain = NativeDomainId::mint();
        let io = ScriptIo::small(domain);
        let capture = capture(&io);
        let endpoint = io.endpoint(0).expect("slot 0 scripted");
        (capture, io, endpoint)
    }

    fn scan(
        capture: &mut SemanticCapture,
        io: &mut ScriptIo,
        endpoint: Endpoint,
        image: ImageIdentity,
        local: u64,
        global: u64,
    ) -> TickReport {
        scan_ranges(capture, io, endpoint, image, local, global, ranges())
    }

    fn scan_ranges(
        capture: &mut SemanticCapture,
        io: &mut ScriptIo,
        endpoint: Endpoint,
        image: ImageIdentity,
        local: u64,
        global: u64,
        scan_ranges: Vec<MapRange>,
    ) -> TickReport {
        let fence = capture.router.fence();
        let proof = acquire_test_scan(
            io.domain,
            image,
            endpoint.file_slot,
            CompleteEpochs {
                local,
                global,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            scan_ranges,
            fence,
        )
        .expect("stable acquisition");
        let job = ScanJob {
            image,
            endpoint,
            slot: 0,
            pin: io.pin.clone(),
            deadline: io.now + Duration::from_secs(60),
            birth_cut: None,
        };
        let mut report = TickReport::default();
        capture.accept_scan(io, proof, &job, fence, &mut report);
        report
    }

    fn stamp(local: u32, global: u32) -> InstanceStamp {
        InstanceStamp {
            epoch: local,
            global,
            fault: 0,
            file_slot_plus1: 1,
            flags: instance::STAMP_VALID,
        }
    }

    fn route(
        capture: &mut SemanticCapture,
        image: ImageIdentity,
        token: u64,
        local: u32,
        global: u32,
    ) -> Route {
        let domain = capture.router.domain();
        capture.router.route(CallFacts {
            token,
            domain,
            image,
            entry: stamp(local, global),
            ret: stamp(local, global),
            ip: EntryIp::new(BASE + TEXT_OFF),
            attached_offset: Some(TEXT_OFF),
        })
    }

    fn joined(route: Route) -> InstanceId {
        match route {
            Route::Joined(id) => id,
            other => panic!("expected a join, got {other:?}"),
        }
    }

    fn coordinator() -> InventoryCoordinator<OsProcessSource> {
        InventoryCoordinator::new(
            Scope::Pid(std::process::id()),
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap()
    }

    fn shell_lane() -> AttestedSemanticLane {
        let slot = crate::plan::Slot {
            index: 0,
            descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
            object: PinnedObjectId(0),
            object_path: "/stub-provider.so".into(),
            file_offset: 0x1200,
            names: vec!["C_SignInit".into()],
            aliased: false,
            semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: true,
            module_ids: vec![crate::plan::ModuleId(0)],
        };
        let subset = AttestedSubset::scripted(
            crate::plan::AttachPlan::from_slots(vec![slot]),
            PinnedObjects::empty(),
            BTreeMap::from([(PinnedObjectId(0), BTreeSet::from([0]))]),
        );
        AttestedSemanticLane::start(
            subset,
            &Scope::Pid(std::process::id()),
            BackendSelection::Auto,
        )
        .expect("shell lane starts")
    }

    fn commit(
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        lane: &mut AttestedSemanticLane,
        report: TickReport,
    ) {
        let batch =
            SemanticBatch::from_tick_report(lane.domain(), report, Vec::new(), 130).unwrap();
        coordinator.stage_semantic_batch(batch);
        coordinator.finalize_semantic_batches(Some(lane));
    }

    #[test]
    fn b17_wire_projects_churned_identity_beside_clean_control() {
        let (mut capture, mut io, endpoint) = fixture();
        // Churned identity: New, join, a global-only continuation that
        // discloses, a tainted join, then a silent refresh.
        let churned_new = scan(&mut capture, &mut io, endpoint, CHURNED, 2, 0);
        assert_eq!(churned_new.observations, vec![ObserveOutcome::New]);
        let id_churned = joined(route(&mut capture, CHURNED, 1, 2, 0));
        let churned_tainted = scan(&mut capture, &mut io, endpoint, CHURNED, 2, 1);
        assert_eq!(
            churned_tainted.observations,
            vec![ObserveOutcome::Continued]
        );
        assert_eq!(
            churned_tainted.reload_not_excluded.len(),
            1,
            "the churn must disclose"
        );
        assert_eq!(joined(route(&mut capture, CHURNED, 2, 2, 1)), id_churned);
        let churned_refresh = scan(&mut capture, &mut io, endpoint, CHURNED, 2, 1);
        assert_eq!(
            churned_refresh.observations,
            vec![ObserveOutcome::Continued]
        );
        assert!(
            churned_refresh.reload_not_excluded.is_empty(),
            "no re-yield"
        );
        // Clean control, same capture: New, join, same-triple
        // continuation, never disclosed.
        let clean_new = scan(&mut capture, &mut io, endpoint, CLEAN, 2, 0);
        assert_eq!(clean_new.observations, vec![ObserveOutcome::New]);
        let id_clean = joined(route(&mut capture, CLEAN, 3, 2, 0));
        assert_ne!(id_clean, id_churned);
        let clean_quiet = scan(&mut capture, &mut io, endpoint, CLEAN, 2, 0);
        assert_eq!(clean_quiet.observations, vec![ObserveOutcome::Continued]);
        assert!(
            clean_quiet.reload_not_excluded.is_empty(),
            "the clean control must stay silent"
        );

        let mut coordinator = coordinator();
        let mut lane = shell_lane();
        for report in [
            churned_new,
            churned_tainted,
            churned_refresh,
            clean_new,
            clean_quiet,
        ] {
            commit(&mut coordinator, &mut lane, report);
        }
        let projected = coordinator
            .reload_not_excluded_evidence()
            .expect("the churned capture projects");
        assert_eq!(projected.continued_across_global, 1);
        assert_eq!(projected.joined_across_global, 1);
        assert_eq!(projected.identities.len(), 1);
        assert_eq!(projected.identities[0].file_slot, endpoint.file_slot);
        assert_eq!(projected.identities[0].ids, vec![id_churned.get()]);
        assert!(
            !projected
                .identities
                .iter()
                .flat_map(|entry| entry.ids.iter())
                .any(|id| *id == id_clean.get()),
            "the clean control must have no entry"
        );

        // One artifact, both directions: the churned IDs render under the
        // ruled key with the capture counts, and the projection carries
        // no private image key (exact closed key sets).
        let mut evidence = crate::render::tests::evidence();
        evidence.instance_reload_not_excluded = Some(projected);
        let value = crate::render::versioned_evidence(&evidence);
        assert_eq!(
            value["instance_reload_not_excluded"],
            serde_json::json!({
                "continued_across_global": 1,
                "joined_across_global": 1,
                "identities": [{"file_slot": endpoint.file_slot, "ids": [id_churned.get()]}],
            }),
        );
        let disclosed = value["instance_reload_not_excluded"].as_object().unwrap();
        assert_eq!(
            disclosed
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            [
                "continued_across_global",
                "joined_across_global",
                "identities"
            ]
            .into_iter()
            .collect::<BTreeSet<_>>(),
        );
        let entry = disclosed["identities"].as_array().unwrap();
        assert_eq!(entry.len(), 1);
        assert_eq!(
            entry[0]
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            ["file_slot", "ids"].into_iter().collect::<BTreeSet<_>>(),
        );
    }

    // Counts without identity still render: mint exhaustion is the
    // honest empty-ledger shape. The filler scan mints the whole
    // router budget through the real scan seam, so the churned
    // identity mints nothing; its global-only continuation still
    // counts (continued = 1) without queueing a disclosure, and the
    // capture projects the ruled key with exact counts and an empty
    // identities list. The router is the producer here, so the key
    // must be present: absent-never-zero applies only without one.
    #[test]
    fn b17_wire_mint_exhaustion_projects_counts_with_empty_identities() {
        use crate::discovery::instances::MAX_INSTANCES;

        const FILLER: ImageIdentity = ImageIdentity {
            task_cookie: 0x53,
            exec_id: 11,
        };
        const FILL_BASE: u64 = 0x7000_0000_0000;
        const FILL_STEP: u64 = 0x1_0000;

        let (mut capture, mut io, endpoint) = fixture();
        // Exhaust the mint budget in one fat New: every filler range
        // sits at file offset 0, so each mints one instance ID.
        let fat: Vec<MapRange> = (0..MAX_INSTANCES as u64)
            .map(|i| {
                MapRange::new(
                    FILL_BASE + i * FILL_STEP,
                    FILL_BASE + i * FILL_STEP + 0x1000,
                    0,
                    false,
                )
            })
            .collect();
        let filler = scan_ranges(&mut capture, &mut io, endpoint, FILLER, 2, 0, fat);
        assert_eq!(filler.observations, vec![ObserveOutcome::New]);
        assert_eq!(
            capture.router.instances_minted(),
            MAX_INSTANCES,
            "the filler must exhaust the mint budget"
        );
        // The churned identity mints nothing now; its global-only
        // continuation counts without disclosing.
        let churned_new = scan(&mut capture, &mut io, endpoint, CHURNED, 2, 0);
        assert_eq!(churned_new.observations, vec![ObserveOutcome::New]);
        assert!(churned_new.reload_not_excluded.is_empty());
        let churned_tainted = scan(&mut capture, &mut io, endpoint, CHURNED, 2, 1);
        assert_eq!(
            churned_tainted.observations,
            vec![ObserveOutcome::Continued]
        );
        assert!(
            churned_tainted.reload_not_excluded.is_empty(),
            "exhausted mints disclose no identity"
        );
        assert_eq!(churned_tainted.continued_across_global, 1);
        assert_eq!(churned_tainted.joined_across_global, 0);

        let mut coordinator = coordinator();
        let mut lane = shell_lane();
        for report in [filler, churned_new, churned_tainted] {
            commit(&mut coordinator, &mut lane, report);
        }
        let projected = coordinator
            .reload_not_excluded_evidence()
            .expect("nonzero snapshots must project even with no identities");
        assert_eq!(projected.continued_across_global, 1);
        assert_eq!(projected.joined_across_global, 0);
        assert!(
            projected.identities.is_empty(),
            "mint exhaustion names no identity"
        );

        // The ruled key renders with exact counts and an empty list.
        let mut evidence = crate::render::tests::evidence();
        evidence.instance_reload_not_excluded = Some(projected);
        let value = crate::render::versioned_evidence(&evidence);
        assert_eq!(
            value["instance_reload_not_excluded"],
            serde_json::json!({
                "continued_across_global": 1,
                "joined_across_global": 0,
                "identities": [],
            }),
        );
    }

    #[test]
    fn b17_wire_clean_capture_omits_the_key() {
        let (mut capture, mut io, endpoint) = fixture();
        let first = scan(&mut capture, &mut io, endpoint, CLEAN, 2, 0);
        assert_eq!(first.observations, vec![ObserveOutcome::New]);
        let _ = joined(route(&mut capture, CLEAN, 1, 2, 0));
        let second = scan(&mut capture, &mut io, endpoint, CLEAN, 2, 0);
        assert_eq!(second.observations, vec![ObserveOutcome::Continued]);
        assert!(second.reload_not_excluded.is_empty());

        let mut coordinator = coordinator();
        let mut lane = shell_lane();
        for report in [first, second] {
            commit(&mut coordinator, &mut lane, report);
        }
        assert!(
            coordinator.reload_not_excluded_evidence().is_none(),
            "a clean capture projects nothing"
        );
        let mut evidence = crate::render::tests::evidence();
        evidence.instance_reload_not_excluded = None;
        let value = crate::render::versioned_evidence(&evidence);
        assert!(
            value.get("instance_reload_not_excluded").is_none(),
            "absent, never zero: {value}"
        );
    }

    /// Build terminal profile evidence through the real `evidence_for`
    /// feed point, exactly as the capture loops do, with the staged
    /// ledger supplied (lane-backed) or not (no producer).
    fn evidence_through_feed(
        engine: &crate::discovery::engine::Engine,
        state: &crate::semantics::State,
        ledger: Option<&InventoryCoordinator<OsProcessSource>>,
    ) -> crate::render::Evidence {
        let scheduling = crate::run::SchedulingAccumulator::default()
            .snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64);
        crate::run::evidence_for(
            engine,
            engine.capture_facts(),
            0,
            false,
            false,
            Default::default(),
            crate::render::ObjectCaptureEvidence::for_build(cfg!(
                feature = "stub-object-attributes"
            )),
            &[],
            &[],
            crate::metrics::KernelEvidence::default(),
            crate::process::TrackingEvidence::default(),
            0,
            state,
            false,
            true,
            Default::default(),
            0,
            None,
            None,
            false,
            scheduling,
            None,
            None,
            ledger,
            0,
        )
    }

    // Producer: a capture whose semantic lane carries a reload
    // disclosure must project `Some` into the terminal evidence
    // through the real feed point, with the churned identity's IDs
    // plus the capture counts, the clean control absent, the ruled
    // key rendered, and the verdict untouched.
    #[test]
    fn b17_producer_projects_staged_disclosure_through_evidence_for() {
        let (mut capture, mut io, endpoint) = fixture();
        let churned_new = scan(&mut capture, &mut io, endpoint, CHURNED, 2, 0);
        assert_eq!(churned_new.observations, vec![ObserveOutcome::New]);
        let id_churned = joined(route(&mut capture, CHURNED, 1, 2, 0));
        let churned_tainted = scan(&mut capture, &mut io, endpoint, CHURNED, 2, 1);
        assert_eq!(
            churned_tainted.observations,
            vec![ObserveOutcome::Continued]
        );
        assert_eq!(
            churned_tainted.reload_not_excluded.len(),
            1,
            "the churn must disclose"
        );
        assert_eq!(joined(route(&mut capture, CHURNED, 2, 2, 1)), id_churned);
        let churned_refresh = scan(&mut capture, &mut io, endpoint, CHURNED, 2, 1);
        assert_eq!(
            churned_refresh.observations,
            vec![ObserveOutcome::Continued]
        );
        assert!(
            churned_refresh.reload_not_excluded.is_empty(),
            "no re-yield"
        );
        let clean_new = scan(&mut capture, &mut io, endpoint, CLEAN, 2, 0);
        assert_eq!(clean_new.observations, vec![ObserveOutcome::New]);
        let id_clean = joined(route(&mut capture, CLEAN, 3, 2, 0));
        assert_ne!(id_clean, id_churned);
        let clean_quiet = scan(&mut capture, &mut io, endpoint, CLEAN, 2, 0);
        assert_eq!(clean_quiet.observations, vec![ObserveOutcome::Continued]);
        assert!(
            clean_quiet.reload_not_excluded.is_empty(),
            "the clean control must stay silent"
        );

        let mut coordinator = coordinator();
        let mut lane = shell_lane();
        for report in [
            churned_new,
            churned_tainted,
            churned_refresh,
            clean_new,
            clean_quiet,
        ] {
            commit(&mut coordinator, &mut lane, report);
        }
        let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
        let state = crate::semantics::State::new(engine.plan());
        let evidence = evidence_through_feed(&engine, &state, Some(&coordinator));
        let projected = evidence
            .instance_reload_not_excluded
            .as_ref()
            .expect("a disclosing capture must project Some through evidence_for");
        assert_eq!(projected.continued_across_global, 1);
        assert_eq!(projected.joined_across_global, 1);
        assert_eq!(projected.identities.len(), 1);
        assert_eq!(projected.identities[0].file_slot, endpoint.file_slot);
        assert_eq!(projected.identities[0].ids, vec![id_churned.get()]);
        assert!(
            !projected
                .identities
                .iter()
                .flat_map(|entry| entry.ids.iter())
                .any(|id| *id == id_clean.get()),
            "the clean control must have no entry"
        );
        let value = crate::render::versioned_evidence(&evidence);
        assert_eq!(
            value["instance_reload_not_excluded"],
            serde_json::json!({
                "continued_across_global": 1,
                "joined_across_global": 1,
                "identities": [{"file_slot": endpoint.file_slot, "ids": [id_churned.get()]}],
            }),
        );
        // Verdict neutrality: the same capture without the ledger
        // reaches the identical verdict, with the key absent.
        let control = evidence_through_feed(&engine, &state, None);
        assert!(control.instance_reload_not_excluded.is_none());
        assert_eq!(evidence.completeness, control.completeness);
        assert_eq!(evidence.verdict_detail, control.verdict_detail);
        // Cause-level equality: any future verdict wiring that reads
        // the key must trip this even when the strings still agree.
        assert_eq!(evidence.gap_classes, control.gap_classes);
    }

    // Producer absent-half: a staged but clean ledger projects `None`
    // through the feed point, and the key stays absent from the render.
    #[test]
    fn b17_producer_clean_capture_omits_the_key_through_evidence_for() {
        let (mut capture, mut io, endpoint) = fixture();
        let first = scan(&mut capture, &mut io, endpoint, CLEAN, 2, 0);
        assert_eq!(first.observations, vec![ObserveOutcome::New]);
        let _ = joined(route(&mut capture, CLEAN, 1, 2, 0));
        let second = scan(&mut capture, &mut io, endpoint, CLEAN, 2, 0);
        assert_eq!(second.observations, vec![ObserveOutcome::Continued]);
        assert!(second.reload_not_excluded.is_empty());

        let mut coordinator = coordinator();
        let mut lane = shell_lane();
        for report in [first, second] {
            commit(&mut coordinator, &mut lane, report);
        }
        let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
        let state = crate::semantics::State::new(engine.plan());
        let evidence = evidence_through_feed(&engine, &state, Some(&coordinator));
        assert!(
            evidence.instance_reload_not_excluded.is_none(),
            "a clean ledger projects nothing through the feed"
        );
        let value = crate::render::versioned_evidence(&evidence);
        assert!(
            value.get("instance_reload_not_excluded").is_none(),
            "absent, never zero: {value}"
        );
    }

    // Backpressure drops keep their disclosures: two disclosure
    // batches staged without an intervening finalize both project,
    // with maxed count snapshots.
    #[test]
    fn backpressure_stages_keep_both_disclosure_quadrants() {
        use crate::discovery::instances::{InstanceId, RELOAD_NOT_EXCLUDED_LABEL};

        let mut coordinator = coordinator();
        let lane = shell_lane();
        let report = |cookie: u64, id: u64, continued: u64, joined: u64| {
            let mut report = TickReport::default();
            report.reload_not_excluded.push(ReloadNotExcludedReport {
                label: RELOAD_NOT_EXCLUDED_LABEL,
                image: ImageIdentity {
                    task_cookie: cookie,
                    exec_id: 7,
                },
                file_slot: 3,
                ids: vec![InstanceId::from_raw(id)],
            });
            report.continued_across_global = continued;
            report.joined_across_global = joined;
            report
        };
        for disclosed in [report(0x51, 1, 4, 2), report(0x52, 2, 6, 1)] {
            let batch =
                SemanticBatch::from_tick_report(lane.domain(), disclosed, Vec::new(), 130).unwrap();
            coordinator.stage_semantic_batch(batch);
        }
        let projected = coordinator
            .reload_not_excluded_evidence()
            .expect("both staged quadrants project");
        assert_eq!(projected.identities.len(), 2);
        assert_eq!(projected.continued_across_global, 6);
        assert_eq!(projected.joined_across_global, 2);
    }

    // The namespace ledger caps distinct disclosed identities at the
    // batch bound: the 4097th new identity sheds as a staged
    // aggregate filing (one named row at commit) while the count
    // snapshots stay exact.
    #[test]
    fn ledger_caps_reload_identities_and_names_shed() {
        use crate::discovery::instances::{InstanceId, MAX_INSTANCES, RELOAD_NOT_EXCLUDED_LABEL};

        let mut coordinator = coordinator();
        let mut lane = shell_lane();
        let disclosure = |cookie: u64| ReloadNotExcludedReport {
            label: RELOAD_NOT_EXCLUDED_LABEL,
            image: ImageIdentity {
                task_cookie: cookie,
                exec_id: 7,
            },
            file_slot: 3,
            ids: vec![InstanceId::from_raw(cookie + 1)],
        };
        let full = TickReport {
            reload_not_excluded: (0..MAX_INSTANCES as u64).map(disclosure).collect(),
            continued_across_global: 4,
            joined_across_global: 2,
            ..Default::default()
        };
        commit(&mut coordinator, &mut lane, full);
        let overflow = TickReport {
            reload_not_excluded: vec![disclosure(10_000)],
            continued_across_global: 9,
            joined_across_global: 3,
            ..Default::default()
        };
        let batch =
            SemanticBatch::from_tick_report(lane.domain(), overflow, Vec::new(), 130).unwrap();
        coordinator.stage_semantic_batch(batch);
        let projected = coordinator
            .reload_not_excluded_evidence()
            .expect("the capped ledger still projects");
        assert_eq!(projected.identities.len(), MAX_INSTANCES);
        assert_eq!(projected.continued_across_global, 9);
        assert_eq!(projected.joined_across_global, 3);
        let shed = coordinator.registry().staged_aggregated_shed_for_test();
        assert!(
            shed.iter().any(|(subject, total, note)| {
                subject == "reload disclosure identities shed" && *total == 1 && note.is_none()
            }),
            "the shed identity must be a staged aggregate filing: {shed:?}"
        );
        let gaps = coordinator.registry().staged_scope_gaps_for_test();
        assert!(
            !gaps
                .iter()
                .any(|(subject, _)| subject == "reload disclosure identities shed"),
            "no per-stage row: the filing folds into one row at commit: {gaps:?}"
        );
    }

    // Control: a quiet stage records no disclosure-shed gap. The gap
    // fires only on real shed (see the carried-shed twin).
    #[test]
    fn staged_quiet_batch_records_no_disclosure_shed_gap() {
        let mut coordinator = coordinator();
        let lane = shell_lane();
        let batch =
            SemanticBatch::from_tick_report(lane.domain(), TickReport::default(), Vec::new(), 130)
                .unwrap();
        coordinator.stage_semantic_batch(batch);
        let gaps = coordinator.registry().staged_scope_gaps_for_test();
        assert!(
            !gaps
                .iter()
                .any(|(subject, _)| subject == "reload disclosure identities shed"),
            "no shed, no gap: {gaps:?}"
        );
    }

    // Carried upstream shed reaches the one lane-wide aggregate row:
    // each stage files its count, and both fold into a single counted
    // loss row with a stable identity instead of one row per stage.
    #[test]
    fn staged_carried_shed_reaches_ledger_counter_and_gap() {
        let mut coordinator = coordinator();
        let lane = shell_lane();
        for carried in [3u32, 2u32] {
            let report = TickReport {
                reload_shed: carried,
                ..Default::default()
            };
            let batch =
                SemanticBatch::from_tick_report(lane.domain(), report, Vec::new(), 130).unwrap();
            assert_eq!(batch.reload_shed(), carried);
            coordinator.stage_semantic_batch(batch);
        }
        assert_eq!(
            coordinator.registry().staged_aggregated_shed_for_test(),
            vec![
                ("reload disclosure identities shed".to_string(), 3, None),
                ("reload disclosure identities shed".to_string(), 2, None),
            ],
            "each shed stage files its count"
        );
        coordinator.registry_mut().publish();
        // Settle: accumulated sheds disclose before the row assertion.
        coordinator.registry_mut().stage_settled_aggregates();
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        let shed_gaps: Vec<_> = gaps
            .iter()
            .filter(|gap| gap.subject == "reload disclosure identities shed")
            .collect();
        assert_eq!(
            shed_gaps.len(),
            1,
            "both stages fold into one aggregate row: {gaps:?}"
        );
        assert_eq!(
            shed_gaps[0].reason,
            "5 disclosed identities shed past accumulator caps; the count snapshots stay exact",
            "the counter is cumulative: {}",
            shed_gaps[0].reason
        );
    }

    // Carried take-drain shed reaches the lane-wide aggregate rows:
    // refusals file the loss row, stale interests the note row, and
    // every stage folds into one row per kind with a stable identity
    // instead of one row per stage.
    #[test]
    fn staged_carried_take_shed_reaches_counter_and_gap() {
        use crate::discovery::caller_registry::NoteKind;
        let mut coordinator = coordinator();
        let lane = shell_lane();
        for (refused, stale) in [(3u32, 4u32), (2u32, 1u32)] {
            let report = TickReport {
                take_refresh_shed: refused,
                take_refresh_stale: stale,
                ..Default::default()
            };
            let batch =
                SemanticBatch::from_tick_report(lane.domain(), report, Vec::new(), 130).unwrap();
            assert!(
                !batch.is_empty(),
                "carried shed is evidence, never an empty batch"
            );
            coordinator.stage_semantic_batch(batch);
        }
        let stale_only = TickReport {
            take_refresh_stale: 1,
            ..Default::default()
        };
        let stale_batch =
            SemanticBatch::from_tick_report(lane.domain(), stale_only, Vec::new(), 130).unwrap();
        assert!(
            !stale_batch.is_empty(),
            "carried stale interests are evidence, never an empty batch"
        );
        coordinator.stage_semantic_batch(stale_batch);
        assert_eq!(
            coordinator.registry().staged_aggregated_shed_for_test(),
            vec![
                ("refresh interests refused".to_string(), 3, None),
                (
                    "refresh interests shed".to_string(),
                    4,
                    Some(NoteKind::RefreshInterestsShed),
                ),
                ("refresh interests refused".to_string(), 2, None),
                (
                    "refresh interests shed".to_string(),
                    1,
                    Some(NoteKind::RefreshInterestsShed),
                ),
                (
                    "refresh interests shed".to_string(),
                    1,
                    Some(NoteKind::RefreshInterestsShed),
                ),
            ],
            "each shed stage files its counts"
        );
        coordinator.registry_mut().publish();
        // Settle: accumulated sheds disclose before the row assertion.
        coordinator.registry_mut().stage_settled_aggregates();
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        assert_eq!(
            gaps.iter()
                .filter(|gap| gap.subject == "refresh interests refused")
                .count(),
            1,
            "refusals fold into one loss row: {gaps:?}"
        );
        assert_eq!(
            gaps.iter()
                .filter(|gap| gap.subject == "refresh interests shed")
                .count(),
            1,
            "stale interests fold into one note row: {gaps:?}"
        );
        let loss = gaps
            .iter()
            .find(|gap| gap.subject == "refresh interests refused")
            .expect("the loss row stands");
        assert_eq!(
            loss.reason,
            "5 refresh interests refused at the take boundary (requeue- or ingress-refused)",
            "the loss counter is cumulative: {}",
            loss.reason
        );
        let note = gaps
            .iter()
            .find(|gap| gap.subject == "refresh interests shed")
            .expect("the note row stands");
        assert_eq!(
            note.reason,
            "6 refresh interests shed at the take boundary (stale, moved or custody-lost)",
            "the note counter is cumulative: {}",
            note.reason
        );
    }

    // Control: a quiet stage records no refresh-shed gap. The gap
    // fires only on real shed (see the carried-shed twin).
    #[test]
    fn staged_quiet_batch_records_no_refresh_shed_gap() {
        let mut coordinator = coordinator();
        let lane = shell_lane();
        let batch =
            SemanticBatch::from_tick_report(lane.domain(), TickReport::default(), Vec::new(), 130)
                .unwrap();
        coordinator.stage_semantic_batch(batch);
        let gaps = coordinator.registry().staged_scope_gaps_for_test();
        assert!(
            !gaps
                .iter()
                .any(|(subject, _)| subject == "refresh interests shed"),
            "no shed, no gap: {gaps:?}"
        );
        assert!(
            coordinator
                .registry()
                .staged_aggregated_shed_for_test()
                .is_empty(),
            "zero counts file nothing"
        );
    }
}

/// A miss era needs the fault to move by exactly the raises the misses
/// won: another fault in the same audit window (a BPF record overflow,
/// a coverage raise) or a raise lost to another raiser makes it an
/// ordinary era, which never carries observations.
#[test]
fn a_miss_era_is_named_only_when_won_miss_raises_moved_the_fault() {
    use super::moved_only_by_miss_raises as miss_era;
    assert!(miss_era(3, 4, 10, 11), "one won raise, fault +1");
    assert!(miss_era(3, 5, 10, 12), "two won raises, fault +2");
    assert!(
        !miss_era(3, 4, 10, 12),
        "an extra non-miss fault in the window"
    );
    assert!(!miss_era(3, 3, 10, 11), "no won raise: an ordinary era");
    assert!(!miss_era(3, 4, 10, 10), "no fault move");
}

#[test]
fn joint_void_break_ingest_counts_ingest_side_break() {
    // Failure twin: ingesting a quantum collected without cuts
    // (no birth cut, non-contiguous) breaks the stream through the ingest
    // arm (joint_driver.rs RawJointQuantum::ingest) and counts exactly one
    // ingest-side break, leaving the dispose counter at zero.
    use crate::semantics_objects::journal::SessionDrainGrant;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;

    let mut harness = JointBirthHarness::new();
    let before = harness.adapter.joint_void_diagnosis();
    assert_eq!(
        (before.break_dispose, before.break_ingest),
        (0, 0),
        "a fresh adapter counts no breaks"
    );
    harness.push_create(1);
    let mut raw = RawJointQuantum::collect_with_adapter(
        &mut harness.drain,
        &harness.rows,
        4_096,
        &BirthFault,
        &harness.producers,
        |bytes| harness.pool.reserve(bytes),
        &mut harness.adapter,
    )
    .expect("unbounded collection without cuts");
    let (_, admitted) = harness.route(&mut raw);
    harness.adapter.bind_admitted_key(&admitted).unwrap();
    let grant = SessionDrainGrant::observe(&harness.producers, &admitted).unwrap();
    harness.adapter.bind_session_drain(&grant).unwrap();
    let _ = raw
        .ingest(&mut harness.adapter, &harness.producers, &grant)
        .unwrap_or_else(|(_, reason)| panic!("actual raw ingest: {reason:?}"));
    assert!(
        harness.adapter.stream_broken_for_test(),
        "the cut-less ingest breaks the stream"
    );
    let after = harness.adapter.joint_void_diagnosis();
    assert_eq!(after.break_ingest, 1, "the ingest arm counts its own break");
    assert_eq!(
        after.break_dispose, 0,
        "an ingest-side break never counts as dispose"
    );
}

#[test]
fn joint_void_break_ingest_ignores_clean_bounded_ingest() {
    // Healthy twin: ingesting a clean bounded quantum (cuts, resolved
    // birth, no failure) breaks nothing and counts nothing on either side.
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (_, admitted) = harness.route(&mut raw);
    let _ = harness.ingest(raw, &admitted);
    assert!(
        !harness.adapter.stream_broken_for_test(),
        "a clean bounded ingest breaks nothing"
    );
    let after = harness.adapter.joint_void_diagnosis();
    assert_eq!(
        (after.break_dispose, after.break_ingest),
        (0, 0),
        "a clean ingest counts no breaks"
    );
}

#[test]
fn evicted_zero_stamp_call_routes_unstamped_not_nofile() {
    // An evicted call carries a zeroed entry stamp (its INSTANCE_START
    // entry was gone on the return path): it has no file slot to check
    // against the endpoint, so it must reach the router (Unstamped)
    // instead of the endpoint-mismatch arm (NoFile).
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_Sign", 0, 0);
    let record = io.records.back_mut().unwrap();
    record.base.continuity.entry_stamp.flags = 0;
    record.base.continuity.entry_stamp.file_slot_plus1 = 0;
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.collected_calls, 1);
    assert_eq!(report.calls().count(), 1);
    let call = report.calls().next().unwrap();
    assert_eq!(call.route(), Route::Unknown(UnknownReason::Unstamped));
    assert!(capture.awaiting.is_empty());
}

#[test]
fn stamped_wrong_slot_call_still_routes_nofile() {
    // Stamped control: a VALID stamp for the wrong file slot still takes
    // the endpoint-mismatch arm (NoFile), never the router.
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_Sign", 0, 0);
    let record = io.records.back_mut().unwrap();
    record.base.continuity.entry_stamp.file_slot_plus1 = 2;
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.collected_calls, 1);
    assert_eq!(report.calls().count(), 1);
    let call = report.calls().next().unwrap();
    assert_eq!(call.route(), Route::Unknown(UnknownReason::NoFile));
    assert!(capture.awaiting.is_empty());
}

#[test]
fn stamped_matching_slot_calls_join() {
    // Positive control: correctly stamped calls on an owned endpoint join.
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 2);
    assert!(
        report
            .calls()
            .all(|call| matches!(call.route(), Route::Joined(_)))
    );
}

#[test]
fn coverage_cause_names_discovery_transport_latch() {
    use crate::events::DiscoveryItem;
    for status in [CollectionStatus::ReadError, CollectionStatus::Malformed] {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        assert!(capture.coverage_failure_cause().is_none());
        let mut served = 0;
        capture.service_live_discovery_with(|| {
            served += 1;
            if served == 1 {
                match status {
                    CollectionStatus::ReadError => {
                        Err(anyhow::anyhow!("scripted DISCOVERY transport error"))
                    }
                    CollectionStatus::Malformed => Ok(Some(DiscoveryItem::Malformed)),
                    CollectionStatus::Complete => unreachable!("posed failure only"),
                }
            } else {
                Ok(None)
            }
        });
        let mut report = TickReport::default();
        let before = now_ns();
        assert!(
            !capture.audit(&mut io, &mut report),
            "{status:?}: audit refuses"
        );
        let after = now_ns();
        assert!(capture.image_failed, "{status:?}: the latch sets");
        let cause = capture
            .coverage_failure_cause()
            .expect("the latch records its cause");
        assert_eq!(
            cause.trigger,
            CoverageFailureTrigger::DiscoveryTransport { status },
            "exact typed trigger"
        );
        assert!(
            (before..=after).contains(&cause.at_ns),
            "latch time inside the audit window"
        );
    }
}

#[test]
fn coverage_cause_names_health_read_latch() {
    for error in [
        HealthReadError::Continuity(ImageQueryRefusal::Coverage),
        HealthReadError::FaultCell(MapCellError {
            errno: Some(libc::EIO),
        }),
        HealthReadError::StickyCell(MapCellError { errno: None }),
    ] {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.semantic_call("C_SignInit", 0, 0);
        io.health.extend([Ok(io.last_health), Err(error.clone())]);
        let before = now_ns();
        let failed = capture.tick_with(&mut io).unwrap();
        let after = now_ns();
        assert_eq!(
            failed.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::CoverageFault),
            "{error:?}: the tick sheds coverage-fault"
        );
        assert!(capture.image_failed, "{error:?}: the latch sets");
        let cause = capture
            .coverage_failure_cause()
            .expect("the latch records its cause");
        assert_eq!(
            cause.trigger,
            CoverageFailureTrigger::HealthRead { error },
            "exact typed trigger"
        );
        assert!(
            (before..=after).contains(&cause.at_ns),
            "latch time inside the tick window"
        );
    }
}

#[test]
fn coverage_cause_names_receipt_read_latch() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let mut report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 2);
    let receipt = report.current.pop().expect("accepted original receipt");
    assert!(capture.coverage_failure_cause().is_none());
    io.receipt_refusal = Some(CurrentReceiptRefusal::Audit);
    io.health.extend([Ok(io.last_health), Ok(io.last_health)]);
    let before = now_ns();
    assert_eq!(
        capture.validate_current_with(&mut io, &receipt, &mut report),
        Err(CurrentReceiptRefusal::Audit)
    );
    let after = now_ns();
    assert!(capture.image_failed, "a failed receipt read latches");
    let cause = capture
        .coverage_failure_cause()
        .expect("the latch records its cause");
    assert_eq!(
        cause.trigger,
        CoverageFailureTrigger::ReceiptRead {
            refusal: CurrentReceiptRefusal::Audit
        },
        "exact typed trigger"
    );
    assert!(
        (before..=after).contains(&cause.at_ns),
        "latch time inside the validation window"
    );
    // A later receipt under the stale latch refuses with the same
    // first cause: the row names the latch in force, not the retry.
    io.receipt_refusal = Some(CurrentReceiptRefusal::Audit);
    io.health.extend([Ok(io.last_health), Ok(io.last_health)]);
    assert_eq!(
        capture.validate_current_with(&mut io, &receipt, &mut report),
        Err(CurrentReceiptRefusal::Audit)
    );
    assert_eq!(
        capture.coverage_failure_cause().as_ref(),
        Some(&cause),
        "the first cause wins across validations"
    );
}

#[test]
fn coverage_cause_names_collected_quantum_latch() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::FaultReadError;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::ops::Deref;
    struct QueueRecords {
        queue: VecDeque<Vec<u8>>,
    }
    impl RecordSource for QueueRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            self.queue.pop_front()
        }
    }
    struct SaturatedRecords {
        queue: VecDeque<Vec<u8>>,
    }
    impl RecordSource for SaturatedRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            self.queue.pop_front()
        }
        fn discarded(&self) -> u64 {
            u64::MAX
        }
    }
    struct SteadyFault;
    impl crate::semantics_objects::journal::FaultEpoch for SteadyFault {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            Ok(0)
        }
    }
    struct FailingFault {
        reads: Cell<u32>,
        error: FaultReadError,
    }
    impl crate::semantics_objects::journal::FaultEpoch for FailingFault {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            let reads = self.reads.get();
            self.reads.set(reads + 1);
            if reads == 0 { Ok(0) } else { Err(self.error) }
        }
    }
    // (fault_error, counter_error): one case per unprovable audit shape.
    for (fault_error, counter_error) in [
        (Some(FaultReadError::Unreadable), false),
        (Some(FaultReadError::Saturated), false),
        (None, true),
        (Some(FaultReadError::Saturated), true),
    ] {
        let mut io = ScriptIo::small(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.semantic_call("C_SignInit", 0, 0);
        io.semantic_call("C_Sign", 0, 0);
        let (mut primed, _, _) = retained_joint_quantum(&mut io);
        let joined = capture.tick_collected_with(&mut io, &mut primed).unwrap();
        assert_eq!(joined.calls().count(), 2);
        io.semantic_call("C_Sign", 0, 0);
        let records: Vec<_> = io
            .records
            .drain(..)
            .map(|record| record_bytes(&record.base))
            .collect();
        let events = EventsDomain::test_standin(0xef01);
        let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
        let pool = SemanticResourcePool::default();
        let mut failed = if counter_error {
            let fault = match fault_error {
                Some(error) => FailingFault {
                    reads: Cell::new(0),
                    error,
                },
                None => FailingFault {
                    reads: Cell::new(0),
                    error: FaultReadError::Unreadable,
                },
            };
            // Counter-only case reads a steady fault cell; the mixed
            // case fails the fault cell too.
            if fault_error.is_none() {
                let mut drain = EventDrain::over_domain(
                    SaturatedRecords {
                        queue: records.into(),
                    },
                    events,
                );
                RawJointQuantum::collect(
                    &mut drain,
                    &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
                    4_096,
                    &SteadyFault,
                    &producers,
                    |bytes| pool.reserve(bytes),
                )
                .unwrap()
            } else {
                let mut drain = EventDrain::over_domain(
                    SaturatedRecords {
                        queue: records.into(),
                    },
                    events,
                );
                RawJointQuantum::collect(
                    &mut drain,
                    &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
                    4_096,
                    &fault,
                    &producers,
                    |bytes| pool.reserve(bytes),
                )
                .unwrap()
            }
        } else {
            let fault = FailingFault {
                reads: Cell::new(0),
                error: fault_error.expect("fault-error case"),
            };
            let mut drain = EventDrain::over_domain(
                QueueRecords {
                    queue: records.into(),
                },
                events,
            );
            RawJointQuantum::collect(
                &mut drain,
                &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
                4_096,
                &fault,
                &producers,
                |bytes| pool.reserve(bytes),
            )
            .unwrap()
        };
        let before = now_ns();
        let shed = capture.tick_collected_with(&mut io, &mut failed).unwrap();
        let after = now_ns();
        assert_eq!(shed.calls().count(), 1);
        assert_eq!(
            shed.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::CoverageFault),
            "{fault_error:?}/{counter_error}: the quantum sheds coverage-fault"
        );
        assert!(
            capture.image_failed,
            "{fault_error:?}/{counter_error}: the latch sets"
        );
        let cause = capture
            .coverage_failure_cause()
            .expect("the latch records its cause");
        assert_eq!(
            cause.trigger,
            CoverageFailureTrigger::CollectedQuantum {
                fault_error,
                counter_error
            },
            "exact typed trigger"
        );
        assert!(
            (before..=after).contains(&cause.at_ns),
            "latch time inside the tick window"
        );
    }
}

#[test]
fn coverage_cause_names_legacy_drain_latch() {
    for status in [CollectionStatus::ReadError, CollectionStatus::Malformed] {
        let mut io = ScriptIo::small(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.semantic_call("C_Sign", 0, 0);
        io.collection_status = status;
        let before = now_ns();
        let failed = capture.tick_with(&mut io).unwrap();
        let after = now_ns();
        assert_eq!(
            failed.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::CoverageFault),
            "{status:?}: the drain sheds coverage-fault"
        );
        assert!(capture.image_failed, "{status:?}: the latch sets");
        let cause = capture
            .coverage_failure_cause()
            .expect("the latch records its cause");
        assert_eq!(
            cause.trigger,
            CoverageFailureTrigger::LegacyDrain {
                status,
                over_limit: false
            },
            "exact typed trigger"
        );
        assert!(
            (before..=after).contains(&cause.at_ns),
            "latch time inside the tick window"
        );
    }
    // An over-limit legacy batch latches with a Complete status: the
    // record names the bound, not a transport error.
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let limits = TickLimits {
        records: 2,
        ..TickLimits::default()
    };
    let mut capture = SemanticCapture::in_domain(io.domain, limits).unwrap();
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    io.over_deliver = 1;
    let failed = capture.tick_with(&mut io).unwrap();
    assert_eq!(failed.calls().count(), 2);
    assert!(capture.image_failed, "an over-limit drain latches");
    let cause = capture
        .coverage_failure_cause()
        .expect("the latch records its cause");
    assert_eq!(
        cause.trigger,
        CoverageFailureTrigger::LegacyDrain {
            status: CollectionStatus::Complete,
            over_limit: true
        },
        "exact typed trigger"
    );
}

#[test]
fn coverage_cause_first_latch_wins_and_absent_without_latch() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// One lost reservation behind genuine records: a bounded loss,
    /// so the quantum fails scoped, never permanent.
    struct DiscardingRecords {
        queue: VecDeque<Vec<u8>>,
        discarded: u64,
    }
    impl RecordSource for DiscardingRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            if let Some(record) = self.queue.pop_front() {
                return Some(record);
            }
            self.discarded = 1;
            None
        }
        fn discarded(&self) -> u64 {
            self.discarded
        }
    }
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    // A healthy tick records no cause.
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let (mut primed, _, _) = retained_joint_quantum(&mut io);
    let joined = capture.tick_collected_with(&mut io, &mut primed).unwrap();
    assert_eq!(joined.calls().count(), 2);
    assert!(capture.coverage_failure_cause().is_none());
    // The scoped quantum twin sheds without latching and without a cause.
    io.semantic_call("C_Sign", 0, 0);
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        DiscardingRecords {
            queue: records.into(),
            discarded: 0,
        },
        events,
    );
    let pool = SemanticResourcePool::default();
    let mut bounded = RawJointQuantum::collect(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        4_096,
        &Fault,
        &producers,
        |bytes| pool.reserve(bytes),
    )
    .unwrap();
    let shed = capture.tick_collected_with(&mut io, &mut bounded).unwrap();
    assert_eq!(
        shed.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault),
        "the bounded quantum sheds its own tick"
    );
    assert!(!capture.image_failed, "a bounded loss never latches");
    assert!(
        capture.coverage_failure_cause().is_none(),
        "the scoped twin records no cause"
    );
    assert_eq!(io.raises, 0, "a bounded loss raises nothing");
    // A later permanent latch records its own cause once ...
    io.health
        .push_back(Err(HealthReadError::FaultCell(MapCellError {
            errno: Some(libc::EIO),
        })));
    let mut report = TickReport::default();
    assert!(!capture.audit(&mut io, &mut report));
    let first = capture
        .coverage_failure_cause()
        .expect("the latch records its cause");
    assert_eq!(io.raises, 1, "the first latch raises once");
    // ... and a second trigger neither replaces it nor raises again.
    let mut served = 0;
    capture.service_live_discovery_with(|| {
        served += 1;
        if served == 1 {
            Err(anyhow::anyhow!("scripted DISCOVERY transport error"))
        } else {
            Ok(None)
        }
    });
    assert!(!capture.audit(&mut io, &mut report));
    assert_eq!(
        capture.coverage_failure_cause().as_ref(),
        Some(&first),
        "the first cause wins"
    );
    assert_eq!(io.raises, 1, "a stale latch raises nothing new");
}

#[test]
fn coverage_cause_rendering_is_exact() {
    let at_ns = 1_234_567_890;
    let cases: Vec<(CoverageFailureCause, &str)> = vec![
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::DiscoveryTransport {
                    status: CollectionStatus::ReadError,
                },
                at_ns,
            },
            "discovery-transport status=read-error at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::DiscoveryTransport {
                    status: CollectionStatus::Malformed,
                },
                at_ns,
            },
            "discovery-transport status=malformed at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::HealthRead {
                    error: HealthReadError::Continuity(ImageQueryRefusal::Coverage),
                },
                at_ns,
            },
            "health-read read=continuity kind=coverage at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::HealthRead {
                    error: HealthReadError::FaultCell(MapCellError {
                        errno: Some(libc::EIO),
                    }),
                },
                at_ns,
            },
            "health-read read=fault-cell errno=5 at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::HealthRead {
                    error: HealthReadError::StickyCell(MapCellError { errno: None }),
                },
                at_ns,
            },
            "health-read read=sticky-cell errno=unknown at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::ReceiptRead {
                    refusal: CurrentReceiptRefusal::Audit,
                },
                at_ns,
            },
            "receipt-read refusal=audit at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::CollectedQuantum {
                    fault_error: Some(
                        crate::semantics_objects::journal::FaultReadError::Unreadable,
                    ),
                    counter_error: false,
                },
                at_ns,
            },
            "collected-quantum fault-error=unreadable counter-error=false at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::CollectedQuantum {
                    fault_error: Some(crate::semantics_objects::journal::FaultReadError::Saturated),
                    counter_error: true,
                },
                at_ns,
            },
            "collected-quantum fault-error=saturated counter-error=true at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::CollectedQuantum {
                    fault_error: None,
                    counter_error: true,
                },
                at_ns,
            },
            "collected-quantum fault-error=none counter-error=true at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::LegacyDrain {
                    status: CollectionStatus::ReadError,
                    over_limit: false,
                },
                at_ns,
            },
            "legacy-drain status=read-error over-limit=false at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::LegacyDrain {
                    status: CollectionStatus::Complete,
                    over_limit: true,
                },
                at_ns,
            },
            "legacy-drain status=complete over-limit=true at=1234567890",
        ),
    ];
    for (cause, expected) in cases {
        assert_eq!(cause.to_string(), expected, "{cause:?}");
    }
}

#[test]
fn map_cell_error_reads_errno_through_anyhow_context() {
    // The production map-cell read wraps the aya syscall failure in
    // anyhow context ("INSTANCE_GEN map"); the closed record keeps
    // only the errno, never the chain text.
    let syscall = aya::sys::SyscallError {
        call: "bpf_map_lookup_elem",
        io_error: std::io::Error::from_raw_os_error(libc::EIO),
    };
    let error = anyhow::Error::new(aya::maps::MapError::from(syscall)).context("INSTANCE_GEN map");
    assert_eq!(
        MapCellError::from_read_error(&error),
        MapCellError {
            errno: Some(libc::EIO),
        },
        "the errno survives the map context"
    );
    let rendered = CoverageFailureCause {
        trigger: CoverageFailureTrigger::HealthRead {
            error: HealthReadError::FaultCell(MapCellError::from_read_error(&error)),
        },
        at_ns: 7,
    }
    .to_string();
    assert_eq!(
        rendered, "health-read read=fault-cell errno=5 at=7",
        "the rendering carries the fixed label plus errno only"
    );
    assert!(
        !rendered.contains("INSTANCE_GEN") && !rendered.contains("lookup"),
        "no chain text reaches the rendering: {rendered}"
    );
}

#[test]
fn map_cell_error_without_errno_is_unknown() {
    // A missing map (context only) or a type mismatch carries no
    // syscall errno; the closed record says so explicitly.
    for error in [
        anyhow::anyhow!("INSTANCE_GEN map"),
        anyhow::Error::new(aya::maps::MapError::InvalidValueSize {
            size: 3,
            expected: 8,
        }),
    ] {
        assert_eq!(
            MapCellError::from_read_error(&error),
            MapCellError { errno: None },
            "no errno in the chain: {error:#}"
        );
    }
    let rendered = CoverageFailureCause {
        trigger: CoverageFailureTrigger::HealthRead {
            error: HealthReadError::StickyCell(MapCellError { errno: None }),
        },
        at_ns: 7,
    }
    .to_string();
    assert_eq!(
        rendered, "health-read read=sticky-cell errno=unknown at=7",
        "a missing errno renders explicitly"
    );
}

#[test]
fn coverage_cause_continuity_labels_match_scan_refusal_vocabulary() {
    // The cause rendering mirrors SCAN_REFUSAL_LABELS without depending
    // on the presentation layer; the shared vocabulary must not drift.
    for refusal in [
        ImageQueryRefusal::Policy,
        ImageQueryRefusal::Coverage,
        ImageQueryRefusal::Custody,
        ImageQueryRefusal::Deadline,
        ImageQueryRefusal::Capacity,
        ImageQueryRefusal::Exhausted,
        ImageQueryRefusal::Stream,
        ImageQueryRefusal::Unknown,
        ImageQueryRefusal::Unstable,
        ImageQueryRefusal::Empty,
        ImageQueryRefusal::Fence,
        ImageQueryRefusal::Present,
    ] {
        assert_eq!(
            image_query_refusal_label(refusal),
            crate::inventory_semantics::image_query_refusal_label(refusal),
            "{refusal:?}"
        );
    }
}

/// Substituted lane I/O posing a latched (or healthy) capture for the
/// stop and row twins: the posed cause and the posed receipt refusal.
struct LatchedCauseOwner {
    cause: Option<CoverageFailureCause>,
    refusal: Option<CurrentReceiptRefusal>,
}

impl crate::inventory_semantics::LaneTestIo for LatchedCauseOwner {
    fn coverage_failure_cause(&self) -> Option<CoverageFailureCause> {
        self.cause.clone()
    }

    fn validate_current(
        &mut self,
        _receipt: &CurrentPartitionReceipt,
        _report: &mut TickReport,
    ) -> Result<(), CurrentReceiptRefusal> {
        match self.refusal {
            Some(refusal) => Err(refusal),
            None => Ok(()),
        }
    }

    fn tick(
        &mut self,
        _domain: NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        Err(crate::inventory_semantics::SemanticRefusal::Unavailable)
    }

    fn refresh(
        &mut self,
        _pin: Arc<PidPin>,
        _slot: u32,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), crate::inventory_semantics::SemanticRefusal>
    {
        Err(crate::inventory_semantics::SemanticRefusal::Unavailable)
    }

    fn has_pending_evidence(&self) -> bool {
        false
    }

    fn finish(&mut self, domain: NativeDomainId) -> crate::inventory_semantics::SemanticBatch {
        crate::inventory_semantics::SemanticBatch::scripted(domain, Vec::new(), 0)
    }

    fn quiescent(&mut self) -> bool {
        true
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        None
    }

    fn drain_events_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome {
            records: 0,
            post_q: false,
            backlog: false,
            failed: false,
        }
    }

    fn drain_discovery_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome {
            records: 0,
            post_q: false,
            backlog: false,
            failed: false,
        }
    }
}

fn latched_cause_shell_lane() -> crate::inventory_semantics::AttestedSemanticLane {
    use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
    use std::collections::{BTreeMap, BTreeSet};
    let slot = crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
        object: PinnedObjectId(0),
        object_path: "/stub-provider.so".into(),
        file_offset: 0x1200,
        names: vec!["C_SignInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    };
    let subset =
        crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset::scripted(
            crate::plan::AttachPlan::from_slots(vec![slot]),
            PinnedObjects::empty(),
            BTreeMap::from([(PinnedObjectId(0), BTreeSet::from([0]))]),
        );
    crate::inventory_semantics::AttestedSemanticLane::start(
        subset,
        &crate::attach::Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("shell lane starts")
}

#[test]
fn coverage_cause_lane_accessor_names_latched_run() {
    let cause = CoverageFailureCause {
        trigger: CoverageFailureTrigger::HealthRead {
            error: HealthReadError::FaultCell(MapCellError {
                errno: Some(libc::EIO),
            }),
        },
        at_ns: 777,
    };
    let mut lane = latched_cause_shell_lane();
    lane.install_test_io(Box::new(LatchedCauseOwner {
        cause: Some(cause.clone()),
        refusal: None,
    }));
    assert_eq!(
        lane.coverage_failure_cause(),
        Some(cause),
        "the lane reports the substituted cause"
    );
    let mut healthy = latched_cause_shell_lane();
    healthy.install_test_io(Box::new(LatchedCauseOwner {
        cause: None,
        refusal: None,
    }));
    assert_eq!(
        healthy.coverage_failure_cause(),
        None,
        "a healthy lane reports no cause"
    );
    let bare = latched_cause_shell_lane();
    assert_eq!(
        bare.coverage_failure_cause(),
        None,
        "a lane without substituted I/O reports no cause"
    );
}

#[test]
fn coverage_cause_receipt_row_names_audit_latch() {
    use crate::discovery::caller_registry::{OsProcessSource, RegistryLimits};
    use crate::discovery::hooks::HookRegistry;
    for posed in [true, false] {
        for refusal in [
            CurrentReceiptRefusal::Audit,
            CurrentReceiptRefusal::Partition,
        ] {
            let pid = std::process::id();
            let mut coordinator =
                crate::discovery::engine::inventory_coordinator::InventoryCoordinator::new(
                    crate::attach::Scope::Pid(pid),
                    HookRegistry::builtin(),
                    Vec::new(),
                    vec![],
                    OsProcessSource,
                    RegistryLimits::default_limits(),
                )
                .unwrap();
            let mut lane = latched_cause_shell_lane();
            let domain = lane.domain();
            let cause = CoverageFailureCause {
                trigger: CoverageFailureTrigger::HealthRead {
                    error: HealthReadError::FaultCell(MapCellError {
                        errno: Some(libc::EIO),
                    }),
                },
                at_ns: 4242,
            };
            lane.install_test_io(Box::new(LatchedCauseOwner {
                cause: posed.then(|| cause.clone()),
                refusal: Some(refusal),
            }));
            let pins = crate::discovery::identity::test_fixture::real_scan_pin(
                &std::env::current_exe().unwrap(),
                None,
                1,
                "held-test-image",
            );
            let watched = pins
                .retain_inventory_target(crate::discovery::identity::PinnedObjectId(0))
                .unwrap();
            let receipt = CurrentPartitionReceipt::scripted(
                domain,
                ImageIdentity {
                    task_cookie: 9,
                    exec_id: 9,
                },
                Arc::new(PidPin::open(pid).unwrap()),
                Endpoint {
                    object: crate::discovery::identity::PinnedObjectId(0),
                    file_slot: 0,
                    offset: 0x1200,
                },
                0,
                watched,
                CompleteEpochs {
                    local: 0,
                    global: 0,
                    fault: 0,
                    sticky: 0,
                    record_flags: 0,
                },
                0,
                std::time::Instant::now() + std::time::Duration::from_secs(60),
                Vec::new(),
            );
            let mut report = TickReport::default();
            report.current.push(receipt);
            let batch = crate::inventory_semantics::SemanticBatch::from_tick_report(
                domain,
                report,
                Vec::new(),
                0,
            )
            .expect("one receipt respects lane bounds");
            coordinator.stage_semantic_batch(batch);
            coordinator
                .commit_batch_with_semantics(false, Some(&mut lane))
                .unwrap();
            let rows: Vec<_> = coordinator
                .registry()
                .gaps()
                .iter()
                .filter(|gap| gap.subject == "semantic receipt refused")
                .collect();
            assert_eq!(rows.len(), 1, "one receipt refuses once");
            match (refusal, posed) {
                (CurrentReceiptRefusal::Audit, true) => assert_eq!(
                    rows[0].reason,
                    format!("audit coverage-cause={cause}"),
                    "the audit row names the latched trigger"
                ),
                (CurrentReceiptRefusal::Audit, false) => assert_eq!(
                    rows[0].reason, "audit",
                    "an unlatched audit refusal keeps the bare code"
                ),
                _ => assert_eq!(
                    rows[0].reason,
                    current_receipt_refusal_code(refusal),
                    "a non-audit refusal never carries the latch"
                ),
            }
        }
    }
}
