
/// A failed observation (here: the producer saturated after staging)
/// likewise publishes the retained exact rows as exact.
#[test]
fn stale_observe_failure_keeps_the_rows_own_exactness() {
    use p11scope_ebpf_common::CounterMode;
    let (_file, plan, pins) = fixture();
    let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let mut capture = CounterCapture::new(CounterMode::Counts, LIMITS, pool.reserver());
    let exact = capture.fresh_with(
        &plan,
        &pins,
        |same_plan: &AttachPlan,
         _: &PinnedObjects,
         _: CounterLimits,
         reserve: &SemanticResourceReserver| {
            Ok(read(same_plan, CounterMode::Counts, 1, 5, reserve))
        },
    );
    assert!(exact.is_fresh());
    let stale = capture.fresh_with(
        &plan,
        &pins,
        |same_plan: &AttachPlan,
         _: &PinnedObjects,
         _: CounterLimits,
         reserve: &SemanticResourceReserver| {
            let mut failed = read_with_health(
                same_plan,
                CounterMode::Counts,
                1,
                9,
                CounterHealth {
                    saturated: true,
                    contended: false,
                },
                KernelEvidence::default(),
                reserve,
            );
            failed.set_rv_lower_bound(true);
            Ok(failed)
        },
    );
    assert!(!stale.is_fresh());
    assert!(stale.has_data());
    assert_eq!(
        stale.failure(),
        Some(CounterFailure::Collection(CounterIssue::ProducerSaturated))
    );
    assert!(
        !stale.rv_lower_bound(),
        "stale rows keep their own exactness, not the failed read's bound"
    );
    assert_eq!(stale.reports()[0].calls, 5);
}

/// Twins that must not move: when rows and attempt agree, and when no
/// rows exist at all, the published flag and failure are unchanged.
#[test]
fn agreed_rows_and_attempt_bounds_stay_stable_on_failure() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    fixture
        .fresh(CounterMode::Counts, 1, 5, None)
        .expect("exact reads stay exact");
    let stale = fixture
        .fresh(CounterMode::Counts, 1, 9, Some(ConsumerFault::ReadRvs))
        .expect("a failed acquisition must publish stale, never blank");
    let collection = stale.counter_collection().unwrap();
    assert_eq!(collection["status"], "stale");
    assert_eq!(collection["failure"], "read_rvs");
    assert!(collection.get("rv_lower_bound").is_none());
    assert!(
        !stale
            .counter_summary()
            .expect("a stale snapshot has a summary")
            .contains("lower bound")
    );
    let mut empty = ConsumerFixture::new();
    assert!(
        empty
            .fresh(CounterMode::Counts, 1, 9, Some(ConsumerFault::ReadRvs))
            .is_err(),
        "a failed first read still publishes nothing"
    );
}

#[test]
fn quarantined_bank_publishes_last_good_stale_with_named_failure() {
    // A quarantined or misrouted bank voids every bank: quarantine is
    // a directory-global integrity refusal with no per-bank surface,
    // so the capture publishes last-good stale with the named
    // failure instead of blanking. Per-bank quarantine partition
    // needs the bank-authority surface and stays deferred.
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let stale = fixture
        .fresh(
            CounterMode::Counts,
            1,
            9,
            Some(ConsumerFault::BankQuarantined),
        )
        .expect("a quarantined bank must publish stale, never blank");
    assert_eq!(stale.reports()[0].calls, 5);
    assert!(stale.has_counter_gap());
    let collection = stale.counter_collection().unwrap();
    assert_eq!(collection["status"], "stale");
    assert_eq!(collection["failure"], "bank_quarantined");
    assert!(collection.get("bank_gaps").is_none());
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_counter_snapshot(&mut evidence, &stale);
    assert_eq!(evidence.completeness, "PARTIAL");
}

#[test]
fn counter_exact_omits_bank_gaps_and_stays_complete() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    let fresh = fixture
        .fresh(CounterMode::Counts, 1, 5, None)
        .expect("exact reads stay exact");
    assert!(!fresh.has_counter_gap());
    let gaps = fresh.counter_collection().unwrap();
    assert_eq!(gaps["status"], "fresh");
    assert!(gaps.get("bank_gaps").is_none());
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_counter_snapshot(&mut evidence, &fresh);
    assert_eq!(evidence.completeness, "COMPLETE");
}

#[test]
fn consumer_mixed_row_failure_preserves_observed_health_and_collector_cause() {
    for (fault, cause) in [
        (ConsumerFault::RowTopology, "topology"),
        (ConsumerFault::RowTopologySaturated, "saturated"),
        (ConsumerFault::RowTopologyContended, "contended"),
        (ConsumerFault::RowTopologySaturatedContended, "saturated"),
    ] {
        let mut fixture = ConsumerFixture::new();
        fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
        let stale = fixture
            .fresh(CounterMode::Timestamps, 2, 8, Some(fault))
            .unwrap();
        let metadata = stale.counter_collection().unwrap();
        assert_eq!(metadata["failure"], cause);
        assert!(metadata["health"].is_null());
        assert_eq!(metadata["mode"], "counts");
        assert_eq!(metadata["generation"], 1);
        assert_eq!(stale.reports()[0].calls, 5);
        // Presentation priority did not rewrite the read given to the
        // actual collector: its original Topology refusal stays sticky.
        let next = fixture.fresh(CounterMode::Timestamps, 2, 9, None).unwrap();
        assert_eq!(next.counter_collection().unwrap()["failure"], "topology");
        assert_eq!(next.reports()[0].calls, 5);
        assert!(!ConsumerFixture::terminal_eligible(&next));
    }
}

#[test]
fn projection_uses_actual_modes_cumulative_counts_and_full_width_rvs() {
    let (_file, plan, pins) = fixture();
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
        let mut capture = CounterCapture::new(CounterMode::Counts, LIMITS, pool.reserver());
        let snapshot = capture.fresh_with(
            &plan,
            &pins,
            |same_plan: &AttachPlan,
             same_pins: &PinnedObjects,
             _: CounterLimits,
             reserve: &SemanticResourceReserver| {
                assert!(std::ptr::eq(same_plan, &plan));
                assert!(std::ptr::eq(same_pins, &pins));
                Ok(read(same_plan, mode, 1, 5, reserve))
            },
        );
        assert!(snapshot.is_fresh());
        assert!(snapshot.has_data());
        assert_eq!(snapshot.mode(), Some(mode));
        assert_eq!(snapshot.generation(), Some(1));
        assert_eq!(snapshot.window(), ReadWindow::new(Some(10), Some(20)));
        assert_eq!(snapshot.health(), Some(CounterHealth::default()));
        let rows = snapshot.reports();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].mode, mode);
        assert_eq!(
            (rows[0].calls, rows[0].errors, rows[0].in_flight),
            (5, 2, 1)
        );
        assert_eq!(rows[0].rv_counts[&HIGH_RV], 2);
        assert_eq!(rows[0].rv_counts[&0], 3);
        assert_eq!(rows[0].ordinals, plan.ordinals_of(&plan.slots[0]));
        assert_eq!(rows[0].target_object, plan.target_object_of(&plan.slots[0]));
        assert_eq!(rows[0].total_ns, if mode.has_timing() { 500 } else { 0 });
    }
}

#[test]
fn projection_reports_timing_and_buckets_per_mode_with_counts_nulls() {
    let (_file, plan, pins) = fixture();
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
        let mut capture = CounterCapture::new(CounterMode::Counts, LIMITS, pool.reserver());
        let snapshot = capture.fresh_with(
            &plan,
            &pins,
            |same_plan: &AttachPlan,
             same_pins: &PinnedObjects,
             _: CounterLimits,
             reserve: &SemanticResourceReserver| {
                assert!(std::ptr::eq(same_plan, &plan));
                assert!(std::ptr::eq(same_pins, &pins));
                Ok(read(same_plan, mode, 1, 5, reserve))
            },
        );
        assert!(snapshot.is_fresh());
        let rows = snapshot.reports();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].mode, mode);
        assert_eq!(rows[0].total_ns, if mode.has_timing() { 500 } else { 0 });
        assert_eq!(rows[0].max_ns, if mode.has_timing() { 100 } else { 0 });
        if mode.has_histogram() {
            assert_eq!(
                rows[0].buckets[p11scope_ebpf_common::bucket_of(100) as usize],
                5
            );
            assert_eq!(rows[0].buckets.iter().sum::<u64>(), 5);
        } else {
            assert!(rows[0].buckets.iter().all(|&value| value == 0));
        }
    }
}

#[test]
fn authoritative_published_rows_skip_holes_and_keep_inactive_history() {
    let (_file, first_plan, pins) = fixture();
    let slots = (0..3)
        .map(|index| {
            let mut slot = first_plan.slots[0].clone();
            slot.index = index;
            slot.file_offset = 0x10 + u64::from(index) * 0x10;
            slot
        })
        .collect();
    let mut plan = AttachPlan::from_slots_with_policy(
        slots,
        AdmissionPolicy::counters(crate::capacity::CounterBudget::new(4).unwrap()),
    )
    .unwrap();
    plan.deactivate(0);
    plan.deactivate(1);
    let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let mut capture = CounterCapture::new(CounterMode::Counts, LIMITS, pool.reserver());
    let published = |positions: &[(u32, u64)], reserve: &SemanticResourceReserver| {
        let reservation =
            ReadReservation::reserve(positions.len(), positions.len(), reserve).unwrap();
        let mut rows = Vec::with_capacity(positions.len());
        for &(index, returned) in positions {
            let slot = &plan.slots[index as usize];
            rows.push(
                CounterRow::fold(
                    slot,
                    CounterMode::Counts,
                    [CounterCell::Counts(&CountStats {
                        entered: returned,
                        returned,
                        errors: 0,
                    })],
                    [(
                        RvKey {
                            slot: index,
                            _pad: 0,
                            rv: 0,
                        },
                        returned,
                    )],
                    LIMITS,
                    0,
                )
                .unwrap(),
            );
        }
        CounterRead::new(
            std::num::NonZeroU64::new(1).unwrap(),
            CounterMode::Counts,
            ReadWindow::new(Some(10), Some(20)),
            Ok(rows),
            CounterHealth::default(),
            KernelEvidence::default(),
            reservation,
        )
        .unwrap()
    };
    let first = capture.fresh_with(&plan, &pins, |_, _, _, reserve| {
        Ok(published(&[(0, 5)], reserve))
    });
    assert_eq!(first.reports().len(), 1);
    let grown = capture.fresh_with(&plan, &pins, |_, _, _, reserve| {
        Ok(published(&[(0, 6), (2, 8)], reserve))
    });
    assert!(grown.is_fresh());
    assert_eq!(
        grown
            .reports()
            .iter()
            .map(|row| (row.file_offset, row.calls))
            .collect::<Vec<_>>(),
        [(0x10, 6), (0x30, 8)]
    );
    let deltas = grown.deltas().unwrap();
    assert_eq!(
        deltas
            .iter()
            .map(|delta| (delta.slot, delta.returned))
            .collect::<Vec<_>>(),
        [(0, 1), (2, 8)]
    );
    assert!(!plan.is_active(0));
    assert_eq!(
        plan.slots.len(),
        3,
        "never-published hole1 remains part of the historical plan"
    );
}

#[test]
fn failed_fresh_read_never_relabels_old_projection_from_a_foreign_plan() {
    let (_old_file, old_plan, old_pins) = fixture();
    let (_foreign_file, foreign_plan, foreign_pins) = fixture();
    assert_eq!(old_plan.slots[0].object, foreign_plan.slots[0].object);
    assert_ne!(
        old_plan.target_object_of(&old_plan.slots[0]),
        foreign_plan.target_object_of(&foreign_plan.slots[0])
    );
    let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let mut capture = CounterCapture::new(CounterMode::Counts, LIMITS, pool.reserver());
    let old = capture.fresh_with(&old_plan, &old_pins, |plan, _, _, reserve| {
        Ok(read(plan, CounterMode::Counts, 1, 5, reserve))
    });
    let failed = capture.fresh_with(&foreign_plan, &foreign_pins, |_, _, _, _| {
        Err(ReadStage::Stats)
    });
    assert!(!failed.is_fresh());
    assert_eq!(failed.health(), None);
    assert_eq!(
        failed.failure(),
        Some(CounterFailure::Read(ReadStage::Stats))
    );
    assert_eq!(failed.reports(), old.reports());
    assert_eq!(
        failed.reports()[0].target_object,
        old_plan.target_object_of(&old_plan.slots[0])
    );
    assert_ne!(
        failed.reports()[0].target_object,
        foreign_plan.target_object_of(&foreign_plan.slots[0])
    );
    let replacement =
        capture.fresh_with(&foreign_plan, &foreign_pins, |plan, _, _, reserve| {
            Ok(read(plan, CounterMode::Counts, 2, 9, reserve))
        });
    assert!(replacement.is_fresh());
    assert!(replacement.discontinuity());
    assert_eq!(replacement.reports()[0].calls, 9);
    assert_eq!(
        replacement.reports()[0].target_object,
        foreign_plan.target_object_of(&foreign_plan.slots[0])
    );
}

#[test]
fn projection_refusal_does_not_advance_the_actual_collector_baseline() {
    let (_file, plan, pins) = fixture();
    let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let mut capture = CounterCapture::new(CounterMode::Counts, LIMITS, pool.reserver());
    let first = capture.fresh_with(&plan, &pins, |plan, _, _, reserve| {
        Ok(read(plan, CounterMode::Latency, 1, 5, reserve))
    });
    let next = read(&plan, CounterMode::Latency, 1, 8, &pool.reserver());
    pool.reference_set_limit(pool.snapshot().charged_bytes);
    let failed = capture.fresh_with(&plan, &pins, |_, _, _, _| Ok(next));
    assert_eq!(
        failed.failure(),
        Some(CounterFailure::Read(ReadStage::Budget))
    );
    assert_eq!(failed.reports(), first.reports());
    pool.reference_set_limit(32 * 1024 * 1024);
    let recovered = capture.fresh_with(&plan, &pins, |plan, _, _, reserve| {
        Ok(read(plan, CounterMode::Latency, 1, 10, reserve))
    });
    assert!(recovered.is_fresh());
    assert_eq!(recovered.reports()[0].calls, 10);
    assert_eq!(recovered.deltas().unwrap()[0].returned, 5);
}

#[test]
fn projection_clones_keep_source_and_delta_charges_until_the_last_view_drops() {
    let (_file, plan, pins) = fixture();
    let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    let mut capture = CounterCapture::new(CounterMode::Counts, LIMITS, pool.reserver());
    drop(capture.fresh_with(&plan, &pins, |plan, _, _, reserve| {
        Ok(read(plan, CounterMode::Counts, 1, 5, reserve))
    }));
    let current = capture.fresh_with(&plan, &pins, |plan, _, _, reserve| {
        Ok(read(plan, CounterMode::Counts, 1, 8, reserve))
    });
    let charged = pool.snapshot().charged_bytes;
    assert!(
        charged > baseline,
        "the retained projection has an actual charge"
    );
    let held = current.clone();
    assert_eq!(pool.snapshot().charged_bytes, charged);
    drop(capture);
    drop(current);
    assert_eq!(pool.snapshot().charged_bytes, charged);
    assert_eq!(held.reports()[0].calls, 8);
    assert_eq!(held.deltas().unwrap()[0].returned, 3);
    drop(held);
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

#[test]
fn initial_unavailable_read_never_fabricates_zero_or_kernel_measurements() {
    let (_file, plan, pins) = fixture();
    let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    let mut capture = CounterCapture::new(CounterMode::Counts, LIMITS, pool.reserver());
    let snapshot =
        capture.fresh_with(&plan, &pins, |_, _, _, _| Err(ReadStage::KernelEvidence));
    assert!(!snapshot.is_fresh());
    assert!(snapshot.reports().is_empty());
    assert_eq!(snapshot.mode(), None);
    assert_eq!(snapshot.generation(), None);
    assert_eq!(snapshot.kernel_evidence(), None);
    assert_eq!(
        snapshot.failure(),
        Some(CounterFailure::Read(ReadStage::KernelEvidence))
    );
    drop(snapshot);
    drop(capture);
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

#[test]
fn counter_empty_capture_reports_fresh_empty_for_all_modes() {
    use std::cell::Cell;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let plan = AttachPlan::from_slots_with_policy(
            vec![],
            AdmissionPolicy::counters(crate::capacity::CounterBudget::new(512).unwrap()),
        )
        .unwrap();
        assert!(plan.slots.is_empty());
        let pins = PinnedObjects::empty();
        let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
        let baseline = pool.snapshot().charged_bytes;
        let mut collection = CaptureCollection::new(Some(CounterCaptureInputs::new(
            mode,
            LIMITS.rows,
            LIMITS.rv_keys,
            pool.reserver(),
        )));
        let calls = Cell::new(0);
        let fresh = collection
            .fresh_with(
                &plan,
                &pins,
                false,
                Ok(Some(())),
                |(), _, _, _, _| {
                    calls.set(calls.get() + 1);
                    Err(ReadStage::BankRouting)
                },
                || panic!("empty counter must not use legacy"),
                std::num::NonZeroU64::new(1).unwrap(),
                || Ok(KernelEvidence::default()),
            )
            .expect("unstaged empty counter fresh succeeds");
        assert_eq!(calls.get(), 0, "empty bypasses bank reads");
        assert!(fresh.reports().is_empty());
        let terminal = collection
            .terminal_with(
                &plan,
                &pins,
                false,
                Ok(Some(())),
                |(), _, _, _, _| {
                    calls.set(calls.get() + 1);
                    Err(ReadStage::BankRouting)
                },
                || panic!("empty counter must not use legacy"),
                std::num::NonZeroU64::new(1).unwrap(),
                || Ok(KernelEvidence::default()),
            )
            .expect("unstaged empty counter terminal succeeds");
        assert_eq!(calls.get(), 0, "empty bypasses bank reads");
        assert!(terminal.reports().is_empty());
        let metadata = terminal
            .counter_collection()
            .expect("empty carries collection");
        assert_eq!(metadata["mode"], mode.name());
        assert_eq!(metadata["status"], "fresh");
        assert!(metadata["failure"].is_null());
        assert_eq!(metadata["health"]["saturated"], false);
        assert_eq!(metadata["health"]["contended"], false);
        assert_eq!(metadata["discontinuity"], false);
        assert!(metadata["generation"].as_u64().is_some_and(|g| g >= 1));
        assert!(metadata["read_window"].is_null());
        assert!(terminal.counter().is_some_and(|c| c.is_fresh()));
        drop(fresh);
        drop(terminal);
        drop(collection);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }
}

#[test]
fn counter_empty_capture_preserves_real_failures() {
    use crate::attach::counter_banks::BankRefusal;
    let empty_plan = || {
        AttachPlan::from_slots_with_policy(
            vec![],
            AdmissionPolicy::counters(crate::capacity::CounterBudget::new(512).unwrap()),
        )
        .unwrap()
    };
    // Empty with a quarantined binding seals degraded naming the
    // refusal: the failure stays visible, nothing is fabricated.
    {
        let plan = empty_plan();
        let pins = PinnedObjects::empty();
        let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
        let mut collection = CaptureCollection::new(Some(CounterCaptureInputs::new(
            CounterMode::Counts,
            LIMITS.rows,
            LIMITS.rv_keys,
            pool.reserver(),
        )));
        let degraded = collection
            .terminal_with(
                &plan,
                &pins,
                false,
                Err::<Option<()>, _>(BankRefusal::Quarantined),
                |(), _, _, _, _| panic!("quarantined must not read"),
                || panic!("quarantined must not use legacy"),
                std::num::NonZeroU64::new(1).unwrap(),
                || Ok(KernelEvidence::default()),
            )
            .expect("a quarantined terminal seals degraded");
        assert!(degraded.reports().is_empty());
        assert_eq!(degraded.snapshot_failure(), Some("bank_quarantined"));
        assert_eq!(
            degraded.terminal_error(),
            Some("counter collection unavailable (bank_quarantined)"),
        );
    }
    // Non-empty with bank routing seals degraded naming the refusal.
    {
        let (_file, plan, pins) = fixture();
        assert!(!plan.slots.is_empty());
        let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
        let mut collection = CaptureCollection::new(Some(CounterCaptureInputs::new(
            CounterMode::Counts,
            LIMITS.rows,
            LIMITS.rv_keys,
            pool.reserver(),
        )));
        let degraded = collection
            .terminal_with(
                &plan,
                &pins,
                false,
                Ok(Some(())),
                |(), _, _, _, _| Err(ReadStage::BankRouting),
                || panic!("counter must not use legacy"),
                std::num::NonZeroU64::new(1).unwrap(),
                || Ok(KernelEvidence::default()),
            )
            .expect("a rerouted terminal seals degraded");
        assert!(degraded.reports().is_empty());
        assert_eq!(degraded.snapshot_failure(), Some("bank_routing"));
        assert_eq!(
            degraded.terminal_error(),
            Some("counter collection unavailable (bank_routing)"),
        );
    }
    // Empty with a legacy binding and counter inputs seals degraded
    // without a finite read name; the setup error stays chained.
    {
        let plan = empty_plan();
        let pins = PinnedObjects::empty();
        let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
        let mut collection = CaptureCollection::new(Some(CounterCaptureInputs::new(
            CounterMode::Counts,
            LIMITS.rows,
            LIMITS.rv_keys,
            pool.reserver(),
        )));
        let degraded = collection
            .terminal_with(
                &plan,
                &pins,
                false,
                Ok(None::<()>),
                |(), _, _, _, _| panic!("absent binding must not read"),
                || panic!("counter capture cannot switch to legacy"),
                std::num::NonZeroU64::new(1).unwrap(),
                || Ok(KernelEvidence::default()),
            )
            .expect("an unbound terminal seals degraded");
        assert!(degraded.reports().is_empty());
        assert_eq!(degraded.snapshot_failure(), Some("unavailable"));
        assert_eq!(
            degraded.terminal_error(),
            Some("counter collection requires its prepared Session binding"),
        );
    }
}

#[test]
fn counter_empty_capture_reports_sourced_evidence_and_generation() {
    use crate::metrics::KernelControl;
    use p11scope_ebpf_common::OWNER_BAD_CONTROL;
    // The bypass publishes no bank rows, but the kernel evidence it
    // reports must come from the source (production reads the live
    // control cells) under the session's real generation: refused
    // identities and a poisoned owner reach kernel_evidence() and
    // make the report PARTIAL, on both the live and terminal paths.
    for terminal in [false, true] {
        let plan = AttachPlan::from_slots_with_policy(
            vec![],
            AdmissionPolicy::counters(crate::capacity::CounterBudget::new(512).unwrap()),
        )
        .unwrap();
        let pins = PinnedObjects::empty();
        let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
        let mut collection = CaptureCollection::new(Some(CounterCaptureInputs::new(
            CounterMode::Counts,
            LIMITS.rows,
            LIMITS.rv_keys,
            pool.reserver(),
        )));
        let kernel = KernelEvidence {
            ring_loss: 7,
            control: KernelControl {
                identity_unavailable: 3,
                owner_poison: OWNER_BAD_CONTROL,
                ..Default::default()
            },
            ..Default::default()
        };
        let snapshot = if terminal {
            collection.terminal_with(
                &plan,
                &pins,
                false,
                Ok(Some(())),
                |(), _, _, _, _| panic!("empty bypass reads no banks"),
                || panic!("empty counter must not use legacy"),
                std::num::NonZeroU64::new(2).unwrap(),
                || Ok(kernel),
            )
        } else {
            collection.fresh_with(
                &plan,
                &pins,
                false,
                Ok(Some(())),
                |(), _, _, _, _| panic!("empty bypass reads no banks"),
                || panic!("empty counter must not use legacy"),
                std::num::NonZeroU64::new(2).unwrap(),
                || Ok(kernel),
            )
        }
        .expect("sourced empty bypass succeeds");
        assert_eq!(snapshot.kernel_evidence(), kernel);
        assert_eq!(snapshot.counter_collection().unwrap()["generation"], 2);
        let mut evidence = crate::render::tests::evidence();
        evidence.kernel_control = snapshot.kernel_evidence().control.evidence();
        evidence.verdict();
        assert_eq!(evidence.completeness, "PARTIAL");
    }
}

/// Data always: a profile run that ends with zero snapshots still
/// seals its report. A terminal read failure with no prior snapshot
/// publishes a degraded snapshot — no aggregate rows — instead of
/// failing the publication; the report names the read failure.
#[test]
fn terminal_without_any_snapshot_still_seals_a_degraded_report() {
    use p11scope_ebpf_common::CounterMode;
    let mut fresh = ConsumerFixture::new();
    let degraded = fresh
        .terminal(CounterMode::Counts, 1, 5, Some(ConsumerFault::ReadRvs))
        .expect("a terminal without any prior snapshot seals a degraded report");
    assert!(
        degraded.reports().is_empty(),
        "a degraded snapshot carries no aggregate rows"
    );
    assert_eq!(degraded.snapshot_failure(), Some("read_rvs"));
    assert!(
        !degraded.has_counter_gap(),
        "no counter_collection cause without an accepted read"
    );
    assert!(degraded.counter_collection().is_none());
    assert_eq!(
        degraded.kernel_evidence(),
        KernelEvidence::default(),
        "the kernel read still lands behind a failed aggregate read"
    );
    assert_eq!(
        degraded.terminal_error(),
        Some("counter collection unavailable (read_rvs)"),
        "the read error is kept for the nonzero exit"
    );
    assert_eq!(fresh.collection.acquired, 0);
}

/// The legacy path degrades the same way: no rows, the failed step's
/// finite name, every kernel cell unknown with the return-value table
/// failed.
#[test]
fn terminal_without_any_legacy_snapshot_seals_a_degraded_report() {
    let (_file, plan, pins) = fixture();
    let generation = std::num::NonZeroU64::new(7).unwrap();
    for (tag, name) in [
        (
            LegacyReadFailure::slots as fn(anyhow::Error) -> anyhow::Error,
            "legacy_slots",
        ),
        (
            LegacyReadFailure::kernel as fn(anyhow::Error) -> anyhow::Error,
            "legacy_kernel",
        ),
    ] {
        let mut collection = CaptureCollection::new(None);
        let legacy = || -> anyhow::Result<(
            Vec<crate::metrics::SlotReport>,
            KernelEvidence,
            LegacyReadGaps,
        )> { Err(tag(anyhow::anyhow!("map gone"))) };
        let degraded = collection
            .terminal_with(
                &plan,
                &pins,
                true,
                Ok::<Option<()>, _>(None),
                |_, _, _, _, _| unreachable!("the legacy path reads no banks"),
                legacy,
                generation,
                || Ok(KernelEvidence::default()),
            )
            .expect("a legacy terminal without any snapshot seals degraded");
        assert!(
            degraded.reports().is_empty(),
            "a degraded snapshot carries no aggregate rows"
        );
        assert_eq!(degraded.snapshot_failure(), Some(name));
        assert!(degraded.has_legacy_gap());
        let gaps = degraded
            .legacy_collection()
            .expect("the legacy gap object renders");
        assert_eq!(gaps["unread_stats"], 0);
        assert_eq!(gaps["rv_failed"], true);
        assert_eq!(
            gaps["unknown_evidence"].as_array().expect("names").len(),
            crate::metrics::LEGACY_UNKNOWN_CELLS.len(),
            "every kernel cell unknown"
        );
        assert_eq!(
            degraded.kernel_evidence().unknown_cells,
            crate::metrics::LEGACY_UNKNOWN_ALL
        );
        assert_eq!(collection.acquired, 0);
    }
}

/// The degraded seal is a zero-snapshot rule only: a terminal read
/// failure behind acquired snapshots keeps failing the report.
#[test]
fn terminal_failure_after_acquired_snapshots_still_fails() {
    let (_file, plan, pins) = fixture();
    let generation = std::num::NonZeroU64::new(7).unwrap();
    let mut collection = CaptureCollection::new(None);
    let good = || {
        Ok((
            Vec::new(),
            KernelEvidence::default(),
            LegacyReadGaps {
                slots: crate::metrics::LegacySlotGaps {
                    unread_stats: 0,
                    rv_failed: false,
                    unread_internal: 0,
                    internal_absent: false,
                },
                unknown_evidence: 0,
            },
        ))
    };
    collection
        .fresh_with(
            &plan,
            &pins,
            true,
            Ok::<Option<()>, _>(None),
            |_, _, _, _, _| unreachable!("the legacy path reads no banks"),
            good,
            generation,
            || Ok(KernelEvidence::default()),
        )
        .expect("the first legacy read lands");
    assert_eq!(collection.acquired, 1);
    let legacy = || -> anyhow::Result<(
        Vec<crate::metrics::SlotReport>,
        KernelEvidence,
        LegacyReadGaps,
    )> { Err(LegacyReadFailure::slots(anyhow::anyhow!("map gone"))) };
    collection
        .terminal_with(
            &plan,
            &pins,
            true,
            Ok::<Option<()>, _>(None),
            |_, _, _, _, _| unreachable!("the legacy path reads no banks"),
            legacy,
            generation,
            || Ok(KernelEvidence::default()),
        )
        .expect_err("a terminal behind acquired snapshots still fails");
}

/// The legacy tag names its step, leaves the read error's message
/// untouched, and keeps the read error chained underneath.
#[test]
fn legacy_read_failures_tag_their_step_transparently() {
    for (tagged, name, message) in [
        (
            LegacyReadFailure::slots(anyhow::anyhow!("STATS map gone")),
            "legacy_slots",
            "STATS map gone",
        ),
        (
            LegacyReadFailure::kernel(anyhow::anyhow!("kernel map gone")),
            "legacy_kernel",
            "kernel map gone",
        ),
    ] {
        assert_eq!(format!("{tagged}"), message);
        let failure = tagged
            .downcast_ref::<LegacyReadFailure>()
            .expect("the step tag survives");
        assert_eq!(failure.name(), name);
        let source = std::error::Error::source(failure).expect("the read error stays chained");
        assert_eq!(format!("{source}"), message);
    }
}
