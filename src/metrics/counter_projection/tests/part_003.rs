
#[test]
fn terminal_failure_publishes_last_good_stale_with_gap() {
    use p11scope_ebpf_common::CounterMode;
    // The never-acquired terminal no longer fails: it seals a degraded
    // report naming the failed read (see
    // terminal_without_any_snapshot_still_seals_a_degraded_report).
    // A terminal read failure after a good snapshot publishes the last
    // good rows as stale with a named failure and a PARTIAL gap.
    let mut fixture = ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let terminal = fixture
        .terminal(CounterMode::Counts, 1, 9, Some(ConsumerFault::ReadRvs))
        .expect("terminal must publish the last good snapshot as stale");
    assert_eq!(terminal.reports()[0].calls, 5);
    assert!(terminal.has_counter_gap());
    let metadata = terminal.counter_collection().unwrap();
    assert_eq!(metadata["status"], "stale");
    assert_eq!(metadata["failure"], "read_rvs");
    assert_eq!(metadata["mode"], "counts");
    assert_eq!(metadata["generation"], 1);
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    assert_eq!(evidence.completeness, "COMPLETE");
    crate::render::apply_counter_snapshot(&mut evidence, &terminal);
    assert_eq!(evidence.completeness, "PARTIAL");
    assert!(
        evidence
            .gap_classes
            .observation
            .causes
            .contains(&"counter_collection"),
        "{:?}",
        evidence.gap_classes.observation.causes
    );
}

#[test]
fn terminal_success_after_good_snapshot_stays_fresh() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let terminal = fixture
        .terminal(CounterMode::Counts, 1, 8, None)
        .expect("a clean terminal read stays fresh");
    assert_eq!(terminal.reports()[0].calls, 8);
    assert!(!terminal.has_counter_gap());
    assert!(ConsumerFixture::terminal_eligible(&terminal));
    let metadata = terminal.counter_collection().unwrap();
    assert_eq!(metadata["status"], "fresh");
    assert!(metadata["failure"].is_null());
    assert_eq!(metadata["mode"], "counts");
    assert_eq!(metadata["generation"], 1);
    assert_eq!(metadata["health"]["saturated"], false);
    assert_eq!(metadata["health"]["contended"], false);
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_counter_snapshot(&mut evidence, &terminal);
    assert_eq!(evidence.completeness, "COMPLETE");
    assert!(
        !evidence
            .gap_classes
            .observation
            .causes
            .contains(&"counter_collection"),
        "{:?}",
        evidence.gap_classes.observation.causes
    );
}

#[test]
fn counter_empty_capture_keeps_kernel_evidence_failures_visible() {
    // A kernel-evidence read error fails the bypass with its own
    // name instead of publishing default evidence. The live path
    // still fails; the terminal seals degraded keeping the error.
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
        let result = if terminal {
            collection.terminal_with(
                &plan,
                &pins,
                false,
                Ok(Some(())),
                |(), _, _, _, _| panic!("empty bypass reads no banks"),
                || panic!("empty counter must not use legacy"),
                std::num::NonZeroU64::new(1).unwrap(),
                || anyhow::bail!("test EVIDENCE read failed"),
            )
        } else {
            collection.fresh_with(
                &plan,
                &pins,
                false,
                Ok(Some(())),
                |(), _, _, _, _| panic!("empty bypass reads no banks"),
                || panic!("empty counter must not use legacy"),
                std::num::NonZeroU64::new(1).unwrap(),
                || anyhow::bail!("test EVIDENCE read failed"),
            )
        };
        if terminal {
            let degraded = result.expect("the terminal seals degraded");
            assert!(degraded.reports().is_empty());
            assert_eq!(degraded.snapshot_failure(), Some("unavailable"));
            assert_eq!(
                degraded.terminal_error(),
                Some("counter collection unavailable (kernel_evidence)"),
            );
        } else {
            let error = result.expect_err("a kernel-evidence failure must fail");
            assert!(
                format!("{error:#}")
                    .contains("counter collection unavailable (kernel_evidence)"),
                "{error:#}"
            );
        }
    }
}

#[test]
fn stage_projection_charges_unnamed_reasons() {
    // Twin: the same plan with and without unnamed reasons. The
    // projection stages an owned reasons list per row, so the pool
    // must charge more with them. Reports differ only in the list.
    let (_file, plan, pins) = fixture();
    assert_eq!(plan.slots[0].names.as_slice(), [UNKNOWN_FUNCTION_NAME]);
    assert_eq!(
        plan.unnamed_reasons_of(&plan.slots[0]),
        ["heuristic_table"],
        "precondition: the staged row carries a reason"
    );
    let mut stripped = plan.clone();
    stripped.strip_unnamed_reasons_for_test();
    assert!(stripped.unnamed_reasons_of(&stripped.slots[0]).is_empty());

    let scratch = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let staged = |staged_plan: &AttachPlan| {
        let staged_read = read(staged_plan, CounterMode::Counts, 1, 5, &scratch.reserver());
        let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
        let baseline = pool.snapshot().charged_bytes;
        let (reports, _storage) =
            stage_projection(staged_plan, &pins, &staged_read, &pool.reserver())
                .expect("staging succeeds");
        (pool.snapshot().charged_bytes - baseline, reports)
    };
    let (with_reasons, reports) = staged(&plan);
    let (without_reasons, stripped_reports) = staged(&stripped);
    assert!(
        with_reasons > without_reasons,
        "the pool charges {with_reasons} with reasons vs {without_reasons} without"
    );
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].unnamed_reasons, ["heuristic_table"]);
    assert!(stripped_reports[0].unnamed_reasons.is_empty());
    let mut expected = reports[0].clone();
    expected.unnamed_reasons.clear();
    assert_eq!(stripped_reports[0], expected);
}
