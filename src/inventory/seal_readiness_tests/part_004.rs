
/// A refused `--key-sizes` journal start retries the journal once
/// with sizes off: key rows keep flowing behind their own named
/// "key sizes unavailable" gap, never a voided key-operations view.
#[test]
fn key_sizes_journal_refusal_retries_journal_without_sizes() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let (lane, journals) = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Unavailable),
            Ok(wind_down_lane(WindDownIo::completing())),
        ],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_start_journals())
        },
    );
    assert!(lane.is_some(), "the sizes-off journal retry seats a lane");
    assert_eq!(
        journals,
        vec![Some(true), Some(false)],
        "the retry re-seals the journal without sizes, never ordinary"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "key sizes unavailable").len(),
        1,
        "the failed sizes start discloses its own named gap"
    );
    assert!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").is_empty(),
        "key rows survive a sizes-only failure"
    );
    assert!(
        coordinator
            .registry()
            .keyuse_for_test()
            .key_sizes_unavailable(),
        "the retry latches sizes-unavailable on the reducer"
    );
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the retried journal records key operations"
    );
}

/// D2 (lifecycle audit 11-25): which stop channel the startup
/// sees. `Coordinator` is the manifest and scan path (no run
/// control; the operator counter is wired on the coordinator, as
/// the run setup does); `RunControl` is the cgroup path (the
/// collection control carries the same counter).
#[derive(Clone, Copy, Debug)]
enum StopChannel {
    Coordinator,
    RunControl,
}

/// Where the twin latches the operator counter: before the
/// startup, while the k-th scripted live start returns, or while
/// the k-th scripted preparation (two per mint) returns.
#[derive(Clone, Copy, Debug)]
enum StopAt {
    Never,
    Before,
    Start(usize),
    Prepare(usize),
}

/// The typed outcome of one scripted startup: whether a lane
/// seated, the journal request of every live start in order,
/// the scripted preparations no mint consumed, and the
/// startup's lane gaps (subject, reason) in staging order.
#[derive(Debug, PartialEq, Eq)]
struct StopRun {
    seated: bool,
    journals: Vec<Option<bool>>,
    prepared_left: usize,
    gaps: Vec<(String, String)>,
}

const STARTUP_GAP_SUBJECTS: [&str; 6] = [
    "key sizes retry skipped",
    "key operations retry skipped",
    "key sizes unavailable",
    "key operations unavailable",
    "semantic lane unavailable",
    "semantic subset refused",
];

fn startup_with_stop(
    channel: StopChannel,
    key_operations: bool,
    key_sizes: bool,
    starts: Vec<Result<crate::inventory_semantics::AttestedSemanticLane, SemanticRefusal>>,
    at: StopAt,
) -> StopRun {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(key_sizes);
    let source = Arc::new(AtomicBool::new(false));
    // The run setup wires the counter on the coordinator for
    // every scope; the cgroup path additionally hands the
    // collection control (which reads the same counter).
    coordinator.set_stop_token(crate::run::StopToken::over(&source));
    let control = match channel {
        StopChannel::Coordinator => None,
        StopChannel::RunControl => Some(
            scopekit_cgroup::walk::CollectionControl::new(None)
                .with_operator_stop_source(Arc::clone(&source)),
        ),
    };
    if matches!(channel, StopChannel::RunControl) {
        // Isolate the channel: the cgroup twin must stop through
        // the run control alone.
        coordinator.set_stop_token(crate::run::mint_test_stop_token(false));
    }
    let prepares = 8;
    let scope = Scope::Pid(std::process::id());
    let (seated, journals, prepared_left) = seal_startup_test::with_start_queue(
        (0..prepares).map(|_| some_preparation()).collect(),
        starts,
        || {
            let latch = {
                let source = Arc::clone(&source);
                move || source.store(true, Ordering::SeqCst)
            };
            match at {
                StopAt::Never => {}
                StopAt::Before => latch(),
                StopAt::Start(k) => {
                    for _ in 0..k {
                        seal_startup_test::queue_start_hook(Box::new(|| {}));
                    }
                    seal_startup_test::queue_start_hook(Box::new(latch));
                }
                StopAt::Prepare(k) => {
                    for _ in 0..k {
                        seal_startup_test::queue_prepare_hook(Box::new(|| {}));
                    }
                    seal_startup_test::queue_prepare_hook(Box::new(latch));
                }
            }
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                key_operations,
                false,
                control.as_ref(),
            );
            (
                lane.is_some(),
                seal_startup_test::take_start_journals(),
                seal_startup_test::prepared_left(),
            )
        },
    );
    coordinator.registry_mut().publish();
    let gaps = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| STARTUP_GAP_SUBJECTS.contains(&gap.subject.as_str()))
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    StopRun {
        seated,
        journals,
        prepared_left,
        gaps,
    }
}

fn refused_reason() -> String {
    super::key_operations_refusal_reason(&SemanticRefusal::Unavailable)
}

fn sizes_retry_skipped() -> (String, String) {
    (
        "key sizes retry skipped".into(),
        format!(
            "stop requested; the key-sizes journal start was refused ({}), so neither \
                 the sizes-off nor the ordinary retry runs",
            refused_reason()
        ),
    )
}

fn ordinary_retry_skipped() -> (String, String) {
    (
        "key operations retry skipped".into(),
        format!(
            "stop requested; the key-operations journal start was refused ({}), so the \
                 ordinary retry does not run",
            refused_reason()
        ),
    )
}

fn key_operations_unavailable() -> (String, String) {
    (
        "key operations unavailable".into(),
        format!(
            "{}; broad inventory continues with S1 mechanisms and API results",
            refused_reason()
        ),
    )
}

/// B1: the refused sizes start still discloses its own gap when a
/// stop skips the sizes-off retry (the retry never ran, so there is
/// no second refusal to quote).
fn sizes_unavailable_skipped() -> (String, String) {
    (
        "key sizes unavailable".into(),
        format!(
            "{}; sizes-off retry skipped: stop requested",
            refused_reason()
        ),
    )
}

fn sizes_double_refused() -> (String, String) {
    (
        "key sizes unavailable".into(),
        format!(
            "{}; sizes-off retry also refused ({})",
            refused_reason(),
            refused_reason()
        ),
    )
}

/// D2 site table, driven per stop channel: every new-start
/// boundary of the startup (the entry, the post-mint journal
/// gate, the sizes-off retry gate and its post-mint gate, the
/// ordinary retry gate and its post-mint gate, the fallback-shell
/// gate) sees the operator counter, and a stop after a refused
/// journal start discloses the unavailability first, then names
/// the skipped retry (B1). Exact typed outcomes.
#[test]
fn d2_operator_stop_reaches_every_startup_boundary() {
    let refused = || Err(SemanticRefusal::Unavailable);
    for channel in [StopChannel::Coordinator, StopChannel::RunControl] {
        let cases: Vec<(&str, bool, bool, Vec<_>, StopAt, StopRun)> = vec![
            (
                "stop before the startup: nothing mints or starts",
                true,
                true,
                vec![refused()],
                StopAt::Before,
                StopRun {
                    seated: false,
                    journals: vec![],
                    prepared_left: 8,
                    gaps: vec![],
                },
            ),
            (
                "stop during the journal mint: the journal never starts",
                true,
                true,
                vec![refused()],
                StopAt::Prepare(1),
                StopRun {
                    seated: false,
                    journals: vec![],
                    prepared_left: 6,
                    gaps: vec![],
                },
            ),
            (
                "stop during the sizes-on journal start: no sizes-off or ordinary retry",
                true,
                true,
                vec![refused(), refused(), refused()],
                StopAt::Start(0),
                StopRun {
                    seated: false,
                    journals: vec![Some(true)],
                    prepared_left: 6,
                    gaps: vec![
                        sizes_unavailable_skipped(),
                        key_operations_unavailable(),
                        sizes_retry_skipped(),
                    ],
                },
            ),
            (
                "stop during the sizes-off re-mint: that retry never starts",
                true,
                true,
                vec![refused(), refused(), refused()],
                StopAt::Prepare(3),
                StopRun {
                    seated: false,
                    journals: vec![Some(true)],
                    prepared_left: 4,
                    gaps: vec![
                        sizes_unavailable_skipped(),
                        key_operations_unavailable(),
                        sizes_retry_skipped(),
                    ],
                },
            ),
            (
                "stop during the sizes-off retry start: no ordinary retry",
                true,
                true,
                vec![refused(), refused(), refused()],
                StopAt::Start(1),
                StopRun {
                    seated: false,
                    journals: vec![Some(true), Some(false)],
                    prepared_left: 4,
                    gaps: vec![
                        sizes_double_refused(),
                        key_operations_unavailable(),
                        ordinary_retry_skipped(),
                    ],
                },
            ),
            (
                "stop during the sizes-off journal start (no --key-sizes): no ordinary retry",
                true,
                false,
                vec![refused(), refused()],
                StopAt::Start(0),
                StopRun {
                    seated: false,
                    journals: vec![Some(false)],
                    prepared_left: 6,
                    gaps: vec![key_operations_unavailable(), ordinary_retry_skipped()],
                },
            ),
            (
                "stop during the ordinary re-mint: the ordinary retry never starts",
                true,
                false,
                // The trailing verdict is never consumed: it turns
                // a deleted post-mint gate into a visible extra
                // start (N3) instead of a production BPF attempt.
                vec![refused(), refused(), refused()],
                StopAt::Prepare(3),
                StopRun {
                    seated: false,
                    journals: vec![Some(false)],
                    prepared_left: 4,
                    gaps: vec![key_operations_unavailable(), ordinary_retry_skipped()],
                },
            ),
            (
                "stop during the ordinary start: no fallback shell",
                false,
                false,
                vec![refused()],
                StopAt::Start(0),
                StopRun {
                    seated: false,
                    journals: vec![None],
                    prepared_left: 6,
                    gaps: vec![],
                },
            ),
        ];
        for (label, key_operations, key_sizes, starts, at, expected) in cases {
            let run = startup_with_stop(channel, key_operations, key_sizes, starts, at);
            assert_eq!(run, expected, "{channel:?}: {label}");
        }
    }
}

/// D2 healthy twins: the counter is wired but never set, so
/// every retry still runs and seats (sizes-off retry; ordinary
/// retry; the fallback shell after an ordinary refusal).
#[test]
fn d2_without_a_stop_every_retry_still_runs() {
    use super::promotion_driver_tests::WindDownIo;
    for channel in [StopChannel::Coordinator, StopChannel::RunControl] {
        let run = startup_with_stop(
            channel,
            true,
            true,
            vec![
                Err(SemanticRefusal::Unavailable),
                Ok(wind_down_lane(WindDownIo::completing())),
            ],
            StopAt::Never,
        );
        assert!(run.seated, "{channel:?}: the sizes-off retry seats");
        assert_eq!(run.journals, vec![Some(true), Some(false)], "{channel:?}");
        assert_eq!(run.prepared_left, 4, "{channel:?}");
        let run = startup_with_stop(
            channel,
            true,
            false,
            vec![
                Err(SemanticRefusal::Unavailable),
                Ok(wind_down_lane(WindDownIo::completing())),
            ],
            StopAt::Never,
        );
        assert!(run.seated, "{channel:?}: the ordinary retry seats");
        assert_eq!(run.journals, vec![Some(false), None], "{channel:?}");
        assert_eq!(run.gaps, vec![key_operations_unavailable()], "{channel:?}");
        let run = startup_with_stop(
            channel,
            false,
            false,
            vec![Err(SemanticRefusal::Unavailable)],
            StopAt::Never,
        );
        assert_eq!(
            run.prepared_left, 5,
            "{channel:?}: the fallback shell mints"
        );
        assert_eq!(run.journals, vec![None], "{channel:?}");
        assert_eq!(
            run.gaps,
            vec![(
                "semantic lane unavailable".to_string(),
                format!(
                    "{}; broad inventory continues without instance semantics",
                    SemanticRefusal::Unavailable
                )
            )],
            "{channel:?}"
        );
    }
}

/// B1 scan-path twin: a stop landing during the deferred seal's
/// journal start still discloses "key operations unavailable" with
/// the refusal reason, so the terminal hook finds it and reports no
/// false "scan seal never seated" gap.
#[test]
fn b1_scan_path_stop_discloses_unavailability_without_false_never_seated() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    // The run setup wires the operator counter on the coordinator
    // for every scope; the scan path hands no run control.
    let source = Arc::new(AtomicBool::new(false));
    coordinator.set_stop_token(crate::run::StopToken::over(&source));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    let scope = InspectScope::Pid(std::process::id());
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    seal_startup_test::with_peek_queue(
        peeks,
        vec![some_preparation(), some_preparation()],
        vec![Err(SemanticRefusal::Unavailable)],
        || {
            for n in 1..attempts {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
                assert!(driver.seat().is_empty(), "attempt {n} still settles");
            }
            // Latch the stop while the journal start returns its
            // refusal: the retries must not run, but the refused
            // start still discloses.
            seal_startup_test::queue_start_hook(Box::new({
                let source = Arc::clone(&source);
                move || source.store(true, Ordering::SeqCst)
            }));
            driver.attempt_deferred_scan_seal(Scope::from(scope));
        },
    );
    assert!(driver.seat().is_empty(), "a refused start seats nothing");
    assert!(driver.scan_seal().pending(), "a refused start keeps pending");
    // Pass commits publish staged gaps during a real run; the twin
    // has no passes, so it publishes before the terminal hook.
    driver.coordinator_mut().registry_mut().publish();
    assert!(
        !driver.disclose_unseated_scan_seal(),
        "the refused start disclosed unavailability: no never-seated gap"
    );
    assert_eq!(
        gaps_for_subject(driver.coordinator_mut(), "key operations unavailable"),
        vec![key_operations_unavailable()],
        "the stop arm records the refusal, not the never-seated text"
    );
    assert_eq!(
        gaps_for_subject(driver.coordinator_mut(), "key operations retry skipped").len(),
        1,
        "the skipped retry is still named"
    );
}

/// N4: one scripted startup whose run control carries a scripted
/// clock, so the `--duration` deadline passes exactly when the
/// twin flips it (no wall clock). The coordinator counter stays
/// unset and the control has no operator source, isolating the
/// Deadline cause. Returns the startup's lane gaps in order.
fn deadline_gaps(
    key_sizes: bool,
    starts: Vec<Result<crate::inventory_semantics::AttestedSemanticLane, SemanticRefusal>>,
    at: StopAt,
) -> Vec<(String, String)> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(key_sizes);
    coordinator.set_stop_token(crate::run::mint_test_stop_token(false));
    let base = Instant::now();
    let now_ns = Arc::new(AtomicU64::new(0));
    let control = scopekit_cgroup::walk::CollectionControl::with_clock(
        Some(base + Duration::from_secs(60)),
        {
            let now_ns = Arc::clone(&now_ns);
            move || base + Duration::from_nanos(now_ns.load(Ordering::SeqCst))
        },
    );
    let scope = Scope::Pid(std::process::id());
    seal_startup_test::with_start_queue(
        (0..8).map(|_| some_preparation()).collect(),
        starts,
        || {
            let flip = {
                let now_ns = Arc::clone(&now_ns);
                move || now_ns.store(61_000_000_000, Ordering::SeqCst)
            };
            match at {
                StopAt::Start(k) => {
                    for _ in 0..k {
                        seal_startup_test::queue_start_hook(Box::new(|| {}));
                    }
                    seal_startup_test::queue_start_hook(Box::new(flip));
                }
                StopAt::Prepare(k) => {
                    for _ in 0..k {
                        seal_startup_test::queue_prepare_hook(Box::new(|| {}));
                    }
                    seal_startup_test::queue_prepare_hook(Box::new(flip));
                }
                _ => panic!("the deadline twin flips mid-startup only"),
            }
            let _ = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                Some(&control),
            );
        },
    );
    coordinator.registry_mut().publish();
    coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| STARTUP_GAP_SUBJECTS.contains(&gap.subject.as_str()))
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect()
}

/// N4: when the stop cause is the run deadline rather than an
/// operator signal, the skipped-retry reasons say "run duration
/// ended", on every arm that names a skipped retry.
#[test]
fn n4_deadline_words_the_skipped_retry_reason() {
    let refused = || Err(SemanticRefusal::Unavailable);
    let ended_sizes = (
        "key sizes retry skipped".to_string(),
        format!(
            "run duration ended; the key-sizes journal start was refused ({}), so neither \
                 the sizes-off nor the ordinary retry runs",
            refused_reason()
        ),
    );
    let ended_ordinary = (
        "key operations retry skipped".to_string(),
        format!(
            "run duration ended; the key-operations journal start was refused ({}), so the \
                 ordinary retry does not run",
            refused_reason()
        ),
    );
    let ended_sizes_gap = (
        "key sizes unavailable".to_string(),
        format!(
            "{}; sizes-off retry skipped: run duration ended",
            refused_reason()
        ),
    );
    // Deadline during the sizes-on journal start: sizes gap, the
    // operations gap, then the skipped-retries gap.
    assert_eq!(
        deadline_gaps(
            true,
            vec![refused(), refused(), refused()],
            StopAt::Start(0)
        ),
        vec![ended_sizes_gap, key_operations_unavailable(), ended_sizes,],
        "sizes-on arm"
    );
    // Deadline during the sizes-off journal start (no sizes): the
    // operations gap, then the skipped ordinary retry.
    assert_eq!(
        deadline_gaps(false, vec![refused(), refused()], StopAt::Start(0)),
        vec![key_operations_unavailable(), ended_ordinary.clone()],
        "sizes-off arm"
    );
    // Deadline during the ordinary re-mint: the fall-through
    // operations gap, then the skipped ordinary retry.
    assert_eq!(
        deadline_gaps(false, vec![refused(), refused()], StopAt::Prepare(3)),
        vec![key_operations_unavailable(), ended_ordinary],
        "ordinary re-mint gate"
    );
}

/// N1 classic tail: a seated lane through the real run ends
/// with the drains before the semantic cleanup, in that exact
/// order. Deleting the tail's explicit `finish()` reorders the
/// sequence (the guard's drop runs the drains after the cleanup).
#[test]
fn n1_classic_tail_drains_before_semantic_cleanup() {
    use super::terminal_drains_test::{TerminalStep, take_steps};
    let dir = tempfile::tempdir().expect("private tempdir");
    let out = dir.path().join("out.json");
    let mut stdout = Vec::new();
    take_steps();
    let code = seal_startup_test::with_start_queue(
        vec![some_preparation(), some_preparation()],
        vec![Ok(wind_down_lane(WindDownIo::completing()))],
        || {
            super::native_preparation_test::with(
                |_, _, _, _| Err(anyhow::anyhow!("native unavailable for test")),
                || {
                    super::run_with_terminal_budget(
                        InspectScope::Pid(std::process::id()),
                        &[],
                        &[],
                        &[PathBuf::from("/missing/p11scope-manifest.json")],
                        &[],
                        &HookRegistry::builtin(),
                        true,
                        Some(1),
                        None,
                        inventory_endpoint_budget(None).unwrap(),
                        None,
                        Some(&out),
                        false,
                        None,
                        None,
                        None,
                        None,
                        CaptureMode::Auto,
                        crate::attach::BackendSelection::Singles,
                        None,
                        false,
                        &|| false,
                        &|| false,
                        false,
                        &mut WriterStdout(&mut stdout),
                        &DashboardIo::stdio(),
                        DiagnosticRequest::disabled(),
                        None,
                        &|| Ok(crate::attach::MultiCapableHost::for_test()),
                        None,
                        None,
                        true,
                        false,
                        false,
                        None,
                    )
                },
            )
        },
    )
    .unwrap();
    assert_eq!(code, 0);
    assert_eq!(
        take_steps(),
        vec![
            TerminalStep::MetadataJoin,
            TerminalStep::CloseDrain,
            TerminalStep::SemanticCleanup,
        ]
    );
}

/// D6: an error return (a mid-run commit failure, a `?`) runs the
/// terminal drains exactly once from the guard, before the
/// coordinator's drop: under a further signal the queued pin moves
/// to the exit retention (still open after the drop), and a quiet
/// drain closes it. The success tail's explicit finish runs them
/// once, never again from the drop.
#[test]
fn d6_every_exit_path_runs_the_terminal_drains_once() {
    use std::sync::Arc;
    for (further_signal, retained) in [(false, false), (true, true)] {
        let pin = Arc::new(crate::process::PidPin::test_pidfd_only(std::process::id()));
        let weak = Arc::downgrade(&pin);
        let signal = move || further_signal;
        super::terminal_drains_test::take_runs();
        let result: anyhow::Result<()> = (|| {
            let mut drains = super::TerminalDrains::new(coordinator(), &signal);
            drains.queue_close_for_test(pin);
            anyhow::bail!("mid-run commit error");
        })();
        assert!(result.is_err());
        assert_eq!(
            (
                super::terminal_drains_test::take_runs(),
                weak.upgrade().is_some()
            ),
            (1, retained),
            "further signal {further_signal}: one drain run, pin retained {retained}"
        );
    }
    let pin = Arc::new(crate::process::PidPin::test_pidfd_only(std::process::id()));
    let weak = Arc::downgrade(&pin);
    super::terminal_drains_test::take_runs();
    {
        let mut drains = super::TerminalDrains::new(coordinator(), &|| false);
        drains.queue_close_for_test(pin);
        drains.finish();
        assert!(
            weak.upgrade().is_none(),
            "the explicit finish closes the pin"
        );
    }
    assert_eq!(
        super::terminal_drains_test::take_runs(),
        1,
        "the success tail runs the drains once, not again from the drop"
    );
}

/// N5: a panic unwinding past the guard keeps the pre-guard
/// teardown — the drains do not run, so a second panic in the
/// metadata lane cannot abort the unwind.
#[test]
fn n5_panicking_drop_skips_the_terminal_drains() {
    super::terminal_drains_test::take_runs();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _drains = super::TerminalDrains::new(coordinator(), &|| false);
        panic!("scripted unwind with a live guard");
    }));
    assert!(result.is_err(), "the scripted panic unwinds");
    assert_eq!(
        super::terminal_drains_test::take_runs(),
        0,
        "no drain runs while panicking"
    );
}

/// Both journal starts refuse with `--key-sizes`: the sizes
/// failure keeps its own named gap beside the key-operations gap,
/// and the ordinary lane still seats behind them.
#[test]
fn key_sizes_double_refusal_keeps_both_gaps_behind_ordinary() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let scope = Scope::Pid(std::process::id());
    let (lane, journals) = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Unavailable),
            Err(SemanticRefusal::Unavailable),
            Ok(wind_down_lane(WindDownIo::completing())),
        ],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (lane, seal_startup_test::take_start_journals())
        },
    );
    assert!(lane.is_some(), "the ordinary retry seats a lane");
    assert_eq!(
        journals,
        vec![Some(true), Some(false), None],
        "sizes, then sizes-off, then ordinary"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "key sizes unavailable").len(),
        1,
        "the sizes failure keeps its own named gap"
    );
    assert_eq!(
        gaps_for_subject(&mut coordinator, "key operations unavailable").len(),
        1,
        "the journal failures void key operations exactly once"
    );
    let sizes_gaps = gaps_for_subject(&mut coordinator, "key sizes unavailable");
    assert_eq!(sizes_gaps.len(), 1, "the sizes gap is present");
    assert!(
        sizes_gaps[0].1.contains("sizes-off retry also refused"),
        "the double-refusal names the retry refusal: {}",
        sizes_gaps[0].1
    );
    assert!(
        !sizes_gaps[0].1.contains("key operations continue without"),
        "the double-refusal must not promise continued key operations: {}",
        sizes_gaps[0].1
    );
    assert!(
        !coordinator
            .registry()
            .keyuse_for_test()
            .key_sizes_unavailable(),
        "no journal seated, so nothing latches unavailable"
    );
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS_REFUSED.to_string()],
        "the refused request says unavailable, not flag-missing"
    );
}

#[test]
fn seal_line_absent_without_manifest_subset() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    // No manifests: the real mint yields no subset, no lane seats,
    // and no seal line prints. (The run also short-circuits empty
    // manifests before the startup; this pins the function arm a
    // line at the top would break.)
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = start_semantic_lane(
        &mut coordinator,
        &scope,
        crate::attach::BackendSelection::Auto,
        false,
        false,
        None,
    );
    assert!(lane.is_none(), "no subset seats no lane");
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal without a subset"
    );
}
