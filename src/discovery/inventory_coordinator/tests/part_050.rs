
/// Terminal history across resumed walk-bound passes: an early
/// pass's in-progress projection never persists as a stale row
/// (the live gap names current progress instead), and each
/// work-stopped pass without resumable progress records its
/// exhaustion verdict exactly once.
#[test]
fn walk_bound_terminal_history_has_no_stale_progress_and_single_verdicts() {
    // How much a pass needs differs a little between machines. This allowance
    // is far below what publishing needs (about 7900 units), so the passes
    // resume the scan until it is done and stall from then on.
    const WALK_UNITS: usize = 5000;
    const PASS_CAP: usize = 14;
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    let mut state = CgroupWalkState::default();
    let mut unfinished_first = false;
    let mut stalled = 0;
    for _ in 0..PASS_CAP {
        let taken = std::mem::take(&mut state);
        let limits = CgroupWalkLimits {
            work_units: WALK_UNITS,
            ..CgroupWalkLimits::default()
        };
        let collection = coordinator
            .cgroup_collector(
                taken,
                limits,
                CollectionControl::new(None),
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()();
        coordinator
            .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
            .unwrap();
        coordinator.commit_batch(false).unwrap();
        let completion = coordinator.take_cgroup_completion().unwrap();
        if coordinator.passes() == 1 {
            unfinished_first = completion.progress.is_some();
        }
        state = completion.state;
        if completion.progress.is_none() {
            stalled += 1;
            if stalled == 2 {
                break;
            }
        }
    }
    assert_eq!(stalled, 2, "two passes must stall within {PASS_CAP} (setup pin)");
    assert!(
        unfinished_first,
        "the first pass must stop with resumable progress (setup pin)"
    );
    assert!(
        coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| gap.subject != "scan_in_progress"),
        "no stale in-progress row survives in terminal history: {:?}",
        coordinator.registry().gaps()
    );
    let exhaustion: Vec<(u64, &str)> = coordinator
        .registry()
        .gaps()
        .iter()
        .zip(coordinator.registry().gap_repeats().iter())
        .filter(|(gap, _)| {
            gap.subject == "cgroup scope transaction incomplete"
                && gap.reason.contains("shared work allowance exhausted")
        })
        .map(|(gap, repeats)| (*repeats, gap.reason.as_str()))
        .collect();
    assert_eq!(
        exhaustion,
        [(2, "cgroup collection shared work allowance exhausted")],
        "each of the two stalled passes records its verdict exactly once: {exhaustion:?}"
    );
}

/// A walk-bound pass (tight cgroup walk allowance, roomy scan
/// window) converges its scan across resumed passes: the sweep
/// that stops mid-table stages the legacy prefix, and the next
/// pass's use-time proof accepts the full re-decode as an
/// extension of that prefix instead of dropping the cursor into
/// a fresh rescan every pass (a resume livelock under tight
/// recurring budgets). The allowance fits the scan via resume
/// but never the bind reserve, so this pins scan convergence
/// and a clean live gap — publish-and-settle is the driver
/// twin's job at the production allowance.
#[test]
fn tight_walk_allowance_converges_across_resumed_passes() {
    const WALK_UNITS: usize = 5000;
    const PASS_CAP: usize = 12;
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    let mut state = CgroupWalkState::default();
    let mut converged = false;
    for _ in 0..PASS_CAP {
        let taken = std::mem::take(&mut state);
        let limits = CgroupWalkLimits {
            work_units: WALK_UNITS,
            ..CgroupWalkLimits::default()
        };
        let collection = coordinator
            .cgroup_collector(
                taken,
                limits,
                CollectionControl::new(None),
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()();
        coordinator
            .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
            .unwrap();
        coordinator.commit_batch(false).unwrap();
        let completion = coordinator.take_cgroup_completion().unwrap();
        let progress = completion.progress;
        state = completion.state;
        if progress.is_none() {
            converged = true;
            break;
        }
    }
    assert!(
        converged,
        "walk-bound passes must converge their scan within {PASS_CAP} passes"
    );
    assert!(
        has_terminal_work_exhaustion(&coordinator),
        "the bind reserve never fits the tight allowance, so the \
             converged scan still reports its exhaustion honestly: {:?}",
        coordinator.registry().gaps()
    );
    assert!(
        coordinator.live_scan_progress_gap().is_none(),
        "the converged scan shows no live in-progress gap"
    );
}
