
/// Capture end: a record never retired gets one final exit proof. A
/// view still held proves through its pin; a dropped view proves by its
/// pid naming no process of the retained start time. Still unproven, it
/// keeps the latch under the named unproven reason.
#[test]
fn capture_end_gives_unretired_records_one_final_proof() {
    use crate::discovery::exit_rescan::{ExitProof, ExitRescan};
    // Dropped view, pid gone: proven, then silent.
    let mut engine = Engine::empty();
    let mut child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let gone_pid = child.pid();
    let start_time = crate::process::process_start_time(gone_pid).unwrap();
    child.inner_mut().kill().unwrap();
    child.inner_mut().wait().unwrap();
    drop(child);
    engine.budget.exit_rescans_mut().hold(ExitRescan::new(
        ProcessViewId::for_test(9401),
        gone_pid,
        1,
        Some(start_time),
        false,
        Some(Vec::new()),
    ));
    assert_eq!(engine.scan_unavailable_now(), Some("gone"));
    engine.finalize_exit_rescans(vec![exit_rescan_tally(gone_pid, u64::MAX / 2, Some(0))]);
    assert_eq!(
        engine.budget.exit_rescans().records()[0].proof,
        ExitProof::Proven
    );
    assert_eq!(engine.scan_unavailable_now(), None);
    assert!(engine.exit_rescan_skips().is_empty());

    // Live pid of the same generation (no view held): unproven, latched,
    // named.
    let mut live = Engine::empty();
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let live_pid = child.pid();
    let live_start = crate::process::process_start_time(live_pid).unwrap();
    live.budget.exit_rescans_mut().hold(ExitRescan::new(
        ProcessViewId::for_test(9402),
        live_pid,
        1,
        Some(live_start),
        false,
        Some(Vec::new()),
    ));
    live.finalize_exit_rescans(Vec::new());
    assert_eq!(
        live.budget.exit_rescans().records()[0].proof,
        ExitProof::Unproven
    );
    assert_eq!(live.scan_unavailable_now(), Some("gone"));
    let skips = live.exit_rescan_skips();
    assert_eq!(skips.len(), 1);
    assert_eq!(
        skips[0].reason,
        crate::discovery::exit_rescan::EXIT_RESCAN_UNPROVEN_REASON
    );
    assert_eq!(
        render::capture_skipped_out(&skips[0]).reason,
        crate::report_reasons::EXIT_RESCAN_UNPROVEN_PUBLIC_REASON
    );
    // A different start time on the same pid is another generation:
    // the held one ended.
    let mut reused = Engine::empty();
    reused.budget.exit_rescans_mut().hold(ExitRescan::new(
        ProcessViewId::for_test(9403),
        live_pid,
        1,
        Some(live_start.wrapping_add(1)),
        false,
        Some(Vec::new()),
    ));
    reused.finalize_exit_rescans(Vec::new());
    assert_eq!(
        reused.budget.exit_rescans().records()[0].proof,
        ExitProof::Proven
    );
    // An unknown start time proves nothing.
    let mut untimed = Engine::empty();
    untimed.budget.exit_rescans_mut().hold(ExitRescan::new(
        ProcessViewId::for_test(9404),
        gone_pid,
        1,
        None,
        false,
        Some(Vec::new()),
    ));
    untimed.finalize_exit_rescans(Vec::new());
    assert_eq!(
        untimed.budget.exit_rescans().records()[0].proof,
        ExitProof::Unproven
    );
    drop(child);
}

/// A live group's scan samples its executable (readlink plus stat of
/// `/proc/<pid>/exe`) for a later record; the evidence names that path
/// and never a command name.
#[test]
fn a_live_scan_samples_the_executable_for_its_exit_record() {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(9501), pid).unwrap();
    assert_eq!(view.sampled_exe(), None);
    let mut engine = Engine::empty();
    let mut counters = DiscoveryCounters::default();
    let _ = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut engine.budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |request, view, budget| {
            crate::discovery::scan::scan_with_wrapped_mem_failure_for_test(
                request,
                view,
                budget,
                "opening retained proc member: No such file or directory (os error 2)",
            )
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    let expected = std::fs::read_link(format!("/proc/{pid}/exe"))
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(view.sampled_exe(), Some(Some(expected.clone())));
    let records = engine.budget.exit_rescans().records();
    assert_eq!(records.len(), 1, "a live group's failure is held pending");
    assert_eq!(records[0].executable, Some(Some(expected.clone())));
    engine.budget.exit_rescans_mut().settle_retired(
        ProcessViewId::for_test(9501),
        pid,
        view.start_time(),
        true,
    );
    engine.settle_exit_rescans(vec![exit_rescan_tally(pid, u64::MAX / 2, Some(2))]);
    let evidence = engine.exit_rescan_evidence();
    assert_eq!(
        evidence.list[0].executable.as_deref(),
        Some(expected.as_str())
    );
    assert_eq!(evidence.list[0].executable_unknown, None);
    let json = serde_json::to_string(&evidence.list[0]).unwrap();
    assert!(
        !json.contains("comm") && !json.contains("cmdline"),
        "{json}"
    );
    drop(child);
}

/// Value canary: a process whose command name (PR_SET_NAME) differs
/// from its executable's basename. The published record carries the
/// executable only: the command name appears in neither the JSON entry
/// nor the text line.
#[test]
fn the_exit_record_never_publishes_the_command_name_value() {
    const CANARY: &str = "p11canary7q";
    let script = format!(
        "import ctypes, time\n\
         ctypes.CDLL(None).prctl(15, b'{CANARY}', 0, 0, 0)\n\
         time.sleep(600)\n"
    );
    let child =
        ParkedSleep::spawn_parked(std::process::Command::new("python3").args(["-c", &script]));
    let pid = child.pid();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        != CANARY
    {
        assert!(std::time::Instant::now() < deadline, "canary never set");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let view = ProcessView::open(ProcessViewId::for_test(9502), pid).unwrap();
    let mut engine = Engine::empty();
    let _ = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut engine.budget,
        &mut DiscoveryCounters::default(),
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |request, view, budget| {
            crate::discovery::scan::scan_with_wrapped_mem_failure_for_test(
                request,
                view,
                budget,
                "opening retained proc member: No such file or directory (os error 2)",
            )
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    engine.budget.exit_rescans_mut().settle_retired(
        ProcessViewId::for_test(9502),
        pid,
        view.start_time(),
        true,
    );
    engine.settle_exit_rescans(vec![exit_rescan_tally(pid, u64::MAX / 2, Some(1))]);
    let evidence = engine.exit_rescan_evidence();
    assert_eq!(evidence.list.len(), 1);
    assert!(
        evidence.list[0].executable.is_some(),
        "the executable is named"
    );
    let json = serde_json::to_string(&evidence.list).unwrap();
    let text = crate::render::exit_rescan_entry_line_for_test(&evidence.list[0]);
    assert!(!json.contains(CANARY), "{json}");
    assert!(!text.contains(CANARY), "{text}");
    drop(child);
}

/// The metrics startup discovery pass (before `disable_exit_taps`) holds
/// no exit-rescan record and reads no executable: a scan that fails as
/// an exit there keeps the v0.7.2 rule. The profile twin holds one.
#[test]
fn metrics_startup_discovery_holds_no_exit_record() {
    for metrics in [true, false] {
        let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
        let pid = child.pid();
        let mut args = system_args(Vec::new(), None);
        args.scope = crate::cli::ScopeArg::Pid(pid);
        args.metrics = metrics;
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
        FORCE_SCAN_MEM_GONE.with(|force| force.set(true));
        let engine = Engine::discover(&args, &Scope::Pid(pid), Some(view));
        FORCE_SCAN_MEM_GONE.with(|force| force.set(false));
        let engine = engine.expect("discovery");
        let records = engine.budget.exit_rescans().records();
        let sampled: Vec<_> = engine.view_table.views.iter().map(ProcessView::sampled_exe).collect();
        if metrics {
            assert!(records.is_empty(), "{records:?}");
            assert!(sampled.iter().all(Option::is_none), "{sampled:?}");
        } else {
            assert_eq!(records.len(), 1, "the profile twin holds a record");
            assert!(sampled.iter().any(Option::is_some), "{sampled:?}");
        }
        drop(child);
    }
}

/// Metrics captures (exit taps off, no call tally) keep the v0.7.2
/// mem-`gone` rule exactly: no record is held and no executable is
/// read; a proven exit is silent, an unproven one latches `gone`.
#[test]
fn metrics_keeps_the_v072_gone_rule_and_holds_no_record() {
    let scan = |engine: &mut Engine, view: &ProcessView, child: Option<&mut ParkedSleep>| {
        let mut counters = DiscoveryCounters::default();
        let mut child = child;
        let _ = scan_and_pin_with(
            view,
            &[],
            &HookRegistry::builtin(),
            &mut engine.budget,
            &mut counters,
            false,
            &mut crate::timing::StageTimings::default(),
            &mut TeardownDeferralBudget::new(),
            None,
            |request, view, budget| {
                let outcome = crate::discovery::scan::scan_with_wrapped_mem_failure_for_test(
                    request,
                    view,
                    budget,
                    "opening retained proc member: No such file or directory (os error 2)",
                );
                if let Some(child) = child.take() {
                    child.inner_mut().kill().unwrap();
                    child.inner_mut().wait().unwrap();
                }
                outcome
            },
            None,
            crate::discovery::handle_table::Filing::Untracked,
        );
        counters.scan_unavailable
    };
    // Exited by the decision: silent, as in v0.7.2.
    let mut exiting = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let view = ProcessView::open(ProcessViewId::for_test(9503), exiting.pid()).unwrap();
    let mut engine = Engine::empty();
    engine.disable_exit_taps();
    assert_eq!(scan(&mut engine, &view, Some(&mut exiting)), None);
    assert!(engine.budget.exit_rescans().records().is_empty());
    assert_eq!(view.sampled_exe(), None, "no executable read in metrics");
    assert_eq!(engine.exit_rescan_evidence().processes, 0);
    assert_eq!(engine.scan_unavailable_now(), None);
    drop(exiting);
    // Live: latched under its old reason, no record.
    let live = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let view = ProcessView::open(ProcessViewId::for_test(9504), live.pid()).unwrap();
    let mut engine = Engine::empty();
    engine.disable_exit_taps();
    assert_eq!(scan(&mut engine, &view, None), Some("gone"));
    assert!(engine.budget.exit_rescans().records().is_empty());
    assert_eq!(view.sampled_exe(), None);
    drop(live);
}

/// The removal seam decides a held record by the retiring view's own
/// whole-group proof: a reaped group proves (latch clears), a live one
/// stays unproven (latch kept, named).
#[test]
fn removal_settles_a_held_record_by_the_views_exit_proof() {
    use crate::discovery::exit_rescan::{ExitProof, ExitRescan};
    let mut child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let view = ProcessView::open(ProcessViewId::for_test(9701), child.pid()).unwrap();
    let mut engine = Engine::empty();
    engine.budget.exit_rescans_mut().hold(ExitRescan::new(
        view.id(),
        view.pid(),
        view.admitted_ns(),
        view.start_time(),
        false,
        Some(Vec::new()),
    ));
    child.inner_mut().kill().unwrap();
    child.inner_mut().wait().unwrap();
    engine.settle_exit_rescan_at_removal(&view);
    assert_eq!(
        engine.budget.exit_rescans().records()[0].proof,
        ExitProof::Proven
    );
    assert_eq!(engine.scan_unavailable_now(), None);
    drop(child);

    let live_child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let live = ProcessView::open(ProcessViewId::for_test(9702), live_child.pid()).unwrap();
    let mut alive = Engine::empty();
    alive.budget.exit_rescans_mut().hold(ExitRescan::new(
        live.id(),
        live.pid(),
        live.admitted_ns(),
        live.start_time(),
        false,
        Some(Vec::new()),
    ));
    alive.settle_exit_rescan_at_removal(&live);
    assert_eq!(
        alive.budget.exit_rescans().records()[0].proof,
        ExitProof::Unproven
    );
    assert_eq!(alive.scan_unavailable_now(), Some("gone"));
    drop(live_child);
}
