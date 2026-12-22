
/// A live leader with a live member stays loud: the member-walk observation
/// is unresolved (only a zombie leader resolves it) while the group runs.
/// A leader inside its own exit path shares this unresolved observation —
/// its state is not `Z` either — and differs from the staged shape only in
/// task state the proof never consults: every arm is lifetime-based (pidfd
/// readiness, all-members-past-user-mode, `kill` liveness), and each reads
/// false while a member is live. The zombie-leader endpoint of that exit
/// window is pinned by the pidfd twin above.
#[test]
fn mid_scan_exit_race_with_live_leader_and_member_stays_loud() {
    use crate::discovery::noise::DiscoveryNoiseClass;
    use crate::process::cold_view_tests::ColdLeaderSubject;
    use crate::process::leader_exit::{LeaderExitObservation, LeaderExitReadBudget};

    let group = ColdLeaderSubject::spawn(1);
    let pid = group.pid();
    let member = group.tids[0];
    assert!(
        !crate::process::process_is_zombie(pid),
        "the leader is running"
    );
    assert!(proc_task_is_live(pid, member), "the member thread is live");
    let view = ProcessView::open(ProcessViewId(720), pid).unwrap();
    assert!(
        !proc_tgid_maps_is_empty(pid),
        "a running leader holds its maps"
    );
    assert_eq!(
        view.retained_pin()
            .leader_exit_observation(&mut LeaderExitReadBudget::for_final_exit_proof(None)),
        LeaderExitObservation::Unresolved,
        "a non-zombie leader never resolves the member walk"
    );
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "the live group proves nothing exited"
    );
    assert!(
        !view.final_exit_in_progress(None),
        "a running leader fails the final-exit walk"
    );
    assert!(
        !crate::process::process_proven_exited(pid),
        "a live group answers kill"
    );
    assert!(
        !mid_scan_exit_proven(&view, None),
        "no positive proof fires on a live group"
    );
    let counters = scan_view_with_outcome_skips(&view, mid_scan_exit_race_skips(), || {}, true);
    for reason in mid_scan_exit_race_reasons() {
        assert!(
            counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == reason),
            "a live leader with a live member keeps its named skip for: {reason}; kept: {:?}",
            counters.object_skips
        );
    }
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::MapsSnapshot),
        7,
        "loud races keep their class count"
    );
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::ProcessEnded),
        3,
        "loud races keep their class count"
    );
    assert_eq!(
        counters.ending_suppressed_skips, 0,
        "the scan-start excuse claimed nothing"
    );
    assert!(
        !crate::process::process_is_zombie(pid) && proc_task_is_live(pid, member),
        "leader and member are still live at the verdict"
    );
}

/// An exhausted proof budget proves nothing: the same reaped pidfd-pinned
/// group reads exited under a fresh budget and unproven under an exhausted
/// one, and a live group reads unproven under an exhausted budget too.
/// Both exhaustion channels (units and deadline) share the `spend` gate,
/// so a zero-unit budget pins the gate itself.
#[test]
fn mid_scan_exit_proof_exhausted_budget_proves_nothing() {
    use crate::process::leader_exit::LeaderExitReadBudget;

    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId(721), pid).unwrap();
    child.close();

    assert_eq!(
        view.original_exited(),
        Ok(true),
        "the reaped group is gone by its pidfd"
    );
    assert!(
        view.final_exit_in_progress_within(&mut LeaderExitReadBudget::for_final_exit_proof(None)),
        "a fresh budget proves the reaped exit (control)"
    );
    assert!(
        !view.final_exit_in_progress_within(&mut LeaderExitReadBudget::for_test(0)),
        "an exhausted budget never proves an exit, even a real one"
    );

    let live = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(live.pid());
    let live_view = ProcessView::open(ProcessViewId(722), live.pid()).unwrap();
    assert!(
        !live_view.final_exit_in_progress_within(&mut LeaderExitReadBudget::for_test(0)),
        "an exhausted budget reads unproven on a live group"
    );
    assert!(
        !mid_scan_exit_proven(&live_view, None),
        "no positive proof fires on a live group"
    );
    live.close();
}

/// A group that was live at scan start but is an unreaped zombie by the
/// failed validation takes the silent exited path with no reap required:
/// the pidfd reports the memberless group gone once its last task is a
/// zombie (a zombie leader with live members still reads running — see the
/// pidfd twin above), and the final-exit walk agrees, since the leader and
/// its sole member are past user mode. Counts stay exact and the
/// scan-start excuse (evaluated while live) claims nothing.
#[test]
fn mid_scan_exit_race_with_unreaped_exit_goes_silent_but_counted() {
    use crate::discovery::noise::DiscoveryNoiseClass;
    use std::time::{Duration, Instant};

    let mut child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId(723), pid).unwrap();
    assert!(view.still_the_same(), "the group is live at scan start");
    let counters = scan_view_with_outcome_skips(
        &view,
        mid_scan_exit_race_skips(),
        || {
            child.inner_mut().kill().unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while !crate::process::process_is_zombie(pid) {
                assert!(Instant::now() < deadline, "the victim did not reach Z");
                std::thread::sleep(Duration::from_millis(1));
            }
        },
        false,
    );
    assert!(
        crate::process::process_is_zombie(pid),
        "the group is an unreaped zombie at the verdict"
    );
    assert_eq!(
        view.original_exited(),
        Ok(true),
        "pidfd: a zombie with no live members is a gone group"
    );
    assert!(
        view.final_exit_in_progress(None),
        "leader and sole member past user mode prove the final exit"
    );
    for reason in mid_scan_exit_race_reasons() {
        assert!(
            !counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == reason),
            "an unreaped exit files no record for: {reason}; kept: {:?}",
            counters.object_skips
        );
    }
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::MapsSnapshot),
        7,
        "the validation-bracket races count in their class"
    );
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::ProcessEnded),
        3,
        "the acquisition races count in their class"
    );
    assert_eq!(counters.noise.total(), 10, "every race counts exactly once");
    assert_eq!(
        counters.ending_suppressed_skips, 0,
        "the mid-scan path silenced these, not the scan-start excuse"
    );
    child.inner_mut().wait().unwrap();
}

/// Defers view 0 of a fresh fixture with a zero quantum, then rescans it
/// with `prepare` applied and the group forced ending (or not) at scan
/// start. Returns the fixture after capture-end withdrawal and the
/// deferral record.
fn rescan_deferred_view(
    ending: bool,
    prepare: impl FnOnce(&mut Engine),
) -> (RefreshFairnessFixture, Skipped) {
    let mut fixture = RefreshFairnessFixture::new();
    let view = fixture.engine.view_table.views[0].id();
    fixture.engine.scheduler.set_tick_quantum_ns_for_test(0);
    fixture.engine.scheduler.begin_deep_scan_tick(Some(0));
    let (scans, _, _, skipped) =
        fixture
            .engine
            .scan_inventory_views(&BTreeSet::from([view]), "zero quantum", &mut || Some(0));
    assert!(scans.is_empty());
    let record = skipped
        .iter()
        .find(|skip| skip.reason.contains("tick deep-scan quantum exhausted"))
        .expect("a deferral record")
        .clone();
    fixture.engine.publish.counters.object_skips.push(record.clone());
    fixture
        .engine
        .scheduler
        .set_tick_quantum_ns_for_test(u64::MAX);
    fixture.engine.scheduler.begin_deep_scan_tick(Some(0));
    prepare(&mut fixture.engine);
    FORCE_ENDING_AT_SCAN_START.with(|force| force.set(ending));
    let (scans, failed, _, _) =
        fixture
            .engine
            .scan_inventory_views(&BTreeSet::from([view]), "rescan", &mut || Some(0));
    FORCE_ENDING_AT_SCAN_START.with(|force| force.set(false));
    INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
    assert_eq!(scans.len(), 1, "the rescan ran: {failed:?}");
    fixture.engine.withdraw_completed_quantum_deferrals();
    (fixture, record)
}

/// A deferral filed while the view was live is settled only by a rescan
/// that saw the view: a rescan of the same view that dropped refusals
/// because the group was already ending keeps the deferral standing, like
/// a departed view. A live rescan settles it and keeps its own refusal.
#[test]
fn ending_rescan_that_dropped_refusals_never_settles_a_live_deferral() {
    let refusal = Skipped {
        subject: "capture discovery".into(),
        reason: crate::discovery::scan::MAPPING_CHANGED_REASON.into(),
    };
    for ending in [true, false] {
        let (fixture, record) = rescan_deferred_view(ending, |_| {
            INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().push(refusal.clone()));
        });
        let skips = &fixture.engine.publish.counters.object_skips;
        assert_eq!(
            skips.contains(&record),
            ending,
            "ending {ending}: the deferral stands only after a hollow rescan: {skips:?}"
        );
        assert_eq!(
            skips.contains(&refusal),
            !ending,
            "ending {ending}: {skips:?}"
        );
    }
}

/// The tier-3 probe: a rescan refused by the capture deadline settles the
/// deferral for a live and an ending group alike, because the deadline
/// refusal is never excused and stays a counted gap either way.
#[test]
fn ending_rescan_refused_by_deadline_keeps_a_counted_gap() {
    for ending in [true, false] {
        let (fixture, record) = rescan_deferred_view(ending, |engine| {
            engine.budget.set_deadline(Some(1));
        });
        let skips = &fixture.engine.publish.counters.object_skips;
        let refused = skips
            .iter()
            .filter(|skip| {
                crate::discovery::scan::names_capture_budget_stop(&skip.reason)
                    && skip.reason.starts_with("memory scan refused: ")
            })
            .count();
        assert!(
            refused > 0,
            "ending {ending}: the deadline refusal stays counted: {skips:?}"
        );
        assert!(!skips.contains(&record), "ending {ending}: settled");
    }
}

/// A stale batch shares one final-exit read budget: with room for one
/// proof, the first ending group retires as an expected end and the
/// second, out of budget, keeps its counted generation loss.
#[test]
fn stale_batch_shares_one_final_exit_budget() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let second = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(second.pid());
    let first = engine.view_table.views[0].id();
    let other = ProcessViewId(4);
    engine
        .view_table.views
        .push(ProcessView::open(other, second.pid()).unwrap());
    engine.view_table.next_view_id = 5;
    engine.set_final_exit_for_test(first);
    engine.set_final_exit_for_test(other);
    let mut pending = PendingViewRetirements::new();
    engine.queue_stale_views_within(
        &BTreeSet::from([first, other]),
        &mut pending,
        &mut crate::process::leader_exit::LeaderExitReadBudget::for_test(1),
    );
    for c in [child, second] {
        c.close();
    }
    assert_eq!(
        pending.get(&first).copied(),
        Some(RetirementCause::ExpectedRemoval)
    );
    assert_ne!(
        pending.get(&other).copied(),
        Some(RetirementCause::ExpectedRemoval),
        "the spent budget proves nothing for the second view"
    );
    let losses = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live discovery generation")
        .count();
    assert_eq!(losses, 1, "{:?}", engine.publish.counters.object_skips);
}

/// The postponement check shares one final-exit read budget across the
/// pending-retirement batch: with room for one proof, the first ending
/// group is proven and the second, out of budget, is postponed work.
#[test]
fn postponement_check_shares_one_final_exit_budget() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let second = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(second.pid());
    let first = engine.view_table.views[0].id();
    let other = ProcessViewId(4);
    engine
        .view_table.views
        .push(ProcessView::open(other, second.pid()).unwrap());
    engine.view_table.next_view_id = 5;
    engine.set_final_exit_for_test(first);
    engine.set_final_exit_for_test(other);
    engine.retire.pending_retirements.insert(first);
    let one = |engine: &Engine| {
        engine.postpones_only_ending_cleanup_within(
            true,
            true,
            &mut crate::process::leader_exit::LeaderExitReadBudget::for_test(1),
        )
    };
    assert!(one(&engine), "one proof fits the budget");
    engine.retire.pending_retirements.insert(other);
    assert!(
        !one(&engine),
        "the spent budget proves nothing for the second view"
    );
    assert!(
        engine.postpones_only_ending_cleanup(true, true),
        "the production budget covers both"
    );
    for c in [child, second] {
        c.close();
    }
}

/// `#[track_caller]` reaches `queue_retirement_within` through the
/// single and batch wrappers, so the loss witness's `enqueue_line` names
/// the real enqueue site, not an internal helper line.
#[test]
fn queue_retirement_reports_the_real_enqueue_line() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let mut pending = PendingViewRetirements::new();

    let direct = line!() + 1;
    engine.queue_retirement(view, RetirementCause::GenerationLost, &mut pending);
    assert_eq!(engine.retire.last_retirement_caller_line_for_test, Some(direct));

    let stale = line!() + 1;
    engine.queue_stale_views(&BTreeSet::from([view]), &mut pending);
    assert_eq!(engine.retire.last_retirement_caller_line_for_test, Some(stale));

    let outcome = ApplyOutcome {
        stale_views: BTreeSet::from([view]),
        ..ApplyOutcome::default()
    };
    let applied = line!() + 1;
    engine.queue_apply_outcome(&outcome, &mut pending);
    assert_eq!(engine.retire.last_retirement_caller_line_for_test, Some(applied));

    child.close();
}

/// The pin-wait subject check carries weight: a map_files fallback
/// handle-exhaustion wait carries the fallback text an excused pin
/// refusal also carries, so only the subject keeps it.
#[test]
fn pin_wait_with_map_files_fallback_text_is_never_excused() {
    let reason = "/usr/lib/provider.so: opening object within retained target root: \
                  Too many open files (os error 24) (map_files fallback: Too many open files); \
                  the pin waits for the next tick";
    let wait = Skipped {
        subject: crate::discovery::identity::PIN_WAIT_SUBJECT.into(),
        reason: reason.into(),
    };
    assert!(
        !skip_is_ending_refusal(&wait),
        "a pin wait is never excused"
    );
    let refusal = Skipped {
        subject: "/usr/lib/provider.so".into(),
        reason: "opening object within retained target root: No such file or directory \
                 (os error 2) (map_files fallback: gone)"
            .into(),
    };
    assert!(skip_is_ending_refusal(&refusal));
}

/// Loader-arm excuses follow the scan rule: on an ending group a loader
/// pin skip that names a capture-wide budget stop, or that is not a
/// per-process refusal, keeps its arming record.
#[test]
fn ending_loader_pin_skip_keeps_budget_stops_and_other_skips() {
    for reason in [
        format!("mapping identity unavailable: {WORK_CEILING_REASON}"),
        "target path cannot be normalized; object was not pinned".to_string(),
    ] {
        let (child, mut engine, _modules) = engine_with_one_accepted_provider();
        let view = engine.view_table.views[0].id();
        engine.set_final_exit_for_test(view);
        engine.loader.inject_loader_pin_skip_for_test = Some(Skipped {
            subject: "/lib/ld.so".into(),
            reason: reason.clone(),
        });
        let armed = engine.arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        );
        child.close();

        let _ = armed;
        assert!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == reason),
            "{reason}: {:?}",
            engine.publish.counters.object_skips
        );
    }
}

/// An ending group's failed arm whose error names a capture-wide budget
/// stop stays a disclosed arming gap, through both loader-arm excuses.
#[test]
fn ending_loader_arm_failure_naming_a_budget_stop_keeps_its_gap() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.set_final_exit_for_test(view);
    engine.loader.fail_next_loader_locate_for_test = true;
    engine.loader.fail_next_loader_locate_reason_for_test = Some(SCAN_DEADLINE_REASON);
    let armed = engine.arm_loader_or_partial(
        0,
        &mut ScriptedSession::default(),
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    armed.expect("a failed arm returns");
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader arming" && skip.reason == SCAN_DEADLINE_REASON
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );

    let result = engine.loader_arm_gap(view, WORK_CEILING_REASON);
    child.close();

    assert!(matches!(result, Ok(false)));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader arming" && skip.reason == WORK_CEILING_REASON
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// A capture-wide stop that fires during an ending group's scan can
/// hide behind an excused refusal's text, so that scan excuses nothing.
#[test]
fn ending_scan_that_set_a_capture_stop_excuses_nothing() {
    for stop in [true, false] {
        let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

        wait_sleep_child_settled(child.pid());
        let view = ProcessView::open(ProcessViewId(714), child.pid()).unwrap();
        let mut counters = DiscoveryCounters::default();
        let mut budget = CaptureWorkBudget::default();
        FORCE_ENDING_AT_SCAN_START.with(|force| force.set(true));
        let result = scan_and_pin_with(
            &view,
            &[],
            &HookRegistry::builtin(),
            &mut budget,
            &mut counters,
            false,
            &mut crate::timing::StageTimings::default(),
            &mut TeardownDeferralBudget::new(),
            None,
            |_, _, budget| {
                if stop {
                    budget.set_deadline(Some(1));
                    assert!(budget.check_deadline_now().is_some());
                }
                Ok::<_, String>(ScanOutcome::Scanned {
                    modules: Vec::new(),
                    skipped: vec![Skipped {
                        subject: "capture discovery".into(),
                        reason: crate::discovery::scan::MAPPING_CHANGED_REASON.into(),
                    }],
                    scan_ms: 0,
                })
            },
            None,
            crate::discovery::handle_table::Filing::Untracked,
        );
        FORCE_ENDING_AT_SCAN_START.with(|force| force.set(false));
        child.close();

        result.expect("the scan returns");
        let kept = counters
            .object_skips
            .iter()
            .any(|skip| skip.reason == crate::discovery::scan::MAPPING_CHANGED_REASON);
        assert_eq!(kept, stop, "stop {stop}: {:?}", counters.object_skips);
        assert_eq!(counters.ending_suppressed_skips, u64::from(!stop));
    }
}

/// Scripted kernel half of the run-member first-map stop: the pending
/// rows the test places, and everything the service cleared, withdrew
/// or deactivated.
#[derive(Default)]
struct ScriptedMemberStops {
    rows: BTreeMap<u32, p11scope_ebpf_common::MemberStop>,
    cleared: BTreeSet<p11scope_ebpf_common::MemberFileKey>,
    withdrawn: Vec<u32>,
    deactivated: bool,
    /// Tgids scripted as outside the run tree.
    non_members: BTreeSet<u32>,
    /// A scripted pending-table read failure.
    fail_pending: bool,
    /// A scripted watchdog loss.
    guard_lost: bool,
    /// Tgids whose membership read fails.
    membership_errors: BTreeSet<u32>,
    /// Ordered log of withdrawals (and of a test's own signal sends).
    events: std::rc::Rc<std::cell::RefCell<Vec<&'static str>>>,
    /// The kernel's counters (requested, table full, signal refused,
    /// identity unread).
    counters: [u64; 4],
    /// Ordered log of deactivate, quiesce, pending and counters calls.
    calls: Vec<&'static str>,
    /// A scripted unproven grace period (`nohz_full`, one CPU).
    no_grace: bool,
    /// Rows an in-flight hook invocation inserts only after the first
    /// table read that follows the deactivation.
    late_rows: BTreeMap<u32, p11scope_ebpf_common::MemberStop>,
    /// A scripted deactivation failure (the hook may still be active).
    fail_deactivate: bool,
}

impl MemberStopIo for ScriptedMemberStops {
    fn pending(&mut self) -> Result<Vec<(u32, p11scope_ebpf_common::MemberStop)>, String> {
        self.calls.push("pending");
        if self.fail_pending {
            return Err("scripted MS_STOPS read failure".into());
        }
        let rows = self
            .rows
            .iter()
            .map(|(tgid, stop)| (*tgid, *stop))
            .collect();
        if self.deactivated {
            self.rows.append(&mut self.late_rows);
        }
        Ok(rows)
    }
    fn clear(&mut self, file: p11scope_ebpf_common::MemberFileKey) -> Result<(), String> {
        self.cleared.insert(file);
        Ok(())
    }
    fn withdraw(&mut self, tgid: u32) -> Result<(), String> {
        self.rows.remove(&tgid);
        self.withdrawn.push(tgid);
        self.events.borrow_mut().push("withdraw");
        Ok(())
    }
    fn counters(&mut self) -> Result<[u64; 4], String> {
        self.calls.push("counters");
        Ok(self.counters)
    }
    fn deactivate(&mut self) -> Result<(), String> {
        self.calls.push("deactivate");
        self.deactivated = true;
        if self.fail_deactivate {
            return Err("scripted MS_CFG write failure".into());
        }
        Ok(())
    }
    fn quiesce(&mut self) -> bool {
        self.calls.push("quiesce");
        !self.no_grace
    }
    fn is_run_member(&mut self, pin: &crate::process::PidPin) -> Result<bool, String> {
        self.tgid_in_run_tree(pin.pid())
    }
    fn guard_lost(&mut self) -> bool {
        self.guard_lost
    }
    fn tgid_in_run_tree(&mut self, tgid: u32) -> Result<bool, String> {
        if self.membership_errors.contains(&tgid) {
            return Err(format!("scripted membership read failure for {tgid}"));
        }
        Ok(!self.non_members.contains(&tgid))
    }
}

/// The settled image of a just-spawned `sleep` child: waits (as
/// `wait_sleep_child_settled`) until the exec landed and the image has an
/// executable mapping, then returns the `exe` link. The `member_stop` tests
/// SIGSTOP the child right after, and SIGSTOP freezes it wherever it lands:
/// the exe link switches in `begin_new_exec()`, before `load_elf_binary()`
/// maps anything, so stopping on the link alone can freeze an unmapped
/// child whose maps read then finds no executable row.
fn wait_sleep_exec_row(pid: u32) -> std::path::PathBuf {
    wait_sleep_child_settled(pid);
    std::fs::read_link(format!("/proc/{pid}/exe")).unwrap()
}

/// Source slice of the item starting at `fn {name}(` up to the next item:
/// for needle tests pinning guard order inside one function body. The
/// `fn ` prefix is built at runtime so a needle's own source (which names
/// its targets) never matches the slice key.
fn needle_fn_body<'a>(source: &'a str, name: &str) -> &'a str {
    let key = format!("fn {name}(");
    let start = source
        .find(&*key)
        .unwrap_or_else(|| panic!("needle: no {key} in source"));
    let rest = &source[start..];
    let cut = ["\n#[test]", "\nfn "]
        .into_iter()
        .filter_map(|delim| rest[1..].find(delim).map(|pos| pos + 1))
        .min()
        .unwrap_or(rest.len());
    &rest[..cut]
}

/// Index of the first source line in `body` whose `//`-stripped, trimmed
/// text equals `stmt`: for needles that must match real statements, so a
/// comment or string literal mentioning the call cannot satisfy them.
fn needle_stmt_line(body: &str, stmt: &str) -> Option<usize> {
    body.lines()
        .position(|line| line.split_once("//").map_or(line, |(code, _)| code).trim() == stmt)
}

/// Code text of one source line: double-quoted strings (with `\"`
/// escapes) and `//` comments removed, so a needle or a statement
/// boundary can never match inside a literal or a comment. Single
/// quotes are left alone (lifetimes); no spawn statement in the
/// audited files ends a line inside a char literal.
fn custody_code_text(line: &str) -> String {
    custody_code_impl(line, true)
}

/// Comment-stripped text with string literals kept: for matching the
/// `"sleep"`/`"sh"` program names, which live inside literals.
fn custody_code_keep_strings(line: &str) -> String {
    custody_code_impl(line, false)
}

fn custody_code_impl(line: &str, strip_strings: bool) -> String {
    // Mini-lexer: the statement window spans lines and may hold
    // comments, char literals, and raw strings. Every skipped region
    // is consumed exactly (a `"` inside a comment or a char literal
    // must never toggle string mode, or later code is eaten and the
    // site silently skips as non-sleep — a false pass).
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut idx = 0;
    let mut in_string = false;
    let mut prev: char = '\n';
    while idx < chars.len() {
        let char = chars[idx];
        if in_string {
            if strip_strings {
                if char == '\\' {
                    idx += 1;
                } else if char == '"' {
                    in_string = false;
                }
            } else {
                out.push(char);
                if char == '\\' && idx + 1 < chars.len() {
                    idx += 1;
                    out.push(chars[idx]);
                } else if char == '"' {
                    in_string = false;
                }
            }
            idx += 1;
            prev = char;
            continue;
        }
        // Byte/C raw strings (`br"..."`, `cr#"..."#`): swallow the
        // prefix in strip mode so the `r` below still opens raw mode
        // (keep mode preserves it with the literal).
        if (char == 'b' || char == 'c')
            && !prev.is_alphanumeric()
            && prev != '_'
            && idx + 2 < chars.len()
            && chars[idx + 1] == 'r'
            && (chars[idx + 2] == '"' || chars[idx + 2] == '#')
        {
            if !strip_strings {
                out.push(char);
            }
            idx += 1;
            prev = ' ';
            continue;
        }
        // Raw strings `r"..."` / `r#"..."#`: `r` outside an
        // identifier, then hashes, then the quote.
        if char == 'r'
            && !prev.is_alphanumeric()
            && prev != '_'
            && idx + 1 < chars.len()
            && (chars[idx + 1] == '"' || chars[idx + 1] == '#')
        {
            let mut hashes = 0;
            while idx + 1 + hashes < chars.len() && chars[idx + 1 + hashes] == '#' {
                hashes += 1;
            }
            if idx + 1 + hashes < chars.len() && chars[idx + 1 + hashes] == '"' {
                let mut end = idx + 2 + hashes;
                let mut raw = String::new();
                while end < chars.len() {
                    if chars[end] == '"' && chars[end + 1..].iter().take(hashes).all(|c| *c == '#')
                    {
                        break;
                    }
                    raw.push(chars[end]);
                    end += 1;
                }
                if !strip_strings {
                    out.push('r');
                    for _ in 0..hashes {
                        out.push('#');
                    }
                    out.push('"');
                    out.push_str(&raw);
                    out.push('"');
                }
                idx = (end + 1 + hashes).min(chars.len());
                prev = '"';
                continue;
            }
        }
        // Line comments first (a `"` inside one is not a string);
        // skip to end of LINE, never end of input.
        if char == '/' && idx + 1 < chars.len() && chars[idx + 1] == '/' {
            while idx < chars.len() && chars[idx] != '\n' {
                idx += 1;
            }
            prev = '\n';
            continue;
        }
        // Block comments (nesting, like rustc).
        if char == '/' && idx + 1 < chars.len() && chars[idx + 1] == '*' {
            let mut depth = 1;
            idx += 2;
            while idx < chars.len() && depth > 0 {
                if chars[idx] == '\n' {
                    out.push('\n');
                } else if chars[idx] == '/' && idx + 1 < chars.len() && chars[idx + 1] == '*' {
                    depth += 1;
                    idx += 1;
                } else if chars[idx] == '*' && idx + 1 < chars.len() && chars[idx + 1] == '/' {
                    depth -= 1;
                    idx += 1;
                }
                idx += 1;
            }
            prev = ' ';
            continue;
        }
        // Char literals `'x'` / `'\n'` (lifetimes have no closing
        // quote, so they never match).
        if char == '\'' && custody_is_char_literal(&chars, idx) {
            idx += 1;
            if chars[idx] == '\\' {
                idx += 1;
            }
            idx += 2;
            prev = '\'';
            continue;
        }
        if char == '"' {
            in_string = true;
            if !strip_strings {
                out.push(char);
            }
            idx += 1;
            prev = char;
            continue;
        }
        out.push(char);
        idx += 1;
        prev = char;
    }
    out
}

/// `'` opens a char literal when a closing quote follows one plain
/// char or one backslash escape: `'x'`, `'\n'`, `'\\'`. Lifetimes
/// (`'a`, `'static`) never match (no closing quote there).
fn custody_is_char_literal(chars: &[char], idx: usize) -> bool {
    if chars.get(idx) != Some(&'\'') {
        return false;
    }
    match chars.get(idx + 1) {
        Some('\\') => chars.get(idx + 2).is_some() && chars.get(idx + 3) == Some(&'\''),
        Some(_) => chars.get(idx + 2) == Some(&'\''),
        None => false,
    }
}

#[test]
fn custody_lexer_skips_comments_literals_and_raw_strings() {
    // `//` eats to end of LINE, never end of input.
    assert_eq!(custody_code_text("a(); // \"sleep\"\nb();"), "a(); \nb();");
    // A `"` inside a comment never opens a string.
    assert_eq!(custody_code_text("// \"\n.spawn("), "\n.spawn(");
    // Char literals vanish; lifetimes pass through.
    assert_eq!(custody_code_text("x('a', 'b');"), "x(, );");
    assert_eq!(
        custody_code_text("fn f<'a>(x: &'a u8)"),
        "fn f<'a>(x: &'a u8)"
    );
    // Raw strings (inner quotes included) vanish whole.
    assert_eq!(custody_code_text("x(r#\"a\"b\"#);"), "x();");
    assert_eq!(custody_code_text("x(br\"a\");"), "x();");
    assert_eq!(custody_code_text("x(cr#\"a\"b\"#);"), "x();");
    assert!(custody_code_keep_strings("x(br\"a\");").contains("br\"a\""));
    // Block comments nest and span lines (newlines preserved).
    assert_eq!(
        custody_code_text("a(); /* x /* y */ z */\nb();"),
        "a(); \nb();"
    );
    // Keep-strings mode preserves the program-name literals.
    assert!(custody_code_keep_strings("Command::new(\"sleep\")").contains("\"sleep\""));
    assert!(custody_code_keep_strings("Command::new(\"sh\")").contains("\"sh\""));
}
