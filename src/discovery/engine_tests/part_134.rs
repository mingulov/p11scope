/// Needle: the teardown cancel guard pins all three joints. Limits (see
/// the fix3 report): with cancel pre-latched, EITHER the pre-set skip OR
/// an in-loop break observes it, so no behavioral test through the scan
/// entrypoint can kill exactly one branch — deterministic mid-wait
/// coverage needs a wait-start hook outside this TEST-ONLY lane. These
/// needles pin (a) the test latches before the scan, (b) production keeps
/// the pre-set skip, (c) production keeps both in-loop breaks. Deleting
/// any of them fails here.
#[test]
fn teardown_cancel_guard_needles() {
    // (a) Test side: the stop is latched before the scan starts.
    let tests = crate::test_support::split_sources::read("src/discovery/engine_tests.rs");
    let body = needle_fn_body(tests, "teardown_pre_latched_stop_skips_wait_and_stays_loud");
    let latch = needle_stmt_line(body, "let cancel = AtomicBool::new(true);")
        .expect("teardown test latches cancel");
    let scan = body
        .lines()
        .position(|line| line.contains("scan_and_pin_with("))
        .expect("teardown test scans");
    assert!(latch < scan, "the stop must latch before the scan");
    // (b)+(c) Production side: the pre-set skip and both loop breaks.
    // Anchored on the cancel condition itself: the budget-zero branch
    // above returns the same proof text, so matching the return alone
    // would pin the wrong early return. Item-pinned: the split moved
    // the next fn to another child, so a positional cut no longer
    // isolates this body.
    let wait = crate::test_support::split_sources::item_body(
        "src/discovery/engine.rs",
        "fn teardown_wait_and_reprove",
    );
    let skip_if = wait
        .find("if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))")
        .expect("pre-set skip condition");
    let start = wait
        .find("let start = crate::clock::now();")
        .expect("wait start");
    assert!(skip_if < start, "the pre-set skip must precede the wait");
    let skip_ret = skip_if
        + wait[skip_if..]
            .find("return process::whole_group_proven_exited(view, budget.effective_deadline_ns());")
            .expect("pre-set skip return");
    assert!(
        skip_ret < start,
        "the pre-set skip must return before the wait"
    );
    assert_eq!(
        wait.matches("|| cancelled()").count(),
        2,
        "both in-loop cancelled() breaks stay"
    );
}
/// Stops `pid` with SIGSTOP and waits until every task reports `T`.
fn stop_member_for_test(pid: u32) {
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGSTOP) }, 0);
    for _ in 0..500 {
        let states = crate::discovery::pause::read_task_states(pid).unwrap();
        if states.values().all(|state| *state == b'T') {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    panic!("member {pid} never stopped");
}
/// Whether `pid` runs again (no task in `T`) within a bounded wait.
fn member_resumed_for_test(pid: u32) -> bool {
    for _ in 0..500 {
        let states = crate::discovery::pause::read_task_states(pid).unwrap();
        if states.values().all(|state| *state != b'T') {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    false
}
/// The kernel identity (maps `dev` as `MKDEV`, inode) of the first
/// executable row naming `path` in `pid`'s maps.
fn member_exec_key_for_test(
    pid: u32,
    path: &std::path::Path,
) -> p11scope_ebpf_common::MemberFileKey {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let wanted = path.to_string_lossy();
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 6 && fields[1].contains('x') && fields[5] == wanted {
            let (major, minor) = fields[3].split_once(':').unwrap();
            let major = u64::from_str_radix(major, 16).unwrap();
            let minor = u64::from_str_radix(minor, 16).unwrap();
            return p11scope_ebpf_common::MemberFileKey {
                dev: (major << 20) | minor,
                ino: fields[4].parse().unwrap(),
            };
        }
    }
    panic!("{wanted} has no executable row in {pid}'s maps");
}
/// The exact range of the first executable row naming `path` in `pid`'s
/// maps: the mapping a kernel row names.
fn member_exec_range_for_test(pid: u32, path: &std::path::Path) -> (u64, u64) {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let wanted = path.to_string_lossy();
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 6 && fields[1].contains('x') && fields[5] == wanted {
            let (start, end) = fields[0].split_once('-').unwrap();
            return (
                u64::from_str_radix(start, 16).unwrap(),
                u64::from_str_radix(end, 16).unwrap(),
            );
        }
    }
    panic!("{wanted} has no executable row in {pid}'s maps");
}
/// A kernel row for `key`, stopped by `pid`'s mapping of `path`.
fn member_stop_row(
    pid: u32,
    path: &std::path::Path,
    key: p11scope_ebpf_common::MemberFileKey,
) -> p11scope_ebpf_common::MemberStop {
    let (vm_start, vm_end) = member_exec_range_for_test(pid, path);
    p11scope_ebpf_common::MemberStop {
        file: key,
        hook_ts_ns: 1,
        vm_start,
        vm_end,
    }
}
/// Budgets widened so a loaded host never ends an intake early: a
/// hold's assertions must not depend on the machine's speed.
fn member_stop_engine() -> Engine {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.member_stops.pass_budget = Some(std::time::Duration::from_secs(30));
    engine.member_stops.member_budget = Some(std::time::Duration::from_secs(30));
    engine
}
/// A scripted session whose attaches stamp their slots, as the real
/// session's per-slot completion does: a hold counts its provider attached
/// only from such stamps.
fn attaching_session() -> ScriptedSession {
    let mut session = ScriptedSession::default();
    session.stamp_attached_slots = Some(5);
    session
}
/// A member stopped at a file that is no PKCS#11 provider resumes in the
/// same pass, and every executable file it maps (the stopping file and
/// its neighbors) is cleared, so no later mapper stops on them.
#[test]
fn member_stop_clears_non_provider_files_and_resumes_at_once() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    // Settle the exec before stopping: SIGSTOP freezes the child wherever
    // it lands, and the exe link alone is not readiness.
    let exe = wait_sleep_exec_row(pid);
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &exe);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &exe, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(io.cleared.contains(&key), "the stopping file is cleared");
    assert!(
        io.cleared.len() >= 2,
        "neighbor executable files clear too: {:?}",
        io.cleared
    );
    assert_eq!(
        io.withdrawn,
        vec![pid],
        "the row is withdrawn before the resume"
    );
    assert!(!engine.member_stops_held(), "no hold for a non-provider");
    assert!(member_resumed_for_test(pid), "the member runs again");
    assert_eq!(engine.learned_staged_files_for_test(), 0);
    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "no gap row for a non-provider"
    );
}
/// Module-only never services member stops: the stop hooks never start,
/// so no stop-table row is read and no member is stopped or scanned.
#[test]
fn module_only_member_stops_never_service() {
    let mut engine = member_stop_engine();
    engine.inputs.module_only = vec![PathBuf::from("/opt/p.so")];
    let mut io = ScriptedMemberStops::default();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        io.calls.is_empty(),
        "no stop-table read ran: {:?}",
        io.calls
    );
    assert_eq!(engine.member_stops.stats.stopped, 0);
}
/// On overlayfs the hook keys the backing file (its own superblock
/// device) while `maps` prints the overlay device: the stopping file is
/// cleared under the kernel's key, so its next mapper does not stop on it.
/// (The maps device is declared an overlay mount.)
#[test]
fn member_stop_clears_the_kernel_key_when_maps_show_another_device() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    // Settle the exec before stopping: SIGSTOP freezes the child wherever
    // it lands, and the exe link alone is not readiness.
    let exe = wait_sleep_exec_row(pid);
    stop_member_for_test(pid);
    let maps_key = member_exec_key_for_test(pid, &exe);
    let kernel = p11scope_ebpf_common::MemberFileKey {
        dev: maps_key.dev ^ 0x7f,
        ino: maps_key.ino,
    };
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &exe, kernel));
    let mut engine = member_stop_engine();
    engine.member_stops.overlay_devs = Some(BTreeSet::from([maps_key.dev]));
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        io.cleared.contains(&kernel),
        "the kernel key of the stopping file is cleared: {:?}",
        io.cleared
    );
    assert!(io.cleared.contains(&maps_key), "its maps key clears too");
    assert!(member_resumed_for_test(pid), "the member runs again");
}
/// Twin: the overlay's backing inode number differs from the one `maps`
/// prints as well. The kernel row's range still names the stopping
/// mapping, but neither open reaches the kernel row's inode here (by
/// path: the inode maps printed; through `map_files`: the same, on a
/// filesystem that is not really an overlay), so the stopping file is
/// unproven: its kernel key stays uncleared and the named row is filed.
#[test]
fn member_stop_leaves_an_overlay_inode_mismatch_unproven() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    // Settle the exec before stopping: SIGSTOP freezes the child wherever
    // it lands, and the exe link alone is not readiness.
    let exe = wait_sleep_exec_row(pid);
    stop_member_for_test(pid);
    let maps_key = member_exec_key_for_test(pid, &exe);
    let kernel = p11scope_ebpf_common::MemberFileKey {
        dev: maps_key.dev ^ 0x7f,
        ino: maps_key.ino ^ 0x5a5a,
    };
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &exe, kernel));
    let mut engine = member_stop_engine();
    engine.member_stops.overlay_devs = Some(BTreeSet::from([maps_key.dev]));
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        !io.cleared.contains(&kernel),
        "an unproven stopping file stays uncleared: {:?}",
        io.cleared
    );
    assert_eq!(engine.member_stop_stats_for_test().unproven_resumes, 1);
    assert!(files_the_first_use_row(&engine));
    assert!(member_resumed_for_test(pid), "the member runs again");
}
/// A row whose tgid now names a process outside the run tree (the
/// stopped member exited and its number was reused) is withdrawn without
/// reading, clearing or signalling that process.
#[test]
fn member_stop_leaves_a_process_outside_the_run_tree_untouched() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    // Settle the exec before stopping: SIGSTOP freezes the child wherever
    // it lands, and the exe link alone is not readiness.
    let exe = wait_sleep_exec_row(pid);
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &exe);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &exe, key));
    io.non_members.insert(pid);
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(io.cleared.is_empty(), "nothing of it is read or cleared");
    assert_eq!(io.withdrawn, vec![pid], "its row is withdrawn");
    assert_eq!(engine.member_stop_stats_for_test().not_members, 1);
    std::thread::sleep(std::time::Duration::from_millis(50));
    let states = crate::discovery::pause::read_task_states(pid).unwrap();
    assert!(
        states.values().all(|state| *state == b'T'),
        "the process is never signalled"
    );
}
/// A held member's bound is enforced even while the pending table cannot
/// be read: the failed read never skips the hold resolution.
#[test]
fn member_stop_bound_resumes_a_held_member_while_the_table_is_unreadable() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.owned_run.pause_owned_batch = true;
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        engine.member_stops_held(),
        "held: {:?}",
        engine.member_stop_stats_for_test()
    );
    io.fail_pending = true;
    engine.service_member_stops(
        &mut io,
        &mut session,
        Some(10 + super::member_stop::MEMBER_STOP_HOLD_NS),
    );
    assert!(!engine.member_stops_held(), "the bound still ends the hold");
    assert!(member_resumed_for_test(pid), "the member runs again");
}
/// A pin without signal authority (no pidfd) never withdraws the row
/// it cannot resume: a fresh pin of the same process resumes it, and a
/// pin whose process cannot be re-proven keeps the row for a later pass.
#[test]
fn member_stop_resume_keeps_the_row_without_signal_authority() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    // Settle the exec before stopping: SIGSTOP freezes the child wherever
    // it lands, and the exe link alone is not readiness.
    wait_sleep_child_settled(pid);
    stop_member_for_test(pid);
    let start = crate::process::process_start_time(pid).unwrap();
    let mut io = ScriptedMemberStops::default();
    let row = p11scope_ebpf_common::MemberStop {
        file: p11scope_ebpf_common::MemberFileKey { dev: 1, ino: 1 },
        hook_ts_ns: 1,
        vm_start: 0x1000,
        vm_end: 0x2000,
    };
    io.rows.insert(pid, row);
    // Wrong start time: the fallback pin cannot be re-proven.
    let stale = crate::process::PidPin::test_pidfd_fallback(pid, Some(start + 1));
    assert!(!Engine::resume_member_for_test(&mut io, &stale));
    assert!(io.rows.contains_key(&pid), "the row stays");
    assert!(io.withdrawn.is_empty());
    std::thread::sleep(std::time::Duration::from_millis(30));
    let states = crate::discovery::pause::read_task_states(pid).unwrap();
    assert!(states.values().all(|state| *state == b'T'));
    // The same process re-pinned with a pidfd resumes.
    let fallback = crate::process::PidPin::test_pidfd_fallback(pid, Some(start));
    assert!(Engine::resume_member_for_test(&mut io, &fallback));
    assert_eq!(io.withdrawn, vec![pid]);
    assert!(member_resumed_for_test(pid));
}
/// A stopped `sleep` with its pending row stamped after its birth on the
/// hook's clock: the process its row names. Settled before the stop: the
/// no-grace release paths read each member's maps before its resume, and
/// SIGSTOP freezes the child wherever it lands.
fn stopped_member_with_row(io: &mut ScriptedMemberStops) -> (ParkedSleep, u32, u64) {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    stop_member_for_test(pid);
    let stop_ns = crate::attach::monotonic_ns().unwrap();
    io.rows.insert(
        pid,
        p11scope_ebpf_common::MemberStop {
            file: p11scope_ebpf_common::MemberFileKey { dev: 1, ino: 1 },
            hook_ts_ns: stop_ns,
            vm_start: 0x1000,
            vm_end: 0x2000,
        },
    );
    (child, pid, stop_ns)
}
/// Whether `pid` is still stopped after a short wait (nobody resumed it).
fn member_still_stopped_for_test(pid: u32) -> bool {
    std::thread::sleep(std::time::Duration::from_millis(40));
    crate::discovery::pause::read_task_states(pid)
        .unwrap()
        .values()
        .all(|state| *state == b'T')
}
fn files_the_first_use_row(engine: &Engine) -> bool {
    engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .any(|skip| {
            skip.name == "learned provider file"
                && skip.reason
                    == "a provider file was learned after its first use; \
                         its earlier calls were not observed"
        })
}

/// A stopped member that cannot be pinned (descriptor or `/proc`
/// pressure that never clears) is retried only inside the bound: at the
/// bound it resumes anyway, and the first-use gap is named.
#[test]
fn member_stop_unpinnable_member_resumes_at_the_bound() {
    let mut io = ScriptedMemberStops::default();
    let (_child, pid, stop_ns) = stopped_member_with_row(&mut io);
    let mut engine = member_stop_engine();
    engine.member_stops.pin_fail.insert(pid);
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(stop_ns + 1_000_000));
    assert!(io.rows.contains_key(&pid), "inside the bound the row stays");
    assert!(member_still_stopped_for_test(pid));
    engine.service_member_stops(
        &mut io,
        &mut session,
        Some(stop_ns + super::member_stop::MEMBER_STOP_HOLD_NS),
    );
    assert!(
        member_resumed_for_test(pid),
        "the bound resumes it unpinned"
    );
    assert!(!io.rows.contains_key(&pid), "its row is withdrawn");
    assert_eq!(engine.member_stop_stats_for_test().forced_resumes, 1);
    assert!(files_the_first_use_row(&engine), "the gap is named");
}

/// The same bound for a member whose run-tree membership cannot be read:
/// doubt resumes it at the bound, with the named gap.
#[test]
fn member_stop_unverified_member_resumes_at_the_bound() {
    let mut io = ScriptedMemberStops::default();
    let (_child, pid, stop_ns) = stopped_member_with_row(&mut io);
    io.membership_errors.insert(pid);
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(stop_ns + 1_000_000));
    assert!(io.rows.contains_key(&pid), "inside the bound the row stays");
    assert!(member_still_stopped_for_test(pid));
    engine.service_member_stops(
        &mut io,
        &mut session,
        Some(stop_ns + super::member_stop::MEMBER_STOP_HOLD_NS),
    );
    assert!(member_resumed_for_test(pid), "the bound resumes it");
    assert!(!io.rows.contains_key(&pid));
    assert_eq!(engine.member_stop_stats_for_test().forced_resumes, 1);
    assert!(files_the_first_use_row(&engine));
}

/// Twin: at the bound, a tgid whose process was born after the row's
/// stop is another process (the member exited and its number was
/// reused): its row is withdrawn and it is never signalled.
#[test]
fn member_stop_bound_never_signals_a_process_born_after_the_stop() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    // Settle the exec before stopping: SIGSTOP freezes the child wherever
    // it lands, and the exe link alone is not readiness.
    wait_sleep_child_settled(pid);
    stop_member_for_test(pid);
    let mut io = ScriptedMemberStops::default();
    // Stamped at boot: long before this process existed.
    io.rows.insert(
        pid,
        p11scope_ebpf_common::MemberStop {
            file: p11scope_ebpf_common::MemberFileKey { dev: 1, ino: 1 },
            hook_ts_ns: 1,
            vm_start: 0x1000,
            vm_end: 0x2000,
        },
    );
    let mut engine = member_stop_engine();
    engine.member_stops.pin_fail.insert(pid);
    let mut session = ScriptedSession::default();
    engine.service_member_stops(
        &mut io,
        &mut session,
        Some(1 + super::member_stop::MEMBER_STOP_HOLD_NS),
    );
    assert!(!io.rows.contains_key(&pid), "the stale row is withdrawn");
    assert!(member_still_stopped_for_test(pid), "it is never signalled");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.forced_resumes, 0);
    assert_eq!(stats.not_members, 1);
}

/// The resume signal goes first; the row is withdrawn only after it was
/// sent.
#[test]
fn member_stop_resume_signals_before_it_withdraws_the_row() {
    let mut io = ScriptedMemberStops::default();
    let (_child, pid, _) = stopped_member_with_row(&mut io);
    let pin = crate::process::PidPin::open(pid).unwrap();
    let events = io.events.clone();
    let mut send = |pin: &crate::process::PidPin| {
        events.borrow_mut().push("signal");
        pin.send_signal(libc::SIGCONT)
    };
    assert!(Engine::resume_member_with_for_test(
        &mut io, &pin, &mut send
    ));
    assert_eq!(*io.events.borrow(), vec!["signal", "withdraw"]);
    assert!(member_resumed_for_test(pid));
}

/// Twin: a resume signal that fails for a live member keeps its row (a
/// later pass, the bound, the release and the watchdog still resume it).
#[test]
fn member_stop_failed_resume_signal_keeps_the_row() {
    let mut io = ScriptedMemberStops::default();
    let (_child, pid, _) = stopped_member_with_row(&mut io);
    let pin = crate::process::PidPin::open(pid).unwrap();
    let mut refuse = |_: &crate::process::PidPin| Err("scripted EPERM".to_string());
    assert!(!Engine::resume_member_with_for_test(
        &mut io,
        &pin,
        &mut refuse
    ));
    assert!(io.rows.contains_key(&pid), "the row stays");
    assert!(io.withdrawn.is_empty());
    assert!(member_still_stopped_for_test(pid));
}

/// A stopped member moved out of the run cgroup (its process provably
/// the one its row stopped) resumes; it is not left stopped.
#[test]
fn member_stop_resumes_a_stopped_member_moved_out_of_the_run_tree() {
    let mut io = ScriptedMemberStops::default();
    let (_child, pid, stop_ns) = stopped_member_with_row(&mut io);
    io.non_members.insert(pid);
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(stop_ns + 1_000_000));
    assert!(member_resumed_for_test(pid), "the moved member runs again");
    assert!(!io.rows.contains_key(&pid));
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.moved_out_resumes, 1);
    assert_eq!(stats.not_members, 0);
    assert!(
        files_the_first_use_row(&engine),
        "its stopping file was never proven: the gap is named"
    );
}

/// A stopped member whose maps cannot be read resumes (never wedged),
/// and since nothing about its stopping file is proven, the named
/// first-use gap is filed.
#[test]
fn member_stop_unreadable_maps_resume_files_the_first_use_row() {
    let mut io = ScriptedMemberStops::default();
    let (_child, pid, stop_ns) = stopped_member_with_row(&mut io);
    let mut engine = member_stop_engine();
    engine.member_stops.maps_fail.insert(pid);
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(stop_ns + 1_000_000));
    assert!(member_resumed_for_test(pid), "the member runs again");
    assert!(!io.rows.contains_key(&pid));
    assert_eq!(engine.member_stop_stats_for_test().unreadable, 1);
    assert!(files_the_first_use_row(&engine), "the gap is named");
}

/// A stopped member whose stopping file is not proven (here: its row
/// names a range the member no longer maps) resumes with the named
/// first-use gap; a proven non-provider files nothing (the twin
/// `member_stop_clears_non_provider_files_and_resumes_at_once`).
#[test]
fn member_stop_unproven_stopping_file_resume_files_the_first_use_row() {
    let mut io = ScriptedMemberStops::default();
    let (_child, pid, stop_ns) = stopped_member_with_row(&mut io);
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(stop_ns + 1_000_000));
    assert!(member_resumed_for_test(pid), "the member runs again");
    assert!(!io.rows.contains_key(&pid));
    assert_eq!(engine.member_stop_stats_for_test().unproven_resumes, 1);
    assert!(files_the_first_use_row(&engine), "the gap is named");
}

/// The watchdog gone, a pending member that cannot be pinned is not
/// left stopped without a bound: the loss resumes it at once (the
/// start-time guarded forced resume) with the named gap, and a pinnable
/// pending member resumes unattached with the same row, counted.
#[test]
fn member_stop_watchdog_loss_resumes_unpinnable_and_pending_members() {
    let mut io = ScriptedMemberStops::default();
    let (_unpinnable, unpinnable_pid, stop_ns) = stopped_member_with_row(&mut io);
    let (_pending, pending_pid, _) = stopped_member_with_row(&mut io);
    let mut engine = member_stop_engine();
    engine.member_stops.pin_fail.insert(unpinnable_pid);
    io.guard_lost = true;
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(stop_ns + 1_000_000));
    assert!(io.deactivated, "no new stops");
    assert!(
        member_resumed_for_test(unpinnable_pid),
        "the unpinnable member runs again"
    );
    assert!(
        member_resumed_for_test(pending_pid),
        "the pending member runs again"
    );
    assert!(io.rows.is_empty(), "every row is withdrawn");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.forced_resumes, 1, "{stats:?}");
    assert_eq!(stats.lost_guard_resumes, 1, "{stats:?}");
    assert!(files_the_first_use_row(&engine), "the gap is named");
}

/// An `original_exited` read error is not a departure: the held member
/// is not abandoned. Its row stays, and the next pass re-pins and resumes
/// it.
#[test]
fn member_stop_unreadable_exit_state_never_abandons_a_held_member() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    // Settle the exec before stopping: SIGSTOP freezes the child wherever
    // it lands, and the exe link alone is not readiness.
    wait_sleep_child_settled(pid);
    stop_member_for_test(pid);
    let mut io = ScriptedMemberStops::default();
    let row = p11scope_ebpf_common::MemberStop {
        file: p11scope_ebpf_common::MemberFileKey { dev: 1, ino: 1 },
        hook_ts_ns: 1,
        vm_start: 0x1000,
        vm_end: 0x2000,
    };
    io.rows.insert(pid, row);
    let mut engine = member_stop_engine();
    // No pidfd and no start time: `original_exited` cannot answer.
    let blind = crate::process::PidPin::test_pidfd_fallback(pid, None);
    assert!(blind.original_exited().is_err());
    engine.hold_member_for_test(pid, blind, 1);
    let mut session = ScriptedSession::default();
    io.fail_pending = true;
    engine.service_member_stops(
        &mut io,
        &mut session,
        Some(1 + super::member_stop::MEMBER_STOP_HOLD_NS),
    );
    assert!(io.rows.contains_key(&pid), "the row is not withdrawn");
    assert_eq!(engine.member_stop_stats_for_test().departed, 0);
    io.fail_pending = false;
    engine.service_member_stops(
        &mut io,
        &mut session,
        Some(2 + super::member_stop::MEMBER_STOP_HOLD_NS),
    );
    assert!(member_resumed_for_test(pid), "the next pass resumes it");
}

/// The hold bound counts from the kernel's stop, not from the pass that
/// first reads the row: a row read a whole bound after its stop resumes
/// its provider mapper in that pass, with the first-use row.
#[test]
fn member_stop_hold_counts_from_the_kernel_stop() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    let mut row = member_stop_row(pid, &library, key);
    row.hook_ts_ns = 5;
    io.rows.insert(pid, row);
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.owned_run.pause_owned_batch = true;
    engine.service_member_stops(
        &mut io,
        &mut session,
        Some(5 + super::member_stop::MEMBER_STOP_HOLD_NS),
    );
    assert!(!engine.member_stops_held(), "no hold past the bound");
    assert!(member_resumed_for_test(pid), "the member runs again");
    assert_eq!(engine.member_stop_stats_for_test().timed_out, 1);
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public
            .iter()
            .any(|skip| skip.name == "learned provider file"
                && skip.reason == render::LEARNED_FIRST_RUN_REASON),
        "{public:?}"
    );
}

/// One pass takes a bounded number of rows, oldest stop first; the rest
/// stay stopped with their rows for the next pass.
#[test]
fn member_stop_intake_is_bounded_per_pass() {
    let mut children = Vec::new();
    let mut io = ScriptedMemberStops::default();
    for stamp in [3u64, 1, 2] {
        let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
        let pid = child.pid();
        // Settle the exec before stopping: SIGSTOP freezes the child wherever
        // it lands, and the exe link alone is not readiness.
        let exe = wait_sleep_exec_row(pid);
        stop_member_for_test(pid);
        let key = member_exec_key_for_test(pid, &exe);
        let mut row = member_stop_row(pid, &exe, key);
        row.hook_ts_ns = stamp;
        io.rows.insert(pid, row);
        children.push((stamp, child));
    }
    let mut engine = member_stop_engine();
    engine.member_stops.intake_cap = Some(2);
    // The count cap alone: the wall-time pass budget can end a loaded
    // host's pass after one proof.
    engine.member_stops.pass_budget = Some(std::time::Duration::from_secs(30));
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    let newest = children
        .iter()
        .find(|(stamp, _)| *stamp == 3)
        .map(|(_, child)| child.pid())
        .unwrap();
    assert_eq!(io.rows.keys().copied().collect::<Vec<_>>(), vec![newest]);
    assert_eq!(io.withdrawn.len(), 2);
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(io.rows.is_empty(), "the next pass takes the rest");
    // The vec drop reaps every guard; the loop only asserts resumption.
    for (_, child) in &children {
        assert!(member_resumed_for_test(child.pid()));
    }
}

/// A stopped member whose provider is refused (here the learned-file cap)
/// resumes at once without probes: counted as a refused resume, never as
/// an attached one, with the first-use row beside the cap row.
#[test]
fn member_stop_refused_provider_is_no_attached_resume() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    for index in 0..crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP as u64 {
        engine
            .learn.pending_learned
            .push(crate::fanotify::LearnedCandidate {
                file: std::fs::File::open("/dev/null").unwrap(),
                dev: u64::MAX,
                ino: index,
                display_path: format!("/filler-{index}"),
                loader_exe: None,
                loader_unknown_reason: None,
                run_learned: true,
                proving_retained: false,
                loader_pid: None,
            });
    }
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        !engine.member_stops_held(),
        "no hold for a refused provider"
    );
    assert!(member_resumed_for_test(pid), "the member runs again");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.attached_resumes, 0, "{stats:?}");
    assert_eq!(stats.refused_resumes, 1, "{stats:?}");
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    for reason in [render::LEARNED_CAP_REASON, render::LEARNED_FIRST_RUN_REASON] {
        assert!(
            public
                .iter()
                .any(|skip| skip.name == "learned provider file" && skip.reason == reason),
            "{reason}: {public:?}"
        );
    }
}

/// Sets `path`'s mtime to a deterministic value (the ctime follows): a
/// metadata-only churn step whose bytes never change.
fn touch_for_test(path: &std::path::Path, secs: u64) {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs))
        .unwrap();
}

/// A stop-staged provider whose key a later observation rejects (the file
/// changed between the learned pin and the next absorb: same bytes, new
/// ctime) can never attach: the hold ends refused in the next pass, before
/// its bound, with the first-use row filed. Without the refusal the hold
/// burns to the bound waiting for an impossible attach (the churn shape).
#[test]
fn member_stop_rejected_staging_key_refuses_the_hold() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    // Generation 1.
    touch_for_test(&library, 1_000_000);
    let pin1 = scopekit_identity::file::change::pin_of(&std::fs::File::open(&library).unwrap()).unwrap();
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    // The drain stages generation 1 through the real path.
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "generation 1 stages"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key));
    // Generation 2: metadata only (bytes identical, ctime stepped).
    touch_for_test(&library, 2_000_000);
    let pin2 = scopekit_identity::file::change::pin_of(&std::fs::File::open(&library).unwrap()).unwrap();
    assert_ne!(pin1, pin2, "the churn step moves the pin");
    // A second observation (the scan's, live) absorbs and conflicts: the
    // drain would skip the settled identity, so the twin drives the real
    // staging path directly for the new generation.
    let file = std::fs::File::open(&library).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
        file,
        dev,
        ino,
        display_path: library.to_string_lossy().into_owned(),
        loader_exe: None,
        loader_unknown_reason: None,
        loader_pid: None,
        run_learned: false,
        proving_retained: false,
    });
    // Sanity (passes with and without the fix): the key is rejected and
    // its pin scrubbed, so no slot can ever build for it.
    let staged_key = staged_key.expect("round 1 records its key");
    assert!(
        engine.publish.pinned.rejects(staged_key),
        "the conflicting absorb rejects the key"
    );
    assert!(
        !engine.publish.pinned.sweep_match_keys().contains_key(&staged_key),
        "a rejected key routes no pin"
    );
    // Resolve BEFORE the bound (10 ms after an intake at ~0).
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(
        !engine.member_stops_held(),
        "a rejected staging key refuses the hold"
    );
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.refused_resumes, 1, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(member_resumed_for_test(pid), "the member runs again");
    assert!(
        files_the_first_use_row(&engine),
        "the refused hold files the first-use row"
    );
}
