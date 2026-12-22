
/// Scans `member` got over `runs` watch runs 10 ms apart (synthetic
/// clock): the first 300 ms of a worker that loads its provider late.
fn watch_scans_over(engine: &mut Engine, member: u32, runs: u64) -> u32 {
    for run in 0..runs {
        engine.owned_tree_watch(Some(1_000 + run * OWNED_WATCH_SCAN_MIN_NS));
    }
    engine
        .owned_watch.owned_watch_unproven
        .get(&member)
        .map(|entry| entry.scans)
        .unwrap_or(0)
}

/// A cheap unproductive member (a small worker that has not loaded its
/// provider yet) keeps the 10 ms watch cadence for its first 300 ms, so
/// a provider it loads 100-200 ms after birth is proven within about
/// one watch interval. Its scan cost is measured, and sits under the
/// cheap bound.
#[test]
fn owned_tree_watch_keeps_cheap_members_at_the_watch_cadence() {
    let sleeper = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let member = sleeper.pid();

    let (_dir, mut engine) = watch_engine_with_member(member);
    let scans = watch_scans_over(&mut engine, member, 30);
    assert!(
        scans >= 25,
        "a cheap member rescans every watch run, got {scans} of 30"
    );
    // Its own scan cost, for the bound.
    let before = engine.budget.attempted_io_bytes();
    if let Some(entry) = engine.owned_watch.owned_watch_unproven.get_mut(&member) {
        entry.next_eligible_ns = 0;
    }
    engine.scan_owned_watch_member(member, 2_000_000_000);
    let cost = engine.budget.attempted_io_bytes().saturating_sub(before);
    eprintln!("owned watch scan of a sleep member: {cost} attempted I/O bytes");
    assert!(cost > 0 && cost < OWNED_WATCH_CHEAP_SCAN_BYTES, "{cost}");
    sleeper.close();
}

/// Twin: the same member counted expensive backs off to a handful of
/// scans in the same 300 ms (the pre-fix behavior for every member,
/// which proved a 200 ms-late load only after a 250 ms delay).
#[test]
fn owned_tree_watch_backs_off_expensive_members_over_the_same_window() {
    let sleeper = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let member = sleeper.pid();

    let (_dir, mut engine) = watch_engine_with_member(member);
    engine.owned_watch.owned_watch_cheap_scan_bytes = 0;
    let scans = watch_scans_over(&mut engine, member, 30);
    assert!(
        (4..=7).contains(&scans),
        "an expensive member backs off, got {scans} of 30"
    );
    sleeper.close();
}

/// An exec restarts a backed-off member's streak: the new image is
/// noticed by one stat while the old image's backoff still runs, and
/// scans at once instead of after it.
#[test]
fn owned_tree_watch_exec_restarts_the_backoff_streak() {
    use std::io::Read as _;
    use std::io::Write as _;
    use std::os::unix::io::AsRawFd as _;
    let mut member = std::process::Command::new("sh")
        .args(["-c", "printf READY; read line; exec sleep 600"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .die_with_parent()
        .spawn()
        .expect("spawn member");
    let pid = member.id();
    // The shell prints READY past its own startup, before blocking in
    // `read`: observing it proves the backoff scans below see the
    // settled shell, not a mid-startup shape.
    let mut stdout = member.stdout.take().expect("member stdout piped");
    // SAFETY: the freshly spawned member's stdout pipe is ours.
    let fd = stdout.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(flags >= 0, "member stdout fcntl get failed");
    assert!(
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0,
        "member stdout nonblocking failed"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut ready = [0u8; 5];
    let mut got = 0;
    while got < ready.len() {
        match stdout.read(&mut ready[got..]) {
            Ok(0) => panic!("the member exited before printing READY"),
            Ok(n) => got += n,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    member.try_wait().unwrap().is_none(),
                    "the member exited before printing READY"
                );
                assert!(
                    std::time::Instant::now() < deadline,
                    "the member never printed READY"
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(error) => panic!("member stdout read failed: {error}"),
        }
    }
    assert_eq!(&ready, b"READY", "the member printed READY past startup");
    // Custody from here on: a later panic must not strand the member.
    let mut member = ParkedSleep::adopt_proven(member);
    let (_dir, mut engine) = watch_engine_with_member(pid);
    engine.owned_watch.owned_watch_cheap_scan_bytes = 0;
    watch_scans_over(&mut engine, pid, 10);
    let streak = engine.owned_watch.owned_watch_unproven[&pid].unproductive;
    assert!(streak >= 3, "the shell backed off first: {streak}");
    let scans_before = engine.owned_watch.owned_watch_unproven[&pid].scans;
    let image_before = engine.owned_watch.owned_watch_unproven[&pid].image;
    member
        .inner_mut()
        .stdin
        .take()
        .unwrap()
        .write_all(b"go\n")
        .unwrap();
    for _ in 0..500 {
        if owned_watch_member_image(&engine.inputs.proc_root, pid) != image_before {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    // One run later (well inside the old backoff) the new image scans.
    let deadline = engine.owned_watch.owned_watch_unproven[&pid].next_eligible_ns;
    let now = 1_000 + 10 * OWNED_WATCH_SCAN_MIN_NS;
    assert!(deadline > now, "the old backoff still runs");
    engine.owned_tree_watch(Some(now));
    let entry = &engine.owned_watch.owned_watch_unproven[&pid];
    assert_eq!(entry.scans, scans_before + 1, "the new image scans at once");
    assert_eq!(
        entry.unproductive, 1,
        "the streak restarted for the new image"
    );
    member.close();
}

/// Static self-check: the custody allowlist holds only bare program
/// names (literals, no paths/patterns/whitespace). Allowlist edits
/// are deliberate (exact length pinned). Placed below every pinned
/// line so it never shifts the exemption/split coordinates.
#[test]
fn custody_allowlist_holds_only_bare_names() {
    assert_eq!(
        CUSTODY_ALLOWLIST.len(),
        3,
        "allowlist updates are deliberate: add a name with its justification"
    );
    for entry in CUSTODY_ALLOWLIST {
        assert!(!entry.is_empty(), "empty allowlist entry");
        assert!(
            entry
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-'),
            "allowlist holds bare names only: {entry:?}"
        );
        assert_eq!(
            custody_basename(entry),
            entry,
            "allowlist entries are already basenames: {entry:?}"
        );
    }
}

/// Healthy twin: a bare allowlisted spawn needs no guard and must
/// never trip the gate. If the allowlist rule regresses, the custody
/// audit above fails on this site instead of passing silently.
#[test]
fn custody_gate_permits_allowlisted_true_spawn() {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    assert!(child.wait().unwrap().success());
}

/// A mapping-heavy member (thousands of maps rows, like the 345 KB-maps
/// shape) costs more than the cheap bound per scan and still backs off
/// under the default bound: only small members keep the cadence.
#[test]
fn owned_tree_watch_backs_off_mapping_heavy_members_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("many-maps.c");
    let binary = dir.path().join("many-maps");
    std::fs::write(
        &source,
        r#"
#include <sys/mman.h>
#include <unistd.h>
int main(void) {
    long page = sysconf(_SC_PAGESIZE);
    char *base = mmap(0, 4000 * page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return 2;
    for (int i = 0; i < 4000; i += 2)
        if (mprotect(base + i * page, page, PROT_READ | PROT_WRITE)) return 3;
    write(1, "r", 1);
    for (;;) pause();
}
"#,
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .arg("-o")
            .arg(&binary)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    // Custody before readiness: the mapping-heavy member lives across
    // fallible handshake/maps/scan asserts below.
    let mut heavy = ParkedSleep::spawn_unparked(
        std::process::Command::new(&binary).stdout(std::process::Stdio::piped()),
    );
    use std::io::Read as _;
    let mut ready = [0u8; 1];
    heavy
        .inner_mut()
        .stdout
        .take()
        .unwrap()
        .read_exact(&mut ready)
        .unwrap();
    let member = heavy.pid();
    let maps = std::fs::read(format!("/proc/{member}/maps")).unwrap().len() as u64;
    assert!(
        maps > OWNED_WATCH_CHEAP_SCAN_BYTES,
        "the fixture is mapping-heavy: {maps}"
    );
    let (_watch_dir, mut engine) = watch_engine_with_member(member);
    let scans = watch_scans_over(&mut engine, member, 30);
    assert!(
        (4..=7).contains(&scans),
        "a mapping-heavy member backs off by default, got {scans} of 30"
    );
    heavy.close();
}

/// Asserts `deactivate`, then `quiesce`, come before the first table read
/// and the first counter read of a release.
fn assert_release_waits_before_reading(calls: &[&str], what: &str) {
    let at = |name: &str| calls.iter().position(|call| *call == name);
    let (Some(deactivate), Some(quiesce), Some(pending), Some(counters)) = (
        at("deactivate"),
        at("quiesce"),
        at("pending"),
        at("counters"),
    ) else {
        panic!("{what}: a release step is missing: {calls:?}");
    };
    assert!(deactivate < quiesce, "{what}: {calls:?}");
    assert!(
        quiesce < pending,
        "{what}: the wait precedes the scan: {calls:?}"
    );
    assert!(
        quiesce < counters,
        "{what}: the refusals are read after the wait: {calls:?}"
    );
}

/// The detach does not wait for hook invocations already running (a
/// shared ftrace ops on 7.x, a swapped trampoline image beside another
/// `uprobe_mmap` program): both releases wait one grace period after the
/// deactivation and before their first table and counter reads.
#[test]
fn member_stop_releases_wait_for_in_flight_hooks_before_the_first_scan() {
    let mut io = ScriptedMemberStops::default();
    let mut engine = member_stop_engine();
    engine.release_member_stops(&mut io);
    assert_release_waits_before_reading(&io.calls, "capture end");
    let mut lost = ScriptedMemberStops {
        guard_lost: true,
        ..Default::default()
    };
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut lost, &mut session, Some(10));
    assert_release_waits_before_reading(&lost.calls, "watchdog loss");
}

/// Without a proven grace period (`nohz_full`, one CPU) the capture-end
/// release reads each member's maps before its resume (waiting out a
/// hook still inside that member's mapping) and scans the table once
/// more, so a row inserted after the first scan still resumes. With a
/// proven wait neither is needed.
#[test]
fn member_stop_release_without_a_grace_period_settles_and_rescans() {
    let mut healthy = ScriptedMemberStops::default();
    let (_child, pid, _) = stopped_member_with_row(&mut healthy);
    let mut engine = member_stop_engine();
    engine.release_member_stops(&mut healthy);
    assert!(member_resumed_for_test(pid));
    assert_eq!(engine.member_stop_stats_for_test().unsettled_reads, 0);

    let mut io = ScriptedMemberStops {
        no_grace: true,
        ..Default::default()
    };
    let (_seen, seen_pid, _) = stopped_member_with_row(&mut io);
    let mut other = ScriptedMemberStops::default();
    let (_late, late_pid, _) = stopped_member_with_row(&mut other);
    io.late_rows.append(&mut other.rows);
    let mut engine = member_stop_engine();
    engine.release_member_stops(&mut io);
    assert!(member_resumed_for_test(seen_pid));
    assert!(
        member_resumed_for_test(late_pid),
        "a row inserted after the first scan resumes: {:?}",
        io.calls
    );
    assert!(io.rows.is_empty(), "{:?}", io.rows.keys());
    assert_eq!(engine.member_stop_stats_for_test().unsettled_reads, 2);
}

/// The same at a watchdog loss: each pending member's maps are read
/// before its resume when no grace period is proven.
#[test]
fn member_stop_loss_release_without_a_grace_period_settles_each_member() {
    let mut io = ScriptedMemberStops {
        no_grace: true,
        guard_lost: true,
        ..Default::default()
    };
    let (_child, pid, stop_ns) = stopped_member_with_row(&mut io);
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(stop_ns + 1));
    assert!(member_resumed_for_test(pid));
    assert_eq!(engine.member_stop_stats_for_test().unsettled_reads, 1);
}

/// Scenario A: a provider mapper departs while held and the watchdog is
/// lost before the staging attaches. The hook is off from the loss on,
/// so no later mapper is stopped and held, and `stop_staged` suppresses
/// the staging's own row: the loss files the first-use row.
#[test]
fn member_stop_watchdog_loss_files_the_row_for_a_departed_unattached_hold() {
    let (mut fixture, _view, _module, _pins) = loaded_seed_provider();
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
    let _ = fixture.child.kill();
    let _ = fixture.child.wait();
    io.guard_lost = true;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert_eq!(engine.member_stop_stats_for_test().departed, 1);
    assert!(files_the_first_use_row(&engine));
}

/// Scenario C: the staging applied (the latch is clear) but the session
/// never stamped its slots attached. The provider is still unattached,
/// so a watchdog loss after its mapper departed files the first-use row.
#[test]
fn member_stop_watchdog_loss_files_the_row_for_an_applied_unstamped_staging() {
    let (mut fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(!engine.learn.learned_unapplied, "the staging applied");
    assert!(
        engine.member_stops_held(),
        "no stamp, still held: {:?}",
        engine.member_stop_stats_for_test()
    );
    let _ = fixture.child.kill();
    let _ = fixture.child.wait();
    io.guard_lost = true;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert_eq!(engine.member_stop_stats_for_test().departed, 1);
    assert!(
        files_the_first_use_row(&engine),
        "an applied staging without attach stamps is unattached"
    );
}

/// Scenario B: the departed hold ends in a normal pass (no row: a later
/// mapper would be stopped and held), then the watchdog is lost before
/// the staging attaches: the loss files the row.
#[test]
fn member_stop_watchdog_loss_after_a_departed_hold_files_the_row() {
    let (mut fixture, _view, _module, _pins) = loaded_seed_provider();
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
    let _ = fixture.child.kill();
    let _ = fixture.child.wait();
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert_eq!(engine.member_stop_stats_for_test().departed, 1);
    assert!(
        !files_the_first_use_row(&engine),
        "the hook still protects it"
    );
    io.guard_lost = true;
    engine.service_member_stops(&mut io, &mut session, Some(30));
    assert!(files_the_first_use_row(&engine));
}

/// Twin: a staging that attached before the watchdog loss owes no row.
#[test]
fn member_stop_watchdog_loss_after_an_attached_hold_files_no_row() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 1);
    io.guard_lost = true;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(!files_the_first_use_row(&engine));
}

/// A member whose stopping file is unproven (its mapping gone from maps)
/// while a neighbor row proves a provider is held for that provider and
/// resumed attached; its stopping file stays unproven, so the named
/// first-use row is filed on the hold path too.
#[test]
fn member_stop_unproven_stopping_file_beside_a_provider_files_the_row() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    stop_member_for_test(pid);
    let mut io = ScriptedMemberStops::default();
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
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.attached_resumes, 1, "{stats:?}");
    assert_eq!(stats.unproven_resumes, 1, "{stats:?}");
    assert!(files_the_first_use_row(&engine));
    assert!(member_resumed_for_test(pid));
}

/// A failed deactivation leaves the hook's `active` flag unproven, and a
/// call still before its RCU read section is not covered by the grace
/// period: the release takes the unsettled path (each member's maps read
/// before its resume) even with a proven wait.
#[test]
fn member_stop_failed_deactivate_settles_each_member() {
    let mut io = ScriptedMemberStops {
        fail_deactivate: true,
        ..Default::default()
    };
    let (_child, pid, _) = stopped_member_with_row(&mut io);
    let mut engine = member_stop_engine();
    engine.release_member_stops(&mut io);
    assert!(member_resumed_for_test(pid));
    assert_eq!(engine.member_stop_stats_for_test().unsettled_reads, 1);
}

/// Runs one member-stop pass over a stopped provider mapper with the
/// given `--module` hints and `--exclude-module` inputs; returns the
/// engine, the scripted table and the member's file key.
fn member_stop_selection_pass(
    hints: impl FnOnce(&std::path::Path) -> Vec<std::path::PathBuf>,
    excludes: impl FnOnce(&std::path::Path) -> Vec<std::path::PathBuf>,
) -> (
    Engine,
    ScriptedMemberStops,
    p11scope_ebpf_common::MemberFileKey,
    bool,
) {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    engine.inputs.module_hints = hints(&library);
    engine.budget.set_excludes(excludes(&library));
    engine.owned_run.pause_owned_batch = true;
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    let resumed = member_resumed_for_test(pid);
    (engine, io, key, resumed)
}

/// `--module` narrows discovery: a stopped member's provider outside
/// the named modules is no provider for this capture. It is cleared and
/// the member resumes at once, with no staging and no first-use row
/// (a browser's own NSS softoken under `run --module <token>`).
#[test]
fn member_stop_never_stages_a_provider_outside_the_module_selection() {
    let (engine, io, key, resumed) = member_stop_selection_pass(
        |library| vec![library.with_file_name("another-provider.so")],
        |_| Vec::new(),
    );
    assert_eq!(engine.learned_staged_files_for_test(), 0, "nothing stages");
    assert!(!engine.member_stops_held(), "the member is not held");
    assert!(io.cleared.contains(&key), "the unselected file is cleared");
    assert!(resumed, "the member resumes at once");
    assert!(
        !files_the_first_use_row(&engine),
        "an unselected provider owes no first-use row"
    );
}

/// `--exclude-module` wins the same way: an excluded provider is
/// cleared, never staged.
#[test]
fn member_stop_never_stages_an_excluded_provider() {
    let (engine, io, key, resumed) =
        member_stop_selection_pass(|_| Vec::new(), |library| vec![library.to_path_buf()]);
    assert_eq!(engine.learned_staged_files_for_test(), 0, "nothing stages");
    assert!(!engine.member_stops_held());
    assert!(io.cleared.contains(&key));
    assert!(resumed);
    assert!(!files_the_first_use_row(&engine));
}

/// Twin: a provider the `--module` selection names stages and holds
/// its mapper exactly as without a selection.
#[test]
fn member_stop_stages_a_provider_the_module_selection_names() {
    let (engine, io, key, resumed) =
        member_stop_selection_pass(|library| vec![library.to_path_buf()], |_| Vec::new());
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the named provider stages"
    );
    assert!(
        engine.member_stops_held(),
        "its mapper is held: {:?}",
        engine.member_stop_stats_for_test()
    );
    assert!(!io.cleared.contains(&key));
    assert!(!resumed);
}

/// An owned run capture's cgroup engine with an unlimited tick quantum,
/// for the incomplete-scan retry cells below. `owned` false keeps the
/// same cgroup scope without an owned run.
fn owned_run_incomplete_scan_engine(owned: bool) -> (tempfile::TempDir, Engine) {
    let dir = tempfile::tempdir().expect("run cgroup dir");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open run cgroup dir")),
    };
    engine.owned_run.owned_run_pid = owned.then(std::process::id);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.scheduler.begin_deep_scan_tick(Some(0));
    (dir, engine)
}

/// Makes the next scan incomplete the way a member mapping its provider
/// mid-scan does (the maps changed under the scan).
fn inject_mapping_changed_scan() {
    INJECT_SCAN_SKIPS.with(|inject| {
        inject.borrow_mut().push(Skipped {
            subject: "capture discovery".into(),
            reason: crate::discovery::scan::MAPPING_CHANGED_REASON.into(),
        })
    });
}

/// hostfill-31: an owned run member whose newcomer scan came back
/// incomplete (it was mapping its provider at +5 ms) was never scanned
/// again, so the provider attached only from the next worker, ~330 ms
/// later. The incomplete scan still stages what it verified, and it now
/// keeps a rescan queued with an expedited frame. A complete scan, and a cgroup scope the
/// run does not own, keep the old one-scan admission.
#[test]
fn owned_run_newcomer_with_an_incomplete_first_scan_owes_a_prompt_rescan() {
    let me = std::process::id();
    for (owned, incomplete) in [(true, true), (true, false), (false, true)] {
        let (_dir, mut engine) = owned_run_incomplete_scan_engine(owned);
        INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
        if incomplete {
            inject_mapping_changed_scan();
        }
        let max_scan_pids = engine.turnover.max_scan_pids;
        let (new_views, failed, _) = engine.admit_inventory_new_views(
            vec![me],
            &AdmissionLedger::Free {
                backlog: BTreeSet::new(),
            },
            max_scan_pids,
            &mut || Some(0),
        );
        INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
        assert!(
            new_views.iter().any(|(view, _, _)| view.pid() == me),
            "owned {owned} incomplete {incomplete}: the scan stages what it verified"
        );
        let owed = owned && incomplete;
        assert_eq!(
            failed.contains(&me),
            owed,
            "owned {owned} incomplete {incomplete}: the request stays queued: {failed:?}"
        );
        assert_eq!(
            engine.refresh_queue.contains_key(&me),
            owed,
            "owned {owned} incomplete {incomplete}: a rescan is requested"
        );
        // The inventory tick runs on the frame cadence (about once a
        // second without loader records): only an expedited frame makes
        // the rescan land inside a short-lived worker's life.
        assert_eq!(
            engine.take_learned_frame(),
            owed,
            "owned {owned} incomplete {incomplete}: the rescan owes an expedited frame"
        );
    }
}

/// The incomplete-scan retry is bounded: an owned member whose scans stay
/// incomplete is rescanned `OWNED_INCOMPLETE_SCAN_RETRIES` times after its
/// admission scan, then keeps the existing partial result and gap. A
/// complete rescan ends the retries at once.
#[test]
fn owned_run_incomplete_rescans_stop_at_their_bound() {
    let me = std::process::id();
    for complete_at in [None, Some(1u32)] {
        let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
        INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
        inject_mapping_changed_scan();
        let max_scan_pids = engine.turnover.max_scan_pids;
        let (new_views, _, _) = engine.admit_inventory_new_views(
            vec![me],
            &AdmissionLedger::Free {
                backlog: BTreeSet::new(),
            },
            max_scan_pids,
            &mut || Some(0),
        );
        INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
        let (view, _, _) = new_views
            .into_iter()
            .find(|(view, _, _)| view.pid() == me)
            .expect("the admission staged the member");
        let id = view.id();
        engine.view_table.views.push(view);
        for retry in 1..=OWNED_INCOMPLETE_SCAN_RETRIES {
            // Each retry is its own inventory tick.
            engine.tick.inventory_tick_serial += 1;
            let complete = complete_at == Some(retry);
            if !complete {
                inject_mapping_changed_scan();
            }
            let (scans, failed, deferred, _) =
                engine.scan_inventory_views(&BTreeSet::from([id]), "rescan", &mut || Some(0));
            INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
            assert_eq!(scans.len(), 1, "retry {retry}: the rescan ran: {failed:?}");
            let owed = complete_at.is_none() && retry < OWNED_INCOMPLETE_SCAN_RETRIES;
            assert_eq!(
                deferred.contains(&me),
                owed,
                "complete at {complete_at:?}, retry {retry}: {deferred:?}"
            );
            if complete {
                break;
            }
        }
        assert!(
            !engine.owned_watch.owned_incomplete_scans.contains_key(&id) || complete_at.is_none(),
            "a complete rescan forgets the retry count"
        );
    }
}

/// A retry is one tick: the tick's post-retirement rescan of the same view
/// is a second scan in the same tick and must not spend a second retry, or
/// the 3-retry bound buys only two ticks.
#[test]
fn owned_run_incomplete_rescans_spend_one_retry_per_tick() {
    let me = std::process::id();
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
    inject_mapping_changed_scan();
    let max_scan_pids = engine.turnover.max_scan_pids;
    let (new_views, _, _) = engine.admit_inventory_new_views(
        vec![me],
        &AdmissionLedger::Free {
            backlog: BTreeSet::new(),
        },
        max_scan_pids,
        &mut || Some(0),
    );
    INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
    let (view, _, _) = new_views
        .into_iter()
        .find(|(view, _, _)| view.pid() == me)
        .expect("the admission staged the member");
    let id = view.id();
    engine.view_table.views.push(view);
    let rescan = |engine: &mut Engine| {
        inject_mapping_changed_scan();
        let (scans, _, deferred, _) =
            engine.scan_inventory_views(&BTreeSet::from([id]), "rescan", &mut || Some(0));
        INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
        assert_eq!(scans.len(), 1, "the rescan ran");
        deferred.contains(&me)
    };
    // The admission scan (serial 0) spent retry 1. Tick 1 spends retry 2
    // once, over both the refreshed and the post-retirement rescan.
    engine.tick.inventory_tick_serial += 1;
    assert!(rescan(&mut engine), "tick 1 owes a retry");
    assert!(
        rescan(&mut engine),
        "the same tick's second rescan still owes it"
    );
    // Tick 2 spends retry 3, the last within the bound, and still owes the
    // rescan; tick 3 would spend a fourth and owes none.
    for (tick, owed) in [(2, true), (3, false)] {
        engine.tick.inventory_tick_serial += 1;
        assert_eq!(rescan(&mut engine), owed, "tick {tick}");
    }
}

/// A released view's retry count never passes to the next view that
/// reuses its ID: the tick prunes counts only at its start, so a view
/// retired mid-tick whose ID is minted again for a newcomer admitted in
/// that same tick must not hand the newcomer an exhausted budget.
#[test]
fn owned_run_reused_view_id_starts_a_fresh_incomplete_scan_budget() {
    let me = std::process::id();
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let max_scan_pids = engine.turnover.max_scan_pids;
    let admit = |engine: &mut Engine| {
        INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
        inject_mapping_changed_scan();
        engine.learn.learned_frame_owed = false;
        let (new_views, _, _) = engine.admit_inventory_new_views(
            vec![me],
            &AdmissionLedger::Free {
                backlog: BTreeSet::new(),
            },
            max_scan_pids,
            &mut || Some(0),
        );
        INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
        new_views
            .into_iter()
            .find(|(view, _, _)| view.pid() == me)
            .expect("the admission staged the member")
            .0
    };
    let view = admit(&mut engine);
    let id = view.id();
    engine.view_table.views.push(view);
    // Exhaust the old view's budget over later ticks.
    for _ in 0..OWNED_INCOMPLETE_SCAN_RETRIES {
        engine.tick.inventory_tick_serial += 1;
        inject_mapping_changed_scan();
        engine.scan_inventory_views(&BTreeSet::from([id]), "rescan", &mut || Some(0));
        INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
    }
    // A new tick retires the view mid-tick and admits a newcomer that
    // reuses its ID.
    engine.tick.inventory_tick_serial += 1;
    engine.view_table.views.retain(|view| view.id() != id);
    engine.release_view_id(id);
    let newcomer = admit(&mut engine);
    assert_eq!(newcomer.id(), id, "the newcomer reuses the released ID");
    assert!(
        engine.learn.learned_frame_owed,
        "the newcomer's incomplete first scan owes its own prompt rescan"
    );
}

/// The table-gap retry predicate: a scan that decoded zero tables for a
/// hook-export-bearing module owes a rescan, held or not (live traces
/// show unheld pre-relocation empties routinely; the hold widens the
/// window but is not required). Decoded tables and exportless modules
/// owe nothing on this ground.
#[test]
fn table_gap_predicate_matches_unproven_modules_only() {
    let object_key = || ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let table = || ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Initialize",
            object: object_key(),
            object_path: "/opt/p.so".into(),
            file_offset: 0x1000,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let module = |tables: Vec<ScannedTable>, exports: Vec<String>| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        view: ProcessViewId(9),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: object_key(),
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        path: "/opt/p.so".into(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports,
        tables,
        interfaces: vec![],
    };
    let gap = |tables: Vec<ScannedTable>, exports: Vec<String>| {
        Engine::table_gap_rescan_owed(std::slice::from_ref(&module(tables, exports)))
    };
    let getters = || vec!["C_GetFunctionList".to_string()];
    assert!(
        gap(vec![], getters()),
        "a scan that decoded nothing for a hook-bearing module owes a rescan"
    );
    assert!(!gap(vec![table()], getters()), "decoded tables owe nothing");
    assert!(
        !gap(vec![], vec![]),
        "an exportless module owes nothing: it is no provider"
    );
    assert!(
        !Engine::table_gap_rescan_owed(&[]),
        "no modules at all is the older incomplete ground, not this one"
    );
}
