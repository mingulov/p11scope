
/// The ledger classifier is conjunctive and fail-closed: only the
/// `PF_KTHREAD` flag plus empty maps proves a kernel thread. A
/// zombie-shaped user task (empty maps, no flag), an mm-borrowing
/// thread (flag plus mappings), a flagged pid with missing maps, a
/// malformed stat, and an absent pid all stay countable.
#[test]
fn pid_is_kernel_thread_needs_the_flag_and_empty_maps() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    for (pid, flags) in [
        (10u32, scopekit_procfs::stat::PF_KTHREAD),
        (11, 0u32),
        (12, scopekit_procfs::stat::PF_KTHREAD),
        (13, scopekit_procfs::stat::PF_KTHREAD),
        (14, scopekit_procfs::stat::PF_KTHREAD),
    ] {
        let pid_dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&pid_dir).unwrap();
        let stat = if pid == 14 {
            "malformed".to_string()
        } else {
            stat_line(pid, "p", flags)
        };
        std::fs::write(pid_dir.join("stat"), stat).unwrap();
    }
    std::fs::write(proc_root.join("10").join("maps"), "").unwrap();
    std::fs::write(proc_root.join("11").join("maps"), "").unwrap();
    std::fs::write(
        proc_root.join("12").join("maps"),
        "00400000-00401000 r-xp 00000000 08:01 7\n",
    )
    .unwrap();
    std::fs::write(proc_root.join("14").join("maps"), "").unwrap();
    assert!(pid_is_kernel_thread(proc_root, 10));
    for pid in [11, 12, 13, 14, 15] {
        assert!(!pid_is_kernel_thread(proc_root, pid), "pid {pid}");
    }
}

/// Fix4 wiring: a scope walk proves the kworker (flag plus empty
/// maps) while the user-shaped pid stays unknown, so the kworker's
/// mark never forms and its exit never gaps; the user exit gaps
/// once and the prune adds nothing.
#[test]
fn system_walk_proves_kworker_so_its_exit_never_gaps() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    for (pid, flags) in [(4242u32, scopekit_procfs::stat::PF_KTHREAD), (4343, 0u32)] {
        let pid_dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&pid_dir).unwrap();
        std::fs::write(pid_dir.join("stat"), stat_line(pid, "p", flags)).unwrap();
    }
    std::fs::write(proc_root.join("4242").join("maps"), "").unwrap();
    std::fs::write(
        proc_root.join("4343").join("maps"),
        "00400000-00401000 r-xp 00000000 08:01 7\n",
    )
    .unwrap();
    let mut engine = system_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    // Direct walks: the shared helper pins an empty proc root, which
    // would discard this test's fixtures.
    let live: BTreeSet<u32> = [4242, 4343].into_iter().collect();
    engine.note_scope_walk(&live, Some(100), Some(105));
    assert_eq!(engine.newcomer.known_kernel_threads, BTreeMap::from([(4242, 0)]));
    engine.mark_newcomer_arrival(4242, Some(110));
    engine.mark_newcomer_arrival(4343, Some(110));
    assert!(!engine.newcomer.newcomer_first_seen.contains_key(&4242));
    assert!(engine.newcomer.newcomer_first_seen.contains_key(&4343));
    drain_newcomer_exit(&mut engine, 4242, 120);
    assert_eq!(engine.pid_descendant_gaps(), 0);
    drain_newcomer_exit(&mut engine, 4343, 130);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    engine.note_scope_walk(&BTreeSet::new(), Some(200), Some(205));
    assert_eq!(engine.pid_descendant_gaps(), 1);
}

/// Belt-and-braces: a mark that somehow names a proven kthread
/// (user-to-kthread PID reuse between the mark and the walk) still
/// never gaps at prune or finish.
#[test]
fn cgroup_mark_naming_a_proven_kthread_never_gaps() {
    let dir = tempfile::tempdir().unwrap();
    let mut engine = cgroup_generation_engine();
    engine.inputs.proc_root = dir.path().to_path_buf();
    engine.mark_newcomer_arrival(4242, Some(100));
    engine.newcomer.known_kernel_threads.insert(4242, 0);
    engine.close_pruned_newcomer_gaps(&BTreeSet::new());
    assert_eq!(engine.pid_descendant_gaps(), 0);
    engine.mark_newcomer_arrival(4343, Some(100));
    engine.newcomer.known_kernel_threads.insert(4343, 0);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(engine.pid_descendant_gaps(), 0);
}

/// Fix6: a stale kthread mark must not suppress a later unknown user
/// generation reusing the pid. System scope: prove kthread 4242, two
/// absent walks confirm its death, then an unlisted user generation
/// reusing 4242 exits. Fail-closed counts it.
#[test]
fn system_reused_pid_after_two_absent_walks_counts() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let pid_dir = proc_root.join("4242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(
        pid_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(pid_dir.join("maps"), "").unwrap();
    let mut engine = system_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    let live: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&live, Some(100), Some(105));
    engine.note_scope_walk(&BTreeSet::new(), Some(200), Some(205));
    engine.note_scope_walk(&BTreeSet::new(), Some(300), Some(305));
    drain_newcomer_exit(&mut engine, 4242, 350);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "a reused-pid user exit after two absent walks must count"
    );
}

/// Fix6 cgroup twin of the reused-pid suppression above.
#[test]
fn cgroup_reused_pid_after_two_absent_walks_counts() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let pid_dir = proc_root.join("4242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(
        pid_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(pid_dir.join("maps"), "").unwrap();
    let mut engine = cgroup_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    let live: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&live, Some(100), Some(105));
    engine.note_scope_walk(&BTreeSet::new(), Some(200), Some(205));
    engine.note_scope_walk(&BTreeSet::new(), Some(300), Some(305));
    drain_newcomer_exit(&mut engine, 4242, 350);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "a reused-pid user exit after two absent walks must count"
    );
}

/// Fix6 inverse: a delayed exit record from the old proved kthread
/// must still skip after the pid is relisted as a user, while the
/// new user generation's own exit counts. System scope.
#[test]
fn system_delayed_kthread_exit_after_user_relisting_skips() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let pid_dir = proc_root.join("4242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(
        pid_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(pid_dir.join("maps"), "").unwrap();
    let mut engine = system_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    let live: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&live, Some(100), Some(105));
    engine.note_scope_walk(&BTreeSet::new(), Some(200), Some(205));
    // The pid returns as a user generation.
    std::fs::write(pid_dir.join("stat"), stat_line(4242, "u", 0)).unwrap();
    std::fs::write(
        pid_dir.join("maps"),
        "00400000-00401000 r-xp 00000000 08:01 7\n",
    )
    .unwrap();
    engine.note_scope_walk(&live, Some(300), Some(305));
    drain_newcomer_exit(&mut engine, 4242, 150);
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "a delayed old-kthread exit must still skip after user relisting"
    );
    drain_newcomer_exit(&mut engine, 4242, 350);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "the new user generation's own exit must count"
    );
}

/// Fix6 cgroup twin of the delayed-kthread inverse above.
#[test]
fn cgroup_delayed_kthread_exit_after_user_relisting_skips() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let pid_dir = proc_root.join("4242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(
        pid_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(pid_dir.join("maps"), "").unwrap();
    let mut engine = cgroup_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    let live: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&live, Some(100), Some(105));
    engine.note_scope_walk(&BTreeSet::new(), Some(200), Some(205));
    std::fs::write(pid_dir.join("stat"), stat_line(4242, "u", 0)).unwrap();
    std::fs::write(
        pid_dir.join("maps"),
        "00400000-00401000 r-xp 00000000 08:01 7\n",
    )
    .unwrap();
    engine.note_scope_walk(&live, Some(300), Some(305));
    drain_newcomer_exit(&mut engine, 4242, 150);
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "a delayed old-kthread exit must still skip after user relisting"
    );
    drain_newcomer_exit(&mut engine, 4242, 350);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "the new user generation's own exit must count"
    );
}

/// Fix6: departed kthread marks must not permanently exhaust the
/// bounded exclusion. After the departed history fills past its
/// bound (MAX_SCAN_PIDS proved kthreads depart), a fresh
/// proved kthread still earns its exemption.
#[test]
fn departed_kthreads_do_not_exhaust_future_exclusions() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let bound: u32 = crate::discovery::engine::MAX_SCAN_PIDS as u32;
    for pid in 5000u32..(5000u32 + bound) {
        let pid_dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&pid_dir).unwrap();
        std::fs::write(
            pid_dir.join("stat"),
            stat_line(pid, "k", scopekit_procfs::stat::PF_KTHREAD),
        )
        .unwrap();
        std::fs::write(pid_dir.join("maps"), "").unwrap();
    }
    let fresh_dir = proc_root.join("4242");
    std::fs::create_dir_all(&fresh_dir).unwrap();
    std::fs::write(
        fresh_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(fresh_dir.join("maps"), "").unwrap();
    let mut engine = system_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    let live: BTreeSet<u32> = (5000u32..(5000u32 + bound)).collect();
    engine.note_scope_walk(&live, Some(100), Some(105));
    engine.note_scope_walk(&BTreeSet::new(), Some(200), Some(205));
    let fresh: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&fresh, Some(300), Some(305));
    drain_newcomer_exit(&mut engine, 4242, 320);
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "a fresh proved kthread must still skip after the history fills past its bound"
    );
}

/// Fix7 pin (spark fix6 F1, relist guard): an exit inside the overlap
/// window [relisted bound, old upper] counts even though the departed
/// history covers it — it could be the new generation, so ambiguity
/// counts (fail-closed). The 150 drain proves the history entry is
/// live (guard silent, skip); the 202 drain fires the guard. System
/// scope. Disabling the guard must fail this twin (spark noguard).
#[test]
fn system_relist_window_exit_counts_despite_history_overlap() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let pid_dir = proc_root.join("4242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(
        pid_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(pid_dir.join("maps"), "").unwrap();
    let mut engine = system_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    let live: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&live, Some(100), Some(105));
    engine.note_scope_walk(&BTreeSet::new(), Some(200), Some(205));
    // The pid returns as a user generation.
    std::fs::write(pid_dir.join("stat"), stat_line(4242, "u", 0)).unwrap();
    std::fs::write(
        pid_dir.join("maps"),
        "00400000-00401000 r-xp 00000000 08:01 7\n",
    )
    .unwrap();
    engine.note_scope_walk(&live, Some(300), Some(305));
    drain_newcomer_exit(&mut engine, 4242, 150);
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "a delayed old-kthread exit still skips: the history entry is live"
    );
    drain_newcomer_exit(&mut engine, 4242, 202);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "an in-window exit counts: the relist guard rejects the ambiguity"
    );
}

/// Fix7 cgroup twin of the relist-window pin above.
#[test]
fn cgroup_relist_window_exit_counts_despite_history_overlap() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let pid_dir = proc_root.join("4242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(
        pid_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(pid_dir.join("maps"), "").unwrap();
    let mut engine = cgroup_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    let live: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&live, Some(100), Some(105));
    engine.note_scope_walk(&BTreeSet::new(), Some(200), Some(205));
    std::fs::write(pid_dir.join("stat"), stat_line(4242, "u", 0)).unwrap();
    std::fs::write(
        pid_dir.join("maps"),
        "00400000-00401000 r-xp 00000000 08:01 7\n",
    )
    .unwrap();
    engine.note_scope_walk(&live, Some(300), Some(305));
    drain_newcomer_exit(&mut engine, 4242, 150);
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "a delayed old-kthread exit still skips: the history entry is live"
    );
    drain_newcomer_exit(&mut engine, 4242, 202);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "an in-window exit counts: the relist guard rejects the ambiguity"
    );
}

/// Fix7 pin (spark fix6 F1, history eviction): past the
/// MAX_SCAN_PIDS-entry bound the oldest departed interval evicts
/// first — its delayed exit then counts (fail-closed) — while a
/// retained entry still skips. A full history plus one (pid 4242)
/// evicts pid 5000's interval. Unbounded history must fail this
/// twin.
#[test]
fn evicted_departed_kthread_exit_counts_fail_closed() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let bound: u32 = crate::discovery::engine::MAX_SCAN_PIDS as u32;
    for pid in 5000u32..(5000u32 + bound) {
        let pid_dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&pid_dir).unwrap();
        std::fs::write(
            pid_dir.join("stat"),
            stat_line(pid, "k", scopekit_procfs::stat::PF_KTHREAD),
        )
        .unwrap();
        std::fs::write(pid_dir.join("maps"), "").unwrap();
    }
    let fresh_dir = proc_root.join("4242");
    std::fs::create_dir_all(&fresh_dir).unwrap();
    std::fs::write(
        fresh_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(fresh_dir.join("maps"), "").unwrap();
    let mut engine = system_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    let live: BTreeSet<u32> = (5000u32..(5000u32 + bound)).collect();
    engine.note_scope_walk(&live, Some(100), Some(105));
    engine.note_scope_walk(&BTreeSet::new(), Some(200), Some(205));
    let fresh: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&fresh, Some(300), Some(305));
    engine.note_scope_walk(&BTreeSet::new(), Some(400), Some(405));
    drain_newcomer_exit(&mut engine, 5001, 150);
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "a retained departed entry still skips its delayed exit"
    );
    drain_newcomer_exit(&mut engine, 5000, 150);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "the evicted oldest entry counts its delayed exit fail-closed"
    );
}

/// Fix8 (codex fix6 F1, departure direction): a departure walk whose
/// end clock failed must not store an indefinitely valid exemption.
/// System scope: prove kthread 4242, depart it on a walk with
/// `walk_end=None`, confirm the absence on a complete walk, then an
/// unknown reused-pid user exit past every known bound counts.
#[test]
fn review_system_unknown_departure_clock_counts() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let pid_dir = proc_root.join("4242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(
        pid_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(pid_dir.join("maps"), "").unwrap();
    let mut engine = system_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    let live: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&live, Some(100), Some(105));
    // The pid is gone from proc; the departure walk's end clock failed.
    std::fs::remove_dir_all(&pid_dir).unwrap();
    engine.note_scope_walk(&BTreeSet::new(), Some(200), None);
    engine.note_scope_walk(&BTreeSet::new(), Some(300), Some(305));
    drain_newcomer_exit(&mut engine, 4242, 350);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "an unknown exit past a failed departure clock must count"
    );
}

/// Fix8 cgroup twin of the failed-departure-clock pin above.
#[test]
fn review_cgroup_unknown_departure_clock_counts() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let pid_dir = proc_root.join("4242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(
        pid_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(pid_dir.join("maps"), "").unwrap();
    let mut engine = cgroup_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    let live: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&live, Some(100), Some(105));
    // The pid is gone from proc; the departure walk's end clock failed.
    std::fs::remove_dir_all(&pid_dir).unwrap();
    engine.note_scope_walk(&BTreeSet::new(), Some(200), None);
    engine.note_scope_walk(&BTreeSet::new(), Some(300), Some(305));
    drain_newcomer_exit(&mut engine, 4242, 350);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "an unknown exit past a failed departure clock must count"
    );
}

/// Fix8 (codex fix6 F1, lower-bound direction): a failed previous
/// walk-start sample must not become capture-origin proof for a later
/// kthread's live exemption. System scope: two empty walks, the second
/// with `walk_start=None`, then a new kthread proves; an earlier
/// unproved user exit predates every known proof, so it counts.
#[test]
fn review_system_unknown_lower_bound_counts() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let pid_dir = proc_root.join("4242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(
        pid_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(pid_dir.join("maps"), "").unwrap();
    let mut engine = system_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    engine.note_scope_walk(&BTreeSet::new(), Some(100), Some(105));
    engine.note_scope_walk(&BTreeSet::new(), None, Some(205));
    let live: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&live, Some(300), Some(305));
    drain_newcomer_exit(&mut engine, 4242, 150);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "an exit predating a failed start sample must count"
    );
}

/// Fix8 cgroup twin of the failed-lower-bound pin above.
#[test]
fn review_cgroup_unknown_lower_bound_counts() {
    fn stat_line(pid: u32, comm: &str, flags: u32) -> String {
        format!("{pid} ({comm}) S 0 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 0 0")
    }
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path();
    let pid_dir = proc_root.join("4242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(
        pid_dir.join("stat"),
        stat_line(4242, "k", scopekit_procfs::stat::PF_KTHREAD),
    )
    .unwrap();
    std::fs::write(pid_dir.join("maps"), "").unwrap();
    let mut engine = cgroup_generation_engine();
    engine.inputs.proc_root = proc_root.to_path_buf();
    engine.note_scope_walk(&BTreeSet::new(), Some(100), Some(105));
    engine.note_scope_walk(&BTreeSet::new(), None, Some(205));
    let live: BTreeSet<u32> = [4242].into_iter().collect();
    engine.note_scope_walk(&live, Some(300), Some(305));
    drain_newcomer_exit(&mut engine, 4242, 150);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "an exit predating a failed start sample must count"
    );
}

// Handle-table Task 2 twins: live tails + refresh-rescan through acquire().

/// Fill `engine`'s table with `count` live rows over fresh tempfiles.
/// Dropping the returned shares frees the rows.
fn fill_handle_table_for_test(
    engine: &mut Engine,
    dir: &std::path::Path,
    count: usize,
) -> Vec<crate::discovery::handle_table::Held> {
    let mut live = Vec::new();
    for n in 0..count {
        fill_handle_table_row_for_test(engine, dir, n, &mut live);
    }
    live
}

/// Fill `engine`'s table up to `cap` (setting it first) with live rows
/// over fresh tempfiles. Setup scans may have filed rows already; only
/// the remaining room fills.
fn fill_handle_table_to_cap_for_test(
    engine: &mut Engine,
    dir: &std::path::Path,
    cap: usize,
) -> Vec<crate::discovery::handle_table::Held> {
    engine.set_table_cap_for_test(cap);
    let mut live = Vec::new();
    let mut n = 0;
    while engine.handles.handle_table.len() < cap {
        assert!(
            n < cap + 100,
            "prefill stuck: len {} never reaches cap {cap}",
            engine.handles.handle_table.len()
        );
        fill_handle_table_row_for_test(engine, dir, n, &mut live);
        n += 1;
    }
    live
}

fn fill_handle_table_row_for_test(
    engine: &mut Engine,
    dir: &std::path::Path,
    n: usize,
    live: &mut Vec<crate::discovery::handle_table::Held>,
) {
    let path = dir.join(format!("fill{n:04}.so"));
    std::fs::write(&path, format!("fill-{n}")).unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    let maps = ObjectKey {
        device: Device {
            major: u64::from(libc::major(metadata.dev())),
            minor: u64::from(libc::minor(metadata.dev())),
        },
        inode: metadata.ino(),
    };
    let proved = crate::discovery::identity::ProvedEntry::for_test(
        std::fs::File::open(&path).unwrap(),
        maps,
        &format!("fill-{n:04}"),
        None,
    );
    let crate::discovery::identity::ProvedEntry { file, meta } = proved;
    match engine.handles.handle_table.acquire(
        file,
        &meta,
        crate::discovery::handle_table::DeferredReason::Live,
    ) {
        crate::discovery::handle_table::AcquireOutcome::Held(held) => {
            assert!(held.inserted);
            live.push(held);
        }
        crate::discovery::handle_table::AcquireOutcome::Deferred(reason) => {
            panic!("prefill admits: deferred with {reason:?}")
        }
    }
}

/// B1 stop-pass twin: with the table full, a live publication acquires
/// nothing, applies nothing, drops its phase-1 pins and returns the
/// record for restore; after release the retry admits.
#[test]
fn handle_table_live_publication_defers_whole_on_budget_wait() {
    use crate::discovery::identity::open_view_object_cached;
    use crate::process::MountTableCache;
    let mut engine = Engine::empty();
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    engine.view_table.views.push(view);
    // Cap 2, one live row: the first target fits, the second trips.
    engine.set_table_cap_for_test(2);
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_for_test(&mut engine, dir.path(), 1);
    // Two pinnable targets with production-resolved keys.
    let bytes = std::fs::read("/bin/true").unwrap();
    let mut budget = CaptureWorkBudget::default();
    let mut mounts = MountTableCache::default();
    let mut entries = Vec::new();
    for n in 0..2 {
        let path = dir.path().join(format!("target{n}.so"));
        std::fs::write(&path, &bytes).unwrap();
        let (_file, key) =
            open_view_object_cached(&engine.view_table.views[0], &path, &mut mounts, &mut budget).unwrap();
        entries.push(ScannedEntry {
            name: "C_Initialize",
            object: key,
            object_path: path.to_str().unwrap().to_string(),
            file_offset: 0x1000,
        });
    }
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries,
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0,
        file_offset: None,
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    record.pid_tgid = u64::from(std::process::id()) << 32;
    record.hook_ts_ns = 1_000_000;
    let mut session = ScriptedSession::default();
    let modules_before = engine.publish.modules.len();
    let outcome = engine
        .apply_unowned_publication(
            table.clone(),
            true,
            0,
            &record,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            "live export discovery",
        )
        .unwrap();
    assert!(
        matches!(outcome, DiscoveryRecordOutcome::HandlesDeferred),
        "a full table defers the publication whole: {outcome:?}"
    );
    assert_eq!(engine.publish.modules.len(), modules_before, "no target applied");
    // The first target's phase-1 pins were dropped: their row is dead.
    let stats = engine.handles.handle_table.prune(usize::MAX);
    assert_eq!((stats.reaped, stats.pending), (1, 0));
    assert_eq!(engine.handles.handle_table.len(), 1);
    // Retry after release admits.
    engine.set_table_cap_for_test(1000);
    let outcome = engine
        .apply_unowned_publication(
            table,
            true,
            0,
            &record,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            "live export discovery",
        )
        .unwrap();
    assert!(
        matches!(outcome, DiscoveryRecordOutcome::Applied { .. }),
        "the retry admits after release: {outcome:?}"
    );
    assert!(engine.handles.handle_table.len() > 1, "the retry files the targets");
    drop(live);
}

/// B1 restore twin: a deferred record plus the unprocessed rest restore
/// at the head of the pending FIFO in order, with exactly one wait gap.
#[test]
fn handle_table_deferred_record_restores_at_head_with_one_gap() {
    let mut engine = Engine::empty();
    engine.intake.pending_discovery_records =
        vec![queued_record_with_case(10), queued_record_with_case(11)];
    let gaps_before = engine.publish.counters.object_skips.len();
    engine.restore_handles_deferred(
        queued_record_with_case(1),
        vec![queued_record_with_case(2), queued_record_with_case(3)],
    );
    let order: Vec<u8> = engine
        .intake.pending_discovery_records
        .iter()
        .map(|queued| queued.record.case_id)
        .collect();
    assert_eq!(order, vec![1, 2, 3, 10, 11]);
    let gaps = &engine.publish.counters.object_skips[gaps_before..];
    assert_eq!(gaps.len(), 1, "exactly one gap row");
    assert_eq!(gaps[0].subject, "library handles");
    assert!(
        gaps[0].reason.contains("deferred to the next tick"),
        "the gap names the wait: {:?}",
        gaps[0].reason
    );
}

/// B2/F2 core twin: with the table full, a validated loader scan files
/// nothing, commits nothing, drops its pins and defers for its caller
/// to re-park.
#[test]
fn handle_table_loader_scan_defers_whole_on_budget_wait() {
    const TEST: &str =
        "discovery::engine::tests::handle_table_loader_scan_defers_whole_on_budget_wait";
    if !crate::test_support::isolation::enter(TEST, "e07-handle-table-budget") {
        return;
    }
    let provider = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![provider.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    engine.set_table_cap_for_test(2);
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_for_test(&mut engine, dir.path(), 1);
    let modules_before = engine.publish.modules.clone();
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(
        matches!(outcome, DiscoveryRecordOutcome::LoaderScanDeferred),
        "a full table defers the loader scan whole: {outcome:?}"
    );
    assert_eq!(engine.publish.modules, modules_before, "nothing committed");
    let _ = engine.handles.handle_table.prune(usize::MAX);
    assert_eq!(
        engine.handles.handle_table.len(),
        1,
        "the dropped pins freed their rows"
    );
    drop(live);
}

/// B2 site-1 twin: a deferred arm catch-up re-parks its key and files
/// one gap; nothing is lost.
#[test]
fn handle_table_loader_arm_catchup_reparks_on_budget_wait() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    let gaps_before = engine.publish.counters.object_skips.len();
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(
        matches!(
            outcome,
            DiscoveryRecordOutcome::Applied {
                changed: false,
                required_complete: false,
            }
        ),
        "the catch-up defers with work outstanding: {outcome:?}"
    );
    assert!(
        engine.loader.pending_loader_arm_scans.contains(&key),
        "the context re-parks for the next service"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len() - gaps_before,
        1,
        "exactly one gap row"
    );
    drop(live);
}

/// B2 site-2 twin: a deferred loader-scan catch-up re-parks its key
/// with its stamps untouched, and files one gap.
#[test]
fn handle_table_loader_scan_catchup_reparks_with_stamps_on_budget_wait() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    record.announced_count = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    let (key, stamps) = engine
        .loader.pending_loader_scans
        .iter()
        .next()
        .map(|(key, stamps)| (*key, *stamps))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    let gaps_before = engine.publish.counters.object_skips.len();
    let due: BTreeSet<PendingLoaderScanKey> = engine.loader.pending_loader_scans.keys().copied().collect();
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    let outcome = engine
        .service_pending_loader_scans(
            due,
            &mut session,
            &mut additions_allowed,
            &mut pending_views,
        )
        .unwrap();
    assert!(
        matches!(
            &outcome,
            DiscoveryRecordOutcome::Applied {
                required_complete: false,
                ..
            }
        ),
        "the catch-up defers with work outstanding: {outcome:?}"
    );
    assert_eq!(
        engine.loader.pending_loader_scans.get(&key),
        Some(&stamps),
        "the context re-parks with its stamps untouched"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len() - gaps_before,
        1,
        "exactly one gap row"
    );
    drop(live);
}
