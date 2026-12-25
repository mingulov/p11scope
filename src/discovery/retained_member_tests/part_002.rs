
#[test]
fn retained_group_member_refuses_member_death_group_alive() {
    // Phases 1-2: a real zombie-leader group — the leader reads Z at TGID
    // level while the survivor stays provable. (Bare member zombies are not
    // observable: an exited non-leader thread vanishes from the task list
    // immediately, even a joinable never-joined pthread, so member death
    // always reads as absence; only the leader shows Z.)
    let group = ZombieLeaderGroup::spawn();
    let tgid = group.tgid;
    let tid = group.survivor;
    assert_ne!(tid, tgid, "survivor is a nonleader thread");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if main_thread_finished(tgid) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "leader never reached zombie state"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let original = Arc::new(PidPin::open(tgid).expect("zombie group pins"));
    let owner = test_owner();
    let mut budget = test_budget();
    let member = RetainedGroupMember::acquire(&original, tid, &owner, &mut budget, test_deadline())
        .expect("zombie-leader survivor mints");
    member
        .validate(test_deadline())
        .expect("zombie-leader survivor validates");
    // The zombie leader itself is dead as a member: it refuses either as a
    // zombie (listed) or as absent (unlisted) depending on the kernel. The
    // survivor member stays live across this to prove slots are independent.
    let leader_listed = std::fs::read_dir(format!("/proc/{tgid}/task"))
        .expect("task lists")
        .any(|entry| {
            entry
                .expect("entry reads")
                .file_name()
                .to_str()
                .is_some_and(|name| name == tgid.to_string())
        });
    let err = RetainedGroupMember::acquire(&original, tgid, &owner, &mut budget, test_deadline())
        .expect_err("zombie leader must not mint as its own member");
    if leader_listed {
        assert!(err.contains("zombie"), "unexpected refusal: {err}");
    } else {
        assert!(
            err.contains("not a live member"),
            "unexpected refusal: {err}"
        );
    }
    drop(member);
    drop(group);
    // Phases 3-5: a reaped member — gone from the task list, group alive.
    let self_tgid = std::process::id();
    let original_self = Arc::new(PidPin::open(self_tgid).expect("self pins"));
    let worker = WaitingThread::spawn();
    let member = RetainedGroupMember::acquire(
        &original_self,
        worker.tid,
        &owner,
        &mut budget,
        test_deadline(),
    )
    .expect("live member mints");
    let dead_tid = worker.tid;
    let live_guard = member.open_map_files_dir().expect("guard opens while live");
    worker.kill_and_join();
    poll_thread_dead(self_tgid, dead_tid);
    let err = member
        .validate(test_deadline())
        .expect_err("reaped member must not validate");
    assert!(err.contains("no longer"), "unexpected refusal: {err}");
    // The guard stays open (the TGID directory outlives the thread), but
    // the unmapped low range has no identity (covers the lookup failure).
    assert!(
        live_guard.stat(0x1000, 0x2000).is_err(),
        "unmapped range has no identity"
    );
    drop(live_guard);
    // Held reads fail closed once the member is gone.
    assert!(
        member.read_exe_identity().is_none(),
        "dead member has no exe"
    );
    assert!(member.open_maps().is_err(), "dead member has no maps");
    assert!(
        member.open_map_files_dir().is_err(),
        "dead member has no map_files"
    );
    assert!(
        member.stat_map_file(0x1000, 0x2000).is_err(),
        "dead member stats nothing"
    );
    drop(member);
    let err = RetainedGroupMember::acquire(
        &original_self,
        dead_tid,
        &owner,
        &mut budget,
        test_deadline(),
    )
    .expect_err("reaped member must not mint");
    assert!(
        err.contains("not a live member"),
        "unexpected refusal: {err}"
    );
    // Phases 6-8: synthetic death between check and open (fake proc tree).
    let worker = WaitingThread::spawn();
    let (real_birth, _) = stat_birth_and_state(std::path::Path::new(&format!(
        "/proc/{self_tgid}/task/{}/stat",
        worker.tid
    )))
    .expect("real member stat reads");
    let fake = unique_workdir("fake-death");
    let fake_member = fake.join("member");
    std::fs::create_dir(&fake_member).expect("fake member dir creates");
    // The seam only serves the member-dir open now; the absolute pre-checks
    // read the real live worker.
    let open_fake = |_: &std::path::Path| open_dir_fd(&fake_member);
    write_fake_stat(&fake_member.join("stat"), worker.tid, real_birth, 'Z');
    write_fake_status(&fake_member.join("status"), self_tgid);
    let err = RetainedGroupMember::acquire_with_proc_opener(
        &original_self,
        worker.tid,
        &owner,
        &mut budget,
        test_deadline(),
        &open_fake,
    )
    .expect_err("zombie at open must not mint");
    assert!(err.contains("zombie"), "unexpected refusal: {err}");
    std::fs::remove_file(fake_member.join("stat")).expect("fake stat removes");
    let err = RetainedGroupMember::acquire_with_proc_opener(
        &original_self,
        worker.tid,
        &owner,
        &mut budget,
        test_deadline(),
        &open_fake,
    )
    .expect_err("vanished proof at open must not mint");
    assert!(err.contains("unreadable"), "unexpected refusal: {err}");
    write_fake_stat(&fake_member.join("stat"), worker.tid, real_birth, 'R');
    std::fs::remove_file(fake_member.join("status")).expect("fake status removes");
    let err = RetainedGroupMember::acquire_with_proc_opener(
        &original_self,
        worker.tid,
        &owner,
        &mut budget,
        test_deadline(),
        &open_fake,
    )
    .expect_err("vanished status at open must not mint");
    assert!(err.contains("unreadable"), "unexpected refusal: {err}");
    remove_workdir(&fake);
    let member = RetainedGroupMember::acquire(
        &original_self,
        worker.tid,
        &owner,
        &mut budget,
        test_deadline(),
    )
    .expect("real mint works after refused deaths");
    drop(member);
}

#[test]
fn retained_group_member_refuses_permission_failure() {
    let worker = WaitingThread::spawn();
    let original = Arc::new(PidPin::open(std::process::id()).expect("self pins"));
    let owner = test_owner();
    let mut work = test_budget();
    // The member-dir open fails with EACCES: mint refuses fail-closed.
    let err = RetainedGroupMember::acquire_with_proc_opener(
        &original,
        worker.tid,
        &owner,
        &mut work,
        test_deadline(),
        &|_| Err("opening member dir: permission denied (EACCES)".to_string()),
    )
    .expect_err("EACCES must not mint");
    assert!(err.contains("EACCES"), "unexpected refusal: {err}");
    // Nothing stuck: a real mint still works.
    let member =
        RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut work, test_deadline())
            .expect("real mint works after refusals");
    drop(member);
}

#[test]
fn retained_group_member_refuses_missing_original_pidfd() {
    let worker = WaitingThread::spawn();
    let tgid = std::process::id();
    let proc_only = Arc::new(PidPin::test_proc_only(tgid));
    let owner = test_owner();
    let mut work = test_budget();
    let err =
        RetainedGroupMember::acquire(&proc_only, worker.tid, &owner, &mut work, test_deadline())
            .expect_err("a pidfd-less original must not mint");
    assert!(err.contains("pidfd"), "unexpected refusal: {err}");
}

#[test]
fn retained_group_member_refuses_expired_deadline() {
    let worker = WaitingThread::spawn();
    let original = Arc::new(PidPin::open(std::process::id()).expect("self pins"));
    let owner = test_owner();
    let mut work = test_budget();
    let past = Instant::now() - Duration::from_secs(1);
    let err = RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut work, past)
        .expect_err("expired deadline must not mint");
    assert!(err.contains("deadline"), "unexpected refusal: {err}");
    let member =
        RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut work, test_deadline())
            .expect("live deadline mints");
    let err = member
        .validate(past)
        .expect_err("expired deadline must not validate");
    assert!(err.contains("deadline"), "unexpected refusal: {err}");
    drop(member);
}

#[test]
fn retained_group_member_refuses_zero_headroom() {
    let worker = WaitingThread::spawn();
    let original = Arc::new(PidPin::open(std::process::id()).expect("self pins"));
    // Phase 1: no FD headroom at all.
    let bare = ReservationOwner::new(SegmentPolicy::from_headroom(0, 0, 0));
    let mut work = test_budget();
    let err =
        RetainedGroupMember::acquire(&original, worker.tid, &bare, &mut work, test_deadline())
            .expect_err("zero FD headroom must not mint");
    assert_eq!(err, FD_RESOURCE_REASON);
    // Phase 2: no work headroom at all.
    let owner = test_owner();
    let mut empty = CaptureWorkBudget::with_work_ceiling(0);
    let err =
        RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut empty, test_deadline())
            .expect_err("zero work headroom must not mint");
    assert_eq!(err, WORK_CEILING_REASON);
}

#[test]
fn retained_group_member_refuses_fd_exhaustion_and_cleans_up() {
    if !ensure_quiescent_child(
        "discovery::retained_member::tests::retained_group_member_refuses_fd_exhaustion_and_cleans_up",
    ) {
        return;
    }
    let worker = WaitingThread::spawn();
    let original = Arc::new(PidPin::open(std::process::id()).expect("self pins"));
    // One retained slot and one worker pair: from_headroom(9, 1, 1).
    let tight = ReservationOwner::new(SegmentPolicy::from_headroom(9, 1, 1));
    let mut work = test_budget();
    // Phase 1: the only retained slot is held elsewhere.
    let held_pin = tight.batch().pin().expect("one retained slot exists");
    let before = fd_count();
    let err =
        RetainedGroupMember::acquire(&original, worker.tid, &tight, &mut work, test_deadline())
            .expect_err("exhausted retained class must not mint");
    assert_eq!(err, FD_RESOURCE_REASON);
    assert_eq!(fd_count(), before, "refusal opens nothing");
    drop(held_pin);
    // Phase 2: the worker pair is held elsewhere.
    let held_io = tight.batch().transient().expect("one worker pair exists");
    let before = fd_count();
    let err =
        RetainedGroupMember::acquire(&original, worker.tid, &tight, &mut work, test_deadline())
            .expect_err("exhausted worker class must not mint");
    assert_eq!(err, FD_RESOURCE_REASON);
    assert_eq!(fd_count(), before, "refusal opens nothing");
    drop(held_io);
    // Phase 3: a live member's reads and validation refuse under exhaustion.
    let member =
        RetainedGroupMember::acquire(&original, worker.tid, &tight, &mut work, test_deadline())
            .expect("mint works once leases return");
    let held_io = tight.batch().transient().expect("worker pair exists");
    let before = fd_count();
    assert!(
        member.read_exe_identity().is_none(),
        "exhausted reads fail closed"
    );
    let maps_err = member
        .open_maps()
        .expect_err("exhausted maps fail closed")
        .to_string();
    assert_eq!(maps_err, FD_RESOURCE_REASON);
    assert!(
        member.open_map_files_dir().is_err(),
        "exhausted map_files fails closed"
    );
    assert!(
        member.stat_map_file(0x1000, 0x2000).is_err(),
        "exhausted range stats fail closed"
    );
    let err = member
        .validate(test_deadline())
        .expect_err("exhausted validate refuses");
    assert_eq!(err, FD_RESOURCE_REASON);
    assert_eq!(fd_count(), before, "refused reads open nothing");
    drop(held_io);
    assert!(
        member.read_exe_identity().is_some(),
        "reads work once leases return"
    );
    member
        .validate(test_deadline())
        .expect("validate works once leases return");
    drop(member);
}

#[test]
fn retained_group_member_rejects_same_binary_nonleader_exec() {
    let work = unique_workdir("exec");
    let mut child = spawn_python_child(EXEC_SCRIPT, &work);
    let tgid = child.id();
    wait_for_file(&work.join("ready"), "worker ready");
    let tid = read_tid_file(&work.join("ready"));
    assert_ne!(tid, tgid, "worker is a nonleader thread");
    let original = Arc::new(PidPin::open(tgid).expect("python child pins"));
    let (leader0, _) = stat_birth_and_state(std::path::Path::new(&format!("/proc/{tgid}/stat")))
        .expect("leader stat reads");
    let (member0, _) = stat_birth_and_state(std::path::Path::new(&format!(
        "/proc/{tgid}/task/{tid}/stat"
    )))
    .expect("member stat reads");
    assert_ne!(
        leader0, member0,
        "50ms spacing lands on distinct USER_HZ ticks"
    );
    let exe0 = std::fs::metadata(format!("/proc/{tgid}/exe")).expect("pre-exec exe stats");
    let owner = test_owner();
    let mut budget = test_budget();
    let member = RetainedGroupMember::acquire(&original, tid, &owner, &mut budget, test_deadline())
        .expect("pre-exec member mints");
    assert_eq!(member.test_recorded_births(), (member0, leader0));
    member
        .validate(test_deadline())
        .expect("pre-exec member validates");
    std::fs::write(work.join("go"), "go").expect("go writes");
    // The worker execs the same binary from the nonleader; the exec'd image
    // acks with `execed`. The kernel preserves the TGID birth across the
    // exec (process identity stays stable), so the invalidation signal is the
    // TID exchange alone: the old member is gone.
    wait_for_file(&work.join("execed"), "exec landed");
    let (leader1, _) = stat_birth_and_state(std::path::Path::new(&format!("/proc/{tgid}/stat")))
        .expect("post-exec leader stat reads");
    assert_eq!(
        leader1, leader0,
        "kernel preserves TGID birth across nonleader exec"
    );
    let exe1 = std::fs::metadata(format!("/proc/{tgid}/exe")).expect("post-exec exe stats");
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!(
        (exe1.dev(), exe1.ino()),
        (exe0.dev(), exe0.ino()),
        "exec kept the same binary"
    );
    let mut tasks: Vec<String> = std::fs::read_dir(format!("/proc/{tgid}/task"))
        .expect("task lists")
        .map(|entry| {
            entry
                .expect("entry reads")
                .file_name()
                .into_string()
                .expect("name decodes")
        })
        .collect();
    tasks.sort();
    assert_eq!(tasks, vec![tgid.to_string()], "only the new leader remains");
    let err = member
        .validate(test_deadline())
        .expect_err("post-exec member must not validate");
    assert!(err.contains("no longer"), "unexpected refusal: {err}");
    drop(member);
    let err = RetainedGroupMember::acquire(&original, tid, &owner, &mut budget, test_deadline())
        .expect_err("exchanged TID must not mint");
    assert!(
        err.contains("not a live member"),
        "unexpected refusal: {err}"
    );
    // Same (tgid, birth): the new leader mints as the same generation, so
    // post-exec custody keeps working (consistent with `PidPin::still_the_same`).
    let member =
        RetainedGroupMember::acquire(&original, tgid, &owner, &mut budget, test_deadline())
            .expect("post-exec leader mints as the same generation");
    member
        .validate(test_deadline())
        .expect("post-exec leader validates");
    drop(member);
    child.kill().expect("post-exec child dies");
    let _ = child.wait();
    remove_workdir(&work);
}

#[test]
fn retained_group_member_rejects_mid_proof_replacement() {
    let worker = WaitingThread::spawn();
    let original = Arc::new(PidPin::open(std::process::id()).expect("self pins"));
    let owner = test_owner();
    let mut work = test_budget();
    let member =
        RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut work, test_deadline())
            .expect("first mint works");
    // A second mint while the proof is live fails — the original Arc stays
    // the only authority for this slot.
    let err =
        RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut work, test_deadline())
            .expect_err("re-acquire mid-proof must fail");
    assert!(
        err.contains("already retained"),
        "unexpected refusal: {err}"
    );
    // Without the original Arc the member authorizes nothing.
    drop(original);
    let err = member
        .validate(test_deadline())
        .expect_err("released original authorizes nothing");
    assert!(err.contains("original"), "unexpected refusal: {err}");
    let err = member
        .selector()
        .expect_err("released original selects nothing");
    assert!(err.contains("original"), "unexpected refusal: {err}");
    drop(member);
    // Once the proof drops, the same generation mints again.
    let original = Arc::new(PidPin::open(std::process::id()).expect("self pins"));
    let member =
        RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut work, test_deadline())
            .expect("mint works after the earlier proof dropped");
    member
        .validate(test_deadline())
        .expect("re-minted member validates");
    drop(member);
}

/// An opener that opens the real directory, then kills the worker (a raced
/// death strictly after the open, converged before returning) so the
/// post-open bracket is deterministic.
fn kill_after_open<'a>(
    worker: &'a RefCell<Option<WaitingThread>>,
    tgid: u32,
) -> impl Fn(&std::path::Path) -> Result<OwnedFd, String> + 'a {
    move |path: &std::path::Path| {
        let dir = open_dir_fd(path)?;
        if let Some(victim) = worker.borrow_mut().take() {
            let tid = victim.tid;
            victim.kill_and_join();
            poll_thread_dead(tgid, tid);
        }
        Ok(dir)
    }
}

/// The first file-backed executable range of this process, for range stats
/// that must reach the map_files entry itself.
fn self_executable_file_range() -> (u64, u64) {
    let maps = std::fs::read_to_string("/proc/self/maps").expect("self maps read");
    maps.lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let addrs = parts.next()?;
            let perms = parts.next()?;
            if perms.as_bytes().get(2) != Some(&b'x') || !line.contains('/') {
                return None;
            }
            let (start, end) = addrs.split_once('-')?;
            Some((
                u64::from_str_radix(start, 16).ok()?,
                u64::from_str_radix(end, 16).ok()?,
            ))
        })
        .expect("one file-backed executable range exists")
}

#[test]
fn retained_group_member_reproves_map_files_open_and_stat() {
    if !ensure_quiescent_child(
        "discovery::retained_member::tests::retained_group_member_reproves_map_files_open_and_stat",
    ) {
        return;
    }
    let tgid = std::process::id();
    let original = Arc::new(PidPin::open(tgid).expect("self pins"));
    let owner = test_owner();
    let mut work = test_budget();
    let (start, end) = self_executable_file_range();
    // Phase A: a death raced between the pre-open proof and the open must
    // refuse the directory (never serve a reused TGID's map_files).
    let worker = WaitingThread::spawn();
    let member =
        RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut work, test_deadline())
            .expect("live member mints");
    let victim = RefCell::new(Some(worker));
    let opener = kill_after_open(&victim, tgid);
    let before = fd_count();
    let err = match member.open_map_files_dir_with_opener(&opener) {
        Ok(_) => panic!("raced death must refuse the directory"),
        Err(err) => err,
    };
    assert!(err.contains("no longer"), "unexpected refusal: {err}");
    assert_eq!(
        fd_count(),
        before,
        "refused open closes the raced directory"
    );
    drop(member);
    // Phase B: the same raced death refuses the one-shot range stat.
    let worker = WaitingThread::spawn();
    let member =
        RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut work, test_deadline())
            .expect("live member mints");
    let victim = RefCell::new(Some(worker));
    let opener = kill_after_open(&victim, tgid);
    let before = fd_count();
    let err = member
        .stat_map_file_with_opener(start, end, &opener)
        .expect_err("raced death must refuse the range stat");
    assert!(err.contains("no longer"), "unexpected refusal: {err}");
    assert_eq!(
        fd_count(),
        before,
        "refused stat closes the raced directory"
    );
    drop(member);
    // Phase C: a death between the open and the stat refuses even though
    // the guard opened while live (the proof runs even when the stat
    // itself fails, so the custody refusal dominates a stale lookup).
    let worker = WaitingThread::spawn();
    let tid = worker.tid;
    let member = RetainedGroupMember::acquire(&original, tid, &owner, &mut work, test_deadline())
        .expect("live member mints");
    let guard = member.open_map_files_dir().expect("guard opens while live");
    worker.kill_and_join();
    poll_thread_dead(tgid, tid);
    let before = fd_count();
    let err = member
        .test_stat_guarded(&guard, start, end)
        .expect_err("dead member serves no range identity");
    assert!(err.contains("no longer"), "unexpected refusal: {err}");
    assert_eq!(fd_count(), before, "refused stat opens nothing");
    drop(guard);
    drop(member);
}

#[test]
fn retained_group_member_selector_refuses_fd_exhaustion() {
    if !ensure_quiescent_child(
        "discovery::retained_member::tests::retained_group_member_selector_refuses_fd_exhaustion",
    ) {
        return;
    }
    let worker = WaitingThread::spawn();
    let original = Arc::new(PidPin::open(std::process::id()).expect("self pins"));
    let tight = ReservationOwner::new(SegmentPolicy::from_headroom(9, 1, 1));
    let mut work = test_budget();
    let member =
        RetainedGroupMember::acquire(&original, worker.tid, &tight, &mut work, test_deadline())
            .expect("mint works with headroom");
    member.selector().expect("selector works with headroom");
    let held_io = tight.batch().transient().expect("worker pair exists");
    let before = fd_count();
    let err = member
        .selector()
        .expect_err("exhausted selector refuses like its siblings");
    assert_eq!(err, FD_RESOURCE_REASON);
    assert_eq!(fd_count(), before, "refused selector opens nothing");
    drop(held_io);
    member
        .selector()
        .expect("selector works once leases return");
    drop(member);
}

#[test]
fn retained_group_member_tgkill_gate_detects_live_and_reaped_threads() {
    use super::thread_alive_in_group;
    let worker = WaitingThread::spawn();
    let tgid = std::process::id();
    assert!(
        thread_alive_in_group(tgid, worker.tid),
        "live worker reads alive"
    );
    let child_a = PausingChild::spawn();
    let child_b = PausingChild::spawn();
    assert!(
        thread_alive_in_group(child_a.pid, child_a.pid),
        "live child leader reads alive"
    );
    assert!(
        !thread_alive_in_group(child_a.pid, child_b.pid),
        "a tid outside the group reads dead"
    );
    let dead_tid = worker.tid;
    worker.kill_and_join();
    poll_thread_dead(tgid, dead_tid);
    assert!(
        !thread_alive_in_group(tgid, dead_tid),
        "reaped tid reads dead"
    );
}

#[test]
fn retained_group_member_map_files_dir_uses_survivor_tid_directory() {
    let worker = WaitingThread::spawn();
    let tgid = std::process::id();
    let tid = worker.tid;
    assert_ne!(tid, tgid, "worker is a nonleader thread");
    let original = Arc::new(PidPin::open(tgid).expect("self pins"));
    let owner = test_owner();
    let mut work = test_budget();
    let member = RetainedGroupMember::acquire(&original, tid, &owner, &mut work, test_deadline())
        .expect("live member mints");
    let seen = RefCell::new(Vec::new());
    let capturing = |path: &std::path::Path| {
        seen.borrow_mut().push(path.to_path_buf());
        open_dir_fd(path)
    };
    let guard = member
        .open_map_files_dir_with_opener(&capturing)
        .expect("member map_files opens");
    drop(guard);
    let opened = seen.borrow();
    assert_eq!(opened.len(), 1, "one directory open, got {opened:?}");
    assert_eq!(
        opened[0],
        std::path::PathBuf::from(format!("/proc/{tid}")),
        "map_files opens through the survivor TID directory, not the TGID one"
    );
    drop(member);
}

#[test]
fn retained_group_member_map_file_stat_uses_survivor_tid_directory() {
    let worker = WaitingThread::spawn();
    let tgid = std::process::id();
    let tid = worker.tid;
    assert_ne!(tid, tgid, "worker is a nonleader thread");
    let original = Arc::new(PidPin::open(tgid).expect("self pins"));
    let owner = test_owner();
    let mut work = test_budget();
    let member = RetainedGroupMember::acquire(&original, tid, &owner, &mut work, test_deadline())
        .expect("live member mints");
    let (start, end) = self_executable_file_range();
    let seen = RefCell::new(Vec::new());
    let capturing = |path: &std::path::Path| {
        seen.borrow_mut().push(path.to_path_buf());
        open_dir_fd(path)
    };
    match member.stat_map_file_with_opener(start, end, &capturing) {
        Ok(identity) => {
            assert_ne!(identity.dev.word(), 0, "file-backed range has a device");
            assert_ne!(identity.ino, 0, "file-backed range has an inode");
        }
        Err(error) => {
            assert!(
                error.contains("not permitted"),
                "map_files refusal is EPERM, got: {error}"
            );
        }
    }
    let opened = seen.borrow();
    assert_eq!(opened.len(), 1, "one directory open, got {opened:?}");
    assert_eq!(
        opened[0],
        std::path::PathBuf::from(format!("/proc/{tid}")),
        "range stat opens through the survivor TID directory, not the TGID one"
    );
    drop(member);
}

#[test]
fn retained_group_member_zombie_survivor_serves_tid_map_files() {
    // A zombie leader's TGID mm is gone: its maps are empty and its
    // map_files serves nothing (EACCES unprivileged, ESRCH entries
    // privileged), while the survivor TID directory serves the shared
    // mm. The open needs no privilege; the stat reports EPERM (not
    // ESRCH) when unprivileged and the identity when privileged.
    let group = ZombieLeaderGroup::spawn();
    let tgid = group.tgid;
    let tid = group.survivor;
    assert_ne!(tid, tgid, "survivor is a nonleader thread");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if main_thread_finished(tgid) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "leader never reached zombie state"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let tgid_maps = std::fs::read_to_string(format!("/proc/{tgid}/maps")).expect("tgid maps read");
    assert!(tgid_maps.is_empty(), "zombie leader maps are empty");
    let tid_maps = std::fs::read_to_string(format!("/proc/{tid}/maps")).expect("tid maps read");
    assert!(!tid_maps.is_empty(), "survivor TID maps are not empty");
    let original = Arc::new(PidPin::open(tgid).expect("zombie group pins"));
    let owner = test_owner();
    let mut work = test_budget();
    let member = RetainedGroupMember::acquire(&original, tid, &owner, &mut work, test_deadline())
        .expect("zombie-leader survivor mints");
    let guard = member
        .open_map_files_dir()
        .expect("zombie survivor map_files opens");
    let mut maps = member.open_maps().expect("zombie survivor maps open");
    let mut text = String::new();
    maps.read_to_string(&mut text).expect("maps read");
    drop(maps);
    let (start, end) = text
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let addrs = parts.next()?;
            let perms = parts.next()?;
            if perms.as_bytes().get(2) != Some(&b'x') || !line.contains('/') {
                return None;
            }
            let (start, end) = addrs.split_once('-')?;
            Some((
                u64::from_str_radix(start, 16).ok()?,
                u64::from_str_radix(end, 16).ok()?,
            ))
        })
        .expect("one file-backed executable range exists");
    match member.stat_map_file(start, end) {
        Ok(identity) => {
            assert_ne!(identity.dev.word(), 0, "file-backed range has a device");
            assert_ne!(identity.ino, 0, "file-backed range has an inode");
            assert_eq!(
                guard.stat(start, end).expect("guard range stats"),
                identity,
                "guard and direct reads agree"
            );
        }
        Err(error) => {
            assert!(
                error.contains("not permitted"),
                "zombie survivor stat is EPERM when unprivileged, got: {error}"
            );
            assert!(guard.stat(start, end).is_err(), "guard fails closed too");
        }
    }
    drop(guard);
    drop(member);
}
