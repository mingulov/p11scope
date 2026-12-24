
/// A re-list that passes while the group died underneath refuses raced:
/// the scripted re-list returns the lone survivor (a passing set), but
/// the kill inside the closure empties the group first, so the pidfd
/// re-check after the re-list — not the admission — wins. Without that
/// check this admits a dead group, so the `Raced` assert is the test.
#[test]
fn cold_admission_relist_passing_but_group_died_refuses_raced() {
    use crate::discovery::caller_registry::{ColdRefusal, cold_admit_member_with_relist};
    use crate::process::PidPin;
    use std::sync::Arc;
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert_lone_survivor(&group);
    let pin = Arc::new(PidPin::open(group.tgid).expect("cold pin opens"));
    // The closure kills the group and waits for the pidfd to report
    // death (monotonic, polled like every seam death wait), then
    // returns the passing set: the first listing and the mint read the
    // live survivor, only the post-mint world is dead.
    let killer = Arc::clone(&pin);
    let survivor = group.survivor;
    let tgid = group.tgid;
    let mut work = CaptureWorkBudget::default();
    match cold_admit_member_with_relist(&pin, &mut work, &mut |listed| {
        assert_eq!(listed, tgid, "the re-list names the same group");
        // SAFETY: SIGKILL to our own fixture group; Drop reaps it.
        unsafe {
            libc::kill(tgid as libc::pid_t, libc::SIGKILL);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while killer.still_the_same() {
            assert!(
                Instant::now() < deadline,
                "killed group {tgid} never reported dead"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        Ok(vec![survivor])
    }) {
        Err(ColdRefusal::Raced) => {}
        Err(other) => panic!("a group dead under a passing re-list refuses raced, got {other:?}"),
        Ok(_) => panic!("a group dead under a passing re-list never admits"),
    }
    assert!(
        !pin.still_the_same(),
        "the twin really killed the group it refused"
    );
}

/// A raced cold proof refuses with its own reason — never the generic
/// "no live process (it exited)" text, which is false for a live group.
/// The race is a held mint slot (deterministic, no timing): while the
/// pre-mint holds the survivor slot, admission refuses raced; the
/// control drops the pre-mint and the same group cold-admits, proving
/// the refusal was the race, not death.
#[test]
fn cold_admission_raced_refusal_names_the_race_not_an_exit() {
    use crate::discovery::caller_registry::{ImageAuthority, cold_admit_member};
    use crate::process::PidPin;
    use std::sync::Arc;
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert_lone_survivor(&group);
    let pin = Arc::new(PidPin::open(group.tgid).expect("cold pin opens"));
    let mut work = CaptureWorkBudget::default();
    let held = cold_admit_member(&pin, &mut work).expect("the pre-mint holds the survivor slot");
    let mut adapter = cold_caller_adapter();
    let error = adapter
        .admit(group.tgid, ImageAuthority::ScanPinned, 10)
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("admission raced a thread change"),
        "a raced proof names the race, got {message}"
    );
    assert!(
        !message.contains("exited") && !message.contains("no live process"),
        "a raced proof never claims the group exited, got {message}"
    );
    assert!(
        adapter.live_id(group.tgid).is_none(),
        "a raced proof admits nothing"
    );
    // Control: release the slot and the same group cold-admits.
    drop(held);
    drop(pin);
    let mut adapter = cold_caller_adapter();
    let id = adapter
        .admit(group.tgid, ImageAuthority::ScanPinned, 20)
        .expect("the same group cold-admits once the race clears");
    assert_eq!(
        adapter.record(id).expect("cold record retained").pid,
        group.tgid
    );
}

/// A cold-minted member handed into the confirm routes the confirm
/// through the survivor. Routing — not just carriage — is pinned with
/// the work budget: the handed path spends 0 mint units while an
/// ordinary mint spends 1 (listing) + 4 (mint), so with the ceiling set
/// to the handed prepare's own spend only the handed path can still
/// carry. Non-vacuity: while the handed member lives, its slot refuses
/// a fresh mint. A handoff for another pid drops and cannot carry under
/// the handed ceiling (control).
#[test]
fn cold_member_handoff_routes_confirm_through_survivor() {
    use crate::discovery::caller_registry::{cold_admit_member, cold_member_owner};
    use crate::discovery::retained_member::RetainedGroupMember;
    use crate::process::PidPin;
    use std::sync::Arc;
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert_lone_survivor(&group);
    // Cold-mint outside the confirm, from a duplicated pin (never a
    // numeric reopen), and hand it in; the hander's own Arc drops, so
    // only the handed minter sustains the member from here on.
    let pin = Arc::new(PidPin::open(group.tgid).expect("cold pin opens"));
    let mut work = CaptureWorkBudget::default();
    let minted = cold_admit_member(&pin, &mut work).expect("cold mints outside the confirm");
    let rival = Arc::new(pin.try_clone().expect("rival dup"));
    let mut rival_work = CaptureWorkBudget::default();
    let rival_owner = cold_member_owner();
    let rival_deadline = Instant::now() + Duration::from_secs(10);
    assert!(
        RetainedGroupMember::acquire(
            &rival,
            group.survivor,
            &rival_owner,
            &mut rival_work,
            rival_deadline
        )
        .is_err(),
        "the handed slot refuses a fresh mint"
    );
    let mut io = OsConfirmIo::default();
    io.hand_cold_member(group.tgid, minted);
    drop(pin);
    drop(rival);
    let mut budget = CaptureWorkBudget::default();
    let prepared = prepare_confirmation(&mut io, group.tgid, &BTreeSet::new(), &mut budget, None)
        .expect("the handed confirm prepares");
    let selector = prepared
        .member
        .as_ref()
        .expect("prepare carries the handed survivor")
        .selector()
        .expect("carried member selects");
    assert_eq!(selector.tgid(), group.tgid);
    assert_eq!(selector.tid(), group.survivor);
    // The handed path spends 0 mint units, so this ceiling admits no
    // fresh mint (an ordinary mint needs 1 for the listing plus 4 for
    // the mint itself). Pinned at 0 — not just measured — so a dropped
    // handoff cannot inflate the ceiling by silently re-minting: a
    // re-mint would spend 5 here and fail this assert first.
    let handed_spend = budget.work_units_count();
    assert_eq!(
        handed_spend, 0,
        "the handed prepare spends no mint units (a silent re-mint would spend 5)"
    );
    drop(prepared);
    drop(io);
    // Routing pin: under a ceiling of exactly the handed spend, the
    // matching handoff still carries (only the 0-mint-unit handed path
    // fits; a dropped handoff would need 5 more units for a fresh mint).
    // The survivor parks in `pause()` on frozen post-exec mappings, so
    // the maps spend cannot drift between these back-to-back prepares.
    let pin = Arc::new(PidPin::open(group.tgid).expect("second cold pin opens"));
    let mut work = CaptureWorkBudget::default();
    let minted = cold_admit_member(&pin, &mut work).expect("second cold mint");
    let mut io = OsConfirmIo::default();
    io.hand_cold_member(group.tgid, minted);
    drop(pin);
    let mut budget = CaptureWorkBudget::with_work_ceiling(handed_spend);
    let prepared = prepare_confirmation(&mut io, group.tgid, &BTreeSet::new(), &mut budget, None)
        .expect("the handed path fits its own ceiling");
    let selector = prepared
        .member
        .as_ref()
        .expect("the handed path carries under its own ceiling")
        .selector()
        .expect("carried member selects");
    assert_eq!(selector.tgid(), group.tgid);
    assert_eq!(selector.tid(), group.survivor);
    drop(prepared);
    drop(io);
    // Control: a handoff for another pid drops, and the fallback mint
    // cannot carry under the handed ceiling (it needs 5 more units) —
    // while a wrongly accepted handoff WOULD carry (0 mint units).
    let pin = Arc::new(PidPin::open(group.tgid).expect("third cold pin opens"));
    let mut work = CaptureWorkBudget::default();
    let minted = cold_admit_member(&pin, &mut work).expect("third cold mint");
    let mut io = OsConfirmIo::default();
    io.hand_cold_member(group.tgid.wrapping_add(1), minted);
    drop(pin);
    let mut budget = CaptureWorkBudget::with_work_ceiling(handed_spend);
    if let Ok(prepared) =
        prepare_confirmation(&mut io, group.tgid, &BTreeSet::new(), &mut budget, None)
    {
        assert!(
            prepared.member.is_none(),
            "a dropped handoff carries nothing under the handed ceiling"
        );
    }
}

/// A zombie-leader group whose view the test opens while the leader
/// still lives: the forked child re-execs this test binary in helper
/// mode, and the helper blocks on a pipe until released, then
/// raw-clones one survivor (reusing the survivor entry point, which
/// reports its TID over the pipe) and exits its leader thread. Killed
/// and reaped on drop.
struct WarmViewZombie {
    tgid: u32,
    survivor: u32,
}

/// The blocked child before release: closing the pipes or killing
/// the group releases it. Dropped without release on early failure.
/// Two single-direction pipes — a parent-to-child go pipe plus a
/// survivor-to-parent TID pipe — so no read can consume its own
/// side's write.
struct BlockedChild {
    tgid: u32,
    go_write: libc::c_int,
    tid_read: libc::c_int,
}

impl BlockedChild {
    fn fork() -> Self {
        let (mut go, mut tid) = ([0; 2], [0; 2]);
        // SAFETY: two valid two-element arrays for pipe2.
        assert_eq!(unsafe { libc::pipe2(go.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        assert_eq!(unsafe { libc::pipe2(tid.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe2 just returned these owned fds; owned from creation
        // so a fork failure cannot strand them.
        let go_read = unsafe { OwnedFd::from_raw_fd(go[0]) };
        let go_write = unsafe { OwnedFd::from_raw_fd(go[1]) };
        let tid_read = unsafe { OwnedFd::from_raw_fd(tid[0]) };
        let tid_write = unsafe { OwnedFd::from_raw_fd(tid[1]) };
        // The survivor's parent-death owner, stored before the fork it
        // inherits (see `SURVIVOR_OWNER_PID`) and carried explicitly
        // across the exec (the exec wipes the store, so the helper must
        // never sample `getppid`).
        let owner = std::process::id();
        crate::fixture_guard::SURVIVOR_OWNER_PID.store(owner, std::sync::atomic::Ordering::Release);
        let bundle = HelperExec::with_vars(&[
            b"P11SCOPE_D4Z_MODE=blocked".to_vec(),
            format!("P11SCOPE_D4Z_GOFD={}", go_read.as_raw_fd()).into_bytes(),
            format!("P11SCOPE_D4Z_TIDFD={}", tid_write.as_raw_fd()).into_bytes(),
            format!("P11SCOPE_D4Z_OWNER={owner}").into_bytes(),
        ]);
        let go_read_fd = go_read.as_raw_fd();
        let go_write_fd = go_write.as_raw_fd();
        let tid_read_fd = tid_read.as_raw_fd();
        let tid_write_fd = tid_write.as_raw_fd();
        // SAFETY: the child only arms parent death, closes pipe ends,
        // clears CLOEXEC on its inherited copies, and execs the helper
        // bundle; no allocator, no pthread, no locks.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "blocked fork failed");
        if pid == 0 {
            // SAFETY: post-fork child state for `exec_child`.
            unsafe {
                bundle.exec_child(
                    owner,
                    &[go_read_fd, tid_write_fd],
                    &[go_write_fd, tid_read_fd],
                );
            }
        }
        // The parent keeps one end of each pipe; the struct takes them raw
        // (its Drop closes exactly these on every path).
        drop(go_read);
        drop(tid_write);
        Self {
            tgid: pid as u32,
            go_write: go_write.into_raw_fd(),
            tid_read: tid_read.into_raw_fd(),
        }
    }

    /// Release the child: one go byte, then the survivor's TID report.
    /// Waits until the leader reads Z.
    fn release(self) -> WarmViewZombie {
        // SAFETY: writing one go byte down the go pipe.
        assert_eq!(
            unsafe { libc::write(self.go_write, [1u8].as_ptr().cast(), 1) },
            1,
            "the go byte lands"
        );
        let mut tid_bytes = [0u8; 4];
        let mut done = 0;
        while done < tid_bytes.len() {
            // SAFETY: reading into a valid stack buffer; EOF (a dead
            // child) fails loud instead of hanging.
            let got = unsafe {
                libc::read(
                    self.tid_read,
                    tid_bytes.as_mut_ptr().add(done).cast(),
                    tid_bytes.len() - done,
                )
            };
            assert!(got > 0, "the survivor never reported its tid");
            done += got as usize;
        }
        // SAFETY: both ends served their single transfer.
        unsafe {
            libc::close(self.go_write);
            libc::close(self.tid_read);
        }
        let group = WarmViewZombie {
            tgid: self.tgid,
            survivor: u32::from_ne_bytes(tid_bytes),
        };
        std::mem::forget(self);
        wait_leader_zombie(group.tgid);
        group
    }
}

impl Drop for BlockedChild {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.go_write);
            libc::close(self.tid_read);
            libc::kill(self.tgid as libc::pid_t, libc::SIGKILL);
            let mut status = 0;
            while libc::waitpid(self.tgid as libc::pid_t, &mut status, 0) < 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::ECHILD) {
                    break;
                }
                assert_eq!(err, Some(libc::EINTR));
            }
        }
    }
}

impl Drop for WarmViewZombie {
    fn drop(&mut self) {
        unsafe {
            // SIGKILL to the TGID stops the survivor; the leader is dead.
            libc::kill(self.tgid as libc::pid_t, libc::SIGKILL);
            let mut status = 0;
            while libc::waitpid(self.tgid as libc::pid_t, &mut status, 0) < 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::ECHILD) {
                    break;
                }
                assert_eq!(err, Some(libc::EINTR));
            }
        }
    }
}

/// A zombie-leader group must die with its spawner: without the
/// survivor's parent-death arm the parked survivor keeps the group
/// alive forever once its spawner is gone (this covers `spawn`,
/// `spawn_two` and `spawn_inner`: one clone entry). A helper thread
/// plays the spawner; only the arm can kill the forgotten group.
#[test]
fn zombie_leader_group_dies_with_spawning_thread() {
    let recorded = std::thread::spawn(|| {
        let group = ZombieLeaderGroup::spawn();
        let start = crate::process::process_start_time(group.tgid)
            .expect("the group leader has a start time");
        let recorded = vec![(group.tgid, start)];
        std::mem::forget(group);
        recorded
    })
    .join()
    .expect("the spawner thread joins");
    let survivors =
        crate::fixture_guard::poll_descendants_gone(&recorded, std::time::Duration::from_secs(2));
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        survivors.is_empty(),
        "the zombie-leader group {recorded:?} outlived its spawner"
    );
}

/// A zombie mapper group must die with its spawner: without the
/// survivor's parent-death arm the parked survivor keeps the group
/// alive forever once its spawner is gone. A helper thread plays the
/// spawner; only the arm can kill the forgotten group.
#[test]
fn zombie_mapper_group_dies_with_spawning_thread() {
    // The mapped fixture stays alive until the test ends.
    let (recorded, _dir) = std::thread::spawn(|| {
        let dir = tempfile::tempdir().expect("mapper fixture tempdir creates");
        let held = dir.path().join("held");
        std::fs::write(&held, b"mapper-group startups\n").expect("held fixture writes");
        let group = ZombieMapperGroup::spawn(&held, true);
        let start = crate::process::process_start_time(group.tgid)
            .expect("the group leader has a start time");
        let recorded = vec![(group.tgid, start)];
        std::mem::forget(group);
        (recorded, dir)
    })
    .join()
    .expect("the spawner thread joins");
    let survivors =
        crate::fixture_guard::poll_descendants_gone(&recorded, std::time::Duration::from_secs(2));
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        survivors.is_empty(),
        "the zombie mapper group {recorded:?} outlived its spawner"
    );
}

/// A helper-held zombie must die with its spawner: both the parking
/// helper and the inner survivor need their own parent-death arm, or
/// one of the two parks forever once the spawner is gone. A helper
/// thread plays the spawner; only the arms can kill the forgotten
/// helper and group.
#[test]
fn helper_held_zombie_dies_with_spawning_thread() {
    let recorded = std::thread::spawn(|| {
        let group = HelperHeldZombie::spawn();
        let helper_start =
            crate::process::process_start_time(group.helper).expect("the helper has a start time");
        let leader_start = crate::process::process_start_time(group.tgid)
            .expect("the group leader has a start time");
        let recorded = vec![(group.helper, helper_start), (group.tgid, leader_start)];
        std::mem::forget(group);
        recorded
    })
    .join()
    .expect("the spawner thread joins");
    let survivors =
        crate::fixture_guard::poll_descendants_gone(&recorded, std::time::Duration::from_secs(2));
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        survivors.is_empty(),
        "the helper-held zombie {recorded:?} outlived its spawner"
    );
}

/// A go-gated zombie group must die with its spawner: without the
/// survivor's parent-death arm the parked survivor keeps the group
/// alive forever once its spawner is gone. A helper thread plays the
/// spawner; only the arm can kill the forgotten group.
#[test]
fn blocked_child_group_dies_with_spawning_thread() {
    let recorded = std::thread::spawn(|| {
        let group = BlockedChild::fork().release();
        let start = crate::process::process_start_time(group.tgid)
            .expect("the group leader has a start time");
        let recorded = vec![(group.tgid, start)];
        std::mem::forget(group);
        recorded
    })
    .join()
    .expect("the spawner thread joins");
    let survivors =
        crate::fixture_guard::poll_descendants_gone(&recorded, std::time::Duration::from_secs(2));
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        survivors.is_empty(),
        "the go-gated zombie group {recorded:?} outlived its spawner"
    );
}

/// A view retained from while the leader lived scans the survivor's
/// maps after the leader exits instead of exiting. Control: once the
/// whole group dies, the same view exits again.
#[test]
fn retained_view_scans_survivor_maps_after_leader_exit() {
    use crate::discovery::hooks::HookRegistry;
    use crate::discovery::scan::{
        CaptureWorkBudget, ScanOutcome, ScanRequest, scan_process_view_without_memory,
    };
    use crate::process::{ProcessView, ProcessViewId};
    let blocked = BlockedChild::fork();
    let tgid = blocked.tgid;
    let view = ProcessView::open(ProcessViewId::for_test(7499), tgid).expect("a warm view opens while alive");
    let group = blocked.release();
    assert_eq!(group.tgid, tgid);
    assert_ne!(group.survivor, tgid, "the survivor is a nonleader");
    let hooks = HookRegistry::builtin();
    let request = ScanRequest {
        pid: tgid,
        hints: &[],
        hooks: &hooks,
    };
    let mut budget = CaptureWorkBudget::default();
    let outcome = scan_process_view_without_memory(&request, &view, &mut budget)
        .expect("the retained view scans past the leader exit");
    assert!(
        matches!(outcome, ScanOutcome::Scanned { .. }),
        "survivor maps scan, not an exit: {outcome:?}"
    );
    // Control: once the whole group dies, the same view exits again.
    unsafe {
        libc::kill(tgid as libc::pid_t, libc::SIGKILL);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while view.still_the_same() {
        assert!(
            Instant::now() < deadline,
            "the killed group never read dead"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let mut budget = CaptureWorkBudget::default();
    let error = scan_process_view_without_memory(&request, &view, &mut budget).unwrap_err();
    assert!(
        error.contains("exited before discovery"),
        "dead groups still exit the scan: {error}"
    );
}

/// State letter of a live pid from `/proc/<pid>/status` (`R`, `S`, `T`,
/// `Z`, ...), or `None` when the pid is gone.
fn d4_early_proc_state(pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

/// Parent pid of a live pid from `/proc/<pid>/status`, or `None`.
fn d4_early_proc_ppid(pid: u32) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            return rest.trim().parse().ok();
        }
    }
    None
}

/// Wait until `pid` shows state `want` (`T`, `Z`, ...). Panics past the
/// deadline (the caller cleans up its own pids before asserting).
fn d4_early_wait_state(pid: u32, want: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if d4_early_proc_state(pid)
            .as_deref()
            .is_some_and(|state| state.starts_with(want))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "pid {pid} never reached state {want}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Whether the thread group still holds a live non-leader task in `S`.
/// A parked survivor reads `S`; the dead leader reads `Z` or is absent
/// from the listing (kernel-dependent).
fn d4_early_has_parked_survivor(tgid: u32) -> bool {
    let Ok(entries) = std::fs::read_dir(format!("/proc/{tgid}/task")) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(tid): Result<u32, _> = entry.file_name().to_string_lossy().parse() else {
            continue;
        };
        if tid == tgid {
            continue;
        }
        let path = format!("/proc/{tgid}/task/{tid}/status");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("State:")
                && rest.trim().starts_with('S')
            {
                return true;
            }
        }
    }
    false
}

/// Best-effort SIGKILL of `pid` only when its start time still matches
/// `start` (never a reused pid number). Never panics.
fn d4_early_kill_if_match(pid: u32, start: u64) {
    if crate::process::process_start_time(pid).is_ok_and(|birth| birth == start) {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
    }
}

/// Poll until `pid` is gone or recycled (its start time differs from
/// `start`). Returns true when gone.
fn d4_early_gone(pid: u32, start: u64, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while crate::process::process_start_time(pid).is_ok_and(|birth| birth == start) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

/// Read exactly 8 bytes (two LE u32 pids) from `fd`. Returns `None` on
/// EOF before 8 bytes (the spawner failed without reporting).
fn d4_early_read_pids(fd: libc::c_int) -> Option<(u32, u32)> {
    let mut report = [0u8; 8];
    let mut done = 0;
    while done < report.len() {
        // SAFETY: reading into a valid stack buffer.
        let got = unsafe {
            libc::read(
                fd,
                report.as_mut_ptr().add(done).cast(),
                report.len() - done,
            )
        };
        if got == 0 {
            return None;
        }
        assert!(got > 0, "the spawner report read failed");
        done += got as usize;
    }
    let fixture = u32::from_ne_bytes(report[0..4].try_into().expect("fixture bytes"));
    let peer = u32::from_ne_bytes(report[4..8].try_into().expect("peer bytes"));
    Some((fixture, peer))
}

/// Early spawner death before the helper exec must leave no parked
/// survivor, even when a peer holds the TID report reader open so the
/// writer cannot hit EPIPE. The spawner forks the fixture (which stops
/// before exec), forks a peer holding the report read end, reports both
/// pids, then parks; the test kills the spawner, checks adoption,
/// resumes the fixture, and requires the fixture to exit rather than
/// park a survivor against the adopter.
#[test]
fn zombie_leader_early_spawner_death_leaves_no_survivor() {
    let (mut channel, mut report) = ([0; 2], [0; 2]);
    // SAFETY: two valid two-element arrays for pipe2.
    assert_eq!(
        unsafe { libc::pipe2(channel.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    assert_eq!(
        unsafe { libc::pipe2(report.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    // SAFETY: pipe2 just returned these owned fds.
    let channel_read = unsafe { OwnedFd::from_raw_fd(channel[0]) };
    let channel_write = unsafe { OwnedFd::from_raw_fd(channel[1]) };
    // SAFETY: pipe2 just returned these owned fds.
    let report_read = unsafe { OwnedFd::from_raw_fd(report[0]) };
    let report_write = unsafe { OwnedFd::from_raw_fd(report[1]) };
    let bundle = HelperExec::with_vars(&[
        b"P11SCOPE_D4Z_MODE=leader".to_vec(),
        format!("P11SCOPE_D4Z_WFD={}", report_write.as_raw_fd()).into_bytes(),
        b"P11SCOPE_D4Z_COUNT=1".to_vec(),
        format!("P11SCOPE_D4Z_OWNER={:010}", 0).into_bytes(),
    ]);
    let cr = channel_read.as_raw_fd();
    let cw = channel_write.as_raw_fd();
    let rr = report_read.as_raw_fd();
    let rw = report_write.as_raw_fd();
    // The placeholder owner value the spawner patches with its own pid
    // (10 zero-padded digits, NUL preserved). Computed before the fork so
    // the child only writes bytes.
    let owner_value_ptr = {
        let prefix = b"P11SCOPE_D4Z_OWNER=".len();
        // SAFETY: the bundle just built the placeholder owner var at index 3.
        unsafe { bundle.env[3].as_ptr().add(prefix) as *mut u8 }
    };
    // SAFETY: the spawner child below only uses async-signal-safe calls
    // (fork, kill, close, write, pause, exec) on inherited fds and the
    // pre-built bundle; it never allocates, never panics, never returns.
    let spawner = unsafe { libc::fork() };
    assert!(spawner >= 0, "spawner fork failed");
    if spawner == 0 {
        unsafe {
            let me = libc::getpid() as u32;
            let mut digits = [b'0'; 10];
            let mut value = me;
            for slot in digits.iter_mut().rev() {
                *slot = b'0' + (value % 10) as u8;
                value /= 10;
            }
            core::ptr::copy_nonoverlapping(digits.as_ptr(), owner_value_ptr, 10);
            let spawner_pid = me;
            let fixture = libc::fork();
            if fixture < 0 {
                libc::_exit(90);
            }
            if fixture == 0 {
                libc::kill(libc::getpid(), libc::SIGSTOP);
                let keep = [rw];
                let drop_ends = [rr];
                bundle.exec_child(spawner_pid, &keep, &drop_ends);
            }
            let peer = libc::fork();
            if peer < 0 {
                libc::kill(fixture, libc::SIGKILL);
                libc::_exit(91);
            }
            if peer == 0 {
                libc::close(cw);
                libc::close(cr);
                libc::close(rw);
                libc::kill(libc::getpid(), libc::SIGSTOP);
                loop {
                    libc::pause();
                }
            }
            libc::close(cr);
            libc::close(rw);
            let mut pids = [0u8; 8];
            pids[0..4].copy_from_slice(&(fixture as u32).to_ne_bytes());
            pids[4..8].copy_from_slice(&(peer as u32).to_ne_bytes());
            let mut written = 0;
            while written < pids.len() {
                let done = libc::write(cw, pids.as_ptr().add(written).cast(), pids.len() - written);
                if done <= 0 {
                    libc::kill(fixture, libc::SIGKILL);
                    libc::kill(peer, libc::SIGKILL);
                    libc::_exit(92);
                }
                written += done as usize;
            }
            libc::close(cw);
            loop {
                libc::pause();
            }
        }
    }
    let spawner = spawner as u32;
    drop(report_read);
    drop(report_write);
    drop(channel_write);
    let Some((fixture, peer)) = d4_early_read_pids(cr) else {
        let mut status = 0;
        unsafe {
            libc::waitpid(spawner as libc::pid_t, &mut status, 0);
        }
        panic!("the spawner never reported its fixture and peer");
    };
    // SAFETY: the read end served its single report.
    unsafe {
        libc::close(cr);
    }
    std::mem::forget(channel_read);
    let fixture_start =
        crate::process::process_start_time(fixture).expect("the stopped fixture has a start time");
    let peer_start =
        crate::process::process_start_time(peer).expect("the stopped peer has a start time");
    d4_early_wait_state(fixture, "T", Duration::from_secs(10));
    d4_early_wait_state(peer, "T", Duration::from_secs(10));
    assert_eq!(
        d4_early_proc_ppid(fixture),
        Some(spawner),
        "the fixture parents to the live spawner before the kill"
    );
    // SAFETY: signals only the owned spawner pid.
    unsafe {
        libc::kill(spawner as libc::pid_t, libc::SIGKILL);
    }
    let mut status = 0;
    // SAFETY: blocking reap of the SIGKILLed spawner; EINTR retries.
    loop {
        let waited = unsafe { libc::waitpid(spawner as libc::pid_t, &mut status, 0) };
        if waited == spawner as libc::pid_t {
            break;
        }
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINTR)
        );
    }
    assert_ne!(
        d4_early_proc_ppid(fixture),
        Some(spawner),
        "the fixture reparented away from the dead spawner"
    );
    // SAFETY: resumes only the recorded fixture pid.
    unsafe {
        libc::kill(fixture as libc::pid_t, libc::SIGCONT);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut parked = false;
    let mut gone = false;
    while Instant::now() < deadline {
        if crate::process::process_start_time(fixture).is_ok_and(|birth| birth != fixture_start)
            || crate::process::process_start_time(fixture).is_err()
        {
            gone = true;
            break;
        }
        if d4_early_proc_state(fixture)
            .as_deref()
            .is_some_and(|state| state.starts_with('Z'))
            && d4_early_has_parked_survivor(fixture)
        {
            parked = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    d4_early_kill_if_match(peer, peer_start);
    d4_early_kill_if_match(fixture, fixture_start);
    assert!(
        d4_early_gone(peer, peer_start, Duration::from_secs(5)),
        "the peer {peer} never died in cleanup"
    );
    assert!(
        d4_early_gone(fixture, fixture_start, Duration::from_secs(5)),
        "the fixture {fixture} never died in cleanup"
    );
    assert!(!parked, "the fixture parked a survivor against its adopter");
    assert!(gone, "the fixture neither exited nor parked a survivor");
}
