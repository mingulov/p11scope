
impl Drop for HeldChild {
    fn drop(&mut self) {
        // SAFETY: this unprivileged fixture owns this live, unreaped child.
        unsafe {
            libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(self.pid as libc::pid_t, &mut status, 0);
        }
    }
}

/// Spawn `sleep 600` through a raw fork whose child blocks pre-exec until
/// release: immediately after this returns, the child is provably still a
/// fork of the test runner (the ready byte was consumed). A
/// `Command::pre_exec` gate cannot do this — it forces the fork path whose
/// error pipe makes `spawn` block until the exec — and plain `spawn` only
/// wins the pre-exec race under load (0/2000 locally, fatal on hosted CI run
/// 37422857664).
fn spawn_held_sleep_child() -> HeldChild {
    let program = std::ffi::CString::new("sleep").unwrap();
    let arg0 = std::ffi::CString::new("sleep").unwrap();
    let arg1 = std::ffi::CString::new("600").unwrap();
    let argv = [arg0.as_ptr(), arg1.as_ptr(), std::ptr::null()];
    let mut ready = [0 as libc::c_int; 2];
    let mut release = [0 as libc::c_int; 2];
    // SAFETY: pipe2 writes both fds on success; CLOEXEC keeps them out of
    // the exec'd image.
    assert_eq!(
        unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "ready pipe failed: {}",
        std::io::Error::last_os_error()
    );
    assert_eq!(
        unsafe { libc::pipe2(release.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "release pipe failed: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: fork in a multithreaded binary. The child calls only
    // async-signal-safe functions before the exec (prctl, getppid, close,
    // read, write, execvp) and `_exit(127)` if the exec fails; it never
    // returns to test code, runs no destructors, and touches no allocator
    // state. All pointers are parent C strings, valid across the fork.
    let owner = std::process::id();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
    if pid == 0 {
        unsafe {
            // Parent-death guard (same body as
            // `crate::fixture_guard::DieWithParent`): a test that dies
            // mid-hold must not strand the sleeper.
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                libc::_exit(127);
            }
            if libc::getppid() != owner as libc::pid_t {
                libc::_exit(127);
            }
            libc::close(ready[0]);
            libc::close(release[1]);
            let byte = [1u8];
            // The ready byte cannot block: the pipe is empty.
            libc::write(ready[1], byte.as_ptr() as *const _, 1);
            libc::close(ready[1]);
            // Block until the parent's release byte arrives, or EOF if the
            // parent died without releasing: either way the child proceeds
            // to a harmless `sleep`. Interrupted reads retry; any other
            // outcome proceeds to exec rather than hanging.
            let mut gate = [0u8; 1];
            loop {
                let got = libc::read(release[0], gate.as_mut_ptr() as *mut _, 1);
                if got == 1 || got == 0 {
                    break;
                }
                if got == -1 && *libc::__errno_location() == libc::EINTR {
                    continue;
                }
                break;
            }
            libc::close(release[0]);
            libc::execvp(program.as_ptr(), argv.as_ptr());
            libc::_exit(127);
        }
    }
    // SAFETY: the parent owns these fresh pipe ends; closing the ends it
    // never uses lets EOF report a dead child instead of hanging.
    unsafe {
        libc::close(ready[1]);
        libc::close(release[0]);
    }
    // Bound the wait with a poll: a stuck child must fail loudly, never
    // hang the suite; interrupted polls retry inside the helper.
    let readable = system_scope_poll_fd(ready[0], std::time::Duration::from_secs(30))
        .unwrap_or_else(|error| panic!("held child {pid} readiness poll failed: {error}"));
    let mut byte = [0u8; 1];
    // SAFETY: `ready[0]` is the parent's live read end.
    let read = if readable {
        loop {
            let got = unsafe { libc::read(ready[0], byte.as_mut_ptr() as *mut _, 1) };
            if got == 1 || got == 0 {
                break got;
            }
            if got == -1
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            break got;
        }
    } else {
        -2
    };
    // SAFETY: the ready byte was consumed (or the child is dead); the read
    // end is no longer needed.
    unsafe {
        libc::close(ready[0]);
    }
    if read != 1 {
        // SAFETY: this unprivileged fixture owns this live, unreaped child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
            libc::close(release[1]);
        }
        panic!("held child {pid} died before its ready byte (read={read})");
    }
    // SAFETY: `release[1]` is a fresh pipe end this process owns; `File`
    // closes it on drop, which is the release signal.
    let release = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(release[1]) };
    HeldChild {
        pid: pid as u32,
        release: Some(release),
    }
}

/// A forked-but-never-exec'd child that inherits every fd (astra A4):
/// models a concurrent test's `SwapChild` outliving the release. Killed
/// and reaped on drop; exits on its own after 600 s if drop never runs.
struct FdInheritor {
    pid: libc::pid_t,
}

impl FdInheritor {
    fn spawn() -> Self {
        let mut ready = [0 as libc::c_int; 2];
        // SAFETY: pipe2 writes both fds on success; CLOEXEC keeps them
        // out of any exec'd image.
        assert_eq!(
            unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) },
            0,
            "ready pipe failed: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: fork in a multithreaded binary. The child calls only
        // async-signal-safe functions (prctl, getppid, write, close,
        // nanosleep on a stack timespec, _exit) and never returns to
        // test code.
        let owner = std::process::id();
        let pid = unsafe { libc::fork() };
        assert!(
            pid >= 0,
            "inheritor fork failed: {}",
            std::io::Error::last_os_error()
        );
        if pid == 0 {
            unsafe {
                libc::close(ready[0]);
                // Parent-death guard (same body as
                // `crate::fixture_guard::DieWithParent`): a test that dies
                // abruptly must not strand the sleeping child.
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                    libc::_exit(127);
                }
                if libc::getppid() != owner as libc::pid_t {
                    libc::_exit(127);
                }
                // Readiness: the parent returns only after this write, so
                // a returned child is always armed. Without it, the
                // spawner thread can exit before the child arms, and the
                // `getppid` recheck cannot observe thread death, so the
                // child misses its death signal and sleeps on.
                let byte = [1u8];
                if libc::write(ready[1], byte.as_ptr().cast(), byte.len()) != byte.len() as isize {
                    libc::_exit(127);
                }
                libc::close(ready[1]);
                let delay = libc::timespec {
                    tv_sec: 600,
                    tv_nsec: 0,
                };
                libc::nanosleep(&delay, std::ptr::null_mut());
                libc::_exit(0);
            }
        }
        // SAFETY: the parent owns the read end; one byte proves the child
        // armed before this returns. A child that died first closes its
        // ends, so a short read ends as EOF, never a hang.
        unsafe {
            libc::close(ready[1]);
        }
        let mut byte = [0u8; 1];
        loop {
            // SAFETY: `read` into the live stack buffer.
            let got = unsafe { libc::read(ready[0], byte.as_mut_ptr().cast(), byte.len()) };
            if got == byte.len() as isize {
                break;
            }
            if got == 0 {
                panic!("inheritor child died before arming");
            }
            if got < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                panic!("inheritor readiness read failed: {error}");
            }
        }
        // SAFETY: the readiness byte was consumed; the read end served
        // its single byte.
        unsafe {
            libc::close(ready[0]);
        }
        Self { pid }
    }
}

impl Drop for FdInheritor {
    fn drop(&mut self) {
        // SAFETY: this unprivileged fixture owns this live, unreaped child.
        unsafe {
            libc::kill(self.pid, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(self.pid, &mut status, 0);
        }
    }
}

/// Prove a reaped fd-inheriting child's death cause from its wait
/// status: disappearance alone is vacuous (a 600 s sleep that expired
/// naturally while the test thread stalled also disappears), so only a
/// parent-death SIGKILL passes. Panics with a named reason otherwise.
fn assert_fd_inheritor_killed_by_parent_death(status: i32) {
    // The wait-status macros are safe to call.
    let by_signal = libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL;
    assert!(
        by_signal,
        "fd-inheritor death cause vacuous: the child was not SIGKILLed by its parent-death arm (status {status})"
    );
}

/// A forked fd-inheriting child must die with its spawner: without the
/// parent-death arm it sleeps its whole 600 s once its spawner is gone.
/// A helper thread plays the spawner; only the arm can kill the
/// forgotten child.
#[test]
fn fd_inheritor_dies_with_spawning_thread() {
    let recorded = std::thread::spawn(|| {
        let child = FdInheritor::spawn();
        let pid = child.pid as u32;
        let start =
            crate::process::process_start_time(pid).expect("the inheriting child has a start time");
        let recorded = vec![(pid, start)];
        std::mem::forget(child);
        recorded
    })
    .join()
    .expect("the spawner thread joins");
    // Reap the forgotten child here instead of polling for
    // disappearance: the reap status proves HOW it died, while the
    // shared poll reaps and discards that evidence.
    let pid = recorded[0].0;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut status = 0;
    let mut reaped = false;
    while !reaped && std::time::Instant::now() < deadline {
        // SAFETY: reaps only our own forgotten child; `WNOHANG` never
        // blocks.
        let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
        if waited == pid as libc::pid_t {
            reaped = true;
        } else if waited < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
        {
            panic!(
                "fd-inheritor reap failed: waitpid({pid}) returned {waited} ({})",
                std::io::Error::last_os_error()
            );
        } else {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        reaped,
        "the fd-inheriting child {recorded:?} outlived its spawner"
    );
    assert_fd_inheritor_killed_by_parent_death(status);
}

/// The death-cause proof fails loudly on a natural exit: a child that
/// `_exit(0)`s on its own must trip the vacuous-cause panic, never pass.
#[test]
fn fd_inheritor_cause_proof_rejects_a_natural_exit() {
    // SAFETY: fork in a multithreaded binary; the child only exits.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "probe fork failed");
    if pid == 0 {
        unsafe { libc::_exit(0) };
    }
    // Reap the probe to capture a genuine natural-exit status, then the
    // proof must reject it loudly.
    let mut status = 0;
    // SAFETY: blocking reap of our own probe child.
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid, "the probe child reaps");
    let loud = std::panic::catch_unwind(|| assert_fd_inheritor_killed_by_parent_death(status));
    assert!(
        loud.is_err(),
        "a naturally-exited child must fail the death-cause proof"
    );
}

/// Astra A4: `O_CLOEXEC` does not cross fork, so a concurrent test's
/// forked-but-never-exec'd child inherits the release writer; an EOF-close
/// release would hang until that child exits. The explicit release byte
/// wakes the held child regardless of unrelated inheritors.
#[test]
fn held_child_release_byte_ignores_unrelated_inheritors() {
    let mut child = spawn_held_sleep_child();
    let pid = child.pid();
    let _inheritor = FdInheritor::spawn();
    let test_image = std::env::current_exe().unwrap();
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    assert_eq!(exe, test_image, "the held child exec'd before release");
    child.release();
    wait_for_child_exec(pid);
    let image = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    assert_ne!(
        image, test_image,
        "release did not exec the held child past the inheritor"
    );
}

/// Dev-flake regression (hosted CI run 37422857664): the helper snapshotted
/// a freshly spawned child before it exec'd and returned the TEST RUNNER's
/// own mappings — including transiently dlopened `/tmp/.tmp*/provider.so`
/// fixtures — which then vanished before pin time (ENOENT `Skipped`). The
/// child below is provably pre-exec when the helper runs, so the old code
/// deterministically returned the test binary as its first module. The
/// settled helper never returns test-runner mappings, and the settled child
/// maps its own image.
#[test]
fn child_provider_modules_waits_for_exec_settle() {
    let mut child = spawn_held_sleep_child();
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(3), pid).unwrap();
    let modules = child_provider_modules_with_held_child(&view, &mut child);
    let test_image = std::env::current_exe().unwrap();
    assert!(
        modules
            .iter()
            .all(|module| Path::new(&module.path) != test_image),
        "pre-exec garbage: the helper returned test-runner mappings: {modules:?}"
    );
    let image = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    assert!(
        modules
            .iter()
            .any(|module| Path::new(&module.path) == image),
        "the settled child maps its own image {image:?}: {modules:?}"
    );
}

/// `entries` endpoints of one heuristic table at `0x1000, 0x1008, …` of
/// `module`'s own object.
fn with_endpoints(mut module: ScannedModule, entries: u32) -> ScannedModule {
    let table = module.tables[0].clone();
    module.tables = vec![ScannedTable {
        entries: (0..entries)
            .map(|entry| ScannedEntry {
                name: "C_Sign",
                object: module.key,
                object_path: module.path.clone(),
                file_offset: 0x1000 + u64::from(entry) * 8,
            })
            .collect(),
        ..table
    }];
    module
}

/// PC-1 (A row 1-04). Every ordinary process exit in a cgroup or system
/// capture queues a conservative replay, which rebuilds the plan from every
/// still-listed module with additions closed. A listed endpoint that is not
/// active — its attach failed, or a closed tick blocked it — was allocated a
/// fresh capture-lifetime cell by every such replay and deactivated unlinked
/// in the same breath. Under churn that burned the whole slot budget: the
/// replays kept draining, but a provider that fit the active slots many times
/// over was then refused for the rest of the capture. A candidate whose
/// additions never ran gives its unlinked cells back.
#[test]
fn conservative_replays_under_churn_never_burn_capacity() {
    let capacity = p11scope_ebpf_common::MAX_SLOTS;
    // Sized so the reserve-free ceiling still holds busy + its 30 retries +
    // the later 50-endpoint provider: PC-1's positive must stay visible.
    let ceiling = capacity - plan::shared_scope_reserve(capacity as usize) as u32;
    // Custody before readiness: the spawn is constructed inside the
    // guard, so custody precedes the fallible settle wait below.
    let _reap = ChildReaper(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    wait_sleep_child_settled(_reap.0.id());
    let view = ProcessView::open(ProcessViewId::for_test(3), _reap.0.id()).unwrap();
    let modules = child_provider_modules(&view);
    let busy = with_endpoints(modules[0].clone(), ceiling - 80);
    let late = with_endpoints(modules[1].clone(), 50);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.view_table.ids.set_next(4);
    engine.view_table.views.push(view);
    let pins = pin_test_modules(&engine.view_table.views[0], std::slice::from_ref(&busy));
    let candidate = engine
        .live_candidate(pins, vec![busy.clone()], Vec::new())
        .unwrap();
    let mut session = ScriptedSession::default();
    // Thirty of the busy provider's attaches fail: listed, not active.
    session.fail_target_slots(0..30);
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();
    assert!(outcome.accepted());
    session.fail_target_slots([]);
    let allocated = engine.publish.plan.slots.len();
    assert_eq!(allocated, ceiling as usize - 80);
    assert_eq!(engine.publish.plan.active_slot_count(), allocated - 30);

    // Churn: an ambient process with no modules exits, again and again.
    for exit in 0..8 {
        engine.retire.pending_retirements.insert(ProcessViewId::for_test(100 + exit));
        engine.replay_pending_conservative(
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        );
        assert!(
            engine.retire.pending_retirements.is_empty(),
            "exit {exit}: the replay drained its retirement"
        );
        assert_eq!(
            engine.publish.plan.slots.len(),
            allocated,
            "exit {exit}: a replay with additions closed allocates nothing"
        );
    }
    // The 30 cells are failed attaches whose endpoints are still listed:
    // they are retried, not churn. Every replay admits the re-listed
    // endpoints with additions closed and withdraws the unlinked cells
    // again, so no provider is refused and no slot is burned.
    assert!(
        engine.publish.plan.modules_skipped.is_empty(),
        "a retried addition is not a refusal: {:?}",
        engine.publish.plan.modules_skipped
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        allocated,
        "a replay with additions closed allocates nothing"
    );

    // PC-1's positive: a later provider that fits is admitted, and the busy
    // provider's re-listed endpoints attach again.
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(
        &engine.view_table.views[0],
        std::slice::from_ref(&late),
    ));
    let candidate = engine
        .live_candidate(pins, vec![busy, late], skipped)
        .unwrap();
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();
    assert!(outcome.accepted());
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.path.contains("libc.so.6")),
        "the later provider that fits is admitted: {:?}",
        engine
            .publish.plan
            .modules
            .iter()
            .map(|module| &module.path)
            .collect::<Vec<_>>()
    );
    assert!(
        !engine
            .publish.plan
            .modules_skipped
            .iter()
            .any(|skip| skip.reason.contains("are reserved")),
        "no provider meets a reserve refusal here: {:?}",
        engine.publish.plan.modules_skipped
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        allocated + 80,
        "the 30 retried endpoints and the 50-endpoint provider are allocated"
    );
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        allocated - 30 + 80,
        "every admitted endpoint is active"
    );
}

/// I3 engine twin: the named reserve arms on endpoints that departed, not on
/// failed attaches. A named plan filled to `capacity - 100` has 30 unlinked
/// cells whose endpoints are still listed; the next candidate re-lists them
/// beside a 50-endpoint newcomer. The newcomer fits the raw budget
/// (`capacity - 100 + 30 + 50 < capacity`), but the old `retired > 0`
/// trigger armed the reserve at `capacity - reserve` and refused both the
/// retries and the newcomer. Under the departed-churn trigger the still
/// listed retries are not churn and the capture admits them.
#[test]
fn named_reserve_ignores_failed_attaches_across_conservative_replays() {
    let capacity = p11scope_ebpf_common::MAX_SLOTS;
    // Custody before readiness: the spawn is constructed inside the
    // guard, so custody precedes the fallible settle wait below.
    let _reap = ChildReaper(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    wait_sleep_child_settled(_reap.0.id());
    let view = ProcessView::open(ProcessViewId::for_test(3), _reap.0.id()).unwrap();
    let modules = child_provider_modules(&view);
    let busy = with_endpoints(modules[0].clone(), capacity - 100);
    let late = with_endpoints(modules[1].clone(), 50);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(view.pid());
    engine.view_table.ids.set_next(4);
    engine.view_table.views.push(view);
    assert_eq!(
        engine.admission_scope(),
        plan::AdmissionScope::Named,
        "a pid capture admits first-come"
    );
    let pins = pin_test_modules(&engine.view_table.views[0], std::slice::from_ref(&busy));
    let candidate = engine
        .live_candidate(pins, vec![busy.clone()], Vec::new())
        .unwrap();
    let mut session = ScriptedSession::default();
    // Thirty of the busy provider's attaches fail: listed, not active.
    session.fail_target_slots(0..30);
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();
    assert!(outcome.accepted());
    session.fail_target_slots([]);
    let allocated = engine.publish.plan.slots.len();
    assert_eq!(allocated, capacity as usize - 100);
    assert_eq!(engine.publish.plan.active_slot_count(), allocated - 30);

    // Churn: an ambient process with no modules exits, again and again. The
    // failed attaches are still listed, so a replay with additions closed
    // allocates nothing.
    for exit in 0..8 {
        engine.retire.pending_retirements.insert(ProcessViewId::for_test(100 + exit));
        engine.replay_pending_conservative(
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        );
        assert_eq!(
            engine.publish.plan.slots.len(),
            allocated,
            "exit {exit}: a replay with additions closed allocates nothing"
        );
    }

    // The retried endpoints and the newcomer fit the raw budget with no
    // departed endpoint: the named reserve must stay unarmed.
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(
        &engine.view_table.views[0],
        std::slice::from_ref(&late),
    ));
    let candidate = engine
        .live_candidate(pins, vec![busy, late], skipped)
        .unwrap();
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();
    assert!(outcome.accepted());
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.path.contains("libc.so.6")),
        "the newcomer that fits the raw budget is admitted: {:?}",
        engine
            .publish.plan
            .modules
            .iter()
            .map(|module| &module.path)
            .collect::<Vec<_>>()
    );
    assert!(
        !engine
            .publish.plan
            .modules_skipped
            .iter()
            .any(|skip| skip.reason.contains("are reserved")),
        "still-listed retries do not arm the named reserve: {:?}",
        engine.publish.plan.modules_skipped
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        allocated + 80,
        "the 30 retried endpoints and the 50-endpoint newcomer are allocated"
    );
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        allocated - 30 + 80,
        "every admitted endpoint is active"
    );
}

/// Kills and reaps its child when dropped.
struct ChildReaper(std::process::Child);

impl Drop for ChildReaper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// O2 / GrowthOmission engine twin: at `capacity - 100`, a rebuilt snapshot
/// whose whole new module object would push the capture-lifetime allocation
/// past the budget must return a counted named refusal from the extension
/// seam `live_candidate` uses, keeping every retire and active cell — never
/// the fatal capacity branch.
#[test]
fn live_extension_at_capacity_refuses_a_whole_new_module_without_aborting() {
    let capacity = p11scope_ebpf_common::MAX_SLOTS;
    let (mut engine, raw) = engine_admitting_overlay(70, capacity - 100);
    assert_eq!(engine.publish.plan.slots.len(), capacity as usize - 100);
    assert_eq!(engine.publish.plan.active_slot_count(), capacity as usize - 100);
    // The kept subset must overlap the prior allocation and stay valid
    // on its own under both ceilings. Wide keeps the 0x1000-based helper
    // (512 cells landing on prior cells 512..1024; rebuilt 613 <= 2,112).
    // FULL's 412-cell prior ends before 0x1000, so FULL truncates the raw
    // 0-based scan instead (300 cells; rebuilt 401 <= 512). Either way
    // only the prior lifetime allocation overflows the extension.
    let kept_endpoints: u32 = if cfg!(feature = "wide-detailed-2112") {
        512
    } else {
        300
    };
    let kept = if cfg!(feature = "wide-detailed-2112") {
        with_endpoints(raw.clone(), kept_endpoints)
    } else {
        let mut kept = raw.clone();
        kept.tables[0].entries = overlay_entries(&raw, first_offsets(kept_endpoints));
        kept
    };
    let new = with_endpoints(overlay_module(overlay_key(71)), 101);
    let mut pins = engine.publish.pinned.clone();
    let mut new_pins = overlay_pins(&[(new.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut new_pins);
    let skipped = pins.absorb(new_pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let (modules, skipped) = bind_scanned_modules(&[kept, new.clone()], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let new_object = modules
        .iter()
        .find(|module| module.scanned.key == new.key)
        .map(|module| module.object)
        .expect("the new module is reconciled");
    let rebuilt = plan::build_from_reconciled_modules(&modules);
    assert_eq!(rebuilt.slots.len(), kept_endpoints as usize + 101);
    let delta = engine
        .publish.plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap_or_else(|error| {
            panic!("at capacity a whole new module is a counted refusal, not an abort: {error}")
        });
    assert_eq!(
        delta.retire.len(),
        capacity as usize - 100 - kept_endpoints as usize,
        "the prior cells outside the rebuilt snapshot retire"
    );
    assert!(
        delta.new.is_empty(),
        "the overflowing new object is dropped whole"
    );
    assert_eq!(engine.publish.plan.slots.len(), capacity as usize - 100);
    assert_eq!(engine.publish.plan.active_slot_count(), kept_endpoints as usize);
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .all(|slot| slot.object != new_object),
        "the new object owns no cell"
    );
    let refusals: Vec<_> = engine.publish.plan.refused_modules_typed().collect();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let (object, refused, kind) = refusals[0];
    assert_eq!(object, new_object);
    assert_eq!(refused.subject, new.path);
    assert_eq!(kind, plan::RefusalKind::CapacityWhole);
    assert_eq!(
        plan::whole_refusal_needed_count(&refused.reason),
        Some(101),
        "the refusal carries its counted demand: {}",
        refused.reason
    );
    assert_eq!(engine.publish.plan.modules_skipped.len(), 1);
    assert_eq!(engine.publish.plan.modules_skipped[0].subject, new.path);
}

/// Existing growth at capacity, engine paths: an already-admitted
/// provider that grows 101 endpoints past the lifetime budget omits its
/// fresh endpoints as a counted growth gap — through `live_candidate`
/// and the tick apply (merge routes it, the fallback stays quiet), and
/// through the extension seam directly on a fresh snapshot (the
/// fallback omits it) — never the fatal capacity branch.
#[test]
fn live_candidate_omits_existing_growth_at_capacity_without_aborting() {
    let capacity = p11scope_ebpf_common::MAX_SLOTS;
    let mut raw = overlay_module(overlay_key(70));
    raw.tables[0].live_return = true;
    let full = with_endpoints(raw.clone(), capacity - 100);
    let mut pins = overlay_pins(&[(raw.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let (modules, skipped) = bind_scanned_modules(std::slice::from_ref(&full), &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut engine = Engine::empty();
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    engine
        .view_table.views
        .push(ProcessView::open(raw.view, std::process::id()).unwrap());
    let view_id = engine.view_table.views[0].id();
    assert_eq!(engine.publish.plan.slots.len(), capacity as usize - 100);
    assert_eq!(engine.publish.plan.active_slot_count(), capacity as usize - 100);
    // Retire 68 cells: the lifetime budget stays spent while the live set
    // shrinks.
    let smaller = with_endpoints(raw.clone(), capacity - 100 - 68);
    let mut candidate = engine
        .live_candidate(engine.publish.pinned.clone(), vec![smaller], Vec::new())
        .unwrap();
    candidate.views.insert(view_id);
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(
            &mut ScriptedSession::default(),
            candidate,
            &mut additions_allowed,
            false,
            &[],
        )
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Accepted);
    assert_eq!(engine.publish.plan.slots.len(), capacity as usize - 100);
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        capacity as usize - 100 - 68
    );
    // Live path: merge omits the growth against the lifetime budget, the
    // tick accepts, and the extension fallback stays quiet.
    let grown = with_endpoints(raw.clone(), capacity - 100 - 68 + 101);
    let mut candidate = engine
        .live_candidate(engine.publish.pinned.clone(), vec![grown.clone()], Vec::new())
        .unwrap_or_else(|error| {
            panic!("existing growth is a counted omission, not an abort: {error}")
        });
    candidate.views.insert(view_id);
    assert_eq!(
        candidate.plan.modules_skipped.len(),
        1,
        "{:?}",
        candidate.plan.modules_skipped
    );
    let omission = &candidate.plan.modules_skipped[0];
    assert!(
        plan::is_growth_omission(&omission.reason),
        "existing growth omits: {}",
        omission.reason
    );
    assert_eq!(
        plan::growth_omitted_count(&omission.reason),
        Some(101),
        "the gap counts the fresh cells: {}",
        omission.reason
    );
    assert!(
        omission.reason.contains("kept its 1944 attached"),
        "the gap names the kept cells: {}",
        omission.reason
    );
    assert!(
        !omission.reason.contains("extend fallback fired"),
        "merge routes lifetime growth; the fallback stays quiet: {}",
        omission.reason
    );
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(
            &mut ScriptedSession::default(),
            candidate,
            &mut additions_allowed,
            false,
            &[],
        )
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Accepted);
    assert_eq!(engine.publish.plan.slots.len(), capacity as usize - 100);
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        capacity as usize - 100 - 68
    );
    // Extension seam directly: the same growth on a fresh snapshot omits
    // through the fallback instead of aborting.
    let mut pins = engine.publish.pinned.clone();
    let (modules, skipped) = bind_scanned_modules(std::slice::from_ref(&grown), &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let rebuilt = plan::build_from_reconciled_modules(&modules);
    assert_eq!(rebuilt.slots.len(), 2045);
    let delta = engine
        .publish.plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap_or_else(|error| {
            panic!("existing growth is a counted omission, not an abort: {error}")
        });
    assert!(delta.new.is_empty(), "no fresh cell attaches: {delta:?}");
    assert_eq!(engine.publish.plan.slots.len(), capacity as usize - 100);
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        capacity as usize - 100 - 68
    );
    assert_eq!(engine.publish.plan.modules_skipped.len(), 1);
    let omission = &engine.publish.plan.modules_skipped[0];
    assert!(
        plan::is_growth_omission(&omission.reason),
        "existing growth omits: {}",
        omission.reason
    );
    assert_eq!(
        plan::growth_omitted_count(&omission.reason),
        Some(101),
        "the gap counts the fresh cells: {}",
        omission.reason
    );
    assert!(
        omission.reason.contains("extend fallback fired"),
        "the seam gap says the fallback fired: {}",
        omission.reason
    );
}

#[test]
fn a_getter_that_the_user_named_is_counted_from_the_hook_too() {
    let (_fixture, _view, mut module, pins) = loaded_seed_provider();
    module.exports = vec!["seed_filler_10".into()];
    let mut engine = Engine::empty();
    engine
        .inputs
        .hooks
        .add_spec("seed_filler_10:interface")
        .unwrap();
    let candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );
    let seeds: Vec<_> = collected
        .count_only_seeds
        .iter()
        .map(|seed| seed.name)
        .collect();
    // The row is named by how the getter works, as for those of NSS.
    assert_eq!(seeds, ["C_GetInterface"]);
}
