
fn test_owner() -> ReservationOwner {
    ReservationOwner::new(SegmentPolicy::from_headroom(1024, 4, 16))
}

fn test_budget() -> CaptureWorkBudget {
    CaptureWorkBudget::default()
}

fn test_deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(usize::MAX, Iterator::count)
}

/// FD counts are process-global, so the twins that assert them re-run their
/// whole body in a quiescent single-test subprocess. Returns true in the child
/// (run the body), false after the parent verified one passed test.
fn ensure_quiescent_child(selector: &str) -> bool {
    crate::test_support::isolation::enter(selector, "retained-fd")
}

/// One in-process thread parked until released; always released and joined,
/// even on test failure, so no blocked thread outlives the test.
struct WaitingThread {
    tid: u32,
    release: Option<std::sync::mpsc::Sender<()>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl WaitingThread {
    fn spawn() -> Self {
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let tid = unsafe { libc::gettid() };
            let _ = tid_tx.send(tid as u32);
            let _ = release_rx.recv();
        });
        let tid = tid_rx.recv().expect("worker thread reports its tid");
        Self {
            tid,
            release: Some(release_tx),
            handle: Some(handle),
        }
    }

    /// Release the thread and reap it, so its TID is deterministically gone.
    fn kill_and_join(mut self) {
        drop(self.release.take());
        self.handle
            .take()
            .expect("join once")
            .join()
            .expect("worker thread joins");
    }
}

impl Drop for WaitingThread {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// A forked single-threaded child parked in `pause()`; SIGKILLed and reaped
/// on drop. The child only calls async-signal-safe `pause()`.
struct PausingChild {
    pid: u32,
}

impl PausingChild {
    fn spawn() -> Self {
        let mut ready = [0 as libc::c_int; 2];
        // SAFETY: two valid two-element arrays for pipe2.
        assert_eq!(
            unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) },
            0,
            "ready pipe failed"
        );
        // SAFETY: the child only calls async-signal-safe prctl, getppid,
        // write, close and pause() until killed.
        let owner = std::process::id();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            unsafe {
                libc::close(ready[0]);
                // Parent-death guard (same body as
                // `crate::fixture_guard::DieWithParent`): a test that dies
                // abruptly must not strand the parking child.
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
                // child misses its death signal and parks forever.
                let byte = [1u8];
                if libc::write(ready[1], byte.as_ptr().cast(), byte.len()) != byte.len() as isize {
                    libc::_exit(127);
                }
                libc::close(ready[1]);
                loop {
                    libc::pause();
                }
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
            // SAFETY: reading into a valid stack buffer.
            let got = unsafe { libc::read(ready[0], byte.as_mut_ptr().cast(), byte.len()) };
            if got == byte.len() as isize {
                break;
            }
            if got == 0 {
                panic!("parking child died before arming");
            }
            if got < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                panic!("parking child readiness read failed: {error}");
            }
        }
        // SAFETY: the readiness byte was consumed; the read end served
        // its single byte.
        unsafe {
            libc::close(ready[0]);
        }
        Self { pid: pid as u32 }
    }

    fn kill_and_reap(self) {
        let pid = self.pid as libc::pid_t;
        std::mem::forget(self);
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut status = 0;
            while libc::waitpid(pid, &mut status, 0) < 0 {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EINTR)
                );
            }
        }
    }
}

impl Drop for PausingChild {
    fn drop(&mut self) {
        unsafe {
            libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
            let mut status = 0;
            while libc::waitpid(self.pid as libc::pid_t, &mut status, 0) < 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::ECHILD) {
                    break;
                }
                assert_eq!(err, Some(libc::EINTR));
            }
        }
    }
}

/// The raw-clone survivor: reports its TID over the pipe (whose write end
/// arrives as the argument), then parks in `pause()`. Raw syscalls only;
/// this context shares the dead main's TLS slot, which nobody reads.
extern "C" fn clone_survivor_main(arg: *mut std::ffi::c_void) -> libc::c_int {
    // Parent-death guard (same body as
    // `crate::fixture_guard::DieWithParent`, with the owner from the
    // pre-fork store): a test that dies abruptly must not strand the
    // parking survivor. Async-signal-safe: atomic load, prctl, getppid.
    let owner = crate::fixture_guard::SURVIVOR_OWNER_PID.load(std::sync::atomic::Ordering::Acquire);
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
            libc::_exit(127);
        }
        if libc::getppid() != owner as libc::pid_t {
            libc::_exit(127);
        }
    }
    let wfd = arg as usize as libc::c_int;
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    let bytes = tid.to_ne_bytes();
    let mut written = 0;
    while written < bytes.len() {
        // SAFETY: writing the stack bytes to the pipe.
        let done = unsafe {
            libc::write(
                wfd,
                bytes.as_ptr().add(written).cast(),
                bytes.len() - written,
            )
        };
        if done <= 0 {
            unsafe {
                libc::syscall(libc::SYS_exit, 1);
            }
        }
        written += done as usize;
    }
    loop {
        unsafe {
            libc::pause();
        }
    }
}

/// A thread group whose leader is an unreaped zombie with one live survivor.
/// Built with raw syscalls only (fork-safe): the forked child raw-clones a
/// survivor thread into its group on the COW-inherited stack, then the
/// child's main exits its own thread via raw `exit(2)`. Killed and reaped
/// on drop.
struct ZombieLeaderGroup {
    tgid: u32,
    survivor: u32,
}

impl ZombieLeaderGroup {
    fn spawn() -> Self {
        let mut stack = Box::new([0u8; 65536]);
        // The heap top is 16-aligned (aligned base, multiple-of-16 size).
        let stack_top = stack.as_mut_ptr_range().end as *mut std::ffi::c_void;
        let (mut pipes, mut tid_bytes) = ([0; 2], [0u8; 4]);
        // SAFETY: two valid two-element arrays for pipe2.
        assert_eq!(
            unsafe { libc::pipe2(pipes.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // SAFETY: the child only makes raw syscalls (close, clone, exit) on
        // the COW-inherited stack and pipe; no allocator, no pthread, no locks.
        // The survivor's parent-death owner, stored before the fork it
        // inherits (see `SURVIVOR_OWNER_PID`).
        crate::fixture_guard::SURVIVOR_OWNER_PID
            .store(std::process::id(), std::sync::atomic::Ordering::Release);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            unsafe {
                libc::close(pipes[0]);
                const FLAGS: libc::c_int = libc::CLONE_VM
                    | libc::CLONE_FS
                    | libc::CLONE_FILES
                    | libc::CLONE_SIGHAND
                    | libc::CLONE_THREAD
                    | libc::CLONE_SYSVSEM;
                let cloned = libc::clone(
                    clone_survivor_main,
                    stack_top,
                    FLAGS,
                    pipes[1] as isize as *mut std::ffi::c_void,
                );
                if cloned < 0 {
                    libc::_exit(1);
                }
                // The main thread exits alone; the survivor keeps the group.
                libc::syscall(libc::SYS_exit, 0);
                libc::_exit(0);
            }
        }
        // SAFETY: the parent keeps the read end and closes its write copy so
        // a dead child reads as EOF instead of hanging the read below.
        unsafe {
            libc::close(pipes[1]);
        }
        let mut done = 0;
        while done < tid_bytes.len() {
            // SAFETY: reading into a valid stack buffer.
            let got = unsafe {
                libc::read(
                    pipes[0],
                    tid_bytes.as_mut_ptr().add(done).cast(),
                    tid_bytes.len() - done,
                )
            };
            assert!(got > 0, "clone survivor never reported its tid");
            done += got as usize;
        }
        // SAFETY: the read end served its single read.
        unsafe {
            libc::close(pipes[0]);
        }
        Self {
            tgid: pid as u32,
            survivor: u32::from_ne_bytes(tid_bytes),
        }
    }
}

impl Drop for ZombieLeaderGroup {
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

/// A forked parking child must die with its spawner: without the
/// parent-death arm it loops `pause()` forever once its spawner is
/// gone. A helper thread plays the spawner; only the arm can kill the
/// forgotten child.
#[test]
fn pausing_child_dies_with_spawning_thread() {
    let recorded = std::thread::spawn(|| {
        let child = PausingChild::spawn();
        let start = crate::process::process_start_time(child.pid)
            .expect("the parking child has a start time");
        let recorded = vec![(child.pid, start)];
        std::mem::forget(child);
        recorded
    })
    .join()
    .expect("the spawner thread joins");
    let survivors =
        crate::fixture_guard::poll_descendants_gone(&recorded, std::time::Duration::from_secs(2));
    crate::fixture_guard::cleanup_descendants(&recorded);
    assert!(
        survivors.is_empty(),
        "the parking child {recorded:?} outlived its spawner"
    );
}

/// A zombie-leader group must die with its spawner: without the
/// survivor's parent-death arm the parked survivor keeps the group
/// alive forever once its spawner is gone. A helper thread plays the
/// spawner; only the arm can kill the forgotten group.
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

static WORKDIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_workdir(tag: &str) -> std::path::PathBuf {
    let id = WORKDIR_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("r4-retained-{}-{id}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("test workdir creates");
    dir
}

fn remove_workdir(dir: &std::path::Path) {
    let _ = std::fs::remove_dir_all(dir);
}

/// Independent /proc stat parse: (start-time ticks, state char).
fn stat_birth_and_state(path: &std::path::Path) -> Option<(u64, char)> {
    let text = std::fs::read_to_string(path).ok()?;
    let end = text.rfind(')')?;
    let mut fields = text[end + 1..].split_whitespace();
    let state = fields.next()?.chars().next()?;
    let birth = fields.nth(18)?.parse().ok()?;
    Some((birth, state))
}

fn write_fake_stat(path: &std::path::Path, pid: u32, birth: u64, state: char) {
    // pid (comm) state + 18 numeric fields + start-time + trailing fields.
    let mut line = format!("{pid} (fake) {state}");
    for _ in 0..18 {
        line.push_str(" 0");
    }
    line.push_str(&format!(
        " {birth} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0"
    ));
    line.push('\n');
    std::fs::write(path, line).expect("fake stat writes");
}

fn write_fake_status(path: &std::path::Path, tgid: u32) {
    std::fs::write(path, format!("Name:\tfake\nTgid:\t{tgid}\nPid:\t{tgid}\n"))
        .expect("fake status writes");
}

fn open_dir_fd(path: &std::path::Path) -> Result<OwnedFd, String> {
    std::fs::File::open(path)
        .map(OwnedFd::from)
        .map_err(|error| error.to_string())
}

/// Spawn `python3 -c <script> <workdir>` with no pipes; coordination runs
/// through files under `workdir`. python3 is a documented prerequisite
/// (`docs/development.md`), so a missing interpreter is a fixture failure.
fn spawn_python_child(script: &str, work: &std::path::Path) -> std::process::Child {
    std::process::Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(work)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("python3 spawns (docs/development.md prerequisite)")
}

fn wait_for_file(path: &std::path::Path, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !path.exists() {
        assert!(Instant::now() < deadline, "{what} never appeared");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Wait until `tid` is observably dead in `tgid` (tgkill ESRCH): thread
/// reaping is asynchronous in the kernel, so a joined thread may still
/// answer for a brief window; death is monotonic, so convergence is final.
/// This converges the fixture — the assertions below it still run once.
fn poll_thread_dead(tgid: u32, tid: u32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        // SAFETY: signal 0 sends nothing.
        let done = unsafe {
            libc::syscall(
                libc::SYS_tgkill,
                libc::c_long::from(tgid),
                libc::c_long::from(tid),
                0,
            )
        };
        if done != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "joined thread never became observably dead"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn read_tid_file(path: &std::path::Path) -> u32 {
    // The writer creates the file before flushing the TID; wait for content.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(tid) = text.trim().parse()
        {
            return tid;
        }
        assert!(Instant::now() < deadline, "tid file never gained content");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Main thread sleeps 50ms (distinct USER_HZ ticks from its child), spawns one
/// worker, and the worker execs the same python3 binary from the nonleader.
/// The exec'd image writes `execed` first, so the parent observes the exec
/// deterministically instead of polling for it.
const EXEC_SCRIPT: &str = r#"import os
import sys
import threading
import time


def path(name):
    return os.path.join(sys.argv[1], name)


time.sleep(0.05)


def worker():
    with open(path("ready"), "w") as handle:
        handle.write(str(threading.get_native_id()))
    deadline = time.time() + 30
    while not os.path.exists(path("go")):
        if time.time() > deadline:
            os._exit(11)
        time.sleep(0.005)
    resume = (
        "import signal, os; open(" + repr(path("execed")) + ", 'w').write('x'); signal.pause()"
    )
    os.execvp("python3", ["python3", "-c", resume])


thread = threading.Thread(target=worker)
thread.start()
thread.join()
"#;

#[test]
fn retained_group_member_acquire_and_validate_healthy() {
    if !ensure_quiescent_child(
        "discovery::retained_member::tests::retained_group_member_acquire_and_validate_healthy",
    ) {
        return;
    }
    let worker = WaitingThread::spawn();
    let tgid = std::process::id();
    let original = Arc::new(PidPin::open(tgid).expect("self pins"));
    let owner = test_owner();
    let mut work = test_budget();
    let baseline = fd_count();
    let member =
        RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut work, test_deadline())
            .expect("healthy member mints");
    assert_eq!(fd_count(), baseline + 1, "mint holds exactly one FD");
    member
        .validate(test_deadline())
        .expect("healthy member validates");
    let selector: ValidatedMemberSelector<'_> = member.selector().expect("healthy member selects");
    assert_eq!(selector.tgid(), tgid);
    assert_eq!(selector.tid(), worker.tid);
    assert_eq!(
        selector.member_birth(),
        member.test_recorded_births().0,
        "selector carries the minted birth"
    );
    // The relative reads match the canonical identities (like-for-like).
    let member_exe = member.read_exe_identity().expect("member exe reads");
    let canon_exe = caller_registry::read_exe_identity(tgid).expect("canonical exe reads");
    assert_eq!(member_exe, canon_exe);
    let mut maps = member.open_maps().expect("member maps opens");
    let mut maps_text = String::new();
    maps.read_to_string(&mut maps_text).expect("maps reads");
    let (start, end) = maps_text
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
    drop(maps);
    let map_files = member.open_map_files_dir().expect("member map_files opens");
    // Following a map_files entry needs CAP_SYS_ADMIN or
    // CAP_CHECKPOINT_RESTORE (identity.rs:437-440), so unprivileged runs
    // fail closed with EPERM while capable runs prove the identity.
    match member.stat_map_file(start, end) {
        Ok(identity) => {
            assert_ne!(identity.dev.word(), 0, "file-backed range has a device");
            assert_ne!(identity.ino, 0, "file-backed range has an inode");
            assert_eq!(
                map_files.stat(start, end).expect("guard range stats"),
                identity,
                "guard and direct reads agree"
            );
        }
        Err(error) => {
            assert!(
                error.contains("not permitted"),
                "map_files refusal is EPERM, got: {error}"
            );
            assert!(
                map_files.stat(start, end).is_err(),
                "guard fails closed too"
            );
        }
    }
    drop(map_files);
    drop(member);
    assert_eq!(fd_count(), baseline, "drop returns the retained FD");
}

#[test]
fn retained_group_member_rejects_foreign_group() {
    let child_a = PausingChild::spawn();
    let child_b = PausingChild::spawn();
    let original_a = Arc::new(PidPin::open(child_a.pid).expect("child A pins"));
    let owner = test_owner();
    let mut work = test_budget();
    // Each single-threaded child's tid equals its tgid; neither is in the
    // other's group.
    let err =
        RetainedGroupMember::acquire(&original_a, child_b.pid, &owner, &mut work, test_deadline())
            .expect_err("foreign-group tid must not mint");
    assert!(
        err.contains("not a live member"),
        "unexpected refusal: {err}"
    );
    let original_b = Arc::new(PidPin::open(child_b.pid).expect("child B pins"));
    let err =
        RetainedGroupMember::acquire(&original_b, child_a.pid, &owner, &mut work, test_deadline())
            .expect_err("foreign-group tid must not mint");
    assert!(
        err.contains("not a live member"),
        "unexpected refusal: {err}"
    );
}

#[test]
fn retained_group_member_rejects_independent_reopened_arc() {
    let worker = WaitingThread::spawn();
    let tgid = std::process::id();
    let first = Arc::new(PidPin::open(tgid).expect("self pins"));
    let second = Arc::new(PidPin::open(tgid).expect("self re-pins"));
    assert!(
        !Arc::ptr_eq(&first, &second),
        "the reopen is a distinct Arc"
    );
    let owner = test_owner();
    let mut work = test_budget();
    let member =
        RetainedGroupMember::acquire(&first, worker.tid, &owner, &mut work, test_deadline())
            .expect("first minter mints");
    let err = RetainedGroupMember::acquire(&second, worker.tid, &owner, &mut work, test_deadline())
        .expect_err("an independent Arc must not mint over a live member");
    assert!(
        err.contains("different original"),
        "unexpected refusal: {err}"
    );
    drop(member);
}

#[test]
fn retained_group_member_rejects_changed_member_birth() {
    // Phase 1 (validate-time): a recorded birth that no longer matches the
    // live member — exactly the aftermath of a kernel TID reuse.
    let worker = WaitingThread::spawn();
    let tgid = std::process::id();
    let original = Arc::new(PidPin::open(tgid).expect("self pins"));
    let owner = test_owner();
    let mut work = test_budget();
    let mut member =
        RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut work, test_deadline())
            .expect("healthy member mints");
    let (recorded_member, _) = member.test_recorded_births();
    member.test_set_recorded_member_birth(recorded_member.wrapping_add(1));
    let err = member
        .validate(test_deadline())
        .expect_err("changed birth must not validate");
    assert!(err.contains("birth"), "unexpected refusal: {err}");
    drop(member);
    // Phase 2a (mint-time race, birth): the opened member dir reports a
    // different birth than the pre-open check — a reuse between check and open.
    let (real_birth, _) = stat_birth_and_state(std::path::Path::new(&format!(
        "/proc/{tgid}/task/{}/stat",
        worker.tid
    )))
    .expect("real member stat reads");
    let fake = unique_workdir("fake-birth");
    let fake_member = fake.join("member");
    std::fs::create_dir(&fake_member).expect("fake member dir creates");
    write_fake_stat(
        &fake_member.join("stat"),
        worker.tid,
        real_birth.wrapping_add(1),
        'R',
    );
    write_fake_status(&fake_member.join("status"), tgid);
    // The seam only serves the member-dir open now; the absolute pre-checks
    // read the real live worker.
    let open_fake = |_: &std::path::Path| open_dir_fd(&fake_member);
    let err = RetainedGroupMember::acquire_with_proc_opener(
        &original,
        worker.tid,
        &owner,
        &mut work,
        test_deadline(),
        &open_fake,
    )
    .expect_err("birth change at open must not mint");
    assert!(err.contains("birth"), "unexpected refusal: {err}");
    // Phase 2b (mint-time race, group): the opened member reports another group.
    write_fake_stat(&fake_member.join("stat"), worker.tid, real_birth, 'R');
    write_fake_status(&fake_member.join("status"), tgid.wrapping_add(1));
    let err = RetainedGroupMember::acquire_with_proc_opener(
        &original,
        worker.tid,
        &owner,
        &mut work,
        test_deadline(),
        &open_fake,
    )
    .expect_err("group change at open must not mint");
    assert!(err.contains("thread group"), "unexpected refusal: {err}");
    remove_workdir(&fake);
    // Failed mints leave no registry entry: a real mint still works.
    let member =
        RetainedGroupMember::acquire(&original, worker.tid, &owner, &mut work, test_deadline())
            .expect("real mint works after refused races");
    drop(member);
}

#[test]
fn retained_group_member_refuses_original_exit() {
    // Phase 1: mint-then-reap — validate refuses once the group is gone.
    let child = PausingChild::spawn();
    let pid = child.pid;
    let original = Arc::new(PidPin::open(pid).expect("child pins"));
    let owner = test_owner();
    let mut work = test_budget();
    // A single-threaded child: the leader doubles as the only member.
    let member = RetainedGroupMember::acquire(&original, pid, &owner, &mut work, test_deadline())
        .expect("leader-as-member mints while the group lives");
    member
        .validate(test_deadline())
        .expect("live group validates");
    child.kill_and_reap();
    assert!(generation_gone(pid), "reaped child is gone");
    let err = member
        .validate(test_deadline())
        .expect_err("dead group must not validate");
    assert!(err.contains("exit"), "unexpected refusal: {err}");
    drop(member);
    // Phase 2: reap-then-mint — acquire refuses without any live group.
    let child = PausingChild::spawn();
    let pid = child.pid;
    let original = Arc::new(PidPin::open(pid).expect("child pins"));
    child.kill_and_reap();
    assert!(generation_gone(pid), "reaped child is gone");
    let err = RetainedGroupMember::acquire(&original, pid, &owner, &mut work, test_deadline())
        .expect_err("dead group must not mint");
    assert!(err.contains("exit"), "unexpected refusal: {err}");
}
