
/// A thread group whose leader is an unreaped zombie with one live
/// survivor (`spawn`) or two (`spawn_two`). Built fork+exec: the
/// forked child re-execs this test binary in helper mode, and the
/// helper raw-clones each survivor thread into its group on a fresh
/// anonymous stack, then the helper main exits its own thread via raw
/// `exit(2)`. Killed and reaped on drop. The exec gives the group a
/// fresh image — never the fork-inherited mm — so sibling tests' temp
/// mappings cannot leak into it; the survivors share the helper's
/// frozen post-exec mappings, so their maps stay byte-stable for
/// like-for-like reads.
struct ZombieLeaderGroup {
    tgid: u32,
    survivor: u32,
    second: Option<u32>,
}

/// The raw-clone survivor: reports its TID over the pipe (whose write end
/// arrives as the argument), then parks in `pause()`. Raw syscalls only.
extern "C" fn clone_survivor_main(arg: *mut std::ffi::c_void) -> libc::c_int {
    // Parent-death guard (same body as
    // `crate::fixture_guard::DieWithParent`, with the owner the helper
    // carried across the exec): a test that dies abruptly must not strand
    // the parking survivor. Async-signal-safe: atomic load, prctl, getppid.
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

/// Fork+exec spawn of this test binary in d4 helper mode: argv forwards
/// this process's own cmdline (so the group cmdline still reads like
/// the spawning image) and envp carries exactly the helper protocol
/// variables (each already `KEY=value` bytes). Built with ordinary
/// (allocating) calls before the fork; the child only reads it.
struct HelperExec {
    // Ownership anchors for the raw pointers below: dropping these
    // would dangle `argv`/`envp` across the fork.
    #[allow(dead_code)]
    argv_bytes: Vec<u8>,
    argv: Vec<*const libc::c_char>,
    #[allow(dead_code)]
    env: Vec<std::ffi::CString>,
    envp: Vec<*const libc::c_char>,
}

impl HelperExec {
    fn with_vars(vars: &[Vec<u8>]) -> Self {
        let mut argv_bytes = std::fs::read("/proc/self/cmdline").expect("own cmdline reads");
        // A spare NUL terminates a final segment even if the kernel
        // ever omits the trailing one; empty segments never become args.
        argv_bytes.push(0);
        let mut argv: Vec<*const libc::c_char> = Vec::new();
        let mut start = 0;
        for (index, byte) in argv_bytes.iter().enumerate() {
            if *byte == 0 {
                if index > start {
                    argv.push(argv_bytes[start..index].as_ptr().cast());
                }
                start = index + 1;
            }
        }
        assert!(!argv.is_empty(), "own cmdline names the image");
        argv.push(std::ptr::null());
        let env: Vec<std::ffi::CString> = vars
            .iter()
            .map(|var| std::ffi::CString::new(var.as_slice()).expect("helper env encodes"))
            .collect();
        let mut envp: Vec<*const libc::c_char> = env.iter().map(|var| var.as_ptr()).collect();
        envp.push(std::ptr::null());
        Self {
            argv_bytes,
            argv,
            env,
            envp,
        }
    }

    /// Exec this test binary in helper mode. Only async-signal-safe
    /// calls past the fork: arm parent-death SIGKILL against the carried
    /// `owner` and recheck it (a spawner already gone exits 127 before
    /// exec, so no orphan starts), close the parent's pipe ends, clear
    /// `CLOEXEC` on the ends the helper inherits (the fork copied our
    /// fd table, so this is invisible to sibling threads), then
    /// `execve`. Diverges: a failed exec exits 127, and the parent's
    /// exact report read then fails loud on EOF. The death signal
    /// survives the exec, so the helper stays guarded until it clones
    /// its own survivors.
    unsafe fn exec_child(&self, owner: u32, keep: &[libc::c_int], drop_ends: &[libc::c_int]) -> ! {
        // SAFETY: arming parent death against the carried owner; a parent
        // already gone exits before exec.
        unsafe {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                libc::_exit(127);
            }
            if libc::getppid() != owner as libc::pid_t {
                libc::_exit(127);
            }
        }
        for fd in drop_ends {
            // SAFETY: closing a pipe end we own.
            unsafe {
                libc::close(*fd);
            }
        }
        for fd in keep {
            // SAFETY: clearing CLOEXEC on our own post-fork copy.
            let cleared = unsafe { libc::fcntl(*fd, libc::F_SETFD, 0) };
            if cleared < 0 {
                // SAFETY: a failure exit code.
                unsafe {
                    libc::_exit(126);
                }
            }
        }
        // SAFETY: argv/envp are NUL-terminated pointer arrays over
        // inherited bytes; the path names our own image.
        unsafe {
            libc::execve(
                c"/proc/self/exe".as_ptr(),
                self.argv.as_ptr(),
                self.envp.as_ptr(),
            );
            libc::_exit(127);
        }
    }
}

/// Clone flags for every d4 survivor: one thread-group member sharing
/// mm, fs, files, sighand and sysvsem with the leader it outlives.
const D4Z_CLONE_FLAGS: libc::c_int = libc::CLONE_VM
    | libc::CLONE_FS
    | libc::CLONE_FILES
    | libc::CLONE_SIGHAND
    | libc::CLONE_THREAD
    | libc::CLONE_SYSVSEM;

/// The d4 helper entry, run from `.init_array` before `main` (and
/// before the libtest harness) in the test binary. Ordinary test
/// processes return immediately (no helper variable set). An exec'd
/// helper child never returns: it serves its mode and exits its
/// leader thread, or exits a failure code. Raw syscalls only — no
/// allocation, no locks, no panics — so this stays safe before
/// runtime init and after a multi-threaded fork.
#[used]
#[unsafe(link_section = ".init_array")]
static D4_ZOMBIE_HELPER_ENTRY: unsafe extern "C" fn() = d4_zombie_helper_entry;

/// See [`D4_ZOMBIE_HELPER_ENTRY`].
unsafe extern "C" fn d4_zombie_helper_entry() {
    // SAFETY: a static NUL-terminated key; single-threaded here.
    let mode = unsafe { libc::getenv(c"P11SCOPE_D4Z_MODE".as_ptr()) };
    if mode.is_null() {
        return;
    }
    // SAFETY: a non-null env value; the helper diverges.
    unsafe {
        d4_zombie_helper_main(mode);
    }
}

/// Length of a NUL-terminated byte string, bounded so a corrupt
/// environment cannot loop the helper.
unsafe fn d4z_c_strlen(ptr: *const u8) -> usize {
    let mut len = 0;
    while len < 65536 {
        // SAFETY: reading one byte at a bounded offset.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    len
}

/// Fetch an env value as (pointer, length) without allocating.
unsafe fn d4z_getenv(name: *const libc::c_char) -> (*const u8, usize) {
    // SAFETY: a static NUL-terminated key; single-threaded here.
    let value = unsafe { libc::getenv(name) } as *const u8;
    if value.is_null() {
        return (value, 0);
    }
    (value, unsafe { d4z_c_strlen(value) })
}

/// Fetch a decimal env value, exiting `fail` on anything else.
unsafe fn d4z_getenv_u32(name: *const libc::c_char, fail: i32) -> u32 {
    let (ptr, len) = unsafe { d4z_getenv(name) };
    if ptr.is_null() || len == 0 || len > 10 {
        // SAFETY: a failure exit code.
        unsafe {
            libc::_exit(fail);
        }
    }
    let mut value: u32 = 0;
    let mut index = 0;
    while index < len {
        // SAFETY: reading one byte inside the measured value.
        let digit = unsafe { *ptr.add(index) };
        if !digit.is_ascii_digit() {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(fail);
            }
        }
        let Some(scaled) = value.checked_mul(10) else {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(fail);
            }
        };
        let Some(next) = scaled.checked_add(u32::from(digit - b'0')) else {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(fail);
            }
        };
        value = next;
        index += 1;
    }
    value
}

/// Whether a measured byte string equals `want`.
unsafe fn d4z_streq(ptr: *const u8, len: usize, want: &[u8]) -> bool {
    if len != want.len() {
        return false;
    }
    for (index, byte) in want.iter().enumerate() {
        // SAFETY: reading one byte inside the measured value.
        if unsafe { *ptr.add(index) } != *byte {
            return false;
        }
    }
    true
}

/// One 64 KiB anonymous survivor stack; returns its (16-aligned) top.
unsafe fn d4z_clone_stack(fail: i32) -> *mut std::ffi::c_void {
    // SAFETY: an anonymous stack mapping, page-aligned.
    let stack = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            65536,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if stack == libc::MAP_FAILED {
        // SAFETY: a failure exit code.
        unsafe {
            libc::_exit(fail);
        }
    }
    // SAFETY: the top of the mapping just made.
    unsafe { (stack as *mut u8).add(65536).cast() }
}

/// Serve one helper mode, then exit the leader thread alone so the
/// survivors keep the group. Diverges on every path: unknown modes
/// and bad variables exit a failure code instead of returning into
/// the test harness.
unsafe fn d4_zombie_helper_main(mode: *mut libc::c_char) -> ! {
    let mode = mode as *const u8;
    let len = unsafe { d4z_c_strlen(mode) };
    // Record the owner first: the exec wiped the pre-fork store, so the
    // spawner carries its pre-fork pid explicitly across the exec. Never
    // sample `getppid` here: a spawner that died before this entry
    // already reparented us to an adopter, and arming against the adopter
    // would strand the survivors. The survivors arm and recheck against
    // this same carried pid.
    let owner = unsafe { d4z_getenv_u32(c"P11SCOPE_D4Z_OWNER".as_ptr(), 28) };
    crate::fixture_guard::SURVIVOR_OWNER_PID.store(owner, std::sync::atomic::Ordering::Release);
    // SAFETY: re-arming parent death against the carried owner; a parent
    // already gone exits before cloning any survivor.
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
            libc::_exit(127);
        }
        if libc::getppid() != owner as libc::pid_t {
            libc::_exit(127);
        }
    }
    if unsafe { d4z_streq(mode, len, b"leader") } {
        let wfd = unsafe { d4z_getenv_u32(c"P11SCOPE_D4Z_WFD".as_ptr(), 30) } as libc::c_int;
        let count = unsafe { d4z_getenv_u32(c"P11SCOPE_D4Z_COUNT".as_ptr(), 31) };
        if count != 1 && count != 2 {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(32);
            }
        }
        for _ in 0..count {
            let top = unsafe { d4z_clone_stack(33) };
            // SAFETY: raw-cloning one survivor on its own stack.
            let cloned = unsafe {
                libc::clone(
                    clone_survivor_main,
                    top,
                    D4Z_CLONE_FLAGS,
                    wfd as isize as *mut std::ffi::c_void,
                )
            };
            if cloned < 0 {
                // SAFETY: a failure exit code.
                unsafe {
                    libc::_exit(34);
                }
            }
        }
        // The main thread exits alone; the survivors keep the group.
        // SAFETY: exiting only this thread.
        unsafe {
            libc::syscall(libc::SYS_exit, 0);
            libc::_exit(0);
        }
    }
    if unsafe { d4z_streq(mode, len, b"mapper") } {
        let wfd = unsafe { d4z_getenv_u32(c"P11SCOPE_D4Z_WFD".as_ptr(), 40) } as libc::c_int;
        let (path, path_len) = unsafe { d4z_getenv(c"P11SCOPE_D4Z_PATH".as_ptr()) };
        if path.is_null() || path_len == 0 {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(41);
            }
        }
        let exec_flag = unsafe { d4z_getenv_u32(c"P11SCOPE_D4Z_EXEC".as_ptr(), 42) };
        if exec_flag != 0 && exec_flag != 1 {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(43);
            }
        }
        // SAFETY: read-only open of the NUL-terminated fixture path.
        let fd = unsafe {
            libc::open(
                path as *const libc::c_char,
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(11);
            }
        }
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat into a valid output slot.
        if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(12);
            }
        }
        // SAFETY: fstat initialized the output.
        let len = unsafe { stat.assume_init() }.st_size.max(4096) as usize;
        let prot = if exec_flag == 1 {
            libc::PROT_READ | libc::PROT_EXEC
        } else {
            libc::PROT_READ
        };
        // SAFETY: a private file mapping of the held fixture bytes.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len.min(4096),
                prot,
                libc::MAP_PRIVATE,
                fd,
                0,
            )
        };
        // SAFETY: closing the mapped fd we own.
        unsafe {
            libc::close(fd);
        }
        if at == libc::MAP_FAILED {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(13);
            }
        }
        let addr = at as u64;
        // SAFETY: writing the stack address bytes to the pipe.
        if unsafe {
            libc::write(
                wfd,
                std::ptr::from_ref(&addr).cast(),
                std::mem::size_of::<u64>(),
            )
        } != std::mem::size_of::<u64>() as isize
        {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(14);
            }
        }
        let top = unsafe { d4z_clone_stack(44) };
        // SAFETY: raw-cloning one survivor on its own stack.
        let cloned = unsafe {
            libc::clone(
                clone_survivor_main,
                top,
                D4Z_CLONE_FLAGS,
                wfd as isize as *mut std::ffi::c_void,
            )
        };
        if cloned < 0 {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(15);
            }
        }
        // The main thread exits alone; the survivor keeps the group.
        // SAFETY: exiting only this thread.
        unsafe {
            libc::syscall(libc::SYS_exit, 0);
            libc::_exit(0);
        }
    }
    if unsafe { d4z_streq(mode, len, b"blocked") } {
        let gofd = unsafe { d4z_getenv_u32(c"P11SCOPE_D4Z_GOFD".as_ptr(), 50) } as libc::c_int;
        let tidfd = unsafe { d4z_getenv_u32(c"P11SCOPE_D4Z_TIDFD".as_ptr(), 51) } as libc::c_int;
        let mut go_byte = [0u8; 1];
        // One go byte; EOF or error exits instead of hanging.
        // SAFETY: reading one byte into a valid stack slot.
        let got = unsafe { libc::read(gofd, go_byte.as_mut_ptr().cast(), go_byte.len()) };
        if got != go_byte.len() as isize {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(1);
            }
        }
        let top = unsafe { d4z_clone_stack(2) };
        // SAFETY: raw-cloning one survivor on its own stack.
        let cloned = unsafe {
            libc::clone(
                clone_survivor_main,
                top,
                D4Z_CLONE_FLAGS,
                tidfd as isize as *mut std::ffi::c_void,
            )
        };
        if cloned < 0 {
            // SAFETY: a failure exit code.
            unsafe {
                libc::_exit(3);
            }
        }
        // The main thread exits alone; the survivor keeps the group.
        // SAFETY: exiting only this thread.
        unsafe {
            libc::syscall(libc::SYS_exit, 0);
            libc::_exit(0);
        }
    }
    // SAFETY: a failure exit code for an unknown mode.
    unsafe {
        libc::_exit(29);
    }
}

/// Temporary kill/reap guard for a forked helper child: on drop while
/// still armed (a report-read panic, including an exec failure that
/// reads as EOF), SIGKILLs and reaps the child so neither a raw fd nor
/// an unreaped child strands the harness. Disarm after the complete
/// report validates, when custody transfers to the fixture drop guard.
/// Never panics.
struct D4ChildGuard {
    pid: libc::pid_t,
    armed: bool,
}

impl Drop for D4ChildGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        unsafe {
            libc::kill(self.pid, libc::SIGKILL);
            let mut status = 0;
            loop {
                let waited = libc::waitpid(self.pid, &mut status, 0);
                if waited >= 0 {
                    break;
                }
                let err = std::io::Error::last_os_error().raw_os_error();
                if err != Some(libc::EINTR) {
                    break;
                }
            }
        }
    }
}

impl ZombieLeaderGroup {
    fn spawn() -> Self {
        let (tgid, survivors) = Self::spawn_inner(1);
        Self {
            tgid,
            survivor: survivors[0],
            second: None,
        }
    }

    /// A zombie leader with two live survivors: the ambiguous side of
    /// the exactly-one rule, which mints no member.
    fn spawn_two() -> Self {
        let (tgid, survivors) = Self::spawn_inner(2);
        Self {
            tgid,
            survivor: survivors[0],
            second: Some(survivors[1]),
        }
    }

    /// Fork a child that re-execs this test binary in helper mode to
    /// raw-clone `count` (1 or 2) survivors, then exits its main
    /// thread; collect each survivor's reported TID. The exec gives the
    /// group a fresh image — never the fork-inherited mm — so sibling
    /// tests' temp mappings cannot leak into its maps.
    fn spawn_inner(count: usize) -> (u32, Vec<u32>) {
        assert!(count == 1 || count == 2, "one or two survivors");
        let (mut pipes, mut tid_bytes) = ([0; 2], [0u8; 8]);
        // SAFETY: two valid two-element arrays for pipe2.
        assert_eq!(
            unsafe { libc::pipe2(pipes.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // SAFETY: pipe2 just returned these owned fds; owned from creation
        // so a report-read panic cannot strand the read end.
        let read_fd = unsafe { OwnedFd::from_raw_fd(pipes[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(pipes[1]) };
        // The survivor's parent-death owner, stored before the fork it
        // inherits (see `SURVIVOR_OWNER_PID`) and carried explicitly
        // across the exec (the exec wipes the store, so the helper must
        // never sample `getppid`).
        let owner = std::process::id();
        crate::fixture_guard::SURVIVOR_OWNER_PID.store(owner, std::sync::atomic::Ordering::Release);
        let bundle = HelperExec::with_vars(&[
            b"P11SCOPE_D4Z_MODE=leader".to_vec(),
            format!("P11SCOPE_D4Z_WFD={}", write_fd.as_raw_fd()).into_bytes(),
            format!("P11SCOPE_D4Z_COUNT={count}").into_bytes(),
            format!("P11SCOPE_D4Z_OWNER={owner}").into_bytes(),
        ]);
        // SAFETY: the child only arms parent death, closes pipe ends,
        // clears CLOEXEC on its inherited copies, and execs the helper
        // bundle; no allocator, no pthread, no locks.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // SAFETY: post-fork child state for `exec_child`.
            unsafe {
                bundle.exec_child(owner, &[write_fd.as_raw_fd()], &[read_fd.as_raw_fd()]);
            }
        }
        let mut guard = D4ChildGuard { pid, armed: true };
        // The parent keeps the read end and closes its write copy so
        // a dead child reads as EOF instead of hanging the read below.
        drop(write_fd);
        // Each survivor writes its 4-byte TID in one small pipe write,
        // so the bytes split into intact TIDs in either order.
        let want = 4 * count;
        let mut done = 0;
        while done < want {
            // SAFETY: reading into a valid stack buffer.
            let got = unsafe {
                libc::read(
                    read_fd.as_raw_fd(),
                    tid_bytes.as_mut_ptr().add(done).cast(),
                    want - done,
                )
            };
            assert!(got > 0, "clone survivor never reported its tid");
            done += got as usize;
        }
        drop(read_fd);
        guard.armed = false;
        let survivors = (0..count)
            .map(|index| {
                u32::from_ne_bytes([
                    tid_bytes[4 * index],
                    tid_bytes[4 * index + 1],
                    tid_bytes[4 * index + 2],
                    tid_bytes[4 * index + 3],
                ])
            })
            .collect();
        (pid as u32, survivors)
    }

    /// Live task IDs of the group, sorted.
    fn tasks(&self) -> Vec<u32> {
        let mut tasks: Vec<u32> = std::fs::read_dir(format!("/proc/{}/task", self.tgid))
            .expect("task lists")
            .map(|entry| {
                entry
                    .expect("entry reads")
                    .file_name()
                    .to_string_lossy()
                    .parse()
                    .expect("numeric task id")
            })
            .collect();
        tasks.sort();
        tasks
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

/// Wait until `tgid` reads as a zombie leader.
fn wait_leader_zombie(tgid: u32) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !crate::process::main_thread_finished(tgid) {
        assert!(
            Instant::now() < deadline,
            "leader {tgid} never reached zombie state"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The group holds exactly one live survivor: the survivor is listed and
/// every other task entry (if any) is the zombie leader itself, whose
/// listing is kernel-dependent.
fn assert_lone_survivor(group: &ZombieLeaderGroup) {
    assert_ne!(group.survivor, group.tgid, "survivor is a nonleader");
    let tasks = group.tasks();
    assert!(
        tasks.contains(&group.survivor),
        "survivor {} listed in {tasks:?}",
        group.survivor
    );
    for task in &tasks {
        assert!(
            *task == group.survivor || *task == group.tgid,
            "unexpected task {task} in {tasks:?}"
        );
    }
}

/// The group holds exactly two live survivors: both are listed and
/// every other task entry (if any) is the zombie leader itself, whose
/// listing is kernel-dependent.
fn assert_two_survivors(group: &ZombieLeaderGroup) {
    let second = group.second.expect("a two-survivor group");
    assert_ne!(group.survivor, group.tgid, "first survivor is a nonleader");
    assert_ne!(second, group.tgid, "second survivor is a nonleader");
    assert_ne!(
        group.survivor, second,
        "the two survivors are distinct tasks"
    );
    let tasks = group.tasks();
    assert!(
        tasks.contains(&group.survivor),
        "first survivor {} listed in {tasks:?}",
        group.survivor
    );
    assert!(
        tasks.contains(&second),
        "second survivor {second} listed in {tasks:?}"
    );
    for task in &tasks {
        assert!(
            *task == group.survivor || *task == second || *task == group.tgid,
            "unexpected task {task} in {tasks:?}"
        );
    }
}

#[test]
fn zombie_group_without_live_member_is_exited_at_sweep_seam() {
    // Control first: a live process prepares at this seam (and never
    // mints a member), so the exited verdict below discriminates.
    let mut live = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("sleep spawns");
    let mut io = OsConfirmIo::default();
    let mut budget = CaptureWorkBudget::default();
    let prepared = prepare_confirmation(&mut io, live.id(), &BTreeSet::new(), &mut budget, None);
    let prepared = prepared.expect("live control prepares at the seam");
    assert!(
        prepared.member.is_none(),
        "live leaders never mint a member"
    );
    drop(prepared);
    live.kill().expect("live control dies");
    let _ = live.wait();
    // Then the zombie: killed and deliberately unreaped, so no member
    // can validate for it.
    let mut dead = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("sleep spawns");
    let pid = dead.id();
    dead.kill().expect("victim dies");
    wait_leader_zombie(pid);
    let mut io = OsConfirmIo::default();
    let mut budget = CaptureWorkBudget::default();
    let out = prepare_confirmation(&mut io, pid, &BTreeSet::new(), &mut budget, None);
    assert!(
        matches!(out, Err(Confirmation::Exited)),
        "a zombie group without a live member stays exited at the seam"
    );
    let _ = dead.wait();
}

#[test]
fn zombie_group_with_live_survivor_prepares_through_member() {
    let group = ZombieLeaderGroup::spawn();
    wait_leader_zombie(group.tgid);
    assert_lone_survivor(&group);
    let mut io = OsConfirmIo::default();
    let mut budget = CaptureWorkBudget::default();
    let prepared = prepare_confirmation(&mut io, group.tgid, &BTreeSet::new(), &mut budget, None)
        .expect("a zombie group with a live survivor prepares");
    let member = prepared
        .member
        .as_ref()
        .expect("prepare carries the survivor member");
    let selector = member.selector().expect("carried member selects");
    assert_eq!(selector.tgid(), group.tgid);
    assert_eq!(selector.tid(), group.survivor);
    assert!(
        !prepared.entries.is_empty(),
        "survivor maps, not empty leader maps"
    );
    // Like-for-like: the prepared entries equal an independent read of
    // the survivor's maps (the frozen post-fork mm reads identically).
    let file = std::fs::File::open(format!("/proc/{}/task/{}/maps", group.tgid, group.survivor))
        .expect("survivor maps open");
    let mut reread_budget = CaptureWorkBudget::default();
    let expect = scopekit_procfs::maps_read::read_maps_or_refuse(
        file,
        &mut reread_budget,
        crate::attach::monotonic_ns,
    )
    .expect("survivor maps read");
    assert_eq!(prepared.entries, expect);
    // The member exe is the same group image: the fixture re-execs
    // its own image, so it equals this live process's own exe identity.
    // (The zombie leader's own exe link is unreadable; only the
    // survivor serves it.)
    assert_eq!(
        member.read_exe_identity().expect("member exe reads"),
        crate::discovery::caller_registry::read_exe_identity(std::process::id())
            .expect("self exe reads")
    );
}
