
impl D4ZombieObservation {
    fn acquire(ready: &D4ZombieReady) -> Self {
        use std::os::unix::fs::OpenOptionsExt as _;
        let original =
            std::sync::Arc::new(crate::process::PidPin::open(ready.mapping.tgid).unwrap());
        original
            .pidfd()
            .expect("fixture: original group pidfd required");
        original
            .start_time()
            .expect("fixture: original birth required");
        assert_eq!(original.original_exited(), Ok(false));
        let leader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(format!("/proc/{}", ready.mapping.tgid))
            .unwrap()
            .into();
        let tasks = d4_zombie_open_at(&leader, c"task").unwrap();
        let name = std::ffi::CString::new(ready.mapping.tid.to_string()).unwrap();
        let member = d4_zombie_open_at(&tasks, &name).unwrap();
        let mut result = Self {
            original,
            leader,
            tasks,
            member,
            member_birth: 0,
            full_member: None,
        };
        result.member_birth = result.stat(&result.member).unwrap().birth;
        // The nested task directory proves original-group membership but
        // uses tid_base_stuff, which lacks map_files. A direct /proc/TID
        // directory uses tgid_base_stuff even for a nonleader. Its numeric
        // path is only a candidate lookup, never independent authority.
        // Acquire it while the owned raw worker cannot exec/exit before Q,
        // bracketed by validation of the original group and held member.
        result.validate(ready);
        assert!(
            matches!(
                result.stat(&result.leader).unwrap().state,
                b'R' | b'S' | b'D'
            ),
            "fixture: full member view must be acquired before leader retirement"
        );
        let candidate = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(format!("/proc/{}", ready.mapping.tid))
            .expect("fixture: pre-exit candidate full member directory");
        result.validate(ready);
        assert!(
            matches!(
                result.stat(&result.leader).unwrap().state,
                b'R' | b'S' | b'D'
            ),
            "fixture: leader retired during full-view acquisition"
        );
        result.full_member = Some(candidate.into());
        result.validate(ready);
        // Relative task/<TGID> traverses proc_task_lookup's actual
        // same_thread_group gate from the candidate's retained task.
        // Bind that round trip to the still-held original leader/birth.
        let candidate_tasks = d4_zombie_open_at(result.full_member(), c"task")
            .expect("fixture: full member view task directory");
        let leader_name = std::ffi::CString::new(ready.mapping.tgid.to_string()).unwrap();
        let same_group_leader = d4_zombie_open_at(&candidate_tasks, &leader_name)
            .expect("fixture: full-view task/original-TGID same-group round trip");
        let round_trip = result.stat(&same_group_leader).unwrap();
        let original_leader = result.stat(&result.leader).unwrap();
        assert_eq!(
            (round_trip.tid, round_trip.birth),
            (original_leader.tid, original_leader.birth),
            "fixture: full-view original leader binding"
        );
        assert_eq!(
            (round_trip.tid, Some(round_trip.birth)),
            (ready.mapping.tgid, result.original.start_time())
        );
        result.validate(ready);
        result
    }

    fn full_member(&self) -> &std::os::fd::OwnedFd {
        self.full_member
            .as_ref()
            .expect("fixture: validated pre-exit full member view required")
    }

    fn stat(&self, dir: &std::os::fd::OwnedFd) -> std::io::Result<D4ZombieTask> {
        use std::io::Read as _;
        let file = std::fs::File::from(d4_zombie_open_at(dir, c"stat")?);
        let mut text = String::new();
        file.take(65536).read_to_string(&mut text)?;
        if text.len() >= 65536 {
            return Err(std::io::Error::other("fixture: oversized stat"));
        }
        d4_zombie_stat(&text).map_err(std::io::Error::other)
    }

    fn tasks(&self) -> std::io::Result<Vec<D4ZombieTask>> {
        use std::os::fd::AsRawFd as _;
        // This fd alias is the retained directory, never a fresh /proc/TGID walk.
        let mut tasks = Vec::new();
        for entry in std::fs::read_dir(format!("/proc/self/fd/{}", self.tasks.as_raw_fd()))? {
            let name = entry?.file_name();
            let name =
                std::ffi::CString::new(name.as_encoded_bytes()).map_err(std::io::Error::other)?;
            tasks.push(self.stat(&d4_zombie_open_at(&self.tasks, &name)?)?);
        }
        tasks.sort_by_key(|task| task.tid);
        Ok(tasks)
    }

    fn status(&self, directory: &std::os::fd::OwnedFd) -> String {
        use std::io::Read as _;
        let mut text = String::new();
        std::fs::File::from(
            d4_zombie_open_at(directory, c"status").expect("fixture: retained task status"),
        )
        .take(65536)
        .read_to_string(&mut text)
        .unwrap();
        assert!(text.len() < 65536, "fixture: oversized task status");
        text
    }

    fn retirement_ready(&self, ready: &D4ZombieReady) {
        let name = std::ffi::CString::new(ready.creator.to_string()).unwrap();
        let creator =
            d4_zombie_open_at(&self.tasks, &name).expect("fixture: actual creator directory");
        for directory in [&self.leader, &creator] {
            let status = self.status(directory);
            let mask = status
                .lines()
                .find_map(|line| line.strip_prefix("SigBlk:"))
                .expect("fixture: actual retirement signal mask")
                .trim();
            let mask = u64::from_str_radix(mask, 16).unwrap();
            assert_eq!(
                mask & (1 << (libc::SIGUSR1 - 1)),
                0,
                "fixture: targeted retirement signal must be unblocked"
            );
        }
    }

    fn validate(&self, ready: &D4ZombieReady) {
        assert_eq!(
            self.original.original_exited(),
            Ok(false),
            "fixture: whole group must live"
        );
        assert!(self.original.still_the_same());
        let leader = self
            .stat(&self.leader)
            .expect("fixture: retained original leader stat");
        assert_eq!(
            (leader.tid, Some(leader.birth)),
            (ready.mapping.tgid, self.original.start_time())
        );
        // Both descriptors pin the original task's struct pid. Neither is
        // reopened after retirement, so member death/exec PID exchange
        // cannot substitute a fresh task by its equal numeric TID.
        for directory in std::iter::once(&self.member).chain(self.full_member.iter()) {
            let member = self
                .stat(directory)
                .expect("fixture: retained live member stat");
            assert_eq!(
                (member.tid, member.birth),
                (ready.mapping.tid, self.member_birth)
            );
            assert!(
                matches!(member.state, b'R' | b'S' | b'D'),
                "fixture: retained member must stay live"
            );
            let status = self.status(directory);
            for (field, expected) in [("Tgid:", ready.mapping.tgid), ("Pid:", ready.mapping.tid)] {
                let actual = status
                    .lines()
                    .find_map(|line| line.strip_prefix(field))
                    .expect("fixture: actual member status identity")
                    .trim()
                    .parse::<u32>()
                    .unwrap();
                assert_eq!(actual, expected, "fixture: actual member {field}");
            }
        }
    }

    fn maps(&self, ready: &D4ZombieReady) -> Vec<MapEntry> {
        self.validate(ready);
        let snapshot = scopekit_procfs::maps_read::read_maps_or_refuse(
            std::fs::File::from(
                d4_zombie_open_at(self.full_member(), c"maps")
                    .expect("fixture: retained full member maps"),
            ),
            &mut CaptureWorkBudget::default(),
            crate::attach::monotonic_ns,
        )
        .expect("fixture: fresh full member maps");
        self.validate(ready);
        snapshot
    }

    fn identity(&self, ready: &D4ZombieReady, name: &str) -> FileIdentity {
        use std::os::fd::AsRawFd as _;
        self.validate(ready);
        let name = std::ffi::CString::new(name).unwrap();
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: live retained directory, internal fd/range name; follow its
        // proc link to obtain actual vm_file/open-file metadata, not a pathname.
        assert_eq!(
            unsafe {
                libc::fstatat(
                    self.full_member().as_raw_fd(),
                    name.as_ptr(),
                    stat.as_mut_ptr(),
                    0,
                )
            },
            0,
            "fixture: retained full member identity {:?}: {}",
            name,
            std::io::Error::last_os_error()
        );
        // SAFETY: successful fstatat initialized stat.
        let stat = unsafe { stat.assume_init() };
        self.validate(ready);
        FileIdentity {
            dev: stat.st_dev,
            ino: stat.st_ino,
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
#[repr(C)]
struct D4ZombieRawArgs {
    path: *const libc::c_char,
    channel: libc::c_int,
    creator: libc::c_int,
    parent_tid: *mut std::sync::atomic::AtomicI32,
    returned_tid: std::sync::atomic::AtomicI32,
    start: std::sync::atomic::AtomicU32,
}

#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
const D4_ZOMBIE_FRAME_SIZE: usize =
    (D4_CLONE_WORKER_WIRE_OFFSET + D4_ZOMBIE_REPLY_LEN + 1 + 15) & !15;

/// Only the owned helper installs this handler. A targeted signal retires
/// one thread without running Rust destructors or terminating the group.
#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
#[unsafe(naked)]
extern "C" fn d4_zombie_thread_exit(_signal: libc::c_int) {
    core::arch::naked_asm!(
        "xor edi, edi",
        "mov eax, {sys_exit}",
        "syscall",
        "ud2",
        sys_exit = const libc::SYS_exit,
    );
}

#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
#[unsafe(naked)]
extern "C" fn d4_zombie_creator_park() -> ! {
    core::arch::naked_asm!(
        "2:",
        "mov eax, {sys_pause}",
        "syscall",
        "jmp 2b",
        sys_pause = const libc::SYS_pause,
    );
}

/// Separate from the qualified clone worker: this leaf owns the external
/// protocol after retiring BOTH the TGID leader and libtest controller.
/// No Rust/libc/TLS, allocator, unwinding, or exit_group runs in this path.
/// Published storage is never reclaimed while any group member lives.
#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
#[unsafe(naked)]
extern "C" fn d4_zombie_single_survivor_worker(_context: *mut libc::c_void) -> libc::c_int {
    core::arch::naked_asm!(
        "sub rsp, {frame}",
        "mov rbx, rdi",
        "mov r12d, dword ptr [rbx + {args_channel}]",
        // Release/acquire publication on x86-64: no child reads the return
        // or parent-written TID before the normal creator opens this gate.
        "2:",
        "cmp dword ptr [rbx + {args_start}], 1",
        "je 3f",
        "pause",
        "jmp 2b",
        "3:",
        "mov eax, {magic}",
        "mov qword ptr [rsp + {wire}], rax",
        "mov eax, {sys_getpid}",
        "syscall",
        "mov qword ptr [rsp + {wire} + 8], rax",
        "mov eax, {sys_gettid}",
        "syscall",
        "mov qword ptr [rsp + {wire} + 16], rax",
        "mov eax, dword ptr [rbx + {args_creator}]",
        "mov qword ptr [rsp + {wire} + 64], rax",
        "mov eax, dword ptr [rbx + {args_returned}]",
        "mov qword ptr [rsp + {wire} + 72], rax",
        "mov rax, qword ptr [rbx + {args_parent}]",
        "mov eax, dword ptr [rax]",
        "mov qword ptr [rsp + {wire} + 80], rax",
        "mov eax, {sys_openat}",
        "mov rdi, {at_fdcwd}",
        "mov rsi, qword ptr [rbx + {args_path}]",
        "mov edx, {open_flags}",
        "xor r10d, r10d",
        "syscall",
        "test rax, rax",
        "js 9f",
        "mov r13, rax",
        "mov qword ptr [rsp + {wire} + 24], rax",
        "mov eax, {sys_fstat}",
        "mov edi, r13d",
        "mov rsi, rsp",
        "syscall",
        "test rax, rax",
        "jnz 9f",
        "mov rax, qword ptr [rsp + {stat_dev}]",
        "mov qword ptr [rsp + {wire} + 48], rax",
        "mov rax, qword ptr [rsp + {stat_ino}]",
        "mov qword ptr [rsp + {wire} + 56], rax",
        "mov eax, {sys_mmap}",
        "xor edi, edi",
        "mov esi, 4096",
        "mov edx, {prot}",
        "mov r10d, {map_private}",
        "mov r8, r13",
        "xor r9d, r9d",
        "syscall",
        "test rax, rax",
        "js 9f",
        "mov r14, rax",
        "mov qword ptr [rsp + {wire} + 32], rax",
        "add rax, 4096",
        "mov qword ptr [rsp + {wire} + 40], rax",
        "lea rbp, [rsp + {wire}]",
        "mov r15d, {reply_len}",
        "4:",
        "mov eax, {sys_write}",
        "mov edi, r12d",
        "mov rsi, rbp",
        "mov rdx, r15",
        "syscall",
        "cmp rax, -{eintr}",
        "je 4b",
        "test rax, rax",
        "jle 9f",
        "cmp rax, r15",
        "ja 9f",
        "add rbp, rax",
        "sub r15, rax",
        "jnz 4b",
        // R15 is now zero: no normal helper threads have retired yet.
        "5:",
        "mov eax, {sys_read}",
        "mov edi, r12d",
        "lea rsi, [rsp + {wire} + {reply_len}]",
        "mov edx, 1",
        "syscall",
        "cmp rax, -{eintr}",
        "je 5b",
        "cmp rax, 1",
        "jne 9f",
        "cmp byte ptr [rsp + {wire} + {reply_len}], 90",
        "je 6f",
        "cmp byte ptr [rsp + {wire} + {reply_len}], 81",
        "jne 9f",
        "6:",
        "test r15d, r15d",
        "jnz 7f",
        // These are actual kernel TGID/creator TIDs from this owned group.
        "mov eax, {sys_tgkill}",
        "mov edi, dword ptr [rsp + {wire} + 8]",
        "mov esi, edi",
        "mov edx, {retire_signal}",
        "syscall",
        "test rax, rax",
        "jnz 9f",
        "mov eax, {sys_tgkill}",
        "mov edi, dword ptr [rsp + {wire} + 8]",
        "mov esi, dword ptr [rbx + {args_creator}]",
        "mov edx, {retire_signal}",
        "syscall",
        "test rax, rax",
        "jnz 9f",
        "mov r15d, 1",
        "7:",
        "cmp byte ptr [rsp + {wire} + {reply_len}], 90",
        "je 8f",
        "mov eax, {sys_munmap}",
        "mov rdi, r14",
        "mov esi, 4096",
        "syscall",
        "test rax, rax",
        "jnz 9f",
        "mov eax, {sys_close}",
        "mov edi, r13d",
        "syscall",
        "test rax, rax",
        "jnz 9f",
        "mov byte ptr [rsp + {wire} + {reply_len}], 68",
        "8:",
        "mov eax, {sys_write}",
        "mov edi, r12d",
        "lea rsi, [rsp + {wire} + {reply_len}]",
        "mov edx, 1",
        "syscall",
        "cmp rax, -{eintr}",
        "je 8b",
        "cmp rax, 1",
        "jne 9f",
        "cmp byte ptr [rsp + {wire} + {reply_len}], 90",
        "je 5b",
        "xor edi, edi",
        "mov eax, {sys_exit}",
        "syscall",
        "ud2",
        "9:",
        "mov edi, 91",
        "mov eax, {sys_exit}",
        "syscall",
        "ud2",
        frame = const D4_ZOMBIE_FRAME_SIZE,
        wire = const D4_CLONE_WORKER_WIRE_OFFSET,
        reply_len = const D4_ZOMBIE_REPLY_LEN,
        args_path = const std::mem::offset_of!(D4ZombieRawArgs, path),
        args_channel = const std::mem::offset_of!(D4ZombieRawArgs, channel),
        args_creator = const std::mem::offset_of!(D4ZombieRawArgs, creator),
        args_parent = const std::mem::offset_of!(D4ZombieRawArgs, parent_tid),
        args_returned = const std::mem::offset_of!(D4ZombieRawArgs, returned_tid),
        args_start = const std::mem::offset_of!(D4ZombieRawArgs, start),
        stat_dev = const std::mem::offset_of!(libc::stat, st_dev),
        stat_ino = const std::mem::offset_of!(libc::stat, st_ino),
        magic = const D4_ZOMBIE_MAGIC,
        eintr = const libc::EINTR,
        at_fdcwd = const libc::AT_FDCWD,
        open_flags = const libc::O_RDONLY | libc::O_CLOEXEC,
        prot = const libc::PROT_READ | libc::PROT_EXEC,
        map_private = const libc::MAP_PRIVATE,
        retire_signal = const libc::SIGUSR1,
        sys_getpid = const libc::SYS_getpid,
        sys_gettid = const libc::SYS_gettid,
        sys_openat = const libc::SYS_openat,
        sys_fstat = const libc::SYS_fstat,
        sys_mmap = const libc::SYS_mmap,
        sys_write = const libc::SYS_write,
        sys_read = const libc::SYS_read,
        sys_tgkill = const libc::SYS_tgkill,
        sys_munmap = const libc::SYS_munmap,
        sys_close = const libc::SYS_close,
        sys_exit = const libc::SYS_exit,
    );
}

/// Once published, these allocations are never reclaimed in this helper.
/// The creator and leader exit without unwinding. The shared mm keeps the
/// storage live through the last worker's exit; the outer owned process
/// guard then reaps the whole group before claiming cleanup.
#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
struct D4ZombieRawStorage {
    stack: *mut libc::c_void,
    stack_len: usize,
    path: *mut libc::c_char,
    args: *mut D4ZombieRawArgs,
    tid: *mut std::sync::atomic::AtomicI32,
    worker: libc::c_int,
}

#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
impl D4ZombieRawStorage {
    fn publish(path: std::ffi::CString, channel: libc::c_int) -> ! {
        use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
        // SAFETY: all libc/TLS use is confined to the normal creator.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(page > 0);
        let page = page as usize;
        let stack_size = 1024 * 1024;
        let stack_len = stack_size + 2 * page;
        let stack = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                stack_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(
            stack,
            libc::MAP_FAILED,
            "fixture: owned zombie-worker stack"
        );
        let path = path.into_raw();
        let tid = Box::into_raw(Box::new(AtomicI32::new(-1)));
        let args = Box::into_raw(Box::new(D4ZombieRawArgs {
            path,
            channel,
            creator: unsafe { libc::syscall(libc::SYS_gettid) } as libc::c_int,
            parent_tid: tid,
            returned_tid: AtomicI32::new(-1),
            start: AtomicU32::new(0),
        }));
        let mut owned = Self {
            stack,
            stack_len,
            path,
            args,
            tid,
            worker: 0,
        };
        // SAFETY: only the middle of this owned mapping becomes writable.
        let stack_start = unsafe { stack.cast::<u8>().add(page) };
        assert_eq!(
            unsafe {
                libc::mprotect(
                    stack_start.cast(),
                    stack_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            },
            0
        );
        // SAFETY: ordinary-parent trampoline; the callback is entirely raw
        // assembly. The newborn cannot pass its start gate until publication.
        owned.worker = unsafe {
            libc::clone(
                d4_zombie_single_survivor_worker,
                stack_start.add(stack_size).cast(),
                D4_CLONE_WITHOUT_FILES_FLAGS,
                args.cast(),
                (*tid).as_ptr(),
                std::ptr::null_mut::<libc::c_void>(),
                (*tid).as_ptr(),
            )
        };
        assert!(
            owned.worker > 0,
            "fixture: literal zombie-worker clone: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(
            unsafe { (*tid).load(Ordering::Acquire) },
            owned.worker,
            "fixture: kernel parent-TID write"
        );
        // SAFETY: these raw allocations were published once, stay live to
        // whole-group exit, and are only accessed atomically after clone.
        unsafe {
            (*args).returned_tid.store(owned.worker, Ordering::Relaxed);
            (*args).start.store(1, Ordering::Release);
        }
        std::mem::forget(owned);
        d4_zombie_creator_park()
    }
}

#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
impl Drop for D4ZombieRawStorage {
    fn drop(&mut self) {
        if self.worker > 0 {
            // A failure must terminate this owned helper before any live
            // newborn's stack/context/path can unwind or be reclaimed.
            unsafe { libc::_exit(105) };
        }
        // SAFETY: clone did not create a worker. Successful publication
        // forgets this guard and relies on outer whole-group reap instead.
        unsafe {
            libc::munmap(self.stack, self.stack_len);
            drop(std::ffi::CString::from_raw(self.path));
            drop(Box::from_raw(self.args));
            drop(Box::from_raw(self.tid));
        }
    }
}

/// Private helper never completes as a standalone libtest qualification.
/// It needs its owning socket/path; normal completion comes from the last
/// raw worker's SYS_exit after the original leader/controller have retired.
#[test]
#[ignore = "private D4 zombie fixture entrypoint; requires owning socket and source configuration"]
fn d4_zombie_single_survivor_mapping_helper() {
    #[cfg(not(all(target_arch = "x86_64", target_pointer_width = "64")))]
    panic!("the actual zombie fixture requires the x86-64 LP64 syscall ABI");
    #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
    {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        let path =
            std::env::var_os("P11SCOPE_D4_ZOMBIE_PATH").expect("fixture: owned zombie source");
        let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: fresh-exec helper only; stdin must be its owning Unix socket.
        let raw = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
        assert!(raw >= 0);
        let socket = std::os::unix::net::UnixStream::from(unsafe { OwnedFd::from_raw_fd(raw) });
        socket
            .peer_addr()
            .expect("fixture: connected owning socket required");
        // SAFETY: only the owned fresh helper changes its process-wide
        // disposition. The naked handler does a thread-only syscall exit.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = d4_zombie_thread_exit as *const () as usize;
        assert_eq!(unsafe { libc::sigemptyset(&mut action.sa_mask) }, 0);
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()) },
            0
        );
        // No return or Rust cleanup after publication; the socket and all
        // raw allocations remain live until the outer process guard reaps.
        D4ZombieRawStorage::publish(path, socket.as_raw_fd());
    }
}
