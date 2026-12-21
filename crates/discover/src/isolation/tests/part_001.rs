
// Exact commands the type rule must cover (linux/fs.h,
// linux/fsverity.h, linux/fscrypt.h): each denies by its type byte
// now, including the 32-bit SETFLAGS value (a native caller issuing
// it is denied like any other 'f' command; compat callers never get
// here past the arch gate).
const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
const FS_IOC_SETFLAGS32: u32 = 0x4004_6602;
const FS_IOC_FSSETXATTR: u32 = 0x401c_5820;
const FS_IOC_ENABLE_VERITY: u32 = 0x4080_6685;
const FS_IOC_SET_ENCRYPTION_POLICY: u32 = 0x800c_6613;
const FS_IOC_SETVERSION: u32 = 0x4008_7602;

#[test]
fn filter_starts_with_the_arch_gate_and_covers_the_denylist() {
    let insns = FilterBuilder::new().build().unwrap();
    assert_eq!(insns[0].code, BPF_LD_W_ABS);
    assert_eq!(insns[0].k, ARCH_OFFSET);
    assert_eq!(insns[1].code, BPF_JMP_JEQ_K);
    assert_eq!(insns[1].k, AUDIT_ARCH_X86_64);
    let jeq: Vec<u32> = insns
        .iter()
        .filter(|insn| insn.code == BPF_JMP_JEQ_K)
        .map(|insn| insn.k)
        .collect();
    for probe in [
        SYS_SOCKET,
        SYS_CONNECT,
        SYS_EXECVE,
        SYS_MOUNT,
        SYS_PTRACE,
        SYS_BPF,
        SYS_PERF_EVENT_OPEN,
        SYS_UNSHARE,
        SYS_SETNS,
        SYS_CLONE,
        SYS_CLONE3,
        AF_UNIX,
        AF_NETLINK,
    ] {
        assert!(jeq.contains(&probe), "denylist lost {probe}");
    }
    // Default and AF_UNIX/NETLINK exits allow; denials use EACCES.
    let returns: Vec<u32> = insns
        .iter()
        .filter(|insn| insn.code == BPF_RET_K)
        .map(|insn| insn.k)
        .collect();
    assert!(returns.contains(&SECCOMP_RET_ALLOW));
    assert!(returns.contains(&(SECCOMP_RET_ERRNO | libc::EACCES as u32)));
    assert!(!returns.contains(&0x0000_0000)); // kill
    assert!(!returns.contains(&0x0003_0000)); // trap
}

#[test]
fn arch_token_is_the_full_audit_value_not_the_elf_machine() {
    // EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE. Bare 62 never
    // matches seccomp_data.arch and would ENOSYS every syscall.
    assert_eq!(AUDIT_ARCH_X86_64, 62 | 0x8000_0000 | 0x4000_0000);
}

#[test]
fn validator_rejects_jumps_that_leave_the_program() {
    let good = FilterBuilder::new().build().unwrap();
    assert!(validate_filter(&good).is_ok());
    let mut bad = good.clone();
    bad[1].jt = u8::MAX;
    assert!(validate_filter(&bad).is_err());
    assert!(validate_filter(&[]).is_err());
}

#[test]
fn handled_rights_fit_the_abi_floor() {
    // Every handled bit exists at or below ABI 5 (IOCTL_DEV is the
    // highest, introduced at 5); higher rights must never sneak in.
    assert_eq!(HANDLED_FS, (1 << 16) - 1);
    assert_eq!(HANDLED_NET, NET_BIND_TCP | NET_CONNECT_TCP);
    assert_eq!(LANDLOCK_ABI_FLOOR, 5);
    // The output rule grants no execute and no device control.
    assert_eq!(ALLOW_OUTPUT_DIR & FS_EXECUTE, 0);
    assert_eq!(ALLOW_OUTPUT_DIR & FS_IOCTL_DEV, 0);
    // The tree rule grants no write of any kind.
    assert_eq!(
        ALLOW_TREE_READ_EXEC & (FS_WRITE_FILE | FS_MAKE_REG | FS_TRUNCATE),
        0
    );
}

#[test]
fn rule_paths_reject_files_for_the_output_directory() {
    let target = std::ffi::OsStr::new("manifest.json");
    let dir = std::env::temp_dir().join(format!("isolation-rule-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("file");
    std::fs::write(&file, b"x").unwrap();
    let empty = dir.join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    assert!(open_output_dir(&empty, target).is_ok());
    let error = open_output_dir(&file, target).unwrap_err();
    assert!(error.contains("not a directory"), "{error}");
    assert!(open_rule_path(&file).is_ok());
    assert!(open_output_dir(&dir.join("missing"), target).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unusable_output_directories_use_the_contract_wording() {
    use std::os::unix::ffi::OsStrExt as _;
    let target = std::ffi::OsStr::new("manifest.json");
    let dir = std::env::temp_dir().join(format!("isolation-wording-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Missing, file-as-parent and NUL parents all refuse with the
    // contract §3 step-1 shape; the `/` rule path keeps its own.
    let missing = dir.join("no-such-dir");
    let error = open_output_dir(&missing, target).unwrap_err();
    assert!(
        error.starts_with("isolated profile: output directory ")
            && error.contains(" is unusable: "),
        "{error}"
    );
    let file = dir.join("file");
    std::fs::write(&file, b"x").unwrap();
    let error = open_output_dir(&file, target).unwrap_err();
    assert!(
        error.starts_with("isolated profile: output directory ")
            && error.contains(" is unusable: "),
        "{error}"
    );
    let nul = std::ffi::OsStr::from_bytes(b"bad\0dir");
    let error = open_output_dir(Path::new(nul), target).unwrap_err();
    assert!(
        error.starts_with("isolated profile: output directory ")
            && error.contains(" is unusable: "),
        "{error}"
    );
    let error = open_rule_path(&missing).unwrap_err();
    assert!(error.contains("cannot open"), "{error}");
    assert!(
        !error.contains("output directory"),
        "the tree rule is not the output dir: {error}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_nonempty_output_directory_names_dedication() {
    let target = std::ffi::OsStr::new("manifest.json");
    let dir = std::env::temp_dir().join(format!("isolation-dedicated-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let out = dir.join("out");
    let sub = out.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("victim"), b"keep").unwrap();
    let error = open_output_dir(&out, target).unwrap_err();
    assert!(
        error.contains("not empty; use a dedicated directory"),
        "{error}"
    );
    // Empty, or holding only the target name: accepted.
    std::fs::remove_dir_all(&out).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    assert!(open_output_dir(&out, target).is_ok());
    std::fs::write(out.join("manifest.json"), b"stale").unwrap();
    assert!(open_output_dir(&out, target).is_ok());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn target_name_exception_rejects_a_directory() {
    let target = std::ffi::OsStr::new("manifest.json");
    let dir = std::env::temp_dir().join(format!("isolation-target-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let out = dir.join("out");
    std::fs::create_dir_all(out.join("manifest.json")).unwrap();
    std::fs::write(out.join("manifest.json").join("victim"), b"keep").unwrap();
    let error = open_output_dir(&out, target).unwrap_err();
    assert!(
        error.contains("not empty; use a dedicated directory"),
        "{error}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn target_name_exception_rejects_a_hard_link() {
    let target = std::ffi::OsStr::new("manifest.json");
    let dir = std::env::temp_dir().join(format!("isolation-target-nlink-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let outside = dir.join("outside.txt");
    std::fs::write(&outside, b"outside-keep").unwrap();
    std::fs::hard_link(&outside, out.join("manifest.json")).unwrap();
    let error = open_output_dir(&out, target).unwrap_err();
    assert!(
        error.contains("not empty; use a dedicated directory"),
        "{error}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn target_name_exception_rejects_a_symlink() {
    let target = std::ffi::OsStr::new("manifest.json");
    let dir = std::env::temp_dir().join(format!("isolation-target-symlink-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let outside = dir.join("outside.txt");
    std::fs::write(&outside, b"outside-keep").unwrap();
    std::os::unix::fs::symlink(&outside, out.join("manifest.json")).unwrap();
    let error = open_output_dir(&out, target).unwrap_err();
    assert!(
        error.contains("not empty; use a dedicated directory"),
        "{error}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn scoped_rights_follow_the_probed_landlock_abi() {
    // linux/landlock.h: ABSTRACT_UNIX_SOCKET is bit 0, SIGNAL bit 1.
    assert_eq!(LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET, 1);
    assert_eq!(LANDLOCK_SCOPE_SIGNAL, 2);
    assert_eq!(LANDLOCK_ABI_SCOPED, 6);
    // The 16-byte shape is what older kernels accept; the 24-byte
    // shape carries `scoped` on ABI 6+.
    assert_eq!(size_of::<RulesetAttr>(), 16);
    assert_eq!(size_of::<RulesetAttrScoped>(), 24);
    // Below 6 nothing is scoped and the floor stays at 5; 6 and
    // newer confine signals and abstract Unix sockets.
    for abi in [1, 4, 5] {
        assert_eq!(scoped_for_abi(abi), 0, "ABI {abi} must not scope");
    }
    assert_eq!(LANDLOCK_ABI_FLOOR, 5);
    for abi in [6, 7, 8, 10] {
        assert_eq!(
            scoped_for_abi(abi),
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL,
            "ABI {abi} must scope"
        );
    }
}

#[test]
fn arch_gate_runs_before_any_fence_syscall() {
    use std::cell::Cell;
    let landlock_called = Cell::new(false);
    let seccomp_called = Cell::new(false);
    let error = apply_isolated_with(
        false,
        Some(Path::new("/no-such-output-dir")),
        |_| {
            landlock_called.set(true);
            Ok(())
        },
        || {
            seccomp_called.set(true);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error, "isolated profile: x86-64 only");
    assert!(
        !landlock_called.get(),
        "the arch gate must run before Landlock"
    );
    assert!(
        !seccomp_called.get(),
        "the arch gate must run before seccomp"
    );
}

#[test]
fn supported_arch_runs_both_stages_in_order() {
    use std::cell::RefCell;
    let order = RefCell::new(Vec::new());
    let result = apply_isolated_with(
        true,
        None,
        |dir| {
            order.borrow_mut().push("landlock");
            assert_eq!(dir, None);
            Ok(())
        },
        || {
            order.borrow_mut().push("seccomp");
            Ok(())
        },
    );
    assert!(result.is_ok());
    assert_eq!(*order.borrow(), ["landlock", "seccomp"]);
    let error = apply_isolated_with(
        true,
        None,
        |_| Err("landlock stage failed".to_string()),
        || {
            panic!("seccomp must not run after a Landlock failure");
        },
    )
    .unwrap_err();
    assert_eq!(error, "landlock stage failed");
}

/// A classic-BPF interpreter over (arch, nr, arg0, arg1, arg2):
/// the executable meaning of the built filter. Every denylisted
/// number below is evaluated to its verdict, so a mistargeted jump
/// or a flipped patch fails here instead of silently fencing the
/// wrong syscall.
fn eval_filter(insns: &[SockFilter], arch: u32, nr: u32, arg0: u32, arg1: u32) -> u32 {
    eval_filter_args(insns, arch, nr, arg0, arg1, 0)
}

fn eval_filter_args(
    insns: &[SockFilter],
    arch: u32,
    nr: u32,
    arg0: u32,
    arg1: u32,
    arg2: u32,
) -> u32 {
    let mut acc = 0u32;
    let mut pc = 0usize;
    for _ in 0..insns.len() + 16 {
        let insn = &insns[pc];
        match insn.code {
            BPF_LD_W_ABS => {
                acc = match insn.k {
                    NR_OFFSET => nr,
                    ARCH_OFFSET => arch,
                    ARG0_LO_OFFSET => arg0,
                    ARG1_LO_OFFSET => arg1,
                    ARG2_LO_OFFSET => arg2,
                    other => panic!("evaluator hit an unexpected load offset {other}"),
                };
                pc += 1;
            }
            BPF_JMP_JEQ_K => {
                pc += 1 + if acc == insn.k { insn.jt } else { insn.jf } as usize;
            }
            BPF_JMP_JGE_K => {
                pc += 1 + if acc >= insn.k { insn.jt } else { insn.jf } as usize;
            }
            BPF_ALU_AND_K => {
                acc &= insn.k;
                pc += 1;
            }
            BPF_RET_K => return insn.k,
            other => panic!("evaluator hit an unexpected opcode {other:#x}"),
        }
    }
    panic!("filter did not return");
}

#[test]
fn every_denied_syscall_evaluates_to_eacces() {
    let insns = FilterBuilder::new().build().unwrap();
    let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    // Each number is keyed to libc, not to itself: a wrong constant
    // fails the equality instead of fencing the wrong syscall.
    let keyed: &[(u32, libc::c_long, &str)] = &[
        (SYS_CONNECT, libc::SYS_connect, "connect"),
        (SYS_BIND, libc::SYS_bind, "bind"),
        (SYS_LISTEN, libc::SYS_listen, "listen"),
        (SYS_ACCEPT, libc::SYS_accept, "accept"),
        (SYS_ACCEPT4, libc::SYS_accept4, "accept4"),
        (SYS_EXECVE, libc::SYS_execve, "execve"),
        (SYS_EXECVEAT, libc::SYS_execveat, "execveat"),
        (SYS_MOUNT, libc::SYS_mount, "mount"),
        (SYS_UMOUNT2, libc::SYS_umount2, "umount2"),
        (SYS_PIVOT_ROOT, libc::SYS_pivot_root, "pivot_root"),
        (SYS_MOVE_MOUNT, libc::SYS_move_mount, "move_mount"),
        (SYS_OPEN_TREE, libc::SYS_open_tree, "open_tree"),
        // open_tree_attr postdates libc 0.2.189; its number is from
        // asm/unistd_64.h: 467.
        (SYS_OPEN_TREE_ATTR, 467, "open_tree_attr"),
        (SYS_MOUNT_SETATTR, libc::SYS_mount_setattr, "mount_setattr"),
        (SYS_FSOPEN, libc::SYS_fsopen, "fsopen"),
        (SYS_FSMOUNT, libc::SYS_fsmount, "fsmount"),
        (SYS_FSCONFIG, libc::SYS_fsconfig, "fsconfig"),
        (SYS_FSPICK, libc::SYS_fspick, "fspick"),
        (SYS_UNSHARE, libc::SYS_unshare, "unshare"),
        (SYS_SETNS, libc::SYS_setns, "setns"),
        (SYS_PTRACE, libc::SYS_ptrace, "ptrace"),
        (
            SYS_PROCESS_VM_WRITEV,
            libc::SYS_process_vm_writev,
            "process_vm_writev",
        ),
        (
            SYS_PROCESS_VM_READV,
            libc::SYS_process_vm_readv,
            "process_vm_readv",
        ),
        (SYS_PIDFD_GETFD, libc::SYS_pidfd_getfd, "pidfd_getfd"),
        (
            SYS_PROCESS_MADVISE,
            libc::SYS_process_madvise,
            "process_madvise",
        ),
        (SYS_KCMP, libc::SYS_kcmp, "kcmp"),
        (SYS_MOVE_PAGES, libc::SYS_move_pages, "move_pages"),
        (SYS_MIGRATE_PAGES, libc::SYS_migrate_pages, "migrate_pages"),
        (SYS_BPF, libc::SYS_bpf, "bpf"),
        (
            SYS_PERF_EVENT_OPEN,
            libc::SYS_perf_event_open,
            "perf_event_open",
        ),
        (SYS_USERFAULTFD, libc::SYS_userfaultfd, "userfaultfd"),
        (
            SYS_NAME_TO_HANDLE_AT,
            libc::SYS_name_to_handle_at,
            "name_to_handle_at",
        ),
        (
            SYS_OPEN_BY_HANDLE_AT,
            libc::SYS_open_by_handle_at,
            "open_by_handle_at",
        ),
        (SYS_KEYCTL, libc::SYS_keyctl, "keyctl"),
        (SYS_ADD_KEY, libc::SYS_add_key, "add_key"),
        (SYS_REQUEST_KEY, libc::SYS_request_key, "request_key"),
        (SYS_INIT_MODULE, libc::SYS_init_module, "init_module"),
        (SYS_FINIT_MODULE, libc::SYS_finit_module, "finit_module"),
        (SYS_DELETE_MODULE, libc::SYS_delete_module, "delete_module"),
        (SYS_KEXEC_LOAD, libc::SYS_kexec_load, "kexec_load"),
        (
            SYS_KEXEC_FILE_LOAD,
            libc::SYS_kexec_file_load,
            "kexec_file_load",
        ),
        (SYS_REBOOT, libc::SYS_reboot, "reboot"),
        (SYS_IOPL, libc::SYS_iopl, "iopl"),
        (SYS_IOPERM, libc::SYS_ioperm, "ioperm"),
        (SYS_SWAPON, libc::SYS_swapon, "swapon"),
        (SYS_SWAPOFF, libc::SYS_swapoff, "swapoff"),
        (SYS_SETHOSTNAME, libc::SYS_sethostname, "sethostname"),
        (SYS_SETDOMAINNAME, libc::SYS_setdomainname, "setdomainname"),
        (SYS_ACCT, libc::SYS_acct, "acct"),
        (
            SYS_IO_URING_SETUP,
            libc::SYS_io_uring_setup,
            "io_uring_setup",
        ),
        (
            SYS_IO_URING_ENTER,
            libc::SYS_io_uring_enter,
            "io_uring_enter",
        ),
        (
            SYS_IO_URING_REGISTER,
            libc::SYS_io_uring_register,
            "io_uring_register",
        ),
        (SYS_CHMOD, libc::SYS_chmod, "chmod"),
        (SYS_FCHMOD, libc::SYS_fchmod, "fchmod"),
        (SYS_FCHMODAT, libc::SYS_fchmodat, "fchmodat"),
        (SYS_FCHMODAT2, libc::SYS_fchmodat2, "fchmodat2"),
        (SYS_CHOWN, libc::SYS_chown, "chown"),
        (SYS_FCHOWN, libc::SYS_fchown, "fchown"),
        (SYS_LCHOWN, libc::SYS_lchown, "lchown"),
        (SYS_FCHOWNAT, libc::SYS_fchownat, "fchownat"),
        (SYS_SETXATTR, libc::SYS_setxattr, "setxattr"),
        (SYS_LSETXATTR, libc::SYS_lsetxattr, "lsetxattr"),
        (SYS_FSETXATTR, libc::SYS_fsetxattr, "fsetxattr"),
        (SYS_REMOVEXATTR, libc::SYS_removexattr, "removexattr"),
        (SYS_LREMOVEXATTR, libc::SYS_lremovexattr, "lremovexattr"),
        (SYS_FREMOVEXATTR, libc::SYS_fremovexattr, "fremovexattr"),
        // setxattrat/removexattrat postdate libc 0.2.189; their
        // numbers are from asm/unistd_64.h: 463 and 466.
        (SYS_SETXATTRAT, 463, "setxattrat"),
        (SYS_REMOVEXATTRAT, 466, "removexattrat"),
        (SYS_UTIME, libc::SYS_utime, "utime"),
        (SYS_UTIMES, libc::SYS_utimes, "utimes"),
        (SYS_FUTIMESAT, libc::SYS_futimesat, "futimesat"),
        (SYS_UTIMENSAT, libc::SYS_utimensat, "utimensat"),
        // file_setattr postdates libc 0.2.189; its number is from
        // asm/unistd_64.h: 469.
        (SYS_FILE_SETATTR, 469, "file_setattr"),
    ];
    assert_eq!(
        keyed.len(),
        DENY_ALWAYS.len(),
        "the libc-keyed table must cover the whole denylist"
    );
    for (ours, want, name) in keyed {
        assert_eq!(*ours, *want as u32, "wrong number for {name}");
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_X86_64, *ours, 0, 0),
            denied,
            "{name} escapes the fence"
        );
    }
    // socket() with an IP domain is denied; AF_UNIX stays allowed
    // for the loader, and AF_NETLINK keeps only the route protocol
    // (protocol 0 here; the other protocols have their own test).
    assert_eq!(
        eval_filter(
            &insns,
            AUDIT_ARCH_X86_64,
            SYS_SOCKET,
            2, /* AF_INET */
            0
        ),
        denied,
        "AF_INET socket escapes the fence"
    );
    assert_eq!(
        eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_SOCKET, AF_UNIX, 0),
        SECCOMP_RET_ALLOW,
        "AF_UNIX socket must stay allowed"
    );
    assert_eq!(
        eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_SOCKET, AF_NETLINK, 0),
        SECCOMP_RET_ALLOW,
        "AF_NETLINK socket must stay allowed"
    );
    // An ordinary syscall stays allowed.
    assert_eq!(
        eval_filter(&insns, AUDIT_ARCH_X86_64, libc::SYS_read as u32, 0, 0),
        SECCOMP_RET_ALLOW,
        "read must stay allowed"
    );
}

#[test]
fn ptrace_equivalent_remote_access_syscalls_evaluate_to_eacces() {
    let insns = FilterBuilder::new().build().unwrap();
    let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    // process_vm_readv reads another process's memory and pidfd_getfd
    // steals its descriptors: ptrace-equivalent without ptrace. Each
    // number is keyed to libc, like the denylist table above.
    for (nr, want, name) in [
        (
            SYS_PROCESS_VM_READV,
            libc::SYS_process_vm_readv,
            "process_vm_readv",
        ),
        (SYS_PIDFD_GETFD, libc::SYS_pidfd_getfd, "pidfd_getfd"),
        (
            SYS_PROCESS_MADVISE,
            libc::SYS_process_madvise,
            "process_madvise",
        ),
        (SYS_KCMP, libc::SYS_kcmp, "kcmp"),
        (SYS_MOVE_PAGES, libc::SYS_move_pages, "move_pages"),
        (SYS_MIGRATE_PAGES, libc::SYS_migrate_pages, "migrate_pages"),
    ] {
        assert_eq!(nr, want as u32, "wrong number for {name}");
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_X86_64, nr, 0, 0),
            denied,
            "{name} escapes the fence"
        );
    }
}

#[test]
fn a_foreign_arch_gets_enosys() {
    let insns = FilterBuilder::new().build().unwrap();
    let enosys = SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
    for arch in [
        62,          // bare EM_X86_64, never the seccomp_data value
        0x4000_0003, // AUDIT_ARCH_I386
    ] {
        assert_eq!(
            eval_filter(&insns, arch, libc::SYS_read as u32, 0, 0),
            enosys,
            "arch {arch:#x} escapes the gate"
        );
    }
}

#[test]
fn fence_context_checks_reject_every_weak_caller() {
    // Landlock `restrict_self` and seccomp fence only the calling
    // thread and need `no_new_privs`: anything else refuses.
    let weak = [
        (
            FenceContext {
                no_new_privs: 0,
                euid: 1000,
                threads: 1,
            },
            "no_new_privs",
        ),
        (
            FenceContext {
                no_new_privs: 1,
                euid: 0,
                threads: 1,
            },
            "root",
        ),
        (
            FenceContext {
                no_new_privs: 1,
                euid: 1000,
                threads: 2,
            },
            "multithreaded",
        ),
    ];
    for (context, cause) in weak {
        let error = check_fence_context(&context).unwrap_err();
        assert!(
            error.starts_with("isolated profile: refusing to fence"),
            "{cause}: {error}"
        );
    }
    assert!(
        check_fence_context(&FenceContext {
            no_new_privs: 1,
            euid: 1000,
            threads: 1,
        })
        .is_ok()
    );
}

#[test]
fn fence_context_reads_the_calling_process() {
    let context = read_fence_context().unwrap();
    assert_eq!(context.euid, unsafe { libc::geteuid() });
    assert!(context.threads >= 1, "a process has at least one thread");
    assert!(context.no_new_privs == 0 || context.no_new_privs == 1);
}

#[test]
fn apply_isolated_refuses_without_fence_context_in_a_child() {
    // Wiring: apply_isolated must refuse when the calling context is
    // weak. Fork so a successful fence (or a mutant that skips the
    // check and fences) cannot affect the runner. The child prints
    // nothing and exits 0 only on the expected refusal.
    //
    // When the runner itself is fence-ready (no_new_privs set,
    // non-root), a plain child would fence successfully, so the
    // child starts a second thread first and must hit the
    // multithreaded refusal instead: every runner shape is checked,
    // none skipped. The parent reaps with a deadline: a hung child
    // is killed and fails the test instead of hanging the suite.
    let fence_ready = read_fence_context()
        .map(|parent| parent.no_new_privs == 1 && parent.euid != 0)
        .unwrap_or(false);
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        if fence_ready {
            // A second thread makes this child multithreaded; the
            // fence must refuse it. The thread idles until _exit.
            static READY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            let _thread = std::thread::spawn(|| {
                READY.store(true, std::sync::atomic::Ordering::SeqCst);
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(60));
                }
            });
            let started = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !READY.load(std::sync::atomic::Ordering::SeqCst) {
                if std::time::Instant::now() >= started {
                    unsafe { libc::_exit(4) };
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            // _exit directly in each arm: no drop in the child.
            match apply_isolated(None) {
                Err(error) if error.contains("refusing to fence a multithreaded process") => unsafe {
                    libc::_exit(0)
                },
                Err(_) => unsafe { libc::_exit(2) },
                Ok(()) => unsafe { libc::_exit(3) },
            }
        }
        // _exit directly in each arm: no drop in the child after fork.
        match apply_isolated(None) {
            Err(error) if error.contains("refusing to fence") => unsafe { libc::_exit(0) },
            Err(_) => unsafe { libc::_exit(2) },
            Ok(()) => unsafe { libc::_exit(3) },
        }
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut status = 0;
    let waited = loop {
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if waited == pid {
            break waited;
        }
        if waited < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error();
            if errno == Some(libc::EINTR) {
                continue;
            }
            break waited;
        }
        if std::time::Instant::now() >= deadline {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            // Reap the killed child so it never leaks as a zombie; a
            // blocking wait is safe now that it is dying.
            let mut reaped = 0;
            unsafe { libc::waitpid(pid, &mut reaped, 0) };
            panic!("fence-context child did not exit within 10s; killed");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    assert_eq!(waited, pid, "waitpid failed");
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "child must refuse with fence-context wording, status={status}"
    );
}

#[test]
fn terminal_injection_ioctls_evaluate_to_eacces() {
    let insns = FilterBuilder::new().build().unwrap();
    let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    assert_eq!(SYS_IOCTL, libc::SYS_ioctl as u32, "wrong number for ioctl");
    assert_eq!(TIOCSTI, libc::TIOCSTI as u32, "wrong TIOCSTI");
    assert_eq!(TIOCLINUX, libc::TIOCLINUX as u32, "wrong TIOCLINUX");
    // TIOCSTI/TIOCLINUX inject input into the operator's terminal;
    // they are denied alongside the filesystem-mutation type bytes
    // below, while ordinary ioctls stay allowed.
    for cmd in [TIOCSTI, TIOCLINUX] {
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_IOCTL, 0, cmd),
            denied,
            "ioctl {cmd:#x} escapes the fence"
        );
    }
    assert_eq!(
        eval_filter(
            &insns,
            AUDIT_ARCH_X86_64,
            SYS_IOCTL,
            0,
            0x5401 /* TCGETS */
        ),
        SECCOMP_RET_ALLOW,
        "ordinary ioctls must stay allowed"
    );
}

#[test]
fn inode_attribute_ioctls_evaluate_to_eacces() {
    let insns = FilterBuilder::new().build().unwrap();
    let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    // Inode mutators reachable from an O_RDONLY fd (Landlock's
    // IOCTL_DEV does not mediate regular files): each must deny by
    // its type byte. Numbers from linux/fs.h, linux/fsverity.h and
    // linux/fscrypt.h; the 32-bit SETFLAGS value denies as type 'f'
    // like the rest.
    let cmds: &[(u32, u32, &str)] = &[
        (FS_IOC_SETFLAGS, 0x4008_6602, "FS_IOC_SETFLAGS"),
        (FS_IOC_SETFLAGS32, 0x4004_6602, "FS_IOC_SETFLAGS32"),
        (FS_IOC_FSSETXATTR, 0x401c_5820, "FS_IOC_FSSETXATTR"),
        (FS_IOC_ENABLE_VERITY, 0x4080_6685, "FS_IOC_ENABLE_VERITY"),
        (
            FS_IOC_SET_ENCRYPTION_POLICY,
            0x800c_6613,
            "FS_IOC_SET_ENCRYPTION_POLICY",
        ),
        (FS_IOC_SETVERSION, 0x4008_7602, "FS_IOC_SETVERSION"),
    ];
    for (ours, want, name) in cmds {
        assert_eq!(*ours, *want, "wrong number for {name}");
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_IOCTL, 0, *ours),
            denied,
            "{name} ({ours:#x}) escapes the fence"
        );
    }
    assert_eq!(
        eval_filter(
            &insns,
            AUDIT_ARCH_X86_64,
            SYS_IOCTL,
            0,
            0x5401 /* TCGETS */
        ),
        SECCOMP_RET_ALLOW,
        "ordinary ioctls must stay allowed"
    );
}

#[test]
fn ioctl_mutation_type_bytes_evaluate_to_eacces() {
    let insns = FilterBuilder::new().build().unwrap();
    let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    // Filesystem-mutation ioctls are denied by type byte (_IOC_TYPE
    // in bits 8-15): btrfs subvolume/snapshot creation bypasses the
    // Landlock path hooks, so exact-command denials cannot cover
    // it. Numbers from linux/btrfs.h, linux/fs.h, linux/fscrypt.h,
    // linux/ext4.h, linux/f2fs.h, linux/msdos_fs.h and the in-tree
    // fs/ocfs2/ocfs2_ioctl.h (no uapi header carries the ocfs2
    // numbers).
    let cmds: &[(u32, &str)] = &[
        (0x5000_940e, "BTRFS_IOC_SUBVOL_CREATE"),
        (0x5000_9418, "BTRFS_IOC_SUBVOL_CREATE_V2"),
        (0x5000_9401, "BTRFS_IOC_SNAP_CREATE"),
        (0x5000_9417, "BTRFS_IOC_SNAP_CREATE_V2"),
        (0x5000_940f, "BTRFS_IOC_SNAP_DESTROY"),
        (0x4008_941a, "BTRFS_IOC_SUBVOL_SETFLAGS"),
        (0x4004_9409, "FICLONE"),
        (0x4008_6604, "EXT4_IOC_SETVERSION"),
        (0xc040_6618, "FS_IOC_REMOVE_ENCRYPTION_KEY"),
        (0x4004_f50d, "F2FS_IOC_SET_PIN_FILE"),
        (0x4018_6f04, "OCFS2_IOC_REFLINK"),
        (0x4004_7211, "FAT_IOCTL_SET_ATTRIBUTES"),
        (0xc018_9436, "FIDEDUPERANGE"),
        (0x4020_940d, "FICLONERANGE"),
    ];
    for (cmd, name) in cmds {
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_IOCTL, 0, *cmd),
            denied,
            "{name} ({cmd:#x}) escapes the fence"
        );
    }
    // Ordinary terminal-window and availability queries stay
    // allowed: the type rule must not swallow type 'T' (0x54).
    // The close-on-exec flags ride the same type on x86-64.
    assert_eq!(0x5451, libc::FIOCLEX as u32, "wrong FIOCLEX");
    assert_eq!(0x5450, libc::FIONCLEX as u32, "wrong FIONCLEX");
    for cmd in [
        0x5401, /* TCGETS */
        0x5413, /* TIOCGWINSZ */
        0x541b, /* FIONREAD */
        0x5421, /* FIONBIO */
        0x5451, /* FIOCLEX */
        0x5450, /* FIONCLEX */
    ] {
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_IOCTL, 0, cmd),
            SECCOMP_RET_ALLOW,
            "ioctl {cmd:#x} must stay allowed"
        );
    }
}

#[test]
fn file_setattr_evaluates_to_eacces() {
    let insns = FilterBuilder::new().build().unwrap();
    let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    // file_setattr postdates libc 0.2.189; the number is from
    // asm/unistd_64.h: 469. It mutates inode flags Landlock cannot
    // restrict, like the SETFLAGS ioctl above.
    assert_eq!(SYS_FILE_SETATTR, 469, "wrong number for file_setattr");
    assert_eq!(
        eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_FILE_SETATTR, 0, 0),
        denied,
        "file_setattr escapes the fence"
    );
}

#[test]
fn prlimit64_on_other_pids_evaluates_to_eacces() {
    let insns = FilterBuilder::new().build().unwrap();
    let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    // prlimit64: pid 0 is the calling process (libc passes 0 for
    // self), which stays allowed; any other pid would lower a
    // sibling's limits and is denied.
    assert_eq!(
        SYS_PRLIMIT64,
        libc::SYS_prlimit64 as u32,
        "wrong number for prlimit64"
    );
    assert_eq!(
        eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_PRLIMIT64, 0, 0),
        SECCOMP_RET_ALLOW,
        "prlimit64 on self must stay allowed"
    );
    for pid in [1u32, 1234u32, u32::MAX] {
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_PRLIMIT64, pid, 0),
            denied,
            "prlimit64 on pid {pid} escapes the fence"
        );
    }
}
