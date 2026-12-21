
#[test]
fn mount_attribute_syscalls_evaluate_to_eacces() {
    let insns = FilterBuilder::new().build().unwrap();
    let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    // mount_setattr retunes a mount; open_tree_attr postdates libc
    // 0.2.189 (asm/unistd_64.h: 467) and opens a detached mount with
    // attributes. Both escape mount-namespace containment like the
    // already-denied open_tree/move_mount.
    assert_eq!(
        SYS_MOUNT_SETATTR,
        libc::SYS_mount_setattr as u32,
        "wrong number for mount_setattr"
    );
    assert_eq!(SYS_OPEN_TREE_ATTR, 467, "wrong number for open_tree_attr");
    assert_eq!(
        SYS_FSCONFIG,
        libc::SYS_fsconfig as u32,
        "wrong number for fsconfig"
    );
    assert_eq!(
        SYS_FSPICK,
        libc::SYS_fspick as u32,
        "wrong number for fspick"
    );
    for (nr, name) in [
        (SYS_MOUNT_SETATTR, "mount_setattr"),
        (SYS_OPEN_TREE_ATTR, "open_tree_attr"),
        (SYS_FSCONFIG, "fsconfig"),
        (SYS_FSPICK, "fspick"),
    ] {
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_X86_64, nr, 0, 0),
            denied,
            "{name} escapes the fence"
        );
    }
}

#[test]
fn clone_with_namespace_flags_evaluates_to_eacces() {
    let insns = FilterBuilder::new().build().unwrap();
    let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    assert_eq!(SYS_CLONE, libc::SYS_clone as u32, "wrong number for clone");
    // Each CLONE_NEW* bit is keyed to libc, not to itself: the mask
    // below must be exactly their union, or a namespace-creating
    // clone escapes the fence.
    let new_bits: &[(u32, libc::c_int, &str)] = &[
        (0x0002_0000, libc::CLONE_NEWNS, "NEWNS"),
        (0x0400_0000, libc::CLONE_NEWUTS, "NEWUTS"),
        (0x0800_0000, libc::CLONE_NEWIPC, "NEWIPC"),
        (0x2000_0000, libc::CLONE_NEWPID, "NEWPID"),
        (0x4000_0000, libc::CLONE_NEWNET, "NEWNET"),
        (0x1000_0000, libc::CLONE_NEWUSER, "NEWUSER"),
        (0x0200_0000, libc::CLONE_NEWCGROUP, "NEWCGROUP"),
        (0x0000_0080, libc::CLONE_NEWTIME, "NEWTIME"),
    ];
    let mut union = 0u32;
    for (ours, want, name) in new_bits {
        assert_eq!(*ours, *want as u32, "wrong bit for CLONE_{name}");
        union |= *ours;
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_CLONE, *ours, 0),
            denied,
            "clone(CLONE_{name}) escapes the fence"
        );
    }
    assert_eq!(
        CLONE_NEW_MASK, union,
        "the fence mask must cover all eight bits"
    );
    assert_eq!(
        eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_CLONE, union, 0),
        denied,
        "clone with every CLONE_NEW* bit escapes the fence"
    );
    // The plain thread flags glibc's pthread_create passes after its
    // clone3 fallback stay allowed, as does fork (SIGCHLD).
    let thread_flags = (libc::CLONE_VM
        | libc::CLONE_FS
        | libc::CLONE_FILES
        | libc::CLONE_SIGHAND
        | libc::CLONE_THREAD
        | libc::CLONE_SYSVSEM
        | libc::CLONE_SETTLS
        | libc::CLONE_PARENT_SETTID
        | libc::CLONE_CHILD_CLEARTID) as u32;
    assert_eq!(
        thread_flags & CLONE_NEW_MASK,
        0,
        "thread flags must not intersect the namespace mask"
    );
    for flags in [thread_flags, libc::SIGCHLD as u32] {
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_CLONE, flags, 0),
            SECCOMP_RET_ALLOW,
            "clone({flags:#x}) must stay allowed"
        );
    }
}

#[test]
fn clone3_evaluates_to_enosys() {
    let insns = FilterBuilder::new().build().unwrap();
    // ENOSYS, not EACCES: glibc's pthread_create falls back to clone
    // only on ENOSYS; anything else would break thread creation.
    let enosys = SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
    assert_eq!(
        SYS_CLONE3,
        libc::SYS_clone3 as u32,
        "wrong number for clone3"
    );
    assert_eq!(
        eval_filter(&insns, AUDIT_ARCH_X86_64, SYS_CLONE3, 0, 0),
        enosys,
        "clone3 escapes the fence"
    );
}

#[test]
fn netlink_socket_protocols_are_restricted() {
    let insns = FilterBuilder::new().build().unwrap();
    let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    assert_eq!(
        NETLINK_ROUTE,
        libc::NETLINK_ROUTE as u32,
        "wrong NETLINK_ROUTE"
    );
    assert_eq!(
        eval_filter_args(
            &insns,
            AUDIT_ARCH_X86_64,
            SYS_SOCKET,
            AF_NETLINK,
            1,
            NETLINK_ROUTE
        ),
        SECCOMP_RET_ALLOW,
        "AF_NETLINK protocol 0 must stay allowed"
    );
    // Netfilter, sock-diag, generic and uevent all drive privileged
    // kernel subsystems through their own protocols; each is keyed to
    // libc like the denylist numbers.
    let denied_protocols: &[(u32, libc::c_int, &str)] = &[
        (12, libc::NETLINK_NETFILTER, "NETFILTER"),
        (4, libc::NETLINK_SOCK_DIAG, "SOCK_DIAG"),
        (16, libc::NETLINK_GENERIC, "GENERIC"),
        (15, libc::NETLINK_KOBJECT_UEVENT, "KOBJECT_UEVENT"),
    ];
    for (ours, want, name) in denied_protocols {
        assert_eq!(*ours, *want as u32, "wrong NETLINK_{name}");
        assert_eq!(
            eval_filter_args(&insns, AUDIT_ARCH_X86_64, SYS_SOCKET, AF_NETLINK, 1, *ours),
            denied,
            "AF_NETLINK protocol {name} escapes the fence"
        );
    }
}

#[test]
fn x32_syscall_numbers_get_enosys() {
    let insns = FilterBuilder::new().build().unwrap();
    let enosys = SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
    for nr in [
        0x4000_0000 | libc::SYS_read as u32,
        0x4000_0000 | SYS_SOCKET,
        0x4000_0000 | SYS_EXECVE,
        u32::MAX,
    ] {
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_X86_64, nr, 0, 0),
            enosys,
            "x32 nr {nr:#x} escapes the fence"
        );
    }
}
