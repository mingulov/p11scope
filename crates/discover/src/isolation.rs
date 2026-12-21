//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Optional isolated profile for the discover helper.
//!
//! Contract: the internal helper-isolation contract (task 7.07a,
//! helper-policy part). The fence is Landlock (read-only
//! filesystem plus denied TCP bind/connect) followed by a seccomp denylist
//! (no IP networking or socket connect/bind; no exec, mount, ptrace, BPF,
//! io_uring, keyring, namespace or file-metadata syscalls; `clone` with
//! any `CLONE_NEW*` flag is denied while plain thread creation stays
//! allowed; `AF_NETLINK` keeps only the route protocol; no
//! terminal-input-injection ioctls or filesystem-mutation ioctl types).
//! Every denial fails with `EACCES`, never kill/trap, so a fenced
//! provider call reads as an ordinary error — except `clone3`, which
//! fails with `ENOSYS` so the C library falls back to `clone`. Applied
//! after the shared privilege drop and before any provider code runs;
//! any failure refuses before `dlopen`.
//!
//! Documented residuals: the provider still runs in-process as the
//! helper's uid with its environment, supplementary groups, readable
//! files and priority changes (setpriority, sched_setscheduler,
//! ioprio_set); on Landlock ABI below 6 it may also signal your
//! processes (ABI 6 and newer confine signals and abstract Unix
//! sockets to the fenced domain); other terminal ioctls pass, as does
//! `AF_UNIX` datagram `sendto` without `connect`.

use std::fs::File;
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

/// Minimum Landlock ABI: 5 carries `IOCTL_DEV` on top of the ABI 4 TCP
/// rights, so every handled right below is enforceable. Below the floor
/// the profile refuses; it never silently runs weaker.
pub const LANDLOCK_ABI_FLOOR: libc::c_long = 5;

const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

// Filesystem rights (linux/landlock.h, ABI 1 unless noted).
const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13; // ABI 2
const FS_TRUNCATE: u64 = 1 << 14; // ABI 3
const FS_IOCTL_DEV: u64 = 1 << 15; // ABI 5
// Network rights (ABI 4). No port rules are ever added: handling them
// without a rule denies every TCP bind/connect.
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;

/// Everything the ruleset mediates. Reads and execute are granted on `/`
/// (§4 needs matrix); writes only on the `-o` parent directory, which
/// must be dedicated: the rule covers its whole subtree.
const HANDLED_FS: u64 = FS_EXECUTE
    | FS_WRITE_FILE
    | FS_READ_FILE
    | FS_READ_DIR
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_CHAR
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SOCK
    | FS_MAKE_FIFO
    | FS_MAKE_BLOCK
    | FS_MAKE_SYM
    | FS_REFER
    | FS_TRUNCATE
    | FS_IOCTL_DEV;
const HANDLED_NET: u64 = NET_BIND_TCP | NET_CONNECT_TCP;

/// Granted on `/`: the loader, lazy dependencies, provider reads and the
/// helper's own `/proc/self/maps` and object-identity reads keep working.
const ALLOW_TREE_READ_EXEC: u64 = FS_READ_FILE | FS_READ_DIR | FS_EXECUTE;
/// Granted on the `-o` parent directory: create, fsync, rename over a
/// regular file, unlink on failure. Nothing else is writable, and no
/// refer/truncate: the writer creates with `O_EXCL`, never truncates or
/// links, and renames within the directory.
const ALLOW_OUTPUT_DIR: u64 =
    FS_READ_FILE | FS_WRITE_FILE | FS_READ_DIR | FS_REMOVE_FILE | FS_MAKE_REG;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

/// The ABI 6+ ruleset: `scoped` confines signals and abstract Unix
/// sockets to the fenced domain. Older kernels get the 16-byte shape
/// above (a larger struct would be refused), so the size follows the
/// probed ABI, never the build.
#[repr(C)]
struct RulesetAttrScoped {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

// Landlock scope rights (linux/landlock.h, ABI 6).
const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;
/// First ABI carrying the `scoped` ruleset field.
const LANDLOCK_ABI_SCOPED: libc::c_long = 6;

/// The `scoped` rights for a probed ABI: signals plus abstract Unix
/// sockets on ABI 6 and newer, nothing below. The floor stays at 5:
/// older kernels fence without scoping, exactly as before.
fn scoped_for_abi(abi: libc::c_long) -> u64 {
    if abi >= LANDLOCK_ABI_SCOPED {
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
    } else {
        0
    }
}

#[repr(C)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
    // Explicit padding. The kernel's own struct is these leading 12
    // bytes (`allowed_access` + `parent_fd`); the tail is ignored.
    _padding: u32,
}

// --- seccomp filter -----------------------------------------------------

const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
// The full audit arch token the kernel reports in seccomp_data.arch:
// EM_X86_64 (62) with the 64-bit and little-endian bits set. Comparing
// against bare 62 denies every syscall with ENOSYS.
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const ARCH_OFFSET: u32 = 4;
const NR_OFFSET: u32 = 0;
const ARG0_LO_OFFSET: u32 = 16;
const ARG1_LO_OFFSET: u32 = 24;
const ARG2_LO_OFFSET: u32 = 32;
const AF_UNIX: u32 = 1;
const AF_NETLINK: u32 = 16;
/// The only `AF_NETLINK` protocol the fence allows: `NETLINK_ROUTE`
/// (0). Every other protocol (netfilter, uevent, generic, ...) can
/// drive privileged kernel subsystems and is denied.
const NETLINK_ROUTE: u32 = 0;
/// Every `CLONE_NEW*` bit a provider could pass to `clone` to enter a
/// new namespace: `NEWNS NEWUTS NEWIPC NEWPID NEWNET NEWUSER NEWCGROUP
/// NEWTIME` = `0x7E020080`. Plain thread creation (what glibc's
/// `pthread_create` passes after its `clone3` fallback) sets none of
/// these and stays allowed.
const CLONE_NEW_MASK: u32 = 0x7E02_0080;
// Ioctl denials below: terminal-input-injection stays exact
// (TIOCSTI/TIOCLINUX), while filesystem mutation is denied by _IOC_TYPE
// byte (bits 8-15 of the command): btrfs subvolume/snapshot creation
// and ocfs2 reflink bypass the Landlock path hooks, and the inode
// mutators are reachable from an O_RDONLY fd (Landlock's IOCTL_DEV
// does not mediate regular files). Every other ioctl stays allowed.
const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541C;
// Masked command values (cmd & 0xff00): btrfs 0x94 (incl.
// FICLONE/FIDEDUPERANGE/FICLONERANGE), 'f' 0x66 (inode flags, verity,
// fscrypt), 'X' 0x58 (fsxattr), 'v' 0x76 (versions), f2fs 0xf5,
// ocfs2 'o' 0x6f (reflink and group ioctls) and FAT 'r' 0x72
// (attribute mutation). The 'o'/'r' collateral is UBI/DVB device
// ioctls only, never needed at discovery.
// These are the x86-64 (asm-generic) numbers: on powerpc, alpha,
// sparc and mips FIOCLEX/FIONBIO ride 'f' instead of 'T', so the same
// bytes would read differently there. The arch gate and the x86-64-only
// helper admit only x86-64 callers, so these are the only numbers that
// can arrive.
const IOCTL_TYPE_BTRFS: u32 = 0x9400;
const IOCTL_TYPE_FS: u32 = 0x6600;
const IOCTL_TYPE_FSXATTR: u32 = 0x5800;
const IOCTL_TYPE_FSVER: u32 = 0x7600;
const IOCTL_TYPE_F2FS: u32 = 0xf500;
const IOCTL_TYPE_OCFS2: u32 = 0x6f00;
const IOCTL_TYPE_FAT: u32 = 0x7200;

// x86-64 syscall numbers in the denylist (contract §5).
const SYS_IOCTL: u32 = 16;
const SYS_SOCKET: u32 = 41;
const SYS_PRLIMIT64: u32 = 302;
const SYS_CLONE: u32 = 56;
const SYS_CLONE3: u32 = 435;
const SYS_UNSHARE: u32 = 272;
const SYS_SETNS: u32 = 308;
const SYS_CONNECT: u32 = 42;
const SYS_BIND: u32 = 49;
const SYS_LISTEN: u32 = 50;
const SYS_ACCEPT: u32 = 43;
const SYS_ACCEPT4: u32 = 288;
const SYS_EXECVE: u32 = 59;
const SYS_EXECVEAT: u32 = 322;
const SYS_MOUNT: u32 = 165;
const SYS_UMOUNT2: u32 = 166;
const SYS_PIVOT_ROOT: u32 = 155;
const SYS_MOVE_MOUNT: u32 = 429;
const SYS_OPEN_TREE: u32 = 428;
const SYS_OPEN_TREE_ATTR: u32 = 467;
const SYS_MOUNT_SETATTR: u32 = 442;
const SYS_FSOPEN: u32 = 430;
const SYS_FSMOUNT: u32 = 432;
const SYS_FSCONFIG: u32 = 431;
const SYS_FSPICK: u32 = 433;
const SYS_PTRACE: u32 = 101;
const SYS_PROCESS_VM_WRITEV: u32 = 311;
// process_vm_readv reads another process's memory and pidfd_getfd steals
// its descriptors: ptrace-equivalent without ptrace.
const SYS_PROCESS_VM_READV: u32 = 310;
const SYS_PIDFD_GETFD: u32 = 438;
const SYS_PROCESS_MADVISE: u32 = 440;
const SYS_KCMP: u32 = 312;
const SYS_MOVE_PAGES: u32 = 279;
const SYS_MIGRATE_PAGES: u32 = 256;
const SYS_BPF: u32 = 321;
const SYS_PERF_EVENT_OPEN: u32 = 298;
const SYS_USERFAULTFD: u32 = 323;
const SYS_NAME_TO_HANDLE_AT: u32 = 303;
const SYS_OPEN_BY_HANDLE_AT: u32 = 304;
const SYS_KEYCTL: u32 = 250;
const SYS_ADD_KEY: u32 = 248;
const SYS_REQUEST_KEY: u32 = 249;
const SYS_INIT_MODULE: u32 = 175;
const SYS_FINIT_MODULE: u32 = 313;
const SYS_DELETE_MODULE: u32 = 176;
const SYS_KEXEC_LOAD: u32 = 246;
const SYS_KEXEC_FILE_LOAD: u32 = 320;
const SYS_REBOOT: u32 = 169;
const SYS_IOPL: u32 = 172;
const SYS_IOPERM: u32 = 173;
const SYS_SWAPON: u32 = 167;
const SYS_SWAPOFF: u32 = 168;
const SYS_SETHOSTNAME: u32 = 170;
const SYS_SETDOMAINNAME: u32 = 171;
const SYS_ACCT: u32 = 163;
// io_uring syscalls never hit the seccomp network checks, so the ring
// itself is denied: otherwise socket/connect run fenced only by Landlock
// (TCP), leaving UDP and AF_UNIX egress open.
const SYS_IO_URING_SETUP: u32 = 425;
const SYS_IO_URING_ENTER: u32 = 426;
const SYS_IO_URING_REGISTER: u32 = 427;
// File metadata Landlock cannot restrict (mode, owner, xattr, times,
// inode flags via file_setattr).
const SYS_FILE_SETATTR: u32 = 469;
const SYS_CHMOD: u32 = 90;
const SYS_FCHMOD: u32 = 91;
const SYS_FCHMODAT: u32 = 268;
const SYS_FCHMODAT2: u32 = 452;
const SYS_CHOWN: u32 = 92;
const SYS_FCHOWN: u32 = 93;
const SYS_LCHOWN: u32 = 94;
const SYS_FCHOWNAT: u32 = 260;
const SYS_SETXATTR: u32 = 188;
const SYS_LSETXATTR: u32 = 189;
const SYS_FSETXATTR: u32 = 190;
const SYS_REMOVEXATTR: u32 = 197;
const SYS_LREMOVEXATTR: u32 = 198;
const SYS_FREMOVEXATTR: u32 = 199;
const SYS_SETXATTRAT: u32 = 463;
const SYS_REMOVEXATTRAT: u32 = 466;
const SYS_UTIME: u32 = 132;
const SYS_UTIMES: u32 = 235;
const SYS_FUTIMESAT: u32 = 261;
const SYS_UTIMENSAT: u32 = 280;

/// Unconditional denials. `socket`, `ioctl`, `prlimit64`, `clone` and
/// `clone3` are handled separately: `AF_UNIX` stays allowed while every
/// other socket domain is denied and `AF_NETLINK` keeps only the route
/// protocol (0); only the terminal-injection commands and the
/// filesystem-mutation type bytes are denied for `ioctl`; only
/// `prlimit64` on pid 0 (the calling process) stays allowed; `clone`
/// stays allowed unless its flags carry any `CLONE_NEW*` bit; `clone3`
/// fails with `ENOSYS` so glibc falls back to `clone`.
const DENY_ALWAYS: &[u32] = &[
    SYS_CONNECT,
    SYS_BIND,
    SYS_LISTEN,
    SYS_ACCEPT,
    SYS_ACCEPT4,
    SYS_EXECVE,
    SYS_EXECVEAT,
    SYS_MOUNT,
    SYS_UMOUNT2,
    SYS_PIVOT_ROOT,
    SYS_MOVE_MOUNT,
    SYS_OPEN_TREE,
    SYS_OPEN_TREE_ATTR,
    SYS_MOUNT_SETATTR,
    SYS_FSOPEN,
    SYS_FSMOUNT,
    SYS_FSCONFIG,
    SYS_FSPICK,
    SYS_UNSHARE,
    SYS_SETNS,
    SYS_PTRACE,
    SYS_PROCESS_VM_WRITEV,
    SYS_PROCESS_VM_READV,
    SYS_PIDFD_GETFD,
    SYS_PROCESS_MADVISE,
    SYS_KCMP,
    SYS_MOVE_PAGES,
    SYS_MIGRATE_PAGES,
    SYS_BPF,
    SYS_PERF_EVENT_OPEN,
    SYS_USERFAULTFD,
    SYS_NAME_TO_HANDLE_AT,
    SYS_OPEN_BY_HANDLE_AT,
    SYS_KEYCTL,
    SYS_ADD_KEY,
    SYS_REQUEST_KEY,
    SYS_INIT_MODULE,
    SYS_FINIT_MODULE,
    SYS_DELETE_MODULE,
    SYS_KEXEC_LOAD,
    SYS_KEXEC_FILE_LOAD,
    SYS_REBOOT,
    SYS_IOPL,
    SYS_IOPERM,
    SYS_SWAPON,
    SYS_SWAPOFF,
    SYS_SETHOSTNAME,
    SYS_SETDOMAINNAME,
    SYS_ACCT,
    SYS_IO_URING_SETUP,
    SYS_IO_URING_ENTER,
    SYS_IO_URING_REGISTER,
    SYS_CHMOD,
    SYS_FCHMOD,
    SYS_FCHMODAT,
    SYS_FCHMODAT2,
    SYS_CHOWN,
    SYS_FCHOWN,
    SYS_LCHOWN,
    SYS_FCHOWNAT,
    SYS_SETXATTR,
    SYS_LSETXATTR,
    SYS_FSETXATTR,
    SYS_REMOVEXATTR,
    SYS_LREMOVEXATTR,
    SYS_FREMOVEXATTR,
    SYS_SETXATTRAT,
    SYS_REMOVEXATTRAT,
    SYS_UTIME,
    SYS_UTIMES,
    SYS_FUTIMESAT,
    SYS_UTIMENSAT,
    SYS_FILE_SETATTR,
];

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

// Classic BPF opcodes: ld [k] is LD|W|ABS, jeq #k is JMP|JEQ|K,
// jge #k is JMP|JGE|K, ret #k is RET|K, a &= #k is ALU|AND|K.
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_RET_K: u16 = 0x06;
const BPF_ALU_AND_K: u16 = 0x54;

/// The x32 ABI bit: x32 syscalls arrive with the audit arch of x86-64
/// but nr | 0x4000_0000, matching no 64-bit equality check.
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

/// A classic-BPF assembler with patched jumps, so every target is an
/// instruction index that [`validate_filter`] bounds-checks.
struct FilterBuilder {
    insns: Vec<SockFilter>,
}

impl FilterBuilder {
    fn new() -> Self {
        FilterBuilder { insns: Vec::new() }
    }

    fn emit(&mut self, insn: SockFilter) -> usize {
        self.insns.push(insn);
        self.insns.len() - 1
    }

    fn jeq(&mut self, k: u32) -> usize {
        self.emit(stmt(BPF_JMP_JEQ_K, k))
    }

    fn jge(&mut self, k: u32) -> usize {
        self.emit(stmt(BPF_JMP_JGE_K, k))
    }

    /// Point instruction `at` at absolute targets `jt` (equal) and `jf`.
    fn patch(&mut self, at: usize, jt: usize, jf: usize) -> Result<(), String> {
        let here = at + 1;
        let rel = |target: usize| target.checked_sub(here).filter(|&d| d <= u8::MAX as usize);
        let (Some(jt), Some(jf)) = (rel(jt), rel(jf)) else {
            return Err(format!("seccomp jump from {at} out of range"));
        };
        self.insns[at].jt = jt as u8;
        self.insns[at].jf = jf as u8;
        Ok(())
    }

    fn build(mut self) -> Result<Vec<SockFilter>, String> {
        // Gate on the native 64-bit ABI; anything else reads as ENOSYS.
        let arch = self.emit(stmt(BPF_LD_W_ABS, ARCH_OFFSET));
        let arch_ok = self.jeq(AUDIT_ARCH_X86_64);
        let bad_arch = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
        let load_nr = self.emit(stmt(BPF_LD_W_ABS, NR_OFFSET));
        self.patch(arch_ok, load_nr, bad_arch)?;
        let _ = arch;

        // x32 numbers share the audit arch but match no 64-bit equality
        // check; reject them before any of those checks run.
        let x32 = self.jge(X32_SYSCALL_BIT);
        let mut deny_jumps = Vec::with_capacity(DENY_ALWAYS.len());
        for nr in DENY_ALWAYS {
            deny_jumps.push(self.jeq(*nr));
        }
        let clone3_jump = self.jeq(SYS_CLONE3);
        let clone_jump = self.jeq(SYS_CLONE);
        let socket_jump = self.jeq(SYS_SOCKET);
        let ioctl_jump = self.jeq(SYS_IOCTL);
        let prlimit_jump = self.jeq(SYS_PRLIMIT64);
        let allow = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        let deny = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::EACCES as u32));
        let x32_deny = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
        // clone(flags, ...): any CLONE_NEW* bit would enter a new
        // namespace (a user namespace would grant capabilities neither
        // Landlock nor this filter can see), so it is denied; plain
        // thread and fork flags stay allowed.
        let clone_check = self.emit(stmt(BPF_LD_W_ABS, ARG0_LO_OFFSET));
        self.emit(stmt(BPF_ALU_AND_K, CLONE_NEW_MASK));
        let clone_no_ns = self.jeq(0);
        let deny_clone = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::EACCES as u32));
        let allow_clone = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        // socket(domain, ...): AF_UNIX stays allowed, and AF_NETLINK
        // keeps only the route protocol (0): the other protocols drive
        // privileged kernel subsystems (netfilter, uevent, generic).
        let socket_check = self.emit(stmt(BPF_LD_W_ABS, ARG0_LO_OFFSET));
        let is_unix = self.jeq(AF_UNIX);
        let is_netlink = self.jeq(AF_NETLINK);
        let netlink_check = self.emit(stmt(BPF_LD_W_ABS, ARG2_LO_OFFSET));
        let is_route = self.jeq(NETLINK_ROUTE);
        let deny_socket = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::EACCES as u32));
        let allow_unix = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        // ioctl(fd, cmd, ...): TIOCSTI/TIOCLINUX inject input into the
        // operator's terminal and stay exact; filesystem mutation is
        // denied by type byte (cmd & 0xff00), because btrfs
        // subvolume/snapshot creation and ocfs2 reflink bypass the
        // Landlock path hooks, and the inode/FAT ioctls mutate flags,
        // attributes, xattr, version, encryption policy or verity from
        // an O_RDONLY fd. Every other ioctl stays allowed.
        let ioctl_check = self.emit(stmt(BPF_LD_W_ABS, ARG1_LO_OFFSET));
        let mut ioctl_jumps = Vec::with_capacity(2);
        for cmd in [TIOCSTI, TIOCLINUX] {
            ioctl_jumps.push(self.jeq(cmd));
        }
        let ioctl_mask = self.emit(stmt(BPF_ALU_AND_K, 0xff00));
        let mut ioctl_type_jumps = Vec::with_capacity(7);
        for masked in [
            IOCTL_TYPE_BTRFS,
            IOCTL_TYPE_FS,
            IOCTL_TYPE_FSXATTR,
            IOCTL_TYPE_FSVER,
            IOCTL_TYPE_F2FS,
            IOCTL_TYPE_OCFS2,
            IOCTL_TYPE_FAT,
        ] {
            ioctl_type_jumps.push(self.jeq(masked));
        }
        let deny_ioctl = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::EACCES as u32));
        let allow_ioctl = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        // prlimit64(pid, ...): pid 0 is the calling process (what libc
        // passes for self) and stays allowed; any other pid would lower
        // a sibling's limits and is denied.
        let prlimit_check = self.emit(stmt(BPF_LD_W_ABS, ARG0_LO_OFFSET));
        let is_self = self.jeq(0);
        let deny_prlimit = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::EACCES as u32));
        let allow_prlimit = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        // Every target is known now; patch the whole chain explicitly.
        // Each `jeq nr`: equal falls into `deny`, else the next check,
        // walked back to front so `next` is always the following check.
        let mut next = clone3_jump;
        for at in deny_jumps.iter().rev() {
            self.patch(*at, deny, next)?;
            next = *at;
        }
        self.patch(x32, x32_deny, next)?;
        // clone3 shares the ENOSYS return: glibc's pthread_create falls
        // back to clone only on ENOSYS.
        self.patch(clone3_jump, x32_deny, clone_jump)?;
        self.patch(clone_jump, clone_check, socket_jump)?;
        self.patch(socket_jump, socket_check, ioctl_jump)?;
        self.patch(ioctl_jump, ioctl_check, prlimit_jump)?;
        self.patch(prlimit_jump, prlimit_check, allow)?;
        // The masked clone flags equal zero exactly when no CLONE_NEW*
        // bit is set; anything else is a namespace-creating clone.
        self.patch(clone_no_ns, allow_clone, deny_clone)?;
        self.patch(is_unix, allow_unix, is_netlink)?;
        self.patch(is_netlink, netlink_check, deny_socket)?;
        self.patch(is_route, allow_unix, deny_socket)?;
        // Each denied ioctl type: equal falls into `deny_ioctl`, else
        // the next type check, walked back to front; the last falls to
        // allow. The exact checks above fall into the mask instead.
        let mut next_ioctl = allow_ioctl;
        for at in ioctl_type_jumps.iter().rev() {
            self.patch(*at, deny_ioctl, next_ioctl)?;
            next_ioctl = *at;
        }
        let mut next_exact = ioctl_mask;
        for at in ioctl_jumps.iter().rev() {
            self.patch(*at, deny_ioctl, next_exact)?;
            next_exact = *at;
        }
        self.patch(is_self, allow_prlimit, deny_prlimit)?;
        validate_filter(&self.insns)?;
        Ok(self.insns)
    }
}

/// Every jump lands inside the program and the program ends in returns.
fn validate_filter(insns: &[SockFilter]) -> Result<(), String> {
    if insns.is_empty() || insns.len() > 4096 {
        return Err("seccomp program has an invalid length".into());
    }
    for (at, insn) in insns.iter().enumerate() {
        if insn.code == BPF_JMP_JEQ_K || insn.code == BPF_JMP_JGE_K {
            let jt = at + 1 + insn.jt as usize;
            let jf = at + 1 + insn.jf as usize;
            if jt >= insns.len() || jf >= insns.len() {
                return Err(format!("seccomp jump from {at} leaves the program"));
            }
        } else if insn.code != BPF_LD_W_ABS && insn.code != BPF_RET_K && insn.code != BPF_ALU_AND_K
        {
            return Err(format!(
                "unexpected seccomp opcode {:#x} at {at}",
                insn.code
            ));
        }
    }
    Ok(())
}

fn os_error(context: &str) -> String {
    format!("{context}: {}", std::io::Error::last_os_error())
}

/// Open the `/` rule path (`O_PATH`). It keeps its own wording: the tree
/// rule is not the output directory.
fn open_rule_path(path: &Path) -> Result<File, String> {
    use std::ffi::CString;
    let raw = match CString::new(path.as_os_str().as_bytes()) {
        Ok(raw) => raw,
        Err(_) => {
            return Err(format!(
                "isolated profile: cannot open {}: path has a NUL byte",
                path.display()
            ));
        }
    };
    let fd = unsafe { libc::open(raw.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!(
            "isolated profile: cannot open {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Open the `-o` parent for Landlock rule use and return the same
/// descriptor the rule is built on: one open, every check on that fd, so
/// no later reopen can resolve anywhere else.
///
/// A Landlock path rule grants a whole subtree, so the parent must be a
/// dedicated directory: empty, or holding only `target` as a single-link
/// regular file (the rename-over case). Any other type or a hard link
/// would grant the shared subtree or inode through the writable rule, so
/// it refuses with the not-empty wording. A parent that *is* the
/// filesystem root — by device and inode, which also catches a bind mount
/// of `/` — refuses with the root wording. Anything else unusable refuses
/// as `isolated profile: output directory <dir> is unusable: <reason>`.
fn open_output_dir(dir: &Path, target: &std::ffi::OsStr) -> Result<File, String> {
    use std::ffi::CString;
    use std::os::unix::fs::MetadataExt as _;
    let unusable = |reason: String| {
        format!(
            "isolated profile: output directory {} is unusable: {reason}",
            dir.display()
        )
    };
    let raw = match CString::new(dir.as_os_str().as_bytes()) {
        Ok(raw) => raw,
        Err(_) => {
            return Err(unusable(format!(
                "cannot open {}: path has a NUL byte",
                dir.display()
            )));
        }
    };
    let fd = unsafe {
        libc::open(
            raw.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let errno = std::io::Error::last_os_error();
        // `O_DIRECTORY` fails on non-directories: a file (or a symlink to
        // one) keeps the not-a-directory wording.
        let not_a_dir = std::fs::symlink_metadata(dir).is_ok_and(|meta| !meta.file_type().is_dir());
        if not_a_dir {
            return Err(format!(
                "isolated profile: output directory {} is unusable: not a directory",
                dir.display()
            ));
        }
        return Err(unusable(format!("cannot open {}: {errno}", dir.display())));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    // The filesystem root by identity, not by spelling: a canonical path
    // misses bind mounts and races a reopen; this held fd can be neither.
    let same_as_root = file
        .metadata()
        .and_then(|ours| std::fs::metadata("/").map(|root| (ours, root)))
        .map(|(ours, root)| ours.dev() == root.dev() && ours.ino() == root.ino())
        .map_err(|error| unusable(format!("cannot stat {}: {error}", dir.display())))?;
    if same_as_root {
        return Err(
            "isolated profile: output directory / is unusable: refusing the filesystem root".into(),
        );
    }
    // The listing runs against the held descriptor (`/proc/self/fd/N`
    // names the same open file description), so it cannot race a rename.
    let listing = std::fs::read_dir(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|error| unusable(format!("cannot list {}: {error}", dir.display())))?;
    let mut seen_target = false;
    for entry in listing {
        let entry =
            entry.map_err(|error| unusable(format!("cannot list {}: {error}", dir.display())))?;
        let name = entry.file_name();
        if name == target {
            seen_target = true;
            continue;
        }
        if name != "." && name != ".." {
            return Err(unusable("not empty; use a dedicated directory".into()));
        }
    }
    // The rename-over exception holds only for a single-link regular
    // file: a directory would grant its subtree, a hard link the shared
    // inode, and any other type a writer the fence must not grant.
    // Checked on the same held descriptor, never a reopened path.
    if seen_target {
        let target_raw = match CString::new(target.as_bytes()) {
            Ok(raw) => raw,
            Err(_) => {
                return Err(unusable("not empty; use a dedicated directory".into()));
            }
        };
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                file.as_raw_fd(),
                target_raw.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(unusable(format!(
                "cannot stat {}: {}",
                dir.display(),
                std::io::Error::last_os_error()
            )));
        }
        let stat = unsafe { stat.assume_init() };
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG || stat.st_nlink != 1 {
            return Err(unusable("not empty; use a dedicated directory".into()));
        }
    }
    Ok(file)
}

fn landlock_abi() -> Result<libc::c_long, String> {
    let abi = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        return Err(os_error("isolated profile: Landlock unavailable"));
    }
    Ok(abi)
}

fn apply_landlock(out: Option<&Path>) -> Result<(), String> {
    let abi = landlock_abi()?;
    if abi < LANDLOCK_ABI_FLOOR {
        return Err(format!(
            "isolated profile: Landlock ABI {abi} below required {LANDLOCK_ABI_FLOOR}"
        ));
    }
    let root = open_rule_path(Path::new("/"))?;
    // The parent rule matches the manifest writer's directory choice (a
    // bare name means `.`); the target name is the only entry a
    // dedicated directory may already hold. A `-o` without a file name
    // leaves no exception: the directory must be empty.
    let output = out
        .map(|path| {
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            let target = path.file_name().unwrap_or(std::ffi::OsStr::new(""));
            open_output_dir(parent, target)
        })
        .transpose()?;
    let attr = RulesetAttr {
        handled_access_fs: HANDLED_FS,
        handled_access_net: HANDLED_NET,
    };
    let scoped_attr = RulesetAttrScoped {
        handled_access_fs: HANDLED_FS,
        handled_access_net: HANDLED_NET,
        scoped: scoped_for_abi(abi),
    };
    // The struct size follows the probed ABI: 16 bytes below ABI 6
    // (older kernels refuse the larger shape), 24 with `scoped` on
    // ABI 6 and newer.
    let (attr_ptr, attr_len) = if scoped_attr.scoped == 0 {
        (
            &attr as *const RulesetAttr as *const libc::c_void,
            size_of::<RulesetAttr>(),
        )
    } else {
        (
            &scoped_attr as *const RulesetAttrScoped as *const libc::c_void,
            size_of::<RulesetAttrScoped>(),
        )
    };
    let ruleset = unsafe { libc::syscall(SYS_LANDLOCK_CREATE_RULESET, attr_ptr, attr_len, 0) };
    if ruleset < 0 {
        return Err(os_error("isolated profile: Landlock ruleset create failed"));
    }
    let ruleset = unsafe { File::from_raw_fd(ruleset as i32) };
    let add = |allowed: u64, parent: &File| {
        let rule = PathBeneathAttr {
            allowed_access: allowed,
            parent_fd: parent.as_raw_fd(),
            _padding: 0,
        };
        if unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset.as_raw_fd(),
                LANDLOCK_RULE_PATH_BENEATH,
                &rule,
                0,
            )
        } != 0
        {
            return Err(os_error("isolated profile: Landlock rule add failed"));
        }
        Ok(())
    };
    add(ALLOW_TREE_READ_EXEC, &root)?;
    if let Some(output) = &output {
        add(ALLOW_OUTPUT_DIR, output)?;
    }
    if unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset.as_raw_fd(), 0) } != 0 {
        return Err(os_error("isolated profile: Landlock restrict failed"));
    }
    Ok(())
}

fn apply_seccomp() -> Result<(), String> {
    if !cfg!(target_arch = "x86_64") {
        return Err("isolated profile: x86-64 only".into());
    }
    let insns = FilterBuilder::new().build()?;
    let prog = SockFprog {
        len: insns.len() as u16,
        filter: insns.as_ptr(),
    };
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &prog as *const SockFprog,
            0,
            0,
        )
    } != 0
    {
        return Err(os_error("isolated profile: seccomp install failed"));
    }
    // The kernel copied the program; dropping `insns` here is safe.
    Ok(())
}

/// Apply the isolated fence with injectable stages (test seam): the
/// architecture gate runs before any raw syscall, so a non-x86-64 build
/// refuses with `x86-64 only` instead of probing Landlock with the wrong
/// syscall numbers (contract R6).
fn apply_isolated_with(
    is_x86_64: bool,
    out: Option<&Path>,
    landlock: impl FnOnce(Option<&Path>) -> Result<(), String>,
    seccomp: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if !is_x86_64 {
        return Err("isolated profile: x86-64 only".into());
    }
    landlock(out)?;
    seccomp()
}

/// The calling context the fence requires. Landlock `restrict_self`
/// and seccomp fence only the calling thread, and both need
/// `no_new_privs` for unprivileged use — so the fence is applied only by
/// a single-threaded, non-root, no-new-privs caller, never by whatever
/// thread happens to call it after a fork or a dropped guard.
struct FenceContext {
    no_new_privs: libc::c_int,
    euid: libc::uid_t,
    threads: u32,
}

fn read_fence_context() -> Result<FenceContext, String> {
    let no_new_privs = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    if no_new_privs < 0 {
        return Err(os_error("isolated profile: cannot read no_new_privs"));
    }
    let euid = unsafe { libc::geteuid() };
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("isolated profile: cannot read /proc/self/status: {error}"))?;
    let threads = status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|value| value.trim().parse::<u32>().ok())
        .ok_or_else(|| "isolated profile: cannot count process threads".to_string())?;
    Ok(FenceContext {
        no_new_privs,
        euid,
        threads,
    })
}

fn check_fence_context(context: &FenceContext) -> Result<(), String> {
    if context.no_new_privs != 1 {
        return Err("isolated profile: refusing to fence without no_new_privs".into());
    }
    if context.euid == 0 {
        return Err("isolated profile: refusing to fence as root".into());
    }
    if context.threads != 1 {
        return Err("isolated profile: refusing to fence a multithreaded process".into());
    }
    Ok(())
}

/// Apply the isolated fence: the caller-context check, then the
/// architecture gate, then Landlock, then seccomp. `out` is the full
/// `-o` path, or `None` for stdout output (the whole tree stays
/// read-only). The `-o` parent must be a dedicated directory, opened
/// once and checked on the same descriptor the Landlock rule is built
/// on. On success the caller may load the provider; on failure it must
/// exit before `dlopen` — provider code never runs.
pub fn apply_isolated(out: Option<&Path>) -> Result<(), String> {
    check_fence_context(&read_fence_context()?)?;
    apply_isolated_with(
        cfg!(target_arch = "x86_64"),
        out,
        apply_landlock,
        apply_seccomp,
    )
}

#[cfg(test)]
mod tests;
