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
#[allow(dead_code)]
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
// EM_AARCH64 (183) with the same 64-bit and little-endian bits.
#[allow(dead_code)]
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
// The token this build's own syscalls arrive with. Hosts without a
// proven token refuse to compile rather than fence with a guessed one.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_NATIVE: u32 = AUDIT_ARCH_X86_64;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_NATIVE: u32 = AUDIT_ARCH_AARCH64;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("isolation audit token is proven only for x86_64 and aarch64 Linux hosts");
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
// bytes would read differently there. The arch gate admits only
// x86-64 and aarch64 callers, both asm-generic for these ioctls, so
// these are the only numbers that can arrive.
const IOCTL_TYPE_BTRFS: u32 = 0x9400;
const IOCTL_TYPE_FS: u32 = 0x6600;
const IOCTL_TYPE_FSXATTR: u32 = 0x5800;
const IOCTL_TYPE_FSVER: u32 = 0x7600;
const IOCTL_TYPE_F2FS: u32 = 0xf500;
const IOCTL_TYPE_OCFS2: u32 = 0x6f00;
const IOCTL_TYPE_FAT: u32 = 0x7200;

// Syscall numbers in the denylist (contract §5), per architecture.
// The aarch64 numbers are asm-generic, verified against
// <asm-generic/unistd.h> (open_tree_attr, file_setattr, setxattrat
// and removexattrat postdate the ARM build host's headers and were
// checked against the newer table at 467/469/463/466). Eight legacy
// syscalls do not exist on asm-generic at all (chmod, chown, lchown,
// utime, utimes and futimesat are replaced by their *at forms; iopl
// and ioperm have no aarch64 form): they deny by SYS_ARCH_ABSENT, a
// number no syscall carries, so the absence stays explicit instead
// of denying an unrelated syscall that happens to share the x86-64
// number.
#[allow(dead_code)]
const SYS_ARCH_ABSENT: u32 = u32::MAX;

#[cfg(target_arch = "x86_64")]
mod nr {
    pub const SYS_IOCTL: u32 = 16;
    pub const SYS_SOCKET: u32 = 41;
    pub const SYS_PRLIMIT64: u32 = 302;
    pub const SYS_CLONE: u32 = 56;
    pub const SYS_CLONE3: u32 = 435;
    pub const SYS_UNSHARE: u32 = 272;
    pub const SYS_SETNS: u32 = 308;
    pub const SYS_CONNECT: u32 = 42;
    pub const SYS_BIND: u32 = 49;
    pub const SYS_LISTEN: u32 = 50;
    pub const SYS_ACCEPT: u32 = 43;
    pub const SYS_ACCEPT4: u32 = 288;
    pub const SYS_EXECVE: u32 = 59;
    pub const SYS_EXECVEAT: u32 = 322;
    pub const SYS_MOUNT: u32 = 165;
    pub const SYS_UMOUNT2: u32 = 166;
    pub const SYS_PIVOT_ROOT: u32 = 155;
    pub const SYS_MOVE_MOUNT: u32 = 429;
    pub const SYS_OPEN_TREE: u32 = 428;
    pub const SYS_OPEN_TREE_ATTR: u32 = 467;
    pub const SYS_MOUNT_SETATTR: u32 = 442;
    pub const SYS_FSOPEN: u32 = 430;
    pub const SYS_FSMOUNT: u32 = 432;
    pub const SYS_FSCONFIG: u32 = 431;
    pub const SYS_FSPICK: u32 = 433;
    pub const SYS_PTRACE: u32 = 101;
    pub const SYS_PROCESS_VM_WRITEV: u32 = 311;
    // process_vm_readv reads another process's memory and pidfd_getfd steals
    // its descriptors: ptrace-equivalent without ptrace.
    pub const SYS_PROCESS_VM_READV: u32 = 310;
    pub const SYS_PIDFD_GETFD: u32 = 438;
    pub const SYS_PROCESS_MADVISE: u32 = 440;
    pub const SYS_KCMP: u32 = 312;
    pub const SYS_MOVE_PAGES: u32 = 279;
    pub const SYS_MIGRATE_PAGES: u32 = 256;
    pub const SYS_BPF: u32 = 321;
    pub const SYS_PERF_EVENT_OPEN: u32 = 298;
    pub const SYS_USERFAULTFD: u32 = 323;
    pub const SYS_NAME_TO_HANDLE_AT: u32 = 303;
    pub const SYS_OPEN_BY_HANDLE_AT: u32 = 304;
    pub const SYS_KEYCTL: u32 = 250;
    pub const SYS_ADD_KEY: u32 = 248;
    pub const SYS_REQUEST_KEY: u32 = 249;
    pub const SYS_INIT_MODULE: u32 = 175;
    pub const SYS_FINIT_MODULE: u32 = 313;
    pub const SYS_DELETE_MODULE: u32 = 176;
    pub const SYS_KEXEC_LOAD: u32 = 246;
    pub const SYS_KEXEC_FILE_LOAD: u32 = 320;
    pub const SYS_REBOOT: u32 = 169;
    pub const SYS_IOPL: u32 = 172;
    pub const SYS_IOPERM: u32 = 173;
    pub const SYS_SWAPON: u32 = 167;
    pub const SYS_SWAPOFF: u32 = 168;
    pub const SYS_SETHOSTNAME: u32 = 170;
    pub const SYS_SETDOMAINNAME: u32 = 171;
    pub const SYS_ACCT: u32 = 163;
    // io_uring syscalls never hit the seccomp network checks, so the ring
    // itself is denied: otherwise socket/connect run fenced only by Landlock
    // (TCP), leaving UDP and AF_UNIX egress open.
    pub const SYS_IO_URING_SETUP: u32 = 425;
    pub const SYS_IO_URING_ENTER: u32 = 426;
    pub const SYS_IO_URING_REGISTER: u32 = 427;
    // File metadata Landlock cannot restrict (mode, owner, xattr, times,
    // inode flags via file_setattr).
    pub const SYS_FILE_SETATTR: u32 = 469;
    pub const SYS_CHMOD: u32 = 90;
    pub const SYS_FCHMOD: u32 = 91;
    pub const SYS_FCHMODAT: u32 = 268;
    pub const SYS_FCHMODAT2: u32 = 452;
    pub const SYS_CHOWN: u32 = 92;
    pub const SYS_FCHOWN: u32 = 93;
    pub const SYS_LCHOWN: u32 = 94;
    pub const SYS_FCHOWNAT: u32 = 260;
    pub const SYS_SETXATTR: u32 = 188;
    pub const SYS_LSETXATTR: u32 = 189;
    pub const SYS_FSETXATTR: u32 = 190;
    pub const SYS_REMOVEXATTR: u32 = 197;
    pub const SYS_LREMOVEXATTR: u32 = 198;
    pub const SYS_FREMOVEXATTR: u32 = 199;
    pub const SYS_SETXATTRAT: u32 = 463;
    pub const SYS_REMOVEXATTRAT: u32 = 466;
    pub const SYS_UTIME: u32 = 132;
    pub const SYS_UTIMES: u32 = 235;
    pub const SYS_FUTIMESAT: u32 = 261;
    pub const SYS_UTIMENSAT: u32 = 280;
}

#[cfg(target_arch = "aarch64")]
mod nr {
    pub const SYS_IOCTL: u32 = 29;
    pub const SYS_SOCKET: u32 = 198;
    pub const SYS_PRLIMIT64: u32 = 261;
    pub const SYS_CLONE: u32 = 220;
    pub const SYS_CLONE3: u32 = 435;
    pub const SYS_UNSHARE: u32 = 97;
    pub const SYS_SETNS: u32 = 268;
    pub const SYS_CONNECT: u32 = 203;
    pub const SYS_BIND: u32 = 200;
    pub const SYS_LISTEN: u32 = 201;
    pub const SYS_ACCEPT: u32 = 202;
    pub const SYS_ACCEPT4: u32 = 242;
    pub const SYS_EXECVE: u32 = 221;
    pub const SYS_EXECVEAT: u32 = 281;
    pub const SYS_MOUNT: u32 = 40;
    pub const SYS_UMOUNT2: u32 = 39;
    pub const SYS_PIVOT_ROOT: u32 = 41;
    pub const SYS_MOVE_MOUNT: u32 = 429;
    pub const SYS_OPEN_TREE: u32 = 428;
    pub const SYS_OPEN_TREE_ATTR: u32 = 467;
    pub const SYS_MOUNT_SETATTR: u32 = 442;
    pub const SYS_FSOPEN: u32 = 430;
    pub const SYS_FSMOUNT: u32 = 432;
    pub const SYS_FSCONFIG: u32 = 431;
    pub const SYS_FSPICK: u32 = 433;
    pub const SYS_PTRACE: u32 = 117;
    pub const SYS_PROCESS_VM_WRITEV: u32 = 271;
    pub const SYS_PROCESS_VM_READV: u32 = 270;
    pub const SYS_PIDFD_GETFD: u32 = 438;
    pub const SYS_PROCESS_MADVISE: u32 = 440;
    pub const SYS_KCMP: u32 = 272;
    pub const SYS_MOVE_PAGES: u32 = 239;
    pub const SYS_MIGRATE_PAGES: u32 = 238;
    pub const SYS_BPF: u32 = 280;
    pub const SYS_PERF_EVENT_OPEN: u32 = 241;
    pub const SYS_USERFAULTFD: u32 = 282;
    pub const SYS_NAME_TO_HANDLE_AT: u32 = 264;
    pub const SYS_OPEN_BY_HANDLE_AT: u32 = 265;
    pub const SYS_KEYCTL: u32 = 219;
    pub const SYS_ADD_KEY: u32 = 217;
    pub const SYS_REQUEST_KEY: u32 = 218;
    pub const SYS_INIT_MODULE: u32 = 105;
    pub const SYS_FINIT_MODULE: u32 = 273;
    pub const SYS_DELETE_MODULE: u32 = 106;
    pub const SYS_KEXEC_LOAD: u32 = 104;
    pub const SYS_KEXEC_FILE_LOAD: u32 = 294;
    pub const SYS_REBOOT: u32 = 142;
    pub const SYS_IOPL: u32 = super::SYS_ARCH_ABSENT;
    pub const SYS_IOPERM: u32 = super::SYS_ARCH_ABSENT;
    pub const SYS_SWAPON: u32 = 224;
    pub const SYS_SWAPOFF: u32 = 225;
    pub const SYS_SETHOSTNAME: u32 = 161;
    pub const SYS_SETDOMAINNAME: u32 = 162;
    pub const SYS_ACCT: u32 = 89;
    pub const SYS_IO_URING_SETUP: u32 = 425;
    pub const SYS_IO_URING_ENTER: u32 = 426;
    pub const SYS_IO_URING_REGISTER: u32 = 427;
    pub const SYS_FILE_SETATTR: u32 = 469;
    pub const SYS_CHMOD: u32 = super::SYS_ARCH_ABSENT;
    pub const SYS_FCHMOD: u32 = 52;
    pub const SYS_FCHMODAT: u32 = 53;
    pub const SYS_FCHMODAT2: u32 = 452;
    pub const SYS_CHOWN: u32 = super::SYS_ARCH_ABSENT;
    pub const SYS_FCHOWN: u32 = 55;
    pub const SYS_LCHOWN: u32 = super::SYS_ARCH_ABSENT;
    pub const SYS_FCHOWNAT: u32 = 54;
    pub const SYS_SETXATTR: u32 = 5;
    pub const SYS_LSETXATTR: u32 = 6;
    pub const SYS_FSETXATTR: u32 = 7;
    pub const SYS_REMOVEXATTR: u32 = 14;
    pub const SYS_LREMOVEXATTR: u32 = 15;
    pub const SYS_FREMOVEXATTR: u32 = 16;
    pub const SYS_SETXATTRAT: u32 = 463;
    pub const SYS_REMOVEXATTRAT: u32 = 466;
    pub const SYS_UTIME: u32 = super::SYS_ARCH_ABSENT;
    pub const SYS_UTIMES: u32 = super::SYS_ARCH_ABSENT;
    pub const SYS_FUTIMESAT: u32 = super::SYS_ARCH_ABSENT;
    pub const SYS_UTIMENSAT: u32 = 88;
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("isolation syscall numbers are proven only for x86_64 and aarch64 Linux hosts");

use nr::*;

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
        let arch_ok = self.jeq(AUDIT_ARCH_NATIVE);
        let bad_arch = self.emit(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
        let load_nr = self.emit(stmt(BPF_LD_W_ABS, NR_OFFSET));
        self.patch(arch_ok, load_nr, bad_arch)?;
        let _ = arch;

        // x32 numbers share the audit arch but match no 64-bit equality
        // check; reject them before any of those checks run. On AArch64
        // no syscall number carries bit 30, so this stays a dead fence
        // that keeps both programs structurally identical.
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
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return Err("isolated profile: unsupported architecture".into());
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
/// architecture gate runs before any raw syscall, so an unsupported
/// build refuses with `unsupported architecture` instead of probing
/// Landlock with the wrong syscall numbers (contract R6).
fn apply_isolated_with(
    supported_arch: bool,
    out: Option<&Path>,
    landlock: impl FnOnce(Option<&Path>) -> Result<(), String>,
    seccomp: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if !supported_arch {
        return Err("isolated profile: unsupported architecture".into());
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
        cfg!(any(target_arch = "x86_64", target_arch = "aarch64")),
        out,
        apply_landlock,
        apply_seccomp,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(insns[1].k, AUDIT_ARCH_NATIVE);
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
        // EM_AARCH64 (183) with the same two bits.
        assert_eq!(AUDIT_ARCH_AARCH64, 183 | 0x8000_0000 | 0x4000_0000);
    }

    // The x86-64 filter program, byte-pinned: the per-arch N1
    // refactor must not change a single x86 instruction. Captured
    // from the pre-refactor builder; any value, order or builder
    // change fails here. AArch64 pins its own program separately.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_filter_bytes_match_pinned_golden() {
        let insns = FilterBuilder::new().build().unwrap();
        let actual: Vec<(u16, u8, u8, u32)> =
            insns.iter().map(|i| (i.code, i.jt, i.jf, i.k)).collect();
        assert_eq!(actual, X86_FILTER_GOLDEN);
    }

    #[cfg(target_arch = "x86_64")]
    const X86_FILTER_GOLDEN: &[(u16, u8, u8, u32)] = &[
        (32, 0, 0, 4),
        (21, 1, 0, 3221225534),
        (6, 0, 0, 327718),
        (32, 0, 0, 0),
        (53, 80, 0, 1073741824),
        (21, 78, 0, 42),
        (21, 77, 0, 49),
        (21, 76, 0, 50),
        (21, 75, 0, 43),
        (21, 74, 0, 288),
        (21, 73, 0, 59),
        (21, 72, 0, 322),
        (21, 71, 0, 165),
        (21, 70, 0, 166),
        (21, 69, 0, 155),
        (21, 68, 0, 429),
        (21, 67, 0, 428),
        (21, 66, 0, 467),
        (21, 65, 0, 442),
        (21, 64, 0, 430),
        (21, 63, 0, 432),
        (21, 62, 0, 431),
        (21, 61, 0, 433),
        (21, 60, 0, 272),
        (21, 59, 0, 308),
        (21, 58, 0, 101),
        (21, 57, 0, 311),
        (21, 56, 0, 310),
        (21, 55, 0, 438),
        (21, 54, 0, 440),
        (21, 53, 0, 312),
        (21, 52, 0, 279),
        (21, 51, 0, 256),
        (21, 50, 0, 321),
        (21, 49, 0, 298),
        (21, 48, 0, 323),
        (21, 47, 0, 303),
        (21, 46, 0, 304),
        (21, 45, 0, 250),
        (21, 44, 0, 248),
        (21, 43, 0, 249),
        (21, 42, 0, 175),
        (21, 41, 0, 313),
        (21, 40, 0, 176),
        (21, 39, 0, 246),
        (21, 38, 0, 320),
        (21, 37, 0, 169),
        (21, 36, 0, 172),
        (21, 35, 0, 173),
        (21, 34, 0, 167),
        (21, 33, 0, 168),
        (21, 32, 0, 170),
        (21, 31, 0, 171),
        (21, 30, 0, 163),
        (21, 29, 0, 425),
        (21, 28, 0, 426),
        (21, 27, 0, 427),
        (21, 26, 0, 90),
        (21, 25, 0, 91),
        (21, 24, 0, 268),
        (21, 23, 0, 452),
        (21, 22, 0, 92),
        (21, 21, 0, 93),
        (21, 20, 0, 94),
        (21, 19, 0, 260),
        (21, 18, 0, 188),
        (21, 17, 0, 189),
        (21, 16, 0, 190),
        (21, 15, 0, 197),
        (21, 14, 0, 198),
        (21, 13, 0, 199),
        (21, 12, 0, 463),
        (21, 11, 0, 466),
        (21, 10, 0, 132),
        (21, 9, 0, 235),
        (21, 8, 0, 261),
        (21, 7, 0, 280),
        (21, 6, 0, 469),
        (21, 6, 0, 435),
        (21, 6, 0, 56),
        (21, 10, 0, 41),
        (21, 16, 0, 16),
        (21, 28, 0, 302),
        (6, 0, 0, 2147418112),
        (6, 0, 0, 327693),
        (6, 0, 0, 327718),
        (32, 0, 0, 16),
        (84, 0, 0, 2114060416),
        (21, 1, 0, 0),
        (6, 0, 0, 327693),
        (6, 0, 0, 2147418112),
        (32, 0, 0, 16),
        (21, 4, 0, 1),
        (21, 0, 2, 16),
        (32, 0, 0, 32),
        (21, 1, 0, 0),
        (6, 0, 0, 327693),
        (6, 0, 0, 2147418112),
        (32, 0, 0, 24),
        (21, 9, 0, 21522),
        (21, 8, 0, 21532),
        (84, 0, 0, 65280),
        (21, 6, 0, 37888),
        (21, 5, 0, 26112),
        (21, 4, 0, 22528),
        (21, 3, 0, 30208),
        (21, 2, 0, 62720),
        (21, 1, 0, 28416),
        (21, 0, 1, 29184),
        (6, 0, 0, 327693),
        (6, 0, 0, 2147418112),
        (32, 0, 0, 16),
        (21, 1, 0, 0),
        (6, 0, 0, 327693),
        (6, 0, 0, 2147418112),
    ];

    // The AArch64 filter program, byte-pinned like the x86 one
    // above. Captured natively; the const is filled by the capture
    // run because the program can only be built on ARM.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn arm_filter_bytes_match_pinned_golden() {
        let insns = FilterBuilder::new().build().unwrap();
        let actual: Vec<(u16, u8, u8, u32)> =
            insns.iter().map(|i| (i.code, i.jt, i.jf, i.k)).collect();
        assert_eq!(actual, ARM_FILTER_GOLDEN);
    }

    #[cfg(target_arch = "aarch64")]
    const ARM_FILTER_GOLDEN: &[(u16, u8, u8, u32)] = &[
        (32, 0, 0, 4),
        (21, 1, 0, 3221225655),
        (6, 0, 0, 327718),
        (32, 0, 0, 0),
        (53, 80, 0, 1073741824),
        (21, 78, 0, 203),
        (21, 77, 0, 200),
        (21, 76, 0, 201),
        (21, 75, 0, 202),
        (21, 74, 0, 242),
        (21, 73, 0, 221),
        (21, 72, 0, 281),
        (21, 71, 0, 40),
        (21, 70, 0, 39),
        (21, 69, 0, 41),
        (21, 68, 0, 429),
        (21, 67, 0, 428),
        (21, 66, 0, 467),
        (21, 65, 0, 442),
        (21, 64, 0, 430),
        (21, 63, 0, 432),
        (21, 62, 0, 431),
        (21, 61, 0, 433),
        (21, 60, 0, 97),
        (21, 59, 0, 268),
        (21, 58, 0, 117),
        (21, 57, 0, 271),
        (21, 56, 0, 270),
        (21, 55, 0, 438),
        (21, 54, 0, 440),
        (21, 53, 0, 272),
        (21, 52, 0, 239),
        (21, 51, 0, 238),
        (21, 50, 0, 280),
        (21, 49, 0, 241),
        (21, 48, 0, 282),
        (21, 47, 0, 264),
        (21, 46, 0, 265),
        (21, 45, 0, 219),
        (21, 44, 0, 217),
        (21, 43, 0, 218),
        (21, 42, 0, 105),
        (21, 41, 0, 273),
        (21, 40, 0, 106),
        (21, 39, 0, 104),
        (21, 38, 0, 294),
        (21, 37, 0, 142),
        (21, 36, 0, 4294967295),
        (21, 35, 0, 4294967295),
        (21, 34, 0, 224),
        (21, 33, 0, 225),
        (21, 32, 0, 161),
        (21, 31, 0, 162),
        (21, 30, 0, 89),
        (21, 29, 0, 425),
        (21, 28, 0, 426),
        (21, 27, 0, 427),
        (21, 26, 0, 4294967295),
        (21, 25, 0, 52),
        (21, 24, 0, 53),
        (21, 23, 0, 452),
        (21, 22, 0, 4294967295),
        (21, 21, 0, 55),
        (21, 20, 0, 4294967295),
        (21, 19, 0, 54),
        (21, 18, 0, 5),
        (21, 17, 0, 6),
        (21, 16, 0, 7),
        (21, 15, 0, 14),
        (21, 14, 0, 15),
        (21, 13, 0, 16),
        (21, 12, 0, 463),
        (21, 11, 0, 466),
        (21, 10, 0, 4294967295),
        (21, 9, 0, 4294967295),
        (21, 8, 0, 4294967295),
        (21, 7, 0, 88),
        (21, 6, 0, 469),
        (21, 6, 0, 435),
        (21, 6, 0, 220),
        (21, 10, 0, 198),
        (21, 16, 0, 29),
        (21, 28, 0, 261),
        (6, 0, 0, 2147418112),
        (6, 0, 0, 327693),
        (6, 0, 0, 327718),
        (32, 0, 0, 16),
        (84, 0, 0, 2114060416),
        (21, 1, 0, 0),
        (6, 0, 0, 327693),
        (6, 0, 0, 2147418112),
        (32, 0, 0, 16),
        (21, 4, 0, 1),
        (21, 0, 2, 16),
        (32, 0, 0, 32),
        (21, 1, 0, 0),
        (6, 0, 0, 327693),
        (6, 0, 0, 2147418112),
        (32, 0, 0, 24),
        (21, 9, 0, 21522),
        (21, 8, 0, 21532),
        (84, 0, 0, 65280),
        (21, 6, 0, 37888),
        (21, 5, 0, 26112),
        (21, 4, 0, 22528),
        (21, 3, 0, 30208),
        (21, 2, 0, 62720),
        (21, 1, 0, 28416),
        (21, 0, 1, 29184),
        (6, 0, 0, 327693),
        (6, 0, 0, 2147418112),
        (32, 0, 0, 16),
        (21, 1, 0, 0),
        (6, 0, 0, 327693),
        (6, 0, 0, 2147418112),
    ];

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
        let dir =
            std::env::temp_dir().join(format!("isolation-target-nlink-{}", std::process::id()));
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
        let dir =
            std::env::temp_dir().join(format!("isolation-target-symlink-{}", std::process::id()));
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
        assert_eq!(error, "isolated profile: unsupported architecture");
        assert!(
            !landlock_called.get(),
            "the arch gate must run before Landlock"
        );
        assert!(
            !seccomp_called.get(),
            "the arch gate must run before seccomp"
        );
    }

    // Twin of the gate test above with no output directory: the
    // refusal must not depend on output selection. Pure seam, so it
    // runs everywhere, including hosts without Landlock.
    #[test]
    fn isolation_unavailable_refuses_before_load() {
        use std::cell::Cell;
        let landlock_called = Cell::new(false);
        let seccomp_called = Cell::new(false);
        let error = apply_isolated_with(
            false,
            None,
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
        assert_eq!(error, "isolated profile: unsupported architecture");
        assert!(
            !landlock_called.get(),
            "unavailable isolation must refuse before Landlock"
        );
        assert!(
            !seccomp_called.get(),
            "unavailable isolation must refuse before seccomp"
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

    // The libc-keyed coverage below keys each number to the building
    // host's own headers. Eight x86 numbers (chmod, chown, futimesat,
    // ioperm, iopl, lchown, utime, utimes) do not exist on AArch64 and
    // fchmodat2 (452 on both arches) is not named by libc there, so
    // those rows select per architecture; the absent eight pin
    // SYS_ARCH_ABSENT and skip evaluation.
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
            // open_tree_attr postdates libc 0.2.189; 467 on both arches.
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
            #[cfg(target_arch = "x86_64")]
            (SYS_IOPL, libc::SYS_iopl, "iopl"),
            #[cfg(target_arch = "aarch64")]
            (SYS_IOPL, u32::MAX as libc::c_long, "iopl"),
            #[cfg(target_arch = "x86_64")]
            (SYS_IOPERM, libc::SYS_ioperm, "ioperm"),
            #[cfg(target_arch = "aarch64")]
            (SYS_IOPERM, u32::MAX as libc::c_long, "ioperm"),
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
            #[cfg(target_arch = "x86_64")]
            (SYS_CHMOD, libc::SYS_chmod, "chmod"),
            #[cfg(target_arch = "aarch64")]
            (SYS_CHMOD, u32::MAX as libc::c_long, "chmod"),
            (SYS_FCHMOD, libc::SYS_fchmod, "fchmod"),
            (SYS_FCHMODAT, libc::SYS_fchmodat, "fchmodat"),
            #[cfg(target_arch = "x86_64")]
            (SYS_FCHMODAT2, libc::SYS_fchmodat2, "fchmodat2"),
            // Absent from the aarch64 libc constants; 452 is asm-generic.
            #[cfg(target_arch = "aarch64")]
            (SYS_FCHMODAT2, 452, "fchmodat2"),
            #[cfg(target_arch = "x86_64")]
            (SYS_CHOWN, libc::SYS_chown, "chown"),
            #[cfg(target_arch = "aarch64")]
            (SYS_CHOWN, u32::MAX as libc::c_long, "chown"),
            (SYS_FCHOWN, libc::SYS_fchown, "fchown"),
            #[cfg(target_arch = "x86_64")]
            (SYS_LCHOWN, libc::SYS_lchown, "lchown"),
            #[cfg(target_arch = "aarch64")]
            (SYS_LCHOWN, u32::MAX as libc::c_long, "lchown"),
            (SYS_FCHOWNAT, libc::SYS_fchownat, "fchownat"),
            (SYS_SETXATTR, libc::SYS_setxattr, "setxattr"),
            (SYS_LSETXATTR, libc::SYS_lsetxattr, "lsetxattr"),
            (SYS_FSETXATTR, libc::SYS_fsetxattr, "fsetxattr"),
            (SYS_REMOVEXATTR, libc::SYS_removexattr, "removexattr"),
            (SYS_LREMOVEXATTR, libc::SYS_lremovexattr, "lremovexattr"),
            (SYS_FREMOVEXATTR, libc::SYS_fremovexattr, "fremovexattr"),
            // setxattrat/removexattrat postdate libc 0.2.189;
            // 463 and 466 on both arches.
            (SYS_SETXATTRAT, 463, "setxattrat"),
            (SYS_REMOVEXATTRAT, 466, "removexattrat"),
            #[cfg(target_arch = "x86_64")]
            (SYS_UTIME, libc::SYS_utime, "utime"),
            #[cfg(target_arch = "aarch64")]
            (SYS_UTIME, u32::MAX as libc::c_long, "utime"),
            #[cfg(target_arch = "x86_64")]
            (SYS_UTIMES, libc::SYS_utimes, "utimes"),
            #[cfg(target_arch = "aarch64")]
            (SYS_UTIMES, u32::MAX as libc::c_long, "utimes"),
            #[cfg(target_arch = "x86_64")]
            (SYS_FUTIMESAT, libc::SYS_futimesat, "futimesat"),
            #[cfg(target_arch = "aarch64")]
            (SYS_FUTIMESAT, u32::MAX as libc::c_long, "futimesat"),
            (SYS_UTIMENSAT, libc::SYS_utimensat, "utimensat"),
            // file_setattr postdates libc 0.2.189; 469 on both arches.
            (SYS_FILE_SETATTR, 469, "file_setattr"),
        ];
        assert_eq!(
            keyed.len(),
            DENY_ALWAYS.len(),
            "the libc-keyed table must cover the whole denylist"
        );
        for (ours, want, name) in keyed {
            assert_eq!(*ours, *want as u32, "wrong number for {name}");
            // Syscalls that do not exist on this architecture carry
            // SYS_ARCH_ABSENT; nothing can arrive with that number, so
            // there is no filter verdict to evaluate.
            if *ours == SYS_ARCH_ABSENT {
                continue;
            }
            assert_eq!(
                eval_filter(&insns, AUDIT_ARCH_NATIVE, *ours, 0, 0),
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
                AUDIT_ARCH_NATIVE,
                SYS_SOCKET,
                2, /* AF_INET */
                0
            ),
            denied,
            "AF_INET socket escapes the fence"
        );
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_SOCKET, AF_UNIX, 0),
            SECCOMP_RET_ALLOW,
            "AF_UNIX socket must stay allowed"
        );
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_SOCKET, AF_NETLINK, 0),
            SECCOMP_RET_ALLOW,
            "AF_NETLINK socket must stay allowed"
        );
        // An ordinary syscall stays allowed.
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_NATIVE, libc::SYS_read as u32, 0, 0),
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
                eval_filter(&insns, AUDIT_ARCH_NATIVE, nr, 0, 0),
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
            183,         // bare EM_AARCH64, likewise never the token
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
                static READY: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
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
                eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_IOCTL, 0, cmd),
                denied,
                "ioctl {cmd:#x} escapes the fence"
            );
        }
        assert_eq!(
            eval_filter(
                &insns,
                AUDIT_ARCH_NATIVE,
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
                eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_IOCTL, 0, *ours),
                denied,
                "{name} ({ours:#x}) escapes the fence"
            );
        }
        assert_eq!(
            eval_filter(
                &insns,
                AUDIT_ARCH_NATIVE,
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
                eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_IOCTL, 0, *cmd),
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
                eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_IOCTL, 0, cmd),
                SECCOMP_RET_ALLOW,
                "ioctl {cmd:#x} must stay allowed"
            );
        }
    }

    #[test]
    fn file_setattr_evaluates_to_eacces() {
        let insns = FilterBuilder::new().build().unwrap();
        let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
        // file_setattr postdates libc 0.2.189; 469 on both arches.
        // It mutates inode flags Landlock cannot restrict, like the
        // SETFLAGS ioctl above.
        assert_eq!(SYS_FILE_SETATTR, 469, "wrong number for file_setattr");
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_FILE_SETATTR, 0, 0),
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
            eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_PRLIMIT64, 0, 0),
            SECCOMP_RET_ALLOW,
            "prlimit64 on self must stay allowed"
        );
        for pid in [1u32, 1234u32, u32::MAX] {
            assert_eq!(
                eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_PRLIMIT64, pid, 0),
                denied,
                "prlimit64 on pid {pid} escapes the fence"
            );
        }
    }

    #[test]
    fn mount_attribute_syscalls_evaluate_to_eacces() {
        let insns = FilterBuilder::new().build().unwrap();
        let denied = SECCOMP_RET_ERRNO | libc::EACCES as u32;
        // mount_setattr retunes a mount; open_tree_attr postdates libc
        // 0.2.189 (467 on both arches) and opens a detached mount with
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
                eval_filter(&insns, AUDIT_ARCH_NATIVE, nr, 0, 0),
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
                eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_CLONE, *ours, 0),
                denied,
                "clone(CLONE_{name}) escapes the fence"
            );
        }
        assert_eq!(
            CLONE_NEW_MASK, union,
            "the fence mask must cover all eight bits"
        );
        assert_eq!(
            eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_CLONE, union, 0),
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
                eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_CLONE, flags, 0),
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
            eval_filter(&insns, AUDIT_ARCH_NATIVE, SYS_CLONE3, 0, 0),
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
                AUDIT_ARCH_NATIVE,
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
                eval_filter_args(&insns, AUDIT_ARCH_NATIVE, SYS_SOCKET, AF_NETLINK, 1, *ours),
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
                eval_filter(&insns, AUDIT_ARCH_NATIVE, nr, 0, 0),
                enosys,
                "x32 nr {nr:#x} escapes the fence"
            );
        }
    }
}
