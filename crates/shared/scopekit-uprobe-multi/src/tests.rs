//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: crates/shared/scopekit-uprobe-multi/src/lib.rs
use super::*;
use std::cell::Cell;

fn os_error(errno: i32) -> io::Error {
    io::Error::from_raw_os_error(errno)
}

#[test]
fn scratch_program_shape_is_two_verifier_trivial_insns() {
    assert_eq!(SCRATCH_INSNS.len(), 16);
    assert_eq!(SCRATCH_INSNS[0], 0xb7, "MOV64_IMM r0, 0");
    assert_eq!(SCRATCH_INSNS[8], 0x95, "EXIT");
    assert!(SCRATCH_PROG_NAME.len() < 16);
    // Kernel object-name charset: a `-` EINVALs the load with no
    // verifier log (measured on 7.0), so pin `[A-Za-z0-9_.]`.
    assert!(
        SCRATCH_PROG_NAME
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.')
    );
    assert_eq!(size_of::<ProgAttr>(), 152);
    assert_eq!(std::mem::offset_of!(ProgAttr, expected_attach_type), 68);
    assert_eq!(std::mem::offset_of!(ProgAttr, prog_btf_fd), 72);
    // UAPI numbers (`linux/bpf.h`; KPROBE is 2, not SCHED_ACT's 4).
    assert_eq!(BPF_PROG_LOAD, 5);
    assert_eq!(BPF_PROG_TYPE_KPROBE, 2);
    assert_eq!(BPF_TRACE_UPROBE_MULTI, 48);
}

#[test]
fn scratch_loader_reaches_the_kernel() {
    // Privileged lane: loads and drops. Anywhere else the kernel
    // still answers (EPERM/ENOSYS/...); only local validation
    // would surface a non-OS error, and there is none on this path.
    match prog_load_scratch_multi() {
        Ok(_) => {}
        Err(error) => assert!(
            error.raw_os_error().is_some(),
            "scratch load must reach the kernel: {error}"
        ),
    }
}

#[test]
fn multi_link_flags_set_only_the_return_bit() {
    assert_eq!(multi_link_flags(false), 0);
    assert_eq!(multi_link_flags(true), BPF_F_UPROBE_MULTI_RETURN);
    assert_eq!(BPF_F_UPROBE_MULTI_RETURN, 1);
}

#[test]
fn unsupported_errno_is_not_poison_or_pressure() {
    assert!(is_unsupported_kernel_errno(libc::ENOTSUP));
    assert!(is_unsupported_kernel_errno(libc::EOPNOTSUPP));
    for errno in [0, libc::EINVAL, libc::EPERM, libc::EACCES, libc::EMFILE] {
        assert!(!is_unsupported_kernel_errno(errno), "errno {errno}");
    }
}

#[test]
fn link_validation_rejects_empty_and_misaligned_without_a_syscall() {
    let path = c"/probe-target";
    let empty = link_create_uprobe_multi(-1, path, &[], &[], 0).unwrap_err();
    assert_eq!(empty.kind(), io::ErrorKind::InvalidInput);
    let mismatch = link_create_uretprobe_multi(-1, path, &[1, 2], &[7], 0).unwrap_err();
    assert_eq!(mismatch.kind(), io::ErrorKind::InvalidInput);
    // Only this crate's own validation produces InvalidInput here; the
    // kernel answers failed link creates with OS errors instead.
    assert!(empty.raw_os_error().is_none());
    assert!(mismatch.raw_os_error().is_none());
}

#[test]
fn attach_group_rejects_nul_paths() {
    use std::os::unix::ffi::OsStrExt as _;
    let nul = std::ffi::OsStr::from_bytes(b"a\0b");
    let error = attach_group(-1, 0, Path::new(nul), &[1], &[1], false).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn attach_group_accepts_non_utf8_paths_up_to_the_syscall() {
    use std::os::unix::ffi::OsStrExt as _;
    let raw = std::ffi::OsStr::from_bytes(b"/no/such/\xff.so");
    let error = attach_group(-1, 0, Path::new(raw), &[1], &[1], true).unwrap_err();
    // Validation passed (only NUL is rejected); the kernel answered.
    assert!(error.raw_os_error().is_some());
}

#[test]
fn bisect_all_good_attaches_once() {
    let sites: Vec<(u64, u64)> = (0..8).map(|i| (i, 100 + i)).collect();
    let calls = Cell::new(0);
    let (links, refused) = bisect_attach(
        &mut |slice| {
            calls.set(calls.get() + 1);
            Ok(slice.to_vec())
        },
        &sites,
    )
    .unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(links.len(), 1);
    assert_eq!(links[0], sites);
    assert!(refused.is_empty());
}

#[test]
fn bisect_empty_sites_is_a_vacuous_success() {
    let (links, refused) = bisect_attach(&mut |slice| Ok(slice.to_vec()), &[]).unwrap();
    assert!(links.is_empty());
    assert!(refused.is_empty());
}

#[test]
fn bisect_isolates_one_poison_offset_with_bounded_attempts() {
    const POISON: u64 = 0xdead;
    let sites: Vec<(u64, u64)> = (0..8)
        .map(|i| (if i == 3 { POISON } else { i }, 100 + i))
        .collect();
    let calls = Cell::new(0);
    let (links, refused) = bisect_attach(
        &mut |slice: &[(u64, u64)]| {
            calls.set(calls.get() + 1);
            if slice.iter().any(|&(offset, _)| offset == POISON) {
                Err(os_error(libc::EINVAL))
            } else {
                Ok(slice.to_vec())
            }
        },
        &sites,
    )
    .unwrap();
    assert_eq!(refused.iter().map(|r| r.index).collect::<Vec<_>>(), vec![3]);
    assert_eq!(refused[0].error.raw_os_error(), Some(libc::EINVAL));
    let mut covered: Vec<(u64, u64)> = links.concat();
    covered.sort();
    let mut expected: Vec<(u64, u64)> = sites.iter().copied().filter(|s| s.0 != POISON).collect();
    expected.sort();
    assert_eq!(covered, expected);
    assert!(calls.get() < 2 * sites.len(), "calls {}", calls.get());
}

#[test]
fn bisect_permission_fails_fast_without_splitting() {
    let sites: Vec<(u64, u64)> = (0..8).map(|i| (i, i)).collect();
    let calls = Cell::new(0);
    let (links, refused) = bisect_attach(
        &mut |_| {
            calls.set(calls.get() + 1);
            Err::<Vec<(u64, u64)>, _>(os_error(libc::EPERM))
        },
        &sites,
    )
    .unwrap();
    assert!(links.is_empty());
    assert_eq!(calls.get(), 1);
    assert_eq!(
        refused.iter().map(|r| r.index).collect::<Vec<_>>(),
        (0..8).collect::<Vec<_>>()
    );
    for site in &refused {
        assert_eq!(site.error.raw_os_error(), Some(libc::EPERM));
    }
}

#[test]
fn bisect_exhaustion_and_unsupported_halt_instead_of_refusing() {
    let sites: Vec<(u64, u64)> = (0..4).map(|i| (i, i)).collect();
    let calls = Cell::new(0);
    let halted = bisect_attach(
        &mut |_| {
            calls.set(calls.get() + 1);
            Err::<Vec<(u64, u64)>, _>(os_error(libc::EMFILE))
        },
        &sites,
    )
    .unwrap_err();
    assert!(matches!(halted, GroupHalt::Exhausted(_)), "{halted:?}");
    assert_eq!(
        halted.to_string(),
        "fd table exhausted: Too many open files (os error 24)"
    );
    let halted = bisect_attach(
        &mut |_| {
            calls.set(calls.get() + 1);
            Err::<Vec<(u64, u64)>, _>(os_error(libc::ENOTSUP))
        },
        &sites,
    )
    .unwrap_err();
    assert!(matches!(halted, GroupHalt::Unsupported(_)), "{halted:?}");
    // Halts stop the walk: exactly one attempt each, nothing refused.
    assert_eq!(calls.get(), 2);
}

#[test]
fn a_halt_after_a_linked_leaf_closes_and_counts_that_leaf() {
    // Site 0 is poison (EINVAL), site 3 meets EMFILE: [0..4] bisects
    // to [0,1] -> [0] refused, [1] linked; then [2,3] halts.
    #[derive(Debug)]
    struct Leaf<'a>(&'a Cell<usize>);
    impl Drop for Leaf<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }
    let live = Cell::new(0usize);
    let sites: Vec<(u64, u64)> = (0..4).map(|i| (i, i)).collect();
    let halted = bisect_attach_counted(
        &mut |slice| {
            if slice.iter().any(|(offset, _)| *offset == 0) {
                return Err(os_error(libc::EINVAL));
            }
            if slice.iter().any(|(offset, _)| *offset == 3) {
                return Err(os_error(libc::EMFILE));
            }
            live.set(live.get() + 1);
            Ok(Leaf(&live))
        },
        &sites,
    )
    .unwrap_err();
    assert!(matches!(halted.halt, GroupHalt::Exhausted(_)), "{halted:?}");
    assert_eq!(halted.closed_leaves, 1);
    assert_eq!(live.get(), 0, "the linked leaf was closed by the halt");
    assert_eq!(
        halted.to_string(),
        "fd table exhausted: Too many open files (os error 24) (1 already-attached leaf link(s) closed)"
    );
}

#[test]
fn the_counting_probe_program_is_eleven_insns_with_a_patched_map_fd() {
    let insns = counting_insns(7);
    assert_eq!(insns.len(), 11 * 8);
    // ld_imm64 with src = BPF_PSEUDO_MAP_FD and the fd in imm.
    assert_eq!(&insns[24..32], &[0x18, 0x11, 0, 0, 7, 0, 0, 0]);
    // The branch skips exactly the two increment insns.
    assert_eq!(&insns[48..56], &[0x15, 0x00, 2, 0, 0, 0, 0, 0]);
    assert_eq!(insns[80], 0x95, "ends with exit");
}

#[test]
fn the_probe_target_resolves_under_a_path_that_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::process::CommandExt as _;
    // Run the resolution test again from a second name of this binary
    // that is not UTF-8. A hard link, so no copy is held open for writing.
    let executable = std::env::current_exe().unwrap();
    let mut name = format!("probe-{}-", std::process::id()).into_bytes();
    name.push(0xff);
    let link = executable.with_file_name(std::ffi::OsStr::from_bytes(&name));
    std::fs::hard_link(&executable, &link).unwrap();
    // The harness cannot read a non-UTF-8 argv[0]; the mapped path still is.
    let output = std::process::Command::new(&link)
        .arg0("probe")
        .arg("the_probe_target_resolves_to_an_executable_file_offset")
        .output();
    std::fs::remove_file(&link).unwrap();
    let output = output.unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && text.contains("1 passed"),
        "{}: {text}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn the_probe_target_resolves_to_an_executable_file_offset() {
    let target = p11scope_multi_pid_filter_probe_target as extern "C" fn(u64) -> u64;
    let (path, offset) = own_function_offset(target as usize).unwrap();
    assert_eq!(path, std::path::Path::new("/proc/self/exe"));
    assert!(offset > 0);
    assert_eq!(target(1), 1 ^ 0x5a);
}

#[test]
fn the_pid_filter_probe_reaches_the_kernel() {
    // Privileged lanes count hits; elsewhere the kernel answers.
    match probe_pid_filter_hits(fork, wait) {
        Ok(hits) => {
            eprintln!(
                "PIDFLT_PROBE own={} other={} proves={}",
                hits.own_threads,
                hits.other_process,
                hits.proves_pid_scope()
            );
            assert!(hits.own_threads <= 2 && hits.other_process <= 1, "{hits:?}");
        }
        Err(error) => assert_kernel_refusal(&error),
    }
}

/// The kernel's own answer to a probe it refuses (review R2): EPERM or
/// EACCES without privilege; as root, EPERM (no CAP_BPF/CAP_PERFMON in
/// a container), or EINVAL/EOPNOTSUPP where the kernel has no
/// uprobe-multi. Never a process-management error such as ECHILD.
fn assert_kernel_refusal(error: &io::Error) {
    let root = unsafe { libc::geteuid() } == 0;
    let expected: &[i32] = if root {
        &[libc::EPERM, libc::EINVAL, libc::EOPNOTSUPP]
    } else {
        &[libc::EPERM, libc::EACCES]
    };
    assert!(
        error
            .raw_os_error()
            .is_some_and(|errno| expected.contains(&errno)),
        "root={root}: {error} ({:?})",
        error.raw_os_error()
    );
}

const SIGCHLD_IGNORED_ENV: &str = "P11SCOPE_PIDFLT_SIGCHLD_IGNORED";

fn outcome_line(outcome: &io::Result<PidFilterHits>) -> String {
    match outcome {
        Ok(hits) => format!("ok own={} other={}", hits.own_threads, hits.other_process),
        Err(error) => format!("err errno={:?} {error}", error.raw_os_error()),
    }
}

/// The inner half of `an_ignored_sigchld_changes_no_probe_outcome`:
/// a no-op unless that test spawned it with SIGCHLD ignored.
#[test]
fn pid_filter_probe_under_ignored_sigchld_inner() {
    if std::env::var_os(SIGCHLD_IGNORED_ENV).is_none() {
        return;
    }
    // The premise: the inherited disposition really is SIG_IGN.
    // SAFETY: reading the current disposition into a zeroed struct.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut current) },
        0
    );
    assert_eq!(
        current.sa_sigaction,
        libc::SIG_IGN,
        "SIGCHLD is not ignored"
    );
    println!(
        "PIDFLT_SIGCHLD_IGNORED {}",
        outcome_line(&probe_pid_filter_hits(fork, wait))
    );
}

/// Review R2: a process started with SIGCHLD ignored (inherited across
/// exec) has its probe child reaped by the kernel, so `waitpid`
/// answers ECHILD; the probe's outcome must still be exactly the one a
/// default disposition gives (here: the outer test's own), never an
/// error that would silently demote `auto` to per-offset links.
#[test]
fn an_ignored_sigchld_changes_no_probe_outcome() {
    use std::os::unix::process::CommandExt as _;
    let baseline = outcome_line(&probe_pid_filter_hits(fork, wait));
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "tests::pid_filter_probe_under_ignored_sigchld_inner",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(SIGCHLD_IGNORED_ENV, "1");
    // SAFETY: `signal` is async-signal-safe; SIG_IGN survives exec.
    unsafe {
        command.pre_exec(|| {
            if libc::signal(libc::SIGCHLD, libc::SIG_IGN) == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let ignored = stdout
        .lines()
        .find_map(|line| Some(line.split_once("PIDFLT_SIGCHLD_IGNORED ")?.1))
        .unwrap_or_else(|| panic!("the inner probe did not run: {stdout}"));
    eprintln!("PIDFLT_SIGCHLD baseline=[{baseline}] ignored=[{ignored}]");
    assert_eq!(ignored, baseline);
}

/// Review L3: a link that ignores the pid (modelled by pid 0, which
/// every kernel treats as "every process") fires for the forked child
/// too, so the probe must not prove PID scope. On a kernel without
/// uprobe-multi or without privilege the kernel answers instead.
#[test]
fn a_pid_ignoring_filter_fails_the_negative_leg() {
    match probe_pid_filter_with(0, fork, wait) {
        Ok(hits) => {
            eprintln!(
                "PIDFLT_PROBE_PID0 own={} other={}",
                hits.own_threads, hits.other_process
            );
            assert_eq!(hits.other_process, 1, "{hits:?}");
            assert!(!hits.proves_pid_scope(), "{hits:?}");
        }
        Err(error) => assert_kernel_refusal(&error),
    }
}

#[test]
fn only_both_own_threads_and_no_other_process_prove_pid_scope() {
    let hits = |own_threads, other_process| PidFilterHits {
        own_threads,
        other_process,
    };
    assert!(hits(2, 0).proves_pid_scope());
    assert!(
        !hits(1, 0).proves_pid_scope(),
        "the 6.9 thread-exact filter"
    );
    assert!(!hits(2, 1).proves_pid_scope(), "a pid-ignoring filter");
    assert!(!hits(0, 0).proves_pid_scope(), "a probe that never fired");
}

fn fork() -> libc::pid_t {
    // SAFETY: the probe keeps its child to async-signal-safe calls.
    unsafe { libc::fork() }
}

fn wait(pid: libc::pid_t, status: &mut libc::c_int) -> libc::pid_t {
    // SAFETY: `status` is valid for the write.
    unsafe { libc::waitpid(pid, status, 0) }
}
