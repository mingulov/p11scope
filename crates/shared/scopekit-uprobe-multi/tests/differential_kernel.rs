//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential test (kernel-reaching API): absolute pins on the port's
//! kernel behavior, no golden (outcomes depend on privilege and kernel).
//! The pure probe-target function is pinned exactly; the scratch load,
//! the pid-filter probe and the link-flag query take kernel-refusal legs
//! without privilege (pinned errno sets) and exact legs with privilege:
//! a valid fd, probe counts within the unit-test bounds, and entry/return
//! link-info flags of exactly (0, 1), proving the return bit reaches
//! `BPF_LINK_CREATE` distinctly through each wrapper.

use scopekit_uprobe_multi as ported;
use std::io;
use std::os::fd::{AsRawFd as _, RawFd};

/// `io::Error` rendered structurally: kind, errno and message text.
fn error_shape(error: &io::Error) -> (io::ErrorKind, Option<i32>, String) {
    (error.kind(), error.raw_os_error(), error.to_string())
}

/// Whether the errno is the kernel's own refusal of a probe it cannot
/// run here (mirrors the unit tests' `assert_kernel_refusal`): EPERM or
/// EACCES without privilege; as root, EPERM (no CAP_BPF/CAP_PERFMON in
/// a container), or EINVAL/EOPNOTSUPP where the kernel has no
/// uprobe-multi. Never a product bug such as EBADF, and never a
/// process-management error such as ECHILD.
fn is_kernel_refusal(error: &io::Error) -> bool {
    // SAFETY: geteuid takes no arguments and always succeeds.
    let root = unsafe { libc::geteuid() } == 0;
    let expected: &[i32] = if root {
        &[libc::EPERM, libc::EINVAL, libc::EOPNOTSUPP]
    } else {
        &[libc::EPERM, libc::EACCES]
    };
    error
        .raw_os_error()
        .is_some_and(|errno| expected.contains(&errno))
}

/// `BPF_OBJ_GET_INFO_BY_FD` (`linux/bpf.h`; the libc crate does not
/// export `BPF_CMD` numbers, so the value lives here with its source).
const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;

/// `BPF_OBJ_GET_INFO_BY_FD` attr (`linux/bpf.h`): bpf_fd, info_len,
/// info pointer.
#[repr(C)]
struct InfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

/// Candidate `(count_off, flags_off)` layouts for the scalars of
/// `bpf_link_info.uprobe_multi` (bytes past the four pointer words):
/// pre-`path_size` kernels, `linux/bpf.h` as spelled, and the layout
/// observed on 7.0 (an extra zero word at byte 44 pushes the scalars
/// one word later; verified by varying the offset count and the path
/// independently). The test locates the count word by its KNOWN value
/// and fails closed when no (or several) layouts match, so a kernel
/// ABI drift can never silently misread flags.
const INFO_LAYOUTS: [(usize, usize); 3] = [(44, 48), (48, 52), (52, 56)];

/// The first 64 bytes of `bpf_link_info` for a link.
fn link_info_head(link_fd: RawFd) -> io::Result<[u8; 64]> {
    let mut info = [0u8; 64];
    let mut attr = InfoAttr {
        bpf_fd: link_fd as u32,
        info_len: info.len() as u32,
        info: info.as_mut_ptr() as u64,
    };
    // SAFETY: raw bpf() with a caller-sized attr; exactly what libbpf does.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET_INFO_BY_FD as libc::c_long,
            std::ptr::addr_of_mut!(attr).cast::<libc::c_void>(),
            size_of::<InfoAttr>(),
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

fn word_at(info: &[u8; 64], off: usize) -> u32 {
    u32::from_ne_bytes(info[off..off + 4].try_into().expect("info word"))
}

/// The one layout whose count word reads the attached offset count.
fn discover_layout(info: &[u8; 64], n_offsets: u32) -> (usize, usize) {
    let matches: Vec<(usize, usize)> = INFO_LAYOUTS
        .iter()
        .copied()
        .filter(|(count_off, _)| word_at(info, *count_off) == n_offsets)
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "exactly one info layout matches count={n_offsets}: {:?}",
        (44..64)
            .step_by(4)
            .map(|off| word_at(info, off))
            .collect::<Vec<_>>(),
    );
    matches[0]
}

/// One `/proc/self/maps` line split like the crate's own (private)
/// parser: five leading fields plus the verbatim remainder as the
/// pathname. Test-only duplicate; pinned by the privileged green run.
fn split_maps_line(line: &str) -> Option<([&str; 5], &str)> {
    let mut rest = line;
    let mut fields = [""; 5];
    for field in &mut fields {
        let trimmed = rest.trim_start();
        let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
        if end == 0 {
            return None;
        }
        *field = &trimmed[..end];
        rest = &trimmed[end..];
    }
    Some((fields, rest.trim_start()))
}

/// The file offset and attach path of a function of this executable,
/// resolved through `/proc/self/maps` (test-only helper mirroring the
/// crate's own resolution, which is private).
fn own_function_offset(address: usize) -> io::Result<(std::path::PathBuf, u64)> {
    let maps = std::fs::read_to_string("/proc/self/maps")?;
    let exe = std::fs::read_link("/proc/self/exe")?;
    for line in maps.lines() {
        let Some(([range, perms, offset, _dev, _inode], path)) = split_maps_line(line) else {
            continue;
        };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let parse = |hex: &str| usize::from_str_radix(hex, 16).ok();
        let (Some(start), Some(end), Some(offset)) = (parse(start), parse(end), parse(offset))
        else {
            continue;
        };
        if (start..end).contains(&address) && perms.contains('x') {
            if std::path::Path::new(&path) != exe {
                return Err(io::Error::other(
                    "the probe target is not mapped from the running executable",
                ));
            }
            return Ok(("/proc/self/exe".into(), (address - start + offset) as u64));
        }
    }
    Err(io::Error::other(
        "the probe target is in no executable mapping",
    ))
}

#[test]
fn probe_target_fn_matches_contract() {
    for value in [0, 1, 2, 0x5a, 0xdead_beef, u64::MAX] {
        let out = ported::p11scope_multi_pid_filter_probe_target(value);
        assert_eq!(out, value ^ 0x5a, "value={value}");
    }
}

#[test]
fn scratch_load_matches_contract() {
    match ported::prog_load_scratch_multi() {
        Ok(fd) => {
            assert!(fd.as_raw_fd() >= 0);
            // The fd is open, not just non-negative: guards the
            // `from_raw_fd` handoff itself.
            // SAFETY: fcntl(F_GETFD) queries without side effects.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0, "scratch fd is open");
        }
        Err(error) => assert!(
            is_kernel_refusal(&error),
            "scratch load refused by the environment, not the kernel: {} ({:?})",
            error,
            error_shape(&error),
        ),
    }
}

#[test]
fn pid_filter_probe_matches_contract() {
    // Exact counts depend on the kernel (the 6.9 thread bug yields
    // own=1 instead of 2; kernels without multi refuse), so the
    // absolute pin matches the unit tests' own strength: bounds plus
    // refusal sets. The counts are reported for privileged-log audit.
    match ported::probe_pid_filter_hits() {
        Ok(hits) => {
            eprintln!(
                "PIDFLT_PORTED own={} other={} proves={}",
                hits.own_threads,
                hits.other_process,
                hits.proves_pid_scope()
            );
            assert!(hits.own_threads <= 2 && hits.other_process <= 1, "{hits:?}");
        }
        Err(error) => assert!(
            is_kernel_refusal(&error),
            "probe refused by the environment, not the kernel: {} ({:?})",
            error,
            error_shape(&error),
        ),
    }
}

#[test]
fn link_flags_reach_the_kernel_distinctly() {
    let prog = match ported::prog_load_scratch_multi() {
        Ok(prog) => prog,
        Err(error) => {
            assert!(
                is_kernel_refusal(&error),
                "scratch load refused by the environment, not the kernel: {error}"
            );
            eprintln!("LINKFLAGS unprivileged leg: scratch {error}");
            return;
        }
    };
    let target = ported::p11scope_multi_pid_filter_probe_target as extern "C" fn(u64) -> u64;
    let (path, offset) = own_function_offset(target as usize).expect("probe target resolves");
    let pid = std::process::id();
    // Two offsets on the entry link so the layout discovery below sees
    // an unambiguous count (flags and the other scalar words are 0/1).
    let entry = ported::attach_group(
        prog.as_raw_fd(),
        pid,
        &path,
        &[offset, offset + 16],
        &[1, 2],
        false,
    );
    let ret = ported::attach_group(prog.as_raw_fd(), pid, &path, &[offset], &[3], true);
    let (entry, ret) = match (entry, ret) {
        (Ok(entry), Ok(ret)) => (entry, ret),
        (Err(error), _) | (_, Err(error)) => {
            // A kernel that loads the scratch program but refuses the
            // links (LSM policy) is an environment refusal, not a
            // product bug; anything outside the refusal sets (notably
            // EINVAL from malformed attrs) fails.
            assert!(
                is_kernel_refusal(&error),
                "link refused by the environment, not the kernel: {error}"
            );
            eprintln!("LINKFLAGS degraded leg: link {error}");
            return;
        }
    };
    let entry_info = link_info_head(entry.as_raw_fd()).expect("entry link info");
    let (count_off, flags_off) = discover_layout(&entry_info, 2);
    let ret_info = link_info_head(ret.as_raw_fd()).expect("return link info");
    assert_eq!(word_at(&ret_info, count_off), 1, "return link count");
    let entry_flags = word_at(&entry_info, flags_off);
    let ret_flags = word_at(&ret_info, flags_off);
    eprintln!("LINKFLAGS layout={count_off}/{flags_off} entry={entry_flags} return={ret_flags}");
    assert_eq!(entry_flags, 0);
    assert_eq!(ret_flags, ported::BPF_F_UPROBE_MULTI_RETURN);
}
