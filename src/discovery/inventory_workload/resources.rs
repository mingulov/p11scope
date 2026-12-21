//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_workload.rs
//!
//! Descriptor, pidfd and memory censuses.

use super::*;

pub(super) fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Live file-descriptor census of this process (`/proc/self/fd`).
/// Failure-injection tests assert a zero (or exactly accounted) delta
/// across the injection.
pub fn count_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("/proc/self/fd is readable")
        .count()
}

/// Resident set size in bytes (`/proc/self/statm`).
pub fn rss_bytes() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").expect("/proc/self/statm is readable");
    let resident_pages: u64 = statm
        .split_whitespace()
        .nth(1)
        .expect("statm carries resident pages")
        .parse()
        .expect("resident pages parse");
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(page > 0, "page size is positive");
    resident_pages.saturating_mul(page as u64)
}

/// Owned-FD census: pidfds this process retains for exactly `pids`.
///
/// The all-FD census counts every parallel test's transients; the
/// growth test needs its OWN pins only. Each `/proc/self/fd` entry
/// whose readlink is `anon_inode:[pidfd]` resolves through its fdinfo
/// `Pid:` line, so foreign pipes, sockets, eventfds — and foreign
/// tests' pidfds for other pids — cannot move the needle. Entries
/// that vanish mid-census (a parallel thread's transient) are
/// skipped, never counted; owned pins are retained, so every sample
/// sees all of them.
pub fn count_owned_pidfds(pids: &BTreeSet<u32>) -> usize {
    let mut owned = 0;
    for entry in std::fs::read_dir("/proc/self/fd")
        .expect("/proc/self/fd is readable")
        .flatten()
    {
        let path = entry.path();
        let is_pidfd = std::fs::read_link(&path)
            .is_ok_and(|target| target.to_string_lossy() == "anon_inode:[pidfd]");
        if !is_pidfd {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Ok(fdinfo) = std::fs::read_to_string(format!("/proc/self/fdinfo/{name}")) else {
            continue;
        };
        let pid = fdinfo.lines().find_map(|line| {
            line.strip_prefix("Pid:")
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|pid| pid.parse::<u32>().ok())
        });
        if pid.is_some_and(|pid| pids.contains(&pid)) {
            owned += 1;
        }
    }
    owned
}

/// An FD-measurement scope for an owned process: retain the baseline
/// resources and assert the exact number of added descriptors. Each
/// census retries until two consecutive attempts agree, so transient
/// churn from other threads (harness capture setup/teardown at test
/// boundaries) cannot fail the scope; sustained concurrent mutation
/// fails loudly instead of reporting a torn census. Stable resource
/// fingerprints do not prove open-file-description identity; closing
/// and reopening the same resource may be indistinguishable.
pub struct FdScope {
    pub(super) before: BTreeMap<i32, FdResource>,
    pub(super) label: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct FdResource {
    pub(super) link: std::path::PathBuf,
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) mode: u32,
    pub(super) rdev: u64,
    pub(super) pidfd_target: Option<i32>,
}

/// One FD census attempt: enumerate `/proc/self/fd`, then resolve every
/// entry. An entry that vanishes between enumeration and resolution (a
/// concurrent close on another thread) is skipped, never counted; any
/// other error stays hard.
pub(super) fn fd_resources_attempt() -> std::io::Result<BTreeMap<i32, FdResource>> {
    use std::os::unix::fs::MetadataExt as _;

    struct Directory(*mut libc::DIR);
    impl Drop for Directory {
        fn drop(&mut self) {
            // SAFETY: this guard owns the one opendir result.
            unsafe { libc::closedir(self.0) };
        }
    }
    // SAFETY: a static terminated path; ownership moves immediately to guard.
    let raw = unsafe { libc::opendir(c"/proc/self/fd".as_ptr()) };
    if raw.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let directory = Directory(raw);
    // SAFETY: the directory is live and remains owned through enumeration.
    let census_fd = unsafe { libc::dirfd(directory.0) };
    if census_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut descriptors = BTreeSet::new();
    loop {
        // SAFETY: errno is thread-local; readdir uses this live DIR and its
        // returned entry remains valid until the next call on this DIR.
        let entry = unsafe {
            *libc::__errno_location() = 0;
            libc::readdir(directory.0)
        };
        if entry.is_null() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Err(error);
            }
            break;
        }
        // SAFETY: readdir returned a valid, terminated d_name.
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let fd = name
            .to_str()
            .ok()
            .and_then(|name| name.parse::<i32>().ok())
            .ok_or_else(|| std::io::Error::other("non-descriptor in /proc/self/fd"))?;
        if fd != census_fd && !descriptors.insert(fd) {
            return Err(std::io::Error::other("duplicate descriptor in FD census"));
        }
    }
    // Finish enumeration before temporary fdinfo readers can affect it.
    // Only the positively identified directory FD is excluded. Entries
    // that vanish while resolving were closed concurrently; skipping
    // them keeps this attempt usable, and the quiescence loop below
    // retries until two consecutive attempts agree.
    let mut resources = BTreeMap::new();
    for fd in descriptors {
        let path = format!("/proc/self/fd/{fd}");
        let link = match std::fs::read_link(&path) {
            Ok(link) => link,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let pidfd_target = if link == std::path::Path::new("anon_inode:[pidfd]") {
            let info = match std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")) {
                Ok(info) => info,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            Some(
                scopekit_procfs::fdinfo::fdinfo_pid_signed(&info)
                    .map_err(|_| std::io::Error::other("pidfd census lacks target identity"))?,
            )
        } else {
            None
        };
        resources.insert(
            fd,
            FdResource {
                link,
                dev: metadata.dev(),
                ino: metadata.ino(),
                mode: metadata.mode(),
                rdev: metadata.rdev(),
                pidfd_target,
            },
        );
    }
    Ok(resources)
}

/// Census attempts until two consecutive attempts agree, so a burst of
/// concurrent descriptor churn (harness capture setup/teardown at test
/// boundaries) cannot fail the scope. A hard attempt error resets the
/// streak; when nothing ever agrees the last error (or a never-quiesced
/// marker) reports instead of a torn census.
pub(super) const FD_CENSUS_QUIESCE_ATTEMPTS: u32 = 100;

pub(super) fn quiesce_census<F>(mut attempt: F) -> std::io::Result<BTreeMap<i32, FdResource>>
where
    F: FnMut() -> std::io::Result<BTreeMap<i32, FdResource>>,
{
    let mut previous: Option<BTreeMap<i32, FdResource>> = None;
    let mut last_error = std::io::Error::other("FD census never quiesced");
    for _ in 0..FD_CENSUS_QUIESCE_ATTEMPTS {
        match attempt() {
            Ok(map) => {
                if previous.as_ref() == Some(&map) {
                    return Ok(map);
                }
                previous = Some(map);
            }
            Err(error) => {
                last_error = error;
                previous = None;
            }
        }
    }
    Err(last_error)
}

pub(super) fn fd_resources_quiesced() -> std::io::Result<BTreeMap<i32, FdResource>> {
    quiesce_census(fd_resources_attempt)
}

/// The retained-FD floor: the minimum census over ten 10ms samples.
/// This is a sampling statistic, not ownership evidence: unrelated resources
/// can survive the whole window. Use FdScope only with its isolation premise,
/// or the owned-pidfd census when that narrower obligation is sufficient.
pub fn count_fds_floor() -> usize {
    let mut floor = usize::MAX;
    for _ in 0..10 {
        floor = floor.min(count_fds());
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    floor
}

/// The owned-pidfd floor: the minimum owned census over ten 10ms
/// samples, mirroring [`count_fds_floor`]. Retained pins appear in
/// every sample; nothing else can.
pub fn count_owned_pidfds_floor(pids: &BTreeSet<u32>) -> usize {
    let mut floor = usize::MAX;
    for _ in 0..10 {
        floor = floor.min(count_owned_pidfds(pids));
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    floor
}

impl FdScope {
    pub fn open(label: &'static str) -> Self {
        Self {
            before: fd_resources_quiesced().expect("complete baseline FD census"),
            label,
        }
    }

    pub fn assert_delta(&self, expected: usize) {
        let after = fd_resources_quiesced().expect("complete final FD census");
        // Baseline FDs that survive must be unchanged. Those closed
        // concurrently (sibling teardown racing our run in a parallel test
        // binary) are tolerated only when no new FD hides behind the close:
        // a compensating close still fails with the baseline message (the
        // oracle-compensated pin), while a pure disappear with the expected
        // leak count passes.
        let mut common = 0;
        let mut missing = None;
        for (fd, resource) in &self.before {
            match after.get(fd) {
                Some(current) => {
                    assert_eq!(
                        current, resource,
                        "baseline FD {fd} changed across {}",
                        self.label,
                    );
                    common += 1;
                }
                None => missing = Some(*fd),
            }
        }
        let leaked = after.len().checked_sub(common).expect("FD count bound");
        if let Some(fd) = missing
            && leaked != expected
        {
            panic!("baseline FD {fd} changed across {}", self.label,);
        }
        assert_eq!(
            leaked,
            expected,
            "FD delta across {} ({} baseline, {common} common, {} after)",
            self.label,
            self.before.len(),
            after.len(),
        );
    }
}

/// Peak RSS of this process in bytes (`VmHWM` from `/proc/self/status`).
/// The RSS worker prints it; the parent test asserts the bound.
pub fn peak_rss_bytes() -> u64 {
    let status =
        std::fs::read_to_string("/proc/self/status").expect("/proc/self/status is readable");
    let line = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .expect("status carries VmHWM");
    let kb: u64 = line
        .split_whitespace()
        .nth(1)
        .expect("VmHWM carries kB")
        .parse()
        .expect("VmHWM parses");
    kb.saturating_mul(1024)
}
