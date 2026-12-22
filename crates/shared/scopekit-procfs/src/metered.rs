//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Metered I/O primitives: one admitted unit per native call.
//!
//! Port of `src/process/metered_io.rs`. Each primitive asks `admit()`
//! immediately before each native call it issues and never retries:
//! every kernel entry goes through [`native`] exactly once, straight to
//! `libc` (std's wrappers retry `EINTR` or grow buffers under one unit,
//! so they are not used here). An open buys its close together with it,
//! so the close a [`MeteredFile`] drop issues is prepaid even when a
//! later admission refuses. A refused admission returns `None` with no
//! native call issued.
//!
//! # The errno table
//!
//! A failed call proves nothing about a process, file or link. Every
//! errno, including `ENOENT` (hidepid, a namespace boundary, a racing
//! exit), `EINTR`, `EAGAIN`, `ENOMEM`, `EACCES` and `EPERM`, becomes an
//! [`Unproven`] error that callers can only treat as unknown. The one
//! exception is the pid probe [`pid_absent`]:
//!
//! | call | result | outcome |
//! |---|---|---|
//! | any primitive | success | the value read |
//! | any primitive | any errno | `Unproven` (unknown) |
//! | `kill(pid, 0)` | success or `EPERM` | the pid is held |
//! | `kill(pid, 0)` | `ESRCH` | no process holds the pid (a proof) |
//! | `kill(pid, 0)` | any other errno | `Unproven` |

use std::io;

mod calls;
mod file;

pub use calls::{
    LinkRead, Statx, dirent_names, fstat, fstatfs, metered_start_time, pid_absent, poll_ready_once,
    pread_once, readlink_once, stat_path, statx_path,
};
pub use file::{MAX_ROW_BYTES, MeteredFile, find_line, read_record};

/// A failed native call. It proves nothing (see the errno table): the
/// error is kept for its message and for capability notes only.
#[derive(Debug)]
pub struct Unproven(io::Error);

impl Unproven {
    pub fn new(error: io::Error) -> Self {
        Self(error)
    }

    fn invalid(message: &'static str) -> Self {
        Self(io::Error::other(message))
    }

    /// The wrapped I/O error, for message text only.
    pub fn io_error(&self) -> &io::Error {
        &self.0
    }

    /// Permission was refused (`EACCES`/`EPERM`): for capability notes.
    pub fn denied(&self) -> bool {
        matches!(self.0.raw_os_error(), Some(libc::EACCES | libc::EPERM))
    }

    /// The entry was absent (`ENOENT`). A routing hint only (a leader
    /// that left its namespace link may still have survivors), never a
    /// proof that a process exited.
    pub fn entry_absent(&self) -> bool {
        self.0.raw_os_error() == Some(libc::ENOENT)
    }
}

impl std::fmt::Display for Unproven {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for Unproven {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// A metered result: the value, or an unproven failure.
pub type Native<T> = Result<T, Unproven>;

/// The native calls the primitives issue. Every one goes through
/// [`native`] exactly once, so the test counter sees each attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeOp {
    Open,
    Read,
    Pread,
    Close,
    Readlink,
    Poll,
    Fstat,
    Fstatfs,
    Stat,
    Statx,
    Getdents,
    Kill,
}

/// Test-only record of the native calls the primitives issued on this
/// thread, with errno injection: an armed fault makes the `n`th later
/// call of one operation fail with that errno instead of reaching the
/// kernel (a close still closes, then reports the error).
#[cfg(any(test, feature = "test-hook"))]
pub mod syscall_test {
    use super::NativeOp;
    use std::cell::{Cell, RefCell};

    thread_local! {
        static CALLS: RefCell<Vec<NativeOp>> = const { RefCell::new(Vec::new()) };
        static FAULT: Cell<Option<(NativeOp, u32, i32)>> = const { Cell::new(None) };
    }

    /// Record one call of `op`; `Some(errno)` when an armed fault fires.
    pub fn issue(op: NativeOp) -> Option<i32> {
        CALLS.with(|calls| calls.borrow_mut().push(op));
        FAULT.with(|fault| match fault.get() {
            Some((armed, 0, errno)) if armed == op => {
                fault.set(None);
                Some(errno)
            }
            Some((armed, n, errno)) if armed == op => {
                fault.set(Some((armed, n - 1, errno)));
                None
            }
            _ => None,
        })
    }

    /// Native calls issued so far on this thread.
    pub fn count() -> u64 {
        CALLS.with(|calls| calls.borrow().len() as u64)
    }

    /// The calls issued since the count was `from`, in order.
    pub fn since(from: u64) -> Vec<NativeOp> {
        CALLS.with(|calls| calls.borrow()[from as usize..].to_vec())
    }

    /// Run `action` with an `admit` that allows `credits` calls, and
    /// return its result with the units taken.
    pub fn with_credits<T>(
        credits: u64,
        action: impl FnOnce(&mut dyn FnMut() -> bool) -> T,
    ) -> (T, u64) {
        let mut admitted = 0;
        let result = action(&mut || {
            if admitted == credits {
                return false;
            }
            admitted += 1;
            true
        });
        (result, admitted)
    }

    /// Fail the `nth` (0-based) next call of `op` with `errno`.
    pub fn fail_nth(op: NativeOp, nth: u32, errno: i32) {
        FAULT.with(|fault| fault.set(Some((op, nth, errno))));
    }

    pub fn disarm() {
        FAULT.with(|fault| fault.set(None));
    }
}

/// Issue one native call: the single place every primitive reaches the
/// kernel, once per admitted unit (a close once per open). `call`
/// returns the raw syscall result; a negative result reads `errno`.
fn native(_op: NativeOp, call: impl FnOnce() -> i64) -> io::Result<i64> {
    #[cfg(feature = "test-hook")]
    fire_metadata(_op);
    #[cfg(any(test, feature = "test-hook"))]
    if let Some(errno) = syscall_test::issue(_op) {
        if _op == NativeOp::Close {
            let _ = call();
        }
        return Err(io::Error::from_raw_os_error(errno));
    }
    let result = call();
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn c_path(path: &str) -> Native<std::ffi::CString> {
    std::ffi::CString::new(path).map_err(|_| Unproven::invalid("path holds a NUL byte"))
}

#[cfg(feature = "test-hook")]
fn fire_metadata(op: NativeOp) {
    use scopekit_credit::test_hook::admitted_fd::{ReadKind, fire};
    match op {
        NativeOp::Fstat => fire(ReadKind::Fstat),
        NativeOp::Fstatfs => fire(ReadKind::Fstatfs),
        NativeOp::Stat => fire(ReadKind::Stat),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsFd, AsRawFd as _};

    fn admit_all() -> Box<dyn FnMut() -> bool> {
        Box::new(|| true)
    }

    #[test]
    fn path_stat_remains_between_open_and_close_under_a_single_debit() {
        let before = syscall_test::count();
        let ((), used) = syscall_test::with_credits(3, |admit| {
            let held = MeteredFile::open("/dev/null", admit).unwrap().unwrap();
            stat_path("/dev/null", admit).unwrap().unwrap();
            drop(held);
        });
        assert_eq!(used, 3);
        assert_eq!(
            syscall_test::since(before),
            [NativeOp::Open, NativeOp::Stat, NativeOp::Close]
        );
    }

    #[test]
    fn an_injected_stat_refusal_is_one_denied_unit() {
        syscall_test::fail_nth(NativeOp::Stat, 0, libc::EACCES);
        let before = syscall_test::count();
        let (result, used) = syscall_test::with_credits(1, |admit| stat_path("/dev/null", admit));
        syscall_test::disarm();
        let error = result.unwrap().unwrap_err();
        assert!(error.denied() && !error.entry_absent());
        assert_eq!(error.io_error().raw_os_error(), Some(libc::EACCES));
        assert_eq!(used, 1);
        assert_eq!(syscall_test::since(before), [NativeOp::Stat]);
    }

    #[test]
    fn open_read_close_costs_two_units_plus_reads() {
        let mut admit = admit_all();
        let from = syscall_test::count();
        let mut file = MeteredFile::open("/proc/self/stat", &mut admit)
            .expect("admitted")
            .expect("opened");
        let mut buf = [0u8; 4096];
        let count = file
            .read(&mut buf, &mut admit)
            .expect("admitted")
            .expect("read");
        assert!(count > 0);
        drop(file);
        assert_eq!(
            syscall_test::since(from),
            vec![NativeOp::Open, NativeOp::Read, NativeOp::Close]
        );
    }

    #[test]
    fn refused_admission_issues_no_call() {
        let mut admit = || false;
        let from = syscall_test::count();
        assert!(MeteredFile::open("/proc/self/stat", &mut admit).is_none());
        assert!(readlink_once("/proc/self", &mut admit).is_none());
        assert!(pid_absent(1, &mut admit).is_none());
        assert_eq!(syscall_test::since(from), Vec::<NativeOp>::new());
    }

    #[test]
    fn find_line_stops_at_the_match() {
        let mut admit = admit_all();
        let from = syscall_test::count();
        let found = find_line("/proc/self/status", &mut admit, |row| {
            row.strip_prefix("Pid:").map(str::to_owned)
        })
        .expect("admitted")
        .expect("read");
        assert_eq!(found.unwrap().trim(), std::process::id().to_string());
        // Open, one chunk read, close: an early row never costs the table.
        assert_eq!(
            syscall_test::since(from),
            vec![NativeOp::Open, NativeOp::Read, NativeOp::Close]
        );
        let missing = find_line("/proc/self/status", &mut admit, |row| {
            row.strip_prefix("NoSuchField:").map(str::to_owned)
        })
        .expect("admitted")
        .expect("read");
        assert_eq!(missing, None);
    }

    #[test]
    fn read_record_bounds_and_readlink_reports() {
        let mut admit = admit_all();
        let record = read_record("/proc/self/stat", 4096, &mut admit)
            .expect("admitted")
            .expect("read");
        assert!(!record.is_empty());
        assert!(
            read_record("/proc/self/stat", 4, &mut admit)
                .expect("admitted")
                .is_err()
        );
        match readlink_once("/proc/self", &mut admit).expect("admitted") {
            LinkRead::Target(target) => {
                assert_eq!(target, std::process::id().to_string().into_bytes());
            }
            LinkRead::Unknown => panic!("own self link reads"),
        }
        assert_eq!(
            readlink_once("/proc/never-there-zzzz/exe", &mut admit).expect("admitted"),
            LinkRead::Unknown
        );
    }

    #[test]
    fn faults_fail_exactly_the_armed_call() {
        let mut admit = admit_all();
        syscall_test::fail_nth(NativeOp::Read, 0, libc::EIO);
        let error = read_record("/proc/self/stat", 4096, &mut admit)
            .expect("admitted")
            .unwrap_err();
        assert_eq!(error.io_error().raw_os_error(), Some(libc::EIO));
        syscall_test::disarm();
        // A close fault still closes, then reports.
        let from = syscall_test::count();
        syscall_test::fail_nth(NativeOp::Close, 0, libc::EIO);
        {
            let _file = MeteredFile::open("/proc/self/stat", &mut admit)
                .expect("admitted")
                .expect("opened");
        }
        syscall_test::disarm();
        assert_eq!(
            syscall_test::since(from),
            vec![NativeOp::Open, NativeOp::Close]
        );
    }

    #[test]
    fn pid_probe_proves_only_esrch() {
        let mut admit = admit_all();
        // This process holds its pid.
        assert!(
            !pid_absent(std::process::id(), &mut admit)
                .expect("admitted")
                .unwrap()
        );
        // Above i32::MAX: absent with no call.
        let from = syscall_test::count();
        assert!(pid_absent(u32::MAX, &mut admit).expect("admitted").unwrap());
        assert_eq!(syscall_test::since(from), Vec::<NativeOp>::new());
        assert!(pid_absent(0, &mut admit).expect("admitted").is_err());
        // An injected ESRCH proves absence; any other errno is unproven.
        syscall_test::fail_nth(NativeOp::Kill, 0, libc::ESRCH);
        assert!(
            pid_absent(std::process::id(), &mut admit)
                .expect("admitted")
                .unwrap()
        );
        syscall_test::fail_nth(NativeOp::Kill, 0, libc::EINTR);
        assert!(
            pid_absent(std::process::id(), &mut admit)
                .expect("admitted")
                .is_err()
        );
        // An injected EPERM proves the pid held, deterministically.
        syscall_test::fail_nth(NativeOp::Kill, 0, libc::EPERM);
        assert!(
            !pid_absent(std::process::id(), &mut admit)
                .expect("admitted")
                .unwrap()
        );
        syscall_test::disarm();
    }

    #[test]
    fn unproven_routing_reads_only_the_errno() {
        let denied = Unproven::new(std::io::Error::from_raw_os_error(libc::EPERM));
        assert!(denied.denied());
        assert!(!denied.entry_absent());
        let denied = Unproven::new(std::io::Error::from_raw_os_error(libc::EACCES));
        assert!(denied.denied());
        let absent = Unproven::new(std::io::Error::from_raw_os_error(libc::ENOENT));
        assert!(absent.entry_absent());
        assert!(!absent.denied());
        let other = Unproven::new(std::io::Error::from_raw_os_error(libc::EIO));
        assert!(!other.denied());
        assert!(!other.entry_absent());
    }

    #[test]
    fn overlong_row_fails_closed() {
        let mut admit = admit_all();
        let dir = std::env::temp_dir().join(format!("scopekit-procfs-{}.row", std::process::id()));
        let mut content = vec![b'r'; MAX_ROW_BYTES + 1];
        content.push(b'\n');
        std::fs::write(&dir, &content).expect("scratch row");
        let error = find_line(dir.to_str().unwrap(), &mut admit, |_: &str| None::<()>)
            .expect("admitted")
            .unwrap_err();
        assert_eq!(error.to_string(), "procfs row exceeds 64 KiB".to_string());
        let _ = std::fs::remove_file(&dir);
    }

    #[test]
    fn stat_and_dirent_shapes() {
        let mut admit = admit_all();
        let file = std::fs::File::open("/proc/self/stat").unwrap();
        let stat = fstat(file.as_raw_fd(), &mut admit)
            .expect("admitted")
            .expect("fstat");
        assert!(stat.st_size >= 0);
        let named = stat_path("/proc/self/stat", &mut admit)
            .expect("admitted")
            .expect("stat");
        assert_eq!(named.st_ino, stat.st_ino);
        let stx = statx_path("/proc/self/stat", &mut admit)
            .expect("admitted")
            .expect("statx");
        assert_eq!(stx.stx_ino, stat.st_ino);
        let mut buf = [0u8; 8];
        let count = pread_once(file.as_fd(), &mut buf, 0, &mut admit)
            .expect("admitted")
            .expect("pread");
        assert!(count > 0);
        // dirent_names ends the walk at a malformed record.
        let mut record = vec![0u8; 19];
        record.extend_from_slice(b"10\0");
        record[16] = (record.len() as u16).to_le_bytes()[0];
        record[17] = (record.len() as u16).to_le_bytes()[1];
        record.extend_from_slice(b"\xff");
        assert_eq!(dirent_names(&record), vec![b"10".to_vec()]);
        assert!(dirent_names(b"short").is_empty());
        // A record of exactly the header length (reclen 19) carries
        // no name: the walk ends instead of yielding an empty entry.
        // Kill check: accepting `reclen >= 19` yields one empty name.
        let mut header_only = [0u8; 19];
        header_only[16..18].copy_from_slice(&19u16.to_le_bytes());
        assert!(dirent_names(&header_only).is_empty());
    }

    #[test]
    fn metered_start_time_matches_the_plain_read() {
        let mut admit = admit_all();
        let pid = std::process::id();
        let metered = metered_start_time(pid, &mut admit)
            .expect("admitted")
            .expect("start");
        let plain = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        assert_eq!(metered, crate::stat::start_time_from_stat(&plain).unwrap());
    }
}

#[cfg(all(test, feature = "test-hook"))]
mod metadata_hook_tests {
    use super::{NativeOp, fstat, fstatfs, pread_once, stat_path, syscall_test};
    use scopekit_credit::test_hook::{self, admitted_fd, admitted_fd::ReadKind};
    use std::cell::RefCell;
    use std::os::fd::{AsFd, AsRawFd};
    use std::rc::Rc;

    #[test]
    fn path_stat_is_observed_but_is_not_held_provider_metadata() {
        let file = std::fs::File::open("/dev/null").expect("owned ordinary fixture descriptor");
        let seen = Rc::new(RefCell::new(Vec::new()));
        admitted_fd::observe(
            {
                let seen = Rc::clone(&seen);
                move |kind| seen.borrow_mut().push(kind)
            },
            || {
                assert!(stat_path("/dev/null", &mut || false).is_none());
                assert!(
                    stat_path("bad\0path", &mut || panic!("invalid path charged"))
                        .unwrap()
                        .is_err()
                );
                assert!(seen.borrow().is_empty());
                stat_path("/dev/null", &mut || true).unwrap().unwrap();
            },
        );
        assert_eq!(*seen.borrow(), [ReadKind::Stat]);
        let held = Rc::new(std::cell::Cell::new(0));
        admitted_fd::observe_held(
            {
                let held = Rc::clone(&held);
                move || held.set(held.get() + 1)
            },
            || {
                stat_path("/dev/null", &mut || true).unwrap().unwrap();
                fstat(file.as_raw_fd(), &mut || true).unwrap().unwrap();
                fstatfs(file.as_raw_fd(), &mut || true).unwrap().unwrap();
            },
        );
        assert_eq!(held.get(), 2);
    }

    #[test]
    fn only_admitted_metadata_is_reported_before_native_io() {
        let file = std::fs::File::open("/dev/null").expect("owned ordinary fixture descriptor");
        let from = syscall_test::count();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let _visit = test_hook::hold(|_| panic!("metadata is not a stride visit"));
        admitted_fd::observe(
            {
                let seen = Rc::clone(&seen);
                move |kind| seen.borrow_mut().push((kind, syscall_test::count() - from))
            },
            || {
                assert!(fstat(file.as_raw_fd(), &mut || false).is_none());
                assert!(fstatfs(file.as_raw_fd(), &mut || false).is_none());
                assert!(seen.borrow().is_empty());
                fstat(file.as_raw_fd(), &mut || true).unwrap().unwrap();
                admitted_fd::observe(
                    |_| {},
                    || {
                        fstatfs(file.as_raw_fd(), &mut || true).unwrap().unwrap();
                    },
                );
                syscall_test::fail_nth(NativeOp::Fstatfs, 0, libc::EIO);
                let err = fstatfs(file.as_raw_fd(), &mut || true)
                    .unwrap()
                    .unwrap_err();
                syscall_test::disarm();
                assert_eq!(err.io_error().raw_os_error(), Some(libc::EIO));
                pread_once(file.as_fd(), &mut [0u8; 1], 0, &mut || true)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    *seen.borrow(),
                    vec![(ReadKind::Fstat, 0), (ReadKind::Fstatfs, 2)]
                );
            },
        );
        fstat(file.as_raw_fd(), &mut || true).unwrap().unwrap();
        assert_eq!(seen.borrow().len(), 2);
    }
}
