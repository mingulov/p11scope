//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential tests: `scopekit_procfs::metered` against frozen copies
//! of the in-tree logic at base `656260c35` (`src/process/metered_io.rs`).
//!
//! The oracle issues the same real syscalls as the port; both sides run
//! on the same live inputs under identical admit scripts, and outcomes
//! (values, errnos, refusals, admit-call counts) must match. Errno
//! injection itself is pinned by the port's in-module unit tests
//! (the `syscall_test` hook is `#[cfg(test)]` inside the crate).

use scopekit_procfs::metered as procfs;
use std::os::fd::{AsFd, AsRawFd};

mod oracle {
    use std::io;
    use std::os::fd::{AsRawFd as _, BorrowedFd, RawFd};

    #[derive(Debug)]
    pub struct Unproven(io::Error);

    impl Unproven {
        pub fn errno(&self) -> Option<i32> {
            self.0.raw_os_error()
        }

        pub fn message(&self) -> String {
            self.0.to_string()
        }

        fn invalid(message: &'static str) -> Self {
            Self(io::Error::other(message))
        }

        pub fn denied(&self) -> bool {
            matches!(self.0.raw_os_error(), Some(libc::EACCES | libc::EPERM))
        }

        pub fn entry_absent(&self) -> bool {
            self.0.raw_os_error() == Some(libc::ENOENT)
        }
    }

    pub type Native<T> = Result<T, Unproven>;

    fn native(call: impl FnOnce() -> i64) -> io::Result<i64> {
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

    pub struct MeteredFile {
        fd: RawFd,
    }

    impl MeteredFile {
        pub fn open(path: &str, admit: &mut dyn FnMut() -> bool) -> Option<Native<Self>> {
            let path = match c_path(path) {
                Ok(path) => path,
                Err(error) => return Some(Err(error)),
            };
            if !admit() {
                return None;
            }
            if !admit() {
                return None;
            }
            let flags = libc::O_RDONLY | libc::O_CLOEXEC;
            let opened = native(|| unsafe { libc::open(path.as_ptr(), flags) }.into());
            Some(opened.map(|fd| Self { fd: fd as RawFd }).map_err(Unproven))
        }

        pub fn directory(path: &str, admit: &mut dyn FnMut() -> bool) -> Option<Native<Self>> {
            let path = match c_path(path) {
                Ok(path) => path,
                Err(error) => return Some(Err(error)),
            };
            if !admit() {
                return None;
            }
            if !admit() {
                return None;
            }
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
            let opened = native(|| unsafe { libc::open(path.as_ptr(), flags) }.into());
            Some(opened.map(|fd| Self { fd: fd as RawFd }).map_err(Unproven))
        }

        pub fn getdents(
            &mut self,
            buf: &mut [u8],
            admit: &mut dyn FnMut() -> bool,
        ) -> Option<Native<usize>> {
            if !admit() {
                return None;
            }
            let fd = self.fd;
            let read = native(|| unsafe {
                libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) as i64
            });
            Some(read.map(|count| count as usize).map_err(Unproven))
        }

        pub fn read(
            &mut self,
            buf: &mut [u8],
            admit: &mut dyn FnMut() -> bool,
        ) -> Option<Native<usize>> {
            if !admit() {
                return None;
            }
            let fd = self.fd;
            let read =
                native(|| unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) as i64 });
            Some(read.map(|count| count as usize).map_err(Unproven))
        }
    }

    impl Drop for MeteredFile {
        fn drop(&mut self) {
            let fd = self.fd;
            let _ = native(|| unsafe { libc::close(fd) }.into());
        }
    }

    // oracle-pin: file=src/process/metered_io.rs item=MAX_ROW_BYTES hash=b4ee45ab2c5e1de0ad8d4b11e0b4f26097380bfeabd65764a12e413466227a06
    pub const MAX_ROW_BYTES: usize = 64 * 1024;
    const CHUNK_BYTES: usize = 4096;

    // oracle-pin: file=src/process/metered_io.rs item=find_line hash=dc5ea2f2ddd1d5ba17fcdf110302fe97b6a2541fb7a236f2e08fb768383301e8
    pub fn find_line<T>(
        path: &str,
        admit: &mut dyn FnMut() -> bool,
        mut find: impl FnMut(&str) -> Option<T>,
    ) -> Option<Native<Option<T>>> {
        let mut file = match MeteredFile::open(path, admit)? {
            Ok(file) => file,
            Err(error) => return Some(Err(error)),
        };
        let mut pending: Vec<u8> = Vec::new();
        let mut chunk = [0u8; CHUNK_BYTES];
        let mut rows = 0u64;
        loop {
            let count = match file.read(&mut chunk, admit)? {
                Ok(count) => count,
                Err(error) => return Some(Err(error)),
            };
            let eof = count == 0;
            let mut search = pending.len();
            pending.extend_from_slice(&chunk[..count]);
            let mut start = 0;
            loop {
                let end = match pending[search..].iter().position(|byte| *byte == b'\n') {
                    Some(offset) => search + offset,
                    None if eof && start < pending.len() => pending.len(),
                    None => break,
                };
                if end - start > MAX_ROW_BYTES {
                    return Some(Err(Unproven::invalid("procfs row exceeds 64 KiB")));
                }
                rows += 1;
                if rows.is_multiple_of(64) && !admit() {
                    return None;
                }
                let Ok(row) = std::str::from_utf8(&pending[start..end]) else {
                    return Some(Err(Unproven::invalid("procfs row is not UTF-8")));
                };
                if let Some(found) = find(row) {
                    return Some(Ok(Some(found)));
                }
                start = (end + 1).min(pending.len());
                search = start;
                if end == pending.len() {
                    break;
                }
            }
            pending.drain(..start);
            if eof {
                return Some(Ok(None));
            }
            if pending.len() > MAX_ROW_BYTES {
                return Some(Err(Unproven::invalid("procfs row exceeds 64 KiB")));
            }
        }
    }

    // oracle-pin: file=src/process/metered_io.rs item=read_record hash=a18325d7201a2e4212328981f18fe661410c1a4c578ddc55de1f799d47d4b489
    pub fn read_record(
        path: &str,
        max: usize,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<Native<Vec<u8>>> {
        let mut file = match MeteredFile::open(path, admit)? {
            Ok(file) => file,
            Err(error) => return Some(Err(error)),
        };
        let mut record = Vec::new();
        let mut chunk = [0u8; CHUNK_BYTES];
        loop {
            let count = match file.read(&mut chunk, admit)? {
                Ok(count) => count,
                Err(error) => return Some(Err(error)),
            };
            if count == 0 {
                return Some(Ok(record));
            }
            if record.len() + count > max {
                return Some(Err(Unproven::invalid("procfs record exceeds its bound")));
            }
            record.extend_from_slice(&chunk[..count]);
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum LinkRead {
        Target(Vec<u8>),
        Unknown,
    }

    pub fn readlink_once(path: &str, admit: &mut dyn FnMut() -> bool) -> Option<LinkRead> {
        let Ok(path) = c_path(path) else {
            return Some(LinkRead::Unknown);
        };
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        if !admit() {
            return None;
        }
        let len = buf.len();
        let target = buf.as_mut_ptr();
        let read = native(|| unsafe { libc::readlink(path.as_ptr(), target.cast(), len) as i64 });
        let Ok(read) = read else {
            return Some(LinkRead::Unknown);
        };
        let read = read as usize;
        if read >= buf.len() {
            return Some(LinkRead::Unknown);
        }
        buf.truncate(read);
        Some(LinkRead::Target(buf))
    }

    pub fn fstat(fd: RawFd, admit: &mut dyn FnMut() -> bool) -> Option<Native<libc::stat>> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if !admit() {
            return None;
        }
        let target = stat.as_mut_ptr();
        let result = native(|| unsafe { libc::fstat(fd, target) }.into());
        Some(match result {
            Ok(_) => Ok(unsafe { stat.assume_init() }),
            Err(error) => Err(Unproven(error)),
        })
    }

    pub fn pread_once(
        fd: BorrowedFd<'_>,
        buf: &mut [u8],
        offset: u64,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<Native<usize>> {
        let Ok(offset) = libc::off_t::try_from(offset) else {
            return Some(Err(Unproven::invalid(
                "positioned read offset out of range",
            )));
        };
        if !admit() {
            return None;
        }
        let fd = fd.as_raw_fd();
        let read = native(|| unsafe {
            libc::pread(fd, buf.as_mut_ptr().cast(), buf.len(), offset) as i64
        });
        Some(read.map(|count| count as usize).map_err(Unproven))
    }

    pub fn fstatfs(fd: RawFd, admit: &mut dyn FnMut() -> bool) -> Option<Native<libc::statfs>> {
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if !admit() {
            return None;
        }
        let target = stat.as_mut_ptr();
        let result = native(|| unsafe { libc::fstatfs(fd, target) }.into());
        Some(match result {
            Ok(_) => Ok(unsafe { stat.assume_init() }),
            Err(error) => Err(Unproven(error)),
        })
    }

    pub fn stat_path(path: &str, admit: &mut dyn FnMut() -> bool) -> Option<Native<libc::stat>> {
        let path = match c_path(path) {
            Ok(path) => path,
            Err(error) => return Some(Err(error)),
        };
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if !admit() {
            return None;
        }
        let target = stat.as_mut_ptr();
        let result = native(|| unsafe { libc::stat(path.as_ptr(), target) }.into());
        Some(match result {
            Ok(_) => Ok(unsafe { stat.assume_init() }),
            Err(error) => Err(Unproven(error)),
        })
    }

    // oracle-pin: file=src/process/metered_io.rs item=dirent_names hash=daf054a823b216367adcdbdb3874e5289acc0cb10a8b5c55989381fe284b8408
    pub fn dirent_names(buf: &[u8]) -> Vec<Vec<u8>> {
        let mut names = Vec::new();
        let mut at = 0usize;
        while let Some(header) = buf.get(at..at + 19) {
            let reclen = usize::from(u16::from_ne_bytes([header[16], header[17]]));
            let Some(record) = buf.get(at..at + reclen).filter(|_| reclen > 19) else {
                break;
            };
            let name = &record[19..];
            let end = name
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(name.len());
            names.push(name[..end].to_vec());
            at += reclen;
        }
        names
    }

    pub fn pid_absent(pid: u32, admit: &mut dyn FnMut() -> bool) -> Option<Native<bool>> {
        let Ok(raw) = libc::pid_t::try_from(pid) else {
            return Some(Ok(true));
        };
        if raw == 0 {
            return Some(Err(Unproven::invalid("pid 0 names the caller's group")));
        }
        if !admit() {
            return None;
        }
        let probed = native(|| unsafe { libc::kill(raw, 0) }.into());
        Some(match probed {
            Ok(_) => Ok(false),
            Err(error) => match error.raw_os_error() {
                Some(libc::ESRCH) => Ok(true),
                Some(libc::EPERM) => Ok(false),
                _ => Err(Unproven(error)),
            },
        })
    }
}

/// An admit closure scripted by attempt counts, counting its calls.
struct AdmitScript {
    budget: u64,
    calls: u64,
}

impl AdmitScript {
    fn new(budget: u64) -> Self {
        Self { budget, calls: 0 }
    }

    fn admit(&mut self) -> bool {
        self.calls += 1;
        if self.budget == 0 {
            return false;
        }
        self.budget -= 1;
        true
    }
}

fn unproven_key(error: procfs::Unproven) -> (Option<i32>, String, bool, bool) {
    (
        error.io_error().raw_os_error(),
        error.to_string(),
        error.denied(),
        error.entry_absent(),
    )
}

fn oracle_key(error: oracle::Unproven) -> (Option<i32>, String, bool, bool) {
    (
        error.errno(),
        error.message(),
        error.denied(),
        error.entry_absent(),
    )
}

/// A scratch file with fixed content (byte-exact comparisons must not
/// use live `/proc` text: scheduler state and counters move between any
/// two reads).
fn scratch_file(name: &str, content: &[u8]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("scopekit-procfs-{}.{name}", std::process::id()));
    std::fs::write(&path, content).expect("write scratch");
    path
}

#[test]
fn open_read_getdents_match_under_admit_scripts() {
    let content = "row\n".repeat(200).into_bytes();
    let scratch = scratch_file("drain.txt", &content);
    let scratch_str = scratch.to_str().unwrap().to_string();
    // A scratch directory with fixed entries (the live task dir's
    // membership moves under test-harness threads).
    let scratch_dir =
        std::env::temp_dir().join(format!("scopekit-procfs-{}.d", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch_dir);
    std::fs::create_dir(&scratch_dir).expect("scratch dir");
    for name in ["10", "20", "abc"] {
        std::fs::write(scratch_dir.join(name), b"x").expect("scratch entry");
    }
    let scratch_dir_str = scratch_dir.to_str().unwrap().to_string();
    for budget in [0, 1, 2, 3, 5, 100] {
        // File open + full drain over fixed bytes.
        let mut oracle_admit = AdmitScript::new(budget);
        let mut oracle_buf = Vec::new();
        let oracle_out = (|| {
            let mut file =
                match oracle::MeteredFile::open(&scratch_str, &mut || oracle_admit.admit()) {
                    None => return None,
                    Some(Ok(file)) => file,
                    Some(Err(error)) => return Some(Err(oracle_key(error))),
                };
            let mut chunk = [0u8; 512];
            loop {
                match file.read(&mut chunk, &mut || oracle_admit.admit()) {
                    None => return None,
                    Some(Ok(0)) => break,
                    Some(Ok(n)) => oracle_buf.extend_from_slice(&chunk[..n]),
                    Some(Err(error)) => return Some(Err(oracle_key(error))),
                }
            }
            Some(Ok(()))
        })();
        let mut port_admit = AdmitScript::new(budget);
        let mut port_buf = Vec::new();
        let port_out = (|| {
            let mut file = match procfs::MeteredFile::open(&scratch_str, &mut || port_admit.admit())
            {
                None => return None,
                Some(Ok(file)) => file,
                Some(Err(error)) => return Some(Err(unproven_key(error))),
            };
            let mut chunk = [0u8; 512];
            loop {
                match file.read(&mut chunk, &mut || port_admit.admit()) {
                    None => return None,
                    Some(Ok(0)) => break,
                    Some(Ok(n)) => port_buf.extend_from_slice(&chunk[..n]),
                    Some(Err(error)) => return Some(Err(unproven_key(error))),
                }
            }
            Some(Ok(()))
        })();
        assert_eq!(oracle_out.is_none(), port_out.is_none(), "budget {budget}");
        assert_eq!(oracle_admit.calls, port_admit.calls, "admit calls {budget}");
        if oracle_out.is_some() {
            assert_eq!(oracle_buf, port_buf, "bytes {budget}");
        }
        // Directory open + getdents drain.
        let mut oracle_admit = AdmitScript::new(budget);
        let mut oracle_names = Vec::new();
        let oracle_out = (|| {
            let mut dir = match oracle::MeteredFile::directory(&scratch_dir_str, &mut || {
                oracle_admit.admit()
            }) {
                None => return None,
                Some(Ok(dir)) => dir,
                Some(Err(error)) => return Some(Err(oracle_key(error))),
            };
            let mut chunk = vec![0u8; 1024];
            loop {
                match dir.getdents(&mut chunk, &mut || oracle_admit.admit()) {
                    None => return None,
                    Some(Ok(0)) => break,
                    Some(Ok(n)) => oracle_names.extend(oracle::dirent_names(&chunk[..n])),
                    Some(Err(error)) => return Some(Err(oracle_key(error))),
                }
            }
            Some(Ok(()))
        })();
        let mut port_admit = AdmitScript::new(budget);
        let mut port_names = Vec::new();
        let port_out = (|| {
            let mut dir = match procfs::MeteredFile::directory(&scratch_dir_str, &mut || {
                port_admit.admit()
            }) {
                None => return None,
                Some(Ok(dir)) => dir,
                Some(Err(error)) => return Some(Err(unproven_key(error))),
            };
            let mut chunk = vec![0u8; 1024];
            loop {
                match dir.getdents(&mut chunk, &mut || port_admit.admit()) {
                    None => return None,
                    Some(Ok(0)) => break,
                    Some(Ok(n)) => port_names.extend(procfs::dirent_names(&chunk[..n])),
                    Some(Err(error)) => return Some(Err(unproven_key(error))),
                }
            }
            Some(Ok(()))
        })();
        assert_eq!(
            oracle_out.is_none(),
            port_out.is_none(),
            "dir budget {budget}"
        );
        assert_eq!(oracle_admit.calls, port_admit.calls, "dir admits {budget}");
        if oracle_out.is_some() {
            assert_eq!(oracle_names, port_names);
        }
    }
    let _ = std::fs::remove_file(&scratch);
    let _ = std::fs::remove_dir_all(scratch_dir_str);
}

#[test]
fn errno_table_matches_on_real_failures() {
    // (path, expected errno class on both sides)
    let paths = [
        "/proc/definitely-not-here-p11scope/stat",
        "/proc/self/stat/as-dir",
        "relative-missing-path",
        "/proc/1/root/proc/1/root/proc/1/root/x",
    ];
    for path in paths {
        let mut o = AdmitScript::new(100);
        let mut p = AdmitScript::new(100);
        let oracle_out = oracle::MeteredFile::open(path, &mut || o.admit())
            .map(|r| r.map(|_| ()).map_err(oracle_key));
        let port_out = procfs::MeteredFile::open(path, &mut || p.admit())
            .map(|r| r.map(|_| ()).map_err(unproven_key));
        assert_eq!(oracle_out, port_out, "{path}");
        // NUL paths fail before any admission.
        let nul = format!("{path}\0tail");
        let mut o = AdmitScript::new(100);
        let mut p = AdmitScript::new(100);
        let oracle_out = oracle::MeteredFile::open(&nul, &mut || o.admit())
            .map(|r| r.map(|_| ()).map_err(oracle_key));
        let port_out = procfs::MeteredFile::open(&nul, &mut || p.admit())
            .map(|r| r.map(|_| ()).map_err(unproven_key));
        assert_eq!(oracle_out, port_out, "nul {path:?}");
        assert_eq!(o.calls, 0);
        assert_eq!(p.calls, 0);
    }
    // stat/fstat/fstatfs/statx/pread parity on live descriptors.
    let file = std::fs::File::open("/proc/self/stat").unwrap();
    let fd = file.as_raw_fd();
    for budget in [0, 1, 100] {
        let mut o = AdmitScript::new(budget);
        let mut p = AdmitScript::new(budget);
        let oracle_out = oracle::fstat(fd, &mut || o.admit()).map(|r| {
            r.map(|s| (s.st_dev, s.st_ino, s.st_mode))
                .map_err(oracle_key)
        });
        let port_out = procfs::fstat(fd, &mut || p.admit()).map(|r| {
            r.map(|s| (s.st_dev, s.st_ino, s.st_mode))
                .map_err(unproven_key)
        });
        assert_eq!(oracle_out, port_out, "fstat {budget}");
        let mut o = AdmitScript::new(budget);
        let mut p = AdmitScript::new(budget);
        let oracle_out = oracle::stat_path("/proc/self/stat", &mut || o.admit())
            .map(|r| r.map(|s| s.st_ino).map_err(oracle_key));
        let port_out = procfs::stat_path("/proc/self/stat", &mut || p.admit())
            .map(|r| r.map(|s| s.st_ino).map_err(unproven_key));
        assert_eq!(oracle_out, port_out, "stat {budget}");
        let mut o = AdmitScript::new(budget);
        let mut p = AdmitScript::new(budget);
        let oracle_out = oracle::fstatfs(fd, &mut || o.admit()).map(|r| {
            r.map(|s| (s.f_type, s.f_bsize, s.f_namelen))
                .map_err(oracle_key)
        });
        let port_out = procfs::fstatfs(fd, &mut || p.admit()).map(|r| {
            r.map(|s| (s.f_type, s.f_bsize, s.f_namelen))
                .map_err(unproven_key)
        });
        assert_eq!(oracle_out, port_out, "fstatfs {budget}");
        let mut o = AdmitScript::new(budget);
        let mut p = AdmitScript::new(budget);
        let mut ob = [0u8; 16];
        let mut pb = [0u8; 16];
        let oracle_out = oracle::pread_once(file.as_fd(), &mut ob, 0, &mut || o.admit())
            .map(|r| r.map_err(oracle_key));
        let port_out = procfs::pread_once(file.as_fd(), &mut pb, 0, &mut || p.admit())
            .map(|r| r.map_err(unproven_key));
        assert_eq!(oracle_out, port_out, "pread {budget}");
        if let (Some(Ok(n)), Some(Ok(m))) = (&oracle_out, &port_out) {
            assert_eq!(n, m);
            assert_eq!(ob[..*n], pb[..*m]);
        }
    }
    // A bad fd fails identically (EBADF).
    let mut o = AdmitScript::new(100);
    let mut p = AdmitScript::new(100);
    let oracle_out =
        oracle::fstat(-1, &mut || o.admit()).map(|r| r.map(|_| ()).map_err(oracle_key));
    let port_out =
        procfs::fstat(-1, &mut || p.admit()).map(|r| r.map(|_| ()).map_err(unproven_key));
    assert_eq!(oracle_out, port_out);
    // Offset out of range fails before admission.
    let mut o = AdmitScript::new(100);
    let mut p = AdmitScript::new(100);
    let mut ob = [0u8; 1];
    let mut pb = [0u8; 1];
    let oracle_out = oracle::pread_once(file.as_fd(), &mut ob, u64::MAX, &mut || o.admit())
        .map(|r| r.map_err(oracle_key));
    let port_out = procfs::pread_once(file.as_fd(), &mut pb, u64::MAX, &mut || p.admit())
        .map(|r| r.map_err(unproven_key));
    assert_eq!(oracle_out, port_out);
    assert_eq!(o.calls, 0);
    assert_eq!(p.calls, 0);
}

#[test]
fn find_line_and_read_record_match() {
    // Fixed scratch content (live status bytes move between reads).
    let mut content = String::new();
    for row in 0..200 {
        content.push_str(&format!("row-{row:03}\n"));
    }
    content.push_str("Pid:\t4242\n");
    for row in 0..200 {
        content.push_str(&format!("tail-{row:03}\n"));
    }
    let scratch = scratch_file("find.txt", content.as_bytes());
    let scratch_str = scratch.to_str().unwrap().to_string();
    for budget in [0, 1, 2, 3, 4, 5, 10, 100] {
        for max in [0, 4, 64, 4096, 1 << 20] {
            let mut o = AdmitScript::new(budget);
            let mut p = AdmitScript::new(budget);
            let oracle_out = oracle::read_record(&scratch_str, max, &mut || o.admit())
                .map(|r| r.map_err(oracle_key));
            let port_out = procfs::read_record(&scratch_str, max, &mut || p.admit())
                .map(|r| r.map_err(unproven_key));
            match (oracle_out, port_out) {
                (None, None) => {}
                (Some(Ok(a)), Some(Ok(b))) => assert_eq!(a, b),
                (Some(Err(a)), Some(Err(b))) => assert_eq!(a, b),
                (a, b) => panic!("record split budget {budget} max {max}: {a:?} vs {b:?}"),
            }
            assert_eq!(o.calls, p.calls, "record admits {budget}/{max}");
        }
        let mut o = AdmitScript::new(budget);
        let mut p = AdmitScript::new(budget);
        let oracle_out = oracle::find_line(&scratch_str, &mut || o.admit(), |row| {
            row.strip_prefix("Pid:").map(str::to_owned)
        })
        .map(|r| r.map_err(oracle_key));
        let port_out = procfs::find_line(&scratch_str, &mut || p.admit(), |row| {
            row.strip_prefix("Pid:").map(str::to_owned)
        })
        .map(|r| r.map_err(unproven_key));
        assert_eq!(oracle_out, port_out, "find budget {budget}");
        assert_eq!(o.calls, p.calls, "find admits {budget}");
    }
    // Missing file: identical unproven errors.
    let mut o = AdmitScript::new(100);
    let mut p = AdmitScript::new(100);
    let oracle_out =
        oracle::find_line("/proc/nope/status", &mut || o.admit(), |_: &str| None::<()>)
            .map(|r| r.map_err(oracle_key));
    let port_out = procfs::find_line("/proc/nope/status", &mut || p.admit(), |_: &str| None::<()>)
        .map(|r| r.map_err(unproven_key));
    assert_eq!(oracle_out, port_out);
}

#[test]
fn readlink_and_pid_probe_match() {
    for path in [
        "/proc/self",
        "/proc/self/exe",
        "/proc/nope/exe",
        "/proc/self/stat",
    ] {
        for budget in [0, 1, 100] {
            let mut o = AdmitScript::new(budget);
            let mut p = AdmitScript::new(budget);
            let oracle_out = oracle::readlink_once(path, &mut || o.admit());
            let port_out = procfs::readlink_once(path, &mut || p.admit());
            let oracle_out = oracle_out.map(|link| match link {
                oracle::LinkRead::Target(t) => procfs::LinkRead::Target(t),
                oracle::LinkRead::Unknown => procfs::LinkRead::Unknown,
            });
            assert_eq!(oracle_out, port_out, "link {path} budget {budget}");
            assert_eq!(o.calls, p.calls);
        }
    }
    // The pid probe over real pids: self (held), init (held or EPERM-held),
    // a reaped child (ESRCH-absent, deterministically dead), the no-call paths.
    let mut reaped = std::process::Command::new("true")
        .spawn()
        .expect("spawn true");
    let dead = reaped.id();
    assert!(reaped.wait().expect("reap true").success());
    for pid in [std::process::id(), 1, dead, 0, u32::MAX] {
        for budget in [0, 1, 100] {
            let mut o = AdmitScript::new(budget);
            let mut p = AdmitScript::new(budget);
            let oracle_out =
                oracle::pid_absent(pid, &mut || o.admit()).map(|r| r.map_err(oracle_key));
            let port_out =
                procfs::pid_absent(pid, &mut || p.admit()).map(|r| r.map_err(unproven_key));
            assert_eq!(oracle_out, port_out, "pid {pid} budget {budget}");
            assert_eq!(o.calls, p.calls, "pid admits {pid} {budget}");
        }
    }
}

#[test]
fn dirent_names_match_on_live_and_hostile_buffers() {
    // Live getdents bytes through both parsers.
    let mut p = AdmitScript::new(100);
    let mut dir = procfs::MeteredFile::directory("/proc/self/task", &mut || p.admit())
        .unwrap()
        .unwrap();
    let mut chunk = vec![0u8; 4096];
    let mut all = Vec::new();
    loop {
        match dir.getdents(&mut chunk, &mut || p.admit()).unwrap() {
            Ok(0) => break,
            Ok(n) => all.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    assert_eq!(procfs::dirent_names(&all), oracle::dirent_names(&all));
    // Hostile buffers.
    let mut hostile: Vec<Vec<u8>> = vec![vec![], b"short".to_vec(), vec![0u8; 19], vec![0xff; 64]];
    let mut record = vec![0u8; 19];
    record.extend_from_slice(b"10\0");
    record[16] = (record.len() as u16).to_le_bytes()[0];
    record[17] = (record.len() as u16).to_le_bytes()[1];
    hostile.push(record);
    for buf in &hostile {
        assert_eq!(
            procfs::dirent_names(buf),
            oracle::dirent_names(buf),
            "{buf:?}"
        );
    }
}
