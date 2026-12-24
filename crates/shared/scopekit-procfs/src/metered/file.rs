//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-procfs/src/metered.rs
//! The held file and the bounded record readers over it.
use super::{Native, NativeOp, Unproven, c_path, native};
use std::os::fd::RawFd;

/// One open file whose close was bought with its open.
pub struct MeteredFile {
    fd: RawFd,
}

impl MeteredFile {
    /// Open `path` read-only and close-on-exec with one `open(2)`: two
    /// units, the open and the close its drop will issue. An interrupted
    /// open is an error, never retried.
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
        // SAFETY: `path` is NUL-terminated; the result is a new descriptor or -1.
        let opened = native(NativeOp::Open, || {
            unsafe { libc::open(path.as_ptr(), flags) }.into()
        });
        Some(opened.map(|fd| Self { fd: fd as RawFd }).map_err(Unproven))
    }

    /// Open the directory `path` read-only and close-on-exec with one
    /// `open(2)`: two units, the open and the close its drop issues.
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
        // SAFETY: `path` is NUL-terminated; the result is a new descriptor or -1.
        let opened = native(NativeOp::Open, || {
            unsafe { libc::open(path.as_ptr(), flags) }.into()
        });
        Some(opened.map(|fd| Self { fd: fd as RawFd }).map_err(Unproven))
    }

    /// One `getdents64(2)` of this directory into `buf`: one unit, no
    /// retry. `Ok(0)` is the end of the directory; parse the records
    /// with [`dirent_names`].
    pub fn getdents(
        &mut self,
        buf: &mut [u8],
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<Native<usize>> {
        if !admit() {
            return None;
        }
        let fd = self.fd;
        // SAFETY: `fd` is an open directory and `buf` is writable for its
        // length; the kernel writes whole records only.
        let read = native(NativeOp::Getdents, || unsafe {
            libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) as i64
        });
        Some(read.map(|count| count as usize).map_err(Unproven))
    }

    /// One `read(2)` into `buf`: one unit, no retry.
    pub fn read(
        &mut self,
        buf: &mut [u8],
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<Native<usize>> {
        if !admit() {
            return None;
        }
        let fd = self.fd;
        // SAFETY: `fd` is open and `buf` is writable for its length.
        let read = native(NativeOp::Read, || unsafe {
            libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) as i64
        });
        Some(read.map(|count| count as usize).map_err(Unproven))
    }
}

impl Drop for MeteredFile {
    fn drop(&mut self) {
        // The close's unit was bought by the open. A failed close is not
        // retried: Linux releases the descriptor either way.
        let fd = self.fd;
        // SAFETY: `fd` is this file's own open descriptor, closed once here.
        let _ = native(NativeOp::Close, || unsafe { libc::close(fd) }.into());
    }
}

/// The longest procfs row the row reader accepts.
pub const MAX_ROW_BYTES: usize = 64 * 1024;

const CHUNK_BYTES: usize = 4096;

/// The first row of a procfs file that `find` accepts, read in 4 KiB
/// chunks through [`MeteredFile`]: the open (with its close), each
/// chunk read and each 64 rows examined are admitted first; `None` is a
/// refusal. The search stops at the first match, so an early row never
/// costs the whole table. A row longer than [`MAX_ROW_BYTES`], or one
/// that is not UTF-8, fails closed before it reaches `find`.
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
        // The carried partial row holds no newline: search the new bytes.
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
            if rows.is_multiple_of(u64::from(scopekit_credit::STRIDE)) && !admit() {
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

/// A whole procfs record of at most `max` bytes, read in 4 KiB chunks
/// to end of file through [`MeteredFile`] (the open with its close and
/// each chunk read admitted first): for records whose fields can hold a
/// newline, such as `/proc/<pid>/stat` with a newline in the task name.
/// A record over `max` fails closed.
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
