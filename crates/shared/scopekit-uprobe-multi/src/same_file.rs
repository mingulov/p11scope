//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Whether a hook set through one opened file is also hit through another.
//!
//! Paths, and in containers also device and inode numbers, can differ for one
//! file of the kernel, and agree for two. So this sets a hook on the first byte
//! of a file, which is no code, for this process alone, and looks in which of
//! the other files' mappings here the byte changes. The hook goes through the
//! open file, as every attach does, so the answer is about what an attach would
//! hook now. Nothing outside this process sees the hook: the kernel writes it
//! into a private copy of the page here, which goes with the process if that
//! ends in between.
//!
//! Files may be written or cut short by their owners at any time. So only the
//! kernel's own doing counts as an answer: the breakpoint, in a private copy of
//! the page, while the hook is set, and the old bytes before and after, twice.
//! Whatever else is seen is no answer.

use crate::{
    attach_group, is_unsafe_to_link, is_unsupported_kernel_errno, prog_load_scratch_multi,
};
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::Mutex;

/// For each file the index of the first one that is the same file for the
/// kernel: its own index if none before it is. The first `settled` files are
/// known to be different ones. One hook for each file that is found to be
/// another one, so many paths to one file cost one hook. An error says that the
/// kernel gave no answer, never that files differ.
pub fn first_same_file(files: &[&File], settled: usize) -> io::Result<Vec<usize>> {
    first_same_file_with(files, settled, &mut Hooker::new()?)
}

fn first_same_file_with(
    files: &[&File],
    settled: usize,
    hooker: &mut Hooker,
) -> io::Result<Vec<usize>> {
    // Two questions at once would see each other's hooks.
    static QUESTION: Mutex<()> = Mutex::new(());
    let _alone = QUESTION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let views = files
        .iter()
        .map(|file| View::of(file))
        .collect::<io::Result<Vec<_>>>()?;
    let mut first: Vec<Option<usize>> = (0..files.len())
        .map(|at| (at < settled).then_some(at))
        .collect();
    for at in settled..files.len() {
        if first[at].is_some() {
            continue;
        }
        let shown = shown_by_hook(&views, files[at], hooker)?;
        assign(&mut first, at, &shown, settled)?;
    }
    Ok(first
        .into_iter()
        .map(|first| first.expect("every file was looked at"))
        .collect())
}

/// Notes which files are the one that was hooked, the one `at`. It need not show the
/// hook itself: on a mount without execution none does.
fn assign(
    first: &mut [Option<usize>],
    at: usize,
    shown: &[bool],
    settled: usize,
) -> io::Result<()> {
    let is_same = |other: &usize| shown[*other];
    let mut same = (0..first.len()).filter(is_same);
    let Some(lowest) = same.next() else {
        return Err(no_answer("a hook shows in no file"));
    };
    let mut known: Vec<usize> = std::iter::once(lowest)
        .chain(same)
        .filter_map(|other| first[other])
        .collect();
    known.dedup();
    let group = match known[..] {
        [] => lowest.min(at),
        // A file that shows hooks would have shown the one on a file before it.
        [group] if group < settled || !shown[at] => group,
        _ => return Err(no_answer("two different files show one hook")),
    };
    for other in (0..first.len()).filter(|other| *other == at || shown[*other]) {
        first[other] = Some(group);
    }
    Ok(())
}

fn no_answer(why: &'static str) -> io::Error {
    io::Error::other(why)
}

/// No answer because somebody wrote in between: the next try can have one.
fn no_answer_yet(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, why)
}

/// Whether the same question can have an answer a moment later: something was in
/// short supply, or a file was written while it was looked at. Missing rights and a
/// kernel that cannot do it stay.
pub fn can_answer_a_moment_later(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Interrupted
        || matches!(
            error.raw_os_error(),
            Some(libc::EAGAIN | libc::EBUSY | libc::EMFILE | libc::ENFILE | libc::ENOMEM)
        )
}

/// In which views a hook on `file` shows.
fn shown_by_hook(views: &[View], file: &File, hooker: &mut Hooker) -> io::Result<Vec<bool>> {
    let read = || {
        views
            .iter()
            .map(View::first_bytes)
            .collect::<io::Result<Vec<_>>>()
    };
    let before = read()?;
    if before.contains(&BREAKPOINT) {
        return Err(no_answer("a file begins with a breakpoint"));
    }
    let mut answer: Option<Vec<bool>> = None;
    for _ in 0..2 {
        let hook = hooker.set(file)?;
        let shown = views
            .iter()
            .zip(&before)
            .map(|(view, before)| match view.first_bytes()? {
                now if now == *before => Ok(false),
                BREAKPOINT if view.is_private_copy()? => Ok(true),
                _ => Err(no_answer_yet("a file changed while it was looked at")),
            })
            .collect::<io::Result<Vec<_>>>()?;
        drop(hook);
        if read()? != before || answer.as_ref().is_some_and(|answer| *answer != shown) {
            return Err(no_answer_yet("a file changed while it was looked at"));
        }
        answer = Some(shown);
    }
    Ok(answer.expect("asked twice"))
}

/// What the kernel writes where it sets a hook.
#[cfg(target_arch = "x86_64")]
const BREAKPOINT: [u8; 1] = [0xcc];
#[cfg(target_arch = "aarch64")]
const BREAKPOINT: [u8; 4] = 0xd420_0a00_u32.to_le_bytes();

/// Sets a hook that does nothing, for this process alone.
enum Hooker {
    Multi(OwnedFd),
    /// The way of kernels before 6.6: the number of their uprobe event source.
    Perf(u32),
}

impl Hooker {
    fn new() -> io::Result<Self> {
        // Where the program loads as an ordinary one, the first link says that
        // the kernel has no links for many hooks.
        match prog_load_scratch_multi() {
            Ok(program) => Ok(Self::Multi(program)),
            Err(error) => Self::perf().map_err(|_| error),
        }
    }

    fn perf() -> io::Result<Self> {
        perf_source().map(Self::Perf)
    }

    fn set(&mut self, file: &File) -> io::Result<OwnedFd> {
        let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        if let Self::Multi(program) = self {
            // The kernel keeps the file of a single hook, so that one is safe.
            if is_unsafe_to_link(&path)? {
                return perf_uprobe(perf_source()?, &path);
            }
            let process = std::process::id();
            match attach_group(program.as_raw_fd(), process, &path, &[0], &[0], false) {
                // Kernels without such links know the attach type or do not.
                Err(error)
                    if error.raw_os_error().is_some_and(|errno| {
                        errno == libc::EINVAL || is_unsupported_kernel_errno(errno)
                    }) =>
                {
                    *self = Self::perf().map_err(|_| error)?;
                }
                done => return done,
            }
        }
        match self {
            Self::Perf(source) => perf_uprobe(*source, &path),
            Self::Multi(_) => unreachable!("returned above"),
        }
    }
}

/// The number of the kernel's uprobe event source.
fn perf_source() -> io::Result<u32> {
    let number = std::fs::read_to_string("/sys/bus/event_source/devices/uprobe/type")?;
    number.trim().parse().map_err(io::Error::other)
}

/// `perf_event_attr` as far as a uprobe needs it (`PERF_ATTR_SIZE_VER1`).
#[repr(C)]
#[derive(Default)]
struct PerfAttr {
    source: u32,
    size: u32,
    unused: [u64; 6],
    path: u64,
    offset: u64,
}

const _: () = assert!(size_of::<PerfAttr>() == 72);
const _: () = assert!(std::mem::offset_of!(PerfAttr, path) == 56);

fn perf_uprobe(source: u32, path: &Path) -> io::Result<OwnedFd> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let attr = PerfAttr {
        source,
        size: size_of::<PerfAttr>() as u32,
        path: path.as_ptr() as u64,
        ..PerfAttr::default()
    };
    const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 8;
    // SAFETY: the kernel reads `attr` and the path it names; both live here.
    let event = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            std::ptr::addr_of!(attr),
            0 as libc::pid_t,
            -1 as libc::c_int,
            -1 as libc::c_int,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if event < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor that nobody else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(event as i32) })
}

/// Whether this process may set single hooks. They need `CAP_PERFMON` or, on kernels
/// that got a repair of 2025, `CAP_SYS_ADMIN`. This asks for a hook in a folder: who
/// may not is told so before the kernel looks at the place, and no hook is set.
pub fn may_set_single_hooks() -> bool {
    let answer = perf_source().and_then(|source| perf_uprobe(source, Path::new("/")));
    !answer.is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
}

/// The first page of a file in this process, readable only. To the kernel that
/// is a program that uses the file.
struct View(NonNull<u8>);

const VIEW_BYTES: usize = BREAKPOINT.len();

impl View {
    fn of(file: &File) -> io::Result<Self> {
        if file.metadata()?.len() < VIEW_BYTES as u64 {
            return Err(no_answer("an empty file"));
        }
        // SAFETY: a new mapping at an address that the kernel chooses.
        let start = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                VIEW_BYTES,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if start == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(
            NonNull::new(start.cast()).expect("a mapping is not at zero"),
        ))
    }

    /// The bytes as this process would see them. The kernel reads them, because
    /// a file that was cut short in between would end the process otherwise.
    fn first_bytes(&self) -> io::Result<[u8; VIEW_BYTES]> {
        let mut bytes = [0; VIEW_BYTES];
        let local = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: VIEW_BYTES,
        };
        let remote = libc::iovec {
            iov_base: self.0.as_ptr().cast(),
            iov_len: VIEW_BYTES,
        };
        // SAFETY: writes at most `VIEW_BYTES` into `bytes`; the kernel checks
        // the other address and answers with an error.
        let read = unsafe { libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0) };
        match read {
            -1 => Err(match io::Error::last_os_error() {
                // Nothing of the page is in the file any more.
                error if error.raw_os_error() == Some(libc::EFAULT) => {
                    no_answer_yet("a file was cut short")
                }
                error => error,
            }),
            read if read as usize == VIEW_BYTES => Ok(bytes),
            _ => Err(no_answer_yet("a file was cut short")),
        }
    }

    /// Whether the page is this process's own and no longer the file's. The
    /// mapping cannot be written here, so only the kernel makes such a copy;
    /// writing to the file does not.
    fn is_private_copy(&self) -> io::Result<bool> {
        const PRESENT: u64 = 1 << 63;
        const OF_A_FILE: u64 = 1 << 61;
        let page = scopekit_hostenv::kernel::page_size() as u64;
        let mut entry = [0; 8];
        File::open("/proc/self/pagemap")?
            .read_exact_at(&mut entry, self.0.as_ptr() as u64 / page * 8)?;
        Ok(u64::from_ne_bytes(entry) & (PRESENT | OF_A_FILE) == PRESENT)
    }
}

impl Drop for View {
    fn drop(&mut self) {
        // SAFETY: the mapping of `of`, and nobody keeps a pointer into it.
        unsafe { libc::munmap(self.0.as_ptr().cast(), VIEW_BYTES) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `ask` with both ways of setting a hook. Without the rights the
    /// kernel must refuse; a wrong answer is never accepted.
    fn both_ways(ask: impl Fn(&mut Hooker) -> io::Result<Vec<usize>>) -> Vec<Vec<usize>> {
        // SAFETY: takes no arguments and always succeeds.
        let root = unsafe { libc::geteuid() } == 0;
        [Hooker::new(), Hooker::perf()]
            .into_iter()
            .filter_map(
                |hooker| match hooker.and_then(|mut hooker| ask(&mut hooker)) {
                    Ok(answer) => Some(answer),
                    Err(error) => {
                        let refused =
                            matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES));
                        assert!(refused && !root, "{error}");
                        None
                    }
                },
            )
            .collect()
    }

    #[test]
    fn a_hook_tells_one_file_from_a_copy() {
        let dir = tempfile_dir("tells");
        let (one, copy, link) = (dir.join("one"), dir.join("copy"), dir.join("link"));
        // Any bytes will do: nobody runs or maps the file.
        std::fs::write(&one, [0x90; 8192]).unwrap();
        std::fs::copy(&one, &copy).unwrap();
        std::fs::hard_link(&one, &link).unwrap();
        let bytes = std::fs::read(&one).unwrap();
        let files = [&copy, &one, &link, &copy, &one].map(|path| File::open(path).unwrap());
        let files: Vec<_> = files.iter().collect();
        for answer in both_ways(|hooker| first_same_file_with(&files, 0, hooker)) {
            assert_eq!(answer, [0, 1, 1, 0, 1]);
        }
        // Two that are known to be apart are not asked about again.
        for answer in both_ways(|hooker| first_same_file_with(&files, 2, hooker)) {
            assert_eq!(answer, [0, 1, 1, 0, 1]);
        }
        assert!(
            bytes == std::fs::read(&one).unwrap(),
            "the file is as it was"
        );
        assert!(
            bytes == std::fs::read(&copy).unwrap(),
            "the copy is as it was"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_on_a_mount_without_execution_is_known_by_the_others() {
        let after = |mut first: Vec<Option<usize>>, at: usize, shown: &[bool], settled: usize| {
            assign(&mut first, at, shown, settled).ok().map(|()| first)
        };
        // The one asked about shows nothing, a settled one shows its hook.
        let want = Some(vec![Some(0), Some(0)]);
        assert_eq!(after(vec![Some(0), None], 1, &[true, false], 1), want);
        // It comes first, or after the other one was asked about.
        assert_eq!(after(vec![None, None], 0, &[false, true], 0), want);
        assert_eq!(after(vec![Some(0), None], 1, &[true, false], 0), want);
        // Nothing shows it, or two that are known to be apart.
        assert_eq!(after(vec![Some(0), None], 1, &[false, false], 1), None);
        let apart = vec![Some(0), Some(1), None];
        assert_eq!(after(apart, 2, &[true, true, false], 2), None);
        // Both show hooks, and the first one did not show in the other.
        assert_eq!(after(vec![Some(0), None], 1, &[true, true], 0), None);
    }

    #[test]
    fn a_file_that_is_cut_short_gives_no_answer() {
        let dir = tempfile_dir("cut");
        let path = dir.join("one");
        std::fs::write(&path, "\x7fELF of a kind").unwrap();
        let view = View::of(&File::open(&path).unwrap()).unwrap();
        assert_eq!(view.first_bytes().unwrap()[0], 0x7f);
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(0)
            .unwrap();
        let error = view.first_bytes().unwrap_err();
        assert!(can_answer_a_moment_later(&error), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_a_short_failure_is_worth_another_question() {
        let from = io::Error::from_raw_os_error;
        for errno in [
            libc::ENOMEM,
            libc::EMFILE,
            libc::ENFILE,
            libc::EAGAIN,
            libc::EINTR,
        ] {
            assert!(can_answer_a_moment_later(&from(errno)), "{errno}");
        }
        for errno in [libc::EPERM, libc::EACCES, libc::ENOSYS, libc::EOPNOTSUPP] {
            assert!(!can_answer_a_moment_later(&from(errno)), "{errno}");
        }
        assert!(!can_answer_a_moment_later(&no_answer("an empty file")));
    }

    /// Somebody who writes the breakpoint into a file does not make it the
    /// hooked one: the page is still the file's.
    #[test]
    fn a_written_breakpoint_is_not_a_hook() {
        let dir = tempfile_dir("written");
        let path = dir.join("one");
        std::fs::write(&path, "\x7fELF of a kind").unwrap();
        let view = View::of(&File::open(&path).unwrap()).unwrap();
        view.first_bytes().unwrap();
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .write_all_at(&BREAKPOINT, 0)
            .unwrap();
        assert_eq!(view.first_bytes().unwrap(), BREAKPOINT);
        assert!(!view.is_private_copy().unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn tempfile_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("same-file-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        dir
    }
}
