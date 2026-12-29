//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which files a link may be set on, so that closing it cannot crash the kernel.
//!
//! A link must take its hooks off the file that it put them on. Linux 6.12 and
//! later remember that file. The kernels before (6.6 to 6.11, and RHEL 9 with
//! its backport) keep only the path and look the file up again when the link is
//! closed. On an overlay that finds another file once a container has changed
//! its copy: the hooks stay in the file from before while their memory is freed.
//! Any program that ends then can crash the machine.
//!
//! The kernel closes the links of a process that was killed in the same way, so
//! nothing can be done at the end. Such a link must never exist.

use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

static LINKS_KEEP_THEIR_FILE: AtomicBool = AtomicBool::new(false);

/// Tells whether links of this kernel remember their file. Until then, and when
/// it could not be found out, they are taken not to.
pub fn links_keep_their_file(they_do: bool) {
    LINKS_KEEP_THEIR_FILE.store(they_do, Ordering::Relaxed);
}

/// What was told with [`links_keep_their_file`].
pub fn do_links_keep_their_file() -> bool {
    LINKS_KEEP_THEIR_FILE.load(Ordering::Relaxed)
}

/// Whether the path leads to a file on which this kernel could not close a link
/// safely.
pub fn is_unsafe_to_link(path: &Path) -> io::Result<bool> {
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in link path"))?;
    is_unsafe(&path, do_links_keep_their_file())
}

/// The gate before every link.
pub(crate) fn refuse_unsafe(path: &CStr) -> io::Result<()> {
    if is_unsafe(path, do_links_keep_their_file())? {
        return Err(io::Error::other(UnsafeToClose));
    }
    Ok(())
}

fn is_unsafe(path: &CStr, links_keep_their_file: bool) -> io::Result<bool> {
    if links_keep_their_file {
        return Ok(false);
    }
    is_on_overlay(path)
}

fn is_on_overlay(path: &CStr) -> io::Result<bool> {
    // SAFETY: plain numbers, filled by the call below.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a string that ends with NUL and a place for the answer.
    if unsafe { libc::statfs(path.as_ptr(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(test)]
    if tests::IS_ALL_ON_OVERLAY.get() {
        return Ok(true);
    }
    // The type of both differs between glibc and musl.
    Ok(stat.f_type as u64 == libc::OVERLAYFS_SUPER_MAGIC as u64)
}

/// Why a link was not made.
#[derive(Debug)]
pub struct UnsafeToClose;

impl std::fmt::Display for UnsafeToClose {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "the file is on an overlay, its file below cannot be found from here, and this \
             kernel can crash when a uprobe-multi hook on an overlay is removed; \
             --attach-backend singles can hook it",
        )
    }
}

impl std::error::Error for UnsafeToClose {}

/// Whether `error` is an [`UnsafeToClose`]: true for every function
/// of the file, so there is no use in trying each alone.
pub fn is_refusal(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<UnsafeToClose>())
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Mounting an overlay takes rights that a test does not have.
        pub(super) static IS_ALL_ON_OVERLAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Every function here that makes a link asks first: with a program that is none,
    /// the kernel would say so.
    #[test]
    fn no_link_is_made_on_an_overlay() {
        let one = std::fs::File::open("/proc/self/exe").unwrap();
        let path = std::path::PathBuf::from(format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&one)
        ));
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let refusals = || {
            let group = crate::attach_group(-1, 1, &path, &[0], &[0], false).unwrap_err();
            let entry = crate::link_create_uprobe_multi(-1, &c_path, &[0], &[0], 1).unwrap_err();
            let end = crate::link_create_uretprobe_multi(-1, &c_path, &[0], &[0], 1).unwrap_err();
            [group, entry, end].map(|error| is_refusal(&error))
        };
        assert_eq!(refusals(), [false; 3]);
        IS_ALL_ON_OVERLAY.set(true);
        assert_eq!(refusals(), [true; 3]);
        IS_ALL_ON_OVERLAY.set(false);
    }

    #[test]
    fn only_a_kernel_that_forgets_the_file_makes_a_path_unsafe() {
        assert!(!is_unsafe(c"/proc/self/exe", true).unwrap());
        // Not even looked at.
        assert!(!is_unsafe(c"/no/such/file", true).unwrap());
        assert!(!is_unsafe(c"/proc/self/status", false).unwrap());
        let error = is_unsafe(c"/no/such/file", false).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOENT));
    }

    #[test]
    fn a_refused_file_is_not_tried_function_by_function() {
        let mut tries = 0;
        let sites = [(1, 1), (2, 2), (3, 3)];
        let (links, refused) = crate::bisect_attach::<()>(
            &mut |_| {
                tries += 1;
                Err(io::Error::other(UnsafeToClose))
            },
            &sites,
        )
        .unwrap();
        assert_eq!((links.len(), refused.len(), tries), (0, 3, 1));
        assert!(refused[2].error.to_string().contains("on an overlay"));
    }
}
