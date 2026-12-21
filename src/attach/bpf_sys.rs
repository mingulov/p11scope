//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one raw `bpf(2)` entry of the app. aya's own calls do not pass here.

use std::io;

/// One `bpf(2)` call, with `errno` left for the caller.
///
/// # Safety
///
/// `attr` is valid for `size` bytes and is a `union bpf_attr` prefix for
/// `command`, with every pointer in it valid for what that command reads or
/// writes. Where the kernel writes `attr` back, `attr` comes from a `*mut`.
#[inline]
pub(crate) unsafe fn bpf_raw<T>(command: u32, attr: *const T, size: usize) -> libc::c_long {
    // SAFETY: the caller's contract.
    unsafe { libc::syscall(libc::SYS_bpf, libc::c_long::from(command), attr, size) }
}

/// [`bpf_raw`] with a negative return read as `errno`.
///
/// # Safety
///
/// As for [`bpf_raw`].
#[inline]
pub(crate) unsafe fn bpf<T>(command: u32, attr: *const T, size: usize) -> io::Result<libc::c_long> {
    // SAFETY: the caller's contract.
    let returned = unsafe { bpf_raw(command, attr, size) };
    if returned < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(returned)
    }
}
