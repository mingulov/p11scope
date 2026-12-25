//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one raw `bpf(2)` entry of the app, and the one place that knows its
//! command, map-type and flag numbers (`linux/bpf.h`). aya's own calls do
//! not pass here; `scopekit-uprobe-multi` keeps its own.

use std::io;

/// `bpf(2)` commands.
pub(crate) const BPF_MAP_CREATE: u32 = 0;
pub(crate) const BPF_MAP_LOOKUP_ELEM: u32 = 1;
pub(crate) const BPF_MAP_UPDATE_ELEM: u32 = 2;
#[cfg(test)]
pub(crate) const BPF_MAP_DELETE_ELEM: u32 = 3;
pub(crate) const BPF_MAP_GET_NEXT_KEY: u32 = 4;
pub(crate) const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
#[cfg(test)]
pub(crate) const BPF_MAP_LOOKUP_AND_DELETE_ELEM: u32 = 21;
pub(crate) const BPF_MAP_FREEZE: u32 = 22;
pub(crate) const BPF_MAP_LOOKUP_BATCH: u32 = 24;
pub(crate) const BPF_LINK_CREATE: u32 = 28;
pub(crate) const BPF_ITER_CREATE: u32 = 33;

/// Map types.
pub(crate) const BPF_MAP_TYPE_HASH: u32 = 1;
pub(crate) const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub(crate) const BPF_MAP_TYPE_ARRAY_OF_MAPS: u32 = 12;

/// The `iter/task_vma` link attach type.
pub(crate) const BPF_TRACE_ITER: u32 = 28;

/// Element-update flags.
#[cfg(test)]
pub(crate) const BPF_ANY: u64 = 0;
pub(crate) const BPF_NOEXIST: u64 = 1;

/// Map-creation flags.
#[cfg(test)]
pub(crate) const BPF_F_WRONLY: u32 = 1 << 4;
pub(crate) const BPF_F_RDONLY_PROG: u32 = 1 << 7;
pub(crate) const BPF_F_MMAPABLE: u32 = 1 << 10;

/// One `bpf(2)` call, with `errno` left for the caller.
///
/// # Safety
///
/// `attr` is valid for `size` bytes and is a `union bpf_attr` prefix for
/// `command`, with every pointer in it valid for what that command reads or
/// writes. Where the kernel writes `attr` back, `attr` comes from a `*mut`.
#[inline]
#[allow(clippy::disallowed_methods, reason = "bpf(2) calls, not pidfd ones")]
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

#[cfg(test)]
mod tests {
    use super::*;
    use aya_obj::generated::{
        BPF_ANY as GEN_ANY, BPF_F_MMAPABLE as GEN_MMAPABLE, BPF_F_RDONLY_PROG as GEN_RDONLY_PROG,
        BPF_F_WRONLY as GEN_WRONLY, BPF_NOEXIST as GEN_NOEXIST, bpf_attach_type, bpf_cmd,
        bpf_map_type,
    };

    #[test]
    fn bpf_constants_match_aya_bindings() {
        for (ours, theirs) in [
            (BPF_MAP_CREATE, bpf_cmd::BPF_MAP_CREATE),
            (BPF_MAP_LOOKUP_ELEM, bpf_cmd::BPF_MAP_LOOKUP_ELEM),
            (BPF_MAP_UPDATE_ELEM, bpf_cmd::BPF_MAP_UPDATE_ELEM),
            (BPF_MAP_DELETE_ELEM, bpf_cmd::BPF_MAP_DELETE_ELEM),
            (BPF_MAP_GET_NEXT_KEY, bpf_cmd::BPF_MAP_GET_NEXT_KEY),
            (BPF_OBJ_GET_INFO_BY_FD, bpf_cmd::BPF_OBJ_GET_INFO_BY_FD),
            (
                BPF_MAP_LOOKUP_AND_DELETE_ELEM,
                bpf_cmd::BPF_MAP_LOOKUP_AND_DELETE_ELEM,
            ),
            (BPF_MAP_FREEZE, bpf_cmd::BPF_MAP_FREEZE),
            (BPF_MAP_LOOKUP_BATCH, bpf_cmd::BPF_MAP_LOOKUP_BATCH),
            (BPF_LINK_CREATE, bpf_cmd::BPF_LINK_CREATE),
            (BPF_ITER_CREATE, bpf_cmd::BPF_ITER_CREATE),
        ] {
            assert_eq!(ours, theirs as u32);
        }
        assert_eq!(BPF_MAP_TYPE_HASH, bpf_map_type::BPF_MAP_TYPE_HASH as u32);
        assert_eq!(BPF_MAP_TYPE_ARRAY, bpf_map_type::BPF_MAP_TYPE_ARRAY as u32);
        assert_eq!(
            BPF_MAP_TYPE_ARRAY_OF_MAPS,
            bpf_map_type::BPF_MAP_TYPE_ARRAY_OF_MAPS as u32
        );
        assert_eq!(BPF_TRACE_ITER, bpf_attach_type::BPF_TRACE_ITER as u32);
        assert_eq!(BPF_ANY, u64::from(GEN_ANY));
        assert_eq!(BPF_NOEXIST, u64::from(GEN_NOEXIST));
        assert_eq!(BPF_F_WRONLY, GEN_WRONLY);
        assert_eq!(BPF_F_RDONLY_PROG, GEN_RDONLY_PROG);
        assert_eq!(BPF_F_MMAPABLE, GEN_MMAPABLE);
    }
}
