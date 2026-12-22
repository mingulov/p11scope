//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! How long facts read from a file are used, for every cache of them.
//!
//! A write through a shared mapping that is already writable changes a file's
//! bytes and not its ctime, so no pin can see it. Facts are therefore read
//! again after a bounded time on the monotonic clock.

/// The longest that facts read from a file are used: 60 s, the NFS
/// attribute-cache worst case, which the open-first flow accepts there.
pub(crate) const FILE_FACTS_TTL_NS: u64 = 60_000_000_000;

/// Files that one scan read would all be read again by one later scan: each
/// lives shorter than the longest by up to this much, as its key says.
pub(crate) const FILE_FACTS_SPREAD_NS: u64 = FILE_FACTS_TTL_NS / 4;

/// How long the facts of the file `(device, inode)` are used.
pub(crate) fn file_facts_lifetime_ns(device: u64, inode: u64) -> u64 {
    let mixed = (inode ^ device.rotate_left(32)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    FILE_FACTS_TTL_NS - (mixed >> 16) % FILE_FACTS_SPREAD_NS
}

/// Whether facts read at `read_ns` may still be used at `now_ns`. Zero stands
/// for an unreadable clock, and no facts survive that.
pub(crate) fn file_facts_fresh(read_ns: u64, now_ns: u64, device: u64, inode: u64) -> bool {
    read_ns != 0
        && now_ns != 0
        && now_ns.saturating_sub(read_ns) <= file_facts_lifetime_ns(device, inode)
}
