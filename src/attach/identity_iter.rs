//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Stage 3 Wave D kernel-side identity (D2a+b): the aya loader, record
//! parser, run reader, and raw iterator syscalls for the `vma_identity` BPF
//! object (`crates/ebpf/native/vma_identity.c`).
//!
//! Wired into `attach.rs` (W3-2). Every ABI constant mirrors
//! `vma_identity.h`; the inline tests pin the shared layout against that
//! header.

#[cfg(test)]
use crate::attach::bpf_sys::{BPF_ANY, BPF_MAP_DELETE_ELEM, BPF_MAP_UPDATE_ELEM};
use crate::attach::bpf_sys::{BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

mod iter_sys;
mod loader;
mod probe;
mod reader;
mod records;

pub use self::iter_sys::*;
pub use self::loader::*;
pub use self::probe::*;
pub use self::reader::*;
pub use self::records::*;

/// Follow `slot` through the collapsed alias graph to its installed
/// root. Only `Ok` slots are installed: `Full`, `BadShape`, and
/// `Conflict` destinations fail, as do missing slots, self-reference,
/// and cycles.
fn resolve_anchor_root(anchors: &BTreeMap<u32, AnchorOutcome>, slot: u32) -> Result<u32, Invalid> {
    let mut seen = BTreeSet::new();
    let mut at = slot;
    loop {
        if !seen.insert(at) {
            return Err(Invalid::Alias);
        }
        match anchors.get(&at) {
            Some(AnchorOutcome::Dup(next)) => {
                if *next == at {
                    return Err(Invalid::Alias);
                }
                at = *next;
            }
            Some(AnchorOutcome::Ok) => return Ok(at),
            _ => return Err(Invalid::Alias),
        }
    }
}

/// Encode the `iter_info` selector for a task_vma link: `None` is the
/// explicit whole-system walk (zero info, len 0); `Some(pidfd)` is the
/// per-pid walk (info carrying the pidfd, len 16). A pidfd numbered 0 is
/// rejected with `EINVAL`: the kernel narrows the task iterator only on
/// `pid_fd != 0`, so encoding fd 0 would silently select a whole-system
/// walk. Callers that close stdin must `F_DUPFD_CLOEXEC` the pidfd to ≥1
/// (retained through link creation) before calling.
fn encode_task_vma_selector(pid_fd: Option<BorrowedFd<'_>>) -> io::Result<(IterLinkInfo, u32)> {
    match pid_fd {
        None => Ok((
            IterLinkInfo {
                tid: 0,
                pid: 0,
                pid_fd: 0,
                reserved: 0,
            },
            0,
        )),
        Some(fd) => {
            let raw = fd.as_raw_fd();
            if raw == 0 {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            Ok((
                IterLinkInfo {
                    tid: 0,
                    pid: 0,
                    pid_fd: raw as u32,
                    reserved: 0,
                },
                size_of::<IterLinkInfo>() as u32,
            ))
        }
    }
}

impl AnchorMaps {
    /// Wrap the two anchor-map fds (cloned from the loaded object). The
    /// handles are validated: each must be a `WRONLY` fd for a map with
    /// exactly the expected type, key/value sizes, and capacity (checked
    /// via `BPF_OBJ_GET_INFO_BY_FD` plus the fd access mode) — otherwise
    /// a size-mismatched map would turn updates into kernel over-reads of
    /// caller memory. No validation reads of map CONTENTS are possible:
    /// the fds refuse them with `EPERM`.
    pub fn new(hash: OwnedFd, slots: OwnedFd) -> io::Result<Self> {
        validated_map_fd(hash.as_fd(), BPF_MAP_TYPE_HASH, 8, 16, ANCHOR_SLOTS)?;
        validated_map_fd(slots.as_fd(), BPF_MAP_TYPE_ARRAY, 4, 8, ANCHOR_SLOTS)?;
        Ok(Self { hash, slots })
    }

    #[cfg(test)]
    fn update(fd: BorrowedFd<'_>, key: &[u8], value: &[u8]) -> io::Result<()> {
        let attr = MapElemAttr {
            map_fd: fd.as_raw_fd() as u32,
            reserved: 0,
            key: key.as_ptr().addr() as u64,
            value: value.as_ptr().addr() as u64,
            flags: BPF_ANY,
        };
        let mut attr = attr;
        bpf(
            BPF_MAP_UPDATE_ELEM,
            std::ptr::addr_of_mut!(attr).cast(),
            size_of::<MapElemAttr>(),
        )?;
        Ok(())
    }

    #[cfg(test)]
    fn delete(fd: BorrowedFd<'_>, key: &[u8]) -> io::Result<()> {
        let attr = MapElemAttr {
            map_fd: fd.as_raw_fd() as u32,
            reserved: 0,
            key: key.as_ptr().addr() as u64,
            value: 0,
            flags: 0,
        };
        let mut attr = attr;
        bpf(
            BPF_MAP_DELETE_ELEM,
            std::ptr::addr_of_mut!(attr).cast(),
            size_of::<MapElemAttr>(),
        )?;
        Ok(())
    }

    /// Delete `addr` from `anchors`. Absent keys fail with `ENOENT`, which
    /// the caller treats as already clear. Deletion can only clear an
    /// assertion, never manufacture one the target program would trust.
    ///
    /// Test-only interim teardown primitive: the address must come from
    /// the caller's own bookkeeping (never from a kernel read — these fds
    /// refuse reads). W3-2 replaces address-keyed teardown with a
    /// kernel-side slot/generation command that removes the entry without
    /// userspace ever handling an inode address.
    #[cfg(test)]
    pub fn remove(&self, addr: u64) -> io::Result<()> {
        Self::delete(self.hash.as_fd(), &addr.to_ne_bytes())
    }

    /// Record `addr` as slot `slot`'s last-installed address. Mirrors the
    /// program's own bookkeeping for slots userspace tears down directly.
    /// Test-only interim alongside [`AnchorMaps::remove`]: same W3-2
    /// replacement. (Unrestricted bookkeeping must stay out of the
    /// non-test API: clearing a slot cell without clearing its hash
    /// assertion would blind the program's conflict guard to a reinstall.)
    #[cfg(test)]
    pub fn set_slot(&self, slot: u32, addr: u64) -> io::Result<()> {
        Self::update(self.slots.as_fd(), &slot.to_ne_bytes(), &addr.to_ne_bytes())
    }
}

#[cfg(test)]
mod tests;
