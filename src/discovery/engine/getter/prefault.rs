//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/getter.rs

use super::*;

impl Engine {
    /// Faults in the getter site objects' readable, non-executable,
    /// file-backed mappings of `view` before their getter hooks attach.
    /// The getter-return probes read the returned tables with nofault
    /// bounded reads, which fail on pages the target never touched; a
    /// faulting read here makes those pages resident first. Best-effort
    /// only: it never blocks or fails the attach, files no gap of its
    /// own, and its bytes are discarded unread — a page that stays
    /// non-resident still reports through the ordinary bounded-read gap.
    pub(super) fn prefault_manifest_getter_data(
        &mut self,
        view: ProcessViewId,
        sites: &[(PinnedObjectId, u64, String)],
    ) {
        if self.frame_work_exhausted() {
            return;
        }
        let mut objects: Vec<PinnedObjectId> = sites.iter().map(|site| site.0).collect();
        objects.sort();
        objects.dedup();
        if objects.is_empty() {
            return;
        }
        let Some(position) = self
            .views
            .iter()
            .position(|candidate| candidate.id() == view)
        else {
            return;
        };
        if !self.views[position].still_the_same() {
            return;
        }
        let Ok(maps) = Self::read_maps(&self.views[position], &mut self.budget) else {
            return;
        };
        let pid = self.views[position].pid();
        let mut ranges = prefault_getter_ranges(&maps, &objects, &self.pinned);
        ranges.retain(|(start, end, device, inode)| {
            self.budget.charge(1) && prefault_range_proven(pid, *start, *end, *device, *inode)
        });
        if ranges.is_empty() {
            return;
        }
        let plain: Vec<(u64, u64)> = ranges
            .iter()
            .map(|(start, end, _, _)| (*start, *end))
            .collect();
        let Ok(Ok(mem)) = self.views[position]
            .with_filesystem(&mut self.budget, |filesystem, _| {
                Ok(filesystem.open_memory())
            })
        else {
            return;
        };
        let _ = prefault_read_ranges(
            &plain,
            &mut || self.budget.charge(1) && self.budget.check_deadline_now().is_none(),
            &mut |addr, buf| std::os::unix::fs::FileExt::read_at(&mem, buf, addr),
        );
    }
}

/// The readable, non-executable, file-backed ranges of `maps` whose
/// object key matches one of `objects` in `pinned`, in maps order, each
/// with the maps-rendered device and inode a later custody proof checks.
pub(crate) fn prefault_getter_ranges(
    maps: &[MapEntry],
    objects: &[PinnedObjectId],
    pinned: &PinnedObjects,
) -> Vec<(u64, u64, Device, u64)> {
    maps.iter()
        .filter(|entry| {
            entry.permissions[0] == b'r'
                && entry.permissions[2] != b'x'
                && entry.inode != 0
                && entry.end > entry.start
        })
        .filter(|entry| {
            objects.iter().any(|object| {
                pinned.object_matches_key(
                    *object,
                    entry.device.major,
                    entry.device.minor,
                    entry.inode,
                )
            })
        })
        .map(|entry| (entry.start, entry.end, entry.device, entry.inode))
        .collect()
}

/// Custody for one prefault range: the live `map_files` entry for the
/// exact address span still names the mapped file the maps snapshot
/// showed. A mismatch or an unreadable entry skips the range — the
/// prefault is best-effort, so skipping is the safe direction.
fn prefault_range_proven(pid: u32, start: u64, end: u64, device: Device, inode: u64) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let path = format!("/proc/{pid}/map_files/{start:x}-{end:x}");
    let Ok(metadata) = std::fs::metadata(&path) else {
        return false;
    };
    metadata.ino() == inode && Device::from_kdev(metadata.dev()) == device
}

/// Reads every range in `CHUNK`-sized pieces through `read`, charging
/// one work unit per piece through `charge` before the read. Stops the
/// whole pass when the charge is spent; a failed or empty read ends
/// only its range. Returns the bytes attempted.
pub(crate) fn prefault_read_ranges(
    ranges: &[(u64, u64)],
    charge: &mut dyn FnMut() -> bool,
    read: &mut dyn FnMut(u64, &mut [u8]) -> std::io::Result<usize>,
) -> usize {
    const CHUNK: usize = 64 * 1024;
    let mut total = 0usize;
    let mut buf = vec![0u8; CHUNK];
    for &(start, end) in ranges {
        let mut addr = start;
        while addr < end {
            if !charge() {
                return total;
            }
            let want = usize::try_from((end - addr).min(CHUNK as u64)).unwrap_or(CHUNK);
            match read(addr, &mut buf[..want]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total += n;
                    addr += n as u64;
                }
            }
        }
    }
    total
}
