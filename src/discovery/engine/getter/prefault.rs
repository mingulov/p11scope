//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/getter.rs

use super::*;
use crate::discovery::identity::FileIdentity;

impl Engine {
    /// Faults in the getter site objects' readable file-backed
    /// mappings of `view` before their getter hooks attach. The
    /// getter-return probes read the returned tables with nofault
    /// bounded reads, which fail on pages the target never touched; a
    /// faulting read here makes those pages resident first. Best-effort
    /// only: it never blocks or fails the attach, files no gap of its
    /// own, and its bytes are discarded unread — a page that stays
    /// non-resident still reports through the ordinary bounded-read gap.
    ///
    /// Custody is kernel identity against kernel identity: a range is
    /// read only when the target `map_files` identity of its exact span
    /// (read through the view's bracketed filesystem) equals the pinned
    /// object's own held-fd self-mapping identity. Maps device numbers
    /// never enter the proof: they render the superblock device, and a
    /// userspace `st_dev` word must never be decoded with the kernel
    /// layout — the two disagree off btrfs-shaped devices, which made
    /// the earlier proof drop every range on typical hosts.
    ///
    /// The read loop honours the live frame deadline and the capture
    /// I/O ceiling per chunk and records every byte read. It does not
    /// gate on the scan-window work charge: at attach time no scan is
    /// active, so that charge refuses unconditionally there and would
    /// silently disable the prefault exactly where it must run.
    pub(crate) fn prefault_manifest_getter_data(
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
        let mut ranges = prefault_getter_ranges(&maps, &objects, &self.pinned);
        let mut expected: Vec<(PinnedObjectId, FileIdentity)> = Vec::new();
        for object in &objects {
            if let Ok(mapped) = self.pinned.object_mapped_identity(*object) {
                expected.push((*object, mapped.identity));
            }
        }
        ranges.retain(|(_, _, object)| expected.iter().any(|(id, _)| id == object));
        if ranges.is_empty() {
            return;
        }
        let frame_deadline = self.frame_deadline_ns;
        let cancel_flag = self.cancel_flag.clone();
        let collected_finish = self.collected_finish_actions.is_some();
        let frame_spent = |deadline: Option<u64>, cancelled: bool| {
            deadline.is_some_and(|deadline| {
                (!collected_finish && cancelled)
                    || crate::attach::monotonic_ns().is_some_and(|now| now >= deadline)
            })
        };
        let cancelled = || {
            cancel_flag
                .as_ref()
                .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
        };
        let Ok((mem, plain)) =
            self.views[position].with_filesystem(&mut self.budget, |fs, work| {
                let mut plain: Vec<(u64, u64)> = Vec::new();
                for (start, end, object) in &ranges {
                    if frame_spent(frame_deadline, cancelled())
                        || work.check_deadline_now().is_some()
                    {
                        break;
                    }
                    let Some((_, identity)) = expected.iter().find(|(id, _)| id == object) else {
                        continue;
                    };
                    let identity = *identity;
                    let proven =
                        prefault_range_proven_with(*start, *end, &identity, &mut |s, e| {
                            fs.mapped_file_metadata(s, e, work)
                                .map(|metadata| FileIdentity::of(&metadata))
                        });
                    if proven {
                        plain.push((*start, *end));
                    }
                }
                if plain.is_empty() {
                    return Err("no prefault range proven".into());
                }
                Ok((fs.open_memory().map_err(|e| e.to_string())?, plain))
            })
        else {
            return;
        };
        let budget = std::cell::RefCell::new(&mut self.budget);
        let _ = prefault_read_ranges(
            &plain,
            &mut || {
                if frame_spent(frame_deadline, cancelled()) {
                    return false;
                }
                let mut budget = budget.borrow_mut();
                if budget.check_deadline_now().is_some() {
                    return false;
                }
                // A spent capture I/O window stops the pass; with no
                // window active the recorded bytes still debit the
                // capture total below.
                !matches!(budget.remaining_window_io(), Ok(0))
            },
            &mut |addr, buf| match std::os::unix::fs::FileExt::read_at(&mem, buf, addr) {
                Ok(read) => {
                    budget.borrow_mut().record_io(read);
                    Ok(read)
                }
                Err(error) => Err(error),
            },
        );
    }
}

/// The readable, file-backed ranges of `maps` whose object key matches
/// one of `objects` in `pinned`, in maps order, each with the first
/// matching pinned object a later custody proof checks. Executable
/// ranges are included: getter tables can sit in an RX segment, and
/// the prefault bytes are discarded unread.
pub(crate) fn prefault_getter_ranges(
    maps: &[MapEntry],
    objects: &[PinnedObjectId],
    pinned: &PinnedObjects,
) -> Vec<(u64, u64, PinnedObjectId)> {
    maps.iter()
        .filter(|entry| entry.permissions[0] == b'r' && entry.inode != 0 && entry.end > entry.start)
        .filter_map(|entry| {
            objects
                .iter()
                .find(|object| {
                    pinned.object_matches_key(
                        **object,
                        entry.device.major,
                        entry.device.minor,
                        entry.inode,
                    )
                })
                .map(|object| (entry.start, entry.end, *object))
        })
        .collect()
}

/// Custody for one prefault range: the live kernel identity of the
/// exact span equals the pinned object's kernel identity. A mismatch
/// or an unreadable candidate skips the range — the prefault is
/// best-effort, so skipping is the safe direction.
pub(crate) fn prefault_range_proven_with<F>(
    start: u64,
    end: u64,
    expected: &FileIdentity,
    identity_of: &mut F,
) -> bool
where
    F: FnMut(u64, u64) -> std::io::Result<FileIdentity>,
{
    identity_of(start, end).is_ok_and(|candidate| candidate == *expected)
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
