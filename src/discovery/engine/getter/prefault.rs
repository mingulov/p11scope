//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/getter.rs

use super::*;
use scopekit_identity::file::keys::StatFileId;

/// The gate inputs the prefault pass polls: the monotonic clock and
/// the budget's deadline verdict. Production polls the real clock
/// and the real budget; seam tests script both, so a deadline that
/// expires mid-pass is exercised deterministically instead of by
/// racing wall time.
pub(crate) struct PrefaultGateSources<'a> {
    pub(crate) now: &'a dyn Fn() -> Option<u64>,
    pub(crate) budget_deadline_hit: &'a dyn Fn(&mut CaptureWorkBudget) -> bool,
}

impl PrefaultGateSources<'_> {
    fn production() -> Self {
        Self {
            now: &crate::attach::monotonic_ns,
            budget_deadline_hit: &|budget: &mut CaptureWorkBudget| {
                budget.check_deadline_now().is_some()
            },
        }
    }
}

/// Whether the frame is spent: an operator cancel (outside a
/// collected finish) or the frame deadline reached, per the inputs.
pub(crate) fn prefault_frame_spent(
    deadline: Option<u64>,
    cancelled: bool,
    collected_finish: bool,
    now: Option<u64>,
) -> bool {
    deadline.is_some_and(|deadline| {
        (!collected_finish && cancelled) || now.is_some_and(|now| now >= deadline)
    })
}

/// Whether custody work for the next range may proceed.
pub(crate) fn prefault_custody_admitted(frame_spent: bool, budget_deadline_hit: bool) -> bool {
    !frame_spent && !budget_deadline_hit
}

/// The byte cap for the next read chunk, or `None` to stop the pass:
/// a spent frame, a hit budget deadline, or a spent capture I/O
/// window stops it; a live window caps the chunk at its remainder
/// (so no chunk overshoots the ceiling); no active window leaves
/// the chunk uncapped (the recorded bytes still debit the total).
pub(crate) fn prefault_chunk_cap(
    frame_spent: bool,
    budget_deadline_hit: bool,
    window_remaining: Option<u64>,
) -> Option<usize> {
    if frame_spent || budget_deadline_hit {
        return None;
    }
    match window_remaining {
        Some(0) => None,
        Some(left) => Some(usize::try_from(left).unwrap_or(usize::MAX)),
        None => Some(usize::MAX),
    }
}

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
    /// the earlier proof drop every range on typical hosts. Every
    /// pinned object matching the range's maps key is a candidate:
    /// two distinct files can share one maps key, so the proof tries
    /// each until one matches. Each range is proven and then read
    /// inside the same `with_filesystem` bracket, so the reads the
    /// proof admits happen while the bracketed filesystem (and its
    /// before/after identity checks) is live.
    ///
    /// The frame deadline, the budget deadline, and the capture I/O
    /// window gate every chunk; each chunk is capped at the window
    /// remainder and charges one work unit per piece where the
    /// budget policy admits it (the DetailedLegacy getter path
    /// debits its work ceiling; an inventory policy without an
    /// active scan cannot debit, and the prefault is not disabled
    /// for that — its bytes still debit capture I/O). It does not
    /// gate on the scan-window work charge: at attach time no scan
    /// is active, so that charge refuses unconditionally there and
    /// would silently disable the prefault exactly where it must run.
    pub(crate) fn prefault_manifest_getter_data(
        &mut self,
        view: ProcessViewId,
        sites: &[(PinnedObjectId, u64, String)],
    ) {
        self.prefault_manifest_getter_data_with(view, sites, &PrefaultGateSources::production());
    }

    pub(crate) fn prefault_manifest_getter_data_with(
        &mut self,
        view: ProcessViewId,
        sites: &[(PinnedObjectId, u64, String)],
        sources: &PrefaultGateSources<'_>,
    ) {
        let frame_deadline = self.frame.deadline();
        let collected_finish = self.graph.finishing();
        let cancel_flag = self.inputs.cancel_flag().cloned();
        let cancelled = move || {
            cancel_flag
                .as_ref()
                .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
        };
        let frame_spent = |now: Option<u64>| {
            prefault_frame_spent(frame_deadline, cancelled(), collected_finish, now)
        };
        if frame_spent((sources.now)()) {
            return;
        }
        let mut objects: Vec<PinnedObjectId> = sites.iter().map(|site| site.0).collect();
        objects.sort();
        objects.dedup();
        if objects.is_empty() {
            return;
        }
        let Some(position) = self
            .view_table
            .views()
            .iter()
            .position(|candidate| candidate.id() == view)
        else {
            return;
        };
        if !self.view_table.views()[position].still_the_same() {
            return;
        }
        let Ok(maps) = Self::read_maps(&self.view_table.views()[position], &mut self.budget) else {
            return;
        };
        let mut ranges = prefault_getter_ranges(&maps, &objects, self.publish.pinned());
        let mut expected: Vec<(PinnedObjectId, StatFileId)> = Vec::new();
        for object in &objects {
            if let Ok(mapped) = self.publish.pinned().object_mapped_identity(*object) {
                expected.push((*object, mapped.identity));
            }
        }
        ranges.retain(|(_, _, candidates)| {
            candidates
                .iter()
                .any(|candidate| expected.iter().any(|(id, _)| id == candidate))
        });
        if ranges.is_empty() {
            return;
        }
        let _ = self.view_table.views()[position].with_filesystem(&mut self.budget, |fs, work| {
            let work = std::cell::RefCell::new(work);
            let mem = fs.open_memory().map_err(|e| e.to_string())?;
            let mut proven_any = false;
            for (start, end, candidates) in &ranges {
                let custody_frame = frame_spent((sources.now)());
                let custody_budget_hit = (sources.budget_deadline_hit)(&mut work.borrow_mut());
                if !prefault_custody_admitted(custody_frame, custody_budget_hit) {
                    break;
                }
                // One work unit per range where the policy admits
                // it (see the charge note above); never a gate here.
                let _ = work.borrow_mut().charge(1);
                let identities: Vec<StatFileId> = candidates
                    .iter()
                    .filter_map(|candidate| {
                        expected
                            .iter()
                            .find(|(id, _)| id == candidate)
                            .map(|(_, identity)| *identity)
                    })
                    .collect();
                let proven =
                    prefault_range_proven_any_with(*start, *end, &identities, &mut |s, e| {
                        fs.mapped_file_metadata(s, e, &mut work.borrow_mut())
                            .map(|metadata| StatFileId::from_metadata(&metadata))
                    });
                if !proven {
                    continue;
                }
                proven_any = true;
                let _ = prefault_read_ranges(
                    &[(*start, *end)],
                    &mut || {
                        let mut work = work.borrow_mut();
                        let _ = work.charge(1);
                        prefault_chunk_cap(
                            frame_spent((sources.now)()),
                            (sources.budget_deadline_hit)(&mut work),
                            work.remaining_window_io().ok(),
                        )
                    },
                    &mut |addr, buf| match std::os::unix::fs::FileExt::read_at(&mem, buf, addr) {
                        Ok(read) => {
                            work.borrow_mut().record_io(read);
                            Ok(read)
                        }
                        Err(error) => Err(error),
                    },
                );
            }
            if !proven_any {
                return Err("no prefault range proven".to_string());
            }
            Ok(())
        });
    }
}

/// The readable, file-backed ranges of `maps` whose object key matches
/// one of `objects` in `pinned`, in maps order, each with every
/// matching pinned object (in `objects` order) as a custody candidate.
/// Executable ranges are included: getter tables can sit in an RX
/// segment, and the prefault bytes are discarded unread.
pub(crate) fn prefault_getter_ranges(
    maps: &[MapEntry],
    objects: &[PinnedObjectId],
    pinned: &PinnedObjects,
) -> Vec<(u64, u64, Vec<PinnedObjectId>)> {
    maps.iter()
        .filter(|entry| entry.permissions[0] == b'r' && entry.inode != 0 && entry.end > entry.start)
        .filter_map(|entry| {
            let candidates: Vec<PinnedObjectId> = objects
                .iter()
                .copied()
                .filter(|object| {
                    pinned.object_matches_key(
                        *object,
                        entry.device.major,
                        entry.device.minor,
                        entry.inode,
                    )
                })
                .collect();
            (!candidates.is_empty()).then_some((entry.start, entry.end, candidates))
        })
        .collect()
}

/// Custody against every candidate identity for a maps-key collision:
/// the span is proven when its live identity equals any candidate's.
/// The span's identity is read once per proof attempt.
pub(crate) fn prefault_range_proven_any_with<F>(
    start: u64,
    end: u64,
    expected: &[StatFileId],
    identity_of: &mut F,
) -> bool
where
    F: FnMut(u64, u64) -> std::io::Result<StatFileId>,
{
    identity_of(start, end).is_ok_and(|candidate| expected.contains(&candidate))
}

/// Reads every range in `CHUNK`-sized pieces through `read`. Before
/// each piece `charge` decides the pass: `None` stops the whole pass
/// (a spent frame, budget deadline, or I/O window), `Some(cap)`
/// admits one piece of at most `cap` bytes (the caller charges one
/// work unit where its policy admits it and caps at the window
/// remainder). A failed or empty read ends only its range. Returns
/// the bytes attempted.
pub(crate) fn prefault_read_ranges(
    ranges: &[(u64, u64)],
    charge: &mut dyn FnMut() -> Option<usize>,
    read: &mut dyn FnMut(u64, &mut [u8]) -> std::io::Result<usize>,
) -> usize {
    const CHUNK: usize = 64 * 1024;
    let mut total = 0usize;
    let mut buf = vec![0u8; CHUNK];
    for &(start, end) in ranges {
        let mut addr = start;
        while addr < end {
            let Some(cap) = charge() else {
                return total;
            };
            let want = usize::try_from((end - addr).min(CHUNK as u64))
                .unwrap_or(CHUNK)
                .min(cap);
            if want == 0 {
                return total;
            }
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
