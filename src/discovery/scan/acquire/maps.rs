//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan/acquire.rs
//!
//! Bounded maps reads, budgets and the memory seam.

use super::*;
use scopekit_procfs::maps_read::MapsReadBudget;

/// One acquired data snapshot: the mapping bytes read this pass, the
/// address they were read from, whether the read stopped short of the
/// mapping end (a truncation the sweeps must not call finished), and
/// the mapping-relative byte offset the read started at (a resumed pass
/// continues from its byte frontier minus the candidate overlap instead
/// of re-acquiring swept bytes).
pub(in crate::discovery::scan) struct DataSnapshot {
    pub(in crate::discovery::scan) index: usize,
    pub(in crate::discovery::scan) base: u64,
    pub(in crate::discovery::scan) bytes: Vec<u8>,
    pub(in crate::discovery::scan) truncated: bool,
    pub(in crate::discovery::scan) read_start: usize,
}

/// Whether an unfinished snapshot defers the rest of the module to
/// the next pass: resumed passes break (the held frontier retries
/// with fresh budget and admission), while single-shot passes keep
/// the historical traversal and sweep on.
pub(in crate::discovery::scan) fn snapshot_defers_to_next_pass(
    finished: bool,
    budget: &CaptureWorkBudget,
) -> bool {
    !finished && budget.resume_armed()
}

impl MapsReadBudget for CaptureWorkBudget {
    fn has_deadline(&self) -> bool {
        CaptureWorkBudget::has_deadline(self)
    }
    fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str> {
        CaptureWorkBudget::check_deadline(self, now)
    }
    fn allowed_capture_io(&mut self, wanted: usize) -> usize {
        CaptureWorkBudget::allowed_capture_io(self, wanted)
    }
    fn record_io(&mut self, bytes: usize) {
        CaptureWorkBudget::record_io(self, bytes);
    }
    fn take_scan_stop_reason(&mut self) -> Option<&'static str> {
        CaptureWorkBudget::take_scan_stop_reason(self)
    }
}

/// A shard's private stand-in for the capture budget during a sharded
/// maps sweep (C7 A4), taken from the capture budget before any shard
/// reads. It decides exactly as the capture budget would, except that its
/// I/O allowance is what the capture budget had left *at the start of the
/// sweep* minus this shard's own reads, never less than what the capture
/// budget will have left at the same pid when the reads are replayed in pid
/// order. So a shard reads at least every byte the serial sweep would, and
/// stops reading once even that upper bound is spent or the deadline or a
/// sticky stop says so. It never decides anything that is published: the
/// capture budget does, at replay.
#[derive(Debug, Clone)]
pub(crate) struct MapsShadowBudget {
    pub(crate) inventory: bool,
    pub(crate) no_active_scan: bool,
    pub(crate) io_left: u64,
    pub(crate) deadline: Option<u64>,
    pub(crate) has_deadline: bool,
    pub(crate) stop: Option<&'static str>,
    pub(crate) stop_reported: bool,
    /// Stall-detection sink cloned from the capture budget: shard reads
    /// publish per returned read, so a slow-but-progressing sharded sweep
    /// keeps the outer wait alive past the deadline. `None` when no
    /// inventory collector installed one (engine/inspect/probe budgets).
    pub(crate) progress: Option<scopekit_cgroup::walk::CollectionProgress>,
}

impl MapsReadBudget for MapsShadowBudget {
    fn has_deadline(&self) -> bool {
        self.has_deadline
    }
    fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str> {
        if let Some(reason) = self.stop {
            return Some(reason);
        }
        let deadline = self.deadline?;
        let reason = match now {
            Some(now) if now < deadline => return None,
            Some(_) => SCAN_DEADLINE_REASON,
            None => SCAN_CLOCK_REASON,
        };
        self.stop = Some(reason);
        Some(reason)
    }
    fn allowed_capture_io(&mut self, wanted: usize) -> usize {
        if self.no_active_scan {
            return 0;
        }
        let allowed = usize::try_from(self.io_left).map_or(wanted, |left| wanted.min(left));
        if allowed == 0 && wanted != 0 && self.inventory && self.stop.is_none() {
            self.stop = Some(IO_CEILING_REASON);
        }
        allowed
    }
    fn record_io(&mut self, bytes: usize) {
        // A returned shard read is a completed bounded step: publish it
        // live (a wedged read never returns, so it never bumps). The
        // replay re-records the same reads against the parent budget, so
        // this only moves the heartbeat earlier, never double-counts
        // decisions. No-op without an installed sink.
        if let Some(progress) = &self.progress {
            progress.bump();
        }
        self.io_left = self.io_left.saturating_sub(bytes as u64);
    }
    fn take_scan_stop_reason(&mut self) -> Option<&'static str> {
        let reason = self.stop?;
        if self.stop_reported {
            None
        } else {
            self.stop_reported = true;
            Some(reason)
        }
    }
}

/// One validated `MapIndex` per accepted snapshot. The order/overlap validation
/// is O(entries) and is charged once here, so every live consumer does charged
/// O(log n) lookups against this index instead of rebuilding — and revalidating —
/// one per lookup.
pub(crate) fn index_maps_or_refuse<'a>(
    maps: &'a [MapEntry],
    budget: &mut CaptureWorkBudget,
) -> Result<MapIndex<'a>, String> {
    budget.spend(maps.len() as u64).map_err(String::from)?;
    MapIndex::new(maps).map_err(|_| scopekit_procfs::maps_read::TORN_MAPS_REASON.to_string())
}

// Scan I/O seam: production and mutation tests share the entire acquisition
// loop; the privileged overlay cells drive the production IO too.
pub(crate) trait ScanMemory {
    fn read_memory_at(&self, bytes: &mut [u8], offset: u64) -> std::io::Result<usize>;

    /// One admitted positioned read for a replay: `None` when `admit`
    /// refuses (nothing read), otherwise one attempt. Scripted memories
    /// read directly; the process memory file reads through the metered
    /// primitive.
    fn replay_read_at(
        &self,
        bytes: &mut [u8],
        offset: u64,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<std::io::Result<usize>> {
        admit().then(|| self.read_memory_at(bytes, offset))
    }
}

impl ScanMemory for File {
    fn read_memory_at(&self, bytes: &mut [u8], offset: u64) -> std::io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(self, bytes, offset)
    }

    fn replay_read_at(
        &self,
        bytes: &mut [u8],
        offset: u64,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<std::io::Result<usize>> {
        scopekit_procfs::metered::pread_once(std::os::fd::AsFd::as_fd(self), bytes, offset, admit)
            .map(|read| read.map_err(|error| std::io::Error::other(error.to_string())))
    }
}

/// Whether a mount-table read result is kernel-empty: `Ok` with empty
/// text (a sandboxed target's dangling root breaks table rendering), as
/// opposed to an unreadable or nonempty table, which keeps the
/// mount-table guard. Pure over the read result — the [`ScanIo`]
/// default and the scripted live-probe arm both delegate here — so tests
/// drive every arm without a live empty-table target.
pub(in crate::discovery::scan) fn mountinfo_read_is_empty(
    read: &Result<((), &str), String>,
) -> bool {
    matches!(
        read,
        // Narrow by construction: only an Ok read with empty text exempts.
        Ok(((), text)) if text.is_empty()
    )
}

/// `entry.start + start_offset..entry.end` from the target: a resumed
/// pass continues the mapping from its byte frontier instead of
/// re-acquiring bytes it already swept, so a mapping larger than one
/// pass's per-object leg still converges. Byte counts in the short
/// reason stay mapping-relative, so the gap names the whole unexamined
/// tail exactly like a from-zero read.
pub(in crate::discovery::scan) fn read_mapping_from(
    mem: &impl ScanMemory,
    entry: &MapEntry,
    start_offset: usize,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
) -> (Vec<u8>, Option<String>, bool) {
    let Some(mapping_len) = entry.end.checked_sub(entry.start).map(|len| len as usize) else {
        return (Vec::new(), None, false);
    };
    let start_offset = start_offset.min(mapping_len);
    let len = mapping_len - start_offset;
    let mut bytes = Vec::with_capacity(len.min(READ_CHUNK));
    let mut done = 0usize;
    let mut short = None;
    let mut exhausted = false;
    while done < len {
        if budget.check_deadline_now().is_some() {
            short = budget.take_scan_stop_reason().map(str::to_owned);
            exhausted = true;
            break;
        }
        let requested = READ_CHUNK.min(len - done);
        let want = budget.allowed_io(*operation_bytes, requested);
        if want == 0 {
            short = Some(budget.io_shortfall_reason(*operation_bytes).to_string());
            exhausted = true;
            break;
        }
        let Some(at) = entry
            .start
            .checked_add(start_offset as u64)
            .and_then(|base| base.checked_add(done as u64))
        else {
            short = Some("address arithmetic overflowed".to_string());
            break;
        };
        bytes.resize(done + want, 0);
        match mem.read_memory_at(&mut bytes[done..], at) {
            Ok(0) => {
                bytes.truncate(done);
                // Addresses stay out of the reason: it is published in the capture
                // document, which does not carry a target's runtime layout. The
                // byte counts say exactly how much of the mapping went unexamined.
                short = Some(ZERO_READ_CAUSE.to_string());
                break;
            }
            Err(error) => {
                bytes.truncate(done);
                short = Some(format!("the read failed: {error}"));
                break;
            }
            Ok(read) => {
                bytes.truncate(done + read);
                // Window-only debit: snapshot bytes bound the per-pass I/O
                // window, never the progress budget. Charging re-reads as
                // collection work would let the redo exceed the allowance
                // and stall every pass before any decode; decode words
                // (charged through `spend`) are the progress the per-pass
                // work budget bounds. No-op for DetailedLegacy budgets
                // (no collection leg); the I/O and per-operation legs
                // above still fence every read.
                budget.record_window_io(read);
                *operation_bytes = (*operation_bytes).saturating_add(read as u64);
                done += read;
            }
        }
    }
    let short = short.map(|cause| {
        if exhausted {
            cause
        } else {
            format!(
                "{PARTIAL_SNAPSHOT}: read {} of {mapping_len} bytes: {cause}",
                start_offset.saturating_add(done),
            )
        }
    });
    (bytes, short, exhausted)
}

const PARTIAL_SNAPSHOT: &str = "partial snapshot of one data mapping";

/// Whether the reason says that the mapping was gone when it was read. The
/// kernel answers so for memory that a running program has unmapped.
pub(crate) fn unmapped_while_read(reason: &str) -> bool {
    reason.starts_with(PARTIAL_SNAPSHOT)
        && reason.ends_with(&std::io::Error::from_raw_os_error(libc::EIO).to_string())
}

/// A zero-length read against a provably exited group names the exit
/// exactly: the mapping vanished with its process. The byte counts stay:
/// they say how much went unexamined. The proof is whole-group only (see
/// `zero_read_names_exit`): an unproven group (a fallback pin, a live
/// member, an exhausted proof budget, a reused pid) keeps the read wording.
pub(in crate::discovery::scan) fn name_zero_read_exit(
    short: Option<String>,
    exhausted: bool,
    view: &ProcessView,
    budget: &CaptureWorkBudget,
) -> Option<String> {
    short.map(|reason| {
        if !exhausted
            && reason.contains(ZERO_READ_CAUSE)
            && zero_read_names_exit(view, budget.effective_deadline_ns())
        {
            reason.replace(ZERO_READ_CAUSE, ZERO_READ_EXIT_CAUSE)
        } else {
            reason
        }
    })
}
