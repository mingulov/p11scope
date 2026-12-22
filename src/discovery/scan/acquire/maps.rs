//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/acquire.rs
//!
//! Bounded maps reads, budgets and the memory seam.

use super::*;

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

/// Scratch space for one maps read, reused across a sweep so a pass does
/// not allocate (and zero) a 64 KiB chunk per pid. Holds no identity:
/// every read truncates the bytes before filling them, and only freshly
/// read chunk bytes are ever consumed, so a reused buffer reads exactly
/// what a fresh one would.
#[derive(Debug, Default)]
pub(crate) struct MapsReadBuffers {
    pub(in crate::discovery::scan) bytes: Vec<u8>,
    pub(in crate::discovery::scan) chunk: Vec<u8>,
}

impl MapsReadBuffers {
    /// The bytes [`read_maps_checked`] accepted last.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub(in crate::discovery::scan) fn read_maps_with_limits<R: Read, F: FnMut() -> Option<u64>>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    max_bytes: u64,
    max_entries: usize,
    chunk_size: usize,
    now: F,
) -> std::io::Result<(Vec<u8>, Vec<&'static str>)> {
    let mut bufs = MapsReadBuffers::default();
    let reasons = read_maps_bytes_with_buffers(
        reader,
        budget,
        max_bytes,
        max_entries,
        chunk_size,
        now,
        &mut bufs,
    )?;
    Ok((std::mem::take(&mut bufs.bytes), reasons))
}

pub(in crate::discovery::scan) fn read_maps_bytes_with_buffers<
    R: Read,
    F: FnMut() -> Option<u64>,
    B: MapsReadBudget + ?Sized,
>(
    mut reader: R,
    budget: &mut B,
    max_bytes: u64,
    max_entries: usize,
    chunk_size: usize,
    mut now: F,
    bufs: &mut MapsReadBuffers,
) -> std::io::Result<Vec<&'static str>> {
    let chunk_size = chunk_size.max(1);
    let bytes = &mut bufs.bytes;
    // Truncate before filling: without this a reused buffer leaks the
    // previous pid's snapshot into this read.
    bytes.clear();
    let chunk = &mut bufs.chunk;
    if chunk.len() < chunk_size {
        chunk.resize(chunk_size, 0);
    }
    let mut newline_count = 0usize;
    let mut byte_ceiling = false;
    let mut entry_ceiling = false;
    let mut io_ceiling = false;
    let mut deadline_stop = false;

    loop {
        if budget.has_deadline() && budget.check_deadline(now()).is_some() {
            deadline_stop = true;
            break;
        }
        let read_so_far = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let Some(left) = max_bytes.checked_sub(read_so_far) else {
            byte_ceiling = true;
            break;
        };
        let requested = left.saturating_add(1).min(chunk_size as u64);
        let requested = usize::try_from(requested).unwrap_or(chunk_size);
        let allowed = budget.allowed_capture_io(requested);
        if allowed == 0 {
            io_ceiling = true;
            break;
        }
        let read = reader.read(&mut chunk[..allowed])?;
        // A lying reader reports more than it was offered: clamp to
        // the request before the count sizes any slice or charge.
        let read = read.min(allowed);
        #[cfg(test)]
        maps_read_test::returned(read);
        if read == 0 {
            break;
        }
        budget.record_io(read);
        newline_count = newline_count
            .saturating_add(chunk[..read].iter().filter(|byte| **byte == b'\n').count());
        bytes.extend_from_slice(&chunk[..read]);
        byte_ceiling = u64::try_from(bytes.len()).is_ok_and(|len| len > max_bytes);
        entry_ceiling = newline_count > max_entries;
        if byte_ceiling || entry_ceiling {
            break;
        }
    }

    let mut reasons = Vec::new();
    let original_len = bytes.len();
    let mut end = original_len;
    if byte_ceiling {
        reasons.push(MAPS_CEILING_REASON);
        end = end.min(usize::try_from(max_bytes).unwrap_or(usize::MAX));
    }
    if entry_ceiling {
        reasons.push(MAPS_ENTRY_CEILING_REASON);
        end = end.min(if max_entries == 0 {
            0
        } else {
            bytes
                .iter()
                .enumerate()
                .filter(|(_, byte)| **byte == b'\n')
                .nth(max_entries - 1)
                .map_or(0, |(index, _)| index + 1)
        });
    }
    if io_ceiling {
        reasons.push(IO_CEILING_REASON);
    }
    if deadline_stop && let Some(reason) = budget.take_scan_stop_reason() {
        reasons.push(reason);
    }
    if byte_ceiling || io_ceiling || deadline_stop {
        end = bytes[..end]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index + 1);
    }
    bytes.truncate(end);
    Ok(reasons)
}

/// The live engine's `/proc/<pid>/maps` snapshot. The engine decides identity
/// and ownership from it, so unlike the scan path's trimmed-and-reported read
/// it is refused whole when the byte, entry, or total-I/O ceiling or the batch
/// deadline cuts it; an already-expired deadline refuses before a byte is read.
pub(crate) fn read_maps_or_refuse<R: Read, F: FnMut() -> Option<u64>>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    now: F,
) -> Result<Vec<MapEntry>, String> {
    let mut bufs = MapsReadBuffers::default();
    read_maps_or_refuse_with_buffers(reader, budget, now, &mut bufs)
}

/// [`read_maps_or_refuse`] reusing the caller's scratch space across a
/// sweep. Returns exactly what the fresh-buffer read would.
pub(crate) fn read_maps_or_refuse_with_buffers<R: Read, F: FnMut() -> Option<u64>>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    now: F,
    bufs: &mut MapsReadBuffers,
) -> Result<Vec<MapEntry>, String> {
    read_maps_checked(reader, budget, MapsReadLimits::LIVE, now, bufs)?;
    parse_maps(&bufs.bytes).map_err(|error| error.to_string())
}

/// The per-snapshot bounds of one live maps read. Production always uses
/// [`MapsReadLimits::LIVE`]; tests shrink them to reach the byte and entry
/// ceilings with small fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MapsReadLimits {
    pub(crate) max_bytes: u64,
    pub(crate) max_entries: usize,
    pub(crate) chunk: usize,
}

impl MapsReadLimits {
    pub(crate) const LIVE: Self = Self {
        max_bytes: MAX_MAPS_BYTES,
        max_entries: MAX_MAP_ENTRIES,
        chunk: 64 * 1024,
    };
}

/// [`read_maps_or_refuse_with_buffers`] without the parse: `Ok(())` leaves
/// the accepted snapshot's bytes in `bufs` (see [`MapsReadBuffers::bytes`]).
/// Every budget interaction of a live maps read happens here, against any
/// [`MapsReadBudget`]: the sharded sweep runs it once per pid against a
/// shard's shadow budget and replays it against the capture budget.
pub(crate) fn read_maps_checked<R: Read, F: FnMut() -> Option<u64>, B: MapsReadBudget + ?Sized>(
    reader: R,
    budget: &mut B,
    limits: MapsReadLimits,
    mut now: F,
    bufs: &mut MapsReadBuffers,
) -> Result<(), String> {
    // The reader reports a stopped batch's reason only once; the refusal must
    // not depend on that, so ask the budget directly before reading.
    if budget.has_deadline()
        && let Some(reason) = budget.check_deadline(now())
    {
        return Err(reason.into());
    }
    let reasons = read_maps_bytes_with_buffers(
        reader,
        budget,
        limits.max_bytes,
        limits.max_entries,
        limits.chunk,
        now,
        bufs,
    )
    .map_err(|error| error.to_string())?;
    if let Some(reason) = reasons.first() {
        return Err((*reason).into());
    }
    Ok(())
}

/// Every budget interaction a live maps read makes, and nothing else: the
/// deadline and sticky stop, the capture I/O allowance, and the once-only
/// stop report. [`CaptureWorkBudget`] is the real one; [`MapsShadowBudget`]
/// is a shard's private copy (C7 A4).
pub(crate) trait MapsReadBudget {
    fn has_deadline(&self) -> bool;
    fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str>;
    fn allowed_capture_io(&mut self, wanted: usize) -> usize;
    fn record_io(&mut self, bytes: usize);
    fn take_scan_stop_reason(&mut self) -> Option<&'static str>;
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
    MapIndex::new(maps)
        .map_err(|_| "reversed or overlapping /proc/<pid>/maps intervals".to_string())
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
