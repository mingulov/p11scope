//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/acquire.rs
//!
//! Bounded and resumable mountinfo reads.

use super::*;

/// A resumable mount-table read met this pass's per-object leg: the bytes
/// read so far stay parked with their open table fd, and the next pass
/// continues from there (INV-2: bounded per pass, resumed next pass).
pub(crate) const MOUNTINFO_RESUME_REASON: &str = "capture mountinfo byte ceiling reached for this pass; the incomplete mount table resumes next pass";

/// The parked read could not reserve its held bytes in the owner's
/// resource pool: the partial table is discarded instead of held unpaid.
pub(crate) const MOUNTINFO_PARK_REFUSED_REASON: &str = "capture resource pool refused to hold the incomplete mount table across passes; the partial table was discarded";

/// A parked mount-table read whose mount namespace changed before it
/// completed: the partial bytes were discarded (never spliced with the
/// new generation) and the read restarts.
pub(crate) const MOUNTINFO_GENERATION_CHANGED_REASON: &str = "mount table changed while its read was parked; the partial table was discarded and the read restarts";

/// Incremental UTF-8 validator for the mount-table reader: one O(1)
/// step per byte inside the already-metered newline scan, so encoding
/// is proved in bounded strides instead of one table-wide validation
/// after the last poll. Accepts exactly valid UTF-8 (overlong,
/// surrogate, and out-of-range sequences refused with the same
/// second-byte restrictions `str` enforces); an incomplete tail
/// refuses at EOF. The all-zero state is fresh (`remaining == 0`
/// short-circuits `lo`/`hi`, and every multi-byte lead resets both),
/// so the derived `Default` starts validation cleanly. `Copy` so the
/// scan probes each byte on a copy and commits only scanned bytes,
/// keeping the validator exactly at the cursor across a parked stop.
#[derive(Debug, Default, Clone, Copy)]
pub(in crate::discovery::scan) struct MountinfoUtf8 {
    pub(in crate::discovery::scan) remaining: u8,
    pub(in crate::discovery::scan) lo: u8,
    pub(in crate::discovery::scan) hi: u8,
}

impl MountinfoUtf8 {
    /// Feeds one byte; false when the byte is invalid in sequence.
    pub(in crate::discovery::scan) fn next(&mut self, byte: u8) -> bool {
        if self.remaining == 0 {
            if byte < 0x80 {
                return true;
            }
            let (remaining, lo, hi) = match byte {
                0xC2..=0xDF => (1, 0x80, 0xBF),
                0xE0 => (2, 0xA0, 0xBF),
                0xE1..=0xEC | 0xEE..=0xEF => (2, 0x80, 0xBF),
                0xED => (2, 0x80, 0x9F),
                0xF0 => (3, 0x90, 0xBF),
                0xF1..=0xF3 => (3, 0x80, 0xBF),
                0xF4 => (3, 0x80, 0x8F),
                _ => return false,
            };
            self.remaining = remaining;
            self.lo = lo;
            self.hi = hi;
            true
        } else if self.lo <= byte && byte <= self.hi {
            self.remaining -= 1;
            self.lo = 0x80;
            self.hi = 0xBF;
            true
        } else {
            false
        }
    }

    pub(in crate::discovery::scan) fn complete(&self) -> bool {
        self.remaining == 0
    }
}

pub(crate) fn read_mountinfo<R: Read>(
    reader: R,
    budget: &mut CaptureWorkBudget,
) -> Result<String, String> {
    read_mountinfo_with(
        reader,
        budget,
        READ_CHUNK,
        CaptureWorkBudget::check_deadline_now,
    )
}

pub(crate) fn read_mountinfo_with<R: Read>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    chunk_size: usize,
    deadline: impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
) -> Result<String, String> {
    let mut progress = MountinfoProgress::default();
    match read_mountinfo_pass(
        reader,
        budget,
        chunk_size,
        deadline,
        &mut progress,
        MountinfoBound::OneShot,
    )? {
        MountinfoStep::Complete(text) => Ok(text),
        // A one-shot read refuses at its leg inside the pass loop.
        MountinfoStep::LegReached => Err(MOUNTINFO_CEILING_REASON.into()),
        // A one-shot read returns budget stops as errors inside the loop.
        MountinfoStep::Stopped(reason) => Err(reason),
    }
}

/// One pass of a resumable mount-table read: continues `progress` and
/// stops at this pass's per-object leg ([`MountinfoStep::LegReached`])
/// instead of refusing, so the caller can park the read and resume it next
/// pass. The 64 MiB absolute cap and the entry cap still refuse.
pub(crate) fn read_mountinfo_resumable<R: Read>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    progress: &mut MountinfoProgress,
) -> Result<MountinfoStep, String> {
    read_mountinfo_resumable_with(
        reader,
        budget,
        READ_CHUNK,
        CaptureWorkBudget::check_deadline_now,
        progress,
    )
}

pub(crate) fn read_mountinfo_resumable_with<R: Read>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    chunk_size: usize,
    deadline: impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
    progress: &mut MountinfoProgress,
) -> Result<MountinfoStep, String> {
    read_mountinfo_pass(
        reader,
        budget,
        chunk_size,
        deadline,
        progress,
        MountinfoBound::Resumable,
    )
}

/// The bytes and line counters of one mount-table read so far. A one-shot
/// read starts and ends empty-handed within one call; a resumable read
/// keeps this across passes beside its open table fd.
#[derive(Debug, Default)]
pub(crate) struct MountinfoProgress {
    pub(in crate::discovery::scan) table: Vec<u8>,
    pub(in crate::discovery::scan) observed_lines: usize,
    pub(in crate::discovery::scan) newline_count: usize,
    /// Incremental UTF-8 validator state over `table`: persists across
    /// resumable legs so a multi-byte sequence split by a leg boundary
    /// still validates (and refuses) exactly once.
    pub(in crate::discovery::scan) encoding: MountinfoUtf8,
    /// Scan cursor: bytes of `table` fully scanned (validated and
    /// stride-charged). A parked mid-chunk stop leaves
    /// `scanned < table.len()`; the next pass scans from the cursor
    /// before reading more, so no byte is skipped, repeated, or
    /// published unvalidated.
    pub(in crate::discovery::scan) scanned: usize,
    /// Counted-but-uncharged lines (an incomplete stride): persists
    /// across a parked stop and drains at the next stride boundary.
    pub(in crate::discovery::scan) pending_lines: usize,
    /// Byte meter within the current byte stride: persists across a
    /// parked stop, resets at each drain and byte-stride spend.
    pub(in crate::discovery::scan) byte_stride_used: usize,
    /// Line charges already spent this segment: persists across a
    /// parked stop and folds into `observed_lines` at the drain.
    pub(in crate::discovery::scan) lines_charged: usize,
    /// Newlines scanned in the current logical chunk: folds into
    /// `newline_count` when the chunk drains, persists across a park.
    pub(in crate::discovery::scan) chunk_newlines: usize,
}

impl MountinfoProgress {
    /// Bytes read so far (the parked remainder starts after them).
    pub(crate) fn bytes_read(&self) -> u64 {
        u64::try_from(self.table.len()).unwrap_or(u64::MAX)
    }

    /// Bytes this progress holds in memory (its buffer's capacity), the
    /// charge a parked read must reserve while it waits for the next pass.
    pub(crate) fn held_bytes(&self) -> usize {
        self.table.capacity()
    }
}

/// How one mount-table read pass ended without an error.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MountinfoStep {
    /// EOF proved the table complete.
    Complete(String),
    /// A resumable read met this pass's per-object leg before EOF.
    LegReached,
    /// A resumable read met a controller-healable budget stop (exactly
    /// the deadline, I/O-ceiling and work-ceiling stops, ruling N4)
    /// before EOF. Every byte the fd already returned is kept in the
    /// progress, so the caller parks the read and resumes it next pass;
    /// only a refusal (the `Err` arm — terminal stops included) or a
    /// generation change discards it. A one-shot read never returns
    /// this: its budget stops stay errors.
    Stopped(String),
}

/// The bound a mount-table read pass applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::scan) enum MountinfoBound {
    /// The whole table within `min(per_object, 64 MiB)` in one call; one
    /// byte past it refuses with the excess byte charged.
    OneShot,
    /// At most the per-object leg (plus the one-byte EOF probe) per call,
    /// the whole table within 64 MiB across calls; the leg parks.
    Resumable,
}

/// Whether a mount-table stop reason re-parks a resumable read
/// (controller ruling N4): exactly the deadline, I/O-ceiling and
/// work-ceiling stops. Every other stop — the terminal collection stop
/// above all, plus clock and decode-allowance stops — refuses with its
/// reason, so it never holds the parked fd and bytes across passes.
/// Callers still classify waits from the refusal text through the
/// existing budget-stop rules.
pub(in crate::discovery::scan) fn mountinfo_stop_parks(reason: &str) -> bool {
    matches!(
        reason,
        SCAN_DEADLINE_REASON | IO_CEILING_REASON | WORK_CEILING_REASON
    )
}

/// Scan `progress.table[progress.scanned..]` (freshly appended bytes or a
/// parked tail): validate UTF-8 incrementally, charge 64-line strides and
/// 8 KiB byte strides with stop polls between them, and advance the
/// cursor past every scanned byte. A stop returns it through `stop`
/// (parked, or refused for terminal stops) with the cursor and stride
/// meters persisted; the next pass resumes the stride checks exactly
/// where this one stopped, so every line charges exactly once. Invalid
/// bytes refuse at their exact position. `Continue(())` scanned the
/// whole range; `Break(outcome)` is the pass's return value.
pub(in crate::discovery::scan) fn scan_mountinfo_segment(
    progress: &mut MountinfoProgress,
    budget: &mut CaptureWorkBudget,
    deadline: &mut impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
    stop: &impl Fn(&str) -> Result<MountinfoStep, String>,
) -> std::ops::ControlFlow<Result<MountinfoStep, String>> {
    use std::ops::ControlFlow::{Break, Continue};
    // A newline first completes the prior partial for free; the freebie
    // is spent once the segment scanned any newline, so a resume
    // derives it from the persisted newline count instead of
    // re-granting it.
    let mut first_newline_free =
        progress.observed_lines > progress.newline_count && progress.chunk_newlines == 0;
    while progress.scanned < progress.table.len() {
        let at = progress.scanned;
        let byte = progress.table[at];
        // Invalid input fails fast before the stride spend below, so a
        // bad byte never charges its boundary credit — but the probe runs
        // on a copy: a stop inside the stride checks below parks with the
        // validator exactly at the cursor, so the resume re-validates the
        // boundary byte from the right state instead of double-stepping a
        // split multibyte sequence. Probing computes the step without
        // committing it: validation is uncharged work, so looking at the
        // boundary byte before its stride pays or polls changes no
        // accounting — only committed bytes (cursor, counters, charges)
        // define the stop position the tests pin.
        let mut probe = progress.encoding;
        if !probe.next(byte) {
            return Break(Err(format!(
                "mount table is not valid UTF-8: invalid sequence at byte {at}"
            )));
        }
        if progress.pending_lines == MOUNTINFO_STRIDE {
            if progress
                .observed_lines
                .checked_add(progress.lines_charged)
                .and_then(|lines| lines.checked_add(MOUNTINFO_STRIDE))
                .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
            {
                return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
            }
            if let Err(reason) = budget.spend(u64::try_from(MOUNTINFO_STRIDE).unwrap_or(u64::MAX)) {
                return Break(stop(reason));
            }
            progress.lines_charged += MOUNTINFO_STRIDE;
            progress.pending_lines = 0;
            progress.byte_stride_used = 0;
            // No stopped_reason poll here: a successful spend proves
            // nothing is latched (`charge_work` fails when a stop is
            // already set, and the budget is `&mut`-borrowed so no
            // other thread can latch behind us). Only the deadline
            // closure below observes fresh state.
            if let Some(reason) = deadline(budget) {
                return Break(stop(reason));
            }
        }
        if progress.byte_stride_used == MOUNTINFO_BYTE_STRIDE {
            if let Err(reason) = budget.spend(1) {
                return Break(stop(reason));
            }
            progress.byte_stride_used = 0;
            // Same: the successful spend proves the latch clear; only
            // the deadline observes fresh state.
            if let Some(reason) = deadline(budget) {
                return Break(stop(reason));
            }
        }
        #[cfg(test)]
        READER_BYTES_SCANNED.with(|counter| counter.set(counter.get() + 1));
        progress.encoding = probe;
        progress.byte_stride_used += 1;
        progress.scanned += 1;
        if byte == b'\n' {
            #[cfg(test)]
            READER_NEWLINES_SCANNED.with(|counter| counter.set(counter.get() + 1));
            progress.chunk_newlines += 1;
            if first_newline_free {
                first_newline_free = false;
            } else {
                progress.pending_lines += 1;
            }
        }
    }
    Continue(())
}

/// Drain one scanned segment: count its trailing partial line, charge the
/// remaining counted lines in strides, fold the segment into the pass
/// totals, and apply the per-object leg. The segment meters reset, so the
/// next segment starts clean. `Break` carries a spend-stop (parked through
/// `stop`, or refused for terminal stops), a ceiling refusal, or the leg
/// outcome.
///
/// The trailing partial stays out of `pending_lines` and charges last, on
/// its own: a stop inside the newline strides then parks newline
/// remainder only, and the resume re-derives the still-uncounted trailing
/// from scratch instead of double-counting a parked counted-but-uncharged
/// partial (or counting its completing newline as new). Every spend
/// failure first folds the completed counts (`newline_count` advances past
/// every scanned newline, `observed_lines` past every paid charge), so the
/// parked state keeps the pass shape: every scanned newline folded, every
/// paid charge observed, the uncharged remainder in `pending_lines`, and at
/// most one open partial at the table end.
pub(in crate::discovery::scan) fn drain_mountinfo_segment(
    progress: &mut MountinfoProgress,
    budget: &mut CaptureWorkBudget,
    stop: &impl Fn(&str) -> Result<MountinfoStep, String>,
    bound: MountinfoBound,
    leg: u64,
    pass_start: usize,
    table_cap: u64,
) -> std::ops::ControlFlow<Result<MountinfoStep, String>> {
    use std::ops::ControlFlow::{Break, Continue};
    // A trailing partial line is new unless it continues the same
    // prior partial (no newline in this segment while the previous
    // segment ended mid-line): a newline first completes the prior
    // partial for free, leaving the new trailing bytes uncounted.
    let prev_partial = progress.observed_lines > progress.newline_count;
    let trailing_new = progress.table.last().is_some_and(|last| *last != b'\n')
        && (progress.chunk_newlines > 0 || !prev_partial);
    let Some(next_newline_count) = progress.newline_count.checked_add(progress.chunk_newlines)
    else {
        return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
    };
    // Fold the completed counts before parking on a spend failure: the
    // scanned newlines are final and the paid charges must survive, while
    // the uncharged remainder (`pending_lines`) and the byte meter resume
    // untouched. `None` is unreachable in practice — every folded add was
    // pre-checked below — but the caller refuses closed on it.
    let fold_for_stop = |progress: &mut MountinfoProgress| -> Option<()> {
        progress.newline_count = next_newline_count;
        progress.observed_lines = progress
            .observed_lines
            .checked_add(progress.lines_charged)?;
        progress.lines_charged = 0;
        progress.chunk_newlines = 0;
        Some(())
    };
    // Park on a spend failure, refusing closed when the stop fold itself
    // overflows (unreachable: every folded add was pre-checked).
    let park_on_spend_stop = |progress: &mut MountinfoProgress, reason: &'static str| {
        if fold_for_stop(progress).is_none() {
            Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()))
        } else {
            Break(stop(reason))
        }
    };
    while progress.pending_lines > 0 {
        let stride = progress.pending_lines.min(MOUNTINFO_STRIDE);
        if progress
            .observed_lines
            .checked_add(progress.lines_charged)
            .and_then(|lines| lines.checked_add(stride))
            .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
        {
            return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
        }
        if let Err(reason) = budget.spend(u64::try_from(stride).unwrap_or(u64::MAX)) {
            return park_on_spend_stop(progress, reason);
        }
        progress.lines_charged += stride;
        progress.pending_lines -= stride;
    }
    if trailing_new {
        if progress
            .observed_lines
            .checked_add(progress.lines_charged)
            .and_then(|lines| lines.checked_add(1))
            .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
        {
            return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
        }
        if let Err(reason) = budget.spend(1) {
            return park_on_spend_stop(progress, reason);
        }
        progress.lines_charged += 1;
    }
    // A segment ending exactly on a byte-stride edge still pays the
    // boundary byte stride: one conservative unit, since the line
    // charges above do not reset the byte meter.
    if progress.byte_stride_used == MOUNTINFO_BYTE_STRIDE
        && let Err(reason) = budget.spend(1)
    {
        return park_on_spend_stop(progress, reason);
    }
    if u64::try_from(progress.table.len()).unwrap_or(u64::MAX) > table_cap {
        return Break(Err(MOUNTINFO_CEILING_REASON.into()));
    }
    let Some(next_lines) = progress.observed_lines.checked_add(progress.lines_charged) else {
        return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
    };
    if next_lines > MAX_MOUNTINFO_ENTRIES {
        return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
    }
    progress.newline_count = next_newline_count;
    progress.observed_lines = next_lines;
    progress.pending_lines = 0;
    progress.byte_stride_used = 0;
    progress.lines_charged = 0;
    progress.chunk_newlines = 0;
    if bound == MountinfoBound::Resumable
        && u64::try_from(progress.table.len().saturating_sub(pass_start)).unwrap_or(u64::MAX) > leg
    {
        // The probe byte past the leg proved more table: keep every
        // byte read (the fd position moved past them) and park.
        return Break(Ok(MountinfoStep::LegReached));
    }
    Continue(())
}

pub(in crate::discovery::scan) fn read_mountinfo_pass<R: Read>(
    mut reader: R,
    budget: &mut CaptureWorkBudget,
    chunk_size: usize,
    mut deadline: impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
    progress: &mut MountinfoProgress,
    bound: MountinfoBound,
) -> Result<MountinfoStep, String> {
    // The mount table is bounded by the per-object leg and the
    // absolute byte cap together (controller ruling 18:58, A): the
    // bound is min(per_object, 64 MiB) per pass, never raised. A table
    // larger than the leg resumes across passes (resumable reads), never
    // takes a bigger single bound. A zero leg admits nothing.
    let leg = budget.limits().per_object_bytes;
    if leg.min(MAX_MOUNTINFO_BYTES) == 0 {
        return Err(MOUNTINFO_CEILING_REASON.into());
    }
    let table_cap = match bound {
        MountinfoBound::OneShot => leg.min(MAX_MOUNTINFO_BYTES),
        MountinfoBound::Resumable => MAX_MOUNTINFO_BYTES,
    };
    let pass_start = progress.table.len();
    // Budget stops heal: a resumable read keeps its progress and parks,
    // a one-shot read refuses as before. Only the controller-named
    // healable stops park (ruling N4); every other stop refuses even
    // when resumable, so a terminal stop never holds the slot.
    let stop = |reason: &str| match bound {
        MountinfoBound::OneShot => Err(reason.to_string()),
        MountinfoBound::Resumable if mountinfo_stop_parks(reason) => {
            Ok(MountinfoStep::Stopped(reason.to_string()))
        }
        MountinfoBound::Resumable => Err(reason.to_string()),
    };

    use std::ops::ControlFlow::Break;
    let mut chunk = vec![0; chunk_size.max(1)];
    let mut interrupted = 0u32;
    loop {
        // Resume: scan the parked tail (bytes the fd already returned
        // past the cursor) and drain it before reading more. The stride
        // checks pick up exactly where the parked pass stopped, so a
        // stop mid-chunk neither skips nor double-charges any line.
        if progress.scanned < progress.table.len() {
            if let Break(outcome) = scan_mountinfo_segment(progress, budget, &mut deadline, &stop) {
                return outcome;
            }
            if let Break(outcome) =
                drain_mountinfo_segment(progress, budget, &stop, bound, leg, pass_start, table_cap)
            {
                return outcome;
            }
        }
        if let Some(reason) = budget.stopped_reason() {
            return stop(reason);
        }
        if let Some(reason) = deadline(budget) {
            return stop(reason);
        }

        let capture_left = budget.remaining_window_io().unwrap_or(0);
        if capture_left == 0 {
            if matches!(budget.policy(), DiscoveryPolicy::Inventory(_)) {
                budget.pass_owner().set_scan_stop(IO_CEILING_REASON);
            }
            return stop(IO_CEILING_REASON);
        }
        let table_bytes = u64::try_from(progress.table.len()).unwrap_or(u64::MAX);
        let table_left = table_cap.saturating_sub(table_bytes);
        let mut wanted = u64::try_from(chunk.len())
            .unwrap_or(u64::MAX)
            .min(capture_left)
            .min(table_left.saturating_add(1));
        if bound == MountinfoBound::Resumable {
            let pass_bytes = u64::try_from(progress.table.len() - pass_start).unwrap_or(u64::MAX);
            wanted = wanted.min(leg.saturating_sub(pass_bytes).saturating_add(1));
        }
        let wanted = usize::try_from(wanted).unwrap_or(chunk.len());
        if wanted == 0 {
            return Err(MOUNTINFO_CEILING_REASON.into());
        }
        if let Err(reason) = budget.spend(1) {
            return stop(reason);
        }

        let read = match reader.read(&mut chunk[..wanted]) {
            Ok(read) => {
                interrupted = 0;
                read
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                // Past a hundred consecutive interrupts without
                // progress the fd is hostile (or the storm will never
                // end): fail the read instead of spinning past every
                // budget, which an unbounded probe can never see.
                interrupted += 1;
                if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return Err(format!("cannot read mount table: {error}"));
                }
                continue;
            }
            Err(error) => return Err(format!("cannot read mount table: {error}")),
        };
        // A lying reader reports more than it was offered: clamp to
        // the request before the count sizes any slice or charge.
        let read = read.min(wanted);
        budget.record_io(read);
        if read == 0 {
            if let Some(reason) = deadline(budget) {
                return stop(reason);
            }
            // The table ends here: the incremental validator must be at
            // a character boundary, else the table ends mid-sequence.
            if !progress.encoding.complete() {
                return Err(
                    "mount table is not valid UTF-8: incomplete sequence at end of table".into(),
                );
            }
            // Lines a stopped pass read but could not charge are owed:
            // charge them before the table is published. The drain folds
            // its segment newlines even when its spends fail, so the
            // unfolded term below is always zero here; it stays as a
            // fail-closed exact count, pinned by the assert.
            let lines = progress
                .newline_count
                .saturating_add(progress.chunk_newlines)
                .saturating_add(usize::from(
                    progress.table.last().is_some_and(|byte| *byte != b'\n'),
                ));
            let owed = lines.saturating_sub(progress.observed_lines);
            if owed > 0 {
                if let Err(reason) = budget.spend(u64::try_from(owed).unwrap_or(u64::MAX)) {
                    return stop(reason);
                }
                progress.observed_lines = lines;
            }
            debug_assert!(
                progress.scanned == progress.table.len(),
                "mount-table EOF with unscanned bytes"
            );
            debug_assert!(
                progress.chunk_newlines == 0,
                "mount-table EOF with an unfolded segment"
            );
            return String::from_utf8(std::mem::take(&mut progress.table))
                .map(MountinfoStep::Complete)
                .map_err(|error| format!("mount table is not valid UTF-8: {error}"));
        }

        // INV-2: the chunk is scanned in bounded strides — at most
        // MOUNTINFO_STRIDE new lines or MOUNTINFO_BYTE_STRIDE bytes per
        // credit, with a stop poll before looking past each boundary —
        // so a stop landing mid-chunk parks with a scan cursor instead
        // of charging the whole chunk in one spend. Line totals match
        // the old whole-chunk scan exactly.
        progress
            .table
            .len()
            .checked_add(read)
            .ok_or_else(|| MOUNTINFO_CEILING_REASON.to_string())?;
        progress.table.extend_from_slice(&chunk[..read]);
        if let Break(outcome) = scan_mountinfo_segment(progress, budget, &mut deadline, &stop) {
            return outcome;
        }
        if let Break(outcome) =
            drain_mountinfo_segment(progress, budget, &stop, bound, leg, pass_start, table_cap)
        {
            return outcome;
        }
    }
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
                "partial snapshot of one data mapping: read {} of {mapping_len} bytes: {cause}",
                start_offset.saturating_add(done),
            )
        }
    });
    (bytes, short, exhausted)
}
