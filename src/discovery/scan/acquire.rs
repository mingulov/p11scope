//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan.rs

use super::*;

pub(super) const READ_CHUNK: usize = 1024 * 1024;

pub(super) const MAX_MAPS_BYTES: u64 = 64 * 1024 * 1024;

pub(super) const MAX_MAP_ENTRIES: usize = 1_048_576;

pub(super) const MAX_MOUNTINFO_BYTES: u64 = 64 * 1024 * 1024;

pub(super) const MAX_MOUNTINFO_ENTRIES: usize = 1_048_576;

/// Mount-table lines charged per credit (INV-2): one positive credit is
/// one bounded step of at most 64 leaf units, with a stop poll between
/// strides. Shared by the table reader below and the exact-mount-id
/// scan in `identity`, so both halves of a resolution stride alike.
pub(crate) const MOUNTINFO_STRIDE: usize = 64;

/// Mount-table bytes scanned per byte credit (INV-2 companion): at most
/// 8 KiB scanned per credit, with a stop poll between strides, so a
/// 1 MiB chunk without newlines cannot scan unbounded for one line
/// credit. 8 KiB matches the member-stop per-read poll precedent;
/// normal 64-line strides (~2-4 KiB) never hit it.
pub(crate) const MOUNTINFO_BYTE_STRIDE: usize = 8 * 1024;

pub(crate) const MAPS_CEILING_REASON: &str =
    "capture /proc maps byte ceiling reached; remaining mappings were not read";

pub(crate) const MAPS_ENTRY_CEILING_REASON: &str =
    "capture /proc maps entry ceiling reached; remaining mappings were not read";

pub(crate) const MOUNTINFO_CEILING_REASON: &str =
    "capture mountinfo byte ceiling reached; the incomplete mount table was refused";

pub(crate) const MOUNTINFO_ENTRY_CEILING_REASON: &str =
    "capture mountinfo entry ceiling reached; the incomplete mount table was refused";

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
pub(super) struct MountinfoUtf8 {
    pub(super) remaining: u8,
    pub(super) lo: u8,
    pub(super) hi: u8,
}

impl MountinfoUtf8 {
    /// Feeds one byte; false when the byte is invalid in sequence.
    pub(super) fn next(&mut self, byte: u8) -> bool {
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

    pub(super) fn complete(&self) -> bool {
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
    pub(super) table: Vec<u8>,
    pub(super) observed_lines: usize,
    pub(super) newline_count: usize,
    /// Incremental UTF-8 validator state over `table`: persists across
    /// resumable legs so a multi-byte sequence split by a leg boundary
    /// still validates (and refuses) exactly once.
    pub(super) encoding: MountinfoUtf8,
    /// Scan cursor: bytes of `table` fully scanned (validated and
    /// stride-charged). A parked mid-chunk stop leaves
    /// `scanned < table.len()`; the next pass scans from the cursor
    /// before reading more, so no byte is skipped, repeated, or
    /// published unvalidated.
    pub(super) scanned: usize,
    /// Counted-but-uncharged lines (an incomplete stride): persists
    /// across a parked stop and drains at the next stride boundary.
    pub(super) pending_lines: usize,
    /// Byte meter within the current byte stride: persists across a
    /// parked stop, resets at each drain and byte-stride spend.
    pub(super) byte_stride_used: usize,
    /// Line charges already spent this segment: persists across a
    /// parked stop and folds into `observed_lines` at the drain.
    pub(super) lines_charged: usize,
    /// Newlines scanned in the current logical chunk: folds into
    /// `newline_count` when the chunk drains, persists across a park.
    pub(super) chunk_newlines: usize,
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
pub(super) enum MountinfoBound {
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
pub(super) fn mountinfo_stop_parks(reason: &str) -> bool {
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
pub(super) fn scan_mountinfo_segment(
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
pub(super) fn drain_mountinfo_segment(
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

pub(super) fn read_mountinfo_pass<R: Read>(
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
pub(super) fn read_mapping_from(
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

/// One acquired data snapshot: the mapping bytes read this pass, the
/// address they were read from, whether the read stopped short of the
/// mapping end (a truncation the sweeps must not call finished), and
/// the mapping-relative byte offset the read started at (a resumed pass
/// continues from its byte frontier minus the candidate overlap instead
/// of re-acquiring swept bytes).
pub(super) struct DataSnapshot {
    pub(super) index: usize,
    pub(super) base: u64,
    pub(super) bytes: Vec<u8>,
    pub(super) truncated: bool,
    pub(super) read_start: usize,
}

/// Whether an unfinished snapshot defers the rest of the module to
/// the next pass: resumed passes break (the held frontier retries
/// with fresh budget and admission), while single-shot passes keep
/// the historical traversal and sweep on.
pub(super) fn snapshot_defers_to_next_pass(finished: bool, budget: &CaptureWorkBudget) -> bool {
    !finished && budget.resume_armed()
}

/// Scratch space for one maps read, reused across a sweep so a pass does
/// not allocate (and zero) a 64 KiB chunk per pid. Holds no identity:
/// every read truncates the bytes before filling them, and only freshly
/// read chunk bytes are ever consumed, so a reused buffer reads exactly
/// what a fresh one would.
#[derive(Debug, Default)]
pub(crate) struct MapsReadBuffers {
    pub(super) bytes: Vec<u8>,
    pub(super) chunk: Vec<u8>,
}

impl MapsReadBuffers {
    /// The bytes [`read_maps_checked`] accepted last.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub(super) fn read_maps_with_limits<R: Read, F: FnMut() -> Option<u64>>(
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

pub(super) fn read_maps_bytes_with_buffers<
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
    parse_maps(&bufs.bytes)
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
    pub(crate) progress: Option<crate::scope::inventory_cgroup::CollectionProgress>,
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
        crate::process::metered_io::pread_once(std::os::fd::AsFd::as_fd(self), bytes, offset, admit)
            .map(|read| read.map_err(|error| std::io::Error::other(error.to_string())))
    }
}

/// Whether a mount-table read result is kernel-empty: `Ok` with empty
/// text (a sandboxed target's dangling root breaks table rendering), as
/// opposed to an unreadable or nonempty table, which keeps the
/// mount-table guard. Pure over the read result — the [`ScanIo`]
/// default and the scripted live-probe arm both delegate here — so tests
/// drive every arm without a live empty-table target.
pub(super) fn mountinfo_read_is_empty(read: &Result<((), &str), String>) -> bool {
    matches!(
        read,
        // Narrow by construction: only an Ok read with empty text exempts.
        Ok(((), text)) if text.is_empty()
    )
}

pub(crate) trait ScanIo {
    type Memory: ScanMemory;
    fn open_maps(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>>;
    fn open_mem(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Self::Memory>;
    /// Open an object as the *target* sees it (spec §4.5: needs only
    /// `PTRACE_MODE_READ`; `map_files` is never required, and a
    /// container's own file is never copied out). A chroot-like view
    /// (foreign root, shared mount namespace) additionally retries the
    /// observer root; the opened-file identity guard below still
    /// verifies the mapping like-for-like, so a same-path different
    /// file is refused. The default is the production open; scripted
    /// IOs override it to fail or serve fixture bytes.
    fn open_mapped_object(
        &mut self,
        view: &ProcessView,
        path: &str,
        budget: &mut CaptureWorkBudget,
    ) -> Result<File, MappedOpenError> {
        match view.with_filesystem(budget, |filesystem, _| {
            Ok(filesystem.open_mapped_object(Path::new(path)))
        }) {
            Ok(opened) => opened,
            Err(reason) => Err(MappedOpenError {
                reason,
                foreign_target_root: None,
                errno: None,
            }),
        }
    }
    /// Open the VMA `[start, end)` of `view` through its
    /// `/proc/<pid>/map_files` link: the kernel's own `vm_file` for
    /// that range. The open runs under the view's generation pin, so
    /// an exit (or pid reuse) fails instead of opening another
    /// process's file. The default opens the live link; scripted IOs
    /// override it to serve fixture files.
    fn open_map_files(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        _budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<File> {
        match view.run_while_same(|| {
            std::fs::File::open(format!("/proc/{}/map_files/{start:x}-{end:x}", view.pid()))
        }) {
            Ok(opened) => opened,
            Err(reason) => Err(std::io::Error::other(reason)),
        }
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), String>;
    fn maps_now(&self) -> Option<u64> {
        crate::attach::monotonic_ns()
    }
    /// Raw `/proc/<pid>/stat` text for empty-maps classification
    /// (kernel-thread detection). The caller reads it under the view's
    /// generation pin; the default reads the live proc file.
    fn stat_text(&mut self, view: &ProcessView) -> std::io::Result<String> {
        std::fs::read_to_string(format!("/proc/{}/stat", view.pid()))
    }
    /// Target of `/proc/<pid>/exe` for empty-maps classification
    /// (zombie/exiting detection: `NotFound` means the executable is gone).
    /// The caller reads it under the view's generation pin; the default
    /// reads the live proc link.
    fn exe_target(&mut self, view: &ProcessView) -> std::io::Result<PathBuf> {
        std::fs::read_link(format!("/proc/{}/exe", view.pid()))
    }
    /// The executable image link for a resumable cursor key: one
    /// metered, bounded readlink of `/proc/<pid>/exe`.
    fn exe_link(
        &mut self,
        view: &ProcessView,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<LinkRead> {
        crate::process::metered_io::readlink_once(&format!("/proc/{}/exe", view.pid()), admit)
    }
    /// The opened object's own `vm_file`, when `map_files` is readable
    /// (`identity::self_mapped_file`).
    fn held_identity(&mut self, file: &File) -> Option<crate::discovery::identity::MappedFile> {
        crate::discovery::identity::self_mapped_file(file).ok()
    }
    /// A target range's `vm_file` identity, read while the generation holds.
    fn range_identity(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        _budget: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        view.run_while_same(|| {
            crate::discovery::identity::map_files_identity(view.pid(), start, end)
        })
    }
    /// Every range's `vm_file` identity for one guard group, in input
    /// order. The default reads them one by one; the production IO
    /// overrides it to hold one filesystem proof across the group
    /// instead of re-proving the view around every range.
    fn range_identities(
        &mut self,
        view: &ProcessView,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<std::io::Result<crate::discovery::identity::FileIdentity>>, String> {
        ranges
            .iter()
            .map(|&(start, end)| self.range_identity(view, start, end, budget))
            .collect()
    }
    /// Whether the target's mount table reads kernel-empty: a read that
    /// succeeds with empty text (a sandboxed target's dangling root
    /// breaks table rendering), as opposed to an unreadable or nonempty
    /// table, which keeps the mount-table guard. The default runs the
    /// live probe; scripted IOs override it to script the exemption.
    fn target_mountinfo_is_empty(
        &mut self,
        view: &ProcessView,
        mounts: &mut crate::process::MountTableCache,
        budget: &mut CaptureWorkBudget,
    ) -> bool {
        mountinfo_read_is_empty(&view.open_then_cached_mountinfo(|_| Ok(()), mounts, budget))
    }
    /// The served file's own key, re-stated for the exempt-path
    /// maps-key check (the exemption skips the mount-table guard, so
    /// the proven file is bound to the maps key here instead — a fresh
    /// read, never a reused identity). The default stats the live fd;
    /// scripted IOs override it to script the racing-VMA shape.
    fn restated_fd_key(&mut self, file: &File) -> std::io::Result<ObjectKey> {
        file.metadata().map(|metadata| ObjectKey {
            device: Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        })
    }
    /// Stash a cold-minted survivor for this scan: later `open_maps`
    /// and `range_identity` calls route to it. The default drops the
    /// stash (scripted IOs never serve survivor reads).
    fn note_cold_member(&mut self, _pid: u32, _member: RetainedGroupMember, _minter: Arc<PidPin>) {}
    /// The stashed cold survivor for `pid`, if this scan holds one.
    fn cold_member_for(&self, _pid: u32) -> Option<&RetainedGroupMember> {
        None
    }
    /// Whether this IO stashes a cold-minted survivor for later reads.
    /// Production `ProcScanIo` only; scripted IOs keep the default so
    /// a cold attempt never mints a real member for fixture bytes.
    fn accepts_cold_member(&self) -> bool {
        false
    }
    /// Prove the witness-requiring caller range `[start, end)` of the
    /// scanned process is the held file. The default has no backend and
    /// reports unavailable; the production IO spends the per-scan
    /// witness budget and runs the kernel witness.
    fn prove_original_file(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        let _ = (view, file, held, key, range, budget);
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
    }
    /// The diagnosed prove step: the verdict plus the failure stage,
    /// if any. The default pairs this IO's verdict with no diagnosis
    /// (scripted IOs refuse with the canonical reason); the production
    /// IO spends the per-scan budget and runs the diagnosed witness.
    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        WitnessOutcome {
            verdict: self.prove_original_file(view, file, held, key, range, budget),
            diagnosis: None,
        }
    }
    /// Lower-layer candidates for a merged path, in kernel stack order,
    /// read back from the target's mount table. The default names none,
    /// so scripted scans keep the named gap; the production IO parses
    /// the target's table exactly like the pin site does. A mount-table
    /// read failure is an error with its exact text — never an empty
    /// list, so a budget stop cannot read as "no lower candidates".
    fn lower_candidates(
        &mut self,
        view: &ProcessView,
        merged: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<PathBuf>, String> {
        let _ = (view, merged, budget);
        Ok(Vec::new())
    }
    /// Open one lower candidate in the observer's mount namespace (the
    /// mounter's: a container cannot see its own lowerdirs). The default
    /// refuses, so scripted scans keep the named gap.
    fn open_lower_candidate(
        &mut self,
        view: &ProcessView,
        candidate: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<File, String> {
        let _ = (view, budget);
        Err(format!(
            "cannot open lower candidate {}: unscripted scan IO",
            candidate.display()
        ))
    }
}

pub(crate) struct ProcScanIo {
    pub(super) cold: Option<ProcColdMember>,
    pub(super) witness_used: u32,
}

impl ProcScanIo {
    pub(crate) fn new() -> Self {
        Self {
            cold: None,
            witness_used: 0,
        }
    }

    /// A scan that already spent `used` witness queries (the privileged
    /// budget-exhaustion cell drives production with a spent budget).
    #[cfg(test)]
    pub(crate) fn with_witness_used(used: u32) -> Self {
        Self {
            cold: None,
            witness_used: used,
        }
    }

    /// Witness queries this scan spent (the privileged cells assert the
    /// production budget spend exactly).
    #[cfg(test)]
    pub(crate) fn witness_used(&self) -> u32 {
        self.witness_used
    }
}

/// One scan's cold survivor: the member plus the minter Arc that keeps
/// its borrow alive. Dropped with the scan; never shared across scans.
pub(super) struct ProcColdMember {
    pub(super) pid: u32,
    pub(super) member: RetainedGroupMember,
    pub(super) _minter: Arc<PidPin>,
}

impl ScanIo for ProcScanIo {
    type Memory = File;

    fn open_maps(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        // The survivor's maps for a cold scan, not the dead leader's
        // empty ones; live scans see the ordinary open unchanged.
        if let Some(member) = self.cold_member_for(view.pid()) {
            return Ok(Box::new(member.open_maps()?));
        }
        view.with_filesystem(budget, |filesystem, _| Ok(filesystem.open_maps()))
            .map_err(std::io::Error::other)
            .and_then(|file| file.map(|file| Box::new(file) as Box<dyn Read>))
    }

    fn open_mem(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<File> {
        view.with_filesystem(budget, |filesystem, _| Ok(filesystem.open_memory()))
            .map_err(std::io::Error::other)?
    }

    /// The closing generation proof. A warm view proves it through the
    /// metered primitives, one debit (a stop poll plus one charged work
    /// unit) per native call: its mount namespace, then its generation.
    /// A view whose leader exited (now, shown by a missing namespace
    /// link, or earlier) takes only the cold retained-member proof, so
    /// there is one closing path and it never falls back to the warm
    /// leader route.
    fn final_generation(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        let mut refusal = None;
        let mut admit = || {
            if let Some(reason) = budget.stopped_now() {
                refusal = Some(reason);
                return false;
            }
            match budget.spend(1) {
                Ok(()) => true,
                Err(reason) => {
                    refusal = Some(reason);
                    false
                }
            }
        };
        let cold = if view.cold_filesystem_observed() {
            view.cold_closing_proof(&mut admit)
        } else {
            match view.metered_closing_proof(&mut admit) {
                None => None,
                Some(ClosingProof::Current) => Some(Ok(())),
                Some(ClosingProof::ColdTransition) => view.cold_closing_proof(&mut admit),
                Some(ClosingProof::Failed(reason)) => Some(Err(reason)),
            }
        };
        cold.unwrap_or_else(|| Err(refusal.unwrap_or(WORK_CEILING_REASON).into()))
    }

    fn range_identity(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        budget: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        // One range through the stashed survivor when this scan holds
        // it: sequential cold-scan proofs (zombie scans are rare). The
        // member re-proves birth and liveness itself, which subsumes
        // the pin check for a proved survivor.
        if let Some(member) = self.cold_member_for(view.pid()) {
            return Ok(member
                .stat_map_file(start, end)
                .map_err(std::io::Error::other));
        }
        view.with_filesystem(budget, |filesystem, budget| {
            Ok(filesystem
                .mapped_file_metadata(start, end, budget)
                .map(|metadata| {
                    use std::os::unix::fs::MetadataExt;
                    crate::discovery::identity::FileIdentity {
                        dev: metadata.dev(),
                        ino: metadata.ino(),
                    }
                }))
        })
    }

    fn range_identities(
        &mut self,
        view: &ProcessView,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<std::io::Result<crate::discovery::identity::FileIdentity>>, String> {
        // The cold survivor re-proves membership per range; zombie
        // scans are rare, so they keep the sequential reads.
        if self.cold_member_for(view.pid()).is_some() {
            return ranges
                .iter()
                .map(|&(start, end)| self.range_identity(view, start, end, budget))
                .collect();
        }
        // One filesystem proof brackets the whole group: `with_filesystem`
        // validates the pinned generation and mount namespace before
        // and after the batch, where the per-range path re-validated
        // around every range. The pidfd pin makes exit one-way, so a
        // mid-batch exit still fails the after-check; each range's
        // own stat and error are unchanged.
        view.with_filesystem(budget, |filesystem, budget| {
            Ok(ranges
                .iter()
                .map(|&(start, end)| {
                    filesystem
                        .mapped_file_metadata(start, end, budget)
                        .map(|metadata| {
                            use std::os::unix::fs::MetadataExt;
                            crate::discovery::identity::FileIdentity {
                                dev: metadata.dev(),
                                ino: metadata.ino(),
                            }
                        })
                })
                .collect())
        })
    }

    fn prove_original_file(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        self.prove_original_file_diagnosed(view, file, held, key, range, budget)
            .verdict
    }

    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        // Explicit userspace loads no BPF: the deep-scan witness stays
        // off with its named reason, spending neither budget nor query.
        if budget.explicit_userspace() {
            return WitnessOutcome {
                verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
                diagnosis: Some(WitnessDiagnosis {
                    stage: WitnessStage::ExplicitUserspace,
                }),
            };
        }
        // The per-scan budget spends before the run: a failed attempt
        // still spends, and exhaustion refuses without running. The
        // deep scan keeps its single trigger range; only the sweep
        // passes every refused range of the key.
        if self.witness_used >= OVERLAY_WITNESS_QUERIES_PER_SCAN {
            return WitnessOutcome {
                verdict: WitnessVerdict::Failed(WitnessFailure::BudgetExhausted),
                diagnosis: None,
            };
        }
        self.witness_used += 1;
        prove_original_file_diagnosed(view.pid(), file, held, key, &[range], budget)
    }

    fn lower_candidates(
        &mut self,
        view: &ProcessView,
        merged: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<PathBuf>, String> {
        // The target's own table through the retained view (never the
        // observer's): the mountpoints match the merged path there. The
        // lowerdir paths the table names resolve in the mounter's
        // namespace instead (see `open_lower_candidate`). A read failure
        // propagates with its exact text (a budget stop keeps its stop
        // for the continuation filters); only a normalization failure
        // names nothing.
        let mut mounts = MountTableCache::default();
        let ((), text) = view.open_then_cached_mountinfo(|_| Ok(()), &mut mounts, budget)?;
        let Some(normalized) = merged
            .to_str()
            .and_then(crate::discovery::identity::normalize_target_path)
        else {
            return Ok(Vec::new());
        };
        Ok(lower_candidates_from_mountinfo(
            text,
            Path::new(&normalized),
        ))
    }

    fn open_lower_candidate(
        &mut self,
        view: &ProcessView,
        candidate: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<File, String> {
        // Lowerdir paths are recorded at mount time in the mounter's
        // namespace — the observer's for every container runtime, shared
        // for loop mounts — so they open here, never under the target's
        // root (a container cannot see its own lowerdirs).
        let _ = (view, budget);
        open_object(candidate)
    }

    fn note_cold_member(&mut self, pid: u32, member: RetainedGroupMember, minter: Arc<PidPin>) {
        self.cold = Some(ProcColdMember {
            pid,
            member,
            _minter: minter,
        });
    }

    fn cold_member_for(&self, pid: u32) -> Option<&RetainedGroupMember> {
        self.cold
            .as_ref()
            .filter(|cold| cold.pid == pid)
            .map(|cold| &cold.member)
    }

    fn accepts_cold_member(&self) -> bool {
        true
    }
}

/// Failure of [`acquire_scan_maps`]: the refusal reason plus whether the
/// snapshot itself read successfully but carried no mappings — the shape a
/// kernel thread (and a zombie) always presents, classified at the initial
/// call site instead of refused outright.
pub(super) struct AcquireMapsError {
    pub(super) reason: String,
    pub(super) empty_snapshot: bool,
}

impl AcquireMapsError {
    pub(super) fn refused(reason: String) -> Self {
        Self {
            reason,
            empty_snapshot: false,
        }
    }

    pub(super) fn empty(reason: String) -> Self {
        Self {
            reason,
            empty_snapshot: true,
        }
    }
}

pub(super) fn acquire_scan_maps(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
) -> Result<Vec<MapEntry>, AcquireMapsError> {
    if let Some(reason) = budget.stopped_now() {
        return Err(AcquireMapsError::refused(reason.into()));
    }
    let reader = view
        .run_while_same(|| io.open_maps(view, budget))
        .map_err(AcquireMapsError::refused)?
        .map_err(|error| AcquireMapsError::refused(error.to_string()))?;
    budget
        .spend(1)
        .map_err(|error| AcquireMapsError::refused(error.to_owned()))?;
    read_and_parse_maps(reader, budget, || io.maps_now())
}

/// Read, limit-check and parse one maps snapshot: shared by the leader
/// maps read and the cold survivor-maps read, so both charge and
/// classify identically.
pub(super) fn read_and_parse_maps(
    reader: Box<dyn Read>,
    budget: &mut CaptureWorkBudget,
    maps_now: impl FnMut() -> Option<u64>,
) -> Result<Vec<MapEntry>, AcquireMapsError> {
    let (bytes, reasons) = read_maps_with_limits(
        reader,
        budget,
        MAX_MAPS_BYTES,
        MAX_MAP_ENTRIES,
        64 * 1024,
        maps_now,
    )
    .map_err(|error| AcquireMapsError::refused(error.to_string()))?;
    if let Some(reason) = reasons.first().copied().or(budget.stopped_now()) {
        return Err(AcquireMapsError::refused(reason.into()));
    }
    if bytes.is_empty() {
        // A successful 0-byte read: the kernel-thread/zombie shape, which
        // the initial call site classifies — never conflated with a
        // truncated snapshot.
        return Err(AcquireMapsError::empty(
            "empty or truncated /proc maps snapshot".into(),
        ));
    }
    if !bytes.ends_with(b"\n") {
        return Err(AcquireMapsError::refused(
            "empty or truncated /proc maps snapshot".into(),
        ));
    }
    // Parsing is charged independently of the single charged index construction.
    budget
        .spend(bytes.iter().filter(|byte| **byte == b'\n').count() as u64)
        .map_err(|error| AcquireMapsError::refused(error.to_owned()))?;
    let maps = parse_maps(&bytes).map_err(AcquireMapsError::refused)?;
    if maps.is_empty() {
        return Err(AcquireMapsError::refused(
            "empty /proc maps snapshot".into(),
        ));
    }
    Ok(maps)
}

/// Cold survivor maps for a zombie leader with one live survivor: mint
/// the survivor from the view's own pin (duplicated, never reopened by
/// number), stash it in the scan IO for this scan's later range proofs,
/// and return the survivor's maps. `None` on ANY refusal — dead group,
/// ambiguity, races, budget — so the caller falls through to the
/// existing exited path unchanged.
pub(super) fn acquire_cold_survivor_maps(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
) -> Option<Vec<MapEntry>> {
    if !crate::process::process_is_zombie(view.pid()) {
        return None;
    }
    // Scripted IOs never take the stash, so never mint a real member
    // for them: no real capture budget, no live-mint slot, and the
    // exited outcome stands. Production `ProcScanIo` is unaffected.
    if !io.accepts_cold_member() {
        return None;
    }
    let original = Arc::new(view.retained_pin().try_clone().ok()?);
    let minted = cold_admit_member(&original, budget).ok()?;
    io.note_cold_member(view.pid(), minted.member, minted.minter);
    io.cold_member_for(view.pid())?;
    let reader = view
        .run_while_same(|| io.open_maps(view, budget))
        .ok()?
        .ok()?;
    budget.spend(1).ok()?;
    read_and_parse_maps(reader, budget, || io.maps_now()).ok()
}

/// How a successfully read but empty initial maps snapshot classifies.
/// Only a positively identified kernel thread is verified absence;
/// everything unproven keeps the refusal.
pub(super) enum EmptyMapsClass {
    KernelThread,
    Refuse,
}

/// Classify an initial maps snapshot that read successfully but carried no
/// mappings.
///
/// A kernel thread has no user address space, so its `/proc/<pid>/maps`
/// always reads 0 bytes — verified absence (it can never call a
/// provider), not a refusal. Identification is positive only: the
/// `PF_KTHREAD` flag in `/proc/<pid>/stat` field 9, read under the same
/// pidfd/start-time generation pin as the maps read, so a recycled pid
/// can never be misclassified. A lost generation, or empty maps with no
/// kernel-thread flag and no executable (a zombie or an exiting process),
/// follows the exited path ([`exited_before_discovery`]): an error the
/// engine proves or keeps as loss, never an admitted scanned-absent view
/// and never a public refusal skip. Empty maps with an executable, an
/// unreadable or malformed stat, a stat from another generation, or any
/// other error keeps the refusal (fail closed).
pub(super) fn classify_empty_maps_snapshot(
    view: &ProcessView,
    io: &mut impl ScanIo,
) -> Result<EmptyMapsClass, String> {
    let stat = match view.run_while_same(|| io.stat_text(view)) {
        Err(_) => return Err(exited_before_discovery(view.pid())),
        Ok(Err(_)) => return Ok(EmptyMapsClass::Refuse),
        Ok(Ok(stat)) => stat,
    };
    let flags = match crate::process::stat_flags_from_stat_text(&stat) {
        Some(flags) => flags,
        None => return Ok(EmptyMapsClass::Refuse),
    };
    // Byte-level generation binding: the stat line must describe the
    // view's own pinned generation. Flags from a recycled pid — however
    // kernel-thread-shaped — refuse instead of classifying.
    let bound = crate::process::start_time_from_stat(&stat)
        .is_ok_and(|start| Some(start) == view.start_time());
    if !bound {
        return Ok(EmptyMapsClass::Refuse);
    }
    if flags & crate::process::PF_KTHREAD != 0 {
        return Ok(EmptyMapsClass::KernelThread);
    }
    // Not a kernel thread: only a missing executable (zombie/exiting)
    // follows the exited path; a live executable keeps the refusal.
    match view.run_while_same(|| io.exe_target(view)) {
        Err(_) => Err(exited_before_discovery(view.pid())),
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(exited_before_discovery(view.pid()))
        }
        Ok(_) => Ok(EmptyMapsClass::Refuse),
    }
}
