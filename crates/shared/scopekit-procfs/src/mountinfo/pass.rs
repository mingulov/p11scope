//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-procfs/src/mountinfo.rs

use super::*;

/// Scan `progress.table[progress.scanned..]` (freshly appended bytes or a
/// parked tail): validate UTF-8 incrementally, charge 64-line strides and
/// 8 KiB byte strides with stop polls between them, and advance the
/// cursor past every scanned byte. A stop returns it through `stop`
/// (parked, or refused for terminal stops) with the cursor and stride
/// meters persisted; the next pass resumes the stride checks exactly
/// where this one stopped, so every line charges exactly once. Invalid
/// bytes refuse at their exact position. `Continue(())` scanned the
/// whole range; `Break(outcome)` is the pass's return value.
pub(super) fn scan_mountinfo_segment<B: MountTableBudget>(
    progress: &mut MountinfoProgress,
    budget: &mut B,
    deadline: &mut impl FnMut(&mut B) -> Option<&'static str>,
    stop: &impl Fn(&'static str) -> Result<MountinfoStep, MountReadError>,
) -> std::ops::ControlFlow<Result<MountinfoStep, MountReadError>> {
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
            return Break(Err(MountReadError::InvalidUtf8 { byte: at }));
        }
        if progress.pending_lines == MOUNTINFO_STRIDE {
            if progress
                .observed_lines
                .checked_add(progress.lines_charged)
                .and_then(|lines| lines.checked_add(MOUNTINFO_STRIDE))
                .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
            {
                return Break(Err(MountReadError::EntryCeiling));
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
        #[cfg(any(test, feature = "test-hook"))]
        test_hook::BYTES.with(|counter| counter.set(counter.get() + 1));
        progress.encoding = probe;
        progress.byte_stride_used += 1;
        progress.scanned += 1;
        if byte == b'\n' {
            #[cfg(any(test, feature = "test-hook"))]
            test_hook::NEWLINES.with(|counter| counter.set(counter.get() + 1));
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
pub(super) fn drain_mountinfo_segment<B: MountTableBudget>(
    progress: &mut MountinfoProgress,
    budget: &mut B,
    stop: &impl Fn(&'static str) -> Result<MountinfoStep, MountReadError>,
    bound: MountinfoBound,
    leg: u64,
    pass_start: usize,
    table_cap: u64,
) -> std::ops::ControlFlow<Result<MountinfoStep, MountReadError>> {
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
        return Break(Err(MountReadError::EntryCeiling));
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
            Break(Err(MountReadError::EntryCeiling))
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
            return Break(Err(MountReadError::EntryCeiling));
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
            return Break(Err(MountReadError::EntryCeiling));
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
        return Break(Err(MountReadError::ByteCeiling));
    }
    let Some(next_lines) = progress.observed_lines.checked_add(progress.lines_charged) else {
        return Break(Err(MountReadError::EntryCeiling));
    };
    if next_lines > MAX_MOUNTINFO_ENTRIES {
        return Break(Err(MountReadError::EntryCeiling));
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

pub(super) fn read_mountinfo_pass<R: Read, B: MountTableBudget>(
    mut reader: R,
    budget: &mut B,
    chunk_size: usize,
    mut deadline: impl FnMut(&mut B) -> Option<&'static str>,
    progress: &mut MountinfoProgress,
    bound: MountinfoBound,
) -> Result<MountinfoStep, MountReadError> {
    // The mount table is bounded by the per-object leg and the
    // absolute byte cap together: the bound is min(per_object, 64 MiB)
    // per pass, never raised. A table larger than the leg resumes
    // across passes (resumable reads), never takes a bigger single
    // bound. A zero leg admits nothing.
    let leg = budget.per_object_bytes();
    if leg.min(MAX_MOUNTINFO_BYTES) == 0 {
        return Err(MountReadError::ByteCeiling);
    }
    let table_cap = match bound {
        MountinfoBound::OneShot => leg.min(MAX_MOUNTINFO_BYTES),
        MountinfoBound::Resumable => MAX_MOUNTINFO_BYTES,
    };
    let pass_start = progress.table.len();
    // Budget stops heal: a resumable read keeps its progress and parks,
    // a one-shot read refuses as before. Only the controller-named
    // healable stops park; every other stop refuses even
    // when resumable, so a terminal stop never holds the slot.
    let stop = |reason: &'static str| match bound {
        MountinfoBound::OneShot => Err(MountReadError::Stopped(MountStopReason(reason))),
        MountinfoBound::Resumable if mountinfo_stop_parks(reason) => {
            Ok(MountinfoStep::Stopped(MountStopReason(reason)))
        }
        MountinfoBound::Resumable => Err(MountReadError::Stopped(MountStopReason(reason))),
    };

    use std::ops::ControlFlow::Break;
    let mut chunk = vec![0; chunk_size.max(1)];
    let mut chunk_read = crate::mountinfo_io::ChunkReads::default();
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

        let capture_left = budget.remaining_window_io();
        if capture_left == 0 {
            budget.note_io_stop();
            return stop(MOUNTINFO_IO_STOP);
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
            return Err(MountReadError::ByteCeiling);
        }
        if let Err(reason) = budget.spend(1) {
            return stop(reason);
        }

        let read = chunk_read
            .read(&mut reader, &mut chunk, wanted)
            .map_err(MountReadError::Io)?;
        let Some(read) = read else { continue };
        budget.record_io(read);
        if read == 0 {
            if let Some(reason) = deadline(budget) {
                return stop(reason);
            }
            // The table ends here: the incremental validator must be at
            // a character boundary, else the table ends mid-sequence.
            if !progress.encoding.complete() {
                return Err(MountReadError::IncompleteUtf8);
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
                .map_err(MountReadError::InvalidTail);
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
            .ok_or(MountReadError::ByteCeiling)?;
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
