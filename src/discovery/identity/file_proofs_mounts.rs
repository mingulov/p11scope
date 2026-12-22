//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;

/// The mount-id row for one exact mount id, scanned in INV-2 strides
/// of at most [`MOUNTINFO_STRIDE`] lines per credit with a stop poll
/// between strides: a whole-table scan would charge nothing and answer
/// nothing until the end. Each row is spent before it is visited, so
/// refusal precedes the work it refuses. Row bytes are scanned in
/// [`MOUNTINFO_BYTE_STRIDE`] byte strides with a stop poll before
/// looking past each boundary, so one row credit never covers a whole
/// long row. Returns the matched row on an exact mount-id match,
/// `Ok(None)` when the table does not name the id, and `Err` on
/// budget refusal or stop.
pub(super) fn scan_mount_table_for_row_with<'table>(
    table: &'table str,
    mount_id: &str,
    budget: &mut CaptureWorkBudget,
    mut stop: impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
) -> Result<Option<&'table str>, String> {
    // Byte-offset cursor with `str::lines` row shapes (split at
    // `\n`, one trailing `\r` stripped, a final partial yielded
    // once): emptiness is O(1), so each row credit is spent before
    // its bytes are scanned. An iterator lookahead would scan the
    // row to its terminator before the spend.
    let bytes = table.as_bytes();
    let mut offset = 0usize;
    let mut first_stride = true;
    // INV-2 byte strides (reader precedent): at most 8 KiB scanned
    // per byte credit, with a stop poll before looking past each
    // boundary, so a stop landing mid-row refuses without scanning
    // the rest. The byte meter is cumulative across rows, so a table
    // of many short rows totalling past 8 KiB charges one byte credit
    // per additional 8 KiB; a single short row never reaches the
    // boundary.
    let mut byte_stride_used = 0usize;
    loop {
        if !first_stride {
            if let Some(reason) = budget.stopped_reason() {
                return Err(reason.into());
            }
            if let Some(reason) = stop(budget) {
                return Err(reason.into());
            }
        }
        first_stride = false;
        // INV-2: each row is spent before it is scanned, so an
        // exhausted allowance refuses without examining any row byte.
        // Row-spend totals match the old post-stride spend exactly,
        // including the full first stride after an early match (no
        // later stride is read, charged, or stop-polled); byte strides
        // add at most one credit per 8 KiB scanned (cumulative).
        let mut stride_rows = 0usize;
        let mut found = None;
        for _ in 0..MOUNTINFO_STRIDE {
            if offset >= bytes.len() {
                break;
            }
            budget.spend(1).map_err(str::to_string)?;
            stride_rows += 1;
            #[cfg(test)]
            EXACT_ROWS_VISITED.with(|counter| counter.set(counter.get() + 1));
            let start = offset;
            while offset < bytes.len() && bytes[offset] != b'\n' {
                if byte_stride_used == MOUNTINFO_BYTE_STRIDE {
                    budget.spend(1).map_err(str::to_string)?;
                    byte_stride_used = 0;
                    if let Some(reason) = budget.stopped_reason() {
                        return Err(reason.into());
                    }
                    if let Some(reason) = stop(budget) {
                        return Err(reason.into());
                    }
                }
                #[cfg(test)]
                EXACT_BYTES_SCANNED.with(|counter| counter.set(counter.get() + 1));
                byte_stride_used += 1;
                offset += 1;
            }
            let end = offset;
            if offset < bytes.len() {
                if byte_stride_used == MOUNTINFO_BYTE_STRIDE {
                    budget.spend(1).map_err(str::to_string)?;
                    byte_stride_used = 0;
                    if let Some(reason) = budget.stopped_reason() {
                        return Err(reason.into());
                    }
                    if let Some(reason) = stop(budget) {
                        return Err(reason.into());
                    }
                }
                #[cfg(test)]
                EXACT_BYTES_SCANNED.with(|counter| counter.set(counter.get() + 1));
                #[cfg(test)]
                EXACT_NEWLINES_SCANNED.with(|counter| counter.set(counter.get() + 1));
                byte_stride_used += 1;
                offset += 1;
            }
            let mut row = &table[start..end];
            if let Some(stripped) = row.strip_suffix('\r') {
                row = stripped;
            }
            if found.is_none() {
                let mut fields = row.split_ascii_whitespace();
                if fields.next() == Some(mount_id) {
                    found = Some(row);
                }
            }
        }
        if let Some(row) = found {
            return Ok(Some(row));
        }
        if stride_rows < MOUNTINFO_STRIDE {
            return Ok(None);
        }
    }
}

/// [`mapping_file_key_in_mountinfo`] with the exact-id scan metered:
/// the table is walked in [`MOUNTINFO_STRIDE`]-line credits with stop
/// polls between strides, and only the matched row reaches the shared
/// parser — so the parse and every error string stay the shared
/// implementation's, while no whole-table scan runs uncharged. One
/// credit covers the fdinfo row, one the delegate's bounded re-read.
/// The delegate input is truncated to one [`MOUNTINFO_BYTE_STRIDE`]
/// on a character boundary: the shared parser reads only the early
/// device field, so a long mountpoint never makes its whole-row
/// re-read exceed the delegate credit. INV-2: the fdinfo credit is
/// spent before the fdinfo read, so an exhausted allowance refuses
/// without issuing any I/O.
pub(super) fn mapping_file_key_in_mountinfo_metered_with(
    file: &std::fs::File,
    mountinfo: &str,
    budget: &mut CaptureWorkBudget,
    stop: impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
) -> Result<MappingFileKey, String> {
    budget.spend(1).map_err(str::to_string)?;
    #[cfg(test)]
    METERED_FDINFO_CALLS.with(|counter| counter.set(counter.get() + 1));
    let mount_id = fd_mount_id(file)?;
    let row = scan_mount_table_for_row_with(mountinfo, &mount_id, budget, stop)?;
    budget.spend(1).map_err(str::to_string)?;
    // Bound the delegate's whole-row re-read to its one credit: the
    // device field sits in the row prefix, so truncating a long row
    // keeps the parse while the over-long tail (mountpoint, options)
    // the parser never reads is not re-scanned.
    let bounded = row.map(|matched| {
        if matched.len() <= MOUNTINFO_BYTE_STRIDE {
            return matched;
        }
        let mut end = MOUNTINFO_BYTE_STRIDE;
        while !matched.is_char_boundary(end) {
            end -= 1;
        }
        &matched[..end]
    });
    #[cfg(test)]
    DELEGATE_ROW_LEN.with(|counter| {
        counter.set(bounded.map(|matched| matched.len() as u64).unwrap_or(0));
    });
    // An unmatched id resolves against the empty table, which the
    // shared parser refuses with its exact missing-mount error — no
    // error string is duplicated here.
    mapping_file_key_in_mountinfo(file, bounded.unwrap_or(""))
}

pub(super) fn identity_of_in_mountinfo(
    file: &std::fs::File,
    mountinfo: &str,
    budget: &mut CaptureWorkBudget,
) -> Result<MappingFileKey, String> {
    mapping_file_key_in_mountinfo_metered_with(
        file,
        mountinfo,
        budget,
        CaptureWorkBudget::check_deadline_now,
    )
    .map_err(|error| format!("mapping identity unavailable: {error}"))
}

/// The retry half of the rule above, given the first resolution's result.
/// The re-read receives the budget, so the retry's table open and the
/// second resolution charge the same allowance as the first. A
/// healable stop during the re-read preempts the first error: the
/// stop is transient-global and must wait. A named pool park refusal
/// preempts too: the fresh table was never consulted, so the stale
/// missing-mount claim is unverified and the transient-global refusal
/// must wait instead. Any other re-read failure keeps today's first
/// error unchanged.
pub(super) fn reread_on_missing_mount(
    first: Result<MappingFileKey, String>,
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
    reread: impl FnOnce(&mut CaptureWorkBudget) -> Result<String, String>,
) -> Result<MappingFileKey, String> {
    match first {
        Err(error) if is_missing_mount_id_error(&error) => match reread(budget) {
            Ok(fresh) => identity_of_in_mountinfo(file, &fresh, budget),
            Err(stop) if mountinfo_detail_is_healable_stop(&stop) => Err(stop),
            Err(refused) if mountinfo_detail_is_park_refusal(&refused) => Err(refused),
            Err(_) => Err(error),
        },
        outcome => outcome,
    }
}
