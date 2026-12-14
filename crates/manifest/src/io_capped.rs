//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! One capped positioned-read loop for every table read: short reads
//! loop to a full buffer, a lying reader is clamped to what it was
//! offered (never a panic, never an overcount), and past
//! [`MAX_CONSECUTIVE_INTERRUPTED_READS`] consecutive interrupts
//! without progress the read fails instead of spinning.

/// Bound on consecutive interrupted reads without progress: 100.
/// Transient signals interrupt a handful of calls; a reader that
/// reports `Interrupted` a hundred times running — a hostile reader
/// or a signal storm — fails the read instead of spinning forever.
/// The count resets on every byte read.
pub const MAX_CONSECUTIVE_INTERRUPTED_READS: u32 = 100;

/// Fill `buf` from positioned reads starting at `offset`. Returns
/// `(moved, None)` on a clean stop (a full buffer or end-of-file)
/// and `(moved, Some(error))` on a terminal error, so refusals
/// charge exactly what moved. `moved` never exceeds what the reader
/// was offered: counts are clamped before they size any split.
pub fn loop_read_capped_at(
    mut buf: &mut [u8],
    mut offset: u64,
    mut read_at: impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
) -> (usize, Option<std::io::Error>) {
    let mut done = 0usize;
    let mut interrupted = 0u32;
    while !buf.is_empty() {
        match read_at(buf, offset) {
            Ok(0) => break,
            Ok(read) => {
                interrupted = 0;
                let read = read.min(buf.len());
                done += read;
                let (_, rest) = buf.split_at_mut(read);
                buf = rest;
                offset = offset.saturating_add(read as u64);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                interrupted += 1;
                if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return (done, Some(error));
                }
            }
            Err(error) => return (done, Some(error)),
        }
    }
    (done, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interrupted() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::Interrupted, "hostile")
    }

    #[test]
    fn capped_loop_tolerates_a_hundred_interrupts_then_reads() {
        let mut faults = 100u32;
        let (moved, error) = loop_read_capped_at(&mut [0u8; 8], 0, |slot, _| {
            if faults > 0 {
                faults -= 1;
                return Err(interrupted());
            }
            slot.fill(0xA5);
            Ok(slot.len())
        });
        assert!(error.is_none(), "a hundred interrupts retry");
        assert_eq!(moved, 8);
    }

    #[test]
    fn capped_loop_fails_the_hundred_first_consecutive_interrupt() {
        // Valid bytes wait behind the storm: without the budget the
        // loop reads through and succeeds, so a removed counter fails
        // here instead of hanging.
        let mut faults = 101u32;
        let (moved, error) = loop_read_capped_at(&mut [0u8; 8], 0, |slot, _| {
            if faults > 0 {
                faults -= 1;
                return Err(interrupted());
            }
            slot.fill(0xA5);
            Ok(slot.len())
        });
        assert_eq!(moved, 0);
        let error = error.expect("the 101st consecutive interrupt fails");
        assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
    }

    #[test]
    fn capped_loop_resets_its_count_on_progress() {
        // A hundred interrupts, one byte, a hundred more: progress
        // between storms keeps the read alive.
        let mut calls = 0u32;
        let (moved, error) = loop_read_capped_at(&mut [0u8; 2], 0, |slot, _| {
            calls += 1;
            if calls <= 100 || (102..=201).contains(&calls) {
                return Err(interrupted());
            }
            slot[0] = 0xA5;
            Ok(1)
        });
        assert!(error.is_none(), "progress resets the count");
        assert_eq!(moved, 2);
    }

    #[test]
    fn capped_loop_clamps_a_lying_reader() {
        // Ten bytes offered, a hundred reported: the split and the
        // count see ten, never a panic nor an overcount.
        let (moved, error) = loop_read_capped_at(&mut [0u8; 10], 0, |slot, _| {
            slot.fill(0xA5);
            Ok(slot.len() + 90)
        });
        assert!(error.is_none());
        assert_eq!(moved, 10);
    }

    #[test]
    fn capped_loop_reports_partial_progress_with_the_error() {
        let mut calls = 0u32;
        let (moved, error) = loop_read_capped_at(&mut [0u8; 8], 0, |slot, _| {
            calls += 1;
            if calls == 1 {
                slot[..4].fill(0xA5);
                return Ok(4);
            }
            Err(std::io::Error::other("torn page"))
        });
        assert_eq!(moved, 4, "refusals charge what moved");
        assert!(error.is_some());
    }

    #[test]
    fn capped_loop_advances_the_offset_by_clamped_counts() {
        let mut seen = Vec::new();
        let mut calls = 0u32;
        let (moved, error) = loop_read_capped_at(&mut [0u8; 6], 100, |slot, offset| {
            seen.push(offset);
            calls += 1;
            // A short read, then a lying over-report: the next
            // offset advances by what moved, not what was claimed.
            let take = if calls == 1 { 2 } else { slot.len() + 50 };
            let fill = take.min(slot.len());
            slot[..fill].fill(0xA5);
            Ok(take)
        });
        assert!(error.is_none());
        assert_eq!(moved, 6);
        assert_eq!(seen, [100, 102]);
    }
}
