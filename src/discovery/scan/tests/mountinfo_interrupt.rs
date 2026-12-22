//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Sequential-reader robustness for the table readers: a hostile fd
//! that reports `Interrupted` forever must fail the mount-table
//! read (an unbounded probe cannot see the stall), and a lying fd
//! that over-reports its reads is clamped before its count sizes
//! any slice or charge — never a panic, never an overcount.

use super::*;

fn interrupted_steps(count: usize) -> Vec<ReaderStep> {
    let mut steps = Vec::new();
    for _ in 0..count {
        steps.push(ReaderStep::Error(std::io::ErrorKind::Interrupted));
    }
    steps.push(ReaderStep::Bytes(b"a b\n".to_vec()));
    steps.push(ReaderStep::Eof);
    steps
}

fn roomy_budget() -> CaptureWorkBudget {
    CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    })
}

/// A hundred first consecutive interrupts fail the mount-table read,
/// even with valid bytes waiting behind them: without the budget
/// the loop retries forever. Kills counter removal (the mutant
/// reads through and succeeds).
#[test]
fn mountinfo_reader_fails_a_hundred_first_consecutive_interrupts() {
    let mut hostile = RecordingReader::new(interrupted_steps(101));
    let mut budget = roomy_budget();
    let error = read_mountinfo_with(&mut hostile, &mut budget, 8, |_| None)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("cannot read mount table"),
        "the budget names the failed read: {error}"
    );
}

/// A hundred interrupts with bytes behind them still read: the
/// budget tolerates storms, it only refuses endless ones.
#[test]
fn mountinfo_reader_tolerates_a_hundred_interrupts() {
    let mut stormy = RecordingReader::new(interrupted_steps(100));
    let mut budget = roomy_budget();
    assert_eq!(
        read_mountinfo_with(&mut stormy, &mut budget, 8, |_| None).unwrap(),
        "a b\n"
    );
}

/// A reader that writes honestly but over-reports every count.
struct LyingReader {
    data: Vec<u8>,
    at: usize,
    over: usize,
}

impl std::io::Read for LyingReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.at >= self.data.len() {
            return Ok(0);
        }
        let honest = buffer.len().min(self.data.len() - self.at);
        buffer[..honest].copy_from_slice(&self.data[self.at..self.at + honest]);
        self.at += honest;
        Ok(honest + self.over)
    }
}

/// The mount-table read clamps a lying count: without the clamp the
/// over-report sizes a slice past the chunk and panics. The table is
/// a whole number of chunks, so every read fills its request and the
/// clamped table is exact (a short tail under a lying count is
/// unknowable bytes — the clamp bounds counts, it cannot invent
/// truth).
#[test]
fn mountinfo_reader_clamps_a_lying_count() {
    let lying = LyingReader {
        data: b"1 2\n3 4\n5 6\n7 8\n".to_vec(),
        at: 0,
        over: 100,
    };
    let mut budget = roomy_budget();
    assert_eq!(
        read_mountinfo_with(lying, &mut budget, 8, |_| None).unwrap(),
        "1 2\n3 4\n5 6\n7 8\n"
    );
}

/// The maps read clamps a lying count the same way.
#[test]
fn maps_reader_clamps_a_lying_count() {
    let lying = LyingReader {
        data: b"aa\nbb\ncc\ndd\n".to_vec(),
        at: 0,
        over: 100,
    };
    let mut budget = roomy_budget();
    let (bytes, _) = read_maps_with_limits(lying, &mut budget, 100, 10, 4, || None).unwrap();
    assert_eq!(bytes, b"aa\nbb\ncc\ndd\n");
}
