//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tests of the internal balance and metadata checks.
use super::{
    CaptureWorkBudget, Debit, Fault, FileInput, Grant, Ledger, Purpose, Stamp, Stop, Work,
};
use crate::process::metered_io;
use std::fs::File;
use std::os::fd::AsRawFd;

#[test]
fn the_stamp_requires_a_regular_file_and_compares_every_field() {
    let f = File::open("/bin/sh").unwrap();
    let stat = metered_io::fstat(f.as_raw_fd(), &mut || true)
        .unwrap()
        .unwrap();
    let original = Stamp::from_stat(stat).unwrap();
    for case in 0..9 {
        let mut next = stat;
        match case {
            0 => next.st_mode = libc::S_IFDIR,
            1 => next.st_size = -1,
            2 => next.st_size = 0,
            3 => next.st_ino += 1,
            4 => next.st_ctime += 1,
            5 => next.st_ctime_nsec += 1,
            6 => next.st_dev += 1,
            7 => next.st_mtime += 1,
            _ => next.st_mtime_nsec += 1,
        }
        let result = Stamp::from_stat(next);
        if case < 2 {
            assert_eq!(result.unwrap_err(), Fault::Stamp)
        } else {
            assert_ne!(original, result.unwrap(), "{case}")
        }
    }
}

#[test]
fn underpaid_or_inconsistent_ledgers_cannot_finish() {
    for case in 0..6 {
        let mut b = CaptureWorkBudget::default();
        let mut r = FileInput::open(
            File::open("/bin/sh").unwrap(),
            &mut b,
            if case == 5 {
                Purpose::Snapshot
            } else {
                Purpose::Pin
            },
            &|| true,
        )
        .unwrap();
        match case {
            0 | 5 => r.ledger.moved += 1,
            1 => r.ledger.logical.hash.steps += 1,
            2 => r.ledger.paid += 1,
            3 => r.ledger.logical.hash.bytes += 1,
            _ => r.purpose = Purpose::Snapshot,
        }
        assert_eq!(
            r.advance(&mut b, &|| true).unwrap_err(),
            Stop::Refused(Fault::LostInput)
        );
        assert_eq!(b.file_reservations.bytes(), 0);
    }
    let mut budget = CaptureWorkBudget::default();
    let mut ledger = Ledger::default();
    let mut grant = Grant {
        budget: &mut budget,
        ledger: &mut ledger,
        current: &|| true,
    };
    assert_eq!(
        grant.pay(Debit::default(), 1).unwrap_err(),
        Stop::Refused(Fault::LostInput)
    );
    let mut debit = Debit::default();
    debit.hash.exhausted = true;
    debit.hash.bytes = 45;
    debit.table_bytes = 78;
    assert_eq!(grant.pay(debit, 0).unwrap(), 0);
    assert_eq!(ledger.logical, debit);
    assert_eq!(
        (
            ledger.paid,
            budget.work_units_count(),
            budget.attempted_io_bytes()
        ),
        (0, 0, 0)
    );
}

#[test]
fn partial_lifetime_and_success_have_separate_evidence() {
    use crate::discovery::scan::{IO_CEILING_REASON, ScanLimits};
    let mut b = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 500,
        total_bytes: 11,
    });
    let mut r = FileInput::open(
        File::open("/bin/sh").unwrap(),
        &mut b,
        Purpose::Snapshot,
        &|| true,
    )
    .unwrap();
    assert_eq!(
        r.advance(&mut b, &|| true).unwrap_err(),
        Stop::Yield(IO_CEILING_REASON)
    );
    let before = b.file_reservations.bytes();
    assert_eq!(r.start_pin(&b), Err(Fault::LostInput));
    assert_eq!(before, b.file_reservations.bytes());
    let mut fresh = CaptureWorkBudget::default();
    let mut other = FileInput::open(
        File::open("/bin/sh").unwrap(),
        &mut fresh,
        Purpose::Snapshot,
        &|| true,
    )
    .unwrap();
    let result = other.advance(&mut fresh, &|| true).unwrap();
    assert_eq!(other.start_pin(&b), Err(Fault::LostInput));
    assert_eq!(before, b.file_reservations.bytes());
    drop(result);
    drop(r);
    assert_eq!(
        (b.file_reservations.bytes(), fresh.file_reservations.bytes()),
        (0, 0)
    );
    other.start_pin(&fresh).unwrap();
    assert_eq!(other.start_pin(&fresh), Err(Fault::LostInput));
}
