//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded-read differential rows: interrupt/error/storm/clamp readers
//! against the frozen `oracle_read` pass loop (`super`). Split out of
//! `differential_mountinfo.rs` so the suite stays under its size cap.

use super::oracle_read;
use super::{Adapter, ScriptReader};
use scopekit_procfs::mountinfo as procfs;
use std::io::Read;

#[test]
fn interrupt_and_error_readers_match() {
    let row = "23 1 8:1 / / rw - ext4 /dev/sda1 rw\n".as_bytes().repeat(5);
    for mode in [0u8, 1, 2] {
        let script = oracle_read::FakeBudget {
            units_left: u64::MAX,
            spend_reason: oracle_read::WORK_CEILING_REASON,
            stop: None,
            window_left: u64::MAX,
            window_err: false,
            leg: u64::MAX,
            policy: oracle_read::Policy::Inventory,
            scan_stop: None,
            recorded: 0,
            spent: 0,
        };
        let mut oracle_budget = script.clone();
        let oracle_out = oracle_read::read_mountinfo_with(
            ScriptReader::new(&row, mode),
            &mut oracle_budget,
            64,
            |_: &mut oracle_read::FakeBudget| None,
        );
        let mut port_budget = Adapter {
            inner: script,
            deadline_after: None,
            deadline_reason: "",
        };
        let port_out = procfs::read_mountinfo_with(
            ScriptReader::new(&row, mode),
            &mut port_budget,
            64,
            Adapter::deadline,
        );
        match (oracle_out, port_out) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "mode {mode}"),
            (Err(a), Err(b)) => assert_eq!(a, b.to_string(), "mode {mode}"),
            (a, b) => panic!("mode {mode} split: {a:?} vs {b:?}"),
        }
    }
}

/// A reader that only interrupts: the bounded pass must stop at the
/// consecutive-interrupt cap on both sides instead of spinning, and
/// an over-reporting reader must clamp to its offer on both sides.
#[test]
fn interrupt_storm_and_overreport_readers_match() {
    // End-of-file waits behind the storm: without the cap the
    // read would reach it and complete empty, so the refusal
    // below is the cap's own doing, not a hang.
    struct InterruptThenData {
        faults: u32,
        at: usize,
        data: Vec<u8>,
    }
    impl Read for InterruptThenData {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.faults > 0 {
                self.faults -= 1;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "hostile",
                ));
            }
            let n = (self.data.len() - self.at).min(out.len());
            out[..n].copy_from_slice(&self.data[self.at..self.at + n]);
            self.at += n;
            Ok(n)
        }
    }
    struct OverReport {
        data: Vec<u8>,
        sent: bool,
    }
    impl Read for OverReport {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.sent {
                return Ok(0);
            }
            self.sent = true;
            let n = self.data.len().min(out.len());
            out[..n].copy_from_slice(&self.data[..n]);
            Ok(out.len() + 10)
        }
    }
    fn script() -> oracle_read::FakeBudget {
        oracle_read::FakeBudget {
            units_left: u64::MAX,
            spend_reason: oracle_read::WORK_CEILING_REASON,
            stop: None,
            window_left: u64::MAX,
            window_err: false,
            leg: u64::MAX,
            policy: oracle_read::Policy::Inventory,
            scan_stop: None,
            recorded: 0,
            spent: 0,
        }
    }

    // Storm: both sides refuse at the cap with the same text and
    // spend (one unit per attempted read, cap + 1 attempts).
    let mut oracle_budget = script();
    let oracle_out = oracle_read::read_mountinfo_with(
        InterruptThenData {
            faults: 101,
            at: 0,
            data: Vec::new(),
        },
        &mut oracle_budget,
        64,
        |_: &mut oracle_read::FakeBudget| None,
    );
    let mut port_budget = Adapter {
        inner: script(),
        deadline_after: None,
        deadline_reason: "",
    };
    let port_out = procfs::read_mountinfo_with(
        InterruptThenData {
            faults: 101,
            at: 0,
            data: Vec::new(),
        },
        &mut port_budget,
        64,
        Adapter::deadline,
    );
    assert_eq!(
        oracle_out,
        Err("cannot read mount table: hostile".to_string())
    );
    assert_eq!(
        port_out.unwrap_err().to_string(),
        "cannot read mount table: hostile"
    );
    assert_eq!(oracle_budget.spent, 101, "oracle attempts to the cap");
    assert_eq!(port_budget.inner.spent, 101, "port attempts to the cap");

    // Over-report: both sides clamp to the 1024-byte offer, record
    // exactly that, and agree on the outcome.
    let row = "23 1 8:1 / / rw - ext4 /dev/sda1 rw\n".as_bytes().repeat(5);
    let mut oracle_budget = script();
    let oracle_out = oracle_read::read_mountinfo_with(
        OverReport {
            data: row.clone(),
            sent: false,
        },
        &mut oracle_budget,
        1024,
        |_: &mut oracle_read::FakeBudget| None,
    );
    let mut port_budget = Adapter {
        inner: script(),
        deadline_after: None,
        deadline_reason: "",
    };
    let port_out = procfs::read_mountinfo_with(
        OverReport {
            data: row,
            sent: false,
        },
        &mut port_budget,
        1024,
        Adapter::deadline,
    );
    match (oracle_out, port_out) {
        (Ok(a), Ok(b)) => assert_eq!(a, b, "over-report bytes"),
        (Err(a), Err(b)) => assert_eq!(a, b.to_string(), "over-report err"),
        (a, b) => panic!("over-report split: {a:?} vs {b:?}"),
    }
    assert_eq!(oracle_budget.recorded, 1024, "oracle clamped record");
    assert_eq!(port_budget.inner.recorded, 1024, "port clamped record");
}
