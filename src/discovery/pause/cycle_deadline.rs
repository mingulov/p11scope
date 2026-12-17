//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/pause.rs
//!
//! Cycle-deadline test with its record helper. Lives outside the
//! parent ratchet row; included via `mod`.

use super::{
    DiscoveryItem, MSG_PAUSE_CAUSAL_DEADLINE, TimedItem, cycle_deadline, validate_received,
};
use p11scope_ebpf_common::{
    DISCOVERY_KIND_EXEC, DISCOVERY_STATUS_COALESCED_NO_HELPER, DiscoveryRecord,
};

#[test]
fn fixed_cycle_deadline_is_500ms_and_bounds_are_inclusive() {
    assert_eq!(cycle_deadline(10), Ok(500_000_010));
    assert_eq!(
        cycle_deadline(u64::MAX),
        Err("pause deadline overflow".into())
    );

    let deadline = 500_000_010;
    let received = TimedItem {
        before_ns: deadline,
        after_ns: deadline,
        item: DiscoveryItem::Record(record(10, 0, false)),
        terminal_batch: None,
    };
    assert!(validate_received(&received, 10, deadline).is_ok());
    let late = TimedItem {
        before_ns: deadline + 1,
        after_ns: deadline + 1,
        item: DiscoveryItem::Record(record(10, 0, false)),
        terminal_batch: None,
    };
    assert_eq!(
        validate_received(&late, 10, deadline),
        Err(MSG_PAUSE_CAUSAL_DEADLINE.into())
    );
}

pub(super) fn record(ts: u64, rc: i64, coalesced: bool) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = ts;
    record.pid_tgid = 41u64 << 32;
    record.kind = DISCOVERY_KIND_EXEC;
    record.send_signal_rc = rc;
    if coalesced {
        record.status_flags = DISCOVERY_STATUS_COALESCED_NO_HELPER;
    }
    record
}
