//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/bracket.rs
//! Sub-stage wall time inside one member scan, accumulated per
//! thread only while `P11SCOPE_STAGE_TIMINGS=1` (the same gate as
//! the stage readout): [maps, open+key guard, held+range guard,
//! provider facts, snapshot reads, table/interface detection].
//! Busy-host diagnosis only; never rendered in any document.
use std::cell::Cell;
use std::time::Instant;

thread_local! {
    static TOTALS: Cell<[u64; 6]> = const { Cell::new([0; 6]) };
    static ENABLED: Cell<Option<bool>> = const { Cell::new(None) };
}

pub(crate) fn enabled() -> bool {
    ENABLED.with(|flag| {
        flag.get().unwrap_or_else(|| {
            let on = crate::inspect_system::stage_timings_requested();
            flag.set(Some(on));
            on
        })
    })
}

pub(crate) fn add(bucket: usize, start: Instant) {
    if !enabled() {
        return;
    }
    TOTALS.with(|totals| {
        let mut values = totals.get();
        let spent = u64::try_from(crate::clock::elapsed(&start).as_nanos()).unwrap_or(u64::MAX);
        values[bucket] = values[bucket].saturating_add(spent);
        totals.set(values);
    });
}

pub(crate) fn take() -> [u64; 6] {
    TOTALS.with(|totals| totals.replace([0; 6]))
}
