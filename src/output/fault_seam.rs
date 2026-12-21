//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/output.rs

use std::cell::{Cell, RefCell};

thread_local! {
    static ARMED_N: Cell<Option<usize>> = const { Cell::new(None) };
    static EMITTED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static LANDED: Cell<usize> = const { Cell::new(0) };
}

/// Arms the next report write to fail after landing N bytes;
/// disarms on drop.
pub(crate) struct Guard;

pub(crate) fn arm(n: usize) -> Guard {
    ARMED_N.with(|armed| armed.set(Some(n)));
    EMITTED.with(|emitted| emitted.replace(Vec::new()));
    LANDED.with(|landed| landed.set(0));
    Guard
}

impl Drop for Guard {
    fn drop(&mut self) {
        ARMED_N.with(|armed| armed.set(None));
        TRACE_ARMED.with(|armed| armed.set(None));
    }
}

pub(crate) fn take_armed() -> Option<usize> {
    ARMED_N.with(|armed| armed.take())
}

/// The complete bytes the producer emitted on the faulted write.
pub(crate) fn emitted() -> Vec<u8> {
    EMITTED.with(|emitted| emitted.borrow().clone())
}

pub(crate) fn record_emitted(bytes: &[u8]) {
    EMITTED.with(|emitted| emitted.replace(bytes.to_vec()));
}

/// Bytes the faulted write landed before failing.
pub(crate) fn landed() -> usize {
    LANDED.with(|landed| landed.get())
}

pub(crate) fn record_landed(n: usize) {
    LANDED.with(|landed| landed.set(n));
}

/// Which trace sink operation trips: the `n`-th (0-based)
/// handed write call, or the `n`-th flush call.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TraceFault {
    WriteN(usize),
    FlushN(usize),
}

thread_local! {
    static TRACE_ARMED: Cell<Option<TraceFault>> = const { Cell::new(None) };
    static TRACE_HANDED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static TRACE_CALLS: Cell<usize> = const { Cell::new(0) };
    static TRACE_FLUSH_CALLS: Cell<usize> = const { Cell::new(0) };
}

/// Arms the trace sink fault; disarms on drop.
pub(crate) fn arm_trace(fault: TraceFault) -> Guard {
    TRACE_ARMED.with(|armed| armed.set(Some(fault)));
    TRACE_HANDED.with(|handed| handed.replace(Vec::new()));
    TRACE_CALLS.with(|calls| calls.set(0));
    TRACE_FLUSH_CALLS.with(|calls| calls.set(0));
    Guard
}

/// Records handed bytes; true when this write must fail: the
/// fault trips on write call number N (0-based), so N in
/// {0, 1, mid, len-1} faults a distinct line write each and N=0
/// means no byte has ever landed. Under a flush arm writes
/// only record (the flush trips instead). Unarmed writes pass
/// through untouched.
pub(crate) fn trace_note_write(bytes: &[u8]) -> bool {
    TRACE_ARMED.with(|armed| match armed.get() {
        Some(TraceFault::WriteN(n)) => {
            let call = TRACE_CALLS.with(|calls| {
                let call = calls.get();
                calls.set(call + 1);
                call
            });
            TRACE_HANDED.with(|log| log.borrow_mut().extend_from_slice(bytes));
            call == n
        }
        Some(TraceFault::FlushN(_)) => {
            TRACE_HANDED.with(|log| log.borrow_mut().extend_from_slice(bytes));
            false
        }
        None => false,
    })
}

/// True when this flush must fail: the fault trips on flush
/// call number N (0-based), so a test can let the pre-tail
/// flush land and fail exactly the final one. Unarmed and
/// write-armed flushes pass through untouched.
pub(crate) fn trace_note_flush() -> bool {
    TRACE_ARMED.with(|armed| match armed.get() {
        Some(TraceFault::FlushN(n)) => {
            let call = TRACE_FLUSH_CALLS.with(|calls| {
                let call = calls.get();
                calls.set(call + 1);
                call
            });
            call == n
        }
        _ => false,
    })
}

/// Every byte handed to the trace sink, including the in-flight
/// input of the faulting write: the exact oracle for recovery.
pub(crate) fn trace_handed() -> Vec<u8> {
    TRACE_HANDED.with(|log| log.borrow().clone())
}
