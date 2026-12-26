//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The calls that still stand in the event ring when a recording of key
//! operations is ended by force. They are counted and named, not worked
//! through: the state they belong to is given up at the same moment.

use super::*;
use crate::events::{BoundedRecordSource, EventDrain};
use p11scope_ebpf_common::MAX_DESCRIPTORS;
use p11scope_ebpf_common::object_journal::JournalRecord;
use p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
use std::cell::RefCell;
use std::ops::ControlFlow;

/// How long the last hooks may take to write what they began.
const QUIET_WAIT: Duration = Duration::from_millis(200);
/// How long the ring is read: a full one takes a fraction of this.
const READ_WAIT: Duration = Duration::from_secs(1);
/// Records between two looks at the clock.
const QUANTUM: usize = 4096;

#[derive(Debug, Clone, Default)]
pub(crate) struct UnreadCalls {
    /// By the program image that made them, zero when it is not known.
    pub(crate) images: BTreeMap<(u64, u64), u64>,
    /// The end of the ring was not reached, so there may be more.
    pub(crate) more: bool,
}

/// Count the calls from the reader's place up to `stop`.
pub(crate) fn count_unread_calls<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    table: Option<&[ObjectDescriptorWire; MAX_DESCRIPTORS as usize]>,
    stop: usize,
    until: Instant,
) -> UnreadCalls {
    let images = RefCell::new(BTreeMap::new());
    let count = |event: &p11scope_ebpf_common::Event| {
        if event.event_type == p11scope_ebpf_common::event_type::CALL {
            let image = (event.image.task_cookie, event.image.exec_id);
            *images.borrow_mut().entry(image).or_insert(0u64) += 1;
        }
        ControlFlow::Continue(())
    };
    let malformed = drain.malformed();
    let reached = loop {
        let polled = match table {
            // With key histories a call stands in the ring as its beginning
            // and its end; the end has the whole call.
            Some(rows) => crate::events::poll_dispatched_records_to_position(
                drain,
                stop,
                Some(QUANTUM),
                rows,
                |record| count(&record.base.event),
                |record| match record {
                    JournalRecord::End(end) => {
                        crate::events::project_journal_end_payload(&end, rows)
                            .map_or(ControlFlow::Continue(()), |call| count(&call.base.event))
                    }
                    _ => ControlFlow::Continue(()),
                },
            ),
            None => crate::events::poll_records_to_position(drain, stop, Some(QUANTUM), |record| {
                count(&record.event)
            }),
        };
        match polled {
            Ok((_, true)) if crate::clock::now() < until => {}
            Ok((later, backlog)) => break !later && !backlog,
            Err(_) => break false,
        }
    };
    UnreadCalls {
        images: images.into_inner(),
        more: !reached || drain.malformed() != malformed,
    }
}

impl AttestedSemanticLane {
    /// THE step before every forced end: count what the ring still holds
    /// among the collected calls, and leave it to the next finalize, which
    /// counts it as shed and names it. Nobody reads the ring after this.
    pub(super) fn give_up_unread_calls(&mut self) {
        let unread = self.read_unread_calls();
        let calls = unread.images.values().sum();
        if let Some(live) = self.live.as_mut() {
            live.tally.note_collected(calls);
        }
        #[cfg(test)]
        if let Some(scripted) = self.posed.scripted_stop_counts.as_mut() {
            scripted.collected_calls += calls;
        }
        self.shed.stash_oversized(DroppedCalls {
            unread,
            ..DroppedCalls::default()
        });
    }

    fn read_unread_calls(&mut self) -> UnreadCalls {
        #[cfg(test)]
        if let Some(test) = self.sub.test_io.as_mut() {
            return test.read_unread_calls();
        }
        let Some(live) = self.live.as_mut() else {
            return UnreadCalls::default();
        };
        let session = &mut live.session;
        session.stop_gate().request_stop();
        let quiet_by = crate::clock::now() + QUIET_WAIT;
        let quiet = loop {
            if session.stop_gate().quiescent() {
                break true;
            }
            if crate::clock::now() >= quiet_by {
                break false;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let unreadable = UnreadCalls {
            more: true,
            ..UnreadCalls::default()
        };
        let Ok(at) = session.event_drain_positions() else {
            return unreadable;
        };
        let Ok((drain, table)) = session.event_drain_with_object_table() else {
            return unreadable;
        };
        let until = crate::clock::now() + READ_WAIT;
        let mut unread = count_unread_calls(drain, table, at.producer, until);
        unread.more |= !quiet;
        unread
    }
}
