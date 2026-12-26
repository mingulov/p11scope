//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The last reading of an event ring that its lane did not read to the end:
//! it ends by force, or its own last reading was cut short. The calls are
//! only taken: what the report cannot tell of them is told as one number when
//! it is closed.

use super::*;
use crate::events::{BoundedRecordSource, EventDrain};
use crate::run::{StopGateLike, StopState, quiesce_with};
use p11scope_ebpf_common::MAX_DESCRIPTORS;
use p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
use std::ops::ControlFlow;

/// How long the last hooks may take to write what they began.
const QUIET_WAIT: Duration = Duration::from_millis(200);
/// How long the ring is read: a full one takes a fraction of this.
const READ_WAIT: Duration = Duration::from_secs(1);
/// Records between two looks at the clock.
const QUANTUM: usize = 4096;

/// Take every record up to `stop`. False when some of them may still stand
/// there or could not be decoded.
pub(crate) fn read_to_end<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    table: Option<&[ObjectDescriptorWire; MAX_DESCRIPTORS as usize]>,
    stop: usize,
    until: Instant,
) -> bool {
    let malformed = drain.malformed();
    let reached = loop {
        let polled = match table {
            Some(rows) => crate::events::poll_dispatched_records_to_position(
                drain,
                stop,
                Some(QUANTUM),
                rows,
                |_| ControlFlow::Continue(()),
                |_| ControlFlow::Continue(()),
            ),
            None => crate::events::poll_records_to_position(drain, stop, Some(QUANTUM), |_| {
                ControlFlow::Continue(())
            }),
        };
        match polled {
            Ok((_, true)) if crate::clock::now() < until => {}
            Ok((later, backlog)) => break !later && !backlog,
            Err(_) => break false,
        }
    };
    reached && drain.malformed() == malformed
}

/// What the last reading works on.
pub(super) trait LastRing {
    fn gate(&self) -> &impl StopGateLike;
    /// Take what the ring holds now. False when its end was not reached.
    fn take_rest(&mut self) -> bool;
}

impl LastRing for Session {
    fn gate(&self) -> &impl StopGateLike {
        self.stop_gate()
    }

    fn take_rest(&mut self) -> bool {
        let Ok(at) = self.event_drain_positions() else {
            return false;
        };
        let Ok((drain, table)) = self.event_drain_with_object_table() else {
            return false;
        };
        read_to_end(drain, table, at.producer, crate::clock::now() + READ_WAIT)
    }
}

/// Stop the hooks and take what the ring holds. Hooks that do not become quiet
/// in time may still write, so the end is not reached then; what stands in the
/// ring is taken all the same.
pub(super) fn stop_and_take_rest(ring: &mut impl LastRing) -> bool {
    let pause = || crate::clock::sleep(Duration::from_millis(1));
    let stopped = quiesce_with(ring.gate(), QUIET_WAIT, pause, crate::clock::now);
    ring.take_rest() && matches!(stopped, StopState::Quiesced { .. })
}

impl AttestedSemanticLane {
    /// Stop the hooks and take what the ring still holds, unless the finish
    /// already did. Nobody reads the ring after this. False when the end of
    /// the ring was not reached.
    pub(crate) fn read_ring_to_end(&mut self) -> bool {
        if self.is_finished() {
            return true;
        }
        #[cfg(test)]
        if let Some(test) = self.sub.test_io.as_mut() {
            let (calls, reached) = test.read_ring_to_end();
            self.calls_taken.add(calls);
            return reached;
        }
        let Some(live) = self.live.as_mut() else {
            return true;
        };
        stop_and_take_rest(&mut live.session)
    }
}
