//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What is still in the event ring when a capture stops.

use super::ring_end::{LastRing, stop_and_take_rest};
use super::*;
use crate::clock::posed;
use crate::run::{STOP_QUIESCE_BUDGET, StopGateLike};
use std::cell::Cell;

/// A stopped capture whose ring holds `left` records.
struct FullRing {
    left: usize,
    /// Records one ordinary step reads, and the time it takes.
    step: (usize, Duration),
    /// This many steps in a row read nothing before one reads again.
    pauses: usize,
    paused: usize,
    steps: usize,
    only_counted: usize,
}

impl FullRing {
    fn new(left: usize, step: (usize, Duration)) -> Self {
        Self {
            left,
            step,
            pauses: 0,
            paused: 0,
            steps: 0,
            only_counted: 0,
        }
    }

    fn stop(&mut self) -> SemanticStopSummary {
        run_committing_drain(
            self,
            STOP_QUIESCE_BUDGET,
            TERMINAL_DRAIN_QUANTA,
            TERMINAL_DRAIN_QUANTUM,
            crate::clock::now,
        )
    }
}

const RING: usize = 100_000;

impl CommittingDrainBackend for FullRing {
    fn request_stop(&mut self) {}

    fn quiescent(&mut self) -> bool {
        true
    }

    fn has_pending_evidence(&mut self) -> bool {
        false
    }

    fn service_and_commit(&mut self) -> Result<bool, SemanticRefusal> {
        self.steps += 1;
        crate::clock::sleep(self.step.1);
        if self.paused < self.pauses {
            self.paused += 1;
            return Ok(false);
        }
        self.paused = 0;
        self.left = self.left.saturating_sub(self.step.0);
        Ok(true)
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        Some([(RING - self.left, RING), (0, 0)])
    }

    fn drain_events_to(&mut self, _stop: usize, quantum: usize) -> LaneDrainOutcome {
        let taken = self.left.min(quantum);
        self.left -= taken;
        self.only_counted += taken;
        LaneDrainOutcome {
            records: taken as u64,
            backlog: self.left > 0,
            ..LaneDrainOutcome::default()
        }
    }

    fn drain_discovery_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
        LaneDrainOutcome::default()
    }
}

#[test]
fn a_full_ring_is_read_in_ordinary_steps_while_the_stop_has_time() {
    let _clock = posed::pose();
    let mut ring = FullRing::new(RING, (1024, Duration::from_millis(10)));
    let summary = ring.stop();
    assert_eq!((ring.left, ring.only_counted), (0, 0));
    assert_eq!(ring.steps, RING.div_ceil(1024));
    assert!(summary.final_drain && !summary.semantic_loss, "{summary:?}");
}

/// The stop takes no longer than it was allowed to before.
#[test]
fn slow_steps_end_with_the_time_of_the_stop() {
    let _clock = posed::pose();
    let start = crate::clock::now();
    let mut ring = FullRing::new(RING, (1024, Duration::from_millis(200)));
    let summary = ring.stop();
    assert_eq!(crate::clock::elapsed(&start), STOP_QUIESCE_BUDGET);
    assert!(!summary.final_drain, "{summary:?}");
    assert_eq!(ring.only_counted, TERMINAL_DRAIN_QUANTUM);
    // The steps it always had do not depend on the clock.
    let mut ring = FullRing::new(RING, (1024, Duration::from_secs(1)));
    ring.stop();
    assert_eq!(ring.steps, TERMINAL_DRAIN_QUANTA);
}

/// A step may wait for something else; a reader that stands still does not use
/// up the time of the stop.
#[test]
fn a_reader_that_stands_still_ends_the_steps() {
    let _clock = posed::pose();
    let mut ring = FullRing::new(20 * 1024, (1024, Duration::from_millis(1)));
    ring.pauses = 3;
    assert!(ring.stop().final_drain);
    let mut ring = FullRing::new(20 * 1024, (0, Duration::from_millis(1)));
    assert!(!ring.stop().final_drain);
    assert_eq!(ring.steps, TERMINAL_DRAIN_QUANTA);
}

/// Hooks that become quiet after some looks at them, or never.
struct Hooks {
    looks: Cell<Option<u32>>,
    stops: Cell<u32>,
}

impl StopGateLike for Hooks {
    fn request_stop(&self) {
        self.stops.set(self.stops.get() + 1);
    }

    fn quiescent(&self) -> bool {
        let looks = self.looks.get();
        self.looks.set(looks.map(|left| left.saturating_sub(1)));
        looks == Some(0)
    }
}

struct RingUnderHooks {
    hooks: Hooks,
    reaches_its_end: bool,
    taken: u32,
}

impl LastRing for RingUnderHooks {
    fn gate(&self) -> &impl StopGateLike {
        &self.hooks
    }

    fn take_rest(&mut self) -> bool {
        self.taken += 1;
        self.reaches_its_end
    }
}

#[test]
fn hooks_that_never_get_quiet_leave_the_end_unproved() {
    // Looks until quiet, end of the ring reached; proved, time waited.
    let courses = [
        (Some(0), true, true, 0),
        (Some(5), true, true, 5),
        (Some(5), false, false, 5),
        (None, true, false, 200),
    ];
    for (looks, reaches_its_end, proved, waited) in courses {
        let _clock = posed::pose();
        let start = crate::clock::now();
        let mut ring = RingUnderHooks {
            hooks: Hooks {
                looks: Cell::new(looks),
                stops: Cell::new(0),
            },
            reaches_its_end,
            taken: 0,
        };
        assert_eq!(stop_and_take_rest(&mut ring), proved, "{looks:?}");
        assert_eq!((ring.hooks.stops.get(), ring.taken), (1, 1), "{looks:?}");
        let waited = Duration::from_millis(waited);
        assert_eq!(crate::clock::elapsed(&start), waited, "{looks:?}");
    }
}
