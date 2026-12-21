//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/events.rs

use super::*;
use std::{
    cell::Cell,
    collections::VecDeque,
    rc::Rc,
    time::{Duration, Instant},
};
pub(crate) struct Source {
    pub(crate) cursor: Rc<Cell<usize>>,
    pub(crate) producer: usize,
    pub(crate) capacity: usize,
    pub(crate) records: VecDeque<Option<Vec<u8>>>,
    pub(crate) busy: bool,
}
pub(crate) struct Item {
    bytes: Vec<u8>,
    cursor: Rc<Cell<usize>>,
}
impl Deref for Item {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}
impl Drop for Item {
    fn drop(&mut self) {
        self.cursor.set(self.cursor.get().wrapping_add(8));
    }
}
fn forbidden_ordinary_read() -> Option<Vec<u8>> {
    panic!("ordinary read bypassed the root fence")
}
impl RecordSource for Source {
    fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
        forbidden_ordinary_read()
    }
}
impl BoundedRecordSource for Source {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        aya::maps::ring_buf::RingBufPositions {
            consumer: self.cursor.get(),
            producer: self.producer,
            capacity: self.capacity,
        }
    }
    fn consumer(&self) -> usize {
        self.cursor.get()
    }
    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>> {
        if self.cursor.get() == stop {
            return Ok(BoundedRecord::Reached);
        }
        if self.busy {
            return Ok(BoundedRecord::Pending);
        }
        match self.records.pop_front() {
            Some(Some(bytes)) => Ok(BoundedRecord::Item(Item {
                bytes,
                cursor: self.cursor.clone(),
            })),
            Some(None) => {
                self.cursor.set(self.cursor.get().wrapping_add(8));
                Ok(BoundedRecord::Pending)
            }
            None => Ok(BoundedRecord::Pending),
        }
    }
}
pub(crate) fn source(events: impl IntoIterator<Item = Event>) -> Source {
    let records: VecDeque<_> = events.into_iter().map(|e| Some(event_bytes(&e))).collect();
    Source {
        producer: records.len() * 8,
        cursor: Rc::new(Cell::new(0)),
        capacity: 4096,
        records,
        busy: false,
    }
}
fn tail(domain: EventsDomain) -> OwnedRootTail {
    OwnedRootTail::new(
        crate::run::OriginalRootExit::test_reaped(domain),
        Instant::now() + Duration::from_secs(1),
    )
}
#[test]
fn root_fence_fixed_boundary_resumes_after_callback_and_drop() {
    let domain = EventsDomain::test_standin(101);
    let mut source = source([Event::default(); 3]);
    source.producer = 16; // The third record is a later reservation.
    let cursor = source.cursor.clone();
    let mut tail = tail(domain.clone());
    let mut drain = EventDrain::over_domain(source, domain.clone());
    drain.begin_root_tail(&mut tail).unwrap();
    let mut callbacks = 0;
    assert_eq!(
        drain
            .poll_root_tail(&mut tail, 1, |_| {
                assert_eq!(cursor.get(), 0);
                callbacks += 1;
                Ok(())
            })
            .unwrap(),
        RootTailProgress::Yielded
    );
    let mut source = drain.source;
    source.producer = 24;
    let mut drain = EventDrain::over_domain(source, domain);
    assert_eq!(
        drain
            .poll_root_tail(&mut tail, 1, |_| {
                assert_eq!(cursor.get(), 8);
                callbacks += 1;
                Ok(())
            })
            .unwrap(),
        RootTailProgress::Reached
    );
    assert_eq!(
        (callbacks, cursor.get(), drain.source.records.len()),
        (2, 16, 1)
    );
    assert!(tail.complete().is_ok());
}
/// I1: the root-tail deadline scales with the snapshot distance, so a
/// full ring at the child's exit is not cut at the fixed 1 s timeout.
#[test]
fn root_tail_deadline_grows_with_the_snapshot() {
    assert_eq!(root_tail_decode_budget(0), Duration::ZERO);
    assert_eq!(root_tail_decode_budget(1), Duration::from_micros(128));
    assert!(root_tail_decode_budget(32 << 20) >= Duration::from_secs(4));
    assert_eq!(
        root_tail_decode_budget(64 << 20),
        Duration::from_micros(128 * 65536)
    );
    assert_eq!(
        root_tail_decode_budget(usize::MAX),
        Duration::from_micros(128) * u32::MAX
    );
    let domain = EventsDomain::test_standin(104);
    let mut tail = tail(domain.clone());
    let before = tail.deadline;
    let mut source = source([Event::default()]);
    // Only the snapshot distance matters here; nothing is reduced.
    source.capacity = 1 << 20;
    source.producer = 512 << 10;
    let distance = source.producer;
    let mut drain = EventDrain::over_domain(source, domain);
    drain.begin_root_tail(&mut tail).unwrap();
    assert!(distance > 0);
    assert_eq!(tail.deadline, before + root_tail_decode_budget(distance));
}

/// I1: a passed deadline abandons only the retirement, named, and wins
/// over a concurrent signal; a reached prefix ignores the deadline.
#[test]
fn root_tail_deadline_abandons_instead_of_failing() {
    let domain = EventsDomain::test_standin(105);
    let mut tail = OwnedRootTail::new(
        crate::run::OriginalRootExit::test_reaped(domain),
        Instant::now(),
    );
    assert_eq!(tail.abandonment(false, None).unwrap(), None);
    assert_eq!(
        tail.abandonment(true, Some(Instant::now())).unwrap(),
        Some((RootTailAbandon::Deadline, 0))
    );
    assert!(tail.abandonment(false, None).is_err());
    // The full-ring-at-exit case: the deadline alone, no signal pending.
    let mut tail = tail_with_deadline(EventsDomain::test_standin(107), Instant::now());
    assert_eq!(
        tail.abandonment(false, Some(Instant::now())).unwrap(),
        Some((RootTailAbandon::Deadline, 0))
    );
    let domain = EventsDomain::test_standin(106);
    let mut tail = tail_with_deadline(domain, Instant::now() + Duration::from_secs(3600));
    assert_eq!(
        tail.abandonment(true, Some(Instant::now())).unwrap(),
        Some((RootTailAbandon::Cancelled, 0))
    );
}

fn tail_with_deadline(domain: EventsDomain, deadline: Instant) -> OwnedRootTail {
    OwnedRootTail::new(crate::run::OriginalRootExit::test_reaped(domain), deadline)
}

#[test]
fn root_fence_foreign_cursor_busy_timeout_cancel_and_reduction_refuse_completion() {
    for failure in 0..5 {
        let domain = EventsDomain::test_standin(102);
        let mut tail = tail(domain.clone());
        let mut drain = EventDrain::over_domain(source([Event::default()]), domain);
        drain.begin_root_tail(&mut tail).unwrap();
        match failure {
            0 => drain.domain = Some(EventsDomain::test_standin(103)),
            1 => drain.source.cursor.set(8),
            2 => {
                drain.source.busy = true;
                assert_eq!(
                    drain.poll_root_tail(&mut tail, 1, |_| Ok(())).unwrap(),
                    RootTailProgress::Pending
                );
                tail.check(false, Instant::now() + Duration::from_secs(2))
                    .unwrap_err();
            }
            3 => {
                tail.check(true, Instant::now()).unwrap_err();
            }
            _ => {}
        }
        assert!(
            drain
                .poll_root_tail(&mut tail, 1, |_| if failure == 4 {
                    anyhow::bail!("reducer failed")
                } else {
                    Ok(())
                })
                .is_err()
        );
        assert!(tail.complete().is_err());
    }
}
#[test]
fn root_fence_crossed_progress_and_resnapshot_never_complete() {
    for resnapshot in [false, true] {
        let domain = EventsDomain::test_standin(105);
        let mut tail = tail(domain.clone());
        let mut drain = EventDrain::over_domain(source([Event::default()]), domain);
        drain.begin_root_tail(&mut tail).unwrap();
        if resnapshot {
            drain.source.producer = 16;
            assert!(drain.begin_root_tail(&mut tail).is_err());
        } else {
            let cursor = drain.source.cursor.clone();
            assert!(
                drain
                    .poll_root_tail(&mut tail, 1, |_| {
                        cursor.set(8);
                        Ok(())
                    })
                    .is_err()
            );
        }
        assert!(tail.complete().is_err());
    }
}

#[test]
fn root_fence_zero_wrapping_discard_malformed_and_invalid_boundaries() {
    for (start, stop, valid) in [
        (0, 0, true),
        (usize::MAX - 7, 8, true),
        (0, 4096, false),
        (1, 8, false),
        (0, 7, false),
    ] {
        let domain = EventsDomain::test_standin(104);
        let mut tail = tail(domain.clone());
        let mut source = source([]);
        source.cursor.set(start);
        source.producer = stop;
        source.records.extend([None, Some(vec![1])]);
        let mut drain = EventDrain::over_domain(source, domain);
        assert_eq!(drain.begin_root_tail(&mut tail).is_ok(), valid);
        if !valid {
            assert!(tail.complete().is_err());
            continue;
        }
        loop {
            if drain.poll_root_tail(&mut tail, 1, |_| Ok(())).unwrap() == RootTailProgress::Reached
            {
                break;
            }
        }
        assert_eq!(drain.source.cursor.get(), stop);
        assert_eq!(drain.malformed(), u64::from(start != stop));
        assert!(tail.complete().is_ok());
    }
}
