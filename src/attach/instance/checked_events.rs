//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! How far the event ring holds calls made while no hook was skipped.

/// Ring positions around the hook checks. Each check first notes how far the
/// ring is filled and then reads the skip counters, so everything below the
/// position of a check that found nothing was written before any later skip.
/// Reading only up to a checked position never takes a call whose hooks
/// nobody has checked yet, and a skip costs only the calls made between two
/// checks.
#[derive(Debug, Default)]
pub(crate) struct CheckedEvents {
    /// Filled up to here at the last check that found nothing.
    clean_to: usize,
    skip: Option<Skip>,
    /// End of the newest skip whose time the reader has entered: the ring
    /// below it may still hold calls made around the skipped hooks.
    lossy_to: usize,
    /// Where the first and the last skip begin that the reader was not told
    /// of yet.
    unreached: Option<(usize, usize)>,
    /// The next read takes nothing, see `reach_skip`.
    hold: bool,
    /// Reads that took nothing since the reader last read on.
    held: u8,
}

/// So many reads in a row may take nothing. Skips in every check would hold
/// the reader for ever, and the ring would fill up. At least one must: a call
/// that makes a key and waits behind the skip can end key tracking otherwise.
const HELD_READS: u8 = 3;
const _: () = assert!(HELD_READS > 0);

/// Skipped hooks whose place in the ring the reader has not passed yet.
#[derive(Debug, Clone, Copy)]
struct Skip {
    from: usize,
    to: usize,
    /// No check has found the hooks clean again since.
    open: bool,
}

impl CheckedEvents {
    /// One hook check: the ring was filled up to `filled` before it, and it
    /// did (`skipped`) or did not find newly skipped hooks.
    pub(crate) fn note_check(&mut self, filled: usize, skipped: bool) {
        if skipped {
            let from = self.skip.map_or(self.clean_to, |skip| skip.from);
            self.skip = Some(Skip {
                from,
                to: filled,
                open: true,
            });
            let first = self.unreached.map_or(from, |(first, _)| first);
            self.unreached = Some((first, from));
            return;
        }
        if let Some(skip) = self.skip.as_mut().filter(|skip| skip.open) {
            skip.to = filled;
            skip.open = false;
        }
        self.clean_to = filled;
    }

    /// Calls below this were made before the skipped hooks; `None` when no
    /// skip waits for the reader.
    pub(crate) fn skipped_from(&self) -> Option<usize> {
        self.skip.map(|skip| skip.from)
    }

    /// Whether a reader standing at `consumer` has read everything from before
    /// skipped hooks it was not told of yet: what it reads next has another
    /// past.
    pub(crate) fn stands_at_skip(&self, consumer: usize) -> bool {
        self.unreached.is_some_and(|(first, _)| consumer >= first)
    }

    /// Tell the reader that it stands at a skip, once for each: a skip found
    /// before it read on starts everything again from the later place. The
    /// next read then takes nothing, so that the reader can close the time
    /// before the skip first.
    pub(crate) fn reach_skip(&mut self, consumer: usize) -> bool {
        if !self.stands_at_skip(consumer) {
            return false;
        }
        let last = self.unreached.map(|(_, last)| (last, last));
        self.unreached = last.filter(|(last, _)| *last > consumer);
        self.hold = self.held < HELD_READS;
        true
    }

    /// How far a reader standing at `consumer` may read on: up to the skip,
    /// then through it, then up to the last clean check. Calls it still holds
    /// (`calls_from`, where they began) stay on their side of the skip.
    pub(crate) fn read_to(&mut self, consumer: usize, calls_from: Option<usize>) -> usize {
        if std::mem::take(&mut self.hold) {
            self.held += 1;
            return consumer;
        }
        self.held = 0;
        let from = calls_from.unwrap_or(consumer);
        let end = match self.skip {
            _ if from < self.lossy_to => self.lossy_to,
            Some(skip) if from < skip.from => skip.from,
            Some(skip) if from < skip.to => skip.to,
            _ => self.clean_to,
        };
        end.max(consumer)
    }

    /// The reader's calls are judged by the time after the skip now.
    pub(crate) fn skip_passed(&mut self) {
        if let Some(skip) = self.skip.take() {
            self.lossy_to = skip.to;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_skip_splits_the_ring_at_the_last_clean_check() {
        let mut ring = CheckedEvents::default();
        ring.note_check(80, false);
        ring.note_check(96, true);
        ring.note_check(104, false);
        ring.note_check(200, false);
        assert_eq!(ring.skipped_from(), Some(80));
        assert!(!ring.reach_skip(72));
        assert!(ring.reach_skip(80));
        assert!(!ring.reach_skip(80));
        assert_eq!(ring.read_to(80, None), 80);
        assert_eq!(ring.read_to(0, None), 80);
        assert_eq!(ring.read_to(80, None), 104);
        assert_eq!(ring.read_to(104, None), 200);
        // A reader that still holds calls from before does not go on.
        assert_eq!(ring.read_to(80, Some(0)), 80);
        ring.skip_passed();
        assert_eq!(ring.skipped_from(), None);
        // The calls around the skip still stay apart from the later ones.
        assert_eq!(ring.read_to(80, None), 104);
        assert_eq!(ring.read_to(104, None), 200);
    }

    #[test]
    fn a_second_skip_before_the_reader_arrives_widens_the_first() {
        let mut ring = CheckedEvents::default();
        ring.note_check(80, false);
        ring.note_check(96, true);
        ring.note_check(104, false);
        ring.note_check(120, true);
        ring.note_check(128, false);
        assert_eq!(ring.read_to(8, None), 80);
        assert_eq!(ring.read_to(80, None), 128);
    }

    #[test]
    fn checks_that_all_find_skips_still_let_the_reader_move() {
        let mut ring = CheckedEvents::default();
        for filled in [80, 160, 240] {
            let consumer = filled - 80;
            for held in 0..=HELD_READS {
                ring.note_check(filled, true);
                assert!(ring.reach_skip(consumer));
                let end = if held < HELD_READS { consumer } else { filled };
                assert_eq!(ring.read_to(consumer, None), end);
                ring.skip_passed();
            }
        }
    }

    #[test]
    fn a_skip_behind_calls_is_told_when_these_were_read() {
        let mut ring = CheckedEvents::default();
        ring.note_check(0, false);
        ring.note_check(0, true);
        ring.note_check(80, false);
        // The first skip was passed, but the reader was not told yet.
        ring.skip_passed();
        ring.note_check(80, true);
        ring.note_check(96, false);
        assert!(ring.reach_skip(0));
        assert!(!ring.stands_at_skip(0));
        assert_eq!(ring.read_to(0, None), 0);
        assert_eq!(ring.read_to(0, None), 80);
        assert!(ring.reach_skip(80));
        assert!(!ring.stands_at_skip(96));
    }

    #[test]
    fn every_skip_in_a_quiet_ring_is_told_to_the_reader() {
        let mut ring = CheckedEvents::default();
        ring.note_check(80, false);
        for _ in 0..2 {
            ring.note_check(80, true);
            ring.note_check(80, false);
            // Whoever judges the calls may pass the skip first.
            ring.skip_passed();
            assert!(ring.stands_at_skip(80));
            assert!(ring.reach_skip(80));
            assert!(!ring.stands_at_skip(80));
            assert_eq!(ring.read_to(80, None), 80);
            assert_eq!(ring.read_to(80, None), 80);
        }
    }
}
