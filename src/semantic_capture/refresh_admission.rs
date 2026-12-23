//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which partition refreshes are queued, and how a refused request is
//! disclosed. The sole admission routine for refresh interests.

use super::*;

owned_state! {
    pub(super) struct RefreshAdmission {
        /// Partition refreshes a raced take requested, by
        /// (task cookie, exec id, file slot): the next tick re-observes
        /// these keys through the normal joined sweep, so the router
        /// follows current truth and the retried take validates. Takes
        /// request under shared borrows; the tick drains. Creation takes
        /// a budget unit (see [`RefreshInterestQueue`]).
        refresh_interests: Mutex<RefreshInterestQueue>,
        /// Refresh requests refused at ingress (a full queue, a spent
        /// creation budget, or a contended lock): counted in the
        /// cadence's dropped total.
        refresh_ingress_refused: AtomicU64,
        /// Pending-disclosure shed/refusal side counters (see
        /// [`PendingShedSides`]): drained into every tick, cadence and
        /// stop report.
        pending_shed: PendingShedSides,
    }
}

impl RefreshAdmission {
    pub(super) fn new() -> Self {
        Self {
            refresh_interests: Mutex::new(RefreshInterestQueue {
                queued: BTreeMap::new(),
                post_snapshot_creates: 0,
            }),
            refresh_ingress_refused: AtomicU64::new(0),
            pending_shed: PendingShedSides {
                ingress_shed: AtomicU32::new(0),
            },
        }
    }

    /// Queue (or renew) one interest, or refuse it as a counted gap: a
    /// stopped capture, a contended queue, the pending cap or the per-pass
    /// creation budget.
    pub(super) fn request(&self, stopped: bool, key: (u64, u64, u32), interest: RefreshInterest) {
        // A stopped capture can never drain: refuse up front with the
        // typed gap instead of queueing into a dead end. (Takes run on
        // the service thread, so no other thread can stop between this
        // check and the insert below.)
        if stopped {
            self.refuse();
            return;
        }
        let Ok(mut interests) = self.refresh_interests.try_lock() else {
            self.refuse();
            return;
        };
        if !interests.queued.contains_key(&key)
            && (interests.queued.len() >= MAX_PENDING
                || interests.post_snapshot_creates >= REFRESH_POST_SNAPSHOT_HEADROOM)
        {
            self.refuse();
            return;
        }
        if !interests.queued.contains_key(&key) {
            interests.post_snapshot_creates = interests.post_snapshot_creates.saturating_add(1);
        }
        interests.queued.insert(key, interest);
    }

    /// Count one refused refresh request, diagnostically and toward
    /// the typed shed gap. The typed increment cannot drop on CAS
    /// contention: `try_update` retries until the closure's value
    /// lands, and the closure always returns `Some` (the `Err` arm is
    /// unreachable by construction).
    fn refuse(&self) {
        self.refresh_ingress_refused.fetch_add(1, Ordering::Relaxed);
        let _ = self.pending_shed.ingress_shed.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |shed| Some(shed.saturating_add(1)),
        );
    }

    /// Drain every pending shed/refusal side counter into a report's
    /// typed shed count. Swap-take: exactly one report carries each
    /// refusal. THE terminal routine: the tick, the cadence sweep and
    /// both stop arms call this same routine, so a refusal pending at
    /// any report boundary discloses through the first report that
    /// runs. The destructure below is exhaustive on purpose (no `..`):
    /// a new [`PendingShedSides`] field breaks compilation here until
    /// the drain carries it.
    pub(super) fn drain_pending_shed(&self, report: &mut TickReport) {
        let PendingShedSides { ingress_shed } = &self.pending_shed;
        let shed = ingress_shed.swap(0, Ordering::Relaxed);
        report.take_refresh_shed = report.take_refresh_shed.saturating_add(shed);
    }

    /// Requests refused at ingress so far (never drained).
    pub(super) fn ingress_refused(&self) -> u64 {
        self.refresh_ingress_refused.load(Ordering::Relaxed)
    }

    /// Whether a queued interest or a pending shed disclosure waits.
    /// Fail-soft: a contended queue check reads empty.
    pub(super) fn has_work(&self) -> bool {
        self.pending_shed.ingress_shed.load(Ordering::Relaxed) > 0
            || self
                .refresh_interests
                .try_lock()
                .is_ok_and(|interests| !interests.queued.is_empty())
    }

    /// Stop's permanent drop of everything queued; returns how many. A
    /// contended queue stays for post-stop ticks.
    pub(super) fn strand_all(&mut self) -> usize {
        let Ok(mut interests) = self.refresh_interests.try_lock() else {
            return 0;
        };
        let stranded = interests.queued.len();
        interests.queued.clear();
        stranded
    }

    /// See [`SemanticCapture::begin_refresh_interest_pass`].
    pub(super) fn begin_pass(&self) -> usize {
        self.refresh_interests
            .try_lock()
            .map_or(MAX_PENDING, |mut queue| {
                queue.post_snapshot_creates = 0;
                queue.queued.len()
            })
    }

    /// Drain all queued interests. Fail-soft: a contended drain waits for
    /// the next tick.
    pub(super) fn take_all(&self) -> Vec<((u64, u64, u32), RefreshInterest)> {
        let Ok(mut interests) = self.refresh_interests.try_lock() else {
            return Vec::new();
        };
        std::mem::take(&mut interests.queued).into_iter().collect()
    }

    /// Pop one interest (smallest key). Fail-soft: a contended queue
    /// waits for the next eligible step.
    pub(super) fn take_one(&self) -> Option<((u64, u64, u32), RefreshInterest)> {
        let mut interests = self.refresh_interests.try_lock().ok()?;
        let key = interests.queued.keys().next().copied()?;
        interests.queued.remove_entry(&key)
    }

    /// Re-queue one unprocessed interest. A newer request for the same key
    /// already queued wins. False when a contended or full queue could not
    /// take it.
    pub(super) fn requeue(&self, key: (u64, u64, u32), interest: RefreshInterest) -> bool {
        let Ok(mut interests) = self.refresh_interests.try_lock() else {
            return false;
        };
        if interests.queued.contains_key(&key) {
            return true;
        }
        if interests.queued.len() >= MAX_PENDING {
            return false;
        }
        interests.queued.insert(key, interest);
        true
    }

    #[cfg(test)]
    pub(super) fn contains(&self, key: (u64, u64, u32)) -> bool {
        self.refresh_interests
            .try_lock()
            .is_ok_and(|interests| interests.queued.contains_key(&key))
    }

    #[cfg(test)]
    pub(super) fn queued_len(&self) -> usize {
        self.refresh_interests
            .try_lock()
            .map_or(0, |interests| interests.queued.len())
    }
}
