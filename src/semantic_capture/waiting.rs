//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The calls that wait for a route and the scans queued for them.

use super::*;

/// What a held-admission pass did with one waiting call.
pub(super) enum Held {
    /// Done with it: the next pass starts after it.
    Passed,
    /// Its wait ends by itself: it does not move the pass on.
    Retry,
    /// The pass has seen its fill; this call was not looked at.
    Full,
}

owned_state! {
    pub(super) struct WaitingCalls {
        awaiting: BTreeMap<u64, Awaiting>,
        jobs: VecDeque<ScanJob>,
        /// Resume cursor (awaiting token) for the held-admission requeue:
        /// each pass visits held keys after it, then wraps. This carries
        /// no authority.
        held_requeue_cursor: u64,
    }
}

impl WaitingCalls {
    pub(super) fn new() -> Self {
        Self {
            awaiting: BTreeMap::new(),
            jobs: VecDeque::new(),
            held_requeue_cursor: 0,
        }
    }

    /// The waiting calls by collection position.
    pub(super) fn calls(&self) -> &BTreeMap<u64, Awaiting> {
        &self.awaiting
    }

    /// The queued scans, next first.
    pub(super) fn jobs(&self) -> &VecDeque<ScanJob> {
        &self.jobs
    }

    pub(super) fn wait(&mut self, token: u64, waiting: Awaiting) {
        self.awaiting.insert(token, waiting);
    }

    pub(super) fn take(&mut self, token: u64) -> Option<Awaiting> {
        self.awaiting.remove(&token)
    }

    pub(super) fn queue(&mut self, job: ScanJob) {
        self.jobs.push_back(job);
    }

    pub(super) fn next_job(&mut self) -> Option<ScanJob> {
        self.jobs.pop_front()
    }

    pub(super) fn clear_jobs(&mut self) {
        self.jobs.clear();
    }

    pub(super) fn keep_jobs(&mut self, keep: impl Fn(&ScanJob) -> bool) {
        self.jobs.retain(|job| keep(job));
    }

    /// Drop the queued scans no waiting call needs.
    pub(super) fn prune_jobs(&mut self) {
        let keys: BTreeSet<_> = self.awaiting.values().map(Awaiting::key).collect();
        self.jobs.retain(|job| keys.contains(&job.key()));
    }

    /// One held-admission pass: `visit` sees the waiting calls and the
    /// queued scans, from where the last pass stopped and wrapping once.
    /// The next pass starts after the last call this one passed.
    pub(super) fn held_pass(
        &mut self,
        mut visit: impl FnMut(&Awaiting, &VecDeque<ScanJob>) -> Held,
    ) {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let start = self.held_requeue_cursor;
        let after = self.awaiting.range((Excluded(start), Unbounded));
        let wrapped = self.awaiting.range((Unbounded, Included(start)));
        let mut last_passed = start;
        for (token, waiting) in after.chain(wrapped) {
            match visit(waiting, &self.jobs) {
                Held::Passed => last_passed = *token,
                Held::Retry => {}
                Held::Full => break,
            }
        }
        self.held_requeue_cursor = last_passed;
    }
}
