//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The calls that wait for a route and the scans queued for them.

use super::*;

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

    pub(super) fn held_cursor(&self) -> u64 {
        self.held_requeue_cursor
    }

    pub(super) fn advance_held_cursor(&mut self, token: u64) {
        self.held_requeue_cursor = token;
    }
}
