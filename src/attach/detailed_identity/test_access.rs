//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/detailed_identity.rs

use super::*;

impl ProofSession {
    #[cfg(test)]
    pub(crate) fn test_session() -> Self {
        Self::new(
            EventsDomain::test_standin(7),
            DiscoveryDomain::test_standin(8),
            TraceCoverage {
                scope: CoveredScope::System,
                started_ns: 1,
            },
            true,
        )
    }

    #[cfg(test)]
    pub(crate) fn test_pending_times(&self, pid: u32) -> Option<PendingTimesSnapshot> {
        let ledger = self.ledger().ok()?;
        let id = *ledger.pids.get(&pid)?;
        let slot = ledger.pending.get(&id)?;
        Some((
            id,
            slot.timing.start(),
            match slot.timing {
                PendingTiming::PidSystem { eligible_after, .. } => eligible_after,
                PendingTiming::Cgroup { deadline, .. } => deadline,
            },
            slot.witness.map(|w| (w.key, w.event_ns, w.copied_ns)),
        ))
    }

    #[cfg(test)]
    pub(crate) fn test_pending(&self, pid: u32, start: u64, completed: u64) -> TraceSeed {
        self.health(Ok(0), Some(7), Some(8))
            .expect("finite pre-sample baseline");
        let mut entry = self.reserve(SAMPLE_WORK_BYTES).unwrap();
        entry.shrink(14).unwrap();
        self.register(
            entry,
            pid,
            ProcessViewId::for_test(0),
            ViewAdmission::test_new(),
            ExeIdentity {
                dev: 1,
                ino: 2,
                mtime_secs: 3,
                mtime_nanos: 4,
                path: Some("/owned/fixture".into()),
            },
            SampleInterval { start, completed },
        )
        .expect("stable original sample registers")
    }

    #[cfg(test)]
    pub(crate) fn test_events_domain(&self) -> EventsDomain {
        self.authority.events.clone()
    }

    #[cfg(test)]
    pub(crate) fn test_discovery_domain(&self) -> DiscoveryDomain {
        self.authority.discovery.clone()
    }

    #[cfg(test)]
    pub(crate) fn test_events_tap(&self) -> ProofTap {
        ProofTap {
            proof: self.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_discovery_tap(&self) -> ProofTap {
        ProofTap {
            proof: self.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_witness(&self, id: SeedId) -> Option<(u64, u64, u64)> {
        self.ledger()
            .unwrap()
            .pending
            .get(&id)?
            .witness
            .map(|w| (w.key.generation, w.key.exec_id, w.event_ns))
    }

    #[cfg(test)]
    pub(crate) fn test_cgroup_snapshot(&self, id: SeedId) -> Option<CgroupSnapshot> {
        let ledger = self.ledger().ok()?;
        let slot = ledger.pending.get(&id)?;
        let PendingTiming::Cgroup { state, .. } = &slot.timing else {
            return None;
        };
        Some(CgroupSnapshot {
            first_start: state.first_start,
            completed: state.completed,
            starts: state.starts,
            upper: state.second.map(|w| w.event_ns),
            contradiction: state.contradiction,
            arm: slot.armed,
            parked: state.parked,
        })
    }

    #[cfg(test)]
    pub(crate) fn test_problem(&self, id: SeedId) -> Option<TraceProofUnknown> {
        let ledger = self.ledger().unwrap();
        ledger.slot_problem(ledger.pending.get(&id)?)
    }

    #[cfg(test)]
    pub(crate) fn test_horizon(&self) -> Option<u64> {
        self.ledger().unwrap().horizon
    }

    #[cfg(test)]
    pub(crate) fn test_epoch(&self) -> u64 {
        self.ledger().unwrap().loss_epoch
    }

    #[cfg(test)]
    pub(super) fn test_call(&self, pid: u32, ts: u64, cookie: u64, exec: u64, read: u64) {
        self.call(pid, ts, cookie, exec, Some(read));
    }

    #[cfg(test)]
    pub(super) fn test_exec(&self, pid: u32, ts: u64) {
        self.lifecycle(pid, ts, true);
    }

    #[cfg(test)]
    pub(super) fn test_health(
        &self,
        loss: Result<u64, TraceProofUnknown>,
        start: u64,
        end: u64,
    ) -> Result<(), TraceProofUnknown> {
        self.health(loss, Some(start), Some(end))
    }

    #[cfg(test)]
    pub(super) fn test_empty(&self, start: u64) {
        self.empty(Some(start), true);
    }

    #[cfg(test)]
    pub(super) fn test_arm(
        &self,
        seed: &TraceSeed,
        cookie: u64,
        end: u64,
    ) -> Result<(), TraceProofUnknown> {
        self.arm(seed, cookie, end)
    }
}

impl ProofSession {
    #[cfg(test)]
    pub(crate) fn test_stage_once<S: crate::events::BoundedRecordSource>(
        drain: &mut crate::events::DiscoveryDrain<S>,
    ) -> Vec<crate::events::DiscoveryItem> {
        let mut stage = super::super::DiscoveryStage::default();
        stage.stage(1, super::super::DiscoveryStage::CAPACITY, || {
            drain.dequeue()
        });
        stage.take()
    }
    #[cfg(test)]
    pub(crate) fn test_scope(scope: &Scope, numbering_agrees: bool) -> Self {
        Self::new(
            EventsDomain::test_standin(7),
            DiscoveryDomain::test_standin(8),
            TraceCoverage::after_activation(scope, Some(1)).unwrap(),
            numbering_agrees,
        )
    }
    #[cfg(test)]
    pub(crate) fn test_time(&self) -> u64 {
        self.authority
            .clock
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(test)]
    pub(crate) fn test_clock_calls(&self) -> u64 {
        self.authority
            .clock_calls
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(test)]
    pub(crate) fn test_set_time(&self, time: u64) {
        self.authority
            .clock
            .store(time, std::sync::atomic::Ordering::Relaxed);
    }
    #[cfg(test)]
    pub(crate) fn test_tick(&self) -> u64 {
        self.authority
            .clock
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1
    }
    #[cfg(test)]
    pub(crate) fn test_sample_view(
        &self,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
    ) -> Result<TraceSeed, TraceWorkError> {
        self.test_sample_view_with_link(view, work, b"/owned/fixture")
    }
    #[cfg(test)]
    pub(crate) fn test_sample_os_view(
        &self,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
    ) -> Result<TraceSeed, TraceWorkError> {
        self.sample_from(view, work, &mut OsSample { view })
    }
    #[cfg(test)]
    pub(crate) fn test_sample_cgroup<'a>(
        &'a self,
        candidate: &mut CgroupCandidate,
        view: &'a crate::process::ProcessView,
        work: &mut TraceWorkTicket,
        sample: (&'a [u8], Option<&'a mut dyn FnMut()>),
        cookie: impl FnMut() -> Result<Option<u64>, TraceProofUnknown>,
        health: impl FnOnce(&mut TraceWorkTicket) -> Result<(), TraceWorkError>,
    ) -> Result<(), TraceWorkError> {
        let (link, after) = sample;
        self.sample_cgroup_from(
            candidate,
            view,
            work,
            &mut FixtureSample {
                view,
                proof: self,
                link,
                after_first_link: after,
            },
            cookie,
            health,
        )
    }
    #[cfg(test)]
    pub(crate) fn test_confirm_cgroup(
        &self,
        candidate: &mut CgroupCandidate,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
        cookie: impl FnOnce() -> Result<Option<u64>, TraceProofUnknown>,
    ) -> Result<(), TraceWorkError> {
        self.confirm_cgroup_from(candidate, view, work, cookie)
    }
    #[cfg(test)]
    pub(crate) fn test_sample_view_with_link(
        &self,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
        link: &[u8],
    ) -> Result<TraceSeed, TraceWorkError> {
        self.sample_from(
            view,
            work,
            &mut FixtureSample {
                view,
                proof: self,
                link,
                after_first_link: None,
            },
        )
    }
    #[cfg(test)]
    pub(crate) fn test_refresh_read(
        &self,
        work: &mut TraceWorkTicket,
        loss: Result<u64, TraceProofUnknown>,
    ) -> Result<(), TraceWorkError> {
        self.health_from(work, || loss)
    }
    #[cfg(test)]
    pub(crate) fn test_refresh_read_after(
        &self,
        work: &mut TraceWorkTicket,
        loss: Result<u64, TraceProofUnknown>,
        after: impl FnOnce(),
    ) -> Result<(), TraceWorkError> {
        self.health_from(work, || {
            after();
            loss
        })
    }
    #[cfg(test)]
    pub(crate) fn test_health_interval(&self) -> Option<(u64, u64)> {
        self.ledger().unwrap().health
    }
    #[cfg(test)]
    pub(crate) fn test_cookie_read_after(
        &self,
        pin: &crate::process::PidPin,
        work: &mut TraceWorkTicket,
        cookie: Option<u64>,
        after: impl FnOnce(),
    ) -> Result<u64, TraceWorkError> {
        self.cookie_from(pin, work, None, || {
            after();
            Ok(cookie)
        })
    }
    #[cfg(test)]
    pub(crate) fn test_sample_view_after_link(
        &self,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
        after: &mut dyn FnMut(),
    ) -> Result<TraceSeed, TraceWorkError> {
        self.sample_from(
            view,
            work,
            &mut FixtureSample {
                view,
                proof: self,
                link: b"/owned/fixture",
                after_first_link: Some(after),
            },
        )
    }
    #[cfg(test)]
    pub(crate) fn test_cookie_read(
        &self,
        pin: &crate::process::PidPin,
        work: &mut TraceWorkTicket,
        cookie: Option<u64>,
    ) -> Result<u64, TraceWorkError> {
        self.cookie_from(pin, work, None, || Ok(cookie))
    }
}
