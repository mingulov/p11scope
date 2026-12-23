//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/detailed_identity.rs

use super::*;

impl ProofSession {
    pub(super) fn cookie_from(
        &self,
        pin: &crate::process::PidPin,
        work: &mut TraceWorkTicket,
        expected_cgroup_cookie: Option<u64>,
        read: impl FnOnce() -> Result<Option<u64>, TraceProofUnknown>,
    ) -> Result<u64, TraceWorkError> {
        pin.pidfd().map_err(|_| TraceProofUnknown::Unreadable)?;
        work.external_read(self)?;
        let before = pin
            .original_exited()
            .map_err(|_| TraceProofUnknown::Unreadable)?;
        if before {
            return Err(TraceProofUnknown::TargetGone.into());
        }
        work.external_read(self)?;
        let cookie = read()?;
        // A completed cgroup lookup is decisive before a later allowance can
        // defer work. PID/system keeps its existing original-pin ordering.
        if let Some(expected) = expected_cgroup_cookie {
            let observed = cookie
                .filter(|cookie| *cookie != 0)
                .ok_or(TraceProofUnknown::Unreadable)?;
            if observed != expected {
                return Err(TraceProofUnknown::TargetGone.into());
            }
        }
        work.external_read(self)?;
        let after = pin
            .original_exited()
            .map_err(|_| TraceProofUnknown::Unreadable)?;
        // Use the same finite cookie decision tested by the original-pin fixture.
        let mut checks = 0;
        checked_cookie(
            true,
            || {
                checks += 1;
                Ok(if checks == 1 { before } else { after })
            },
            || Ok(cookie),
        )
        .map_err(Into::into)
    }
    pub(super) fn health_from(
        &self,
        work: &mut TraceWorkTicket,
        read: impl FnOnce() -> Result<u64, TraceProofUnknown>,
    ) -> Result<(), TraceWorkError> {
        work.claim_health(self)?;
        #[cfg(test)]
        let start = Some(self.test_tick());
        #[cfg(not(test))]
        let start = self.now();
        work.external_read(self)?;
        let loss = read();
        #[cfg(test)]
        let completed = Some(self.test_tick());
        #[cfg(not(test))]
        let completed = self.now();
        // Any completed loss observation is evidence, even if this one read
        // exhausted the ticket. Publish a horizon only after the allowance check.
        let observation = self.ledger()?.observe_loss(loss);
        if loss.is_err() || loss == Ok(u64::MAX) {
            return observation.map(|_| ()).map_err(Into::into);
        }
        work.check(self)?;
        let epoch = observation?;
        let mut ledger = self.ledger()?;
        Self::complete_health(&mut ledger, epoch, start, completed).map_err(Into::into)
    }
    pub(super) fn sample_cgroup_from(
        &self,
        candidate: &mut CgroupCandidate,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
        source: &mut impl SampleSource,
        mut cookie_read: impl FnMut() -> Result<Option<u64>, TraceProofUnknown>,
        health_read: impl FnOnce(&mut TraceWorkTicket) -> Result<(), TraceWorkError>,
    ) -> Result<(), TraceWorkError> {
        if work.terminal() {
            return Err(TraceProofUnknown::ProofPending.into());
        }
        let status = self.cgroup_status(candidate, view, work)?;
        if !matches!(status.action, CgroupAction::Sample) {
            return Err(TraceProofUnknown::ProofPending.into());
        }
        // The original charge grows before baseline, cookie or executable I/O.
        // Capacity refusal is neither a transaction start nor a failed sample.
        match candidate.entry.grow_work() {
            Ok(()) => {}
            Err(TraceProofUnknown::Budget) => return Err(TraceWorkError::Deferred),
            Err(reason) => {
                self.park_cgroup(candidate, reason);
                return Err(reason.into());
            }
        }
        let mut started = false;
        let result = (|| {
            // A sample that begins with a full allowance owns its
            // deferral; one starting on a partially consumed ticket is
            // under shared-budget pressure from earlier samplers: it
            // resumes next pass without burning a start toward the park
            // bound. Captured before this sample's own baseline read.
            let full_ticket = work.read_allowance_full();
            let (deadline, first, starts) = {
                let ledger = self.ledger()?;
                let slot = &ledger.pending[&candidate.id()];
                let PendingTiming::Cgroup {
                    deadline, state, ..
                } = &slot.timing
                else {
                    return Err(TraceProofUnknown::DomainMismatch.into());
                };
                (
                    *deadline,
                    slot.witness.ok_or(TraceProofUnknown::ProofPending)?,
                    state.starts,
                )
            };
            let mut reader = work.cgroup_reader(deadline, Some(candidate.id()));
            if !self.has_baseline() {
                health_read(&mut reader)?;
            }
            reader.check(self)?;
            let baseline_end = self
                .ledger()?
                .health
                .ok_or(TraceProofUnknown::Unreadable)?
                .1;
            #[cfg(test)]
            self.test_tick();
            // Check the first read allowance before consuming a transaction start.
            // This permit is the original-pidfd pre-cookie exit check below.
            let start = reader.cgroup_external_read(self, deadline)?;
            if start <= first.copied_ns || start <= baseline_end || starts >= 2 {
                return Err(TraceProofUnknown::Unreadable.into());
            }
            let fixed_deadline = {
                let mut ledger = self.ledger()?;
                let slot = ledger
                    .pending
                    .get_mut(&candidate.id())
                    .ok_or(TraceProofUnknown::NotSeeded)?;
                let PendingTiming::Cgroup {
                    deadline, state, ..
                } = &mut slot.timing
                else {
                    return Err(TraceProofUnknown::DomainMismatch.into());
                };
                if state.first_start.is_none() {
                    *deadline = start
                        .checked_add(CGROUP_REGISTRATION_LEASE_NS)
                        .ok_or(TraceProofUnknown::Unreadable)?;
                    state.first_start = Some(start);
                }
                if full_ticket {
                    state.starts += 1;
                    started = true;
                }
                *deadline
            };
            let mut reader = work.cgroup_reader(fixed_deadline, Some(candidate.id()));
            view.retained_pin()
                .pidfd()
                .map_err(|_| TraceProofUnknown::Unreadable)?;
            if view
                .retained_pin()
                .original_exited()
                .map_err(|_| TraceProofUnknown::Unreadable)?
            {
                return Err(TraceProofUnknown::TargetGone.into());
            }
            reader.external_read(self)?;
            let cookie = cookie_read()?
                .filter(|cookie| *cookie != 0)
                .ok_or(TraceProofUnknown::Unreadable)?;
            if cookie != first.key.generation {
                return Err(TraceProofUnknown::TargetGone.into());
            }
            reader.external_read(self)?;
            if view
                .retained_pin()
                .original_exited()
                .map_err(|_| TraceProofUnknown::Unreadable)?
            {
                return Err(TraceProofUnknown::TargetGone.into());
            }
            let identity = sample_identity(self, view, &mut reader, source)?;
            let after = self.cookie_from(
                view.retained_pin(),
                &mut reader,
                Some(first.key.generation),
                &mut cookie_read,
            )?;
            if after != first.key.generation {
                return Err(TraceProofUnknown::TargetGone.into());
            }
            #[cfg(test)]
            self.test_tick();
            let completed = reader.cgroup_check(self, fixed_deadline)?;
            if completed < start {
                return Err(TraceProofUnknown::Unreadable.into());
            }
            self.cgroup_registration_status(candidate, view, &reader)?;
            {
                let mut ledger = self.ledger()?;
                let slot = ledger
                    .pending
                    .get_mut(&candidate.id())
                    .ok_or(TraceProofUnknown::NotSeeded)?;
                let PendingTiming::Cgroup { state, .. } = &mut slot.timing else {
                    return Err(TraceProofUnknown::DomainMismatch.into());
                };
                state.completed = Some(completed);
            }
            // sample_identity's fixed buffers have left scope before shrinking.
            candidate.entry.shrink(
                identity
                    .path
                    .as_ref()
                    .ok_or(TraceProofUnknown::Unreadable)?
                    .len(),
            )?;
            candidate.identity = Some(identity);
            Ok(())
        })();
        if let Err(error) = result {
            candidate.identity = None;
            let _ = candidate.entry.shrink(0);
            match error {
                TraceWorkError::Deferred => {
                    let attempts = self
                        .ledger()?
                        .pending
                        .get(&candidate.id())
                        .and_then(|slot| {
                            if let PendingTiming::Cgroup { state, .. } = &slot.timing {
                                Some(state.starts)
                            } else {
                                None
                            }
                        })
                        .unwrap_or(2);
                    if started && attempts >= 2 {
                        self.park_cgroup(candidate, TraceProofUnknown::Budget);
                    }
                }
                TraceWorkError::Unknown(reason) => self.park_cgroup(candidate, reason),
            }
        }
        result
    }
    pub(super) fn confirm_cgroup_from(
        &self,
        candidate: &mut CgroupCandidate,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
        read: impl FnOnce() -> Result<Option<u64>, TraceProofUnknown>,
    ) -> Result<(), TraceWorkError> {
        if !matches!(
            self.cgroup_status(candidate, view, work)?.action,
            CgroupAction::Confirm
        ) {
            return Err(TraceProofUnknown::ProofPending.into());
        }
        let (deadline, expected_cookie) = {
            let ledger = self.ledger()?;
            let slot = &ledger.pending[&candidate.id()];
            let PendingTiming::Cgroup { deadline, .. } = slot.timing else {
                return Err(TraceProofUnknown::DomainMismatch.into());
            };
            let first = slot.witness.ok_or(TraceProofUnknown::ProofPending)?;
            (deadline, first.key.generation)
        };
        let mut reader = work.cgroup_reader(deadline, Some(candidate.id()));
        let result = (|| {
            let cookie = self.cookie_from(
                view.retained_pin(),
                &mut reader,
                Some(expected_cookie),
                read,
            )?;
            let completed = reader.cgroup_check(self, deadline)?;
            self.cgroup_registration_status(candidate, view, &reader)?;
            let mut ledger = self.ledger()?;
            let slot = ledger
                .pending
                .get_mut(&candidate.id())
                .ok_or(TraceProofUnknown::NotSeeded)?;
            let first = slot.witness.ok_or(TraceProofUnknown::ProofPending)?;
            let PendingTiming::Cgroup { state, .. } = &slot.timing else {
                return Err(TraceProofUnknown::DomainMismatch.into());
            };
            let upper = state.second.ok_or(TraceProofUnknown::ProofPending)?;
            if cookie != first.key.generation {
                return Err(TraceProofUnknown::TargetGone.into());
            }
            if completed < upper.copied_ns {
                return Err(TraceProofUnknown::Unreadable.into());
            }
            slot.armed.get_or_insert(completed.max(upper.copied_ns));
            Ok(())
        })();
        if let Err(TraceWorkError::Unknown(reason)) = result {
            self.park_cgroup(candidate, reason);
        }
        result
    }
    pub(super) fn sample_from(
        &self,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
        source: &mut impl SampleSource,
    ) -> Result<TraceSeed, TraceWorkError> {
        self.can_seed(view)?;
        work.check(self)?;
        // Scratch, the single output path, and one slot are charged before any read.
        let mut entry = self.reserve(SAMPLE_WORK_BYTES)?;
        #[cfg(test)]
        let start = Some(self.test_tick());
        #[cfg(not(test))]
        let start = self.now();
        let start = start.ok_or(TraceProofUnknown::Unreadable)?;
        if start < self.authority.coverage.started_ns {
            return Err(TraceProofUnknown::Unreadable.into());
        }
        {
            // A cursor can invalidate the in-flight interval without owning scratch.
            let mut ledger = self.ledger()?;
            if ledger.exhausted || entry.epoch != ledger.loss_epoch {
                return Err(TraceProofUnknown::LifecycleLoss.into());
            }
            let (_, baseline_end) = ledger.health.ok_or(TraceProofUnknown::Unreadable)?;
            if start <= baseline_end {
                return Err(TraceProofUnknown::ProofPending.into());
            }
            if ledger.pids.contains_key(&view.pid()) {
                return Err(TraceProofUnknown::ProofPending.into());
            }
            let epoch = ledger.loss_epoch;
            ledger.pending.insert(
                entry.id,
                PendingSlot {
                    pid: view.pid(),
                    timing: PendingTiming::PidSystem {
                        sample_start: start,
                        eligible_after: u64::MAX,
                    },
                    epoch,
                    witness: None,
                    armed: None,
                    problem: None,
                },
            );
            ledger.pids.insert(view.pid(), entry.id);
        }
        let identity = sample_identity(self, view, work, source)?;
        #[cfg(test)]
        let completed = Some(self.test_tick());
        #[cfg(not(test))]
        let completed = self.now();
        work.check(self)?;
        let completed = completed.ok_or(TraceProofUnknown::Unreadable)?;
        // Both fixed link buffers and bounded stat scratch have left scope now.
        entry.shrink(
            identity
                .path
                .as_ref()
                .ok_or(TraceProofUnknown::Unreadable)?
                .len(),
        )?;
        self.register(
            entry,
            view.pid(),
            view.id(),
            view.view_admission(),
            identity,
            SampleInterval { start, completed },
        )
        .map_err(Into::into)
    }
}

pub(super) fn sample_identity(
    proof: &ProofSession,
    view: &crate::process::ProcessView,
    work: &mut TraceWorkTicket,
    source: &mut impl SampleSource,
) -> Result<ExeIdentity, TraceWorkError> {
    work.external_read(proof)?;
    if source.exited()? {
        return Err(TraceProofUnknown::TargetGone.into());
    }
    work.external_read(proof)?;
    let birth = source.birth(proof, work)?;
    if Some(birth) != view.start_time() {
        return Err(TraceProofUnknown::TargetGone.into());
    }
    work.external_read(proof)?;
    let namespace = source.namespace()?;
    if namespace != view.mount_namespace() {
        return Err(TraceProofUnknown::NamespaceMismatch.into());
    }
    work.external_read(proof)?;
    let before = source.stat()?;
    let mut first = [0u8; IMAGE_PATH_CAP + 1];
    work.external_read(proof)?;
    let first_len = source.link(&mut first)?;
    if first_len == 0 || first_len > IMAGE_PATH_CAP {
        return Err(TraceProofUnknown::Budget.into());
    }
    let mut last = [0u8; IMAGE_PATH_CAP + 1];
    work.external_read(proof)?;
    let last_len = source.link(&mut last)?;
    if last_len == 0 || last_len > IMAGE_PATH_CAP {
        return Err(TraceProofUnknown::Budget.into());
    }
    let links_changed = first[..first_len] != last[..last_len];
    if proof.is_cgroup() && links_changed {
        return Err(TraceProofUnknown::ExecChanged.into());
    }
    work.external_read(proof)?;
    if source.stat()? != before || links_changed {
        return Err(TraceProofUnknown::ExecChanged.into());
    }
    work.external_read(proof)?;
    if source.namespace()? != namespace {
        return Err(TraceProofUnknown::NamespaceMismatch.into());
    }
    work.external_read(proof)?;
    if source.birth(proof, work)? != birth {
        return Err(TraceProofUnknown::TargetGone.into());
    }
    work.external_read(proof)?;
    if source.exited()? {
        return Err(TraceProofUnknown::TargetGone.into());
    }
    work.check(proof)?;
    // Count lossy UTF-8 expansion before allocating its sole owned String.
    let mut rest = &first[..first_len];
    let mut utf8_len = 0usize;
    loop {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                utf8_len += text.len();
                break;
            }
            Err(error) => {
                utf8_len += error.valid_up_to() + 3;
                if utf8_len > IMAGE_PATH_CAP {
                    return Err(TraceProofUnknown::Budget.into());
                }
                let consumed = error.valid_up_to()
                    + error
                        .error_len()
                        .unwrap_or(rest.len() - error.valid_up_to());
                rest = &rest[consumed..];
            }
        }
    }
    if utf8_len > IMAGE_PATH_CAP {
        return Err(TraceProofUnknown::Budget.into());
    }
    // Allocate exactly once at the validated output size; lossy conversion's
    // usual growth strategy can retain excess capacity beyond its byte charge.
    let mut path = String::with_capacity(utf8_len);
    let mut rest = &first[..first_len];
    loop {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                path.push_str(text);
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                path.push_str(
                    std::str::from_utf8(&rest[..valid])
                        .map_err(|_| TraceProofUnknown::Unreadable)?,
                );
                path.push('\u{fffd}');
                let consumed = valid + error.error_len().unwrap_or(rest.len() - valid);
                rest = &rest[consumed..];
            }
        }
    }
    Ok(ExeIdentity {
        dev: before.dev,
        ino: before.ino,
        mtime_secs: before.mtime_secs,
        mtime_nanos: before.mtime_nanos,
        path: Some(ExeIdentity::display_path(path)),
    })
}

#[cfg(test)]
pub(super) struct FixtureSample<'a> {
    pub(super) view: &'a crate::process::ProcessView,
    pub(super) proof: &'a ProofSession,
    pub(super) link: &'a [u8],
    pub(super) after_first_link: Option<&'a mut dyn FnMut()>,
}

#[cfg(test)]
impl SampleSource for FixtureSample<'_> {
    fn exited(&mut self) -> Result<bool, TraceProofUnknown> {
        assert!(self.proof.usage().1 >= SAMPLE_WORK_BYTES);
        self.view
            .original_exited()
            .map_err(|_| TraceProofUnknown::Unreadable)
    }
    fn stat(&mut self) -> Result<ExeStat, TraceProofUnknown> {
        Ok(ExeStat {
            dev: 1,
            ino: 2,
            mtime_secs: 3,
            mtime_nanos: 4,
        })
    }
    fn link(&mut self, buf: &mut [u8; IMAGE_PATH_CAP + 1]) -> Result<usize, TraceProofUnknown> {
        let n = self.link.len().min(buf.len());
        buf[..n].copy_from_slice(&self.link[..n]);
        if let Some(after) = self.after_first_link.take() {
            after();
        }
        Ok(n)
    }
    fn birth(
        &mut self,
        proof: &ProofSession,
        work: &mut TraceWorkTicket,
    ) -> Result<u64, TraceWorkError> {
        // Same drain loop and read charges as the production OS reader,
        // over canned stat bytes carrying this view's start time at
        // field 22 (zero-based index 19 past the command).
        let start_time = self
            .view
            .start_time()
            .ok_or(TraceProofUnknown::Unreadable)?;
        let stat = format!(
            "{} (fixture) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 {start_time} 20 21",
            self.view.pid()
        );
        sample_sources::drain_birth(proof, work, &mut std::io::Cursor::new(stat.into_bytes()))
    }
    fn namespace(&mut self) -> Result<crate::process::MountNamespaceId, TraceProofUnknown> {
        Ok(self.view.mount_namespace())
    }
}
