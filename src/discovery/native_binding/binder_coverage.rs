//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/native_binding.rs
//!
//! Binder: exec coverage and revalidation.

use super::*;

impl NativeBinder {
    /// Sticky lifecycle-evidence loss in `domain` (exec-table shed,
    /// an incomplete lifecycle drain, discovery ring loss, or
    /// malformed records): unidentified images of this domain
    /// without a joined EXEC read `exec_record_lost`.
    pub(crate) fn lifecycle_loss_noted(&self, domain: NativeDomainId) -> bool {
        self.domain_indices
            .get(&domain)
            .is_some_and(|index| self.domains[*index].loss_ns.is_some())
    }

    pub(super) fn domain_index(&mut self, domain: NativeDomainId) -> usize {
        match self.domain_indices.get(&domain).copied() {
            Some(index) => index,
            None => {
                let index = self.domains.len();
                self.domains.push(DomainState::new(domain));
                self.domain_indices.insert(domain, index);
                index
            }
        }
    }

    /// Keymeta Task 7 (spec §17.5): read the settled image→caller
    /// binding for one (domain, task cookie, exec sequence) triple —
    /// proven through the witness path, never synthesized here. The
    /// INFO join keys rows by caller incarnation through this query;
    /// unknown domains, tickets and exec sequences refuse (`None`),
    /// and the row is refused with the named counted
    /// `info_caller_unavailable` gap. Read-only: an unknown domain
    /// refuses without creating state.
    pub(crate) fn bound_caller_for_image(
        &self,
        domain: NativeDomainId,
        cookie: DomainCookie,
        exec_id: u64,
    ) -> Option<CallerId> {
        let index = *self.domain_indices.get(&domain)?;
        self.domains
            .get(index)?
            .cookies
            .get(&cookie)?
            .get(&exec_id)?
            .bound
    }

    /// Where `coverage`'s domain began recording execs (the facade's
    /// activation stamp). The first report wins: coverage never restarts
    /// later within one domain. Tests only: production passes the
    /// current exit witness explicitly.
    #[cfg(test)]
    pub(crate) fn note_exec_coverage(&mut self, coverage: ExecCoverage) {
        self.note_exec_coverage_with_validator(coverage, None);
    }

    /// [`Self::note_exec_coverage`] with the current exit witness for
    /// the decisions it releases: exit snapshots revalidate against
    /// it, and refuse without one.
    pub(crate) fn note_exec_coverage_with_validator(
        &mut self,
        coverage: ExecCoverage,
        exit_validator: Option<&dyn ExitWitnessValidator>,
    ) {
        let index = self.domain_index(coverage.domain());
        let state = &mut self.domains[index];
        if state.coverage_ns.is_none() {
            state.coverage_ns = Some(coverage.start_ns());
        }
        self.decide_ready(index, exit_validator);
    }

    /// Whether `domain` recorded every exec from `first_seen_ns` on.
    pub(crate) fn execs_covered_since(&self, domain: NativeDomainId, first_seen_ns: u64) -> bool {
        self.domain_indices
            .get(&domain)
            .and_then(|index| self.domains.get(*index))
            .is_some_and(|state| !state.predates_coverage(first_seen_ns))
    }

    /// Whether the revalidation pass of `domain` found `caller`, admitted
    /// before its coverage start, unchanged.
    pub(crate) fn revalidated(&self, domain: NativeDomainId, caller: CallerId) -> bool {
        self.domain_indices
            .get(&domain)
            .and_then(|index| self.domains.get(*index)?.revalidated.as_ref())
            .is_some_and(|revalidated| revalidated.contains(&caller))
    }

    /// Domains whose revalidation pass is due for a scan pass that started
    /// at `pass_start_ns`: coverage known, started no later than the pass,
    /// and not yet revalidated. Each with its coverage start (the admission
    /// cutoff the pass revalidates below).
    pub(crate) fn revalidation_due(&self, pass_start_ns: u64) -> Vec<(NativeDomainId, u64)> {
        self.domains
            .iter()
            .filter(|state| state.revalidated.is_none())
            .filter_map(|state| {
                let start = state.coverage_ns?;
                (start <= pass_start_ns).then_some((state.domain, start))
            })
            .collect()
    }

    /// The revalidation pass of `domain`: `revalidated` are the
    /// incarnations admitted before its coverage start that a scan pass
    /// started at `pass_start_ns` found unchanged (same pin, start time and
    /// exe identity). Ignored unless that pass started at or after the
    /// coverage start; only the first qualifying pass counts.
    /// Tests only: production passes the current exit witness explicitly.
    #[cfg(test)]
    pub(crate) fn note_revalidation(
        &mut self,
        domain: NativeDomainId,
        pass_start_ns: u64,
        revalidated: HashSet<CallerId>,
    ) {
        self.note_revalidation_with_validator(domain, pass_start_ns, revalidated, None);
    }

    /// [`Self::note_revalidation`] with the current exit witness for
    /// the decisions it releases: exit snapshots revalidate against
    /// it, and refuse without one.
    pub(crate) fn note_revalidation_with_validator(
        &mut self,
        domain: NativeDomainId,
        pass_start_ns: u64,
        revalidated: HashSet<CallerId>,
        exit_validator: Option<&dyn ExitWitnessValidator>,
    ) {
        let Some(index) = self.domains.iter().position(|state| state.domain == domain) else {
            return;
        };
        let state = &mut self.domains[index];
        if state.revalidated.is_some()
            || state.coverage_ns.is_none_or(|start| pass_start_ns < start)
        {
            return;
        }
        state.revalidated = Some(revalidated);
        self.decide_ready(index, exit_validator);
    }
}
