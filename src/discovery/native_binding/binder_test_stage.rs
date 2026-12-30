//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/native_binding.rs
//!
//! Binder: test staging of sequences and sightings.

use super::*;

impl NativeBinder {
    /// Test-only: pending rows examined by retired-caller releases.
    #[cfg(test)]
    pub(crate) fn release_pending_visits_for_test(&self) -> u64 {
        self.release_pending_visits
    }

    /// Test-only: cookie sequences examined by retired-caller releases.
    #[cfg(test)]
    pub(crate) fn release_cookie_visits_for_test(&self) -> u64 {
        self.release_cookie_visits
    }

    /// Test-only: cookie sequences cleared by caller folds.
    #[cfg(test)]
    pub(crate) fn fold_sequence_visits_for_test(&self) -> u64 {
        self.fold_sequence_visits
    }

    /// Test-only: stage one cookie sequence bound to `bound` (or
    /// unbound), like a decided row left it.
    #[cfg(test)]
    pub(crate) fn stage_cookie_for_test(
        &mut self,
        domain: NativeDomainId,
        ticket: u64,
        exec: u64,
        bound: Option<CallerId>,
    ) {
        let index = self.domain_index(domain);
        self.domains[index]
            .cookies
            .entry(DomainCookie::new(domain, ticket))
            .or_default()
            .insert(
                exec,
                ExecSeen {
                    bound,
                    last_t0_ns: 0,
                    last_tgid: 0,
                },
            );
    }

    /// Test-only: stage one pending row sighting `caller` (its horizons
    /// uncovered, so it stays pending until drained).
    #[cfg(test)]
    pub(crate) fn stage_pending_sighting_for_test(
        &mut self,
        domain: NativeDomainId,
        caller: CallerId,
        ticket: u64,
    ) {
        let index = self.domain_index(domain);
        self.domains[index].pending.push_back(Pending {
            row: WitnessRow::scripted(
                domain,
                ticket,
                1,
                crate::discovery::inventory_attach_set::AttachObjectId::scripted(0),
                crate::discovery::inventory_attach_set::EndpointId(0),
                0,
                0,
            ),
            read_ns: None,
            sighting: Some(Sighting {
                caller,
                first_seen_ns: 0,
                unchanged_ns: Some(0),
                query: CookieQuery::NoCookie,
                late: false,
                sighted_ns: None,
            }),
            retained: None,
            retained_is_exit: false,
            read_healthy: true,
            resight_due: false,
            exit_retry_owed: false,
            last_attempt: None,
            told: None,
        });
        self.census.pending = self.census.pending.saturating_add(1);
    }

    /// Test-only: stage one pending row with a retained fallback for
    /// `caller` (its horizons uncovered, so it stays pending).
    #[cfg(test)]
    pub(crate) fn stage_pending_retained_for_test(
        &mut self,
        domain: NativeDomainId,
        caller: CallerId,
        ticket: u64,
    ) {
        let index = self.domain_index(domain);
        self.domains[index].pending.push_back(Pending {
            row: WitnessRow::scripted(
                domain,
                ticket,
                1,
                crate::discovery::inventory_attach_set::AttachObjectId::scripted(0),
                crate::discovery::inventory_attach_set::EndpointId(0),
                0,
                0,
            ),
            read_ns: None,
            sighting: None,
            retained: Some(RetainedCaller {
                id: caller,
                first_seen_ns: 0,
                last_seen_ns: 0,
                retired: true,
                start_time: Some(1),
                exe_present: true,
                exec_observed: true,
                lifecycle: CallerLifecycle::Exited,
            }),
            retained_is_exit: false,
            read_healthy: true,
            resight_due: false,
            exit_retry_owed: false,
            last_attempt: None,
            told: None,
        });
        self.census.pending = self.census.pending.saturating_add(1);
    }

    /// Test-only: drain pending rows through the production decide
    /// path after covering their horizons (the trigger is test
    /// scaffolding; every decision is production).
    #[cfg(test)]
    pub(crate) fn drain_pending_for_test(&mut self, domain: NativeDomainId) {
        let index = self.domain_index(domain);
        for pending in &mut self.domains[index].pending {
            pending.read_ns = Some(1);
        }
        self.domains[index].lifecycle_ns = Some(2);
        self.domains[index].health_ns = Some(2);
        self.decide_ready(index, None);
    }

    /// Test-only: every caller still bound to a cookie sequence.
    #[cfg(test)]
    pub(crate) fn cookie_bound_owners_for_test(&self) -> Vec<CallerId> {
        let mut owners = Vec::new();
        for domain in &self.domains {
            for execs in domain.cookies.values() {
                for seen in execs.values() {
                    if let Some(bound) = seen.bound {
                        owners.push(bound);
                    }
                }
            }
        }
        owners.sort();
        owners
    }

    /// Test-only: remembered exec instants across all open domains.
    #[cfg(test)]
    pub(crate) fn exec_instants_for_test(&self) -> usize {
        self.domains.iter().map(|domain| domain.exec_ns.len()).sum()
    }

    /// Test-only: remembered exec sequences across all open domains.
    #[cfg(test)]
    pub(crate) fn cookie_sequences_for_test(&self) -> usize {
        self.domains
            .iter()
            .map(|domain| {
                domain
                    .cookies
                    .values()
                    .map(|execs| execs.len())
                    .sum::<usize>()
            })
            .sum()
    }
}
