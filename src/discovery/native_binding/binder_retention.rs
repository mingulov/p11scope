//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/native_binding.rs
//!
//! Binder: pruning and retired retention release.

use super::*;

impl NativeBinder {
    /// Free per-process exec state for departed tasks (R-C51-5): a gone
    /// process can never start a new incarnation, so its remembered exec
    /// instant only orders rows that can no longer bind. Rows still
    /// pending are kept, as are live processes' entries and anything
    /// younger than `grace_ns`. `protected` names tgids whose retained
    /// incarnation still needs the entries as decision evidence: a
    /// retained caller's late row is decided through the post-exit
    /// fallback, and the exec instant and competing image sequences are
    /// what keep it from binding the wrong image. Pruning those would
    /// turn a `exec_after_admission` refusal into a false bind. The hard
    /// limits are unchanged; this only stops a churn of short-lived
    /// processes from filling them.
    pub(crate) fn prune_departed<G, P>(
        &mut self,
        mut gone: G,
        protected: P,
        now_ns: u64,
        grace_ns: u64,
    ) where
        G: FnMut(u32) -> bool,
        P: Fn(u32) -> bool,
    {
        let Self {
            domains,
            gone_since,
            ..
        } = self;
        let mut referenced = std::collections::HashSet::new();
        for domain in domains.iter_mut() {
            if domain.finished {
                continue;
            }
            let pending_tgids: std::collections::HashSet<u32> = domain
                .pending
                .iter()
                .map(|pending| pending.row.host_tgid)
                .collect();
            domain
                .unanswered
                .retain(|tgid| protected(tgid) || !gone(tgid));
            // Cheap evidence/protection checks precede the `/proc` read.
            domain.exec_ns.retain(|tgid, _latest| {
                if protected(*tgid) || pending_tgids.contains(tgid) {
                    referenced.insert(*tgid);
                    return true;
                }
                if !gone(*tgid) {
                    gone_since.remove(tgid);
                    referenced.insert(*tgid);
                    return true;
                }
                let since = *gone_since.entry(*tgid).or_insert(now_ns);
                if now_ns.saturating_sub(since) < grace_ns {
                    referenced.insert(*tgid);
                    return true;
                }
                false
            });
            // An image cookie whose process was gone longer than the grace
            // cannot receive a new row; keeping its exec sequences only
            // grows the per-image map. A bound caller, a pending row or a
            // retained caller's veto still needs it.
            let live_cookies: std::collections::HashSet<DomainCookie> =
                domain.callers.values().map(|(cookie, _)| *cookie).collect();
            let pending_cookies: std::collections::HashSet<DomainCookie> = domain
                .pending
                .iter()
                .map(|pending| pending.row.cookie())
                .collect();
            domain.cookies.retain(|cookie, execs| {
                if live_cookies.contains(cookie) || pending_cookies.contains(cookie) {
                    return true;
                }
                execs.values().any(|seen| {
                    if protected(seen.last_tgid) {
                        referenced.insert(seen.last_tgid);
                        return true;
                    }
                    if !gone(seen.last_tgid) {
                        gone_since.remove(&seen.last_tgid);
                        referenced.insert(seen.last_tgid);
                        return true;
                    }
                    let since = *gone_since.entry(seen.last_tgid).or_insert(now_ns);
                    if now_ns.saturating_sub(since) < grace_ns {
                        referenced.insert(seen.last_tgid);
                        true
                    } else {
                        false
                    }
                })
            });
        }
        gone_since.retain(|tgid, _| referenced.contains(tgid));
    }

    /// Cookies with a row still pending in `domain`: their EXEC tombstone
    /// is needed until that row decides.
    pub(crate) fn pending_cookies(
        &self,
        domain: NativeDomainId,
    ) -> std::collections::HashSet<DomainCookie> {
        self.domain_indices
            .get(&domain)
            .map(|&index| {
                self.domains[index]
                    .pending
                    .iter()
                    .map(|pending| pending.row.cookie())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The binder's retained per-ever tables for the `-v` memory line.
    pub(crate) fn retention_rows(&self) -> BinderRetentionRows {
        use crate::memory_counters::{HEAP_MAP_ENTRY, counter_row};
        use std::mem::size_of;
        let exec_ns = self.domains.iter().map(|domain| domain.exec_ns.len()).sum();
        let cookies = self
            .domains
            .iter()
            .map(|domain| domain.cookies.values().map(BTreeMap::len).sum::<usize>())
            .sum();
        let unanswered = (self.domains.iter())
            .map(|domain| domain.unanswered.len())
            .sum();
        BinderRetentionRows {
            exec_ns: counter_row(exec_ns, size_of::<(u32, ExecTimes)>(), HEAP_MAP_ENTRY),
            // One entry of the line, with the rows that nobody was found for.
            cookies: counter_row(cookies, size_of::<(u64, ExecSeen)>(), HEAP_MAP_ENTRY)
                .with(counter_row(unanswered, size_of::<Unanswered>(), 0)),
        }
    }

    /// Scan one publication's retired-caller release plan: pending
    /// references veto their callers, cookie ownership indexes by
    /// caller for direct clearing. One scan of every pending row and
    /// every cookie sequence per publication, never one full scan per
    /// caller. Clearing stays per fold ([`Self::apply_retired_release`]),
    /// so a credit-deferred caller keeps its evidence until its own
    /// fold runs. The scan counts every examined row through `unit`
    /// and aborts (returning `None`) when it asks: planning is pure,
    /// so the caller requeues its whole carry and the next pass
    /// rebuilds the plan from scratch.
    pub(crate) fn plan_retired_release(
        &mut self,
        mut unit: impl FnMut() -> bool,
    ) -> Option<BinderReleasePlan> {
        let mut vetoed: HashSet<CallerId> = HashSet::new();
        let mut owned: HashMap<CallerId, Vec<(usize, DomainCookie, u64)>> = HashMap::new();
        for (index, domain) in self.domains.iter().enumerate() {
            for pending in &domain.pending {
                #[cfg(test)]
                {
                    self.release_pending_visits = self.release_pending_visits.saturating_add(1);
                }
                if unit() {
                    return None;
                }
                if let Some(sighting) = pending.sighting.as_ref() {
                    vetoed.insert(sighting.caller);
                }
                if let Some(retained) = pending.retained {
                    vetoed.insert(retained.id);
                }
            }
            for (cookie, execs) in &domain.cookies {
                for (exec, seen) in execs {
                    #[cfg(test)]
                    {
                        self.release_cookie_visits = self.release_cookie_visits.saturating_add(1);
                    }
                    if unit() {
                        return None;
                    }
                    if let Some(bound) = seen.bound {
                        owned
                            .entry(bound)
                            .or_default()
                            .push((index, *cookie, *exec));
                    }
                }
            }
        }
        Some(BinderReleasePlan { vetoed, owned })
    }

    /// Release one retired caller's binder evidence under a release
    /// plan after its row was rendered: cached bindings, ended marks
    /// and cookie ownership. A row still pending keeps the caller (it
    /// still decides through the incarnation snapshot) and this
    /// returns false. A cleared cached binding makes any later row
    /// for that image read unknown, never attribute to a caller
    /// record that no longer exists.
    pub(crate) fn apply_retired_release(&mut self, plan: &BinderReleasePlan, id: CallerId) -> bool {
        if plan.vetoed.contains(&id) {
            return false;
        }
        self.release_caller_domains(id);
        if let Some(keys) = plan.owned.get(&id) {
            self.clear_owned_sequences(id, keys);
        }
        true
    }

    /// Drop one retired caller's cached bindings and ended marks from
    /// every domain. The atomic fold runs this with its clearing.
    pub(crate) fn release_caller_domains(&mut self, id: CallerId) {
        for domain in &mut self.domains {
            domain.callers.remove(&id);
            domain.ended.remove(&id);
        }
    }

    /// Clear cookie-sequence ownership for the given keys: each must
    /// still name `id` (the plan indexed it). The atomic fold clears
    /// all of the caller's sequences at once.
    pub(crate) fn clear_owned_sequences(
        &mut self,
        id: CallerId,
        keys: &[(usize, DomainCookie, u64)],
    ) {
        for (index, cookie, exec) in keys {
            #[cfg(test)]
            {
                self.fold_sequence_visits = self.fold_sequence_visits.saturating_add(1);
            }
            let cleared = self.domains[*index]
                .cookies
                .get_mut(cookie)
                .and_then(|execs| execs.get_mut(exec))
                .is_some_and(|seen| {
                    if seen.bound == Some(id) {
                        seen.bound = None;
                        true
                    } else {
                        false
                    }
                });
            debug_assert!(cleared, "the plan indexed this caller's sequence");
        }
    }
}
