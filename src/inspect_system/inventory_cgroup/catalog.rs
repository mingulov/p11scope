//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system/inventory_cgroup.rs

use super::*;

impl CgroupCollection {
    /// Pure lowering is delayed until validation. Invalid members cannot
    /// contribute objects through a previously computed attach plan.
    pub(crate) fn catalog(&mut self, allowed: &BTreeSet<u32>) -> Catalog {
        let mut collection = self
            .collection
            .take()
            .expect("one collection consumes its facts once");
        let mut bound = self
            .bound
            .take()
            .expect("one collection consumes its bound facts once");
        let mut attributed = self.attributed.take();
        let units = collection
            .members
            .len()
            .saturating_add(bound.reconciled.len())
            .saturating_add(bound.unresolved.len())
            .saturating_add(bound.bind_gaps.len())
            .saturating_mul(8);
        // The final charge accounts the lowering. On exhaustion it latches
        // the work-limit stop — the transaction still incompletes through
        // `outcome()`, so the exhaustion gap stages — while the collected
        // members are kept like `catalog_scan_only`: partial members beside
        // the gap, never an emptied catalog.
        let _ = self.work.charge(units);
        collection
            .members
            .retain(|member| allowed.contains(&member.pid));
        bound.reconciled.retain(|(pid, _, _)| allowed.contains(pid));
        bound
            .unresolved
            .retain(|(pid, _, _, _)| allowed.contains(pid));
        bound
            .bind_gaps
            .retain(|gap| gap.pid.is_none_or(|pid| allowed.contains(&pid)));
        // Before the rows of those an earlier pass looked at are left out.
        let mut seen = maps_seen(&collection, attributed.as_ref());
        seen.unread = std::mem::take(&mut self.unread);
        seen.moving = std::mem::take(&mut self.moving);
        // Past the deep-scan limit: who maps something that no scan of this
        // pass or an earlier one has examined.
        let not_looked: BTreeSet<u32> = attributed
            .iter()
            .flat_map(|attributed| attributed.attribution.unexamined.keys())
            .chain(collection.sweep_unavailable.iter())
            .filter(|pid| {
                let now = seen.files.get(pid).copied();
                !self.looked_earlier.still_holds(**pid, now) && !collection.selected.contains(pid)
            })
            // Whose map was not read waits when no pass ever looked at it.
            .chain((seen.unread.iter()).filter(|pid| !self.looked_earlier.ever(**pid)))
            .copied()
            .collect();
        if let Some(attributed) = &mut attributed {
            attributed
                .attribution
                .members
                .retain(|member| allowed.contains(&member.pid));
            attributed
                .attribution
                .unexamined
                .retain(|pid, _| not_looked.contains(pid));
        }
        let stayed = (self.originals.keys())
            .filter(|pid| !self.left.contains(**pid))
            .count();
        if allowed.len() != stayed {
            // Members this pass neither scanned nor lost only wait for a
            // later one.
            let only_wait = allowed.iter().all(|pid| self.originals.contains_key(pid))
                && (self.originals.keys())
                    .filter(|pid| !allowed.contains(pid) && !self.left.contains(**pid))
                    .all(|pid| !collection.selected.contains(pid));
            self.note(ScopedCollectionOutcome::Incomplete(if only_wait {
                ScopedCollectionGap::NotAllLookedAt
            } else {
                ScopedCollectionGap::ScanIncomplete
            }));
        }
        // A pass that ran out of work, or scanned nobody, can claim nothing
        // about what the others map.
        let examined_nothing = self.out_of_work() || collection.selected.is_empty();
        let (members, limit) = (collection.enumerated.len(), collection.cap);
        // No transaction scope gap is pushed here: per-pass
        // continuation is signaled by the driver warning and the
        // live terminal gap (both render current progress), while
        // terminal verdicts are owned solely by the commit path
        // (which skips resumed progress and records each stall
        // once). Pushing here as well would persist every pass's
        // in-progress totals as stale history and record each
        // stall verdict twice.
        let mut catalog = assemble(
            collection,
            bound,
            attributed,
            self.policy,
            self.admission_scope,
        );
        // Nothing is complete while members wait, while the walk returned
        // only a part of the cgroup, or after such a pass.
        let unknown = !not_looked.is_empty() || !seen.unread.is_empty();
        if unknown || !self.whole_scope || examined_nothing {
            catalog
                .notes
                .retain(|gap| gap.subject != "discovery capped");
        }
        if !not_looked.is_empty() {
            let waiting = format!(
                "{} processes have not been looked at yet (later passes take them)",
                not_looked.len()
            );
            let capped = (catalog.skipped.iter_mut())
                .find(|gap| coverage_row(gap) == Some(CoverageRow::Capped));
            if let Some(gap) = capped {
                gap.reason.push_str("; ");
                gap.reason.push_str(&waiting);
            } else {
                catalog.skipped.push(PidGap::scope(Skipped {
                    subject: "discovery capped".into(),
                    reason: format!("{members} processes in scope (limit {limit}); {waiting}"),
                }));
            }
        }
        catalog.seen = seen;
        catalog.seen.part_of_scope = !self.whole_scope;
        catalog.stage_timings = std::mem::take(&mut self.timings);
        catalog
    }
    /// Members a stopped pass-0 actually scanned (data-always): deep-scan
    /// attributable with their pinned generation still matching. Pure and
    /// bounded by the already-collected members; no work charge, fence, or
    /// end-sample proof, so it must only feed the scan-only commit path,
    /// which discloses the stop and never attaches counts.
    pub(crate) fn scan_only_observed(&self) -> BTreeSet<u32> {
        let mut observed = BTreeSet::new();
        let Some(collection) = &self.collection else {
            return observed;
        };
        for member in &collection.members {
            if member.status.attributable()
                && member.generation.as_ref()
                    == self
                        .originals
                        .get(&member.pid)
                        .map(|original| &original.generation)
            {
                observed.insert(member.pid);
            }
        }
        if let Some(attributed) = &self.attributed {
            for member in &attributed.attribution.members {
                if self.originals.get(&member.pid).is_some_and(|original| {
                    original.generation.start_time == Some(member.start_time)
                        && original.generation.exe.as_ref() == Some(&member.exe)
                }) {
                    observed.insert(member.pid);
                }
            }
        }
        observed
    }
    /// Lower a stopped pass-0's scanned members for display only. Like
    /// `catalog` but without work charges or end-sample authority: members
    /// the stop skipped stay out, a bind the stop skipped runs now over the
    /// bounded partial input, and the outcome gap always discloses the
    /// incomplete transaction.
    pub(crate) fn catalog_scan_only(&mut self, allowed: &BTreeSet<u32>) -> Catalog {
        let mut collection = self
            .collection
            .take()
            .expect("one collection consumes its facts once");
        let mut bound = self
            .bound
            .take()
            .expect("one collection consumes its bound facts once");
        let mut attributed = self.attributed.take();
        if bound.reconciled.is_empty() && bound.unresolved.is_empty() {
            let manifests = std::mem::take(&mut bound.count_manifests);
            let mut fresh = bind_collection(&mut collection);
            fresh.count_manifests = manifests;
            bound = fresh;
        }
        collection
            .members
            .retain(|member| allowed.contains(&member.pid));
        bound.reconciled.retain(|(pid, _, _)| allowed.contains(pid));
        bound
            .unresolved
            .retain(|(pid, _, _, _)| allowed.contains(pid));
        bound
            .bind_gaps
            .retain(|gap| gap.pid.is_none_or(|pid| allowed.contains(&pid)));
        if let Some(attributed) = &mut attributed {
            attributed
                .attribution
                .members
                .retain(|member| allowed.contains(&member.pid));
            attributed
                .attribution
                .unexamined
                .retain(|pid, _| allowed.contains(pid));
        }
        self.note(ScopedCollectionOutcome::Incomplete(
            ScopedCollectionGap::ScanIncomplete,
        ));
        // No generic scope-gap push here: the coordinator records the
        // specific operator-stop gap for this path, so the report names
        // the stop once instead of carrying a duplicate generic entry.
        let mut catalog = assemble(
            collection,
            bound,
            attributed,
            self.policy,
            self.admission_scope,
        );
        catalog.stage_timings = std::mem::take(&mut self.timings);
        catalog
    }
}
