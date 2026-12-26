//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan_pass.rs
//!
//! Member ordering and demotion across passes.

use super::*;

/// What the next pass continues: member tiers plus budget-stop
/// streaks plus per-member own-spend totals. Never-attempted members
/// scan first, then cut-short retries, then demoted members past
/// [`BUDGET_STOP_DEMOTE_AFTER`], then examined members; within each
/// tier the least-spent member scans first, so a refused prefix that
/// already spent its turns cannot camp at the head ahead of a deferred
/// tail. Streaks and spend key by task generation, so pid reuse starts
/// fresh; pruning retains enumerated tasks only.
#[derive(Debug, Clone, Default)]
pub(crate) struct ResumeCursor {
    pub(super) examined: BTreeSet<MemberTask>,
    /// Deep-scanned tasks: always a subset of [`Self::examined`]
    /// (every decoded task counts as examined; maps-matched tasks do
    /// not count as decoded). Cleared by the same events that clear
    /// examined, so the invariant holds after every note.
    pub(super) decoded: BTreeSet<MemberTask>,
    pub(super) fresh: BTreeSet<MemberTask>,
    pub(super) streaks: BTreeMap<MemberTask, u32>,
    pub(super) own_spend: BTreeMap<MemberTask, u64>,
    /// The tasks left unattempted since their last scan.
    waits: BTreeMap<MemberTask, Wait>,
    /// The tasks a pass ever got to: a later wait of theirs is a rescan's.
    attempted: BTreeSet<MemberTask>,
    /// Who had its turn in the present round of a cgroup, however it ended.
    turned: BTreeSet<MemberTask>,
}

/// Whether `tasks` holds this process. Without a start time any of its pid
/// counts: a pass that did not scan a process may not know its start time.
fn holds(tasks: &BTreeSet<MemberTask>, task: &MemberTask) -> bool {
    match task.1 {
        Some(_) => tasks.contains(task) || tasks.contains(&(task.0, None)),
        None => tasks
            .range((task.0, None)..=(task.0, Some(u64::MAX)))
            .next()
            .is_some(),
    }
}

#[derive(Debug, Clone, Copy)]
struct Wait {
    passes: u32,
    /// How many passes scanning everybody took when this wait began. It is
    /// not moved by those who arrive later.
    round: u32,
}

impl ResumeCursor {
    /// Records one applied pass's member outcomes plus each member's
    /// own work spent this pass, and returns the tasks newly demoted
    /// this pass — the driver files one [`demotion_gap_subject`] row per
    /// task, never a row per pass. Discarded passes record nothing.
    /// Noting a task with a proven generation supersedes other
    /// generations of the same pid, so pid reuse never inherits a tier,
    /// streak or spend total; call [`ResumeCursor::prune_to_live`] with
    /// the pass enumeration to drop departed pids. Unattempted members
    /// (deferred before work, never selected, exited) stay
    /// never-attempted — ahead of retried members — so a deferred tail
    /// retries before a retried prefix.
    pub(crate) fn note_member_outcomes(
        &mut self,
        outcomes: &[(MemberTask, MemberOutcome, u64)],
    ) -> Vec<MemberTask> {
        let count = |wanted: fn(&MemberOutcome) -> bool| {
            outcomes
                .iter()
                .filter(|(_, outcome, _)| wanted(outcome))
                .count()
        };
        let waiting = count(|outcome| matches!(outcome, MemberOutcome::Unattempted));
        // A maps match costs no scan: only scans make a round shorter.
        let scanned = count(|outcome| {
            !matches!(
                outcome,
                MemberOutcome::Unattempted | MemberOutcome::Examined
            )
        })
        .max(1);
        let round = u32::try_from((waiting + scanned).div_ceil(scanned)).unwrap_or(u32::MAX);
        let mut newly_demoted = Vec::new();
        for (task, outcome, own_work) in outcomes {
            if task.1.is_some() {
                let superseded = |held: &MemberTask| held.0 == task.0 && held.1 != task.1;
                self.examined.retain(|held| !superseded(held));
                self.decoded.retain(|held| !superseded(held));
                self.fresh.retain(|held| !superseded(held));
                self.streaks.retain(|held, _| !superseded(held));
                self.own_spend.retain(|held, _| !superseded(held));
                self.waits.retain(|held, _| !superseded(held));
                self.attempted.retain(|held| !superseded(held));
                self.turned.retain(|held| !superseded(held));
            }
            if matches!(outcome, MemberOutcome::Unattempted) {
                let wait = self.waits.entry(*task).or_insert(Wait { passes: 0, round });
                wait.passes = wait.passes.saturating_add(1);
            } else {
                self.waits.remove(task);
                self.attempted.insert(*task);
            }
            self.own_spend
                .entry(*task)
                .and_modify(|total| *total = total.saturating_add(*own_work))
                .or_insert(*own_work);
            match outcome {
                MemberOutcome::Examined => {
                    self.examined.insert(*task);
                    self.fresh.remove(task);
                    self.streaks.remove(task);
                }
                MemberOutcome::Decoded => {
                    self.decoded.insert(*task);
                    self.examined.insert(*task);
                    self.fresh.remove(task);
                    self.streaks.remove(task);
                }
                MemberOutcome::CutShortBudgetStop => {
                    self.examined.remove(task);
                    self.decoded.remove(task);
                    let streak = self.streaks.entry(*task).or_insert(0);
                    *streak = streak.saturating_add(1);
                    if *streak >= BUDGET_STOP_DEMOTE_AFTER {
                        // Graduates to demoted: out of the retry tier
                        // until it genuinely completes.
                        self.fresh.remove(task);
                    } else {
                        self.fresh.insert(*task);
                    }
                    if *streak == BUDGET_STOP_DEMOTE_AFTER {
                        newly_demoted.push(*task);
                    }
                }
                MemberOutcome::CutShortOther => {
                    self.examined.remove(task);
                    self.decoded.remove(task);
                    if self
                        .streaks
                        .get(task)
                        .is_none_or(|streak| *streak < BUDGET_STOP_DEMOTE_AFTER)
                    {
                        self.fresh.insert(*task);
                    }
                }
                MemberOutcome::Unattempted | MemberOutcome::Unreadable => {
                    // Stays never-attempted: out of every tier, so the
                    // next pass retries it before any retried member.
                    self.examined.remove(task);
                    self.decoded.remove(task);
                    self.fresh.remove(task);
                }
            }
        }
        newly_demoted
    }

    /// These processes of a cgroup had their turn in the present round.
    pub(crate) fn note_turns(&mut self, tasks: impl IntoIterator<Item = MemberTask>) {
        self.turned.extend(tasks);
    }

    pub(crate) fn had_turn(&self, task: &MemberTask) -> bool {
        holds(&self.turned, task)
    }

    /// Orders tasks for this pass: never-attempted first, then
    /// cut-short retries, then demoted members, then examined ones;
    /// within each tier the least-spent member scans first (pid breaks
    /// ties), so a refused prefix cannot camp at the head. Unknown tasks
    /// read never-attempted: work fails toward retry, never toward stall.
    #[cfg(test)]
    pub(crate) fn order_members(&self, tasks: &[MemberTask]) -> Vec<u32> {
        let mut never = Vec::new();
        let mut retry = Vec::new();
        let mut demoted = Vec::new();
        let mut examined = Vec::new();
        for task in tasks {
            let spend = self.own_spend.get(task).copied().unwrap_or(0);
            if self.examined.contains(task) {
                examined.push((spend, task.0));
            } else if self
                .streaks
                .get(task)
                .is_some_and(|streak| *streak >= BUDGET_STOP_DEMOTE_AFTER)
            {
                demoted.push((spend, task.0));
            } else if self.fresh.contains(task) || self.streaks.contains_key(task) {
                retry.push((spend, task.0));
            } else {
                never.push((spend, task.0));
            }
        }
        never.sort_unstable();
        retry.sort_unstable();
        demoted.sort_unstable();
        examined.sort_unstable();
        never
            .into_iter()
            .map(|(_, pid)| pid)
            .chain(retry.into_iter().map(|(_, pid)| pid))
            .chain(demoted.into_iter().map(|(_, pid)| pid))
            .chain(examined.into_iter().map(|(_, pid)| pid))
            .collect()
    }

    /// Examined tasks, for tests.
    #[cfg(test)]
    pub(crate) fn examined_for_test(&self) -> BTreeSet<MemberTask> {
        self.examined.clone()
    }

    /// Deep-scanned tasks, for tests.
    #[cfg(test)]
    pub(crate) fn decoded_for_test(&self) -> BTreeSet<MemberTask> {
        self.decoded.clone()
    }

    /// Budget-stop streaks, for tests.
    #[cfg(test)]
    pub(crate) fn streaks_for_test(&self) -> BTreeMap<MemberTask, u32> {
        self.streaks.clone()
    }

    /// Fresh retry tasks, for tests.
    #[cfg(test)]
    pub(crate) fn fresh_for_test(&self) -> BTreeSet<MemberTask> {
        self.fresh.clone()
    }

    /// Per-member own-spend totals, for tests.
    #[cfg(test)]
    pub(crate) fn own_spend_for_test(&self) -> BTreeMap<MemberTask, u64> {
        self.own_spend.clone()
    }

    /// Whether `task` is demoted (budget-stopped
    /// [`BUDGET_STOP_DEMOTE_AFTER`] passes without completing).
    pub(crate) fn is_demoted(&self, task: &MemberTask) -> bool {
        self.streaks
            .get(task)
            .is_some_and(|streak| *streak >= BUDGET_STOP_DEMOTE_AFTER)
    }

    /// Examined tasks held, for memory telemetry.
    pub(crate) fn examined_len(&self) -> usize {
        self.examined.len()
    }

    /// Every pid the cursor remembers something about.
    pub(crate) fn pids(&self) -> BTreeSet<u32> {
        (self.examined.iter().map(|task| task.0))
            .chain(self.fresh.iter().map(|task| task.0))
            .chain(self.streaks.keys().map(|task| task.0))
            .chain(self.own_spend.keys().map(|task| task.0))
            .chain(self.waits.keys().map(|task| task.0))
            .chain(self.attempted.iter().map(|task| task.0))
            .chain(self.turned.iter().map(|task| task.0))
            .collect()
    }

    /// Once every listed process has had its turn, they all wait again, so
    /// that each is scanned again and a library it has loaded since is found.
    /// How a turn ended does not matter: one process that never scans to the
    /// end would otherwise end the rounds of all.
    /// Returns whether a new round began.
    pub(crate) fn new_round_when_done(&mut self, listed: &BTreeSet<u32>) -> bool {
        let done: BTreeSet<u32> = self.turned.iter().map(|task| task.0).collect();
        let done = listed.is_subset(&done);
        if done {
            self.turned.retain(|task| !listed.contains(&task.0));
            self.examined.retain(|task| !listed.contains(&task.0));
            self.decoded.retain(|task| !listed.contains(&task.0));
        }
        done
    }

    /// Drops tasks whose pid the pass never enumerated (departed
    /// members): tiers track live pids only and stay bounded.
    pub(crate) fn prune_to_live(&mut self, live_pids: &BTreeSet<u32>) {
        self.examined.retain(|task| live_pids.contains(&task.0));
        self.decoded.retain(|task| live_pids.contains(&task.0));
        self.fresh.retain(|task| live_pids.contains(&task.0));
        self.streaks.retain(|task, _| live_pids.contains(&task.0));
        self.own_spend.retain(|task, _| live_pids.contains(&task.0));
        self.waits.retain(|task, _| live_pids.contains(&task.0));
        self.attempted.retain(|task| live_pids.contains(&task.0));
        self.turned.retain(|task| live_pids.contains(&task.0));
    }

    /// Projects the tiers to pid sets for selection: recorded tasks
    /// whose live start-time still matches, plus tasks recorded
    /// without a start-time (nothing verifiable, so nothing dropped).
    /// A recycled pid reads fresh, so reuse never inherits the old
    /// incarnation's slot. Never-attempted is the complement (any pid
    /// in no set); unknown work fails toward retry, never toward stall.
    /// Spend projects alongside the tiers, so under-cap selection orders
    /// each tier least-spent first.
    pub(crate) fn tiers_for_selection(
        &self,
        mut live_start_time: impl FnMut(u32) -> Option<u64>,
    ) -> MemberTiers {
        let mut tiers = MemberTiers::default();
        let mut identity_checks = 0u64;
        let mut starts = BTreeMap::new();
        let mut live_start_once = |pid: u32| {
            if let Some(start) = starts.get(&pid) {
                return *start;
            }
            let start = live_start_time(pid);
            identity_checks = identity_checks.saturating_add(1);
            starts.insert(pid, start);
            start
        };
        let mut live = |task: &MemberTask| {
            task.1
                .is_none_or(|start| live_start_once(task.0) == Some(start))
        };
        for task in self.examined.iter().filter(|task| live(task)) {
            tiers.examined.insert(task.0);
        }
        for task in self.decoded.iter().filter(|task| live(task)) {
            tiers.decoded.insert(task.0);
        }
        for task in self.turned.iter().filter(|task| live(task)) {
            tiers.turned.insert(task.0);
        }
        for task in self.fresh.iter().filter(|task| live(task)) {
            tiers.retry.insert(task.0);
        }
        for (task, _) in self
            .streaks
            .iter()
            .filter(|(task, _)| live(task))
            .filter(|(_, streak)| **streak >= BUDGET_STOP_DEMOTE_AFTER)
        {
            tiers.demoted.insert(task.0);
        }
        for (task, spend) in self.own_spend.iter().filter(|(task, _)| live(task)) {
            tiers
                .spend
                .entry(task.0)
                .and_modify(|total| *total = total.saturating_add(*spend))
                .or_insert(*spend);
        }
        for (task, wait) in self.waits.iter().filter(|(task, _)| live(task)) {
            if wait.passes >= wait.round && !holds(&self.attempted, task) {
                tiers.overdue.insert(task.0, wait.passes);
            }
        }
        tiers.identity_checks = identity_checks;
        tiers
    }
}

/// The cursor's tiers projected to pids for one selection pass.
/// Never-attempted members are any pid in no set. Spend maps pid to
/// cumulative own work, so under-cap selection orders each tier
/// least-spent first; pids absent from the map spent nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MemberTiers {
    pub(crate) examined: BTreeSet<u32>,
    /// Deep-scanned members: a subset of [`Self::examined`] (every
    /// decoded member counts as examined; maps-matched members do not
    /// count as decoded). A mixed shape-group is represented by a
    /// decoded member while one exists, never by a never-scanned one.
    pub(crate) decoded: BTreeSet<u32>,
    pub(crate) retry: BTreeSet<u32>,
    pub(crate) demoted: BTreeSet<u32>,
    pub(crate) spend: BTreeMap<u32, u64>,
    /// Pids that had their turn in the present round of a cgroup.
    pub(crate) turned: BTreeSet<u32>,
    /// Pids that have waited a full round, with the passes they waited.
    pub(crate) overdue: BTreeMap<u32, u32>,
    /// `/proc` start-time reads performed while projecting these tiers.
    /// The caller charges them to the pass budget before selection.
    pub(crate) identity_checks: u64,
}

impl MemberTiers {
    /// Pids selection treats as already scanned for rarity tiering:
    /// examined plus demoted (demoted members sort with the
    /// all-scanned groups, after never-scanned ones), plus those that had
    /// their turn in this round of a cgroup.
    pub(crate) fn scanned_equivalent(&self) -> BTreeSet<u32> {
        (self.examined.iter())
            .chain(&self.demoted)
            .chain(&self.turned)
            .copied()
            .collect()
    }

    /// Orders pids for an under-cap pass: never-attempted first,
    /// then cut-short retries, then demoted members, then examined
    /// ones; within each tier the least-spent member scans first (pid
    /// breaks ties), so a refused prefix cannot camp at the head.
    pub(crate) fn order_under_cap(&self, pids: &[u32]) -> Vec<u32> {
        let mut never = Vec::new();
        let mut retry = Vec::new();
        let mut demoted = Vec::new();
        let mut examined = Vec::new();
        for pid in pids {
            let spend = self.spend.get(pid).copied().unwrap_or(0);
            if self.examined.contains(pid) || self.turned.contains(pid) {
                examined.push((spend, *pid));
            } else if self.demoted.contains(pid) {
                demoted.push((spend, *pid));
            } else if self.retry.contains(pid) {
                retry.push((spend, *pid));
            } else {
                never.push((spend, *pid));
            }
        }
        never.sort_unstable();
        retry.sort_unstable();
        demoted.sort_unstable();
        examined.sort_unstable();
        never
            .into_iter()
            .map(|(_, pid)| pid)
            .chain(retry.into_iter().map(|(_, pid)| pid))
            .chain(demoted.into_iter().map(|(_, pid)| pid))
            .chain(examined.into_iter().map(|(_, pid)| pid))
            .collect()
    }
}
