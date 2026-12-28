//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The report rows that say something was not looked at yet, and when they go.

use super::*;
use crate::discovery::caller_registry::GapClass;
use crate::discovery::scan::MAPPINGS_KEPT_CHANGING_REASON;
use crate::discovery::scan_pass::{LookedMembers, MappedFiles, MemberOutcome, MemberTask};
use crate::inspect_system::MemberStatus;

owned_state! {
    /// Whom the passes looked at, and the filed rows that say whom they did
    /// not. A row is remembered when it is filed, so taking it back needs no
    /// look at its words.
    pub(crate) struct LookedRows {
        looked: LookedMembers,
        /// Every filed row a later look can take back, with whether the pass
        /// that filed it is still to be judged.
        filed: HashMap<RegistryGap, bool>,
        /// A process exited before any pass looked at it: its row stays, and
        /// so do the rows about the whole scope.
        exited_unseen: bool,
        /// Whether the last applied pass left nobody to look at.
        all_looked: bool,
        /// Whom the last pass read while a library came or went. One that
        /// starts is read whole by the next pass and needs no row.
        moving: BTreeSet<u32>,
    }
}

impl LookedRows {
    pub(crate) fn new() -> Self {
        Self {
            looked: LookedMembers::default(),
            filed: HashMap::new(),
            exited_unseen: false,
            all_looked: false,
            moving: BTreeSet::new(),
        }
    }

    pub(crate) fn looked(&self) -> &LookedMembers {
        &self.looked
    }

    /// The processes that a row names as not looked at.
    pub(crate) fn named_pids(&self) -> Vec<u32> {
        self.filed.keys().filter_map(|row| row.pid).collect()
    }

    pub(crate) fn all_looked(&self) -> bool {
        self.all_looked
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Files a row of the pass being applied that goes once what it names has
    /// been looked at: the process of its pid, or without a pid everybody.
    pub(super) fn record_until_looked(&mut self, row: RegistryGap) {
        self.looked_rows.filed.insert(row.clone(), true);
        self.registry.record_gap(row);
    }

    /// The same for a row filed after the pass was judged: the next pass may
    /// already take it back.
    pub(super) fn record_until_next_look(&mut self, row: RegistryGap) {
        self.looked_rows.filed.insert(row.clone(), false);
        self.registry.record_gap(row);
    }

    /// Records whom this pass looked at: whoever it scanned to the end, the
    /// cgroup members it took, and whoever maps nothing left unexamined.
    pub(super) fn note_looked_members(
        &mut self,
        catalog: &crate::inspect_system::Catalog,
        outcomes: &[(MemberTask, MemberOutcome, u64)],
        taken: Option<&BTreeSet<u32>>,
    ) {
        let looked: Vec<_> = outcomes
            .iter()
            .filter(|((pid, _), outcome, _)| {
                *outcome == MemberOutcome::Decoded
                    || taken.is_some_and(|taken| taken.contains(pid))
                    || catalog.seen.covered.contains(pid)
            })
            .map(|(task, _, _)| (*task, catalog.seen.files.get(&task.0).copied()))
            .collect();
        self.looked_rows.looked.note(looked);
    }

    /// Whether `pid` was looked at and maps nothing new since.
    pub(super) fn looked_at(&self, catalog: &crate::inspect_system::Catalog, pid: u32) -> bool {
        (self.looked_rows.looked).still_holds(pid, catalog.seen.files.get(&pid).copied())
    }

    /// Whether a cgroup pass did not scan this member, and it maps the files it
    /// mapped when it was looked at.
    pub(super) fn stands_as_looked(
        &self,
        catalog: &crate::inspect_system::Catalog,
        process: &crate::inspect_system::ProcessRecord,
    ) -> bool {
        matches!(self.engine.inputs.scope(), Scope::Cgroup { .. })
            && matches!(
                process.status,
                MemberStatus::NotSelected { loss: None } | MemberStatus::MapsMatched
            )
            && matches!(
                catalog.seen.files.get(&process.pid),
                Some(MappedFiles::Files(_))
            )
            && self.looked_at(catalog, process.pid)
    }

    /// Files a row for each program that this pass and the one before both read
    /// while it loaded or unloaded a library. What an earlier look found says
    /// nothing about that library.
    fn name_the_moving(&mut self, catalog: &crate::inspect_system::Catalog) {
        let before = std::mem::take(&mut self.looked_rows.moving);
        for (pid, library) in &catalog.seen.moving {
            if before.contains(pid) {
                self.record_until_looked(RegistryGap {
                    caller: self.adapter.live_id(*pid),
                    module: None,
                    pid: Some(*pid),
                    subject: library.clone(),
                    reason: MAPPINGS_KEPT_CHANGING_REASON.into(),
                    budget: None,
                    units: None,
                });
            }
        }
        self.looked_rows.moving = catalog.seen.moving.keys().copied().collect();
    }

    /// Takes back the rows of earlier passes that say something was not
    /// looked at, once it has been. A row stays for a process no pass looked
    /// at; the rows about the whole scope stay while there is one.
    pub(super) fn retire_looked_rows(
        &mut self,
        catalog: &crate::inspect_system::Catalog,
        taken: Option<&BTreeSet<u32>>,
    ) {
        self.name_the_moving(catalog);
        // A process whose map was not read this time is not known to have
        // changed: it waits only when no pass ever looked at it.
        let mut waiting = self.looked_rows.exited_unseen
            || (catalog.seen.unread.iter()).any(|pid| !self.looked_rows.looked.ever(*pid));
        let mut retired = Vec::new();
        let mut scope = Vec::new();
        let mut filed = std::mem::take(&mut self.looked_rows.filed);
        // The registry had no room for some rows of earlier passes; those of
        // this pass reach it with the commit.
        if filed.len() > self.registry.gaps().len() {
            let held: HashSet<&RegistryGap> = self.registry.gaps().iter().collect();
            filed.retain(|row, new| *new || held.contains(row));
        }
        filed.retain(|row, new| {
            let new = std::mem::take(new);
            let Some(pid) = row.pid else {
                if !new {
                    scope.push(row.clone());
                }
                return true;
            };
            // One that loaded libraries was read whole now. The files it maps
            // are not known where every member is scanned.
            let loaded = row.reason == MAPPINGS_KEPT_CHANGING_REASON;
            if loaded && taken.is_some_and(|taken| taken.contains(&pid))
                || self.looked_at(catalog, pid)
            {
                retired.push(row.clone());
                return false;
            }
            waiting = true;
            let exited = crate::process::process_start_time(pid).is_err();
            // It can have been looked at before it loaded them.
            self.looked_rows.exited_unseen |= exited && !loaded;
            !exited
        });
        // A cgroup pass that could not hook looked at nobody, and a pass that
        // could not read someone's maps cannot say all were looked at.
        let all_looked = !waiting
            && taken.is_none_or(|taken| !taken.is_empty())
            && catalog.snapshots_unavailable == 0;
        self.looked_rows.all_looked = all_looked;
        if all_looked {
            for row in &scope {
                filed.remove(row);
            }
            retired.append(&mut scope);
        }
        self.looked_rows.filed = filed;
        for row in retired {
            self.registry.classify_gap(row, GapClass::Cleared);
        }
    }
}
