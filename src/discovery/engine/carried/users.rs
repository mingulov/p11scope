//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Who else uses a file whose last known user ended. A program that loads a
//! file with hooks brings nothing to hook, so it can stay unnoticed until its
//! next scan. The hooks stay until the maps of every process were read.

use super::*;
use crate::discovery::engine::rewritten_files::{maps_deadline, read_maps_of};

/// The processes that were looked at for the files in `objects`.
#[derive(Debug, Default)]
pub(in crate::discovery::engine) struct UsersLooked {
    objects: BTreeSet<PinnedObjectId>,
    /// The time of admission tells apart two processes that had one number.
    views: BTreeMap<ProcessViewId, (u32, u64)>,
    /// They map such a file and wait for their scan. Until that ran to its end
    /// they count as users.
    found: BTreeSet<ProcessViewId>,
}

impl UsersLooked {
    fn has(&self, view: &ProcessView) -> bool {
        self.views.get(&view.id()) == Some(&(view.pid(), view.admitted_ns()))
    }

    fn forget_views(&mut self) {
        self.views.clear();
        self.found.clear();
    }

    fn add(&mut self, view: &ProcessView) {
        self.found.remove(&view.id());
        self.views
            .insert(view.id(), (view.pid(), view.admitted_ns()));
    }
}

impl CarriedState {
    /// A scan of this process ran to its end: what it maps is known.
    pub(in crate::discovery::engine) fn note_scanned(&mut self, view: &ProcessView) {
        self.users.add(view);
    }

    /// `pid` opened a provider file and may map it now.
    pub(in crate::discovery::engine) fn look_again(&mut self, pid: u32) {
        self.users.views.retain(|_, (looked, _)| *looked != pid);
    }
}

impl Engine {
    fn carried_objects(&self) -> BTreeSet<PinnedObjectId> {
        let modules = self.publish.modules().iter();
        modules
            .filter(|module| module.scanned.view == Self::CARRIED_VIEW_ID)
            .map(|module| module.object)
            .collect()
    }

    fn all_were_looked_at(&self, ended: &BTreeSet<ProcessViewId>) -> bool {
        let views = self.view_table.views().iter();
        let mut views = views.filter(|view| !ended.contains(&view.id()));
        views.all(|view| self.carried.users.has(view))
    }

    /// Whether every process was looked at since the last file lost its user.
    pub(super) fn all_users_looked_for(&self) -> bool {
        self.carried_objects()
            .is_subset(&self.carried.users.objects)
            && self.all_were_looked_at(&BTreeSet::new())
    }

    pub(super) fn look_for_carried_users(&mut self) {
        let objects = self.carried_objects();
        self.look_for_users(objects, &BTreeSet::new());
    }

    /// The hooked files that only the `ended` processes are known to use and
    /// that somebody else may use all the same.
    pub(in crate::discovery::engine) fn may_have_other_users(
        &mut self,
        ended: &BTreeSet<ProcessViewId>,
    ) -> BTreeSet<PinnedObjectId> {
        let plan = self.publish.plan();
        let slots = plan.slots.iter().filter(|slot| plan.is_active(slot.index));
        let mut left: BTreeSet<_> = slots.map(|slot| slot.object).collect();
        let modules = self.publish.modules();
        left.retain(|object| {
            let users = self.publish.users_of(*object);
            let is_gone =
                |view: &ProcessViewId| *view == Self::CARRIED_VIEW_ID || ended.contains(view);
            !users.is_empty() && users.iter().all(is_gone)
        });
        // What a process mapped before this end says nothing about a file that
        // had a known user until now. For one that nobody was known to use since
        // it was asked about, the answers stay good.
        let carried = self.carried_objects();
        let loses_user = modules
            .iter()
            .any(|row| left.contains(&row.object) && ended.contains(&row.scanned.view));
        if loses_user {
            self.carried.users.forget_views();
        }
        self.look_for_users(&left | &carried, ended);
        // A program that waits for its first scan is not asked: on a busy system
        // one always waits, and the hooks would never go.
        if self.all_were_looked_at(ended) {
            left.clear();
        }
        left
    }

    /// Reads the maps of the processes that were not looked at yet, for a
    /// limited time. One that seems to use such a file is scanned.
    fn look_for_users(
        &mut self,
        objects: BTreeSet<PinnedObjectId>,
        ended: &BTreeSet<ProcessViewId>,
    ) {
        if !objects.is_subset(&self.carried.users.objects) {
            self.carried.users.forget_views();
        }
        self.carried.users.objects = objects;
        if self.carried.users.objects.is_empty() {
            return;
        }
        // The inode number only: another container shows the file under a
        // device of its own. One scan too many does no harm.
        let modules = self.publish.modules().iter();
        #[expect(clippy::disallowed_fields, reason = "one scan too many does no harm")]
        let inodes: BTreeSet<u64> = modules
            .filter(|module| self.carried.users.objects.contains(&module.object))
            .map(|module| module.scanned.key.inode)
            .collect();
        let deadline = maps_deadline();
        let mut found = Vec::new();
        for view in self.view_table.views() {
            let users = &self.carried.users;
            let known = users.has(view) || users.found.contains(&view.id());
            if known || ended.contains(&view.id()) {
                continue;
            }
            if crate::clock::now() >= deadline {
                break;
            }
            match read_maps_of(view.retained_pin(), deadline) {
                Some(maps) if maps.iter().any(|map| inodes.contains(&map.inode)) => {
                    found.push((view.id(), view.pid()));
                    continue;
                }
                // A process whose maps cannot be read may use the file.
                Some(maps) if !maps.is_empty() => {}
                _ if view.original_exited() == Ok(true) => {}
                _ => continue,
            }
            self.carried.users.add(view);
        }
        let now = crate::attach::monotonic_ns();
        for (view, pid) in found {
            // Without a free place it is looked at again with the next pass.
            if self.request_look(pid, now) {
                self.carried.users.found.insert(view);
            }
        }
    }
}
