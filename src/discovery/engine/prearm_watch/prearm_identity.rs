//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/prearm_watch.rs
//! Held-fd identity of pre-arm watched objects: one recheck per watched
//! object, the changes it detected, and the per-object terminal health
//! that an unproven identity gates.

use std::collections::{BTreeMap, BTreeSet};

use crate::discovery::engine::Engine;
use crate::discovery::identity::{LostPath, PinnedObjectId};
use crate::plan;
use crate::prearm_module::{IdentityRecheck, PrearmHealth};

impl Engine {
    /// One recheck per watched object. A change latches sticky per object in
    /// the pin table; a file that is still being read again, a failed look at
    /// it or an object no longer pinned is `Unproven`, never success. Beside
    /// that the named paths that lead to another file, or may do so, while
    /// their object goes on.
    pub(in crate::discovery::engine) fn recheck_prearm_identity(
        &self,
    ) -> (BTreeMap<PinnedObjectId, IdentityRecheck>, Vec<LostPath>) {
        let named = self.inputs.named_inputs();
        let mut lost = Vec::new();
        let mut checks = BTreeMap::new();
        for id in self.prearm_watch.prearm.watches().keys() {
            let answer = self.publish.pinned().named_provider_answer(*id, named);
            lost.extend(answer.lost);
            checks.insert(*id, IdentityRecheck::of(answer.file));
        }
        (checks, lost)
    }

    /// One row for each path named in advance that leads to another file by now,
    /// or may do so, while the file that was there stays watched.
    pub(in crate::discovery::engine) fn file_lost_named_paths(&mut self, lost: &[LostPath]) {
        for path in lost {
            self.publish.file_unproven_module(path.row(), false);
        }
    }

    /// Publishes the changes a recheck detected. Under an unknown terminal
    /// stop (`unknown_stop`) a newly detected change still ends the watch
    /// with its exact bracket, but the coverage end stays unknown: the
    /// detection ran in the blind tail after the stop (packet 6.13 round-4,
    /// re-audit finding 1). Watches already closed before the stop keep
    /// their first end either way.
    pub(in crate::discovery::engine) fn apply_prearm_object_changes(
        &mut self,
        checks: &BTreeMap<PinnedObjectId, IdentityRecheck>,
        unknown_stop: bool,
    ) -> Vec<PinnedObjectId> {
        let mut newly = Vec::new();
        for (id, check) in checks {
            if *check != IdentityRecheck::Changed {
                continue;
            }
            let id = *id;
            let bracket = self.publish.pinned().change_bracket(id);
            if let Some(watch) = self.prearm_watch.prearm.get_mut(id) {
                let was_ended = watch.is_ended();
                match bracket {
                    Some(bracket) if unknown_stop => {
                        watch.note_object_changed_unknown_stop(bracket)
                    }
                    Some(bracket) => watch.note_object_changed(bracket),
                    // Detected but the clock never yielded the bounds: the
                    // end is still disclosed, only its instants are not.
                    // Under an unknown stop the terminal detection ran in
                    // the blind tail: never a bound sampled past it.
                    None => {
                        let bound = if unknown_stop {
                            None
                        } else {
                            crate::attach::monotonic_ns()
                        };
                        watch.end(crate::render::PrearmWatchEnd::ObjectChanged, bound)
                    }
                }
                if !was_ended {
                    newly.push(id);
                }
            }
        }
        if !newly.is_empty() {
            self.retire_prematurely_ended_watch_slots();
            self.rerender_prearm_watches();
        }
        newly
    }

    /// Terminal health per watched object, including a retained watch with
    /// no current module in the plan: attach failures are scoped to the
    /// object's module, identity to the object itself (a sibling's failed
    /// recheck never voids this object's claim).
    pub(in crate::discovery::engine) fn prearm_health_by_object(
        &self,
        global: &PrearmHealth,
        attach_failures: &[(u32, String)],
        module_of: &BTreeMap<PinnedObjectId, plan::ModuleId>,
        identity: &BTreeMap<PinnedObjectId, IdentityRecheck>,
    ) -> BTreeMap<PinnedObjectId, PrearmHealth> {
        let failed_slots: BTreeSet<u32> = attach_failures.iter().map(|(slot, _)| *slot).collect();
        self.prearm_watch
            .prearm
            .watches()
            .keys()
            .map(|object| {
                let own_attach_failures = module_of.get(object).is_some_and(|module| {
                    self.publish.plan().slots.iter().any(|slot| {
                        slot.module_ids.contains(module) && failed_slots.contains(&slot.index)
                    })
                });
                let health = PrearmHealth {
                    own_attach_failures,
                    identity_unproven: !IdentityRecheck::proven(identity.get(object)),
                    ..*global
                };
                (*object, health)
            })
            .collect()
    }

    /// The watched pinned objects, in key order (tests outside the engine).
    #[cfg(test)]
    pub(crate) fn prearm_watch_objects_for_test(&self) -> Vec<PinnedObjectId> {
        self.prearm_watch.prearm.watches().keys().copied().collect()
    }
}
