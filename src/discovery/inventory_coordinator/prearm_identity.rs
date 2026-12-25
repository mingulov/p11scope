//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Held-fd identity of the inventory lane's pre-arm watched objects: one
//! recheck per watched object, the changes it detected, and the
//! `scope_uncertain` end of a watch whose identity the recheck could not
//! prove.

use super::*;
use crate::discovery::identity::{LostPath, NamedInputs, PinnedObjectId};
use crate::prearm_module::IdentityRecheck;

#[cfg(test)]
#[path = "tests/prearm_identity_tests.rs"]
mod tests;

/// One watched object's terminal declared links and whether its held-fd
/// identity is proven.
type LinksWithIdentity = (
    PinnedObjectId,
    Vec<crate::prearm_module::DeclaredLink>,
    bool,
);

/// The named paths that lead to another file, each with its object.
type LostPaths = Vec<(PinnedObjectId, LostPath)>;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Re-runs per-object held-fd checks on pre-arm watched objects and
    /// publishes fresh `pinned_object_changed` brackets (R2-D1-8). Returns
    /// the newly changed object ids (sticky: already-reported objects are
    /// not returned again). A newly detected change also stages the run's
    /// changed-identity gap: the global disclosure beside the per-module
    /// bracket. A failed `fstat` publishes nothing here: the terminal close
    /// rechecks every watched object and treats a failed recheck as
    /// unproven identity. Tests only: production closes through
    /// `finish_prearm_watches`, which threads the unknown-stop flag.
    #[cfg(test)]
    pub(crate) fn refresh_prearm_object_changes(&mut self) -> Vec<PinnedObjectId> {
        let (checks, _) = self.recheck_prearm_identity();
        self.apply_prearm_object_changes(&checks, false)
    }

    /// One held-fd `(ino, size, ctime)` recheck per watched object. A
    /// change latches sticky per object in the pin table; a failed `fstat`
    /// (or an object no longer pinned) is `Unproven`, never success. No
    /// retained pre-arm pinning leaves every watched object unproven. Beside
    /// that the named paths that lead to another file, or may do so, while
    /// their object goes on.
    pub(in crate::discovery::engine::inventory_coordinator) fn recheck_prearm_identity(
        &self,
    ) -> (BTreeMap<PinnedObjectId, IdentityRecheck>, LostPaths) {
        let prearm = self.prearm_watch.pinning();
        let mut lost = Vec::new();
        let mut checks = BTreeMap::new();
        for id in self.prearm_watch.state().watches().keys() {
            let check = prearm.map_or(IdentityRecheck::Unproven, |prearm| {
                let named = NamedInputs {
                    inputs: &prearm.inputs,
                    may_ask_kernel: self.engine.inputs.may_ask_kernel(),
                };
                let answer = prearm.pins.named_provider_answer(*id, named);
                lost.extend(answer.lost.into_iter().map(|path| (*id, path)));
                IdentityRecheck::of(answer.file)
            });
            checks.insert(*id, check);
        }
        (checks, lost)
    }

    /// The terminal declared links per watched object, each with whether
    /// its held-fd identity is proven. Identity is rechecked first, so a
    /// link snapshot advances a watch bound only at an instant whose
    /// recheck proved the object; the full recheck goes on to the close.
    pub(in crate::discovery::engine::inventory_coordinator) fn prearm_links_with_identity(
        &self,
    ) -> (
        BTreeMap<PinnedObjectId, IdentityRecheck>,
        LostPaths,
        Vec<LinksWithIdentity>,
    ) {
        let (identity, lost) = self.recheck_prearm_identity();
        let links = self
            .prearm_links_by_object()
            .into_iter()
            .map(|(object, links)| {
                let proven = IdentityRecheck::proven(identity.get(&object));
                (object, links, proven)
            })
            .collect();
        (identity, lost, links)
    }

    /// Terminal identity close: publishes the changes the recheck detected,
    /// then ends every still-armed watch whose identity it could not prove
    /// as `scope_uncertain`. That watch's bound was never advanced past the
    /// failed recheck, and a capture-level clean read says nothing about
    /// this object's identity, so it ends at its last verified bound.
    /// Sibling objects are unaffected.
    pub(in crate::discovery::engine::inventory_coordinator) fn close_prearm_identity(
        &mut self,
        checks: &BTreeMap<PinnedObjectId, IdentityRecheck>,
        lost: &[(PinnedObjectId, LostPath)],
        unknown_stop: bool,
        stop: Option<u64>,
    ) {
        self.end_lost_inputs(lost);
        let _ = self.apply_prearm_object_changes(checks, unknown_stop);
        for (id, check) in checks {
            if IdentityRecheck::proven(Some(check)) {
                continue;
            }
            if let Some(watch) = self.prearm_watch.watch_mut(*id)
                && watch.render().state == crate::render::PrearmWatchState::Armed
            {
                watch.end(crate::render::PrearmWatchEnd::ScopeUncertain, stop);
            }
        }
    }

    /// Ends the watch of each input whose path leads to another file by now, or
    /// may do so, and says so. Its object goes on for the other inputs.
    fn end_lost_inputs(&mut self, lost: &[(PinnedObjectId, LostPath)]) {
        for (object, path) in lost {
            self.prearm_watch.end_input(*object, path);
            let row = path.row();
            self.note_scope_gap(
                crate::discovery::inventory_attach_set::CHANGED_SUBJECT.to_string(),
                format!("{}: {}", row.subject, row.reason),
            );
        }
    }

    /// Publishes the changes a recheck detected. Under an unknown stop
    /// (`unknown_stop`) the detection ran in the blind tail after the
    /// stop, so the bracket stays exact but the coverage end stays unknown.
    fn apply_prearm_object_changes(
        &mut self,
        checks: &BTreeMap<PinnedObjectId, IdentityRecheck>,
        unknown_stop: bool,
    ) -> Vec<PinnedObjectId> {
        let Some((prearm, watches)) = self.prearm_watch.pins_and_watches() else {
            return Vec::new();
        };
        let mut newly = Vec::new();
        let mut gap_reasons = Vec::new();
        for (id, check) in checks {
            if *check != IdentityRecheck::Changed {
                continue;
            }
            let id = *id;
            let bracket = prearm.pins.change_bracket(id);
            if let Some(watch) = watches.get_mut(id) {
                let was_ended = watch.is_ended();
                match bracket {
                    Some(bracket) if unknown_stop => {
                        watch.note_object_changed_unknown_stop(bracket)
                    }
                    Some(bracket) => watch.note_object_changed(bracket),
                    // Detected but the clock never yielded the bounds: the
                    // end is still disclosed, only its instants are not.
                    // Under an unknown stop the terminal detection ran in
                    // the blind tail: disclose the end, never a bound past it.
                    None => watch.end(
                        crate::render::PrearmWatchEnd::ObjectChanged,
                        if unknown_stop {
                            None
                        } else {
                            crate::attach::monotonic_ns()
                        },
                    ),
                }
                if !was_ended {
                    newly.push(id);
                    gap_reasons.push(Self::changed_prearm_gap_reason(&prearm.pins, id));
                }
            }
        }
        for reason in gap_reasons {
            self.note_scope_gap(
                crate::discovery::inventory_attach_set::CHANGED_SUBJECT.to_string(),
                reason,
            );
        }
        newly
    }
}
