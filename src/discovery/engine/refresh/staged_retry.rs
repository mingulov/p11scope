//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/refresh.rs
//!
//! A listed staged file that could not be hooked at startup (missing,
//! open for writing) is asked again every pass, in every mode, through
//! the same worker, table search and candidate apply the startup and
//! the learned-staging path use (R19, R24).

use super::*;
use crate::discovery::engine::module_only::count_trusted_reservation_rows;
use crate::discovery::identity::target_paths_equal;

impl Engine {
    /// The staged files with no pin yet: what the next pass asks again.
    /// Empty when nothing is staged or everything staged is pinned.
    /// Whether `path` was staged for a plain `--module` whose name a scan has
    /// matched, as with a container's library: the host's own file of that
    /// name, hooked, needs no confirming.
    pub(in crate::discovery::engine) fn is_matched_module_name(&self, path: &Path) -> bool {
        let used = self.budget.module_sightings();
        self.inputs.hint_staged().iter().any(|hint| {
            used.was_used(hint)
                && (hint == path
                    || target_paths_equal(&hint.to_string_lossy(), &path.to_string_lossy()))
        })
    }

    /// Whether such a name leads to no file on the host now, so there is
    /// nothing to hook and no gap. A path says nothing of another file: while
    /// the host has one, it is asked for like any listed file.
    fn is_answered_module_name(&self, path: &Path) -> bool {
        use crate::discovery::named_files::{Lead, follow};
        self.is_matched_module_name(path) && matches!(follow(path), Lead::Missing)
    }

    /// Takes back the pin gaps of the names that are answered.
    pub(in crate::discovery::engine) fn withdraw_answered_module_gaps(&mut self) {
        for hint in self.inputs.hint_staged().to_vec() {
            if !self.is_answered_module_name(&hint) {
                continue;
            }
            for row in self.inputs.take_staged_skips_for(&hint.to_string_lossy()) {
                self.withdraw_gap(&row);
            }
        }
    }

    pub(in crate::discovery::engine) fn unhooked_staged_files(&self) -> Vec<PathBuf> {
        if self.inputs.staged_requested().is_empty() {
            return Vec::new();
        }
        self.inputs
            .staged_requested()
            .iter()
            .filter(|path| !self.is_answered_module_name(path))
            .filter(|path| {
                // A pin records the path without `..` and `//`.
                !self.inputs.named_inputs().iter().any(|input| {
                    Path::new(&input.path) == path.as_path()
                        || target_paths_equal(&input.path, &path.to_string_lossy())
                })
            })
            .cloned()
            .collect()
    }

    /// Pins the staged files that have no hooks yet, reads their tables
    /// and applies a candidate carrying the new slots. `true` when the
    /// pass hooked something. A pass that may not add hooks, or a capture
    /// with a retirement, pause or continuity barrier in flight, asks
    /// nothing: the next pass asks again.
    pub(in crate::discovery::engine) fn retry_unhooked_staged_files(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<bool> {
        self.withdraw_answered_module_gaps();
        if !*additions_allowed
            || self.retire.barrier_pending()
            || self.owned_run.is_paused_batch()
            || self.intake.continuity_deferred()
        {
            return Ok(false);
        }
        let missing = self.unhooked_staged_files();
        if missing.is_empty() {
            return Ok(false);
        }
        let trusted_reserved = self
            .handles
            .reserve_trusted(count_trusted_reservation_rows(&[], &missing));
        let named_pid = match self.inputs.scope() {
            Scope::Pid(pid) => Some(*pid),
            Scope::Cgroup { .. } | Scope::System => None,
        };
        let (prior_objects, prior_bytes) = self.inputs.pinned_totals();
        let pinning = pin_prearm_objects_in_views_with_budget_and_filing(
            &missing,
            self.view_table.views(),
            named_pid,
            prior_objects,
            prior_bytes,
            &mut self.budget,
            Filing::Acquire(self.handles.filer(), DeferredReason::Trusted),
        );
        self.handles.release_trusted(trusted_reserved);
        let pinning = match pinning {
            Ok(pinning) => pinning,
            Err(error) => {
                // A whole-budget refusal is this pass's, not the files':
                // the next pass asks again. A live skip, never a staged
                // one: no path is blamed for the budget.
                let skip = Skipped {
                    subject: "staged files".into(),
                    reason: format!("staged files unavailable: {}", error.problems().join("; ")),
                };
                attribution::note(&skip);
                self.publish.file_exact_skip(skip);
                return Ok(false);
            }
        };
        // Joins both sets, like the learned settlement: live candidates
        // clone the committed set, so without the committed join the new
        // pieces never resolve outside the initial build.
        let committed = pinning.pins.clone();
        let absorbed = self.inputs.absorb_learned_pins(pinning.pins);
        attribution::note_all(&absorbed);
        for skip in absorbed {
            self.publish.append_skip(skip);
        }
        let joined = self.publish.absorb_pins(committed);
        attribution::note_all(&joined);
        for skip in joined {
            self.publish.append_skip(skip);
        }
        for skip in &pinning.skipped {
            attribution::note(skip);
            self.cgroup.note_base_skip_once(skip.clone());
            self.inputs.note_staged_skip(skip.clone());
        }
        let mut fresh = Vec::new();
        for input in &pinning.inputs {
            self.inputs.stage_learned(input.clone());
            fresh.push((input.key, input.path.clone()));
        }
        if !fresh.is_empty() {
            self.read_tables_of(&fresh, true);
        }
        if fresh.is_empty() && !self.learn.has_unapplied() {
            return Ok(false);
        }
        let applied = self.with_live_frame(|engine| {
            let candidate_pins = engine.publish.pinned().clone();
            let raw_modules: Vec<_> = engine
                .publish
                .modules()
                .iter()
                .map(|module| module.scanned.clone())
                .collect();
            let candidate = engine.live_candidate_with_events(
                candidate_pins,
                raw_modules,
                Vec::new(),
                &BTreeSet::new(),
                &BTreeSet::new(),
                &BTreeSet::new(),
                None,
            )?;
            let outcome =
                engine.apply_candidate(session, candidate, additions_allowed, false, &[])?;
            engine.record_apply_timing(&outcome);
            engine.queue_apply_outcome(&outcome, pending_views);
            Ok(outcome.disposition)
        });
        match applied {
            Ok(ApplyDisposition::Accepted) => {
                // The candidate became the current state: the hooked
                // files' pin gaps leave every book with their records.
                for (_, path) in &fresh {
                    for row in self.inputs.take_staged_skips_for(path) {
                        self.withdraw_gap(&row);
                    }
                }
                self.withdraw_the_left_row();
                Ok(true)
            }
            Ok(_) => Ok(false),
            Err(error) => {
                if crate::run::capture_diagnostics_on() {
                    eprintln!(
                        "p11scope: staged retry apply failed: {error}; the next pass asks again"
                    );
                }
                Ok(false)
            }
        }
    }
}
