//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/publish.rs
//! Direct changes to the rendered discovery evidence, at capture end only:
//! no later projection carries them.

use super::*;
use crate::discovery::identity::kernel_key::KernelFile;
use crate::render::completeness::{FirstUse, LibraryTimes};

/// What the engine saw of programs that use libraries.
pub(in crate::discovery::engine) struct SeenUse<'a> {
    /// When what was there at the start had its hooks.
    pub(in crate::discovery::engine) begins_ns: Option<u64>,
    /// Files with which a program went on before they were hooked.
    pub(in crate::discovery::engine) went_on: &'a BTreeSet<(ObjectKey, Option<KernelFile>)>,
    /// Files with functions that never got a hook.
    pub(in crate::discovery::engine) never_hooked: &'a BTreeSet<(ObjectKey, Option<KernelFile>)>,
    /// Files the drain staged: their loads were observed.
    pub(in crate::discovery::engine) learned: &'a BTreeSet<(ObjectKey, Option<KernelFile>)>,
    /// Each new program and each load is stopped until the hooks are set.
    pub(in crate::discovery::engine) programs_are_held: bool,
}

/// A library that left the plan, as one that was loaded late, used and
/// unloaded: its row says what was seen of it last. A scan that found it only
/// during the capture means a program could use it before it was hooked.
fn judge_a_gone_row(row: &mut render::DiscoveredModule, seen: &SeenUse<'_>) {
    let found_late = row.sources.contains(&"scan")
        && row
            .unobserved_windows
            .iter()
            .flatten()
            .any(|window| window.reason == render::UnobservedReason::LateDiscovery);
    if found_late && !seen.programs_are_held {
        row.early_use = LibraryTimes {
            begins_ns: seen.begins_ns,
            hooked_ns: None,
            first_use: FirstUse::AfterBeginning,
        }
        .early_use();
    }
}

impl PublishState {
    /// A listed module ended without a proof of complete coverage. The
    /// initial plan did not count it as uncorroborated, so it counts now.
    pub(in crate::discovery::engine) fn file_unproven_module(
        &mut self,
        gap: Skipped,
        restore_uncorroborated: bool,
    ) {
        let rendered = render::SkippedOut {
            name: gap.subject.clone(),
            reason: gap.reason.clone(),
        };
        if !self.plan.modules_skipped.contains(&gap) {
            self.plan.modules_skipped.push(gap);
            if restore_uncorroborated {
                self.counters.uncorroborated = self.counters.uncorroborated.saturating_add(1);
                self.discovery.uncorroborated = self.discovery.uncorroborated.saturating_add(1);
            }
        }
        if !self.discovery.modules_skipped.contains(&rendered) {
            self.discovery.modules_skipped.push(rendered);
        }
    }

    /// Writes the attach stamps and unobserved windows into the module rows.
    pub(in crate::discovery::engine) fn write_attach_windows(
        &mut self,
        watches: &crate::prearm_module::PrearmState,
        attached: &BTreeMap<u32, u64>,
        first_attached: &BTreeMap<plan::AttachKey, (Option<u64>, u64)>,
        proofs: &BTreeMap<PinnedObjectId, crate::prearm_module::ExactnessProof>,
    ) {
        watches.assemble(
            &mut self.discovery.modules,
            &self.plan,
            attached,
            first_attached,
            proofs,
        );
    }

    /// Writes into each row what is missing of the calls before its hooks. The
    /// one place where `run`, `profile`, `trace` and `metrics` give the shared
    /// rule its times.
    pub(in crate::discovery::engine) fn judge_early_use(
        &mut self,
        watches: &crate::prearm_module::PrearmState,
        seen: &SeenUse<'_>,
        hooked_at: impl Fn(PinnedObjectId, &[plan::AttachKey]) -> Option<u64>,
    ) {
        let went_on = self.modules_of(seen.went_on);
        let never_hooked = self.modules_of(seen.never_hooked);
        let learned = self.modules_of(seen.learned);
        for row in &mut self.discovery.modules {
            let object = (self.plan.modules.iter())
                .find(|module| module.id == row.id)
                .map(|module| module.object)
                .or_else(|| watches.initial_object(row.id));
            let gone = self.plan.modules.iter().all(|module| module.id != row.id);
            let Some(object) = object else {
                judge_a_gone_row(row, seen);
                continue;
            };
            let slots = self.plan.slots.iter();
            let keys: Vec<_> = slots
                .filter(|slot| slot.module_ids.contains(&row.id))
                .map(plan::AttachKey::of)
                .collect();
            let hooked_ns = hooked_at(object, &keys);
            let went_on = went_on.contains(&row.id);
            let never_hooked = never_hooked.contains(&row.id);
            // Nothing of it was to be hooked: other rows say why.
            if hooked_ns.is_none() && keys.is_empty() && !went_on && !never_hooked {
                if gone {
                    judge_a_gone_row(row, seen);
                }
                continue;
            }
            let hooked_ns = hooked_ns.filter(|_| !never_hooked);
            // Every program stood still until the hooks were set.
            let held = seen.programs_are_held && !went_on && !never_hooked;
            let proven = (row.unobserved_windows.as_ref()).is_some_and(Vec::is_empty);
            let first_use = if went_on || never_hooked {
                match watches.is_mapped_at_start(object) {
                    true => FirstUse::BeforeBeginning,
                    false => FirstUse::AfterBeginning,
                }
            } else if proven {
                FirstUse::NotBeforeHooks
            } else if watches.is_mapped_at_start(object) {
                FirstUse::BeforeBeginning
            } else if row.sources.contains(&"scan") && !held {
                FirstUse::AfterBeginning
            } else if held {
                // Its load was seen and the program waited.
                FirstUse::NotBeforeHooks
            } else if learned.contains(&row.id) {
                // The drain staged it and no program went on with it: each
                // mapper waited for the hooks.
                FirstUse::NotBeforeHooks
            } else {
                // No program was seen with it, and none stood still: one
                // could have used it and unloaded it before any scan.
                FirstUse::AfterBeginning
            };
            row.early_use = LibraryTimes {
                begins_ns: seen.begins_ns,
                hooked_ns: match held {
                    true => hooked_ns.min(seen.begins_ns).or(seen.begins_ns),
                    false => hooked_ns,
                },
                first_use,
            }
            .early_use();
        }
    }

    /// The modules of these files.
    fn modules_of(
        &self,
        files: &BTreeSet<(ObjectKey, Option<KernelFile>)>,
    ) -> BTreeSet<plan::ModuleId> {
        let planned: Vec<_> = self.plan.modules.iter().map(|it| it.object).collect();
        let mut found = BTreeSet::new();
        for (key, kernel) in files {
            let pins = self.pinned();
            let only = pins
                .resolve_exact_note_target(*key, &planned)
                .or_else(|| pins.resolve_split_note_target(*key, &planned));
            let named = match only {
                Some(file) => BTreeSet::from([file]),
                None => pins.files_under(*key, *kernel),
            };
            let modules = self.plan.modules.iter();
            found.extend(
                modules
                    .filter(|it| named.contains(&it.object))
                    .map(|it| it.id),
            );
        }
        found
    }

    /// Renders the current state of each module's watch. A row whose module
    /// left the plan keeps its last state.
    pub(in crate::discovery::engine) fn render_watches(
        &mut self,
        watches: &crate::prearm_module::PrearmState,
    ) {
        let objects: BTreeMap<plan::ModuleId, PinnedObjectId> = self
            .plan
            .modules
            .iter()
            .map(|module| (module.id, module.object))
            .collect();
        for record in &mut self.discovery.modules {
            if let Some(object) = objects.get(&record.id) {
                record.watch = watches.get(*object).map(|watch| watch.render());
            }
        }
    }

    /// Names the process that first loaded the module of `object`; `false`
    /// when no row shows that object. An earlier name stays.
    pub(in crate::discovery::engine) fn name_first_loader(
        &mut self,
        object: PinnedObjectId,
        note: &render::FirstLoadedBy,
    ) -> bool {
        let Some(id) = self
            .plan
            .modules
            .iter()
            .find(|module| module.object == object)
            .map(|module| module.id)
        else {
            return false;
        };
        let Some(row) = self.discovery.modules.iter_mut().find(|row| row.id == id) else {
            return false;
        };
        if row.first_loaded_by.is_none() {
            row.first_loaded_by = Some(note.clone());
        }
        true
    }

    /// Shows a file that a process loaded but no module row covers, with its
    /// gap named once at the top level too.
    pub(in crate::discovery::engine) fn add_uncovered_file(
        &mut self,
        row: render::DiscoveredModule,
        gap: Skipped,
    ) {
        self.discovery.modules.push(row);
        if !self.plan.skipped.contains(&gap) {
            self.plan.skipped.push(gap);
        }
    }
}
