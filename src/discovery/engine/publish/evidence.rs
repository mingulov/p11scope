//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/publish.rs
//! Direct changes to the rendered discovery evidence, at capture end only:
//! no later projection carries them.

use super::*;
use crate::discovery::identity::kernel_key::KernelFile;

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

    /// Marks the rows of the `files`: a program could use them before all their
    /// functions were hooked.
    pub(in crate::discovery::engine) fn name_used_early(
        &mut self,
        files: &BTreeSet<(ObjectKey, Option<KernelFile>)>,
    ) {
        let planned: Vec<_> = self.plan.modules.iter().map(|it| it.object).collect();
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
            let ids: BTreeSet<_> = modules
                .filter(|it| named.contains(&it.object))
                .map(|it| it.id)
                .collect();
            for row in &mut self.discovery.modules {
                row.used_before_hooks |= ids.contains(&row.id);
            }
        }
    }

    /// Marks the rows of the libraries that a scan during the capture found in a
    /// program and that were hooked only then. Nothing else tells of a program
    /// whose load was not learned, such as one on a mount p11scope cannot name.
    pub(in crate::discovery::engine) fn name_found_in_use(&mut self) {
        for row in &mut self.discovery.modules {
            let mut windows = row.unobserved_windows.iter().flatten();
            row.used_before_hooks |= row.sources.contains(&"scan")
                && windows.any(|it| it.reason == crate::render::UnobservedReason::LateDiscovery);
        }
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
