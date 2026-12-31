//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Notes about files that a program could use before their hooks. A note comes
//! with the key of the file, and that key does not last: when the container ends
//! whose it was, the file goes on under another one.

use super::*;
use crate::discovery::identity::kernel_key::{KernelFile, are_apart};

pub(in crate::discovery::engine) type NotedFile = (ObjectKey, Option<KernelFile>);
type ModuleIds = BTreeSet<plan::ModuleId>;

/// The noted files, each with the modules that it was found to be.
#[derive(Debug, Clone, Default)]
pub(in crate::discovery::engine) struct EarlyNotes(BTreeMap<NotedFile, ModuleIds>);

impl EarlyNotes {
    #[cfg(test)]
    pub(in crate::discovery::engine) fn files(&self) -> impl Iterator<Item = &NotedFile> {
        self.0.keys()
    }

    /// Adds the modules that the files are now.
    fn settle(&mut self, modules_of: impl Fn(&NotedFile) -> ModuleIds) {
        for (file, modules) in &mut self.0 {
            modules.append(&mut modules_of(file));
        }
    }

    fn modules(&self) -> ModuleIds {
        self.0.values().flatten().copied().collect()
    }
}

impl PublishState {
    /// A program could use the file before all its functions were hooked. A
    /// library and its changed copy have one key: `kernel` says which it was.
    pub(in crate::discovery::engine) fn note_used_early(
        &mut self,
        key: ObjectKey,
        kernel: Option<KernelFile>,
    ) {
        self.used_early.0.entry((key, kernel)).or_default();
        self.settle_early_notes();
    }

    pub(in crate::discovery::engine) fn note_never_hooked(
        &mut self,
        key: ObjectKey,
        kernel: Option<KernelFile>,
    ) {
        self.never_hooked.0.entry((key, kernel)).or_default();
        self.settle_early_notes();
    }

    pub(in crate::discovery::engine) fn was_used_early(&self, key: ObjectKey) -> bool {
        self.used_early.0.keys().any(|(noted, _)| *noted == key)
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn used_early(&self) -> &EarlyNotes {
        &self.used_early
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn never_hooked(&self) -> &EarlyNotes {
        &self.never_hooked
    }

    /// Finds the modules of the noted files while their keys are still theirs.
    /// Whoever takes over other pins or another plan calls this.
    pub(super) fn settle_early_notes(&mut self) {
        let mut used_early = std::mem::take(&mut self.used_early);
        let mut never_hooked = std::mem::take(&mut self.never_hooked);
        for notes in [&mut used_early, &mut never_hooked] {
            notes.settle(|(key, kernel)| self.modules_under(*key, *kernel, kernel.is_none()));
        }
        (self.used_early, self.never_hooked) = (used_early, never_hooked);
    }

    /// The modules of the files that a program used early, and of those that
    /// never got all hooks. A row says so when a file has no module and no pin
    /// any more.
    pub(super) fn take_early_notes(&mut self) -> (ModuleIds, ModuleIds) {
        let found = [&self.used_early, &self.never_hooked].map(|notes| {
            let mut notes = notes.clone();
            notes.settle(|(key, kernel)| self.modules_under(*key, *kernel, true));
            notes
        });
        let mut files = found.iter().flat_map(|notes| &notes.0);
        let is_lost = files.any(|((key, kernel), modules)| {
            modules.is_empty() && self.pinned.files_under(*key, *kernel).is_empty()
        });
        if is_lost {
            let gap = Skipped {
                subject: crate::render::LEARNED_SKIP_SUBJECT.into(),
                reason: crate::report_reasons::LEARNED_NOTE_UNPINNED_REASON.into(),
            };
            self.file_unproven_module(gap, false);
        }
        let [used_early, never_hooked] = found;
        (used_early.modules(), never_hooked.modules())
    }

    /// The modules of the files that the drain staged. The row of such a module says
    /// that no call is missing, so a file that may be another one has none here, and
    /// its row stays with "a program could use it".
    pub(in crate::discovery::engine) fn modules_of_staged(
        &self,
        files: &BTreeSet<NotedFile>,
    ) -> ModuleIds {
        let files = files.iter();
        let files = files.filter_map(|(key, kernel)| self.only_file(*key, *kernel));
        self.modules_of(&files.collect())
    }

    /// The planned file that alone can be the noted one.
    fn only_file(&self, key: ObjectKey, kernel: Option<KernelFile>) -> Option<PinnedObjectId> {
        let pins = &self.pinned;
        if let Some(file) = self.adopted_under(key) {
            return Some(file).filter(|file| !are_apart(pins.kernel_file(*file), kernel));
        }
        // Several files go by the key: only the kernel tells which one it is.
        let kernel = kernel?;
        let is_told = |file: &PinnedObjectId| {
            let own = pins.kernel_file(*file);
            own.is_some_and(|own| own.is_same(&kernel) == Some(true))
        };
        let files = pins.files_under(key, Some(kernel)).into_iter();
        let mut told = files.filter(|file| is_told(file) && self.is_planned(*file));
        told.next().filter(|_| told.next().is_none())
    }

    fn is_planned(&self, file: PinnedObjectId) -> bool {
        self.plan.modules.iter().any(|it| it.object == file)
    }

    fn adopted_under(&self, key: ObjectKey) -> Option<PinnedObjectId> {
        let planned: Vec<_> = self.plan.modules.iter().map(|it| it.object).collect();
        let pins = &self.pinned;
        pins.resolve_exact_note_target(key, &planned)
            .or_else(|| pins.resolve_split_note_target(key, &planned))
    }

    fn modules_of(&self, files: &BTreeSet<PinnedObjectId>) -> ModuleIds {
        let modules = self.plan.modules.iter();
        let modules = modules.filter(|it| files.contains(&it.object));
        modules.map(|it| it.id).collect()
    }

    /// The modules of the file. A copy of it can still be missing here: only when
    /// `all_are_here` the one file under the key is taken for it.
    fn modules_under(
        &self,
        key: ObjectKey,
        kernel: Option<KernelFile>,
        all_are_here: bool,
    ) -> ModuleIds {
        let only = all_are_here.then(|| self.adopted_under(key));
        self.modules_of(&match only.flatten() {
            Some(file) => BTreeSet::from([file]),
            None => self.pinned.files_under(key, kernel),
        })
    }
}
