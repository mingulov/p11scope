//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A provider file that changed after it was read is not hooked: it leaves the
//! attach, all other files go on, and its processes are scanned again.

use super::*;

const CHANGED_FILE_REASON: &str = "module has no comparable pinned identity; it was not attached";

pub(super) fn changed_file_row(path: &str) -> Skipped {
    Skipped {
        subject: path.to_string(),
        reason: CHANGED_FILE_REASON.into(),
    }
}

fn changed_in(pins: &PinnedObjects) -> Result<BTreeSet<PinnedObjectId>> {
    pins.changed_among(pins.pinned().map(|pin| pin.id))
        .map_err(anyhow::Error::msg)
}

/// Whether nothing is left of the files the user named. A file is lost when
/// every process that has it has the changed one.
pub(super) fn every_named_file_changed<'a>(
    files: impl IntoIterator<Item = (&'a str, bool)>,
) -> bool {
    let mut lost = BTreeMap::new();
    for (path, changed) in files {
        *lost.entry(path).or_insert(true) &= changed;
    }
    !lost.is_empty() && lost.values().all(|lost| *lost)
}

impl Engine {
    /// Takes the hooks in files that changed since their scan out of a
    /// candidate, and returns the processes that are scanned again for it. A
    /// candidate that preserves hooks over an exec stays whole, and the
    /// preflight refuses it.
    pub(super) fn leave_changed_files_out(
        &mut self,
        session: &dyn EngineSession,
        candidate: &mut LiveCandidate,
        newcomers: &[&ProcessView],
    ) -> BTreeSet<u32> {
        if candidate.has_exec_receipts() {
            return BTreeSet::new();
        }
        let targets = || candidate.delta.new.iter().chain(&candidate.delta.replace);
        let hooked: BTreeSet<_> = targets().map(|slot| slot.object).collect();
        let changed = session.changed_files(hooked, &candidate.pinned);
        if changed.is_empty() {
            return BTreeSet::new();
        }
        let withheld: BTreeSet<u32> = targets()
            .filter(|slot| changed.contains(&slot.object))
            .map(|slot| slot.index)
            .collect();
        let mut again = BTreeSet::new();
        for id in &changed {
            #[expect(
                clippy::disallowed_fields,
                reason = "the file is looked up by what a program has mapped"
            )]
            let Some(key) = candidate.pinned.summary(*id).map(|file| file.key) else {
                continue;
            };
            let has_it = |module: &&ReconciledModule| {
                module.object == *id || module.entry_objects.iter().flatten().any(|it| it == id)
            };
            let rows = candidate.modules.iter().filter(has_it);
            let mut mappers: BTreeSet<_> = rows.map(|module| module.scanned.view).collect();
            if self.rewritten_files.reads_at_once(key, &mappers) {
                again.append(&mut mappers);
            } else {
                self.read_later(key, mappers);
            }
        }
        self.withhold_targets(candidate, &withheld);
        candidate.loader_plan_proof = None;
        candidate.left_out = true;
        for id in &changed {
            if let Some(file) = candidate.pinned.summary(*id) {
                let row = changed_file_row(file.path);
                self.mark_partial(&row.subject, &row.reason);
            }
        }
        self.scan_again(&again, newcomers)
    }

    /// Takes the files that changed since the first scan out of the start.
    /// `false` when none did. The start is refused when nothing is left of the
    /// files the user named.
    pub(super) fn drop_changed_start_files(&mut self) -> Result<bool> {
        let mut scans = BTreeMap::new();
        for (view, input) in self.view_table.scan_inputs() {
            scans.insert(*view, changed_in(&input.pins)?);
        }
        let mut manifests = Vec::new();
        for input in self.inputs.manifest_inputs() {
            manifests.push(changed_in(&input.pins)?);
        }
        let prearm = match self.inputs.prearm_input() {
            Some(input) => changed_in(&input.pins)?,
            None => BTreeSet::new(),
        };
        if prearm.is_empty() && scans.values().chain(&manifests).all(BTreeSet::is_empty) {
            return Ok(false);
        }

        // With a named module the scan lists only such modules, whatever path
        // or link names them.
        let mut named = Vec::new();
        if !self.inputs.module_hints().is_empty() {
            for (input, changed) in self.view_table.scan_inputs().values().zip(scans.values()) {
                for module in &input.modules {
                    let id = input.pins.id_for_scanned(module, module.key, &module.path);
                    named.push((&*module.path, id.is_some_and(|id| changed.contains(&id))));
                }
            }
        }
        let manifest_files = self.inputs.manifest_inputs().iter().zip(&manifests);
        let prearm_files = self
            .inputs
            .prearm_input()
            .map(|input| (&input.pins, &prearm));
        for (pins, changed) in manifest_files
            .map(|(input, changed)| (&input.pins, changed))
            .chain(prearm_files)
        {
            named.extend(
                pins.pinned()
                    .map(|pin| (pin.path, changed.contains(&pin.id))),
            );
        }
        if every_named_file_changed(named) {
            return Err(crate::attach::PinnedProviderChanged.into());
        }

        for path in self.inputs.drop_changed(&manifests, &prearm) {
            let row = changed_file_row(&path);
            attribution::note(&row);
            self.cgroup.note_base_skip(row);
        }
        scans.retain(|_, changed| !changed.is_empty());
        self.view_table.drop_changed(&scans);
        rebuild_discovered(self)?;
        flush_rebuilt_noise_to_totals(self);
        self.scan_again(&scans.into_keys().collect(), &[]);
        Ok(true)
    }

    fn scan_again(
        &mut self,
        views: &BTreeSet<ProcessViewId>,
        newcomers: &[&ProcessView],
    ) -> BTreeSet<u32> {
        let known = self.view_table.views().iter();
        let pids: BTreeSet<_> = known
            .chain(newcomers.iter().copied())
            .filter(|view| views.contains(&view.id()))
            .map(ProcessView::pid)
            .collect();
        for pid in &pids {
            self.request_refresh(*pid, crate::attach::monotonic_ns());
        }
        pids
    }
}
