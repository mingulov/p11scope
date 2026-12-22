//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/records.rs

use super::*;

impl Engine {
    /// Owned run-tree file learning (E1) runs before the generation
    /// check of the apply: the candidate's pins and modules are proven scan
    /// facts, and a mapper that exits before mutation must still
    /// teach the run its provider file (attach by file identity
    /// covers every later mapper). The owned-run gate stands here,
    /// before any proof work: outside owned runs this builds
    /// nothing and names nothing (INV-2). Proofs build unnamed;
    /// the consumer names each under its proving pidfd once a
    /// stride credit is available, looking the view up in
    /// committed then extra views — never a bare pid, so a
    /// recycled pid is never named.
    pub(in crate::discovery::engine) fn teach_owned_run(
        &mut self,
        candidate: &mut LiveCandidate,
        extra_views: &[&ProcessView],
    ) {
        if self.owned_run.child_pid().is_some()
            && matches!(self.inputs.scope(), Scope::Cgroup { .. })
        {
            let proofs: Vec<OwnedLearnProof> = candidate
                .modules
                .iter()
                .filter(|module| {
                    !module.scanned.tables.is_empty() || !module.scanned.interfaces.is_empty()
                })
                .filter_map(|module| {
                    if module.scanned.view == Self::CARRIED_VIEW_ID {
                        // Retired prover (its numeric ID already recycled): the
                        // row's tables still teach the run (E1 custody), but no
                        // pidfd survives to name the loader, so it resolves to
                        // the finite unknown exactly like an exited loader.
                        return Some(OwnedLearnProof {
                            view: Self::CARRIED_VIEW_ID,
                            path: module.scanned.path.clone(),
                            object: module.object,
                            loader_exe: None,
                            loader_unknown_reason: Some(
                                crate::fanotify::LOADER_EXE_UNREADABLE_REASON,
                            ),
                            module: module.scanned.clone(),
                        });
                    }
                    // The view must exist to prove (committed or
                    // newcomer): a module whose prover is already gone
                    // carries no pidfd to name under later, so it
                    // proves nothing this apply.
                    let proven = self
                        .view_table
                        .views()
                        .iter()
                        .any(|view| view.id() == module.scanned.view)
                        || extra_views
                            .iter()
                            .any(|view| view.id() == module.scanned.view);
                    if !proven {
                        return None;
                    }
                    Some(OwnedLearnProof {
                        view: module.scanned.view,
                        path: module.scanned.path.clone(),
                        object: module.object,
                        loader_exe: None,
                        loader_unknown_reason: None,
                        module: module.scanned.clone(),
                    })
                })
                .collect();
            #[cfg(test)]
            {
                self.owned_watch.note_proofs_built_for_test(proofs.len());
            }
            if !proofs.is_empty() {
                if crate::run::capture_diagnostics_on() {
                    eprintln!(
                        "p11scope: live apply proved {} run-learned files",
                        proofs.len(),
                    );
                }
                self.learn_owned_proofs_with_views(
                    &mut candidate.pinned,
                    &proofs,
                    extra_views,
                    None,
                );
            }
        }
    }
}
