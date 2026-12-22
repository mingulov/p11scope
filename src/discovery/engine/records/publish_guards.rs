//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/records.rs

use super::*;

impl Engine {
    /// Folds one owned record's requirements into the protection: its pid,
    /// plus the owner view of any loader context, terminal owner or
    /// selection binding it names. Unresolvable ownership sets `block_all`.
    pub(in crate::discovery::engine) fn protect_queued_record(
        &self,
        queued: &QueuedDiscoveryRecord,
        protection: &mut PressureProtection,
    ) {
        let record = &queued.record;
        protection.pids.insert((record.pid_tgid >> 32) as u32);
        if record.kind == DISCOVERY_KIND_LOADER
            && !self.protect_loader_owner(
                LoaderContextId::from_case_id(record.case_id),
                &mut protection.pids,
            )
        {
            protection.block_all = true;
        }
        if let Some(owner) = queued.terminal_owner
            && !self.protect_loader_owner(owner, &mut protection.pids)
        {
            protection.block_all = true;
        }
        if record.kind == DISCOVERY_KIND_INTERFACE_RETURN {
            let narrowed = self
                .selection
                .bindings()
                .get(&record.binding_id)
                .and_then(|binding| {
                    self.view_table
                        .views()
                        .iter()
                        .find(|view| view.id() == binding.view)
                })
                .is_some_and(|view| {
                    protection.pids.insert(view.pid());
                    true
                });
            if !narrowed {
                protection.block_all = true;
            }
        }
    }

    /// The lifecycle generation a record resolves against, after the scope
    /// admission check. Only cgroup scope filters through the admission
    /// ledger: system scope admits every pid without a membership check
    /// (the whole machine is in scope), while the ledger still counts
    /// unmatched exits as descendant gaps below. Shared by dispatch and by
    /// the pressure lookahead so both resolve the same owner.
    pub(in crate::discovery::engine) fn admitted_lifecycle_match(
        &self,
        record: &DiscoveryRecord,
    ) -> Option<(ProcessViewId, RetirementCause)> {
        let pid = (record.pid_tgid >> 32) as u32;
        lifecycle_retirement(self.view_table.views(), pid, record.hook_ts_ns, record.kind).filter(
            |(view, _)| {
                !matches!(self.inputs.scope(), Scope::Cgroup { .. })
                    || self.cgroup.admission(*view).is_some_and(|admission| {
                        if matches!(
                            record.kind,
                            DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
                        ) {
                            admission.covers(record.hook_ts_ns, pid)
                        } else {
                            admission.pid == pid
                                && self
                                    .view_table
                                    .views()
                                    .iter()
                                    .find(|candidate| candidate.id() == *view)
                                    .is_some_and(ProcessView::still_the_same)
                        }
                    })
            },
        )
    }

    /// Whether per-commit publication deferral is disabled. Tests only:
    /// production always defers proved-unchanged loader transactions. The
    /// per-engine flag drives the equivalence twin; the process-wide
    /// environment variable reruns whole suites against full publication.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn publish_deferral_disabled(&self) -> bool {
        static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *DISABLED.get_or_init(|| std::env::var_os("P11SCOPE_DISABLE_PUBLISH_DEFERRAL").is_some())
            || self.publish.disable_publish_deferral_for_test
    }
    #[cfg(test)]
    pub(crate) fn set_disable_publish_deferral_for_test(&mut self, disabled: bool) {
        self.publish.disable_publish_deferral_for_test = disabled;
    }

    /// Whether the Final candidate may reuse the tick's First build when
    /// every input and state fence still matches. Tests only as a gate:
    /// production always reuses. The per-engine flag drives the
    /// equivalence twins; the process-wide environment variable reruns
    /// whole suites against the reuse path.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn candidate_reuse_enabled(&self) -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        self.apply_knobs
            .candidate_reuse_for_test
            .unwrap_or_else(|| {
                *ENABLED
                    .get_or_init(|| std::env::var_os("P11SCOPE_ENABLE_CANDIDATE_REUSE").is_some())
            })
    }
    #[cfg(test)]
    pub(crate) fn set_enable_candidate_reuse_for_test(&mut self, enabled: bool) {
        self.apply_knobs.candidate_reuse_for_test = Some(enabled);
    }

    /// Drains private discovery records into owned storage, drops the map
    /// borrow, then applies identity/link transactions. Callers synchronize
    /// semantic consumers immediately when this reports a plan change, before
    /// draining the ordinary event ring.
    pub fn drain_discovery(&mut self, session: &mut Session) -> Result<bool> {
        self.note_graph_inputs_mutated();
        self.drain_discovery_from(session)
    }
}
