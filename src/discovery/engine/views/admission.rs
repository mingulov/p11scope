//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/views.rs

use super::*;

impl Engine {
    /// Whether discovery retained a live view for `pid`: the owned path
    /// proves its held child survived discovery on the run-tree scope.
    pub(crate) fn retains_pid(&self, pid: u32) -> bool {
        self.view_table
            .views()
            .iter()
            .any(|view| view.pid() == pid && view.still_the_same())
    }
    /// The pid-scope target's retained pin, when discovery kept the named
    /// view: the original generation's pin, so a pin-bound read brackets
    /// the exe link against pid reuse instead of trusting the number.
    pub(crate) fn pid_target_pin(&self, pid: u32) -> Option<std::sync::Arc<PidPin>> {
        self.view_table
            .views()
            .iter()
            .find(|view| view.pid() == pid)
            .map(|view| view.retained_pin_arc().clone())
    }
    /// The admission rule this capture's plan keeps for its whole lifetime
    /// (GT-5). A named process, or a capture the operator aimed with
    /// `--module` (whose scan sees only the named objects), admits
    /// first-come. Any other cgroup or system capture admits in value order,
    /// whole modules only, with a reserve for late corroborated providers.
    pub(in crate::discovery::engine) fn admission_scope(&self) -> plan::AdmissionScope {
        if matches!(self.inputs.scope(), Scope::Pid(_)) || !self.inputs.module_hints().is_empty() {
            plan::AdmissionScope::Named
        } else {
            plan::AdmissionScope::Shared
        }
    }
    /// Endpoints the same apply plans to attach fresh (`delta.new`).
    /// Replacements ride in the snapshot as attempts by original index and
    /// match by index, not by key: a same-index rebuild reuses the
    /// endpoint, while a pin migration reuses the index under a new key.
    pub(in crate::discovery::engine) fn planned_new_keys(
        candidate: &LiveCandidate,
    ) -> BTreeSet<plan::AttachKey> {
        candidate
            .delta
            .new
            .iter()
            .map(plan::AttachKey::of)
            .collect()
    }
    /// Whether the scope is the whole machine: only then does a pass see
    /// every process mapping an object.
    pub(crate) fn sees_whole_system(&self) -> bool {
        matches!(self.inputs.scope(), Scope::System)
    }
    /// Scopes that admit process generations over time: cgroup membership and
    /// the whole machine both track an admission ledger and count descendant
    /// gaps. PID scope names one exact generation and never admits another.
    pub(in crate::discovery::engine) fn admits_generations(&self) -> bool {
        matches!(self.inputs.scope(), Scope::Cgroup { .. } | Scope::System)
    }
    /// What an admission-ledger loss is filed under: the cgroup subject, or
    /// the system subject for whole-machine scope.
    pub(in crate::discovery::engine) fn ingress_subject(&self) -> &'static str {
        match self.inputs.scope() {
            Scope::System => "system ingress tracking",
            _ => "cgroup ingress tracking",
        }
    }
    /// What an admission-removal loss is filed under.
    pub(in crate::discovery::engine) fn admission_removal_subject(&self) -> &'static str {
        match self.inputs.scope() {
            Scope::System => "system admission removal",
            _ => "cgroup admission removal",
        }
    }
}
