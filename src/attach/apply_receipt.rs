//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! The receipt of one attach commit: exactly the hooks attached after it.
//!
//! Whoever is owed a hook settles that debt from a receipt, never from a
//! plan or from its own reading of an outcome. Only the session makes one,
//! from the links it holds.

use super::*;

/// One hook site: the opened file and the offset of the probed function.
pub(crate) type HookSite = (PinnedObjectId, u64);

/// The hooks attached after one attach commit.
#[must_use]
pub(crate) struct ApplyReceipt {
    slots: BTreeSet<HookSite>,
    exports: BTreeSet<HookSite>,
}

impl ApplyReceipt {
    /// Sites of the plan's slots that are active and linked.
    pub(crate) fn slots(&self) -> &BTreeSet<HookSite> {
        &self.slots
    }

    /// The export hooks asked about that are linked.
    pub(crate) fn exports(&self) -> &BTreeSet<HookSite> {
        &self.exports
    }

    fn of(
        plan: &AttachPlan,
        exports: &[(LoaderContextId, DynamicExportIdentity)],
        linked_slot: impl Fn(u32) -> bool,
        linked_export: impl Fn(LoaderContextId, &DynamicExportIdentity) -> bool,
    ) -> Self {
        Self {
            slots: plan
                .slots
                .iter()
                .filter(|slot| plan.is_active(slot.index) && linked_slot(slot.index))
                .map(|slot| (slot.object, slot.file_offset))
                .collect(),
            exports: exports
                .iter()
                .filter(|(context, export)| linked_export(*context, export))
                .map(|(_, export)| (export.object, export.file_offset))
                .collect(),
        }
    }

    /// What a scripted session left attached: it holds no links, so the
    /// committed plan's active slots stand for them.
    #[cfg(test)]
    pub(crate) fn scripted(
        plan: &AttachPlan,
        exports: &[(LoaderContextId, DynamicExportIdentity)],
        linked_export: impl Fn(LoaderContextId, &DynamicExportIdentity) -> bool,
    ) -> Self {
        Self::of(plan, exports, |_| true, linked_export)
    }
}

impl Session {
    /// The receipt of the commit that just installed `plan` or attached
    /// `exports`.
    pub(crate) fn apply_receipt(
        &self,
        plan: &AttachPlan,
        exports: &[(LoaderContextId, DynamicExportIdentity)],
    ) -> ApplyReceipt {
        ApplyReceipt::of(
            plan,
            exports,
            |slot| self.has_slot_link(slot),
            |context, export| {
                self.has_dynamic_export(
                    context,
                    (export.object, export.file_offset),
                    export.cookie,
                    export.abi,
                )
            },
        )
    }
}
