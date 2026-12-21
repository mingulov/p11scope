//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

#[derive(Clone)]
pub(crate) struct TerminalAuthority {
    pub(crate) owner: LoaderContextId,
    pub(crate) exports: Vec<DynamicExportIdentity>,
}

/// The only transfer that may carry a tombstoned loader's final exports.  It
/// stays separate from ordinary pending records so a later generic drain
/// cannot accidentally consume it. Move-only: the batch owns its records,
/// and journal/pause handoffs transfer that ownership instead of copying
/// it. (`TerminalAuthority` keeps its `Clone`: it carries only the owner
/// id and export identities, never records.)
pub(crate) struct TerminalBatch {
    pub(crate) authority: TerminalAuthority,
    pub(super) records: Vec<QueuedDiscoveryRecord>,
    pub(super) complete: bool,
    /// The ordinary dispatcher used to keep these accumulators on its stack.
    /// A bounded Finish keeps them with the SAME batch until its last original
    /// has run: a later EXEC can still explain an earlier loader mismatch.
    pub(super) dispatch: Option<TerminalDispatch>,
}

impl TerminalBatch {
    pub(crate) fn empty(authority: TerminalAuthority) -> Self {
        Self {
            authority,
            records: Vec::new(),
            complete: false,
            dispatch: None,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }

    pub(crate) fn extend(&mut self, records: impl IntoIterator<Item = DiscoveryRecord>) {
        let start = self.records.len();
        self.records
            .extend(records.into_iter().map(|record| QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            }));
        self.authority.tag_matching(&mut self.records[start..]);
    }

    #[cfg(test)]
    pub(crate) fn record_count(&self) -> usize {
        self.records.len()
    }

    #[cfg(test)]
    pub(crate) fn complete(&self) -> bool {
        self.complete
    }

    #[cfg(test)]
    /// Timing brackets of the batch records, in order, for handoff
    /// tests that cannot name the private record vector.
    #[cfg(test)]
    pub(crate) fn record_hook_stamps_for_test(&self) -> Vec<u64> {
        self.records
            .iter()
            .map(|queued| queued.record.hook_ts_ns)
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn tagged_owners(&self) -> Vec<Option<LoaderContextId>> {
        self.records
            .iter()
            .map(|queued| queued.terminal_owner)
            .collect()
    }
}

impl TerminalAuthority {
    pub(super) fn tag_matching(&self, records: &mut [QueuedDiscoveryRecord]) -> bool {
        let mut matched = false;
        for queued in records {
            let loader_matches = queued.record.kind == DISCOVERY_KIND_LOADER
                && LoaderContextId::from_case_id(queued.record.case_id) == self.owner;
            let selection_matches = queued.record.kind == DISCOVERY_KIND_INTERFACE_RETURN
                && self.exports.iter().any(|export| {
                    export.abi == HookAbi::Interface && export.cookie == queued.record.binding_id
                });
            if loader_matches || selection_matches {
                queued.terminal_owner = Some(self.owner);
                queued.terminal_exports = self.exports.clone();
                matched = true;
            }
        }
        matched
    }
}
