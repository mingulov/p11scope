//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Calls that came through the hooks of a library file after its bytes were
//! changed. The calls before stay in their row; no row takes these.

use super::*;
use crate::attach::capture::{CallsAfterChange, UnprovenFiles};

/// One process and one changed file: more than `proven` calls, up to `count`.
#[derive(Debug, Clone, Copy)]
pub(in crate::discovery::engine::inventory_coordinator) struct CallsOfChangedFile {
    /// `None` while no row told whose they are; the pid is known anyway.
    caller: Option<CallerId>,
    pid: u32,
    proven: u64,
    count: u64,
}

impl PairCounts {
    fn caller_of(&self, key: &PairKey) -> Option<CallerId> {
        match self.pair_targets.get(key) {
            Some(
                PairTarget::Bound { caller, .. }
                | PairTarget::Pending { caller, .. }
                | PairTarget::Suspended { caller, .. },
            ) => Some(*caller),
            Some(PairTarget::Dropped { .. }) | None => self
                .refused_pairs
                .get(key)
                .and_then(|pair| pair.told_to().0)
                .map(|(caller, _)| caller),
        }
    }

    pub(super) fn note_calls_after_change(
        &mut self,
        domain: NativeDomainId,
        files: &UnprovenFiles,
    ) {
        for later in &files.after_change {
            let key = PairKey::of_changed(domain, later);
            let caller = self.caller_of(&key);
            let CallsAfterChange {
                host_tgid,
                proven,
                count,
                ..
            } = *later;
            let calls = self.changed_files.entry(key).or_insert(CallsOfChangedFile {
                caller,
                pid: host_tgid,
                proven,
                count,
            });
            calls.caller = calls.caller.or(caller);
            calls.count = calls.count.max(count);
        }
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Names these calls, once per process and file: when no reading can add
    /// to them any more.
    pub(in crate::discovery::engine::inventory_coordinator) fn name_calls_of_changed_files(
        &mut self,
        ended: impl Fn(&PairKey) -> bool,
    ) -> bool {
        let keys: Vec<PairKey> = self
            .pairs
            .changed_files
            .keys()
            .filter(|key| ended(key))
            .copied()
            .collect();
        for key in &keys {
            if let Some(calls) = self.pairs.changed_files.remove(key) {
                self.registry.note_calls_of_changed_file(
                    calls.caller,
                    calls.pid,
                    calls.count.saturating_sub(calls.proven),
                );
            }
        }
        !keys.is_empty()
    }

    /// The end of the gap of a count that is given up for `reason`.
    pub(in crate::discovery::engine::inventory_coordinator) fn withheld_why_of(
        &self,
        key: PairKey,
        reason: DiagnosticReason,
    ) -> &'static str {
        let changed = reason == DiagnosticReason::IdentityChanged
            && self.coverage.capture().is_some_and(|capture| {
                capture
                    .changed_objects
                    .iter()
                    .any(|object| object.index() == key.object)
            });
        if changed {
            "; the library file was changed"
        } else {
            withheld_why(reason)
        }
    }
}
