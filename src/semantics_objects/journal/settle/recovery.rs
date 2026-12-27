//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/settle.rs

use super::*;

impl JournalAdapter {
    /// Drop all staged wire truth and void every bootstrap after a fault,
    /// malformed record or H3 loss: proof ends, history is retained in the
    /// model, and only a fresh attestation resumes seals. Sightings
    /// survive: consumed history is fact even when its staged
    /// interpretation is void. The void fence (recorded by
    /// [`Self::fence_void`] before this runs) makes the voided interval
    /// explicitly lost, so later proof resumes at or above the fence
    /// instead of silently skipping it.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn void_staged(&mut self) {
        self.void_staged_start();
        while !self.void_staged_poll(64).0 {}
    }

    /// Start the staged void: the memory-only map clears run at once
    /// (plain drops, one step under the owner amendment) and the H8
    /// reservation sweep starts resumably. The caller drives
    /// `void_staged_poll` until it completes before collecting.
    pub(in crate::semantics_objects::journal) fn void_staged_start(&mut self) {
        // Record every invocation this void is about to wipe, before the
        // table clears. The set is replaced, not accumulated: it stays
        // bounded by the open-table limit, and an admission older than
        // the latest void is classified cause-neutrally.
        self.voids.clear_wiped();
        self.voids.record_wiped(
            self.staged
                .open()
                .iter()
                .map(|(native, entry)| (*native, entry.begin_ordinal)),
        );
        debug_assert!(self.voids.wiped().len() <= self.limits.open_calls);
        // The wiped BEGINs' terminals will arrive unmatched: the void
        // deliberately released them, so they are expected-absent, never
        // new taint evidence — for every wiped call the live entry
        // would accept a terminal for, regardless of function. The
        // void's fence and named gap already disclose the loss, so a
        // state-changing terminal that outlived its wipe disposes
        // (never proves) instead of tainting the whole image: the
        // void retires the domain's live views, clears its bindings
        // and bumps its generation, so a later create reusing the
        // handle mints a new object instead of naming the destroyed
        // key. A terminal the live entry would reject as a
        // contradiction (staged END/ABANDON, NO_END, corroborated
        // return) stays rejected: those stay out, so their terminals
        // still promote. Recorded before the table clears, under the
        // same open-table cap (past it, terminals promote).
        let wiped: Vec<((u64, u64), JournalNativeKey, u32)> = self
            .staged
            .open()
            .iter()
            .filter(|(_, entry)| {
                entry.end.is_none()
                    && entry.abandon.is_none()
                    && !entry.begin.no_end()
                    && entry.corroborated_return.is_none()
            })
            .map(|(key, entry)| (entry.image, *key, entry.function))
            .collect();
        for (image, key, function) in wiped {
            self.note_derived_absence(image, key, function);
        }
        self.staged.clear_open();
        self.ledger.start_h8_void();
        self.staged.clear_refused();
        self.claim_store.clear();
        self.domains.drop_all_pins();
    }

    /// Drive the staged void's reservation sweep for at most `units`
    /// leaf units. Returns whether the sweep completed and the units
    /// spent.
    pub(in crate::semantics_objects::journal) fn void_staged_poll(
        &mut self,
        units: usize,
    ) -> (bool, usize) {
        self.ledger.poll_h8_void(units)
    }

    /// Start one scoped recovery from a taken break: clear the
    /// wiped-invocation record (rebuilt incrementally by the wipe
    /// slices) and open classification at the first entry.
    pub(in crate::semantics_objects::journal) fn begin_scoped_recovery(
        &mut self,
        scope: ScopedWatchdogBreak,
        upper: u64,
        bytes: usize,
        lease: crate::semantics_edge::resources::ResourceLease,
    ) -> ScopedRecovery {
        self.voids.clear_wiped();
        ScopedRecovery {
            scope,
            lost_calls: BTreeSet::new(),
            stream: false,
            mode: RecoveryMode::Break,
            upper,
            bytes,
            lease: Some(lease),
            effects: ObjectEffects::default(),
            stream_scope: Vec::new(),
            wiped_open: BTreeSet::new(),
            wiped_refused: BTreeSet::new(),
            preserve_doomed: BTreeSet::new(),
            preserve_doomed_capable: BTreeSet::new(),
            preserve_taint: BTreeSet::new(),
            preserve_basis: BTreeMap::new(),
            doomed_done: BTreeSet::new(),
            model_retire: None,
            stop_tracked: BTreeSet::new(),
            stop_refused: BTreeMap::new(),
            collect_scope: false,
            check: None,
            decided: None,
            verdict: None,
            verdict_at: None,
            doom_key: None,
            doom_live: BTreeSet::new(),
            image_fallback: false,
            deposit: ProbeDeposit::default(),
            phase: ScopedRecoveryPhase::ClassifyOpen { after: None },
        }
    }

    /// End the histories of the processes that lost a call, at everything read
    /// so far. The others go on.
    pub(in crate::semantics_objects::journal) fn begin_lost_call_recovery(
        &mut self,
        bytes: usize,
        lease: crate::semantics_edge::resources::ResourceLease,
    ) -> ScopedRecovery {
        let upper = self.stream.consumed_through();
        ScopedRecovery {
            mode: RecoveryMode::LostCalls,
            lost_calls: self.voids.take_lost_calls(),
            phase: ScopedRecoveryPhase::LostKeys { after: None },
            ..self.begin_scoped_recovery(ScopedWatchdogBreak::default(), upper, bytes, lease)
        }
    }

    /// Start one stream recovery from a fresh stream break: the same
    /// sliced phases as a scoped recovery, but classification wipes
    /// every entry, the fence covers every key, and completion
    /// invalidates the stream with the global cut. The break flag
    /// stays set until the re-sync clears it; resumption keys off
    /// the standing recovery.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn begin_stream_recovery(
        &mut self,
        upper: u64,
        bytes: usize,
        lease: crate::semantics_edge::resources::ResourceLease,
    ) -> ScopedRecovery {
        self.voids.clear_wiped();
        ScopedRecovery {
            scope: ScopedWatchdogBreak::default(),
            lost_calls: BTreeSet::new(),
            stream: true,
            mode: RecoveryMode::Break,
            upper,
            bytes,
            lease: Some(lease),
            effects: ObjectEffects::default(),
            stream_scope: Vec::new(),
            wiped_open: BTreeSet::new(),
            wiped_refused: BTreeSet::new(),
            preserve_doomed: BTreeSet::new(),
            preserve_doomed_capable: BTreeSet::new(),
            preserve_taint: BTreeSet::new(),
            preserve_basis: BTreeMap::new(),
            doomed_done: BTreeSet::new(),
            model_retire: None,
            stop_tracked: BTreeSet::new(),
            stop_refused: BTreeMap::new(),
            collect_scope: false,
            check: None,
            decided: None,
            verdict: None,
            verdict_at: None,
            doom_key: None,
            doom_live: BTreeSet::new(),
            image_fallback: false,
            deposit: ProbeDeposit::default(),
            phase: ScopedRecoveryPhase::ClassifyOpen { after: None },
        }
    }
}
