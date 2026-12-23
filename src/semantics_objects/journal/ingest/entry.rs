//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/ingest.rs

use super::*;

impl JournalAdapter {
    pub(crate) fn consumed_frontier(&self) -> ConsumptionOrdinal {
        ConsumptionOrdinal(self.stream.consumed_through)
    }

    /// Ingest one consumed record in delivery order, assigning it the next
    /// checked ordinal. Birth sightings are recorded before dispatch, so
    /// every consumed observation counts even when dispatch refuses it;
    /// a full sighting table taints the untrackable image and refuses the
    /// record. Ordinary records count toward completeness and may
    /// corroborate an open key's synchronous return; journal records match
    /// terminally against retained wire truth.
    pub(crate) fn ingest_any(&mut self, item: JournalIngestItem) -> JournalDisposition {
        // Direct fixtures/legacy consumers have no cursor-to-ordinal proof.
        // Never permit a later real cut to backfill that missing prefix.
        self.stream.stream_broken = true;
        self.ingest_any_from_raw(item, None, false)
    }

    /// Advance the consumption ordinal for one record disposed before
    /// any key existed, without sighting its images: that interval is
    /// fenced loss (the caller raises `voided_through`), so no later
    /// birth answers for it as seen history.
    pub(in crate::semantics_objects::journal) fn note_disposed_without_sighting(&mut self) {
        let Some(next) = self.stream.consumed_through.checked_add(1) else {
            self.stream.invalidated = true;
            return;
        };
        self.stream.consumed_through = next;
    }

    /// Assign the next original consumed position and record its actual
    /// sightings. Negative raw disposal uses this same accounting without
    /// interpreting a BEGIN/END as admitted H8 input.
    pub(in crate::semantics_objects::journal) fn note_consumed_item(
        &mut self,
        item: &JournalIngestItem,
        proved_irrelevant: bool,
    ) -> Option<ConsumptionOrdinal> {
        let Some(next) = self.stream.consumed_through.checked_add(1) else {
            self.stream.invalidated = true;
            return None;
        };
        self.stream.consumed_through = next;
        let ordinal = ConsumptionOrdinal(next);
        let mut sighted: [(u64, u64); 2] = [(0, 0); 2];
        let mut sighted_len = 0;
        let mut sight = |image: (u64, u64)| {
            if !sighted[..sighted_len].contains(&image) {
                sighted[sighted_len] = image;
                sighted_len += 1;
            }
        };
        match item {
            JournalIngestItem::Journal(record) => match record {
                JournalRecord::Begin(begin) => sight(Self::image_of_begin(begin)),
                JournalRecord::End(end) => sight(end_image(end)),
                JournalRecord::Abandon(abandon) => {
                    sight((abandon.image_cookie(), abandon.image_exec()));
                }
            },
            JournalIngestItem::Ordinary(decoded) => {
                let event = &decoded.base.event;
                sight((event.image.task_cookie, event.image.exec_id));
                let child = event.child_image;
                if child.task_cookie != 0 || child.exec_id != 0 {
                    sight((child.task_cookie, child.exec_id));
                }
            }
        }
        for image in &sighted[..sighted_len] {
            let affecting = match item {
                JournalIngestItem::Journal(_) => true,
                JournalIngestItem::Ordinary(decoded) => {
                    let event = &decoded.base.event;
                    let child = (event.child_image.task_cookie, event.child_image.exec_id);
                    // A forked child inherits its parent's provider state,
                    // so a present child sighting always counts as
                    // affecting; the acting image counts only when its
                    // function is not proved irrelevant (unclassified is
                    // suspect).
                    (*image == child && child != (0, 0)) || !proved_irrelevant
                }
            };
            // Fork records sight inheritance, not provider history: a
            // fork carries no call and no mapping of its own, so it
            // must not date the key's history (exec novelty below).
            // Fail closed: only the two known fork types are exempt.
            let history = match item {
                JournalIngestItem::Journal(_) => true,
                JournalIngestItem::Ordinary(decoded) => {
                    let kind = decoded.base.event.event_type;
                    kind != p11scope_ebpf_common::event_type::FORK
                        && kind != p11scope_ebpf_common::event_type::FORK_INTO_CGROUP
                }
            };
            if !self.note_sighting(*image, affecting, history, next) {
                self.taint_image_at(*image, TaintCause::SightingFailure, Some(next));
                return None;
            }
        }
        Some(ordinal)
    }

    pub(in crate::semantics_objects::journal) fn ingest_any_from_raw(
        &mut self,
        item: JournalIngestItem,
        resource: Option<ledger::ExistingReservation>,
        proved_irrelevant: bool,
    ) -> JournalDisposition {
        let Some(ordinal) = self.note_consumed_item(&item, proved_irrelevant) else {
            return JournalDisposition::Refused;
        };
        let next = ordinal.0;
        match item {
            JournalIngestItem::Journal(record) => {
                if let JournalRecord::Begin(begin) = record
                    && !self.stream.stopped
                    && !self.stream.invalidated
                {
                    self.ingest_begin(next, begin, resource)
                } else {
                    self.ingest(AuditedJournalRecord::collected(ordinal, record))
                }
            }
            JournalIngestItem::Ordinary(decoded) => self.ingest_ordinary(next, &decoded.base.event),
        }
    }

    /// Record one image observation: first-sighting, first-affecting
    /// and first-history ordinals only move earlier-or-equal, never
    /// later. `history` is false for fork records (inheritance without
    /// provider history) and true for everything else. A new image
    /// past the sighting bound is untrackable: report false so the
    /// caller taints it and refuses the record. Past taint saturation
    /// every untracked image is untrackable even when the sighting
    /// table has room: a taint that cannot be retained must still
    /// refuse.
    pub(in crate::semantics_objects::journal) fn note_sighting(
        &mut self,
        image: (u64, u64),
        affecting: bool,
        history: bool,
        ordinal: u64,
    ) -> bool {
        if let Some(sighting) = self.domains.sightings.edit().get_mut(&image) {
            sighting.first_seen = sighting.first_seen.min(ordinal);
            if affecting {
                sighting.first_affecting = Some(
                    sighting
                        .first_affecting
                        .map_or(ordinal, |at| at.min(ordinal)),
                );
            }
            if history {
                sighting.first_history =
                    Some(sighting.first_history.map_or(ordinal, |at| at.min(ordinal)));
            }
            return true;
        }
        if *self.taint.taint_overflow {
            return false;
        }
        if self.domains.sightings.len() >= self.limits.image_sightings {
            return false;
        }
        self.domains.sightings.edit().insert(
            image,
            ImageSighting {
                first_seen: ordinal,
                first_affecting: affecting.then_some(ordinal),
                first_history: history.then_some(ordinal),
            },
        );
        true
    }

    /// The plan's ingest entry: one audited journal record to its finite
    /// disposition. Wire matching only; no model input.
    pub(crate) fn ingest(&mut self, record: AuditedJournalRecord) -> JournalDisposition {
        if self.stream.stopped || self.stream.invalidated {
            return JournalDisposition::Refused;
        }
        match record.record {
            JournalRecord::Begin(begin) => self.ingest_begin(record.ordinal.0, begin, None),
            JournalRecord::End(end) => self.ingest_end(record.ordinal.0, end),
            JournalRecord::Abandon(abandon) => self.ingest_abandon(record.ordinal.0, abandon),
        }
    }

    pub(in crate::semantics_objects::journal) fn image_of_begin(
        begin: &ValidatedJournalBegin,
    ) -> (u64, u64) {
        (begin.image_cookie(), begin.image_exec())
    }
}
