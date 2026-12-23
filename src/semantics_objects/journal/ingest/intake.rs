//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/ingest.rs

use super::*;

impl JournalAdapter {
    pub(in crate::semantics_objects::journal) fn ingest_begin(
        &mut self,
        ordinal: u64,
        begin: ValidatedJournalBegin,
        resource: Option<ledger::ExistingReservation>,
    ) -> JournalDisposition {
        let key = (begin.thread(), begin.sequence());
        let image = Self::image_of_begin(&begin);
        // The frozen endpoint table is enforced here, before the
        // tainted shortcut and before key mechanics: meaning before
        // state. A negative-only invocation is the valid NO_END
        // invalidation signal; anything outside the journaled set, or
        // a negative-only call promising an END, contradicts the
        // table. This independent evidence must interpret even for an
        // already-tainted image, so a shed-only taint still in grace
        // promotes to permanent; only ordinary modeled staging keeps
        // the refusal shortcut below. Tainted records advance no
        // floors.
        let function = begin.descriptor() - 1;
        match endpoint_class(function) {
            Some(EndpointClass::ModeledAffecting) => {}
            Some(EndpointClass::NegativeOnlyAffecting) if begin.no_end() => {
                let evidence = self.contradiction_evidence(key);
                self.taint_image_at(image, TaintCause::NegativeOnlyInvalidated, evidence);
                return JournalDisposition::NegativeOnlyInvalidated;
            }
            _ => {
                let evidence = self.contradiction_evidence(key);
                self.taint_image_at(
                    image,
                    TaintCause::Contradiction(JournalContradiction::UnclosedEndpoint),
                    evidence,
                );
                return JournalDisposition::Contradiction(JournalContradiction::UnclosedEndpoint);
            }
        }
        if self.image_taint_blocks(image, *self.stream.voided_through)
            && !(call_establishes_object_proof(function)
                && self.quarantine_recovery_candidate(image))
        {
            // Its terminal will arrive unmatched: expected-absent
            // because of this refusal, never a promotion. A taint
            // evidencing only fenced history does not refuse fresh
            // records: they ingest for the rebirth above the fence.
            // Quarantine-end admits establishing calls for void-fenced
            // blocked images, so their proof can stage and end the
            // quarantine; uses still refuse.
            self.note_derived_absence(image, key, function);
            return JournalDisposition::Refused;
        }
        if self.staged.open.contains_key(&key) {
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::DuplicateBegin),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::DuplicateBegin);
        }
        // Floors track observed sequences even for refused begins: a later
        // begin below an observed sequence is genuinely regressive.
        match self.thread_order.floors.get(&begin.thread()) {
            Some(floor) if *floor >= begin.sequence() => {
                let evidence = self.contradiction_evidence(key);
                self.taint_image_at(
                    image,
                    TaintCause::Contradiction(JournalContradiction::SequenceRegression),
                    evidence,
                );
                return JournalDisposition::Contradiction(JournalContradiction::SequenceRegression);
            }
            _ => {}
        }
        // Budget pressure evidences its window (a void past it lifts
        // the taint): only genuine contradictions taint permanently.
        if !self.thread_order.floors.contains_key(&begin.thread())
            && self.thread_order.floors.len() >= self.limits.thread_floors
        {
            let evidence = self.contradiction_evidence(key).or(Some(ordinal));
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::FloorExhausted),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::FloorExhausted);
        }
        if !self
            .thread_order
            .physical_return_floors
            .contains_key(&begin.pid_tgid())
            && self.thread_order.physical_return_floors.len() >= self.limits.thread_floors
        {
            let evidence = self.contradiction_evidence(key).or(Some(ordinal));
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::FloorExhausted),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::FloorExhausted);
        }
        let floor = self
            .thread_order
            .physical_return_floors
            .entry(begin.pid_tgid())
            .or_default();
        if begin.pid_tgid() as u32 == 0 || begin.pid_tgid() >> 32 == 0 || begin.entry_ns() < *floor
        {
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::SequenceRegression),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::SequenceRegression);
        }
        self.thread_order
            .floors
            .insert(begin.thread(), begin.sequence());
        if self.staged.open.len() >= self.limits.open_calls {
            return self.refuse_begin(ordinal, &begin, image);
        }
        // One shared reservation owner (N1c): the open begin takes
        // its ticket before it lands. A full shared census refuses
        // exactly like a full open table.
        let charged = match &resource {
            Some(reservation) => self.ledger.charge_h8open_from_raw(
                ordinal,
                size_of::<OpenEntry>() as u64,
                reservation,
            ),
            None => self
                .ledger
                .charge_h8open(ordinal, size_of::<OpenEntry>() as u64),
        };
        if charged.is_err() {
            return self.refuse_begin(ordinal, &begin, image);
        }
        let inserted = identity_of_begin(&begin);
        // The replacing entry carries no S1-only subject.
        self.staged.s1only_open.remove(&key);
        if let Some(old) = self.staged.open.insert(
            key,
            OpenEntry {
                begin_ordinal: ordinal,
                image,
                function: begin.descriptor() - 1,
                begin,
                call_key: None,
                end: None,
                abandon: None,
                corroborated_return: None,
                negative_return: false,
                converted_ticket: None,
                converted_for: None,
                end_converted: false,
                raw_resource: resource,
                collected_origin: None,
                s1only_subject: None,
            },
        ) && old.converted_ticket.is_none()
        {
            self.retained_member_dec(identity_of_begin(&old.begin), RetainedMember::Open(key));
        }
        self.retained_member_inc(inserted, RetainedMember::Open(key));
        JournalDisposition::BeginAdmitted
    }

    pub(in crate::semantics_objects::journal) fn refuse_begin(
        &mut self,
        ordinal: u64,
        begin: &ValidatedJournalBegin,
        image: (u64, u64),
    ) -> JournalDisposition {
        if self.staged.refused.len() >= self.limits.refused_begins {
            let key = (begin.thread(), begin.sequence());
            // Budget pressure evidences its window (a void past it
            // lifts the taint): only genuine contradictions taint
            // permanently.
            let evidence = self.contradiction_evidence(key).or(Some(ordinal));
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::RefusedOverflow),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::RefusedOverflow);
        }
        let refused = RefusedBegin::of_begin(ordinal, begin, image);
        self.retained_refused_inc(&refused);
        self.staged.refused.edit().push(refused);
        JournalDisposition::BeginRefusedCapacity
    }

    pub(in crate::semantics_objects::journal) fn ingest_end(
        &mut self,
        ordinal: u64,
        end: ValidatedJournalEnd,
    ) -> JournalDisposition {
        let key = (end.thread(), end.sequence());
        let Some(entry) = self.staged.open.get(&key) else {
            let image = end_image(&end);
            if self.is_tainted(image) {
                // On a tainted image the release is the taint working
                // as intended (a refused BEGIN or a dropped open):
                // consume the excuse without promoting, so exit-churn
                // terminals never revoke a shed-taint's lift. Without
                // an excuse the terminal is new evidence and promotes
                // (duplicates, foreign terminals). A descriptor-bearing
                // END whose function contradicts the released call is
                // likewise new evidence: it promotes with
                // EndBeginMismatch (revoking shed-only lift) instead of
                // disposing. Descriptor-less terminals (absent tail)
                // and matching functions still dispose. Excusing a
                // dropped state-changing terminal here stays safe: a
                // shed-taint lands only on images without journal
                // keys, birth and attestation refuse tainted images,
                // tainted BEGINs refuse, and the taint already
                // dropped every open and refused entry — the excused
                // terminal can neither prove a key nor open new
                // staging, and records ingest in ordinal order past
                // the taint. The lift purge still removes its
                // absence before the image goes clean.
                if let Some(released) = self.take_derived_absence(image, key) {
                    if end_tail_function(&end).is_some_and(|carried| carried != released) {
                        self.taint_image(
                            image,
                            TaintCause::Contradiction(JournalContradiction::EndBeginMismatch),
                        );
                        return JournalDisposition::Contradiction(
                            JournalContradiction::EndBeginMismatch,
                        );
                    }
                    self.diagnosis
                        .contradictions
                        .note(TaintCause::Contradiction(
                            JournalContradiction::TerminalBeforeBegin,
                        ));
                    return JournalDisposition::Contradiction(
                        JournalContradiction::TerminalBeforeBegin,
                    );
                }
                let evidence = self.contradiction_evidence(key);
                self.taint_image_at(
                    image,
                    TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin),
                    evidence,
                );
                return JournalDisposition::Contradiction(
                    JournalContradiction::TerminalBeforeBegin,
                );
            }
            // On a clean image a terminal with a recorded release
            // (a void wipe, a shed-taint drop) disposes when its
            // available immutable identity agrees: the release already
            // disclosed the loss, so a matching terminal is expected
            // fallout, never new taint evidence — regardless of return.
            // A descriptor-bearing END for another function is
            // independently checkable contradiction evidence and taints
            // with EndBeginMismatch instead; the void explains the
            // missing BEGIN, never the wrong function. Descriptor-less
            // terminals (absent tail) and ABANDONs carry no function to
            // check and still dispose. The disposed call never proves,
            // and the void retired the domain's live views, cleared its
            // bindings and bumped its generation, so a later create
            // reusing the handle mints a new object instead of naming
            // the destroyed key. The absence is consumed either way:
            // a second terminal for one key still promotes. Terminals
            // with no recorded release taint below. The lift purge
            // keeps removing state-changing absences before an image
            // goes clean, so a destroy that outlived a shed-taint plus
            // lift still taints there instead of riding the lift.
            if let Some(released) = self.take_derived_absence(image, key) {
                if end_tail_function(&end).is_some_and(|carried| carried != released) {
                    self.taint_image(
                        image,
                        TaintCause::Contradiction(JournalContradiction::EndBeginMismatch),
                    );
                    return JournalDisposition::Contradiction(
                        JournalContradiction::EndBeginMismatch,
                    );
                }
                self.diagnosis
                    .contradictions
                    .note(TaintCause::Contradiction(
                        JournalContradiction::TerminalBeforeBegin,
                    ));
                return JournalDisposition::Contradiction(
                    JournalContradiction::TerminalBeforeBegin,
                );
            }
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin);
        };
        if self.image_taint_blocks(entry.image, *self.stream.voided_through)
            && !call_establishes_object_proof(entry.function)
        {
            return JournalDisposition::Refused;
        }
        // Terminals for staged establishing calls ingest past a taint:
        // their BEGIN admitted above only for a fenced blocked image
        // (or staged before the taint landed), and staging the
        // terminal completes the proof a quarantine-end mint needs.
        // Abandons still refuse: a failed establishing call is not
        // proof, and its BEGIN sits open until a void wipes it.
        if entry.end.is_some() || entry.abandon.is_some() {
            let image = entry.image;
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::DuplicateTerminal),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::DuplicateTerminal);
        }
        if entry.begin.no_end() {
            let image = entry.image;
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::NoEndCompleted),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::NoEndCompleted);
        }
        if entry.corroborated_return.is_some() {
            let image = entry.image;
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::CallAndEnd),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::CallAndEnd);
        }
        if !end_agrees_with_begin(&entry.begin, &end) {
            let image = entry.image;
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::EndBeginMismatch),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch);
        }
        self.staged.open.get_mut(&key).expect("open entry").end = Some(StagedEnd { ordinal, end });
        JournalDisposition::EndStaged
    }

    pub(in crate::semantics_objects::journal) fn ingest_abandon(
        &mut self,
        ordinal: u64,
        abandon: ValidatedJournalAbandon,
    ) -> JournalDisposition {
        let key = (abandon.thread(), abandon.sequence());
        let Some(entry) = self.staged.open.get(&key) else {
            // Pre-BEGIN removals carry no staged custody to dispose; the
            // accompanying fault independently invalidates. Without a BEGIN
            // the key is unrepresentable, never silently absorbed.
            let image = (abandon.image_cookie(), abandon.image_exec());
            if self.take_derived_absence(image, key).is_some() {
                // The journal deliberately released this call's BEGIN:
                // keep the disposition and telemetry, but do not
                // promote to a permanent taint for it. (Abandons carry
                // no return; like END, the void's fence and named gap
                // already disclose the loss and the disposed call never
                // proves, so the arrival consumes blindly. The lift
                // purge keeps stripping state-changing shed absences
                // before an image goes clean.)
                self.diagnosis
                    .contradictions
                    .note(TaintCause::Contradiction(
                        JournalContradiction::TerminalBeforeBegin,
                    ));
                return JournalDisposition::Contradiction(
                    JournalContradiction::TerminalBeforeBegin,
                );
            }
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin);
        };
        if self.image_taint_blocks(entry.image, *self.stream.voided_through) {
            return JournalDisposition::Refused;
        }
        if entry.end.is_some() || entry.abandon.is_some() {
            let image = entry.image;
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::DuplicateTerminal),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::DuplicateTerminal);
        }
        self.staged.open.get_mut(&key).expect("open entry").abandon =
            Some(StagedAbandon { ordinal, abandon });
        JournalDisposition::AbandonStaged
    }

    /// One ordinary CALL against open and refused keys: at most one exact
    /// identity match corroborates a synchronous return; zero matches count
    /// toward completeness; ambiguity taints, never guesses. A match on an
    /// END-staged key is the producer's never-both violation in the other
    /// arrival order, so it taints; a match on an ABANDON-staged key
    /// corroborates in either arrival order (the seal only honors reason 9).
    pub(in crate::semantics_objects::journal) fn ingest_ordinary(
        &mut self,
        ordinal: u64,
        event: &p11scope_ebpf_common::Event,
    ) -> JournalDisposition {
        use p11scope_ebpf_common::event_type;
        if self.stream.stopped || self.stream.invalidated {
            return JournalDisposition::Refused;
        }
        if event.event_type != event_type::CALL || is_pending_rv(event.rv) {
            return JournalDisposition::OrdinaryCounted;
        }
        let mut matches = Vec::new();
        for (key, entry) in &self.staged.open {
            if entry.corroborated_return.is_none()
                && ordinary_matches_begin(event, ordinal, &entry.begin, entry.begin_ordinal)
            {
                matches.push((*key, entry.image, entry.end.is_some()));
            }
        }
        let mut refused_matches = Vec::new();
        for (index, refused) in self.staged.refused.iter().enumerate() {
            if refused.corroborated_return.is_none()
                && ordinary_matches_refused(event, ordinal, refused)
            {
                refused_matches.push(index);
            }
        }
        if matches.iter().any(|(_, _, ended)| *ended) {
            let evidenced: Vec<((u64, u64), Option<u64>)> = matches
                .iter()
                .map(|(key, image, _)| (*image, self.contradiction_evidence(*key)))
                .chain(
                    refused_matches
                        .iter()
                        .map(|index| (self.staged.refused[*index].image, None)),
                )
                .collect();
            for (image, evidence) in evidenced {
                self.taint_image_at(
                    image,
                    TaintCause::Contradiction(JournalContradiction::CallAndEnd),
                    evidence,
                );
            }
            return JournalDisposition::Contradiction(JournalContradiction::CallAndEnd);
        }
        if matches.len() + refused_matches.len() > 1 {
            let evidenced: Vec<((u64, u64), Option<u64>)> = matches
                .iter()
                .map(|(key, image, _)| (*image, self.contradiction_evidence(*key)))
                .chain(
                    refused_matches
                        .iter()
                        .map(|index| (self.staged.refused[*index].image, None)),
                )
                .collect();
            for (image, evidence) in evidenced {
                self.taint_image_at(
                    image,
                    TaintCause::Contradiction(JournalContradiction::AmbiguousReturn),
                    evidence,
                );
            }
            return JournalDisposition::Contradiction(JournalContradiction::AmbiguousReturn);
        }
        if let Some((key, _, _)) = matches.first() {
            let mut entry = self.staged.open.get_mut(key).expect("matched open entry");
            entry.corroborated_return = Some(ordinal);
            entry.negative_return |=
                !super::super::state::return_leaves_no_lifecycle_effect(entry.function, event.rv);
            return JournalDisposition::ReturnObserved;
        }
        if let Some(index) = refused_matches.first() {
            self.staged.refused.edit()[*index].corroborated_return = Some(ordinal);
            return JournalDisposition::ReturnObserved;
        }
        JournalDisposition::OrdinaryCounted
    }
}
