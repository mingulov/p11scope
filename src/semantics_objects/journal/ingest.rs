//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal.rs

use super::*;

mod audit_types;
mod claimants;
mod classification;
mod counters;
pub(super) use counters::Diagnosis;
mod entry;
mod h3_evidence;
mod intake;
mod wire_decode;
pub(crate) use audit_types::*;
pub(crate) use classification::*;
pub(crate) use h3_evidence::*;
pub(in crate::semantics_objects::journal) use wire_decode::*;

// ---------------------------------------------------------------------------
// The adapter: ingest, terminal matching and sealed conversion
// ---------------------------------------------------------------------------

/// Native call identity: the physical-task lifetime ticket plus the
/// per-thread affecting-entry sequence. Never a pid_tgid, handle or cut.
pub(in crate::semantics_objects) type JournalNativeKey = (u64, u64);

/// One staged open call: its BEGIN facts plus at most one terminal. Model
/// tickets are minted at seal, not at ingest: ingest stages wire truth,
/// the seal converts it after the audit passes.
#[derive(Debug, Clone, Copy)]
pub(super) struct OpenEntry {
    pub(super) begin_ordinal: u64,
    pub(super) image: (u64, u64),
    pub(super) function: u32,
    pub(super) begin: ValidatedJournalBegin,
    pub(super) call_key: Option<CallKey>,
    pub(super) end: Option<StagedEnd>,
    pub(super) abandon: Option<StagedAbandon>,
    pub(super) corroborated_return: Option<u64>,
    /// Whether a return already observed for this invocation (the
    /// corroborating ordinary CALL, or the admitted claim at conversion,
    /// where the claim leaves the store) carried negative authority:
    /// evidence an abandonment's per-call disposal must not erase (see
    /// [`JournalAdapter::abandonment_disposes_here`]). A flag, so the
    /// retained entry keeps its charged layout.
    pub(super) negative_return: bool,
    pub(super) converted_ticket: Option<CallToken>,
    pub(super) converted_for: Option<JournalDomainKey>,
    pub(super) end_converted: bool,
    /// Resource-only lineage from this exact retained native invocation.
    pub(super) raw_resource: Option<ledger::ExistingReservation>,
    /// The actual END's H0 allocation survives while that original remains
    /// in H8, including a real refresh-stash handoff into a later quantum.
    pub(super) collected_origin: Option<joint_driver::CollectedCallOrigin>,
    /// Exact admitted S1Only subject retained before registry staging. The
    /// original END/origin/reservation above remain the only physical owner;
    /// this association permits a later bulk negative, never conversion.
    pub(super) s1only_subject: Option<JournalDomainKey>,
}

impl OpenEntry {
    /// Whether the end of this call is still to come. A call that has
    /// returned or was abandoned is not waited for once its beginning is gone.
    pub(super) fn end_is_expected(&self) -> bool {
        self.end.is_none()
            && self.abandon.is_none()
            && !self.begin.no_end()
            && self.corroborated_return.is_none()
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct StagedEnd {
    pub(super) ordinal: u64,
    pub(super) end: ValidatedJournalEnd,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct StagedAbandon {
    pub(super) ordinal: u64,
    pub(super) abandon: ValidatedJournalAbandon,
}

/// One consumed but unrepresentable BEGIN (reservation full): its cut and
/// identity are retained for a later lost-outcome bound or seal refusal.
/// Never silently dropped below its bound.
#[derive(Debug, Clone, Copy)]
pub(super) struct RefusedBegin {
    pub(super) cut: u64,
    pub(super) image: (u64, u64),
    pub(super) pid_tgid: u64,
    pub(super) function: u32,
    pub(super) slot: u32,
    pub(super) session: u64,
    pub(super) mechanism: u64,
    pub(super) slot_id: u64,
    pub(super) user_type: u32,
    pub(super) capture: u32,
    pub(super) flags: u64,
    pub(super) entry_ns: u64,
    /// Entry session status and layout: they decide which return
    /// rewrites a later CALL or claim may legitimately carry.
    pub(super) session_status: u8,
    pub(super) layout: u8,
    pub(super) corroborated_return: Option<u64>,
}

impl RefusedBegin {
    pub(super) fn of_begin(cut: u64, begin: &ValidatedJournalBegin, image: (u64, u64)) -> Self {
        Self {
            cut,
            image,
            pid_tgid: begin.pid_tgid(),
            function: begin.descriptor() - 1,
            slot: begin.slot(),
            session: begin.session_word(),
            mechanism: begin.entry_mechanism(),
            slot_id: begin.slot_id(),
            user_type: begin.user_type(),
            capture: begin.capture(),
            flags: begin.call_flags(),
            entry_ns: begin.entry_ns(),
            session_status: begin.session_status(),
            layout: begin.layout(),
            corroborated_return: None,
        }
    }

    pub(super) fn identity(&self) -> CallIdentity {
        CallIdentity {
            image: self.image,
            function: self.function,
            pid_tgid: self.pid_tgid,
            entry_ns: self.entry_ns,
            slot: self.slot,
            slot_id: self.slot_id,
            flags: self.flags,
            user_type: self.user_type,
        }
    }

    pub(super) fn shape(&self) -> StagedShape {
        StagedShape {
            identity: self.identity(),
            entry: EntryWords {
                descriptor: self.function + 1,
                session: self.session,
                session_status: self.session_status,
                mechanism: self.mechanism,
                capture: self.capture,
                layout: self.layout,
            },
            end: None,
        }
    }
}

/// Everything one consumed ring record can be to the journal: a validated
/// journal form or an ordinary decoded record (which still consumes one
/// ordinal toward frontier completeness).
#[derive(Clone, Copy)]
pub(crate) enum JournalIngestItem {
    Journal(JournalRecord),
    Ordinary(crate::events::DecodedEventRecord),
}

impl std::fmt::Debug for JournalIngestItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Journal(record) => match record {
                JournalRecord::Begin(_) => "JournalIngestItem::Begin(<private>)",
                JournalRecord::End(_) => "JournalIngestItem::End(<private>)",
                JournalRecord::Abandon(_) => "JournalIngestItem::Abandon(<private>)",
            },
            Self::Ordinary(_) => "JournalIngestItem::Ordinary(<private>)",
        })
    }
}

/// The sealed journal consumer. One adapter serves one Session's retained
/// drain: domain identity is implicit in that ownership, never a supplied
/// integer. Ingest is wire truth only; model input happens at seal, after
/// the audit passes, so an audit failure voids staged proof before any
/// model input exists to corrupt.
/// A watchdog re-arm's scoped break (stuck session only): the next
/// Idle collect voids exactly these journal domains/images (plus any
/// seal-barring unbound staging) instead of the whole stream. The
/// stream position stays intact, so unlike a stream break this
/// invalidates nothing and raises no global void cut: healthy
/// sessions keep staged proof and re-prove above their own (unmoved)
/// fences.
#[derive(Debug, Default)]
pub(crate) struct ScopedWatchdogBreak {
    /// Stuck journal domain keys (fence + wipe + preserve scope).
    pub(in crate::semantics_objects) domains: BTreeSet<JournalDomainKey>,
    /// Stuck images (open/refused wipe scope).
    pub(in crate::semantics_objects) images: BTreeSet<(u64, u64)>,
}

/// Units of active recovery work per atomic slice (INV-2 stride):
/// classification, preservation, fence and wipe advance at most this
/// many entries/keys per slice, charging the machine budget, so one
/// Idle tick never scans the whole census synchronously.
pub(crate) const SCOPED_RECOVERY_SLICE: usize = scopekit_credit::STRIDE as usize;
