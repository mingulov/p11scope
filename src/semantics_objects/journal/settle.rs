//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal.rs

use super::*;

mod collect;
mod completed_fallback;
mod convert;
mod failures;
mod recovery;
mod rejections;
pub(super) use rejections::Rejections;
mod stop_originals;

/// One stop-loss head recorded for counted-loss disposal (r4): the
/// verification saw a staged admission it cannot replay at stop, so
/// head consumption disposes it instead. Keyed by admission in the
/// cursor (B5); the native and identity locate the retained entry
/// and claims even after an ambiguous sibling consumed the shared
/// native first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects) struct StopLossHead {
    pub native: JournalNativeKey,
    pub identity: CallIdentity,
    /// Several claims or keys share this entry: consumption drains
    /// whatever claims remain without asserting admission order.
    pub ambiguous: bool,
}

/// One planned stop-loss release (B4): the verification walk
/// classified a stale or unclaimed open; the apply phase runs the
/// disposal only after validation passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects) struct PlannedStopRelease {
    pub native: JournalNativeKey,
    pub identity: CallIdentity,
    pub kind: PlannedStopReleaseKind,
}

/// What one planned release does at apply time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects) enum PlannedStopReleaseKind {
    /// Claimed but unstaged: release silently (already counted).
    Stale,
    /// Unclaimed, sole-bound image, in-frame: dispose and count
    /// under this consumer.
    Attributed,
    /// Unclaimed, multi-bound or post-frontier: dispose and count
    /// caller-less per image (B2).
    Unattributed,
}

/// How head consumption drains one consumed head's claims: exact
/// heads assert their single claim's admission; tolerant heads
/// (ambiguous or native-less difference) drain whatever remains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HeadConsumeMode {
    Exact,
    Tolerant,
}

/// One of my claims' staged linkage for the stop split: which
/// admission staged, and whether its binding holds.
pub(super) struct StopStagedAdmission {
    pub(super) admission: u64,
    pub(super) shape_ok: bool,
    pub(super) ledger_ok: bool,
    pub(super) fingerprint_ok: bool,
}

/// Every predicate input the stop split reads for one open entry.
/// Gathered once per entry; decided purely by
/// [`Self::decide_stop_original`].
pub(super) struct StopOriginalEvidence {
    /// Non-empty claims under my key.
    pub(super) my_claims: usize,
    /// Distinct keys with non-empty claims for this shape.
    pub(super) claiming_keys: usize,
    /// My claims' admissions staged for this feed, with linkage.
    pub(super) staged: Vec<StopStagedAdmission>,
    pub(super) end_present: bool,
    pub(super) image_ok: bool,
    /// Another disposer owns this entry (conversion or S1-only).
    pub(super) owner_marked: bool,
    pub(super) abandon: bool,
    pub(super) corroborated: bool,
    pub(super) raw_present: bool,
    pub(super) begin_past_frontier: bool,
    pub(super) end_past_frontier: bool,
    pub(super) end_agrees: bool,
    pub(super) ts_ok: bool,
    pub(super) floors_ok: bool,
    pub(super) origin_ok: bool,
    pub(super) bounds_ok: bool,
    pub(super) key_live: bool,
    pub(super) me_bound: bool,
    pub(super) bound_total: usize,
}

/// One open entry's stop disposition (r4 B1 split).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StopOriginalOutcome {
    /// Verified complete: replay this admission.
    Complete(u64),
    /// Counted loss: dispose these staged admissions.
    Loss {
        admissions: Vec<u64>,
        ambiguous: bool,
    },
    /// Claimed but unstaged: release silently (already counted).
    Stale,
    /// Unclaimed, sole-bound in-frame image: dispose and count
    /// under this consumer.
    UnclaimedAttributed,
    /// Unclaimed, multi-bound or post-frontier: dispose and count
    /// caller-less per image.
    UnclaimedImage,
    /// No claim under my key: untouched, uncounted.
    Outside,
    /// My claims exist but another owner, an abandon, or a dead
    /// key keeps this path hands-off: untouched, uncounted.
    Skip,
}

/// The entry-time words of one staged BEGIN (open or capacity-refused)
/// that the return path may rewrite, with the descriptor and layout that
/// decide which rewrites are legitimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct EntryWords {
    pub(super) descriptor: u32,
    pub(super) session: u64,
    pub(super) session_status: u8,
    pub(super) mechanism: u64,
    pub(super) capture: u32,
    pub(super) layout: u8,
}

impl EntryWords {
    pub(super) fn of_begin(begin: &ValidatedJournalBegin) -> Self {
        Self {
            descriptor: begin.descriptor(),
            session: begin.session_word(),
            session_status: begin.session_status(),
            mechanism: begin.entry_mechanism(),
            capture: begin.capture(),
            layout: begin.layout(),
        }
    }
}

/// The return-time words of one completed invocation (END, preserved
/// CALL or H0 admission) that the producer may have rewritten, plus the
/// return value that decides which rewrites it may make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ReturnedWords {
    pub(super) session: u64,
    pub(super) mechanism: u64,
    pub(super) capture: u32,
    pub(super) rv: u64,
}

impl ReturnedWords {
    pub(super) fn of_event(event: &p11scope_ebpf_common::Event) -> Self {
        Self {
            session: event.session,
            mechanism: event.mechanism,
            capture: event.capture,
            rv: event.rv,
        }
    }

    pub(super) fn of_fingerprint(fingerprint: &CallFingerprint, rv: u64) -> Self {
        Self {
            session: fingerprint.session,
            mechanism: fingerprint.mechanism,
            capture: fingerprint.capture,
            rv,
        }
    }
}

/// One staged entry as attribution sees it: its identity, its entry-time
/// words and, once staged, its END's returned words (a claim must report
/// that same return exactly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects) struct StagedShape {
    pub(super) identity: CallIdentity,
    pub(super) entry: EntryWords,
    pub(super) end: Option<ReturnedWords>,
}

/// One staged BEGIN in the retained census. An open entry is named by
/// its native key (its shape gains an END while staged); a refused
/// BEGIN by its shape, which never changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RetainedMember {
    Open(JournalNativeKey),
    Refused(StagedShape),
}

/// One admitted invocation claim. `returned` keeps the H0 admission's full
/// return-time fingerprint and `rv` its return value: END corroboration
/// stays exact against them, and BEGIN attribution checks them through
/// the producer's rewrite rules. `filed_pass` stamps the fallback pass
/// at filing (fix2: the taint-expiry sweep prunes only claims filed
/// while the image was still quarantined, never fresh post-expiry
/// claims filed during the first unblocked Claiming phase).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AdmittedJournalClaim {
    pub(super) admission: u64,
    pub(super) return_ns: u64,
    pub(super) returned: CallFingerprint,
    pub(super) rv: u64,
    pub(super) filed_pass: u64,
}

/// Whether one claim survives its image's taint-expiry prune: it
/// was filed at least the quarantine TTL after the taint stamp (a
/// fresh post-expiry claim), never during the tainted era.
pub(super) fn claim_survives_expiry(claim: &AdmittedJournalClaim, quarantined_at: u64) -> bool {
    claim.filed_pass.saturating_sub(quarantined_at) >= TAINT_TTL_PASSES
}

/// Whether one admitted return (its full fingerprint and rv) is the
/// return of one staged entry: the same entry-invariant identity, entry
/// words the producer could have rewritten into these returned words, and
/// (once the END is staged) exactly the END's own returned words.
pub(super) fn fingerprint_names_shape(
    shape: &StagedShape,
    fingerprint: &CallFingerprint,
    rv: u64,
) -> bool {
    let returned = ReturnedWords::of_fingerprint(fingerprint, rv);
    fingerprint.identity() == shape.identity
        && returned_words_agree(&shape.entry, &returned)
        && shape.end.is_none_or(|end| end == returned)
}

pub(super) fn claim_names_shape(shape: &StagedShape, claim: &AdmittedJournalClaim) -> bool {
    fingerprint_names_shape(shape, &claim.returned, claim.rv)
}

/// Whether one completed return event (END payload, preserved CALL or
/// collected H0 original) is the return of one staged entry: exact
/// identity including the reconstructed entry time, the producer's
/// rewrite rules for the enriched words, and the staged END's words
/// exactly once an END is staged.
pub(super) fn event_names_shape(shape: &StagedShape, event: &p11scope_ebpf_common::Event) -> bool {
    let returned = ReturnedWords::of_event(event);
    let identity = &shape.identity;
    identity.image == (event.image.task_cookie, event.image.exec_id)
        && identity.pid_tgid == event.pid_tgid
        && event.duration_ns != 0
        && Some(identity.entry_ns) == event.ts_ns.checked_sub(event.duration_ns)
        && identity.slot == event.slot
        && identity.slot_id == event.slot_id
        && identity.flags == event.flags
        && identity.user_type == event.user_type
        && returned_words_agree(&shape.entry, &returned)
        && shape.end.is_none_or(|end| end == returned)
}

/// One staged entry's attribution under a sealing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallAttribution {
    /// Sole live claim is this key (or this key is the sole live key
    /// for the image, whose admission completeness the H3-disposition
    /// gate covers): convertible here.
    Mine,
    /// Another key owns this entry (a live sibling's claim, or solely
    /// dead claims): skipped by this seal, never converted here.
    Sibling,
    /// No claim names this entry, or two live keys collide on it:
    /// the seal waits rather than attribute.
    Unclaimed,
}

impl JournalDomainProof {
    /// Whether this proof supersedes an older proof as a reseed
    /// target: the same admission binding at a strictly newer
    /// incarnation. A sibling instance's proof (another router or
    /// caller) never supersedes: it names another feed, never this
    /// feed's next incarnation.
    pub(crate) fn reseed_supersedes(&self, old: &Self) -> bool {
        self.key.same_binding(&old.key) && self.key.incarnation > old.key.incarnation
    }

    pub(crate) fn matches_admitted(&self, admitted: &AdmittedInstanceCall) -> bool {
        let (native, image, router, caller) = admitted.journal_binding();
        self.key.domain_tag == native.journal_tag()
            && self.key.cookie == image.task_cookie
            && self.key.exec == image.exec_id
            && self.key.router == router.get()
            && self.key.caller == caller.0
    }
    pub(in crate::semantics_objects) fn domain(&self) -> ObjectDomain {
        ObjectDomain::from_sealed_parts(
            u64::from(self.key.caller),
            self.key.cookie,
            self.key.domain_tag,
            self.key.router,
            self.era,
            self.key.incarnation,
        )
    }

    /// The sealed domain identity for cross-module proof comparison
    /// (the birth association's drain-doom pre-check mirrors the
    /// drain's same-domain gate through this).
    pub(crate) fn object_domain(&self) -> ObjectDomain {
        self.domain()
    }

    /// Tests-only proof: the birth association's drain-doom decision
    /// table pins same, superseding, foreign and era-moved proofs
    /// through this. Production proofs come only from H3 admission
    /// evidence.
    #[cfg(test)]
    pub(crate) fn scripted_for_test(
        cookie: u64,
        exec: u64,
        router: u64,
        caller: u32,
        domain_tag: u64,
        incarnation: u32,
        era: u64,
    ) -> Self {
        Self {
            key: JournalDomainKey {
                domain_tag,
                caller,
                cookie,
                exec,
                router,
                incarnation,
            },
            era,
        }
    }

    /// Tests-only superseding proof: the same admission binding at the
    /// next incarnation, mimicking the fresh incarnation a void-fenced
    /// death mints. The mint itself is pinned at the adapter (void
    /// fenced dead bindings mint); this poses the proof it produces
    /// for the birth association's stuck-bar pressure cell, which
    /// cannot drive a real death through its two-quantum fixture.
    #[cfg(test)]
    pub(crate) fn superseding_for_test(&self) -> Self {
        Self {
            key: JournalDomainKey {
                incarnation: self.key.incarnation.saturating_add(1),
                ..self.key
            },
            era: self.era,
        }
    }

    /// Tests-only read of the proof key's incarnation.
    #[cfg(test)]
    pub(crate) fn incarnation_for_test(&self) -> u32 {
        self.key.incarnation
    }
}

/// One scoped void in progress: the owner drives it slice by slice
/// through the machine budget, yielding when the budget exhausts
/// and resuming on the next Idle tick. Cursors make every phase
/// resumable; custody releases exactly once (entries leave the open
/// map as they release, fences take maxima, taints stick), so a
/// stop/yield interleave never double-applies.
pub(crate) struct ScopedRecovery {
    /// The taken break scope (domains to fence, images to wipe).
    /// Empty for stream recoveries, which fence and wipe everything.
    pub(in crate::semantics_objects) scope: ScopedWatchdogBreak,
    /// Processes that lost a call, whose keys are still to come into the scope.
    pub(in crate::semantics_objects) lost_calls: BTreeSet<u64>,
    /// Whether this recovery voids the whole stream (classify wipes
    /// every entry, the fence covers every key) rather than one
    /// stuck session.
    pub(in crate::semantics_objects) stream: bool,
    /// What the recovery does past its shared phases: a watchdog or
    /// ingest-break void, or one deferred adapter rejection (see
    /// [`RecoveryMode`]).
    pub(in crate::semantics_objects) mode: RecoveryMode,
    /// Consumed upper at recovery start (fence cut).
    pub(in crate::semantics_objects) upper: u64,
    /// Prepaid failure storage bound and its lease (held across
    /// slices until the failure publishes). Deferred rejections carry
    /// none: their frame (or raw disposal) already prepaid the failure.
    pub(in crate::semantics_objects) bytes: usize,
    pub(in crate::semantics_objects) lease: Option<crate::semantics_edge::resources::ResourceLease>,
    /// Accumulated preserve + fence effects for the void failure.
    pub(in crate::semantics_objects) effects: ObjectEffects,
    /// Stream failure scope, accumulated in key order as the
    /// all-keys fence visits each key (scoped recoveries scope
    /// from their break instead).
    pub(in crate::semantics_objects) stream_scope: Vec<ObjectDomain>,
    /// Exact wipe membership, built by classification.
    pub(in crate::semantics_objects) wiped_open: BTreeSet<JournalNativeKey>,
    pub(in crate::semantics_objects) wiped_refused: BTreeSet<CallIdentity>,
    /// Preservation decisions, collected against one fixed liveness
    /// basis across all decide slices and applied in a separate
    /// bounded pass: keys to refuse, images to taint. Deciding
    /// everything before applying anything keeps a later decision
    /// from observing an earlier doom's refusal.
    pub(in crate::semantics_objects) preserve_doomed: BTreeSet<JournalDomainKey>,
    /// Doomed keys grounded in a capable frame's abandonment (a
    /// subset of `preserve_doomed`): their doom never mints a fresh
    /// incarnation past it.
    pub(in crate::semantics_objects) preserve_doomed_capable: BTreeSet<JournalDomainKey>,
    pub(in crate::semantics_objects) preserve_taint: BTreeSet<(u64, u64)>,
    /// Fixed liveness basis per decided image, built incrementally
    /// under the recovery budget: live keys collected so far plus
    /// the key-table membership and scan extent frozen at first
    /// touch, so every slice decides against the same original
    /// basis. Decisions read only completed bases.
    pub(in crate::semantics_objects) preserve_basis: BTreeMap<(u64, u64), PreservedBasis>,
    /// Keys whose abandonment refusal already applied (the doom pass
    /// runs once per key across slices).
    pub(in crate::semantics_objects) doomed_done: BTreeSet<JournalDomainKey>,
    /// The one model-domain retirement in progress (a doomed key's
    /// abandonment or a fenced key's voided interval). Its adapter-side
    /// refusal or fence already published; its model rows (views,
    /// sessions, bindings, call tickets) retire one leaf unit each under
    /// the shared slice budget, resuming across credits.
    pub(in crate::semantics_objects) model_retire: Option<super::state::DomainRetirement>,
    /// Stop rejections: keys with a converted open entry (tracked,
    /// collected in one bounded pass), and each image's refused-begin
    /// indices (one bounded pass), so the per-key decision never
    /// rescans the staged tables.
    pub(in crate::semantics_objects) stop_tracked: BTreeSet<JournalDomainKey>,
    pub(in crate::semantics_objects) stop_refused: BTreeMap<(u64, u64), Vec<usize>>,
    /// Whether the failure scope (every key in key order) is
    /// accumulated by the cursor.
    pub(in crate::semantics_objects) collect_scope: bool,
    /// A claim-dependent read awaiting its paid decision: persisted when
    /// the decision yields, so the next slice resumes at the probe
    /// without re-reading (or re-paying for) the row.
    pub(in crate::semantics_objects) check: Option<CheckedRead>,
    /// A preservation entry whose disposal is decided and whose basis or
    /// claimant decision is still owed.
    pub(in crate::semantics_objects) decided: Option<CheckedRead>,
    /// A decided verdict awaiting the unit that applies it (and, for a
    /// doom's open entry, the entry it applies to).
    pub(in crate::semantics_objects) verdict: Option<bool>,
    pub(in crate::semantics_objects) verdict_at: Option<JournalNativeKey>,
    /// Seal-time doom: the doomed key and the live set frozen at the
    /// decision (its staged rows attribute against it).
    pub(in crate::semantics_objects) doom_key: Option<JournalDomainKey>,
    pub(in crate::semantics_objects) doom_live: BTreeSet<JournalDomainKey>,
    /// S1-only negative: a subject's key was gone (or independent image
    /// evidence stood), so the failure names the image taint.
    pub(in crate::semantics_objects) image_fallback: bool,
    /// Units paid toward the pending claim decision.
    pub(in crate::semantics_objects) deposit: ProbeDeposit,
    /// Current phase and its resume cursor.
    pub(in crate::semantics_objects) phase: ScopedRecoveryPhase,
}

/// What one sliced recovery does past the shared preserve, fence and
/// wipe phases. Watchdog and ingest-break voids are [`Self::Break`];
/// the rest are adapter rejections deferred out of the seal/audit call
/// that decided them (their O(1) bookkeeping publishes at once; their
/// per-row work runs here under the caller's budget).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects) enum RecoveryMode {
    /// Watchdog scoped or ingest-break stream void.
    Break,
    /// The histories of the processes that lost a call end, and only those.
    LostCalls,
    /// Audit void: preserve staged unbounded abandonments, fence every
    /// key at the consumed upper, wipe staged custody; no
    /// invalidation. An H3 loss also counts one named loss per pending
    /// unregistered key as the fence visits it.
    AuditVoid { count_unregistered: bool },
    /// Unlocalized raw disposal: preserve, refuse every key, wipe. The
    /// stream invalidation published with the decision.
    RefuseAll,
    /// Adapter stop: refuse every key with tracked calls, then drop
    /// staged custody.
    Stop,
    /// Failure scope only (every key, in key order).
    ScopeOnly,
    /// One key's seal-time abandonment refusal: its image's staged rows
    /// attributing to it drop, then its model rows retire.
    Doom,
    /// Localized raw disposal: every key on a tainted image refuses (the
    /// failure scope collects them), and tainted images' staged rows and
    /// claims drop.
    LocalRaw,
    /// Bulk S1-only original negative: freeze the retained domain union,
    /// refuse it, then dispose the exact originals.
    S1Only,
}

/// One claim-dependent read whose decision waits for its paid probe.
#[derive(Debug, Clone, Copy)]
pub(in crate::semantics_objects) struct CheckedRead {
    pub(in crate::semantics_objects) native: Option<JournalNativeKey>,
    pub(in crate::semantics_objects) identity: Option<CallIdentity>,
    pub(in crate::semantics_objects) shape: StagedShape,
    pub(in crate::semantics_objects) function: u32,
    pub(in crate::semantics_objects) image: (u64, u64),
    /// Whether the preserved abandonment leaves a capable frame (only
    /// meaningful on preserve-phase reads): a doom grounded in one
    /// never mints a fresh incarnation past it.
    pub(in crate::semantics_objects) capable: bool,
}

impl CheckedRead {
    pub(in crate::semantics_objects) fn open(native: JournalNativeKey, shape: StagedShape) -> Self {
        Self {
            native: Some(native),
            identity: None,
            shape,
            function: 0,
            image: (0, 0),
            capable: false,
        }
    }

    pub(in crate::semantics_objects) fn refused(
        identity: CallIdentity,
        shape: StagedShape,
    ) -> Self {
        Self {
            native: None,
            identity: Some(identity),
            shape,
            function: 0,
            image: (0, 0),
            capable: false,
        }
    }

    pub(in crate::semantics_objects) fn refused_shape(shape: StagedShape) -> Self {
        Self {
            native: None,
            identity: None,
            shape,
            function: 0,
            image: (0, 0),
            capable: false,
        }
    }

    pub(in crate::semantics_objects) fn preserve(
        native: JournalNativeKey,
        shape: StagedShape,
        function: u32,
        image: (u64, u64),
        capable: bool,
    ) -> Self {
        Self {
            native: Some(native),
            identity: None,
            shape,
            function,
            image,
            capable,
        }
    }
}

/// Units already paid toward one pending claim decision, so a decision
/// whose cost exceeds one service tick still completes across ticks
/// (never a livelock re-paying the same probe). The claim-set metadata
/// it was priced against is kept: a change between ticks (O(1) to see)
/// restarts the probe, so no decision reads more than it paid for.
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::semantics_objects) struct ProbeDeposit {
    pub(in crate::semantics_objects) paid: usize,
    pub(in crate::semantics_objects) named: Option<usize>,
    pub(in crate::semantics_objects) total: Option<usize>,
    pub(in crate::semantics_objects) claims_seen: usize,
    pub(in crate::semantics_objects) keys_seen: usize,
}

/// A stop's visit of one key: the resume index into its image's refused
/// begins and whether it is already tracked.
#[derive(Debug, Clone, Copy)]
pub(in crate::semantics_objects) struct StopVisit {
    pub(in crate::semantics_objects) key: JournalDomainKey,
    pub(in crate::semantics_objects) at: usize,
    pub(in crate::semantics_objects) tracked: bool,
}
