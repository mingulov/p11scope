//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

use super::*;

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

impl JournalAdapter {
    /// Advance one physical namespace's return fence past a consumed
    /// proved return. The single consumption point for normal claim
    /// consumption and exact orphan release alike: a proved return
    /// that leaves the store must fence stale begins on its thread,
    /// across exec and native-ticket resets. False (fail closed, no
    /// write) when the namespace was never reserved: only callers
    /// holding proved returns call this. Takes the fence map, not the
    /// adapter, so claim consumption can advance mid-borrow.
    pub(super) fn advance_physical_return_floor(
        floors: &mut BTreeMap<u64, u64>,
        pid_tgid: u64,
        return_ns: u64,
    ) -> bool {
        let Some(floor) = floors.get_mut(&pid_tgid) else {
            return false;
        };
        *floor = (*floor).max(return_ns);
        true
    }

    /// Consume one queued admission for a converted (or refused)
    /// call, returning its H0 ordinal. Every conversion holds a claim
    /// (attribution requires it, and coverage is checked before
    /// conversion), so the store always has the ordinal; refused
    /// burns discard it. Returns `None` only on invariant break
    /// (callers refuse loudly, never minting from thin air).
    pub(super) fn consume_claim(
        &mut self,
        identity: &CallIdentity,
        key: JournalDomainKey,
    ) -> Option<AdmittedJournalClaim> {
        let mut vacated = false;
        let mut popped = None;
        if let Some(claimants) = self.claims.edit().get_mut(identity) {
            if let Some(ordinals) = claimants.get_mut(&key) {
                popped = ordinals.pop_front();
                if let Some(claim) = popped {
                    self.claim_counts -= 1;
                    assert!(
                        Self::advance_physical_return_floor(
                            &mut self.physical_return_floors,
                            identity.pid_tgid,
                            claim.return_ns
                        ),
                        "physical namespace reserved before claim consumption"
                    );
                }
                if ordinals.is_empty() {
                    claimants.remove(&key);
                }
            }
            vacated = claimants.is_empty();
        }
        if popped.is_some() {
            self.unindex_claim(key);
        }
        if vacated {
            self.claims.edit().remove(identity);
        }
        popped
    }

    /// The stop split, purely: map one entry's evidence to its
    /// disposition. `Err` is custody/binding only (a ledger or
    /// fingerprint mismatch; an image, shape or floor binding break);
    /// every attributable entry is a counted loss, never a refusal.
    /// Table-driven unit test below pins each predicate arm.
    pub(super) fn decide_stop_original(
        evidence: &StopOriginalEvidence,
    ) -> Result<StopOriginalOutcome, ()> {
        use StopOriginalOutcome as Outcome;
        if evidence.my_claims == 0 && evidence.claiming_keys == 0 {
            if evidence.end_present {
                return Ok(Outcome::Outside);
            }
            let clean = !evidence.owner_marked && !evidence.abandon;
            if !clean || !evidence.key_live || !evidence.image_ok || !evidence.me_bound {
                return Ok(Outcome::Outside);
            }
            // B2: only a sole-bound in-frame image counts under this
            // consumer; anything else is caller-less per-image loss.
            if evidence.bound_total == 1 && !evidence.begin_past_frontier {
                return Ok(Outcome::UnclaimedAttributed);
            }
            return Ok(Outcome::UnclaimedImage);
        }
        if evidence.my_claims == 0 {
            return Ok(Outcome::Outside);
        }
        if !evidence.image_ok {
            return Err(());
        }
        let ambiguous = evidence.my_claims != 1 || evidence.claiming_keys != 1;
        if evidence.staged.is_empty() {
            if evidence.owner_marked || evidence.abandon || !evidence.key_live {
                return Ok(Outcome::Skip);
            }
            if ambiguous {
                // Ambiguous claims never resolve here (the taint path
                // owns them): taking the shared open would steal a
                // sibling's staged entry and strand its claims, so
                // leave it for the sibling's counted loss.
                return Ok(Outcome::Skip);
            }
            return Ok(Outcome::Stale);
        }
        if ambiguous {
            // Ambiguity loses counted, but per-claim custody still
            // refuses: a known ledger or fingerprint break stays loud.
            for staged in &evidence.staged {
                if !staged.shape_ok || !staged.ledger_ok || !staged.fingerprint_ok {
                    return Err(());
                }
            }
            if evidence.end_present && !evidence.floors_ok {
                return Err(());
            }
            return Ok(Outcome::Loss {
                admissions: evidence
                    .staged
                    .iter()
                    .map(|staged| staged.admission)
                    .collect(),
                ambiguous: true,
            });
        }
        let Some(staged) = evidence.staged.first() else {
            // Unreachable: sole claim, sole key, staged non-empty.
            return Err(());
        };
        if !staged.shape_ok || !staged.ledger_ok {
            return Err(());
        }
        if !evidence.end_present {
            // No END to replay with: every staged END-less entry is a
            // counted loss once its binding holds (S0 uniform loss).
            return Ok(Outcome::Loss {
                admissions: vec![staged.admission],
                ambiguous: false,
            });
        }
        if !staged.fingerprint_ok || !evidence.floors_ok {
            return Err(());
        }
        if evidence.owner_marked
            || evidence.begin_past_frontier
            || evidence.end_past_frontier
            || evidence.abandon
            || evidence.corroborated
            || !evidence.raw_present
            || !evidence.origin_ok
            || !evidence.end_agrees
            || !evidence.ts_ok
            || !evidence.bounds_ok
        {
            return Ok(Outcome::Loss {
                admissions: vec![staged.admission],
                ambiguous: false,
            });
        }
        Ok(Outcome::Complete(staged.admission))
    }

    /// Gather one open entry's stop evidence and decide it (r4 B1).
    /// Pure classification: no journal mutation.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn classify_stop_original(
        &self,
        entry: &OpenEntry,
        audit: &JournalAuditReceipt,
        key: JournalDomainKey,
        frontier: ConsumptionOrdinal,
        staged_max: u64,
        target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        registry: &crate::discovery::caller_registry::CallerRegistry,
    ) -> Result<StopOriginalOutcome, joint_driver::RawQuantumRefusal> {
        use joint_driver::RawQuantumRefusal;
        let shape = shape_of_entry(entry);
        let claimants = self.claims.get(&shape.identity);
        let my_claims = claimants
            .and_then(|claimants| claimants.get(&key))
            .map_or(0, |claims| claims.len());
        let claiming_keys = claimants.map_or(0, |claimants| {
            claimants
                .values()
                .filter(|claims| !claims.is_empty())
                .count()
        });
        let end_event = entry.end.map(|end| end.end.payload_base().event);
        let mut staged = Vec::new();
        if my_claims > 0
            && let Some(mine) = claimants.and_then(|claimants| claimants.get(&key))
        {
            for claim in mine.iter() {
                let Some(staged_resource) = registry.joint_staged_resource(target, claim.admission)
                else {
                    continue;
                };
                let shape_ok = claim_names_shape(&shape, claim);
                let ledger_ok = match entry.end {
                    Some(_) => self.ledger.matches_completed_staging(
                        entry.begin_ordinal,
                        key.domain_tag,
                        claim.admission,
                        staged_resource,
                    ),
                    // No END to stage against: the incomplete path
                    // checks no ledger (uniform counted loss).
                    None => true,
                };
                let fingerprint_ok = match &end_event {
                    Some(event) => fingerprint_matches_event(&claim.returned, event),
                    None => true,
                };
                staged.push(StopStagedAdmission {
                    admission: claim.admission,
                    shape_ok,
                    ledger_ok,
                    fingerprint_ok,
                });
            }
        }
        // Sole-claim END-derived linkage (ambiguous entries skip these:
        // already a loss; only custody still refuses).
        let sole = my_claims == 1 && claiming_keys == 1;
        let sole_claim = if sole {
            claimants
                .and_then(|claimants| claimants.get(&key))
                .and_then(|mine| mine.front())
        } else {
            None
        };
        let sole_admission = match (sole_claim, staged.first()) {
            (Some(claim), Some(first)) if first.admission == claim.admission => {
                Some(claim.admission)
            }
            _ => None,
        };
        let origin_ok = match (sole_admission, entry.collected_origin) {
            (Some(admission), Some(origin)) => origin.position() == admission,
            (Some(_), None) => true,
            _ => true,
        };
        let bounds_ok = sole_admission
            .is_none_or(|admission| admission <= staged_max && admission < audit.h0_below);
        let end_agrees = match entry.end {
            Some(end) => end_agrees_with_begin(&entry.begin, &end.end),
            None => true,
        };
        let ts_ok = match (entry.end, sole_claim, &end_event) {
            (Some(_), Some(claim), Some(event)) => event.ts_ns == claim.return_ns,
            _ => true,
        };
        let floors_ok = match entry.end {
            Some(_) => self
                .physical_return_floors
                .contains_key(&shape.identity.pid_tgid),
            None => true,
        };
        let bound = self.image_keys.get(&entry.image);
        let evidence = StopOriginalEvidence {
            my_claims,
            claiming_keys,
            staged,
            end_present: entry.end.is_some(),
            image_ok: entry.image == (key.cookie, key.exec),
            owner_marked: entry.converted_ticket.is_some()
                || entry.converted_for.is_some()
                || entry.call_key.is_some()
                || entry.end_converted
                || entry.s1only_subject.is_some(),
            abandon: entry.abandon.is_some(),
            corroborated: entry.corroborated_return.is_some(),
            raw_present: entry.raw_resource.is_some(),
            begin_past_frontier: entry.begin_ordinal > frontier.0,
            end_past_frontier: entry.end.is_some_and(|end| end.ordinal > frontier.0),
            end_agrees,
            ts_ok,
            floors_ok,
            origin_ok,
            bounds_ok,
            key_live: self.key_is_live(key),
            me_bound: bound.is_some_and(|keys| keys.contains(&key)),
            bound_total: bound.map_or(0, Vec::len),
        };
        Self::decide_stop_original(&evidence).map_err(|()| RawQuantumRefusal::DispositionMismatch)
    }

    /// Drain every claim under `key` for one identity, returning the
    /// drained admissions in pop order. Exact heads assert singleton
    /// equality; ambiguous heads drain whatever remains.
    pub(super) fn drain_my_claims(
        &mut self,
        identity: &CallIdentity,
        key: JournalDomainKey,
    ) -> Vec<u64> {
        let mut drained = Vec::new();
        while let Some(claim) = self.consume_claim(identity, key) {
            drained.push(claim.admission);
        }
        drained
    }

    /// Read one selected physical original. Counts are useful only after
    /// every matching original has passed this exact key/START/END/H9 check.
    /// Non-stop takes only (B3): maps the stop split back onto the
    /// pre-r3 contract (verified or outside; everything else refuses),
    /// so running-path behavior is byte-identical.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn completed_fallback_original(
        &self,
        entry: &OpenEntry,
        audit: &JournalAuditReceipt,
        key: JournalDomainKey,
        frontier: ConsumptionOrdinal,
        staged_max: u64,
        target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        registry: &crate::discovery::caller_registry::CallerRegistry,
    ) -> Result<Option<u64>, joint_driver::RawQuantumRefusal> {
        use joint_driver::RawQuantumRefusal;
        match self.classify_stop_original(entry, audit, key, frontier, staged_max, target, registry)
        {
            Ok(StopOriginalOutcome::Complete(admission)) => Ok(Some(admission)),
            Ok(
                StopOriginalOutcome::Outside
                | StopOriginalOutcome::UnclaimedAttributed
                | StopOriginalOutcome::UnclaimedImage,
            ) => Ok(None),
            Ok(_) | Err(_) => Err(RawQuantumRefusal::DispositionMismatch),
        }
    }

    /// Validate the original suffix once, in bounded work, before any fallback
    /// effect or S1 replay. The same frame/cursor then commits only one exact
    /// completed H8 owner after each actual H9 disposition. No callback,
    /// exported disposal token, copied fact queue or whole-suffix retry scan.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn deliver_completed_fallback(
        &mut self,
        input: joint_audit::AuditedDomainInput<'_>,
        batch: &mut joint_audit::FailureBatchDelivery<'_>,
        target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        registry: &mut crate::discovery::caller_registry::CallerRegistry,
        model: &ObjectSemantics,
        remaining: &mut usize,
    ) -> Result<crate::semantics_key_use::FailureBatchProgress, joint_driver::RawQuantumRefusal>
    {
        use crate::semantics_key_use::{FailureBatchProgress, SealFailureDisposition};
        use joint_driver::RawQuantumRefusal;
        batch.audited().validate_input(self, &input)?;
        let (audit, bootstrap, frontier) = input.into_parts();
        let proof = bootstrap.proof();
        let key = proof.key;
        let H3DispositionEvidence::Clean {
            staged_max,
            pending_floor,
        } = &audit.h3
        else {
            return Err(RawQuantumRefusal::DispositionMismatch);
        };
        // The caller routes fenced voids here despite the floor
        // (admission failures are per process and the rows carry no
        // key identity, so above-floor staged calls may reduce
        // before the pending call; per-head H8 consumption keeps the
        // pending census exact); anything else still needs clean H3.
        // `staged_max` binds the preflight below.
        if pending_floor.is_some() && batch.audited().fence().is_none() {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        if !std::ptr::eq(bootstrap, target.bootstrap())
            || key.caller != target.caller().0
            || self
                .keys
                .get(&key)
                .is_none_or(|state| state.era != proof.era)
            || self
                .resource_producers
                .as_ref()
                .is_none_or(|own| own.native_domain().journal_tag() != key.domain_tag)
            || batch.audited().disposition() != SealFailureDisposition::Fallback
        {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        // D1/r4: only a Stopped take runs the stop-loss
        // disposal/release arms below (B3). AuthorityExhausted and
        // CoverageFailed latch mid-run, so they keep the pre-r3
        // completed-only verification: a non-stop refusal still
        // refuses, disposing nothing.
        let stop_loss = batch.audited().failure().take_failed
            == Some(crate::attach::BirthObservationRefusal::Stopped);
        if let Some(total) = batch.cursor.suffix {
            if registry.joint_staged_count(target) != total.checked_sub(batch.cursor.consumed) {
                return Err(RawQuantumRefusal::DispositionMismatch);
            }
        } else {
            loop {
                if *remaining == 0 {
                    return Ok(FailureBatchProgress::Yielded);
                }
                let next = match batch.cursor.after {
                    None => self.open.first_key_value(),
                    Some(native) => self
                        .open
                        .range((
                            std::ops::Bound::Excluded(native),
                            std::ops::Bound::Unbounded,
                        ))
                        .next(),
                };
                *remaining -= 1;
                let Some((native, entry)) = next else {
                    let expected = registry
                        .joint_staged_count(target)
                        .ok_or(RawQuantumRefusal::Admission)?;
                    if batch.cursor.verified > expected {
                        // Double-accounted a staged head: custody-grade
                        // invariant, still a refusal.
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    }
                    if !stop_loss && batch.cursor.verified != expected {
                        // Running path: every staged head verifies, or
                        // the delivery refuses as before.
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    }
                    // At stop the difference (native-less staged heads
                    // the walk never saw) disposes counted at head
                    // consumption below instead of refusing (S0b).
                    batch.cursor.suffix = Some(expected);
                    break;
                };
                // Owned copy: stop-loss disposal below mutates the
                // open table, which ends the shared iteration borrow.
                let native_key = *native;
                if !stop_loss {
                    if self
                        .completed_fallback_original(
                            entry,
                            audit,
                            key,
                            frontier,
                            *staged_max,
                            target,
                            registry,
                        )?
                        .is_some()
                    {
                        batch.cursor.verified = batch
                            .cursor
                            .verified
                            .checked_add(1)
                            .ok_or(RawQuantumRefusal::Capacity)?;
                    }
                } else {
                    // r4 stop split: classify only (B4). Recording into
                    // the cursor is delivery-local; every journal
                    // mutation waits for the apply phase after the
                    // suffix is set, so a later refusal changes nothing.
                    let identity = identity_of_begin(&entry.begin);
                    match self.classify_stop_original(
                        entry,
                        audit,
                        key,
                        frontier,
                        *staged_max,
                        target,
                        registry,
                    )? {
                        StopOriginalOutcome::Complete(_) => {
                            batch.cursor.verified = batch
                                .cursor
                                .verified
                                .checked_add(1)
                                .ok_or(RawQuantumRefusal::Capacity)?;
                        }
                        StopOriginalOutcome::Loss {
                            admissions,
                            ambiguous,
                        } => {
                            for admission in admissions {
                                // Staged heads carry no native without
                                // an END (and skipped-owner heads need
                                // their identity even if the entry
                                // vanishes), so head consumption reads
                                // them back from here.
                                let old = batch.cursor.stop_loss.insert(
                                    admission,
                                    StopLossHead {
                                        native: native_key,
                                        identity,
                                        ambiguous,
                                    },
                                );
                                debug_assert!(
                                    old.is_none(),
                                    "one recorded head per staged admission"
                                );
                                batch.cursor.verified = batch
                                    .cursor
                                    .verified
                                    .checked_add(1)
                                    .ok_or(RawQuantumRefusal::Capacity)?;
                            }
                        }
                        StopOriginalOutcome::Stale => {
                            batch.cursor.stop_loss_plan.push(PlannedStopRelease {
                                native: native_key,
                                identity,
                                kind: PlannedStopReleaseKind::Stale,
                            });
                        }
                        StopOriginalOutcome::UnclaimedAttributed => {
                            batch.cursor.stop_loss_plan.push(PlannedStopRelease {
                                native: native_key,
                                identity,
                                kind: PlannedStopReleaseKind::Attributed,
                            });
                        }
                        StopOriginalOutcome::UnclaimedImage => {
                            batch.cursor.stop_loss_plan.push(PlannedStopRelease {
                                native: native_key,
                                identity,
                                kind: PlannedStopReleaseKind::Unattributed,
                            });
                        }
                        StopOriginalOutcome::Outside | StopOriginalOutcome::Skip => {}
                    }
                }
                batch.cursor.after = Some(native_key);
            }
        }
        // B4 apply phase: validation passed (the suffix is set), so run
        // the planned releases. `mem::take` runs them once across
        // slices. Counting happens only when `take_open` succeeds, so a
        // sibling delivery that applied first keeps every count
        // exactly-once.
        if stop_loss {
            let plan = std::mem::take(&mut batch.cursor.stop_loss_plan);
            for release in plan {
                match release.kind {
                    PlannedStopReleaseKind::Stale => {
                        if let Some(entry) = self.take_open(release.native) {
                            let identity = identity_of_begin(&entry.begin);
                            self.retained_member_dec(
                                identity,
                                RetainedMember::Open(release.native),
                            );
                            self.ledger.release_h8open(entry.begin_ordinal);
                            self.drain_my_claims(&identity, key);
                        } else {
                            // An ambiguous sibling consumed the shared
                            // open first: my stale claim still releases.
                            self.drain_my_claims(&release.identity, key);
                        }
                    }
                    PlannedStopReleaseKind::Attributed => {
                        if let Some(entry) = self.take_open(release.native) {
                            self.retained_member_dec(
                                identity_of_begin(&entry.begin),
                                RetainedMember::Open(release.native),
                            );
                            self.ledger.release_h8open(entry.begin_ordinal);
                            batch.note_head_disposed();
                            registry.note_history_disposed(target);
                        }
                    }
                    PlannedStopReleaseKind::Unattributed => {
                        if let Some(entry) = self.take_open(release.native) {
                            self.retained_member_dec(
                                identity_of_begin(&entry.begin),
                                RetainedMember::Open(release.native),
                            );
                            self.ledger.release_h8open(entry.begin_ordinal);
                            batch.note_unattributed_stop_loss();
                        }
                    }
                }
            }
        }
        let before = registry
            .joint_staged_count(target)
            .ok_or(RawQuantumRefusal::Admission)?;
        let head = registry.joint_staged_head_original(target);
        // (native, admission, mode, identity): what the shared tail's
        // pop consumed. Exact heads assert their single claim's
        // admission; tolerant heads (ambiguous or native-less
        // difference) drain whatever remains.
        let original: Option<(
            Option<JournalNativeKey>,
            u64,
            HeadConsumeMode,
            Option<CallIdentity>,
        )> = match head {
            Some((admission, Some(native))) => {
                let recorded = if stop_loss {
                    batch.cursor.stop_loss_take(admission)
                } else {
                    None
                };
                if let Some(recorded) = recorded {
                    batch.cursor.stop_loss_dispose = true;
                    Some((
                        Some(recorded.native),
                        admission,
                        if recorded.ambiguous {
                            HeadConsumeMode::Tolerant
                        } else {
                            HeadConsumeMode::Exact
                        },
                        Some(recorded.identity),
                    ))
                } else if !stop_loss {
                    // Running path: the walk verified this head
                    // complete, so re-verify exactly or refuse.
                    let entry = self
                        .open
                        .get(&native)
                        .ok_or(RawQuantumRefusal::DispositionMismatch)?;
                    if self.completed_fallback_original(
                        entry,
                        audit,
                        key,
                        frontier,
                        *staged_max,
                        target,
                        registry,
                    )? != Some(admission)
                    {
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    }
                    batch.cursor.stop_loss_dispose = false;
                    Some((Some(native), admission, HeadConsumeMode::Exact, None))
                } else {
                    // Unmapped stop head: re-classify the current entry.
                    match self.open.get(&native) {
                        None => {
                            // Its open vanished before the walk (dropped
                            // pre-seal): dispose the counted difference.
                            batch.cursor.stop_loss_dispose = true;
                            Some((None, admission, HeadConsumeMode::Tolerant, None))
                        }
                        Some(entry) => {
                            let identity = identity_of_begin(&entry.begin);
                            match self.classify_stop_original(
                                entry,
                                audit,
                                key,
                                frontier,
                                *staged_max,
                                target,
                                registry,
                            )? {
                                StopOriginalOutcome::Complete(found) if found == admission => {
                                    batch.cursor.stop_loss_dispose = false;
                                    Some((
                                        Some(native),
                                        admission,
                                        HeadConsumeMode::Exact,
                                        Some(identity),
                                    ))
                                }
                                StopOriginalOutcome::Loss { .. } => {
                                    batch.cursor.stop_loss_dispose = true;
                                    Some((
                                        Some(native),
                                        admission,
                                        HeadConsumeMode::Tolerant,
                                        Some(identity),
                                    ))
                                }
                                _ => return Err(RawQuantumRefusal::DispositionMismatch),
                            }
                        }
                    }
                }
            }
            Some((admission, None)) => {
                if !stop_loss {
                    return Err(RawQuantumRefusal::DispositionMismatch);
                }
                if let Some(recorded) = batch.cursor.stop_loss_take(admission) {
                    batch.cursor.stop_loss_dispose = true;
                    Some((
                        Some(recorded.native),
                        admission,
                        if recorded.ambiguous {
                            HeadConsumeMode::Tolerant
                        } else {
                            HeadConsumeMode::Exact
                        },
                        Some(recorded.identity),
                    ))
                } else {
                    // Native-less difference head: dispose counted.
                    batch.cursor.stop_loss_dispose = true;
                    Some((None, admission, HeadConsumeMode::Tolerant, None))
                }
            }
            None if before == 0 => {
                batch.cursor.stop_loss_dispose = false;
                None
            }
            // Unreachable: before > 0 means the staged queue is
            // non-empty, so a head exists.
            None => return Err(RawQuantumRefusal::DispositionMismatch),
        };
        let outcome =
            registry.deliver_joint_failure(target.id(), batch, model, &mut self.ledger, remaining);
        let after = registry
            .joint_staged_count(target)
            .ok_or(RawQuantumRefusal::Admission)?;
        if after != before {
            assert_eq!(
                before.checked_sub(1),
                Some(after),
                "one bounded original disposition"
            );
            let (native, admission, mode, identity) =
                original.expect("preflight exact consumed head");
            match native {
                Some(native) => {
                    if let Some(entry) = self.take_open(native) {
                        let found = identity_of_begin(&entry.begin);
                        self.retained_member_dec(found, RetainedMember::Open(native));
                        self.ledger.release_h8open(entry.begin_ordinal);
                        let drained = self.drain_my_claims(&found, key);
                        if mode == HeadConsumeMode::Exact {
                            assert_eq!(drained, vec![admission], "exact original claim");
                        }
                    } else if mode == HeadConsumeMode::Exact {
                        // Exact entries are stable across slices (no
                        // other delivery can take their native), so a
                        // vanishing one is a custody-grade invariant.
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    } else {
                        self.drain_my_claims(
                            &identity.expect("tolerant heads store identity"),
                            key,
                        );
                    }
                }
                None => {
                    // Native-less difference head: nothing retained.
                }
            }
            batch.cursor.consumed += 1;
        }
        Ok(outcome)
    }

    /// Whether one staged open entry converts under a sealing key: its
    /// image's, unconverted, and attributed here.
    pub(super) fn converts_here(
        &self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        entry: &OpenEntry,
    ) -> bool {
        entry.image == (key.cookie, key.exec)
            && entry.converted_ticket.is_none()
            && self.attribute_call(key, &shape_of_entry(entry), live) == CallAttribution::Mine
    }

    /// Whether one staged refused begin converts under a sealing key.
    pub(super) fn refused_converts_here(
        &self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        refused: &RefusedBegin,
    ) -> bool {
        refused.image == (key.cookie, key.exec)
            && self.attribute_call(key, &refused.shape(), live) == CallAttribution::Mine
    }

    /// The single per-call disposal rule for one staged unbounded
    /// abandonment (seal partition, batch and sliced preservation, scoped
    /// wipe). The function must be effect-free
    /// ([`abandonment_disposes_per_call`]) AND no return evidence already
    /// observed for this exact invocation may carry negative authority:
    /// the corroborating ordinary CALL, the converted claim and every
    /// still-queued admitted claim for its identity must each leave no
    /// lifecycle effect ([`super::state::return_leaves_no_lifecycle_effect`]).
    /// A read that already reported an invalid session or handle, or
    /// `CKR_CRYPTOKI_NOT_INITIALIZED`, proved something its disposal would
    /// erase, so it keeps the whole-key doom (fail closed). A genuinely
    /// missing return disposes.
    pub(super) fn abandonment_disposes_here(&self, entry: &OpenEntry) -> bool {
        if !abandonment_disposes_per_call(entry.function) {
            return false;
        }
        !entry.negative_return
            && self.queued_returns_neutral(&identity_of_begin(&entry.begin), entry.function)
    }

    /// Whether a birth cut covers all retained staged history for one
    /// key: every convertible-or-converted begin and refused cut sits
    /// strictly above it. A sibling key's staging belongs to its own
    /// birth, and other images are irrelevant to this one.
    #[cfg(test)] // Synchronous oracle for the paid seal scan's differential tests.
    pub(super) fn birth_covers_staged(
        &self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        image: (u64, u64),
        birth_cut: u64,
    ) -> bool {
        // Production-dead (tests only): insurance bumps if a
        // caller ever arrives.
        #[cfg(test)]
        self.note_births_visits(self.open.len());
        #[cfg(test)]
        self.note_births_visits(self.refused.len());
        self.open.values().all(|entry| {
            entry.image != image
                || entry.begin_ordinal > birth_cut
                || !(self.converts_here(key, live, entry) || entry.converted_for == Some(key))
        }) && self.refused.iter().all(|refused| {
            refused.image != image
                || refused.cut > birth_cut
                || !self.refused_converts_here(key, live, refused)
        })
    }

    /// Drop all staged wire truth and void every bootstrap after a fault,
    /// malformed record or H3 loss: proof ends, history is retained in the
    /// model, and only a fresh attestation resumes seals. Sightings
    /// survive: consumed history is fact even when its staged
    /// interpretation is void. The void fence (recorded by
    /// [`Self::fence_void`] before this runs) makes the voided interval
    /// explicitly lost, so later proof resumes at or above the fence
    /// instead of silently skipping it.
    pub(super) fn void_staged(&mut self) {
        self.void_staged_start();
        while !self.void_staged_poll(64).0 {}
    }

    /// Start the staged void: the memory-only map clears run at once
    /// (plain drops, one step under the owner amendment) and the H8
    /// reservation sweep starts resumably. The caller drives
    /// `void_staged_poll` until it completes before collecting.
    pub(super) fn void_staged_start(&mut self) {
        // Record every invocation this void is about to wipe, before the
        // table clears. The set is replaced, not accumulated: it stays
        // bounded by the open-table limit, and an admission older than
        // the latest void is classified cause-neutrally.
        self.void_wiped.edit().clear();
        self.void_wiped.edit().extend(
            self.open
                .iter()
                .map(|(native, entry)| (*native, entry.begin_ordinal)),
        );
        debug_assert!(self.void_wiped.len() <= self.limits.open_calls);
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
            .open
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
        self.clear_open();
        self.ledger.start_h8_void();
        self.refused.edit().clear();
        self.retained_counts.clear();
        self.retained_census_drift = false;
        self.claims.edit().clear();
        self.claims_by_key.clear();
        self.claim_counts = 0;
        for state in self.keys.edit().values_mut() {
            state.bootstraps.clear();
        }
    }

    /// Drive the staged void's reservation sweep for at most `units`
    /// leaf units. Returns whether the sweep completed and the units
    /// spent.
    pub(super) fn void_staged_poll(&mut self, units: usize) -> (bool, usize) {
        self.ledger.poll_h8_void(units)
    }

    /// Start one scoped recovery from a taken break: clear the
    /// wiped-invocation record (rebuilt incrementally by the wipe
    /// slices) and open classification at the first entry.
    pub(super) fn begin_scoped_recovery(
        &mut self,
        scope: ScopedWatchdogBreak,
        upper: u64,
        bytes: usize,
        lease: crate::semantics_edge::resources::ResourceLease,
    ) -> ScopedRecovery {
        self.void_wiped.edit().clear();
        ScopedRecovery {
            scope,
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

    /// Start one stream recovery from a fresh stream break: the same
    /// sliced phases as a scoped recovery, but classification wipes
    /// every entry, the fence covers every key, and completion
    /// invalidates the stream with the global cut. The break flag
    /// stays set until the re-sync clears it; resumption keys off
    /// the standing recovery.
    pub(super) fn begin_stream_recovery(
        &mut self,
        upper: u64,
        bytes: usize,
        lease: crate::semantics_edge::resources::ResourceLease,
    ) -> ScopedRecovery {
        self.void_wiped.edit().clear();
        ScopedRecovery {
            scope: ScopedWatchdogBreak::default(),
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

    /// Queue one deferred rejection decided by a seal, audit or raw
    /// disposal (its O(1) refusals already published) and return its
    /// ticket. The work runs through [`Self::drive_rejections`].
    pub(super) fn issue_rejection(
        &mut self,
        mode: RecoveryMode,
        scope: bool,
        retire: Option<super::state::DomainRetirement>,
    ) -> u64 {
        self.rejection_seq += 1;
        let ticket = self.rejection_seq;
        self.rejection_queue.push_back(RejectionPlan {
            ticket,
            mode,
            upper: self.consumed_through,
            scope,
            retire,
            doom: None,
        });
        ticket
    }

    /// Queue one seal-time doom: the key's refusal already published; its
    /// image's staged rows that attribute to it (against the live set
    /// frozen at the decision) drop, then its model domain retires.
    pub(super) fn issue_doom_rejection(
        &mut self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        retire: super::state::DomainRetirement,
    ) -> u64 {
        let ticket = self.issue_rejection(RecoveryMode::Doom, false, Some(retire));
        // Frozen as a set: the cursor's per-claimant liveness test is an
        // indexed lookup, so the image's key-list width never prices an
        // attribution out of reach.
        #[cfg(test)]
        self.note_seal_apply_visits(live.len());
        let live: BTreeSet<JournalDomainKey> = live.iter().copied().collect();
        self.rejection_queue
            .back_mut()
            .expect("issued rejection")
            .doom = Some((key, live));
        ticket
    }

    /// The rejection ticket counter, to tell whether a call issued one.
    pub(in crate::semantics_objects) fn rejection_mark(&self) -> u64 {
        self.rejection_seq
    }

    /// The ticket a call issued after `mark`, if any (each deciding
    /// call issues at most one).
    pub(in crate::semantics_objects) fn rejection_issued_since(&self, mark: u64) -> Option<u64> {
        (self.rejection_seq > mark)
            .then_some(self.rejection_seq)
            .filter(|ticket| self.rejection_outstanding(*ticket))
    }

    /// Run one credit ([`SCOPED_RECOVERY_SLICE`] leaf units) of the
    /// deferred rejections inline in the deciding call, and fill `ticket`
    /// into its failure when that finishes it: a small rejection settles
    /// where it was decided, a large one leaves its remainder to the
    /// holder's budget. The deciding call never does more than this one
    /// credit of per-row work.
    pub(super) fn settle_inline(
        &mut self,
        model: &mut ObjectSemantics,
        ticket: u64,
        failure: &mut SealFailure,
    ) -> bool {
        let mut credit = self.inline_credit.min(SCOPED_RECOVERY_SLICE);
        let allowance = credit;
        self.drive_rejections(model, &mut credit);
        self.inline_spent = self.inline_spent.saturating_add(allowance - credit);
        match self
            .rejection_done
            .iter()
            .position(|done| done.ticket == ticket)
        {
            Some(at) => {
                failure.fill_rejection(self.rejection_done.swap_remove(at));
                true
            }
            None => false,
        }
    }

    /// Bound the inline rejection work of the next deciding call by a
    /// budgeted caller's remaining service credit, and clear the spent
    /// count it will charge afterwards.
    pub(in crate::semantics_objects) fn bound_inline_credit(&mut self, remaining: usize) {
        self.inline_credit = remaining.min(SCOPED_RECOVERY_SLICE);
        self.inline_spent = 0;
    }

    /// Tests-only: bound the next deciding call's inline settlement, so
    /// a small negative defers to its frame as a large one does.
    #[cfg(test)]
    pub(crate) fn bound_inline_credit_for_test(&mut self, remaining: usize) {
        self.bound_inline_credit(remaining);
    }

    /// Restore the default inline allowance and return what the bounded
    /// call spent inline.
    pub(in crate::semantics_objects) fn take_inline_spent(&mut self) -> usize {
        self.inline_credit = SCOPED_RECOVERY_SLICE;
        std::mem::take(&mut self.inline_spent)
    }

    /// Whether a ticket still has work or an unclaimed result.
    pub(in crate::semantics_objects) fn rejection_outstanding(&self, ticket: u64) -> bool {
        self.rejection_done.iter().any(|done| done.ticket == ticket)
            || self
                .rejection_active
                .as_ref()
                .is_some_and(|(active, _, _)| *active == ticket)
            || self
                .rejection_queue
                .iter()
                .any(|plan| plan.ticket == ticket)
    }

    /// Whether any deferred rejection still has work.
    pub(in crate::semantics_objects) fn rejection_pending(&self) -> bool {
        self.rejection_active.is_some() || !self.rejection_queue.is_empty()
    }

    /// Take the latest unlocalized raw disposal's ticket.
    pub(in crate::semantics_objects) fn take_raw_rejection(&mut self) -> Option<u64> {
        self.raw_rejection.take()
    }

    /// Drop finished results nobody holds a ticket for any more (their
    /// frame finished or was abandoned), keeping `keep`.
    pub(in crate::semantics_objects) fn drop_unclaimed_rejections(&mut self, keep: Option<u64>) {
        self.rejection_done.retain(|done| Some(done.ticket) == keep);
    }

    /// Take one finished rejection. A ticket that is neither queued,
    /// active nor finished (its result was dropped) yields an empty
    /// result, so a holder never waits on it forever.
    pub(in crate::semantics_objects) fn take_rejection(
        &mut self,
        ticket: u64,
    ) -> Option<CompletedRejection> {
        if let Some(at) = self
            .rejection_done
            .iter()
            .position(|done| done.ticket == ticket)
        {
            return Some(self.rejection_done.swap_remove(at));
        }
        let queued = self
            .rejection_active
            .as_ref()
            .is_some_and(|(active, _, _)| *active == ticket)
            || self
                .rejection_queue
                .iter()
                .any(|plan| plan.ticket == ticket);
        (!queued).then(|| CompletedRejection {
            ticket,
            effects: ObjectEffects::default(),
            scope: None,
            gap: None,
        })
    }

    pub(super) fn activate_rejection(
        &mut self,
        plan: RejectionPlan,
    ) -> (u64, bool, ScopedRecovery) {
        let stream = matches!(
            plan.mode,
            RecoveryMode::AuditVoid { .. } | RecoveryMode::RefuseAll
        );
        if stream {
            // The synchronous void rebuilt the wipe record at the void.
            self.void_wiped.edit().clear();
        }
        let phase = match plan.mode {
            RecoveryMode::AuditVoid { .. } | RecoveryMode::RefuseAll | RecoveryMode::Break => {
                ScopedRecoveryPhase::ClassifyOpen { after: None }
            }
            RecoveryMode::Stop => ScopedRecoveryPhase::StopOpen { after: None },
            RecoveryMode::ScopeOnly => ScopedRecoveryPhase::ScopeAll { after: None },
            RecoveryMode::Doom => ScopedRecoveryPhase::DoomOpen { after: None },
            RecoveryMode::LocalRaw => ScopedRecoveryPhase::RawKeys { after: None },
            RecoveryMode::S1Only => ScopedRecoveryPhase::S1Subjects { after: None },
        };
        let (doom_key, doom_live) = match plan.doom {
            Some((key, live)) => (Some(key), live),
            None => (None, BTreeSet::new()),
        };
        // The scope is prepaid at exactly one domain per key, like the
        // synchronous snapshot: reserve it exactly at activation.
        let stream_scope = if plan.scope {
            Vec::with_capacity(self.keys.len())
        } else {
            Vec::new()
        };
        let recovery = ScopedRecovery {
            scope: ScopedWatchdogBreak::default(),
            stream,
            mode: plan.mode,
            upper: plan.upper,
            bytes: 0,
            lease: None,
            effects: ObjectEffects::default(),
            stream_scope,
            wiped_open: BTreeSet::new(),
            wiped_refused: BTreeSet::new(),
            preserve_doomed: BTreeSet::new(),
            preserve_doomed_capable: BTreeSet::new(),
            preserve_taint: BTreeSet::new(),
            preserve_basis: BTreeMap::new(),
            doomed_done: BTreeSet::new(),
            model_retire: plan.retire,
            stop_tracked: BTreeSet::new(),
            stop_refused: BTreeMap::new(),
            collect_scope: plan.scope,
            check: None,
            decided: None,
            verdict: None,
            verdict_at: None,
            doom_key,
            doom_live,
            image_fallback: false,
            deposit: ProbeDeposit::default(),
            phase,
        };
        (plan.ticket, plan.scope, recovery)
    }

    /// Drive deferred rejections in decision order through the budget
    /// (at most [`SCOPED_RECOVERY_SLICE`] leaf units per slice, each
    /// debited before its read): returns true once none has work left.
    /// Finished results wait for their ticket holder.
    pub(in crate::semantics_objects) fn drive_rejections(
        &mut self,
        model: &mut ObjectSemantics,
        budget: &mut usize,
    ) -> bool {
        loop {
            if self.rejection_active.is_none() {
                let Some(plan) = self.rejection_queue.pop_front() else {
                    return true;
                };
                let active = self.activate_rejection(plan);
                self.rejection_active = Some(active);
            }
            if *budget == 0 {
                return false;
            }
            let (ticket, scoped, mut recovery) =
                self.rejection_active.take().expect("active rejection");
            if self.recover_scoped_slice(model, &mut recovery, budget) {
                let gap =
                    (recovery.mode == RecoveryMode::S1Only).then_some(if recovery.image_fallback {
                        JournalGap::ImageTainted
                    } else {
                        JournalGap::DomainTainted
                    });
                self.rejection_done.push(CompletedRejection {
                    ticket,
                    effects: recovery.effects,
                    scope: scoped.then_some(recovery.stream_scope),
                    gap,
                });
            } else {
                self.rejection_active = Some((ticket, scoped, recovery));
            }
        }
    }

    /// Test-only synchronous completion for the legacy single-domain
    /// drivers: run every deferred rejection and fill the one this
    /// call issued into its failure. Production frames drive the same
    /// cursor through their service budget.
    #[cfg(test)]
    pub(super) fn complete_rejection_now(
        &mut self,
        model: &mut ObjectSemantics,
        mark: u64,
        mut failure: SealFailure,
    ) -> SealFailure {
        if let Some(ticket) = self.rejection_issued_since(mark) {
            let mut unlimited = usize::MAX;
            assert!(self.drive_rejections(model, &mut unlimited));
            let done = self.take_rejection(ticket).expect("finished rejection");
            failure.fill_rejection(done);
        }
        failure
    }

    /// Drive one recovery slice (at most [`SCOPED_RECOVERY_SLICE`]
    /// units and never past the budget), advancing through phases as
    /// each exhausts: returns true when the recovery completes.
    /// Charges one unit per examined entry/key against the budget.
    /// Custody releases exactly once (entries leave the open map as
    /// they release, fences take maxima, taints stick, each doomed
    /// key refuses once), so yielding and resuming never
    /// double-applies.
    pub(super) fn recover_scoped_slice(
        &mut self,
        model: &mut ObjectSemantics,
        recovery: &mut ScopedRecovery,
        budget: &mut usize,
    ) -> bool {
        let mut credit = Credit::slice(SCOPED_RECOVERY_SLICE, budget);
        let mut journal = leaves::JournalLeaves::new(&mut *self);
        let mut model_leaves = model.state.leaves();
        let done = super::recovery_cursor::run_slice(
            &mut journal,
            &mut model_leaves,
            recovery,
            &mut credit,
        );
        #[cfg(test)]
        self.harvest_recovery_units(&credit);
        done
    }

    /// The one preservation decision for an unbounded abandonment
    /// against its image's completed basis (batch and sliced paths): a
    /// sole live key is doomed, a keyless image is tainted, and a shared
    /// image dooms its live claimants (or taints when no claimant names
    /// the shape). Membership is an indexed lookup per claimant.
    pub(super) fn preserve_decision(
        &self,
        basis: &PreservedBasis,
        shape: &StagedShape,
    ) -> (Vec<JournalDomainKey>, bool) {
        match basis.live.len() {
            1 => (basis.live.iter().copied().collect(), false),
            0 => (Vec::new(), !basis.keyed),
            _ => {
                let claimants: Vec<JournalDomainKey> = self
                    .claimants_naming(shape)
                    .map(|m| {
                        m.iter()
                            .filter(|(key, ordinals)| {
                                !ordinals.is_empty() && basis.live.contains(key)
                            })
                            .map(|(key, _)| *key)
                            .collect()
                    })
                    .unwrap_or_default();
                let tainted = claimants.is_empty();
                (claimants, tainted)
            }
        }
    }

    /// Advance one image's preservation basis by up to `*left` keys:
    /// first touch freezes key-table membership and the scan
    /// extent, then each examined key appends when live. Charges
    /// one unit per examined key. Returns true when the basis
    /// completes. Shared by the sliced scoped pass (which yields
    /// across credits) and atomic callers (which loop to
    /// completion).
    pub(super) fn preserve_basis_step(
        &self,
        bases: &mut BTreeMap<(u64, u64), PreservedBasis>,
        image: (u64, u64),
        left: &mut usize,
        budget: &mut usize,
    ) -> bool {
        let build = bases.entry(image).or_insert_with(|| {
            let listed = self.image_keys.get(&image);
            PreservedBasis {
                live: BTreeSet::new(),
                keyed: listed.is_some(),
                next: 0,
                frozen_len: listed.map_or(0, Vec::len),
                done: false,
            }
        });
        if build.done {
            return true;
        }
        let extent = build.frozen_len;
        while build.next < extent && *left > 0 {
            let key = self
                .image_keys
                .get(&image)
                .and_then(|listed| listed.get(build.next))
                .copied();
            build.next += 1;
            *left -= 1;
            *budget = budget.saturating_sub(1);
            if let Some(key) = key
                && self.key_is_live(key)
            {
                build.live.insert(key);
            }
        }
        if build.next >= extent {
            build.done = true;
        }
        build.done
    }

    pub(super) fn retained_failure_domain(
        &self,
        bootstrap: &BootstrapReceipt,
    ) -> Option<ObjectDomain> {
        let proof = bootstrap.proof();
        self.keys
            .get(&proof.key)
            .filter(|state| state.era == proof.era)
            .map(|state| {
                JournalDomainProof {
                    key: proof.key,
                    era: state.era,
                }
                .domain()
            })
    }

    pub(super) fn affected_failure_scope(&self) -> SealFailureScope {
        // Count bounded by the existing domain-key policy (4096). The
        // requested allocation is capacity * size_of::<ObjectDomain>();
        // the failure releases it on drop. H9's byte envelope remains a
        // separate enforcement carry; a None byte limit is not enforcement.
        let mut domains = Vec::with_capacity(self.keys.len());
        domains.extend(self.keys.iter().map(|(key, state)| {
            JournalDomainProof {
                key: *key,
                era: state.era,
            }
            .domain()
        }));
        SealFailureScope::AffectedDomains(domains)
    }

    pub(super) fn global_failure(&self, gap: JournalGap) -> SealFailure {
        SealFailure {
            scope: self.affected_failure_scope(),
            ..self.failure(gap)
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_failure(
        &self,
        gap: JournalGap,
        bootstrap: &BootstrapReceipt,
        effects: ObjectEffects,
    ) -> SealFailure {
        SealFailure {
            scope: self
                .retained_failure_domain(bootstrap)
                .map_or(SealFailureScope::Unqualified, SealFailureScope::Domain),
            effects,
            ..self.failure(gap)
        }
    }

    /// A seal wait, recording its cause for this attempt.
    pub(super) fn wait(&self, why: SealWait) -> SealFailure {
        self.seal_wait.set(why);
        self.failure(JournalGap::BoundNotReady)
    }

    /// The last seal attempt's wait cause (`None` when it did not wait).
    pub(crate) fn last_seal_wait(&self) -> SealWait {
        self.seal_wait.get()
    }

    /// Whether the last decided seal wait could only be grounded by a
    /// future terminal, decided on the same paid scan as the wait.
    pub(crate) fn last_seal_awaits_terminal(&self) -> bool {
        self.seal_awaits_terminal.get()
    }

    /// Whether the last decided `UnboundStaging` wait may advance the
    /// frame at `frontier` as future input, recording the grace when it
    /// does. Only a barrier made entirely of unbound BEGINs still in
    /// flight at the cut qualifies: their returns, and the S1 calls
    /// that dispose or refuse their images, arrive in a later quantum,
    /// so retrying this immutable frame can only end in the
    /// no-progress void. The grace is per frontier, not per row: a
    /// barrier whose oldest in-flight row is newer than the last granted
    /// frontier gets one grace frame; a barrier still holding a row at
    /// or below it (even beside newer rows) retries toward the void shed
    /// as before. Re-asking for the granted frontier is idempotent (a
    /// settle that yields for budget asks again).
    pub(crate) fn take_unbound_in_flight_grace(&self, frontier: u64) -> bool {
        let granted = self.unbound_grace_through.get();
        let grants =
            unbound_in_flight_grace_applies(self.seal_unbound_in_flight.get(), granted, frontier);
        if grants {
            self.unbound_grace_through.set(frontier);
        }
        grants
    }

    pub(super) fn failure(&self, gap: JournalGap) -> SealFailure {
        SealFailure {
            take_failed: None,
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            scope: SealFailureScope::Unqualified,
        }
    }

    /// Refuse one key permanently for its non-effect-free
    /// unbounded abandonment: invalidate its proof (reported), mark
    /// it, dispose its staged entries, and refuse the seal with the
    /// tainted-domain gap. Both seal-time doom paths (a staged
    /// non-effect-free abandonment, a model disagreement on
    /// per-call disposal) share this exact refusal. `capable` tells
    /// whether any grounding abandonment leaves a capable frame (no
    /// fresh incarnation ever mints past those).
    pub(super) fn doom_key_for_abandonment(
        &mut self,
        model: &mut ObjectSemantics,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        live: &[JournalDomainKey],
        capable: bool,
    ) -> SealFailure {
        let domain = ObjectDomain::sealed(&bootstrap.proof());
        // The key refusal publishes here; its image's staged rows and the
        // model domain's rows (views, sessions, bindings, call tickets)
        // drop and retire through one deferred rejection the frame drives
        // under its budget before it delivers this failure.
        let ticket =
            self.issue_doom_rejection(key, live, super::state::DomainRetirement::abandon(domain));
        let lived = self.key_is_live(key);
        self.keys.edit().get_mut(&key).expect("sealed key").refused = true;
        self.note_refused_mark(key, capable);
        self.claims_prune_dirty |= lived;
        let mut failure = SealFailure {
            take_failed: None,
            gap: JournalGap::DomainTainted,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            scope: SealFailureScope::Unqualified,
        };
        self.settle_inline(model, ticket, &mut failure);
        failure
    }

    /// Conversion and settlement after every structural rule passed. The
    /// only remaining failures are model surprises, which fail closed.
    #[allow(clippy::too_many_arguments)] // One validated domain keeps its original audit and prepaid replay storage.
    pub(super) fn seal_validated(
        &mut self,
        model: &mut ObjectSemantics,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        model_fence: Option<u64>,
        replay: Option<ReplayPreparation>,
        disposable: &BTreeSet<JournalNativeKey>,
    ) -> Result<SealSuccess, SealFailure> {
        // Every structural rule (doom, return readiness, invocation
        // claims) was decided on the seal's paid scan; effect-free
        // abandonments it classified as disposable dispose inside
        // conversion, where the replay builder gives their effects and
        // their exact call an original terminal step.
        let outcome = self.convert_and_settle(
            model,
            key,
            bootstrap,
            frontier,
            model_fence,
            replay,
            disposable,
        );
        if let Err(failure) = &outcome {
            match failure.gap {
                JournalGap::ModelRefused => {
                    self.note_seal_stage(SealStageGate::ModelRefused);
                }
                JournalGap::ResourceUnavailable => {
                    self.note_seal_stage(SealStageGate::ResourceUnavailable);
                }
                JournalGap::DomainEnded => {
                    self.note_seal_stage(SealStageGate::DomainEnded);
                }
                _ => {}
            }
        }
        outcome
    }

    /// Taint one key for a model surprise at the current consumption
    /// point, recording the death ordinal for incarnation fencing.
    pub(super) fn surprise_taint_key(&mut self, key: JournalDomainKey) {
        let lived = self.key_is_live(key);
        self.keys.edit().get_mut(&key).expect("sealed key").tainted = true;
        self.note_tainted_mark(key);
        self.claims_prune_dirty |= lived;
    }

    /// Record one key's refusal grounding (capable frame or dead
    /// frame) for incarnation fencing.
    pub(super) fn note_refused_mark(&mut self, key: JournalDomainKey, capable: bool) {
        let marks = self.death_marks.entry(key).or_default();
        marks.refused_capable = Some(marks.refused_capable.map_or(capable, |was| was || capable));
    }

    /// Record one key's taint for incarnation fencing.
    pub(super) fn note_tainted_mark(&mut self, key: JournalDomainKey) {
        self.death_marks.entry(key).or_default().tainted = true;
    }

    /// Record one key's clean close for incarnation fencing.
    pub(super) fn note_ended_mark(&mut self, key: JournalDomainKey) {
        self.death_marks.entry(key).or_default().ended = true;
    }

    /// Register, convert (refused, begins, terminals, abandonments),
    /// settle, prune. Infallible by construction; a model surprise taints
    /// the key and fails the seal closed.
    #[allow(clippy::too_many_arguments)] // The validated domain carries its prepaid replay storage and its classified disposals.
    pub(super) fn convert_and_settle(
        &mut self,
        model: &mut ObjectSemantics,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        model_fence: Option<u64>,
        mut replay: Option<ReplayPreparation>,
        disposable: &BTreeSet<JournalNativeKey>,
    ) -> Result<SealSuccess, SealFailure> {
        let image = (key.cookie, key.exec);
        let live = self.live_keys_for_image(image);
        let domain = ObjectDomain::sealed(&bootstrap.proof());
        let mut effects = ObjectEffects::default();
        if model.register_domain(domain).is_err() {
            self.surprise_taint_key(key);
            return Err(SealFailure {
                take_failed: None,
                gap: JournalGap::ModelRefused,
                effects,
                h3_voided: None,
                fence: None,
                scope: SealFailureScope::Unqualified,
            });
        }
        self.keys
            .edit()
            .get_mut(&key)
            .expect("sealed key")
            .model_registered = true;
        // This key's refused begins first: the model records each cut
        // exactly like its own capacity refusal, then a single
        // lost-outcome bound clears them once every refused begin is
        // corroborated. Conversion consumes one claim count per
        // refused begin; a sibling's refusals stay staged.
        #[cfg(test)]
        self.note_seal_apply_visits(self.refused.len());
        let mut refused_cuts: Vec<u64> = self
            .refused
            .iter()
            .filter(|refused| {
                refused.cut <= frontier && self.refused_converts_here(key, &live, refused)
            })
            .map(|refused| refused.cut)
            .collect();
        refused_cuts.sort_unstable();
        #[cfg(test)]
        self.note_seal_apply_visits(refused_cuts.len());
        for cut in &refused_cuts {
            let start = effects.effects.len();
            let refused_effects = model.note_refused_begin(
                domain,
                RefCut::sealed(ConsumptionOrdinal(*cut)),
                &mut self.ledger,
            );
            effects.effects.extend(refused_effects.effects);
            if let Some(replay) = &mut replay {
                replay.conversion(*cut, start..effects.effects.len());
            }
        }
        if !refused_cuts.is_empty() {
            #[cfg(test)]
            self.note_seal_apply_visits(self.refused.len().saturating_mul(2));
            let upper = self
                .refused
                .iter()
                .filter(|refused| {
                    refused.cut <= frontier && self.refused_converts_here(key, &live, refused)
                })
                .filter_map(|refused| refused.corroborated_return)
                .max();
            match upper {
                Some(upper) => {
                    let start = effects.effects.len();
                    let lost = model.outcome_lost(
                        super::LostOutcome::Refused(
                            domain,
                            RefCut::sealed(ConsumptionOrdinal(upper)),
                        ),
                        &mut self.ledger,
                    );
                    effects.effects.extend(lost.effects);
                    if let Some(replay) = &mut replay {
                        replay.conversion(upper, start..effects.effects.len());
                    }
                    // The model fences this upper too; the adapter keeps
                    // the running maximum so the bootstrap rule stays
                    // sufficient on its own evidence.
                    let retained = self.keys.edit().get_mut(&key).expect("sealed key");
                    retained.bounded_upper =
                        Some(retained.bounded_upper.map_or(upper, |kept| kept.max(upper)));
                }
                None => {
                    self.surprise_taint_key(key);
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                }
            }
            let mut consumed = Vec::new();
            let mut kept = Vec::with_capacity(self.refused.len());
            for refused in self.refused.iter() {
                if refused.cut <= frontier && self.refused_converts_here(key, &live, refused) {
                    consumed.push(*refused);
                } else {
                    kept.push(*refused);
                }
            }
            *self.refused.edit() = kept;
            #[cfg(test)]
            self.note_seal_apply_visits(consumed.len());
            for refused in &consumed {
                self.retained_refused_dec(refused);
                self.consume_claim(&refused.identity(), key);
            }
        }
        // This key's begins in cut order, then their terminals. A
        // sibling's begins stay staged for their own seal.
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        let mut begins: Vec<(JournalNativeKey, u64)> = self
            .open
            .iter()
            .filter(|(_, entry)| {
                entry.begin_ordinal <= frontier && self.converts_here(key, &live, entry)
            })
            .map(|(key, entry)| (*key, entry.begin_ordinal))
            .collect();
        begins.sort_by_key(|(_, ordinal)| *ordinal);
        let mut settled = replay
            .as_mut()
            .map_or_else(Vec::new, ReplayPreparation::take_calls);
        #[cfg(test)]
        self.note_seal_apply_visits(begins.len());
        for (native, _) in begins {
            let entry = *self.open.get(&native).expect("staged begin");
            // The exact physical invocation has one qualified H0
            // claim. Whole-quantum validation preceded any refusal
            // burn/model mutation; no FIFO/rank inference assigns it.
            // A missing claim is an invariant refusal, never a ticket
            // minted from another invocation.
            let identity = identity_of_begin(&entry.begin);
            let Some(claim) = self.peek_claim(&identity, key) else {
                self.surprise_taint_key(key);
                return Err(SealFailure {
                    take_failed: None,
                    gap: JournalGap::ModelRefused,
                    effects,
                    h3_voided: None,
                    fence: None,
                    scope: SealFailureScope::Unqualified,
                });
            };
            let ticket = JournalTicket(claim.admission);
            let origin = origin_of(domain, entry.begin_ordinal, ticket, &entry.begin);
            let function = entry.function;
            let call_key = CallKey::sealed(ticket);
            // C2 already established attribution above. The pending model
            // copy adds its own physical charge to this exact retained H8
            // operation. Keep the OpenEntry's charge until actual removal.
            let Some(resource) = self.ledger.h8_reservation(entry.begin_ordinal) else {
                return Err(SealFailure {
                    take_failed: None,
                    gap: JournalGap::ResourceUnavailable,
                    effects,
                    h3_voided: None,
                    fence: None,
                    scope: SealFailureScope::Unqualified,
                });
            };
            let start = effects.effects.len();
            let (admitted, begin_effects) =
                model.begin_with_resource(origin, &mut self.ledger, &resource);
            effects.effects.extend(begin_effects.effects);
            if let Some(replay) = &mut replay {
                replay.conversion(entry.begin_ordinal, start..effects.effects.len());
            }
            match admitted {
                Ok(token) => {
                    let popped = self.consume_claim(&identity, key);
                    debug_assert_eq!(popped, Some(claim));
                    let (session, mechanism) = sealed_fingerprint(&entry.begin);
                    self.retained_member_dec(identity, RetainedMember::Open(native));
                    let mut entry = self.open.get_mut(&native).expect("staged begin");
                    // The claim leaves the store here: a negative return
                    // it carried stays with the original as disposal
                    // evidence (the flag only ever sets).
                    entry.negative_return |=
                        !super::state::return_leaves_no_lifecycle_effect(function, claim.rv);
                    entry.converted_ticket = Some(token);
                    entry.converted_for = Some(key);
                    entry.call_key = Some(call_key);
                    // A per-call disposal settles nothing in the legacy
                    // delta; the frozen replay table still carries it
                    // (retained originals below) for its terminal step.
                    if disposable.contains(&native) {
                        continue;
                    }
                    settled.push(SealedCall {
                        ticket: token,
                        key: call_key,
                        function,
                        begin_cut: entry.begin_ordinal,
                        end_cut: None,
                        abandoned: false,
                        session,
                        mechanism,
                        // Begin-only entry: no terminal yet, so no
                        // trailer (terminal deltas attach below).
                        length: None,
                    });
                }
                Err(_) => {
                    self.surprise_taint_key(key);
                    // The unconverted OpenEntry still owns its original
                    // role/charge; refusal never erased or recreated it.
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                }
            }
        }
        // Populate the same current delta before terminal actions, while
        // every converted original still exists. Newly converted BEGINs are
        // already begin-ordered; search only that unchanged prefix, then append
        // older fresh terminals once. This avoids a scan per terminal.
        let converted_begins = settled.len();
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        for (native, entry) in self
            .open
            .iter()
            .filter(|(_, entry)| entry.converted_for == Some(key))
        {
            let end = entry
                .end
                .filter(|staged| staged.ordinal <= frontier && !entry.end_converted);
            // A per-call disposal settles nothing in the legacy delta;
            // the frozen replay table below still carries its original.
            if disposable.contains(native) {
                continue;
            }
            let abandoned = entry.abandon.is_some_and(|staged| {
                staged.ordinal <= frontier
                    && staged.abandon.reason() == JOURNAL_REASON_SYNC_RETURN_RESULT_LOST
            });
            if end.is_none() && !abandoned {
                continue;
            }
            if let Ok(index) = settled[..converted_begins]
                .binary_search_by_key(&entry.begin_ordinal, |summary| summary.begin_cut)
            {
                settled[index].end_cut = end.map(|staged| staged.ordinal);
                settled[index].abandoned = abandoned;
                settled[index].length = sealed_length(end);
            } else {
                let (session, mechanism) = sealed_fingerprint(&entry.begin);
                settled.push(SealedCall {
                    ticket: entry.converted_ticket.expect("converted original"),
                    key: entry.call_key.expect("converted original key"),
                    function: entry.function,
                    begin_cut: entry.begin_ordinal,
                    end_cut: end.map(|staged| staged.ordinal),
                    abandoned,
                    session,
                    mechanism,
                    length: sealed_length(end),
                });
            }
        }
        // Terminal deltas append after this seal's conversions; restore
        // the begin-cut order the prefix promises H9.
        settled.sort_unstable_by_key(|summary| summary.begin_cut);
        let settled_len = settled.len();
        if let Some(replay) = &mut replay {
            #[cfg(test)]
            self.note_seal_apply_visits(self.open.len());
            let retained = self
                .open
                .values()
                .filter(|entry| entry.converted_for == Some(key))
                .map(|entry| {
                    let (session, mechanism) = sealed_fingerprint(&entry.begin);
                    SealedCall {
                        ticket: entry.converted_ticket.expect("converted original"),
                        key: entry.call_key.expect("converted original key"),
                        function: entry.function,
                        begin_cut: entry.begin_ordinal,
                        end_cut: entry
                            .end
                            .filter(|staged| staged.ordinal <= frontier)
                            .map(|staged| staged.ordinal),
                        abandoned: entry
                            .abandon
                            .is_some_and(|staged| staged.ordinal <= frontier),
                        session,
                        mechanism,
                        length: sealed_length(
                            entry.end.filter(|staged| staged.ordinal <= frontier),
                        ),
                    }
                });
            if !replay.freeze_calls(&mut settled, retained) {
                return Err(SealFailure {
                    effects,
                    ..self.failure(JournalGap::ModelRefused)
                });
            }
        }
        // Table metadata is now stable. Only the actual actions below and
        // actual settlement can mint End/BoundedLoss step permissions.
        // Terminals for this key's converted begins: ends complete,
        // bounded abandonments dispose through the lost-outcome bound.
        // A sibling's converted terminals belong to its own seal.
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        let mut terminals: Vec<(JournalNativeKey, u64)> = Vec::new();
        for (native, entry) in &self.open {
            if entry.converted_for != Some(key) {
                continue;
            }
            if let Some(staged) = entry.end
                && staged.ordinal <= frontier
            {
                terminals.push((*native, staged.ordinal));
            }
            if let Some(staged) = entry.abandon
                && staged.ordinal <= frontier
            {
                terminals.push((*native, staged.ordinal));
            }
        }
        terminals.sort_by_key(|(_, ordinal)| *ordinal);
        #[cfg(test)]
        self.note_seal_apply_visits(terminals.len());
        for (native, _) in terminals {
            let entry = *self.open.get(&native).expect("staged terminal");
            let token = entry.converted_ticket.expect("converted begin");
            if let Some(staged) = entry.end
                && staged.ordinal <= frontier
                && !entry.end_converted
            {
                let completed = completed_of(staged.ordinal, entry.function, &staged.end);
                let start = effects.effects.len();
                let applied = model.complete(token, completed, &mut self.ledger);
                effects.effects.extend(applied.effects);
                if let Some(replay) = &mut replay {
                    replay.conversion(staged.ordinal, start..effects.effects.len());
                }
                self.open
                    .get_mut(&native)
                    .expect("staged terminal")
                    .end_converted = true;
            }
            if let Some(staged) = entry.abandon
                && staged.ordinal <= frontier
                && staged.abandon.reason() == JOURNAL_REASON_SYNC_RETURN_RESULT_LOST
            {
                let Some(at) = entry.corroborated_return else {
                    self.surprise_taint_key(key);
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                };
                let start = effects.effects.len();
                let lost = model.outcome_lost(
                    super::LostOutcome::Ticket(token, RefCut::sealed(ConsumptionOrdinal(at))),
                    &mut self.ledger,
                );
                effects.effects.extend(lost.effects);
                if let Some(replay) = &mut replay {
                    replay.bounded_loss(
                        entry.call_key.expect("converted loss subject"),
                        token,
                        at,
                        start..effects.effects.len(),
                    );
                }
                let retained = self.keys.edit().get_mut(&key).expect("sealed key");
                retained.bounded_upper =
                    Some(retained.bounded_upper.map_or(at, |kept| kept.max(at)));
            }
            // An effect-free unbounded abandonment the partition cleared
            // disposes here, per call: the model releases its ticket with
            // a named loss gap, and the replay builder records that span
            // as the call's own terminal step, so the exact staged head
            // reaches a disposition and no effect lies outside a step.
            // The prune below drops the original; its late terminal stays
            // expected-absent.
            if let Some(staged) = entry.abandon
                && staged.ordinal <= frontier
                && disposable.contains(&native)
            {
                let start = effects.effects.len();
                let Some(lost) = model.dispose_abandoned_per_call(Some(token), &mut self.ledger)
                else {
                    self.surprise_taint_key(key);
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                };
                effects.effects.extend(lost.effects);
                if let Some(replay) = &mut replay {
                    replay.call_loss(
                        entry.call_key.expect("converted loss subject"),
                        token,
                        staged.ordinal,
                        start..effects.effects.len(),
                    );
                }
                self.note_derived_absence(entry.image, native, entry.function);
            }
        }
        // Settle the covered history under this bootstrap. The open
        // list is cumulative over this key's converted entries,
        // mirroring the model's rule exactly: converted calls with no
        // terminal at or below the frontier. A per-seal list would omit
        // calls held across seals and contradict the settlement; a
        // sibling's opens belong to its own prefix.
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        let open: Vec<CallKey> = self
            .open
            .values()
            .filter(|entry| {
                entry.converted_for == Some(key)
                    && entry.end.is_none_or(|staged| staged.ordinal > frontier)
                    && entry.abandon.is_none_or(|staged| staged.ordinal > frontier)
            })
            .map(|entry| entry.call_key.expect("converted open has a key"))
            .collect();
        let mut prefix = SealedObjectPrefix {
            domain,
            frontier,
            birth_cut: bootstrap.birth_cut(),
            bootstrap: model_fence,
            settled,
            settled_len,
            replay_steps: Vec::new(),
            replay_index: None,
            open,
        };
        // Settlement appends to the retained vector in place: the
        // result bound covers it, and no second settlement-sized
        // vector is ever held beside it.
        let offset = effects.effects.len();
        // Settlement walks the converted calls once (the model's own
        // per-call work is outside this meter).
        #[cfg(test)]
        self.note_seal_apply_visits(prefix.settled.len());
        match &mut replay {
            Some(replay) => model.settle_recorded_into(
                CompleteInputPrefix::sealed(&prefix),
                &mut self.ledger,
                &mut effects,
                &mut |transition, span| replay.settlement(transition, span, offset),
            ),
            None => model.settle_recorded_into(
                CompleteInputPrefix::sealed(&prefix),
                &mut self.ledger,
                &mut effects,
                &mut |_, _| {},
            ),
        }
        let applied = &effects.effects[offset..];
        let ended = applied.iter().any(|effect| {
            matches!(
                effect,
                ObjectEffect::Gap {
                    reason: ObjectGap::DomainEnded
                }
            )
        });
        // A seal whose required authority the model rejected is refused,
        // never succeeded-with-rejection: no frontier advance, no pin,
        // no pruning. The key is not tainted — staged inputs stay for a
        // later seal once authority clears (new history can raise the
        // floors past a moved model floor).
        let rejected = applied.iter().any(|effect| {
            matches!(
                effect,
                ObjectEffect::Gap {
                    reason: ObjectGap::BootstrapRefused | ObjectGap::PrefixContradiction
                }
            )
        });
        if ended {
            let lived = self.key_is_live(key);
            self.keys
                .edit()
                .get_mut(&key)
                .expect("sealed key")
                .era_ended = true;
            self.note_ended_mark(key);
            self.claims_prune_dirty |= lived;
            return Err(SealFailure {
                take_failed: None,
                gap: JournalGap::DomainEnded,
                effects,
                h3_voided: None,
                fence: None,
                scope: SealFailureScope::Unqualified,
            });
        }
        if rejected {
            return Err(SealFailure {
                take_failed: None,
                gap: JournalGap::ModelRefused,
                effects,
                h3_voided: None,
                fence: None,
                scope: SealFailureScope::Unqualified,
            });
        }
        if let Some(replay) = replay {
            let Some((steps, index)) = replay.finish(effects.effects.len()) else {
                return Err(SealFailure {
                    effects,
                    ..self.failure(JournalGap::ModelRefused)
                });
            };
            prefix.replay_steps = steps;
            prefix.replay_index = Some(index);
        }
        debug_assert!(prefix.settled_len <= prefix.settled.len());
        self.keys
            .edit()
            .get_mut(&key)
            .expect("sealed key")
            .sealed_through = frontier;
        if model.domain_completed(domain) {
            self.keys
                .edit()
                .get_mut(&key)
                .expect("sealed key")
                .era_completed = true;
        }
        self.keys
            .edit()
            .get_mut(&key)
            .expect("sealed key")
            .bootstraps
            .insert(bootstrap.proof().era, bootstrap.birth_cut());
        self.prune_settled(key, frontier);
        Ok(SealSuccess { prefix, effects })
    }

    /// Drop this key's staged entries the settlement applied:
    /// completed ends at or below the watermark (the model's own rule,
    /// mirrored on identical staged data), bounded abandonments the
    /// lost-outcome bound removed, and converted begins the model
    /// pruned. A sibling key's staging is never pruned here; staged
    /// inputs above the watermark stay for the next seal.
    pub(super) fn prune_settled(&mut self, key: JournalDomainKey, frontier: u64) {
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        let earliest_open = self
            .open
            .values()
            .filter(|entry| {
                entry.converted_for == Some(key)
                    && entry.end.is_none_or(|staged| staged.ordinal > frontier)
                    && entry.abandon.is_none()
            })
            .map(|entry| entry.begin_ordinal)
            .min();
        let watermark = match earliest_open {
            Some(0) => None,
            Some(begin) => Some(frontier.min(begin - 1)),
            None => Some(frontier),
        };
        let Some(watermark) = watermark else {
            return;
        };
        self.remove_open_where(|_, entry| {
            if entry.converted_for != Some(key) {
                return false;
            }
            entry
                .abandon
                .is_some_and(|staged| staged.ordinal <= frontier)
                || entry.end.is_some_and(|staged| staged.ordinal <= watermark)
        });
    }

    /// Collect one quantum over the Session's retained drain: every
    /// consumed record, journal or ordinary, takes the next checked
    /// ordinal in delivery order through the one dispatch poll, with the
    /// checked fault read before and after and the drain's malformed
    /// and discard deltas. The collection's drain domain is read from
    /// the drain itself and CHECKED against the Session binding (an
    /// unbound drain consumes nothing, even presented first; the seal
    /// refuses foreign-drain audits per key), and H0's post-quantum
    /// allocation watermark rides along for H3 coverage. Collection
    /// stages wire truth only; the seal audits this evidence before
    /// any model input. Collection never pins: only
    /// [`JournalAdapter::bind_session_drain`] establishes bindings.
    ///
    /// DISCARD observability: the patched Aya reader counts consumed
    /// kernel-discarded reservations (see the ring-reader patch: both
    /// `next` and `next_before` funnel discards through the counting
    /// consume), and this collection audits the per-collection delta.
    /// A spanned discard voids the seal directly; the fault invariant
    /// (every discarded journal reservation raises the checked fault
    /// before discard; native contract, activation-gated) stays as
    /// defense in depth behind it.
    pub(crate) fn collect_from_drain<S: crate::events::RecordSource>(
        &mut self,
        drain: &mut crate::events::EventDrain<S>,
        descriptors: &[p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
             MAX_DESCRIPTORS as usize],
        quantum: Option<usize>,
        fault: &impl FaultEpoch,
        h0_allocated_below: u64,
    ) -> JournalCollection {
        // Session-bound authority: the drain's EVENTS-map identity
        // must be bound to an attested domain before this collection;
        // an unbound drain consumes nothing (its audit refuses at
        // seal), even when presented first. Collection checks the
        // binding but never establishes it. No caller label names the
        // domain.
        let drain_domain = drain.domain_id();
        if !self
            .drain_pins
            .values()
            .any(|pinned| *pinned == drain_domain)
        {
            // A refused collect still reports its fault read honestly:
            // an unreadable cell voids at seal like any other tick.
            let (fault_before, fault_error) = match fault.fault_epoch() {
                Ok(epoch) => (epoch, None),
                Err(error) => (0, Some(error)),
            };
            return JournalCollection {
                ingested: 0,
                ordinary: 0,
                malformed_delta: 0,
                discarded_delta: 0,
                counter_error: false,
                resource_refused: false,
                fault_before,
                fault_after: fault_before,
                fault_error,
                drain_domain,
                h0_allocated_below,
            };
        }
        let fault_before = match fault.fault_epoch() {
            Ok(epoch) => epoch,
            Err(error) => {
                return JournalCollection {
                    ingested: 0,
                    ordinary: 0,
                    malformed_delta: 0,
                    discarded_delta: 0,
                    counter_error: false,
                    resource_refused: false,
                    fault_before: 0,
                    fault_after: 0,
                    fault_error: Some(error),
                    drain_domain,
                    h0_allocated_below,
                };
            }
        };
        let malformed_before = drain.malformed();
        let discarded_before = drain.discarded();
        // One ordered staging vec shared by both consumers: delivery
        // order is ordinal order across forms.
        let staged = std::cell::RefCell::new(Vec::new());
        drain.poll_dispatched_records(
            quantum,
            descriptors,
            |decoded| {
                staged
                    .borrow_mut()
                    .push(JournalIngestItem::Ordinary(decoded));
                std::ops::ControlFlow::Continue(())
            },
            |record| {
                staged.borrow_mut().push(JournalIngestItem::Journal(record));
                std::ops::ControlFlow::Continue(())
            },
        );
        let mut ingested = 0;
        let mut ordinary = 0;
        for item in staged.take() {
            match item {
                JournalIngestItem::Journal(_) => ingested += 1,
                JournalIngestItem::Ordinary(_) => ordinary += 1,
            }
            self.ingest_any(item);
        }
        let (fault_after, fault_error) = match fault.fault_epoch() {
            Ok(epoch) => (epoch, None),
            Err(error) => (fault_before, Some(error)),
        };
        // The production joint tick passes H0's post-quantum allocation
        // counter (never zero: the counter starts at one). A zero
        // watermark is the test-only joint-quantum fiction: H0 minted
        // exactly the consumed records, in order.
        let h0_allocated_below = if h0_allocated_below == 0 {
            self.consumed_through + 1
        } else {
            h0_allocated_below
        };
        JournalCollection {
            ingested,
            ordinary,
            malformed_delta: drain.malformed().saturating_sub(malformed_before),
            discarded_delta: drain.discarded().saturating_sub(discarded_before),
            counter_error: false,
            resource_refused: false,
            fault_before,
            fault_after,
            fault_error,
            drain_domain,
            h0_allocated_below,
        }
    }

    /// Stop: refuse all future ingest, seals and attestations; invalidate
    /// every key with tracked (converted-but-unsettled) calls and refuse
    /// those incarnations permanently. Quiet keys keep their sealed
    /// history but seal nothing further. Late provider effects after stop
    /// meet a refused incarnation, never a rebootstrap.
    ///
    /// The terminal stop runs the same resumable stop cursor an
    /// H3-exhausted audit defers, to completion (any earlier deferred
    /// rejection finishes first, in decision order).
    pub(crate) fn stop(&mut self, model: &mut ObjectSemantics) -> ObjectEffects {
        self.stopped = true;
        let ticket = self.issue_rejection(RecoveryMode::Stop, false, None);
        let mut unlimited = usize::MAX;
        assert!(self.drive_rejections(model, &mut unlimited));
        self.take_rejection(ticket)
            .map(|done| done.effects)
            .unwrap_or_default()
    }
}
