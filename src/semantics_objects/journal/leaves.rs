//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The paid leaf surface the recovery cursor drives the journal through.
//!
//! [`JournalLeaves`] wraps the adapter behind a field private to this
//! module, so [`crate::semantics_objects::recovery_cursor`] (a sibling of
//! the journal, which cannot see the adapter's fields) reaches journal
//! state only through the methods below. Each method that reads or
//! mutates a leaf consumes a [`Paid`] unit and does exactly that one
//! leaf's work (one entry, refused begin, key or claimant row, plus the
//! constant indexed lookups that decide it). A decision that reads an
//! identity's claims consumes a [`ClaimsPaid`], which only
//! [`JournalLeaves::claim_probe`] mints after paying for every claim read
//! it covers. Unpaid methods read no leaf: O(1) metadata and bulk frees.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::ConsumptionOrdinal;
use super::{
    AbandonDisposition, CallAttribution, CallIdentity, JournalAdapter, JournalDomainKey,
    JournalDomainProof, JournalNativeKey, KeysRead, ProbeDeposit, RecoveryMode, RefCut,
    RetainedMember, ScopedRecovery, StagedShape, StagingLedger, TaintCause, abandon_disposition,
    abandonment_disposes_per_call, identity_of_begin, shape_of_entry,
};
use crate::semantics_objects::ObjectDomain;
use crate::semantics_objects::credit::{Credit, Paid};
use crate::semantics_objects::state::DomainRetirement;

mod wipes;

/// The recovery cursor's only handle on the journal adapter.
pub(in crate::semantics_objects) struct JournalLeaves<'a> {
    adapter: &'a mut JournalAdapter,
}

/// A claim-reading decision's prepaid credit: minted only by
/// [`JournalLeaves::claim_probe`] after every claim read it covers was
/// debited.
#[must_use = "a paid claim decision is spent on that decision"]
pub(in crate::semantics_objects) struct ClaimsPaid {
    _sealed: (),
}

/// One claim probe's outcome.
pub(in crate::semantics_objects) enum ClaimProbe {
    /// The decision fits; its reads are paid.
    Fits(ClaimsPaid),
    /// It does not fit what is left of this slice: resume next slice
    /// (nothing was decided).
    Yield,
    /// It can never fit one credit: the caller fails closed.
    Never,
}

/// One classified staged member (open entry or refused begin).
pub(in crate::semantics_objects) enum Classified {
    Keep,
    Wipe,
    /// Stuck image, unconverted: wipe unless a healthy claimant names
    /// it, which needs a paid claim decision.
    Check(StagedShape),
}

/// One preservation read of a wiped open entry.
pub(in crate::semantics_objects) enum PreserveRead {
    /// Gone, bounded, or disposed per call: settled.
    Settled,
    /// An effect-free unbounded abandonment with no negative return on
    /// the entry: disposal depends on the queued claims' returns.
    Check {
        shape: StagedShape,
        function: u32,
        image: (u64, u64),
        /// Whether the abandonment leaves a capable frame: a doom
        /// grounded in one never mints a fresh incarnation past it.
        capable: bool,
    },
    /// An unbounded abandonment that keeps continuing effects: decide.
    Unbounded {
        image: (u64, u64),
        shape: StagedShape,
        /// Whether the abandonment leaves a capable frame: a doom
        /// grounded in one never mints a fresh incarnation past it.
        capable: bool,
    },
}

/// One wipe visit of an open entry.
pub(in crate::semantics_objects) enum WipeOpen {
    /// Gone or wiped.
    Done,
    /// An unterminated effect-free abandoned entry: whether its late
    /// terminal is excused depends on the queued claims' returns. Not yet
    /// removed.
    Check { shape: StagedShape, function: u32 },
}

/// One visit of the doomed key's image's open entries.
pub(in crate::semantics_objects) enum DoomOpen {
    Skip,
    Dropped,
    /// Unconverted entry of the key's image: dropped only when it
    /// attributes to the key (a paid claim decision).
    Check(StagedShape),
}

/// Which refused begins a compaction drops.
pub(in crate::semantics_objects) enum RefusedDrop<'r> {
    Images(&'r BTreeSet<(u64, u64)>),
    Identities(&'r BTreeSet<CallIdentity>),
    Tainted,
    /// Exactly this member (a decided attribution).
    This(bool),
}

/// One all-key fence visit.
pub(in crate::semantics_objects) struct FenceAllVisit {
    pub(in crate::semantics_objects) key: JournalDomainKey,
    pub(in crate::semantics_objects) scope: ObjectDomain,
    pub(in crate::semantics_objects) retire: Option<DomainRetirement>,
    pub(in crate::semantics_objects) count_unregistered: bool,
}

/// One S1-only subject visit.
pub(in crate::semantics_objects) enum S1Subject {
    None,
    Domain(ObjectDomain),
    /// The subject's key is gone: its image tainted conservatively.
    Fallback,
}

/// The unit an S1-only disposal is paid with.
pub(in crate::semantics_objects) enum S1DisposePaid {
    /// The own-claim check fit: the claim is consumed.
    Claims(ClaimsPaid),
    /// The own-claim check can never fit one credit.
    Plain(Paid),
}

/// One claim-store drop step.
pub(in crate::semantics_objects) enum ClaimsStep {
    Done,
    /// The identity is settled: the cursor passes it.
    Visited(CallIdentity),
    /// The identity's image is tainted: drop its queues next.
    Enter(CallIdentity),
    /// One claimant queue dropped.
    Removed,
    Yield,
}

impl<'a> JournalLeaves<'a> {
    pub(super) fn new(adapter: &'a mut JournalAdapter) -> Self {
        Self { adapter }
    }

    #[cfg(test)]
    fn visit(&self) {
        self.adapter
            .voids
            .test_leaf_visits
            .set(self.adapter.voids.test_leaf_visits.get() + 1);
    }

    #[cfg(not(test))]
    fn visit(&self) {}

    /// The staging ledger (accounting only: every operation the cursor
    /// can reach is a constant-time charge or release).
    pub(in crate::semantics_objects) fn ledger(&mut self) -> &mut StagingLedger {
        &mut self.adapter.ledger
    }

    // ---- Claims --------------------------------------------------------

    /// The one debit-before-read cost probe for a decision over one
    /// identity's claims (and, for live-set decisions, one image's key
    /// list). It runs right after the paid read of the staged row the
    /// decision is about, whose unit covers the constant indexed lookup of
    /// that row's claim map (its claimant count). Each further read is
    /// paid before it happens: one unit per claimant, covering its row,
    /// its queue length and its first queued claim; one per further
    /// queued claim; and, for a live-set decision, the key-list build plus
    /// each claimant's live-set lookup. Units accumulate in `deposit`
    /// across slices, so a decision dearer than one tick still completes;
    /// one dearer than one credit fails closed ([`ClaimProbe::Never`]).
    pub(in crate::semantics_objects) fn claim_probe(
        &self,
        shape: &StagedShape,
        image: Option<(u64, u64)>,
        deposit: &mut ProbeDeposit,
        credit: &mut Credit<'_>,
    ) -> ClaimProbe {
        let keys = image
            .and_then(|image| self.adapter.domains.image_keys().get(&image))
            .map_or(0, Vec::len);
        if deposit.named.is_some()
            && (deposit.claims_seen != self.adapter.claim_store.claim_count()
                || deposit.keys_seen != keys)
        {
            // The claim set moved since this decision was priced.
            *deposit = ProbeDeposit::default();
        }
        let claimants = self.adapter.claim_store.claims().get(&shape.identity);
        let named = match deposit.named {
            Some(named) => named,
            None => {
                let named = claimants.map_or(0, BTreeMap::len);
                if named > super::SCOPED_RECOVERY_SLICE {
                    return ClaimProbe::Never;
                }
                *deposit = ProbeDeposit {
                    paid: 0,
                    named: Some(named),
                    total: None,
                    claims_seen: self.adapter.claim_store.claim_count(),
                    keys_seen: keys,
                };
                named
            }
        };
        // One unit per claimant before its queue length is read.
        if !Self::fill(deposit, named, credit) {
            return ClaimProbe::Yield;
        }
        let total = match deposit.total {
            Some(total) => total,
            None => {
                let queued = claimants.map_or(0, |claimants| {
                    claimants
                        .values()
                        .map(VecDeque::len)
                        .fold(0, usize::saturating_add)
                });
                let live = if keys == 0 {
                    0
                } else {
                    keys.saturating_add(named.saturating_mul(keys))
                };
                let total = named
                    .saturating_add(queued.saturating_sub(named))
                    .saturating_add(live);
                if total > super::SCOPED_RECOVERY_SLICE {
                    *deposit = ProbeDeposit::default();
                    return ClaimProbe::Never;
                }
                deposit.total = Some(total);
                total
            }
        };
        if !Self::fill(deposit, total, credit) {
            return ClaimProbe::Yield;
        }
        *deposit = ProbeDeposit::default();
        ClaimProbe::Fits(ClaimsPaid { _sealed: () })
    }

    /// Pay toward a deposit target, one unit at a time; false when the
    /// slice ran out first (the deposit keeps what it paid).
    fn fill(deposit: &mut ProbeDeposit, target: usize, credit: &mut Credit<'_>) -> bool {
        while deposit.paid < target {
            let Some(_unit) = credit.pay() else {
                return false;
            };
            deposit.paid += 1;
        }
        true
    }

    /// Count the identity's queued claims a paid decision reads (test
    /// instrumentation only: the probe already paid one unit per claim).
    fn visit_claims(&self, shape: &StagedShape) {
        if let Some(claimants) = self.adapter.claim_store.claims().get(&shape.identity) {
            for _ in claimants.values().flatten() {
                self.visit();
            }
        }
    }

    /// Whether a live key outside `stuck` claims this shape (a scoped
    /// wipe keeps such entries).
    pub(in crate::semantics_objects) fn healthy_claimant(
        &self,
        shape: &StagedShape,
        stuck: &BTreeSet<JournalDomainKey>,
        _paid: ClaimsPaid,
    ) -> bool {
        self.visit_claims(shape);
        self.adapter.has_healthy_claimant(shape, stuck)
    }

    /// Whether every queued claim on this identity reports a return that
    /// leaves no lifecycle effect (the claim half of
    /// [`JournalAdapter::abandonment_disposes_here`]).
    pub(in crate::semantics_objects) fn queued_returns_neutral(
        &self,
        shape: &StagedShape,
        function: u32,
        _paid: ClaimsPaid,
    ) -> bool {
        self.visit_claims(shape);
        self.adapter
            .queued_returns_neutral(&shape.identity, function)
    }

    /// The live claimants naming `shape` within one completed basis.
    pub(in crate::semantics_objects) fn claimants_live_in(
        &self,
        shape: &StagedShape,
        live: &BTreeSet<JournalDomainKey>,
        _paid: ClaimsPaid,
    ) -> Vec<JournalDomainKey> {
        self.visit_claims(shape);
        self.adapter
            .claimants_naming(shape)
            .map(|claimants| {
                claimants
                    .iter()
                    .filter(|(key, ordinals)| !ordinals.is_empty() && live.contains(key))
                    .map(|(key, _)| *key)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether a staged shape attributes to `key` against the image's
    /// live set as it stands (stop) or a frozen live set (doom),
    /// whose per-claimant lookup is indexed: the probe for a frozen-set
    /// decision is priced without the image's key list.
    pub(in crate::semantics_objects) fn attributes_to(
        &self,
        key: JournalDomainKey,
        shape: &StagedShape,
        frozen_live: Option<&BTreeSet<JournalDomainKey>>,
        _paid: ClaimsPaid,
    ) -> bool {
        if shape.identity.image != key.image() {
            return false;
        }
        self.visit_claims(shape);
        let attribution = match frozen_live {
            Some(live) => self
                .adapter
                .attribute_call_by(key, shape, |claimant| live.contains(claimant)),
            None => {
                let live = self.adapter.live_keys_for_image(key.image());
                self.adapter.attribute_call(key, shape, &live)
            }
        };
        attribution == CallAttribution::Mine
    }

    // ---- Classification ------------------------------------------------

    /// Classify the open entry after `after` (one unit): its native key
    /// and class, or `None` when the map exhausts.
    pub(in crate::semantics_objects) fn classify_open(
        &self,
        after: Option<JournalNativeKey>,
        recovery: &ScopedRecovery,
        _paid: Paid,
    ) -> Option<(JournalNativeKey, Classified)> {
        let (native, entry) = super::next_after(self.adapter.staged.open(), after)?;
        self.visit();
        if recovery.stream {
            return Some((native, Classified::Wipe));
        }
        let barrier = recovery.mode == RecoveryMode::Break
            && entry.converted_ticket.is_none()
            && entry.begin_ordinal <= recovery.upper
            && JournalAdapter::stands_before_all(entry.image);
        if barrier {
            return Some((native, Classified::Wipe));
        }
        let class = match entry.converted_for {
            Some(converted) if recovery.scope.domains.contains(&converted) => Classified::Wipe,
            Some(_) => Classified::Keep,
            None if recovery.scope.images.contains(&entry.image) => {
                Classified::Check(shape_of_entry(entry))
            }
            None => Classified::Keep,
        };
        Some((native, class))
    }

    /// Classify the refused begin at `index` (one unit), or `None` past
    /// the end.
    pub(in crate::semantics_objects) fn classify_refused(
        &self,
        index: usize,
        recovery: &ScopedRecovery,
        _paid: Paid,
    ) -> Option<(CallIdentity, Classified)> {
        let refused = self.adapter.staged.refused().get(index)?;
        self.visit();
        let identity = refused.identity();
        if recovery.stream {
            return Some((identity, Classified::Wipe));
        }
        let barrier = recovery.mode == RecoveryMode::Break
            && refused.cut <= recovery.upper
            && JournalAdapter::stands_before_all(refused.image);
        let class = if barrier {
            Classified::Wipe
        } else if recovery.scope.images.contains(&refused.image) {
            Classified::Check(refused.shape())
        } else {
            Classified::Keep
        };
        Some((identity, class))
    }

    /// The key of this process after `after` (one unit), over every program it
    /// ran: `after` is an image and how many of its keys were read.
    pub(in crate::semantics_objects) fn key_of_process(
        &self,
        task_cookie: u64,
        after: Option<KeysRead>,
        _paid: Paid,
    ) -> Option<(JournalDomainKey, KeysRead)> {
        self.visit();
        let (from, read) = after.unwrap_or(((task_cookie, 0), 0));
        let images = self.adapter.domains.image_keys();
        images
            .range(from..=(task_cookie, u64::MAX))
            .find_map(|(image, keys)| {
                let at = if *image == from { read } else { 0 };
                keys.get(at).map(|key| (*key, (*image, at + 1)))
            })
    }

    /// The refused-begin count (O(1) metadata).
    pub(in crate::semantics_objects) fn refused_len(&self) -> usize {
        self.adapter.staged.refused().len()
    }

    // ---- Preservation --------------------------------------------------

    /// Read one wiped open entry for preservation (one unit).
    pub(in crate::semantics_objects) fn preserve_read(
        &self,
        native: JournalNativeKey,
        _paid: Paid,
    ) -> PreserveRead {
        let Some(entry) = self.adapter.staged.open().get(&native) else {
            return PreserveRead::Settled;
        };
        self.visit();
        let Some(staged) = entry.abandon.as_ref().filter(|staged| {
            abandon_disposition(staged.abandon.reason())
                == Some(AbandonDisposition::UnboundedInvalidation)
        }) else {
            return PreserveRead::Settled;
        };
        let shape = shape_of_entry(entry);
        let capable = !JournalAdapter::abandon_proves_frame_dead(staged.abandon.reason());
        if abandonment_disposes_per_call(entry.function) && !entry.negative_return {
            return PreserveRead::Check {
                shape,
                function: entry.function,
                image: entry.image,
                capable,
            };
        }
        PreserveRead::Unbounded {
            image: entry.image,
            shape,
            capable,
        }
    }

    /// First touch of an image's basis (one unit): whether the image is
    /// keyed and its key-list length, frozen for the basis.
    pub(in crate::semantics_objects) fn image_key_extent(
        &self,
        image: (u64, u64),
        _paid: Paid,
    ) -> (bool, usize) {
        self.visit();
        let listed = self.adapter.domains.image_keys().get(&image);
        (listed.is_some(), listed.map_or(0, Vec::len))
    }

    /// The image's key at `index` and whether it is live (one unit).
    pub(in crate::semantics_objects) fn image_key_at(
        &self,
        image: (u64, u64),
        index: usize,
        _paid: Paid,
    ) -> Option<(JournalDomainKey, bool)> {
        self.visit();
        let key = *self.adapter.domains.image_keys().get(&image)?.get(index)?;
        Some((key, self.adapter.key_is_live(key)))
    }

    /// [`JournalAdapter::unowned_abandonment_marks`], inside the unit that
    /// decided the abandonment.
    pub(in crate::semantics_objects) fn unowned_abandonment_marks(
        &mut self,
        image: (u64, u64),
        capable: bool,
    ) -> bool {
        self.adapter.unowned_abandonment_marks(image, capable)
    }

    /// Mark one decided image taint (one unit).
    pub(in crate::semantics_objects) fn taint_unclaimed_image(
        &mut self,
        image: (u64, u64),
        _paid: Paid,
    ) {
        self.visit();
        // Unaccounted abandonments evidence unknown continuing
        // effects: the taint never lifts, even once fenced.
        self.adapter
            .taint_image_mark(image, TaintCause::UnclaimedInvalidation, None);
    }

    /// Refuse one decided abandoned key (one unit) unless its image's
    /// taint blocks past the void's fence: the refusal publishes now,
    /// and its held model domain's retirement is returned for the
    /// shared budget. A fenced quarantine never excuses the doom (the
    /// taint may lift while the negative evidence must stand).
    /// `capable` tells whether any grounding abandonment leaves a
    /// capable frame (no fresh incarnation ever mints past those).
    pub(in crate::semantics_objects) fn doom_abandoned_key(
        &mut self,
        key: JournalDomainKey,
        fence: u64,
        capable: bool,
        _paid: Paid,
    ) -> Option<DomainRetirement> {
        self.visit();
        if self.adapter.image_taint_blocks(key.image(), fence) {
            return None;
        }
        self.refuse_key(key, capable)
    }

    /// Refuse one key (publishing first) and return its held model
    /// domain's abandonment. `capable` tells whether a capable frame
    /// grounds it, for incarnation fencing.
    fn refuse_key(&mut self, key: JournalDomainKey, capable: bool) -> Option<DomainRetirement> {
        let lived = self.adapter.key_is_live(key);
        let (era, registered) = self.adapter.domains.refuse(key, capable);
        self.adapter.claim_store.note_key_death(lived);
        registered.then(|| {
            DomainRetirement::abandon(ObjectDomain::sealed(&JournalDomainProof { key, era }))
        })
    }

    /// Whether taint-overflow key marks are still owed (O(1)).
    pub(in crate::semantics_objects) fn overflow_owed(&self) -> bool {
        self.adapter.has_taint_overflow_pending()
    }

    /// One owed taint-overflow step (one unit): mark one key, or close
    /// one finished image, or wrap the cursor.
    pub(in crate::semantics_objects) fn overflow_step(&mut self, paid: Paid) {
        self.visit();
        self.adapter.taint_overflow_step(paid);
    }

    // ---- Drains, fences, wipes -----------------------------------------

    /// Visit the open entry after `after` (one unit), dropping it when
    /// its image is a decided taint: absence recorded, census and
    /// custody released, void-wiped. `None` when the map exhausts.
    pub(in crate::semantics_objects) fn taint_drain_open(
        &mut self,
        after: Option<JournalNativeKey>,
        taint: &BTreeSet<(u64, u64)>,
        _paid: Paid,
    ) -> Option<JournalNativeKey> {
        let (native, entry) = super::next_after(self.adapter.staged.open(), after)?;
        self.visit();
        if taint.contains(&entry.image) {
            let (image, function, begin_ordinal) =
                (entry.image, entry.function, entry.begin_ordinal);
            if entry.end_is_expected() {
                self.adapter.note_derived_absence(image, native, function);
            }
            self.drop_open(native);
            self.adapter.voids.note_wiped(native, begin_ordinal);
        }
        Some(native)
    }

    /// Remove one open entry, releasing its census membership and
    /// custody exactly once.
    fn drop_open(&mut self, native: JournalNativeKey) -> Option<super::OpenEntry> {
        let removed = self.adapter.staged.take_open(native)?;
        if removed.converted_ticket.is_none() {
            self.adapter.staged.retained_member_dec(
                identity_of_begin(&removed.begin),
                RetainedMember::Open(native),
            );
        }
        self.adapter.ledger.release_h8open(removed.begin_ordinal);
        Some(removed)
    }

    /// Compact the refused begin at `read` toward `write` (one unit):
    /// dropped members leave the census, kept ones shift down.
    pub(in crate::semantics_objects) fn compact_refused(
        &mut self,
        read: usize,
        write: &mut usize,
        rule: RefusedDrop<'_>,
        _paid: Paid,
    ) {
        self.visit();
        let refused = self.adapter.staged.refused()[read];
        let dropped = match rule {
            RefusedDrop::Images(images) => images.contains(&refused.image),
            RefusedDrop::Identities(identities) => identities.contains(&refused.identity()),
            RefusedDrop::Tainted => self.adapter.is_tainted(refused.image),
            RefusedDrop::This(drop) => drop,
        };
        if dropped {
            self.adapter.staged.retained_refused_dec(&refused);
        } else {
            if *write != read {
                self.adapter.staged.shift_refused(*write, refused);
            }
            *write += 1;
        }
    }

    /// Drop the compacted tail (a bulk free).
    pub(in crate::semantics_objects) fn truncate_refused(&mut self, write: usize) {
        self.adapter.staged.truncate_refused(write);
    }

    /// Drop every claim and the retained census (bulk frees, stream
    /// recoveries only).
    pub(in crate::semantics_objects) fn clear_claims_and_census(&mut self) {
        self.adapter.claim_store.clear();
        self.adapter.staged.clear_census();
    }

    /// Fence one stuck domain key (one unit) at the recovery's upper,
    /// returning its held domain's voided-interval retirement.
    pub(in crate::semantics_objects) fn fence_scoped_key(
        &mut self,
        key: JournalDomainKey,
        upper: u64,
        _paid: Paid,
    ) -> Option<DomainRetirement> {
        self.visit();
        let (era, registered) = self.adapter.domains.fence_key(key, upper)?;
        if !registered {
            return None;
        }
        let domain = ObjectDomain::sealed(&JournalDomainProof { key, era });
        Some(DomainRetirement::void(
            domain,
            RefCut::sealed(ConsumptionOrdinal(upper)),
        ))
    }

    /// Fence (or, for an unlocalized refusal, refuse) the key after
    /// `after` (one unit): bootstrap pins clear, its scope domain and
    /// held-domain retirement are returned. `None` when the table
    /// exhausts.
    pub(in crate::semantics_objects) fn fence_all_key(
        &mut self,
        after: Option<JournalDomainKey>,
        mode: RecoveryMode,
        upper: u64,
        _paid: Paid,
    ) -> Option<FenceAllVisit> {
        let key =
            super::next_after(self.adapter.domains.key_states(), after).map(|(key, _)| key)?;
        self.visit();
        if mode == RecoveryMode::RefuseAll {
            let lived = self.adapter.key_is_live(key);
            let state = self.adapter.domains.drop_pins(key).expect("refused key");
            let (era, refused) = (state.era, state.refused);
            let registered = state.model_registered;
            let scope = JournalDomainProof { key, era }.domain();
            let mut retire = None;
            if !refused {
                self.adapter.domains.refuse(key, true);
                if registered {
                    retire = Some(DomainRetirement::abandon(scope));
                }
                self.adapter.claim_store.note_key_death(lived);
            }
            // Unlocalized disposal evidences stream corruption:
            // unknown effects from live frames never mint past it.
            self.adapter.domains.note_refused_mark(key, true);
            return Some(FenceAllVisit {
                key,
                scope,
                retire,
                count_unregistered: false,
            });
        }
        Some(self.fence_at_loss(key, mode, upper))
    }

    /// Fence one key at a lost call, already paid for: its bootstrap pins
    /// clear, so that its next history may begin behind the fence.
    pub(in crate::semantics_objects) fn fence_lost_key(
        &mut self,
        key: JournalDomainKey,
        mode: RecoveryMode,
        upper: u64,
        _paid: Paid,
    ) -> FenceAllVisit {
        self.visit();
        self.fence_at_loss(key, mode, upper)
    }

    fn fence_at_loss(
        &mut self,
        key: JournalDomainKey,
        mode: RecoveryMode,
        upper: u64,
    ) -> FenceAllVisit {
        let (era, registered) = self
            .adapter
            .domains
            .fence_key(key, upper)
            .expect("fenced key");
        let pending_unregistered = self.adapter.domains.key_states()[&key]
            .bootstraps
            .is_empty()
            && !registered;
        self.adapter.domains.drop_pins(key);
        let scope = JournalDomainProof { key, era }.domain();
        let retire = registered
            .then(|| DomainRetirement::void(scope, RefCut::sealed(ConsumptionOrdinal(upper))));
        FenceAllVisit {
            key,
            scope,
            retire,
            count_unregistered: pending_unregistered
                && matches!(
                    mode,
                    RecoveryMode::LostCalls
                        | RecoveryMode::AuditVoid {
                            count_unregistered: true
                        }
                ),
        }
    }
}
