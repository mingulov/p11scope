//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

owned_state! {
    /// Staged BEGINs: open entries, refused ones, the S1-only subject index
    /// and the census of both by identity.
    pub(super) struct Staged {
        /// Open entries carrying an S1-only subject: the bulk negative visits
        /// exactly these, never the whole open table.
        s1only_open: BTreeSet<JournalNativeKey>,
        open: OpenTable,
        refused: Tracked<Vec<RefusedBegin>>,
        /// Incremental census of staged BEGINs by entry-invariant identity:
        /// unconverted opens (by native key, whose shape later gains an END)
        /// plus refused begins (by their fixed shape). It replaces the
        /// per-claim linear retained scan: a claim evaluates the exact
        /// shape rules against only its own identity's members. Every
        /// open/refused mutation below maintains it.
        retained_counts: BTreeMap<CallIdentity, Vec<RetainedMember>>,
        /// Set when a census removal found no member (an invariant break):
        /// the next claim rebuilds the census from the staged entries
        /// instead of trusting it, so drift never panics the observer.
        retained_census_drift: bool,
    }
}

impl Staged {
    pub(super) fn open(&self) -> &OpenTable {
        &self.open
    }

    pub(super) fn refused(&self) -> &Tracked<Vec<RefusedBegin>> {
        &self.refused
    }

    /// Open entries that carry an S1-only subject.
    pub(super) fn s1only(&self) -> &BTreeSet<JournalNativeKey> {
        &self.s1only_open
    }

    /// Stage one admitted BEGIN, replacing what the native key held.
    pub(super) fn admit(&mut self, key: JournalNativeKey, entry: OpenEntry) {
        let identity = identity_of_begin(&entry.begin);
        // The replacing entry carries no S1-only subject.
        self.s1only_open.remove(&key);
        if let Some(old) = self.open.insert(key, entry)
            && old.converted_ticket.is_none()
        {
            self.retained_member_dec(identity_of_begin(&old.begin), RetainedMember::Open(key));
        }
        self.retained_member_inc(identity, RetainedMember::Open(key));
    }

    /// Keep one BEGIN that was refused for capacity.
    pub(super) fn keep_refused(&mut self, refused: RefusedBegin) {
        self.retained_refused_inc(&refused);
        self.refused.edit().push(refused);
    }

    pub(super) fn set_end(&mut self, key: JournalNativeKey, end: StagedEnd) {
        self.open.get_mut(&key).expect("open entry").end = Some(end);
    }

    pub(super) fn set_abandon(&mut self, key: JournalNativeKey, abandon: StagedAbandon) {
        self.open.get_mut(&key).expect("open entry").abandon = Some(abandon);
    }

    /// The END the joint driver just staged came from this collection.
    pub(super) fn record_origin(
        &mut self,
        native: JournalNativeKey,
        origin: Option<joint_driver::CollectedCallOrigin>,
    ) {
        let mut entry = self
            .open
            .get_mut(&native)
            .expect("the actual END was just retained");
        assert!(entry.collected_origin.is_none());
        entry.collected_origin = origin;
    }

    /// An ordinary return observed for one open call.
    pub(super) fn corroborate_open(&mut self, key: JournalNativeKey, ordinal: u64, rv: u64) {
        let mut entry = self.open.get_mut(&key).expect("matched open entry");
        entry.corroborated_return = Some(ordinal);
        entry.negative_return |=
            !super::super::state::return_leaves_no_lifecycle_effect(entry.function, rv);
    }

    /// An ordinary return observed for one refused BEGIN.
    pub(super) fn corroborate_refused(&mut self, index: usize, ordinal: u64) {
        self.refused.edit()[index].corroborated_return = Some(ordinal);
    }

    /// One open call converted into the model for `key`.
    pub(super) fn convert(
        &mut self,
        native: JournalNativeKey,
        ticket: CallToken,
        key: JournalDomainKey,
        call_key: CallKey,
        negative_return: bool,
    ) {
        let mut entry = self.open.get_mut(&native).expect("staged begin");
        // The claim leaves the store here: a negative return it carried
        // stays with the original as disposal evidence (the flag only
        // ever sets).
        entry.negative_return |= negative_return;
        entry.converted_ticket = Some(ticket);
        entry.converted_for = Some(key);
        entry.call_key = Some(call_key);
    }

    /// The staged END of one call has been converted.
    pub(super) fn end_converted(&mut self, native: JournalNativeKey) {
        self.open
            .get_mut(&native)
            .expect("staged terminal")
            .end_converted = true;
    }

    /// Mark a retained original as an S1-only subject of `key`.
    pub(super) fn mark_s1only(&mut self, native: JournalNativeKey, key: JournalDomainKey) {
        let mut entry = self
            .open
            .get_mut(&native)
            .expect("checked physical original");
        entry.s1only_subject = Some(key);
        self.s1only_open.insert(native);
    }

    /// Keep these refused BEGINs after a conversion consumed the rest.
    pub(super) fn replace_refused(&mut self, kept: Vec<RefusedBegin>) {
        *self.refused.edit() = kept;
    }

    /// Drop one image's refused BEGINs and their census rows.
    pub(super) fn drop_refused_of(&mut self, image: (u64, u64), dropped: &[RefusedBegin]) {
        self.refused.edit().retain(|refused| refused.image != image);
        for refused in dropped {
            self.retained_refused_dec(refused);
        }
    }

    /// Compaction: move one kept refused BEGIN down to `to`.
    pub(super) fn shift_refused(&mut self, to: usize, refused: RefusedBegin) {
        self.refused.edit()[to] = refused;
    }

    /// Compaction: drop the tail (a bulk free).
    pub(super) fn truncate_refused(&mut self, len: usize) {
        self.refused.edit().truncate(len);
    }

    /// Drop the census (bulk frees).
    pub(super) fn clear_census(&mut self) {
        self.retained_counts.clear();
    }

    /// Drop every refused BEGIN with the census.
    pub(super) fn clear_refused(&mut self) {
        self.refused.edit().clear();
        self.retained_counts.clear();
        self.retained_census_drift = false;
    }

    /// A recovery left the census consistent with the rows.
    pub(super) fn forget_drift(&mut self) {
        self.retained_census_drift = false;
    }

    /// Count one staged BEGIN into the retained census under its
    /// entry-invariant identity.
    pub(super) fn retained_member_inc(&mut self, identity: CallIdentity, member: RetainedMember) {
        self.retained_counts
            .entry(identity)
            .or_default()
            .push(member);
    }

    pub(super) fn retained_refused_inc(&mut self, refused: &RefusedBegin) {
        self.retained_member_inc(refused.identity(), RetainedMember::Refused(refused.shape()));
    }

    pub(super) fn retained_refused_dec(&mut self, refused: &RefusedBegin) {
        self.retained_member_dec(refused.identity(), RetainedMember::Refused(refused.shape()));
    }

    /// Drop one staged BEGIN from the retained census: the entry left
    /// the counted set (removed or converted). Every counted entry was
    /// added exactly once, so a missing member is census drift: debug
    /// builds stop on it; release builds mark the census for a rebuild
    /// before the next claim reads it, never panicking mid-capture.
    pub(super) fn retained_member_dec(&mut self, identity: CallIdentity, member: RetainedMember) {
        let removed = match self.retained_counts.get_mut(&identity) {
            Some(members) => match members.iter().position(|held| *held == member) {
                Some(at) => {
                    members.swap_remove(at);
                    if members.is_empty() {
                        self.retained_counts.remove(&identity);
                    }
                    true
                }
                None => false,
            },
            None => false,
        };
        if !removed {
            debug_assert!(removed, "retained census drift: member never counted");
            self.retained_census_drift = true;
        }
    }

    /// Rebuild the retained census from the staged entries themselves:
    /// unconverted opens plus refused begins.
    fn rebuild_retained_census(&mut self) {
        let mut rebuilt: BTreeMap<CallIdentity, Vec<RetainedMember>> = BTreeMap::new();
        for (native, entry) in &self.open {
            if entry.converted_ticket.is_none() {
                rebuilt
                    .entry(identity_of_begin(&entry.begin))
                    .or_default()
                    .push(RetainedMember::Open(*native));
            }
        }
        for refused in &self.refused {
            rebuilt
                .entry(refused.identity())
                .or_default()
                .push(RetainedMember::Refused(refused.shape()));
        }
        self.retained_counts = rebuilt;
        self.retained_census_drift = false;
    }

    /// How many retained staged BEGINs this claim names under the exact
    /// shape rules (identity, producer rewrite rules, staged END words):
    /// the same count the per-claim scan produced, evaluated only over
    /// the claim's own identity.
    pub(super) fn retained_named(
        &mut self,
        identity: &CallIdentity,
        claim: &AdmittedJournalClaim,
    ) -> usize {
        if self.retained_census_drift {
            self.rebuild_retained_census();
        }
        self.retained_counts.get(identity).map_or(0, |members| {
            members
                .iter()
                .filter(|member| match member {
                    RetainedMember::Open(native) => self.open.get(native).is_some_and(|entry| {
                        entry.converted_ticket.is_none()
                            && claim_names_shape(&shape_of_entry(entry), claim)
                    }),
                    RetainedMember::Refused(shape) => claim_names_shape(shape, claim),
                })
                .count()
        })
    }

    /// Remove one open entry, keeping the S1-only subject index exact.
    pub(super) fn take_open(&mut self, native: JournalNativeKey) -> Option<OpenEntry> {
        let removed = self.open.remove(&native)?;
        if removed.s1only_subject.is_some() {
            self.s1only_open.remove(&native);
        }
        Some(removed)
    }

    /// Drop every open entry (a bulk free) and the S1-only subject index.
    pub(super) fn clear_open(&mut self) {
        self.open.clear();
        self.s1only_open.clear();
    }

    pub(super) fn new() -> Self {
        Self {
            s1only_open: BTreeSet::new(),
            open: OpenTable::default(),
            refused: Tracked::new(Vec::new()),
            retained_counts: BTreeMap::new(),
            retained_census_drift: false,
        }
    }
}
