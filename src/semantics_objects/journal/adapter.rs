//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

use super::*;

mod access;
mod test_poses;
mod test_readings;

// ---------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------

/// Injectable journal bounds. [`JournalLimits::policy`] is the H8 proposal:
/// 4,096 open plus completed-unsettled calls, 16,448 capture-lifetime
/// thread floors, 1,024 refused begins awaiting a bound, 8,192 domain keys,
/// 16,448 image birth sightings. Marker admissions (16,384) arrive with the
/// native marker experiment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JournalLimits {
    pub(crate) open_calls: usize,
    pub(crate) thread_floors: usize,
    pub(crate) refused_begins: usize,
    pub(crate) domain_keys: usize,
    pub(crate) image_sightings: usize,
}

impl JournalLimits {
    pub(crate) const fn policy() -> Self {
        Self {
            // One claim per staged slot: open H8 calls share the
            // MAX_UNSETTLED_STAGED ticket space (H9 §89), so the
            // journal holds what the staging ledger admits (raised
            // 1,024 to 4,096 with it; refused_begins is a separate
            // population and stays).
            open_calls: 4_096,
            thread_floors: 16_448,
            refused_begins: 1_024,
            // One domain key per occupant plus headroom: the room's
            // 4,096 begins plus held associations exceed 4,096
            // (raised to 8,192 with MAX_UNSETTLED_STAGED).
            domain_keys: 8_192,
            image_sightings: 16_448,
        }
    }
}

/// Unsettled payloads across the whole capture (H9 §89): at most
/// 4,096 open H8 calls, staged H9 payloads and prospective key
/// associations share one logical ticket space. The H9 staging
/// bound mirrors this ceiling; the [`StagingLedger`] enforces it
/// across all feeds. Raised 1,024 to 4,096 (measured: sustained
/// 10k/s holds ~3,080 unsettled at ~300 ms seal delay; the 1,024
/// table closed quanta early and fragmented flow; raises never
/// lower a limit, OD29).
pub(crate) const MAX_UNSETTLED_STAGED: usize = 4_096;

// ---------------------------------------------------------------------------
// Sealed primitives: only the adapter mints these
// ---------------------------------------------------------------------------

/// One checked immutable consumption ordinal in reservation-consumption
/// order over the retained drain. Minted only by collection; the only path
/// to a production [`RefCut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ConsumptionOrdinal(pub(super) u64);

impl ConsumptionOrdinal {
    /// Test-only ordinal mint: cache-key twins need distinct
    /// frontiers without collecting quanta.
    #[cfg(test)]
    pub(crate) fn for_test(value: u64) -> Self {
        Self(value)
    }

    pub(in crate::semantics_objects) fn cut(self) -> u64 {
        self.0
    }
}

/// One checked nonrecycled call ticket from the reservation owner. Minted
/// only by the adapter; the only path to a production [`CallKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct JournalTicket(pub(super) u64);

impl JournalTicket {
    pub(in crate::semantics_objects) fn key(self) -> u64 {
        self.0
    }
}

// ---------------------------------------------------------------------------
// Sealed domain identity: only actual H3 admission proves these
// ---------------------------------------------------------------------------

/// One journal-tracked incarnation key: the native domain tag, the H3-bound
/// caller, the exact image (task cookie plus exec id), the H3 router,
/// and the journal-minted incarnation. Keys are never removed until
/// the adapter drops, so a refused or ended incarnation is never
/// silently reborn under the same key; instead, a dead void-fenced
/// binding mints the next incarnation (same binding, fresh state and
/// model domain) for post-void re-entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::semantics_objects) struct JournalDomainKey {
    pub(super) domain_tag: u64,
    pub(super) caller: u32,
    pub(super) cookie: u64,
    pub(super) exec: u64,
    pub(super) router: u64,
    pub(super) incarnation: u32,
}

impl JournalDomainKey {
    /// The key's image (task cookie plus exec id).
    pub(in crate::semantics_objects) fn image(&self) -> (u64, u64) {
        (self.cookie, self.exec)
    }

    /// Whether two keys name the same admission binding (same domain,
    /// caller, image and router), whatever their incarnations.
    pub(in crate::semantics_objects) fn same_binding(&self, other: &Self) -> bool {
        self.domain_tag == other.domain_tag
            && self.caller == other.caller
            && self.cookie == other.cookie
            && self.exec == other.exec
            && self.router == other.router
    }
}

/// Resolution of one (image, router, caller) triple to its domain
/// tag (fix3 B2): the mint's O(1) reverse index over the
/// append-only `image_keys` history. `Ambiguous` sticks: history
/// never shrinks, so two tags under one triple stay two forever —
/// exactly what the former full scan computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DomainTagResolution {
    Unique(u64),
    Ambiguous,
}

/// The first entry of an ordered map past `after` (`None` starts at the
/// first): the resumable cursor read every recovery phase shares.
pub(super) fn next_after<K: Ord + Copy, V>(
    map: &BTreeMap<K, V>,
    after: Option<K>,
) -> Option<(K, &V)> {
    match after {
        None => map.iter().next(),
        Some(last) => map
            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded))
            .next(),
    }
    .map(|(key, value)| (*key, value))
}

/// The first member of an ordered set past `after`.
pub(super) fn next_member_after<K: Ord + Copy>(set: &BTreeSet<K>, after: Option<K>) -> Option<K> {
    match after {
        None => set.iter().next(),
        Some(last) => set
            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded))
            .next(),
    }
    .copied()
}

/// Production domain proof: a key plus the adapter-tracked initialization
/// era, built only from actual H3 admission evidence. The only path to a
/// production [`ObjectDomain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JournalDomainProof {
    pub(super) key: JournalDomainKey,
    pub(super) era: u64,
}

impl JournalDomainProof {
    /// The proof key's bound image (B2: the unattributed row's image).
    pub(in crate::semantics_objects) fn key_image(&self) -> (u64, u64) {
        (self.key.cookie, self.key.exec)
    }
}

/// One admitted call's journal-attribution shape: the exact overlap
/// between H3's admitted facts and a staged BEGIN's wire scalars (plus
/// the image both sides bind). Original Event duration reconstructs
/// the exact retained START timestamp; physical thread and attested slot
/// distinguish same-shaped invocations. Return time stays claim-side
/// until checked against an END and advanced into its physical fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CallFingerprint {
    pub(crate) image: (u64, u64),
    pub(crate) function: u32,
    pub(crate) pid_tgid: u64,
    pub(crate) entry_ns: u64,
    pub(crate) slot: u32,
    pub(crate) session: u64,
    pub(crate) mechanism: u64,
    pub(crate) capture: u32,
    pub(crate) slot_id: u64,
    pub(crate) flags: u64,
    pub(crate) user_type: u32,
}

pub(super) fn fingerprint_matches_event(
    fingerprint: &CallFingerprint,
    event: &p11scope_ebpf_common::Event,
) -> bool {
    fingerprint.image == (event.image.task_cookie, event.image.exec_id)
        && fingerprint.pid_tgid == event.pid_tgid
        && event.duration_ns != 0
        && Some(fingerprint.entry_ns) == event.ts_ns.checked_sub(event.duration_ns)
        && fingerprint.slot == event.slot
        && fingerprint.session == event.session
        && fingerprint.mechanism == event.mechanism
        && fingerprint.capture == event.capture
        && fingerprint.slot_id == event.slot_id
        && fingerprint.flags == event.flags
        && fingerprint.user_type == event.user_type
}

impl CallFingerprint {
    /// The entry-invariant part: the words a staged BEGIN already holds
    /// exactly as the H0 return reports them.
    pub(crate) fn identity(&self) -> CallIdentity {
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
}

/// One invocation's entry-invariant identity: image, function, physical
/// thread, exact entry time, attested slot and the slot-id/flags/user-type
/// words that the return path never rewrites. Physical thread plus entry
/// time make it unique per invocation, so it keys the claim store. The
/// return-enriched words (session, mechanism, capture) are NOT part of
/// it: a BEGIN carries their entry-time values while the claim carries
/// the returned ones, and the two are checked against each other by the
/// producer's rewrite rules (`returned_words_agree`), never by equality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CallIdentity {
    pub(super) image: (u64, u64),
    pub(super) function: u32,
    pub(super) pid_tgid: u64,
    pub(super) entry_ns: u64,
    pub(super) slot: u32,
    pub(super) slot_id: u64,
    pub(super) flags: u64,
    pub(super) user_type: u32,
}

pub(crate) struct JournalAdapter {
    pub(super) limits: JournalLimits,
    pub(super) sealing: SealProgress,
    pub(super) rejections: Rejections,
    pub(super) stream: Stream,
    pub(super) voids: VoidWork,
    pub(super) audit: AuditChain,
    pub(super) diagnosis: Diagnosis,
    pub(super) staged: Staged,
    pub(super) thread_order: ThreadOrder,
    pub(super) claim_store: ClaimStore,
    pub(super) domains: Domains,
    pub(super) taint: Taint,
    /// The one shared reservation owner (N1c): H8 open begins,
    /// model pending calls, staged H9 payloads and prospective key
    /// associations all take tickets from this ledger. H9 borrows
    /// it per call through [`ledger`](Self::ledger_mut).
    pub(super) ledger: StagingLedger,
    /// Dropped last: it holds the Session producer handles.
    pub(super) session: SessionPins,
}
