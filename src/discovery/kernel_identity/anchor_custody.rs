//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/kernel_identity.rs
//!
//! Anchor exclusions, custody caps and the examined anchor custody.

use super::*;

/// A bounded snapshot of capture-retained files that must not be mapped by
/// identity acceleration. These keys only exclude work: collisions can lose
/// acceleration, never establish file identity or admission authority.
#[derive(Debug, Default)]
pub(crate) struct KernelAnchorExclusions {
    pub(super) keys: BTreeSet<ObjectKey>,
    pub(super) files: BTreeMap<StatFileId, Arc<File>>,
    pub(super) unavailable: bool,
}

impl KernelAnchorExclusions {
    pub(crate) fn from_targets<'a>(
        targets: impl IntoIterator<Item = &'a RetainedInventoryTarget>,
    ) -> Self {
        let mut result = Self::default();
        #[expect(
            clippy::disallowed_methods,
            reason = "a number too many only makes the work slower"
        )]
        for target in targets {
            result.keys.insert(target.object_key());
            let file = target.retirement_lease();
            match file.metadata() {
                Ok(metadata) => {
                    result
                        .files
                        .entry(StatFileId::from_word(metadata.dev(), metadata.ino()))
                        .or_insert(file);
                }
                Err(_) => result.unavailable = true,
            }
        }
        result
    }

    pub(crate) fn excludes(&self, keys: &BTreeSet<ObjectKey>, file: &File) -> bool {
        !self.keys.is_empty()
            && (self.unavailable
                || keys.iter().any(|key| self.keys.contains(key))
                || file.metadata().map_or(true, |metadata| {
                    self.files
                        .contains_key(&StatFileId::from_word(metadata.dev(), metadata.ino()))
                }))
    }
}

pub(crate) const EXAMINED_ANCHOR_CAP: usize = 512;

pub(crate) const TOTAL_ANCHOR_CAP: usize = 1024;

/// An anchor is never taken below this many descriptors of headroom.
pub(super) const CUSTODY_TAKE_FLOOR: usize = 3;

/// Descriptors one deep-scan offer can hold beyond the retained custody
/// anchors and the offered file itself: the member view pin (one pidfd at
/// most), the /proc mem handle (one at most) and the mount-table cache
/// file (one at most). Completed members' provider pins are the
/// cross-member term — they stay open until bind_collection — and the
/// per-scan census (`begin_scan` invalidates the cache) counts them at
/// each member's start, so within one scan only transients vary. Deep
/// scans run serially on one thread while shard and confirmation workers
/// only exist past the reconcile census, so no other thread grows the
/// observer's descriptor table between two offers; the remaining slack
/// absorbs platform and test-double variance.
pub(super) const CUSTODY_TRANSIENT_MARGIN: usize = 16;

/// Ledger takes need this much estimated headroom: the unchanged take
/// floor plus the full transient margin, so a cached census still refuses
/// before the true headroom can reach the floor. With the pinned term
/// counted at each scan start, the line tolerates transient_delta ≤ 17
/// within one scan (take line 19, minus the take floor 3, plus back the
/// double-counted offered file). Below this line the offer re-takes the
/// strict census and obeys it exactly, as before.
pub(super) const CUSTODY_LEDGER_TAKE_LINE: usize = CUSTODY_TAKE_FLOOR + CUSTODY_TRANSIENT_MARGIN;

/// One shared per-pass count of actual proof target runs: whole-system
/// segment batches and per-PID promotion packets, including failed runs.
/// Anchor setup and the one-time eligibility probe are not target attempts.
pub(crate) const MAX_TARGET_ATTEMPTS_PER_PASS: u32 = 3;

/// Provisional automatic whole-system threshold: proof-needing PIDs inside
/// one resource-bounded segment. Named and internal, with deterministic
/// injection for tests, never a public tuning option. Neither this value
/// nor any latency is a validated production crossover.
pub(crate) const AUTO_KERNEL_PROOF_PID_THRESHOLD: usize = 2_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnchorDeny {
    FdHeadroom,
    /// The offer's FD census overran its budget (host scheduling
    /// stall): this offer alone is refused and the member retries
    /// next pass; custody stays open and later offers re-take the
    /// census, unlike hard census failures that close it.
    CensusTimeout,
    AnchorCap,
    AnchorNotInstalled,
    CaptureWatched,
}

/// Cached per-candidate rank: most callers first, then key, then
/// ordinal. Ranks are immutable (the caller map is fixed at
/// construction), so the at-cap search compares cached ranks instead of
/// re-evaluating every candidate per offer.
pub(super) type CandidateRank = (Reverse<usize>, ObjectKey, u64);

pub(crate) struct ExaminedCustody {
    pub(crate) owner: ReservationOwner,
    pub(super) candidates: Vec<HeldExaminedObject>,
    pub(super) ranks: Vec<CandidateRank>,
    pub(super) worst: Option<usize>,
    pub(super) callers: BTreeMap<ObjectKey, usize>,
    pub(super) missing: BTreeMap<(u64, ObjectKey), AnchorDeny>,
    pub(super) next_scan: u64,
    pub(super) ordinal: u64,
    pub(super) cap: usize,
    pub(super) failed: bool,
    pub(super) census_headroom: Option<usize>,
    pub(super) census_held: usize,
    #[cfg(test)]
    pub(super) rank_evals: std::cell::Cell<usize>,
    /// The census a test poses for every offer (see
    /// [`ExaminedCustody::pose_census_for_test`]).
    #[cfg(test)]
    posed_census: Option<SegmentPolicy>,
}

impl ExaminedCustody {
    pub(crate) fn new(owner: ReservationOwner, callers: BTreeMap<ObjectKey, usize>) -> Self {
        let cap = owner.examined_capacity().min(EXAMINED_ANCHOR_CAP);
        Self {
            owner,
            candidates: Vec::new(),
            ranks: Vec::new(),
            worst: None,
            callers,
            missing: BTreeMap::new(),
            next_scan: 0,
            ordinal: 0,
            cap,
            failed: false,
            census_headroom: None,
            census_held: 0,
            #[cfg(test)]
            rank_evals: std::cell::Cell::new(0),
            #[cfg(test)]
            posed_census: None,
        }
    }

    pub(crate) fn begin_scan(&mut self) -> u64 {
        // A cached census must not cross a scan boundary: completed
        // members keep their provider pins open until bind_collection,
        // so each member's first offer re-takes the strict census and
        // counts all previously completed members' pins. Within one
        // member the untracked delta stays ~1 (mounts 0→1; view/mem
        // fixed; pins land after that member's offers), covered 16× by
        // the margin below.
        self.census_headroom = None;
        self.next_scan += 1;
        self.next_scan
    }

    pub(crate) fn offer(
        &mut self,
        scan: u64,
        examined: ExaminedObject,
        file: File,
        enclosing: impl FnMut() -> bool,
    ) -> bool {
        #[cfg(test)]
        if let Some(policy) = self.posed_census {
            return self.offer_with_census(scan, examined, file, || Ok(policy));
        }
        self.offer_with_census(scan, examined, file, || {
            SegmentPolicy::try_snapshot_typed(0, 0, enclosing)
        })
    }

    /// Why one offer was refused, if it was: the witness reads this
    /// after a refused offer to report a timeout stage instead of a
    /// pressure stage. `None` when the offer was admitted.
    pub(crate) fn deny_for(&self, scan: u64, key: ObjectKey) -> Option<AnchorDeny> {
        self.missing.get(&(scan, key)).copied()
    }

    pub(super) fn fail(&mut self) {
        self.failed = true;
        for held in self.candidates.drain(..) {
            self.missing
                .insert((held.scan, held.examined.key), AnchorDeny::FdHeadroom);
        }
        self.ranks.clear();
        self.worst = None;
    }

    pub(crate) fn close(&mut self) {
        self.fail();
    }

    pub(crate) fn failed(&self) -> bool {
        self.failed
    }

    pub(super) fn rank(&self, key: ObjectKey, ordinal: u64) -> CandidateRank {
        #[cfg(test)]
        self.rank_evals.set(self.rank_evals.get() + 1);
        (
            Reverse(self.callers.get(&key).copied().unwrap_or(0)),
            key,
            ordinal,
        )
    }

    /// Index of the worst-ranked live candidate, rescanned lazily over
    /// cached ranks. Ranks are unique (ordinals are), so the argmax
    /// matches the old linear search exactly.
    pub(super) fn worst_index(&mut self) -> Option<usize> {
        debug_assert_eq!(self.candidates.len(), self.ranks.len());
        if self.worst.is_none() && !self.ranks.is_empty() {
            self.worst = self
                .ranks
                .iter()
                .enumerate()
                .max_by_key(|(_, rank)| *rank)
                .map(|(index, _)| index);
        }
        self.worst
    }

    pub(super) fn offer_with_census(
        &mut self,
        scan: u64,
        examined: ExaminedObject,
        file: File,
        census: impl FnOnce() -> Result<SegmentPolicy, CensusError>,
    ) -> bool {
        if self.failed || self.owner.examined_capacity() == 0 {
            self.missing
                .insert((scan, examined.key), AnchorDeny::FdHeadroom);
            return false;
        }
        let ordinal = self.ordinal;
        self.ordinal = self.ordinal.saturating_add(1);
        let new_rank = self.rank(examined.key, ordinal);
        let replace = if self.candidates.len() >= self.cap {
            self.worst_index()
                .filter(|index| new_rank < self.ranks[*index])
        } else {
            None
        };
        if self.candidates.len() >= self.cap && replace.is_none() {
            self.missing
                .insert((scan, examined.key), AnchorDeny::AnchorCap);
            return false;
        }
        // One strict census per scan plus a local ledger: within one scan
        // the only descriptors custody retains between offers are the
        // held anchors, so the cached headroom minus their growth (and
        // the still-open offered file) can only overstate consumption
        // once scan transients are covered by the take line. Completed
        // members' pins are re-counted by the per-scan census at each
        // member's first offer. A ledger below the line, or no cached
        // census yet, re-takes the strict census and obeys it exactly.
        // Replacements keep the count, discards shrink it (saturating:
        // freed anchors only make the ledger pessimistic).
        let ledger_covers = self.census_headroom.is_some_and(|cached| {
            let grown = self.candidates.len().saturating_sub(self.census_held);
            let estimate = cached.saturating_sub(grown).saturating_sub(1);
            estimate >= CUSTODY_LEDGER_TAKE_LINE
        });
        if !ledger_covers {
            match census() {
                Err(CensusError::Timeout) => {
                    // A stalled census is a scheduling transient, not FD
                    // exhaustion: refuse this offer alone (the member
                    // retries next pass) and keep custody open. No cache
                    // update, so the next offer re-takes the census.
                    self.missing
                        .insert((scan, examined.key), AnchorDeny::CensusTimeout);
                    return false;
                }
                Err(CensusError::Unavailable(_)) => {
                    self.fail();
                    self.missing
                        .insert((scan, examined.key), AnchorDeny::FdHeadroom);
                    return false;
                }
                Ok(policy) => {
                    self.census_headroom = Some(policy.headroom);
                    self.census_held = self.candidates.len();
                    if policy.headroom < CUSTODY_TAKE_FLOOR {
                        self.missing
                            .insert((scan, examined.key), AnchorDeny::FdHeadroom);
                        return false;
                    }
                }
            }
        }
        if let Some(index) = replace {
            let removed = self.candidates.remove(index);
            self.ranks.remove(index);
            self.worst = None;
            self.missing
                .insert((removed.scan, removed.examined.key), AnchorDeny::AnchorCap);
            drop(removed); // Actual FD closes before acquiring its replacement lease.
        }
        let lease = match self.owner.examined() {
            Ok(lease) => lease,
            Err(_) => {
                self.missing
                    .insert((scan, examined.key), AnchorDeny::FdHeadroom);
                return false;
            }
        };
        self.candidates.push(HeldExaminedObject {
            scan,
            ordinal,
            examined,
            file,
            _lease: lease,
        });
        self.ranks.push(new_rank);
        self.worst = None;
        true
    }

    pub(crate) fn discard_scan(&mut self, scan: u64) {
        // Paired removal keeps ranks aligned with candidates.
        for index in (0..self.candidates.len()).rev() {
            if self.candidates[index].scan == scan {
                self.candidates.remove(index);
                self.ranks.remove(index);
            }
        }
        self.worst = None;
        self.missing
            .retain(|(missing_scan, _), _| *missing_scan != scan);
    }

    #[cfg(test)]
    pub(crate) fn rank_evals_for_test(&self) -> usize {
        self.rank_evals.get()
    }

    #[cfg(test)]
    pub(crate) fn file_for_test(&self, scan: u64) -> Option<&File> {
        self.candidates
            .iter()
            .find(|candidate| candidate.scan == scan)
            .map(|candidate| &candidate.file)
    }

    /// Poses the descriptor census for the offers a scan makes itself. The
    /// real census has a wall-time budget and reads this process's own
    /// descriptor table, so a test of what happens to an offered file must
    /// not depend on either.
    #[cfg(test)]
    pub(crate) fn pose_census_for_test(&mut self, policy: SegmentPolicy) {
        self.posed_census = Some(policy);
    }

    #[cfg(test)]
    pub(crate) fn offer_for_test(
        &mut self,
        scan: u64,
        examined: ExaminedObject,
        file: File,
    ) -> bool {
        self.offer_with_census(scan, examined, file, || {
            Ok(SegmentPolicy::from_headroom(16, 0, 0))
        })
    }

    pub(crate) fn reconcile(&mut self, policy: SegmentPolicy) -> Result<(), String> {
        if let Err(error) = self.owner.reconcile(policy) {
            self.fail();
            return Err(lease_refusal(error));
        }
        Ok(())
    }

    pub(crate) fn reconcile_census(
        &mut self,
        census: Result<SegmentPolicy, String>,
    ) -> Result<(), String> {
        match census {
            Ok(policy) if !self.failed => self.reconcile(policy),
            _ => {
                self.fail();
                Err(super::super::sweep_attribution::FD_CENSUS_REASON.into())
            }
        }
    }
}

pub(super) enum AnchorFile<'p> {
    Pinned {
        id: PinnedObjectId,
        file: Arc<File>,
        /// The pins the ids belong to stay as they are for the whole pass.
        pins: std::marker::PhantomData<&'p PinnedObjects>,
    },
    Examined(HeldExaminedObject),
}

impl AnchorFile<'_> {
    pub(super) fn file(&self) -> &File {
        match self {
            Self::Pinned { file, .. } => file,
            Self::Examined(held) => &held.file,
        }
    }
}
