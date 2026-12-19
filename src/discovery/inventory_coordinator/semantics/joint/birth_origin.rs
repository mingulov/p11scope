//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics/joint.rs
//! Associate only admissions proved at an exact original H0 collection.

use super::{BirthRefusal, CallerId, DeferredBirth, RawQuantumRefusal};
use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity;

type BirthImageRouter = ((u64, u64), u64);

pub(super) struct BirthAssociation {
    pub(super) image_router: BirthImageRouter,
    pub(super) quantum: RawQuantumIdentity,
    pub(super) current: usize,
    pub(super) entry: Option<usize>,
    pub(super) matched_sibling: bool,
    // Only the group's first link holds its finite refusal. Publish it
    // after the registration plan releases the original staging index.
    pub(super) refusal: Option<(Option<CallerId>, BirthRefusal)>,
    // The deferred re-offer for a re-offered refusal, captured while
    // its receipt still sits at `current`.
    pub(super) deferred: Option<DeferredBirth>,
}

impl BirthAssociation {
    fn origin_key(&self) -> (BirthImageRouter, RawQuantumIdentity) {
        (self.image_router, self.quantum)
    }
}

/// A refresh stash can deliver older H0 receipts beside a new tick.
/// Validate ambiguity at the exact raw origin, then keep at most one
/// admissible origin per image/router. This indexes already-checked
/// admissions; it neither claims their proof nor creates custody.
pub(super) fn associate_birth_origins(
    association: &mut [BirthAssociation],
    inputs: impl Iterator<Item = (usize, BirthImageRouter, RawQuantumIdentity)>,
) -> Result<(), RawQuantumRefusal> {
    association.sort_unstable_by_key(BirthAssociation::origin_key);
    if association
        .windows(2)
        .any(|pair| pair[0].origin_key() == pair[1].origin_key())
    {
        return Err(RawQuantumRefusal::Admission);
    }
    for (at, image_router, origin) in inputs {
        if let Ok(index) =
            association.binary_search_by_key(&(image_router, origin), BirthAssociation::origin_key)
        {
            association[index].entry.get_or_insert(at);
        }
    }
    // The sorted, precharged association slice is visited in
    // disjoint ranges. Neither range walk follows live registry state.
    let mut first = 0;
    while first < association.len() {
        let mut end = first + 1;
        while end < association.len()
            && association[end].image_router == association[first].image_router
        {
            end += 1;
        }
        let same = &mut association[first..end];
        let matches = same.iter().filter(|link| link.entry.is_some()).count();
        // A repeated key needs exactly one admissible original. No
        // match cannot authorize several independent birth re-offers.
        if same.len() > 1 && matches != 1 {
            return Err(RawQuantumRefusal::Admission);
        }
        if matches == 1 {
            for link in same.iter_mut().filter(|link| link.entry.is_none()) {
                link.matched_sibling = true;
            }
        }
        first = end;
    }
    Ok(())
}

pub(super) fn may_reoffer_unmatched_receipt(links: &[BirthAssociation]) -> bool {
    !links.iter().any(|link| link.matched_sibling)
}

#[cfg(test)]
mod birth_origin_association_tests {
    use super::{
        BirthAssociation, BirthImageRouter, RawQuantumIdentity, RawQuantumRefusal,
        associate_birth_origins, may_reoffer_unmatched_receipt,
    };

    const IMAGE_ROUTER: BirthImageRouter = ((7, 3), 9);

    fn receipt(index: usize, quantum: u64) -> BirthAssociation {
        BirthAssociation {
            image_router: IMAGE_ROUTER,
            quantum: RawQuantumIdentity::scripted(quantum),
            current: index,
            entry: None,
            matched_sibling: false,
            refusal: None,
            deferred: None,
        }
    }

    #[test]
    fn retained_birth_uses_only_its_exact_original_in_a_mixed_tick() {
        let mut receipts = [receipt(0, 8), receipt(1, 7)];
        associate_birth_origins(
            &mut receipts,
            [
                (0, IMAGE_ROUTER, RawQuantumIdentity::scripted(7)),
                (1, IMAGE_ROUTER, RawQuantumIdentity::scripted(7)),
                (2, ((7, 4), 9), RawQuantumIdentity::scripted(8)),
                (3, IMAGE_ROUTER, RawQuantumIdentity::scripted(9)),
            ]
            .into_iter(),
        )
        .expect("one exact origin must not be vetoed by unmatched receipts");
        assert_eq!((receipts[0].current, receipts[0].entry), (1, Some(0)));
        assert_eq!((receipts[1].current, receipts[1].entry), (0, None));
        assert!(!receipts[0].matched_sibling);
        assert!(
            receipts[1].matched_sibling,
            "an unmatched sibling cannot evict the uniquely matched feed"
        );
    }

    #[test]
    fn a_stale_partition_sibling_cannot_reoffer_the_whole_receipt() {
        let other_router = ((7, 3), 12);
        let fixture = || {
            let mut other = receipt(0, 8);
            other.image_router = other_router;
            [receipt(0, 8), other, receipt(1, 7)]
        };
        let mut receipts = fixture();
        associate_birth_origins(
            &mut receipts,
            [(0, IMAGE_ROUTER, RawQuantumIdentity::scripted(7))].into_iter(),
        )
        .expect("one exact origin");
        assert_eq!((receipts[1].current, receipts[2].current), (0, 0));
        assert!(receipts[1].matched_sibling);
        assert!(!receipts[2].matched_sibling);
        assert!(!may_reoffer_unmatched_receipt(&receipts[1..]));

        // The genuinely matched different router still has its own
        // candidate: only an unmatched receipt consults the retry guard.
        let mut receipts = fixture();
        associate_birth_origins(
            &mut receipts,
            [
                (0, IMAGE_ROUTER, RawQuantumIdentity::scripted(7)),
                (1, other_router, RawQuantumIdentity::scripted(8)),
            ]
            .into_iter(),
        )
        .expect("distinct routers retain their own exact origin");
        assert_eq!(receipts[2].entry, Some(1));
    }

    #[test]
    fn repeated_unmatched_origins_do_not_open_two_reoffers() {
        let mut receipts = [receipt(0, 7), receipt(1, 8)];
        assert!(matches!(
            associate_birth_origins(&mut receipts, std::iter::empty()),
            Err(RawQuantumRefusal::Admission)
        ));
        let mut single = [receipt(0, 7)];
        associate_birth_origins(&mut single, std::iter::empty())
            .expect("preserve the existing single no-admission retry");
        assert!(!single[0].matched_sibling);
    }

    #[test]
    fn exact_duplicates_or_two_admissible_origins_are_not_birth_authority() {
        for quanta in [[7, 7], [7, 8]] {
            let mut receipts = [receipt(0, quanta[0]), receipt(1, quanta[1])];
            assert!(matches!(
                associate_birth_origins(
                    &mut receipts,
                    [
                        (0, IMAGE_ROUTER, RawQuantumIdentity::scripted(7)),
                        (1, IMAGE_ROUTER, RawQuantumIdentity::scripted(8))
                    ]
                    .into_iter(),
                ),
                Err(RawQuantumRefusal::Admission)
            ));
        }
    }
}
