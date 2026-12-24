//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! refusal_shield.rs.
use super::*;

#[test]
fn a_refusal_beside_a_fresh_peer_drops_the_refusers_own_claim() {
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: INODE,
    };
    let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
    let entry = source.by_id.pop_first().unwrap().1;
    let raw = entry.raw.clone();
    let (peer, refuser) = (ProcessViewId::for_test(0), ProcessViewId::for_test(1));
    let mut pinned = PinnedObjects::empty();
    let mut skipped = Vec::new();
    record_scanned_candidate(
        &mut pinned,
        peer,
        raw.clone(),
        Ok(entry.clone()),
        &mut skipped,
        true,
    );
    record_scanned_candidate(
        &mut pinned,
        refuser,
        raw.clone(),
        Ok(entry),
        &mut skipped,
        true,
    );
    let id = *pinned.raw_to_id.get(&raw).expect("the raw is filed");
    let claims_of = |pins: &PinnedObjects, view| {
        pins.view_claims(view)
            .map(|claims| claims.pins.clone())
            .unwrap_or_default()
    };
    assert_eq!(
        claims_of(&pinned, refuser),
        vec![id],
        "precondition: the refuser claims"
    );
    assert_eq!(
        claims_of(&pinned, peer),
        vec![id],
        "precondition: the peer claims"
    );
    record_scanned_candidate(
        &mut pinned,
        refuser,
        raw.clone(),
        refused_by_fallback(),
        &mut skipped,
        true,
    );
    assert_eq!(
        pinned.raw_to_id.get(&raw),
        Some(&id),
        "the peer keeps the raw"
    );
    assert_eq!(
        claims_of(&pinned, peer),
        vec![id],
        "the peer keeps its claim"
    );
    assert!(
        pinned.view_claims(refuser).is_none(),
        "the refuser's stale claim ends with its row: {:?}",
        pinned.view_claims(refuser)
    );
    assert!(
        !pinned
            .raw_ownership
            .get(&refuser)
            .is_some_and(|custody| custody.contains(&raw)),
        "the refuser files nothing"
    );
    // The peer retires: no stale claim holds the id past it.
    pinned.retire_view_only_if_proven_gone(peer, RetirementProof::Exited);
    assert_eq!(pinned.pinned().count(), 0, "nothing outlives the peer");
}

/// Shared-raw scrub, carried-peer site: a peer's CARRIED custody is
/// carry evidence, not proof, so it never shares a refused raw: the
/// refusal scrubs the raw as if the refuser filed it alone.
#[test]
fn a_carried_peer_row_does_not_shield_a_refused_raw() {
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: INODE,
    };
    for carried_peer in [false, true] {
        let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
        let entry = source.by_id.pop_first().unwrap().1;
        let raw = entry.raw.clone();
        let (peer, refuser) = (ProcessViewId::for_test(0), ProcessViewId::for_test(1));
        let mut pinned = PinnedObjects::empty();
        let mut skipped = Vec::new();
        record_scanned_candidate(
            &mut pinned,
            peer,
            raw.clone(),
            Ok(entry),
            &mut skipped,
            true,
        );
        if carried_peer {
            pinned.drop_view_claims(peer);
            assert_eq!(
                custody_of(&pinned, peer).map(|(generation, _)| generation),
                Some(CustodyGeneration::Carried(CarryCause::ClaimsDenied)),
                "precondition: the peer's custody is carried"
            );
        }
        record_scanned_candidate(
            &mut pinned,
            refuser,
            raw.clone(),
            refused_by_fallback(),
            &mut skipped,
            true,
        );
        assert_eq!(
            pinned.raw_to_id.contains_key(&raw),
            !carried_peer,
            "[carried_peer={carried_peer}] only a fresh peer keeps the refused raw"
        );
    }
}
