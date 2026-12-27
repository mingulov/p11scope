// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
// The library is finalized and started again.

/// Everything about a restart in one settlement, three times over: each start
/// has an object of its own under the same numbers.
#[test]
fn s2s3_three_restarts_settle_together() {
    let mut h = Hist::qualified();
    let mut made = Vec::new();
    for round in 0..4 {
        let at = round * 10;
        h.run(at + 1, init_call(), at + 2, ok());
        h.run(at + 3, open_in(slot(SLOT1)), at + 4, ok().session_out(SA));
        made.push(h.run(at + 5, create(SA), at + 6, ok().result(0, H1)));
        h.run(at + 7, call("C_Finalize"), at + 8, ok());
    }
    let effects = h.settle(38);
    let ids: std::collections::BTreeSet<_> = made
        .iter()
        .map(|call| created(&effects, *call, 0).expect("an object of this start"))
        .collect();
    assert_eq!(ids.len(), 4);
    let p = h.project();
    for id in ids {
        assert_eq!(
            view(&p, id).lifetime,
            Lifetime::AccessEnded(ObjectGap::Finalize)
        );
    }
    assert_eq!(p.gap(ObjectGap::UnseenFinalize), 0);
}

/// A call of another thread is open while the library is restarted. Whatever
/// it answers says nothing about the objects of the new start, and does not
/// take the old ones back.
#[test]
fn s2s3_call_open_across_a_restart_touches_neither_side() {
    let answers = [
        rv(CkRv::CRYPTOKI_NOT_INITIALIZED),
        rv(CkRv::SESSION_HANDLE_INVALID),
        ok().result(0, H1),
    ];
    for (case, answer) in answers.into_iter().enumerate() {
        let mut h = Hist::qualified();
        h.run(1, init_call(), 2, ok());
        h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
        let x = h.run(5, create(SA), 6, ok().result(0, H1));
        let effects = h.settle(6);
        let old = created(&effects, x, 0).unwrap();
        let open = h.begin(7, create(SA));
        h.run(8, call("C_Finalize"), 9, ok());
        h.run(10, init_call(), 11, ok());
        h.run(12, open_in(slot(SLOT1)), 13, ok().session_out(SA));
        h.settle(13);
        h.done(open, 14, answer);
        let y = h.run(15, create(SA), 16, ok().result(0, H1));
        let used = h.run(17, sign_init(SA, H1), 18, ok());
        let effects = h.settle(18);
        assert_eq!(created(&effects, open, 0), None, "case {case}");
        let new = created(&effects, y, 0).expect("created after the restart");
        let signed_with: Vec<_> = effects
            .effects
            .iter()
            .filter_map(|effect| match effect {
                ObjectEffect::Referenced { call, object, .. } if *call == used => Some(*object),
                _ => None,
            })
            .collect();
        assert_eq!(signed_with, [new], "case {case}");
        let p = h.project();
        let old = view(&p, old);
        assert_eq!(
            old.lifetime,
            Lifetime::AccessEnded(ObjectGap::Finalize),
            "case {case}"
        );
        assert_eq!(old.attribution, Attribution::Valid, "case {case}");
        assert_eq!(p.gap(ObjectGap::UnseenFinalize), 0, "case {case}");
    }
}

/// Calls made while the library is not started answer so. That is no sign of
/// an end nobody saw: the objects from before keep their history.
#[test]
fn s2s3_not_initialized_after_finalize_is_expected() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    h.run(7, call("C_Finalize"), 8, ok());
    h.run(9, call("C_Finalize"), 10, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    let effects = h.settle(10);
    let old = created(&effects, x, 0).unwrap();
    assert_eq!(view(&h.project(), old).attribution, Attribution::Valid);
    // Once it runs again, the same answer means that an end was not seen.
    h.run(11, init_call(), 12, ok());
    h.run(13, get_size(SA, H1), 14, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    h.settle(14);
    assert_eq!(h.project().gap(ObjectGap::UnseenFinalize), 1);
}

/// The history before the end had a hole. The end is seen, so the objects of
/// the new start are known again.
#[test]
fn s2s3_restart_after_a_loss_has_objects_of_its_own() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    let effects = h.settle(6);
    let old = created(&effects, x, 0).unwrap();
    h.model
        .invalidate(AffectedScope::Capture, ObjectGap::OutcomeLost, &mut h.ledger);
    h.rebootstrap(0, 7);
    h.run(8, call("C_Finalize"), 9, ok());
    h.run(10, init_call(), 11, ok());
    h.run(12, open_in(slot(SLOT1)), 13, ok().session_out(SA));
    let y = h.run(14, create(SA), 15, ok().result(0, H1));
    let effects = h.settle(15);
    let new = created(&effects, y, 0).expect("known again");
    assert_ne!(new, old);
}

/// The second end of a library is not seen, only the answer after it. The
/// second start came after a loss, so the model did not take it as a proven
/// start, or it began before the first end. The library ran all the same:
/// nothing from the second run stays open.
#[test]
fn s2s3_unseen_end_of_an_unproven_start_ends_its_objects() {
    for lost_before in [true, false] {
        let mut h = Hist::qualified();
        h.run(1, init_call(), 2, ok());
        h.settle(2);
        if lost_before {
            h.model
                .invalidate(AffectedScope::Capture, ObjectGap::OutcomeLost, &mut h.ledger);
            h.rebootstrap(0, 3);
            h.run(4, call("C_Finalize"), 5, ok());
            h.run(6, init_call(), 7, ok());
        } else {
            let start = h.begin(4, init_call());
            h.run(5, call("C_Finalize"), 6, ok());
            h.done(start, 7, ok());
        }
        h.run(8, open_in(slot(SLOT1)), 9, ok().session_out(SA));
        let made = h.run(10, create(SA), 11, ok().result(0, H1));
        let effects = h.settle(11);
        let second = created(&effects, made, 0).expect("an object of the second run");
        assert_eq!(view(&h.project(), second).lifetime, Lifetime::Live);
        h.run(12, get_size(SA, H1), 13, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
        h.settle(13);
        let p = h.project();
        assert_eq!(p.gap(ObjectGap::UnseenFinalize), 1, "{lost_before}");
        assert_ne!(view(&p, second).lifetime, Lifetime::Live, "{lost_before}");
        assert!(p.sessions.iter().all(|s| s.state != SessionState::Live));
    }
}

/// Which later answers show that a finalized library runs again, although its
/// start was not seen.
#[test]
fn s2s3_signs_of_a_running_library_after_its_end() {
    let signs = [
        (init_call(), rv(CkRv::CRYPTOKI_ALREADY_INITIALIZED), 1),
        (open_in(slot(SLOT1)), ok().session_out(SA), 1),
        (init_call(), rv(CkRv::GENERAL_ERROR), 0),
        (get_size(SA, H1), rv(CkRv::CRYPTOKI_NOT_INITIALIZED), 0),
    ];
    for (case, (sign, answer, unseen)) in signs.into_iter().enumerate() {
        let mut h = Hist::qualified();
        h.run(1, init_call(), 2, ok());
        h.run(3, call("C_Finalize"), 4, ok());
        h.run(5, sign, 6, answer);
        h.run(7, get_size(SA, H1), 8, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
        h.settle(8);
        let gap = h.project().gap(ObjectGap::UnseenFinalize);
        assert_eq!(gap, unseen, "case {case}");
    }
}

/// A loss after the end may hide a new start, so the answer "not
/// initialized" is no longer explained by the end that was seen.
#[test]
fn s2s3_loss_after_the_end_may_hide_a_start() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.run(3, call("C_Finalize"), 4, ok());
    h.settle(4);
    h.model
        .invalidate(AffectedScope::Capture, ObjectGap::OutcomeLost, &mut h.ledger);
    h.run(5, get_size(SA, H1), 6, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    h.settle(6);
    assert_eq!(h.project().gap(ObjectGap::UnseenFinalize), 1);
}

/// One thread ends the library while another still starts it: the end returns
/// last and counts.
#[test]
fn s2s3_end_that_began_before_the_start_still_ends() {
    let mut h = Hist::qualified();
    let start = h.begin(1, init_call());
    let end = h.begin(2, call("C_Finalize"));
    h.done(start, 3, ok());
    h.run(4, open_in(slot(SLOT1)), 5, ok().session_out(SA));
    h.done(end, 6, ok());
    h.run(7, get_size(SA, H1), 8, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    h.settle(8);
    let p = h.project();
    assert!(p.sessions.iter().all(|s| s.state != SessionState::Live));
    assert_eq!(p.gap(ObjectGap::UnseenFinalize), 0);
}
