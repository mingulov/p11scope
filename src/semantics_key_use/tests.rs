//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_key_use.rs

use super::*;
use crate::semantics_objects::journal::{BirthKind, JournalDomainProof};

fn proof(cookie: u64, incarnation: u32, era: u64) -> JournalDomainProof {
    JournalDomainProof::scripted_for_test(cookie, 0, 0, 0, 0, incarnation, era)
}

fn receipt(proof: JournalDomainProof) -> BootstrapReceipt {
    BootstrapReceipt::scripted(proof, BirthKind::AttachObserved, 7, 0)
}

fn fallen_back(old: BootstrapReceipt) -> JointStaging {
    let mut feed = JointStaging::select_s1_only();
    feed.selected_receipt = Some(old);
    feed.degraded_window = Some(DegradedWindow::Fallback);
    feed.segment_resumable = false;
    feed
}

/// The association refuses early exactly the births the drain
/// would refuse as segment-unresumable: same-domain births onto
/// a fallback-closed proof-destroyed segment. Everything else
/// proceeds to the drain's own decision.
#[test]
fn reselect_segment_doomed_names_only_drain_refused_births() {
    let old_proof = proof(71, 3, 9);
    let old = receipt(old_proof);
    // Same proof lineage onto a destroyed segment: doomed.
    let feed = fallen_back(old);
    assert!(feed.reselect_segment_doomed(&old_proof));
    // A superseding incarnation reseeds past the destroyed
    // segment: allowed.
    let feed = fallen_back(old);
    assert!(!feed.reselect_segment_doomed(&proof(71, 4, 9)));
    // A foreign lineage refuses Foreign at the drain, not
    // segment: allowed here.
    let feed = fallen_back(old);
    assert!(!feed.reselect_segment_doomed(&proof(72, 3, 9)));
    // Same incarnation but another era is another domain (also
    // Foreign at the drain): allowed here.
    let feed = fallen_back(old);
    assert!(!feed.reselect_segment_doomed(&proof(71, 3, 10)));
    // A loss-closed segment reseeds: allowed.
    let mut feed = fallen_back(old);
    feed.degraded_window = Some(DegradedWindow::Loss);
    assert!(!feed.reselect_segment_doomed(&old_proof));
    // A resumable fallback segment reseeds: allowed.
    let mut feed = fallen_back(old);
    feed.segment_resumable = true;
    assert!(!feed.reselect_segment_doomed(&old_proof));
    // No selected receipt: nothing to reseed onto (the drain
    // refuses NoSegment instead): allowed here.
    let mut feed = fallen_back(old);
    feed.selected_receipt = None;
    assert!(!feed.reselect_segment_doomed(&old_proof));
    // No degraded window (pristine feed): allowed.
    let mut feed = fallen_back(old);
    feed.degraded_window = None;
    assert!(!feed.reselect_segment_doomed(&old_proof));
    // A cooling feed is not reseedable yet (the drain refuses
    // NoSegment instead): allowed here.
    let mut feed = fallen_back(old);
    feed.reseeded_cooldown = 3;
    assert!(!feed.reselect_segment_doomed(&old_proof));
}

/// The association refuses early exactly the births the reseed
/// arm would refuse as stuck-barred: a superseding fresh proof
/// onto a stuck-degraded feed. Same-proof retries, unbarred
/// feeds, foreign lineages and segment-doomed births all proceed
/// (the arm decides those). The probe omits the arm's cut checks
/// (NoProgress/BelowFence) by design: the birth cut is not
/// available pre-consume, and the bar blocks the arm however
/// stale the cut is — in the double-blocked corner the probe
/// names the bar where the arm would name the cut, and both
/// blockers are real.
#[test]
fn reseed_stuck_barred_names_only_barred_reseeds() {
    fn barred(old: BootstrapReceipt) -> JointStaging {
        let mut feed = JointStaging::select_s1_only();
        feed.selected_receipt = Some(old);
        feed.degraded_window = Some(DegradedWindow::Loss);
        feed.segment_resumable = false;
        feed.fresh_reseed_barred = true;
        feed
    }
    let old_proof = proof(71, 3, 9);
    let old = receipt(old_proof);
    // Fresh proof onto a stuck-degraded feed: barred.
    let feed = barred(old);
    assert!(feed.reseed_stuck_barred(&proof(71, 4, 9)));
    // Same proof retries past the bar (F6 narrowness): allowed.
    let feed = barred(old);
    assert!(!feed.reseed_stuck_barred(&old_proof));
    // Unbarred feed: allowed.
    let mut feed = barred(old);
    feed.fresh_reseed_barred = false;
    assert!(!feed.reseed_stuck_barred(&proof(71, 4, 9)));
    // A foreign lineage refuses Foreign at the arm, not barred:
    // allowed here.
    let feed = barred(old);
    assert!(!feed.reseed_stuck_barred(&proof(72, 4, 9)));
    // Same incarnation but another era is another domain (also
    // Foreign at the arm): allowed here.
    let feed = barred(old);
    assert!(!feed.reseed_stuck_barred(&proof(71, 3, 10)));
    // A fallback-closed proof-destroyed segment refuses Segment
    // at the arm (same proof), not barred: allowed here.
    let mut feed = barred(old);
    feed.degraded_window = Some(DegradedWindow::Fallback);
    assert!(!feed.reseed_stuck_barred(&old_proof));
    // ...while a superseding incarnation bypasses the segment
    // doom and reaches the bar: barred.
    let mut feed = barred(old);
    feed.degraded_window = Some(DegradedWindow::Fallback);
    assert!(feed.reseed_stuck_barred(&proof(71, 4, 9)));
    // No selected receipt: nothing to reseed onto (the arm
    // refuses NoSegment instead): allowed here.
    let mut feed = barred(old);
    feed.selected_receipt = None;
    assert!(!feed.reseed_stuck_barred(&proof(71, 4, 9)));
    // No degraded window (pristine feed): allowed.
    let mut feed = barred(old);
    feed.degraded_window = None;
    assert!(!feed.reseed_stuck_barred(&proof(71, 4, 9)));
    // A cooling feed is not reseedable yet (the arm refuses
    // NoSegment instead): allowed here.
    let mut feed = barred(old);
    feed.reseeded_cooldown = 3;
    assert!(!feed.reseed_stuck_barred(&proof(71, 4, 9)));
}

/// RED twin (stuck bar recovery): the bar lifts on fresh proof of
/// health alone — a served cooldown plus a healthy session — with
/// no void, and only then. Each blocker alone keeps it.
#[test]
fn stuck_bar_lifts_after_cooldown_and_health_without_a_void() {
    fn barred(old: BootstrapReceipt) -> JointStaging {
        let mut feed = JointStaging::select_s1_only();
        feed.selected_receipt = Some(old);
        feed.degraded_window = Some(DegradedWindow::Loss);
        feed.fresh_reseed_barred = true;
        feed
    }
    let old = receipt(proof(71, 3, 9));
    let fresh = proof(71, 4, 9);
    // Cooling: kept, healthy or not.
    let mut feed = barred(old);
    feed.reseeded_cooldown = 1;
    assert!(!feed.lift_settled_stuck_bar(true));
    assert!(!feed.lift_settled_stuck_bar(false));
    // Served, but the session is still unhealthy: kept.
    feed.tick_reseed_cooldown();
    assert!(!feed.lift_settled_stuck_bar(false));
    assert!(feed.reseed_stuck_barred(&fresh), "still barred");
    // Served and healthy: lifted, once.
    assert!(feed.lift_settled_stuck_bar(true));
    assert!(!feed.lift_settled_stuck_bar(true), "lifts once");
    assert!(!feed.reseed_stuck_barred(&fresh), "the fresh proof reseeds");
    assert!(!feed.fresh_reseed_barred);
    // An unbarred feed reports no lift.
    let mut feed = barred(old);
    feed.fresh_reseed_barred = false;
    assert!(!feed.lift_settled_stuck_bar(true));
}

/// Flowing heads never trip the stuck backstop: a head that
/// seals (pops) with a new head behind it resets the streak,
/// and drained staging resets it too — only the SAME
/// unconsumed head across the TTL expires. Kills the
/// never-reset mutant.
#[test]
fn flowing_backlog_heads_never_expire() {
    fn head(position: u64) -> StagedCall {
        StagedCall {
            facts: SemanticCall {
                function: "C_Sign".into(),
                ..SemanticCall::default()
            },
            origin: EffectOrigin {
                function: "C_Sign".into(),
                session: 7,
                ts_ns: 0,
            },
            position,
            resource_native: None,
            resource_origin: None,
            original_invocation: None,
        }
    }
    let mut feed = JointStaging::select_s1_only();
    feed.staged.push_back(head(41));
    for _ in 0..BACKLOG_HEAD_STUCK_TTL_PASSES {
        feed.tick_backlog_stuck();
    }
    assert_eq!(
        feed.backlog_head_stuck(),
        BACKLOG_HEAD_STUCK_TTL_PASSES - 1,
        "the first tick arms the streak at zero"
    );
    // The head seals and the next head stages: progress.
    feed.staged.take_proved();
    feed.staged.push_back(head(42));
    for _ in 0..BACKLOG_HEAD_STUCK_TTL_PASSES {
        feed.tick_backlog_stuck();
    }
    assert_eq!(
        feed.backlog_head_stuck(),
        BACKLOG_HEAD_STUCK_TTL_PASSES - 1,
        "a changed head restarts the streak"
    );
    assert!(
        feed.take_expired_backlog_head().is_none(),
        "flowing heads never expire"
    );
    assert_eq!(feed.staged.len(), 1, "nothing disposed");
    // Drained staging resets as well.
    feed.staged.take_proved();
    feed.tick_backlog_stuck();
    assert_eq!(feed.backlog_head_stuck(), 0, "drained staging resets");
}

#[test]
fn a_history_that_ended_for_good_asks_for_one_fence() {
    use crate::semantics_objects::journal::JournalGap::*;
    let gaps = [
        FaultChanged,
        FaultUnreadable,
        FaultSaturated,
        Malformed,
        CounterUnprovable,
        ResourceUnavailable,
        H3Pending,
        H3Loss,
        AdapterInvalidated,
        DomainTainted,
        ImageTainted,
        FrontierRegression,
        BootstrapMismatch,
        BoundNotReady,
        ModelRefused,
        DomainEnded,
        ClosureStale,
        Stopped,
        DrainMismatch,
        H3Exhausted,
        Discarded,
        CutExhausted,
        ClaimUnmatched,
        IngestBreakLoss,
        PregrantNonAdmission,
        PregrantRawLoss,
    ];
    // Exhaustive: a new gap variant must join the table.
    for gap in gaps {
        match gap {
            FaultChanged | FaultUnreadable | FaultSaturated | Malformed | CounterUnprovable
            | ResourceUnavailable | H3Pending | H3Loss | AdapterInvalidated | DomainTainted
            | ImageTainted | FrontierRegression | BootstrapMismatch | BoundNotReady
            | ModelRefused | DomainEnded | ClosureStale | Stopped | DrainMismatch | H3Exhausted
            | Discarded | CutExhausted | ClaimUnmatched | IngestBreakLoss
            | PregrantNonAdmission | PregrantRawLoss => {}
        }
    }
    let asks = |loss| {
        gaps.iter()
            .copied()
            .filter(|gap| {
                let mut feed = JointStaging::select_s1_only();
                feed.close_segment(loss, segment_resumable_after(*gap), None);
                let asks = feed.take_unfenced_end().is_some();
                assert!(feed.take_unfenced_end().is_none(), "one end, one fence");
                asks
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        asks(false),
        vec![
            FaultChanged,
            FaultUnreadable,
            FaultSaturated,
            AdapterInvalidated,
            DomainTainted,
            ImageTainted,
            BootstrapMismatch,
            DomainEnded,
            Stopped,
        ],
        "a fallback asks exactly on the gaps no history goes on after"
    );
    assert_eq!(
        asks(true),
        vec![],
        "the void of a loss fences the key itself"
    );
}

/// A call that did not wait ends the history as well, for every receipt of the
/// same birth, until another birth begins a new one.
#[test]
fn a_doubt_about_the_handles_ends_with_a_new_history() {
    let returned = |function: &str| SemanticCall {
        function: function.into(),
        ..SemanticCall::default()
    };
    let old = receipt(proof(1, 1, 1));
    let mut feed = JointStaging::select_joint(Some(&old));
    feed.close_segment(false, true, None);
    feed.note_lost_beginning(&returned("C_SignInit"), 5);
    assert!(feed.take_unfenced_end().is_none());
    assert!(feed.segment_resumable);
    feed.note_lost_beginning(&returned("C_DestroyObject"), 6);
    let end = feed.take_unfenced_end().expect("the history ended");
    let doubt = end.doubt.expect("the call that ended it");
    assert_eq!(
        (doubt.function.as_str(), doubt.calls),
        ("C_DestroyObject", 0)
    );
    assert!(!feed.resume_joint(), "the old key stays closed");
    let same = BootstrapReceipt::scripted(proof(1, 1, 1), BirthKind::AttachObserved, 9, 0);
    assert_eq!(
        feed.try_reselect_joint(&same),
        Err(ReselectRefusal::SegmentUnresumable)
    );
    let next = BootstrapReceipt::scripted(proof(1, 2, 1), BirthKind::AttachObserved, 9, 0);
    assert_eq!(feed.try_reselect_joint(&next), Ok(()));
    assert_eq!(feed.mode(), FeedMode::Joint);
    // The next pause of the new history is not the end of it.
    feed.close_segment(false, true, None);
    assert!(feed.resume_joint());
}

/// A void took all handles with it, so a call that comes after it is no doubt:
/// the next birth above the fence is taken at once. Without a void the old
/// handles are still there, and the same birth may not go on with them.
#[test]
fn an_unknown_call_after_a_void_does_not_refuse_the_next_birth() {
    let destroy = SemanticCall {
        function: "C_DestroyObject".into(),
        ..SemanticCall::default()
    };
    let above = BootstrapReceipt::scripted(proof(1, 1, 1), BirthKind::AttachObserved, 12, 0);
    let answer = |fence: Option<u64>| {
        let mut feed = JointStaging::select_joint(Some(&receipt(proof(1, 1, 1))));
        feed.close_segment(true, false, fence);
        feed.note_lost_beginning(&destroy, 11);
        feed.try_reselect_joint(&above)
    };
    assert_eq!(answer(Some(10)), Ok(()));
    assert_eq!(answer(None), Err(ReselectRefusal::SegmentUnresumable));
}

/// Which calls without a beginning leave every handle with its object, by what
/// they do and by what they returned.
#[test]
fn only_a_call_that_may_free_a_handle_is_a_doubt() {
    const OK: u64 = 0;
    const FUNCTION_FAILED: u64 = 6;
    const KEY_HANDLE_INVALID: u64 = 0x60;
    const OBJECT_HANDLE_INVALID: u64 = 0x82;
    const SESSION_HANDLE_INVALID: u64 = 0xb3;
    let doubt_after = |before: Option<&str>, function: &str, rv: u64| {
        let mut feed = JointStaging::select_joint(Some(&receipt(proof(1, 1, 1))));
        if let Some(before) = before {
            feed.note_direct_reduction(before);
        }
        let call = SemanticCall {
            function: function.into(),
            rv,
            ..SemanticCall::default()
        };
        feed.note_lost_beginning(&call, 5);
        feed.staged.doubt().is_some()
    };
    let in_doubt = |function: &str, rv: u64| doubt_after(None, function, rv);
    let sessions = ["C_OpenSession", "C_Login", "C_LoginUser"];
    let searches = ["C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal"];
    let creating = [
        "C_CreateObject",
        "C_CopyObject",
        "C_GenerateKey",
        "C_GenerateKeyPair",
        "C_DeriveKey",
        "C_UnwrapKey",
        "C_EncapsulateKey",
        "C_DecapsulateKey",
    ];
    let uses = ["C_SignInit", "C_Sign", "C_GetAttributeValue"];
    for function in [&sessions[..], &searches, &creating, &uses].concat() {
        for rv in [OK, FUNCTION_FAILED] {
            assert!(!in_doubt(function, rv), "{function} returned {rv:#x}");
        }
        assert!(in_doubt(function, SESSION_HANDLE_INVALID), "{function}");
    }
    for (function, rv) in [
        ("C_CopyObject", OBJECT_HANDLE_INVALID),
        ("C_DeriveKey", KEY_HANDLE_INVALID),
        ("C_SignInit", KEY_HANDLE_INVALID),
    ] {
        assert!(in_doubt(function, rv), "{function} returned {rv:#x}");
    }
    for function in [
        "C_SetAttributeValue",
        "C_DestroyObject",
        "C_CloseSession",
        "C_CloseAllSessions",
        "C_Finalize",
        "C_Logout",
    ] {
        assert!(in_doubt(function, OK), "{function}");
    }
    // The start of the library ends all handles from before it. A history that
    // begins with it knows none; one that has seen a call may.
    assert!(!in_doubt("C_Initialize", OK));
    assert!(doubt_after(Some("C_OpenSession"), "C_Initialize", OK));
    // It only learned that the library runs already, and ended nothing.
    let already = SemanticCall {
        function: "C_Initialize".into(),
        rv: 0x191,
        ..SemanticCall::default()
    };
    let mut feed = JointStaging::select_joint(Some(&receipt(proof(1, 1, 1))));
    feed.note_direct_reduction("C_OpenSession");
    feed.note_lost_beginning(&already, 5);
    assert!(feed.staged.doubt().is_none());
    // The order of arrival counts, not the order in which they leave.
    let waited = |arrivals: [&str; 2]| {
        let mut feed = JointStaging::select_joint(Some(&receipt(proof(1, 1, 1))));
        for (position, function) in (5..).zip(arrivals) {
            if function != "C_Initialize" {
                feed.note_direct_reduction(function);
                continue;
            }
            let facts = SemanticCall {
                function: function.into(),
                ..SemanticCall::default()
            };
            let origin = EffectOrigin {
                function: function.into(),
                session: 0,
                ts_ns: 0,
            };
            feed.push_staged_head_for_test(facts, origin, position);
        }
        assert!(feed.staged.take_unnamed().is_some());
        feed.staged.doubt().is_some()
    };
    assert!(!waited(["C_Initialize", "C_OpenSession"]));
    assert!(waited(["C_OpenSession", "C_Initialize"]));
}
