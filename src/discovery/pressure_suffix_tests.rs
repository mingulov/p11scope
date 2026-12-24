//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Head arm-attempt witness: injected attempts fail the census.

use super::*;

/// Killing negative twin for the head arm-attempt witness: an
/// injected early arm attempt makes the census fail with its exact
/// reason, whatever the outcome kind. Gated views record nothing, so
/// each injected record stands for an ungated attempt the product
/// ran; kinds that leave no ticket (`Changed` without a bound
/// context, `Deferred`, `NotArmable`) are still service. Failing
/// kinds surface the global failure reason first (verdict order).
#[test]
fn suffix_head_arm_attempts_fail_regardless_of_kind() {
    use ArmOutcomeKind::{
        Changed, Deferred, GenerationLost, Invariant, NotArmable, OrdinaryFailure,
    };
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    let view_owned = ProcessViewId::for_test(0);
    engine
        .view_table
        .views
        .push(ProcessView::open(view_owned, owned_pid).expect("owned view"));
    engine.view_table.ids.set_next(1);
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: view_owned,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: scopekit_elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .expect("scripted preflight");
    engine
        .loader_registry
        .prepare(prepared)
        .expect("scripted prepare");
    let view_head = ProcessViewId::for_test(1);
    engine
        .view_table
        .views
        .push(ProcessView::open(view_head, head_pid).expect("head view"));

    // Clean slice: the tolerated tracking view with no service.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert_eq!(census.head_arm_attempts, 0);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // Every outcome kind counts as an attempt; none mints a ticket
    // here, so the head stays context-free while the attempt pin
    // fires (non-failing kinds) or the global failure bucket fires
    // (failing kinds).
    for (kind, verdict) in [
        (Changed, Err("an arm attempt targeted the deferred head")),
        (
            Deferred {
                site: ArmDeferralSite::PinsWait,
            },
            Err("an arm attempt targeted the deferred head"),
        ),
        (
            Deferred {
                site: ArmDeferralSite::ApplyDenied,
            },
            Err("an arm attempt targeted the deferred head"),
        ),
        (NotArmable, Err("an arm attempt targeted the deferred head")),
        (OrdinaryFailure, Err("a loader rearm attempt failed")),
        (GenerationLost, Err("a loader rearm attempt failed")),
        (Invariant, Err("a loader rearm attempt failed")),
    ] as [(ArmOutcomeKind, Result<SuffixTickVerdict, &'static str>); 7]
    {
        let start = suffix_tick_snapshot(&engine, Some(head_pid));
        engine.record_arm_outcome(view_head, Some(head_pid), kind);
        let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
        assert_eq!(census.head_arm_attempts, 1, "{kind:?}");
        assert_eq!(census.head_contexts, 0, "{kind:?}");
        assert_eq!(suffix_tick_verdict(census), verdict, "{kind:?}");
    }

    // Attribution is exact: records for other pids and unattributed
    // records never count as head attempts.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    engine.record_arm_outcome(view_owned, Some(owned_pid), Changed);
    engine.record_arm_outcome(view_owned, None, OrdinaryFailure);
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert_eq!(census.head_arm_attempts, 0);
    assert_eq!(census.failed_attempts, 1);

    // Slicing is exact: a pre-snapshot head record stays out.
    engine.record_arm_outcome(
        view_head,
        Some(head_pid),
        Deferred {
            site: ArmDeferralSite::PinsWait,
        },
    );
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert_eq!(census.head_arm_attempts, 0);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // No head, no attribution: the same record reads zero.
    let start = suffix_tick_snapshot(&engine, None);
    engine.record_arm_outcome(view_head, Some(head_pid), NotArmable);
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.head_arm_attempts, 0);
}
