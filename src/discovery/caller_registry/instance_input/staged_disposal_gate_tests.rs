//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;
use crate::discovery::caller_registry::RegistryLimits;
use crate::semantics_edge::resources::SemanticResourcePool;
use crate::semantics_objects::journal::StagingLedger;

fn empty_record(id: RegistryInstanceId) -> InstanceSemanticRecord {
    InstanceSemanticRecord {
        id,
        caller: CallerId(1),
        module: ModuleId(1),
        api_returns: None,
        saturated: false,
        historical_only_returns: 0,
        boundary: None,
        last_reduced: None,
        reasons: BTreeSet::new(),
        lossy: false,
        semantics: None,
        authority_exhausted: false,
        feed: crate::semantics_key_use::JointStaging::select_s1_only(),
    }
}

/// Every disposal feed lookup charges before it reads: a zero
/// unit poll performs no lookup, and the terminal empty lookup
/// consumes its unit like any other visit.
#[test]
fn staged_disposal_terminal_lookup_consumes_its_unit() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    let id = RegistryInstanceId::from_raw(1);
    registry
        .instance_state
        .semantics
        .insert(id, empty_record(id));
    registry.start_staged_disposal();
    let (done, spent) = registry.poll_staged_disposal(&mut ledger, 0);
    assert_eq!((done, spent), (false, 0));
    assert_eq!(
        registry.test_disposal_reads_for_test(),
        0,
        "a zero-unit poll performs no lookup"
    );
    registry.reset_test_disposal_reads_for_test();
    let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
    let reads = registry.test_disposal_reads_for_test();
    assert!(done, "the empty feed disposes");
    assert_eq!(
        (spent, reads),
        (2, 2),
        "the feed visit and the terminal empty lookup each charge first"
    );
}

/// A non-empty feed's resume lookup charges like its selection:
/// one 64-unit poll over two staged Bounded heads performs
/// exactly the ordered selection visit plus the current-record
/// visit (two Bounded pops alone need 112 units, so the feed
/// cannot finish inline and no third visit runs).
#[test]
fn staged_disposal_current_resume_consumes_its_unit() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    let id = RegistryInstanceId::from_raw(2);
    let mut record = empty_record(id);
    record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
    for (position, session) in [(1u64, 6001u64), (2, 6002)] {
        let facts = crate::semantics_edge::SemanticCall {
            function: "C_SignInit".into(),
            session,
            mechanism: 0x000d,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ts_ns: 100 * position,
            ..crate::semantics_edge::SemanticCall::default()
        };
        let origin = crate::semantics_edge::EffectOrigin {
            function: "C_SignInit".into(),
            session,
            ts_ns: 100 * position,
        };
        record
            .feed
            .stage(facts, origin, position, &mut ledger)
            .unwrap();
    }
    registry.instance_state.semantics.insert(id, record);
    registry.start_staged_disposal();
    let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
    let reads = registry.test_disposal_reads_for_test();
    assert!(!done, "two Bounded heads span several credits");
    assert_eq!(spent, 64, "the first credit is fully consumed");
    assert_eq!(
        reads, 2,
        "the ordered selection and the current-record resume each charge first"
    );
}

/// Disposal start prepares the association fallback before the
/// first credit: the table exists before any poll runs, so no
/// credited poll pays table-construction work, and the staged
/// head mints normally.
#[test]
fn staged_disposal_prepares_fallback_before_first_credit() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    assert!(
        !registry.joint_reduce.assoc_fallback.is_prepared_for_test(),
        "premise: the fallback starts cold"
    );
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    let id = RegistryInstanceId::from_raw(3);
    let mut record = empty_record(id);
    record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
    let facts = crate::semantics_edge::SemanticCall {
        function: "C_SignInit".into(),
        session: 6003,
        mechanism: 0x000d,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        ts_ns: 100,
        ..crate::semantics_edge::SemanticCall::default()
    };
    let origin = crate::semantics_edge::EffectOrigin {
        function: "C_SignInit".into(),
        session: 6003,
        ts_ns: 100,
    };
    record.feed.stage(facts, origin, 1, &mut ledger).unwrap();
    registry.instance_state.semantics.insert(id, record);
    registry.start_staged_disposal();
    assert!(
        registry.joint_reduce.assoc_fallback.is_prepared_for_test(),
        "start prepares the fallback before any credited poll"
    );
    let mut polls = 0usize;
    loop {
        let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
        assert!(spent <= 64, "poll {polls} spent {spent} above 64");
        polls += 1;
        if done {
            break;
        }
        assert!(polls < 4096, "the disposal must complete");
    }
    assert_eq!(
        registry.joint_reduce.joint_keyuse.evidence().rows_refused,
        0,
        "the prepared mint succeeds"
    );
    assert_eq!(registry.joint_reduce.assoc_fallback.census(), 0);
}

/// A pool too small for the fallback table still disposes
/// honestly: start cannot prepare, every mint refuses Full
/// without a table, and the feed completes with explicit
/// refusal evidence instead of misbehaving.
#[test]
fn staged_disposal_cold_pool_full_refuses_without_table() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let held = registry.semantic_resources.snapshot().charged_bytes;
    registry.semantic_resources.reference_set_limit(held);
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    let id = RegistryInstanceId::from_raw(4);
    let mut record = empty_record(id);
    record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
    let facts = crate::semantics_edge::SemanticCall {
        function: "C_SignInit".into(),
        session: 6004,
        mechanism: 0x000d,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        ts_ns: 100,
        ..crate::semantics_edge::SemanticCall::default()
    };
    let origin = crate::semantics_edge::EffectOrigin {
        function: "C_SignInit".into(),
        session: 6004,
        ts_ns: 100,
    };
    record.feed.stage(facts, origin, 1, &mut ledger).unwrap();
    registry.instance_state.semantics.insert(id, record);
    registry.start_staged_disposal();
    assert!(
        !registry.joint_reduce.assoc_fallback.is_prepared_for_test(),
        "a pool-full start cannot prepare the table"
    );
    let mut polls = 0usize;
    loop {
        let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
        assert!(spent <= 64, "poll {polls} spent {spent} above 64");
        polls += 1;
        if done {
            break;
        }
        assert!(polls < 4096, "the disposal must complete");
    }
    assert_eq!(
        registry.joint_reduce.joint_keyuse.evidence().rows_refused,
        1,
        "exactly one refused row without a table"
    );
    assert_eq!(registry.joint_reduce.assoc_fallback.census(), 0);
}

/// The departed-caller fold must defer while a staged disposal is
/// in flight: two Joint feeds with two Bounded heads each, start
/// the disposal, yield mid-first-feed, fold the instance under
/// disposal and its neighbour, poll to completion, then assert
/// exact row counts and table invariants. Folding mid-disposal
/// drops the cursor's preserved reducer silently (rows lost) and
/// mutates the association fallback under budgeted cursors (chain
/// corruption); deferring keeps every head disposing exactly once.
#[test]
fn staged_disposal_fold_mid_disposal_defers_and_preserves() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    let domain = NativeDomainId::try_mint().expect("fresh domain");
    let caller = CallerId(7);
    let module_key = ModuleKey::Physical {
        dev_major: 1,
        dev_minor: 2,
        ino: 3,
        sha256: None,
    };
    let _module = registry.scripted_module_edge(module_key.clone(), caller);
    let first = RegistryInstanceId::from_raw(0);
    let second = RegistryInstanceId::from_raw(1);
    for router in [0u64, 1] {
        let key = InstanceKey::scripted(
            domain,
            ImageIdentity {
                task_cookie: 100 + router,
                exec_id: 1,
            },
            InstanceId::from_raw(router),
            module_key.clone(),
        );
        registry.note_instance(AdmittedInstance::scripted(key, caller));
        registry.publish();
    }
    assert!(
        registry.feed_mode_for_test(first).is_some()
            && registry.feed_mode_for_test(second).is_some(),
        "both registrations retain their instances"
    );
    for (index, id) in [first, second].iter().enumerate() {
        let record = registry
            .instance_state
            .semantics
            .get_mut(id)
            .expect("retained semantics");
        record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
        // Ledger tickets are global across feeds sharing one ledger,
        // so each feed stages its own positions.
        for offset in 0..2u64 {
            let position = (index as u64) * 2 + offset + 1;
            let session = 6000 + position;
            let facts = SemanticCall {
                function: "C_SignInit".into(),
                session,
                mechanism: 0x000d,
                capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                    | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
                ts_ns: 100 * position,
                ..SemanticCall::default()
            };
            let origin = EffectOrigin {
                function: "C_SignInit".into(),
                session,
                ts_ns: 100 * position,
            };
            record
                .feed
                .stage(facts, origin, position, &mut ledger)
                .unwrap();
        }
    }
    registry.start_staged_disposal();
    let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
    assert!(!done, "two Bounded heads span several credits");
    assert_eq!(spent, 64, "the first credit is fully consumed");
    // The fold race: retire both instances while the first feed's
    // disposal cursor (with its preserved reducer and budgeted
    // association state) is in flight.
    let folded_first = registry.take_instance_for_fold(first);
    let folded_second = registry.take_instance_for_fold(second);
    assert!(
        folded_first.is_none() && folded_second.is_none(),
        "both folds defer while the disposal is pending"
    );
    let deferred = registry
            .staged_scope_gaps_for_test()
            .into_iter()
            .filter(|(subject, reason)| {
                subject == "fold deferred: staged disposal in flight"
                    && reason
                        == "the retired instance and its staged feeds remain in inventory while a void disposal drains; the fold retries after the disposal"
            })
            .count();
    assert_eq!(deferred, 2, "each deferred fold counts its gap");
    let mut polls = 1usize;
    loop {
        let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
        assert!(spent <= 64, "poll {polls} spent {spent} above 64");
        polls += 1;
        if done {
            break;
        }
        assert!(polls < 4096, "the disposal must complete");
    }
    // Exact rows: four Init heads dispose as four truncated Unknown
    // rows beside four counted history disposals, nothing refused.
    let mut unknown = 0u64;
    for row in registry.joint_reduce.joint_keyuse.unknown_counters().iter() {
        unknown += row.unknown;
    }
    assert_eq!(unknown, 4, "four Init heads preserve four Unknown rows");
    assert_eq!(
        registry.joint_reduce.joint_keyuse.evidence().rows_refused,
        0,
        "no preserved mint refuses"
    );
    let mut disposed = 0u64;
    for id in [first, second] {
        disposed += registry
            .instance_state
            .semantics
            .get(&id)
            .map_or(0, |record| record.feed.history_disposed());
    }
    assert_eq!(disposed, 4, "every staged head disposes exactly once");
    assert_eq!(ledger.staged(), 0, "every H9 released");
    assert_eq!(
        registry.joint_reduce.assoc_fallback.census(),
        0,
        "every assoc released"
    );
    assert_eq!(
        registry
            .joint_reduce
            .assoc_fallback
            .free_list_len_for_test(),
        crate::semantics_objects::journal::MAX_UNSETTLED_STAGED,
        "the fallback table is whole again"
    );
    // The deferred folds complete once the disposal clears.
    assert!(
        registry.take_instance_for_fold(first).is_some()
            && registry.take_instance_for_fold(second).is_some(),
        "deferred folds complete after the disposal"
    );
}

/// A disposal that loses its instance mid-disposal counts the loss:
/// remove the record under an in-flight cursor directly (bypassing
/// the fold deferral, as a future removal path might), poll to
/// completion, and assert the named gap. Unreachable through the
/// fold while takes defer; kept as defense-in-depth.
#[test]
fn staged_disposal_lost_instance_counts_its_gap() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    let id = RegistryInstanceId::from_raw(11);
    let mut record = empty_record(id);
    record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
    for position in 1..=2u64 {
        let facts = SemanticCall {
            function: "C_SignInit".into(),
            session: 6100 + position,
            mechanism: 0x000d,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ts_ns: 100 * position,
            ..SemanticCall::default()
        };
        let origin = EffectOrigin {
            function: "C_SignInit".into(),
            session: 6100 + position,
            ts_ns: 100 * position,
        };
        record
            .feed
            .stage(facts, origin, position, &mut ledger)
            .unwrap();
    }
    registry.instance_state.semantics.insert(id, record);
    registry.start_staged_disposal();
    let (done, _) = registry.poll_staged_disposal(&mut ledger, 64);
    assert!(!done, "two Bounded heads span several credits");
    // Bypass the fold deferral: remove the record directly while
    // its cursor (with its preserved reducer) is in flight.
    registry.instance_state.semantics.remove(&id);
    let mut polls = 1usize;
    loop {
        let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
        assert!(spent <= 64, "poll {polls} spent {spent} above 64");
        polls += 1;
        if done {
            break;
        }
        assert!(polls < 4096, "the disposal must complete");
    }
    let lost = registry
            .staged_scope_gaps_for_test()
            .into_iter()
            .filter(|(subject, reason)| {
                subject == "staged disposal instance retired mid-disposal"
                    && reason
                        == "the instance under disposal was removed before its staged calls disposed; its preserved unknown-key rows are lost"
            })
            .count();
    assert_eq!(lost, 1, "the lost cursor counts exactly one named gap");
}

/// A synchronous fallback disposal while a budgeted disposal owns
/// the table fails fast in debug builds. Takes defer above, so
/// production never poses this; the assert catches regressions
/// (e.g., an apply path overlapping the void phase). Release
/// builds omit the check.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "no sync fallback disposal while a budgeted disposal owns the table")]
fn staged_disposal_sync_fallback_disposal_while_pending_panics_in_debug() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    let id = RegistryInstanceId::from_raw(21);
    let mut record = empty_record(id);
    record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
    registry.instance_state.semantics.insert(id, record);
    // A records entry for the invalidate tail (take is bypassed).
    registry.instance_state.records.insert(
        id,
        InstanceRecord {
            id,
            key: InstanceKey::scripted(
                NativeDomainId::try_mint().expect("fresh domain"),
                ImageIdentity {
                    task_cookie: 200,
                    exec_id: 1,
                },
                InstanceId::from_raw(9),
                ModuleKey::Physical {
                    dev_major: 1,
                    dev_minor: 2,
                    ino: 9,
                    sha256: None,
                },
            ),
            caller: CallerId(1),
            module: ModuleId(1),
            state: InstanceLifecycle::Observed,
            reason: None,
            first_seen_ns: 0,
            last_seen_ns: 0,
        },
    );
    registry.start_staged_disposal();
    assert!(registry.staged_disposal_pending());
    registry.invalidate_instance(id, None, InstanceReason::TaskRetired, true, None);
}

/// A synchronous fallback tee while a budgeted disposal owns the
/// table fails fast in debug builds, like the disposal arm above.
/// Posed on an S1Only feed (no staged disposal) with live S1 under
/// Joint accounting, so only the tee arm trips.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "no sync fallback tee while a budgeted disposal owns the table")]
fn staged_disposal_sync_fallback_tee_while_pending_panics_in_debug() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let id = RegistryInstanceId::from_raw(22);
    let mut record = empty_record(id);
    record.semantics = Some(EdgeSemantics::default());
    registry.instance_state.semantics.insert(id, record);
    registry.instance_state.records.insert(
        id,
        InstanceRecord {
            id,
            key: InstanceKey::scripted(
                NativeDomainId::try_mint().expect("fresh domain"),
                ImageIdentity {
                    task_cookie: 201,
                    exec_id: 1,
                },
                InstanceId::from_raw(10),
                ModuleKey::Physical {
                    dev_major: 1,
                    dev_minor: 2,
                    ino: 10,
                    sha256: None,
                },
            ),
            caller: CallerId(1),
            module: ModuleId(1),
            state: InstanceLifecycle::Observed,
            reason: None,
            first_seen_ns: 0,
            last_seen_ns: 0,
        },
    );
    registry.joint_feed.accounting = true;
    registry.start_staged_disposal();
    assert!(registry.staged_disposal_pending());
    registry.invalidate_instance(id, None, InstanceReason::TaskRetired, true, None);
}

/// A synchronous association mint under a pending staged disposal
/// fails fast in debug builds: the disposal's budgeted cursors own
/// the fallback table, and a sync insert would splice chains under
/// them. Every sync fallback-mint site funnels through
/// `charge_role_with_credit`. Release builds omit the check.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "no sync charge while a staged disposal owns the table")]
fn staged_disposal_sync_charge_while_pending_panics_in_debug() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let id = RegistryInstanceId::from_raw(23);
    registry
        .instance_state
        .semantics
        .insert(id, empty_record(id));
    registry.start_staged_disposal();
    assert!(registry.staged_disposal_pending());
    let _ = registry.joint_reduce.assoc_fallback.mint_keyassoc(16);
}

/// A synchronous association release under a pending staged
/// disposal fails fast in debug builds, like the mint arm above.
/// The ticket mints before the disposal starts (allowed); only
/// the release under the disposal trips.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "no sync release while a staged disposal owns the table")]
fn staged_disposal_sync_release_while_pending_panics_in_debug() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    registry
        .joint_reduce
        .assoc_fallback
        .prepare_capacity()
        .unwrap();
    let ticket = registry
        .joint_reduce
        .assoc_fallback
        .mint_keyassoc(16)
        .unwrap();
    let id = RegistryInstanceId::from_raw(24);
    registry
        .instance_state
        .semantics
        .insert(id, empty_record(id));
    registry.start_staged_disposal();
    assert!(registry.staged_disposal_pending());
    registry
        .joint_reduce
        .assoc_fallback
        .release_keyassoc(ticket);
}

/// A synchronous bulk H8 release under a pending staged disposal
/// fails fast in debug builds, like the single-release arm above.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "no sync release while a staged disposal owns the table")]
fn staged_disposal_sync_release_all_while_pending_panics_in_debug() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let id = RegistryInstanceId::from_raw(25);
    registry
        .instance_state
        .semantics
        .insert(id, empty_record(id));
    registry.start_staged_disposal();
    assert!(registry.staged_disposal_pending());
    registry.joint_reduce.assoc_fallback.release_all_h8open();
}

/// Draining the disposal clears the table ownership: a mint and
/// its release after completion succeed (no false trip past the
/// disposal).
#[test]
fn staged_disposal_drain_clears_sync_ownership() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    let id = RegistryInstanceId::from_raw(26);
    registry
        .instance_state
        .semantics
        .insert(id, empty_record(id));
    registry.start_staged_disposal();
    let (done, spent) = registry.poll_staged_disposal(&mut ledger, 64);
    assert!(done, "the empty feed disposes in one credit");
    assert_eq!((spent, registry.test_disposal_reads_for_test()), (2, 2));
    assert!(!registry.staged_disposal_pending());
    let ticket = registry
        .joint_reduce
        .assoc_fallback
        .mint_keyassoc(16)
        .expect("a mint past a drained disposal succeeds");
    registry
        .joint_reduce
        .assoc_fallback
        .release_keyassoc(ticket);
}

/// Abandoning the disposal clears the table ownership and counts
/// the loss: one staged head abandoned mid-disposal stages the
/// named gap exactly once, and a mint past the abandon succeeds.
#[test]
fn staged_disposal_abandon_clears_sync_ownership() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    ledger.prepare_capacity().unwrap();
    let id = RegistryInstanceId::from_raw(27);
    let mut record = empty_record(id);
    record.feed = crate::semantics_key_use::JointStaging::select_joint_for_test();
    let facts = SemanticCall {
        function: "C_SignInit".into(),
        session: 6201,
        mechanism: 0x000d,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        ts_ns: 100,
        ..SemanticCall::default()
    };
    let origin = EffectOrigin {
        function: "C_SignInit".into(),
        session: 6201,
        ts_ns: 100,
    };
    record.feed.stage(facts, origin, 1, &mut ledger).unwrap();
    registry.instance_state.semantics.insert(id, record);
    registry.start_staged_disposal();
    assert!(registry.staged_disposal_pending());
    registry.abandon_staged_disposal();
    assert!(!registry.staged_disposal_pending());
    let abandoned = registry
            .staged_scope_gaps_for_test()
            .into_iter()
            .filter(|(subject, reason)| {
                subject == "staged disposal abandoned for exit"
                    && reason
                        == "the exit hold stopped a void disposal before it disposed every staged call; the remaining calls' preserved completions are lost"
            })
            .count();
    assert_eq!(
        abandoned, 1,
        "the abandon stages its named gap exactly once"
    );
    let ticket = registry
        .joint_reduce
        .assoc_fallback
        .mint_keyassoc(16)
        .expect("a mint past an abandoned disposal succeeds");
    registry
        .joint_reduce
        .assoc_fallback
        .release_keyassoc(ticket);
}

/// Abandoning without a disposal is a quiet no-op: no gap stages
/// and the table stays unowned.
#[test]
fn staged_disposal_abandon_without_disposal_is_quiet() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    assert!(!registry.staged_disposal_pending());
    registry.abandon_staged_disposal();
    assert!(
        registry.staged_scope_gaps_for_test().is_empty(),
        "no disposal means no abandon gap"
    );
    registry
        .joint_reduce
        .assoc_fallback
        .mint_keyassoc(16)
        .expect("the table stays unowned without a disposal");
}
