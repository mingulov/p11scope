//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Before-growth boundaries over the actual production reducer and pool.

use super::*;
use p11scope_ebpf_common::transition;
use resources::*;

#[path = "../../build_support/semantic_rustc.rs"]
mod semantic_rustc;

#[test]
fn native_semantic_resource_compiler_metadata_guard() {
    // Actual release metadata is independent of the guard's constants: a
    // stale compiler proof must reject this positive instead of validating
    // a fixture assembled from its own stale release and commit.
    let valid = "rustc 1.101.0 (4fe83d837 2026-12-22)\n\
binary: rustc\n\
commit-hash: 4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25\n\
commit-date: 2026-12-22\n\
host: x86_64-unknown-linux-gnu\n\
release: 1.101.0\n\
LLVM version: 23.1.8\n";
    assert!(semantic_rustc::validate_metadata(valid).is_ok());
    for release in ["1.99.1", "1.100.0", "1.101.1"] {
        assert!(
            semantic_rustc::validate_metadata(
                &valid.replace("release: 1.101.0", &format!("release: {release}"))
            )
            .is_err(),
            "unvalidated release {release} must refuse"
        );
    }
    assert!(
        semantic_rustc::validate_metadata(
            &valid.replace("4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25", "wrong-commit")
        )
        .is_err()
    );
    assert!(semantic_rustc::validate_metadata("rustc 1.101.0\nrelease: 1.101.0\n").is_err());
    for duplicate in [
        "release: 1.101.0\n",
        "commit-hash: 4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25\n",
        "host: x86_64-unknown-linux-gnu\n",
    ] {
        assert!(semantic_rustc::validate_metadata(&format!("{valid}{duplicate}")).is_err());
    }
}

fn direct_charge(name: &str) -> usize {
    MECHANISM_CHARGE
        + CATEGORY_CHARGE
        + FUNCTION_CHARGE
        + name.len()
        + OWNED_ALLOCATION_PADDING
        + RETURN_CHARGE
}

#[test]
fn native_semantic_resource_mechanism_boundary() {
    let resources =
        pool(2 * REDUCER_BASE_CHARGE + 3 * direct_charge("C_GenerateKey") + ACTIVE_MACHINE_CHARGE);
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    let mut sibling = EdgeSemantics::with_resources(&resources).unwrap();
    sibling.observe_with_resources(&unknown_init(99)).unwrap();
    for mechanism in 1..=3 {
        edge.observe_with_resources(&SemanticCall {
            mechanism,
            ..facts("C_GenerateKey", 1)
        })
        .unwrap();
    }
    assert_eq!(
        (edge.started(), edge.completed(), edge.mechanisms().len()),
        (3, 3, 3)
    );
    assert_eq!(
        resources.snapshot().charged_bytes,
        resources.snapshot().limit_bytes
    );
    assert!(
        edge.observe_with_resources(&SemanticCall {
            mechanism: 4,
            ..facts("C_GenerateKey", 1)
        })
        .is_err()
    );
    assert_eq!(
        (edge.started(), edge.completed(), edge.mechanisms().len()),
        (3, 3, 3)
    );
    assert_eq!(resources.snapshot().refused, 1);
    assert!(sibling.has_live_operations());
    // Known retained keys still accept genuine observed facts without growth.
    edge.observe_with_resources(&SemanticCall {
        mechanism: 1,
        ..facts("C_GenerateKey", 1)
    })
    .unwrap();
    assert_eq!(edge.mechanisms()[&1].calls, 2);
    assert_eq!(
        resources.snapshot().charged_bytes,
        resources.snapshot().limit_bytes
    );
}

#[test]
fn native_semantic_resource_category_boundary() {
    let names = ["C_GenerateKey", "C_DeriveKey"];
    let functions: usize = names
        .iter()
        .map(|name| FUNCTION_CHARGE + name.len() + OWNED_ALLOCATION_PADDING)
        .sum();
    let resources = pool(
        2 * REDUCER_BASE_CHARGE
            + MECHANISM_CHARGE
            + 2 * CATEGORY_CHARGE
            + functions
            + RETURN_CHARGE
            + ACTIVE_MACHINE_CHARGE,
    );
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    let mut sibling = EdgeSemantics::with_resources(&resources).unwrap();
    sibling.observe_with_resources(&unknown_init(99)).unwrap();
    for name in names {
        edge.observe_with_resources(&facts(name, 1)).unwrap();
    }
    assert_eq!((edge.started(), edge.completed()), (2, 2));
    assert_eq!(edge.mechanisms()[&0x1087].ops.len(), 2);
    assert_eq!(
        resources.snapshot().charged_bytes,
        resources.snapshot().limit_bytes
    );
    assert!(edge.observe_with_resources(&facts("C_WrapKey", 1)).is_err());
    let stat = &edge.mechanisms()[&0x1087];
    assert_eq!(
        (stat.calls, stat.ops.len(), stat.functions.len()),
        (2, 2, 2)
    );
    assert!(sibling.has_live_operations());
    edge.observe_with_resources(&facts("C_DeriveKey", 1))
        .unwrap();
    assert_eq!(edge.mechanisms()[&0x1087].calls, 3);
    assert_eq!(resources.snapshot().refused, 1);
}

#[test]
fn native_semantic_resource_return_boundary() {
    let update = FUNCTION_CHARGE + "C_SignUpdate".len() + OWNED_ALLOCATION_PADDING;
    let resources = pool(
        2 * REDUCER_BASE_CHARGE
            + sign_history_charge()
            + update
            + 2 * RETURN_CHARGE
            + 2 * ACTIVE_MACHINE_CHARGE,
    );
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    let mut sibling = EdgeSemantics::with_resources(&resources).unwrap();
    sibling.observe_with_resources(&unknown_init(99)).unwrap();
    for error in 1..=2 {
        edge.observe_with_resources(&facts("C_SignInit", 1))
            .unwrap();
        edge.observe_with_resources(&SemanticCall {
            rv: 0x8000_0000 + error,
            ..facts("C_SignUpdate", 1)
        })
        .unwrap();
    }
    edge.observe_with_resources(&facts("C_SignInit", 1))
        .unwrap();
    assert_eq!(edge.mechanisms()[&0x1087].returns.len(), 3);
    assert_eq!(
        resources.snapshot().charged_bytes,
        resources.snapshot().limit_bytes
    );
    assert!(
        edge.observe_with_resources(&SemanticCall {
            rv: 0x8000_0003,
            ..facts("C_SignUpdate", 1)
        })
        .is_err()
    );
    let stat = &edge.mechanisms()[&0x1087];
    assert_eq!((stat.calls, stat.errors, stat.returns.len()), (5, 2, 3));
    assert_eq!((edge.started(), edge.failed(), edge.unknown()), (3, 2, 1));
    assert!(sibling.has_live_operations());
    // A retained RV/function can reuse the released live allocation.
    edge.observe_with_resources(&facts("C_SignInit", 2))
        .unwrap();
    edge.observe_with_resources(&SemanticCall {
        rv: 0x8000_0001,
        ..facts("C_SignUpdate", 2)
    })
    .unwrap();
    assert_eq!(edge.mechanisms()[&0x1087].returns.len(), 3);
    assert_eq!(resources.snapshot().refused, 1);
}

#[test]
fn native_semantic_resource_new_async_boundary() {
    let pending = SemanticCall {
        rv: CkRv::PENDING.0,
        ..facts("C_SignInit", 1)
    };
    let descriptor = crate::kinds::descriptor(&pending.function).unwrap();
    let asynchronous = EdgeSemantics::async_charge(&pending, &descriptor);
    let history =
        sign_history_charge() + FUNCTION_CHARGE + "C_Sign".len() + OWNED_ALLOCATION_PADDING;
    let resources =
        pool(2 * REDUCER_BASE_CHARGE + history + 2 * asynchronous + ACTIVE_MACHINE_CHARGE);
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    let mut sibling = EdgeSemantics::with_resources(&resources).unwrap();
    sibling.observe_with_resources(&unknown_init(99)).unwrap();
    edge.observe_with_resources(&facts("C_SignInit", 10))
        .unwrap();
    edge.observe_with_resources(&facts("C_Sign", 10)).unwrap();
    for session in 1..=2 {
        edge.observe_with_resources(&SemanticCall {
            session,
            ..pending.clone()
        })
        .unwrap();
    }
    let before = edge.resource_usage();
    assert_eq!(
        (
            before.pending_calls,
            before.origin_vectors,
            before.origin_capacity_elements
        ),
        (2, 2, 8)
    );
    assert_eq!(
        resources.snapshot().charged_bytes,
        resources.snapshot().limit_bytes
    );
    assert!(
        edge.observe_with_resources(&SemanticCall {
            session: 3,
            ..pending.clone()
        })
        .is_err()
    );
    assert_eq!(
        (
            edge.resource_usage().pending_calls,
            edge.resource_usage().detached_calls
        ),
        (0, 0)
    );
    assert_eq!(
        (
            edge.started(),
            edge.completed(),
            edge.mechanisms()[&0x1087].calls
        ),
        (1, 1, 2)
    );
    assert_eq!(edge.resource_usage().provenance_functions, 2);
    assert!(sibling.has_live_operations());
    assert_eq!(resources.snapshot().refused, 1);
    edge.observe_with_resources(&SemanticCall {
        session: 4,
        ..pending
    })
    .unwrap();
    assert_eq!(edge.resource_usage().pending_calls, 1);
    assert_eq!(
        resources.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH
            + 2 * REDUCER_BASE_CHARGE
            + history
            + ACTIVE_MACHINE_CHARGE
            + asynchronous
    );
}

fn pool(persistent: usize) -> SemanticResourcePool {
    SemanticResourcePool::reference_limit(SEMANTIC_TRANSITION_SCRATCH + persistent)
}

fn facts(name: &str, session: u64) -> SemanticCall {
    SemanticCall {
        function: name.into(),
        session,
        mechanism: 0x1087,
        capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
        ..SemanticCall::default()
    }
}

fn unknown_init(session: u64) -> SemanticCall {
    SemanticCall {
        capture: capture::MECHANISM_UNREADABLE,
        ..facts("C_SignInit", session)
    }
}

fn sign_history_charge() -> usize {
    MECHANISM_CHARGE
        + CATEGORY_CHARGE
        + FUNCTION_CHARGE
        + "C_SignInit".len()
        + OWNED_ALLOCATION_PADDING
        + RETURN_CHARGE
}

#[test]
fn native_semantic_resource_n_and_n_plus_one() {
    for open in [true, false] {
        let item = if open {
            OPEN_BINDING_CHARGE
        } else {
            ACTIVE_MACHINE_CHARGE
        };
        let resources = pool(REDUCER_BASE_CHARGE + 3 * item);
        let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
        for session in 1..=3 {
            let call = if open {
                facts("C_OpenSession", session)
            } else {
                unknown_init(session)
            };
            assert_eq!(edge.observe_with_resources(&call), Ok(0));
        }
        let before = edge.resource_usage();
        assert_eq!(
            if open {
                before.open_bindings
            } else {
                before.active_machines
            },
            3
        );
        let call = if open {
            facts("C_OpenSession", 4)
        } else {
            unknown_init(4)
        };
        let refused = edge.observe_with_resources(&call);
        assert!(
            refused.is_err(),
            "a fourth actual key must refuse before growth"
        );
        let after = edge.resource_usage();
        assert_eq!((after.open_bindings, after.active_machines), (0, 0));
        assert_eq!(resources.snapshot().refused, 1);
        assert_eq!(
            resources.snapshot().peak_charged_bytes,
            resources.snapshot().limit_bytes
        );
        assert_eq!(
            resources.snapshot().charged_bytes,
            SEMANTIC_TRANSITION_SCRATCH + REDUCER_BASE_CHARGE
        );
        if !open {
            assert_eq!((edge.started(), edge.unknown()), (3, 3));
        }
    }
}

/// A call of an earlier run of the library adds no session and no waiting
/// call, so it must not ask for memory for one: a refusal would throw away the
/// operations of the present run.
#[test]
fn native_semantic_resource_late_call_of_earlier_run_asks_nothing() {
    let resources = pool(REDUCER_BASE_CHARGE + sign_history_charge() + 8 * ACTIVE_MACHINE_CHARGE);
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    let at = |name: &str, session: u64, ts_ns: u64| SemanticCall {
        ts_ns,
        duration_ns: 10,
        ..facts(name, session)
    };
    for (name, ts_ns) in [
        ("C_Initialize", 100),
        ("C_Finalize", 200),
        ("C_Initialize", 300),
    ] {
        edge.observe_with_resources(&at(name, SESSION_NONE, ts_ns))
            .unwrap();
    }
    for session in 1..=8 {
        edge.observe_with_resources(&at("C_SignInit", session, 400))
            .unwrap();
    }
    assert_eq!(
        resources.snapshot().charged_bytes,
        resources.snapshot().limit_bytes
    );
    // Both began before the restart and return only now.
    for late in [
        at("C_OpenSession", 9, 500),
        SemanticCall {
            rv: CkRv::PENDING.0,
            ..at("C_SignInit", 9, 500)
        },
    ] {
        edge.observe_with_resources(&SemanticCall {
            duration_ns: 350,
            ..late
        })
        .unwrap();
    }
    assert_eq!(
        (edge.resource_usage().active_machines, edge.unknown()),
        (8, 0)
    );
    assert_eq!(resources.snapshot().refused, 0);
}

/// The memory estimate of each of the next two scenes must cover what the call
/// then adds: an estimate that is too low panics ("preflight covers growth").
#[test]
fn native_semantic_resource_late_call_records_new_mechanism() {
    let resources = SemanticResourcePool::default();
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    let at = |name: &str, mechanism: u64, ts_ns: u64, duration_ns: u64| SemanticCall {
        ts_ns,
        duration_ns,
        mechanism,
        ..facts(name, 1)
    };
    for (name, ts_ns) in [
        ("C_Initialize", 100),
        ("C_Finalize", 200),
        ("C_Initialize", 300),
    ] {
        edge.observe_with_resources(&at(name, 0, ts_ns, 10))
            .unwrap();
    }
    // Both began before the restart and return only now.
    edge.observe_with_resources(&at("C_GenerateKey", 0x1040, 500, 350))
        .unwrap();
    edge.observe_with_resources(&at("C_SignInit", 0x1087, 510, 360))
        .unwrap();
    for mechanism in [0x1040, 0x1087] {
        assert_eq!(edge.mechanisms()[&mechanism].calls, 1);
    }
}

#[test]
fn native_semantic_resource_reused_session_number_at_full_limit() {
    let resources = SemanticResourcePool::default();
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    for session in 1..=MAX_EDGE_SESSIONS as u64 {
        edge.observe_with_resources(&facts("C_OpenSession", session))
            .unwrap();
    }
    // The number is in use: the old session leaves and makes the room.
    edge.observe_with_resources(&facts("C_OpenSession", 1))
        .unwrap();
    assert_eq!(edge.resource_usage().open_bindings, MAX_EDGE_SESSIONS);
}

#[test]
fn native_semantic_resource_release_preserves_history() {
    let first = sign_history_charge();
    let final_function = FUNCTION_CHARGE + "C_Sign".len() + OWNED_ALLOCATION_PADDING;
    let resources = pool(2 * REDUCER_BASE_CHARGE + first + final_function + ACTIVE_MACHINE_CHARGE);
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    let mut sibling = EdgeSemantics::with_resources(&resources).unwrap();
    edge.observe_with_resources(&facts("C_SignInit", 1))
        .unwrap();
    edge.observe_with_resources(&facts("C_Sign", 1)).unwrap();
    assert_eq!((edge.started(), edge.completed()), (1, 1));
    assert_eq!(edge.resource_usage().provenance_functions, 2);
    assert_eq!(
        resources.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH + 2 * REDUCER_BASE_CHARGE + first + final_function
    );
    sibling.observe_with_resources(&unknown_init(2)).unwrap();
    assert_eq!(sibling.started(), 1);
    assert_eq!(
        resources.snapshot().charged_bytes,
        resources.snapshot().limit_bytes
    );
    sibling.invalidate();
    assert_eq!(edge.mechanisms()[&0x1087].calls, 2);
    assert_eq!(edge.resource_usage().provenance_functions, 2);
    assert_eq!(
        resources.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH + 2 * REDUCER_BASE_CHARGE + first + final_function
    );
    drop(sibling);
    assert_eq!(
        resources.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH + REDUCER_BASE_CHARGE + first + final_function
    );
    drop(edge);
    assert_eq!(
        resources.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH
    );
}

#[test]
fn native_semantic_resource_never_pre_refunds_expected_completion() {
    let resources = pool(REDUCER_BASE_CHARGE + sign_history_charge() + ACTIVE_MACHINE_CHARGE);
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    edge.observe_with_resources(&facts("C_SignInit", 1))
        .unwrap();
    assert_eq!(edge.started(), 1);
    assert!(
        edge.observe_with_resources(&facts("C_Sign", 1)).is_err(),
        "the new provenance allocation must reserve before the active machine is removed"
    );
    assert_eq!(
        (edge.started(), edge.completed(), edge.unknown()),
        (1, 0, 1)
    );
    assert_eq!(edge.mechanisms()[&0x1087].calls, 1);
    assert_eq!(edge.resource_usage().provenance_functions, 1);
    // The skipped affecting input clears current authority, but the now
    // released live allowance can admit a separately fresh operation.
    edge.observe_with_resources(&facts("C_SignInit", 2))
        .unwrap();
    assert_eq!(edge.started(), 2);
}

#[test]
fn native_semantic_resource_async_lease_moves_once() {
    let asynchronous = ASYNC_FACT_CHARGE
        + "C_SignEncryptUpdate".len()
        + OWNED_ALLOCATION_PADDING
        + 4 * std::mem::size_of::<(u16, Option<u64>)>()
        + OWNED_ALLOCATION_PADDING;
    let resources = pool(REDUCER_BASE_CHARGE + OPEN_BINDING_CHARGE + asynchronous);
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    edge.observe_with_resources(&facts("C_OpenSession", 1))
        .unwrap();
    edge.observe_with_resources(&SemanticCall {
        rv: CkRv::PENDING.0,
        ..facts("C_SignEncryptUpdate", 1)
    })
    .unwrap();
    assert_eq!(edge.resource_usage().pending_calls, 1);
    let pending_charge = resources.snapshot().charged_bytes;
    assert_eq!(pending_charge, resources.snapshot().limit_bytes);
    edge.observe_with_resources(&SemanticCall {
        target_function: crate::kinds::function_id("C_SignEncryptUpdate").unwrap(),
        async_value: 91,
        ..facts("C_AsyncGetID", 1)
    })
    .unwrap();
    assert_eq!(
        (
            edge.resource_usage().pending_calls,
            edge.resource_usage().detached_calls
        ),
        (0, 1)
    );
    assert_eq!(resources.snapshot().charged_bytes, pending_charge);
    edge.observe_with_resources(&facts("C_CloseSession", 1))
        .unwrap();
    assert_eq!(edge.resource_usage().detached_calls, 1);
    assert_eq!(
        resources.snapshot().charged_bytes,
        pending_charge - OPEN_BINDING_CHARGE
    );
    edge.observe_with_resources(&facts("C_OpenSession", 2))
        .unwrap();
    edge.observe_with_resources(&SemanticCall {
        target_function: crate::kinds::function_id("C_SignEncryptUpdate").unwrap(),
        async_value: 91,
        ..facts("C_AsyncJoin", 2)
    })
    .unwrap();
    edge.observe_with_resources(&SemanticCall {
        target_function: crate::kinds::function_id("C_SignEncryptUpdate").unwrap(),
        ..facts("C_AsyncComplete", 2)
    })
    .unwrap();
    assert_eq!(edge.resource_usage().detached_calls, 0);
    assert_eq!(
        resources.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH + REDUCER_BASE_CHARGE + OPEN_BINDING_CHARGE
    );
}

#[test]
fn native_semantic_resource_async_complete_preflights_original_call() {
    let asynchronous = ASYNC_FACT_CHARGE
        + "C_SignInit".len()
        + OWNED_ALLOCATION_PADDING
        + 4 * std::mem::size_of::<(u16, Option<u64>)>()
        + OWNED_ALLOCATION_PADDING;
    let resources = pool(REDUCER_BASE_CHARGE + asynchronous);
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    edge.observe_with_resources(&SemanticCall {
        rv: CkRv::PENDING.0,
        ..facts("C_SignInit", 1)
    })
    .unwrap();
    assert_eq!(
        (edge.started(), edge.resource_usage().pending_calls),
        (0, 1)
    );
    assert!(
        edge.observe_with_resources(&SemanticCall {
            target_function: crate::kinds::function_id("C_SignInit").unwrap(),
            ..facts("C_AsyncComplete", 1)
        })
        .is_err(),
        "completion must reserve the retained Init's mechanism/machine/provenance effects"
    );
    assert_eq!(edge.started(), 0);
    assert_eq!(edge.resource_usage().mechanisms, 0);
    assert_eq!(edge.resource_usage().pending_calls, 0);
}

#[test]
fn native_semantic_resource_duplicate_pending_redelivery_grows_nothing() {
    let pending = SemanticCall {
        rv: CkRv::PENDING.0,
        ..facts("C_SignEncryptUpdate", 1)
    };
    let descriptor = crate::kinds::descriptor(&pending.function).unwrap();
    let asynchronous = EdgeSemantics::async_charge(&pending, &descriptor);
    let resources = pool(REDUCER_BASE_CHARGE + asynchronous);
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    edge.observe_with_resources(&pending).unwrap();
    assert_eq!(edge.resource_usage().pending_calls, 1);
    assert_eq!(
        resources.snapshot().charged_bytes,
        resources.snapshot().limit_bytes
    );
    let charged = resources.snapshot().charged_bytes;
    // Redelivery of the live (session, target): first wins with
    // counted ambiguity — ingress succeeds, reserving nothing new.
    edge.observe_with_resources(&pending).unwrap();
    assert_eq!(edge.resource_usage().pending_calls, 1);
    assert_eq!(resources.snapshot().charged_bytes, charged);
    assert_eq!(edge.orphans(), 1);
    assert_eq!(edge.evidence().async_duplicates, 1);
    assert_eq!(resources.snapshot().refused, 0);
}

#[test]
fn native_semantic_resource_ambiguous_complete_preserves_both_records() {
    let target = crate::kinds::function_id("C_SignInit").unwrap();
    let pending = SemanticCall {
        rv: CkRv::PENDING.0,
        ..facts("C_SignInit", 1)
    };
    let descriptor = crate::kinds::descriptor(&pending.function).unwrap();
    let asynchronous = EdgeSemantics::async_charge(&pending, &descriptor);
    let resources = pool(REDUCER_BASE_CHARGE + OPEN_BINDING_CHARGE + 2 * asynchronous);
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    edge.observe_with_resources(&facts("C_OpenSession", 1))
        .unwrap();
    edge.observe_with_resources(&pending).unwrap();
    edge.observe_with_resources(&SemanticCall {
        target_function: target,
        async_value: 91,
        ..facts("C_AsyncGetID", 1)
    })
    .unwrap();
    // The detached key freed the pending slot: a second PENDING for
    // the same (session, target) queues, so the completion below is
    // ambiguous (pending + detached both eligible).
    edge.observe_with_resources(&pending).unwrap();
    assert_eq!(
        (
            edge.resource_usage().pending_calls,
            edge.resource_usage().detached_calls
        ),
        (1, 1)
    );
    assert_eq!(
        resources.snapshot().charged_bytes,
        resources.snapshot().limit_bytes
    );
    let charged = resources.snapshot().charged_bytes;
    edge.observe_with_resources(&SemanticCall {
        target_function: target,
        ..facts("C_AsyncComplete", 1)
    })
    .unwrap();
    assert_eq!(
        (
            edge.resource_usage().pending_calls,
            edge.resource_usage().detached_calls
        ),
        (1, 1)
    );
    assert_eq!(resources.snapshot().charged_bytes, charged);
    assert_eq!(edge.orphans(), 1);
    assert_eq!(edge.evidence().async_duplicates, 1);
    assert_eq!(resources.snapshot().refused, 0);
}

#[test]
fn native_semantic_resource_invalidation_does_not_allocate() {
    let resources = pool(REDUCER_BASE_CHARGE + sign_history_charge() + ACTIVE_MACHINE_CHARGE);
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    edge.observe_with_resources(&facts("C_SignInit", 1))
        .unwrap();
    assert_eq!(edge.started(), 1);
    let (_, allocations, bytes) = crate::test_alloc::count_allocs_during(|| edge.invalidate());
    assert_eq!((allocations, bytes), (0, 0));
    assert_eq!((edge.unknown(), edge.resource_usage().mechanisms), (1, 1));
}

#[test]
fn native_semantic_resource_whole_drop_refunds_after_payload_destruction() {
    let resources = SemanticResourcePool::default();
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    let init = facts("C_SignInit", 1);
    let open = facts("C_OpenSession", 1);
    let pending = SemanticCall {
        rv: CkRv::PENDING.0,
        ..facts("C_SignEncryptUpdate", 1)
    };
    let (_, peak) = crate::test_alloc::requested_peak_during(|| {
        edge.observe_with_resources(&open).unwrap();
        edge.observe_with_resources(&init).unwrap();
        edge.observe_with_resources(&pending).unwrap();
        assert_eq!(
            (
                edge.resource_usage().active_machines,
                edge.resource_usage().pending_calls
            ),
            (1, 1)
        );
        resources::observe_refunds(
            || drop(edge),
            |bytes| {
                if bytes >= REDUCER_BASE_CHARGE {
                    let state = crate::test_alloc::armed_requested_snapshot();
                    assert!(!state.incomplete);
                    assert_eq!(state.failed_requests, 0);
                    assert_eq!(
                        (state.live_bytes, state.live_blocks),
                        (0, 0),
                        "actual nodes, provenance strings and async payload must be freed before whole-owner refund"
                    );
                }
            },
        );
    });
    assert!(!peak.incomplete);
    assert_eq!(
        (peak.live_bytes, peak.live_blocks, peak.failed_requests),
        (0, 0, 0)
    );
    assert_eq!(
        resources.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH
    );
}

#[test]
fn native_semantic_resource_close_all_sessions_scratch_peak() {
    let resources = SemanticResourcePool::default();
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    for session in 1..=MAX_EDGE_ACTIVE_OPS as u64 {
        edge.observe_with_resources(&unknown_init(session)).unwrap();
    }
    for offset in 1..=MAX_EDGE_SESSIONS as u64 {
        edge.observe_with_resources(&facts("C_OpenSession", 10_000 + offset))
            .unwrap();
    }
    for offset in 1..=MAX_EDGE_PENDING as u64 {
        edge.observe_with_resources(&SemanticCall {
            rv: CkRv::PENDING.0,
            ..facts("C_SignEncryptUpdate", 20_000 + offset)
        })
        .unwrap();
    }
    let before = edge.resource_usage();
    assert_eq!(
        (
            before.open_bindings,
            before.active_machines,
            before.pending_calls
        ),
        (MAX_EDGE_SESSIONS, MAX_EDGE_ACTIVE_OPS, MAX_EDGE_PENDING)
    );
    // Distinct, disjoint raw sessions: every row is its own owner.
    assert_eq!(
        edge.active
            .keys()
            .map(|(session, _)| *session)
            .chain(edge.pending.keys().map(|(session, _)| *session))
            .collect::<BTreeSet<_>>()
            .len(),
        MAX_EDGE_ACTIVE_OPS + MAX_EDGE_PENDING
    );
    let close = facts("C_CloseAllSessions", SESSION_NONE);
    let (_, peak) = crate::test_alloc::requested_peak_during(|| {
        edge.observe_with_resources(&close).unwrap();
    });
    assert!(!peak.incomplete);
    assert_eq!(
        (peak.live_bytes, peak.live_blocks, peak.failed_requests),
        (0, 0, 0)
    );
    assert!(peak.peak_bytes <= resources::SCRATCH_PROVEN_BYTES);
    assert!(peak.realloc_overlap_bytes <= resources::SCRATCH_PROVEN_BYTES);
    assert_eq!(edge.resource_usage(), S1Occupancy::default());
    assert_eq!(edge.unknown(), MAX_EDGE_ACTIVE_OPS as u64);
    assert_eq!(
        resources.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH + REDUCER_BASE_CHARGE
    );
    eprintln!(
        "S1_SCRATCH_ROW close_all_8448 live_peak={} realloc_overlap={} persistent_before={} persistent_after={}",
        peak.peak_bytes,
        peak.realloc_overlap_bytes,
        REDUCER_BASE_CHARGE
            + 1024 * OPEN_BINDING_CHARGE
            + 2048 * ACTIVE_MACHINE_CHARGE
            + 256
                * EdgeSemantics::async_charge(
                    &facts("C_SignEncryptUpdate", 1),
                    &crate::kinds::descriptor("C_SignEncryptUpdate").unwrap()
                ),
        REDUCER_BASE_CHARGE
    );
}

#[test]
fn native_semantic_resource_concentrated_owner_scratch_peak() {
    let resources = SemanticResourcePool::default();
    let mut edge = EdgeSemantics::with_resources(&resources).unwrap();
    edge.observe_with_resources(&facts("C_OpenSession", 1))
        .unwrap();
    for field in pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS)
    {
        if crate::kinds::descriptor(field.name).unwrap().transition == transition::INITIALIZE {
            edge.observe_with_resources(&SemanticCall {
                capture: capture::MECHANISM_UNREADABLE,
                ..facts(field.name, 1)
            })
            .unwrap();
        }
    }
    // All currently supported operation categories on one real session.
    assert_eq!(edge.resource_usage().active_machines, 11);
    // Two canonical Init names establish the same operation category;
    // its replacement is genuine pre-close evidence, not scratch cleanup.
    assert_eq!(edge.cancelled(), 1);
    let cancellations_before_close = edge.cancelled();
    for async_value in 1..=MAX_EDGE_PENDING as u64 {
        edge.observe_with_resources(&SemanticCall {
            rv: CkRv::PENDING.0,
            ..facts("C_SignEncryptUpdate", 1)
        })
        .unwrap();
        edge.observe_with_resources(&SemanticCall {
            target_function: crate::kinds::function_id("C_SignEncryptUpdate").unwrap(),
            async_value,
            ..facts("C_AsyncGetID", 1)
        })
        .unwrap();
    }
    assert_eq!(edge.resource_usage().detached_calls, 256);
    let close = facts("C_CloseSession", 1);
    let (_, peak) =
        crate::test_alloc::requested_peak_during(|| edge.observe_with_resources(&close).unwrap());
    assert!(!peak.incomplete);
    assert_eq!(
        (peak.live_bytes, peak.live_blocks, peak.failed_requests),
        (0, 0, 0)
    );
    assert!(peak.realloc_overlap_bytes <= resources::SCRATCH_PROVEN_BYTES);
    assert_eq!(
        (edge.cancelled(), edge.resource_usage().active_machines),
        (cancellations_before_close + 11, 0)
    );
    assert_eq!(edge.resource_usage().detached_calls, 256);
    assert!(edge.detached.values().all(|id| id.owner.is_none()));
    let (_, cleanup) = crate::test_alloc::requested_peak_during(|| edge.invalidate());
    assert!(!cleanup.incomplete);
    assert_eq!(
        (
            cleanup.peak_bytes,
            cleanup.live_blocks,
            cleanup.failed_requests
        ),
        (0, 0, 0)
    );
    assert_eq!(
        resources.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH + REDUCER_BASE_CHARGE
    );
    eprintln!(
        "S1_SCRATCH_ROW concentrated_owner machines11 async256 live_peak={} realloc_overlap={}",
        peak.peak_bytes, peak.realloc_overlap_bytes
    );
    eprintln!(
        "S1_RESOURCE_TYPES EdgeSemantics={} PendingCall={} AsyncId={} ResourceLease={}",
        std::mem::size_of::<EdgeSemantics>(),
        std::mem::size_of::<PendingCall>(),
        std::mem::size_of::<AsyncId>(),
        std::mem::size_of::<ResourceLease>()
    );
}
