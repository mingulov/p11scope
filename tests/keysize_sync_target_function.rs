//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `--key-sizes` stamps `target_function` on synchronous events; sync
//! lifecycle consumers must ignore it.
//!
//! The length path stamps `target_function = descriptor - 1` on
//! synchronous journal events while the base path leaves
//! `FUNCTION_NONE`. Userspace async routing keys off the slot's
//! lifecycle, never the stamped field: a sync slot's events take the
//! sync path with identical outcomes whether the field is stamped or
//! `FUNCTION_NONE`.

use p11scope::discovery::identity::PinnedObjectId;
use p11scope::kinds;
use p11scope::plan::{AttachPlan, ModuleId, Slot};
use p11scope::semantics::{ProcessKey, State};
use p11scope_ebpf_common::{FUNCTION_NONE, event_type};

/// Two owned slots: a sync login slot (index 0) and an async
/// completion slot (index 1, for the negative control).
fn two_slot_plan() -> AttachPlan {
    fn slot(index: u32, name: &str) -> Slot {
        let (descriptor, ambiguous) = kinds::descriptor_index(&[name.to_string()]);
        assert!(
            !ambiguous && descriptor != 0,
            "{name} takes a semantic descriptor"
        );
        Slot {
            index,
            descriptor_index: descriptor,
            object: PinnedObjectId(7),
            object_path: "test-provider.so".to_string(),
            file_offset: 0x1000u64 + u64::from(index) * 0x100,
            names: vec![name.to_string()],
            aliased: false,
            semantics: kinds::descriptor(name).expect("known function"),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![ModuleId(0)],
        }
    }
    AttachPlan::from_slots(vec![slot(0, "C_Login"), slot(1, "C_AsyncComplete")])
}

fn call(slot: u32, target_function: u32) -> p11scope_ebpf_common::Event {
    p11scope_ebpf_common::Event {
        slot,
        target_function,
        session: 100,
        rv: 0,
        capture: 0,
        event_type: event_type::CALL,
        cgroup_id: 1,
        pid_tgid: (u64::from(100u32) << 32) | u64::from(100u32),
        ..p11scope_ebpf_common::Event::default()
    }
}

/// Sync twins: the same login call with `FUNCTION_NONE` and with a
/// stamped `target_function` takes the sync path with identical
/// outcomes — recorded logins, evidence and cgroup counts — and no
/// async accounting.
#[test]
fn sync_lifecycle_ignores_a_stamped_target_function() {
    let plan = two_slot_plan();
    let process = ProcessKey::from_pid(100);
    assert_eq!(
        kinds::descriptor("C_Login")
            .expect("known function")
            .lifecycle,
        p11scope_ebpf_common::lifecycle::LOGIN,
        "the sync slot must carry a sync lifecycle"
    );
    // The length-path stamp shape: a nonzero cookie-derived ordinal,
    // never FUNCTION_NONE.
    let stamped = kinds::function_id("C_Login").expect("C_Login has an id");
    assert_ne!(
        stamped, FUNCTION_NONE,
        "the stamp must differ from FUNCTION_NONE"
    );
    let mut base = State::new(&plan);
    base.observe_process(process, &call(0, FUNCTION_NONE));
    let mut stamped_state = State::new(&plan);
    stamped_state.observe_process(process, &call(0, stamped));
    assert_eq!(
        base.semantic_evidence(),
        stamped_state.semantic_evidence(),
        "stamped and unstamped sync calls must leave identical evidence"
    );
    assert_eq!(
        base.logins(),
        stamped_state.logins(),
        "stamped and unstamped sync calls must record identical logins"
    );
    assert_eq!(
        base.cgroups(),
        stamped_state.cgroups(),
        "stamped and unstamped sync calls must count identical cgroups"
    );
    // Non-vacuity: the login was actually recorded, with no async
    // accounting on either twin.
    assert!(!base.logins().is_empty(), "the sync login must be recorded");
    assert_eq!(
        base.semantic_evidence().async_target_failures,
        0,
        "sync calls must not touch async-target accounting"
    );
}

/// Negative control: the same harness DOES count async-target
/// failures for async-lifecycle slots, so the sync twins' zero is
/// meaningful, not a dead counter.
#[test]
fn async_counter_stays_live_for_unroutable_async_evidence() {
    let plan = two_slot_plan();
    let process = ProcessKey::from_pid(100);
    let mut state = State::new(&plan);
    state.observe_process(process, &call(1, FUNCTION_NONE));
    assert_eq!(
        state.semantic_evidence().async_target_failures,
        1,
        "an unroutable async completion must count exactly one async-target failure"
    );
}
