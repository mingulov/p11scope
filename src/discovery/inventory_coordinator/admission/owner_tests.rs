//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The decisions of the admission owner that need no process: which
//! absence counts, and that every unattributed call is counted once.

use super::*;
use crate::attach::Scope;
use crate::discovery::caller_registry::{ImageAuthority, RegistryLimits};
use crate::discovery::hooks::HookRegistry;
use crate::discovery::inventory_workload::Harness;

const CALLER: CallerId = CallerId(4);
const MODULE: ModuleId = ModuleId(2);

fn image(cookie: u64) -> ImageIdentity {
    ImageIdentity {
        task_cookie: cookie,
        exec_id: 1,
    }
}

fn absent(first_call_ns: Option<u64>, complete: bool, started_ns: u64) -> Option<ProvenAbsent> {
    Admission::absent(first_call_ns, CALLER, MODULE, complete, started_ns)
}

/// A scan that started before the caller's first call may have read the
/// process before it loaded the provider: it proves no absence.
#[test]
fn absence_from_a_scan_older_than_the_first_call_proves_nothing() {
    assert_eq!(absent(Some(150), true, 149), None);
    assert_eq!(absent(Some(150), false, 149), None);
}

#[test]
fn absence_from_a_scan_started_at_or_after_the_first_call_counts() {
    for started in [150, 200] {
        let absent = absent(Some(150), true, started).expect("the scan may say so");
        assert_eq!(
            (absent.caller(), absent.module(), absent.complete()),
            (CALLER, MODULE, true)
        );
    }
}

/// A mapping without a known call has nothing to compare with.
#[test]
fn absence_without_a_first_call_counts() {
    assert!(absent(None, true, 1).is_some());
}

fn coordinator() -> InventoryCoordinator<crate::discovery::caller_registry::OsProcessSource> {
    InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        crate::discovery::caller_registry::OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .expect("a test coordinator builds")
}

fn unattributed_rows(
    coordinator: &mut InventoryCoordinator<crate::discovery::caller_registry::OsProcessSource>,
) -> Vec<Option<u64>> {
    coordinator.registry_mut().publish();
    coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == UNATTRIBUTED_CALLS_SUBJECT)
        .map(|gap| gap.units)
        .collect()
}

/// Calls whose source left the queue unbound count when the Binding ends,
/// unless the same Binding still bound the image. The count is named once.
#[test]
fn calls_that_left_the_queue_count_only_when_their_image_stays_unbound() {
    let domain = NativeDomainId::mint();
    let mut coordinator = coordinator();
    coordinator
        .semantic_bindings
        .insert_for_test(semantics::SemanticCallerBinding::scripted(
            CALLER,
            ModuleKey::known(
                crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 777),
                None,
            ),
            domain,
            image(11),
            Arc::new(PidPin::test_proc_only(1234)),
        ))
        .expect("a scripted binding inserts");
    let owner = &mut coordinator.admission;
    owner.leave(image(11), 5, LeftUnbound::HandedToPass);
    owner.leave(image(12), 3, LeftUnbound::HandedToPass);
    owner.leave(image(13), 2, LeftUnbound::Refused);
    owner.leave(image(14), 1, LeftUnbound::QueueFull);
    assert_eq!(owner.unattributed, UnattributedCalls::default());
    let _ = coordinator.settle_demand_after_binding(domain);
    assert_eq!(
        coordinator.admission.unattributed,
        UnattributedCalls {
            waiting: 0,
            handed_to_pass: 3,
            refused: 2,
            queue_full: 1,
        }
    );
    coordinator.name_unattributed_calls();
    coordinator.name_unattributed_calls();
    assert_eq!(unattributed_rows(&mut coordinator), vec![Some(6)]);
}

/// A capture that attributed every call says nothing.
#[test]
fn no_unattributed_call_no_row() {
    let mut coordinator = coordinator();
    coordinator.name_unattributed_calls();
    assert!(coordinator.skip_demand_at_finish().is_empty());
    assert_eq!(unattributed_rows(&mut coordinator), Vec::new());
}

/// A native commit admits its caller only under the owner bound to it.
#[test]
fn a_native_commit_admits_only_under_the_bound_owner() {
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    harness.source().spawn(7, 500);
    let coordinator = harness.coordinator_mut();
    let caller = coordinator
        .adapter_mut()
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let owner = ProcessViewId::for_test(1);
    assert_eq!(coordinator.admit_native_caller(caller, owner), None);
    coordinator.native_owners.bind(caller, owner);
    assert_eq!(
        coordinator.admit_native_caller(caller, ProcessViewId::for_test(2)),
        None
    );
    let admitted = coordinator.admit_native_caller(caller, owner).unwrap();
    assert_eq!((admitted.caller(), admitted.pid()), (caller, 7));
}
