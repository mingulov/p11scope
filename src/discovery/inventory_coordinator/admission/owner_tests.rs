//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The decisions of the admission owner that need no process: which
//! absence counts, and that every unattributed call is counted once.

use super::*;
use crate::attach::Scope;
use crate::discovery::hooks::HookRegistry;

const CALLER: CallerId = CallerId(4);
const MODULE: ModuleId = ModuleId(2);

fn image(cookie: u64) -> ImageIdentity {
    ImageIdentity {
        task_cookie: cookie,
        exec_id: 1,
    }
}

fn first_call_at(ns: u64) -> Admission {
    let mut owner = Admission::default();
    owner.note_first_call(CALLER, ns);
    owner
}

/// A scan that started before the caller's first call may have read the
/// process before it loaded the provider: it proves no absence.
#[test]
fn absence_from_a_scan_older_than_the_first_call_proves_nothing() {
    let owner = first_call_at(150);
    assert_eq!(owner.absent(CALLER, MODULE, true, Some(149)), None);
    assert_eq!(owner.absent(CALLER, MODULE, false, Some(149)), None);
}

#[test]
fn absence_from_a_scan_started_at_or_after_the_first_call_counts() {
    let owner = first_call_at(150);
    for started in [150, 200] {
        let absent = owner
            .absent(CALLER, MODULE, true, Some(started))
            .expect("the scan may say so");
        assert_eq!(
            (absent.caller(), absent.module(), absent.complete()),
            (CALLER, MODULE, true)
        );
    }
}

/// Evidence without a measured start is taken at its word, and a caller
/// never admitted on a call has nothing to compare with.
#[test]
fn absence_without_a_start_or_without_a_first_call_counts() {
    let owner = first_call_at(150);
    assert!(owner.absent(CALLER, MODULE, true, None).is_some());
    assert!(owner.absent(CallerId(5), MODULE, true, Some(1)).is_some());
}

#[test]
fn the_earliest_first_call_stands_until_the_caller_is_forgotten() {
    let mut owner = first_call_at(150);
    owner.note_first_call(CALLER, 200);
    assert!(owner.absent(CALLER, MODULE, true, Some(160)).is_some());
    owner.note_first_call(CALLER, 100);
    assert_eq!(owner.absent(CALLER, MODULE, true, Some(99)), None);
    owner.forget_caller(CALLER);
    assert!(owner.absent(CALLER, MODULE, true, Some(1)).is_some());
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
) -> Vec<String> {
    coordinator.registry_mut().publish();
    coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == UNATTRIBUTED_CALLS_SUBJECT)
        .map(|gap| gap.reason.clone())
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
            ModuleKey::physical(7, 7, 777, None, "/owner/provider.so"),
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
    assert_eq!(
        unattributed_rows(&mut coordinator),
        vec![
            "6 calls: 3 made before a scan identified the program; \
             2 from programs whose identity could not be proven; \
             1 made while the admission queue was full"
                .to_string()
        ]
    );
}

/// A capture that attributed every call says nothing.
#[test]
fn no_unattributed_call_no_row() {
    let mut coordinator = coordinator();
    coordinator.name_unattributed_calls();
    assert!(coordinator.skip_demand_at_finish().is_empty());
    assert_eq!(unattributed_rows(&mut coordinator), Vec::<String>::new());
}
