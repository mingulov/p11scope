//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

#[test]
pub(super) fn shared_process_custody_factory_charges_actual_arc_allocations() {
    let registry = CallerRegistry::new(RegistryLimits::default_limits());
    let reserve = registry.semantic_storage_reserver();
    let before = registry.semantic_resource_snapshot().charged_bytes;
    let pin = PidPin::open(std::process::id()).unwrap();
    let inline = 2 * std::mem::size_of::<SharedCallerPin<PidPin>>();
    let requested = CustodyCharge::requested_bytes::<PidPin>(inline).unwrap();
    let (held, allocations, allocated_bytes) = crate::test_alloc::count_allocs_during(|| {
        SharedCallerPin::new(pin, &OsProcessSource, &reserve).unwrap()
    });
    assert_eq!(allocations, 2, "the original pin and its charge peer");
    assert_eq!(
        allocated_bytes + 2 * crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING + inline,
        requested
    );
    assert_eq!(
        registry.semantic_resource_snapshot().charged_bytes,
        before + requested
    );
    let original = OsProcessSource.shared_semantic_custody(&held.pin).unwrap();
    let (shared, sharing_allocations, sharing_bytes) =
        crate::test_alloc::count_allocs_during(|| held.share());
    assert_eq!((sharing_allocations, sharing_bytes), (0, 0));
    assert!(Arc::ptr_eq(&original, &shared.pin));
    eprintln!(
        "actual shared custody: PidPin={} wrapper={} peer={} heap={} charge={}",
        std::mem::size_of::<PidPin>(),
        std::mem::size_of::<SharedCallerPin<PidPin>>(),
        std::mem::size_of::<CustodyCharge>(),
        allocated_bytes,
        requested
    );
    drop((original, shared, held));
    assert_eq!(registry.semantic_resource_snapshot().charged_bytes, before);
}

#[test]
pub(super) fn shared_process_custody_refuses_before_any_arc_allocation() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let reserve = registry.semantic_storage_reserver();
    let before = registry.semantic_resource_snapshot().charged_bytes;
    registry.reference_semantic_resource_limit(before);
    let pin = PidPin::open(std::process::id()).unwrap();
    // The dup succeeding proves the pidfd is open; the witness proves
    // the failed preparation closed it without depending on the fd
    // number staying free (a parallel test may reuse it at once, and
    // every pidfd to one pid shares one identity).
    let witness =
        crate::discovery::identity::test_fixture::PidfdClosureWitness::record(pin.pidfd().unwrap());
    let (result, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
        SharedCallerPin::new(pin, &OsProcessSource, &reserve)
    });
    assert!(result.is_err());
    assert_eq!((allocations, bytes), (0, 0));
    // The just-failed owned preparation closed this pidfd: the number
    // is free (EBADF) or names a different open file description.
    witness.assert_closed();
    assert_eq!(registry.semantic_resource_snapshot().charged_bytes, before);
}

#[test]
pub(super) fn shared_process_custody_strong_and_paired_weak_lifetimes() {
    let registry = CallerRegistry::new(RegistryLimits::default_limits());
    let before = registry.semantic_resource_snapshot().charged_bytes;
    let held = SharedCallerPin::new(
        PidPin::open(std::process::id()).unwrap(),
        &OsProcessSource,
        &registry.semantic_storage_reserver(),
    )
    .unwrap();
    let original = OsProcessSource.shared_semantic_custody(&held.pin).unwrap();
    let second = Arc::clone(&original);
    let weak = PidPin::downgrade_shared(&original).unwrap();
    let weak_second = PidPin::downgrade_shared(&original).unwrap();
    // The dup succeeding proves the pidfd is open; the witness proves
    // the last Arc drop closed it without depending on the fd number
    // staying free (a parallel test may reuse it at once, and every
    // pidfd to one pid shares one identity).
    let witness = crate::discovery::identity::test_fixture::PidfdClosureWitness::record(
        original.pidfd().unwrap(),
    );
    assert!(weak.matches_original(&original));
    let charged = registry.semantic_resource_snapshot().charged_bytes;
    drop(held);
    drop(original);
    assert!(weak.matches_original(&second));
    assert_eq!(registry.semantic_resource_snapshot().charged_bytes, charged);
    drop(second);
    // The paired Weak retains the memory charge, never the pidfd: the
    // number is free (EBADF) or names a different open file description.
    witness.assert_closed();
    assert_eq!(
        registry.semantic_resource_snapshot().charged_bytes,
        charged,
        "paired Weak retains the memory charge, never the pidfd"
    );
    let replacement = Arc::new(PidPin::open(std::process::id()).unwrap());
    assert!(!weak.matches_original(&replacement));
    assert!(
        PidPin::downgrade_shared(&replacement).is_none(),
        "an uncharged Arc is not displayed original custody"
    );
    drop(weak);
    assert_eq!(registry.semantic_resource_snapshot().charged_bytes, charged);
    drop(weak_second);
    assert_eq!(registry.semantic_resource_snapshot().charged_bytes, before);
}

#[test]
pub(super) fn shared_process_custody_weak_drop_first_and_independent_duplicate() {
    use std::os::fd::AsRawFd as _;
    let registry = CallerRegistry::new(RegistryLimits::default_limits());
    let before = registry.semantic_resource_snapshot().charged_bytes;
    let held = SharedCallerPin::new(
        PidPin::open(std::process::id()).unwrap(),
        &OsProcessSource,
        &registry.semantic_storage_reserver(),
    )
    .unwrap();
    let original = OsProcessSource.shared_semantic_custody(&held.pin).unwrap();
    let duplicate = Arc::new(original.try_clone().unwrap());
    assert_ne!(
        original.pidfd().unwrap().as_raw_fd(),
        duplicate.pidfd().unwrap().as_raw_fd()
    );
    assert!(
        PidPin::downgrade_shared(&duplicate).is_none(),
        "a duplicated FD never inherits original allocation accounting"
    );
    let weak = PidPin::downgrade_shared(&original).unwrap();
    drop(weak);
    assert!(registry.semantic_resource_snapshot().charged_bytes > before);
    drop((held, original));
    assert_eq!(registry.semantic_resource_snapshot().charged_bytes, before);
    assert!(duplicate.still_the_same());
}
