//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;
use crate::discovery::caller_registry::OsProcessSource;

/// A pid `/proc` can never hold: reads fail, so generation checks
/// against it are deterministic without fixtures.
const NO_SUCH_PID: u32 = u32::MAX;

fn stop_diff_coordinator(scope: Scope) -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        scope,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap()
}

fn seed(scope: Scope, tasks: &[(u32, Option<u64>)]) -> InventoryCoordinator<OsProcessSource> {
    let mut coordinator = stop_diff_coordinator(scope);
    coordinator
        .newcomers
        .ever_enumerated
        .extend(tasks.iter().copied());
    coordinator
}

/// The stop diff covers what a completed pass enumerated (exact
/// generation match, or recorded without a generation), and flags a
/// never-seen pid, a reused pid (same number, new start-time) and an
/// unreadable-at-stop pid alike as newcomers — except pids the exec
/// gap already names, which are never double-reported.
#[test]
fn stop_diff_covers_enumerated_tasks_and_flags_reuse() {
    let me = std::process::id();
    let live = crate::process::process_start_time(me).unwrap();
    let empty_exec: BTreeSet<(u32, Option<u64>)> = BTreeSet::new();
    assert!(
        seed(Scope::System, &[(me, Some(live))])
            .stop_diff_newcomers(&[me], &empty_exec)
            .is_empty(),
        "the live enumerated incarnation is covered"
    );
    assert!(
        seed(Scope::System, &[(me, None)])
            .stop_diff_newcomers(&[me], &empty_exec)
            .is_empty(),
        "a task recorded without a generation is covered"
    );
    assert_eq!(
        seed(Scope::System, &[]).stop_diff_newcomers(&[NO_SUCH_PID], &empty_exec),
        vec![NO_SUCH_PID],
        "a never-seen pid is a newcomer"
    );
    assert_eq!(
        seed(Scope::System, &[(me, Some(live.wrapping_add(1)))])
            .stop_diff_newcomers(&[me], &empty_exec),
        vec![me],
        "a reused pid reads as a newcomer, never as its predecessor"
    );
    assert!(
        seed(Scope::System, &[(NO_SUCH_PID, Some(7))])
            .stop_diff_newcomers(&[NO_SUCH_PID], &empty_exec)
            .is_empty(),
        "an unreadable-at-stop pid with a recorded start stays covered"
    );
    let exec: BTreeSet<(u32, Option<u64>)> = BTreeSet::from([(NO_SUCH_PID, None)]);
    assert!(
        seed(Scope::System, &[])
            .stop_diff_newcomers(&[NO_SUCH_PID], &exec)
            .is_empty(),
        "a pid the exec gap names is never double-reported"
    );
}

/// The stop diff only considers in-scope tasks: a pid-scoped run
/// never reports foreign pids (even unseen ones), and cgroup scope
/// runs no stop diff (transaction coverage, not scan passes).
#[test]
fn stop_diff_respects_scope() {
    let me = std::process::id();
    let empty_exec: BTreeSet<(u32, Option<u64>)> = BTreeSet::new();
    assert!(
        seed(Scope::Pid(me), &[])
            .stop_diff_newcomers(&[NO_SUCH_PID], &empty_exec)
            .is_empty(),
        "a pid-scoped run ignores foreign pids"
    );
    assert_eq!(
        seed(Scope::Pid(me), &[]).stop_diff_newcomers(&[me], &empty_exec),
        vec![me],
        "an unseen scope target is still a newcomer"
    );
    let cgroup = Scope::Cgroup {
        id: 1,
        path: "/stop-diff-test".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/dev/null").unwrap()),
    };
    assert!(
        seed(cgroup, &[])
            .stop_diff_newcomers(&[me, NO_SUCH_PID], &empty_exec)
            .is_empty(),
        "cgroup scope runs no stop diff"
    );
}

/// Enumeration memory is capped: past the cap departed tasks evict
/// first, so a live enumerated task survives a storm of dead ones
/// and the set stays bounded.
#[test]
fn ever_enumerated_cap_evicts_departed_tasks_first() {
    use crate::inspect_system::{MemberGeneration, MemberStatus, ProcessRecord};
    let me = std::process::id();
    let live = crate::process::process_start_time(me).unwrap();
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        me,
        Some(MemberGeneration {
            start_time: Some(live),
            exe: None,
        }),
    );
    // One live scanned member plus more departed never-admitted
    // members than the cap holds; none of the fabricated pids can
    // exist, so every sweep check is a deterministic eviction.
    for index in 0..=EVER_ENUMERATED_CAP {
        catalog.processes.push(ProcessRecord {
            pid: NO_SUCH_PID - index as u32,
            status: MemberStatus::NotSelected { loss: None },
            work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
            own_work: 0,
            objects: Vec::new(),
            generation: Some(MemberGeneration {
                start_time: Some(7_000 + index as u64),
                exe: None,
            }),
            complete_scan: None,
            application: super::scan_freshness_tests::unexamined_application(),
            hints_examined: true,
        });
    }
    let mut coordinator = stop_diff_coordinator(Scope::System);
    coordinator.note_applied_scan_tasks(&catalog);
    let remembered = coordinator.ever_enumerated_for_test();
    assert!(
        remembered.len() <= EVER_ENUMERATED_CAP,
        "enumeration memory stays capped: {}",
        remembered.len()
    );
    assert!(
        remembered.contains(&(me, Some(live))),
        "the live enumerated task survives the cap"
    );
    assert!(
        !remembered.contains(&(
            NO_SUCH_PID - EVER_ENUMERATED_CAP as u32,
            Some(7_000 + EVER_ENUMERATED_CAP as u64)
        )),
        "departed tasks evict first"
    );
}
