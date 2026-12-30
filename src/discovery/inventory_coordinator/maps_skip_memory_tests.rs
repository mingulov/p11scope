//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;
use crate::discovery::caller_registry::OsProcessSource;

fn skip_coordinator() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap()
}

fn generation(start_time: Option<u64>) -> Option<crate::inspect_system::MemberGeneration> {
    Some(crate::inspect_system::MemberGeneration {
        start_time,
        exe: None,
    })
}

fn catalog_with_digests(
    digests: BTreeMap<u32, (Option<u64>, u64)>,
) -> crate::inspect_system::Catalog {
    let mut catalog = super::tests::capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        11,
        generation(Some(110)),
    );
    // A collection digests only processes it listed: every digest here
    // belongs to a process whose scan finished with nothing found.
    catalog.processes = digests
        .iter()
        .map(|(pid, (start, _))| scanned_clean(*pid, *start))
        .collect();
    catalog.sweep_digests = digests;
    catalog
}

/// A process whose own scan finished and found nothing.
fn scanned_clean(pid: u32, start_time: Option<u64>) -> crate::inspect_system::ProcessRecord {
    crate::inspect_system::ProcessRecord {
        pid,
        status: crate::inspect_system::MemberStatus::Scanned,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: Vec::new(),
        generation: generation(start_time),
        complete_scan: None,
        application: crate::inspect_identity::InspectApplicationResult::Unknown(
            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
        ),
        hints_examined: true,
    }
}

#[test]
fn applied_pass_records_sweep_digests_for_the_next_pass() {
    let mut coordinator = skip_coordinator();
    let digests: BTreeMap<u32, (Option<u64>, u64)> =
        [(11, (Some(110), 0xA11CE)), (12, (None, 0xB0B))]
            .into_iter()
            .collect();
    coordinator.note_applied_scan_tasks(&catalog_with_digests(digests.clone()));
    assert_eq!(
        coordinator.maps_priors_for_test(),
        digests,
        "the next collection must see this pass's digests"
    );
}

#[test]
fn departed_pids_leave_prior_memory() {
    let mut coordinator = skip_coordinator();
    coordinator.note_applied_scan_tasks(&catalog_with_digests(
        [(11, (Some(110), 1)), (12, (Some(120), 2))]
            .into_iter()
            .collect(),
    ));
    coordinator.note_applied_scan_tasks(&catalog_with_digests(
        [(11, (Some(110), 3))].into_iter().collect(),
    ));
    assert_eq!(
        coordinator.maps_priors_for_test(),
        [(11, (Some(110), 3))].into_iter().collect(),
        "a pid the pass never saw must not linger as proven-unchanged"
    );
}

#[test]
fn rolling_backstop_withholds_one_cohort_each_pass() {
    let mut coordinator = skip_coordinator();
    coordinator.note_applied_scan_tasks(&catalog_with_digests(
        [
            (10, (Some(100), 1)),
            (11, (Some(110), 2)),
            (12, (Some(120), 3)),
            (13, (Some(130), 4)),
        ]
        .into_iter()
        .collect(),
    ));
    for (pass, withheld) in [(0u64, 12), (1, 13), (2, 10), (3, 11), (7, 11)] {
        coordinator.scan_pass.passes = pass;
        let priors = coordinator.priors_for_collection().digests;
        assert!(
            !priors.contains_key(&withheld),
            "pass {pass} must withhold pid {withheld} (cohort {})",
            pass % super::SKIP_BACKSTOP_EVERY
        );
        assert_eq!(
            priors.len(),
            3,
            "pass {pass} must carry the other three cohorts (uniform cost, no full rescan)"
        );
    }
    assert_eq!(
        super::SKIP_BACKSTOP_EVERY,
        4,
        "the backstop cadence is pinned"
    );
}

#[test]
fn every_stable_pid_reproves_within_four_passes() {
    let mut coordinator = skip_coordinator();
    coordinator.note_applied_scan_tasks(&catalog_with_digests(
        [
            (10, (Some(100), 1)),
            (11, (Some(110), 2)),
            (12, (Some(120), 3)),
            (13, (Some(130), 4)),
        ]
        .into_iter()
        .collect(),
    ));
    for start in [0u64, 1, 5] {
        for pid in [10u32, 11, 12, 13] {
            let mut withheld = 0;
            for pass in start..start + 4 {
                coordinator.scan_pass.passes = pass;
                if !coordinator
                    .priors_for_collection()
                    .digests
                    .contains_key(&pid)
                {
                    withheld += 1;
                }
            }
            assert_eq!(
                withheld,
                1,
                "pid {pid} must re-prove exactly once in passes {start}..{}",
                start + 4
            );
        }
    }
}

#[test]
fn rolling_spreads_reproofs_uniformly_across_passes() {
    use crate::inspect_system::{digest_maps_snapshot, unchanged_skip_set};
    use scopekit_procfs::maps::{Device, MapEntry};
    let entry = MapEntry {
        start: 0x1000,
        end: 0x2000,
        permissions: *b"r-xp",
        file_offset: 0,
        device: Device { major: 8, minor: 1 },
        inode: 11,
        raw_path: Some(b"/usr/bin/sleep".to_vec()),
    };
    let digest = digest_maps_snapshot(std::slice::from_ref(&entry));
    let sweep = vec![
        (10, vec![entry.clone()]),
        (11, vec![entry.clone()]),
        (12, vec![entry.clone()]),
        (13, vec![entry]),
    ];
    let mut coordinator = skip_coordinator();
    coordinator.note_applied_scan_tasks(&catalog_with_digests(
        [
            (10, (Some(100), digest)),
            (11, (Some(110), digest)),
            (12, (Some(120), digest)),
            (13, (Some(130), digest)),
        ]
        .into_iter()
        .collect(),
    ));
    let live = |pid: u32| match pid {
        10 => Some(100),
        11 => Some(110),
        12 => Some(120),
        _ => Some(130),
    };
    let scanned: BTreeSet<u32> = sweep.iter().map(|(pid, _)| *pid).collect();
    for pass in 0u64..4 {
        coordinator.scan_pass.passes = pass;
        let priors = coordinator.priors_for_collection();
        let skip = unchanged_skip_set(&sweep, &priors, live, &scanned);
        assert_eq!(
            skip.len(),
            3,
            "pass {pass} must skip three and re-prove one (uniform cost, no backstop lottery)"
        );
    }
}

/// The rolling backstop composes into the skip set: the withheld
/// cohort's priors re-prove through `unchanged_skip_set`, so a
/// same-maps file swap surfaces within four passes. Each pass skips
/// exactly its three carried cohorts and re-decodes its own cohort;
/// every pid both skips and re-proves across the window.
#[test]
fn rolling_backstop_cohort_rescans_through_the_skip_set() {
    use crate::inspect_system::{digest_maps_snapshot, unchanged_skip_set};
    use scopekit_procfs::maps::{Device, MapEntry};
    let entry = MapEntry {
        start: 0x1000,
        end: 0x2000,
        permissions: *b"r-xp",
        file_offset: 0,
        device: Device { major: 8, minor: 1 },
        inode: 11,
        raw_path: Some(b"/usr/bin/sleep".to_vec()),
    };
    let digest = digest_maps_snapshot(std::slice::from_ref(&entry));
    let sweep = vec![
        (10, vec![entry.clone()]),
        (11, vec![entry.clone()]),
        (12, vec![entry.clone()]),
        (13, vec![entry]),
    ];
    let mut coordinator = skip_coordinator();
    coordinator.note_applied_scan_tasks(&catalog_with_digests(
        [
            (10, (Some(100), digest)),
            (11, (Some(110), digest)),
            (12, (Some(120), digest)),
            (13, (Some(130), digest)),
        ]
        .into_iter()
        .collect(),
    ));
    let live = |pid: u32| match pid {
        10 => Some(100),
        11 => Some(110),
        12 => Some(120),
        _ => Some(130),
    };
    let scanned: BTreeSet<u32> = sweep.iter().map(|(pid, _)| *pid).collect();
    for (pass, reproving) in [(0u64, 12u32), (1, 13), (2, 10), (3, 11)] {
        coordinator.scan_pass.passes = pass;
        let priors = coordinator.priors_for_collection();
        let skip = unchanged_skip_set(&sweep, &priors, live, &scanned);
        let expected: BTreeSet<u32> = [10, 11, 12, 13]
            .into_iter()
            .filter(|pid| *pid != reproving)
            .collect();
        assert_eq!(
            skip,
            expected,
            "pass {pass} must re-prove pid {reproving} (cohort {}) and skip its three stable peers",
            pass % super::SKIP_BACKSTOP_EVERY
        );
    }
}

#[test]
fn swapped_library_surfaces_within_four_rolling_passes() {
    use crate::inspect_system::{digest_maps_snapshot, unchanged_skip_set};
    use scopekit_procfs::maps::{Device, MapEntry};
    let entry = MapEntry {
        start: 0x1000,
        end: 0x2000,
        permissions: *b"r-xp",
        file_offset: 0,
        device: Device { major: 8, minor: 1 },
        inode: 11,
        raw_path: Some(b"/usr/lib/libprovider.so".to_vec()),
    };
    let digest = digest_maps_snapshot(std::slice::from_ref(&entry));
    let sweep = vec![(42, vec![entry])];
    let mut coordinator = skip_coordinator();
    coordinator.note_applied_scan_tasks(&catalog_with_digests(
        [(42, (Some(420), digest))].into_iter().collect(),
    ));
    let live = |_: u32| Some(420);
    let scanned: BTreeSet<u32> = sweep.iter().map(|(pid, _)| *pid).collect();
    let mut reproofs = 0;
    for pass in 0u64..4 {
        coordinator.scan_pass.passes = pass;
        let priors = coordinator.priors_for_collection();
        if !unchanged_skip_set(&sweep, &priors, live, &scanned).contains(&42) {
            reproofs += 1;
        }
    }
    assert_eq!(
        reproofs, 1,
        "an in-place file swap (same maps, new bytes) must force a re-decode within 4 passes"
    );
}

#[test]
fn new_library_scans_on_the_next_pass_under_rolling() {
    use crate::inspect_system::{digest_maps_snapshot, unchanged_skip_set};
    use scopekit_procfs::maps::{Device, MapEntry};
    let before = MapEntry {
        start: 0x1000,
        end: 0x2000,
        permissions: *b"r-xp",
        file_offset: 0,
        device: Device { major: 8, minor: 1 },
        inode: 11,
        raw_path: Some(b"/usr/bin/sleep".to_vec()),
    };
    let after = MapEntry {
        start: 0x3000,
        end: 0x4000,
        permissions: *b"r-xp",
        file_offset: 0,
        device: Device { major: 8, minor: 1 },
        inode: 33,
        raw_path: Some(b"/usr/lib/softhsm/libsofthsm2.so".to_vec()),
    };
    let digest = digest_maps_snapshot(std::slice::from_ref(&before));
    let sweep = vec![(42, vec![before, after])];
    let mut coordinator = skip_coordinator();
    coordinator.note_applied_scan_tasks(&catalog_with_digests(
        [(42, (Some(420), digest))].into_iter().collect(),
    ));
    let live = |_: u32| Some(420);
    let scanned: BTreeSet<u32> = sweep.iter().map(|(pid, _)| *pid).collect();
    for pass in 0u64..4 {
        coordinator.scan_pass.passes = pass;
        let priors = coordinator.priors_for_collection();
        assert!(
            !unchanged_skip_set(&sweep, &priors, live, &scanned).contains(&42),
            "a dlopen must rescan on pass {pass} (new mappings never wait for the backstop)"
        );
    }
}

#[test]
fn fresh_coordinator_carries_no_priors() {
    let coordinator = skip_coordinator();
    assert!(
        coordinator.priors_for_collection().digests.is_empty(),
        "the first pass scans everything"
    );
}

/// An applied pass groups its watch-feeding mappers by object so
/// the next collection re-decodes one representative per group;
/// rolling keeps the groups every pass (representatives always
/// pin, so peers always confirm). RED: rolling does not exist yet.
#[test]
fn applied_pass_records_pinned_mappers_and_rolling_keeps_them() {
    use crate::inspect_system::{MemberStatus, ProcessRecord};
    let mut coordinator = skip_coordinator();
    let mut catalog = catalog_with_digests([(11, (Some(110), 1))].into_iter().collect());
    catalog.processes.push(ProcessRecord {
        pid: 12,
        status: MemberStatus::Scanned,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: vec![0],
        generation: generation(Some(120)),
        complete_scan: None,
        application: crate::inspect_identity::InspectApplicationResult::Unknown(
            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
        ),
        hints_examined: true,
    });
    coordinator.note_applied_scan_tasks(&catalog);
    for pass in [0u64, 3] {
        coordinator.scan_pass.passes = pass;
        assert_eq!(
            coordinator.priors_for_collection().mapper_groups,
            [(12usize, BTreeSet::from([12]))].into_iter().collect(),
            "pass {pass} must keep mapper groups (a dangling mapper re-decodes)"
        );
    }
}

/// Co-mappers of one watch-feeding object share a group: next pass
/// one of them re-decodes and the rest skip. Dangling indices never
/// group (each dangling mapper re-decodes alone). RED: grouping
/// does not exist yet.
#[test]
fn applied_pass_groups_co_mappers_of_one_object_together() {
    use crate::inspect_system::{AdmissionRecord, CatalogObject, MemberStatus, ProcessRecord};
    use scopekit_procfs::maps::{Device, ObjectKey};
    let mut coordinator = skip_coordinator();
    let mut catalog = catalog_with_digests([(11, (Some(110), 1))].into_iter().collect());
    catalog.objects = vec![CatalogObject {
        path: "/admitted.so".into(),
        key: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 1,
        },
        identity: Some(crate::discovery::identity::KernelFileIdentity::scripted(
            8, 1, 1,
        )),
        reported: true,
        sha256: None,
        build_id: None,
        identity_source: None,
        note: None,
        pre_copy_up: false,
        mappings: Vec::new(),
        observations: Vec::new(),
        admission: AdmissionRecord::Admitted {
            class: "exact",
            endpoints: 3,
        },
    }];
    let record = |pid| ProcessRecord {
        pid,
        status: MemberStatus::Scanned,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: vec![0],
        generation: generation(Some(120)),
        complete_scan: None,
        application: crate::inspect_identity::InspectApplicationResult::Unknown(
            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
        ),
        hints_examined: true,
    };
    catalog.processes.push(record(12));
    catalog.processes.push(record(13));
    coordinator.note_applied_scan_tasks(&catalog);
    coordinator.scan_pass.passes = 0;
    assert_eq!(
        coordinator.priors_for_collection().mapper_groups,
        [(0usize, BTreeSet::from([12, 13]))].into_iter().collect(),
        "co-mappers of one admitted object must share a group"
    );
}

/// Two mappers of one dangling index never share a group: each
/// re-decodes alone (fail toward never-skip). RED: grouping does
/// not exist yet.
#[test]
fn dangling_mappers_never_share_a_group() {
    use crate::inspect_system::{MemberStatus, ProcessRecord};
    let mut coordinator = skip_coordinator();
    let mut catalog = catalog_with_digests([(11, (Some(110), 1))].into_iter().collect());
    let record = |pid| ProcessRecord {
        pid,
        status: MemberStatus::Scanned,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: vec![0],
        generation: generation(Some(120)),
        complete_scan: None,
        application: crate::inspect_identity::InspectApplicationResult::Unknown(
            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
        ),
        hints_examined: true,
    };
    catalog.processes.push(record(12));
    catalog.processes.push(record(13));
    coordinator.note_applied_scan_tasks(&catalog);
    coordinator.scan_pass.passes = 0;
    assert_eq!(
        coordinator.priors_for_collection().mapper_groups,
        [
            (12usize, BTreeSet::from([12])),
            (13usize, BTreeSet::from([13])),
        ]
        .into_iter()
        .collect(),
        "dangling indices must fail toward never-skip, never toward grouping"
    );
}

/// Only mappers of watch-feeding objects join groups: a member
/// mapping solely refused objects skips like any examined member
/// (nothing to flap: refused modules carry no watch and render
/// refused whatever the mapping state). RED: the memory is
/// admission-blind and records both mappers.
#[test]
fn only_admitted_object_mappers_join_the_never_skip_set() {
    use crate::inspect_system::{AdmissionRecord, CatalogObject, MemberStatus, ProcessRecord};
    use scopekit_procfs::maps::{Device, ObjectKey};
    let mut coordinator = skip_coordinator();
    let mut catalog = catalog_with_digests([(11, (Some(110), 1))].into_iter().collect());
    let key = |inode| ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode,
    };
    let object = |path: &str, inode: u64, admission: AdmissionRecord| CatalogObject {
        path: path.into(),
        key: key(inode),
        identity: Some(crate::discovery::identity::KernelFileIdentity::scripted(
            8, 1, inode,
        )),
        reported: true,
        sha256: None,
        build_id: None,
        identity_source: None,
        note: None,
        pre_copy_up: false,
        mappings: Vec::new(),
        observations: Vec::new(),
        admission,
    };
    catalog.objects = vec![
        object(
            "/admitted.so",
            1,
            AdmissionRecord::Admitted {
                class: "exact",
                endpoints: 3,
            },
        ),
        object(
            "/refused.so",
            2,
            AdmissionRecord::Refused {
                class: "heuristic",
                reason: "test".into(),
                kind: crate::plan::RefusalKind::CapacityWhole,
            },
        ),
    ];
    let record = |pid, objects| ProcessRecord {
        pid,
        status: MemberStatus::Scanned,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects,
        generation: generation(Some(120)),
        complete_scan: None,
        application: crate::inspect_identity::InspectApplicationResult::Unknown(
            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
        ),
        hints_examined: true,
    };
    catalog.processes.push(record(12, vec![0]));
    catalog.processes.push(record(13, vec![1]));
    coordinator.note_applied_scan_tasks(&catalog);
    coordinator.scan_pass.passes = 0;
    assert_eq!(
        coordinator.priors_for_collection().mapper_groups,
        [(0usize, BTreeSet::from([12]))].into_iter().collect(),
        "the refused-only mapper must skip (its modules carry no watch)"
    );
}

/// A mapper whose object index dangles (out of range of a catalog
/// that does hold real objects) files as its own per-pid singleton:
/// the dangling fail-safe fails toward never-skip, so the member
/// re-decodes alone instead of grouping or skipping. The admitted
/// group and the refused exclusion are unaffected.
#[test]
fn dangling_mapper_in_a_mixed_catalog_files_as_its_own_singleton() {
    use crate::inspect_system::{AdmissionRecord, CatalogObject, MemberStatus, ProcessRecord};
    use scopekit_procfs::maps::{Device, ObjectKey};
    let mut coordinator = skip_coordinator();
    let mut catalog = catalog_with_digests([(11, (Some(110), 1))].into_iter().collect());
    let key = |inode| ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode,
    };
    let object = |path: &str, inode: u64, admission: AdmissionRecord| CatalogObject {
        path: path.into(),
        key: key(inode),
        identity: Some(crate::discovery::identity::KernelFileIdentity::scripted(
            8, 1, inode,
        )),
        reported: true,
        sha256: None,
        build_id: None,
        identity_source: None,
        note: None,
        pre_copy_up: false,
        mappings: Vec::new(),
        observations: Vec::new(),
        admission,
    };
    catalog.objects = vec![
        object(
            "/admitted.so",
            1,
            AdmissionRecord::Admitted {
                class: "exact",
                endpoints: 3,
            },
        ),
        object(
            "/refused.so",
            2,
            AdmissionRecord::Refused {
                class: "heuristic",
                reason: "test".into(),
                kind: crate::plan::RefusalKind::CapacityWhole,
            },
        ),
    ];
    let record = |pid, objects| ProcessRecord {
        pid,
        status: MemberStatus::Scanned,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects,
        generation: generation(Some(120)),
        complete_scan: None,
        application: crate::inspect_identity::InspectApplicationResult::Unknown(
            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
        ),
        hints_examined: true,
    };
    catalog.processes.push(record(12, vec![0]));
    catalog.processes.push(record(13, vec![1]));
    // Index 9 dangles: the catalog holds two objects, so no fixture
    // "fix" can make it valid without rewriting this test.
    catalog.processes.push(record(14, vec![9]));
    coordinator.note_applied_scan_tasks(&catalog);
    coordinator.scan_pass.passes = 0;
    assert_eq!(
        coordinator.priors_for_collection().mapper_groups,
        [
            (0usize, BTreeSet::from([12])),
            (16usize, BTreeSet::from([14])),
        ]
        .into_iter()
        .collect(),
        "the dangling mapper must re-decode alone (singleton key objects.len() + pid)"
    );
}

/// One listed process per entry, each scanned cleanly unless the test
/// then says otherwise.
fn listed(pids: &[u32]) -> crate::inspect_system::Catalog {
    catalog_with_digests(
        pids.iter()
            .map(|pid| (*pid, (Some(u64::from(*pid) * 10), 7)))
            .collect(),
    )
}

fn record(
    catalog: &mut crate::inspect_system::Catalog,
    pid: u32,
) -> &mut crate::inspect_system::ProcessRecord {
    catalog
        .processes
        .iter_mut()
        .find(|process| process.pid == pid)
        .unwrap()
}

/// Priors over every pass cohort: who may be skipped at all.
fn owed_nothing(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
) -> (BTreeSet<u32>, BTreeSet<u32>) {
    let mut skippable = BTreeSet::new();
    let mut holders = BTreeSet::new();
    for pass in 0..super::SKIP_BACKSTOP_EVERY {
        coordinator.scan_pass.passes = pass;
        let priors = coordinator.priors_for_collection();
        skippable.extend(priors.digests.keys().copied());
        holders.extend(priors.holders);
    }
    (skippable, holders)
}

/// What is owed a scan stays out of the priors: a scan with a gap of its
/// own, a refused or unread process, one only matched by maps and never
/// scanned, and a provider with exports and no table yet.
#[test]
fn only_processes_owed_nothing_enter_the_skip_priors() {
    use crate::inspect_system::{MemberStatus, PidGap};
    let mut coordinator = skip_coordinator();
    let mut catalog = listed(&[11, 12, 13, 14, 15, 16, 17]);
    catalog.skipped.push(PidGap {
        pid: Some(12),
        subject: "/proc/12/maps".into(),
        reason: "the capture budget stopped the scan".into(),
        generic: false,
        repeats: 1,
    });
    record(&mut catalog, 13).status = MemberStatus::Unreadable {
        reason: "denied".into(),
    };
    record(&mut catalog, 14).status = MemberStatus::MapsMatched;
    record(&mut catalog, 15).status = MemberStatus::NotSelected { loss: None };
    // Provider holders: 16 with a table still to come, 17 complete.
    let mut object = provider_object();
    object.observations = vec![seen(16, false), seen(17, true)];
    catalog.objects = vec![object];
    record(&mut catalog, 16).objects = vec![0];
    record(&mut catalog, 17).objects = vec![0];
    coordinator.note_applied_scan_tasks(&catalog);
    let (skippable, holders) = owed_nothing(&mut coordinator);
    assert_eq!(skippable, BTreeSet::from([11, 17]));
    assert_eq!(holders, BTreeSet::from([17]));
}

/// A process left unread because nothing changed stays owed nothing and
/// keeps its place in the pass cursor; a later pass that does not leave
/// it as unchanged, and does not scan it, owes it a scan again.
#[test]
fn an_unchanged_unread_process_keeps_what_its_scan_earned() {
    use crate::inspect_system::MemberStatus;
    let mut coordinator = skip_coordinator();
    coordinator.note_applied_scan_tasks(&listed(&[11]));
    let unread = |unchanged: bool| {
        let mut catalog = listed(&[11]);
        record(&mut catalog, 11).status = MemberStatus::NotSelected { loss: None };
        if unchanged {
            catalog.unchanged.insert(11);
        }
        catalog
    };
    for _ in 0..3 {
        coordinator.note_applied_scan_tasks(&unread(true));
        assert_eq!(owed_nothing(&mut coordinator).0, BTreeSet::from([11]));
        assert_eq!(
            coordinator
                .engine
                .budget
                .pass_owner_ref()
                .cursor()
                .decoded_for_test(),
            BTreeSet::from([(11, Some(110))]),
            "the cursor still knows it was scanned"
        );
    }
    coordinator.note_applied_scan_tasks(&unread(false));
    assert!(owed_nothing(&mut coordinator).0.is_empty());
}

fn provider_object() -> crate::inspect_system::CatalogObject {
    use scopekit_procfs::maps::{Device, ObjectKey};
    crate::inspect_system::CatalogObject {
        path: "/provider.so".into(),
        key: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 1,
        },
        identity: Some(crate::discovery::identity::KernelFileIdentity::scripted(
            8, 1, 1,
        )),
        reported: true,
        sha256: None,
        build_id: None,
        identity_source: None,
        note: None,
        pre_copy_up: false,
        mappings: Vec::new(),
        observations: Vec::new(),
        admission: crate::inspect_system::AdmissionRecord::Admitted {
            class: "exact",
            endpoints: 3,
        },
    }
}

/// One scan's observation of the provider, with or without its table.
fn seen(pid: u32, table: bool) -> crate::inspect_system::Observation {
    crate::inspect_system::Observation {
        pid,
        path: "/provider.so".into(),
        exports: vec!["C_GetFunctionList".into()],
        tables: if table {
            vec![crate::discovery::scan::ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: Vec::new(),
                null_entries: Vec::new(),
                unpinned: Vec::new(),
                address: 0x1000,
                file_offset: None,
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }]
        } else {
            Vec::new()
        },
        walks: Vec::new(),
        interfaces: Vec::new(),
        double_loaded: false,
        evidence: crate::inspect_system::ObservationEvidence::DeepScan,
    }
}
