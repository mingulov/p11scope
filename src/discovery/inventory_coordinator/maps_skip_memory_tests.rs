//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
    catalog.sweep_digests = digests;
    catalog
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
    use p11scope_manifest::maps::{Device, MapEntry};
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
    use p11scope_manifest::maps::{Device, MapEntry};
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
    use p11scope_manifest::maps::{Device, MapEntry};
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
    use p11scope_manifest::maps::{Device, MapEntry};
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
    use p11scope_manifest::maps::{Device, ObjectKey};
    let mut coordinator = skip_coordinator();
    let mut catalog = catalog_with_digests([(11, (Some(110), 1))].into_iter().collect());
    catalog.objects = vec![CatalogObject {
        path: "/admitted.so".into(),
        key: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 1,
        },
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
    use p11scope_manifest::maps::{Device, ObjectKey};
    let mut coordinator = skip_coordinator();
    let mut catalog = catalog_with_digests([(11, (Some(110), 1))].into_iter().collect());
    let key = |inode| ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode,
    };
    let object = |path: &str, inode: u64, admission: AdmissionRecord| CatalogObject {
        path: path.into(),
        key: key(inode),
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
    use p11scope_manifest::maps::{Device, ObjectKey};
    let mut coordinator = skip_coordinator();
    let mut catalog = catalog_with_digests([(11, (Some(110), 1))].into_iter().collect());
    let key = |inode| ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode,
    };
    let object = |path: &str, inode: u64, admission: AdmissionRecord| CatalogObject {
        path: path.into(),
        key: key(inode),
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
