//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inspect_system.rs

use super::{ScanPriors, digest_maps_snapshot, unchanged_skip_set};
use scopekit_procfs::maps::{Device, MapEntry};
use std::collections::{BTreeMap, BTreeSet};

fn entry(start: u64, inode: u64, path: &str) -> MapEntry {
    MapEntry {
        start,
        end: start + 0x1000,
        permissions: *b"r-xp",
        file_offset: 0,
        device: Device { major: 8, minor: 1 },
        inode,
        raw_path: Some(path.as_bytes().to_vec()),
    }
}

fn snapshot() -> Vec<MapEntry> {
    vec![
        entry(0x1000, 11, "/usr/bin/sleep"),
        entry(0x2000, 22, "/usr/lib/libc.so.6"),
    ]
}

/// Every swept pid counts as tiers-scanned: these unit tests pin the
/// digest, generation and group gates, so the scanned gate stays open
/// and each test fails only on its own condition. The scanned gate
/// itself is pinned by `never_scanned_stable_members_are_never_skipped`.
fn scanned_all(sweep: &[(u32, Vec<MapEntry>)]) -> BTreeSet<u32> {
    sweep.iter().map(|(pid, _)| *pid).collect()
}

#[test]
fn identical_snapshots_digest_equal() {
    assert_eq!(
        digest_maps_snapshot(&snapshot()),
        digest_maps_snapshot(&snapshot())
    );
    assert_eq!(digest_maps_snapshot(&[]), digest_maps_snapshot(&[]));
}

#[test]
fn added_mapping_changes_the_digest() {
    let before = digest_maps_snapshot(&snapshot());
    let mut after = snapshot();
    after.push(entry(0x3000, 33, "/usr/lib/softhsm/libsofthsm2.so"));
    assert_ne!(before, digest_maps_snapshot(&after), "a dlopen must rescan");
}

#[test]
fn removed_mapping_changes_the_digest() {
    let before = digest_maps_snapshot(&snapshot());
    let after = vec![snapshot()[0].clone()];
    assert_ne!(
        before,
        digest_maps_snapshot(&after),
        "a dlclose must rescan"
    );
}

#[test]
fn changed_entry_fields_change_the_digest() {
    let before = digest_maps_snapshot(&snapshot());
    let mut moved = snapshot();
    moved[1].start += 0x1000;
    moved[1].end += 0x1000;
    assert_ne!(before, digest_maps_snapshot(&moved), "a remap must rescan");
    let mut swapped = snapshot();
    swapped[1].inode += 1;
    assert_ne!(
        before,
        digest_maps_snapshot(&swapped),
        "an inode change must rescan"
    );
    let mut relabeled = snapshot();
    relabeled[1].raw_path = Some(b"/usr/lib/libc.so.7".to_vec());
    assert_ne!(
        before,
        digest_maps_snapshot(&relabeled),
        "a path change must rescan"
    );
    let mut repathed = snapshot();
    repathed[1].permissions = *b"rw-p";
    assert_ne!(
        before,
        digest_maps_snapshot(&repathed),
        "a permission change must rescan"
    );
}

fn priors(entries: &[(u32, Option<u64>, u64)]) -> ScanPriors {
    ScanPriors {
        digests: entries
            .iter()
            .map(|(pid, generation, digest)| (*pid, (*generation, *digest)))
            .collect(),
        mapper_groups: BTreeMap::new(),
        holders: BTreeSet::new(),
    }
}

fn grouped_priors(entries: &[(u32, Option<u64>, u64)], groups: &[(usize, &[u32])]) -> ScanPriors {
    ScanPriors {
        digests: entries
            .iter()
            .map(|(pid, generation, digest)| (*pid, (*generation, *digest)))
            .collect(),
        mapper_groups: groups
            .iter()
            .map(|(id, pids)| (*id, pids.iter().copied().collect()))
            .collect(),
        holders: BTreeSet::new(),
    }
}

#[test]
fn matching_maps_and_generation_skip_the_deep_scan() {
    let digest = digest_maps_snapshot(&snapshot());
    let sweep = vec![(4242, snapshot()), (9999, snapshot())];
    let prior = priors(&[(4242, Some(77), digest)]);
    let live = |pid: u32| if pid == 4242 { Some(77) } else { None };
    assert_eq!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)),
        BTreeSet::from([4242]),
        "only the proven-unchanged member skips"
    );
}

#[test]
fn changed_maps_are_never_skipped() {
    let digest = digest_maps_snapshot(&snapshot());
    let mut changed = snapshot();
    changed.push(entry(0x3000, 33, "/usr/lib/softhsm/libsofthsm2.so"));
    let sweep = vec![(4242, changed)];
    let prior = priors(&[(4242, Some(77), digest)]);
    let live = |_: u32| Some(77);
    assert!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)).is_empty(),
        "a dlopen must rescan even with matching generation"
    );
}

#[test]
fn recycled_pids_are_never_skipped() {
    let digest = digest_maps_snapshot(&snapshot());
    let sweep = vec![(4242, snapshot())];
    let prior = priors(&[(4242, Some(77), digest)]);
    let live = |_: u32| Some(78);
    assert!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)).is_empty(),
        "pid reuse must rescan even with identical maps"
    );
}

#[test]
fn unreadable_generations_are_never_skipped() {
    let digest = digest_maps_snapshot(&snapshot());
    let sweep = vec![(4242, snapshot())];
    let prior = priors(&[(4242, Some(77), digest)]);
    let live = |_: u32| None;
    assert!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)).is_empty(),
        "an unverifiable generation must rescan"
    );
}

#[test]
fn members_without_priors_are_never_skipped() {
    let sweep = vec![(4242, snapshot())];
    let live = |_: u32| Some(77);
    assert!(
        unchanged_skip_set(&sweep, &ScanPriors::empty(), live, &scanned_all(&sweep)).is_empty(),
        "first passes scan everything"
    );
    let prior = priors(&[(1111, Some(77), digest_maps_snapshot(&snapshot()))]);
    assert!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)).is_empty(),
        "a newcomer pid must scan"
    );
}

#[test]
fn unrecorded_prior_generations_are_never_skipped() {
    let digest = digest_maps_snapshot(&snapshot());
    let sweep = vec![(4242, snapshot())];
    let prior = priors(&[(4242, None, digest)]);
    let live = |_: u32| Some(77);
    assert!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)).is_empty(),
        "a prior pass that never read the generation proves nothing"
    );
}

#[test]
fn admission_record_feeds_watch_pins_all_four_verdicts() {
    use super::AdmissionRecord;
    assert!(
        AdmissionRecord::Admitted {
            class: "exact",
            endpoints: 3
        }
        .feeds_watch(),
        "admitted modules carry watches"
    );
    assert!(
        AdmissionRecord::Partial {
            class: "exact",
            endpoints: 1,
            reason: "test".into()
        }
        .feeds_watch(),
        "partial modules keep attached endpoints"
    );
    assert!(
        !AdmissionRecord::Refused {
            class: "heuristic",
            reason: "test".into(),
            kind: crate::plan::RefusalKind::CapacityWhole,
        }
        .feeds_watch(),
        "refused modules attach nothing"
    );
    assert!(
        !AdmissionRecord::Unresolved {
            reasons: vec!["test".into()]
        }
        .feeds_watch(),
        "unresolved modules reach no verdict"
    );
}

#[test]
fn members_mapping_pinned_providers_are_never_skipped() {
    let digest = digest_maps_snapshot(&snapshot());
    let sweep = vec![(4242, snapshot()), (4243, snapshot())];
    let prior = grouped_priors(
        &[(4242, Some(77), digest), (4243, Some(78), digest)],
        &[(0, &[4242])],
    );
    let live = |pid: u32| if pid == 4242 { Some(77) } else { Some(78) };
    assert_eq!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)),
        BTreeSet::from([4243]),
        "a lone representative must re-decode every pass it is selected"
    );
}

#[test]
fn peers_of_a_representative_skip_while_it_redecodes() {
    let digest = digest_maps_snapshot(&snapshot());
    let sweep = vec![(4242, snapshot()), (4243, snapshot()), (4244, snapshot())];
    let prior = grouped_priors(
        &[
            (4242, Some(77), digest),
            (4243, Some(78), digest),
            (4244, Some(79), digest),
        ],
        &[(0, &[4242, 4243, 4244])],
    );
    let live = |pid: u32| match pid {
        4242 => Some(77),
        4243 => Some(78),
        _ => Some(79),
    };
    assert_eq!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)),
        BTreeSet::from([4243, 4244]),
        "one representative re-decodes per watch-feeding object; stable peers skip"
    );
}

#[test]
fn distinct_objects_keep_distinct_representatives() {
    let digest = digest_maps_snapshot(&snapshot());
    let sweep = vec![(4242, snapshot()), (4243, snapshot())];
    let prior = grouped_priors(
        &[(4242, Some(77), digest), (4243, Some(78), digest)],
        &[(0, &[4242]), (1, &[4243])],
    );
    let live = |pid: u32| if pid == 4242 { Some(77) } else { Some(78) };
    assert!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)).is_empty(),
        "each watch-feeding object keeps its own decoder"
    );
}

#[test]
fn exited_representative_promotes_a_live_peer() {
    let digest = digest_maps_snapshot(&snapshot());
    let sweep = vec![(4243, snapshot())];
    let prior = grouped_priors(&[(4243, Some(78), digest)], &[(0, &[4242, 4243])]);
    let live = |_: u32| Some(78);
    assert!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)).is_empty(),
        "the last live stable mapper must re-decode (its exit peer proves nothing)"
    );
}

#[test]
fn changed_maps_member_yields_its_group_to_a_stable_peer() {
    let digest = digest_maps_snapshot(&snapshot());
    let mut changed = snapshot();
    changed.push(entry(0x3000, 33, "/usr/lib/softhsm/libsofthsm2.so"));
    let sweep = vec![(4242, changed), (4243, snapshot())];
    let prior = grouped_priors(
        &[(4242, Some(77), digest), (4243, Some(78), digest)],
        &[(0, &[4242, 4243])],
    );
    let live = |pid: u32| if pid == 4242 { Some(77) } else { Some(78) };
    assert!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)).is_empty(),
        "a remapped member scans; the stable peer represents the object"
    );
}

#[test]
fn reused_pid_never_represents_its_group() {
    let digest = digest_maps_snapshot(&snapshot());
    let sweep = vec![(4242, snapshot()), (4243, snapshot())];
    let prior = grouped_priors(
        &[(4242, Some(77), digest), (4243, Some(78), digest)],
        &[(0, &[4242, 4243])],
    );
    let live = |pid: u32| if pid == 4242 { Some(777) } else { Some(78) };
    assert!(
        unchanged_skip_set(&sweep, &prior, live, &scanned_all(&sweep)).is_empty(),
        "pid reuse scans; the stable peer represents the object"
    );
}

/// A stable never-scanned member is never pruned: its maps are
/// byte-identical to a pass that never decoded them, so skipping
/// would treat "unchanged" as "decoded" and the provider would
/// never be re-examined (the v7.3.1-n34 overlay miss: pid 264
/// refused on pass 0, stable, pruned as a non-rep every later
/// pass). The tiers-scanned set carries the proof: pid 6 decoded,
/// pid 264 never did.
#[test]
fn never_scanned_stable_members_are_never_skipped() {
    let digest = digest_maps_snapshot(&snapshot());
    // Pid 6 decoded the provider last pass (the mapper-group rep);
    // pid 264 was refused before any scan (never scanned) but its
    // maps did not change since.
    let sweep = vec![(6, snapshot()), (264, snapshot())];
    let prior = grouped_priors(
        &[(6, Some(60), digest), (264, Some(2640), digest)],
        &[(0, &[6])],
    );
    let live = |pid: u32| {
        if pid == 6 { Some(60) } else { Some(2640) }
    };
    let scanned = BTreeSet::from([6]);
    let skip = unchanged_skip_set(&sweep, &prior, live, &scanned);
    assert!(
        !skip.contains(&264),
        "a never-scanned stable member must re-decode, not skip: {skip:?}"
    );
    assert!(
        skip.is_empty(),
        "only the rep decodes; the never-scanned peer scans on its own: {skip:?}"
    );
}

/// The surviving group representative is a scanned member while one
/// exists: with a never-scanned stable pid below a scanned stable
/// peer in one mapper group, the scanned peer re-decodes as the rep
/// and the never-scanned member scans on its own — nothing skips.
#[test]
fn group_representative_is_scanned_while_one_exists() {
    let digest = digest_maps_snapshot(&snapshot());
    let sweep = vec![(5, snapshot()), (6, snapshot())];
    let prior = grouped_priors(
        &[(5, Some(50), digest), (6, Some(60), digest)],
        &[(0, &[5, 6])],
    );
    let live = |pid: u32| if pid == 5 { Some(50) } else { Some(60) };
    let scanned = BTreeSet::from([6]);
    assert!(
        unchanged_skip_set(&sweep, &prior, live, &scanned).is_empty(),
        "the never-scanned pid scans on its own; the scanned peer represents"
    );
}

#[test]
fn recorded_priors_pair_every_swept_pid_with_its_generation() {
    use super::pair_priors;
    let digests: BTreeMap<u32, u64> = [(11, 0xA), (12, 0xB)].into_iter().collect();
    let generations: BTreeMap<u32, u64> = [(11, 110)].into_iter().collect();
    assert_eq!(
        pair_priors(&digests, &generations),
        [(11, (Some(110), 0xA)), (12, (None, 0xB))]
            .into_iter()
            .collect(),
        "every swept pid carries a prior; an unread generation skips nothing"
    );
    assert!(
        pair_priors(&BTreeMap::new(), &generations).is_empty(),
        "no sweep means no priors"
    );
}

/// A capped member collection over live `/proc` publishes its
/// completed members and sweep reads through the installed sink.
#[test]
fn member_collection_publishes_completed_members() {
    use super::{CaptureWorkBudget, HookRegistry, StageTimings, collect_members_identity};
    let progress = scopekit_cgroup::walk::CollectionProgress::new();
    let mut budget = CaptureWorkBudget::default();
    budget.set_progress(progress.clone());
    let scanned = crate::discovery::scan_pass::MemberTiers::default();
    let mut timings = StageTimings::new();
    let mut table = crate::discovery::handle_table::HandleTable::new(1000);
    let collection = collect_members_identity(
        &[],
        &HookRegistry::builtin(),
        Some(1),
        &mut timings,
        false,
        budget,
        false,
        &scanned,
        &ScanPriors::empty(),
        &mut table,
        false,
    )
    .0;
    assert!(
        !collection.selected.is_empty(),
        "the run must select a member"
    );
    assert!(
        progress.get() > 0,
        "scanned members and sweep reads must publish progress"
    );
}

/// Row "member scans": with every maps read refused by an expired
/// scan deadline, a capped member collection can publish only one
/// heartbeat per scanned member plus one per finished sweep shard.
/// Removing the per-member bump leaves exactly the shard
/// completions, so this count kills it.
#[test]
fn member_collection_without_reads_publishes_members_and_shards() {
    use super::{CaptureWorkBudget, HookRegistry, StageTimings, collect_members_identity};
    use crate::discovery::sweep_shards;
    let progress = scopekit_cgroup::walk::CollectionProgress::new();
    let mut budget = CaptureWorkBudget::default();
    budget.set_progress(progress.clone());
    // Long past: every maps read refuses at the deadline check
    // before recording, so no read publishes progress.
    budget.set_deadline(Some(1));
    let scanned = crate::discovery::scan_pass::MemberTiers::default();
    let mut timings = StageTimings::new();
    let mut table = crate::discovery::handle_table::HandleTable::new(1000);
    let collection = collect_members_identity(
        &[],
        &HookRegistry::builtin(),
        Some(1),
        &mut timings,
        false,
        budget,
        false,
        &scanned,
        &ScanPriors::empty(),
        &mut table,
        false,
    )
    .0;
    assert!(
        !collection.members.is_empty(),
        "the run must scan a member even with reads refused"
    );
    // The sweep ran over the enumerated pids and refused every read;
    // its shard completions are the only other heartbeats on this path.
    assert_eq!(
        collection.sweep_unavailable.len(),
        collection.enumerated.len(),
        "the expired deadline must refuse every sweep read"
    );
    let swept = collection.enumerated.len();
    let shards = sweep_shards::shard_count(swept, sweep_shards::shard_threads());
    let ranges = sweep_shards::shard_ranges(swept, shards);
    let completions = if ranges.len() <= 1 { 0 } else { ranges.len() };
    assert_eq!(
        progress.get(),
        (collection.members.len() + completions) as u64,
        "one heartbeat per scanned member plus one per finished sweep shard"
    );
}

/// A capped system collection publishes its phases (sweep, member,
/// confirm, bind) through the installed sink.
#[test]
fn system_collection_publishes_collection_phases() {
    use super::{CaptureWorkBudget, HookRegistry, collect_with_count_manifests};
    let progress = scopekit_cgroup::walk::CollectionProgress::new();
    let mut budget = CaptureWorkBudget::default();
    budget.set_progress(progress.clone());
    let policy = super::AdmissionPolicy::Inventory(
        crate::capacity::inventory_endpoint_budget(None).unwrap(),
    );
    let tiers = crate::discovery::scan_pass::MemberTiers::default();
    let catalog = collect_with_count_manifests(
        &[],
        &HookRegistry::builtin(),
        Some(1),
        policy,
        budget,
        &tiers,
        &[],
        0,
        0,
        &ScanPriors::empty(),
        false,
    )
    .unwrap();
    assert!(
        !catalog.processes.is_empty(),
        "the run must inventory a member"
    );
    assert!(
        progress.get() > 0,
        "collection phases must publish progress"
    );
}

/// Shard completions a sweep of this host publishes now. The number steps with
/// the host's process count, so a test that compares two sweeps asks again
/// after them: a step in between compares two different hosts.
fn shard_completions_now() -> usize {
    use super::{CaptureWorkBudget, HookRegistry, StageTimings, collect_members_identity};
    use crate::discovery::sweep_shards;
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(1));
    let swept = collect_members_identity(
        &[],
        &HookRegistry::builtin(),
        Some(1),
        &mut StageTimings::new(),
        false,
        budget,
        false,
        &crate::discovery::scan_pass::MemberTiers::default(),
        &ScanPriors::empty(),
        &mut crate::discovery::handle_table::HandleTable::new(1000),
        false,
    )
    .0
    .enumerated
    .len();
    match sweep_shards::shard_count(swept, sweep_shards::shard_threads()) {
        0 | 1 => 0,
        shards => shards,
    }
}

/// Row "phase boundaries": the same read-refused run through the
/// full collect pipeline publishes members + shard completions +
/// one heartbeat per phase boundary crossed (after bind, after
/// confirm). Removing any boundary bump drops the count, so this
/// kills each of them; the member probe below pins the non-boundary
/// share of the same pid set.
#[test]
fn system_collection_without_reads_publishes_boundaries() {
    use super::{
        CaptureWorkBudget, HookRegistry, StageTimings, collect_members_identity,
        collect_with_count_manifests,
    };
    use crate::discovery::sweep_shards;
    // Probe: the member-collection share of this pid set, with the
    // same cap and the same refused reads as the pipeline run.
    let probe_progress = scopekit_cgroup::walk::CollectionProgress::new();
    let mut probe_budget = CaptureWorkBudget::default();
    probe_budget.set_progress(probe_progress.clone());
    probe_budget.set_deadline(Some(1));
    let tiers = crate::discovery::scan_pass::MemberTiers::default();
    let mut probe_timings = StageTimings::new();
    let mut probe_table = crate::discovery::handle_table::HandleTable::new(1000);
    let probe = collect_members_identity(
        &[],
        &HookRegistry::builtin(),
        Some(1),
        &mut probe_timings,
        false,
        probe_budget,
        false,
        &tiers,
        &ScanPriors::empty(),
        &mut probe_table,
        false,
    )
    .0;
    assert!(
        !probe.members.is_empty(),
        "the probe must scan a member even with reads refused"
    );
    assert_eq!(
        probe.sweep_unavailable.len(),
        probe.enumerated.len(),
        "the expired deadline must refuse every probe sweep read"
    );
    let swept = probe.enumerated.len();
    let shards = sweep_shards::shard_count(swept, sweep_shards::shard_threads());
    let ranges = sweep_shards::shard_ranges(swept, shards);
    let completions = if ranges.len() <= 1 { 0 } else { ranges.len() };
    assert_eq!(
        probe_progress.get(),
        (probe.members.len() + completions) as u64,
        "the probe pins the non-boundary share: members plus shard completions"
    );
    // Pipeline: the same refused reads through bind and confirm.
    let progress = scopekit_cgroup::walk::CollectionProgress::new();
    let mut budget = CaptureWorkBudget::default();
    budget.set_progress(progress.clone());
    budget.set_deadline(Some(1));
    let policy = super::AdmissionPolicy::Inventory(
        crate::capacity::inventory_endpoint_budget(None).unwrap(),
    );
    let catalog = collect_with_count_manifests(
        &[],
        &HookRegistry::builtin(),
        Some(1),
        policy,
        budget,
        &tiers,
        &[],
        0,
        0,
        &ScanPriors::empty(),
        false,
    )
    .unwrap();
    assert!(
        !catalog.processes.is_empty(),
        "the run must inventory a member even with reads refused"
    );
    if shard_completions_now() != completions {
        return system_collection_without_reads_publishes_boundaries();
    }
    assert_eq!(
        progress.get(),
        (probe.members.len() + completions + 2) as u64,
        "members plus shard completions plus the bind and confirm boundary heartbeats"
    );
}

/// Row "production identity-system boundaries": the live `--system`
/// pipeline (`collect_system_with_identity`) crosses three phase
/// boundaries (after bind, after session takeout, after confirm).
/// With reads refused, progress is members + shard completions + 3;
/// removing any of the three bumps drops the count, so this kills
/// each of them. The member probe pins the non-boundary share with
/// the same identity scans and anchor custody the pipeline uses.
#[test]
fn identity_system_collection_without_reads_publishes_boundaries() {
    use super::{
        CaptureWorkBudget, HookRegistry, IdentityRunShared, IdentityShared, IdentityUnavailable,
        ScriptedIdentityChecks, StageTimings, collect_members_identity,
        collect_system_with_identity,
    };
    use crate::cli::IdentityBackendSelection;
    use crate::discovery::sweep_shards;
    let selection = IdentityBackendSelection::Auto;
    // Probe: the member-collection share of this pid set, with the
    // same cap, refused reads, identity scans and anchor custody as
    // the pipeline run below.
    let probe_progress = scopekit_cgroup::walk::CollectionProgress::new();
    let mut probe_budget = CaptureWorkBudget::default();
    probe_budget.set_progress(probe_progress.clone());
    probe_budget.set_deadline(Some(1));
    let tiers = crate::discovery::scan_pass::MemberTiers::default();
    let mut probe_timings = StageTimings::new();
    let mut probe_table = crate::discovery::handle_table::HandleTable::new(1000);
    let probe = collect_members_identity(
        &[],
        &HookRegistry::builtin(),
        Some(1),
        &mut probe_timings,
        true,
        probe_budget,
        !matches!(selection, IdentityBackendSelection::Userspace),
        &tiers,
        &ScanPriors::empty(),
        &mut probe_table,
        false,
    )
    .0;
    assert!(
        !probe.members.is_empty(),
        "the probe must scan a member even with reads refused"
    );
    assert_eq!(
        probe.sweep_unavailable.len(),
        probe.enumerated.len(),
        "the expired deadline must refuse every probe sweep read"
    );
    let swept = probe.enumerated.len();
    let shards = sweep_shards::shard_count(swept, sweep_shards::shard_threads());
    let ranges = sweep_shards::shard_ranges(swept, shards);
    let completions = if ranges.len() <= 1 { 0 } else { ranges.len() };
    assert_eq!(
        probe_progress.get(),
        (probe.members.len() + completions) as u64,
        "the probe pins the non-boundary share: members plus shard completions"
    );
    // Pipeline: the same refused reads through bind, session takeout
    // and confirm, with scripted-refuse identity state (no BPF load).
    let checks = ScriptedIdentityChecks::refuse(IdentityUnavailable::NumberingMismatch);
    let shared: IdentityShared = std::sync::Arc::new(std::sync::Mutex::new(
        IdentityRunShared::new(selection, Box::new(checks)),
    ));
    let progress = scopekit_cgroup::walk::CollectionProgress::new();
    let mut budget = CaptureWorkBudget::default();
    budget.set_progress(progress.clone());
    budget.set_deadline(Some(1));
    let policy = super::AdmissionPolicy::Inventory(
        crate::capacity::inventory_endpoint_budget(None).unwrap(),
    );
    let catalog = collect_system_with_identity(
        &[],
        &HookRegistry::builtin(),
        Some(1),
        policy,
        shared,
        budget,
        &tiers,
        &[],
        0,
        0,
        &ScanPriors::empty(),
    )
    .unwrap();
    assert!(
        !catalog.processes.is_empty(),
        "the run must inventory a member even with reads refused"
    );
    if shard_completions_now() != completions {
        return identity_system_collection_without_reads_publishes_boundaries();
    }
    assert_eq!(
        progress.get(),
        (probe.members.len() + completions + 3) as u64,
        "members plus shard completions plus the bind, takeout and confirm boundary heartbeats"
    );
}

/// Wiring at the real seam: two consecutive member collections over
/// live `/proc`; the second reuses the first pass's digests as priors.
/// Every recomputed-unchanged pid must leave the deep-scan selection
/// (soundness), and at least one pid must skip (non-vacuous: init and
/// daemons do not remap between two back-to-back sweeps).
#[test]
fn consecutive_collections_skip_proven_unchanged_members() {
    use super::{
        CaptureWorkBudget, HookRegistry, StageTimings, collect_members_identity, select_for_test,
    };
    use std::collections::BTreeSet;

    let first_tiers = crate::discovery::scan_pass::MemberTiers::default();
    // Cap 1 forces the sweep on any multi-process host (the skip needs
    // sweep snapshots) and keeps the test to one deep scan per run.
    let run = |priors: &ScanPriors, tiers: &crate::discovery::scan_pass::MemberTiers| {
        let mut timings = StageTimings::new();
        let mut table = crate::discovery::handle_table::HandleTable::new(1000);
        collect_members_identity(
            &[],
            &HookRegistry::builtin(),
            Some(1),
            &mut timings,
            false,
            CaptureWorkBudget::default(),
            false,
            tiers,
            priors,
            &mut table,
            false,
        )
        .0
    };
    let first = run(&ScanPriors::empty(), &first_tiers);
    assert!(!first.selected.is_empty(), "first pass must select members");
    // A steady-state second pass: every swept member was examined
    // before, so the tiers prove decoding and the skip plumbing is
    // what this test exercises (the scanned gate itself is pinned by
    // the unit tests above).
    let tiers = crate::discovery::scan_pass::MemberTiers {
        examined: first.sweep_for_test().iter().map(|(pid, _)| *pid).collect(),
        ..Default::default()
    };
    let priors = ScanPriors {
        digests: first
            .digests_for_test()
            .iter()
            .map(|(pid, digest)| {
                let generation = crate::process::process_start_time(*pid).ok();
                (*pid, (generation, *digest))
            })
            .collect::<BTreeMap<_, _>>(),
        mapper_groups: BTreeMap::new(),
        holders: BTreeSet::new(),
    };
    let second = run(&priors, &tiers);
    let live = |pid: u32| crate::process::process_start_time(pid).ok();
    let scanned = tiers.scanned_equivalent();
    let skip = unchanged_skip_set(second.sweep_for_test(), &priors, live, &scanned);
    assert!(
        !skip.is_empty(),
        "stable system pids must skip; sweep sizes {} -> {}",
        first.sweep_for_test().len(),
        second.sweep_for_test().len()
    );
    let selected: BTreeSet<u32> = second.selected.iter().copied().collect();
    assert!(
        selected.intersection(&skip).next().is_none(),
        "no proven-unchanged member may consume a deep-scan slot"
    );
    let full = select_for_test(
        second.sweep_for_test(),
        second.sweep_unavailable_for_test(),
        1,
        &tiers,
    );
    let expected: Vec<u32> = full.into_iter().filter(|pid| !skip.contains(pid)).collect();
    assert_eq!(
        second.selected, expected,
        "selection is rarity order minus proven-unchanged members"
    );
}

/// Under the cap a pass after the first one leaves unchanged processes
/// unread, by the same maps comparison as over the cap, and scans every
/// process that something is owed to.
#[test]
fn a_second_pass_under_the_cap_skips_only_unchanged_processes_owed_nothing() {
    use super::{CaptureWorkBudget, HookRegistry, StageTimings, collect_members_identity};

    // A process of our own that stays as it is between the passes.
    let mut child = std::process::Command::new("sleep")
        .arg("120")
        .spawn()
        .unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let run =
        |priors: &ScanPriors, tiers: &crate::discovery::scan_pass::MemberTiers, one_shot: bool| {
            let mut timings = StageTimings::new();
            let mut table = crate::discovery::handle_table::HandleTable::new(1000);
            collect_members_identity(
                &[],
                &HookRegistry::builtin(),
                Some(usize::MAX),
                &mut timings,
                false,
                CaptureWorkBudget::default(),
                false,
                tiers,
                priors,
                &mut table,
                one_shot,
            )
            .0
        };
    let none = crate::discovery::scan_pass::MemberTiers::default();
    let first = run(&ScanPriors::empty(), &none, false);
    assert!(!first.cap_hit);
    assert!(first.sweep_for_test().is_empty(), "nothing to attribute");
    let digest = first.digests_for_test()[&pid];
    let start = crate::process::process_start_time(pid).unwrap();
    let tiers = crate::discovery::scan_pass::MemberTiers {
        examined: [pid].into_iter().collect(),
        ..Default::default()
    };
    let second = |prior: Option<(u64, u64)>, holds: bool| {
        let mut priors = ScanPriors::empty();
        if let Some((start, digest)) = prior {
            priors.digests.insert(pid, (Some(start), digest));
        }
        if holds {
            priors.holders.insert(pid);
        }
        let collection = run(&priors, &tiers, false);
        let unread = collection.unchanged_for_test().contains(&pid);
        assert_eq!(unread, !collection.selected.contains(&pid));
        unread
    };
    assert!(second(Some((start, digest)), false), "unchanged");
    assert!(!second(Some((start, digest ^ 1)), false), "changed maps");
    assert!(!second(Some((start + 1, digest)), false), "new start time");
    assert!(!second(None, false), "owed a scan: not in the priors");
    assert!(!second(Some((start, digest)), true), "holds a provider");
    // A listing that runs out of its allowance reaches no verdict about
    // the processes it did not read: they are scanned.
    let mut priors = ScanPriors::empty();
    priors.digests.insert(pid, (Some(start), digest));
    let mut timings = StageTimings::new();
    let mut table = crate::discovery::handle_table::HandleTable::new(1000);
    let small = collect_members_identity(
        &[],
        &HookRegistry::builtin(),
        Some(usize::MAX),
        &mut timings,
        false,
        CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: 4096,
            total_bytes: 4096,
        }),
        false,
        &tiers,
        &priors,
        &mut table,
        false,
    )
    .0;
    assert!(small.unchanged_for_test().is_empty());
    assert!(small.selected.contains(&pid));
    assert!(!small.digests_for_test().contains_key(&pid));
    let once = run(&ScanPriors::empty(), &none, true);
    assert!(
        once.digests_for_test().is_empty(),
        "one-shot compares nothing"
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

/// The listing that only compares maps has an allowance of its own: one
/// that runs out of it leaves the pass's allowance as it was, and what it
/// did not read has no digest, so it is scanned.
#[test]
fn a_listing_over_its_allowance_costs_the_deep_scans_nothing() {
    use super::{CaptureWorkBudget, comparison_listing};

    let pids = [std::process::id()];
    let mut budget = CaptureWorkBudget::default();
    let before = budget.consumption_snapshot();
    let (listed, cut_short) = comparison_listing(&pids, &mut budget, 1 << 20);
    assert_eq!(listed.len(), 1, "our own maps");
    assert!(!cut_short);
    let (listed, cut_short) = comparison_listing(&pids, &mut budget, 512);
    assert!(listed.is_empty(), "a listing cut short has no entry");
    assert!(cut_short);
    assert_eq!(budget.consumption_snapshot(), before);
    assert_eq!(budget.attempted_io_bytes(), 0);
    assert_eq!(budget.stopped_reason(), None);
}
