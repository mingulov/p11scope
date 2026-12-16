//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs
//!
//! Births-path visit-meter twins: every scenario runs at two
//! population sizes (64 and 4096) and asserts the measured pass
//! visits stay bounded by the stride plus the batch — never by the
//! population. Each scenario also asserts its engagement (the pass
//! really ran) and the population independence (the large run
//! visits no more than the small run plus one stride). RED-first:
//! population-proportional scans fail at the large size until the
//! indexed fix lands.

use super::*;

/// Small twin population: one stride.
const SMALL: u64 = 64;
/// Large twin population: the registry, router and domain-key caps.
const LARGE: u64 = 4096;
/// Per-pass drain stride both populations share.
const STRIDE: usize = 64;

/// Scene with `n` registered instances and one installed joint
/// grant per instance, all retained. Grants carry no origin, so
/// grant scans walk the whole map.
fn populated_scene(n: u64) -> UnlinkedScene {
    assert_eq!(RESEED_DRAIN_PER_PASS, STRIDE, "the twin pins its stride");
    assert_eq!(TICK_DRAIN_PER_PASS, STRIDE, "the twin pins its stride");
    let mut scene = UnlinkedScene::with_limits(n as usize + 16);
    let receipt = birth_receipt();
    for router in 0..n {
        let (key, _) = scene.register(router);
        assert!(
            scene.registry.install_joint_receipt(key, receipt),
            "grant {router} of {n} installs"
        );
    }
    assert_eq!(
        scene.registry.joint_grant_keys_for_test().len() as u64,
        n,
        "all {n} background grants are installed"
    );
    assert_grant_tables_cohere(&scene);
    scene
}

/// Zero every visit meter on the scene's registry.
fn reset_meters(scene: &UnlinkedScene) {
    scene.registry.reset_registry_visits_for_test();
    scene.registry.reset_instance_visits_for_test();
}

/// Current (registry, instance) visit readings.
fn visits(scene: &UnlinkedScene) -> (usize, usize) {
    (
        scene.registry.registry_visits_for_test(),
        scene.registry.instance_visits_for_test(),
    )
}

/// Differential: the origin set and the triple index match the
/// grant map exactly (the incremental validation maintains both;
/// the walks below are the test-only oracles).
fn assert_grant_tables_cohere(scene: &UnlinkedScene) {
    use std::collections::HashSet;
    let walked: HashSet<_> = scene
        .registry
        .joint_grants
        .iter()
        .filter(|(_, grant)| grant.origin.is_some())
        .map(|(key, _)| key.clone())
        .collect();
    assert_eq!(
        scene.registry.origin_grant_keys, walked,
        "the origin set tracks the origin grants"
    );
    assert!(
        scene.registry.grant_index_matches_rebuild_for_test(),
        "the triple index matches the grant map"
    );
    assert!(
        scene.registry.key_index_matches_rebuild_for_test(),
        "the key triple index matches the applied keys"
    );
}

/// The registration plan must not scan the grant map per pass:
/// two staged rows plan identically over 64 or 4096 grants.
#[test]
pub(super) fn meter_plan_visits_stay_bounded() {
    let mut seen: Vec<(usize, usize)> = Vec::new();
    for n in [SMALL, LARGE] {
        let mut scene = populated_scene(n);
        // Two staged rows to plan; the background grants never match.
        for router in [10_000, 10_001] {
            let key = scene.key(router);
            let caller = scene.caller;
            scene
                .registry
                .note_instance(AdmittedInstance::scripted(key, caller));
        }
        reset_meters(&scene);
        let plan = scene.registry.joint_registration_plan();
        assert!(plan.is_ok(), "two staged rows plan over {n} grants");
        let (registry, instance) = visits(&scene);
        assert!(
            registry <= STRIDE + 64,
            "plan registry visits {registry} stay batch-shaped over {n} grants"
        );
        assert!(
            instance <= STRIDE,
            "plan instance visits {instance} stay batch-shaped over {n} grants"
        );
        seen.push((registry, instance));
    }
    assert!(
        seen[1].0 <= seen[0].0 + STRIDE,
        "plan registry visits do not grow with population: {seen:?}"
    );
    assert!(
        seen[1].1 <= seen[0].1 + STRIDE,
        "plan instance visits do not grow with population: {seen:?}"
    );
}

/// Grant validation at publish must not scan the grant map once
/// per stage: two staged rows publish identically at any scale.
#[test]
pub(super) fn meter_publish_validate_visits_stay_bounded() {
    let mut seen: Vec<(usize, usize)> = Vec::new();
    for n in [SMALL, LARGE] {
        let mut scene = populated_scene(n);
        for router in [10_000, 10_001] {
            let key = scene.key(router);
            let caller = scene.caller;
            scene
                .registry
                .note_instance(AdmittedInstance::scripted(key, caller));
        }
        reset_meters(&scene);
        let applied = scene.registry.publish();
        assert_eq!(applied, 2, "both staged rows publish over {n} grants");
        assert_eq!(
            scene.registry.joint_grant_keys_for_test().len() as u64,
            n,
            "origin-less background grants survive validation"
        );
        let (registry, instance) = visits(&scene);
        assert!(
            registry <= STRIDE * 4,
            "publish registry visits {registry} stay batch-shaped over {n} grants"
        );
        assert!(
            instance <= STRIDE * 4,
            "publish instance visits {instance} stay batch-shaped over {n} grants"
        );
        seen.push((registry, instance));
    }
    assert!(
        seen[1].0 <= seen[0].0 + STRIDE,
        "publish registry visits do not grow with population: {seen:?}"
    );
    assert!(
        seen[1].1 <= seen[0].1 + STRIDE,
        "publish instance visits do not grow with population: {seen:?}"
    );
}

/// The tick drain pops one stride per pass however many feeds are
/// queued: a full queue costs no more than a stride-sized one.
#[test]
pub(super) fn meter_tick_drain_visits_stay_bounded() {
    let mut seen: Vec<usize> = Vec::new();
    for n in [SMALL, LARGE] {
        let mut scene = populated_scene(n);
        for router in 0..n {
            let id = RegistryInstanceId::from_raw(router as u32);
            scene.registry.note_tick_dirty(id);
        }
        assert_eq!(
            scene.registry.tick_queued_len_for_test() as u64,
            n,
            "all {n} feeds are tick-queued"
        );
        reset_meters(&scene);
        let popped = scene.registry.tick_reseed_cooldowns();
        assert_eq!(popped, STRIDE, "one pass pops exactly one stride");
        let (registry, instance) = visits(&scene);
        assert_eq!(instance, 0, "the tick drain probes, never scans");
        assert!(
            registry <= STRIDE + 32,
            "tick registry visits {registry} stay within the stride over {n} feeds"
        );
        seen.push(registry);
    }
    assert!(
        seen[1] <= seen[0] + STRIDE,
        "tick visits do not grow with population: {seen:?}"
    );
}

/// The awaiting-feed reseed drain verifies one stride per pass;
/// each survivor's duplicate check must probe, never walk the
/// whole reseed queue.
#[test]
pub(super) fn meter_reseed_drain_visits_stay_bounded() {
    // A nearly full reseed queue: 64 survivors still fit below
    // the cap, so every popped feed pays the duplicate check.
    const QUEUED: u64 = 1024 - 64;
    let mut seen: Vec<usize> = Vec::new();
    for n in [SMALL, LARGE] {
        let mut scene = populated_scene(n);
        let receipt = birth_receipt();
        for router in 0..n {
            let key = scene.key(router);
            scene
                .registry
                .pose_fallback_feed_for_test(&key, true, receipt);
        }
        assert_eq!(
            scene.registry.reseed_queued_len_for_test() as u64,
            n,
            "all {n} posed feeds are reseed-queued"
        );
        for cookie in 0..QUEUED {
            scene.registry.queue_joint_reseed_for_test(ImageIdentity {
                task_cookie: 900_000 + cookie,
                exec_id: 7,
            });
        }
        reset_meters(&scene);
        let queued = scene.registry.queue_reseed_for_awaiting_feeds();
        assert_eq!(queued, STRIDE, "one pass queues exactly one stride");
        let (registry, instance) = visits(&scene);
        assert_eq!(instance, 0, "the reseed drain probes, never scans");
        assert!(
            registry <= STRIDE * 2,
            "reseed registry visits {registry} stay within the stride over {n} feeds"
        );
        seen.push(registry);
    }
    assert!(
        seen[1] <= seen[0] + STRIDE,
        "reseed visits do not grow with population: {seen:?}"
    );
}

/// The no-evict diagnostic names its failing gate without
/// scanning the grant map or the applied keys to do it.
#[test]
pub(super) fn meter_evict_reason_probes_stay_bounded() {
    use crate::discovery::instances::InstanceId;
    let mut seen: Vec<(usize, usize)> = Vec::new();
    for n in [SMALL, LARGE] {
        let scene = populated_scene(n);
        let ghost = ImageIdentity {
            task_cookie: 777_777,
            exec_id: 7,
        };
        reset_meters(&scene);
        let gate = scene
            .registry
            .joint_image_router_evict_unsafe_reason(ghost, &[InstanceId::from_raw(1)]);
        assert_eq!(
            gate,
            Some("no_matching_row"),
            "a ghost image names its gate over {n} grants and keys"
        );
        let (registry, instance) = visits(&scene);
        assert!(
            registry <= STRIDE * 2,
            "evict-gate registry visits {registry} stay bounded over {n} grants"
        );
        assert!(
            instance <= STRIDE * 2,
            "evict-gate instance visits {instance} stay bounded over {n} keys"
        );
        seen.push((registry, instance));
    }
    assert!(
        seen[1].0 <= seen[0].0 + STRIDE,
        "evict-gate registry visits do not grow with population: {seen:?}"
    );
    assert!(
        seen[1].1 <= seen[0].1 + STRIDE,
        "evict-gate instance visits do not grow with population: {seen:?}"
    );
}

/// The populated-bucket leg: many applied keys on one triple
/// name `multi_row`, and the bucket bump counts every consulted
/// row exactly: the walk stops at the bucket's second row, so it
/// consults two rows at any bucket size. A full scan over the
/// records differentials the bucket's contents.
#[test]
pub(super) fn meter_evict_reason_counts_populated_bucket_exactly() {
    use crate::discovery::instances::InstanceId;
    for k in [200usize, 2000usize] {
        let mut scene = UnlinkedScene::with_limits(k + 16);
        let image = ImageIdentity {
            task_cookie: 424_242,
            exec_id: 4,
        };
        let router = InstanceId::from_raw(9);
        for n in 0..k {
            let module = ModuleKey::Physical {
                dev_major: 1,
                dev_minor: 2,
                ino: 1000 + n as u64,
                sha256: None,
            };
            scene
                .registry
                .scripted_module_edge(module.clone(), scene.caller);
            let key = InstanceKey::scripted(scene.domain, image, router, module);
            scene
                .registry
                .note_instance(AdmittedInstance::scripted(key, scene.caller));
        }
        scene.registry.publish();
        let full = scene
            .registry
            .instance_state
            .records
            .values()
            .filter(|record| {
                record.key.image == image
                    && record.key.router == router
                    && scene.registry.instance_state.by_key.get(&record.key) == Some(&record.id)
            })
            .count();
        assert_eq!(full, k, "the full scan finds exactly the {k} bucket rows");
        reset_meters(&scene);
        let gate = scene
            .registry
            .joint_image_router_evict_unsafe_reason(image, &[router]);
        assert_eq!(
            gate,
            Some("multi_row"),
            "a populated bucket names its gate over {k} rows"
        );
        let (registry, instance) = visits(&scene);
        assert_eq!(
            instance, 2,
            "the walk consults exactly two of {k} bucket rows"
        );
        assert_eq!(
            registry, 0,
            "the bucket leg touches no registry-domain collection over {k} rows"
        );
        // An inconsistent bucket (every row's record missing) still
        // refuses at its second row, as the safe predicate does: the
        // walk never runs on over rows that cannot match.
        let ids: Vec<_> = scene
            .registry
            .instance_state
            .records
            .iter()
            .filter(|(_, record)| record.key.image == image && record.key.router == router)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            scene.registry.instance_state.records.remove(&id);
        }
        assert!(
            scene
                .registry
                .joint_image_router_evict_safe(image, &[router])
                .is_none(),
            "the safe predicate refuses at the second bucket row"
        );
        reset_meters(&scene);
        assert_eq!(
            scene
                .registry
                .joint_image_router_evict_unsafe_reason(image, &[router]),
            Some("multi_row"),
            "the mirror names the same gate over {k} stale rows"
        );
        assert_eq!(visits(&scene).1, 2, "two of {k} stale rows consulted");
    }
}

/// One shared-object load for the router twin's scans.
fn meter_load(base: u64) -> Vec<crate::discovery::instances::MapRange> {
    use crate::discovery::instances::MapRange;
    vec![
        MapRange::new(base, base + 0x1000, 0, false),
        MapRange::new(base + 0x1000, base + 0x3000, 0x1000, true),
        MapRange::new(base + 0x3000, base + 0x4000, 0x3000, false),
    ]
}

/// Router with `n` observed images (one file each), all retained.
fn observed_router(
    n: u64,
) -> (
    crate::discovery::instances::InstanceRouter,
    crate::discovery::caller_registry::NativeDomainId,
) {
    use crate::attach::image_query::{CompleteEpochs, acquire_test_scan};
    use crate::discovery::caller_registry::NativeDomainId;
    use crate::discovery::instances::{InstanceRouter, ObserveOutcome, RouterLimits};
    let domain = NativeDomainId::try_mint().expect("fresh domain");
    let mut router = InstanceRouter::new(domain, RouterLimits::default());
    for cookie in 0..n {
        let proof = acquire_test_scan(
            domain,
            ImageIdentity {
                // Ledger cookies are 1-based and capped.
                task_cookie: 1 + cookie,
                exec_id: 1,
            },
            3,
            CompleteEpochs {
                local: 1,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            meter_load(0x7f00_0000_0000 + cookie * 0x1_0000),
            0,
        )
        .expect("scan acquires");
        let (outcome, _) = router.observe(proof);
        assert!(
            matches!(outcome, ObserveOutcome::New),
            "image {cookie} of {n} mints its observation, got {outcome:?}"
        );
    }
    (router, domain)
}

/// Reseed re-arm must find one image's files without scanning
/// every observed key: re-arming one image costs the same over 64
/// or 4096 observed images.
#[test]
pub(super) fn meter_rearm_visits_stay_bounded() {
    let mut seen: Vec<usize> = Vec::new();
    for n in [SMALL, LARGE] {
        let (mut router, _) = observed_router(n);
        let target = ImageIdentity {
            task_cookie: 1,
            exec_id: 1,
        };
        router.reset_router_visits_for_test();
        let rearmed = router.rearm_image_for_reseed(target);
        assert!(
            rearmed >= 1,
            "re-arm re-arms the target image over {n} observed"
        );
        let visits = router.router_visits_for_test();
        assert!(
            visits <= STRIDE * 2,
            "re-arm router visits {visits} stay bounded over {n} observed"
        );
        seen.push(visits);
    }
    assert!(
        seen[1] <= seen[0] + STRIDE,
        "re-arm visits do not grow with population: {seen:?}"
    );
}

/// Image retirement must drop one image's router rows without
/// scanning every observed key: retiring one image costs the same
/// over 64 or 4096 observed images.
#[test]
pub(super) fn meter_retire_visits_stay_bounded() {
    let mut seen: Vec<usize> = Vec::new();
    for n in [SMALL, LARGE] {
        let (mut router, _) = observed_router(n);
        let target = ImageIdentity {
            task_cookie: 1,
            exec_id: 1,
        };
        router.reset_router_visits_for_test();
        let _ = router.retire_image(target);
        assert!(
            router.is_image_retired(target),
            "retirement really ran over {n} observed"
        );
        let visits = router.router_visits_for_test();
        assert!(
            visits <= STRIDE * 2,
            "retire router visits {visits} stay bounded over {n} observed"
        );
        seen.push(visits);
    }
    assert!(
        seen[1] <= seen[0] + STRIDE,
        "retire visits do not grow with population: {seen:?}"
    );
}

/// Reseed bootstrap clear touches its image's bucket only: one
/// key clears for one visit however many images the journal holds.
#[test]
pub(super) fn meter_clear_bootstraps_touches_bucket_only() {
    use crate::semantics_objects::journal::JournalLimits;
    let mut seen: Vec<usize> = Vec::new();
    for n in [SMALL, LARGE] {
        let mut adapter = JournalAdapter::new(JournalLimits::policy());
        for cookie in 0..n {
            adapter.pose_image_bucket_for_test(700_000 + cookie, 1, 1);
        }
        adapter.reset_births_visits_for_test();
        adapter.clear_bootstraps_for_reseed(700_000, 1);
        let visits = adapter.births_visits_for_test();
        assert_eq!(
            visits, 1,
            "clearing a single-key bucket costs one visit over {n} images"
        );
        adapter.clear_bootstraps_for_reseed(700_001, 1);
        assert_eq!(
            adapter.births_visits_for_test(),
            2,
            "a second image's bucket costs one more visit, never the map"
        );
        seen.push(visits);
    }
    assert_eq!(
        seen,
        [1, 1],
        "bucket clears cost one visit at either population"
    );
}

/// Mapping churn at publish must not rescan the edge map once
/// per touched module: one unscanned-member pass costs the same
/// over 64 or 4096 edges.
#[test]
pub(super) fn meter_mapping_churn_visits_stay_bounded() {
    let mut seen: Vec<usize> = Vec::new();
    for n in [SMALL, LARGE] {
        let mut scene = UnlinkedScene::with_limits(n as usize + 16);
        // N background edges: one mapped edge per caller on the
        // shared scene module.
        for caller in 0..n as u32 {
            scene
                .registry
                .scripted_module_edge(scene.module.clone(), CallerId(caller));
        }
        scene.registry.note_member_unscanned(CallerId(0));
        reset_meters(&scene);
        let _ = scene.registry.publish();
        let (registry, _) = visits(&scene);
        assert!(
            scene.registry.any_edge_uncertain_for_test(),
            "the churn pass really ran over {n} edges"
        );
        assert!(
            scene
                .registry
                .module_mapping_counts_match_rebuild_for_test(),
            "the currency counts match the edge map over {n} edges"
        );
        assert!(
            registry <= STRIDE * 2,
            "churn registry visits {registry} stay bounded over {n} edges"
        );
        seen.push(registry);
    }
    assert!(
        seen[1] <= seen[0] + STRIDE,
        "churn visits do not grow with population: {seen:?}"
    );
}

/// Visit-meter bump inventory: every `note_*_visits` /
/// `meter_router_visits` call site as `file|fn|count`. Removing a
/// bump blinds the twins above (visits read low), so the
/// inventory is pinned: a missing bump fails here, and a new or
/// moved bump fails until a human audits it into this list.
/// Attribution is textual (nearest `fn` above the call); a nested
/// `fn` item between a bump and its owner would misattribute —
/// none exists today (the generator flags `?` rows).
const BUMP_INVENTORY: &[&str] = &[
    "src/discovery/caller_registry/instance_input.rs|joint_observations|2",
    "src/discovery/caller_registry/instance_input/input_accessors.rs|instance_semantic_edges|1",
    "src/discovery/caller_registry/instance_input/input_accessors.rs|instance_semantic_unknown_edges|2",
    "src/discovery/caller_registry/instance_input/input_accessors.rs|instances|1",
    "src/discovery/caller_registry/instance_input/input_accessors.rs|reload_disclosure_instances|1",
    "src/discovery/caller_registry/instance_input/input_accessors.rs|semantic_resource_occupancy|2",
    "src/discovery/caller_registry/instance_input/input_accessors.rs|staged_row_could_mint|1",
    "src/discovery/caller_registry/instance_input/instance_apply.rs|apply_instance|1",
    "src/discovery/caller_registry/instance_input/instance_fold.rs|take_instance_for_fold|1",
    "src/discovery/caller_registry/instance_input/instance_invalidate.rs|apply_negative|1",
    "src/discovery/caller_registry/instance_input/instance_invalidate.rs|flush_joint_releases|1",
    "src/discovery/caller_registry/instance_input/instance_invalidate.rs|invalidate_physical_instances|1",
    "src/discovery/caller_registry/instance_input/instance_invalidate.rs|retain_negative|1",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|joint_feed_targets|1",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|joint_history_targets|1",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|joint_image_router_evict_unsafe_reason|1",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|queue_reseed_where|1",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|tick_reseed_cooldowns|1",
    "src/discovery/caller_registry/instance_input/joint_grants.rs|joint_current_provider_module|2",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|joint_registration_plan|3",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|queue_reseed_for_awaiting_feeds|1",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|validate_joint_grants_staged|2",
    "src/discovery/caller_registry/instance_input/staged_disposal.rs|note_joint_watchdog_trip|1",
    "src/discovery/caller_registry/instance_input/staged_disposal.rs|reset_quantum_touched_feeds|1",
    "src/discovery/caller_registry/registry_apply.rs|apply|9",
    "src/discovery/caller_registry/registry_basics.rs|memory_lens|2",
    "src/discovery/caller_registry/registry_basics.rs|semantic_events_lossy|1",
    "src/discovery/caller_registry/registry_coverage.rs|apply_retire|1",
    "src/discovery/caller_registry/registry_gaps.rs|disclose_settled_aggregates|4",
    "src/discovery/caller_registry/registry_gaps.rs|pending_aggregate_loss|1",
    "src/discovery/caller_registry/registry_gaps.rs|shed_notes_pending|1",
    "src/discovery/caller_registry/registry_intake.rs|unidentified_exe_summary|2",
    "src/discovery/caller_registry/registry_intake.rs|unidentified_pids|1",
    "src/discovery/caller_registry/registry_publish.rs|apply_staged|1",
    "src/discovery/caller_registry/registry_publish.rs|reconcile_initial_semantic_coverage|1",
    "src/discovery/caller_registry/registry_unbound.rs|attach_unbound_exe|1",
    "src/discovery/caller_registry/registry_unbound.rs|flip_unbound_exec_loss|4",
    "src/discovery/caller_registry/registry_unbound.rs|fold_unbound_retention|1",
    "src/discovery/caller_registry/registry_views.rs|counter_census|2",
    "src/discovery/caller_registry/registry_views.rs|departed_totals|1",
    "src/discovery/caller_registry/registry_views.rs|edges|1",
    "src/discovery/caller_registry/registry_views.rs|modules|1",
    "src/discovery/caller_registry/registry_views.rs|semantic_unknown_edges|2",
    "src/discovery/caller_registry/registry_views.rs|usage_feed|1",
    "src/discovery/instances.rs|audit|4",
    "src/discovery/instances.rs|carry_observations|1",
    "src/discovery/instances.rs|clear_carry|1",
    "src/discovery/instances.rs|current_instances|1",
    "src/discovery/instances.rs|evict_for_birth_reoffer|1",
    "src/discovery/instances.rs|fail_image_coverage|1",
    "src/discovery/instances.rs|fail_pending_into|1",
    "src/discovery/instances.rs|fail_quantum_coverage|1",
    "src/discovery/instances.rs|pending_facts|1",
    "src/discovery/instances.rs|rearm_image_slice|1",
    "src/discovery/instances.rs|refuse_exhaustion|1",
    "src/discovery/instances.rs|resolve_pending|1",
    "src/discovery/instances.rs|retire_image|1",
    "src/discovery/instances.rs|retire_image_state|2",
    "src/discovery/instances.rs|retire_task_cookie|3",
    "src/semantics_objects/journal/adapter.rs|remove_open_where|1",
    "src/semantics_objects/journal/births.rs|live_keys_for_image|1",
    "src/semantics_objects/journal/seal.rs|clear_bootstraps_slice|1",
    "src/semantics_objects/journal/settle.rs|birth_covers_staged|2",
    "src/semantics_objects/journal/settle.rs|convert_and_settle|12",
    "src/semantics_objects/journal/settle.rs|issue_doom_rejection|1",
    "src/semantics_objects/journal/settle.rs|prune_settled|1",
    "src/semantics_objects/journal/taint.rs|taint_image_drain|4",
];

/// The meter's bump inventory is exactly the audited set: no
/// bump removed (blinding), none added or moved without review.
#[test]
pub(super) fn meter_bump_inventory_is_pinned() {
    use std::collections::BTreeMap;
    const BUMPS: [&str; 5] = [
        "note_registry_visits",
        "note_instance_visits",
        "note_births_visits",
        "note_seal_apply_visits",
        "meter_router_visits",
    ];
    fn code(line: &str) -> &str {
        line.split("//").next().unwrap_or("")
    }
    fn is_fn_def(line: &str) -> Option<String> {
        let t = code(line).trim_start();
        // Find "fn <name>(" with only qualifiers before it.
        let mut rest = t;
        while let Some(pos) = rest.find("fn ") {
            let before_ok = pos == 0
                || !rest[..pos]
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_');
            let after = &rest[pos + 3..];
            let name: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let open = after[name.len()..].trim_start().starts_with(['(', '<']);
            // Qualifier prefix: strip (...) groups, then every
            // token must be a fn qualifier.
            let mut pre = String::new();
            let mut depth = 0u32;
            for c in rest[..pos].chars() {
                match c {
                    '(' => depth += 1,
                    ')' => depth = depth.saturating_sub(1),
                    _ if depth == 0 => pre.push(c),
                    _ => {}
                }
            }
            let quals = pre.split_whitespace().all(|w| {
                matches!(
                    w,
                    "pub" | "async" | "unsafe" | "extern" | "const" | "default"
                )
            });
            if before_ok && !name.is_empty() && open && quals {
                return Some(name);
            }
            rest = &rest[pos + 1..];
        }
        None
    }
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&root, &mut files);
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    for path in &files {
        let text = std::fs::read_to_string(path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            let body = code(line);
            if !BUMPS.iter().any(|b| body.contains(&format!("{b}("))) {
                continue;
            }
            // A definition names its own bump; calls never do.
            if is_fn_def(line).is_some_and(|name| BUMPS.contains(&name.as_str())) {
                continue;
            }
            let mut owner = String::from("?");
            for prior in lines[..index].iter().rev() {
                if let Some(name) = is_fn_def(prior) {
                    owner = name;
                    break;
                }
            }
            let rel = path
                .strip_prefix(env!("CARGO_MANIFEST_DIR"))
                .unwrap_or(path)
                .to_string_lossy()
                .trim_start_matches('/')
                .to_string();
            *found.entry(format!("{rel}|{owner}")).or_default() += 1;
        }
    }
    let mut want: BTreeMap<String, usize> = BTreeMap::new();
    for row in BUMP_INVENTORY {
        let mut parts = row.rsplit('|');
        let count: usize = parts.next().unwrap().parse().unwrap();
        let owner = parts.next().unwrap();
        let file = parts.next().unwrap();
        want.insert(format!("{file}|{owner}"), count);
    }
    assert!(!want.is_empty(), "the bump inventory pins a non-empty set");
    assert_eq!(
        found, want,
        "the meter bump inventory drifted: audit the diff into BUMP_INVENTORY"
    );
}

/// The provider probe's edges walk can return early, so its
/// count bump must sit above the loop: an early `None` below
/// the bump would leave the walk uncounted. Pin the order in
/// source (no unit driver reaches this probe today). The bump
/// needle names the counted range rather than the bump call,
/// so this pin stays invisible to the bump-inventory scanner.
/// The probe must keep exactly one caller-range count bump.
#[test]
fn provider_probe_counts_edges_before_the_walk() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/discovery/caller_registry/instance_input/joint_grants.rs");
    let text = std::fs::read_to_string(&path).unwrap();
    let bump = text
        .find("self.edges_of(binding.caller()).count()")
        .expect("the edges walk carries a count bump");
    assert_eq!(
        text.matches("self.edges_of(binding.caller()).count()")
            .count(),
        1,
        "the probe keeps exactly one caller-range count bump"
    );
    let walk = text
        .find("for edge in self.edges_of")
        .expect("the probe walks one caller range");
    assert!(
        bump < walk,
        "the edges count bump sits below its walk: early returns would skip it"
    );
}

#[test]
fn origin_set_empties_as_applied_births_consume() {
    // Apply-consume sync: `apply_instance` removes the grant from
    // the map AND its key from the origin set, on both the
    // installed and the uninstalled arm. A publish-level pose
    // cannot reach this seam (validation drops unstamped
    // origins first), so drive the applier directly; a leak
    // regrows the plan walk with history, so repeat to show it.
    // No publish runs, so the validate epoch stays zero and the
    // installed pose below is exact, never predicted.
    let mut scene = UnlinkedScene::new();
    for router in 0..100u64 {
        let key = scene.key(router);
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41))
        );
        {
            let grant = scene
                .registry
                .joint_grants
                .get_mut(&key)
                .expect("installed");
            let origin = CollectedCallOrigin::scripted(999);
            grant.origin = Some(origin);
            grant.registration = Some(0);
            if router % 2 == 0 {
                grant.application = Some(JointGrantApplication {
                    registration: 0,
                    caller: scene.caller,
                    original: Some(origin),
                });
                grant.application_epoch = 0;
            }
            scene.registry.origin_grant_keys.insert(key.clone());
        }
        // Even routers take the publish-drain shape (installed, row
        // slot known); odd routers take the reconcile shape
        // (unstamped, slot unknown): the sync fires on both.
        let position = if router % 2 == 0 { Some(0) } else { None };
        scene.registry.apply_instance(
            AdmittedInstance::scripted(key, scene.caller),
            position,
            None,
        );
    }
    // Growth leg: the plan walk reads the set, so a leak shows
    // here as history the next plan would walk.
    let stale = scene.registry.origin_grant_keys_for_test().len();
    assert!(
        stale == 0,
        "applied births left {stale} stale origin keys the plan walk would reread"
    );
    // Meter leg: the plan walk stays batch-shaped.
    reset_meters(&scene);
    let plan = scene.registry.joint_registration_plan();
    assert!(plan.is_ok(), "plan stays installable after consumed births");
    let (registry, _instances) = visits(&scene);
    assert!(
        registry <= STRIDE,
        "plan walk {registry} exceeds the {STRIDE} stride"
    );
    // Oracle leg: every table agrees, nothing lingers.
    assert_grant_tables_cohere(&scene);
    assert!(
        scene.registry.joint_grants.is_empty(),
        "consumed grants leave the map"
    );
}

#[test]
fn origin_set_empties_as_mismatched_grants_drop() {
    // Staged-drop sync: a grant whose registration names no live
    // staged row drops in validation, and the drop removes its
    // key from the origin set too. Pose the mismatch by naming
    // a registration slot the staged row never lands on.
    let mut scene = UnlinkedScene::new();
    for router in 0..100u64 {
        let key = scene.key(router);
        assert!(
            scene
                .registry
                .install_joint_receipt(key.clone(), birth_receipt_with_cut(41))
        );
        {
            let grant = scene
                .registry
                .joint_grants
                .get_mut(&key)
                .expect("installed");
            grant.origin = Some(CollectedCallOrigin::scripted(999));
            grant.registration = Some(999);
            scene.registry.origin_grant_keys.insert(key.clone());
        }
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key, scene.caller));
        scene.registry.publish();
    }
    let stale = scene.registry.origin_grant_keys_for_test().len();
    assert!(
        stale == 0,
        "dropped grants left {stale} stale origin keys the plan walk would reread"
    );
    reset_meters(&scene);
    let plan = scene.registry.joint_registration_plan();
    assert!(plan.is_ok(), "plan stays installable after dropped grants");
    let (registry, _instances) = visits(&scene);
    assert!(
        registry <= STRIDE,
        "plan walk {registry} exceeds the {STRIDE} stride"
    );
    assert_grant_tables_cohere(&scene);
    assert!(
        scene.registry.joint_grants.is_empty(),
        "dropped grants leave the map"
    );
}

/// The validate early return refuses to stay quiet about a stale
/// origin set: inject the leak (map entry gone, set entry kept)
/// and the hardening trips. Removing the check fails this test
/// (`test did not panic as expected`) without any mutant run.
#[test]
#[should_panic(expected = "no grants implies no origin keys")]
fn validate_reports_stale_origin_set_without_grants() {
    let mut scene = UnlinkedScene::new();
    let key = scene.key(1);
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41))
    );
    {
        let grant = scene
            .registry
            .joint_grants
            .get_mut(&key)
            .expect("installed");
        grant.origin = Some(CollectedCallOrigin::scripted(999));
        grant.registration = Some(0);
        scene.registry.origin_grant_keys.insert(key.clone());
    }
    // Simulate the leak: the map entry is gone (consumed) while
    // the set entry survives (sync skipped).
    assert!(scene.registry.joint_grants.remove(&key).is_some());
    scene.registry.publish();
}
