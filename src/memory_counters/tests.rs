//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/memory_counters.rs

use super::*;

fn row(len: u64) -> CounterRow {
    CounterRow {
        len,
        bytes: len * 64,
    }
}

fn full_history() -> HistoryLens {
    HistoryLens {
        rows: HistoryRows {
            modules: row(1),
            decoded: row(2),
            surfaces: row(3),
            tables: row(4),
            skips: row(5),
            losses: row(6),
            refusals: row(7),
            lowerings: row(19),
            fallbacks: row(8),
            recorroborated: row(9),
            conflicted: row(10),
            scan_gap_tombstones: row(11),
            corroboration_tombstones: row(12),
            fallback_tombstones: row(13),
            selection_inventory: row(14),
            selection_surfaces: row(15),
            manifest_selection_ordinals: row(16),
            selections: row(17),
            standard_exports: row(18),
        },
    }
}

fn full_state() -> StateLens {
    StateLens {
        param_combos: row(1),
        attr_types: row(2),
        by_module: row(16),
        cgroup_mechanisms: row(17),
        cgroup_retained_paths: row(18),
        mechanisms: row(3),
        templates: row(4),
        logins: row(5),
        cgroups: row(6),
        mech_shapes: row(7),
        reduced: row(8),
        open: row(9),
        active_ops: row(10),
        next_pseudonym: row(11),
        find_active: row(12),
        pending: row(13),
        detached: row(14),
        inherited_ambiguous: row(15),
        retired_sessions: row(27),
    }
}

fn full_dead() -> StateDeadLens {
    StateDeadLens {
        reduced_dead: row(19),
        open_dead: row(20),
        active_ops_dead: row(21),
        next_pseudonym_dead: row(22),
        find_active_dead: row(23),
        pending_dead: row(24),
        detached_dead: row(25),
        inherited_ambiguous_dead: row(26),
        retired_sessions_dead: row(28),
    }
}

fn full_exit_gaps() -> ExitGapCounts {
    ExitGapCounts {
        tie: 1,
        unmatched: 2,
        reopened: 3,
        late: 4,
        overflow: 5,
        tracker_pending: 6,
        engine_pending: 7,
        retired_evictions: 8,
    }
}

fn full_profile_lens() -> ProfileLens {
    ProfileLens {
        history: full_history(),
        state: full_state(),
        dead: full_dead(),
        live_processes: 1,
        dead_processes: 1,
        sample_us: 123,
        self_rss_kb: Some(1111),
        self_hwm_kb: Some(2222),
        tasks: row(3),
        exit_gaps: full_exit_gaps(),
        baseline_rss_kb: Some(4321),
    }
}

fn full_inventory_lens() -> InventoryLens {
    InventoryLens {
        adapter: AdapterLens {
            callers: row(1),
            incarnations: row(2),
            live_by_pid: row(3),
        },
        native: NativeRetentionLens {
            exec_exe: row(21),
            exec_pruned: row(22),
            exec_loss_domains: row(23),
            pair_targets: row(24),
            pair_counts: row(25),
            pair_tombstones: row(26),
            pair_totals: row(27),
            pair_folded: row(40),
            pair_fold_lost: row(41),
            pair_fold_lost_overflow: row(42),
            pair_fold_lost_poisoned: row(44),
            preadmission: row(32),
            pending_ids: row(28),
            placement_generations: row(29),
            recoveries: row(30),
            rendered_callers: row(31),
            ever_enumerated: row(33),
            scan_freshness: row(34),
            proven_images: row(35),
            exe_probe_cache: row(36),
            binder: row(39),
        },
        registry: RegistryLens {
            callers: row(3),
            retired: row(4),
            modules: row(5),
            edges: row(6),
            modules_by_key: row(7),
            gap_index: row(8),
            unbound_images: row(37),
            unbound_module_images: row(38),
            unbound_folded: row(51),
            unbound_fold_ring: row(52),
            departed_identities: row(49),
            departed_mechs: row(50),
            edge: EdgeLens {
                open: row(7),
                active: row(8),
                mechs: row(9),
                pending: row(10),
                detached: row(11),
            },
            mech_pool_used_bytes: 999,
        },
        history: full_history(),
        model: ModelLens {
            sessions: row(11),
            objects: row(12),
            pending: row(13),
            pruned_sessions: 14,
            pruned_objects: 15,
            domains: row(17),
            instances: row(18),
            deferred_pending: row(19),
            deferred_detached: row(20),
            deferred_releases: row(21),
            recently_pruned: row(22),
            gaps: row(23),
        },
        ownership: row(43),
        metadata_rows: Some(row(16)),
        metadata_table: Some(row(47)),
        baseline_rss_kb: Some(4321),
    }
}

/// A0 step 1 (corrected per command): the snapshot carries every
/// owned grower row, and rows the command does not own read N/A.
#[test]
fn memory_counters_cover_every_grower() {
    let profile = MemorySnapshot::for_profile(60, full_profile_lens(), 32 * 1024 * 1024, Some(100));
    assert_eq!(profile.command, "profile");
    // Owned: R5-R10 + R12 + floor.
    assert_eq!(profile.r5_seal_value_bytes, Some(100));
    let r6 = profile.r6.as_ref().expect("profile owns R6");
    assert_eq!(r6.modules.len, 1);
    assert_eq!(r6.lowerings.len, 19);
    assert_eq!(r6.fallback_tombstones.len, 13);
    assert_eq!(profile.r7_param_combos.expect("R7").len, 1);
    assert_eq!(profile.r8_mech_shapes.expect("R8").len, 7);
    assert_eq!(profile.r9_tasks.expect("R9").len, 3);
    assert_eq!(profile.exit_gaps.expect("exit gaps"), full_exit_gaps());
    assert_eq!(profile.r10_reduced.expect("R10").len, 8);
    assert_eq!(profile.r12_open.expect("R12").len, 9);
    assert_eq!(profile.r12_inherited_ambiguous.expect("R12").len, 15);
    assert_eq!(profile.r12_retired_sessions.expect("R12").len, 27);
    assert_eq!(profile.r10_r12_live_processes, Some(1));
    assert_eq!(profile.r10_r12_dead_processes, Some(1));
    assert_eq!(profile.r10_reduced_dead.expect("R10 dead").len, 19);
    assert_eq!(profile.r12_open_dead.expect("R12 dead").len, 20);
    assert_eq!(
        profile.r12_inherited_ambiguous_dead.expect("R12 dead").len,
        26
    );
    assert_eq!(profile.r12_retired_sessions_dead.expect("R12 dead").len, 28);
    assert_eq!(profile.sample_us, Some(123));
    assert_eq!(profile.self_rss_kb, Some(1111));
    assert_eq!(profile.self_hwm_kb, Some(2222));
    assert_eq!(profile.floor_staging_bytes, 48 * 1024 * 1024);
    assert_eq!(profile.floor_ring_bytes, 32 * 1024 * 1024);
    // Not owned: R1-R4, R11, metadata.
    assert!(profile.r1_adapter_callers.is_none());
    assert!(profile.r1_adapter_incarnations.is_none());
    assert!(profile.r2_registry_callers.is_none());
    assert!(profile.r2_registry_retired.is_none());
    assert!(profile.r2_registry_modules.is_none());
    assert!(profile.r2_registry_edges.is_none());
    assert!(profile.r3_edge_open.is_none());
    assert!(profile.r3_edge_active.is_none());
    assert!(profile.r3_edge_mechs.is_none());
    assert!(profile.r3_edge_pending.is_none());
    assert!(profile.r4_model_sessions.is_none());
    assert!(profile.r4_model_objects.is_none());
    assert!(profile.r4_model_pending.is_none());
    assert!(profile.r11_caller_reasons_outer.is_none());
    assert!(profile.r11_caller_reasons_rows.is_none());
    assert!(!profile.r11_overflowed);
    assert_eq!(profile.r11_folded_lines, 0);
    assert_eq!(profile.r11_folded_rows, 0);
    assert!(profile.caller_metadata_rows.is_none());
    // Full §3.1 list (round 2): N/A rows for structures the
    // profile path does not own, owned rows present.
    assert!(profile.r1_adapter_live_by_pid.is_none());
    assert!(profile.r2_modules_by_key.is_none());
    assert!(profile.r2_gap_index.is_none());
    assert!(profile.r3_edge_detached.is_none());
    assert_eq!(profile.r3_mech_pool_bytes, None);
    assert_eq!(profile.r3_mech_pool_used_bytes, None);
    assert!(profile.r4_domains.is_none());
    assert!(profile.r4_instances.is_none());
    assert!(profile.r4_deferred_pending.is_none());
    assert!(profile.r4_deferred_detached.is_none());
    assert!(profile.r4_deferred_releases.is_none());
    assert!(profile.r4_recently_pruned.is_none());
    assert!(profile.r4_gaps.is_none());
    assert_eq!(r6.selection_inventory.len, 14);
    assert_eq!(r6.selection_surfaces.len, 15);
    assert_eq!(r6.manifest_selection_ordinals.len, 16);
    assert_eq!(r6.selections.len, 17);
    assert_eq!(r6.standard_exports.len, 18);
    assert_eq!(profile.r7_by_module.expect("R7").len, 16);
    assert_eq!(profile.r7_cgroup_mechanisms.expect("R7").len, 17);
    assert_eq!(profile.r7_cgroup_retained_paths.expect("R7").len, 18);
    assert_eq!(profile.floor_discovery_baseline_kb, Some(4321));

    let trace = MemorySnapshot::for_trace(
        60,
        full_profile_lens(),
        32 * 1024 * 1024,
        None,
        &TracerLens::from_sizes(2, 5, true, 7, 3),
    );
    assert_eq!(trace.command, "trace");
    assert_eq!(trace.r9_tasks.expect("trace owns R9").len, 3);
    assert_eq!(trace.r10_r12_live_processes, Some(1));
    assert_eq!(trace.r10_r12_dead_processes, Some(1));
    assert_eq!(trace.r3_mech_pool_bytes, None);
    // R11 rides B0's accessors (round 2): no pending hook remains.
    assert_eq!(trace.r11_caller_reasons_outer.expect("R11").len, 2);
    assert_eq!(trace.r11_caller_reasons_rows.expect("R11").len, 5);
    assert!(trace.r11_overflowed);
    assert_eq!(trace.r11_folded_lines, 7);
    assert_eq!(trace.r11_folded_rows, 3);

    let inventory = MemorySnapshot::for_inventory(60, full_inventory_lens(), 32 * 1024 * 1024);
    assert_eq!(inventory.command, "inventory");
    // Owned: R1-R4 + R6 + metadata.
    assert_eq!(inventory.r1_adapter_callers.expect("R1").len, 1);
    assert_eq!(inventory.r1_adapter_incarnations.expect("R1").len, 2);
    assert_eq!(inventory.r2_registry_edges.expect("R2").len, 6);
    assert_eq!(inventory.r3_edge_pending.expect("R3").len, 10);
    assert_eq!(inventory.r3_mech_pool_bytes, Some(160 * 1024 * 1024));
    assert_eq!(inventory.r4_model_pending.expect("R4").len, 13);
    assert_eq!(inventory.r4_pruned_sessions, Some(14));
    assert_eq!(inventory.r4_pruned_objects, Some(15));
    assert_eq!(inventory.r1_adapter_live_by_pid.expect("R1").len, 3);
    assert_eq!(inventory.r1_native_exec_exe.expect("native").len, 21);
    assert_eq!(inventory.r1_native_exec_pruned.expect("native").len, 22);
    assert_eq!(inventory.r1_native_pair_targets.expect("native").len, 24);
    assert_eq!(inventory.r1_native_pair_totals.expect("native").len, 27);
    assert_eq!(inventory.r1_native_pair_folded.expect("native").len, 40);
    assert_eq!(inventory.r1_native_pair_fold_lost.expect("native").len, 41);
    assert_eq!(
        inventory
            .r1_native_pair_fold_lost_overflow
            .expect("native")
            .len,
        42
    );
    assert_eq!(
        inventory
            .r1_native_pair_fold_lost_poisoned
            .expect("native")
            .len,
        44
    );
    assert_eq!(inventory.r1_native_preadmission.expect("native").len, 32);
    assert_eq!(
        inventory.r1_native_rendered_callers.expect("native").len,
        31
    );
    assert_eq!(inventory.r1_native_ever_enumerated.expect("native").len, 33);
    assert_eq!(inventory.r1_native_exe_probe_cache.expect("native").len, 36);
    assert_eq!(
        inventory
            .r2_registry_unbound_images
            .expect("unbound images")
            .len,
        37
    );
    assert_eq!(
        inventory
            .r2_registry_unbound_module_images
            .expect("unbound module images")
            .len,
        38
    );
    assert_eq!(
        inventory
            .r2_registry_unbound_folded
            .expect("unbound folded")
            .len,
        51
    );
    assert_eq!(
        inventory
            .r2_registry_unbound_fold_ring
            .expect("unbound fold ring")
            .len,
        52
    );
    assert!(profile.r1_native_exec_exe.is_none());
    assert!(trace.r1_native_pair_targets.is_none());
    assert!(profile.r1_native_pair_folded.is_none());
    assert!(trace.r1_native_pair_fold_lost.is_none());
    assert!(profile.r1_native_pair_fold_lost_overflow.is_none());
    assert!(trace.r1_native_pair_fold_lost_poisoned.is_none());
    assert_eq!(inventory.r1_native_binder.expect("binder").len, 39);
    assert_eq!(inventory.r1_ownership.expect("ownership").len, 43);
    assert_eq!(inventory.caller_metadata_table.expect("metadata").len, 47);
    assert_eq!(inventory.r2_modules_by_key.expect("R2").len, 7);
    assert_eq!(inventory.r2_gap_index.expect("R2").len, 8);
    assert_eq!(inventory.r3_edge_detached.expect("R3").len, 11);
    assert_eq!(inventory.r3_mech_pool_used_bytes, Some(999));
    assert_eq!(inventory.r4_domains.expect("R4").len, 17);
    assert_eq!(inventory.r4_instances.expect("R4").len, 18);
    assert_eq!(inventory.r4_deferred_pending.expect("R4").len, 19);
    assert_eq!(inventory.r4_deferred_detached.expect("R4").len, 20);
    assert_eq!(inventory.r4_deferred_releases.expect("R4").len, 21);
    assert_eq!(inventory.r4_recently_pruned.expect("R4").len, 22);
    assert_eq!(inventory.r4_gaps.expect("R4").len, 23);
    assert!(inventory.r6.is_some());
    assert_eq!(
        inventory.r6.as_ref().expect("R6").selection_inventory.len,
        14
    );
    assert_eq!(inventory.caller_metadata_rows.expect("metadata").len, 16);
    assert_eq!(inventory.r11_folded_lines, 0);
    assert_eq!(inventory.r11_folded_rows, 0);
    assert_eq!(inventory.floor_discovery_baseline_kb, Some(4321));
    // Not owned: R5, R7-R12.
    assert!(inventory.r5_seal_value_bytes.is_none());
    assert!(inventory.r7_param_combos.is_none());
    assert!(inventory.r7_attr_types.is_none());
    assert!(inventory.r7_by_module.is_none());
    assert!(inventory.r7_cgroup_mechanisms.is_none());
    assert!(inventory.r7_cgroup_retained_paths.is_none());
    assert!(inventory.r8_mechanisms.is_none());
    assert!(inventory.r8_templates.is_none());
    assert!(inventory.r8_logins.is_none());
    assert!(inventory.r8_cgroups.is_none());
    assert!(inventory.r8_mech_shapes.is_none());
    assert!(inventory.r9_tasks.is_none());
    assert!(inventory.exit_gaps.is_none());
    assert!(inventory.r10_reduced.is_none());
    assert!(inventory.r11_caller_reasons_outer.is_none());
    assert!(inventory.r11_caller_reasons_rows.is_none());
    assert!(!inventory.r11_overflowed);
    assert!(inventory.r12_open.is_none());
    assert!(inventory.r12_active_ops.is_none());
    assert!(inventory.r12_next_pseudonym.is_none());
    assert!(inventory.r12_find_active.is_none());
    assert!(inventory.r12_pending.is_none());
    assert!(inventory.r12_detached.is_none());
    assert!(inventory.r12_inherited_ambiguous.is_none());
    assert!(inventory.r12_retired_sessions.is_none());
    assert!(inventory.r10_r12_live_processes.is_none());
    assert!(inventory.r10_r12_dead_processes.is_none());
    assert!(inventory.r10_reduced_dead.is_none());
    assert!(inventory.r12_open_dead.is_none());
    assert!(inventory.r12_next_pseudonym_dead.is_none());
    assert!(inventory.sample_us.is_none());
}

/// A0 step 4 (corrected): the stderr line parses back to the same
/// snapshot it was formatted from.
#[test]
fn memory_line_roundtrip_matches_snapshot() {
    for snapshot in [
        MemorySnapshot::for_profile(60, full_profile_lens(), 32 * 1024 * 1024, Some(100)),
        MemorySnapshot::for_trace(
            120,
            full_profile_lens(),
            32 * 1024 * 1024,
            None,
            &TracerLens::from_sizes(1, 2, false, 0, 0),
        ),
        MemorySnapshot::for_inventory(60, full_inventory_lens(), 32 * 1024 * 1024),
    ] {
        let line = snapshot.format_line();
        assert!(line.starts_with(MEMORY_LINE_PREFIX), "{line}");
        assert!(!line.ends_with('\n'), "one line, no trailing newline");
        let parsed = MemorySnapshot::parse_line(&line).expect("line parses");
        assert_eq!(parsed, snapshot);
    }
}

/// R11 sizes ride B0's accessors (spec §3.5): the outer/rows byte
/// math pins the (pid, path) and (function, rv) entry shapes from
/// `trace.rs` (`CallerKey`/`FunctionRv`), plus the fold diagnostics.
#[test]
fn tracer_lens_bytes_cover_caller_and_row() {
    let lens = TracerLens::from_sizes(2, 5, true, 7, 3);
    assert_eq!(lens.outer.len, 2);
    assert_eq!(lens.rows.len, 5);
    assert!(lens.overflowed);
    assert_eq!(lens.folded_lines, 7);
    assert_eq!(lens.folded_rows, 3);
    assert!(lens.outer.bytes > 0);
    assert!(lens.rows.bytes > 0);
    let clean = TracerLens::from_sizes(0, 0, false, 0, 0);
    assert_eq!(clean.outer.bytes, 0);
    assert_eq!(clean.rows.bytes, 0);
    assert!(!clean.overflowed);
}

#[test]
fn memory_line_rejects_non_memory_lines() {
    assert!(MemorySnapshot::parse_line("p11scope: capturing: waiting").is_none());
    assert!(MemorySnapshot::parse_line("p11scope: memory ").is_none());
    assert!(MemorySnapshot::parse_line("p11scope: memory {not json}").is_none());
    assert!(MemorySnapshot::parse_line("").is_none());
}

#[test]
fn memory_cadence_emits_every_sixty_seconds() {
    assert_eq!(MEMORY_EMIT_INTERVAL_SECS, 60);
    let start = std::time::Instant::now();
    let mut cadence =
        MemoryCadence::with_interval_for_test(start, std::time::Duration::from_secs(60));
    assert!(!cadence.due(start + std::time::Duration::from_secs(59)));
    assert!(cadence.due(start + std::time::Duration::from_secs(60)));
    cadence.mark(start + std::time::Duration::from_secs(60));
    assert!(!cadence.due(start + std::time::Duration::from_secs(119)));
    assert!(cadence.due(start + std::time::Duration::from_secs(120)));
    assert_eq!(
        cadence.elapsed_secs(start + std::time::Duration::from_secs(61)),
        61
    );
}

#[test]
fn memory_live_dead_split_counts_probe_results() {
    let pids = BTreeSet::from([1, 2, 3]);
    let (live, dead) = split_live_dead(&pids, &|pid| pid != 2);
    assert_eq!((live, dead), (2, 1));
    let empty = BTreeSet::new();
    let (live, dead) = split_live_dead(&empty, &|_| true);
    assert_eq!((live, dead), (0, 0));
}

/// Item 4: the inventory stderr line stays below the 4096-byte
/// atomic pipe-write limit with every owned row at its bound. Real
/// soak lines already reach ~4025 bytes; at caps the object form
/// needs ~4.4 KB, so the rows stay compact. `len` is each row's
/// true bound (imported where the constant is shared); `bytes`
/// uses soak-measured per-entry sizes (r4) or the estimator order.
#[test]
fn memory_line_stays_below_pipe_atomic_limit_at_caps() {
    use crate::caller_metadata::presentation::MAX_CALLER_METADATA_RECORDS;
    use crate::capacity::MAX_INVENTORY_ENDPOINT_LIMIT;
    use crate::discovery::caller_registry::instance_input::MAX_REGISTRY_INSTANCES;
    use crate::discovery::caller_registry::{
        DEFAULT_MAX_CALLERS, DEFAULT_MAX_EDGES, DEFAULT_MAX_GAPS, DEFAULT_MAX_MODULES,
        DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL, DEFAULT_MAX_UNBOUND_IMAGES_PER_MODULE,
    };
    use crate::discovery::native_binding::DEFAULT_BINDER_LIMIT;
    use crate::semantics_edge::resources::SEMANTIC_RESOURCE_LIMIT;
    fn cap(len: usize, each: u64) -> CounterRow {
        CounterRow {
            len: len as u64,
            bytes: (len as u64).saturating_mul(each),
        }
    }
    let lens = InventoryLens {
        adapter: AdapterLens {
            // Soak-measured ~1.9 KB/row (r4: 3.47 MiB/1958).
            callers: cap(DEFAULT_MAX_CALLERS, 1900),
            incarnations: cap(DEFAULT_MAX_CALLERS, 48),
            live_by_pid: cap(DEFAULT_MAX_CALLERS, 48),
        },
        native: NativeRetentionLens {
            exec_exe: cap(16_384, 96),
            exec_pruned: cap(65_536, 80),
            exec_loss_domains: cap(64, 48),
            pair_targets: cap(65_536, 192),
            pair_counts: cap(65_536, 128),
            pair_tombstones: cap(65_536, 48),
            pair_totals: cap(1024, 64),
            pair_folded: cap(65_536, 48),
            pair_fold_lost: cap(65_536, 48),
            pair_fold_lost_overflow: cap(65_536, 48),
            // Single-domain worst case: every attach object poisons.
            // Native domains mint unbounded, so no tight
            // cross-product cap exists; multi-domain runs scale
            // with distinct evicted classes past both exact tiers.
            pair_fold_lost_poisoned: cap(MAX_INVENTORY_ENDPOINT_LIMIT as usize, 64),
            preadmission: cap(4096, 112),
            pending_ids: cap(65_536, 128),
            placement_generations: cap(65_536, 64),
            recoveries: cap(4096, 256),
            rendered_callers: cap(DEFAULT_MAX_CALLERS, 16),
            ever_enumerated: cap(65_536, 64),
            scan_freshness: cap(65_536, 64),
            proven_images: cap(16_384, 96),
            exe_probe_cache: cap(4096, 128),
            binder: cap(DEFAULT_BINDER_LIMIT * 2, 128),
        },
        registry: RegistryLens {
            callers: cap(DEFAULT_MAX_CALLERS, 64),
            retired: cap(DEFAULT_MAX_CALLERS, 32),
            modules: cap(DEFAULT_MAX_MODULES, 512),
            // Soak-measured ~4.1 KB/row (r4: 6.25 MiB/1585).
            edges: cap(DEFAULT_MAX_EDGES, 4130),
            modules_by_key: cap(DEFAULT_MAX_MODULES, 128),
            gap_index: cap(DEFAULT_MAX_GAPS, 64),
            unbound_images: cap(DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL, 304),
            unbound_module_images: cap(
                DEFAULT_MAX_MODULES * DEFAULT_MAX_UNBOUND_IMAGES_PER_MODULE,
                304,
            ),
            unbound_folded: cap(
                crate::discovery::caller_registry::UNBOUND_FOLD_GROUPS_MAX,
                2304,
            ),
            unbound_fold_ring: cap(
                crate::discovery::caller_registry::UNBOUND_FOLD_RING_MAX,
                400,
            ),
            departed_identities: cap(DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL, 280),
            departed_mechs: cap(
                crate::discovery::caller_registry::MAX_FOLDED_MECHANISMS_GLOBAL,
                3000,
            ),
            edge: EdgeLens {
                // Pool-consistent worst: the five maps share the
                // 160 MiB semantic pool.
                open: cap(200_000, 120),
                active: cap(200_000, 256),
                mechs: cap(50_000, 1500),
                pending: cap(200_000, 160),
                detached: cap(200_000, 160),
            },
            mech_pool_used_bytes: SEMANTIC_RESOURCE_LIMIT as u64,
        },
        history: HistoryLens {
            rows: HistoryRows {
                modules: cap(4096, 256),
                decoded: cap(65_536, 64),
                surfaces: cap(65_536, 64),
                tables: cap(65_536, 64),
                skips: cap(65_536, 32),
                losses: cap(65_536, 32),
                refusals: cap(65_536, 32),
                lowerings: cap(65_536, 32),
                fallbacks: cap(65_536, 32),
                recorroborated: cap(65_536, 32),
                conflicted: cap(65_536, 32),
                scan_gap_tombstones: cap(65_536, 32),
                corroboration_tombstones: cap(65_536, 32),
                fallback_tombstones: cap(65_536, 32),
                selection_inventory: cap(4096, 64),
                selection_surfaces: cap(65_536, 64),
                manifest_selection_ordinals: cap(65_536, 16),
                selections: cap(4096, 64),
                standard_exports: cap(4096, 64),
            },
        },
        model: ModelLens {
            sessions: cap(100_000, 128),
            objects: cap(100_000, 128),
            pending: cap(100_000, 128),
            pruned_sessions: u64::MAX,
            pruned_objects: u64::MAX,
            domains: cap(1024, 256),
            instances: cap(MAX_REGISTRY_INSTANCES, 512),
            deferred_pending: cap(100_000, 128),
            deferred_detached: cap(100_000, 128),
            deferred_releases: cap(100_000, 64),
            recently_pruned: cap(65_536, 32),
            gaps: cap(DEFAULT_MAX_GAPS, 256),
        },
        ownership: cap(DEFAULT_MAX_EDGES, 128),
        metadata_rows: Some(cap(MAX_CALLER_METADATA_RECORDS, 720)),
        metadata_table: Some(cap(MAX_CALLER_METADATA_RECORDS, 700)),
        baseline_rss_kb: Some(9_999_999),
    };
    let snapshot = MemorySnapshot::for_inventory(9_999_999, lens, u32::MAX);
    let line = snapshot.format_line();
    assert!(
        line.len() < 4096,
        "memory line {} bytes at caps, must stay below 4096",
        line.len()
    );
    // The compact rows still round-trip through the parser twin.
    let back = MemorySnapshot::parse_line(&line).expect("the capped line parses");
    assert_eq!(back, snapshot);
}

/// Minor 7: the stderr line stays well below the 4096-byte atomic
/// pipe-write limit, even at large counter values. Future keys
/// must keep this margin (split or trim before growing past it).
#[test]
fn memory_line_stays_well_below_pipe_atomic_limit() {
    fn big(len: u64) -> CounterRow {
        CounterRow {
            len,
            bytes: len.saturating_mul(4096),
        }
    }
    // Large but realistic soak values (tens of thousands of rows,
    // multi-GB byte totals), not u64::MAX extremes.
    let mut lens = full_profile_lens();
    lens.state.reduced = big(25_000);
    lens.state.open = big(25_000);
    lens.state.next_pseudonym = big(25_000);
    lens.dead.reduced_dead = big(20_000);
    lens.dead.open_dead = big(20_000);
    lens.dead.next_pseudonym_dead = big(20_000);
    lens.live_processes = 100;
    lens.dead_processes = 25_000;
    lens.sample_us = 999_999;
    for snapshot in [
        MemorySnapshot::for_profile(3600, lens.clone(), 64 * 1024 * 1024, Some(u64::MAX)),
        MemorySnapshot::for_trace(
            3600,
            lens.clone(),
            64 * 1024 * 1024,
            None,
            &TracerLens::from_sizes(4096, 10_000, true, 1_000_000, 500),
        ),
        MemorySnapshot::for_inventory(3600, full_inventory_lens(), 64 * 1024 * 1024),
    ] {
        let line = snapshot.format_line();
        assert!(
            line.len() < 4096,
            "memory line {} bytes, must stay well below 4096: {line:.200}",
            line.len()
        );
    }
}

#[test]
fn json_value_bytes_counts_nodes_and_strings() {
    let empty = serde_json::json!({});
    assert_eq!(json_value_bytes(&empty), 32);
    let value = serde_json::json!({"ab": [1, "cde"]});
    let bytes = json_value_bytes(&value);
    // One object node + key + one array node + two element nodes +
    // string bytes: strictly more than the empty object, and the
    // string payload is counted exactly.
    assert!(bytes > 32 + 2 + 3, "{bytes}");
    assert_eq!(
        json_value_bytes(&serde_json::json!({"k": "v"})),
        32 + 64 + 1 + 32 + 1
    );
}

#[test]
fn self_rss_reads_current_process() {
    let (rss, hwm) = self_rss_hwm_kb().expect("test host has /proc/self/status");
    assert!(rss > 0 && hwm >= rss, "rss={rss} hwm={hwm}");
}

#[test]
fn self_private_dirty_reads_current_process() {
    let private = self_private_dirty_kb().expect("test host has /proc/self/smaps_rollup");
    let (rss, _) = self_rss_hwm_kb().expect("test host has /proc/self/status");
    assert!(
        private > 0 && private <= rss,
        "private={private} rss={rss}: Private_Dirty is a positive part of RSS"
    );
}

/// Minor 1 twin: the baseline reads only when diagnostics are on;
/// the off path pays no `/proc` read (returns None without touching
/// the filesystem).
#[test]
fn baseline_rss_gated_on_capture_diagnostics() {
    assert_eq!(baseline_rss_if_diagnostics(false), None);
    let on = baseline_rss_if_diagnostics(true).expect("test host has /proc/self/status");
    assert!(on > 0);
}
