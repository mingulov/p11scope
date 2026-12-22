//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Live differential parity: the old inline allocator vs `ViewIdAllocator`.
//!
//! This file is wired as a child of `super::engine` (test-only):
//!
//! ```ignore
//! #[cfg(test)]
//! #[path = "view_ids/differential.rs"]
//! mod view_ids_differential;
//! ```
//!
//! in `src/discovery/engine.rs`. As an engine child it calls the private
//! old methods directly; until the integrator adds that line this file is
//! inert. Each trace below runs the same recorded admit/retire/holdback
//! events against a real `Engine` and a `ViewIdAllocator` and asserts
//! equal typed outcomes and equal full state after every event. "Recorded"
//! describes the input traces; every expectation is the live old side.
//!
//! What runs on both sides (live): minting, the reuse pick, the dedup
//! push, the holdback verdict through the maintained set, the lazy
//! rebuild on first release, the modules-empty path, the stale-named
//! rowless path, the refresh rebuild, the floor advance, and both
//! refusal texts. What stays on `Engine` and is intentionally not
//! driven here: the inventory branches, the collected-Finish branch,
//! the exit-proof and view-log touches, the newcomer eviction retry,
//! and the per-release table cleanup. The new side's release path is
//! the exact future-forwarder composition (`release_composed`), so the
//! lazy vector proves the composition, not just the allocator.
//!
//! Observer tier: this file names no PKCS#11 item.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::super::view_ids::ViewIdAllocator;
use super::Engine;
use super::MAX_SCAN_PIDS;
use crate::discovery::identity::{PinnedObjectId, ReconciledModule};
use crate::discovery::scan::ScannedModule;
use crate::process::{MountNamespaceId, ProcessViewId};
use scopekit_procfs::maps::{Device, ObjectKey};

/// One committed row naming `view`, with every other field inert: the
/// allocator paths under test read only `scanned.view`.
fn row(view: u32) -> ReconciledModule {
    ReconciledModule {
        scanned: ScannedModule {
            mapped_identity: None,
            key_is_identity: false,
            view: ProcessViewId(view),
            mount_namespace: MountNamespaceId {
                device: 0,
                inode: 0,
            },
            key: ObjectKey {
                device: Device { major: 0, minor: 0 },
                inode: 0,
            },
            double_loaded: false,
            module_hint: None,
            same_file_loads: 1,
            pre_copy_up: None,
            path: format!("differential-row-{view}"),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            table_decode_attempted: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        },
        object: PinnedObjectId(view),
        entry_objects: Vec::new(),
        forward_verified: Vec::new(),
        exports: Arc::from(Vec::new()),
        getter_present: false,
        witness_fault: false,
    }
}

/// The four allocator fields as one comparable record. `retired` order
/// is significant: a pick-order drift fails here even when the ID sets
/// still match.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Snap {
    next: u32,
    retired: Vec<u32>,
    held: BTreeSet<u32>,
    named: BTreeSet<u32>,
}

fn snap_engine(engine: &Engine) -> Snap {
    Snap {
        next: engine.view_table.next_view_id,
        retired: engine.view_table.retired_view_ids.clone(),
        held: engine.view_table.held_view_ids.clone(),
        named: engine.view_table.named_view_ids.clone(),
    }
}

fn snap_alloc(alloc: &ViewIdAllocator) -> Snap {
    Snap {
        next: alloc.next(),
        retired: alloc.retired().to_vec(),
        held: alloc.held().clone(),
        named: alloc.named().clone(),
    }
}

/// One admission outcome as a comparable record: the minted or reused
/// ID value, or the exact refusal text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Out {
    Id(u32),
    Err(String),
}

fn out_of(result: &Result<ProcessViewId, anyhow::Error>) -> Out {
    match result {
        Ok(id) => Out::Id(id.0),
        Err(error) => Out::Err(error.to_string()),
    }
}

/// The future `release_view_id` forwarder composition, exactly as the
/// switch will wire it: the modules-empty fast path retires without a
/// verdict, otherwise the named set is lazily rebuilt on first use and
/// the retirement takes the holdback verdict.
fn release_composed(alloc: &mut ViewIdAllocator, modules: &[ReconciledModule], id: ProcessViewId) {
    if modules.is_empty() {
        alloc.retire_rowless(id);
        return;
    }
    if alloc.named().is_empty() {
        alloc.refresh(modules.iter().map(|module| module.scanned.view.0).collect());
    }
    let _ = alloc.retire_checked(id);
}

/// One recorded input event, applied to both sides.
#[derive(Debug, Clone)]
enum Ev {
    Alloc,
    Retire(u32),
    Retain(u32),
    Refresh,
    SetNext(u32),
    SetCeiling(usize),
    SetModules(Vec<u32>),
}

/// Run `events` against a fresh old `Engine` and a fresh allocator,
/// asserting equal outcomes and equal full state after every event.
/// The new side always reads the ceiling from the old engine's live
/// `max_scan_pids`, proving the single-owner argument path.
#[track_caller]
fn run_trace(events: &[Ev]) {
    let mut engine = Engine::empty();
    let mut alloc = ViewIdAllocator::new();
    assert_eq!(snap_engine(&engine), snap_alloc(&alloc), "initial state");
    for (step, event) in events.iter().enumerate() {
        match event {
            Ev::Alloc => {
                let old = out_of(&engine.allocate_view_id());
                let new = out_of(&alloc.allocate(engine.turnover.max_scan_pids));
                assert_eq!(old, new, "step {step}: {event:?} outcome");
            }
            Ev::Retire(id) => {
                engine.release_view_id(ProcessViewId(*id));
                release_composed(&mut alloc, &engine.publish.modules, ProcessViewId(*id));
            }
            Ev::Retain(id) => {
                let old = engine
                    .retain_view_id(ProcessViewId(*id))
                    .map_err(|error| error.to_string());
                let new = alloc
                    .retain(ProcessViewId(*id), engine.turnover.max_scan_pids)
                    .map_err(|error| error.to_string());
                assert_eq!(old, new, "step {step}: {event:?} outcome");
            }
            Ev::Refresh => {
                engine.refresh_held_view_ids();
                alloc.refresh(
                    engine
                        .publish
                        .modules
                        .iter()
                        .map(|module| module.scanned.view.0)
                        .collect(),
                );
            }
            Ev::SetNext(next) => {
                engine.view_table.next_view_id = *next;
                alloc.set_next(*next);
            }
            Ev::SetCeiling(ceiling) => {
                engine.turnover.max_scan_pids = *ceiling;
            }
            Ev::SetModules(views) => {
                engine.publish.modules = views.iter().copied().map(row).collect();
            }
        }
        assert_eq!(
            snap_engine(&engine),
            snap_alloc(&alloc),
            "step {step}: {event:?} state"
        );
    }
}

/// Monotonic minting, then a ceiling refusal that burns nothing.
#[test]
fn differential_monotonic_mint_then_ceiling_refusal() {
    run_trace(&[
        Ev::Alloc,
        Ev::Alloc,
        Ev::SetNext(MAX_SCAN_PIDS as u32),
        Ev::Alloc,
    ]);
}

/// At the ceiling a retired ID recycles, then the pool is empty.
#[test]
fn differential_retired_reuse_at_capacity() {
    run_trace(&[
        Ev::SetNext(MAX_SCAN_PIDS as u32),
        Ev::Alloc,
        Ev::Retire(7),
        Ev::Alloc,
        Ev::Alloc,
    ]);
}

/// A double release lists the ID once and reuses it exactly once.
#[test]
fn differential_double_release_is_silent_noop() {
    run_trace(&[
        Ev::Alloc,
        Ev::Alloc,
        Ev::Retire(0),
        Ev::Retire(0),
        Ev::Alloc,
        Ev::Alloc,
    ]);
}

/// Retaining pins the floor; the ceiling refusal names the live value.
#[test]
fn differential_retain_floor_and_ceiling() {
    run_trace(&[
        Ev::SetCeiling(2),
        Ev::Retain(1),
        Ev::Alloc,
        Ev::Retain(2),
        Ev::Retain(0),
        Ev::SetCeiling(300),
        Ev::Retain(9),
        Ev::Alloc,
    ]);
}

/// The ID-space overflow guard refuses without burning or wrapping.
#[test]
fn differential_id_space_overflow() {
    run_trace(&[
        Ev::SetCeiling(usize::MAX),
        Ev::SetNext(u32::MAX),
        Ev::Alloc,
        Ev::Retain(u32::MAX),
        Ev::SetNext(u32::MAX - 1),
        Ev::Alloc,
        Ev::Alloc,
    ]);
}

/// Reuse order across several retired IDs. No old unit test retires
/// more than one ID at a time, so this trace is the pick-order proof:
/// an old-side FIFO drift fails here.
#[test]
fn differential_reuse_is_last_in_first_out() {
    run_trace(&[
        Ev::Retire(5),
        Ev::Retire(6),
        Ev::Retire(7),
        Ev::Alloc,
        Ev::Alloc,
        Ev::Alloc,
        Ev::Alloc,
    ]);
}

/// The pick skips held IDs, mints while all are held, and reuses a
/// freed ID on its own once its last naming row retires.
#[test]
fn differential_reuse_skips_held_and_keeps_order() {
    run_trace(&[
        Ev::Retire(5),
        Ev::Retire(6),
        Ev::Retire(7),
        Ev::SetModules(vec![6]),
        Ev::Refresh,
        Ev::Alloc,
        Ev::Alloc,
        Ev::Alloc,
        Ev::SetModules(Vec::new()),
        Ev::Refresh,
        Ev::Alloc,
    ]);
}

/// The real holdback vector (`carried_fix2_release_holds_only_named_ids`):
/// modules are assigned with the named
/// set still empty, so the first release exercises the lazy rebuild;
/// the carrier rebuild then frees the ID, and a rowless release
/// recycles at once.
#[test]
fn differential_lazy_holdback_carrier_rebuild_and_rowless_recycle() {
    const MO_R: u32 = 90;
    const MO_L: u32 = 91;
    const CARRIED: u32 = u32::MAX - 2;
    run_trace(&[
        Ev::SetNext(100),
        Ev::SetModules(vec![MO_R, MO_L]),
        Ev::Retire(MO_R),
        Ev::Alloc,
        Ev::SetModules(vec![MO_L, CARRIED]),
        Ev::Refresh,
        Ev::Alloc,
        Ev::Retire(MO_R),
        Ev::Alloc,
        Ev::Retire(MO_R),
        Ev::Refresh,
        Ev::Alloc,
    ]);
}

/// A named release on already-maintained state holds too, and a second
/// one joins it (the maintained-state phases of
/// `carried_fix2_release_holds_only_named_ids`).
#[test]
fn differential_maintained_state_named_releases_hold() {
    run_trace(&[
        Ev::SetNext(100),
        Ev::SetModules(vec![90, 91]),
        Ev::Refresh,
        Ev::Retire(90),
        Ev::Retire(91),
        Ev::Alloc,
    ]);
}

/// A rowless release consults nothing: with no rows, no verdict can
/// hold anything even when the named set carries a stale entry.
#[test]
fn differential_rowless_release_ignores_stale_named() {
    run_trace(&[
        Ev::SetModules(vec![7]),
        Ev::Refresh,
        Ev::SetModules(Vec::new()),
        Ev::Retire(7),
        Ev::Alloc,
        Ev::Retire(7),
        Ev::Alloc,
    ]);
}

/// A duplicate retirement re-applies the holdback verdict: an ID
/// listed while rowless is held once a row names it again, exactly
/// like the old tail, whose dedup skips only the push. The old side
/// diverges from a verdict-skipping port at the second `Retire(7)`.
#[test]
fn differential_duplicate_release_reapplies_holdback_after_rowless_stale_named() {
    run_trace(&[
        Ev::SetModules(vec![7]),
        Ev::Refresh,
        Ev::SetModules(Vec::new()),
        Ev::Retire(7),
        Ev::SetModules(vec![7]),
        Ev::Retire(7),
    ]);
}

/// A zero ceiling refuses every mint and retain while retired IDs
/// still recycle, because the pick runs before the ceiling check.
#[test]
fn differential_zero_ceiling_recycles() {
    run_trace(&[
        Ev::SetCeiling(0),
        Ev::Alloc,
        Ev::Retain(0),
        Ev::Retire(9),
        Ev::Alloc,
    ]);
}

/// The ceiling is live across a trace: the same pair admits, refuses,
/// and admits again as the single stored bound moves.
#[test]
fn differential_ceiling_mutation_mid_trace() {
    run_trace(&[
        Ev::SetNext(256),
        Ev::SetCeiling(300),
        Ev::Alloc,
        Ev::SetCeiling(256),
        Ev::Alloc,
        Ev::SetCeiling(usize::MAX),
        Ev::Alloc,
        Ev::Retain(1000),
        Ev::SetCeiling(100),
        Ev::Alloc,
    ]);
}
