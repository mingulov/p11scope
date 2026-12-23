//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;
use scopekit_procfs::maps::parse_maps;
use scopekit_procfs::maps_read::read_maps_checked;

/// One maps snapshot per swept pid (empty when unavailable).
pub(crate) type SweepSnapshots = Vec<(u32, Vec<MapEntry>)>;

/// Phase 1 reads every in-scope pid's maps snapshot with bounded I/O and
/// parsing, without decode or view allocation. Failed or budget-refused
/// snapshots remain unavailable, independently of later deep-scan selection.
/// Shared with `inspect --system`.
///
/// C7 A4: the reads are sharded by contiguous pid ranges across the
/// observer's CPUs ([`sweep_shards`](crate::discovery::sweep_shards)),
/// with every budget charge replayed in pid order, so the sweep is the
/// serial one result for result; `P11SCOPE_SHARD_THREADS=1` runs the
/// serial loop itself.
pub(crate) fn sweep_process_maps(pids: &[u32], budget: &mut CaptureWorkBudget) -> MapsSweep {
    let shards = sweep_shards::shard_count(pids.len(), sweep_shards::shard_threads());
    let mut sweep = sweep_process_maps_with(
        pids,
        budget,
        shards,
        MapsReadLimits::LIVE,
        &|pid| std::fs::File::open(format!("/proc/{pid}/maps")),
        &crate::attach::monotonic_ns,
    );
    // Keep the sharded common path untouched. An empty leader read may be
    // a Z boundary too. Every such row starts unknown before the serial,
    // globally charged classification/proof; stop never leaves empty success.
    let deadline = process::cold_filesystem_deadline(budget);
    for (pid, snapshot) in &mut sweep.snapshots {
        if matches!(snapshot, MapsSnapshot::Read(maps) if !maps.is_empty()) {
            continue;
        }
        let initial = match std::mem::replace(snapshot, MapsSnapshot::Unavailable) {
            MapsSnapshot::Read(maps) => Ok(maps),
            MapsSnapshot::Unavailable => Err("initial process maps unavailable".into()),
        };
        if let Ok(maps) = complete_maps_snapshot(*pid, initial, budget, deadline) {
            *snapshot = MapsSnapshot::Read(maps);
        }
    }
    sweep
}

/// [`sweep_process_maps`] with its shard count, read bounds, opener and
/// clock supplied. A listing torn by its process is read again here, after
/// the shards and charged to the pass; one that never settles is unavailable.
pub(crate) fn sweep_process_maps_with<R, O, C>(
    pids: &[u32],
    budget: &mut CaptureWorkBudget,
    shards: usize,
    limits: MapsReadLimits,
    open: &O,
    now: &C,
) -> MapsSweep
where
    R: std::io::Read,
    O: Fn(u32) -> std::io::Result<R> + Sync,
    C: Fn() -> Option<u64> + Sync,
{
    let mut sweep = MapsSweep::default();
    sweep_shards::sweep_maps(
        pids,
        budget,
        shards,
        limits,
        open,
        now,
        &mut |pid, result| {
            sweep.record(pid, result);
        },
    );
    let mut bufs = MapsReadBuffers::default();
    for (pid, snapshot) in &mut sweep.snapshots {
        let MapsSnapshot::Read(maps) = snapshot else {
            continue;
        };
        let mut swept = Some(std::mem::take(maps));
        let settled = read_settled_maps(|| match swept.take() {
            Some(maps) => Ok(maps),
            None => {
                let maps = open(*pid).map_err(|error| error.to_string())?;
                read_maps_checked(maps, budget, limits, now, &mut bufs)
                    .map_err(|error| error.to_string())?;
                parse_maps(bufs.bytes()).map_err(|error| error.to_string())
            }
        })
        .and_then(settled_or_refused);
        *snapshot = match settled {
            Ok(maps) => MapsSnapshot::Read(maps),
            Err(_) => MapsSnapshot::Unavailable,
        };
    }
    sweep
}

/// Resolves the capture's `--prearm-module` inputs against the current pin
/// set (packet 6.13): like manifest resolution, a retired object simply
/// has no piece here, never a stale id.
pub(super) fn resolve_prearm_pieces(
    prearm: Option<&PrearmInput>,
    pinned: &PinnedObjects,
) -> Vec<plan::PrearmPlanPiece> {
    prearm
        .map(|prearm| {
            prearm
                .inputs
                .iter()
                .filter_map(|input| {
                    pinned.id_for_prearm(input.key, &input.path).map(|object| {
                        plan::PrearmPlanPiece {
                            object,
                            key: input.key,
                            path: input.path.clone(),
                            proved: input.proved.clone(),
                            non_executable: input.non_executable.clone(),
                            learned: input.learned,
                        }
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The dedup identity of a scan gap: subject plus reason shape (the
/// exact text for non-enrolled reasons). `record_object_skips` and
/// `merge_current` share this shape so a tombstone one writes the other
/// reads; a drift between the two would resurrect retired gaps.
pub(crate) fn scan_gap_key(skip: &Skipped) -> (String, String) {
    skip_dedup::skipped_dedup_key(&skip.subject, &skip.reason)
}

/// Folds the scan's own object-level losses into the plan's skip list, where
/// `Evidence::verdict` already turns any skip into `PARTIAL`. Deduplicated:
/// a `--cgroup` scans every process in the tree, and one provider ten of them
/// map is one loss, not ten lines of the same one.
pub(crate) fn record_object_skips(
    plan: &mut plan::AttachPlan,
    skips: &[Skipped],
    tombstones: &mut BTreeSet<(String, String)>,
) {
    // Judged by capture end, so what an earlier batch already recorded is
    // re-judged too: the plan's skip list is only rebuilt when its sources are.
    // A gap contradicted once — the capture attached a full same-path table —
    // stays contradicted: the tombstone outlives the retirement that empties
    // the terminal plan, so a terminal record cannot resurrect the gap the
    // persistent counters still carry.
    let modules = std::mem::take(&mut plan.modules);
    plan.skipped.retain(|skip| {
        let key = scan_gap_key(skip);
        if scan_gap_this_capture_attached(&modules, skip) {
            tombstones.insert(key);
            return false;
        }
        !tombstones.contains(&key)
    });
    // Newly visible loss records in canonical (subject, reason) order —
    // the merge folds counters into a keyed losses map and projection
    // emits that map's order, so arrival order here would flip-flop
    // against projection order every arm and no commit could ever
    // reproduce its predecessor. Already-recorded entries keep their
    // positions; a late out-of-order arrival heals with one publish.
    // Tombstoned and newly contradicted gaps stay out, as above.
    let mut new: Vec<&Skipped> = skips
        .iter()
        .filter(|skip| {
            let key = scan_gap_key(skip);
            if tombstones.contains(&key) {
                return false;
            }
            if scan_gap_this_capture_attached(&modules, skip) {
                tombstones.insert(key);
                return false;
            }
            !plan.skipped.contains(skip)
        })
        .collect();
    new.sort_by(|a, b| (&a.subject, &a.reason).cmp(&(&b.subject, &b.reason)));
    new.dedup();
    for skip in new {
        skip_dedup::object_skips_upsert(&mut plan.skipped, skip.clone());
    }
    plan.modules = modules;
}
