//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

/// The record a failed post-detach terminal drain publishes. It announces a
/// *retry*, so it is only true while the journal that owes it is still
/// pending; `settle_terminal_drain` judges it at capture end.
pub(super) const TERMINAL_DRAIN_SUBJECT: &str = "live loader retirement";
/// Records one live drain takes off the private discovery ring before it
/// returns to a caller that checks duration, signal and pause deadline. The
/// 2 MiB ring holds ~2,260 records, so one quantum covers about a ninth of
/// a full ring; the every-tick staging (RB-2) and the 4,096-item staging
/// FIFO absorb bursts between drains. What the producer wrote during the
/// drain itself is reported as an incomplete drain, never as an empty ring,
/// and any overflow it causes is the producer's `ring_loss`.
pub(crate) const LIVE_DISCOVERY_DRAIN_QUANTUM: usize = 256;

/// Shared userspace allowance for ordinary discovery records (H5): pending
/// Engine records plus session-staged records plus the fresh records one
/// frame pulls — one allowance, so the staging FIFO capacity is its single
/// source. Terminal-authority batches stay outside this in-Engine bound so
/// terminal completion can never deadlock behind it; the full cross-owner
/// credit audit (including pause-held records) needs the coordinator-owned
/// credit module outside this slice's lease.
pub(crate) const DISCOVERY_HELD_CAP: usize = crate::attach::DiscoveryStage::CAPACITY;

pub(super) const DISCOVERY_DRAIN_BACKLOG_REASON: &str =
    "the live discovery drain stopped at its work quantum with records still queued";
pub(super) const DISCOVERY_CAPACITY_BLOCKED_REASON: &str =
    "the live discovery drain stopped at the shared storage allowance with records still unread";
pub(super) const TERMINAL_DRAIN_RETRY_REASON: &str = "the post-detach private discovery drain failed; the exact terminal batch remains \
     tombstoned for retry";

/// One member of the scope discovery could not read. `None` when the
/// generation is *provably* gone — the ordinary end of a process, on the same
/// authority `queue_retirement` and the live-record rule already use, and
/// nothing a capture that keeps running can still observe. Loss stays loss,
/// and loud, whenever the end cannot be proven. Loud means aggregated (Task
/// 3.2): the detail is noted to `noise` scrubbed of PIDs, never printed raw.
/// Shared with `inspect --system`, which pairs the deduped record with a
/// per-pid status in its process table.
pub(crate) fn unreadable_member_skip(
    pid: u32,
    gone: bool,
    detail: &str,
    noise: &mut DiscoveryNoiseAggregator,
) -> Option<Skipped> {
    if gone {
        return None;
    }
    noise.note_unreadable(pid, detail);
    Some(Skipped {
        subject: UNREADABLE_MEMBER_SUBJECT.into(),
        reason: UNREADABLE_MEMBER_REASON.into(),
    })
}

pub(super) fn fallback_proof_in_plan(proof: &BoundFallbackProof, plan: &plan::AttachPlan) -> bool {
    let mut table_addresses = BTreeSet::new();
    if proof
        .tables
        .iter()
        .any(|table| !table_addresses.insert(table.address))
    {
        return false;
    }
    let mut modules = plan
        .modules
        .iter()
        .filter(|module| module.object == proof.module);
    let Some(module) = modules.next() else {
        return false;
    };
    if modules.next().is_some() {
        return false;
    }
    let mut available_tables = BTreeMap::new();
    for table in module.tables.iter().filter(|table| table.source == "scan") {
        *available_tables
            .entry((table.version, table.entries))
            .or_insert(0usize) += 1;
    }
    let mut required_tables = BTreeMap::new();
    for table in &proof.tables {
        *required_tables
            .entry((table.version, table.entries))
            .or_insert(0usize) += 1;
    }
    if required_tables.iter().any(|(table, count)| {
        available_tables
            .get(table)
            .is_none_or(|available| available < count)
    }) {
        return false;
    }
    proof.required_targets.keys().all(|required| {
        plan.slots.iter().any(|slot| {
            slot.object == required.object
                && slot.file_offset == required.file_offset
                && slot.names.iter().any(|name| name == &required.name)
                && slot.module_ids.contains(&module.id)
        })
    })
}

/// The table version a record's carried prefix claims, when it claims
/// one. Export records carry the raw word; selection records carry the
/// probe's version class instead (their raw word fields stay zero by
/// transport contract). An unknown class supplies no version claim; its
/// observed function words still undergo fresh content validation.
pub(super) fn record_prefix_version(record: &DiscoveryRecord) -> Option<(u8, u8)> {
    if record.kind == DISCOVERY_KIND_INTERFACE_RETURN {
        return match record.selection_version_class {
            DISCOVERY_VERSION_V2_40 => Some((2, 40)),
            DISCOVERY_VERSION_V3_0 => Some((3, 0)),
            DISCOVERY_VERSION_V3_1 => Some((3, 1)),
            DISCOVERY_VERSION_V3_2 => Some((3, 2)),
            _ => None,
        };
    }
    if record.pointers_attempted == 0 && record.version_major == 0 && record.version_minor == 0 {
        return None;
    }
    Some((record.version_major, record.version_minor))
}

/// Outcome of heap-wrapper export lowering: an admitted module, or an
/// explicit refusal the caller publishes as live loss. Refusals degrade
/// confidence — they never claim the table is absent.
pub(super) enum HeapLowerOutcome {
    Admitted(ScannedModule, bool),
    Refused(&'static str),
    Unowned(ScannedTable, bool),
}

/// The hook a publication record came through, once the record is well formed
/// and its kind agrees with that hook's ABI.
pub(super) fn bound_publication_hook<'h>(
    hooks: &'h HookRegistry,
    record: &DiscoveryRecord,
    gi_hook: Option<(&'h str, HookAbi)>,
) -> Result<(&'h str, HookAbi), String> {
    if !valid_discovery_record(record) {
        return Err("malformed discovery record reached export lowering".into());
    }
    let Some(expected_abi) = export_abi(record.kind) else {
        return Err("non-export discovery record reached export lowering".into());
    };
    let (hook_name, abi) = match record.kind {
        DISCOVERY_KIND_INTERFACE_RETURN => {
            gi_hook.ok_or("selection record reached export lowering without its bound hook")?
        }
        _ => {
            if gi_hook.is_some() {
                return Err("export record reached export lowering with a selection hook".into());
            }
            let Some(resolved) = hooks.by_id(record.symbol_id) else {
                return Err("export record names an unknown private hook ID".into());
            };
            resolved
        }
    };
    if abi != expected_abi {
        return Err("export record kind disagrees with its private hook ABI".into());
    }
    Ok((hook_name, abi))
}

/// Lowers a published table the file-backed prefix path could not own:
/// heap/anonymous tables (wrapper `&live->bound`, anonymous-BSS legacy)
/// and list-element records, which carry the table address but no prefix
/// by transport contract. Validates the exact returned table through the
/// same bounded exact-address reader as the selection path (maps-A
/// membership, one bounded mem read, same-decoder decode, maps-B
/// stability bracket, generation check), cross-checks a carried prefix
/// when the record has one, and attributes anonymous tables to the
/// publishing provider via the ownership contract. File-backed tables
/// keep their mapping's own owner, so a live element over a swept table
/// merges onto the scan instance instead of duplicating it.
///
/// The lowered interface stays unlinked (`table: None`): the live-return
/// flag on the table carries the publication evidence, while linkage
/// stays the sweep's own decoded triples — a live list position never
/// widens into interface linkage. Selection results lower here under
/// the same contract (their echoed index is a request class, not a
/// position at all).
pub(super) fn lower_heap_publication_record(
    view: &ProcessView,
    index_a: &MapIndex<'_>,
    hooks: &HookRegistry,
    record: &DiscoveryRecord,
    modules: &[ReconciledModule],
    budget: &mut CaptureWorkBudget,
    gi_hook: Option<(&str, HookAbi)>,
) -> Result<HeapLowerOutcome, String> {
    // The file-backed path checked this already, but a record is never
    // trusted twice: re-derive.
    let (hook_name, _abi) = bound_publication_hook(hooks, record, gi_hook)?;
    if !view.still_the_same() {
        return Err("process generation changed before export lowering".into());
    }
    if let Some(reason) = budget.stopped_now() {
        return Err(reason.into());
    }
    budget.spend(1)?;

    let validated = Engine::read_process_table_layout(view, budget)
        .or_else(|refusal| {
            if refusal == ExactReadRefusal::Unreadable {
                known_heap_table_layout(hook_name, view.id(), modules).ok_or(refusal)
            } else {
                Err(refusal)
            }
        })
        .and_then(|layout| {
            Engine::read_acquired_table_bracketed(view, layout, index_a, budget, record)
                .map(|table| (layout, table))
        });
    let (layout, (mut table, bytes, header_available)) = match validated {
        Ok(validated) => validated,
        Err(refusal) => {
            return Ok(HeapLowerOutcome::Refused(match refusal {
                ExactReadRefusal::Budget => {
                    "a published table validation stopped at a decode budget ceiling"
                }
                ExactReadRefusal::Unstable => {
                    "a published table moved or the process generation changed during validation"
                }
                ExactReadRefusal::Unreadable => {
                    "a published table address was unreadable when validated"
                }
                _ => "a published table's bytes did not decode as a function table",
            }));
        }
    };

    // A carried prefix is the probe's observation; the mem read above is
    // the validator's. Both name the same table, or the table changed
    // under us — refuse, never blend.
    let usable = usize::from(record.usable_n);
    if usable > 0 {
        let mut matches = true;
        for (ordinal, expected) in record.pointers.iter().take(usable).enumerate() {
            match read_function_pointer(&bytes, layout, ordinal) {
                Ok(actual) if actual == *expected => {}
                _ => {
                    matches = false;
                    break;
                }
            }
        }
        if !matches {
            return Ok(HeapLowerOutcome::Refused(
                "a published table changed between the probe capture and validation",
            ));
        }
    }

    // Ownership: a file-backed table names its own file; an anonymous one
    // is attributed to its publishing provider — exact or absent.
    let file_owner = match index_a.resolve(record.table_ptr) {
        Resolved::File {
            path: MappedPath::Usable(path),
            device,
            inode,
            file_offset,
            ..
        } if inode != 0 => Some((
            ObjectKey { device, inode },
            path.display().to_string(),
            file_offset,
        )),
        _ => None,
    };
    let (key, path) = match file_owner {
        Some((key, path, file_offset)) => {
            table.file_offset = Some(file_offset);
            (key, path)
        }
        None => {
            table.file_offset = None;
            match resolve_heap_table_owner(hook_name, view.id(), &table.entries, modules) {
                Some(owner) => owner,
                None => {
                    return Ok(HeapLowerOutcome::Unowned(table, header_available));
                }
            }
        }
    };

    if matches!(
        record.kind,
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN | DISCOVERY_KIND_INTERFACE_RETURN
    ) && !budget.admit_interface()
    {
        return Ok(HeapLowerOutcome::Refused(
            "the interface-record ceiling refused a published list element",
        ));
    }

    let module = publication_module(view, record, hook_name, key, path, table);
    if !view.still_the_same() {
        return Err("process generation changed during export lowering".into());
    }
    Ok(HeapLowerOutcome::Admitted(module, header_available))
}
