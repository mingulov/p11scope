//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/initial.rs

use super::*;

/// The pass-cursor member outcome a waited scan owes (N1): a scan
/// cut short by a capture-budget stop files `CutShortBudgetStop`
/// even though it defers whole. Handle-class waits record nothing
/// (as before), and a scan that ran under an already-stopped
/// budget never got a working turn.
pub(in crate::discovery::engine) fn waited_member_outcome(
    stop_before: Option<&str>,
    causes: &[WaitCause],
) -> Option<crate::discovery::scan_pass::MemberOutcome> {
    if stop_before.is_some() {
        return None;
    }
    causes
        .iter()
        .any(|cause| cause.is_capture_budget_stop())
        .then_some(crate::discovery::scan_pass::MemberOutcome::CutShortBudgetStop)
}

/// Pids in `sweep` that are kernel threads with no user address space, to
/// be excluded before the deep-scan cap is applied: a successfully-read
/// but empty maps snapshot (never an unavailable one) plus the
/// `PF_KTHREAD` flag in `{proc_root}/<pid>/stat`. Callers count every
/// excluded pid on the pass budget's kernel-thread note and select from
/// the rest, so leftover slots reach user processes instead of threads
/// that can never call a provider. Fail-closed: an unreadable or
/// unparsable stat, a missing flag, a non-empty snapshot, or an
/// unavailable pid all stay eligible. Selection reads a snapshot: a pid
/// recycled between the sweep and the stat read is handled no worse than
/// today's deep-scan classification of a changed generation.
pub(crate) fn kernel_thread_exclusions(
    sweep: &SweepSnapshots,
    unavailable: &BTreeSet<u32>,
    proc_root: &Path,
) -> BTreeSet<u32> {
    kernel_thread_exclusions_with(sweep, unavailable, &mut |pid| {
        scopekit_procfs::stat::read_stat_path(proc_root.join(pid.to_string()).join("stat"))
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::discovery::engine) enum MapsSnapshot {
    Read(Vec<MapEntry>),
    Unavailable,
}

/// Discovery for one capture: scan the scope, read and corroborate any manifests,
/// merge into one plan, pin every object, and record how all of it was found.
/// Task 1.6 experiment switch, read once per discovery (read-only, so
/// parallel tests without the variable set always observe `false`).
pub(in crate::discovery::engine) fn broad_admit_from_env() -> bool {
    crate::env_switches::is_one("P11SCOPE_BROAD_ADMIT")
}

/// Retains a named capture's scope-resolution view with its scan
/// pending (view-collapse fix8 F3): an initial deferral (reserve,
/// handle budget, or pin wait) must pend the original generation for
/// a retry tick instead of terminating startup at the named-view
/// guard. The retained view keeps its pidfd custody — the retry tick
/// rescans the same generation through its bound refresh, never a
/// pid reopen — and the session starts over the pending view. No-op
/// without a held named view (non-named scopes, or an already-taken
/// view): their pids re-enumerate without a custody promise.
pub(in crate::discovery::engine) fn retain_named_view_pending(
    discovered: &mut Engine,
    named_view: &mut Option<ProcessView>,
) {
    let Some(view) = named_view.take() else {
        return;
    };
    // The ID pool is empty at initial discovery, so this retains;
    // a failure keeps today's terminal shape (plus the filed gap)
    // rather than installing an unowned view.
    if discovered.retain_view_id(view.id()).is_err() {
        return;
    }
    // Pushed before the refresh binds: the request owner is the
    // retained view, so the retry can only serve the original
    // generation. The queue is empty at initial discovery, so the
    // request is accepted; the handles-first mark is filed by the
    // deferring break beside this call.
    let pid = view.pid();
    discovered.view_table.retain(view);
    discovered.request_refresh(pid, crate::attach::monotonic_ns());
}

/// The merge refuses an over-capacity module whole rather than attaching a
/// prefix (`plan::merge`). One provider over the ceiling must not cost the
/// capture the other providers could still have shared, so a refusal is
/// reported — it reaches `evidence.modules_skipped` and forces PARTIAL — rather
/// than aborting. It stays an error only when it leaves nothing to attach: an
/// empty capture whose emptiness was caused by a refusal is not the "no modules
/// discovered" case (spec §4.10) and must not read like it.
///
/// A proxy closure array waiting for a published table is not a capacity
/// refusal: it attaches nothing yet whatever the free capacity, and the
/// providers it forwards to attach as they load. A capture whose only gaps
/// are such closures starts, PARTIAL, like one with nothing mapped yet.
pub(in crate::discovery::engine) fn refusal_error(plan: &plan::AttachPlan) -> Option<String> {
    // Reads the public gap list, not the merge-time kinds: the start gate
    // also judges hand-built plans, which carry gaps without refused
    // records. The pause-seed check beside it decides on types.
    let refused = plan
        .modules_skipped
        .iter()
        .find(|skipped| !plan::is_closure_awaiting_publication(&skipped.reason))?;
    plan.slots.is_empty().then(|| {
        format!(
            "every module discovery found was refused at the {} attach-slot ceiling, \
             leaving nothing to attach - first refusal: {} - {}",
            p11scope_ebpf_common::MAX_SLOTS,
            refused.subject,
            refused.reason
        )
    })
}

pub(in crate::discovery::engine) fn place_count_only_seed(
    candidate: &mut LiveCandidate,
    seed: &CountOnlySeedWork,
) -> SeedPlacement {
    let (first, second) = {
        let mut owners = candidate
            .plan
            .modules
            .iter()
            .filter(|module| module.object == seed.object);
        (
            owners.next().map(|module| module.id),
            owners.next().is_some(),
        )
    };
    let Some(module) = first else {
        if seed_without_owner_is_terminal(candidate, seed) {
            return SeedPlacement::Terminal;
        }
        return SeedPlacement::Partial(
            "a C_GetFunctionList seed had no unique candidate module owner",
        );
    };
    if second {
        return SeedPlacement::Partial(
            "a C_GetFunctionList seed had no unique candidate module owner",
        );
    }
    candidate.asked_getters.insert(plan::AttachKey {
        object: seed.object,
        file_offset: seed.file_offset,
    });
    match candidate
        .plan
        .add_provisional_get_function_list(plan::ProvisionalGetFunctionList {
            module,
            object: seed.object,
            object_path: seed.object_path.clone(),
            file_offset: seed.file_offset,
        }) {
        Ok(Some(slot)) => {
            candidate.delta.new.push(slot);
            SeedPlacement::Placed
        }
        Ok(None) => SeedPlacement::Placed,
        Err(_) => SeedPlacement::Partial(
            "a C_GetFunctionList seed could not be added to the candidate plan",
        ),
    }
}

/// One `discovery_evidence` gap with optional pin-omission provenance.
/// `None` marks gaps outside the planned-object class (manifest fallback
/// replacement pins), which never settle.
#[derive(Debug)]
pub(crate) struct PinEvidenceGap {
    pub skip: Skipped,
    pub provenance: Option<PinGapProvenance>,
    /// The dropped-slot arm only: the live slot pin's full opened
    /// identity at filing (the filing filter proves the pin present;
    /// `None` for an unhashed pin, whose gap stays a skip). Every other
    /// arm leaves this `None` and resolves baselines at recording.
    pub slot_baseline: Option<PinnedTimingKey>,
    /// True only for the dropped-slot context subtype (hg F2): the gap
    /// needs the publisher module's baseline in addition to the slot's.
    pub dropped_slot: bool,
}

/// Merge the rebuilt aggregate into the cumulative retry totals, then
/// clear every noise source so live accumulation starts fresh. Shared by
/// the initial-discovery flush and the stale-view flush: both rebuild
/// first (folding base and scan-input noise into the aggregate), then
/// flush here — one site pins both.
pub(in crate::discovery::engine) fn flush_rebuilt_noise_to_totals(discovered: &mut Engine) {
    let noise = discovered.publish.take_noise();
    discovered.losses.add_noise(&noise);
    discovered.cgroup.clear_base_noise();
    discovered.view_table.clear_scan_noise();
}

pub(in crate::discovery::engine) fn start_retained_with<S>(
    discovered: &mut Engine,
    named: bool,
    mut stale_views: impl FnMut(&[ProcessView]) -> Vec<ProcessViewId>,
    mut start: impl FnMut(&plan::AttachPlan, &PinnedObjects) -> Result<S>,
) -> Result<S> {
    if named && discovered.view_table.views().len() != 1 {
        // A named scope always carries its PID; anything else here is a
        // test fixture, which keeps the internal wording. A pid with no
        // live process fails typed, so the caller passes the one line
        // through instead of wrapping it in attach context.
        if let Scope::Pid(pid) = discovered.inputs.scope()
            && crate::process::generation_gone(*pid)
        {
            return Err(crate::process::MissingNamedProcess { pid: *pid }.into());
        }
        let message = match discovered.inputs.scope() {
            Scope::Pid(pid) => missing_named_process_message(*pid),
            _ => "the named process generation was not retained through discovery".to_string(),
        };
        bail!("{message}");
    }
    // Before any session exists a stale view costs one plan rebuild, and each
    // pass removes at least one accepted view, so this is bounded by them.
    loop {
        let stale = stale_views(discovered.view_table.views());
        if stale.is_empty() {
            break;
        }
        if named {
            bail!("the named process generation changed before attach");
        }
        remove_stale_views(discovered, &stale)?;
    }

    // Every pass takes at least one changed file out, so this is bounded too.
    discovered.drop_changed_start_files()?;
    let session = loop {
        match start(discovered.publish.plan(), discovered.publish.pinned()) {
            Err(error)
                if crate::attach::is_pinned_provider_changed(&error)
                    && discovered.drop_changed_start_files()? => {}
            outcome => break outcome?,
        }
    };
    let stale = stale_views(discovered.view_table.views());
    if stale.is_empty() {
        return Ok(session);
    }
    if named {
        // No event/map consumer can see this session. Dropping it first tears
        // down every just-created link before the named capture fails.
        drop(session);
        bail!("the named process generation changed while attaching");
    }
    // H-2: a multi-process capture starts once. Restarting the whole session
    // for an ambient exit during the seconds-long load and attach detached
    // every link and attached them all again, once per exit and with no bound.
    // A view that went stale meanwhile is retired live instead, like any
    // member that ends mid-capture: the startup record pass settles it — a
    // provable exit as an expected removal, anything else as a counted
    // generation loss — and its conservative replay retires every endpoint
    // only that view owned. Until then its links stay exactly the ones the
    // accepted plan names.
    let stale: BTreeSet<_> = stale.into_iter().collect();
    discovered.queue_stale_views(&stale, &mut PendingViewRetirements::new());
    Ok(session)
}

/// 6.14 Option A capture-local state: the mapped/unknown counts plus
/// the bounded per-PID exec-timing behind the late-watch rule.
/// Active only while extensive mode is armed; the published key is
/// `None` otherwise.
#[derive(Debug, Default)]
pub(crate) struct ExitMappingState {
    pub(in crate::discovery::engine) enabled: bool,
    pub(in crate::discovery::engine) mapped: u64,
    pub(in crate::discovery::engine) unknown: u64,
    pub(in crate::discovery::engine) execs: BTreeMap<u32, u64>,
    #[cfg(test)]
    pub(in crate::discovery::engine) reasons: Vec<ExitMappingReason>,
}

impl ExitMappingState {
    pub(in crate::discovery::engine) fn set_enabled(&mut self, on: bool) {
        self.enabled = on;
    }

    pub(in crate::discovery::engine) fn enabled(&self) -> bool {
        self.enabled
    }

    /// Record one EXEC observed during the capture. Every EXEC
    /// counts as observed (observation, not authority: no ticket
    /// gate); a re-exec overwrites, and a full table evicts the
    /// smallest PID first, mirroring the Option B stash bound.
    pub(in crate::discovery::engine) fn note_exec(&mut self, pid: u32, hook_ts_ns: u64) {
        if !self.enabled {
            return;
        }
        if self.execs.len() >= elf_needed::HINT_MAX_EXE_STASH_ENTRIES
            && !self.execs.contains_key(&pid)
        {
            self.execs.pop_first();
        }
        self.execs.insert(pid, hook_ts_ns);
    }

    /// An admitted PID's exits match its admission, never a gap, so
    /// its exec timing is dead. Dropping it also bounds the table
    /// against long-lived processes that never gap.
    pub(in crate::discovery::engine) fn drop_exec_for_pid(&mut self, pid: u32) {
        self.execs.remove(&pid);
    }

    /// Classify one novel unmatched kind-7 exit (the caller checked
    /// the kind) into exactly one split entry, in contract priority
    /// order: refused hooks, shared mm, local fault, late watch,
    /// then named slots. Unarmed captures record nothing. There is
    /// no negative outcome: every non-`Mapped` reason feeds the
    /// single `unknown` count.
    pub(in crate::discovery::engine) fn classify(
        &mut self,
        record: &DiscoveryRecord,
        hooks_refused: bool,
    ) {
        debug_assert_eq!(record.kind, DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
        if !self.enabled {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let status = record.status_flags;
        let timely_exec = self
            .execs
            .get(&pid)
            .is_some_and(|exec_ts| *exec_ts < record.hook_ts_ns);
        let reason = if hooks_refused || status & DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED != 0 {
            ExitMappingReason::UnknownHooksRefused
        } else if status & DISCOVERY_STATUS_EXIT_MAP_SHARED_MM != 0 {
            ExitMappingReason::UnknownSharedMm
        } else if status & DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT != 0 {
            ExitMappingReason::UnknownLocalFault
        } else if !timely_exec {
            ExitMappingReason::UnknownLateWatch
        // OVERFLOW is deliberately not an arm: named slots still
        // count as `mapped` when the leader record overflowed (the
        // set may be partial, but what is named was observed).
        } else if record.pointers[..RECORD_SLOTS]
            .iter()
            .any(|cell| (1..=u64::from(FILE_SLOTS)).contains(cell))
        {
            ExitMappingReason::Mapped
        } else {
            ExitMappingReason::UnknownEmpty
        };
        match reason {
            ExitMappingReason::Mapped => {
                self.mapped = self.mapped.saturating_add(1);
            }
            _ => {
                self.unknown = self.unknown.saturating_add(1);
            }
        }
        #[cfg(test)]
        self.reasons.push(reason);
    }
}
