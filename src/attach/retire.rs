//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;

/// Move-only terminal work, stored inside its original Session. Submission is
/// not settlement; only the joined worker receipt can reach Complete.
#[derive(Default)]
pub(super) enum OwnedProducerDetach {
    #[default]
    NotStarted,
    Pending {
        worker: CleanupWorker,
        started: std::time::Instant,
        had_work: bool,
        progress: cleanup_worker::DetachPollPrinter,
    },
    Unproved,
    Complete,
}

/// Non-consuming reap progress: `Pending` keeps the SAME worker thread
/// and every original lease in place; only a joined receipt reaches
/// `Complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProducerDetachProgress {
    Pending,
    Complete,
}

impl OwnedProducerDetach {
    pub(super) fn started(&self) -> bool {
        !matches!(self, Self::NotStarted)
    }

    /// Snapshot-only readiness. Attempted is not settled: only returned
    /// closes count, and this never moves a worker. Production reaps
    /// through `poll`; only tests still snapshot readiness.
    #[cfg(test)]
    pub(super) fn ready_to_finish(&self) -> bool {
        match self {
            Self::Pending { worker, .. } => {
                let progress = worker.progress();
                !worker.running()
                    || progress
                        .released
                        .checked_add(progress.uncertain)
                        .is_some_and(|settled| settled >= progress.total)
            }
            Self::Complete => true,
            Self::NotStarted | Self::Unproved => false,
        }
    }

    pub(super) fn drive(
        &mut self,
        failures: &mut Vec<String>,
        detached: &mut bool,
        wall_ms: &mut u64,
        second_signal: impl Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        let prior = std::mem::replace(self, Self::Unproved);
        let Self::Pending {
            worker,
            started,
            had_work,
            ..
        } = prior
        else {
            if matches!(prior, Self::Complete) {
                *self = Self::Complete;
                return finish_producer_detach(detached, failures, Ok(()));
            }
            *detached = false;
            bail!("producer detach has no unsettled owned job; completion remains unproven");
        };
        // Empty workers still join honestly, without adding an empty-cleanup
        // notice to captures which owned no native producers.
        let mut quiet = std::io::sink();
        let output: &mut dyn std::io::Write = if had_work { out } else { &mut quiet };
        let exit = cleanup_worker::drive_cleanup_with_progress(
            worker,
            second_signal,
            output,
            std::time::Duration::from_secs(1),
            crate::run::capture_diagnostics_on(),
        );
        *wall_ms = record_detach_wall_ms(*wall_ms, had_work, detach_wall_ms_since(started));
        let complete =
            matches!(&exit, cleanup_worker::CleanupExit::Completed(receipt) if receipt.completed);
        let result = match cleanup_worker::settle_cleanup_exit(exit) {
            Ok(joined_failures) => {
                failures.extend(joined_failures);
                if !complete && failures.is_empty() {
                    failures
                        .push("joined producer cleanup did not prove complete settlement".into());
                }
                Ok(())
            }
            Err(interrupted) => Err(interrupted.into()),
        };
        let result = finish_producer_detach(detached, failures, result);
        if result.is_ok() {
            *self = Self::Complete;
        }
        result
    }

    /// Non-consuming reap: while the worker thread is still closing,
    /// `try_join` reports pending and the SAME worker stays in place
    /// with every original lease. Only a joined receipt settles, through
    /// the same `settle_cleanup_exit` + `finish_producer_detach` path as
    /// `drive`. Pending polls print the one-shot estimate and the ~1/s
    /// progress line through `out`, same text as the blocking `drive`,
    /// unless the diagnostics switch gates them.
    pub(super) fn poll(
        &mut self,
        failures: &mut Vec<String>,
        detached: &mut bool,
        wall_ms: &mut u64,
        out: &mut dyn std::io::Write,
    ) -> Result<ProducerDetachProgress> {
        self.poll_with_progress(
            failures,
            detached,
            wall_ms,
            out,
            crate::run::capture_diagnostics_on(),
        )
    }

    /// [`poll`](Self::poll) with an explicit progress switch, so tests
    /// pin the verbose and the default path without touching the
    /// process-global verbosity. Production reads the switch from the
    /// diagnostics gate.
    pub(super) fn poll_with_progress(
        &mut self,
        failures: &mut Vec<String>,
        detached: &mut bool,
        wall_ms: &mut u64,
        out: &mut dyn std::io::Write,
        show_progress: bool,
    ) -> Result<ProducerDetachProgress> {
        let Self::Pending {
            worker,
            started,
            had_work,
            progress,
        } = self
        else {
            if matches!(self, Self::Complete) {
                finish_producer_detach(detached, failures, Ok(()))?;
                return Ok(ProducerDetachProgress::Complete);
            }
            if matches!(self, Self::NotStarted) {
                bail!("owned producer detach not begun");
            }
            *detached = false;
            bail!("producer detach has no unsettled owned job; completion remains unproven")
        };
        let started = *started;
        let had_work = *had_work;
        let Some(receipt) = worker.try_join() else {
            progress.poll_pending(worker, had_work, out, show_progress);
            return Ok(ProducerDetachProgress::Pending);
        };
        *wall_ms = record_detach_wall_ms(*wall_ms, had_work, detach_wall_ms_since(started));
        let complete = receipt.completed;
        let result = match cleanup_worker::settle_cleanup_exit(
            cleanup_worker::CleanupExit::Completed(receipt),
        ) {
            Ok(joined_failures) => {
                failures.extend(joined_failures);
                if !complete && failures.is_empty() {
                    failures
                        .push("joined producer cleanup did not prove complete settlement".into());
                }
                Ok(())
            }
            Err(interrupted) => Err(interrupted.into()),
        };
        let result = finish_producer_detach(detached, failures, result);
        if result.is_ok() {
            *self = Self::Complete;
        } else {
            *self = Self::Unproved;
        }
        result?;
        Ok(ProducerDetachProgress::Complete)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TerminalProducerFamily {
    Registered,
    InstanceHooks,
}

/// The terminal submission boundary over the Session's original owner
/// registries. Tests replace native take I/O while using its actual worker.
pub(super) fn submit_terminal_ownership(
    worker: &CleanupWorker,
    leases: cleanup_worker::FileLeases,
    mut take: impl FnMut(TerminalProducerFamily) -> Vec<Result<(OwnedLink, ProducerProgram)>>,
) -> Vec<String> {
    let mut owned = Vec::new();
    let mut failures = Vec::new();
    for family in [
        TerminalProducerFamily::Registered,
        TerminalProducerFamily::InstanceHooks,
    ] {
        for outcome in take(family) {
            match outcome {
                Ok(link) => owned.push(link),
                Err(error) => failures.push(format!("{error:#}")),
            }
        }
    }
    worker.note_transfer_failed(failures.len());
    worker.submit(owned, leases, DetachOrder);
    failures
}

/// What one detach failure quarantines (ruling JK-22a): only the failed
/// link's own attach unit refuses future attachment, with its reason;
/// unrelated targets keep admitting. Unattributed failures (terminal
/// transfer, worker drive, diagnostic/raw/btf links) quarantine globally
/// and keep the previous session-wide refusal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DetachQuarantine {
    /// A static slot whose detach failed; refuses only that slot index.
    Slot(u32),
    /// A dynamic hook whose detach failed; refuses only that identity.
    /// The key omits program/ABI by design, so entry/return (and a loader
    /// hook with an identical tuple) share it; over-refusal only,
    /// fail-closed, never a double attach.
    Dynamic {
        context: u16,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    },
    /// An unattributed failure; refuses every future attachment.
    Global,
}

impl DetachQuarantine {
    /// The attach units one detached link quarantines when its detach
    /// fails. Static links quarantine their slots; dynamic links their
    /// hook identity; links with neither quarantine globally.
    pub(super) fn of_link(link: &RegisteredLink) -> Vec<DetachQuarantine> {
        match link {
            RegisteredLink::UProbe { slot, .. } => vec![DetachQuarantine::Slot(*slot)],
            RegisteredLink::MultiUProbe { slots, .. } => slots
                .iter()
                .map(|slot| DetachQuarantine::Slot(*slot))
                .collect(),
            RegisteredLink::DynamicUProbe {
                context,
                object,
                file_offset,
                cookie,
                ..
            } => vec![DetachQuarantine::Dynamic {
                context: context.get(),
                object: *object,
                file_offset: *file_offset,
                cookie: *cookie,
            }],
            RegisteredLink::RawTracePoint { .. }
            | RegisteredLink::BtfTracePoint { .. }
            | RegisteredLink::DiagnosticUProbe { .. } => vec![DetachQuarantine::Global],
        }
    }
}

/// What one attach entry point proposes to add, for quarantine admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProposedAttachment {
    /// No addition (idempotent no-op); always admitted.
    None,
    /// Static slot indices (preflight, attach).
    Slots(Vec<u32>),
    /// One dynamic hook identity (loader, export).
    Dynamic {
        context: u16,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    },
    /// A diagnostic probe.
    Diagnostic,
}

/// Per-target admission over the detach quarantine: a proposal is refused
/// only when it touches a quarantined unit, naming the unit and the
/// recorded detach reason; unrelated targets are admitted. A global
/// quarantine refuses every addition, as before.
pub(crate) fn attachment_admission_for(
    quarantine: &BTreeSet<DetachQuarantine>,
    reasons: &BTreeMap<DetachQuarantine, String>,
    proposed: &ProposedAttachment,
) -> Result<()> {
    if matches!(proposed, ProposedAttachment::None) {
        return Ok(());
    }
    if quarantine.contains(&DetachQuarantine::Global) {
        bail!(
            "new producer attachment is refused after a detach bookkeeping failure; start a new session"
        );
    }
    let reason_of = |key: &DetachQuarantine| {
        reasons
            .get(key)
            .map(|reason| crate::render::escape_controls(reason).into_owned())
            .unwrap_or_else(|| "unknown detach failure".to_string())
    };
    match proposed {
        ProposedAttachment::None => Ok(()),
        ProposedAttachment::Slots(proposed) => {
            let hit: Vec<u32> = proposed
                .iter()
                .copied()
                .filter(|slot| quarantine.contains(&DetachQuarantine::Slot(*slot)))
                .collect();
            if let Some(first) = hit.first() {
                let slots = hit
                    .iter()
                    .map(|slot| format!("slot {slot}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                bail!(
                    "attachment refused: {slots} quarantined after detach failure: {}",
                    reason_of(&DetachQuarantine::Slot(*first))
                );
            }
            Ok(())
        }
        ProposedAttachment::Dynamic {
            context,
            object,
            file_offset,
            cookie,
        } => {
            let key = DetachQuarantine::Dynamic {
                context: *context,
                object: *object,
                file_offset: *file_offset,
                cookie: *cookie,
            };
            if quarantine.contains(&key) {
                bail!(
                    "attachment refused: dynamic hook (context {context}, object {}, \
                     offset {file_offset:#x}, cookie {cookie:#x}) quarantined after detach \
                     failure: {}",
                    object.0,
                    reason_of(&key)
                );
            }
            Ok(())
        }
        ProposedAttachment::Diagnostic => Ok(()),
    }
}

/// Quarantines attach units under one reason into owned collections (first
/// reason per unit wins). Shared by the record path and the unattributed
/// worker path; production `Session::quarantine_units` delegates here.
pub(super) fn quarantine_units_into(
    quarantine: &mut BTreeSet<DetachQuarantine>,
    reasons: &mut BTreeMap<DetachQuarantine, String>,
    keys: Vec<DetachQuarantine>,
    reason: &str,
) {
    for key in keys {
        reasons
            .entry(key.clone())
            .or_insert_with(|| reason.to_string());
        quarantine.insert(key);
    }
}

/// Records one detach failure into owned quarantine collections: the message
/// plus the quarantined units. Production `Session::record_detach_failure`
/// delegates here; tests call this directly (no Session/BPF needed).
pub(super) fn record_detach_quarantine(
    quarantine: &mut BTreeSet<DetachQuarantine>,
    reasons: &mut BTreeMap<DetachQuarantine, String>,
    failures: &mut Vec<String>,
    keys: Vec<DetachQuarantine>,
    message: String,
) {
    quarantine_units_into(quarantine, reasons, keys, &message);
    failures.push(message);
}

/// Partitions proposed slot indices by quarantine: quarantined indices are
/// returned separately for per-slot failure records while unrelated targets
/// proceed; a global quarantine refuses the whole batch, as before.
pub(super) fn partition_slots(
    quarantine: &BTreeSet<DetachQuarantine>,
    reasons: &BTreeMap<DetachQuarantine, String>,
    proposed: &[u32],
) -> Result<(Vec<u32>, Vec<u32>)> {
    if proposed.is_empty() {
        attachment_admission_for(quarantine, reasons, &ProposedAttachment::None)?;
        return Ok((Vec::new(), Vec::new()));
    }
    if quarantine.contains(&DetachQuarantine::Global) {
        // Whole-batch, as before: reuse the exact global refusal.
        return attachment_admission_for(
            quarantine,
            reasons,
            &ProposedAttachment::Slots(proposed.to_vec()),
        )
        .map(|()| (Vec::new(), Vec::new()));
    }
    let mut admitted = Vec::new();
    let mut quarantined = Vec::new();
    for slot in proposed {
        if quarantine.contains(&DetachQuarantine::Slot(*slot)) {
            quarantined.push(*slot);
        } else {
            admitted.push(*slot);
        }
    }
    Ok((admitted, quarantined))
}

/// Whether the quarantine stops all future attachment: only a global
/// quarantine does (unattributed failures keep the session-wide refusal);
/// per-target Slot/Dynamic quarantines admit unrelated targets.
pub(super) fn is_quarantine_stopped(quarantine: &BTreeSet<DetachQuarantine>) -> bool {
    quarantine.contains(&DetachQuarantine::Global)
}

/// Refuse fresh attachment once the Session is stopping or detached: a
/// post-terminal link would silently extend capture past the joined
/// detach a saved completion attests. Refusal (never silent invalidation)
/// is the codebase semantic — static attach inlines the same check, the
/// group rebuild re-checks it after its baseline read, and a new Session
/// is the recovery. Every path that adds a link past static attach
/// funnels through here before touching BPF; idempotent no-ops
/// (already-attached dedup) still succeed.
pub(super) fn stopped_attachment_admission(mutation_stopped: bool, path: &str) -> Result<()> {
    if mutation_stopped {
        bail!("{path} attachment refused while Session is stopping or detached");
    }
    Ok(())
}

/// Retired slots whose probes are provably gone: `blocked` folds the
/// Multi-only, native-retirement and group-deferral gates (see
/// [`Session::revival_detached`]); a global detach quarantine clears
/// nothing, and the survivors need no covering link, no retained
/// static target and no per-slot quarantine. A quarantined slot never
/// re-clears: the next admission takes a fresh slot instead of looping
/// a refused re-attach.
pub(super) fn revival_detached_from(
    links: &[RegisteredLink],
    retained: &BTreeMap<u32, RetainedStaticTarget>,
    quarantine: &BTreeSet<DetachQuarantine>,
    blocked: bool,
    retired: &BTreeSet<usize>,
) -> BTreeSet<u32> {
    if blocked || quarantine.contains(&DetachQuarantine::Global) {
        return BTreeSet::new();
    }
    retired
        .iter()
        .filter_map(|position| {
            let slot = u32::try_from(*position).ok()?;
            if links_cover_slot(links, slot)
                || retained.contains_key(&slot)
                || quarantine.contains(&DetachQuarantine::Slot(slot))
            {
                return None;
            }
            Some(slot)
        })
        .collect()
}

/// Whether any START row names `slot`. Map or iteration failures read
/// as a match: finality needs proof, not absence of evidence.
pub(super) fn start_rows_name_slot(ebpf: &Ebpf, slot: u32) -> bool {
    let map = match ebpf.map("START") {
        Some(map) => map,
        None => return true,
    };
    let starts: HashMap<_, p11scope_ebpf_common::StartKey, p11scope_ebpf_common::CallStart> =
        match HashMap::try_from(map) {
            Ok(starts) => starts,
            Err(_) => return true,
        };
    starts.iter().any(|entry| match entry {
        Ok((key, _)) => key.slot == slot,
        Err(_) => true,
    })
}

/// Whether any OBJECT_START row names `slot`. Values are opaque bytes
/// to the scan; failures read as a match, as for START.
pub(super) fn object_start_rows_name_slot(ebpf: &Ebpf, slot: u32) -> bool {
    let map = match ebpf.map("OBJECT_START") {
        Some(map) => map,
        None => return true,
    };
    let starts: HashMap<
        _,
        p11scope_ebpf_common::StartKey,
        [u8; size_of::<p11scope_ebpf_common::object_wire::ObjectStart>()],
    > = match HashMap::try_from(map) {
        Ok(starts) => starts,
        Err(_) => return true,
    };
    starts.iter().any(|entry| match entry {
        Ok((key, _)) => key.slot == slot,
        Err(_) => true,
    })
}

/// Detaches each concrete registered link in producer order. A program can
/// own many links (one per static or dynamic slot), so ordering the producers
/// is not enough: every individual link must receive one best-effort attempt.
/// Detach order shared by the test helper below and the production
/// selective-detach loop: entries before returns, lifecycle hooks with
/// the entries, raw tracepoints and instance hooks last.
pub(super) fn detach_producer_order(producer: &ProducerProgram) -> u8 {
    match producer {
        ProducerProgram::UProbe("p11_entry" | "p11_counter_bank_entry") => 0,
        ProducerProgram::UProbe("p11_entry_ia32") => 1,
        ProducerProgram::UProbe("p11_entry_template") => 2,
        ProducerProgram::UProbe("p11_entry_template_types") => 3,
        ProducerProgram::UProbe("p11_entry_template_pair") => 4,
        ProducerProgram::BtfTracePoint("task_newtask") => 5,
        ProducerProgram::UProbe("p11_return" | "p11_counter_bank_return") => 6,
        ProducerProgram::RawTracePoint(_) => 8,
        ProducerProgram::InstanceHook(_) => 9,
        _ => 7,
    }
}

/// Native-owned terminal completion: the joined proof that a Session's
/// terminal sequence actually ran — joined producer detach, proven Q, a
/// backlog-free bounded terminal EVENTS drain and a completed
/// OBJECT_START scrub. Only [`Session::mint_native_completion`] mints one
/// (tests adjudicate explicit evidence through `from_joined_evidence`);
/// there is no other constructor, so joint lanes consume but never
/// manufacture it.
///
/// Single-session consumption contract: the completion binds the
/// minting Session's retained EVENTS identity (`events_id`), not just
/// counts, so a well-formed completion from another session is
/// recognizable as foreign. The DR37 1C/1F joint promotion wiring must,
/// at consumption: (1) consume each completion at most once for its
/// minting Session; (2) refuse when
/// `!completion.binds_events(&session.events_domain())` — a foreign
/// session's completion never promotes here; (3) never persist or replay
/// a completion past its Session's lifetime — the retained FD pins the
/// kernel map ID against reuse only while that history survives, and
/// only within that lifetime is the binding meaningful.
#[allow(dead_code)] // The completion minter consumes the mint; per-field evidence reads stay test-pinned.
#[derive(Debug)]
pub(crate) struct SessionNativeCompletion {
    pub(super) terminal_events: u64,
    pub(super) terminal_malformed: u64,
    pub(super) scrubbed_objects: usize,
    pub(super) detach_wall_ms: u64,
    pub(super) selected_terminal: bool,
    pub(super) events_id: u64,
}

#[allow(dead_code)] // The completion minter consumes the mint; the evidence getters stay test-pinned.
impl SessionNativeCompletion {
    /// The join gates both ends of the mint enforce: the fail-fast at the
    /// top of [`Session::mint_native_completion`] (before the terminal
    /// poll, so a refused mint consumes nothing and no retry can mint
    /// over a split backlog) and the end adjudication here (defense in
    /// depth with the post-poll Q re-check). One shared check, so the two
    /// can never drift.
    pub(super) fn join_gates(detach_complete: bool, quiescent: bool) -> Result<()> {
        anyhow::ensure!(
            detach_complete,
            "native completion requires joined producer detach"
        );
        anyhow::ensure!(quiescent, "native completion requires proven quiescence");
        Ok(())
    }

    /// Adjudicate observed native evidence into a completion. Every gate
    /// must hold: joined detach, proven quiescence, no terminal-drain
    /// backlog, no reserved-but-uncommitted EVENTS head. Counts ride along
    /// untouched; an empty scrub (nothing retained) or an ordinary session
    /// (no selection) still mints, since the completed scrub and the
    /// joined detach are the proof, not the counts. `events_id` is the
    /// minting Session's retained EVENTS identity the joint promotion
    /// lane re-checks at consumption (see the struct contract).
    /// (Too many arguments is the honest shape: every gate is injected,
    /// none supplied.)
    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_joined_evidence(
        detach_complete: bool,
        quiescent: bool,
        backlog: bool,
        head_pending: bool,
        terminal_events: u64,
        terminal_malformed: u64,
        scrubbed_objects: usize,
        detach_wall_ms: u64,
        selected_terminal: bool,
        events_id: u64,
    ) -> Result<Self> {
        Self::join_gates(detach_complete, quiescent)?;
        Self::refuse_drain_verdict(backlog, head_pending)?;
        Ok(Self {
            terminal_events,
            terminal_malformed,
            scrubbed_objects,
            detach_wall_ms,
            selected_terminal,
            events_id,
        })
    }

    /// EVENTS records the mint's own bounded terminal poll consumed:
    /// post-semantic-drain leftovers and post-Q arrivals, never the
    /// semantic lane's routed batches.
    pub(crate) fn terminal_events(&self) -> u64 {
        self.terminal_events
    }

    /// Malformed records met by the mint's own terminal poll.
    pub(crate) fn terminal_malformed(&self) -> u64 {
        self.terminal_malformed
    }

    /// OBJECT_START rows the mint's scrub zeroed and removed.
    pub(crate) fn scrubbed_objects(&self) -> usize {
        self.scrubbed_objects
    }

    /// Wall time the joined producer detach took, in whole milliseconds.
    pub(crate) fn detach_wall_ms(&self) -> u64 {
        self.detach_wall_ms
    }

    /// True only when a native selection existed and read back TERMINAL
    /// at mint. Ordinary sessions mint with false.
    pub(crate) fn selected_terminal(&self) -> bool {
        self.selected_terminal
    }

    /// The minting Session's retained EVENTS identity.
    pub(crate) fn events_id(&self) -> u64 {
        self.events_id
    }

    /// True only for the retained EVENTS domain this completion was minted
    /// from. The joint promotion lane checks this at consumption: a
    /// completion never promotes a foreign session (see the struct
    /// contract).
    pub(crate) fn binds_events(&self, domain: &events::EventsDomain) -> bool {
        self.events_id == domain.id()
    }

    /// Refuse a terminal poll verdict that already proves the mint
    /// cannot join: backlog past the bound, or a reserved-but-
    /// uncommitted EVENTS head. The pre-scrub fail-fast in
    /// [`Session::mint_native_completion`] and the end adjudication in
    /// `from_joined_evidence` share this one check, so the two can never
    /// drift — and a known-bad verdict refuses before the scrub, whose
    /// error can therefore neither run on doomed evidence nor preempt
    /// the by-name diagnostic.
    pub(super) fn refuse_drain_verdict(backlog: bool, head_pending: bool) -> Result<()> {
        anyhow::ensure!(
            !backlog,
            "native completion refused: terminal drain left backlog past its bound"
        );
        anyhow::ensure!(
            !head_pending,
            "native completion refused: EVENTS head reserved but uncommitted"
        );
        Ok(())
    }
}

/// Sticky refusal for the native completion mint: once an attempt fails
/// after its terminal poll consumed records, the Session can never mint
/// again — a retry would drain only the leftover tail and mint over the
/// consumed prefix the refusal ate (65,537 queued: attempt 1 eats 65,536
/// and refuses for backlog; attempt 2 would mint terminal_events=1 over
/// the forgotten attempt 1). Pre-consumption refusals — the admission
/// and join gates, the selected gate, consumer setup — ate nothing and
/// leave the mint admissible.
#[derive(Default)]
pub(super) struct NativeCompletionMint {
    pub(super) failed_after_consumption: bool,
}

impl NativeCompletionMint {
    /// Fail-fast admission at the top of the mint, before the terminal
    /// poll: a Session poisoned by a destructive mint failure refuses
    /// without consuming anything further.
    pub(super) fn admit(&self) -> Result<()> {
        anyhow::ensure!(
            !self.failed_after_consumption,
            "native completion refused: a prior mint attempt failed after consuming terminal evidence"
        );
        Ok(())
    }

    /// Record a failure after the terminal poll consumed: the mint is
    /// terminally refused for this Session.
    pub(super) fn record_destructive_failure(&mut self) {
        self.failed_after_consumption = true;
    }
}

/// Bound on the completion minter's preserved first mint failure:
/// generous over one-line mint refusals, and the gap path reports
/// each preserved failure exactly once.
pub(crate) const COMPLETION_FIRST_FAILURE_MAX: usize = 512;

/// The production native completion minter (DR37 D4/A→B): owns
/// wound-down Sessions and mints one lifecycle completion per
/// genuinely disposed domain. Each poll attempts the held Session's
/// own terminal proof (joined detach, proven quiescence,
/// backlog-free terminal drain, object-start scrub); unmet gates
/// poll `None` and the namespace holds, never forced. A minted
/// Session is spent (its terminal evidence consumed) and drops with
/// its maps; a domain/Session pairing that disagrees drops closed
/// instead of retiring the wrong namespace. A failed mint polls
/// `None` too, but its cause is preserved (first failure, bounded)
/// for the driver's diagnostic take instead of vanishing.
#[derive(Default)]
pub(crate) struct NativeCompletionMinter {
    pub(super) pending: std::collections::HashMap<capture::NativeDomainId, Session>,
    pub(super) first_failure: Option<String>,
}

impl NativeCompletionMinter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Preserve a mint failure for the diagnostic take: first one
    /// wins, truncated to [`COMPLETION_FIRST_FAILURE_MAX`] on a
    /// character boundary. Later failures never displace it, so the
    /// reported cause is always the original refusal.
    pub(super) fn record_first_failure(&mut self, mut failure: String) {
        if self.first_failure.is_some() {
            return;
        }
        if failure.len() > COMPLETION_FIRST_FAILURE_MAX {
            let mut end = COMPLETION_FIRST_FAILURE_MAX;
            while !failure.is_char_boundary(end) {
                end -= 1;
            }
            failure.truncate(end);
        }
        self.first_failure = Some(failure);
    }
}

impl crate::inventory_promotion::lifecycle::NativeCompletionSource for NativeCompletionMinter {
    fn poll_completion(
        &mut self,
        domain: capture::NativeDomainId,
    ) -> Option<crate::inventory_promotion::lifecycle::SessionNativeCompletion> {
        let session = self.pending.get_mut(&domain)?;
        if session.native_domain() != Some(domain) {
            // The driver mislabeled this pairing: drop the Session
            // closed rather than retire the wrong namespace. The
            // namespace holds, honestly unproven.
            self.pending.remove(&domain);
            return None;
        }
        if let Err(error) = session.mint_native_completion() {
            self.record_first_failure(format!("{error:#}"));
            return None;
        }
        self.pending.remove(&domain);
        Some(crate::inventory_promotion::lifecycle::SessionNativeCompletion::completed(domain))
    }

    fn note_wound_down(&mut self, domain: capture::NativeDomainId, session: Session) {
        self.pending.insert(domain, session);
    }

    fn take_first_failure(&mut self) -> Option<String> {
        self.first_failure.take()
    }
}

/// The completion mint's bounded terminal EVENTS poll over the retained
/// consumer: counts consumed records and the malformed delta, and reports
/// `backlog` when the poll stopped with records queued, plus a separate
/// `head_pending` when positions still show unread bytes after an empty
/// read (the head is reserved but uncommitted — the unbounded `poll` maps
/// that Pending head to `None`, so positions are the verdict, per
/// `events_head_pending`). Generic over the source so tests pin the exact
/// verdict the mint consumes.
pub(super) struct TerminalPollVerdict {
    pub(super) backlog: bool,
    pub(super) head_pending: bool,
    pub(super) terminal_events: u64,
    pub(super) terminal_malformed: u64,
}

pub(super) fn terminal_poll_verdict<S>(drain: &mut events::EventDrain<S>) -> TerminalPollVerdict
where
    S: events::RecordSource + events::BoundedRecordSource,
{
    let malformed_before = drain.malformed();
    let mut terminal_events = 0u64;
    let backlog = drain.poll(Some(events::TERMINAL_DRAIN_BOUND), |_| {
        terminal_events = terminal_events.saturating_add(1);
        std::ops::ControlFlow::Continue(())
    });
    TerminalPollVerdict {
        backlog,
        head_pending: events::events_head_pending(drain),
        terminal_events,
        terminal_malformed: drain.malformed().saturating_sub(malformed_before),
    }
}

pub(super) fn validate_counter_group_retirement(
    links: &[RegisteredLink],
    requested: &BTreeSet<u32>,
) -> Result<()> {
    if let Some(slot) = find_partial_multi_member(links, requested) {
        bail!(
            "private Counts slot {slot} requires whole-group retirement; published groups cannot rebuild"
        );
    }
    Ok(())
}

pub(super) fn finish_producer_detach(
    detached: &mut bool,
    failures: &[String],
    result: Result<()>,
) -> Result<()> {
    *detached = result.is_ok() && failures.is_empty();
    result?;
    if !failures.is_empty() {
        bail!(
            "producer detach ownership remains uncertain: {}",
            failures.join("; ")
        );
    }
    Ok(())
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.counter_banks.is_some() {
            self.stop_gate.request_stop();
        }
        if let Some(selected) = &self.native_selection {
            self.stop_gate.request_stop();
            let _ = selected.close();
        }
        invalidate_pid_session(&mut self.pid_pairs, self.pid_lifecycle.as_ref());
        // Refuse continuity before closing any owned producer/hook link.
        self.image_coverage.fail();
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        let ebpf = &mut self.ebpf;
        self.native_retirement.abandon_collected_with(
            &self.links,
            self.cleanup_worker.as_ref(),
            |original| {
                take_collected_owned_link(ebpf, original)
                    .map(|owned| vec![counter_banks::retain_link(owned, keepalive.as_ref())])
            },
        );
        // Never block on a worker-owned link: leftovers move to the
        // worker and close in the background (at process exit the kernel
        // finishes). Evidence is best-effort; there is no caller to fail.
        if self.links.is_empty() {
            return;
        }
        let leases = Arc::new(
            self.retained_static
                .values()
                .filter_map(RetainedStaticTarget::retirement_lease)
                .collect(),
        );
        let mut owned = Vec::new();
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        for link in std::mem::take(&mut *self.links) {
            let producer = link.producer();
            if let Ok(links) = take_owned_links(&mut self.ebpf, link) {
                owned.extend(links.into_iter().map(|link| {
                    (
                        counter_banks::retain_link(link, keepalive.as_ref()),
                        producer,
                    )
                }));
            }
        }
        if let Some(worker) = self.cleanup_worker.take() {
            worker.submit(owned, leases, DetachOrder);
            drop(worker);
        } else if !owned.is_empty() {
            // A terminal/second-signal path already owns the sole worker.
            // Never introduce another thread or block this destructor on
            // native closes; process exit releases this explicit abandon.
            std::mem::forget((owned, leases));
        }
    }
}

impl Session {
    pub(crate) fn prepare_ended_pid_retirement(
        &self,
        view: &crate::process::ProcessView,
        slots: &[Slot],
    ) -> Option<EndedPidRetirement> {
        if self.mutation_stopped() {
            return None;
        }
        EndedPidRetirement::prepare(
            &self.discovery_domain,
            self.uprobe_scope,
            view,
            slots,
            &self.links,
            &self.retained_static,
        )
    }

    /// Detaches all slot links selected by a finite retirement/replacement
    /// delta, rebuilding partially covered multi groups. Each detach attempt
    /// is made even if an earlier one failed; the report carries per-member
    /// rebuild evidence for the caller to apply.
    pub fn detach_slots(&mut self, slots: &[Slot]) -> Result<DetachOutcome> {
        self.detach_slots_with_ended(slots, None, false)
    }

    /// Whether a global native retirement is already pending or
    /// uncertain: while blocking, detached-link ownership sits with the
    /// worker and no other detach path may run.
    pub(crate) fn global_retirement_blocking(&self) -> bool {
        self.native_retirement.blocking()
    }

    /// Opt-in ownership handoff for the ordinary whole-candidate consumer.
    /// Generic selective detach remains synchronous.
    pub(crate) fn begin_global_static_retirement(
        &mut self,
        slots: &[Slot],
    ) -> Result<Option<RetirementTicket>> {
        let stopped = self.mutation_stopped();
        if !matches!(self.uprobe_scope, UProbeScope::AllProcesses) || stopped {
            return Ok(None);
        }
        if self.native_retirement.blocking() {
            bail!("an earlier global native retirement is pending or uncertain");
        }
        let requested: BTreeSet<_> = slots.iter().map(|slot| slot.index).collect();
        if plan_group_rebuild(&self.links, &requested).is_some() {
            return Ok(None);
        }
        // Resolve every fallible singles program/type lookup before the gap
        // ledger or live registry can change, as the synchronous path does.
        for link in self.links.iter() {
            if let RegisteredLink::UProbe { program, slot, .. } = link
                && requested.contains(slot)
            {
                let _: &mut UProbe = self
                    .ebpf
                    .program_mut(program)
                    .with_context(|| format!("program {program} missing before static retirement"))?
                    .try_into()?;
            }
        }
        let Some(worker) = self.cleanup_worker.as_ref() else {
            return Ok(None);
        };
        let counter_keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        let ebpf = &mut self.ebpf;
        self.native_retirement.begin_with(
            self.uprobe_scope,
            stopped,
            false,
            false,
            slots,
            &mut self.links,
            &mut self.retained_static,
            &mut self.pid_pairs,
            &mut self.global_retirements,
            worker,
            |link| {
                take_owned_links(ebpf, link).map(|links| {
                    links
                        .into_iter()
                        .map(|link| counter_banks::retain_link(link, counter_keepalive.as_ref()))
                        .collect()
                })
            },
            pid_continuity::comparable_monotonic_ns,
        )
    }

    pub(crate) fn poll_global_retirement(&mut self, ticket: &RetirementTicket) -> RetirementPoll {
        let Some(worker) = &self.cleanup_worker else {
            return RetirementPoll::Refused;
        };
        self.native_retirement.poll(ticket, worker)
    }

    /// Whether the session's cleanup worker thread is still running
    /// (test seam for the freed-slot phase; side-effect-free, unlike a
    /// join or a poll).
    #[cfg(test)]
    pub(crate) fn cleanup_worker_running_for_test(&self) -> bool {
        self.cleanup_worker
            .as_ref()
            .is_some_and(|worker| worker.running())
    }

    /// Bounded collected retirement on this original stopped Session. STOP
    /// prevents fresh attachment; the exact original Q separately permits
    /// this removal-only carrier. No live-only stopped refusal is reused.
    pub(crate) fn prepare_collected_static_retirement(
        &mut self,
        q: &CollectedFinishQ,
        input: &mut Option<RetainedRetirementInput>,
        reserver: &crate::semantics_edge::resources::SemanticResourceReserver,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        // The current item alone is resolved. There is no registry-wide
        // program lookup hidden inside one preparation credit.
        if let Some(program) = self.native_retirement.program_to_validate(&self.links) {
            let _: &mut UProbe = self
                .ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing before collected retirement"))?
                .try_into()?;
        }
        let producers = self
            .drain_producers()
            .context("collected retirement has no original producers")?;
        let events = self
            .events_consumer
            .as_ref()
            .context("collected retirement needs retained EVENTS")?;
        let discovery = self
            .discovery_consumer
            .as_ref()
            .context("collected retirement needs retained DISCOVERY")?;
        let worker = self
            .cleanup_worker
            .as_ref()
            .context("collected retirement needs its prestarted worker")?;
        self.native_retirement.prepare_collected_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            q,
            self.uprobe_scope,
            input,
            reserver,
            &self.links,
            &self.retained_static,
            &self.pid_pairs,
            worker,
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
            work,
        )
    }

    pub(crate) fn begin_collected_static_retirement(
        &mut self,
        q: &CollectedFinishQ,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        let producers = self
            .drain_producers()
            .context("collected retirement has no original producers")?;
        let events = self
            .events_consumer
            .as_ref()
            .context("collected retirement needs retained EVENTS")?;
        let discovery = self
            .discovery_consumer
            .as_ref()
            .context("collected retirement needs retained DISCOVERY")?;
        let worker = self
            .cleanup_worker
            .as_ref()
            .context("collected retirement needs its prestarted worker")?;
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        let ebpf = &mut self.ebpf;
        self.native_retirement.begin_collected_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            q,
            self.uprobe_scope,
            ticket,
            &mut self.links,
            &mut self.retained_static,
            &mut self.pid_pairs,
            &mut self.global_retirements,
            worker,
            |original| {
                take_collected_owned_link(ebpf, original)
                    .map(|owned| vec![counter_banks::retain_link(owned, keepalive.as_ref())])
            },
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
            &self.deferred_group_slots,
            work,
        )
    }

    pub(crate) fn poll_collected_static_retirement(
        &mut self,
        q: &CollectedFinishQ,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        let producers = self
            .drain_producers()
            .context("collected retirement has no original producers")?;
        let events = self
            .events_consumer
            .as_ref()
            .context("collected retirement needs retained EVENTS")?;
        let discovery = self
            .discovery_consumer
            .as_ref()
            .context("collected retirement needs retained DISCOVERY")?;
        let worker = self
            .cleanup_worker
            .as_ref()
            .context("collected retirement needs its prestarted worker")?;
        self.native_retirement.poll_collected_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            q,
            ticket,
            worker,
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
            work,
        )
    }

    pub(crate) fn cancel_collected_static_retirement(
        &mut self,
        input: Option<&RetainedRetirementInput>,
        ticket: Option<&CollectedRetirementTicket>,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        let worker = self
            .cleanup_worker
            .as_ref()
            .context("collected cancellation needs its original worker")?;
        self.native_retirement
            .cancel_collected_with(input, ticket, worker, work)
    }

    /// Partition one collected removal into whole groups (which proceed
    /// natively) and partial shared-Multi members, recorded in
    /// `deferred_group_slots` for the terminal detach. Only a requested
    /// stop with proven quiescence may park removals this way.
    pub(crate) fn defer_collected_partial_groups(
        &mut self,
        q: &CollectedFinishQ,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
        work: usize,
    ) -> Result<DeferralProgress> {
        if work == 0 {
            return Ok(DeferralProgress::Yielded);
        }
        anyhow::ensure!(
            self.stop_gate.stop_requested() && self.stop_gate.quiescent(),
            native_retirement::DEFER_ENTRY_REFUSAL
        );
        self.native_retirement.defer_collected_with(
            q as *const CollectedFinishQ as usize,
            input,
            &self.links,
            &self.retained_static,
            &self.pid_pairs,
            &mut self.deferred_group_slots,
            reserve,
            work,
        )
    }

    /// Whether this Session retires collected removals physically at Q.
    /// Multi lanes close links natively; Singles lanes retire logically
    /// only and the terminal detach closes everything.
    pub(crate) fn collected_retirement_is_physical(&self) -> bool {
        Self::collected_retirement_is_physical_for(self.backend)
    }

    pub(crate) fn collected_retirement_is_physical_for(backend: AttachBackend) -> bool {
        backend == AttachBackend::Multi
    }

    /// Cleanup of an uncompleted new attachment is not coverage retirement.
    /// Healthy siblings actually detached by a partial Multi rebuild still
    /// retain their own physical retirement and reselection evidence.
    pub(crate) fn detach_failed_slots(&mut self, slots: &[Slot]) -> Result<DetachOutcome> {
        self.detach_slots_with_ended(slots, None, true)
    }

    pub(crate) fn detach_ended_pid_slots(
        &mut self,
        slots: &[Slot],
        owner: &crate::process::ProcessView,
        ended: &EndedPidRetirement,
    ) -> Result<DetachOutcome> {
        self.detach_slots_with_ended(slots, Some((owner, ended)), false)
    }

    pub(super) fn detach_slots_with_ended(
        &mut self,
        slots: &[Slot],
        ended: Option<(&crate::process::ProcessView, &EndedPidRetirement)>,
        failed_cleanup: bool,
    ) -> Result<DetachOutcome> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "selective detach refused while original native retirement owns the registry"
        );
        anyhow::ensure!(
            self.deferred_group_slots.is_empty(),
            "selective detach refused while a collected group deferral owns removals"
        );
        let requested: BTreeSet<_> = slots.iter().map(|slot| slot.index).collect();
        if let Some(banks) = &self.counter_banks {
            banks
                .validate_backend(self.backend)
                .map_err(|_| anyhow!("private counter retirement backend mismatch"))?;
            if self.backend == AttachBackend::Multi {
                // A Counts group's original cookies and published routes stay
                // immutable. Whole fresh groups can roll back, but an existing
                // group's surviving members must never be detached/rebuilt.
                validate_counter_group_retirement(&self.links, &requested)?;
            }
        }
        let excluded = if failed_cleanup {
            requested.clone()
        } else {
            BTreeSet::new()
        };
        let Some(affected) = plan_group_rebuild(&self.links, &requested) else {
            self.pid_pairs.invalidate(&requested);
            let detached = self.detach_links_with_ended(
                |link| match link {
                    // A group link drops only with all its members.
                    RegisteredLink::MultiUProbe { slots, .. } => {
                        !slots.is_empty() && slots.iter().all(|slot| requested.contains(slot))
                    }
                    _ => link.slots().iter().any(|slot| requested.contains(slot)),
                },
                ended.map(|(owner, proof)| (owner, proof, slots)),
                &excluded,
            );
            prune_linkless_retained(&mut self.retained_static, &self.links);
            return detached.map(|()| DetachOutcome::default());
        };
        self.rebuild_affected_groups(&requested, &affected, &excluded)
    }

    /// Explicit multi-group rebuild for a partially covered retirement:
    /// determine every affected member from retained facts, detach old
    /// entries before returns, then reattach surviving siblings returns
    /// before entries. A detach failure aborts before any reattach — a
    /// maybe-live old link must never overlap a replacement, and the
    /// failed members stay quarantined through the existing
    /// [`attachment_admission_for`] refusal. Reattach evidence is per member:
    /// only fully paired survivors count as multi-attached.
    pub(super) fn rebuild_affected_groups(
        &mut self,
        requested: &BTreeSet<u32>,
        affected: &BTreeSet<u32>,
        excluded: &BTreeSet<u32>,
    ) -> Result<DetachOutcome> {
        let mut survivors = Vec::new();
        let mut missing = Vec::new();
        for member in affected.difference(requested) {
            match self.retained_static.get(member) {
                Some(target) => survivors.push(target.clone()),
                None => missing.push(*member),
            }
        }
        // A′ rebuild rule: a survivor retained semantic over a set
        // count-only switch refuses its reattach instead of silently
        // running count-only. Downgraded (descriptor 0) survivors stay
        // admitted; objects without the switch skip the check like the
        // attach gate. Refused survivors join the rebuild failures
        // below; their links still detach with the group.
        let mut switch_refused: Vec<(u32, String)> = Vec::new();
        {
            let gate: Option<Array<_, u32>> = self
                .ebpf
                .map("SLOT_COUNT_ONLY")
                .and_then(|map| Array::try_from(map).ok());
            if let Some(gate) = gate {
                for target in &survivors {
                    if target.slot.descriptor_index == 0 {
                        continue;
                    }
                    match gate.get(&target.slot.index, 0) {
                        Ok(0) => {}
                        Ok(_) => switch_refused.push((
                            target.slot.index,
                            format!(
                                "slot {} refused: count-only switch is set for a semantic reattach",
                                target.slot.index
                            ),
                        )),
                        Err(error) => switch_refused.push((
                            target.slot.index,
                            format!(
                                "slot {} refused: cannot read its count-only switch: {error:#}",
                                target.slot.index
                            ),
                        )),
                    }
                }
            }
        }
        if !switch_refused.is_empty() {
            let refused: BTreeSet<u32> = switch_refused.iter().map(|(index, _)| *index).collect();
            survivors.retain(|target| !refused.contains(&target.slot.index));
        }
        // Regroup and resolve program fds before the first link mutation:
        // a failure here leaves every old link untouched.
        let regrouped: Vec<Slot> = survivors.iter().map(|target| target.slot.clone()).collect();
        if !regrouped.is_empty() {
            self.require_return_probe_admission()?;
        }
        // Surviving siblings' hooks go live again here: the rebuild counts
        // as an attach for pause thread-birth dating.
        let _attach_window =
            (!regrouped.is_empty()).then(crate::discovery::pause::hook_attach_window);
        #[cfg(test)]
        if !regrouped.is_empty() {
            crate::first_use_probe::unsupported_rebuild();
        }
        let targets: BTreeMap<u32, (PathBuf, ElfAbi)> = survivors
            .iter()
            .map(|target| (target.slot.index, (target.path.clone(), target.abi)))
            .collect();
        let groups = group_static_slots_with_roots(
            &regrouped,
            self.policy,
            self.embedded_flavor.unsafe_present,
            &targets,
            StaticRoots::Detailed,
            None,
            self.journal,
            self.key_sizes,
        )
        .expect("every selected Detailed target has retained pinned facts");
        let rebuilt_groups = affected_group_count(&self.links, affected);
        // Per-group returns (spec §8.6, like the multi path above):
        // rebuilt length groups need the length return FD, so collect
        // every group's own return program instead of one session-wide
        // name.
        let mut programs: BTreeSet<&'static str> =
            groups.iter().map(|group| group.entry_program).collect();
        programs.extend(groups.iter().map(|group| group.return_program));
        let mut prog_fds = BTreeMap::new();
        for program in programs {
            prog_fds.insert(program, multi_prog_fd(&mut self.ebpf, program)?);
        }
        self.pid_pairs.invalidate(affected);
        let detached = self.detach_links_with_ended(
            |link| match link {
                RegisteredLink::MultiUProbe { slots, .. } => {
                    slots.iter().any(|slot| affected.contains(slot))
                }
                _ => link.slots().iter().any(|slot| requested.contains(slot)),
            },
            None,
            excluded,
        );
        self.global_retirements.select_retained(&survivors);
        detached?;
        prune_linkless_retained(&mut self.retained_static, &self.links);
        let continuity_baseline = match static_attachment_baseline_with(
            self,
            Session::pid_attach_baseline,
            Session::mutation_stopped,
        ) {
            Ok(baseline) => baseline,
            Err(error) => {
                let report = refused_group_rebuild(
                    affected.difference(requested).copied(),
                    rebuilt_groups,
                    &error.to_string(),
                );
                self.attach_failures
                    .extend(report.rebuild_failures.iter().cloned());
                return Ok(report);
            }
        };
        let pid = multi_link_pid(self.uprobe_scope);
        let (bundles, outcome) = reattach_rebuilt_groups_observed_with(
            &groups,
            |_| monotonic_ns(),
            |program, path, slice, is_return| {
                let prog_fd = prog_fds
                    .get(program)
                    .copied()
                    .expect("every rebuilt side pre-resolved its program fd");
                let (offsets, cookies): (Vec<u64>, Vec<u64>) = slice.iter().copied().unzip();
                pid_continuity::NativeAttempt::run(pid_continuity::comparable_monotonic_ns, || {
                    attach_group(prog_fd, pid, path, &offsets, &cookies, is_return)
                })
            },
            // Closing the owned fds detaches the rolled-back links.
            drop,
        );
        publish_kept_multi_bundles(
            &mut self.links,
            &mut self.retained_static,
            bundles,
            &survivors,
            &mut self.pid_pairs,
        );
        let AttachOutcome {
            successful,
            failures: mut rebuild_failures,
            completed: recompleted,
            continuity_rounds,
            exhausted: _,
            exhausted_slots: _,
            exhausted_enfile: _,
        } = outcome;
        let current_sides = self.current_static_sides();
        self.pid_pairs.seal(
            &continuity_rounds,
            continuity_baseline,
            self.pid_lifecycle
                .as_ref()
                .and_then(|tap| tap.facts().ok())
                .map(|facts| facts.fault_serial),
            &self.links,
            &current_sides,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        self.global_retirements.seal(
            &continuity_rounds,
            &self.links,
            &current_sides,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        self.successful_static.extend(successful);
        for member in missing {
            rebuild_failures.push((
                member,
                format!(
                    "slot {member} was not reattached: \
                     no retained attach facts for a live group member"
                ),
            ));
        }
        for (index, reason) in switch_refused {
            rebuild_failures.push((index, reason));
        }
        self.attach_failures
            .extend(rebuild_failures.iter().cloned());
        prune_linkless_retained(&mut self.retained_static, &self.links);
        Ok(DetachOutcome {
            pending: None,
            recompleted,
            rebuild_failures,
            rebuilt_groups,
        })
    }

    /// Detach every event/map producer while keeping the maps and ring reader
    /// available for a best-effort terminal drain and snapshot. Entry probes
    /// go first so fewer calls are stranded before the return probes are
    /// removed last. Kernel detach does not wait for callbacks already running
    /// on another CPU; callers must not claim that the terminal drain is final.
    pub fn detach_producers(&mut self) -> Result<()> {
        self.detach_producers_driven(|| false, &mut *crate::sink::bounded_stderr_writer())
    }

    /// Submit this Session's original producer ownership once, without
    /// waiting for native close. Maps, readers and targets remain in Session.
    /// Prior live submissions stay in the same worker and cumulative receipt.
    pub(crate) fn begin_owned_producer_detach(&mut self) -> Result<()> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "terminal handoff waits for the original native retirement disposition"
        );
        match self.producer_detach {
            OwnedProducerDetach::Pending { .. } | OwnedProducerDetach::Complete => return Ok(()),
            OwnedProducerDetach::Unproved => bail!("producer detach ownership remains unproven"),
            OwnedProducerDetach::NotStarted => {}
        }
        // Mark terminal before any fallible transfer, so missing/partial
        // ownership never reopens attachment or mints an empty success later.
        self.producer_detach = OwnedProducerDetach::Unproved;
        if let Some(selected) = &self.native_selection {
            self.stop_gate.request_stop();
            self.image_coverage.fail();
            if let Err(error) = selected.close() {
                // Terminal failure cannot skip transfer of already owned links.
                self.record_global_detach_failure(format!(
                    "closing selected native admission: {error:#}"
                ));
            }
        }
        invalidate_pid_session(&mut self.pid_pairs, self.pid_lifecycle.as_ref());
        // No owner proof may survive retirement of the continuity hooks.
        self.image_coverage.fail();
        let started = std::time::Instant::now();
        let worker = self.take_cleanup_worker()?;
        let had_work = !self.links.is_empty()
            || self.instance.hook_link_count() != 0
            || worker.has_submissions();
        let leases = Arc::new(
            self.retained_static
                .values()
                .filter_map(RetainedStaticTarget::retirement_lease)
                .collect(),
        );
        worker.begin_terminal();
        let failures = submit_terminal_ownership(&worker, leases, |family| {
            self.take_terminal_ownership(family)
        });
        for failure in failures {
            self.record_global_detach_failure(failure);
        }
        self.producer_detach = OwnedProducerDetach::Pending {
            worker,
            started,
            had_work,
            progress: cleanup_worker::DetachPollPrinter::new(),
        };
        Ok(())
    }

    pub(super) fn take_terminal_ownership(
        &mut self,
        family: TerminalProducerFamily,
    ) -> Vec<Result<(OwnedLink, ProducerProgram)>> {
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        match family {
            TerminalProducerFamily::Registered => {
                let mut outcomes = Vec::new();
                for link in std::mem::take(&mut *self.links) {
                    let producer = link.producer();
                    let slots: Vec<u32> = link.slots().to_vec();
                    match take_owned_links(&mut self.ebpf, link) {
                        Ok(links) => {
                            // Only a take that yields owned handles submits
                            // the link: failed or empty takes prove nothing
                            // for the deferred mint gate.
                            if !links.is_empty() {
                                self.submitted_terminal_slots.extend(slots);
                            }
                            outcomes.extend(links.into_iter().map(|link| {
                                Ok((
                                    counter_banks::retain_link(link, keepalive.as_ref()),
                                    producer,
                                ))
                            }))
                        }
                        Err(error) => outcomes.push(Err(error)),
                    }
                }
                outcomes
            }
            TerminalProducerFamily::InstanceHooks => self
                .instance
                .take_owned_hooks(&mut self.ebpf)
                .into_iter()
                .map(|outcome| {
                    outcome.map(|(link, producer)| {
                        (
                            counter_banks::retain_link(link, keepalive.as_ref()),
                            producer,
                        )
                    })
                })
                .collect(),
        }
    }

    /// Drive only the original owned job. A second signal returns its typed
    /// interruption without a foreground close/join. Neither that result nor
    /// a failed transfer can later be promoted by observing empty links.
    pub(crate) fn finish_owned_producer_detach_driven(
        &mut self,
        second_signal: impl Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        let failures = self.detach_failures.len();
        let outcome = self.producer_detach.drive(
            &mut self.detach_failures,
            &mut self.producers_detached,
            &mut self.detach_wall_ms,
            second_signal,
            out,
        );
        self.quarantine_worker_failures(failures);
        outcome
    }

    /// Non-consuming reap of the owned producer detach over this
    /// Session's exact detach fields. `Pending` keeps the SAME worker;
    /// only a joined receipt settles the Session.
    pub(crate) fn poll_owned_producer_detach(
        &mut self,
        out: &mut dyn std::io::Write,
    ) -> Result<ProducerDetachProgress> {
        let failures = self.detach_failures.len();
        let outcome = self.producer_detach.poll(
            &mut self.detach_failures,
            &mut self.producers_detached,
            &mut self.detach_wall_ms,
            out,
        );
        self.quarantine_worker_failures(failures);
        outcome
    }

    /// Quarantines globally under the first failure the detach worker
    /// added past `before`: worker failures are unattributed, so they
    /// keep the session-wide refusal.
    pub(super) fn quarantine_worker_failures(&mut self, before: usize) {
        if let Some(reason) = self.detach_failures.get(before).cloned() {
            self.quarantine_units(vec![DetachQuarantine::Global], &reason);
        }
    }

    /// Existing one-step callers submit and then drive that exact job.
    pub(crate) fn detach_producers_driven(
        &mut self,
        second_signal: impl Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        self.begin_owned_producer_detach()?;
        self.finish_owned_producer_detach_driven(second_signal, out)
    }

    /// Mint the native-owned terminal completion after the terminal
    /// sequence. Gates, in order: no prior destructive mint failure (a
    /// poisoned Session refuses before its poll, consuming nothing
    /// further), the producer detach worker joined (Complete, never an
    /// observed empty link set), the stop gate still proves Q, and every
    /// deferred group slot proven terminally submitted — all enforced
    /// fail-fast before the terminal poll, so a refused mint
    /// consumes nothing — then the selected gate (when present) reads
    /// back TERMINAL, one explicitly bounded terminal EVENTS poll runs,
    /// its known drain failures (backlog past the bound, reserved-but-
    /// uncommitted head) refuse before the scrub — so a failing scrub can
    /// neither run on doomed evidence nor preempt the by-name diagnostic
    /// — and the OBJECT_START scrub completes. The end adjudication
    /// re-checks the join gates with the post-poll Q read as defense in
    /// depth. Any post-poll failure poisons the mint: the poll ate a
    /// prefix a retry can never see again, so the refused Session can
    /// never mint afterwards. No partial completion exists.
    pub(crate) fn mint_native_completion(&mut self) -> Result<SessionNativeCompletion> {
        self.native_completion_mint.admit()?;
        let detach_complete = matches!(self.producer_detach, OwnedProducerDetach::Complete);
        let quiescent = self.stop_gate.quiescent();
        // Fail fast before the terminal poll consumes anything: a refused
        // mint must leave the backlog whole, or a retry could mint over
        // the split the refusal ate. (The selected gate below already
        // refuses fail-fast the same way.)
        SessionNativeCompletion::join_gates(detach_complete, quiescent)?;
        if !deferred_slots_proven(&self.deferred_group_slots, &self.submitted_terminal_slots) {
            bail!(
                "native completion unproved: deferred group slots were not all terminally submitted"
            );
        }
        let selected_terminal = match &self.native_selection {
            Some(selected) => {
                selected.require_terminal()?;
                true
            }
            None => false,
        };
        self.ensure_events_consumer()?;
        let verdict = {
            let consumer = self
                .events_consumer
                .as_mut()
                .context("retained EVENTS consumer vanished after creation")?;
            terminal_poll_verdict(consumer)
        };
        // Reject known drain failures BEFORE scrubbing: the verdict
        // already proves the mint cannot join. The refusal poisons the
        // mint — the poll consumed a prefix no retry can recover — and
        // the by-name diagnostic survives, never preempted by a scrub
        // that must not run on doomed evidence.
        SessionNativeCompletion::refuse_drain_verdict(verdict.backlog, verdict.head_pending)
            .inspect_err(|_| self.native_completion_mint.record_destructive_failure())?;
        let scrubbed_objects = object_stop::scrub_after_quiescence(&mut self.ebpf, &self.stop_gate)
            .inspect_err(|_| self.native_completion_mint.record_destructive_failure())
            .context("scrubbing object START for native completion")?;
        let completion = SessionNativeCompletion::from_joined_evidence(
            detach_complete,
            quiescent && self.stop_gate.quiescent(),
            verdict.backlog,
            verdict.head_pending,
            verdict.terminal_events,
            verdict.terminal_malformed,
            scrubbed_objects,
            self.detach_wall_ms,
            selected_terminal,
            self.events_domain.id(),
        );
        // The end adjudication re-checks the join gates with the post-poll
        // Q read: a refusal here still follows a consuming poll, so it
        // poisons the mint like any destructive failure.
        completion.inspect_err(|_| self.native_completion_mint.record_destructive_failure())
    }

    pub(super) fn take_cleanup_worker(&mut self) -> Result<CleanupWorker> {
        self.cleanup_worker
            .take()
            .context("the prestarted cleanup worker has already been consumed")
    }

    /// Retired slots whose probes are provably gone: the Multi backend,
    /// no owned link covers them, no retained static target or group
    /// deferral names them, no native retirement is pending or
    /// uncertain, and no detach quarantine refuses them. Singles never
    /// clears: it retires logically and closes links only at the
    /// terminal detach.
    pub(crate) fn revival_detached(&self, retired: &BTreeSet<usize>) -> BTreeSet<u32> {
        let blocked = self.backend != AttachBackend::Multi
            || self.native_retirement.blocking()
            || !self.deferred_group_slots.is_empty();
        revival_detached_from(
            &self.links,
            &self.retained_static,
            &self.detach_quarantine,
            blocked,
            retired,
        )
    }

    /// Whether a detached slot's counts are final and nothing is in
    /// flight: its STATS entered equals returned on every CPU and no
    /// START or OBJECT_START row names it. Any map failure reads as
    /// unfinalized: finality needs proof, not absence of evidence.
    pub(crate) fn revival_finalized(&self, slot: u32) -> bool {
        let stats: PerCpuArray<_, p11scope_ebpf_common::SlotStats> = match self.ebpf.map("STATS") {
            Some(map) => match PerCpuArray::try_from(map) {
                Ok(stats) => stats,
                Err(_) => return false,
            },
            None => return false,
        };
        let per_cpu = match stats.get(&slot, 0) {
            Ok(per_cpu) => per_cpu,
            Err(_) => return false,
        };
        let mut entered = 0u64;
        let mut returned = 0u64;
        for cpu in per_cpu.iter() {
            entered = entered.saturating_add(cpu.entered);
            returned = returned.saturating_add(cpu.returned);
        }
        if entered != returned {
            return false;
        }
        !start_rows_name_slot(&self.ebpf, slot) && !object_start_rows_name_slot(&self.ebpf, slot)
    }

    /// Quarantines attach units under one detach reason: the first reason
    /// per unit wins, so a unit's refusal names the failure that
    /// quarantined it.
    pub(super) fn quarantine_units(&mut self, keys: Vec<DetachQuarantine>, reason: &str) {
        quarantine_units_into(
            &mut self.detach_quarantine,
            &mut self.quarantine_reasons,
            keys,
            reason,
        );
    }

    /// Records one detach failure's message and quarantines its attach
    /// units under it.
    pub(super) fn record_detach_failure(&mut self, keys: Vec<DetachQuarantine>, message: String) {
        record_detach_quarantine(
            &mut self.detach_quarantine,
            &mut self.quarantine_reasons,
            &mut self.detach_failures,
            keys,
            message,
        );
    }

    /// Records an unattributed detach failure (terminal transfer, worker
    /// drive): the message plus a global quarantine.
    pub(super) fn record_global_detach_failure(&mut self, message: String) {
        self.record_detach_failure(vec![DetachQuarantine::Global], message);
    }
}
