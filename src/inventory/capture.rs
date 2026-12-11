//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The native usage lane of `p11scope inventory` (Task 6 C5.1): the loop
//! adapter that owns the Inventory capture facade, services it between
//! scan passes, stages every native batch through the coordinator, and
//! drives the bounded stop.
//!
//! The order is the C3/C4 contract (`task6-c5-plan.md` §1 C5.1):
//!
//! 1. Startup: `begin_capture_coverage(scope)`, then an empty-delta
//!    `extend` that activates the lifecycle roots before the first scan,
//!    then `note_extend_receipt`. The activating receipt carries
//!    `exec_coverage`, so it is forwarded before any native batch of its
//!    domain is staged.
//! 2. Each pass: `now` read before collection, `scan_pass` with the capture
//!    as the native identity, `take_target_delta` behind the previous
//!    receipt's deferred backlog, a bounded `extend`, `note_extend_receipt`,
//!    `service_discovery` → `stage_native(Lifecycle)` in drain order (never
//!    rebuilt), `read_witnesses` → `stage_native(Witness)`, then the caller
//!    commits and emits the pass and native events.
//! 3. Between passes: a service tick drains one discovery quantum and stages
//!    it at once.
//! 4. Stop: at least one full pass after activation; the terminal read is
//!    staged before `end_capture_coverage`; `begin_stop`; discovery serviced
//!    until a complete drain while retirement is polled; reads until a
//!    count-refresh sweep completes without gaps (the terminal refresh:
//!    every witnessed row's final count, still unsettled); `Finish{domain}`;
//!    the caller commits and writes the final sinks.
//! 5. A retirement that misses its budget reads `retirement: unsettled` with
//!    a gap; the capture is dropped after the output (the documented
//!    blocking reclamation path).
//!
//! Settlement (ruling D3): Inventory has no stop gate, so a native run's
//! settlement is always `unsettled` — a call in flight at stop may leave no
//! row. Witnesses are positive facts and survive stop.
//!
//! Backend (C5.11, owner directive "kernel tiers"): `--attach-backend
//! auto` attaches the usage entries as uprobe-multi groups wherever a
//! functional probe proves the kernel links one — a capability probe, never
//! the kernel version, so distribution backports take the fast path; under
//! `--pid` the probe must also prove the kernel pid filter covers every
//! thread (the groups name the target, plus the in-BPF guard). Otherwise
//! (5.15, or a kernel whose pid filter is thread-exact), or when the
//! Multi preparation fails, the whole capture runs Singles. The choice is
//! made before anything loads, so no observation precedes it and no fresh
//! object is ever presented as a fallback. `multi` and `singles` force
//! one (forced Multi surfaces the refusal). Every native document
//! discloses the mechanism and any fallback reason.

use crate::attach::capture::{
    CaptureScope, CaptureScopeCoverage, CaptureTargets, CleanupSummary, CookieQuery,
    DiscoveryBatch, ExtendReceipt, ExtendWindow, InfoBatch, InfoTeardown, InventoryCapture,
    MapperEstimate, NativeDomainId, ReadWindow, RetiredCapture, RetiringCapture, ScopeCustody,
    WitnessBatch, default_caller_budget,
};
use crate::attach::{AttachBackend, BackendSelection};
use crate::discovery::caller_registry::{CallerEvent, ProcessSource, UnknownReason, now_ns};
use crate::discovery::engine::inventory::image_guard::ImageAcquisition;
use crate::discovery::engine::inventory_coordinator::{
    InventoryCoordinator, NativeBatch, NativeReceipt, PassReport, ReceiptKind,
};
use crate::discovery::identity::RetainedInventoryTarget;
use crate::discovery::inventory_attach_set::{AttachEndpoint, AttachObjectId, TargetDelta};
use crate::discovery::native_binding::{BoundImage, NativeIdentity, ScanOnlyIdentity};
use crate::inspect_system::Catalog;
use crate::inspect_system::inventory_cgroup::CgroupCollection;
use crate::process::PidPin;
use crate::scope::inventory_cgroup::{CollectionControl, CollectionProgress};
use anyhow::{Result, anyhow};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// The per-pass and per-tick windows (ruling D9: provisional until the M1
/// and M5 measurements re-ratify them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LaneWindows {
    /// Attach attempts per pass, and the pass's attach budget, on the
    /// Singles backend (old kernels: this quantum is unchanged).
    pub extend_entries: usize,
    pub extend_budget: Duration,
    /// The same quantum on the Multi backend: the endpoint ceiling, so the
    /// 4 s wall budget binds instead of the entry count (v0.8.0 attach
    /// cadence: measured 19-45 us/site at 1-5 mappers, ~1.8 s for the
    /// 20167-endpoint desktop demand, well inside the wall; OD29 raise).
    pub multi_extend_entries: usize,
    pub multi_extend_budget: Duration,
    /// Attach attempts per inter-pass/collection tick, and the tick's
    /// attach budget, on Singles: ticks drain the deferred backlog in
    /// small bounded quanta without regressing loop tick time (10 ms,
    /// one SERVICE_TICK, plus one single-entry attach; the entry bound
    /// is a safety cap, the wall binds).
    pub tick_extend_entries: usize,
    pub tick_extend_budget: Duration,
    /// The same tick quantum on Multi: up to 1024 entries of admission
    /// within 10 ms, then whole links with the deadline checked only
    /// between them — the first link always starts once admission
    /// finishes in time, so a tick costs admission plus one link (8-96
    /// sites sized near the 200 ms link target: about 22 ms at
    /// 227 us/site, about 190 ms in the harsh ~2 ms/site regime).
    pub multi_tick_extend_entries: usize,
    pub multi_tick_extend_budget: Duration,
    /// CALLER_USE rows per witness read, and its budget.
    pub witness_rows: usize,
    pub witness_budget: Duration,
    /// Lifecycle records per discovery quantum, and its budget.
    pub discovery_records: usize,
    pub discovery_budget: Duration,
    /// Discovery quanta one pass may stage before it moves on (the ticks
    /// between passes take the rest).
    pub pass_quanta: usize,
    /// How long stop waits for the probes to detach before it reads
    /// `retirement: unsettled`: the base, plus the backend's share for
    /// every kernel link it must close ([`RetirementLoad`]), up to the cap.
    /// The shares are upper bounds of a measured close, keyed by the
    /// backend the capability probe chose (never by kernel version): a
    /// close that finishes early ends the wait at once, so only an
    /// under-estimate costs (a false `unsettled`).
    /// The pre-output wait is at most `retirement_cap` (R-C51-4: about
    /// 10 s, so a supervisor's grace — k8s 30 s, systemd 90 s — always
    /// sees the report); the rest of the detach runs after it.
    pub retirement_base: Duration,
    /// How long stop keeps draining the lifecycle ring before its terminal
    /// read, and then keeps reading for a terminal CALLER_USE sweep to
    /// complete (a read that stops mid-sweep proves no clean instant).
    pub terminal_sweep_budget: Duration,
    /// Singles: one close per link, each waiting on its own kernel grace
    /// periods (C5.11 measurements: 18 ms on 5.15, 32-35 ms idle on 6.12
    /// and 7.x, 50-95 ms on a loaded 7.0 host).
    pub retirement_per_link: Duration,
    /// Multi: one close per group link, one grace period each (5-57 ms
    /// measured for a 64-offset group) ...
    pub retirement_per_group_link: Duration,
    /// ... plus each member's per-mm unregister walk (0.5-6 ms measured
    /// per offset with up to 500 processes mapping the provider).
    pub retirement_per_group_endpoint: Duration,
    pub retirement_cap: Duration,
    /// Lifecycle records the lane may hold, drained but not yet staged,
    /// while a pass's collection runs (C5.7). A strict bound: each quantum
    /// is capped at the room left, and at the bound the collection ticks
    /// stop draining; the ring keeps the rest, and what it cannot hold is
    /// counted lost by the kernel, never dropped here.
    pub held_records: usize,
    /// Discovery quanta (batch shells) the lane may hold alongside those
    /// records. An empty quantum charges zero records but its shell still
    /// costs memory, so without this bound a quiet capture's slow
    /// collection would hold one more batch per tick without end (Sol
    /// F4). Twice the record bound: record-carrying quanta number at most
    /// `held_records` — each holds at least one record — so a record flow
    /// still fills the record bound first; only zero-record-dominated
    /// ticks stop here, under the same posture (the ring keeps the rest,
    /// and what it cannot hold is counted lost by the kernel, never
    /// dropped here). Staging with the pass frees both bounds.
    pub held_batches: usize,
}

/// The longest stop waits for the probes to detach before it writes the
/// report (R-C51-4). Past it the report reads `retirement: unsettled` and
/// the detach finishes after the report, interruptible by a further stop
/// once one was already counted.
pub(crate) const PRE_OUTPUT_RETIREMENT_WAIT: Duration = Duration::from_secs(10);

impl LaneWindows {
    pub(crate) const PROVISIONAL: Self = Self {
        extend_entries: 512,
        extend_budget: Duration::from_millis(250),
        multi_extend_entries: 32768,
        multi_extend_budget: Duration::from_secs(4),
        tick_extend_entries: 64,
        tick_extend_budget: Duration::from_millis(10),
        multi_tick_extend_entries: 1024,
        multi_tick_extend_budget: Duration::from_millis(10),
        witness_rows: 8192,
        witness_budget: Duration::from_millis(100),
        discovery_records: 256,
        discovery_budget: Duration::from_millis(10),
        pass_quanta: 64,
        retirement_base: Duration::from_secs(5),
        terminal_sweep_budget: Duration::from_millis(500),
        retirement_per_link: Duration::from_millis(150),
        retirement_per_group_link: Duration::from_millis(100),
        retirement_per_group_endpoint: Duration::from_millis(10),
        retirement_cap: PRE_OUTPUT_RETIREMENT_WAIT,
        // 32,768 records of 920 B: at most about 29 MiB of user memory
        // (strict, allocated only as records arrive), over 16 s of a
        // 1,000 execs/s host (two records per short-lived exec) behind
        // one collection or the startup drain. Sized from a measured
        // startup under heavy churn: about 28,400 records arrived before
        // the first pass (8,192 held + 2,259 in the 2 MiB ring + 17,977
        // lost); with the 8 MiB ring (~9,100 records) this keeps about
        // 1.5x margin. This userspace bound is separate from the kernel
        // lifecycle ring: the ring keeps what this bound cannot hold, and
        // what it cannot hold is counted lost by the kernel.
        held_records: 32_768,
        // 65,536 batch shells (each about a hundred bytes: two stamps,
        // flags, and an empty record vector): at most about 6.6 MiB
        // beside the record bound, however long the collection runs.
        held_batches: 65_536,
    };

    /// The stop's retirement budget for `load`.
    pub(crate) fn retirement_budget(&self, load: RetirementLoad) -> Duration {
        let times = |share: Duration, count: usize| {
            u32::try_from(count)
                .ok()
                .and_then(|count| share.checked_mul(count))
                .unwrap_or(self.retirement_cap)
        };
        let share = match load.backend {
            AttachBackend::Singles => times(self.retirement_per_link, load.links),
            AttachBackend::Multi => times(self.retirement_per_group_link, load.links)
                .saturating_add(times(self.retirement_per_group_endpoint, load.endpoints)),
        };
        self.retirement_base
            .saturating_add(share)
            .min(self.retirement_cap)
    }

    /// One pass's attach window on `backend`: the Singles quantum is
    /// the provisional 512 entries / 250 ms; the Multi quantum is the
    /// endpoint ceiling / 4 s, so the wall budget binds instead of the
    /// entry count (a busy desktop's 20167-endpoint demand attaches in
    /// ~1.8 s measured, well inside the wall).
    fn extend_for(&self, backend: AttachBackend) -> ExtendWindow {
        let (entries, budget) = match backend {
            AttachBackend::Multi => (self.multi_extend_entries, self.multi_extend_budget),
            AttachBackend::Singles => (self.extend_entries, self.extend_budget),
        };
        ExtendWindow::new(entries, Instant::now() + budget)
            .expect("the provisional extend window is positive")
    }

    /// One tick's attach window on `backend` (v0.8.0 cadence): a small
    /// bounded quantum (Singles 64 / 10 ms, Multi 1024 / 10 ms) so
    /// inter-pass and collection ticks drain the deferred backlog. The
    /// window bounds admission; the first attach past it (one Singles
    /// entry, one Multi link) always starts, so a Multi tick costs
    /// admission plus one link, not 10 ms flat.
    fn extend_for_tick(&self, backend: AttachBackend) -> ExtendWindow {
        let (entries, budget) = match backend {
            AttachBackend::Multi => (
                self.multi_tick_extend_entries,
                self.multi_tick_extend_budget,
            ),
            AttachBackend::Singles => (self.tick_extend_entries, self.tick_extend_budget),
        };
        ExtendWindow::new(entries, Instant::now() + budget)
            .expect("the provisional tick extend window is positive")
    }

    fn witness(&self) -> ReadWindow {
        ReadWindow::new(self.witness_rows, Instant::now() + self.witness_budget)
            .expect("the provisional witness window is positive")
    }

    fn discovery(&self) -> ReadWindow {
        self.discovery_at_most(self.discovery_records)
    }

    /// Keymeta Task 7 (spec §17.4): an INFO window for the stop's
    /// terminal cut — the normal discovery shape clamped to the
    /// retirement deadline, so the cut never starts a fresh window
    /// past the stop budget.
    fn info_stop(&self, stop_deadline: Instant) -> ReadWindow {
        ReadWindow::new(
            self.discovery_records,
            (Instant::now() + self.discovery_budget).min(stop_deadline),
        )
        .expect("the provisional discovery window is positive")
    }

    /// A discovery window of at most `records` (at least one) records.
    fn discovery_at_most(&self, records: usize) -> ReadWindow {
        ReadWindow::new(
            self.discovery_records.min(records).max(1),
            Instant::now() + self.discovery_budget,
        )
        .expect("the provisional discovery window is positive")
    }
}

/// What a stop must close: every kernel link the capture holds (lifecycle
/// roots included) on its backend, and the endpoints in them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RetirementLoad {
    pub backend: AttachBackend,
    pub links: usize,
    pub endpoints: usize,
}

/// The service tick between passes (plan §1 C5.1 invariant 3) and while
/// a pass's collection runs on its worker thread (C5.7, ruling D8).
pub(crate) const SERVICE_TICK: Duration = Duration::from_millis(10);

/// The native lane's attach backend and how it was chosen (disclosed in
/// every native document, like the classic `evidence.attach_mechanisms`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaneBackend {
    pub selection: BackendSelection,
    pub backend: AttachBackend,
    /// Why `auto` runs Singles: the functional probe (or, under PID
    /// scope, the pid-filter probe) or the Multi preparation failed.
    pub fallback: Option<String>,
    /// How the kernel keeps other processes out of a PID-scoped capture.
    pub scope_filter: ScopeFilter,
}

/// What restricts the entry probes to the scope, besides `scope_auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeFilter {
    /// System scope: every process is in scope.
    None,
    /// PID scope, Singles: each perf event is bound to the target's task
    /// (`OneProcess`), plus the in-BPF PID_FILTER guard.
    PerfTaskAndBpf,
    /// PID scope, Multi: each group names the target (the proven kernel
    /// uprobe-multi pid filter), plus the in-BPF PID_FILTER guard.
    KernelPidAndBpf,
    /// Cgroup scope: all-process links plus the frozen retained-root filter.
    BpfCgroup,
}

impl ScopeFilter {
    pub(crate) fn label(self) -> Option<&'static str> {
        match self {
            ScopeFilter::None => None,
            ScopeFilter::PerfTaskAndBpf => Some("perf-task+bpf"),
            ScopeFilter::KernelPidAndBpf => Some("kernel-pid+bpf"),
            ScopeFilter::BpfCgroup => Some("bpf-cgroup"),
        }
    }
}

impl LaneBackend {
    /// The mechanism label, as the classic `attach_mechanisms` spells it.
    pub(crate) fn mechanism(&self) -> &'static str {
        match self.backend {
            AttachBackend::Multi => "uprobe-multi",
            AttachBackend::Singles => "per-offset",
        }
    }

    pub(crate) fn selection_label(&self) -> &'static str {
        match self.selection {
            BackendSelection::Auto => "auto",
            BackendSelection::Multi => "multi",
            BackendSelection::Singles => "singles",
        }
    }

    /// A forced Singles capture (the scripted lanes' default).
    pub(crate) fn singles() -> Self {
        Self {
            selection: BackendSelection::Singles,
            backend: AttachBackend::Singles,
            fallback: None,
            scope_filter: ScopeFilter::None,
        }
    }
}

/// After required host admission, picks the scoped backend and prepares it
/// before capture object loads (session granularity, the classic rule).
/// This selector alone grants no host proof. `probe` links a uprobe-multi
/// probe once (the capability check: no kernel-version policy); `prepare`
/// builds the capture on one backend.
///
/// - `singles`: Singles, never probed.
/// - `multi`: Multi, or the probe's refusal as an error (never a fallback).
/// - `auto`: Multi when the probe links, else Singles with the probe's
///   reason; a failed Multi preparation is retried once on Singles with
///   its reason.
pub(crate) fn prepare_on_backend<T>(
    selection: BackendSelection,
    probe: impl FnOnce() -> std::result::Result<(), String>,
    mut prepare: impl FnMut(AttachBackend) -> Result<T>,
) -> Result<(T, LaneBackend)> {
    let chosen = |backend, fallback| LaneBackend {
        selection,
        backend,
        fallback,
        scope_filter: ScopeFilter::None,
    };
    match selection {
        BackendSelection::Singles => Ok((
            prepare(AttachBackend::Singles)?,
            chosen(AttachBackend::Singles, None),
        )),
        BackendSelection::Multi => {
            probe().map_err(|reason| {
                anyhow!("--attach-backend multi: uprobe-multi is unavailable: {reason}")
            })?;
            Ok((
                prepare(AttachBackend::Multi)?,
                chosen(AttachBackend::Multi, None),
            ))
        }
        BackendSelection::Auto => {
            let reason = match probe() {
                Err(reason) => format!("the uprobe-multi functional probe failed: {reason}"),
                Ok(()) => match prepare(AttachBackend::Multi) {
                    Ok(capture) => return Ok((capture, chosen(AttachBackend::Multi, None))),
                    Err(error)
                        if error
                            .downcast_ref::<crate::attach::MultiHostRefusal>()
                            .is_some() =>
                    {
                        return Err(error);
                    }
                    Err(error) => format!("the uprobe-multi preparation failed: {error:#}"),
                },
            };
            let capture = prepare(AttachBackend::Singles)
                .map_err(|error| error.context(format!("after Multi fallback ({reason})")))?;
            Ok((capture, chosen(AttachBackend::Singles, Some(reason))))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MultiScopeProbe {
    General,
    PidFilter,
}

/// The facade's backend selection with its retained scope carried through
/// every attempt. Cgroup uses the general probe and never becomes System on
/// retry; only PID links need the functional kernel PID-filter probe.
fn prepare_scoped_on_backend<T>(
    host: crate::attach::MultiHostVerdict,
    selection: BackendSelection,
    scope: &CaptureScope,
    mut probe: impl FnMut(MultiScopeProbe) -> std::result::Result<(), String>,
    mut prepare: impl FnMut(CaptureScope, AttachBackend) -> Result<T>,
) -> Result<(T, LaneBackend)> {
    let _host = host?;
    let coverage = scope.scope_coverage();
    let probe_kind = match coverage {
        CaptureScopeCoverage::Pid(_) => MultiScopeProbe::PidFilter,
        CaptureScopeCoverage::System | CaptureScopeCoverage::Cgroup => MultiScopeProbe::General,
    };
    let (capture, mut backend) = prepare_on_backend(
        selection,
        || probe(probe_kind),
        |backend| prepare(scope.clone_for_prepare()?, backend),
    )?;
    backend.scope_filter = match (coverage, backend.backend) {
        (CaptureScopeCoverage::System, _) => ScopeFilter::None,
        (CaptureScopeCoverage::Cgroup, _) => ScopeFilter::BpfCgroup,
        (CaptureScopeCoverage::Pid(_), AttachBackend::Multi) => ScopeFilter::KernelPidAndBpf,
        (CaptureScopeCoverage::Pid(_), AttachBackend::Singles) => ScopeFilter::PerfTaskAndBpf,
    };
    Ok((capture, backend))
}

/// The production functional probe ([`crate::attach::multi_functional_probe`],
/// shared with the classic session's backend selection).
pub(crate) use crate::attach::multi_functional_probe;

/// The facade operations the lane drives: the real capture in production,
/// a scripted lane in the call-order tests. Every method is the facade's
/// own; `begin_stop` and `poll_retirement` hide the typestate moves.
pub(crate) trait CaptureLane<Pin>: NativeIdentity<Pin> {
    fn domain(&self) -> NativeDomainId;

    /// The lane's native image-acquisition handle while its capture
    /// is active: the pass loop threads it into commit polls and
    /// ticks for the duration of each call only (the capture is
    /// serviced between calls; nothing is retained). Lanes without
    /// an active capture answer `None` (handle-less commits).
    fn image_acquisition(&mut self) -> Option<&mut dyn ImageAcquisition> {
        None
    }
    /// One serialized identity-only observation through the retained capture
    /// owner. This grants no Detailed or semantic admission authority; its
    /// one admission-adjacent consumer is the specifically approved
    /// inventory-owner guard, which checks an independently supplied
    /// expected binding through a fresh observation.
    fn observe_caller_image(
        &mut self,
        _original: &std::sync::Arc<PidPin>,
        _window: ReadWindow,
    ) -> Result<crate::attach::capture::CallerImageObservation> {
        Err(anyhow!("caller image observation unavailable"))
    }
    /// One pre-view baseline acquisition through the retained capture
    /// owner, for the DR37 promotion scheduler. The default refuses:
    /// lanes without the inventory baseline program cannot qualify
    /// views. Object-safe: the reserve callback crosses as `&mut dyn`.
    fn query_promotion_baselines(
        &mut self,
        _capture: crate::inventory_promotion::CaptureId,
        _presentation: std::sync::Arc<crate::inventory_present::Presentation>,
        _targets: &[crate::attach::selected_detailed::baseline::BaselineTarget],
        _window: ReadWindow,
        _reserve: &mut dyn FnMut(
            usize,
        ) -> std::result::Result<
            crate::semantics_edge::resources::ResourceLease,
            crate::semantics_edge::resources::SemanticResourceRefusal,
        >,
    ) -> Result<crate::attach::selected_detailed::baseline::PromotionBaselineBatch> {
        Err(anyhow!("promotion baselines unavailable"))
    }
    /// The attach backend and how it was chosen.
    fn backend(&self) -> LaneBackend {
        LaneBackend::singles()
    }
    /// The kernel links the capture holds now (roots included), when the
    /// lane can count them; else the stop budgets one per endpoint.
    fn live_links(&self) -> Option<usize> {
        None
    }
    fn scope_coverage(&self) -> CaptureScopeCoverage;
    fn extend(
        &mut self,
        delta: TargetDelta,
        targets: &dyn CaptureTargets,
        window: ExtendWindow,
    ) -> ExtendReceipt;
    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch;
    /// Keymeta Task 7 (spec §17.4): one INFO quantum. The default
    /// drains nothing (lanes without the info pair); the inventory
    /// lane serves its INFO ring.
    fn service_info(&mut self, window: ReadWindow) -> InfoBatch {
        let _ = window;
        InfoBatch::empty(self.domain())
    }
    fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch;
    /// Starts owned retirement; a second call does nothing.
    fn begin_stop(&mut self);
    /// True once every link had its close attempt (the retired capture is
    /// then held); false while it is still running at `deadline`.
    fn poll_retirement(&mut self, deadline: Instant) -> Result<bool>;
    /// What retirement closed, once it completed.
    fn cleanup(&self) -> Option<CleanupSummary>;
    /// True once every link had its close attempt, even while INFO
    /// teardown still blocks the ownership transfer. Lanes without
    /// the detach/scrub split answer false until they complete.
    fn detach_completed(&self) -> bool {
        false
    }
    /// Keymeta Task 7 (spec §17.4): the INFO stash teardown outcome
    /// for the operator. The default proves nothing pending (lanes
    /// without the info pair); the inventory lane reports its scrub
    /// phase's live status.
    fn info_teardown(&self) -> InfoTeardown {
        InfoTeardown::Proven
    }
}

/// The coordinator calls the lane makes (the C3/C4 staging API). A test
/// host records them around a real coordinator.
pub(crate) trait LaneHost<Pin> {
    fn begin_capture_coverage(&mut self, scope: CaptureScopeCoverage);
    /// Forget a capture coverage that never activated (the auto fallback).
    fn abandon_capture_coverage(&mut self);
    fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind);
    /// Terminal accounting for the lane backlog still deferred when the
    /// stop lands. The coordinator stashes it for the paced fold below.
    /// Default: ignore (hosts without a fold).
    fn note_stop_backlog(&mut self, _backlog: TargetDelta) {}
    /// Folds up to one stop-backlog credit into the deferral folds.
    /// True while ids remain: the cooperative stop resumes on its next
    /// step, the blocking stop loops. Default: nothing pending.
    fn drain_stop_backlog(&mut self) -> bool {
        false
    }
    /// The lane's initial attach completed: stamp the tick cutover new
    /// callers are measured against. Default: ignore (test hosts set
    /// the cutover explicitly when they need it).
    fn note_attach_ticks(&mut self) {}
    fn note_capture_custody(&mut self, custody: &ScopeCustody);
    fn take_target_delta(&mut self) -> TargetDelta;
    /// Whether the host holds a pending target delta (pre-arm proved
    /// offsets absorbed before passes): `NativeLane::start` sends it with
    /// the activation extend instead of after the first pass. Defaults to
    /// no pending work (empty activation, as before).
    fn has_pending_targets(&self) -> bool {
        false
    }
    /// Order one extend window's endpoints before the lane sends them:
    /// the deferred backlog plus the fresh delta, merged. The lane passes
    /// its attach backend so the order can differ per backend. Defaults to
    /// the merged (ID) order; the coordinator sorts small modules first
    /// on Multi (most-mapped among them, then most-mapped large modules)
    /// and smallest-module-first on Singles, so the providers small token
    /// callers use attach before a cut-short run ends.
    fn order_drain_targets(&self, _endpoints: &mut [AttachEndpoint], _backend: AttachBackend) {}
    fn capture_targets(&self) -> &dyn CaptureTargets;
    fn stage_native(
        &mut self,
        batch: NativeBatch,
        identity: &mut dyn NativeIdentity<Pin>,
        now_ns: u64,
    ) -> NativeReceipt;
    fn end_capture_coverage(&mut self, at_ns: u64);
    /// The native lane runs: an edge no coverage note reached reads
    /// `not_attached`, never `scan_only`.
    fn note_native_lane(&mut self);
    fn note_scope_gap(&mut self, subject: String, reason: String);
    /// The lane's terminal count refresh never completed: demote the
    /// retained counts to lower bounds (P1-5 terminal-first).
    fn note_refresh_loss(&mut self, reason: String);
    /// The pass loop ended: gate the host before the (possibly slow)
    /// retirement runs. The gate refuses every NEW scan, attach,
    /// successor/name admission and retry; it never blocks the drain —
    /// the stop's terminal `stage_native` quanta (witness counts,
    /// lifecycle evidence including leader-exit link loss, and staged
    /// semantic batches) still absorb and publish through the final
    /// commit. The classic loop calls this exactly once per run: in-loop
    /// when a PID/System stop latches before new apply/commit work,
    /// otherwise right after the driver's own prompt gate.
    fn stop_coordinator(&mut self) {}
    /// A collection the stop discarded before apply (the sync trailing
    /// mid-pass stop, the retained P2/C1 disposals): account the dropped
    /// catalog's unadmitted provider newcomers, so a newcomer dropped
    /// while the capture stops leaves a named gap instead of vanishing
    /// silently. Read-only over admission; records at most one scope gap,
    /// only for provider newcomers. Default: ignore.
    fn note_discarded_collection(&mut self, _collected: &CollectedPass) {}
    /// Enter the terminal gap phase (state only, no terminal I/O): gaps
    /// staged from now on carry the terminal flag and may use the
    /// stop-time headroom. The retained cooperative stop calls this
    /// before its lane can stage the INFO cut and Finish, matching the
    /// classic stop's `on_stop_requested` order. Default: ignore.
    fn enter_terminal_phase(&mut self) {}
}

impl<S: ProcessSource> LaneHost<S::Pin> for InventoryCoordinator<S> {
    fn begin_capture_coverage(&mut self, scope: CaptureScopeCoverage) {
        InventoryCoordinator::begin_capture_coverage(self, scope);
    }

    fn abandon_capture_coverage(&mut self) {
        InventoryCoordinator::abandon_capture_coverage(self);
    }

    fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind) {
        InventoryCoordinator::note_extend_receipt(self, receipt, kind);
    }

    fn note_stop_backlog(&mut self, backlog: TargetDelta) {
        InventoryCoordinator::note_stop_backlog(self, backlog);
    }

    fn drain_stop_backlog(&mut self) -> bool {
        InventoryCoordinator::drain_stop_backlog(self)
    }

    fn note_attach_ticks(&mut self) {
        InventoryCoordinator::note_attach_ticks(self);
    }

    fn note_capture_custody(&mut self, custody: &ScopeCustody) {
        InventoryCoordinator::note_capture_custody(self, custody);
    }

    fn take_target_delta(&mut self) -> TargetDelta {
        InventoryCoordinator::take_target_delta(self)
    }

    fn order_drain_targets(&self, endpoints: &mut [AttachEndpoint], backend: AttachBackend) {
        self.attach_set().sort_drain_order(endpoints, backend);
    }

    fn has_pending_targets(&self) -> bool {
        InventoryCoordinator::has_pending_targets(self)
    }

    fn capture_targets(&self) -> &dyn CaptureTargets {
        self.attach_set()
    }

    fn stage_native(
        &mut self,
        batch: NativeBatch,
        identity: &mut dyn NativeIdentity<S::Pin>,
        now_ns: u64,
    ) -> NativeReceipt {
        InventoryCoordinator::stage_native(self, batch, identity, now_ns)
    }

    fn end_capture_coverage(&mut self, at_ns: u64) {
        InventoryCoordinator::end_capture_coverage(self, at_ns);
    }

    fn note_native_lane(&mut self) {
        self.set_uncovered_reason(UnknownReason::NotAttached);
    }

    fn note_scope_gap(&mut self, subject: String, reason: String) {
        InventoryCoordinator::note_scope_gap(self, subject, reason);
    }

    fn note_refresh_loss(&mut self, reason: String) {
        InventoryCoordinator::note_refresh_loss(self, reason);
    }

    fn stop_coordinator(&mut self) {
        InventoryCoordinator::stop(self);
    }

    fn note_discarded_collection(&mut self, collected: &CollectedPass) {
        InventoryCoordinator::note_discarded_collection(self, collected);
    }

    fn enter_terminal_phase(&mut self) {
        InventoryCoordinator::enter_terminal_phase(self);
    }
}

/// How the native capture's retirement ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Retirement {
    /// Every link had its close attempt within the budget.
    Closed(CleanupSummary),
    /// The budget passed first (or polling failed): the probes may still
    /// be attached when the document is written.
    Unsettled(String),
}

impl Retirement {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Retirement::Closed(_) => "closed",
            Retirement::Unsettled(_) => "unsettled",
        }
    }
}

/// Whether an INFO cut may mark terminal (spec §17.4): retirement
/// transferred, no poll error, and a clean cleanup — no failed
/// closes, no retained links. The ownership transfer alone never
/// qualifies: a cleanup that retained links leaves the cut
/// provisional like any unsettled retirement.
fn info_cut_settled(
    retired: bool,
    poll_error: &Option<String>,
    cleanup: Option<&CleanupSummary>,
) -> bool {
    retired
        && poll_error.is_none()
        && cleanup.is_some_and(|cleanup| cleanup.failures.is_empty() && cleanup.retained_links == 0)
}

/// One retirement outcome for both stop drivers: the blocking and
/// cooperative paths classify the same inputs the same way. A
/// completed transfer closes (carrying its cleanup, INFO teardown
/// fields included). Anything else reads unsettled with detach
/// completion carried separately from the ownership transfer: a
/// completed detach with teardown still pending names both, a
/// scrub still waiting for detach leaves the detach outcome bare,
/// and a failing scrub carries its concrete error across the
/// timeout instead of hiding behind a bare detach stall.
pub(crate) fn classify_retirement(
    detach_done: bool,
    retired: bool,
    poll_error: Option<String>,
    cleanup: Option<CleanupSummary>,
    scrub: &InfoTeardown,
    budget: Duration,
) -> Retirement {
    match (retired, poll_error, cleanup) {
        (true, _, Some(cleanup)) => Retirement::Closed(cleanup),
        (true, _, None) => Retirement::Closed(CleanupSummary::default()),
        (false, Some(error), _) => {
            Retirement::Unsettled(with_scrub_outcome(error, scrub, detach_done))
        }
        (false, None, _) if detach_done => Retirement::Unsettled(with_scrub_outcome(
            format!(
                "the probes detached but INFO teardown did not complete within {} ms",
                budget.as_millis()
            ),
            scrub,
            detach_done,
        )),
        (false, None, _) => Retirement::Unsettled(with_scrub_outcome(
            format!("the probes did not detach within {} ms", budget.as_millis()),
            scrub,
            detach_done,
        )),
    }
}

/// The retirement scope-gap suffix follows the detach outcome: a
/// completed detach never warns that probes may still be attached —
/// the detached probes are only reclaimed after the document — while
/// an unconfirmed detach keeps the existing attachment warning.
fn retirement_gap_suffix(detach_done: bool) -> &'static str {
    if detach_done {
        "; the detached Inventory probes are reclaimed (blocking) after it"
    } else {
        "; the document was written while the Inventory probes may still be attached, and they \
         are reclaimed (blocking) after it"
    }
}

/// An unsettled detach outcome with the live INFO scrub outcome
/// beside it: a proven scrub leaves the detach message alone, a
/// failing scrub carries its concrete error, a scrub in progress
/// reports its rows cleared, and a scrub still waiting for detach
/// adds nothing — it never started.
fn with_scrub_outcome(base: String, scrub: &InfoTeardown, detach_done: bool) -> String {
    match scrub {
        InfoTeardown::Proven => base,
        InfoTeardown::Failed { error } => {
            format!("{base}; info stash scrub failed: {error}")
        }
        InfoTeardown::Pending { cleared } if detach_done => {
            format!("{base}; info stash scrub pending ({cleared} rows cleared)")
        }
        InfoTeardown::Pending { .. } => base,
    }
}

/// Ruling D3: Inventory has no quiescence protocol, so a native run never
/// reads settled.
pub(crate) const SETTLEMENT: &str = "unsettled";

/// What one native run reports beside the inventory document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaneSummary {
    pub retirement: Retirement,
    pub backend: LaneBackend,
    pub passes: u64,
    pub attached: usize,
    pub failed: usize,
    pub lifecycle: LifecycleTally,
    /// The run's lifecycle-ring high-water: the maximum fill any drain
    /// reported, including the terminal sweep. Timings telemetry only
    /// (the stop line), never schema.
    pub lifecycle_high_water_bytes: Option<u64>,
}

/// The lifecycle feed's own account (C5.7): what the lane drained, what the
/// kernel counted lost, and the recovery rescans losses scheduled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LifecycleTally {
    /// Lifecycle records drained from the ring.
    pub records: u64,
    /// The DISCOVERY ring-loss counter (`COUNTERS[0]`, records the kernel
    /// could not reserve) at the last readable health read.
    pub ring_loss: u64,
    /// Malformed lifecycle records at the last health read.
    pub malformed: u64,
    /// Discovery quanta that failed on an undecodable record.
    pub failed_quanta: u64,
    /// Passes started early because a loss was found.
    pub recovery_rescans: u64,
}

impl LifecycleTally {
    /// Absorbs one drained quantum; true when it shows a loss.
    fn note_quantum(&mut self, batch: &DiscoveryBatch) -> bool {
        self.records += batch.records.len() as u64;
        if batch.failure.is_some() {
            self.failed_quanta += 1;
            return true;
        }
        false
    }

    /// Absorbs one witness read's health; true when a loss counter rose.
    fn note_health(&mut self, batch: &WitnessBatch) -> bool {
        let mut rose = false;
        if let Some(ring_loss) =
            crate::attach::capture::ring_loss_rose(self.ring_loss, batch.health.discovery_counters)
        {
            self.ring_loss = ring_loss;
            rose = true;
        }
        if batch.health.malformed_discovery > self.malformed {
            self.malformed = batch.health.malformed_discovery;
            rose = true;
        }
        rose
    }
}

/// A stopped lane: the events and summary its stop staged, and the capture
/// itself, which the caller drops only after the final sinks are written
/// (an unsettled retirement's drop blocks).
pub(crate) struct Stopped<L> {
    pub events: Vec<CallerEvent>,
    pub summary: LaneSummary,
    /// Held only so the caller drops it after the output.
    #[cfg_attr(not(test), allow(dead_code))]
    pub capture: L,
}

/// One backlog object's shared pin plus its mapper estimate, cloned from
/// the host when the backlog forms (after passes), so collection ticks can
/// extend host-free.
struct CachedTickTarget {
    target: RetainedInventoryTarget,
    mappers: MapperEstimate,
}

/// The collection ticks' host-free [`CaptureTargets`]: shared pins cloned
/// at the last pass, never a host borrow while the catalog is collected.
struct TickTargets<'a> {
    cached: &'a BTreeMap<AttachObjectId, CachedTickTarget>,
}

impl CaptureTargets for TickTargets<'_> {
    fn target(&self, object: AttachObjectId) -> Option<&RetainedInventoryTarget> {
        self.cached.get(&object).map(|cached| &cached.target)
    }

    fn mappers(&self, object: AttachObjectId) -> MapperEstimate {
        self.cached
            .get(&object)
            .map(|cached| cached.mappers)
            .unwrap_or(MapperEstimate::Unknown)
    }
}

/// Merges one tick extend's receipt into the pass-to-pass buffer: endpoint
/// rows accumulate in tick order, counts saturate-add, the wall-time max
/// folds, the first refusal wins and the last custody wins. The tick's
/// deferred re-queues into `backlog` (ahead of the untouched suffix past
/// `take`, as before); the buffer never holds deferred, so the pass
/// receipt reports it if still deferred. The destructure is exhaustive on
/// purpose — no `..` rest — so a new receipt or delta field fails to
/// compile here until it chooses its merge.
fn merge_tick_receipt(
    buffer: &mut ExtendReceipt,
    tick: ExtendReceipt,
    backlog: &mut TargetDelta,
    take: usize,
) {
    let ExtendReceipt {
        activated_roots,
        exec_coverage,
        attached,
        failed,
        known,
        deferred,
        fd_exhausted,
        info_return_deferred,
        info_return_refused_hazard,
        info_revoked,
        info_revoke_failed,
        info_lane_unavailable,
        info_lane_reason,
        halt_closed_links,
        refused,
        custody,
        attach_ns_total,
        attach_ns_max,
        groups,
    } = tick;
    buffer.activated_roots |= activated_roots;
    if buffer.exec_coverage.is_none() {
        buffer.exec_coverage = exec_coverage;
    }
    buffer.attached.extend(attached);
    buffer.failed.extend(failed);
    buffer.known.extend(known);
    let TargetDelta {
        endpoints: deferred_endpoints,
        objects: _deferred_objects,
        info_revoked: deferred_revocations,
    } = deferred;
    // Ticks only shrink the endpoint list, so the old objects stay a
    // valid superset: no per-tick rebuild over the whole backlog
    // (extends look up only their delta; the next pass receipt makes
    // the objects exact again). The tick's `_deferred_objects` drop
    // here, by name.
    let mut rest = backlog.endpoints.split_off(take);
    let mut endpoints = deferred_endpoints;
    endpoints.append(&mut rest);
    backlog.endpoints = endpoints;
    backlog.info_revoked.extend(deferred_revocations);
    buffer.fd_exhausted |= fd_exhausted;
    buffer.info_return_deferred = buffer
        .info_return_deferred
        .saturating_add(info_return_deferred);
    buffer.info_return_refused_hazard = buffer
        .info_return_refused_hazard
        .saturating_add(info_return_refused_hazard);
    buffer.info_revoked = buffer.info_revoked.saturating_add(info_revoked);
    buffer.info_revoke_failed = buffer.info_revoke_failed.saturating_add(info_revoke_failed);
    buffer.info_lane_unavailable = buffer
        .info_lane_unavailable
        .saturating_add(info_lane_unavailable);
    if buffer.info_lane_reason.is_none() {
        buffer.info_lane_reason = info_lane_reason;
    }
    buffer.halt_closed_links = buffer.halt_closed_links.saturating_add(halt_closed_links);
    if buffer.refused.is_none() {
        buffer.refused = refused;
    }
    if custody.is_some() {
        buffer.custody = custody;
    }
    buffer.attach_ns_total = buffer.attach_ns_total.saturating_add(attach_ns_total);
    buffer.attach_ns_max = buffer.attach_ns_max.max(attach_ns_max);
    buffer.groups.extend(groups);
}

/// Whether a merged tick buffer forwards as its own receipt: endpoint
/// progress, a refusal, coverage, or any INFO count does; custody,
/// descriptor exhaustion and attach-cost diagnostics alone do not (the
/// pass receipt carries custody anyway, and exhaustion re-probes on the
/// next pass). The destructure is exhaustive on purpose — no `..` rest —
/// so a new receipt field fails to compile here until it chooses a side.
/// The `deferred.*` arms below are safe-direction placeholders: the
/// merge never buffers deferred, so they cannot fire today, but a
/// receipt that ever carried deferred must forward rather than drop it.
fn tick_receipt_forwards(receipt: &ExtendReceipt) -> bool {
    let ExtendReceipt {
        activated_roots,
        exec_coverage,
        attached,
        failed,
        known,
        deferred,
        fd_exhausted: _fd_exhausted,
        info_return_deferred,
        info_return_refused_hazard,
        info_revoked,
        info_revoke_failed,
        info_lane_unavailable,
        info_lane_reason,
        halt_closed_links: _halt_closed_links,
        refused,
        custody: _custody,
        attach_ns_total: _attach_ns_total,
        attach_ns_max: _attach_ns_max,
        groups: _groups,
    } = receipt;
    !attached.is_empty()
        || !failed.is_empty()
        || !known.is_empty()
        || refused.is_some()
        || *info_return_deferred > 0
        || *info_return_refused_hazard > 0
        || *info_revoked > 0
        || *info_revoke_failed > 0
        || *info_lane_unavailable > 0
        || info_lane_reason.is_some()
        || *activated_roots
        || exec_coverage.is_some()
        || !deferred.endpoints.is_empty()
        || !deferred.objects.is_empty()
        || !deferred.info_revoked.is_empty()
}

/// The lane: the capture plus the state the loop keeps between passes.
pub(crate) struct NativeLane<L> {
    capture: L,
    windows: LaneWindows,
    /// The last receipt's `deferred`, resubmitted ahead of the next delta.
    backlog: TargetDelta,
    /// Events staged by ticks, emitted with the next pass.
    pending_events: Vec<CallerEvent>,
    passes: u64,
    attached: usize,
    failed: usize,
    refusal_reported: bool,
    /// Quanta drained while the pass's collection ran, in drain order, not
    /// yet staged (C5.7); and the records they hold.
    held: Vec<DiscoveryBatch>,
    /// INFO quanta drained while the pass's collection ran, in drain
    /// order, not yet staged (D1). Their records count in
    /// `held_records`, sharing the held caps with the lifecycle
    /// quanta above.
    held_info: Vec<InfoBatch>,
    held_records: usize,
    tally: LifecycleTally,
    /// The run's lifecycle-ring high-water so far (every drained batch,
    /// including the terminal sweep, folds in).
    lifecycle_high_water_bytes: Option<u64>,
    /// A loss was found since the last recovery rescan was granted.
    loss_seen: bool,
    /// The pass that just ran was itself a recovery rescan.
    rescanning: bool,
    /// Shared pins for backlog objects (v0.8.0 cadence): cloned from the
    /// host when the backlog forms, so collection ticks extend host-free.
    /// A superset is harmless (extends look up only their delta).
    tick_targets: BTreeMap<AttachObjectId, CachedTickTarget>,
    /// Tick attach progress buffered for the next pass to forward as one
    /// ordered receipt: the merged whole receipts of the ticks since the
    /// last pass (attached/failed/known in tick order, counts summed,
    /// worst single-attach wall time folded). Deferred re-queues into
    /// `backlog` at every tick merge and is reported by the pass receipt
    /// if still deferred, so ticks never flood gaps; the stop notes
    /// whatever is still deferred (see `note_stop_backlog`).
    pending_tick_receipt: ExtendReceipt,
    /// A tick (or the last pass) hit EMFILE: later ticks skip their
    /// extend until the next pass re-probes descriptors once, instead
    /// of retrying the failing attach at tick rate.
    tick_fd_exhausted: bool,
}

impl<L> NativeLane<L> {
    /// Test-only: the lane's capture, for twins that pin
    /// preparation state through the real open path. FULL only,
    /// like its threading-cell caller (P0 has no INFO lane).
    #[cfg(all(test, not(feature = "stub-object-attributes")))]
    pub(crate) fn capture_for_test(&self) -> &L {
        &self.capture
    }

    /// Startup (invariant 1). A capture whose activation is refused comes
    /// back with the reason, and the host forgets the coverage it began.
    /// `lossy` marks a run whose watches can never be proven (a foreign PID
    /// namespace, ruling D1): coverage is unproven from the start.
    pub(crate) fn start<Pin, H>(
        mut capture: L,
        host: &mut H,
        windows: LaneWindows,
        lossy: Option<String>,
    ) -> std::result::Result<Self, (L, String)>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        host.begin_capture_coverage(capture.scope_coverage());
        // The activation extend carries the host's pending delta (pre-arm
        // proved offsets absorbed before passes), so the module is watched
        // before it is mapped instead of after the first full scan pass. An
        // empty host still activates empty, exactly as before.
        let mut delta = if host.has_pending_targets() {
            host.take_target_delta()
        } else {
            TargetDelta::default()
        };
        host.order_drain_targets(&mut delta.endpoints, capture.backend().backend);
        let receipt = capture.extend(
            delta,
            host.capture_targets(),
            windows.extend_for(capture.backend().backend),
        );
        if let Some(reason) = receipt.refused.clone() {
            host.abandon_capture_coverage();
            return Err((capture, reason));
        }
        if !receipt.activated_roots || receipt.exec_coverage.is_none() {
            host.abandon_capture_coverage();
            return Err((
                capture,
                "the first extend did not activate the capture".into(),
            ));
        }
        host.note_extend_receipt(&receipt, ReceiptKind::Activation);
        host.note_attach_ticks();
        host.note_native_lane();
        if let Some(reason) = lossy {
            let at_ns = receipt
                .exec_coverage
                .map_or(0, |coverage| coverage.start_ns());
            host.note_capture_custody(&ScopeCustody::PidUnproven { at_ns, reason });
        }
        let mut lane = Self {
            capture,
            windows,
            backlog: receipt.deferred,
            pending_events: Vec::new(),
            passes: 0,
            attached: receipt.attached.len(),
            failed: receipt.failed.len(),
            refusal_reported: false,
            held: Vec::new(),
            held_info: Vec::new(),
            held_records: 0,
            tally: LifecycleTally::default(),
            lifecycle_high_water_bytes: None,
            loss_seen: false,
            rescanning: false,
            tick_targets: BTreeMap::new(),
            pending_tick_receipt: ExtendReceipt::default(),
            tick_fd_exhausted: false,
        };
        lane.cache_backlog_targets(host);
        Ok(lane)
    }

    /// The capture as the scan pass's native identity.
    pub(crate) fn identity<Pin>(&mut self) -> &mut dyn NativeIdentity<Pin>
    where
        L: CaptureLane<Pin>,
    {
        &mut self.capture
    }

    /// The pass's native half (invariant 2.3–2.5), after its scan and
    /// before its commit. Returns every native event since the last pass.
    /// Tick attach progress buffered since the last pass forwards first,
    /// as one ordered receipt, so the pass's own extend sees the drained
    /// backlog.
    pub(crate) fn after_pass<Pin, H>(&mut self, host: &mut H) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        self.passes += 1;
        self.flush_tick_progress(host);
        self.extend_targets(host);
        self.stage_pass_evidence(host)
    }

    /// The pass's native half when a stop landed during its apply (F9):
    /// the already-applied owned drain still stages, but no NEW target
    /// extension starts after the stop. The host is already latched, so
    /// the staged evidence drains while successor mint refuses. Tick
    /// attach progress buffered before the stop still forwards (evidence
    /// of links already held, not new work).
    pub(crate) fn after_pass_stopped<Pin, H>(&mut self, host: &mut H) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        self.passes += 1;
        self.flush_tick_progress(host);
        self.stage_pass_evidence(host)
    }

    /// Scoped admission needs the held lifecycle and witness transitions
    /// before its final sample; this phase takes no new target delta.
    /// Tick attach progress buffered during the collection forwards here,
    /// so the commit samples it.
    pub(crate) fn before_cgroup_commit<Pin, H>(&mut self, host: &mut H) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        self.passes += 1;
        self.flush_tick_progress(host);
        self.stage_pass_evidence(host)
    }

    /// Only a published scoped transaction can supply this pass's delta.
    /// The caller publishes this receipt/evidence in a second normal commit.
    pub(crate) fn after_cgroup_commit<Pin, H>(&mut self, host: &mut H) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        self.flush_tick_progress(host);
        self.extend_targets(host);
        self.stage_pass_evidence(host)
    }

    fn extend_targets<Pin, H>(&mut self, host: &mut H)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let mut delta = std::mem::take(&mut self.backlog);
        delta.append(host.take_target_delta());
        host.order_drain_targets(&mut delta.endpoints, self.capture.backend().backend);
        let receipt = self.capture.extend(
            delta,
            host.capture_targets(),
            self.windows.extend_for(self.capture.backend().backend),
        );
        // Each pass re-probes descriptors once: a pass that exhausts them
        // latches the ticks until the next pass, a pass that does not
        // unlatches them.
        self.tick_fd_exhausted = receipt.fd_exhausted;
        host.note_extend_receipt(&receipt, ReceiptKind::Pass);
        self.attached += receipt.attached.len();
        self.failed += receipt.failed.len();
        if let Some(reason) = &receipt.refused
            && !self.refusal_reported
        {
            self.refusal_reported = true;
            host.note_scope_gap(
                "native capture refused an extend".into(),
                format!(
                    "{reason}; providers admitted from now on are not attached and their usage \
                     is not covered"
                ),
            );
        }
        self.backlog = receipt.deferred;
        self.cache_backlog_targets(host);
    }

    /// Clones shared pins for backlog objects the cache lacks, so
    /// collection ticks extend host-free. Called when the backlog forms
    /// (startup, passes); ticks only shrink the backlog, never add new
    /// objects, so the cache stays a valid superset between passes.
    fn cache_backlog_targets<Pin, H>(&mut self, host: &H)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let sources = host.capture_targets();
        for endpoint in &self.backlog.endpoints {
            if self.tick_targets.contains_key(&endpoint.object) {
                continue;
            }
            let mappers = sources.mappers(endpoint.object);
            let Some(shared) = sources
                .target(endpoint.object)
                .map(RetainedInventoryTarget::share)
            else {
                continue;
            };
            self.tick_targets.insert(
                endpoint.object,
                CachedTickTarget {
                    target: shared,
                    mappers,
                },
            );
        }
    }

    /// Forwards tick attach progress buffered since the last pass as one
    /// ordered receipt: every field the ticks' extends reported, merged
    /// (attached/failed/known in tick order, counts summed, worst
    /// single-attach wall time folded across the ticks). Deferred stays
    /// in `backlog` and is reported by the pass receipt if still
    /// deferred, so ticks never flood gaps. Ticks that report nothing
    /// forwardable (no attaches, fails, known, refusal or INFO counts)
    /// forward nothing; the pass receipt carries custody anyway, and
    /// descriptor exhaustion re-probes on the next pass.
    fn flush_tick_progress<Pin, H>(&mut self, host: &mut H)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let receipt = std::mem::take(&mut self.pending_tick_receipt);
        if !tick_receipt_forwards(&receipt) {
            return;
        }
        // Pass kind: the flush never carries deferred endpoints, so the
        // kind is moot for deferral accounting (no deferral rows, span
        // or peak; failure rows still stage).
        host.note_extend_receipt(&receipt, ReceiptKind::Pass);
        self.attached += receipt.attached.len();
        self.failed += receipt.failed.len();
        if let Some(reason) = &receipt.refused
            && !self.refusal_reported
        {
            self.refusal_reported = true;
            host.note_scope_gap(
                "native capture refused an extend".into(),
                format!(
                    "{reason}; providers admitted from now on are not attached and their usage \
                     is not covered"
                ),
            );
        }
    }

    /// Notes the lane backlog still deferred when the stop lands, for
    /// the coordinator's paced fold. Fires only on the terminal stops
    /// (never mid-run, where the next pass extends the backlog); the
    /// take makes repeated calls no-ops. The drain folds only what no
    /// receipt covered, so already-folded endpoints gain no second row.
    /// Both drivers finish the drain before `end_capture_coverage` so
    /// the stop summary splits the folded ids. Never touches the host
    /// delta: no target delta is taken after the stop (F9).
    fn note_stop_backlog<Pin, H>(&mut self, host: &mut H)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        if self.backlog.endpoints.is_empty() {
            return;
        }
        let backlog = std::mem::take(&mut self.backlog);
        host.note_stop_backlog(backlog);
    }

    /// Extends the backlog prefix within one tick window against `targets`,
    /// merging the whole receipt into the buffer for the next pass to
    /// forward. Skips when the backlog is empty or an extend already
    /// refused (no progress possible). The backlog is the receipt's
    /// deferred (the prefix tail) plus the untouched suffix; a cutoff
    /// inside the tick returns the tail in facade order (admission tail,
    /// then group-key order on Multi), so the backlog can drift from
    /// drain order within one prefix until the next pass re-sorts it.
    /// `targets` must not borrow this lane (host targets); cached ticks
    /// use [`Self::tick_extend_cached`].
    fn tick_extend_backlog<Pin>(&mut self, targets: &dyn CaptureTargets)
    where
        L: CaptureLane<Pin>,
    {
        Self::tick_extend_inner(
            &mut self.capture,
            &mut self.backlog,
            &mut self.pending_tick_receipt,
            &mut self.tick_fd_exhausted,
            &self.windows,
            self.refusal_reported,
            targets,
        );
    }

    /// The collection ticks' host-free extend: the backlog prefix against
    /// shared pins cloned at the last pass. No host method runs.
    fn tick_extend_cached<Pin>(&mut self)
    where
        L: CaptureLane<Pin>,
    {
        let cached = TickTargets {
            cached: &self.tick_targets,
        };
        // Disjoint field borrows: the targets borrow `tick_targets`
        // shared while the extend mutates the capture and buffers.
        let (capture, backlog, pending, fd_exhausted_latch, windows, refusal_reported) = (
            &mut self.capture,
            &mut self.backlog,
            &mut self.pending_tick_receipt,
            &mut self.tick_fd_exhausted,
            &self.windows,
            self.refusal_reported,
        );
        Self::tick_extend_inner(
            capture,
            backlog,
            pending,
            fd_exhausted_latch,
            windows,
            refusal_reported,
            &cached,
        );
    }

    /// One tick extend against `targets`, shared by host and cached ticks.
    fn tick_extend_inner<Pin, C>(
        capture: &mut C,
        backlog: &mut TargetDelta,
        pending: &mut ExtendReceipt,
        fd_exhausted_latch: &mut bool,
        windows: &LaneWindows,
        refusal_reported: bool,
        targets: &dyn CaptureTargets,
    ) where
        C: CaptureLane<Pin>,
    {
        if backlog.endpoints.is_empty()
            || refusal_reported
            || pending.refused.is_some()
            || *fd_exhausted_latch
        {
            return;
        }
        let backend = capture.backend().backend;
        let window = windows.extend_for_tick(backend);
        // The entry bound caps the prefix; the wall binds inside extend.
        let max_entries = match backend {
            AttachBackend::Multi => windows.multi_tick_extend_entries,
            AttachBackend::Singles => windows.tick_extend_entries,
        };
        let take = backlog.endpoints.len().min(max_entries);
        if take == 0 {
            return;
        }
        let mut endpoints = Vec::with_capacity(take);
        let mut objects = Vec::new();
        for endpoint in backlog.endpoints.iter().take(take) {
            endpoints.push(*endpoint);
            if !objects.contains(&endpoint.object) {
                objects.push(endpoint.object);
            }
        }
        let prefix = TargetDelta {
            endpoints,
            objects,
            info_revoked: Vec::new(),
        };
        let receipt = capture.extend(prefix, targets, window);
        if receipt.fd_exhausted {
            *fd_exhausted_latch = true;
        }
        merge_tick_receipt(pending, receipt, backlog, take);
    }

    fn stage_pass_evidence<Pin, H>(&mut self, host: &mut H) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let mut events = std::mem::take(&mut self.pending_events);
        // What the collection ticks drained stages here, where the ring's
        // own records of that window always staged: after the scan applied
        // and the extend receipt, before any later quantum and the read.
        // The ticks' held INFO batches stage after the witnesses below.
        let (held_events, held_info) = self.stage_held(host);
        events.extend(held_events);
        events.extend(self.service(host, self.windows.pass_quanta));
        let batch = self.read();
        events.extend(
            host.stage_native(
                NativeBatch::Witness(Box::new(batch)),
                &mut self.capture,
                now_ns(),
            )
            .events,
        );
        // D1: the ticks' held INFO batches, in drain order, then one
        // fresh quantum. Cold traffic needs no mid-run multi-quantum
        // loop; the terminal cut reports the observed backlog.
        for info in held_info {
            events.extend(
                host.stage_native(NativeBatch::Info(info), &mut self.capture, now_ns())
                    .events,
            );
        }
        // Keymeta Task 7 (spec §17.4): one INFO quantum per pass,
        // staged after the witnesses whose bindings the join
        // resolves against, so same-pass images already bind.
        let info = self.drain_info();
        events.extend(
            host.stage_native(NativeBatch::Info(info), &mut self.capture, now_ns())
                .events,
        );
        events
    }

    /// Keymeta Task 7 (spec §17.4): one INFO quantum from the lane.
    fn drain_info<Pin>(&mut self) -> InfoBatch
    where
        L: CaptureLane<Pin>,
    {
        self.capture.service_info(self.windows.discovery())
    }

    /// A tick INFO quantum worth holding (D1): records, malformed
    /// frames, a failure, evidence deltas or errors, a
    /// produced-counter error, or an incomplete drain. Empty complete
    /// quanta stay out of the held batches: their cumulative
    /// produced/consumed counters ride the next content quantum, so
    /// dropping them loses nothing and quiet captures hold no INFO
    /// shells at all.
    fn info_quantum_holds(batch: &InfoBatch) -> bool {
        !batch.records.is_empty()
            || batch.malformed > 0
            || batch.failure.is_some()
            || batch.evidence_delta.iter().any(|delta| *delta > 0)
            || batch.evidence_error.is_some()
            || batch.produced_error.is_some()
            || !batch.complete
    }

    /// One service tick between passes (invariant 3): first one
    /// discovery quantum staged at once, then one bounded backlog
    /// extend (buffered for the next pass to forward, so ticks never
    /// flood gaps). Service runs first so a long attach — a Multi link
    /// past the tick's 10 ms admission — never delays the ring: the
    /// ring keeps its cadence and the attach only shifts this tick's
    /// own end. Skips the extend when the backlog is empty or refused.
    pub(crate) fn tick<Pin, H>(&mut self, host: &mut H)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let events = self.service(host, 1);
        self.pending_events.extend(events);
        self.tick_extend_backlog(host.capture_targets());
    }

    /// One service tick while the pass's collection runs on its worker
    /// (C5.7): drain up to `pass_quanta` quanta and hold them, in drain
    /// order, for `after_pass`, then — when `extend` — one bounded
    /// backlog extend (buffered for `after_pass` to forward). The caller
    /// passes `extend` false once a stop, deadline, or collection
    /// cancellation pends (F9: no NEW target extension starts after the
    /// stop); the drain still runs either way. Nothing reaches the host
    /// while the catalog is collected: the drain holds (no staging), and
    /// the extend uses only lane-owned backlog plus shared pins cloned
    /// at the last pass — no host method runs, no receipt is noted,
    /// nothing is staged — so the coordinator sees every call in the
    /// order it saw when the ring was serviced only between passes; only
    /// the ring empties sooner and the backlog drains sooner. At
    /// `held_records` records or `held_batches` batches the tick drains
    /// nothing more (the batch bound covers empty quanta, which charge
    /// zero records but still cost a shell); the backlog extend still
    /// runs when asked (it is bounded by its own tick window, not the
    /// held bounds). Ticks take the backlog's prefix without re-sorting;
    /// a cutoff inside a tick returns the prefix tail in facade order,
    /// so the order can drift within one prefix until the next pass
    /// re-sorts (`sort_drain_order` still decides every pass window).
    /// Then one bounded INFO quantum (D1) into held INFO batches,
    /// sharing both caps: its records count in `held_records`, its
    /// shell in `held_batches`. Empty complete quanta hold nothing
    /// (their cumulative counters ride the next content quantum), so
    /// quiet captures behave exactly as before.
    pub(crate) fn collecting_tick<Pin>(&mut self, extend: bool)
    where
        L: CaptureLane<Pin>,
    {
        for _ in 0..self.windows.pass_quanta {
            let room = self.windows.held_records.saturating_sub(self.held_records);
            if room == 0 || self.batches_held() >= self.windows.held_batches {
                break;
            }
            let batch = self.drain_within(self.windows.discovery_at_most(room));
            let more = batch.record_bound_reached || batch.deadline_reached;
            self.held_records += batch.records.len();
            self.held.push(batch);
            if !more {
                break;
            }
        }
        // D1: one bounded INFO quantum per tick into held INFO
        // batches, sharing the held caps with the lifecycle quanta
        // above: a provider-info burst during a slow collection would
        // otherwise overflow the 64 KiB INFO ring and be lost. The
        // pass stages the held batches after the witnesses. Past the
        // caps the tick drains nothing more (the ring keeps the rest,
        // and what it cannot hold is counted lost by the kernel,
        // never dropped here).
        let room = self.windows.held_records.saturating_sub(self.held_records);
        if room > 0 && self.batches_held() < self.windows.held_batches {
            let batch = self
                .capture
                .service_info(self.windows.discovery_at_most(room));
            self.held_records += batch.records.len();
            if Self::info_quantum_holds(&batch) {
                self.held_info.push(batch);
            }
        }
        if extend {
            self.tick_extend_cached();
        }
    }

    /// Lifecycle plus INFO batch shells held (D1): both share the
    /// held-batches cap.
    fn batches_held(&self) -> usize {
        self.held.len() + self.held_info.len()
    }

    /// Stages the held quanta in drain order, never rebuilt. Takes
    /// the held INFO batches too — their records share
    /// `held_records`, so the bound resets once — and returns them
    /// for staging after the witnesses (D1).
    fn stage_held<Pin, H>(&mut self, host: &mut H) -> (Vec<CallerEvent>, Vec<InfoBatch>)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let mut events = Vec::new();
        self.held_records = 0;
        for batch in std::mem::take(&mut self.held) {
            events.extend(
                host.stage_native(NativeBatch::Lifecycle(batch), &mut self.capture, now_ns())
                    .events,
            );
        }
        (events, std::mem::take(&mut self.held_info))
    }

    /// One discovery quantum, counted.
    fn drain_one<Pin>(&mut self) -> DiscoveryBatch
    where
        L: CaptureLane<Pin>,
    {
        self.drain_within(self.windows.discovery())
    }

    /// One discovery quantum within `window`, counted.
    fn drain_within<Pin>(&mut self, window: ReadWindow) -> DiscoveryBatch
    where
        L: CaptureLane<Pin>,
    {
        let batch = self.capture.service_discovery(window);
        self.loss_seen |= self.tally.note_quantum(&batch);
        self.lifecycle_high_water_bytes = self
            .lifecycle_high_water_bytes
            .max(batch.drain_high_water_bytes);
        batch
    }

    /// One witness read, its loss counters counted.
    fn read<Pin>(&mut self) -> WitnessBatch
    where
        L: CaptureLane<Pin>,
    {
        let batch = self.capture.read_witnesses(self.windows.witness());
        self.loss_seen |= self.tally.note_health(&batch);
        batch
    }

    /// Whether the next pass starts at once (FB-R5): a lifecycle loss was
    /// found, so a catalog re-walk admits what the lost records would have
    /// announced without waiting out the interval. Bounded: a recovery
    /// rescan is never followed by another, so at most every second pass is
    /// early. The loss itself stays sticky (ruling D4). The rescan is
    /// counted only when its pass starts (`begin_recovery_rescan`).
    pub(crate) fn take_recovery_rescan(&mut self) -> bool {
        if std::mem::take(&mut self.rescanning) || !self.loss_seen {
            return false;
        }
        self.loss_seen = false;
        self.rescanning = true;
        true
    }

    /// A granted recovery rescan's pass starts now.
    pub(crate) fn begin_recovery_rescan(&mut self) {
        self.tally.recovery_rescans += 1;
    }

    /// Up to `quanta` discovery quanta, each staged as drained, in order.
    fn service<Pin, H>(&mut self, host: &mut H, quanta: usize) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let mut events = Vec::new();
        for _ in 0..quanta {
            let batch = self.drain_one();
            let more = batch.record_bound_reached || batch.deadline_reached;
            events.extend(
                host.stage_native(NativeBatch::Lifecycle(batch), &mut self.capture, now_ns())
                    .events,
            );
            if !more {
                break;
            }
        }
        events
    }

    /// What the stop will close (before `begin_stop`).
    pub(crate) fn retirement_load<Pin>(&self) -> RetirementLoad
    where
        L: CaptureLane<Pin>,
    {
        RetirementLoad {
            backend: self.capture.backend().backend,
            links: self.capture.live_links().unwrap_or(self.attached),
            endpoints: self.attached,
        }
    }

    /// Whether `disposition` may stop this lane: the read-only half of
    /// `into_finite_stop`, shared with retained-block disposal so both
    /// consult one admission rule.
    fn finite_stop_admissible<Pin>(
        &self,
        disposition: NativeStopDisposition,
        control: Option<&CollectionControl>,
    ) -> bool
    where
        L: CaptureLane<Pin>,
    {
        match disposition {
            NativeStopDisposition::Error => true,
            NativeStopDisposition::Completed => self.passes > 0,
            NativeStopDisposition::CancelledScoped => {
                self.passes == 0
                    && matches!(self.capture.scope_coverage(), CaptureScopeCoverage::Cgroup)
                    && control.is_some_and(|control| control.check().is_err())
            }
            NativeStopDisposition::CancelledUnscoped => {
                self.passes == 0
                    && !matches!(self.capture.scope_coverage(), CaptureScopeCoverage::Cgroup)
            }
        }
    }

    /// Admit the same real stop paths as the blocking adapter while keeping
    /// zero-pass rejection owned. No assertion or fabricated pass substitutes
    /// for scoped cancellation, the F9 latch or an original run failure.
    #[allow(clippy::result_large_err)] // A rejected transition returns the original native owner.
    fn into_finite_stop<Pin>(
        self,
        disposition: NativeStopDisposition,
        control: Option<&CollectionControl>,
    ) -> std::result::Result<NativeStop<L>, Self>
    where
        L: CaptureLane<Pin>,
    {
        if self.finite_stop_admissible(disposition, control) {
            Ok(NativeStop::new(self))
        } else {
            Err(self)
        }
    }

    /// The bounded stop (invariant 4). Needs one full pass after
    /// activation: the loop guarantees it before calling (a stop latched
    /// before the first pass completed takes
    /// `stop_cancelled_unscoped_startup` instead).
    pub(crate) fn stop<Pin, H>(self, host: &mut H) -> Stopped<L>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        debug_assert!(self.passes > 0, "stop before any pass after activation");
        self.stop_after_error(host)
    }

    /// A scoped startup stop retires the activated capture without
    /// collecting or inventing a pass. A latched PID/System startup stop
    /// takes the sibling unscoped path; errors use the separate failure
    /// path below.
    fn stop_cancelled_scoped_startup<Pin, H>(
        self,
        host: &mut H,
        control: &CollectionControl,
    ) -> Stopped<L>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        debug_assert_eq!(self.passes, 0);
        debug_assert!(matches!(
            self.capture.scope_coverage(),
            CaptureScopeCoverage::Cgroup
        ));
        debug_assert!(control.check().is_err(), "scoped startup must be cancelled");
        self.stop_after_error(host)
    }

    /// A latched PID/System startup stop (F9) retires the activated
    /// capture without collecting or inventing a pass: like the scoped
    /// variant, a successful zero-pass stop, not a failure.
    fn stop_cancelled_unscoped_startup<Pin, H>(self, host: &mut H) -> Stopped<L>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        debug_assert_eq!(self.passes, 0);
        debug_assert!(!matches!(
            self.capture.scope_coverage(),
            CaptureScopeCoverage::Cgroup
        ));
        self.stop_after_error(host)
    }

    /// An ordinary failure can precede the first completed pass. Retire
    /// through the same bounded terminal reads without repeating that pass.
    fn stop_after_error<Pin, H>(mut self, host: &mut H) -> Stopped<L>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        // Tick attach progress buffered before the stop forwards first
        // (evidence of links already held, not new work after the latch).
        self.flush_tick_progress(host);
        // Whatever is still deferred folds now, one credit per drain
        // call, before the coverage ends: no pass will extend it after
        // the latch.
        self.note_stop_backlog(host);
        while host.drain_stop_backlog() {}
        let mut events = std::mem::take(&mut self.pending_events);
        // Nothing is held after a pass; staged first all the same.
        // (The startup drain can hold INFO before the first pass; it
        // stages with the terminal cut below.)
        let (held_events, held_info) = self.stage_held(host);
        events.extend(held_events);
        // Drain the lifecycle ring completely (bounded) right before the
        // terminal read, each quantum staged before the coverage ends: a
        // loss still in the ring then reaches the watch before it freezes
        // (C5.2 closure I-1). A failed quantum is a loss the coordinator
        // dates; retrying it would not drain more.
        let drain_deadline = Instant::now() + self.windows.terminal_sweep_budget;
        loop {
            let batch = self.drain_one();
            let done = batch.drained() || batch.failure.is_some();
            let head_pending = batch.head_pending;
            events.extend(
                host.stage_native(NativeBatch::Lifecycle(batch), &mut self.capture, now_ns())
                    .events,
            );
            if done || Instant::now() >= drain_deadline {
                break;
            }
            if head_pending {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        // The terminal read's coverage half counts only before the end, and
        // only a completed sweep proves it clean: read on (bounded) until
        // one completes.
        let sweep_deadline = Instant::now() + self.windows.terminal_sweep_budget;
        loop {
            let terminal = self.read();
            let swept = terminal.sweep_completed;
            events.extend(
                host.stage_native(
                    NativeBatch::Witness(Box::new(terminal)),
                    &mut self.capture,
                    now_ns(),
                )
                .events,
            );
            if swept || Instant::now() >= sweep_deadline {
                break;
            }
        }
        host.end_capture_coverage(now_ns());
        self.capture.begin_stop();
        let budget = self.windows.retirement_budget(self.retirement_load());
        let deadline = Instant::now() + budget;
        let mut retired = false;
        let mut poll_error: Option<String> = None;
        loop {
            if !retired && poll_error.is_none() {
                match self.capture.poll_retirement(deadline) {
                    Ok(done) => retired = done,
                    Err(error) => poll_error = Some(format!("{error:#}")),
                }
            }
            let batch = self.drain_one();
            let drained = batch.drained();
            events.extend(
                host.stage_native(NativeBatch::Lifecycle(batch), &mut self.capture, now_ns())
                    .events,
            );
            let settled_poll = retired || poll_error.is_some();
            if (settled_poll && drained) || Instant::now() >= deadline {
                break;
            }
            if drained {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        // The terminal sweep: after stop began, keep reading (bounded)
        // until both traversals complete without gaps, so every row is
        // enrolled and every witnessed row's count gets its last word.
        // Still unsettled per D3: the reads happen after stop began, and
        // retirement may not have closed every link. The last read is the
        // health horizon for rows the terminal read reported. Both
        // traversals restarted at `begin_stop`, so a completed sweep is a
        // generation begun after the retirement boundary; when the budget
        // expires first, the incomplete sweep demotes the retained counts
        // to lower bounds (lossy, never a fresh terminal word) and is
        // reported, never silently exact.
        let refresh_budget = self.windows.terminal_sweep_budget;
        let refresh_deadline = Instant::now() + refresh_budget;
        let (witness_exact, refresh_exact) = loop {
            let terminal = self.read();
            let exact = terminal_batch_exact(&terminal);
            let witness_exact = terminal.sweep_completed && !terminal.sweep_gaps;
            let refresh_exact = terminal.refresh_sweep_completed && !terminal.refresh_sweep_gaps;
            let receipt = host.stage_native(
                NativeBatch::Witness(Box::new(terminal)),
                &mut self.capture,
                now_ns(),
            );
            events.extend(receipt.events);
            // Owed continuation (re-sight attempts or held exit
            // decisions) keeps the terminal sweep reading within its
            // deadline even once a sweep lands exact: the finish files
            // only work the continuations actually attempted. Past the
            // deadline an exact sweep still finishes (never a
            // refresh-loss misreport); the remaining rows file
            // incomplete, as accounted.
            let owed = receipt.resight_owed || receipt.decision_owed;
            match terminal_refresh_step(exact, owed, Instant::now() >= refresh_deadline) {
                TerminalRefreshStep::ReadOn => {}
                TerminalRefreshStep::FinishExact | TerminalRefreshStep::RefreshLoss => {
                    break (witness_exact, refresh_exact);
                }
            }
        };
        if !terminal_pair_exact(witness_exact, refresh_exact) {
            // P1-5 terminal-first: the incomplete sweep is a loss
            // boundary, not a scope gap alone — the retained counts
            // demote to lower bounds (lossy), so the terminal
            // observation withholds quiet over them.
            host.note_refresh_loss(terminal_loss_message(
                witness_exact,
                refresh_exact,
                refresh_budget,
            ));
        }
        // Keymeta Task 7 (spec §17.4): the terminal INFO cut, before
        // the domain finishes. Bounded quanta drain while the stop
        // budget allows, each inside the retirement window; only the
        // last quantum over settled retirement marks terminal, and
        // it carries the settlement. Unsettled retirement, poll
        // errors and retained-link cleanups keep the cut provisional
        // — the retirement gap carries that outcome instead. The cut
        // reports its observed backlog, never certified loss: without
        // producer quiescence (D3 — FD retirement proves no callback
        // quiescence), exact loss is unproven. Every mid-run batch
        // stays provisional.
        // D1: INFO the ticks held stages ahead of the terminal
        // cut, in drain order.
        for info in held_info {
            events.extend(
                host.stage_native(NativeBatch::Info(info), &mut self.capture, now_ns())
                    .events,
            );
        }
        let cleanup = self.capture.cleanup();
        let settled = info_cut_settled(retired, &poll_error, cleanup.as_ref());
        loop {
            let mut info = self.capture.service_info(self.windows.info_stop(deadline));
            let progress = !info.records.is_empty();
            let last = info.complete || Instant::now() >= deadline;
            if last {
                info.terminal = settled;
                info.retired = settled;
            }
            events.extend(
                host.stage_native(NativeBatch::Info(info), &mut self.capture, now_ns())
                    .events,
            );
            if last {
                break;
            }
            if !progress {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        let domain = self.capture.domain();
        events.extend(
            host.stage_native(NativeBatch::Finish { domain }, &mut self.capture, now_ns())
                .events,
        );
        let scrub = self.capture.info_teardown();
        let detach_done = self.capture.detach_completed();
        let retirement =
            classify_retirement(detach_done, retired, poll_error, cleanup, &scrub, budget);
        if let Retirement::Unsettled(reason) = &retirement {
            host.note_scope_gap(
                "native capture retirement unsettled".into(),
                format!("{reason}{}", retirement_gap_suffix(detach_done)),
            );
        }
        Stopped {
            events,
            summary: LaneSummary {
                retirement,
                backend: self.capture.backend(),
                passes: self.passes,
                attached: self.attached,
                failed: self.failed,
                lifecycle: self.tally,
                lifecycle_high_water_bytes: self.lifecycle_high_water_bytes,
            },
            capture: self.capture,
        }
    }
}

/// Bounded retirement of a capture whose start was refused (the auto
/// fallback): close what activation left, then hand it back for drop.
pub(crate) fn retire_refused<Pin, L: CaptureLane<Pin>>(capture: &mut L, budget: Duration) {
    capture.begin_stop();
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        let discovery = ReadWindow::new(256, Instant::now() + Duration::from_millis(10))
            .expect("a positive discovery window");
        let _ = capture.service_discovery(discovery);
        match capture.poll_retirement(deadline) {
            Ok(false) => std::thread::sleep(Duration::from_millis(1)),
            Ok(true) | Err(_) => break,
        }
    }
}

#[derive(Clone, Copy)]
enum NativeStopDisposition {
    Completed,
    CancelledScoped,
    CancelledUnscoped,
    Error,
}

// Each state owns the actual locals of the existing terminal stop. A yield
// retains the original batch between read and staging, never another queue.
#[derive(Clone, Copy)]
enum NativeStopPhase {
    Held,
    Stage,
    PreDrain,
    PreWitness,
    EndCoverage,
    BeginRetirement,
    RetirementPoll,
    RetirementDrain,
    PostWitness,
    RefreshLoss,
    InfoDrain,
    Finish,
    RetirementGap,
    Summarize,
}

#[derive(Clone, Copy)]
enum NativeAfterStage {
    Held,
    PreDrain {
        done: bool,
        head_pending: bool,
    },
    PreWitness {
        complete: bool,
    },
    RetirementDrain {
        drained: bool,
    },
    PostWitness {
        witness_exact: bool,
        refresh_exact: bool,
    },
    InfoDrain {
        done: bool,
        idle: bool,
    },
    Finish,
}

pub(crate) struct NativeStop<L> {
    lane: NativeLane<L>,
    events: Vec<CallerEvent>,
    held: std::vec::IntoIter<DiscoveryBatch>,
    /// INFO quanta the collection ticks held, staged on InfoDrain
    /// entry after the terminal witnesses (D1, NB1).
    held_info: std::vec::IntoIter<InfoBatch>,
    phase: NativeStopPhase,
    pending: Option<NativeBatch>,
    after_stage: NativeAfterStage,
    pre_drain_deadline: Option<Instant>,
    pre_witness_deadline: Option<Instant>,
    retirement_deadline: Option<Instant>,
    refresh_deadline: Option<Instant>,
    info_deadline: Option<Instant>,
    drain_attempted: bool,
    witness_attempted: bool,
    refresh_attempted: bool,
    not_before: Option<Instant>,
    retired: bool,
    poll_error: Option<String>,
    retirement_budget: Duration,
    retirement: Option<Retirement>,
    /// The last staged batch left re-sight attempts owed: the terminal
    /// refresh reads on for them instead of finishing at once.
    staged_resight_owed: bool,
    /// The last staged batch left a covered exit decision owed: a held
    /// front row waits for its budgeted retry. The terminal refresh
    /// reads on for it like `staged_resight_owed`.
    staged_decision_owed: bool,
    /// Whether the last staged terminal sweep completed gap-free,
    /// witness and refresh separately: the deadline re-entry decides
    /// through the shared step on their conjunction, like the blocking
    /// driver, and the loss phase names which sweep stayed inexact.
    /// `None` before the first terminal staging.
    staged_post_witness: Option<(bool, bool)>,
}

/// What one terminal-refresh read decided: read on within the
/// deadline, finish on an exact sweep, or report the refresh loss.
/// Both stop drivers consult this one function, so a covered exit
/// decision and an owed re-sight attempt hold the finish identically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalRefreshStep {
    ReadOn,
    FinishExact,
    RefreshLoss,
}

/// The terminal sweep is exact only when both traversals are exact.
/// All three exactness decisions (the blocking loop via the batch
/// helper below, the cooperative staging arm, the cooperative deadline
/// arm, and the blocking loss gate) decide through this one predicate,
/// so the sites cannot drift.
pub(crate) fn terminal_pair_exact(witness_exact: bool, refresh_exact: bool) -> bool {
    witness_exact && refresh_exact
}

/// The terminal sweep is exact only when both traversals completed
/// gap-free in the same read: a full first-sight sweep enrolled every
/// row, and a full count-refresh sweep re-read every witnessed row.
/// Either sweep incomplete or gapped means the terminal pass missed
/// work and must read on (bounded) or report its loss, never finish
/// exact with a stale cursor.
pub(crate) fn terminal_batch_exact(batch: &WitnessBatch) -> bool {
    terminal_pair_exact(
        batch.sweep_completed && !batch.sweep_gaps,
        batch.refresh_sweep_completed && !batch.refresh_sweep_gaps,
    )
}

/// The terminal loss message: names the refresh sweep when it stayed
/// inexact (with a witness clause when both did), else names the
/// witness sweep. Both stop drivers report through this one function,
/// so the witness and refresh wordings stay consistent.
pub(crate) fn terminal_loss_message(
    witness_exact: bool,
    refresh_exact: bool,
    budget: Duration,
) -> String {
    if !refresh_exact {
        let witness_clause = if witness_exact {
            String::new()
        } else {
            "; the first-sight sweep was also incomplete".to_string()
        };
        format!(
            "terminal count refresh incomplete: no gap-free count-refresh sweep completed \
             within {} ms after stop began; witnessed counts keep their last read as a \
             lower bound{witness_clause}",
            budget.as_millis()
        )
    } else {
        format!(
            "terminal witness sweep incomplete: no gap-free first-sight sweep completed \
             within {} ms after stop began; callers first used just before stop may be \
             missing",
            budget.as_millis()
        )
    }
}

/// The shared terminal-refresh decision: an exact sweep with no
/// continuation owed finishes at once; any owed continuation
/// (re-sight attempts or held exit decisions) reads on within the
/// deadline; past the deadline an exact sweep still finishes (never
/// a refresh-loss misreport) while an inexact one reports the loss.
pub(crate) fn terminal_refresh_step(
    exact: bool,
    continuation_owed: bool,
    expired: bool,
) -> TerminalRefreshStep {
    if exact && !continuation_owed {
        TerminalRefreshStep::FinishExact
    } else if !expired {
        TerminalRefreshStep::ReadOn
    } else if exact {
        TerminalRefreshStep::FinishExact
    } else {
        TerminalRefreshStep::RefreshLoss
    }
}

// Both variants move the same native owner; returning Pending must remain
// allocation-free even after the capture has actually started retirement.
#[allow(clippy::large_enum_variant)]
enum NativeStopProgress<L> {
    Pending(NativeStop<L>),
    Stopped(Stopped<L>),
}

impl<L> NativeStop<L> {
    fn new(mut lane: NativeLane<L>) -> Self {
        let events = std::mem::take(&mut lane.pending_events);
        let held = std::mem::take(&mut lane.held).into_iter();
        let held_info = std::mem::take(&mut lane.held_info).into_iter();
        lane.held_records = 0;
        Self {
            lane,
            events,
            held,
            held_info,
            phase: NativeStopPhase::Held,
            pending: None,
            after_stage: NativeAfterStage::Held,
            pre_drain_deadline: None,
            pre_witness_deadline: None,
            retirement_deadline: None,
            refresh_deadline: None,
            info_deadline: None,
            drain_attempted: false,
            witness_attempted: false,
            refresh_attempted: false,
            not_before: None,
            retired: false,
            poll_error: None,
            retirement_budget: Duration::ZERO,
            retirement: None,
            staged_resight_owed: false,
            staged_decision_owed: false,
            staged_post_witness: None,
        }
    }

    fn enter(&mut self, phase: NativeStopPhase, now: Instant) {
        let sweep_end = now + self.lane.windows.terminal_sweep_budget;
        match phase {
            NativeStopPhase::PreDrain => {
                self.pre_drain_deadline.get_or_insert(sweep_end);
            }
            NativeStopPhase::PreWitness => {
                self.pre_witness_deadline.get_or_insert(sweep_end);
            }
            NativeStopPhase::PostWitness => {
                self.refresh_deadline.get_or_insert(sweep_end);
            }
            NativeStopPhase::InfoDrain => {
                self.info_deadline.get_or_insert(sweep_end);
            }
            _ => {}
        }
        self.phase = phase;
    }

    fn discovery_window(&self, now: Instant, slice_end: Instant, phase_end: Instant) -> ReadWindow {
        ReadWindow::new(
            self.lane.windows.discovery_records.max(1),
            slice_end
                .min(phase_end)
                .min(now + self.lane.windows.discovery_budget),
        )
        .expect("the retained discovery row allowance is positive")
    }

    fn witness_window(&self, now: Instant, slice_end: Instant, phase_end: Instant) -> ReadWindow {
        ReadWindow::new(
            self.lane.windows.witness_rows,
            slice_end
                .min(phase_end)
                .min(now + self.lane.windows.witness_budget),
        )
        .expect("the retained witness row allowance is positive")
    }

    /// One cooperative action. The caller checks its allowance before this
    /// call; native windows are additionally clamped to the slice deadline.
    fn step<Pin, H>(
        mut self,
        host: &mut H,
        now: Instant,
        slice_end: Instant,
        clock: &LoopClock<'_>,
    ) -> NativeStopProgress<L>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        if self.not_before.is_some_and(|at| now < at) {
            return NativeStopProgress::Pending(self);
        }
        self.not_before = None;
        // Tick attach progress buffered before the stop forwards on the
        // first action (evidence of links already held; later actions
        // no-op once flushed). Whatever is still deferred folds with it,
        // before the coverage ends: no pass will extend it after the
        // latch, and the take makes later actions no-ops too.
        self.lane.flush_tick_progress(host);
        self.lane.note_stop_backlog(host);
        match self.phase {
            NativeStopPhase::Held => match self.held.next() {
                Some(batch) => {
                    self.pending = Some(NativeBatch::Lifecycle(batch));
                    self.after_stage = NativeAfterStage::Held;
                    self.phase = NativeStopPhase::Stage;
                }
                // Held INFO never stages here: the bindings its rows
                // resolve against settle only in the terminal
                // witnesses below (NB1). It stages on InfoDrain entry.
                None => self.enter(NativeStopPhase::PreDrain, now),
            },
            NativeStopPhase::Stage => {
                let batch = self
                    .pending
                    .take()
                    .expect("one original read awaits staging");
                let receipt = host.stage_native(batch, &mut self.lane.capture, now_ns());
                self.staged_resight_owed = receipt.resight_owed;
                self.staged_decision_owed = receipt.decision_owed;
                self.events.extend(receipt.events);
                // The next phase's original window starts after this
                // staging action, exactly once, even if it used the slice.
                let now = clock.now();
                match self.after_stage {
                    NativeAfterStage::Held => self.enter(NativeStopPhase::Held, now),
                    NativeAfterStage::PreDrain { done, head_pending } => {
                        if done || now >= self.pre_drain_deadline.unwrap() {
                            self.enter(NativeStopPhase::PreWitness, now);
                        } else {
                            self.phase = NativeStopPhase::PreDrain;
                            if head_pending {
                                self.not_before = Some(now + Duration::from_millis(1));
                            }
                        }
                    }
                    NativeAfterStage::PreWitness { complete } => {
                        self.enter(
                            if complete || now >= self.pre_witness_deadline.unwrap() {
                                NativeStopPhase::EndCoverage
                            } else {
                                NativeStopPhase::PreWitness
                            },
                            now,
                        );
                    }
                    NativeAfterStage::RetirementDrain { drained } => {
                        if ((self.retired || self.poll_error.is_some()) && drained)
                            || now >= self.retirement_deadline.unwrap()
                        {
                            self.enter(NativeStopPhase::PostWitness, now);
                        } else {
                            self.phase = NativeStopPhase::RetirementPoll;
                            if drained {
                                self.not_before = Some(now + Duration::from_millis(1));
                            }
                        }
                    }
                    NativeAfterStage::PostWitness {
                        witness_exact,
                        refresh_exact,
                    } => {
                        // Owed continuation (re-sight attempts or held
                        // exit decisions) keeps the terminal sweep
                        // reading within its deadline even once a sweep
                        // lands exact: the finish files only work the
                        // continuations actually attempted. Past the
                        // deadline an exact sweep still finishes (both
                        // traversals were exact — never a refresh-loss
                        // misreport); the remaining rows file
                        // incomplete, as accounted.
                        self.staged_post_witness = Some((witness_exact, refresh_exact));
                        let owed = self.staged_resight_owed || self.staged_decision_owed;
                        let expired = now >= self.refresh_deadline.unwrap();
                        let exact = terminal_pair_exact(witness_exact, refresh_exact);
                        match terminal_refresh_step(exact, owed, expired) {
                            TerminalRefreshStep::ReadOn => {
                                self.phase = NativeStopPhase::PostWitness;
                            }
                            TerminalRefreshStep::FinishExact => {
                                self.enter(NativeStopPhase::InfoDrain, now);
                            }
                            TerminalRefreshStep::RefreshLoss => {
                                self.phase = NativeStopPhase::RefreshLoss;
                            }
                        }
                    }
                    NativeAfterStage::InfoDrain { done, idle } => {
                        if done {
                            self.phase = NativeStopPhase::Finish;
                        } else {
                            self.phase = NativeStopPhase::InfoDrain;
                            if idle {
                                self.not_before = Some(now + Duration::from_millis(1));
                            }
                        }
                    }
                    NativeAfterStage::Finish => self.phase = NativeStopPhase::RetirementGap,
                }
            }
            NativeStopPhase::PreDrain => {
                let end = self.pre_drain_deadline.unwrap();
                if self.drain_attempted && now >= end {
                    self.enter(NativeStopPhase::PreWitness, now);
                } else {
                    let batch = self
                        .lane
                        .drain_within(self.discovery_window(now, slice_end, end));
                    self.drain_attempted = true;
                    self.after_stage = NativeAfterStage::PreDrain {
                        done: batch.drained() || batch.failure.is_some(),
                        head_pending: batch.head_pending,
                    };
                    self.pending = Some(NativeBatch::Lifecycle(batch));
                    self.phase = NativeStopPhase::Stage;
                }
            }
            NativeStopPhase::PreWitness => {
                let end = self.pre_witness_deadline.unwrap();
                if self.witness_attempted && now >= end {
                    self.phase = NativeStopPhase::EndCoverage;
                } else {
                    let batch = self
                        .lane
                        .capture
                        .read_witnesses(self.witness_window(now, slice_end, end));
                    self.lane.loss_seen |= self.lane.tally.note_health(&batch);
                    self.witness_attempted = true;
                    self.after_stage = NativeAfterStage::PreWitness {
                        complete: batch.sweep_completed,
                    };
                    self.pending = Some(NativeBatch::Witness(Box::new(batch)));
                    self.phase = NativeStopPhase::Stage;
                }
            }
            NativeStopPhase::EndCoverage => {
                // The stop-backlog fold drains here, one credit per
                // step, before the coverage ends: the stop summary must
                // split every folded id. Empty backlogs advance at once.
                if host.drain_stop_backlog() {
                    self.phase = NativeStopPhase::EndCoverage;
                } else {
                    self.phase = NativeStopPhase::BeginRetirement;
                    host.end_capture_coverage(now_ns());
                }
            }
            NativeStopPhase::BeginRetirement => {
                self.phase = NativeStopPhase::RetirementPoll;
                self.lane.capture.begin_stop();
                self.retirement_budget = self
                    .lane
                    .windows
                    .retirement_budget(self.lane.retirement_load());
                self.retirement_deadline = Some(clock.now() + self.retirement_budget);
            }
            NativeStopPhase::RetirementPoll => {
                self.phase = NativeStopPhase::RetirementDrain;
                if !self.retired
                    && self.poll_error.is_none()
                    && now < self.retirement_deadline.unwrap()
                {
                    match self
                        .lane
                        .capture
                        .poll_retirement(slice_end.min(self.retirement_deadline.unwrap()))
                    {
                        Ok(done) => self.retired = done,
                        Err(error) => self.poll_error = Some(format!("{error:#}")),
                    }
                }
            }
            NativeStopPhase::RetirementDrain => {
                let batch = self.lane.drain_within(self.discovery_window(
                    now,
                    slice_end,
                    self.retirement_deadline.unwrap(),
                ));
                self.after_stage = NativeAfterStage::RetirementDrain {
                    drained: batch.drained(),
                };
                self.pending = Some(NativeBatch::Lifecycle(batch));
                self.phase = NativeStopPhase::Stage;
            }
            NativeStopPhase::PostWitness => {
                let end = self.refresh_deadline.unwrap();
                if self.refresh_attempted && now >= end {
                    // Past the deadline the last staged sweep decides
                    // through the shared step, exactly like the
                    // blocking driver: an exact sweep still finishes,
                    // and only an inexact one reports the loss.
                    // ReadOn is unreachable past the deadline
                    // (the truth-table test pins it); it maps like the
                    // staging arm so the two sites share one shape.
                    let owed = self.staged_resight_owed || self.staged_decision_owed;
                    let (witness_exact, refresh_exact) =
                        self.staged_post_witness.unwrap_or((false, false));
                    let exact = terminal_pair_exact(witness_exact, refresh_exact);
                    self.phase = match terminal_refresh_step(exact, owed, true) {
                        TerminalRefreshStep::ReadOn => NativeStopPhase::PostWitness,
                        TerminalRefreshStep::FinishExact => NativeStopPhase::Finish,
                        TerminalRefreshStep::RefreshLoss => NativeStopPhase::RefreshLoss,
                    };
                } else {
                    let batch = self
                        .lane
                        .capture
                        .read_witnesses(self.witness_window(now, slice_end, end));
                    self.lane.loss_seen |= self.lane.tally.note_health(&batch);
                    self.refresh_attempted = true;
                    self.after_stage = NativeAfterStage::PostWitness {
                        witness_exact: batch.sweep_completed && !batch.sweep_gaps,
                        refresh_exact: batch.refresh_sweep_completed && !batch.refresh_sweep_gaps,
                    };
                    self.pending = Some(NativeBatch::Witness(Box::new(batch)));
                    self.phase = NativeStopPhase::Stage;
                }
            }
            NativeStopPhase::RefreshLoss => {
                self.enter(NativeStopPhase::InfoDrain, now);
                let (witness_exact, refresh_exact) =
                    self.staged_post_witness.unwrap_or((false, false));
                host.note_refresh_loss(terminal_loss_message(
                    witness_exact,
                    refresh_exact,
                    self.lane.windows.terminal_sweep_budget,
                ));
            }
            NativeStopPhase::InfoDrain => {
                // NB1: the ticks' held INFO stages here, after the
                // terminal witnesses whose bindings the join resolves
                // against — never in the Held phase, where the
                // bindings are unsettled. One batch per step through
                // the Stage below, ahead of the terminal cut quanta.
                if let Some(info) = self.held_info.next() {
                    self.pending = Some(NativeBatch::Info(info));
                    self.after_stage = NativeAfterStage::InfoDrain {
                        done: false,
                        idle: false,
                    };
                    self.phase = NativeStopPhase::Stage;
                    return NativeStopProgress::Pending(self);
                }
                // Keymeta Task 7 (spec §17.4): the cooperative
                // terminal INFO cut — the shared classification with
                // the blocking stop, one quantum per step. Read
                // windows clamp to the stop slice and the phase
                // deadline, and the shared quantum gates its counter
                // reads on the same window, so an expired phase runs
                // zero native work; only the last quantum over settled
                // retirement marks terminal. The final quantum always
                // stages, even expired and incomplete, so the cut is
                // never skipped — unlike the provisional drains, its
                // batch carries the terminal outcome.
                let end = self.info_deadline.unwrap();
                let mut batch = self
                    .lane
                    .capture
                    .service_info(self.discovery_window(now, slice_end, end));
                let settled = info_cut_settled(
                    self.retired,
                    &self.poll_error,
                    self.lane.capture.cleanup().as_ref(),
                );
                let last = batch.complete || now >= end;
                if last {
                    batch.terminal = settled;
                    batch.retired = settled;
                }
                self.after_stage = NativeAfterStage::InfoDrain {
                    done: last,
                    idle: batch.records.is_empty(),
                };
                self.pending = Some(NativeBatch::Info(batch));
                self.phase = NativeStopPhase::Stage;
            }
            NativeStopPhase::Finish => {
                self.pending = Some(NativeBatch::Finish {
                    domain: self.lane.capture.domain(),
                });
                self.after_stage = NativeAfterStage::Finish;
                self.phase = NativeStopPhase::Stage;
            }
            NativeStopPhase::RetirementGap => {
                self.phase = NativeStopPhase::Summarize;
                let scrub = self.lane.capture.info_teardown();
                let detach_done = self.lane.capture.detach_completed();
                let retirement = classify_retirement(
                    detach_done,
                    self.retired,
                    self.poll_error.take(),
                    self.lane.capture.cleanup(),
                    &scrub,
                    self.retirement_budget,
                );
                if let Retirement::Unsettled(reason) = &retirement {
                    host.note_scope_gap(
                        "native capture retirement unsettled".into(),
                        format!("{reason}{}", retirement_gap_suffix(detach_done)),
                    );
                }
                self.retirement = Some(retirement);
            }
            NativeStopPhase::Summarize => {
                return NativeStopProgress::Stopped(Stopped {
                    events: self.events,
                    summary: LaneSummary {
                        retirement: self
                            .retirement
                            .take()
                            .expect("retirement was summarized once"),
                        backend: self.lane.capture.backend(),
                        passes: self.lane.passes,
                        attached: self.lane.attached,
                        failed: self.lane.failed,
                        lifecycle: self.lane.tally,
                        lifecycle_high_water_bytes: self.lane.lifecycle_high_water_bytes,
                    },
                    capture: self.lane.capture,
                });
            }
        }
        NativeStopProgress::Pending(self)
    }
}

/// When the classic loop ends: stop requested, deadline passed, or — with
/// no deadline — after the single snapshot pass.
pub(crate) struct LoopClock<'a> {
    pub deadline: Option<Instant>,
    pub stop: &'a dyn Fn() -> bool,
    /// The clock deadline reads use: `Instant::now` in production;
    /// tests inject a controlled clock so expiry-during-collection is
    /// established by the fixture, never raced on the wall clock.
    pub now: &'a dyn Fn() -> Instant,
    /// From one pass's end to the next pass's start.
    pub interval: Duration,
    pub tick: Duration,
    /// The service tick while a pass's collection runs on its worker.
    pub collection_tick: Duration,
}

impl LoopClock<'_> {
    fn now(&self) -> Instant {
        (self.now)()
    }
    fn ending(&self) -> bool {
        (self.stop)() || self.deadline.is_none_or(|end| self.now() >= end)
    }
    /// A stop the loop must honor before new work: an operator stop or a
    /// passed deadline. Unlike `ending`, no deadline reads as "run the
    /// single snapshot pass", not as "already ended" (F9).
    fn stop_requested(&self) -> bool {
        self.stop_cause().is_some()
    }
    /// The honor-before-new-work stop with its cause, for the latches
    /// whose outcome the zero-pass diagnostic reports. Same query count
    /// as `stop_requested` (one stop read, then the deadline only when
    /// no stop is pending): the stop callback may be stateful.
    fn stop_cause(&self) -> Option<ZeroPassCause> {
        if (self.stop)() {
            Some(ZeroPassCause::OperatorStop)
        } else if self.deadline.is_some_and(|end| self.now() >= end) {
            Some(ZeroPassCause::Deadline)
        } else {
            None
        }
    }
}

/// Why a zero-pass run stopped: the latched F9 cause, recorded at the
/// latch and never re-queried post-loop (the stop callback may be
/// stateful; the collection control's sticky latch is re-readable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZeroPassCause {
    OperatorStop,
    Deadline,
}

/// The subject of the scope gap a run that ends with zero completed
/// passes stages: the F9-success case reads as what it is instead of
/// staying silent (exit 0 and schemas unchanged).
pub(crate) const ZERO_PASS_GAP_SUBJECT: &str = "no complete collection pass";

/// The subject of the scope gap a run with a live lane stages when its
/// pass-0 collection completed past the stop and applied scan-only
/// (P1-2): modules and callers are shown, counts never attached.
pub(crate) const STOPPED_BEFORE_ATTACH_SUBJECT: &str = "stopped before attach";

/// A run that ended with zero completed passes by stop/deadline (not
/// error): the latched cause, how many completed collections were
/// discarded past the stop, and the loop's elapsed time. Both the
/// document gap and the stderr line render from this one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ZeroPassStop {
    pub(crate) cause: ZeroPassCause,
    pub(crate) discarded: u64,
    pub(crate) elapsed: Duration,
}

impl ZeroPassStop {
    fn event(&self) -> &'static str {
        Self::cause_event(self.cause, self.discarded > 0)
    }
    /// The cause half of a stop-mid-pass gap reason, shared with the
    /// kept-pass scan-only gap (P1-2), whose collection always completed.
    pub(crate) fn cause_event(cause: ZeroPassCause, discarded: bool) -> &'static str {
        match (cause, discarded) {
            (ZeroPassCause::Deadline, true) => "deadline exceeded during pass-0 collection",
            (ZeroPassCause::OperatorStop, true) => "operator stop during pass-0 collection",
            (ZeroPassCause::Deadline, false) => "deadline already passed before pass 0 started",
            (ZeroPassCause::OperatorStop, false) => "operator stop requested before pass 0 started",
        }
    }
    fn outcome(&self) -> String {
        if self.discarded == 0 {
            "no collection ran".to_string()
        } else if self.discarded == 1 {
            "1 completed collection discarded".to_string()
        } else {
            format!("{} completed collections discarded", self.discarded)
        }
    }
    /// The gap reason: cause plus numbers (elapsed, discards).
    pub(crate) fn gap_reason(&self) -> String {
        if self.discarded > 0 {
            format!(
                "{} ({} elapsed); {}",
                self.event(),
                elapsed_secs_2dp(self.elapsed),
                self.outcome()
            )
        } else {
            format!("{}; {}", self.event(), self.outcome())
        }
    }
    /// The stderr line: grep-able, informational, never a success claim
    /// and never an error word (a zero-pass stop is F9-success).
    pub(crate) fn stderr_line(&self) -> String {
        format!(
            "p11scope: stopped with 0 completed passes ({}; {})",
            self.event(),
            self.outcome()
        )
    }
}

/// Elapsed time as `7.16s`: seconds with two decimals, for the
/// zero-pass gap reason.
fn elapsed_secs_2dp(elapsed: Duration) -> String {
    format!("{}.{:02}s", elapsed.as_secs(), elapsed.subsec_millis() / 10)
}

/// One pass's collection, owned (C5.7): it reads the scope through its own
/// inputs and hands back its catalog. It runs on a worker thread, so it
/// shares nothing with the host or the capture; the catalog is the only
/// thing that crosses back.
pub(crate) type LegacyCollectJob = Box<dyn FnOnce() -> Result<Catalog> + Send>;
pub(crate) type CgroupCollectJob = Box<dyn FnOnce() -> CgroupCollection + Send>;

pub(crate) enum CollectJob {
    Legacy {
        job: LegacyCollectJob,
        progress: CollectionProgress,
    },
    Cgroup {
        control: CollectionControl,
        task: Result<CgroupCollectJob, CgroupJobFailure>,
        progress: CollectionProgress,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CgroupJobFailure {
    Preparation,
    Spawn,
    Panic,
}

impl CgroupJobFailure {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Preparation => "cgroup collection preparation failed",
            Self::Spawn => "cgroup collection worker could not be spawned",
            Self::Panic => "cgroup collection worker panicked",
        }
    }
}

pub(crate) enum CollectedPass {
    Legacy(Result<Box<Catalog>>),
    Cgroup(Result<Box<CgroupCollection>, CgroupJobFailure>),
}

#[cfg(test)]
impl CollectedPass {
    pub(crate) fn legacy(self) -> Result<Catalog> {
        match self {
            Self::Legacy(catalog) => catalog.map(|catalog| *catalog),
            Self::Cgroup(_) => {
                anyhow::bail!("a scoped result cannot be applied as a legacy catalog")
            }
        }
    }
}

/// How long past an operator stop the collection wait keeps servicing
/// before it abandons a still-running worker (B1/B121): the operator wants
/// out, so the stop path ignores progress. Healthy collections finish
/// inside the grace and keep today's path; the abandoned worker is detached
/// instead of joined, and the run publishes prior passes with the named
/// [`ABANDONED_COLLECTION_SUBJECT`] gap.
pub(crate) const COLLECTION_ABANDON_GRACE: Duration = Duration::from_secs(1);

/// How long past the run deadline the collection wait tolerates a worker
/// that publishes no progress before it abandons it (stall detection). The
/// deadline path — unlike the stop path — must not drop a slow-but
/// progressing pass, so the wait continues while the worker's progress
/// counter advances and abandons only after this window without movement.
/// Sized from the existing per-pass preparation budget
/// (`SELECTED_PREPARATION_WINDOW`, 30 s): generous over healthy inter-bump
/// gaps (millisecond reads, seconds-long setup phases), finite against a
/// wedge. No other constant is raised for this.
pub(crate) const COLLECTION_NO_PROGRESS_WINDOW: Duration = Duration::from_secs(30);

/// The no-progress window the run loop passes to collection waits:
/// the named constant, unless a test overrode it on this thread.
fn stall_window_or_default(default: Duration) -> Duration {
    #[cfg(test)]
    {
        collection_stall_window_test::window_or(default)
    }
    #[cfg(not(test))]
    {
        default
    }
}

/// Test hook: overrides the no-progress window the run loop passes to
/// collection waits (cfg(test) like `worker_spawn_test`; production
/// always reads the named constant). Scoped, so a set window cannot
/// leak into another test on a reused thread.
#[cfg(test)]
pub(crate) mod collection_stall_window_test {
    use std::cell::Cell;
    use std::time::Duration;

    thread_local! {
        static WINDOW: Cell<Option<Duration>> = const { Cell::new(None) };
    }

    struct Restore(Option<Duration>);
    impl Drop for Restore {
        fn drop(&mut self) {
            WINDOW.with(|window| window.set(self.0));
        }
    }

    pub(crate) fn with_window<R>(window: Duration, run: impl FnOnce() -> R) -> R {
        let old = WINDOW.with(|w| w.replace(Some(window)));
        let _restore = Restore(old);
        run()
    }

    pub(crate) fn window_or(default: Duration) -> Duration {
        WINDOW.with(|window| window.get().unwrap_or(default))
    }
}

/// Why a collection wait abandoned its worker: an operator stop arrived
/// (the worker was still running after [`COLLECTION_ABANDON_GRACE`]) or
/// the run deadline passed (no progress for
/// [`COLLECTION_NO_PROGRESS_WINDOW`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CollectionAbandonCause {
    Deadline,
    OperatorStop,
}

/// What a collection wait concluded: the worker's value, an abandonment,
/// or a refusal to start. An abandoned worker was detached (never joined
/// while wedged) and keeps running; its late send fails silently once the
/// wait is gone. A refused collection never started: its worker thread
/// could not be spawned, so the job never ran anywhere (never inline on
/// the loop thread, where a trigger landing mid-run could not abandon it).
pub(crate) enum CollectionOutcome<T> {
    Completed(T),
    Abandoned(CollectionAbandonCause),
    SpawnFailed,
}

/// The subject of the scope gap a run stages when it abandons a wedged
/// pass collection: the pass never applied, prior passes published.
pub(crate) const ABANDONED_COLLECTION_SUBJECT: &str = "collection abandoned (wedged worker)";

/// The abandonment gap reason: the trigger, the pass index, and the bound
/// that fired (the stop grace, or the no-progress window the deadline path
/// waited out). Deterministic (no wall times) so twins pin it exactly.
fn abandoned_collection_reason(
    cause: CollectionAbandonCause,
    pass: u64,
    bound: Duration,
) -> String {
    match cause {
        CollectionAbandonCause::OperatorStop => format!(
            "operator stop during pass {pass} collection; the worker was still running \
             after the {}s abandon grace, so this pass was abandoned",
            bound.as_secs()
        ),
        CollectionAbandonCause::Deadline => format!(
            "deadline exceeded during pass {pass} collection; the worker published no \
             progress for {bound:?}, so this pass was abandoned"
        ),
    }
}

/// The subject of the scope gap a run stages when a pass collection never
/// started: no worker thread could be spawned, so the job never ran and the
/// run published prior passes without it.
pub(crate) const SPAWN_FAILED_COLLECTION_SUBJECT: &str =
    "collection abandoned (worker spawn failed)";

/// The spawn-refusal gap reason: the pass index and the consequence.
/// Deterministic (no wall times, no OS error text) so twins pin it exactly.
fn spawn_failed_collection_reason(pass: u64) -> String {
    format!(
        "pass {pass} collection never started: the worker thread could not be \
         spawned, so this pass was abandoned"
    )
}

/// The abandonment trigger active now, if any: an operator stop wins over a
/// passed deadline (both end the run; the stop is the salient cause).
/// Used where no worker exists to watch (spawn failure): with a worker, the
/// stop and deadline paths apply their own rules below instead.
fn abandon_trigger(
    deadline: Option<Instant>,
    stop: &dyn Fn() -> bool,
) -> Option<CollectionAbandonCause> {
    if stop() {
        Some(CollectionAbandonCause::OperatorStop)
    } else if deadline.is_some_and(|end| Instant::now() >= end) {
        Some(CollectionAbandonCause::Deadline)
    } else {
        None
    }
}

/// Deadline-path stall state: the last progress observed and when it moved.
/// The wait feeds it every tick; past the deadline it abandons only after
/// the window without movement, so a slow-but-progressing pass completes.
/// Initialized at wait start, so a worker that wedged before the deadline
/// abandons promptly once the deadline passes (its stall already elapsed).
struct StallWatch<'a> {
    progress: &'a CollectionProgress,
    last: u64,
    advanced: Instant,
}

impl<'a> StallWatch<'a> {
    fn start(progress: &'a CollectionProgress) -> Self {
        Self {
            progress,
            last: progress.get(),
            advanced: Instant::now(),
        }
    }

    /// Records this tick's observation; true when stalled for `window`.
    /// Feed every tick (even pre-deadline); act on it past the deadline.
    fn stalled(&mut self, now: Instant, window: Duration) -> bool {
        let seen = self.progress.get();
        if seen != self.last {
            self.last = seen;
            self.advanced = now;
        }
        now.duration_since(self.advanced) >= window
    }
}

/// The stderr line for a refused collection: grep-able and worded as what
/// the run does next (prior passes publish with the gap). It carries the OS
/// spawn error for the operator; the gap reason stays static so twins pin it.
fn spawn_failed_line(error: &std::io::Error) -> String {
    format!(
        "p11scope: skipping this pass's collection (its worker thread could not be \
         spawned: {error}); the report publishes prior passes with a named gap"
    )
}

/// The stderr line for an abandoned collection: grep-able, deterministic,
/// and worded as what the run does next (prior passes publish with the gap).
/// Each cause names the bound that fired: the stop grace (progress ignored)
/// or the no-progress window the deadline path waited out.
fn abandon_collection_line(cause: CollectionAbandonCause, bound: Duration) -> String {
    let why = match cause {
        CollectionAbandonCause::OperatorStop => {
            format!("the worker was still running {bound:?} after the operator stop")
        }
        CollectionAbandonCause::Deadline => {
            format!("no progress for {bound:?} after the run deadline passed")
        }
    };
    format!(
        "p11scope: abandoning this pass's collection ({why}); \
         the report publishes prior passes with a named gap"
    )
}

fn collect_job_off_thread(
    job: CollectJob,
    tick: Duration,
    service: &mut dyn FnMut(),
    deadline: Option<Instant>,
    stop: &dyn Fn() -> bool,
    grace: Duration,
    stall_window: Duration,
) -> CollectionOutcome<CollectedPass> {
    match job {
        CollectJob::Legacy { job, progress } => {
            match collect_off_thread_with_deadline(
                job,
                tick,
                service,
                deadline,
                stop,
                grace,
                stall_window,
                &progress,
            ) {
                CollectionOutcome::Completed(collected) => {
                    CollectionOutcome::Completed(CollectedPass::Legacy(collected.map(Box::new)))
                }
                CollectionOutcome::Abandoned(cause) => CollectionOutcome::Abandoned(cause),
                CollectionOutcome::SpawnFailed => CollectionOutcome::SpawnFailed,
            }
        }
        CollectJob::Cgroup {
            control,
            task,
            progress,
        } => match task {
            Ok(job) => {
                let _ = control.check();
                match collect_cgroup_off_thread(
                    job,
                    tick,
                    service,
                    deadline,
                    stop,
                    grace,
                    stall_window,
                    &progress,
                ) {
                    CollectionOutcome::Completed(collected) => {
                        CollectionOutcome::Completed(CollectedPass::Cgroup(collected.map(Box::new)))
                    }
                    CollectionOutcome::Abandoned(cause) => CollectionOutcome::Abandoned(cause),
                    CollectionOutcome::SpawnFailed => {
                        unreachable!("cgroup spawn failures surface as Completed(Err)")
                    }
                }
            }
            Err(failure) => CollectionOutcome::Completed(CollectedPass::Cgroup(Err(failure))),
        },
    }
}

/// Scoped jobs never run inline. The worker is owned (never scoped): past an
/// operator stop or the run deadline plus `grace` still running, it detaches
/// instead of joining, and the wait reports the abandonment so the run
/// publishes prior passes with a named gap. A returning filesystem operation
/// still determines the next checkpoint.
#[allow(clippy::too_many_arguments)] // One bounded wait over the job, tick, triggers, bounds and sink.
pub(crate) fn collect_cgroup_off_thread(
    job: CgroupCollectJob,
    tick: Duration,
    service: &mut dyn FnMut(),
    deadline: Option<Instant>,
    stop: &dyn Fn() -> bool,
    grace: Duration,
    stall_window: Duration,
    progress: &CollectionProgress,
) -> CollectionOutcome<Result<CgroupCollection, CgroupJobFailure>> {
    use std::sync::mpsc::{self, RecvTimeoutError};
    let (sender, results) = mpsc::sync_channel(1);
    let worker = if worker_spawn_test_failure() {
        Err(std::io::Error::other("injected collection spawn failure"))
    } else {
        std::thread::Builder::new()
            .name("p11scope-cgroup-collect".into())
            .spawn(move || {
                let _ = sender.send(job());
            })
    };
    let worker = match worker {
        Ok(worker) => worker,
        Err(_) => return CollectionOutcome::Completed(Err(CgroupJobFailure::Spawn)),
    };
    let mut schedule = TickSchedule::starting(Instant::now(), tick);
    let mut stop_grace_start: Option<Instant> = None;
    let mut stall = StallWatch::start(progress);
    loop {
        match results.recv_timeout(schedule.wait(Instant::now())) {
            Ok(value) => {
                value.observe_worker_returned();
                // The worker sent, so it is exiting; the join reaps it (a
                // panic after the send is impossible — the send is last).
                match worker.join() {
                    Ok(()) => {
                        value.observe_worker_joined();
                        return CollectionOutcome::Completed(Ok(value));
                    }
                    Err(_) => return CollectionOutcome::Completed(Err(CgroupJobFailure::Panic)),
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                service();
                schedule.advance(Instant::now());
                // An operator stop abandons after the short grace (progress
                // ignored — the operator wants out). A passed deadline
                // abandons only after the no-progress window, so a
                // slow-but-progressing pass completes and publishes.
                let now = Instant::now();
                let stalled = stall.stalled(now, stall_window);
                if stop() {
                    let start = *stop_grace_start.get_or_insert(now);
                    if now.duration_since(start) >= grace {
                        // Detach: dropping the handle frees the wait; the
                        // wedged worker keeps running and its late send
                        // fails silently once this receiver is gone.
                        drop(worker);
                        let _ = crate::sink::try_stderr_line(&abandon_collection_line(
                            CollectionAbandonCause::OperatorStop,
                            grace,
                        ));
                        return CollectionOutcome::Abandoned(CollectionAbandonCause::OperatorStop);
                    }
                } else {
                    stop_grace_start = None;
                    if deadline.is_some_and(|end| now >= end) && stalled {
                        drop(worker);
                        let _ = crate::sink::try_stderr_line(&abandon_collection_line(
                            CollectionAbandonCause::Deadline,
                            stall_window,
                        ));
                        return CollectionOutcome::Abandoned(CollectionAbandonCause::Deadline);
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                let _ = worker.join();
                return CollectionOutcome::Completed(Err(CgroupJobFailure::Panic));
            }
        }
    }
}

/// Whether the same owned publication reached its actual boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassCommitProgress {
    #[cfg_attr(not(test), allow(dead_code))]
    // No production poll_commit reports Pending yet; tests script it.
    Pending,
    Published,
}

/// What one retained-block disposal concluded: the block still needs its
/// owning driver (`Pending`) or its owners reconciled (`Resolved`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockDisposition {
    Pending,
    Resolved,
}

/// The classic loop's pass side: one pass's collection, its application at
/// `now`, and the batch commit.
pub(crate) trait PassDriver<Pin> {
    type Host: LaneHost<Pin> + ?Sized;
    fn host(&mut self) -> &mut Self::Host;
    /// The pass's collection job, built on the loop's thread.
    fn collector(&mut self) -> CollectJob;
    fn collection_control(&self) -> Option<CollectionControl> {
        None
    }
    /// Applies what the collection returned (an error goes through the
    /// pass failure policy), with `identity` as the native identity.
    fn apply(
        &mut self,
        collected: CollectedPass,
        identity: &mut dyn NativeIdentity<Pin>,
        now_ns: u64,
    ) -> Result<PassReport>;
    fn commit(&mut self, engine_changed: bool) -> Result<()>;
    /// Poll the same publication. Only its first call carries the applied
    /// engine change; every retry passes false and resumes original ownership.
    /// If a service hook completed it, acknowledge that same publication;
    /// do not prepare or publish another phase in its place.
    fn poll_commit(&mut self, engine_changed: bool) -> Result<PassCommitProgress> {
        self.commit(engine_changed)?;
        Ok(PassCommitProgress::Published)
    }

    /// `poll_commit` with the active lane's image-acquisition
    /// handle for this call: production drivers forward it to the
    /// coordinator commit entry. The default ignores the handle and
    /// polls as before.
    fn poll_commit_with_acquisition(
        &mut self,
        engine_changed: bool,
        _acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        self.poll_commit(engine_changed)
    }

    /// `on_tick` with the active lane's image-acquisition handle
    /// for this tick: services that can reach a physical
    /// publication prepare (the Joint machine) forward it the same
    /// way. The default ignores the handle and ticks as before.
    fn on_tick_with_acquisition(&mut self, _acquisition: Option<&mut dyn ImageAcquisition>) {
        self.on_tick()
    }
    /// An earlier owned publication fences the next collected pass's apply.
    fn publication_pending(&self) -> bool {
        false
    }
    /// Consume a scoped completion after its real registry publication.
    fn finish_pass(&mut self, _report: &mut PassReport) -> Result<()> {
        Ok(())
    }
    /// Whether a snapshot (no deadline) owes another pass after the
    /// last completion: the cgroup driver says yes while decode
    /// progress is unfinished and advancing, so a member larger than
    /// one pass allowance converges instead of publishing partial.
    /// The cgroup driver answers only without a run deadline (a
    /// duration run past its deadline still ends); every other
    /// driver says no and keeps the single snapshot pass. `&mut`
    /// because granting the one settle pass records the grant.
    fn snapshot_resume_pending(&mut self) -> bool {
        false
    }
    /// Service optional jobs with the sole retained native capture. The loop
    /// calls this after ring service and before the display tick. Absent native
    /// capture stays explicit; callers cannot create a second query owner.
    fn on_native_service(&mut self, _capture: Option<&mut dyn CaptureLane<Pin>>) {}
    /// Once per service tick, after the lane's own service (C5.3: the
    /// interactive dashboard draws here). It must return within a small
    /// bound: it shares the tick.
    fn on_tick(&mut self) {}
    /// Gate new work promptly when an owned publication leaves the loop.
    /// This hook must only latch the stop: no terminal I/O, new drain,
    /// publication, owner extraction or blocking disposal. The caller keeps
    /// this driver/coordinator beside the returned retained run. The loop
    /// owns the separate once-only host stop gate, including an F9 latch.
    fn on_publication_suspended(&mut self) {}
    /// Spend one cooperative credit on a retained block's owned
    /// disposition: one driver step, never a replay of the failed
    /// callback. `Pending` keeps the block; `Resolved` hands it to the
    /// loop's disposition table; `Err` keeps the block and the first error.
    /// The pass reads through `run`: a separate `&RetainedPass` cannot
    /// borrow beside `&mut run` (E0502).
    fn dispose_retained<L>(
        &mut self,
        _block: RetainedBlock,
        _run: &mut RetainedClassicRun<L>,
        _budget: &mut RetainedWorkBudget,
    ) -> Result<BlockDisposition> {
        Ok(BlockDisposition::Pending)
    }
    /// The pass loop ended (stop, deadline, cancellation or error) and
    /// the lane is about to retire: gate promptly anything the stop
    /// must fence before the (possibly slow) retirement runs. Called
    /// exactly once per run, before `Publish::Retiring`.
    fn on_stop_requested(&mut self) {}
    /// The loop ended (stop, deadline, cancellation or error): drive
    /// a begun Joint finish (if any) to terminal while its receipts
    /// are fresh — before the lane stop dispatch on the native-lane
    /// path, before the terminal commit on the scan-fallback path.
    /// Called exactly once per run, on exactly one of the two paths;
    /// drivers without a Joint finish ignore it.
    fn settle_joint_finish(&mut self) {}
    /// The lane retired and staged its stop; the final commit runs
    /// next. A driver with its own terminal evidence finalizes it
    /// here, before that commit publishes.
    fn on_lane_stopped(&mut self) {}
}

/// The collection wait below with a run-deadline check: when the deadline
/// passes while the worker still runs, the wait names the overrun once
/// (stderr in production, recorded for tests) and keeps servicing while the
/// worker publishes progress — abandoning the detached worker, so the run
/// publishes prior passes with a named gap instead of hanging, only after
/// `stall_window` without movement. An operator stop abandons after the
/// short `grace` regardless of progress, so Ctrl-C ends the run with output.
/// When the worker cannot be spawned, the wait refuses with `SpawnFailed`
/// instead of running the job inline (a trigger could land mid-run); only
/// the statically-unarmed wait below keeps the inline fallback.
#[allow(clippy::too_many_arguments)] // One bounded wait over the job, tick, triggers, bounds and sink.
pub(crate) fn collect_off_thread_with_deadline<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
    tick: Duration,
    service: &mut dyn FnMut(),
    deadline: Option<Instant>,
    stop: &dyn Fn() -> bool,
    grace: Duration,
    stall_window: Duration,
    progress: &CollectionProgress,
) -> CollectionOutcome<T> {
    collect_off_thread_inner(
        job,
        tick,
        service,
        deadline,
        stop,
        grace,
        stall_window,
        progress,
        false,
    )
}

/// Whether the last wait named a passed deadline (tests drain it).
#[cfg(test)]
pub(crate) fn take_collection_deadline_noted_for_test() -> bool {
    collection_deadline_test::take_noted()
}

#[cfg(test)]
pub(crate) mod collection_deadline_test {
    use std::cell::Cell;
    thread_local! {
        static NOTED: Cell<bool> = const { Cell::new(false) };
    }
    pub(super) fn note() {
        NOTED.with(|noted| noted.set(true));
    }
    pub(super) fn take_noted() -> bool {
        NOTED.with(|noted| noted.replace(false))
    }
}

/// Runs `job` on an owned worker thread and calls `service` every `tick`
/// until its result arrives (C5.7, ruling D8): the lifecycle ring is
/// serviced while the scope is collected, not only between passes. The
/// result crosses back over a channel; the worker owns everything it reads.
/// The statically-unarmed wait: no deadline and a never-true stop, so no
/// trigger can ever arrive. A worker that cannot be spawned runs `job` here
/// instead (exactly a direct call); a worker panic resumes here; the value
/// always crosses back. Test-only by construction: production waits check
/// the deadline, so the inline fallback is unreachable from run loops.
#[cfg(test)]
pub(crate) fn collect_off_thread<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
    tick: Duration,
    service: &mut dyn FnMut(),
) -> T {
    let progress = CollectionProgress::new();
    match collect_off_thread_inner(
        job,
        tick,
        service,
        None,
        &|| false,
        Duration::MAX,
        Duration::MAX,
        &progress,
        true,
    ) {
        CollectionOutcome::Completed(value) => value,
        CollectionOutcome::Abandoned(_) => {
            unreachable!("no stop or deadline can trigger abandonment")
        }
        CollectionOutcome::SpawnFailed => {
            unreachable!("the unarmed wait inlines on spawn failure")
        }
    }
}

#[allow(clippy::too_many_arguments)] // One bounded wait over the job, tick, triggers, bounds and sink.
fn collect_off_thread_inner<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
    tick: Duration,
    service: &mut dyn FnMut(),
    deadline: Option<Instant>,
    stop: &dyn Fn() -> bool,
    grace: Duration,
    stall_window: Duration,
    progress: &CollectionProgress,
    // True only for the statically-unarmed wait (no deadline, never-true
    // stop): no trigger can ever arrive there, so running inline on spawn
    // failure is exactly a direct call. Armed waits always refuse instead.
    inline_on_spawn_failure: bool,
) -> CollectionOutcome<T> {
    use std::sync::mpsc::{self, RecvTimeoutError};
    // The job waits here until the worker takes it, so the unarmed wait can
    // still run it inline on spawn failure (armed waits refuse instead).
    // Shared (not scoped): the worker is owned, and on abandonment its
    // handle drops and the wedged thread detaches.
    let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(job)));
    let (sender, results) = mpsc::sync_channel(1);
    let worker = if worker_spawn_test_failure() {
        Err(std::io::Error::other("injected collection spawn failure"))
    } else {
        let slot = std::sync::Arc::clone(&slot);
        std::thread::Builder::new()
            .name("p11scope-collect".into())
            .spawn(move || {
                let job = slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(job) = job {
                    let _ = sender.send(job());
                }
            })
    };
    let worker = match worker {
        Ok(worker) => worker,
        Err(error) => {
            if abandon_trigger(deadline, stop).is_some() {
                // A stop or deadline already pends and no worker exists to
                // detach: refuse at once as a spawn failure (never a wedged
                // worker: nothing ran and no bound elapsed) instead of
                // running a possibly wedged read inline on the loop thread.
                let _ = crate::sink::try_stderr_line(&spawn_failed_line(&error));
                return CollectionOutcome::SpawnFailed;
            }
            if !inline_on_spawn_failure {
                // No trigger pends, but one could land mid-run: refuse
                // instead of running a possibly wedged job inline on the
                // loop thread. The run loop publishes prior passes with
                // the named spawn gap.
                let _ = crate::sink::try_stderr_line(&spawn_failed_line(&error));
                return CollectionOutcome::SpawnFailed;
            }
            // The statically-unarmed wait only (see the parameter): no
            // trigger can ever arrive, so this is exactly a direct call.
            let job = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .expect("an unspawned worker never took the job");
            return CollectionOutcome::Completed(job());
        }
    };
    let mut schedule = TickSchedule::starting(Instant::now(), tick);
    let mut deadline_noted = false;
    let mut stop_grace_start: Option<Instant> = None;
    let mut stall = StallWatch::start(progress);
    loop {
        match results.recv_timeout(schedule.wait(Instant::now())) {
            Ok(value) => {
                // The worker sent, so it is exiting; the join reaps it.
                let _ = worker.join();
                return CollectionOutcome::Completed(value);
            }
            Err(RecvTimeoutError::Timeout) => {
                service();
                schedule.advance(Instant::now());
                // Name a passed run deadline once while the worker still
                // runs, with the rule that now governs the wait: it holds
                // while the worker publishes progress and abandons only
                // after the no-progress window — the evidence is kept for
                // a progressing pass, not unconditionally.
                if !deadline_noted && deadline.is_some_and(|end| Instant::now() >= end) {
                    deadline_noted = true;
                    let _ = crate::sink::try_stderr_line(&format!(
                        "p11scope: the run deadline passed while this pass was still collecting; \
                         waiting while it progresses, abandoning after {stall_window:?} without progress"
                    ));
                    #[cfg(test)]
                    collection_deadline_test::note();
                }
                // An operator stop abandons after the short grace (progress
                // ignored — the operator wants out). A passed deadline
                // abandons only after the no-progress window, so a
                // slow-but-progressing pass completes and publishes.
                let now = Instant::now();
                let stalled = stall.stalled(now, stall_window);
                if stop() {
                    let start = *stop_grace_start.get_or_insert(now);
                    if now.duration_since(start) >= grace {
                        // Detach: dropping the handle frees the wait; the
                        // wedged worker keeps running and its late send
                        // fails silently once this receiver is gone.
                        drop(worker);
                        let _ = crate::sink::try_stderr_line(&abandon_collection_line(
                            CollectionAbandonCause::OperatorStop,
                            grace,
                        ));
                        return CollectionOutcome::Abandoned(CollectionAbandonCause::OperatorStop);
                    }
                } else {
                    stop_grace_start = None;
                    if deadline.is_some_and(|end| now >= end) && stalled {
                        drop(worker);
                        let _ = crate::sink::try_stderr_line(&abandon_collection_line(
                            CollectionAbandonCause::Deadline,
                            stall_window,
                        ));
                        return CollectionOutcome::Abandoned(CollectionAbandonCause::Deadline);
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => match worker.join() {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(()) => unreachable!("the worker sends its result before it ends"),
            },
        }
    }
}

fn worker_spawn_test_failure() -> bool {
    #[cfg(test)]
    {
        worker_spawn_test::take_failure()
    }
    #[cfg(not(test))]
    {
        false
    }
}

#[cfg(test)]
pub(crate) mod worker_spawn_test {
    use std::cell::Cell;
    thread_local! {
        static FAIL: Cell<bool> = const { Cell::new(false) };
    }
    pub(super) fn take_failure() -> bool {
        FAIL.with(|flag| flag.replace(false))
    }
    pub(crate) fn fail_next<R>(run: impl FnOnce() -> R) -> R {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                FAIL.with(|flag| flag.set(self.0));
            }
        }
        let _restore = Restore(FAIL.with(|flag| flag.replace(true)));
        run()
    }
}

/// A fixed-rate tick schedule (C5.3): each tick falls due one period after
/// the previous one fell due, not one period after its work ended. Work a
/// tick does after the lifecycle ring's service (the dashboard's draw)
/// therefore never pushes the next ring service later; a tick whose work
/// overran a whole period makes the next one due at once (never a burst).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TickSchedule {
    due: Instant,
    period: Duration,
}

impl TickSchedule {
    pub(crate) fn starting(now: Instant, period: Duration) -> Self {
        Self {
            due: now + period,
            period,
        }
    }

    /// How long until the next tick is due (zero once it is).
    pub(crate) fn wait(&self, now: Instant) -> Duration {
        self.due.saturating_duration_since(now)
    }

    /// The tick that was due has run (its work ended at `now`).
    pub(crate) fn advance(&mut self, now: Instant) {
        self.due += self.period;
        if self.due < now {
            self.due = now;
        }
    }
}

/// What the loop hands its publisher after each commit.
pub(crate) enum Publish<'a> {
    /// A committed pass; its events include the native events.
    Pass { report: &'a PassReport, now_ns: u64 },
    /// The native stop begins: `attached` endpoints in `links` kernel
    /// links get up to `budget` to detach before the document reads
    /// unsettled.
    Retiring {
        attached: usize,
        links: usize,
        budget: Duration,
    },
    /// The terminal commit: the native stop's commit with the events it
    /// staged, or a scan-only zero-pass stop's diagnostic commit with no
    /// events. Both stream under a `final` pass marker with zero scan
    /// counts, so gap accounting still sums without claiming a pass.
    Stop {
        events: &'a [CallerEvent],
        now_ns: u64,
    },
}

/// The classic loop, scan or native: passes until the clock ends it (an
/// operator stop or passed deadline ends it before the first pass too:
/// without a collection control the loop gates the host and runs zero
/// passes, like a cancelled scoped startup), service ticks between them,
/// and — for the native lane — the bounded stop and its commit. The final
/// sinks are the caller's.
/// A finalized outcome keeps stopped native ownership through final sinks.
/// An unfinished completion instead returns its original phase and owners;
/// callers must match completion before extracting or dropping the driver.
#[must_use = "match the completion while retaining the original driver and coordinator"]
pub(crate) struct ClassicOutcome<L> {
    pub(crate) stopped: Option<Stopped<L>>,
    pub(crate) error: Option<anyhow::Error>,
    /// `Some` exactly when the run ended with zero completed passes by
    /// stop/deadline (not error): the finalizer emits one stderr line
    /// from it beside the staged scope gap.
    pub(crate) zero_pass: Option<ZeroPassStop>,
    /// Completion still owns work. The native owner may already be stopped;
    /// keep the original driver/coordinator through its final publication.
    pub(crate) retained: Option<RetainedClassicRun<L>>,
}

/// These states record once-only work, never inferred from a readiness flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppliedPassPhase {
    FirstCommit,
    FirstCommitAttempted,
    FirstPublished,
    ScopedCompletionAttempted,
    /// The first commit published and finish_pass was called exactly once.
    /// It mutated this report before failing; do not invoke it again.
    ScopedCompletionFailed,
    ScopedFinished,
    /// Scoped completion and the after-cgroup hook (or its stop skip) have
    /// already run once. Only the original second publication may resume.
    ScopedReceipts,
    ScopedReceiptsAttempted,
    ReadyToEmit,
    EmissionAttempted,
    Emitted,
}

/// One call's cooperative work allowance, separate from the run's stop clock.
pub(crate) struct RetainedWorkBudget {
    pub(crate) remaining_actions: usize,
    pub(crate) deadline: Instant,
}

/// Only the actual owning driver can reconcile these states. No readiness
/// flag, retry or generic error conversion supplies that disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetainedBlock {
    /// The original unapplied collection still needs its owned disposition.
    Collected,
    /// Scoped completion was attempted; preserve the same mutated report.
    ScopedCompletion,
    /// A commit or publisher callback failed; its attempt cannot be replayed.
    Publication,
    /// Native stop admission was refused; keep the original native phase.
    Native,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetainedServiceCursor {
    Poll,
    HoldNative,
    ServiceNative,
    Tick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetainedTerminalPhase {
    ScopedStartupGap,
    ScopedStartupCommit,
    ScopedStartupCommitAttempted,
    FailureGap,
    ZeroPassGap,
    Retiring,
    RetiringAttempted,
    NativeStop,
    LaneStopped,
    FinalCommit,
    FinalCommitAttempted,
    EmitStop,
    EmitStopAttempted,
    Complete,
}

// The original capture moves once through these phases. Keep that bounded
// ownership inline rather than allocate while returning a failed operation.
#[allow(clippy::large_enum_variant)]
pub(crate) enum RetainedNative<L> {
    Live(NativeLane<L>),
    Stopping(NativeStop<L>),
    Stopped(Stopped<L>),
}

// Move the bounded original owners inline; boxing would add a fallible
// allocation and resource charge precisely on this failure handoff.
#[allow(clippy::large_enum_variant)]
pub(crate) enum RetainedPass {
    /// Publication began before any new pass. Never fabricate a collection
    /// or report just to return the existing driver/native ownership.
    BeforeCollection,
    #[cfg_attr(not(test), allow(dead_code))]
    // Production matches the variant and discards (C1); only tests read the collection.
    Collected {
        collected: CollectedPass,
        scan_now_ns: u64,
    },
    Applied {
        report: PassReport,
        phase: AppliedPassPhase,
    },
    /// The original pass was disposed or emitted successfully. Terminal
    /// progress owns its native state and diagnostic accounting separately.
    Terminal { phase: RetainedTerminalPhase },
}

/// An unfinished completion, any existing pass and the same native owner,
/// with the loop's original stop accounting. This is not a second work
/// queue or a terminal receipt. Default synchronous drivers never
/// retain a run; only the suspending path builds one.
pub(crate) struct RetainedClassicRun<L> {
    pub(crate) pass: RetainedPass,
    pub(crate) native: Option<RetainedNative<L>>,
    pub(crate) control: Option<CollectionControl>,
    pub(crate) completed_passes: u64,
    pub(crate) discarded_collections: u64,
    pub(crate) elapsed: Duration,
    pub(crate) stop_cause: Option<ZeroPassCause>,
    pub(crate) host_stopped: bool,
    pub(crate) block: Option<RetainedBlock>,
    /// Best-effort scan diagnostic failures retain their error without
    /// changing the ordinary run-status channel (F9).
    pub(crate) terminal_callback_error: Option<anyhow::Error>,
    loop_started_at: Instant,
    service: RetainedServiceCursor,
    terminal_zero_pass: Option<ZeroPassStop>,
}

// Move the bounded original owners inline; boxing would add a fallible
// allocation and resource charge precisely on this failure handoff.
#[allow(clippy::large_enum_variant)]
pub(crate) enum ClassicCompletion<L> {
    Finalized {
        stopped: Option<Stopped<L>>,
        error: Option<anyhow::Error>,
        zero_pass: Option<ZeroPassStop>,
    },
    Retained {
        run: RetainedClassicRun<L>,
        error: Option<anyhow::Error>,
    },
}

impl<L> ClassicOutcome<L> {
    /// A retained result must stay beside its original driver/coordinator.
    /// Reject malformed mixed outcomes without dropping either owner.
    #[allow(clippy::result_large_err)] // Returning the original owners is the failure contract.
    pub(crate) fn into_completion(self) -> std::result::Result<ClassicCompletion<L>, Self> {
        if self.retained.is_some() && (self.stopped.is_some() || self.zero_pass.is_some()) {
            return Err(self);
        }
        Ok(match self.retained {
            Some(run) => ClassicCompletion::Retained {
                run,
                error: self.error,
            },
            None => ClassicCompletion::Finalized {
                stopped: self.stopped,
                error: self.error,
                zero_pass: self.zero_pass,
            },
        })
    }
}

impl<L> std::fmt::Debug for ClassicOutcome<L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClassicOutcome")
            .field("stopped", &self.stopped.is_some())
            .field("retained", &self.retained.is_some())
            .field("error", &self.error)
            .field("zero_pass", &self.zero_pass)
            .field(
                "terminal_callback_error",
                &self
                    .retained
                    .as_ref()
                    .and_then(|run| run.terminal_callback_error.as_ref()),
            )
            .finish()
    }
}

/// Select the retained native stop disposition: an error stops through the
/// error path, a lane with completed passes through completion, a scoped
/// lane through scoped cancellation, and any other sampled stop through the
/// unscoped cancellation. No selection means the stop has no admissible
/// disposition yet (N1). The loop arm and block disposal share this one rule.
fn select_native_stop_disposition<Pin, L>(
    lane: &NativeLane<L>,
    error_is_some: bool,
    stop_cause: Option<ZeroPassCause>,
    host_stopped: bool,
) -> Option<NativeStopDisposition>
where
    L: CaptureLane<Pin>,
{
    if error_is_some {
        Some(NativeStopDisposition::Error)
    } else if lane.passes > 0 {
        Some(NativeStopDisposition::Completed)
    } else if matches!(lane.capture.scope_coverage(), CaptureScopeCoverage::Cgroup) {
        Some(NativeStopDisposition::CancelledScoped)
    } else if stop_cause.is_some() && host_stopped {
        Some(NativeStopDisposition::CancelledUnscoped)
    } else {
        None
    }
}

/// A published final commit still owes the stop emission while a native
/// owner or a zero-pass diagnostic remains.
fn terminal_stop_due<L>(
    native: &Option<RetainedNative<L>>,
    terminal_zero_pass: &Option<ZeroPassStop>,
) -> bool {
    native.is_some() || terminal_zero_pass.is_some()
}

/// Apply the retained-block disposition table to a `Resolved` block: set the
/// next phase with its owned side effect (discard accounting, a first error,
/// the host gate, the scoped gap). Returns false for a pairing the table
/// does not cover, so the caller restores the block instead of completing
/// uncertain work.
fn resolve_retained_block<Pin, D, L>(
    driver: &mut D,
    run: &mut RetainedClassicRun<L>,
    error: &mut Option<anyhow::Error>,
    block: RetainedBlock,
) -> bool
where
    D: PassDriver<Pin>,
    L: CaptureLane<Pin>,
{
    let stop_due = terminal_stop_due(&run.native, &run.terminal_zero_pass);
    match (block, &mut run.pass) {
        // P1, P3-P5, P7: the failed publication is never replayed; the
        // terminal failure gap reports the retained first error.
        (
            RetainedBlock::Publication,
            pass @ (RetainedPass::BeforeCollection
            | RetainedPass::Applied {
                phase:
                    AppliedPassPhase::FirstCommitAttempted
                    | AppliedPassPhase::ScopedReceiptsAttempted
                    | AppliedPassPhase::EmissionAttempted,
                ..
            }
            | RetainedPass::Terminal {
                phase: RetainedTerminalPhase::ScopedStartupCommitAttempted,
            }),
        ) => {
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::FailureGap,
            };
            true
        }
        // P2: discard the unapplied collection exactly like C1, then report
        // the retained publication failure.
        (RetainedBlock::Publication, pass @ RetainedPass::Collected { .. }) => {
            if let RetainedPass::Collected { collected, .. } = &*pass {
                driver.host().note_discarded_collection(collected);
            }
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::FailureGap,
            };
            run.discarded_collections += 1;
            true
        }
        // P6: without a collection control there is no startup gap to note;
        // record that own first error, then report the failure gap.
        (
            RetainedBlock::Publication,
            pass @ RetainedPass::Terminal {
                phase: RetainedTerminalPhase::ScopedStartupGap,
            },
        ) if run
            .control
            .as_ref()
            .is_none_or(|control| control.check().is_ok()) =>
        {
            error.get_or_insert(anyhow!("scoped startup gap without collection control"));
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::FailureGap,
            };
            true
        }
        // P8: back to the native stop, where the set error admits the error
        // disposition.
        (
            RetainedBlock::Publication,
            pass @ RetainedPass::Terminal {
                phase: RetainedTerminalPhase::RetiringAttempted,
            },
        ) => {
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::NativeStop,
            };
            true
        }
        // P9: like a published final commit, the stop emission is still due
        // while a native owner or a zero-pass diagnostic remains.
        (
            RetainedBlock::Publication,
            pass @ RetainedPass::Terminal {
                phase: RetainedTerminalPhase::FinalCommitAttempted,
            },
        ) => {
            *pass = RetainedPass::Terminal {
                phase: if stop_due {
                    RetainedTerminalPhase::EmitStop
                } else {
                    RetainedTerminalPhase::Complete
                },
            };
            true
        }
        // P10: the failed stop emission never replays; the run completes
        // with its retained error.
        (
            RetainedBlock::Publication,
            pass @ RetainedPass::Terminal {
                phase: RetainedTerminalPhase::EmitStopAttempted,
            },
        ) => {
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::Complete,
            };
            true
        }
        // C1: release the unapplied collection's context by dropping it (the
        // joint raw side stays untouched), count the discard, and continue
        // with the failure gap on error or the zero-pass gap without one.
        (RetainedBlock::Collected, pass @ RetainedPass::Collected { .. }) => {
            if let RetainedPass::Collected { collected, .. } = &*pass {
                driver.host().note_discarded_collection(collected);
            }
            *pass = RetainedPass::Terminal {
                phase: if error.is_some() {
                    RetainedTerminalPhase::FailureGap
                } else {
                    RetainedTerminalPhase::ZeroPassGap
                },
            };
            run.discarded_collections += 1;
            true
        }
        // S1: the mutated report is preserved without retry; note the scoped
        // gap once (leaving the phase makes a second note impossible), then
        // report the failure gap.
        (
            RetainedBlock::ScopedCompletion,
            pass @ RetainedPass::Applied {
                phase:
                    AppliedPassPhase::ScopedCompletionAttempted
                    | AppliedPassPhase::ScopedCompletionFailed,
                ..
            },
        ) => {
            let reason = error.as_ref().map_or_else(
                || "completion outcome unavailable".to_string(),
                |error| format!("{error:#}"),
            );
            driver
                .host()
                .note_scope_gap("scoped completion failed".into(), reason);
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::FailureGap,
            };
            true
        }
        // N1/N2: back to the native stop. Without a sampled stop there is
        // nothing to admit yet; with one, gate the host once when needed. A
        // selected but refused admission records its own first error, which
        // then admits the error disposition.
        (
            RetainedBlock::Native,
            RetainedPass::Terminal {
                phase: RetainedTerminalPhase::NativeStop,
            },
        ) => {
            let Some(RetainedNative::Live(lane)) = run.native.as_ref() else {
                return true;
            };
            match select_native_stop_disposition(
                lane,
                error.is_some(),
                run.stop_cause,
                run.host_stopped,
            ) {
                None if run.stop_cause.is_none() => false,
                None => {
                    if !run.host_stopped {
                        driver.host().stop_coordinator();
                        run.host_stopped = true;
                    }
                    true
                }
                Some(disposition) => {
                    if !lane.finite_stop_admissible(disposition, run.control.as_ref()) {
                        error.get_or_insert(anyhow!("native stop admission refused"));
                    }
                    true
                }
            }
        }
        // N3: a live native owner at completion returns to the native stop;
        // the capture is never dropped there.
        (
            RetainedBlock::Native,
            pass @ RetainedPass::Terminal {
                phase: RetainedTerminalPhase::Complete,
            },
        ) => {
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::NativeStop,
            };
            true
        }
        // No table row covers this pairing: keep the block.
        _ => false,
    }
}

/// One retained-loop hold quantum (NB5): drains a bounded lifecycle
/// quantum into the lane's held batches when both shared caps still
/// have room (lifecycle plus INFO shells). True when it drained.
fn hold_native_quantum<Pin, L>(lane: &mut NativeLane<L>, rows: usize, deadline: Instant) -> bool
where
    L: CaptureLane<Pin>,
{
    let room = lane.windows.held_records.saturating_sub(lane.held_records);
    if room == 0 || lane.batches_held() >= lane.windows.held_batches {
        return false;
    }
    let window = ReadWindow::new(rows.min(room).max(1), deadline)
        .expect("positive room in the original held-record bound");
    let batch = lane.drain_within(window);
    lane.held_records += batch.records.len();
    lane.held.push(batch);
    true
}

/// Service an already gated, retained run for one finite cooperative slice.
/// The same driver/coordinator must remain beside every returned owner. This
/// never launches another collector or invents a disposition for a failed
/// callback. A deadline limits which actions start; callbacks are not preempted.
/// The phase-aware driver must restrict its service/terminal hooks to the
/// original owned work after suspension; this grants no fresh admission.
pub(crate) fn poll_retained_classic<Pin, D, L>(
    driver: &mut D,
    mut run: RetainedClassicRun<L>,
    mut error: Option<anyhow::Error>,
    clock: &LoopClock<'_>,
    budget: &mut RetainedWorkBudget,
    publish: &mut dyn FnMut(&mut D, Publish<'_>) -> Result<()>,
) -> ClassicOutcome<L>
where
    D: PassDriver<Pin>,
    L: CaptureLane<Pin>,
{
    // In particular, do not sample stateful stop/clock callbacks with zero
    // allowance, or touch a blocked owner without its actual disposition.
    let mut finalized = false;
    while budget.remaining_actions > 0 {
        let now = clock.now();
        if now >= budget.deadline {
            break;
        }
        budget.remaining_actions -= 1;
        if run.stop_cause.is_none() {
            run.stop_cause = publication_stop_cause(run.control.as_ref(), clock);
        }
        run.elapsed = run
            .elapsed
            .max(now.saturating_duration_since(run.loop_started_at));

        // A blocked owner spends this credit on one disposal step through
        // its owning driver. The service cursor never runs while blocked.
        if let Some(block) = run.block.take() {
            match driver.dispose_retained(block, &mut run, budget) {
                Ok(BlockDisposition::Pending) => {
                    run.block = Some(block);
                    break;
                }
                Err(next) => {
                    run.block = Some(block);
                    error.get_or_insert(next);
                    break;
                }
                Ok(BlockDisposition::Resolved) => {
                    if !resolve_retained_block(driver, &mut run, &mut error, block) {
                        run.block = Some(block);
                        break;
                    }
                    continue;
                }
            }
        }

        // A one-action caller resumes the saved service cursor; it cannot
        // restart at poll_commit forever and starve the retained native owner.
        match run.service {
            RetainedServiceCursor::HoldNative => {
                if let Some(RetainedNative::Live(lane)) = run.native.as_mut() {
                    let rows = lane.windows.discovery_records;
                    let deadline = budget.deadline.min(now + lane.windows.discovery_budget);
                    hold_native_quantum(lane, rows, deadline);
                }
                run.service = RetainedServiceCursor::ServiceNative;
                continue;
            }
            RetainedServiceCursor::ServiceNative => {
                run.service = RetainedServiceCursor::Tick;
                let capture: Option<&mut dyn CaptureLane<Pin>> = match run.native.as_mut() {
                    Some(RetainedNative::Live(lane)) => Some(&mut lane.capture),
                    Some(RetainedNative::Stopping(stop)) => Some(&mut stop.lane.capture),
                    Some(RetainedNative::Stopped(stopped)) => Some(&mut stopped.capture),
                    None => None,
                };
                driver.on_native_service(capture);
                continue;
            }
            RetainedServiceCursor::Tick => {
                run.service = RetainedServiceCursor::Poll;
                driver.on_tick_with_acquisition(retained_acquisition(&mut run.native));
                continue;
            }
            RetainedServiceCursor::Poll => {}
        }

        let mut failure: Option<(RetainedBlock, anyhow::Error, bool)> = None;
        match &mut run.pass {
            RetainedPass::BeforeCollection => match driver
                .poll_commit_with_acquisition(false, retained_acquisition(&mut run.native))
            {
                Ok(PassCommitProgress::Pending) => run.service = RetainedServiceCursor::HoldNative,
                Ok(PassCommitProgress::Published) => {
                    run.pass = RetainedPass::Terminal {
                        phase: if error.is_none()
                            && run.completed_passes == 0
                            && run
                                .control
                                .as_ref()
                                .is_some_and(|control| control.check().is_err())
                        {
                            RetainedTerminalPhase::ScopedStartupGap
                        } else {
                            RetainedTerminalPhase::FailureGap
                        },
                    }
                }
                Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
            },
            RetainedPass::Collected { .. } => {
                // Stop fenced apply. The real driver must dispose/reconcile
                // this exact collection and its original cgroup context.
                run.block = Some(RetainedBlock::Collected);
            }
            RetainedPass::Applied { report, phase } => match *phase {
                AppliedPassPhase::FirstCommit => {
                    *phase = AppliedPassPhase::FirstCommitAttempted;
                    match driver
                        .poll_commit_with_acquisition(false, retained_acquisition(&mut run.native))
                    {
                        Ok(PassCommitProgress::Pending) => {
                            *phase = AppliedPassPhase::FirstCommit;
                            run.service = RetainedServiceCursor::HoldNative;
                        }
                        Ok(PassCommitProgress::Published) => {
                            *phase = AppliedPassPhase::FirstPublished
                        }
                        Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
                    }
                }
                AppliedPassPhase::FirstPublished => {
                    if run.control.is_some() {
                        *phase = AppliedPassPhase::ScopedCompletionAttempted;
                        match driver.finish_pass(report) {
                            Ok(()) => *phase = AppliedPassPhase::ScopedFinished,
                            Err(next) => {
                                *phase = AppliedPassPhase::ScopedCompletionFailed;
                                failure = Some((RetainedBlock::ScopedCompletion, next, false));
                            }
                        }
                    } else {
                        *phase = AppliedPassPhase::ReadyToEmit;
                    }
                }
                AppliedPassPhase::ScopedFinished => {
                    // Every suspended run was already host-gated. Record the
                    // after-cgroup extension SKIP once; only the completion's
                    // already-owned receipt/events may publish from here.
                    *phase = AppliedPassPhase::ScopedReceipts;
                }
                AppliedPassPhase::ScopedReceipts => {
                    *phase = AppliedPassPhase::ScopedReceiptsAttempted;
                    match driver
                        .poll_commit_with_acquisition(false, retained_acquisition(&mut run.native))
                    {
                        Ok(PassCommitProgress::Pending) => {
                            *phase = AppliedPassPhase::ScopedReceipts;
                            run.service = RetainedServiceCursor::HoldNative;
                        }
                        Ok(PassCommitProgress::Published) => *phase = AppliedPassPhase::ReadyToEmit,
                        Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
                    }
                }
                AppliedPassPhase::ReadyToEmit => {
                    *phase = AppliedPassPhase::EmissionAttempted;
                    // Match the existing loop's count-before-output rule. An
                    // output callback can have partially emitted before Err.
                    run.completed_passes += 1;
                    match publish(
                        driver,
                        Publish::Pass {
                            report,
                            now_ns: now_ns(),
                        },
                    ) {
                        Ok(()) => *phase = AppliedPassPhase::Emitted,
                        Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
                    }
                }
                AppliedPassPhase::Emitted => {
                    run.pass = RetainedPass::Terminal {
                        phase: RetainedTerminalPhase::FailureGap,
                    };
                }
                AppliedPassPhase::ScopedCompletionAttempted
                | AppliedPassPhase::ScopedCompletionFailed => {
                    run.block = Some(RetainedBlock::ScopedCompletion);
                }
                AppliedPassPhase::FirstCommitAttempted
                | AppliedPassPhase::ScopedReceiptsAttempted
                | AppliedPassPhase::EmissionAttempted => {
                    run.block = Some(RetainedBlock::Publication);
                }
            },
            RetainedPass::Terminal { phase } => match *phase {
                RetainedTerminalPhase::ScopedStartupGap => {
                    let reason = match run
                        .control
                        .as_ref()
                        .and_then(|control| control.check().err())
                    {
                        Some(crate::scope::inventory_cgroup::CollectionStop::OperatorStop) => {
                            "operator stop"
                        }
                        Some(crate::scope::inventory_cgroup::CollectionStop::Deadline) => {
                            "collection deadline"
                        }
                        None => {
                            run.block = Some(RetainedBlock::Publication);
                            continue;
                        }
                    };
                    *phase = RetainedTerminalPhase::ScopedStartupCommit;
                    driver.host().note_scope_gap(
                        "cgroup collection cancelled before launch".into(),
                        reason.into(),
                    );
                }
                RetainedTerminalPhase::ScopedStartupCommit => {
                    *phase = RetainedTerminalPhase::ScopedStartupCommitAttempted;
                    match driver
                        .poll_commit_with_acquisition(false, retained_acquisition(&mut run.native))
                    {
                        Ok(PassCommitProgress::Pending) => {
                            *phase = RetainedTerminalPhase::ScopedStartupCommit;
                            run.service = RetainedServiceCursor::HoldNative;
                        }
                        Ok(PassCommitProgress::Published) => {
                            *phase = RetainedTerminalPhase::FailureGap
                        }
                        Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
                    }
                }
                RetainedTerminalPhase::FailureGap => {
                    *phase = RetainedTerminalPhase::ZeroPassGap;
                    if let Some(error) = &error {
                        driver.host().note_scope_gap(
                            "inventory capture failed".into(),
                            format!("{error:#}"),
                        );
                    }
                }
                RetainedTerminalPhase::ZeroPassGap => {
                    *phase = RetainedTerminalPhase::Retiring;
                    if error.is_none() && run.completed_passes == 0 {
                        run.terminal_zero_pass = run.stop_cause.map(|cause| ZeroPassStop {
                            cause,
                            discarded: run.discarded_collections,
                            elapsed: run.elapsed,
                        });
                        if let Some(zero) = &run.terminal_zero_pass {
                            driver
                                .host()
                                .note_scope_gap(ZERO_PASS_GAP_SUBJECT.into(), zero.gap_reason());
                        }
                    }
                }
                RetainedTerminalPhase::Retiring => {
                    if let Some(RetainedNative::Live(lane)) = run.native.as_mut() {
                        // Tick progress buffered since the last pass joins the
                        // counts the line reports; the stop's own flush then
                        // no-ops. Without this the line can undercount
                        // `attached` against kernel-truth `links`.
                        lane.flush_tick_progress(driver.host());
                        let load = lane.retirement_load();
                        let point = Publish::Retiring {
                            attached: lane.attached,
                            links: load.links,
                            budget: lane.windows.retirement_budget(load),
                        };
                        *phase = RetainedTerminalPhase::RetiringAttempted;
                        match publish(driver, point) {
                            Ok(()) => *phase = RetainedTerminalPhase::NativeStop,
                            Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
                        }
                    } else if run.native.is_some() {
                        *phase = RetainedTerminalPhase::NativeStop;
                    } else if error.is_some() || run.terminal_zero_pass.is_some() {
                        *phase = RetainedTerminalPhase::FinalCommit;
                    } else {
                        *phase = RetainedTerminalPhase::Complete;
                    }
                }
                RetainedTerminalPhase::NativeStop => {
                    // Terminal phase before the lane can stage its INFO
                    // cut and Finish (state only, no terminal I/O): the
                    // retained path skipped `on_stop_requested`, so
                    // without this the cut, Finish and retirement gap
                    // stage with the ordinary cap and suppress under a
                    // filled log. Idempotent; `on_lane_stopped`
                    // re-enters after the stop.
                    driver.host().enter_terminal_phase();
                    match run.native.take() {
                        Some(RetainedNative::Live(lane)) => {
                            let Some(disposition) = select_native_stop_disposition(
                                &lane,
                                error.is_some(),
                                run.stop_cause,
                                run.host_stopped,
                            ) else {
                                run.native = Some(RetainedNative::Live(lane));
                                run.block = Some(RetainedBlock::Native);
                                continue;
                            };
                            match lane.into_finite_stop::<Pin>(disposition, run.control.as_ref()) {
                                Ok(stop) => run.native = Some(RetainedNative::Stopping(stop)),
                                Err(lane) => {
                                    run.native = Some(RetainedNative::Live(lane));
                                    run.block = Some(RetainedBlock::Native);
                                }
                            }
                        }
                        Some(RetainedNative::Stopping(stop)) => {
                            match stop.step::<Pin, _>(driver.host(), now, budget.deadline, clock) {
                                NativeStopProgress::Pending(stop) => {
                                    run.native = Some(RetainedNative::Stopping(stop))
                                }
                                NativeStopProgress::Stopped(stopped) => {
                                    run.native = Some(RetainedNative::Stopped(stopped));
                                    *phase = RetainedTerminalPhase::LaneStopped;
                                }
                            }
                        }
                        Some(RetainedNative::Stopped(stopped)) => {
                            run.native = Some(RetainedNative::Stopped(stopped));
                            *phase = RetainedTerminalPhase::LaneStopped;
                        }
                        None => *phase = RetainedTerminalPhase::FinalCommit,
                    }
                }
                RetainedTerminalPhase::LaneStopped => {
                    *phase = RetainedTerminalPhase::FinalCommit;
                    driver.on_lane_stopped();
                }
                RetainedTerminalPhase::FinalCommit => {
                    *phase = RetainedTerminalPhase::FinalCommitAttempted;
                    let best_effort = run.native.is_none() && run.terminal_zero_pass.is_some();
                    match driver
                        .poll_commit_with_acquisition(false, retained_acquisition(&mut run.native))
                    {
                        Ok(PassCommitProgress::Pending) => {
                            *phase = RetainedTerminalPhase::FinalCommit;
                            run.service = RetainedServiceCursor::HoldNative;
                        }
                        Ok(PassCommitProgress::Published) => {
                            *phase = if terminal_stop_due(&run.native, &run.terminal_zero_pass) {
                                RetainedTerminalPhase::EmitStop
                            } else {
                                RetainedTerminalPhase::Complete
                            };
                        }
                        Err(next) => {
                            failure = Some((RetainedBlock::Publication, next, best_effort))
                        }
                    }
                }
                RetainedTerminalPhase::EmitStop => {
                    *phase = RetainedTerminalPhase::EmitStopAttempted;
                    let events = match run.native.as_ref() {
                        Some(RetainedNative::Stopped(stopped)) => stopped.events.as_slice(),
                        _ => &[],
                    };
                    let best_effort = run.native.is_none() && run.terminal_zero_pass.is_some();
                    match publish(
                        driver,
                        Publish::Stop {
                            events,
                            now_ns: now_ns(),
                        },
                    ) {
                        Ok(()) => *phase = RetainedTerminalPhase::Complete,
                        Err(next) => {
                            failure = Some((RetainedBlock::Publication, next, best_effort))
                        }
                    }
                }
                RetainedTerminalPhase::ScopedStartupCommitAttempted
                | RetainedTerminalPhase::RetiringAttempted
                | RetainedTerminalPhase::FinalCommitAttempted
                | RetainedTerminalPhase::EmitStopAttempted => {
                    run.block = Some(RetainedBlock::Publication);
                }
                RetainedTerminalPhase::Complete => {
                    // A malformed terminal phase still cannot drop an active
                    // capture. Return its ownership for actual reconciliation.
                    if run
                        .native
                        .as_ref()
                        .is_some_and(|native| !matches!(native, RetainedNative::Stopped(_)))
                    {
                        run.block = Some(RetainedBlock::Native);
                    } else {
                        finalized = true;
                    }
                }
            },
        }
        if let Some((block, next, best_effort)) = failure {
            run.block = Some(block);
            if best_effort {
                run.terminal_callback_error.get_or_insert(next);
            } else {
                error.get_or_insert(next);
            }
        }
        if finalized {
            break;
        }
    }
    if finalized {
        let stopped = match run.native {
            Some(RetainedNative::Stopped(stopped)) => Some(stopped),
            None => None,
            // The guarded completion above retains these owners instead.
            Some(RetainedNative::Live(_)) | Some(RetainedNative::Stopping(_)) => unreachable!(),
        };
        ClassicOutcome {
            stopped,
            error,
            zero_pass: run.terminal_zero_pass,
            retained: None,
        }
    } else {
        ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        }
    }
}

/// Compatibility adapter for existing scripted successful-loop controls.
#[cfg(test)]
#[allow(clippy::result_large_err)] // A failed adapter must return the complete original owners.
pub(crate) fn run_classic<Pin, D, L>(
    driver: &mut D,
    lane: Option<NativeLane<L>>,
    clock: &LoopClock<'_>,
    publish: &mut dyn FnMut(&mut D, Publish<'_>) -> Result<()>,
) -> std::result::Result<Option<Stopped<L>>, ClassicOutcome<L>>
where
    D: PassDriver<Pin>,
    L: CaptureLane<Pin>,
{
    let outcome = run_classic_finalizing(driver, lane, clock, None, publish);
    if outcome.error.is_some() || outcome.retained.is_some() {
        Err(outcome)
    } else {
        Ok(outcome.stopped)
    }
}

enum PublicationWait {
    Published,
    Stopped(ZeroPassCause),
}

fn publication_stop_cause(
    control: Option<&CollectionControl>,
    clock: &LoopClock<'_>,
) -> Option<ZeroPassCause> {
    if let Some(cause) = clock.stop_cause() {
        if cause == ZeroPassCause::OperatorStop
            && let Some(control) = control
        {
            control.cancel();
        }
        return Some(cause);
    }
    control.and_then(|control| match control.check() {
        Err(crate::scope::inventory_cgroup::CollectionStop::OperatorStop) => {
            Some(ZeroPassCause::OperatorStop)
        }
        Err(crate::scope::inventory_cgroup::CollectionStop::Deadline) => {
            Some(ZeroPassCause::Deadline)
        }
        Ok(()) => None,
    })
}

/// The running lane's acquisition handle for one driver call:
/// `Some` exactly while the lane's capture is active.
fn lane_acquisition<Pin, L: CaptureLane<Pin>>(
    lane: &mut Option<NativeLane<L>>,
) -> Option<&mut dyn ImageAcquisition> {
    lane.as_mut()
        .and_then(|lane| lane.capture.image_acquisition())
}

/// The retained run's acquisition handle for one disposal call,
/// across its live/stopping/stopped lane states.
fn retained_acquisition<Pin, L: CaptureLane<Pin>>(
    native: &mut Option<RetainedNative<L>>,
) -> Option<&mut dyn ImageAcquisition> {
    match native.as_mut() {
        Some(RetainedNative::Live(lane)) => lane.capture.image_acquisition(),
        Some(RetainedNative::Stopping(stop)) => stop.lane.capture.image_acquisition(),
        Some(RetainedNative::Stopped(stopped)) => stopped.capture.image_acquisition(),
        None => None,
    }
}

/// Pending work services the same owner but holds new native quanta under
/// the collection bounds. It cannot stage fresh inputs into an unfinished
/// revision. The next ordinary hook or terminal owner stages them once.
fn wait_for_publication<Pin, D, L>(
    driver: &mut D,
    lane: &mut Option<NativeLane<L>>,
    clock: &LoopClock<'_>,
    control: Option<&CollectionControl>,
    mut engine_changed: bool,
    check_before_first_poll: bool,
) -> Result<PublicationWait>
where
    D: PassDriver<Pin>,
    L: CaptureLane<Pin>,
{
    if check_before_first_poll && let Some(cause) = publication_stop_cause(control, clock) {
        return Ok(PublicationWait::Stopped(cause));
    }
    let mut schedule = TickSchedule::starting(Instant::now(), clock.tick);
    loop {
        match driver.poll_commit_with_acquisition(engine_changed, lane_acquisition(lane))? {
            PassCommitProgress::Published => return Ok(PublicationWait::Published),
            PassCommitProgress::Pending => engine_changed = false,
        }
        if let Some(cause) = publication_stop_cause(control, clock) {
            return Ok(PublicationWait::Stopped(cause));
        }
        std::thread::sleep(schedule.wait(Instant::now()));
        if let Some(cause) = publication_stop_cause(control, clock) {
            return Ok(PublicationWait::Stopped(cause));
        }
        if let Some(lane) = lane.as_mut() {
            // The stop was checked immediately above (a pending stop
            // returns before the tick), so this tick still extends. A
            // stop landing mid-tick is one bounded quantum by
            // construction — check-then-act without a lock.
            lane.collecting_tick(true);
        }
        if let Some(cause) = publication_stop_cause(control, clock) {
            return Ok(PublicationWait::Stopped(cause));
        }
        driver.on_native_service(
            lane.as_mut()
                .map(|lane| &mut lane.capture as &mut dyn CaptureLane<Pin>),
        );
        if let Some(cause) = publication_stop_cause(control, clock) {
            return Ok(PublicationWait::Stopped(cause));
        }
        driver.on_tick_with_acquisition(lane_acquisition(lane));
        if let Some(cause) = publication_stop_cause(control, clock) {
            return Ok(PublicationWait::Stopped(cause));
        }
        schedule.advance(Instant::now());
    }
}

pub(crate) fn run_classic_finalizing<Pin, D, L>(
    driver: &mut D,
    mut lane: Option<NativeLane<L>>,
    clock: &LoopClock<'_>,
    initial_error: Option<anyhow::Error>,
    publish: &mut dyn FnMut(&mut D, Publish<'_>) -> Result<()>,
) -> ClassicOutcome<L>
where
    D: PassDriver<Pin>,
    L: CaptureLane<Pin>,
{
    // A PID/System stop latched in-loop (F9): the post-loop host gate is
    // then skipped, so the host still stops exactly once per run.
    let mut stop_latched = false;
    // A pass collection abandoned mid-loop (B1/B121): the terminal path
    // publishes its named gap instead of the zero-pass diagnostic (whose
    // generic text would contradict the abandonment's own record).
    // Set when a pass collection neither completed nor was discarded: the
    // worker was abandoned (wedged past a trigger), or no worker could be
    // spawned at all. Either way the run staged that pass's own gap, so the
    // terminal suppresses the generic zero-pass text and publishes the gap.
    let mut abandoned_collection = false;
    // The zero-pass diagnostic's inputs, hoisted out of the loop body:
    // completed passes, the first latch's cause, completed collections
    // discarded past the stop, and the loop's start time.
    let mut passes: u64 = 0;
    let mut stop_cause: Option<ZeroPassCause> = None;
    let mut discarded_collections: u64 = 0;
    let loop_start = Instant::now();
    let mut retained_pass: Option<(RetainedPass, Option<CollectionControl>)> = None;
    let mut retained_block = None;
    let running = match initial_error {
        Some(error) => {
            if driver.publication_pending() {
                let control = driver.collection_control();
                stop_cause = publication_stop_cause(control.as_ref(), clock);
                retained_pass = Some((RetainedPass::BeforeCollection, control));
            }
            Err(error)
        }
        None => (|| -> Result<()> {
            let mut rescan = false;
            loop {
                let control = driver.collection_control();
                // A previous service hook can leave an owned publication
                // pending before a new pass exists. Resolve or return that
                // owner before cancellation's diagnostic commit, recovery
                // accounting, collector creation or any fresh native work.
                if driver.publication_pending() {
                    match wait_for_publication(
                        driver,
                        &mut lane,
                        clock,
                        control.as_ref(),
                        false,
                        true,
                    ) {
                        Ok(PublicationWait::Published) => {}
                        Ok(PublicationWait::Stopped(cause)) => {
                            stop_cause.get_or_insert(cause);
                            retained_pass = Some((RetainedPass::BeforeCollection, control));
                            return Ok(());
                        }
                        Err(error) => {
                            retained_block = Some(RetainedBlock::Publication);
                            retained_pass = Some((RetainedPass::BeforeCollection, control));
                            return Err(error);
                        }
                    }
                }
                if let Some(control) = &control
                    && latch_collection_stop(control, clock)
                {
                    if passes == 0 {
                        let reason = match control.check() {
                            Err(crate::scope::inventory_cgroup::CollectionStop::OperatorStop) => {
                                "operator stop"
                            }
                            Err(crate::scope::inventory_cgroup::CollectionStop::Deadline) => {
                                "collection deadline"
                            }
                            Ok(()) => unreachable!("collection cancellation is sticky"),
                        };
                        driver.host().note_scope_gap(
                            "cgroup collection cancelled before launch".into(),
                            reason.into(),
                        );
                        driver.commit(false)?;
                    }
                    break;
                }
                // A requested stop wins before a pass starts. Scoped
                // startup honors it above; PID/System have no collection
                // control to latch, so the loop gates the host itself
                // (F9) and runs zero passes — the old legacy behavior
                // always ran pass 0.
                if control.is_none()
                    && let Some(cause) = clock.stop_cause()
                {
                    stop_cause.get_or_insert(cause);
                    driver.host().stop_coordinator();
                    stop_latched = true;
                    break;
                }
                if passes > 0 && clock.ending() && !driver.snapshot_resume_pending() {
                    break;
                }
                // A granted recovery rescan counts once its pass really starts.
                if std::mem::take(&mut rescan)
                    && let Some(lane) = lane.as_mut()
                {
                    lane.begin_recovery_rescan();
                }
                let now = now_ns();
                let job = driver.collector();
                // The job's worker control can differ from the run
                // control (a deadline-decoupled pass-0 fork): an
                // operator stop must latch both, so the worker still
                // cancels promptly while the run deadline only ends
                // the run past this pass.
                let worker_control = match &job {
                    CollectJob::Cgroup { control, .. } => Some(control.clone()),
                    CollectJob::Legacy { .. } => None,
                };
                // The ring first, then the display (C5.3): on a fixed-rate schedule,
                // so the draw never delays the next ring service.
                // The no-progress window for the deadline path (tests
                // override it; production uses the named constant).
                let stall_window = stall_window_or_default(COLLECTION_NO_PROGRESS_WINDOW);
                let outcome = collect_job_off_thread(
                    job,
                    clock.collection_tick,
                    &mut || {
                        if let Some(lane) = lane.as_mut() {
                            // F9: a stop or deadline latches below, after
                            // the tick — so the tick itself must not start
                            // new work once either pends. The drain still
                            // runs; only the extend is gated.
                            let extend = collection_tick_may_extend(
                                clock,
                                control.as_ref(),
                                worker_control.as_ref(),
                            );
                            lane.collecting_tick(extend);
                        }
                        driver.on_native_service(
                            lane.as_mut()
                                .map(|lane| &mut lane.capture as &mut dyn CaptureLane<Pin>),
                        );
                        driver.on_tick_with_acquisition(lane_acquisition(&mut lane));
                        if let Some(control) = &control {
                            latch_collection_stop(control, clock);
                        }
                        // A returned worker's collection has its stop
                        // state frozen: a later stop ends the run, not
                        // that collection.
                        if let Some(worker) = &worker_control
                            && !worker.worker_returned()
                        {
                            latch_collection_stop(worker, clock);
                        }
                    },
                    clock.deadline,
                    clock.stop,
                    COLLECTION_ABANDON_GRACE,
                    stall_window,
                );
                let collected = match outcome {
                    CollectionOutcome::Completed(collected) => collected,
                    CollectionOutcome::SpawnFailed => {
                        // No worker ever existed: the pass collection never
                        // started, so there is nothing to detach. Refuse with
                        // a named gap and end the run with prior passes (never
                        // run the job inline on the loop thread, where a
                        // trigger landing mid-run could not abandon it).
                        abandoned_collection = true;
                        driver.host().note_scope_gap(
                            SPAWN_FAILED_COLLECTION_SUBJECT.into(),
                            spawn_failed_collection_reason(passes),
                        );
                        if let Some(control) = &control {
                            latch_collection_stop(control, clock);
                        } else {
                            driver.host().stop_coordinator();
                            stop_latched = true;
                        }
                        break;
                    }
                    CollectionOutcome::Abandoned(cause) => {
                        // B1/B121: the worker wedged past a stop plus the
                        // grace, or past the deadline without progress for
                        // the stall window. It is detached already; publish
                        // prior passes with a named gap and end the run
                        // (never hang, never lose completed data).
                        abandoned_collection = true;
                        stop_cause.get_or_insert(match cause {
                            CollectionAbandonCause::OperatorStop => ZeroPassCause::OperatorStop,
                            CollectionAbandonCause::Deadline => ZeroPassCause::Deadline,
                        });
                        let bound = match cause {
                            CollectionAbandonCause::OperatorStop => COLLECTION_ABANDON_GRACE,
                            CollectionAbandonCause::Deadline => stall_window,
                        };
                        driver.host().note_scope_gap(
                            ABANDONED_COLLECTION_SUBJECT.into(),
                            abandoned_collection_reason(cause, passes, bound),
                        );
                        if let Some(control) = &control {
                            latch_collection_stop(control, clock);
                        } else {
                            driver.host().stop_coordinator();
                            stop_latched = true;
                        }
                        break;
                    }
                };
                if let Some(control) = &control {
                    latch_collection_stop(control, clock);
                }
                // A tick may have started a publication during collection.
                // Keep this exact returned value before apply/native hooks;
                // cancellation cannot turn its original pins into a discard.
                if driver.publication_pending() {
                    match wait_for_publication(
                        driver,
                        &mut lane,
                        clock,
                        control.as_ref(),
                        false,
                        true,
                    ) {
                        Ok(PublicationWait::Published) => {}
                        Ok(PublicationWait::Stopped(cause)) => {
                            stop_cause.get_or_insert(cause);
                            retained_pass = Some((
                                RetainedPass::Collected {
                                    collected,
                                    scan_now_ns: now,
                                },
                                control,
                            ));
                            return Ok(());
                        }
                        Err(error) => {
                            retained_block = Some(RetainedBlock::Publication);
                            retained_pass = Some((
                                RetainedPass::Collected {
                                    collected,
                                    scan_now_ns: now,
                                },
                                control,
                            ));
                            return Err(error);
                        }
                    }
                }
                // P1-2: the stop landed during this pass's collection on
                // a run with no completed pass yet. The completed
                // collection still applies — scan-only, below — instead
                // of discarding into an empty view.
                let mut stopped_before_apply: Option<ZeroPassCause> = None;
                if control.is_none()
                    && let Some(cause) = clock.stop_cause()
                {
                    if passes == 0 {
                        // Owner rule 2026-11-09: a completed collection is
                        // scan-valid data (modules + callers shown, counts
                        // never attached). Attaching after the stop stays
                        // blocked (F9): the pass applies through
                        // ScanOnlyIdentity, the host gates right after
                        // apply (stopped_in_apply), the stopped native
                        // half stages no new extension, and the loop
                        // breaks after this pass publishes.
                        stop_cause.get_or_insert(cause);
                        stopped_before_apply = Some(cause);
                    } else {
                        // The ordinary trailing discard: results exist, so
                        // the stopped pass stays silent. The diagnostic
                        // counts discards only when no pass completed, and
                        // the dropped catalog's unadmitted provider
                        // newcomers leave a named gap.
                        stop_cause.get_or_insert(cause);
                        discarded_collections += 1;
                        driver.host().note_discarded_collection(&collected);
                        driver.host().stop_coordinator();
                        stop_latched = true;
                        break;
                    }
                }
                // The cgroup twin of P1-2 (owner rule 2026-11-09): the
                // stop landed during (deadline, decoupled for pass 0) or
                // just after (any stop) pass 0's collection, which
                // completed. The completed collection still applies
                // below instead of discarding into an empty view, with
                // the same stopped-before-attach marker on a live lane.
                // Attaching after the stop stays blocked: the cgroup
                // commit hooks already refuse extension past a latched
                // stop, and the run breaks after this pass publishes.
                // Any other cancelled collection keeps today's path (no
                // marker here; the transaction gap names it at commit).
                if control.is_some()
                    && passes == 0
                    && let Some(cause) = clock.stop_cause()
                    && matches!(
                        &collected,
                        CollectedPass::Cgroup(Ok(collection))
                            if collection.outcome()
                                == crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete
                    )
                {
                    stop_cause.get_or_insert(cause);
                    if lane.is_some() {
                        driver.host().note_scope_gap(
                            STOPPED_BEFORE_ATTACH_SUBJECT.into(),
                            format!(
                                "{} ({} elapsed); the completed collection applied scan-only: \
                                 modules and callers shown, counts not attached",
                                ZeroPassStop::cause_event(cause, true),
                                elapsed_secs_2dp(loop_start.elapsed()),
                            ),
                        );
                    }
                }
                // Data-always scan-only: an operator
                // stop during pass-0's collection still publishes the
                // members scanned so far. The commit below takes the
                // scan-only path (no permits, no attach); a live lane
                // names stopped-before-attach beside the rows. An empty
                // partial (nothing scanned) keeps today's path above.
                if control.is_some()
                    && passes == 0
                    && let Some(cause) = clock.stop_cause()
                    && matches!(
                        &collected,
                        CollectedPass::Cgroup(Ok(collection))
                            if collection.outcome()
                                == crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Cancelled(
                                    crate::scope::inventory_cgroup::CollectionStop::OperatorStop,
                                )
                                && !collection.scan_only_observed().is_empty()
                    )
                {
                    stop_cause.get_or_insert(cause);
                    if lane.is_some() {
                        driver.host().note_scope_gap(
                            STOPPED_BEFORE_ATTACH_SUBJECT.into(),
                            format!(
                                "{} ({} elapsed); the partial collection applied scan-only: \
                                 scanned modules and callers shown, counts not attached",
                                ZeroPassStop::cause_event(cause, true),
                                elapsed_secs_2dp(loop_start.elapsed()),
                            ),
                        );
                    }
                }
                let mut report = if let Some(cause) = stopped_before_apply {
                    // The kept pass-0 collection: scan-only, so no native
                    // binding can stage from it (ScanOnlyIdentity yields
                    // no images and no cookies). A live lane that never
                    // attached names that in the gap beside the rows; a
                    // scan run's pass needs no marker (it never attaches
                    // by design).
                    if lane.is_some() {
                        driver.host().note_scope_gap(
                            STOPPED_BEFORE_ATTACH_SUBJECT.into(),
                            format!(
                                "{} ({} elapsed); the completed collection applied scan-only: \
                                 modules and callers shown, counts not attached",
                                ZeroPassStop::cause_event(cause, true),
                                elapsed_secs_2dp(loop_start.elapsed()),
                            ),
                        );
                    }
                    driver.apply(collected, &mut ScanOnlyIdentity, now)?
                } else {
                    match lane.as_mut() {
                        Some(lane) => driver.apply(collected, lane.identity(), now)?,
                        None => driver.apply(collected, &mut ScanOnlyIdentity, now)?,
                    }
                };
                // A stop that landed during apply latches before the
                // pass's native half: the already-applied owned drain
                // still stages and commits below, but no NEW target
                // extension or successor admission starts after it (F9).
                let stopped_in_apply = control.is_none() && clock.stop_requested();
                if stopped_in_apply {
                    driver.host().stop_coordinator();
                    stop_latched = true;
                }
                if let Some(lane) = lane.as_mut() {
                    report.events.extend(if control.is_some() {
                        lane.before_cgroup_commit(driver.host())
                    } else if stopped_in_apply {
                        lane.after_pass_stopped(driver.host())
                    } else {
                        lane.after_pass(driver.host())
                    });
                }
                if let Some(control) = &control {
                    latch_collection_stop(control, clock);
                }
                match wait_for_publication(
                    driver,
                    &mut lane,
                    clock,
                    control.as_ref(),
                    report.engine_changed,
                    false,
                ) {
                    Ok(PublicationWait::Published) => {}
                    Ok(PublicationWait::Stopped(cause)) => {
                        stop_cause.get_or_insert(cause);
                        retained_pass = Some((
                            RetainedPass::Applied {
                                report,
                                phase: AppliedPassPhase::FirstCommit,
                            },
                            control,
                        ));
                        return Ok(());
                    }
                    Err(error) => {
                        retained_block = Some(RetainedBlock::Publication);
                        retained_pass = Some((
                            RetainedPass::Applied {
                                report,
                                phase: AppliedPassPhase::FirstCommitAttempted,
                            },
                            control,
                        ));
                        return Err(error);
                    }
                }
                if let Some(scoped_control) = &control {
                    // First publication is complete, independent of any
                    // readiness flag. A failing completion may already have
                    // moved cgroup ownership and mutated the original report.
                    // Record that once-only boundary explicitly and return
                    // the same owner; never retry it or enter legacy stop.
                    if let Err(error) = driver.finish_pass(&mut report) {
                        retained_block = Some(RetainedBlock::ScopedCompletion);
                        retained_pass = Some((
                            RetainedPass::Applied {
                                report,
                                phase: AppliedPassPhase::ScopedCompletionFailed,
                            },
                            control,
                        ));
                        return Err(error);
                    }
                    if !latch_collection_stop(scoped_control, clock)
                        && let Some(lane) = lane.as_mut()
                    {
                        report
                            .events
                            .extend(lane.after_cgroup_commit(driver.host()));
                    }
                    // No pending scoped transaction remains here. This commits
                    // delayed receipt/native facts without rerunning collection.
                    match wait_for_publication(
                        driver,
                        &mut lane,
                        clock,
                        control.as_ref(),
                        false,
                        false,
                    ) {
                        Ok(PublicationWait::Published) => {}
                        Ok(PublicationWait::Stopped(cause)) => {
                            stop_cause.get_or_insert(cause);
                            retained_pass = Some((
                                RetainedPass::Applied {
                                    report,
                                    phase: AppliedPassPhase::ScopedReceipts,
                                },
                                control,
                            ));
                            return Ok(());
                        }
                        Err(error) => {
                            retained_block = Some(RetainedBlock::Publication);
                            retained_pass = Some((
                                RetainedPass::Applied {
                                    report,
                                    phase: AppliedPassPhase::ScopedReceiptsAttempted,
                                },
                                control,
                            ));
                            return Err(error);
                        }
                    }
                }
                passes += 1;
                // Publication time is sampled AFTER collection, refresh, and
                // commit: rows this pass stamped (rows_read_ns) must not read as
                // the future to the presentation clock, or a rising count reads
                // Quiet live. Scan semantics keep the pass-start `now`.
                let published_ns = now_ns();
                publish(
                    driver,
                    Publish::Pass {
                        report: &report,
                        now_ns: published_ns,
                    },
                )?;
                if stopped_in_apply {
                    // The applied pass published; the latched stop ends
                    // the run before any new sleep, tick, or pass work.
                    // The owned stop drain still runs after the loop.
                    break;
                }
                rescan = lane.as_mut().is_some_and(NativeLane::take_recovery_rescan);
                let next = if rescan {
                    Instant::now()
                } else {
                    Instant::now() + clock.interval
                };
                let mut schedule = TickSchedule::starting(Instant::now(), clock.tick);
                let mut cancelled_in_sleep = false;
                loop {
                    // A pending publication also wins over deadline/stop
                    // escapes. There is no new report to own at this point.
                    if driver.publication_pending() {
                        match wait_for_publication(
                            driver,
                            &mut lane,
                            clock,
                            control.as_ref(),
                            false,
                            true,
                        ) {
                            Ok(PublicationWait::Published) => {}
                            Ok(PublicationWait::Stopped(cause)) => {
                                stop_cause.get_or_insert(cause);
                                retained_pass = Some((RetainedPass::BeforeCollection, control));
                                return Ok(());
                            }
                            Err(error) => {
                                retained_block = Some(RetainedBlock::Publication);
                                retained_pass = Some((RetainedPass::BeforeCollection, control));
                                return Err(error);
                            }
                        }
                    }
                    let now = Instant::now();
                    if clock.ending()
                        || now >= next
                        || control
                            .as_ref()
                            .is_some_and(|control| control.check().is_err())
                    {
                        break;
                    }
                    std::thread::sleep(schedule.wait(now).min(next - now));
                    // A stop that landed during the sleep latches before
                    // the tick: no tick work stages on an unstopped host
                    // after cancellation (F9). The owned stop drain still
                    // runs after the loop.
                    if control.is_none() && clock.stop_requested() {
                        driver.host().stop_coordinator();
                        stop_latched = true;
                        cancelled_in_sleep = true;
                        break;
                    }
                    // A scoped cancellation that landed during the sleep ends
                    // the wait before the tick: no attach or staging starts
                    // after cancellation (F9). The run then ends through
                    // the cancelled-collection path, as when the top of
                    // the loop observes it.
                    if control
                        .as_ref()
                        .is_some_and(|control| control.check().is_err())
                    {
                        break;
                    }
                    // The ring first, then the display; the schedule is fixed-rate,
                    // so the draw never delays the next ring service.
                    if let Some(lane) = lane.as_mut() {
                        lane.tick(driver.host());
                    }
                    driver.on_native_service(
                        lane.as_mut()
                            .map(|lane| &mut lane.capture as &mut dyn CaptureLane<Pin>),
                    );
                    driver.on_tick_with_acquisition(lane_acquisition(&mut lane));
                    // This is the actual between-pass producer of Pending.
                    // Do not run another native staging tick or leave through
                    // a clock/control stop before returning its same owner.
                    if driver.publication_pending() {
                        match wait_for_publication(
                            driver,
                            &mut lane,
                            clock,
                            control.as_ref(),
                            false,
                            true,
                        ) {
                            Ok(PublicationWait::Published) => {}
                            Ok(PublicationWait::Stopped(cause)) => {
                                stop_cause.get_or_insert(cause);
                                retained_pass = Some((RetainedPass::BeforeCollection, control));
                                return Ok(());
                            }
                            Err(error) => {
                                retained_block = Some(RetainedBlock::Publication);
                                retained_pass = Some((RetainedPass::BeforeCollection, control));
                                return Err(error);
                            }
                        }
                    }
                    if let Some(control) = &control {
                        latch_collection_stop(control, clock);
                    }
                    schedule.advance(Instant::now());
                }
                if cancelled_in_sleep {
                    break;
                }
            }
            Ok(())
        })(),
    };
    let mut error = running.err();
    if let Some((pass, control)) = retained_pass {
        // Gate only. The old on_stop_requested callback starts terminal I/O,
        // and stop_after_error performs a fresh drain/commit. Neither can
        // consume this unfinished pass. The caller must keep its SAME
        // driver/coordinator with every original owner returned here.
        driver.on_publication_suspended();
        if !stop_latched {
            driver.host().stop_coordinator();
        }
        return ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(RetainedClassicRun {
                block: retained_block.or(match &pass {
                    RetainedPass::Collected { .. } => Some(RetainedBlock::Collected),
                    RetainedPass::Applied {
                        phase: AppliedPassPhase::ScopedCompletionFailed,
                        ..
                    } => Some(RetainedBlock::ScopedCompletion),
                    _ => None,
                }),
                pass,
                native: lane.map(RetainedNative::Live),
                control,
                completed_passes: passes,
                discarded_collections,
                elapsed: loop_start.elapsed(),
                stop_cause,
                host_stopped: true,
                terminal_callback_error: None,
                loop_started_at: loop_start,
                service: RetainedServiceCursor::Poll,
                terminal_zero_pass: None,
            }),
        };
    }
    if let Some(error) = &error {
        driver
            .host()
            .note_scope_gap("inventory capture failed".into(), format!("{error:#}"));
    }
    // The loop ended: gate promptly, before any (possibly slow)
    // retirement. A scan run gates too: a refused native lane never
    // implies a refused semantic lane elsewhere.
    driver.on_stop_requested();
    // The host gate runs with the driver's: terminal EXEC records retire
    // without minting successors, while terminal staging still drains.
    // A PID/System stop already latched in-loop stays single: the loop
    // stops its host exactly once per run.
    if !stop_latched {
        driver.host().stop_coordinator();
    }
    // A silent F9 zero-pass stop now reads as what it is: one scope gap
    // here plus one stderr line from the outcome at the finalizer — both
    // informational, exit 0 and schemas unchanged. Error runs keep only
    // their failure gap, and a trailing discard after published passes
    // stays silent. An abandoned collection owns its zero-pass story
    // through its own named gap instead (the generic "before pass 0
    // started / no collection ran" text would contradict the abandonment
    // mid-collection). Covers the scan-only return below and both
    // cancelled-startup branches (scoped reads the control's sticky
    // latch; the stop callback itself is never re-queried).
    let zero_pass = if error.is_none() && passes == 0 && !abandoned_collection {
        let elapsed = loop_start.elapsed();
        if stop_latched {
            stop_cause.map(|cause| ZeroPassStop {
                cause,
                discarded: discarded_collections,
                elapsed,
            })
        } else if let Some(control) = driver.collection_control()
            && let Err(stop) = control.check()
        {
            Some(ZeroPassStop {
                cause: match stop {
                    crate::scope::inventory_cgroup::CollectionStop::OperatorStop => {
                        ZeroPassCause::OperatorStop
                    }
                    crate::scope::inventory_cgroup::CollectionStop::Deadline => {
                        ZeroPassCause::Deadline
                    }
                },
                discarded: discarded_collections,
                elapsed,
            })
        } else {
            None
        }
    } else {
        None
    };
    if let Some(zero) = &zero_pass {
        driver
            .host()
            .note_scope_gap(ZERO_PASS_GAP_SUBJECT.into(), zero.gap_reason());
    }
    let Some(mut lane) = lane else {
        // The stop above may have begun a Joint finish beside the
        // (absent) native lane: drive it exactly like the native-lane
        // path below, while its receipts are fresh. A settle was owed
        // exactly when a publication pends here; its terminal evidence
        // must commit like the failure and zero-pass gaps, or the
        // final view would silently drop the hold it discloses.
        let settle_owed = driver.publication_pending();
        driver.settle_joint_finish();
        // Publish the failure gap (or the zero-pass diagnostic gap, or the
        // abandonment gap) without repeating the failed scan/pass. A failed
        // publication commit must not turn the informational diagnostic
        // into a run failure: exit 0 is preserved.
        if error.is_some() || zero_pass.is_some() || settle_owed || abandoned_collection {
            let _ = driver.commit(false);
        }
        if zero_pass.is_some() || abandoned_collection {
            // Terminal accounting for the diagnostic gap: it streams
            // under this final marker (zero scan counts, `final: true`),
            // so `new_gaps` still sums to every streamed gap without
            // claiming a completed pass. Best-effort like the commit
            // above: a failed terminal publication must not flip
            // F9-success exit 0. Error runs keep their markerless shape.
            let _ = publish(
                driver,
                Publish::Stop {
                    events: &[],
                    now_ns: now_ns(),
                },
            );
        }
        return ClassicOutcome {
            stopped: None,
            error,
            zero_pass,
            retained: None,
        };
    };
    // Tick progress buffered since the last pass joins the counts the
    // retiring line reports (and on Multi the retirement budget covers the
    // flushed endpoints); the stop's own flush then no-ops.
    lane.flush_tick_progress(driver.host());
    if let Err(next) = publish(
        driver,
        Publish::Retiring {
            attached: lane.attached,
            links: lane.retirement_load().links,
            budget: lane.windows.retirement_budget(lane.retirement_load()),
        },
    ) {
        if error.is_none() {
            driver
                .host()
                .note_scope_gap("inventory capture failed".into(), format!("{next:#}"));
        }
        error.get_or_insert(next);
    }
    // A begun Joint finish settles before the (possibly slow) native
    // retirement: its receipts are fresh here, and the lane must be
    // terminal before the final commit and cleanup below.
    driver.settle_joint_finish();
    let stopped = if error.is_some() {
        lane.stop_after_error(driver.host())
    } else if lane.passes == 0
        && let Some(control) = driver.collection_control()
        && control.check().is_err()
    {
        lane.stop_cancelled_scoped_startup(driver.host(), &control)
    } else if lane.passes == 0 && stop_latched {
        lane.stop_cancelled_unscoped_startup(driver.host())
    } else {
        lane.stop(driver.host())
    };
    // The driver's own terminal evidence finalizes before the commit
    // below publishes it beside the lane's stop.
    driver.on_lane_stopped();
    if let Err(next) = driver.commit(false) {
        error.get_or_insert(next);
    }
    if let Err(next) = publish(
        driver,
        Publish::Stop {
            events: &stopped.events,
            now_ns: now_ns(),
        },
    ) {
        error.get_or_insert(next);
    }
    ClassicOutcome {
        stopped: Some(stopped),
        error,
        zero_pass,
        retained: None,
    }
}

fn latch_collection_stop(control: &CollectionControl, clock: &LoopClock<'_>) -> bool {
    if (clock.stop)() {
        control.cancel();
    }
    control.check().is_err()
}

/// Whether a collection tick may extend the backlog (F9): only while no
/// stop or deadline pends on the run clock and neither the run control
/// nor the worker control reports a cancellation. A returned worker's
/// collection has its stop state frozen, so it never blocks the extend.
fn collection_tick_may_extend(
    clock: &LoopClock<'_>,
    control: Option<&CollectionControl>,
    worker_control: Option<&CollectionControl>,
) -> bool {
    clock.stop_cause().is_none()
        && control.is_none_or(|control| control.check().is_ok())
        && worker_control.is_none_or(|worker| worker.worker_returned() || worker.check().is_ok())
}

/// The production lane: the owned facade across its typestates.
pub(crate) struct FacadeLane {
    domain: NativeDomainId,
    scope_coverage: CaptureScopeCoverage,
    backend: LaneBackend,
    state: FacadeState,
}

enum FacadeState {
    Active(Box<InventoryCapture>),
    Retiring(Box<RetiringCapture>),
    Retired(Box<RetiredCapture>),
    /// Only while a transition is in progress.
    Moving,
}

impl FacadeLane {
    /// Loads and prepares the Inventory object for `scope` with the attach
    /// set's endpoint budget and the default caller-pair limit, on the
    /// backend `selection` resolves to ([`prepare_on_backend`]).
    pub(crate) fn prepare(
        scope: CaptureScope,
        endpoints: crate::capacity::InventoryBudget,
        selection: BackendSelection,
        provider_info: bool,
    ) -> Result<Self> {
        let callers = default_caller_budget(endpoints)?;
        let (capture, backend) = prepare_scoped_on_backend(
            crate::attach::require_multi_capable_host(),
            selection,
            &scope,
            |probe| match probe {
                MultiScopeProbe::General => multi_functional_probe(),
                MultiScopeProbe::PidFilter => crate::attach::kernel_multi_pid_filter(),
            },
            |attempt, backend| {
                InventoryCapture::prepare(attempt, endpoints, callers, backend, provider_info)
            },
        )?;
        Ok(Self {
            domain: capture.domain(),
            scope_coverage: capture.scope_coverage(),
            backend,
            state: FacadeState::Active(Box::new(capture)),
        })
    }

    /// Test-only: programs that reached the verifier in the
    /// active capture's preparation (`None` once the lane leaves
    /// the active state). FULL only, like its caller.
    #[cfg(all(test, not(feature = "stub-object-attributes")))]
    pub(crate) fn loaded_program_count_for_test(&self) -> Option<usize> {
        match &self.state {
            FacadeState::Active(capture) => capture.loaded_program_count_for_test(),
            _ => None,
        }
    }
}

impl NativeIdentity<PidPin> for FacadeLane {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
        match &mut self.state {
            FacadeState::Active(capture) => {
                NativeIdentity::query_cookie(capture.as_mut(), domain, pin)
            }
            FacadeState::Retiring(capture) => {
                NativeIdentity::query_cookie(capture.as_mut(), domain, pin)
            }
            FacadeState::Retired(capture) => {
                NativeIdentity::query_cookie(capture.as_mut(), domain, pin)
            }
            FacadeState::Moving => CookieQuery::Unavailable("capture in transition".into()),
        }
    }
}

/// The production acquisition handle: fresh caller-image
/// observations come only from the active capture (retiring or
/// retired lanes refuse), decoded through the one baseline decoder
/// inside `observe_caller_image`.
impl ImageAcquisition for FacadeLane {
    fn acquisition_domain(&self) -> NativeDomainId {
        self.domain
    }

    fn acquire_caller_image(
        &mut self,
        original: &std::sync::Arc<PidPin>,
        window: ReadWindow,
    ) -> Result<crate::attach::capture::CallerImageObservation> {
        self.observe_caller_image(original, window)
    }
}

impl CaptureLane<PidPin> for FacadeLane {
    fn domain(&self) -> NativeDomainId {
        self.domain
    }

    fn image_acquisition(&mut self) -> Option<&mut dyn ImageAcquisition> {
        if matches!(self.state, FacadeState::Active(_)) {
            Some(self)
        } else {
            None
        }
    }

    fn observe_caller_image(
        &mut self,
        original: &std::sync::Arc<PidPin>,
        window: ReadWindow,
    ) -> Result<crate::attach::capture::CallerImageObservation> {
        match &mut self.state {
            FacadeState::Active(capture) => capture.observe_caller_image(original, window),
            _ => Err(anyhow!("caller image observation unavailable")),
        }
    }

    fn query_promotion_baselines(
        &mut self,
        capture_id: crate::inventory_promotion::CaptureId,
        presentation: std::sync::Arc<crate::inventory_present::Presentation>,
        targets: &[crate::attach::selected_detailed::baseline::BaselineTarget],
        window: ReadWindow,
        reserve: &mut dyn FnMut(
            usize,
        ) -> std::result::Result<
            crate::semantics_edge::resources::ResourceLease,
            crate::semantics_edge::resources::SemanticResourceRefusal,
        >,
    ) -> Result<crate::attach::selected_detailed::baseline::PromotionBaselineBatch> {
        match &mut self.state {
            FacadeState::Active(capture) => capture.query_promotion_baselines(
                capture_id,
                presentation,
                targets,
                window,
                reserve,
            ),
            _ => Err(anyhow!("promotion baselines unavailable")),
        }
    }

    fn backend(&self) -> LaneBackend {
        self.backend.clone()
    }

    fn live_links(&self) -> Option<usize> {
        match &self.state {
            FacadeState::Active(capture) => Some(capture.live_links()),
            _ => None,
        }
    }

    fn scope_coverage(&self) -> CaptureScopeCoverage {
        self.scope_coverage
    }

    fn extend(
        &mut self,
        delta: TargetDelta,
        targets: &dyn CaptureTargets,
        window: ExtendWindow,
    ) -> ExtendReceipt {
        match &mut self.state {
            FacadeState::Active(capture) => capture.extend(delta, targets, window),
            _ => ExtendReceipt {
                refused: Some("the capture is stopping".into()),
                deferred: delta,
                ..ExtendReceipt::default()
            },
        }
    }

    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        match &mut self.state {
            FacadeState::Active(capture) => capture.service_discovery(window),
            FacadeState::Retiring(capture) => capture.service_discovery(window),
            FacadeState::Retired(capture) => capture.service_discovery(window),
            FacadeState::Moving => unreachable!("no read while the capture moves"),
        }
    }

    fn service_info(&mut self, window: ReadWindow) -> InfoBatch {
        match &mut self.state {
            FacadeState::Active(capture) => capture.service_info(window),
            FacadeState::Retiring(capture) => capture.service_info(window),
            FacadeState::Retired(capture) => capture.service_info(window),
            FacadeState::Moving => unreachable!("no read while the capture moves"),
        }
    }

    fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
        match &mut self.state {
            FacadeState::Active(capture) => capture.read_witnesses(window),
            FacadeState::Retiring(capture) => capture.read_witnesses(window),
            FacadeState::Retired(capture) => capture.read_witnesses(window),
            FacadeState::Moving => unreachable!("no read while the capture moves"),
        }
    }

    fn begin_stop(&mut self) {
        if let FacadeState::Active(_) = self.state {
            let FacadeState::Active(capture) =
                std::mem::replace(&mut self.state, FacadeState::Moving)
            else {
                unreachable!()
            };
            self.state = FacadeState::Retiring(Box::new(capture.begin_stop()));
        }
    }

    fn poll_retirement(&mut self, deadline: Instant) -> Result<bool> {
        match &mut self.state {
            FacadeState::Retired(_) => return Ok(true),
            FacadeState::Active(_) => return Err(anyhow!("retirement polled before stop")),
            FacadeState::Moving => return Err(anyhow!("capture in transition")),
            FacadeState::Retiring(capture) => {
                if !capture.poll_completion(deadline)? {
                    return Ok(false);
                }
            }
        }
        let FacadeState::Retiring(capture) =
            std::mem::replace(&mut self.state, FacadeState::Moving)
        else {
            unreachable!()
        };
        match capture.try_finish(deadline) {
            Ok(retired) => {
                self.state = FacadeState::Retired(Box::new(retired));
                Ok(true)
            }
            Err(back) => {
                self.state = FacadeState::Retiring(back);
                Ok(false)
            }
        }
    }

    fn cleanup(&self) -> Option<CleanupSummary> {
        match &self.state {
            FacadeState::Retired(capture) => Some(capture.cleanup().clone()),
            _ => None,
        }
    }

    fn detach_completed(&self) -> bool {
        match &self.state {
            FacadeState::Retired(_) => true,
            FacadeState::Retiring(capture) => capture.detach_completed(),
            _ => false,
        }
    }

    fn info_teardown(&self) -> InfoTeardown {
        match &self.state {
            FacadeState::Retiring(capture) => capture.info_teardown(),
            _ => InfoTeardown::Proven,
        }
    }
}

/// Process-lifetime retention for the typed process-exit path: the owner
/// is leaked, so no destructor runs and no close or join is attempted.
pub(crate) struct ExitRetention;

impl ExitRetention {
    pub(crate) fn hold<T>(owner: T) {
        std::mem::forget(owner)
    }
}

/// How the run's end released the stopped native owner.
#[derive(Clone, Copy)]
pub(crate) enum ExitRelease {
    #[cfg_attr(not(test), allow(dead_code))] // Production reclaims once disposal proves a close.
    Reclaimed,
    RetainedForExit,
}

/// Singles detach estimate, ms per link: rounded from the 83 ms/link
/// measured detaching 4683 per-offset links in 391 s on a loaded 7.0
/// host (one close per link). The top of the measured range (18 ms on
/// 5.15, 32-35 ms idle on 6.12/7.x), so the line reads as an upper
/// bound: a fast host finishes well under the estimate. Separate from
/// the cleanup worker's 50 ms/link stop estimate, whose per-second
/// progress lines correct it live; this line stands alone.
const DETACH_ESTIMATE_MS_PER_LINK: u64 = 80;

/// A remaining duration in plain English: seconds below a minute and
/// a half, minutes below an hour and a half, hours past that.
fn detach_duration_text(seconds: u64) -> String {
    if seconds < 90 {
        let plural = if seconds == 1 { "" } else { "s" };
        return format!("about {seconds} second{plural}");
    }
    let minutes = seconds.saturating_add(30) / 60;
    if minutes < 90 {
        // No singular: minutes == 1 needs seconds in 30..=89, which
        // always takes the seconds branch above, so the smallest
        // minute render is "about 2 minutes" (90 s).
        return format!("about {minutes} minutes");
    }
    let hours = minutes.saturating_add(30) / 60;
    // No singular, likewise: hours == 1 needs minutes in 30..=89,
    // which always takes the minutes branch.
    format!("about {hours} hours")
}

/// The run's end after the stop (R-C51-4): `write` attempts final outputs
/// (stream end, `-o`, stdout) first; then `outputs_attempted` enters
/// the detach phase and reports whether a stop was already counted;
/// only then does an unsettled retirement reach `release`, between
/// two progress lines. A further stop exits the userspace wait at
/// once — but only once a stop was already counted, so the first
/// signal of a duration-ended run keeps the report's own exit code.
/// The kernel still releases the remaining probes on process exit,
/// which may take as long as the detach. A reclaimed owner keeps
/// the blocking detach; a retained one stays alive without the closing
/// progress line. An unsettled Singles detach names its estimated
/// remaining wait as an upper bound; Multi carries no estimate for
/// lack of a measured per-link rate. The hint matches the count:
/// `again` after a counted stop, `twice` after a `--duration` end.
pub(crate) fn finish_native<L, T>(
    stopped: Option<Stopped<L>>,
    write: impl FnOnce(Option<&LaneSummary>) -> T,
    outputs_attempted: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(String),
    release: impl FnOnce(Stopped<L>) -> ExitRelease,
) -> T {
    let result = write(stopped.as_ref().map(|stopped| &stopped.summary));
    let stop_seen = outputs_attempted();
    if let Some(stopped) = stopped
        && let Retirement::Unsettled(_) = stopped.summary.retirement
    {
        // Singles closes one link per endpoint with no progress after
        // this line, so it carries the wait estimate as an upper
        // bound: 80 ms/link is the top of the measured range, and the
        // count covers every attached endpoint while the pre-output
        // wait already closed some. Multi carries no estimate for lack
        // of a measured rate. Neither tail promises a prompt return:
        // a further stop ends the userspace wait at once once one was
        // counted, and the kernel still releases the remaining probes
        // on process exit.
        let presses = if stop_seen { "again" } else { "twice" };
        let (estimate, hint) = match stopped.summary.backend.backend {
            AttachBackend::Singles => {
                let ms =
                    (stopped.summary.attached as u64).saturating_mul(DETACH_ESTIMATE_MS_PER_LINK);
                (
                    format!(
                        ", up to {} remaining",
                        detach_duration_text(ms.div_ceil(1000))
                    ),
                    format!(
                        "press Ctrl-C {presses} to stop waiting; \
                         the kernel may still take this long to release the probes"
                    ),
                )
            }
            AttachBackend::Multi => (
                String::new(),
                format!(
                    "press Ctrl-C {presses} to stop waiting; \
                     the kernel releases the remaining probes on exit"
                ),
            ),
        };
        progress(format!(
            "p11scope: output attempts finished; detaching the remaining native probes of {} \
             endpoints{estimate} ({hint})",
            stopped.summary.attached
        ));
        if matches!(release(stopped), ExitRelease::Reclaimed) {
            progress("p11scope: native probes detached".into());
        }
    }
    result
}

#[cfg(test)]
#[path = "capture_tests.rs"]
pub(crate) mod tests;

/// Finding 9: a PID/System stop (no collection control) latches the host
/// gate before any new apply/commit work — zero passes when pre-requested,
/// no apply/commit when it lands mid-pass — while the owned stop drain
/// still runs and the host still stops exactly once.
#[cfg(test)]
mod stop_latch_tests {
    use super::*;
    use crate::attach::capture::{CaptureHealth, CapturePhase, ExecCoverage};
    use crate::discovery::identity::RetainedInventoryTarget;
    use crate::discovery::inventory_attach_set::AttachObjectId;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct F9Pin;
    struct F9Targets;
    impl CaptureTargets for F9Targets {
        fn target(&self, _object: AttachObjectId) -> Option<&RetainedInventoryTarget> {
            None
        }
    }

    struct F9Host {
        stops: usize,
        stages: usize,
        targets: F9Targets,
        stop_calls: Option<Rc<Cell<u64>>>,
        stage_marks: Vec<(u64, usize)>,
        gaps: Vec<(String, String)>,
        /// Gaps staged but not yet committed (the settle-owed probe).
        staged: Vec<(String, String)>,
        /// Staged gaps a commit published (the settle-owed probe).
        committed: Vec<(String, String)>,
        /// A pending activation delta (the stopped-collection twin seeds
        /// a backlog before pass 0).
        pending_delta: Option<TargetDelta>,
        /// Every extend receipt's (attached, deferred) shape, in order.
        receipts: Vec<(usize, usize)>,
    }
    impl F9Host {
        fn new() -> Self {
            Self {
                stops: 0,
                stages: 0,
                targets: F9Targets,
                stop_calls: None,
                stage_marks: Vec::new(),
                gaps: Vec::new(),
                staged: Vec::new(),
                committed: Vec::new(),
                pending_delta: None,
                receipts: Vec::new(),
            }
        }
    }
    impl LaneHost<F9Pin> for F9Host {
        fn begin_capture_coverage(&mut self, _scope: CaptureScopeCoverage) {}
        fn abandon_capture_coverage(&mut self) {}
        fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, _kind: ReceiptKind) {
            self.receipts
                .push((receipt.attached.len(), receipt.deferred.endpoints.len()));
        }
        fn note_capture_custody(&mut self, _custody: &ScopeCustody) {}
        fn has_pending_targets(&self) -> bool {
            self.pending_delta.is_some()
        }
        fn take_target_delta(&mut self) -> TargetDelta {
            self.pending_delta.take().unwrap_or_default()
        }
        fn capture_targets(&self) -> &dyn CaptureTargets {
            &self.targets
        }
        fn stage_native(
            &mut self,
            _batch: NativeBatch,
            _identity: &mut dyn NativeIdentity<F9Pin>,
            _now_ns: u64,
        ) -> NativeReceipt {
            self.stages += 1;
            let calls = self.stop_calls.as_ref().map_or(0, |calls| calls.get());
            self.stage_marks.push((calls, self.stops));
            NativeReceipt::default()
        }
        fn end_capture_coverage(&mut self, _at_ns: u64) {}
        fn note_native_lane(&mut self) {}
        fn note_scope_gap(&mut self, subject: String, reason: String) {
            self.gaps.push((subject, reason));
        }
        fn note_refresh_loss(&mut self, _reason: String) {}
        fn stop_coordinator(&mut self) {
            self.stops += 1;
        }
    }

    struct F9Driver {
        host: F9Host,
        collects: usize,
        applies: usize,
        commits: usize,
        applied: Rc<Cell<usize>>,
        arm_stop_on_collect: Option<Rc<Cell<bool>>>,
        /// Runs first inside the worker collection (which joins before
        /// the loop's post-collection gate), so a test can advance its
        /// controlled clock deterministically mid-collection.
        on_collect: Option<Arc<dyn Fn() + Send + Sync>>,
        /// Mirrors `collects` for stop closures that arm on a later pass.
        collect_count: Option<Rc<Cell<usize>>>,
        /// A begun finish pends beside the lane (the settle-owed probe).
        pending: bool,
        /// The settle holds the pending finish and stages its gap.
        settle_stages_held: bool,
    }
    impl F9Driver {
        fn new() -> Self {
            Self {
                host: F9Host::new(),
                collects: 0,
                applies: 0,
                commits: 0,
                applied: Rc::new(Cell::new(0)),
                arm_stop_on_collect: None,
                on_collect: None,
                collect_count: None,
                pending: false,
                settle_stages_held: false,
            }
        }
        fn report(&self) -> PassReport {
            PassReport {
                pass: self.applies as u64,
                scanned: 0,
                maps_matched: 0,
                native_callers: 0,
                scan_callers: 0,
                engine_changed: false,
                pending_refresh: Vec::new(),
                events: Vec::new(),
                timings: crate::timing::StageTimings::new(),
            }
        }
    }
    impl PassDriver<F9Pin> for F9Driver {
        type Host = F9Host;
        fn host(&mut self) -> &mut F9Host {
            &mut self.host
        }
        fn collector(&mut self) -> CollectJob {
            self.collects += 1;
            if let Some(count) = &self.collect_count {
                count.set(self.collects);
            }
            if let Some(arm) = &self.arm_stop_on_collect {
                arm.set(true);
            }
            let on_collect = self.on_collect.clone();
            CollectJob::Legacy {
                job: Box::new(move || {
                    if let Some(hook) = &on_collect {
                        hook();
                    }
                    Err(anyhow!("no collection in the stop-latch probe"))
                }),
                progress: CollectionProgress::new(),
            }
        }
        fn apply(
            &mut self,
            _collected: CollectedPass,
            _identity: &mut dyn NativeIdentity<F9Pin>,
            _now_ns: u64,
        ) -> Result<PassReport> {
            self.applies += 1;
            self.applied.set(self.applies);
            Ok(self.report())
        }
        fn commit(&mut self, _engine_changed: bool) -> Result<()> {
            self.commits += 1;
            // The settle-owed probe: a commit publishes staged gaps.
            // Other probes stage nothing, so this drains nothing.
            self.host.committed.append(&mut self.host.staged);
            Ok(())
        }
        fn publication_pending(&self) -> bool {
            self.pending
        }
        fn settle_joint_finish(&mut self) {
            // The settle-owed probe only: hold the pending finish and
            // stage its gap. Other probes never arm this.
            if self.settle_stages_held {
                self.pending = false;
                self.host.staged.push((
                    "joint finish held for exit".to_string(),
                    "settle-owed probe hold".to_string(),
                ));
            }
        }
    }

    struct F9Lane {
        domain: NativeDomainId,
        activated: bool,
        begin_stops: usize,
        extends: usize,
        /// Defer every delta whole, so a backlog forms and only ticks
        /// could drain it (the stopped-collection twin).
        defer_all: bool,
        /// The run's stop flag: extends while set count separately, so
        /// the twin asserts zero extends after the stop precisely.
        stop: Option<Rc<Cell<bool>>>,
        extends_after_stop: usize,
        /// Each extend's delta size, in order: the twin pins that no
        /// tick ever took a backlog prefix after the stop.
        extend_deltas: Vec<usize>,
    }
    impl F9Lane {
        fn new() -> Self {
            Self {
                domain: NativeDomainId::mint(),
                activated: false,
                begin_stops: 0,
                extends: 0,
                defer_all: false,
                stop: None,
                extends_after_stop: 0,
                extend_deltas: Vec::new(),
            }
        }
    }
    impl NativeIdentity<F9Pin> for F9Lane {
        fn owner_image(&mut self, _pid: u32) -> Option<BoundImage> {
            None
        }
        fn query_cookie(&mut self, _domain: NativeDomainId, _pin: &F9Pin) -> CookieQuery {
            CookieQuery::NoCookie
        }
    }
    impl CaptureLane<F9Pin> for F9Lane {
        fn domain(&self) -> NativeDomainId {
            self.domain
        }
        fn scope_coverage(&self) -> CaptureScopeCoverage {
            CaptureScopeCoverage::System
        }
        fn extend(
            &mut self,
            delta: TargetDelta,
            _targets: &dyn CaptureTargets,
            _window: ExtendWindow,
        ) -> ExtendReceipt {
            self.extends += 1;
            self.extend_deltas.push(delta.endpoints.len());
            if self.stop.as_ref().is_some_and(|stop| stop.get()) {
                self.extends_after_stop += 1;
            }
            let mut receipt = ExtendReceipt {
                custody: Some(ScopeCustody::System),
                ..ExtendReceipt::default()
            };
            if self.defer_all {
                receipt.deferred = delta;
            }
            if !self.activated {
                self.activated = true;
                receipt.activated_roots = true;
                receipt.exec_coverage = Some(ExecCoverage::scripted(self.domain, now_ns()));
            }
            receipt
        }
        fn service_discovery(&mut self, _window: ReadWindow) -> DiscoveryBatch {
            DiscoveryBatch::scripted(self.domain, Vec::new(), now_ns())
        }
        fn read_witnesses(&mut self, _window: ReadWindow) -> WitnessBatch {
            let stamp = now_ns();
            WitnessBatch {
                domain: self.domain,
                phase: CapturePhase::Active,
                rows: Vec::new(),
                integrity: Vec::new(),
                integrity_total: 0,
                visited: 0,
                sweep_completed: true,
                sweeps_completed: 1,
                row_bound_reached: false,
                deadline_reached: false,
                read_failures: Vec::new(),
                unrecorded_rows: 0,
                sweep_gaps: false,
                counts: Vec::new(),
                refresh_sweep_completed: true,
                refresh_sweep_gaps: false,
                refresh_deadline_reached: false,
                refresh_sweeps_completed: 1,
                seen_rows: 0,
                pair_limit: 64,
                lifecycle_loss: None,
                lifecycle_proven_ns: 0,
                health: CaptureHealth::default(),
                health_regression: None,
                health_unproven: None,
                health_baseline_ns: 0,
                health_read_ns: stamp,
                rows_anchor_ns: stamp,
                rows_read_ns: stamp,
                counts_read_ns: stamp,
                changed_objects: Vec::new(),
                custody: ScopeCustody::System,
                custody_proven_ns: None,
                unsettled: false,
            }
        }
        fn begin_stop(&mut self) {
            self.begin_stops += 1;
        }
        fn poll_retirement(&mut self, _deadline: Instant) -> Result<bool> {
            Ok(true)
        }
        fn cleanup(&self) -> Option<CleanupSummary> {
            None
        }
    }

    fn probe_clock(stop: &dyn Fn() -> bool) -> LoopClock<'_> {
        LoopClock {
            deadline: None,
            stop,
            now: &Instant::now,
            interval: Duration::from_secs(60),
            tick: Duration::from_millis(10),
            collection_tick: Duration::from_millis(10),
        }
    }

    /// `count` fabricated endpoints of one scripted object: the
    /// stopped-collection twin's activation backlog (no retained pins;
    /// the deferring lane resolves no targets).
    fn f9_delta(count: u32) -> TargetDelta {
        use crate::discovery::inventory_attach_set::EndpointId;
        TargetDelta {
            endpoints: (0..count)
                .map(|id| AttachEndpoint {
                    id: EndpointId(id),
                    object: AttachObjectId::scripted(0),
                    file_offset: 0x1000 + u64::from(id) * 16,
                    abi: p11scope_manifest::elf::ElfAbi::Lp64,
                    info_kind: None,
                })
                .collect(),
            objects: vec![AttachObjectId::scripted(0)],
            info_revoked: vec![],
        }
    }

    #[test]
    fn pre_requested_stop_reports_zero_passes_under_a_terminal_marker() {
        let mut driver = F9Driver::new();
        let stop = || true;
        let clock = probe_clock(&stop);
        let mut pass_publications = 0;
        let mut stop_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<F9Lane>>,
            &clock,
            None,
            &mut |_, point| {
                match point {
                    Publish::Pass { .. } => pass_publications += 1,
                    Publish::Stop { .. } => stop_publications += 1,
                    Publish::Retiring { .. } => {}
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_none());
        assert!(outcome.stopped.is_none());
        assert_eq!(driver.collects, 0, "no new scan after a pre-requested stop");
        assert_eq!(
            driver.applies, 0,
            "no apply, so no attach or successor work"
        );
        assert_eq!(
            driver.commits, 1,
            "only the zero-pass diagnostic gap publishes"
        );
        assert_eq!(pass_publications, 0, "no pass was published");
        assert_eq!(
            stop_publications, 1,
            "the diagnostic gap streams under one terminal marker"
        );
        assert_eq!(
            driver.host.stops, 1,
            "the latch stops the host exactly once"
        );
    }

    #[test]
    fn mid_pass_stop_keeps_the_collection_as_the_single_pass() {
        // P1-2 (owner rule 2026-11-09): the stop lands mid-pass on a run
        // with no completed pass, so the completed collection applies
        // scan-only and publishes as the run's single pass — no
        // zero-pass diagnostic, no terminal marker.
        let mut driver = F9Driver::new();
        let stop_flag = Rc::new(Cell::new(false));
        driver.arm_stop_on_collect = Some(Rc::clone(&stop_flag));
        let stop = || stop_flag.get();
        let clock = probe_clock(&stop);
        let mut pass_publications = 0;
        let mut stop_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<F9Lane>>,
            &clock,
            None,
            &mut |_, point| {
                match point {
                    Publish::Pass { .. } => pass_publications += 1,
                    Publish::Stop { .. } => stop_publications += 1,
                    Publish::Retiring { .. } => {}
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_none());
        assert!(outcome.stopped.is_none());
        assert_eq!(driver.collects, 1, "the in-flight collection already ran");
        assert_eq!(
            driver.applies, 1,
            "the completed collection applies once, scan-only"
        );
        assert_eq!(driver.commits, 1, "the kept pass commits once");
        assert_eq!(
            pass_publications, 1,
            "the completed collection publishes as one pass"
        );
        assert_eq!(
            stop_publications, 0,
            "a kept pass needs no terminal diagnostic marker"
        );
        assert_eq!(
            driver.host.stops, 1,
            "the latch stops the host exactly once"
        );
        assert!(
            outcome.zero_pass.is_none(),
            "a kept pass is not a zero-pass run"
        );
        assert!(
            driver.host.gaps.is_empty(),
            "a scan run's kept pass needs no marker: {:?}",
            driver.host.gaps
        );
    }

    #[test]
    fn stop_after_a_completed_pass_still_stops_the_host_exactly_once() {
        let mut driver = F9Driver::new();
        let applied = Rc::clone(&driver.applied);
        let stop = move || applied.get() >= 1;
        let clock = probe_clock(&stop);
        let mut pass_publications = 0;
        let mut stop_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<F9Lane>>,
            &clock,
            None,
            &mut |_, point| {
                match point {
                    Publish::Pass { .. } => pass_publications += 1,
                    Publish::Stop { .. } => stop_publications += 1,
                    Publish::Retiring { .. } => {}
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_none());
        assert!(outcome.stopped.is_none());
        assert_eq!(driver.applies, 1, "the completed pass still applies");
        assert_eq!(driver.commits, 1, "the completed pass still commits");
        assert_eq!(pass_publications, 1, "the completed pass is published");
        assert_eq!(
            stop_publications, 0,
            "a completed scan pass needs no terminal marker"
        );
        assert_eq!(driver.host.stops, 1, "the host stops exactly once");
    }

    #[test]
    fn pre_requested_stop_with_a_lane_drains_without_a_pass() {
        let mut driver = F9Driver::new();
        let started =
            NativeLane::start(F9Lane::new(), driver.host(), LaneWindows::PROVISIONAL, None)
                .map_err(|(_, reason)| reason)
                .unwrap();
        let stop = || true;
        let clock = probe_clock(&stop);
        let mut pass_publications = 0;
        let mut stop_publications = 0;
        let outcome =
            run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, point| {
                match point {
                    Publish::Pass { .. } => pass_publications += 1,
                    Publish::Stop { .. } => stop_publications += 1,
                    Publish::Retiring { .. } => {}
                }
                Ok(())
            });
        assert!(outcome.error.is_none());
        let stopped = outcome.stopped.expect("the owned stop still drains");
        assert_eq!(stopped.summary.passes, 0);
        assert_eq!(driver.collects, 0, "no new scan after a pre-requested stop");
        assert_eq!(
            driver.applies, 0,
            "no apply, so no attach or successor work"
        );
        assert_eq!(driver.commits, 1, "only the stop's terminal commit runs");
        assert_eq!(pass_publications, 0, "no pass was published");
        assert_eq!(stop_publications, 1, "the stop still publishes");
        assert_eq!(
            driver.host.stops, 1,
            "the latch stops the host exactly once"
        );
        assert!(driver.host.stages > 0, "the terminal sweep still stages");
        assert_eq!(stopped.capture.begin_stops, 1, "retirement still begins");
    }

    #[test]
    fn mid_first_pass_stop_with_a_lane_keeps_the_pass_scan_only() {
        // P1-2 (owner rule 2026-11-09): the stop lands mid-pass-0 on a
        // live run, so the completed collection applies scan-only and
        // publishes as the run's single pass, with the stopped-before-
        // attach gap beside it. Attaching after the stop stays blocked:
        // the stopped native half stages no new extension, and the
        // owned stop still drains exactly once.
        let mut driver = F9Driver::new();
        let started =
            NativeLane::start(F9Lane::new(), driver.host(), LaneWindows::PROVISIONAL, None)
                .map_err(|(_, reason)| reason)
                .unwrap();
        let stop_flag = Rc::new(Cell::new(false));
        driver.arm_stop_on_collect = Some(Rc::clone(&stop_flag));
        let stop = || stop_flag.get();
        let clock = probe_clock(&stop);
        let mut pass_publications = 0;
        let outcome =
            run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, point| {
                if matches!(point, Publish::Pass { .. }) {
                    pass_publications += 1;
                }
                Ok(())
            });
        assert!(outcome.error.is_none());
        let stopped = outcome.stopped.expect("the owned stop still drains");
        assert_eq!(stopped.summary.passes, 1, "the kept pass is the run");
        assert_eq!(driver.collects, 1, "the in-flight collection already ran");
        assert_eq!(
            driver.applies, 1,
            "the completed collection applies once, scan-only"
        );
        assert_eq!(
            driver.commits, 2,
            "the kept pass commits, then the stop's terminal commit runs"
        );
        assert_eq!(
            pass_publications, 1,
            "the completed collection publishes as one pass"
        );
        assert_eq!(
            driver.host.stops, 1,
            "the latch stops the host exactly once"
        );
        assert!(
            outcome.zero_pass.is_none(),
            "a kept pass is not a zero-pass run"
        );
        assert_eq!(driver.host.gaps.len(), 1, "{:?}", driver.host.gaps);
        assert_eq!(driver.host.gaps[0].0, STOPPED_BEFORE_ATTACH_SUBJECT);
        assert!(
            driver.host.gaps[0]
                .1
                .contains("the completed collection applied scan-only"),
            "{:?}",
            driver.host.gaps[0].1
        );
        assert!(driver.host.stages > 0, "the terminal sweep still stages");
        assert_eq!(stopped.capture.begin_stops, 1, "retirement still begins");
    }

    #[test]
    fn passed_deadline_reports_zero_passes_under_a_terminal_marker() {
        let mut driver = F9Driver::new();
        let stop = || false;
        let clock = LoopClock {
            deadline: Some(Instant::now() - Duration::from_secs(1)),
            stop: &stop,
            now: &Instant::now,
            interval: Duration::from_secs(60),
            tick: Duration::from_millis(10),
            collection_tick: Duration::from_millis(10),
        };
        let mut pass_publications = 0;
        let mut stop_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<F9Lane>>,
            &clock,
            None,
            &mut |_, point| {
                match point {
                    Publish::Pass { .. } => pass_publications += 1,
                    Publish::Stop { .. } => stop_publications += 1,
                    Publish::Retiring { .. } => {}
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_none());
        assert!(outcome.stopped.is_none());
        assert_eq!(driver.collects, 0, "no new scan after a passed deadline");
        assert_eq!(
            driver.applies, 0,
            "no apply, so no attach or successor work"
        );
        assert_eq!(
            driver.commits, 1,
            "only the zero-pass diagnostic gap publishes"
        );
        assert_eq!(pass_publications, 0, "no pass was published");
        assert_eq!(
            stop_publications, 1,
            "the diagnostic gap streams under one terminal marker"
        );
        assert_eq!(
            driver.host.stops, 1,
            "the latch stops the host exactly once"
        );
    }

    #[test]
    fn stop_during_apply_skips_target_extension_but_commits_applied_data() {
        let mut driver = F9Driver::new();
        let started =
            NativeLane::start(F9Lane::new(), driver.host(), LaneWindows::PROVISIONAL, None)
                .map_err(|(_, reason)| reason)
                .unwrap();
        let applied = Rc::clone(&driver.applied);
        let stop = move || applied.get() >= 1;
        let clock = probe_clock(&stop);
        let mut pass_publications = 0;
        let outcome =
            run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, point| {
                if matches!(point, Publish::Pass { .. }) {
                    pass_publications += 1;
                }
                Ok(())
            });
        assert!(outcome.error.is_none());
        let stopped = outcome.stopped.expect("the owned stop still drains");
        assert_eq!(driver.applies, 1, "the in-flight apply already ran");
        assert_eq!(
            driver.commits, 2,
            "the applied pass commits, then the stop's terminal commit runs"
        );
        assert_eq!(pass_publications, 1, "the completed pass is published");
        assert_eq!(
            stopped.capture.extends, 1,
            "only the startup extend runs: no new target extension starts after the stop"
        );
        assert_eq!(
            driver.host.stops, 1,
            "the latch stops the host exactly once"
        );
        assert!(driver.host.stages > 0, "the terminal sweep still stages");
        assert_eq!(stopped.capture.begin_stops, 1, "retirement still begins");
    }

    #[test]
    fn collection_tick_extend_gate_truth_table() {
        // The collection-tick extend gate (F9): a stop, a passed
        // deadline, or a cancelled run/worker control each forbid the
        // extend; a returned worker's collection is frozen, so it never
        // blocks. Each arm is pinned, so a dropped condition fails here.
        let stop_flag = Rc::new(Cell::new(false));
        let stop = || stop_flag.get();
        let healthy = probe_clock(&stop);
        assert!(
            collection_tick_may_extend(&healthy, None, None),
            "a healthy tick extends"
        );
        let run = CollectionControl::new(None);
        let worker = CollectionControl::new(None);
        assert!(
            collection_tick_may_extend(&healthy, Some(&run), Some(&worker)),
            "healthy controls extend"
        );
        stop_flag.set(true);
        assert!(
            !collection_tick_may_extend(&healthy, None, None),
            "an operator stop forbids the extend"
        );
        assert!(
            !collection_tick_may_extend(&healthy, Some(&run), Some(&worker)),
            "an operator stop forbids the extend even with healthy controls"
        );
        stop_flag.set(false);
        let past = LoopClock {
            deadline: Some(Instant::now() - Duration::from_secs(1)),
            stop: &stop,
            now: &Instant::now,
            interval: Duration::from_secs(60),
            tick: Duration::from_millis(10),
            collection_tick: Duration::from_millis(10),
        };
        assert!(
            !collection_tick_may_extend(&past, None, None),
            "a passed deadline forbids the extend"
        );
        run.cancel();
        assert!(
            !collection_tick_may_extend(&healthy, Some(&run), None),
            "a cancelled run control forbids the extend"
        );
        worker.cancel();
        assert!(
            !collection_tick_may_extend(&healthy, None, Some(&worker)),
            "a cancelled worker control forbids the extend while it runs"
        );
        worker.mark_worker_returned();
        assert!(
            collection_tick_may_extend(&healthy, None, Some(&worker)),
            "a returned worker's frozen collection never blocks the extend"
        );
    }

    #[test]
    fn collection_ticks_after_a_stop_start_no_new_extension() {
        // The stop lands when pass 0's collection starts (armed on
        // collect) with a 200-endpoint backlog already deferred at
        // activation. The collection outlasts several 10 ms ticks, so
        // every collection tick runs with the stop pending: each must
        // drain only — zero extends after the stop, the backlog
        // untouched — while the kept pass still applies scan-only and
        // the owned stop still drains.
        let mut driver = F9Driver::new();
        let stop_flag = Rc::new(Cell::new(false));
        driver.arm_stop_on_collect = Some(Rc::clone(&stop_flag));
        driver.on_collect = Some(Arc::new(|| {
            std::thread::sleep(Duration::from_millis(60));
        }));
        driver.host.pending_delta = Some(f9_delta(200));
        let mut lane = F9Lane::new();
        lane.defer_all = true;
        lane.stop = Some(Rc::clone(&stop_flag));
        let started = NativeLane::start(lane, driver.host(), LaneWindows::PROVISIONAL, None)
            .map_err(|(_, reason)| reason)
            .unwrap();
        let stop = || stop_flag.get();
        let clock = probe_clock(&stop);
        let mut pass_publications = 0;
        let outcome =
            run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, point| {
                if matches!(point, Publish::Pass { .. }) {
                    pass_publications += 1;
                }
                Ok(())
            });
        assert!(outcome.error.is_none());
        let stopped = outcome.stopped.expect("the owned stop still drains");
        assert_eq!(stopped.summary.passes, 1, "the kept pass is the run");
        assert_eq!(driver.collects, 1, "the in-flight collection already ran");
        assert_eq!(
            driver.applies, 1,
            "the completed collection applies once, scan-only"
        );
        assert_eq!(
            driver.commits, 2,
            "the kept pass commits, then the stop's terminal commit runs"
        );
        assert_eq!(
            pass_publications, 1,
            "the completed collection publishes as one pass"
        );
        assert_eq!(
            driver.host.stops, 1,
            "the latch stops the host exactly once"
        );
        assert!(
            outcome.zero_pass.is_none(),
            "a kept pass is not a zero-pass run"
        );
        assert_eq!(driver.host.gaps.len(), 1, "{:?}", driver.host.gaps);
        assert_eq!(driver.host.gaps[0].0, STOPPED_BEFORE_ATTACH_SUBJECT);
        assert_eq!(
            stopped.capture.extends, 1,
            "only the activation extend runs: no tick extends after the stop"
        );
        assert_eq!(
            stopped.capture.extends_after_stop, 0,
            "zero extends start after the stop, however many ticks the collection outlasts"
        );
        assert_eq!(
            stopped.capture.extend_deltas,
            vec![200],
            "no tick ever took a backlog prefix after the stop: the 200-endpoint \
             activation backlog is untouched"
        );
        assert_eq!(
            driver.host.receipts,
            vec![(0, 200)],
            "only the activation receipt forwards: no tick progress was ever \
             buffered after the stop: {:?}",
            driver.host.receipts
        );
        assert!(driver.host.stages > 0, "the terminal sweep still stages");
        assert_eq!(stopped.capture.begin_stops, 1, "retirement still begins");
    }

    #[test]
    fn scan_terminal_commit_publishes_settled_hold_after_completed_passes() {
        // The settle-owed trigger: one scan pass completes (so neither
        // an error nor a zero-pass diagnostic forces the terminal
        // commit) while a begun Joint finish pends. The settle holds
        // the finish and stages its gap; the terminal commit must
        // still run and publish the hold. Without `|| settle_owed`
        // the gap strands unpublished.
        let mut driver = F9Driver::new();
        driver.pending = true;
        driver.settle_stages_held = true;
        let applied = Rc::clone(&driver.applied);
        let stop = move || applied.get() >= 1;
        let clock = probe_clock(&stop);
        let mut pass_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<F9Lane>>,
            &clock,
            None,
            &mut |_, point| {
                if matches!(point, Publish::Pass { .. }) {
                    pass_publications += 1;
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_none(), "no error forces the commit");
        assert!(
            outcome.zero_pass.is_none(),
            "a completed pass forces no diagnostic"
        );
        assert_eq!(pass_publications, 1, "one pass completes");
        assert!(
            !driver.pending,
            "the settle resolved the pending publication"
        );
        assert!(
            driver
                .host
                .committed
                .iter()
                .any(|(subject, _)| subject == "joint finish held for exit"),
            "the settled hold publishes with the stop: staged={:?} committed={:?}",
            driver.host.staged,
            driver.host.committed
        );
    }

    #[test]
    fn collect_off_thread_notes_a_passed_deadline_and_stays_silent_without_one() {
        // The main-thread collection wait checks the run deadline: a
        // passed deadline is named once (stderr in production,
        // recorded here) while the worker's value still crosses back;
        // without a deadline the wait stays silent. The jobs outlast
        // one tick so the wait actually waits (an instant job never
        // ticks, so there is no overrun to name).
        take_collection_deadline_noted_for_test();
        let CollectionOutcome::Completed(value) = collect_off_thread_with_deadline(
            || {
                std::thread::sleep(std::time::Duration::from_millis(15));
                7
            },
            std::time::Duration::from_millis(1),
            &mut || {},
            Some(std::time::Instant::now() - std::time::Duration::from_secs(1)),
            &|| false,
            COLLECTION_ABANDON_GRACE,
            COLLECTION_ABANDON_GRACE,
            &CollectionProgress::new(),
        ) else {
            panic!("a healthy worker completes inside the grace");
        };
        assert_eq!(value, 7, "the worker's value still crosses back");
        assert!(
            take_collection_deadline_noted_for_test(),
            "a passed deadline is named once"
        );
        let CollectionOutcome::Completed(silent) = collect_off_thread_with_deadline(
            || {
                std::thread::sleep(std::time::Duration::from_millis(15));
                7
            },
            std::time::Duration::from_millis(1),
            &mut || {},
            None,
            &|| false,
            COLLECTION_ABANDON_GRACE,
            COLLECTION_ABANDON_GRACE,
            &CollectionProgress::new(),
        ) else {
            panic!("a healthy worker completes without a trigger");
        };
        assert_eq!(silent, 7);
        assert!(
            !take_collection_deadline_noted_for_test(),
            "no deadline means no note"
        );
    }

    #[test]
    fn sleep_cancellation_latches_before_tick_work() {
        // The stop flips deterministically mid-sleep: the first pass
        // makes four stop() calls before its first sleep can end
        // (pass-top gate, post-collection gate, post-apply gate, first
        // sleep-top check), so a stop that reads true from the fifth
        // call lands during a sleep on every run. A tick that stages
        // while the stop is pending mints successors on an unstopped
        // host.
        const FLIP_AFTER: u64 = 4;
        let mut driver = F9Driver::new();
        let calls = Rc::new(Cell::new(0u64));
        driver.host.stop_calls = Some(Rc::clone(&calls));
        let started =
            NativeLane::start(F9Lane::new(), driver.host(), LaneWindows::PROVISIONAL, None)
                .map_err(|(_, reason)| reason)
                .unwrap();
        let stop_calls = Rc::clone(&calls);
        let stop = move || {
            let next = stop_calls.get() + 1;
            stop_calls.set(next);
            next > FLIP_AFTER
        };
        let clock = LoopClock {
            deadline: Some(Instant::now() + Duration::from_secs(60)),
            stop: &stop,
            now: &Instant::now,
            interval: Duration::from_secs(60),
            tick: Duration::from_millis(1),
            collection_tick: Duration::from_millis(10),
        };
        let mut pass_publications = 0;
        let outcome =
            run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, point| {
                if matches!(point, Publish::Pass { .. }) {
                    pass_publications += 1;
                }
                Ok(())
            });
        assert!(outcome.error.is_none());
        let stopped = outcome.stopped.expect("the owned stop still drains");
        assert!(
            calls.get() > FLIP_AFTER,
            "the stop flipped during the run ({} calls)",
            calls.get()
        );
        assert_eq!(driver.applies, 1, "the completed pass still applies");
        assert_eq!(
            driver.commits, 2,
            "the applied pass commits, then the stop's terminal commit runs"
        );
        assert_eq!(pass_publications, 1, "the completed pass is published");
        assert_eq!(
            driver.host.stops, 1,
            "the latch stops the host exactly once"
        );
        assert!(
            !driver
                .host
                .stage_marks
                .iter()
                .any(|(at, stops)| *at >= FLIP_AFTER && *stops == 0),
            "no tick work stages while a stop is pending: {:?}",
            driver.host.stage_marks
        );
        assert!(
            driver.host.stage_marks.iter().any(|(_, stops)| *stops == 1),
            "the owned drain still stages after the latch: {:?}",
            driver.host.stage_marks
        );
        assert_eq!(stopped.capture.begin_stops, 1, "retirement still begins");
    }

    #[test]
    fn deadline_during_pass0_collection_keeps_the_completed_collection_scan_only() {
        // P1-2 (owner rule 2026-11-09): pass-0 collection outlasts the
        // deadline, so the stop lands mid-pass on a run with no
        // completed pass. The completed collection is scan-valid data:
        // it applies once (scan-only — the probe has no native lane),
        // publishes as the run's single pass, and the run ends 0 with
        // one pass instead of the zero-pass gap. The loop clock is
        // controlled: it reads before the deadline until the collection
        // itself advances it past, so expiry-during-collection is
        // established by construction. The pre-pass gate runs before the
        // collector starts (program order, one thread) and the worker is
        // the clock's only writer, so the gate cannot observe expiry; the
        // worker joins before the post-collection gate, so that gate
        // always does — on every schedule, with no sleeps.
        let mut driver = F9Driver::new();
        let base = Instant::now();
        let since_base_ms = Arc::new(AtomicU64::new(0));
        driver.on_collect = Some({
            let since_base_ms = Arc::clone(&since_base_ms);
            Arc::new(move || since_base_ms.store(200, Ordering::SeqCst))
        });
        let now_ms = Arc::clone(&since_base_ms);
        let now = move || base + Duration::from_millis(now_ms.load(Ordering::SeqCst));
        let stop = || false;
        let clock = LoopClock {
            deadline: Some(base + Duration::from_millis(150)),
            stop: &stop,
            now: &now,
            interval: Duration::from_secs(60),
            tick: Duration::from_millis(10),
            collection_tick: Duration::from_millis(10),
        };
        let mut pass_publications = 0;
        let mut stop_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<F9Lane>>,
            &clock,
            None,
            &mut |_, point| {
                match point {
                    Publish::Pass { .. } => pass_publications += 1,
                    Publish::Stop { .. } => stop_publications += 1,
                    Publish::Retiring { .. } => {}
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_none(), "exit 0 is preserved");
        assert!(outcome.stopped.is_none());
        assert_eq!(driver.collects, 1, "the pass-0 collection already ran");
        assert_eq!(
            driver.applies, 1,
            "the completed collection applies once, scan-only"
        );
        assert_eq!(driver.commits, 1, "the kept pass commits once");
        assert_eq!(
            pass_publications, 1,
            "the completed collection publishes as one pass"
        );
        assert_eq!(
            stop_publications, 0,
            "a kept pass needs no terminal diagnostic marker"
        );
        assert_eq!(
            driver.host.stops, 1,
            "the latch stops the host exactly once"
        );
        assert!(
            outcome.zero_pass.is_none(),
            "a kept pass is not a zero-pass run"
        );
        assert!(
            driver.host.gaps.is_empty(),
            "a scan run's kept pass needs no marker: {:?}",
            driver.host.gaps
        );
    }

    #[test]
    fn in_budget_run_stages_no_zero_pass_gap() {
        // Snapshot shape: no deadline, no stop — the single pass completes
        // and no diagnostic fires.
        let mut driver = F9Driver::new();
        let stop = || false;
        let clock = probe_clock(&stop);
        let mut pass_publications = 0;
        let mut stop_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<F9Lane>>,
            &clock,
            None,
            &mut |_, point| {
                match point {
                    Publish::Pass { .. } => pass_publications += 1,
                    Publish::Stop { .. } => stop_publications += 1,
                    Publish::Retiring { .. } => {}
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_none());
        assert_eq!(pass_publications, 1, "the snapshot pass is published");
        assert_eq!(
            stop_publications, 0,
            "a completed snapshot needs no terminal marker"
        );
        assert_eq!(driver.applies, 1);
        assert!(outcome.zero_pass.is_none(), "no zero-pass stop happened");
        assert!(driver.host.gaps.is_empty(), "{:?}", driver.host.gaps);
    }

    #[test]
    fn pre_requested_stop_reports_zero_pass_gap_with_stop_cause() {
        let mut driver = F9Driver::new();
        let stop = || true;
        let clock = probe_clock(&stop);
        let mut pass_publications = 0;
        let mut stop_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<F9Lane>>,
            &clock,
            None,
            &mut |_, point| {
                match point {
                    Publish::Pass { .. } => pass_publications += 1,
                    Publish::Stop { .. } => stop_publications += 1,
                    Publish::Retiring { .. } => {}
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_none(), "exit 0 is preserved");
        assert_eq!(driver.collects, 0, "no new scan after a pre-requested stop");
        assert_eq!(driver.applies, 0);
        assert_eq!(
            driver.commits, 1,
            "only the zero-pass diagnostic gap publishes"
        );
        assert_eq!(pass_publications, 0, "no pass was published");
        assert_eq!(
            stop_publications, 1,
            "the diagnostic gap streams under one terminal marker"
        );
        let zero = outcome.zero_pass.expect("a zero-pass stop is reported");
        assert_eq!(zero.cause, ZeroPassCause::OperatorStop);
        assert_eq!(zero.discarded, 0);
        assert_eq!(
            driver.host.gaps,
            vec![(
                ZERO_PASS_GAP_SUBJECT.to_string(),
                "operator stop requested before pass 0 started; no collection ran".to_string()
            )],
        );
        assert_eq!(
            zero.stderr_line(),
            "p11scope: stopped with 0 completed passes (operator stop requested before \
             pass 0 started; no collection ran)"
        );
    }

    #[test]
    fn initial_error_keeps_only_the_failure_gap() {
        let mut driver = F9Driver::new();
        let stop = || false;
        let clock = probe_clock(&stop);
        let mut stop_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<F9Lane>>,
            &clock,
            Some(anyhow!("started append failure")),
            &mut |_, point| {
                if matches!(point, Publish::Stop { .. }) {
                    stop_publications += 1;
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_some());
        assert_eq!(
            stop_publications, 0,
            "error runs keep their markerless shape"
        );
        assert!(outcome.zero_pass.is_none(), "errors keep no zero-pass note");
        assert_eq!(driver.host.gaps.len(), 1, "{:?}", driver.host.gaps);
        assert_eq!(driver.host.gaps[0].0, "inventory capture failed");
    }

    #[test]
    fn mid_pass_discard_after_a_published_pass_stays_silent() {
        // The ordinary trailing discard: pass 0 publishes, then the stop
        // lands during pass-1 collection. Results exist, so no gap and no
        // line — only true zero-pass runs report.
        let mut driver = F9Driver::new();
        let count = Rc::new(Cell::new(0usize));
        driver.collect_count = Some(Rc::clone(&count));
        let stop_count = Rc::clone(&count);
        let stop = move || stop_count.get() >= 2;
        let clock = LoopClock {
            deadline: Some(Instant::now() + Duration::from_secs(600)),
            stop: &stop,
            now: &Instant::now,
            interval: Duration::from_millis(1),
            tick: Duration::from_millis(1),
            collection_tick: Duration::from_millis(10),
        };
        let mut pass_publications = 0;
        let mut stop_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<F9Lane>>,
            &clock,
            None,
            &mut |_, point| {
                match point {
                    Publish::Pass { .. } => pass_publications += 1,
                    Publish::Stop { .. } => stop_publications += 1,
                    Publish::Retiring { .. } => {}
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_none());
        assert_eq!(driver.collects, 2, "pass-1 collection ran, then discarded");
        assert_eq!(driver.applies, 1, "only the completed pass applies");
        assert_eq!(pass_publications, 1, "the completed pass is published");
        assert_eq!(stop_publications, 0, "a trailing discard stays silent");
        assert!(
            outcome.zero_pass.is_none(),
            "a trailing discard stays silent"
        );
        assert!(driver.host.gaps.is_empty(), "{:?}", driver.host.gaps);
        assert_eq!(driver.host.stops, 1, "the host stops exactly once");
    }
}

/// B1/B121: a wedged pass collection (the worker blocked in a read past a
/// stop or deadline) must not hang the run. The wait abandons the worker
/// after a bounded grace, publishes prior passes, and stages a named gap.
/// These tests drive the real run loop with a pipe-blocked collection job
/// (the worker's stand-in for a wedged FUSE/NFS read); the test's own
/// timeout bounds the RED hang, and the wedge releases for cleanup after.
#[cfg(test)]
mod wedged_collection_tests {
    use super::*;
    use std::os::fd::FromRawFd as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    struct WedgePin;
    struct WedgeTargets;
    impl CaptureTargets for WedgeTargets {
        fn target(&self, _object: AttachObjectId) -> Option<&RetainedInventoryTarget> {
            None
        }
    }

    /// Dummy lane type, never constructed: these runs are scan-only (`None`
    /// lane), but the run loop's type parameter needs a `Send` lane so the
    /// run can move into a timeout thread (`F9Lane` holds `Rc`).
    struct WedgeLane;
    impl NativeIdentity<WedgePin> for WedgeLane {
        fn owner_image(&mut self, _pid: u32) -> Option<BoundImage> {
            None
        }
        fn query_cookie(&mut self, _domain: NativeDomainId, _pin: &WedgePin) -> CookieQuery {
            CookieQuery::NoCookie
        }
    }
    impl CaptureLane<WedgePin> for WedgeLane {
        fn domain(&self) -> NativeDomainId {
            unreachable!("scan-only wedge runs never construct the lane")
        }
        fn scope_coverage(&self) -> CaptureScopeCoverage {
            unreachable!("scan-only wedge runs never construct the lane")
        }
        fn extend(
            &mut self,
            _delta: TargetDelta,
            _targets: &dyn CaptureTargets,
            _window: ExtendWindow,
        ) -> ExtendReceipt {
            unreachable!("scan-only wedge runs never construct the lane")
        }
        fn service_discovery(&mut self, _window: ReadWindow) -> DiscoveryBatch {
            unreachable!("scan-only wedge runs never construct the lane")
        }
        fn read_witnesses(&mut self, _window: ReadWindow) -> WitnessBatch {
            unreachable!("scan-only wedge runs never construct the lane")
        }
        fn begin_stop(&mut self) {
            unreachable!("scan-only wedge runs never construct the lane")
        }
        fn poll_retirement(&mut self, _deadline: Instant) -> Result<bool> {
            unreachable!("scan-only wedge runs never construct the lane")
        }
        fn cleanup(&self) -> Option<CleanupSummary> {
            unreachable!("scan-only wedge runs never construct the lane")
        }
    }

    /// Minimal `Send` host: stops and gaps only (no `Rc`, unlike `F9Host`).
    struct WedgeHost {
        stops: usize,
        gaps: Vec<(String, String)>,
        targets: WedgeTargets,
    }
    impl LaneHost<WedgePin> for WedgeHost {
        fn begin_capture_coverage(&mut self, _scope: CaptureScopeCoverage) {}
        fn abandon_capture_coverage(&mut self) {}
        fn note_extend_receipt(&mut self, _receipt: &ExtendReceipt, _kind: ReceiptKind) {}
        fn note_capture_custody(&mut self, _custody: &ScopeCustody) {}
        fn take_target_delta(&mut self) -> TargetDelta {
            TargetDelta::default()
        }
        fn capture_targets(&self) -> &dyn CaptureTargets {
            &self.targets
        }
        fn stage_native(
            &mut self,
            _batch: NativeBatch,
            _identity: &mut dyn NativeIdentity<WedgePin>,
            _now_ns: u64,
        ) -> NativeReceipt {
            NativeReceipt::default()
        }
        fn end_capture_coverage(&mut self, _at_ns: u64) {}
        fn note_native_lane(&mut self) {}
        fn note_scope_gap(&mut self, subject: String, reason: String) {
            self.gaps.push((subject, reason));
        }
        fn note_refresh_loss(&mut self, _reason: String) {}
        fn stop_coordinator(&mut self) {
            self.stops += 1;
        }
    }

    /// Minimal `Send` driver: every collection runs the scripted hook, then
    /// fails (a lenient apply still counts the pass, so prior passes exist
    /// to publish past an abandoned one).
    struct WedgeDriver {
        host: WedgeHost,
        collects: usize,
        applies: usize,
        commits: usize,
        on_collect: Option<Arc<dyn Fn() + Send + Sync>>,
        progress: CollectionProgress,
    }
    impl PassDriver<WedgePin> for WedgeDriver {
        type Host = WedgeHost;
        fn host(&mut self) -> &mut WedgeHost {
            &mut self.host
        }
        fn collector(&mut self) -> CollectJob {
            self.collects += 1;
            let on_collect = self.on_collect.clone();
            CollectJob::Legacy {
                job: Box::new(move || {
                    if let Some(hook) = &on_collect {
                        hook();
                    }
                    Err(anyhow!("no collection in the wedge probe"))
                }),
                progress: self.progress.clone(),
            }
        }
        fn apply(
            &mut self,
            _collected: CollectedPass,
            _identity: &mut dyn NativeIdentity<WedgePin>,
            _now_ns: u64,
        ) -> Result<PassReport> {
            self.applies += 1;
            Ok(PassReport {
                pass: self.applies as u64,
                scanned: 0,
                maps_matched: 0,
                native_callers: 0,
                scan_callers: 0,
                engine_changed: false,
                pending_refresh: Vec::new(),
                events: Vec::new(),
                timings: crate::timing::StageTimings::new(),
            })
        }
        fn commit(&mut self, _engine_changed: bool) -> Result<()> {
            self.commits += 1;
            Ok(())
        }
    }

    /// A pipe whose read end blocks until the test drops the write end: the
    /// worker's stand-in for a wedged file read. The read FD is a raw number
    /// copied into the worker hook; it stays open while the worker may read
    /// (leaked at test end — one FD, test-only — since a detached worker's
    /// exit is not joinable).
    fn blocking_pipe() -> (i32, std::fs::File) {
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe works");
        let read_fd = fds[0];
        // SAFETY: `pipe` returned two owned FDs; the write end moves into the File.
        let write = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        (read_fd, write)
    }

    fn block_on_pipe(read_fd: i32) {
        let mut byte = [0u8; 1];
        // Blocks until the write end closes (EOF) — like a wedged read that
        // never returns data. EOF releases the worker for test cleanup;
        // abandonment detaches it before that.
        let _ = unsafe { libc::read(read_fd, byte.as_mut_ptr() as *mut libc::c_void, 1) };
    }

    /// Runs a collection wait in a thread bounded by `timeout`: a regression
    /// to an unbounded wait fails here instead of hanging the suite.
    fn collect_with_timeout<T: Send + 'static>(
        timeout: Duration,
        run: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done_tx.send(run());
        });
        done_rx.recv_timeout(timeout).ok()
    }

    struct WedgeOutcome {
        error: Option<String>,
        gaps: Vec<(String, String)>,
        collects: usize,
        applies: usize,
        commits: usize,
        stops: usize,
        pass_markers: u64,
        stop_markers: u64,
    }

    /// Runs the classic loop with the scripted collection in an owned thread
    /// (the loop's clock borrows thread-local closures, so only `Send`
    /// values cross into it), bounded by `timeout`. The wedge releases after
    /// the timeout so a hung (RED) run still joins. Returns whether the run
    /// finished in time plus its recorded outcome.
    #[allow(clippy::too_many_arguments)] // One scripted run: script, triggers, window, bound and spawn fault.
    fn run_wedged(
        script: Arc<dyn Fn() + Send + Sync>,
        deadline: Option<Instant>,
        stop_flag: Arc<AtomicBool>,
        write: std::fs::File,
        progress: CollectionProgress,
        stall_window: Duration,
        timeout: Duration,
        fail_spawn: bool,
    ) -> (bool, WedgeOutcome) {
        let done = Arc::new(AtomicBool::new(false));
        let record = Arc::new(std::sync::Mutex::new(None));
        let pass_markers = Arc::new(AtomicU64::new(0));
        let stop_markers = Arc::new(AtomicU64::new(0));
        let worker = std::thread::spawn({
            let done = Arc::clone(&done);
            let record = Arc::clone(&record);
            let pass_markers = Arc::clone(&pass_markers);
            let stop_markers = Arc::clone(&stop_markers);
            let mut driver = WedgeDriver {
                host: WedgeHost {
                    stops: 0,
                    gaps: Vec::new(),
                    targets: WedgeTargets,
                },
                collects: 0,
                applies: 0,
                commits: 0,
                on_collect: Some(script),
                progress,
            };
            move || {
                let stop_flag = Arc::clone(&stop_flag);
                let stop = move || stop_flag.load(Ordering::SeqCst);
                let clock = LoopClock {
                    deadline,
                    stop: &stop,
                    now: &Instant::now,
                    interval: Duration::ZERO,
                    tick: Duration::from_millis(1),
                    collection_tick: Duration::from_millis(1),
                };
                // The stall-window override must be set on this thread: the
                // no-progress window is thread-local and the run lives here.
                // So must the spawn-failure injection: the wait reads it on
                // this same thread before spawning the pass worker.
                let outcome = collection_stall_window_test::with_window(stall_window, || {
                    let mut run = || {
                        run_classic_finalizing(
                            &mut driver,
                            None::<NativeLane<WedgeLane>>,
                            &clock,
                            None,
                            &mut |_, point| {
                                match point {
                                    Publish::Pass { .. } => {
                                        pass_markers.fetch_add(1, Ordering::SeqCst);
                                    }
                                    Publish::Stop { .. } => {
                                        stop_markers.fetch_add(1, Ordering::SeqCst);
                                    }
                                    Publish::Retiring { .. } => {}
                                }
                                Ok(())
                            },
                        )
                    };
                    if fail_spawn {
                        worker_spawn_test::fail_next(run)
                    } else {
                        run()
                    }
                });
                *record.lock().unwrap() = Some(WedgeOutcome {
                    error: outcome.error.as_ref().map(|error| format!("{error:#}")),
                    gaps: driver.host.gaps.clone(),
                    collects: driver.collects,
                    applies: driver.applies,
                    commits: driver.commits,
                    stops: driver.host.stops,
                    pass_markers: pass_markers.load(Ordering::SeqCst),
                    stop_markers: stop_markers.load(Ordering::SeqCst),
                });
                done.store(true, Ordering::SeqCst);
            }
        });
        let start = Instant::now();
        while !done.load(Ordering::SeqCst) && start.elapsed() < timeout {
            std::thread::sleep(Duration::from_millis(10));
        }
        let in_time = done.load(Ordering::SeqCst);
        // Release the wedge: EOF frees the worker, so the run must finish
        // after this on every code path (the positive control: the hang is
        // the missing abandonment, not the fixture).
        drop(write);
        let start = Instant::now();
        while !done.load(Ordering::SeqCst) && start.elapsed() < timeout {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            done.load(Ordering::SeqCst),
            "releasing the wedge did not free the run (test bug)"
        );
        worker
            .join()
            .expect("the run thread joins after the release");
        let outcome = record.lock().unwrap().take().expect("the run recorded");
        (in_time, outcome)
    }

    #[test]
    fn wedged_pass0_collection_abandons_after_an_operator_stop() {
        let (read_fd, write) = blocking_pipe();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let script = {
            let stop_flag = Arc::clone(&stop_flag);
            Arc::new(move || {
                // Ctrl-C lands as the collection starts, then the read wedges.
                stop_flag.store(true, Ordering::SeqCst);
                block_on_pipe(read_fd);
            })
        };
        let (in_time, outcome) = run_wedged(
            script,
            None,
            stop_flag,
            write,
            CollectionProgress::new(),
            Duration::from_millis(100),
            Duration::from_secs(3),
            false,
        );
        assert!(
            in_time,
            "RED: the run hung on a wedged pass-0 collection past an operator stop"
        );
        assert!(outcome.error.is_none(), "{:?}", outcome.error);
        assert_eq!(outcome.collects, 1);
        assert_eq!(outcome.applies, 0, "the abandoned pass never applies");
        assert_eq!(
            outcome.commits, 1,
            "the terminal commit publishes the abandonment gap"
        );
        assert_eq!(outcome.pass_markers, 0);
        assert_eq!(
            outcome.stop_markers, 1,
            "the terminal marker streams the gap"
        );
        assert_eq!(outcome.stops, 1, "the host stops exactly once");
        assert_eq!(
            outcome.gaps,
            vec![(
                "collection abandoned (wedged worker)".to_string(),
                "operator stop during pass 0 collection; the worker was still running \
                 after the 1s abandon grace, so this pass was abandoned"
                    .to_string()
            )],
        );
    }

    #[test]
    fn wedged_pass0_collection_abandons_after_the_deadline() {
        let (read_fd, write) = blocking_pipe();
        let stop_flag = Arc::new(AtomicBool::new(false));
        // The deadline passes while the worker is wedged (it never returns,
        // so expiry-during-collection holds by construction, never by race).
        let deadline = Instant::now() + Duration::from_millis(50);
        let script = Arc::new(move || {
            block_on_pipe(read_fd);
        });
        let (in_time, outcome) = run_wedged(
            script,
            Some(deadline),
            stop_flag,
            write,
            CollectionProgress::new(),
            Duration::from_millis(100),
            Duration::from_secs(3),
            false,
        );
        assert!(
            in_time,
            "RED: the run hung on a wedged pass-0 collection past the deadline"
        );
        assert!(outcome.error.is_none(), "{:?}", outcome.error);
        assert_eq!(outcome.collects, 1);
        assert_eq!(outcome.applies, 0, "the abandoned pass never applies");
        assert_eq!(
            outcome.commits, 1,
            "the terminal commit publishes the abandonment gap"
        );
        assert_eq!(outcome.pass_markers, 0);
        assert_eq!(
            outcome.stop_markers, 1,
            "the terminal marker streams the gap"
        );
        assert_eq!(outcome.stops, 1, "the host stops exactly once");
        assert_eq!(
            outcome.gaps,
            vec![(
                "collection abandoned (wedged worker)".to_string(),
                "deadline exceeded during pass 0 collection; the worker published no \
                 progress for 100ms, so this pass was abandoned"
                    .to_string()
            )],
        );
    }

    #[test]
    fn wedged_pass1_collection_publishes_the_prior_pass_with_a_gap() {
        let (read_fd, write) = blocking_pipe();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let script = {
            let stop_flag = Arc::clone(&stop_flag);
            let calls = Arc::clone(&calls);
            Arc::new(move || {
                // Pass 0 collects instantly; Ctrl-C lands as pass 1 starts,
                // then its read wedges.
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return;
                }
                stop_flag.store(true, Ordering::SeqCst);
                block_on_pipe(read_fd);
            })
        };
        // A far-future deadline: without one the loop ends after the single
        // snapshot pass and pass 1 never starts.
        let deadline = Instant::now() + Duration::from_secs(600);
        let (in_time, outcome) = run_wedged(
            script,
            Some(deadline),
            stop_flag,
            write,
            CollectionProgress::new(),
            Duration::from_millis(100),
            Duration::from_secs(3),
            false,
        );
        assert!(
            in_time,
            "RED: the run hung on a wedged pass-1 collection past an operator stop"
        );
        assert!(outcome.error.is_none(), "{:?}", outcome.error);
        assert_eq!(outcome.collects, 2, "both collections started");
        assert_eq!(outcome.applies, 1, "only the prior pass applies");
        assert_eq!(
            outcome.commits, 2,
            "the prior pass commits, then the terminal commit publishes the gap"
        );
        assert_eq!(outcome.pass_markers, 1, "the prior pass publishes");
        assert_eq!(
            outcome.stop_markers, 1,
            "the terminal marker streams the gap"
        );
        assert_eq!(outcome.stops, 1, "the host stops exactly once");
        assert_eq!(
            outcome.gaps,
            vec![(
                "collection abandoned (wedged worker)".to_string(),
                "operator stop during pass 1 collection; the worker was still running \
                 after the 1s abandon grace, so this pass was abandoned"
                    .to_string()
            )],
        );
    }

    #[test]
    fn slow_progressing_pass_past_deadline_completes_and_publishes() {
        // A worker that keeps publishing progress past the run deadline
        // is slow, not wedged: its pass completes and publishes with no
        // abandonment gap.
        let (_read_fd, write) = blocking_pipe();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let progress = CollectionProgress::new();
        let deadline = Instant::now() + Duration::from_millis(50);
        let script = {
            let progress = progress.clone();
            Arc::new(move || {
                // Twenty progressing steps over ~2 s: each bump proves a
                // completed bounded step while the deadline is long past.
                for _ in 0..20 {
                    progress.bump();
                    std::thread::sleep(Duration::from_millis(100));
                }
            })
        };
        let (in_time, outcome) = run_wedged(
            script,
            Some(deadline),
            stop_flag,
            write,
            progress,
            // Generous over the 100 ms bump interval: progress must hold
            // the wait open, never race the window.
            Duration::from_secs(5),
            Duration::from_secs(5),
            false,
        );
        assert!(in_time, "the progressing run finishes");
        assert!(outcome.error.is_none(), "{:?}", outcome.error);
        assert_eq!(outcome.collects, 1);
        assert_eq!(outcome.applies, 1, "the progressing pass applies");
        assert_eq!(outcome.commits, 1, "the kept pass commits once");
        assert_eq!(outcome.pass_markers, 1, "the kept pass publishes");
        assert_eq!(
            outcome.stop_markers, 0,
            "a kept pass needs no terminal diagnostic marker"
        );
        assert_eq!(outcome.stops, 1, "the host stops exactly once");
        assert!(
            outcome.gaps.is_empty(),
            "no abandonment gap for a progressing pass: {:?}",
            outcome.gaps
        );
    }

    #[test]
    fn ctrl_c_on_slow_progressing_abandons_with_output() {
        // Stop keeps the short grace even while the worker progresses: the
        // operator wants out, so the run abandons with prior output rather
        // than waiting out the slow worker.
        let (_read_fd, write) = blocking_pipe();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let progress = CollectionProgress::new();
        let script = {
            let stop_flag = Arc::clone(&stop_flag);
            let progress = progress.clone();
            Arc::new(move || {
                for step in 0..40 {
                    if step == 4 {
                        // Ctrl-C lands mid-collection while progress flows.
                        stop_flag.store(true, Ordering::SeqCst);
                    }
                    progress.bump();
                    std::thread::sleep(Duration::from_millis(50));
                }
            })
        };
        let (in_time, outcome) = run_wedged(
            script,
            None,
            stop_flag,
            write,
            progress,
            // Unread on the stop path (the short grace rules instead).
            Duration::from_millis(100),
            Duration::from_secs(5),
            false,
        );
        assert!(in_time, "the stop abandons the progressing worker");
        assert!(outcome.error.is_none(), "{:?}", outcome.error);
        assert_eq!(outcome.collects, 1);
        assert_eq!(outcome.applies, 0, "the abandoned pass never applies");
        assert_eq!(
            outcome.commits, 1,
            "the terminal commit publishes the abandonment gap"
        );
        assert_eq!(outcome.pass_markers, 0);
        assert_eq!(
            outcome.stop_markers, 1,
            "the terminal marker streams the gap"
        );
        assert_eq!(outcome.stops, 1, "the host stops exactly once");
        assert_eq!(
            outcome.gaps,
            vec![(
                "collection abandoned (wedged worker)".to_string(),
                "operator stop during pass 0 collection; the worker was still running \
                 after the 1s abandon grace, so this pass was abandoned"
                    .to_string()
            )],
        );
    }

    #[test]
    fn direct_wedged_worker_abandons_after_an_operator_stop() {
        // Direct seam with a short grace: the pipe-blocked job never
        // returns, the stop is set, so the wait abandons (it would hang
        // forever without the bound). The elapsed pins the grace from both
        // sides: at least the grace waited, far below any hang.
        let (read_fd, write) = blocking_pipe();
        let grace = Duration::from_millis(100);
        let start = Instant::now();
        let outcome = collect_with_timeout(Duration::from_secs(5), move || {
            collect_off_thread_with_deadline(
                move || {
                    block_on_pipe(read_fd);
                    7
                },
                Duration::from_millis(1),
                &mut || {},
                None,
                &|| true,
                grace,
                grace,
                &CollectionProgress::new(),
            )
        })
        .expect("the wait stays bounded");
        let elapsed = start.elapsed();
        drop(write);
        assert!(
            matches!(
                outcome,
                CollectionOutcome::Abandoned(CollectionAbandonCause::OperatorStop)
            ),
            "a wedged worker abandons after a stop"
        );
        assert!(
            elapsed >= grace,
            "the wait honors the grace before abandoning ({elapsed:?})"
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "the wait stays bounded ({elapsed:?})"
        );
    }

    #[test]
    fn direct_scoped_worker_wedge_abandons_after_an_operator_stop() {
        // Domination pin (class table): sharded inner work (sweep, confirm,
        // proof scopes) wedges on an uninterruptible scope join, exactly
        // like this scoped pipe read — and the outer wait still abandons,
        // so the run never waits on an inner scope. After the release the
        // detached worker's scope joins and the worker drains (no leak).
        let (read_fd, write) = blocking_pipe();
        let drained = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let drained_by_worker = std::sync::Arc::clone(&drained);
        let grace = Duration::from_millis(100);
        let start = Instant::now();
        let outcome = collect_with_timeout(Duration::from_secs(5), move || {
            collect_off_thread_with_deadline(
                move || {
                    std::thread::scope(|scope| {
                        scope.spawn(|| {
                            block_on_pipe(read_fd);
                        });
                    });
                    drained_by_worker.store(true, Ordering::SeqCst);
                    7
                },
                Duration::from_millis(1),
                &mut || {},
                None,
                &|| true,
                grace,
                grace,
                &CollectionProgress::new(),
            )
        })
        .expect("the wait stays bounded");
        let elapsed = start.elapsed();
        assert!(
            matches!(
                outcome,
                CollectionOutcome::Abandoned(CollectionAbandonCause::OperatorStop)
            ),
            "a wedged inner scope abandons after a stop"
        );
        assert!(
            elapsed >= grace,
            "the wait honors the grace before abandoning ({elapsed:?})"
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "the wait stays bounded ({elapsed:?})"
        );
        // Release the wedge: EOF frees the scoped read, the detached
        // worker's scope joins, and the worker drains.
        drop(write);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !drained.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < deadline,
                "the detached worker drains after the release"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn direct_wedged_worker_abandons_after_the_deadline() {
        let (read_fd, write) = blocking_pipe();
        // The deadline note is thread-local, so it is taken inside the
        // timeout thread and handed back with the outcome.
        let (outcome, noted) = collect_with_timeout(Duration::from_secs(5), move || {
            take_collection_deadline_noted_for_test();
            let outcome = collect_off_thread_with_deadline(
                move || {
                    block_on_pipe(read_fd);
                    7
                },
                Duration::from_millis(1),
                &mut || {},
                Some(Instant::now() - Duration::from_secs(1)),
                &|| false,
                Duration::from_millis(50),
                Duration::from_millis(50),
                &CollectionProgress::new(),
            );
            (outcome, take_collection_deadline_noted_for_test())
        })
        .expect("the wait stays bounded");
        drop(write);
        assert!(
            matches!(
                outcome,
                CollectionOutcome::Abandoned(CollectionAbandonCause::Deadline)
            ),
            "a wedged worker abandons past the deadline"
        );
        assert!(
            noted,
            "the deadline is still named once before the abandonment"
        );
    }

    #[test]
    fn direct_stop_wins_over_a_passed_deadline() {
        let (read_fd, write) = blocking_pipe();
        let outcome = collect_with_timeout(Duration::from_secs(5), move || {
            collect_off_thread_with_deadline(
                move || {
                    block_on_pipe(read_fd);
                    7
                },
                Duration::from_millis(1),
                &mut || {},
                Some(Instant::now() - Duration::from_secs(1)),
                &|| true,
                Duration::from_millis(50),
                Duration::from_millis(50),
                &CollectionProgress::new(),
            )
        })
        .expect("the wait stays bounded");
        drop(write);
        assert!(
            matches!(
                outcome,
                CollectionOutcome::Abandoned(CollectionAbandonCause::OperatorStop)
            ),
            "an operator stop is the salient cause when both end the run"
        );
    }

    #[test]
    fn direct_spawn_failure_abandons_at_once_when_a_stop_pends() {
        // No worker exists to detach: a pending stop refuses at once as a
        // spawn failure (never a wedged worker) without running the
        // (possibly wedged) job inline on the loop thread.
        let ran = Arc::new(AtomicBool::new(false));
        let outcome = worker_spawn_test::fail_next({
            let ran = Arc::clone(&ran);
            move || {
                collect_off_thread_with_deadline(
                    move || {
                        ran.store(true, Ordering::SeqCst);
                        7
                    },
                    Duration::from_millis(1),
                    &mut || {},
                    None,
                    &|| true,
                    Duration::from_millis(50),
                    Duration::from_millis(50),
                    &CollectionProgress::new(),
                )
            }
        });
        assert!(
            matches!(outcome, CollectionOutcome::SpawnFailed),
            "spawn failure with a pending stop refuses at once as a spawn failure"
        );
        assert!(!ran.load(Ordering::SeqCst), "the job never ran inline");
    }

    #[test]
    fn direct_spawn_failure_refuses_without_running_inline() {
        // A spawn failure must never run the job inline on the loop
        // thread: a trigger landing mid-inline-run could not abandon it.
        // Refuse at once, even with no trigger pending at spawn time.
        let (read_fd, write) = blocking_pipe();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let ran = Arc::new(AtomicBool::new(false));
        // A stop lands mid-run: the refusal must not depend on the
        // trigger being already pending when the spawn fails.
        let stopper = std::thread::spawn({
            let stop_flag = Arc::clone(&stop_flag);
            move || {
                std::thread::sleep(Duration::from_millis(50));
                stop_flag.store(true, Ordering::SeqCst);
            }
        });
        let outcome = collect_with_timeout(Duration::from_secs(3), {
            let ran = Arc::clone(&ran);
            let stop_flag = Arc::clone(&stop_flag);
            move || {
                worker_spawn_test::fail_next(move || {
                    let stop_flag = Arc::clone(&stop_flag);
                    collect_off_thread_with_deadline(
                        move || {
                            ran.store(true, Ordering::SeqCst);
                            block_on_pipe(read_fd);
                            7
                        },
                        Duration::from_millis(1),
                        &mut || {},
                        None,
                        &move || stop_flag.load(Ordering::SeqCst),
                        Duration::from_millis(50),
                        Duration::from_millis(50),
                        &CollectionProgress::new(),
                    )
                })
            }
        });
        stopper.join().unwrap();
        drop(write);
        let outcome = outcome.expect("the wait stays bounded past a mid-run stop");
        assert!(
            matches!(outcome, CollectionOutcome::SpawnFailed),
            "spawn failure refuses without running inline"
        );
        assert!(!ran.load(Ordering::SeqCst), "the wedged job never ran");
    }

    #[test]
    fn spawn_failure_at_pass0_refuses_with_a_named_gap() {
        // The run-loop twin: a pass-0 spawn failure publishes prior
        // passes (none here) with the named spawn gap and ends the run
        // with output; the job never runs anywhere.
        let (_read_fd, write) = blocking_pipe();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let ran = Arc::new(AtomicBool::new(false));
        let script = {
            let ran = Arc::clone(&ran);
            Arc::new(move || {
                ran.store(true, Ordering::SeqCst);
            })
        };
        let (in_time, outcome) = run_wedged(
            script,
            None,
            stop_flag,
            write,
            CollectionProgress::new(),
            Duration::from_millis(100),
            Duration::from_secs(3),
            true,
        );
        assert!(in_time, "the refused run finishes");
        assert!(outcome.error.is_none(), "{:?}", outcome.error);
        assert_eq!(outcome.collects, 1);
        assert_eq!(outcome.applies, 0, "the refused pass never applies");
        assert_eq!(
            outcome.commits, 1,
            "the terminal commit publishes the spawn gap"
        );
        assert_eq!(outcome.pass_markers, 0);
        assert_eq!(
            outcome.stop_markers, 1,
            "the terminal marker streams the gap"
        );
        assert_eq!(outcome.stops, 1, "the host stops exactly once");
        assert!(
            !ran.load(Ordering::SeqCst),
            "the collection job never ran anywhere"
        );
        assert_eq!(
            outcome.gaps,
            vec![(
                "collection abandoned (worker spawn failed)".to_string(),
                "pass 0 collection never started: the worker thread could not be \
                 spawned, so this pass was abandoned"
                    .to_string()
            )],
        );
    }

    #[test]
    fn plain_collect_runs_inline_on_spawn_failure() {
        // The statically-unarmed wait keeps the inline fallback: with no
        // deadline and a never-true stop, no trigger can ever arrive, so
        // running here is exactly a direct call.
        let outcome = worker_spawn_test::fail_next(|| {
            collect_off_thread(|| 7, Duration::from_millis(1), &mut || {})
        });
        assert_eq!(outcome, 7, "the unarmed wait still runs inline");
    }
}
