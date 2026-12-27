//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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
use crate::discovery::identity::{LAST_READING_TIME, RetainedInventoryTarget};
use crate::discovery::inventory_attach_set::{AttachEndpoint, AttachObjectId, TargetDelta};
use crate::discovery::native_binding::{BoundImage, NativeIdentity, ScanOnlyIdentity};
use crate::inspect_system::Catalog;
use crate::inspect_system::inventory_cgroup::CgroupCollection;
use crate::process::PidPin;
use anyhow::{Result, anyhow};
use scopekit_cgroup::walk::{CollectionControl, CollectionProgress};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[path = "capture/lane_windows.rs"]
mod lane_windows;
pub(crate) use lane_windows::*;
#[path = "capture/lane_backend.rs"]
mod lane_backend;
pub(crate) use lane_backend::*;
#[path = "capture/lane_traits.rs"]
mod lane_traits;
pub(crate) use lane_traits::*;
#[path = "capture/retirement.rs"]
mod retirement;
pub(crate) use retirement::*;
#[path = "capture/tick_receipts.rs"]
mod tick_receipts;
use tick_receipts::*;
#[path = "capture/lane_passes.rs"]
mod lane_passes;
#[path = "capture/lane_shutdown.rs"]
mod lane_shutdown;
#[path = "capture/lane_ticks.rs"]
mod lane_ticks;
pub(crate) use lane_shutdown::*;
#[path = "capture/native_stop.rs"]
mod native_stop;
pub(crate) use native_stop::*;
#[path = "capture/loop_clock.rs"]
mod loop_clock;
pub(crate) use loop_clock::*;
#[path = "capture/collection.rs"]
mod collection;
pub(crate) use collection::*;
#[path = "capture/retained_state.rs"]
mod retained_state;
pub(crate) use retained_state::*;
#[path = "capture/retained_poll.rs"]
mod retained_poll;
pub(crate) use retained_poll::*;
#[path = "capture/classic_run.rs"]
mod classic_run;
pub(crate) use classic_run::*;
#[path = "capture/facade_lane.rs"]
mod facade_lane;
pub(crate) use facade_lane::*;

/// The production functional probe ([`crate::attach::multi_functional_probe`],
/// shared with the classic session's backend selection).
pub(crate) use crate::attach::multi_functional_probe;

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

#[cfg(test)]
#[path = "capture_collection_deadline_test.rs"]
pub(crate) mod collection_deadline_test;

#[cfg(test)]
#[path = "capture_worker_spawn_test.rs"]
pub(crate) mod worker_spawn_test;

#[path = "capture_terminal_sweep.rs"]
mod terminal_sweep;

#[cfg(test)]
#[path = "capture_tests.rs"]
pub(crate) mod tests;

/// Finding 9: a PID/System stop (no collection control) latches the host
/// gate before any new apply/commit work — zero passes when pre-requested,
/// no apply/commit when it lands mid-pass — while the owned stop drain
/// still runs and the host still stops exactly once.
#[cfg(test)]
#[path = "capture/stop_latch_tests.rs"]
mod stop_latch_tests;

#[cfg(test)]
#[path = "capture/collection_end_tests.rs"]
mod collection_end_tests;
/// B1/B121: a wedged pass collection (the worker blocked in a read past a
/// stop or deadline) must not hang the run. The wait abandons the worker
/// after a bounded grace, publishes prior passes, and stages a named gap.
/// These tests drive the real run loop with a pipe-blocked collection job
/// (the worker's stand-in for a wedged FUSE/NFS read); the test's own
/// timeout bounds the RED hang, and the wedge releases for cleanup after.
#[cfg(test)]
#[path = "capture/wedged_collection_tests.rs"]
mod wedged_collection_tests;
