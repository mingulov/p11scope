//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The owned-child lifecycle and the capture loops the binary runs.
//!
//! There is exactly one profile loop and one trace loop here, shared by
//! `profile`, `trace`, and `run`: `capture` drives them against an external
//! `--pid`/`--cgroup` target, `run_owned` drives the same two loops against a
//! child this process forked, paused, and reaps. Only `run_owned`,
//! `OwnedRunOutcome`, and `capture` are re-exported from `src/lib.rs`; the
//! child, the pause coordinator, its clocks, maps, drains, guards and injected
//! actions stay crate-private.

use crate::attach::{CapturePolicy, Scope, Session};
use crate::cli::{self, CaptureArgs, Kind, RunArgs, ScopeArg};
use crate::discovery::attribution;
use crate::discovery::caller_registry::OsProcessSource;
use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
use crate::discovery::engine::{Engine, EngineSession};
use crate::discovery::pause::{
    ArmResult, PauseCoordinator, PauseError, PauseIo, PauseRefusal, PauseStatus, SessionPauseIo,
};
use crate::observer_fatal::ObserverFatal;
use crate::output::AtomicFile;
#[cfg(test)]
use crate::output::fault_seam;
use crate::output::{FinishReportStream, TraceFileWriter};
use crate::process::{PidPin, ProcessView, ProcessViewId};
use crate::{metrics, process, render, scope, semantics, trace, uretprobe_hazard};
use anyhow::{Context as _, Result, anyhow};
use p11scope_manifest::elf::{ElfAbi, ElfSnapshot};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::io::{Seek as _, SeekFrom, Write};
use std::num::NonZeroU64;
use std::ops::ControlFlow;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod cancellation;
use cancellation::CaptureCancellation;
mod diagnostics;
use diagnostics::terminal_diagnostics;

// Declaration order is the defined cross-file order for the
// positional guards (declaration-order item indexes): launch and
// capture items precede the account items, restoring the pre-split
// flow pinned by the artifact contracts (capture_with_host before
// capture_ready_line; capture_trace before emit_trace_terminal).
// The account block carries #[rustfmt::skip]: rustfmt would restore
// alphabetical order, which inverts those pins. No macro_rules!
// lives here, so mod order is behavior-free (R11).
mod capture_profile;
mod capture_trace;
mod child;
mod child_exec;
mod handoff;
mod handoff_seal;
mod launch_env;
mod launch_exec;
mod launch_run;
mod launch_signals;
mod seal;
#[rustfmt::skip]
mod account_display;
#[rustfmt::skip]
mod account_drain;
#[rustfmt::skip]
mod account_metrics;
#[rustfmt::skip]
mod account_quiesce;
#[rustfmt::skip]
mod account_sched;
#[rustfmt::skip]
mod account_tick;

use self::capture_profile::*;
use self::capture_trace::*;
pub(crate) use self::child::*;
pub(crate) use self::child_exec::*;
pub use self::handoff::*;
use self::handoff_seal::*;
pub use self::launch_env::*;
pub(crate) use self::launch_exec::*;
pub use self::launch_run::*;
pub use self::launch_signals::*;
pub(crate) use self::seal::*;
#[rustfmt::skip]
pub(crate) use self::account_display::*;
#[rustfmt::skip]
use self::account_drain::*;
#[rustfmt::skip]
pub(crate) use self::account_metrics::*;
#[rustfmt::skip]
pub(crate) use self::account_quiesce::*;
#[rustfmt::skip]
pub(crate) use self::account_sched::*;
#[rustfmt::skip]
pub(crate) use self::account_tick::*;

#[cfg(test)]
mod root_fence_runtime;

// Class guard (test builds only): set while the current test
// thread holds `ActualSignalTestGuard`.

// Proof service follows the existing discovery cadence. Both sides of the
// complete tick share the actual frame's ticket and ordinary discovery budget.

/// The pause I/O a capture tick drives: the coordinator's seam, plus whether
/// this tick's batch application changed the attach plan (the loop then
/// syncs its semantic consumers before draining events).
trait TickPauseIo: PauseIo {
    fn plan_changed(&self) -> bool;
}

/// The userspace stop-gate surface `quiesce_with` drives, so ordinary tests
/// run the same code against a scripted fake.
pub(crate) trait StopGateLike {
    fn request_stop(&self);
    fn quiescent(&self) -> bool;
}

// Explicit phase callbacks keep the terminal sequence visible at each caller.

// Existing cfg(test) history/root-fence drivers have no identity store. Keep
// their conservative entrypoints forwarding to the same actual reducer.

#[cfg(test)]
#[path = "run/capture_loop_tests.rs"]
mod capture_loop_tests;

#[cfg(test)]
#[path = "run/cancellation_tests.rs"]
mod cancellation_tests;

// Test-only, crate-wide: ignored cells in other modules drive owned
// runs (which install the stop flag), so they hold the same guard.
#[cfg(test)]
pub(crate) use tests::ActualSignalTestGuard;

#[cfg(test)]
#[path = "history_tests.rs"]
mod history_tests;

#[cfg(test)]
mod correction1_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trace_identity_consumer_tests;
