//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! T8/G18 live256 native pressure suite (cgroup-scoped episodes;
//! ticket-spend and quota controls stay System scope).
//!
//! This module drives the genuine live256 construction: 255 retained
//! provider-bearing children plus the eligible late owner plus one genuine
//! fresh EXEC head, all real native processes built from
//! `tests/fixtures/pressure-live/` (compiled on demand by path, the same
//! way `tests/pressure_late_provider.rs` compiles its driver). No
//! fabricated PIDs, no direct request insertion and no scripted native
//! records on the live path: queued keys must trace to actual kernel
//! DISCOVERY records collected from a real attach session.
//!
//! Layering (what each test pins):
//! - `test_live256_requires_every_owned_participant` (G18, unprivileged):
//!   the population accounts every owned participant exactly once, and
//!   removing owned participants removes exactly their contribution.
//! - `test_late_provider_cannot_be_replaced_by_ambient_counts` (G18,
//!   unprivileged): late admission follows the late owner's real mapping
//!   (physical identity), never ambient counts or digest equality.
//! - `pressure_ticket_spend_fits_256_without_ambient` (unprivileged):
//!   ticket mechanics: the real ownership-gated path arms each owned
//!   provider view exactly once, the head arms nothing, the envelope
//!   fills to exactly 256, and the 257th prepare refuses. (Per-view
//!   arming at 255 needs live EXEC upgrades: static discovery attributes
//!   one module per unique file. The privileged control proves the full
//!   255 live.)
//! - `pressure_live_ticket_spend_control_refuses_ambient` (privileged):
//!   the FIRST live control. A quiet window plus an owned probe prove
//!   ticket spend fits and refuse the cell on any ambient arming. This
//!   is the ticket-257 NO-NEED boundary condition: G16 does not gate T8
//!   only while no uncontrolled arming spends tickets in the episode.
//! - `pressure_live256_genuine_episode_admits_late_then_head` (privileged):
//!   the full positive episode (Tasks 1+2): 256 genuine queued keys, a
//!   nonempty late-provider rescan with physical publication and loader
//!   rearm (ticket 256), original-head admission, zero unexplained loss.
//! - `pressure_live256_all_blocked_twin_refuses_once` (privileged): the
//!   separately declared all-blocked/N+1 twin: exactly one head deferral
//!   (no truncation, no dropped age, one unfinished row), FIFO progress,
//!   and eventual head-service admission (first request), latching
//!   wherever it appears: pre-kill below map capacity (Shape C
//!   ruling) pins post-admission service, otherwise a kill-one leg
//!   frees a map slot.
//!   No capacity reset. (Keeps its historical name; the refusal body was
//!   re-cut to defer-not-drop per the r5 controller ruling on r3 PARTIAL
//!   62dd42525, which accepts approved design section 5.2 over the
//!   superseded refuse-on-full pins.)
//! - `pressure_live256_unparked_head_control_admits` (privileged): the
//!   twin's fullness control. The identical arming with an empty request
//!   map admits the same head with zero loss, proving the deferral pins
//!   the full blocked map rather than the head.
//! - `pressure_all_blocked_fail_control_selects_eligible` (unprivileged,
//!   deterministic): the twin's blockedness fail-control. The twin's exact
//!   map shape minus the live contexts selects an eligible entry instead
//!   of deferring, proving the deferral pins per-entry blockedness: break
//!   the all-blocked precondition and the verdict flips.
//!
//! FIFO/ages/serials preservation *across service opportunities* stays
//! pinned by the deterministic unit mechanism tests in `engine_tests.rs`
//! (`pressure_services_unprotected_request_before_original_head`,
//! `pressure_all_blocked_fifo_refuses_once_then_advances`,
//! `pressure_attempt_rotation_is_finite_and_keeps_serials`); the live
//! episode pins that genuine live inputs drive that mechanism to the
//! correct outcome. The equal-content/different-file control stays pinned
//! by `pressure_late_provider_admission_with_physical_joins` (C7 phase 2),
//! which already admits a byte-identical distinct-inode copy with its own
//! slots; it is not duplicated here.
//!
//! Privileged tests assert root first, run one at a time under the
//! exclusive privileged lane (`/var/tmp/p11scope-ws-tmp/privileged.lock`,
//! held by the runner), never fork during the capture window (log files
//! are polled with plain reads), and reap every owned child. Temporary
//! I/O goes to `TMPDIR` (disk-backed on the dev host, never tmpfs).

use super::ArmOutcomeKind;
use super::session_fixture::ScriptedSession;
use super::*;
use crate::attach::{BackendSelection, BatchStatus, CapturePolicy, SINGLE_LINK_CLOSE_MS, Scope};
use crate::cli::{CaptureArgs, Kind, ScopeArg};
use crate::discovery::hooks::HookRegistry;
use crate::discovery::identity::PinnedObjectId;
use crate::report_reasons::{LOADER_CONTEXT_CAPACITY_EXHAUSTED, MID_FLIGHT_REASON};
include!("pressure_native_tests/part_001.rs");
#[path = "pressure_native_tests_toolchain.rs"]
mod toolchain;
include!("pressure_native_tests/part_002.rs");

#[path = "pressure_suffix_tests.rs"]
mod suffix_head;
include!("pressure_native_tests/part_003.rs");
include!("pressure_native_tests/part_004.rs");
include!("pressure_native_tests/part_005.rs");
include!("pressure_native_tests/part_006.rs");
include!("pressure_native_tests/part_007.rs");
include!("pressure_native_tests/part_008.rs");
include!("pressure_native_tests/part_009.rs");
include!("pressure_native_tests/part_010.rs");
include!("pressure_native_tests/part_011.rs");
include!("pressure_native_tests/part_012.rs");
include!("pressure_native_tests/part_013.rs");
include!("pressure_native_tests/part_015.rs");
include!("pressure_native_tests/part_016.rs");
include!("pressure_native_tests/part_017.rs");
include!("pressure_native_tests/part_014.rs");
