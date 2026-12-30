//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! `p11scope inspect --system`: the whole-machine discovered catalog.
//!
//! Every process enumerated from `/proc` is deep-scanned with the same
//! two-phase scan capture uses (sweep, provider-rarity selection under
//! `--max-scan-pids`), every scanned module is pinned into one aggregate
//! `PinnedObjects` (the same `absorb` semantics, so aliases merge and
//! same-path observations stay comparable), and the aggregate is lowered
//! through the existing plan-lowering path — scan evidence only, no
//! manifests — far enough to report per-object admission state. No
//! attach, no slot reservation, no history latching (the short-lived
//! kernel identity witness BPF load for overlay/9p proofs excepted):
//! `inspect` lowers under the Detailed policy and drops the plan with
//! the catalog after rendering.
//! The inventory command lowers the same collection under its Inventory
//! policy instead and hands the plan and the aggregate pins to its attach
//! set (`CatalogLowering`), so the pins this pass opened and hashed are
//! retained, never reopened.
//!
//! The catalog (what was discovered) and the admission verdicts (what a
//! capture would do with it) are visibly separate records: `objects[]` is
//! the discovered set — physical identity, mappings, per-view observations
//! — and each object carries its own `admission` verdict plus the scan-only
//! note. Refused-but-known objects appear with their refusal reason;
//! scan-level losses appear as `skipped[]` (real gaps) or `notes[]`
//! (verified absence), never as phantom modules.

use crate::attach::Scope;
use crate::attach::monotonic_ns;
use crate::discovery::caller_registry::{ExeIdentity, read_exe_identity};
use crate::discovery::engine::{
    Corroboration, MAX_SCAN_PIDS, capture_manifest_object_key, manifest_against_scan,
    parse_manifest_text, retarget_to_pins, scope_pids, select_excluding_kernel_threads,
    sweep_process_maps, unreadable_member_skip, user_process_pids,
};
use crate::discovery::handle_table::{DeferredReason, HandleTable};
use crate::discovery::hooks::HookRegistry;
use crate::discovery::identity::{
    ExaminedObject, PinnedObjectId, PinnedObjects, ReconciledModule, bind_scanned_modules_strict,
    fold_newly_opened_by_bytes, pin_count_manifest_objects_in_views_with_prior_and_table,
    pin_scanned_view_objects_with_table,
};
use crate::discovery::kernel_identity::{EXAMINED_ANCHOR_CAP, ExaminedCustody};
use crate::discovery::noise::DiscoveryNoiseAggregator;
use crate::discovery::proof_stats::{ProofStatPool, proof_stat_threads};
use crate::discovery::scan::{
    BudgetConsumption, CaptureWorkBudget, IO_CEILING_REASON, ScanOutcome, ScanRequest,
    ScannedModule, Skipped, scan_process_view_examined, scan_skip_truncates, scan_stop_kind,
};
use crate::discovery::sweep_attribution::{
    AttributionLoss, KnownKeyIndex, MatchedObject, ObjectChecks, OsConfirmIo, PreparationKind,
    ProofPools, RefusedObject, SegmentPolicy, SweepAttribution, SweptMember, is_caller_range,
    preparation_kind, retain_unchanged,
};
use crate::discovery::sweep_attribution::{
    MemberProbe, OsMemberProbe, attribute_unselected, lease_refusal,
};
use crate::discovery::sweep_shards::{shard_count, shard_threads};
use crate::inspect_identity::{
    InspectApplicationResult, InspectIdentityUnknown, InspectImageReader, ProcessViewImageReader,
    application_detail, application_from_confirmed_member, application_json, application_label,
    begin_application, finish_application,
};
use crate::plan::{self, AdmissionPolicy, AdmissionScope};
use crate::process::{Life, ProcessView, ProcessViewId};
use crate::timing::{StageKind, StageTimings};
use anyhow::{Context as _, Result, ensure};
use p11scope_manifest::manifest::Manifest;
use scopekit_hostenv::lease::{IoResources, ReservationOwner};
use scopekit_procfs::maps::{MapEntry, ObjectKey};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

pub(crate) mod inventory_cgroup;

mod assemble;
mod collect;
mod identity;
mod render;

pub(crate) use self::assemble::*;
pub use self::collect::*;
pub(crate) use self::identity::*;
pub(crate) use self::render::*;

/// Serializes test-side progress-line toggles with the test-visible
/// production owners ([`StderrCapture`](crate::inventory_dashboard) and
/// the quiet guard).
#[cfg(test)]
pub(crate) static PROGRESS_LINES_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Locks the test-side progress-line mutation window.
#[cfg(test)]
pub(crate) fn lock_progress_lines_for_test() -> std::sync::MutexGuard<'static, ()> {
    PROGRESS_LINES_SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Sets the switch under the shared test-side lock without holding it
/// beyond the single mutation.
#[cfg(test)]
pub(crate) fn set_progress_lines_for_test(on: bool) -> bool {
    let _serial = lock_progress_lines_for_test();
    set_progress_lines(on)
}

/// A test-side progress-line change restoring the previous value on drop.
#[cfg(test)]
pub(crate) struct ProgressLinesGuard {
    was: bool,
    _serial: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl ProgressLinesGuard {
    pub(crate) fn new(on: bool) -> Self {
        let serial = lock_progress_lines_for_test();
        let was = set_progress_lines(on);
        Self {
            was,
            _serial: serial,
        }
    }

    pub(crate) fn set(&self, on: bool) -> bool {
        set_progress_lines(on)
    }
}

#[cfg(test)]
impl Drop for ProgressLinesGuard {
    fn drop(&mut self) {
        set_progress_lines(self.was);
    }
}

#[cfg(test)]
impl Collection {
    pub(crate) fn digests_for_test(&self) -> &BTreeMap<u32, u64> {
        &self.digests
    }

    pub(crate) fn unchanged_for_test(&self) -> &BTreeSet<u32> {
        &self.unchanged
    }

    pub(crate) fn sweep_for_test(&self) -> &Vec<(u32, Vec<MapEntry>)> {
        &self.sweep
    }

    pub(crate) fn sweep_unavailable_for_test(&self) -> &BTreeSet<u32> {
        &self.sweep_unavailable
    }
}

/// The deep-scan selection over one sweep, for tests: rarity order with
/// kernel threads excluded, tiered by the pass cursor.
#[cfg(test)]
pub(crate) fn select_for_test(
    sweep: &Vec<(u32, Vec<MapEntry>)>,
    unavailable: &BTreeSet<u32>,
    cap: usize,
    tiers: &crate::discovery::scan_pass::MemberTiers,
) -> Vec<u32> {
    select_excluding_kernel_threads(
        sweep,
        &[],
        unavailable,
        std::path::Path::new("/proc"),
        cap,
        &mut CaptureWorkBudget::default(),
        tiers,
    )
}

#[cfg(test)]
pub(crate) fn identity_confirmation_policy_for_test(
    held: &mut ExaminedCustody,
    census: Result<SegmentPolicy, String>,
) -> Result<SegmentPolicy, String> {
    identity_confirmation_policy(held, census)
}

/// Collect one pid through the same member scan and the same assembly:
/// the inventory scan lane's `--pid` pass. The only `Err` is a target no
/// scan inventoried — pid-inspect's hard failure, kept honest.
#[cfg(test)]
pub(crate) fn collect_pid(
    pid: u32,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    policy: AdmissionPolicy,
) -> Result<Catalog> {
    collect_pid_with_budget(pid, hints, hooks, policy, CaptureWorkBudget::default())
}

#[cfg(test)]
pub(crate) fn collect_pid_with_budget(
    pid: u32,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    policy: AdmissionPolicy,
    budget: CaptureWorkBudget,
) -> Result<Catalog> {
    collect_pid_with_count_manifests(pid, hints, hooks, policy, budget, &[], 0, 0)
}

#[cfg(test)]
thread_local! {
    static REFUSED_SCAN_ENTRIES: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn count_refused_scans_for_test<R>(body: impl FnOnce() -> R) -> (R, usize) {
    struct Restore(Option<usize>);
    impl Drop for Restore {
        fn drop(&mut self) {
            REFUSED_SCAN_ENTRIES.set(self.0);
        }
    }
    let restore = Restore(REFUSED_SCAN_ENTRIES.replace(Some(0)));
    let result = body();
    let count = REFUSED_SCAN_ENTRIES
        .get()
        .expect("refused-scan counter is scoped");
    drop(restore);
    (result, count)
}

#[cfg(test)]
fn record_refused_scan_for_test() {
    REFUSED_SCAN_ENTRIES.set(REFUSED_SCAN_ENTRIES.get().map(|count| count + 1));
}

/// Scripted capability source for tests: canned outcomes plus call
/// counts proving load/probe ordering (userspace and auto-no-proof
/// never load; cheap failures never reach the session attempt).
#[cfg(test)]
pub(crate) struct ScriptedIdentityChecks {
    pub numbering: IdentityNumbering,
    pub btf: IdentityBtf,
    /// `setup_headroom` outcome: ample unless a test scripts scarcity.
    pub headroom: Result<usize, String>,
    /// `create_session` outcome: always `Err` in unit tests (a real
    /// session needs BPF; success is covered by privileged cells).
    /// `None` panics if called, proving no-load paths.
    pub session: Option<IdentityUnavailable>,
    pub numbering_calls: std::sync::atomic::AtomicUsize,
    pub btf_calls: std::sync::atomic::AtomicUsize,
    pub headroom_calls: std::sync::atomic::AtomicUsize,
    pub session_calls: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl ScriptedIdentityChecks {
    pub(crate) fn refuse(reason: IdentityUnavailable) -> Self {
        let (numbering, btf, session) = match reason {
            IdentityUnavailable::NumberingMismatch => {
                (IdentityNumbering::Mismatch, IdentityBtf::Ok, None)
            }
            IdentityUnavailable::NumberingUnknown => {
                (IdentityNumbering::Unknown, IdentityBtf::Ok, None)
            }
            IdentityUnavailable::KernelFixMissing => {
                (IdentityNumbering::Agree, IdentityBtf::FixMissing, None)
            }
            IdentityUnavailable::NoTaskIterPidfd => {
                (IdentityNumbering::Agree, IdentityBtf::NoTaskIterPidfd, None)
            }
            IdentityUnavailable::NoBtf => (IdentityNumbering::Agree, IdentityBtf::NoBtf, None),
            IdentityUnavailable::PermissionDenied
            | IdentityUnavailable::LoadFailed
            | IdentityUnavailable::ProbeFailed
            | IdentityUnavailable::FdHeadroom => {
                (IdentityNumbering::Agree, IdentityBtf::Ok, Some(reason))
            }
        };
        Self {
            numbering,
            btf,
            headroom: Ok(usize::MAX),
            session,
            numbering_calls: std::sync::atomic::AtomicUsize::new(0),
            btf_calls: std::sync::atomic::AtomicUsize::new(0),
            headroom_calls: std::sync::atomic::AtomicUsize::new(0),
            session_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Cheap checks pass; any session attempt answers `reason`.
    pub(crate) fn session_fails(reason: IdentityUnavailable) -> Self {
        Self {
            numbering: IdentityNumbering::Agree,
            btf: IdentityBtf::Ok,
            headroom: Ok(usize::MAX),
            session: Some(reason),
            numbering_calls: std::sync::atomic::AtomicUsize::new(0),
            btf_calls: std::sync::atomic::AtomicUsize::new(0),
            headroom_calls: std::sync::atomic::AtomicUsize::new(0),
            session_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Nothing may be consulted: any call panics (no-load proofs).
    pub(crate) fn must_not_load() -> Self {
        Self {
            numbering: IdentityNumbering::Agree,
            btf: IdentityBtf::Ok,
            headroom: Ok(usize::MAX),
            session: None,
            numbering_calls: std::sync::atomic::AtomicUsize::new(0),
            btf_calls: std::sync::atomic::AtomicUsize::new(0),
            headroom_calls: std::sync::atomic::AtomicUsize::new(0),
            session_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

#[cfg(test)]
impl IdentityChecks for ScriptedIdentityChecks {
    fn numbering(&self) -> IdentityNumbering {
        self.numbering_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.numbering
    }

    fn btf(&self) -> IdentityBtf {
        self.btf_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.btf
    }

    fn setup_headroom(&self) -> Result<usize, String> {
        self.headroom_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.headroom.clone()
    }

    fn create_session(
        &self,
    ) -> Result<crate::discovery::kernel_identity::IdentitySession, IdentityUnavailable> {
        self.session_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(self
            .session
            .expect("scripted checks: no session load on this path"))
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) mod demotion_retirement_producer_tests;

#[cfg(test)]
mod d3a_adapter_tests;

/// Privileged kernel-identity cells: real production checks against
/// the running kernel (never fixtures), classified per release lane.
#[cfg(test)]
mod privileged_tests;

#[cfg(test)]
mod refused_filter_tests;

/// Cross-pass deep-scan skip (maps-digest): a member whose sweep snapshot
/// digest and live generation both match the prior pass is confirmed, not
/// deep-scanned. RED: the digest, skip set, priors plumbing and wiring do
/// not exist yet; these tests fail to compile until the GREEN commit adds
/// them, then fail at runtime on the stub behavior.
#[cfg(test)]
mod maps_skip_tests;

/// Pins the `take_anchors` flag -> builder wiring at the nearest testable
/// seam: `collect_members_identity` must forward its flag to
/// `build_identity_custody`, so explicit userspace (`false`) gets
/// zero-capacity custody and auto/kernel (`true`) gets full capacity.
/// Capacity is fixed at construction, so the asserts hold unprivileged
/// with zero deep scans (`max_scan_pids = Some(0)`): map_files EPERM can
/// only affect offers, of which there are none. The selection -> flag
/// line in `collect_system_with_identity` still needs the Fedora
/// 2-census/pass floor as its last-mile proof.
#[cfg(test)]
mod take_anchors_wiring_tests;

/// One census cap rule (P5): capture discovery, `inspect --system` and the
/// cgroup collector agree on what counts toward the deep-scan cap, over
/// one fixture `/proc` tree.
#[cfg(test)]
mod census_tests;

/// `bind_collection` (the `inventory --system`/`--pid`/`--cgroup` bind)
/// must refuse uncorroborated non-function-entry offsets exactly like the
/// engine candidate bind: a table-shaped decode with no live return and no
/// manifest agreement proves every entry or the entry is refused with a
/// named gap, never attached at a mid-instruction offset.
#[cfg(test)]
mod bind_collection_strict_tests;

/// Wrong-data B196: an aimed `inspect --system` capture (a `--module`
/// hint, or the pid-collect path) admits first-come under
/// [`AdmissionScope::Named`](crate::plan::AdmissionScope), so its JSON
/// `admission.scope` must read "named" — never the hardcoded "shared".
#[cfg(test)]
pub(crate) mod wrongdata_b196_scope_tests;
