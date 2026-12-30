//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Packet 6.13 — pre-armed named providers (B19) and explicit watch
//! intervals (B18): the `--prearm-module` input route, watch state machine,
//! and evidence-assembly interval output.
//!
//! # Contract (merged D1 verdict R2-D1-1…11; replaces both round-1 lists)
//!
//! * **R2-D1-1 Input.** Separate repeatable `--prearm-module <provider.so>`
//!   (name frozen; never `--module`/`--manifest`) on profile/trace, `run`
//!   and `inventory`; refused by name under `inventory --capture scan`. The
//!   flag selects a physical file and inherits the command's scope: it
//!   never populates `modules`/hint matching and never manufactures
//!   manifest function claims. Value resolution is manifest-*locator*
//!   resolution through retained views (retained view's root for `--pid`,
//!   observer root otherwise) — never bounded-JSON `read_manifest`, never
//!   a pathname at attach. One pinned object however many of
//!   pre-arm/manifest/scan name it; `sources` gains the one new label
//!   `"prearm"`; pre-arm-only reads `Uncorroborated` and forces `PARTIAL`;
//!   duplicates dedupe by pinned identity; `--module` filtering never
//!   drops a pre-armed record nor disturbs its corroboration standing;
//!   one bad path fails startup `Fatal`.
//! * **R2-D1-2 Offset provenance.** Pre-mapping attach only for offsets
//!   proved by (a) an accompanying `--manifest` claim for the same pinned
//!   object, (b) defined ELF exports of the held file proved executable
//!   in held bytes — the pin's standard-name export witness — or (c) a
//!   function table in the held file's own data, read as the loader would
//!   leave it (`discovery::scan::FileTableSearch`), whose entry is a proven
//!   function start of the held file. (c) decodes by the rules of the memory
//!   scan and is no witness for the module: it stays uncorroborated, and a
//!   table made at run time is still looked for in living processes.
//!   Unproved functions attach only after ordinary scan corroboration, with
//!   the gap disclosed. No provider execution.
//! * **R2-D1-3 Custody.** Pin once through the existing worker (open-first,
//!   `(ino, size, ctime)` bracket, shared 512-object/512-MiB accounting
//!   across manifest+pre-arm, all-or-nothing `Fatal`); retain the
//!   descriptor through attachment and joined cleanup; attach exclusively
//!   via the capture-local pinned identity (`/proc/self/fd/N`, no by-path
//!   fallback). Plan admission caps unchanged. No new knobs.
//! * **R2-D1-4 Armed semantics.** Finite `watch.state`: `pinned_unarmed`
//!   (pinned; required links/scope/feed not yet ready), `armed` (links
//!   installed on the declared endpoint set; mapping not required),
//!   `armed_idle` (armed + clean observation health + no observed use over
//!   the stated interval — the declared proved set only), `unavailable`
//!   (no proved offset / attach or scope failure), `ended`. Zero proved
//!   endpoints ⇒ never `armed*`. `watch.since_ns` is the arm instant
//!   (declared set's links ready), not pin time. Stdout/docs wording for
//!   pre-mapping states is "armed (not yet mapped)" once armed, never
//!   "watched/observed" for `pinned_unarmed`. Mapped-but-unattached
//!   endpoints are outside the declared set and surface as windows with
//!   reason `mapped_unattached`.
//! * **R2-D1-5 Output keys (additive; existing keys untouched).**
//!   `attached_at_ns`: nullable, `CLOCK_MONOTONIC`, per-module max over the
//!   declared set's real attach-complete stamps (the once-only session
//!   stamp is never per-provider evidence). `unobserved_windows`:
//!   `[{start_ns, end_ns, reason}]` with finite `reason`, conservative
//!   outer bounds; one `[scope_start_ns, attached_at_ns]` window for any
//!   mapped/attached module without R2-D1-6 proof; absent for never-mapped
//!   pre-arm (its `watch` speaks); key presence never proves exactness.
//!   `watch`: `{since_ns, state, until_ns?, ended_by?, changed?}`. Stage
//!   rule: discovery emits only `watch`; attach keys merge from real
//!   Session/coordinator stamps at evidence assembly (producer: the
//!   capture-end assembly in `run.rs` via `PrearmState::assemble`). No
//!   missed-call estimate is ever emitted; unknown association preserves
//!   physical counts.
//! * **R2-D1-6 Exactness.** `unobserved_windows: []` is allowed only with
//!   the interval explicitly identified *and* one of two proof sources:
//!   (i) the `run` child held by pause/loader gate across the load, or
//!   (ii) capture-held ordering evidence of attach-complete strictly before
//!   first mapping of that inode in every scope member. A scan that saw no
//!   mapping before attach is not proof. Installed first-burst exactness
//!   still requires the independent workload ledger + probes-before-use
//!   positive at C6-D; fixture labels/stage-count tests are not evidence.
//! * **R2-D1-7 End/cancel.** `ended_by` ∈ `{attached, scope_end, stop,
//!   object_changed, health_loss, scope_uncertain}`, set only when the end
//!   actually happens (a static `cancel` datum is rejected). `until_ns` is
//!   set exactly once — at scope end, stop, or truncation, whichever
//!   first; no probe for that module attaches after it in this capture.
//!   (Resolution note: the "first declared-set attach" until-trigger in the
//!   WF text is incoherent with the conceded review rule that a watch must
//!   not end on attachment — partial attachment remains unarmed — so this
//!   implementation ends coverage only at scope end, stop or a terminating
//!   failure. `ended_by: attached` is reserved for the unarmed wait the
//!   full attach discharged without opening a claimable armed interval.)
//!   On health loss/scope uncertainty the idle interval ends at its last
//!   proven-clean bound; it never survives as an ongoing clean watch.
//! * **R2-D1-8 Object change.** No point `replaced.at_ns`. Publish
//!   `changed: {last_ok_ns, detected_ns, previous_ino}` — the uncertainty
//!   bracket — under the name `pinned_object_changed` in prose, from
//!   per-object checks on the retained target; the all-objects sticky bool
//!   alone cannot attribute a per-module window. The held descriptor is
//!   never retargeted. Changed-byte refusal keeps precedence: a change
//!   detected before attach refuses that attach exactly as today;
//!   already-attached probes continue and the capture is `PARTIAL` (the
//!   global `provider_changed` verdict cause already exists; the per-module
//!   bracket adds which/when). Same-ctime-granularity in-place rewrite
//!   undetectable by this seam is named residual (heavier proof is 6.12's).
//!   Fresh-capture-after-change is a new pin / manifest mismatch as today,
//!   never a `watch` window.
//! * **R2-D1-9 REDs.** RED-0 (bare pre-arm, no manifest) plus reworked
//!   RED-1…4 with value assertions, real states/bounds, real cancellation
//!   behavior and same-retained-owner replacement, in
//!   `tests/prearm_watch_intervals.rs`.
//! * **R2-D1-10 Scope guards.** Drain cadence is never a coverage bound;
//!   watch never resurrects after first attach (ordinary coverage owns
//!   reloads; same-inode remap reuses probes, different inode is R2-D1-8);
//!   `attach_gap_ms`/`unprotected_live_windows` semantics untouched.
//! * **R2-D1-11 Same-patch surface.** Schema addition (three keys +
//!   `"prearm"` source), help text, known-limitations generic disclosure
//!   retained; key names above are the frozen 6.14-facing surface.
//!
//! # What stays out (owner-ratified or later packets)
//!
//! O4 allowlist row: the needed amendment is noted in the packet report;
//! this patch never writes `docs/privacy/allowlist-v1.md`. Fresh-file
//! attribution stays 6.12's. Installed exactness positives stay C6-D.
//! Inventory activation is live: inventory pins and retains
//! `--prearm-module` inputs at startup, refuses them by name under
//! `--capture scan`, attaches proved offsets through the inventory lane,
//! and reports one interval row per input in `prearm[]`.

use std::collections::{BTreeMap, BTreeSet};

mod health;
pub(crate) use health::{IdentityRecheck, PrearmHealth, idle_health_clean, prearm_loss_cause};

use crate::discovery::identity::PinnedObjectId;
use crate::plan::AttachKey;
use crate::render::{
    PrearmObjectChange, PrearmWatch as RenderWatch, PrearmWatchEnd, PrearmWatchState,
    UnobservedReason, UnobservedWindow,
};

/// Engine-side pre-arm watch for one pinned object: the frozen declared
/// endpoint set plus the interval state rendered as [`RenderWatch`].
/// Keyed by pinned object (stable across plan rebuilds), not by plan-local
/// module id. `ended` is terminal: a watch never resurrects (R2-D1-10).
#[derive(Debug, Clone)]
pub(crate) struct PrearmWatch {
    /// Frozen nonempty-except-`unavailable` declared endpoint set: the
    /// operator-declared (manifest-claimed + export-proved) attach keys.
    declared: BTreeSet<AttachKey>,
    state: PrearmWatchState,
    since_ns: Option<u64>,
    until_ns: Option<u64>,
    ended_by: Option<PrearmWatchEnd>,
    changed: Option<PrearmObjectChange>,
    /// Last instant the full declared set was verified linked. Bounds the
    /// `health_loss`/`scope_uncertain` truncation conservatively.
    last_verified_ns: Option<u64>,
}

impl PrearmWatch {
    /// A fresh watch over a frozen declared set. An empty set can never
    /// arm: it reads `unavailable`, never `pinned_unarmed`-forever.
    pub(crate) fn new(declared: BTreeSet<AttachKey>) -> Self {
        let state = if declared.is_empty() {
            PrearmWatchState::Unavailable
        } else {
            PrearmWatchState::PinnedUnarmed
        };
        Self {
            declared,
            state,
            since_ns: None,
            until_ns: None,
            ended_by: None,
            changed: None,
            last_verified_ns: None,
        }
    }

    pub(crate) fn declared(&self) -> &BTreeSet<AttachKey> {
        &self.declared
    }

    pub(crate) fn ended_by(&self) -> Option<PrearmWatchEnd> {
        self.ended_by
    }

    /// Whether this watch's tracking already ended (the exactly-once latch
    /// for `until_ns`: latched by `ended_by`, so even a clock-unknown end
    /// cannot be re-ended).
    pub(crate) fn is_ended(&self) -> bool {
        self.ended_by.is_some()
    }

    /// Arm evaluation against current link facts, one entry per declared
    /// key: partial attachment remains unarmed for the declared set, and
    /// readiness never precedes the last member's real attach stamp. Every
    /// required member needs its own real timestamp before the watch claims
    /// an arm instant — one known stamp is not the known maximum of the
    /// declared set — so any missing stamp discharges the unarmed wait as
    /// `ended_by: attached` instead of arming.
    pub(crate) fn evaluate_arm(&mut self, links: &[DeclaredLink]) {
        if self.state != PrearmWatchState::PinnedUnarmed {
            return;
        }
        if self.declared.is_empty() {
            self.state = PrearmWatchState::Unavailable;
            return;
        }
        let all_linked = self
            .declared
            .iter()
            .all(|key| links.iter().any(|link| link.key == *key && link.linked));
        if !all_linked {
            return;
        }
        let mut latest: Option<u64> = None;
        for key in &self.declared {
            let Some(stamped_at) = links
                .iter()
                .find(|link| link.key == *key)
                .and_then(|link| link.stamped_at)
            else {
                // Fully linked but the arm instant is unknown: no armed
                // interval is claimable, so the unarmed wait ends here.
                self.state = PrearmWatchState::Ended;
                self.ended_by = Some(PrearmWatchEnd::Attached);
                return;
            };
            latest = Some(latest.map_or(stamped_at, |known| known.max(stamped_at)));
        }
        match latest {
            Some(since) => {
                self.state = PrearmWatchState::Armed;
                self.since_ns = Some(since);
                self.last_verified_ns = Some(since);
            }
            None => {
                self.state = PrearmWatchState::Ended;
                self.ended_by = Some(PrearmWatchEnd::Attached);
            }
        }
    }

    /// Only an armed interval with complete, healthy observation and
    /// no observed use can qualify as `armed_idle`.
    pub(crate) fn evaluate_idle(&mut self, use_observed: bool, health_clean: bool) {
        if self.state != PrearmWatchState::Armed {
            return;
        }
        if !use_observed && health_clean {
            self.state = PrearmWatchState::ArmedIdle;
        }
    }

    /// Declared-link liveness for an armed watch: while every declared key
    /// stays linked the verification bound advances; a lost link voids the
    /// standing claim at the last verified instant (reported as
    /// `health_loss`: the observation feed for that endpoint is gone).
    pub(crate) fn verify_links(&mut self, links: &[DeclaredLink], now: Option<u64>) {
        if !matches!(
            self.state,
            PrearmWatchState::Armed | PrearmWatchState::ArmedIdle
        ) {
            return;
        }
        let all_linked = self
            .declared
            .iter()
            .all(|key| links.iter().any(|link| link.key == *key && link.linked));
        if all_linked {
            if now.is_some() {
                self.last_verified_ns = now;
            }
            return;
        }
        self.until_ns = self.last_verified_ns;
        self.ended_by = Some(PrearmWatchEnd::HealthLoss);
        self.state = PrearmWatchState::Ended;
    }

    /// Sets the proven-clean bound for inventory health truncation to the
    /// capture-level clean read (`last_clean_ns`, already floored at the arm
    /// instant by the caller): the interval `[since, bound]` is clean (links
    /// held, witnesses clean), and the tail past `bound` is truncated. This
    /// overwrites the link-verification bound in both directions: forward to
    /// the clean read when it postdates the arm, backward when the last clean
    /// read predates later link progress.
    pub(crate) fn cap_verified_to(&mut self, bound: Option<u64>) {
        if let Some(bound) = bound {
            self.last_verified_ns = Some(bound);
        }
    }

    /// Ends the watch's tracking at `now` for `cause`, exactly once. A
    /// natural close (`scope_end`/`stop`) preserves an earned `armed_idle`
    /// claim with its closed bounds; every other end voids the standing
    /// state into `ended`.
    pub(crate) fn end(&mut self, cause: PrearmWatchEnd, now: Option<u64>) {
        if self.is_ended() {
            return;
        }
        // Truncation causes close at the last proven-clean bound, never at
        // the detection instant: the claim cannot ride past its proof.
        self.until_ns = match cause {
            PrearmWatchEnd::HealthLoss | PrearmWatchEnd::ScopeUncertain => self.last_verified_ns,
            _ => now,
        };
        self.ended_by = Some(cause);
        let natural_close = matches!(cause, PrearmWatchEnd::ScopeEnd | PrearmWatchEnd::Stop);
        if !(natural_close && self.state == PrearmWatchState::ArmedIdle) {
            self.state = PrearmWatchState::Ended;
        }
    }

    /// Records a `pinned_object_changed` bracket against the watch. A change
    /// that lands after the watch already ended is irrelevant to the closed
    /// interval and leaves the first end standing.
    pub(crate) fn note_object_changed(&mut self, bracket: PrearmObjectChange) {
        if self.is_ended() {
            return;
        }
        self.changed = Some(bracket);
        self.until_ns = Some(bracket.detected_ns);
        self.ended_by = Some(PrearmWatchEnd::ObjectChanged);
        self.state = PrearmWatchState::Ended;
    }

    /// Records a terminal `pinned_object_changed` bracket under an unknown
    /// first stop (packet 6.13 round-4, re-audit finding 1). The bracket is
    /// real held-FD evidence and stays exact, but the detection ran in the
    /// blind tail after the stop, so the coverage end stays unknown; the
    /// later `end_all` close keeps it unknown. Pre-stop truncations at
    /// proven bounds are untouched. A change that lands after the watch
    /// already ended still leaves the first end standing.
    pub(crate) fn note_object_changed_unknown_stop(&mut self, bracket: PrearmObjectChange) {
        if self.is_ended() {
            return;
        }
        self.changed = Some(bracket);
        self.until_ns = None;
        self.ended_by = Some(PrearmWatchEnd::ObjectChanged);
        self.state = PrearmWatchState::Ended;
    }

    /// Caps the published coverage end at the first stop (packet 6.13
    /// round-2, F3): a change detected after observation stopped must not
    /// extend `until_ns` past it. The held-FD bracket is observed evidence,
    /// not a scope-clipped coordinate: it stays exactly as the checks
    /// reported it (round-3 re-audit finding 1), even when the last-ok or
    /// detection instant falls after the stop. Rewriting either instant to
    /// the stop would assert a check or detection never observed.
    pub(crate) fn clamp_to_stop(&mut self, stop_ns: Option<u64>) {
        let Some(cap) = stop_ns else {
            return;
        };
        if let Some(until) = self.until_ns
            && until > cap
        {
            self.until_ns = Some(cap);
        }
    }

    /// Renders the serializable interval. Discovery calls this; attach keys
    /// merge separately at evidence assembly (stage rule, R2-D1-5).
    pub(crate) fn render(&self) -> RenderWatch {
        RenderWatch {
            since_ns: self.since_ns,
            state: self.state,
            until_ns: self.until_ns,
            ended_by: self.ended_by,
            changed: self.changed,
        }
    }
}

/// Current link facts for one declared endpoint, resolved by the engine
/// from the plan (slot membership) and the session (links + stamps).
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeclaredLink {
    pub(crate) key: AttachKey,
    /// A live session link covers this endpoint right now.
    pub(crate) linked: bool,
    /// Its attach-complete stamp, if the session recorded one.
    pub(crate) stamped_at: Option<u64>,
}

/// R2-D1-6 proof behind an explicitly empty `unobserved_windows`: the
/// identified interval plus which of the two proof sources backs it. An
/// empty list is emitted only when the identified interval exactly equals
/// the would-be `[scope_start_ns, attached_at_ns]` window — a mismatched
/// proof fails closed to the window. The pause-gate producer ships for
/// owned `run` holds; the gate and its fail-closed rule are unit-tested
/// here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExactnessProof {
    pub(crate) interval_start_ns: u64,
    pub(crate) interval_end_ns: u64,
    pub(crate) kind: ExactnessProofKind,
}

/// The two R2-D1-6 proof sources: the pause-gate hold (owned `run`)
/// and the pre-arm witness ordering evidence (WU-13 P-C phase 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExactnessProofKind {
    /// The `run` child held by pause/loader gate across the load.
    PauseGateHeld,
    /// Capture-held ordering evidence: attach-complete strictly before
    /// first mapping of that inode in every scope member.
    OrderingEvidence,
}

/// Capture-lifetime pre-arm state, owned by the engine: one watch per
/// pre-armed object, the capture's scope start, and the initial module set
/// (which tells late discovery from attach lag at assembly).
#[derive(Debug, Clone, Default)]
pub(crate) struct PrearmState {
    watches: BTreeMap<PinnedObjectId, PrearmWatch>,
    scope_start_ns: Option<u64>,
    initial_module_objects: BTreeSet<PinnedObjectId>,
    /// The file of each module of the initial build. A module whose program
    /// ended leaves the plan before the report is made, and what the first
    /// scan saw of its file stays true.
    initial_modules: BTreeMap<crate::plan::ModuleId, PinnedObjectId>,
    /// The objects the first scan itself found mapped. A file that an option
    /// names is in the plan whether or not a program maps it.
    mapped_at_start: BTreeSet<PinnedObjectId>,
    /// Real attach-complete stamps of declared keys whose slot an ended
    /// `--pid` original's group retirement deactivated mid-capture (a kept
    /// group mate of slots that really retired). Deactivation unresolves
    /// the key in the plan; the stamp stays a historical fact, so the
    /// declared set keeps its attach instant and windows at assembly.
    ended_pid_stamps: BTreeMap<AttachKey, u64>,
}

impl PrearmState {
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.watches.is_empty()
    }

    pub(crate) fn watches(&self) -> &BTreeMap<PinnedObjectId, PrearmWatch> {
        &self.watches
    }

    pub(crate) fn watches_mut(
        &mut self,
    ) -> impl Iterator<Item = (&PinnedObjectId, &mut PrearmWatch)> {
        self.watches.iter_mut()
    }

    pub(crate) fn get(&self, id: PinnedObjectId) -> Option<&PrearmWatch> {
        self.watches.get(&id)
    }

    pub(crate) fn get_mut(&mut self, id: PinnedObjectId) -> Option<&mut PrearmWatch> {
        self.watches.get_mut(&id)
    }

    /// Ends the watch of each object whose recheck found it changed, with the
    /// `bracket` of its pin, and returns those that ended just now. Under an
    /// unknown stop the change was found in the blind tail, so the bracket
    /// stays exact and the coverage end stays unknown.
    pub(crate) fn end_changed_watches(
        &mut self,
        checks: &BTreeMap<PinnedObjectId, IdentityRecheck>,
        unknown_stop: bool,
        bracket: impl Fn(PinnedObjectId) -> Option<PrearmObjectChange>,
    ) -> Vec<PinnedObjectId> {
        let mut newly = Vec::new();
        for (id, check) in checks {
            if *check != IdentityRecheck::Changed {
                continue;
            }
            let id = *id;
            let bracket = bracket(id);
            let Some(watch) = self.watches.get_mut(&id) else {
                continue;
            };
            let was_ended = watch.is_ended();
            match bracket {
                Some(bracket) if unknown_stop => watch.note_object_changed_unknown_stop(bracket),
                Some(bracket) => watch.note_object_changed(bracket),
                // Detected but the clock never yielded the bounds: the end is
                // still disclosed, only its instants are not. Never a bound
                // sampled past an unknown stop.
                None => {
                    let bound = if unknown_stop {
                        None
                    } else {
                        crate::attach::monotonic_ns()
                    };
                    watch.end(PrearmWatchEnd::ObjectChanged, bound)
                }
            }
            if !was_ended {
                newly.push(id);
            }
        }
        newly
    }

    /// Records the capture's scope start (discover entry; the `run` path
    /// overrides with its pre-spawn instant so the window's outer bound
    /// cannot understate the gap).
    pub(crate) fn set_scope_start_ns(&mut self, scope_start_ns: Option<u64>) {
        self.scope_start_ns = scope_start_ns;
    }

    pub(crate) fn scope_start_ns(&self) -> Option<u64> {
        self.scope_start_ns
    }

    /// The plan is built again before the session starts. That numbers the
    /// files anew, and what was kept by the old numbers would name others.
    pub(crate) fn restart(&mut self) {
        self.watches.clear();
        self.initial_module_objects.clear();
        self.initial_modules.clear();
        self.mapped_at_start.clear();
    }

    /// Records the objects the first scan itself found mapped.
    pub(crate) fn record_mapped_at_start(
        &mut self,
        objects: impl IntoIterator<Item = PinnedObjectId>,
    ) {
        self.mapped_at_start.extend(objects);
    }

    /// Whether the first scan found a program that had the file mapped.
    pub(crate) fn is_mapped_at_start(&self, object: PinnedObjectId) -> bool {
        self.mapped_at_start.contains(&object)
    }

    /// The file of a module of the initial build, also when it left the plan.
    pub(crate) fn initial_object(&self, id: crate::plan::ModuleId) -> Option<PinnedObjectId> {
        self.initial_modules.get(&id).copied()
    }

    /// Records the initial build's module objects. A module absent here at
    /// assembly was discovered late.
    pub(crate) fn record_initial_modules(
        &mut self,
        modules: impl IntoIterator<Item = (crate::plan::ModuleId, PinnedObjectId)>,
    ) {
        for (id, object) in modules {
            self.initial_module_objects.insert(object);
            self.initial_modules.insert(id, object);
        }
    }

    /// Creates watches for every pre-armed plan module, freezing each
    /// watch's declared endpoint set from the operator-declared keys.
    /// Existing watches are never reset: rebuilds keep live interval
    /// state, and only newly appeared pre-arm modules gain a watch.
    pub(crate) fn create_watches(
        &mut self,
        modules: &[crate::plan::ModuleSummary],
        declared: &BTreeMap<PinnedObjectId, BTreeSet<AttachKey>>,
        pinned: &crate::discovery::identity::PinnedObjects,
    ) {
        for module in modules {
            if !pinned.has_prearm(module.object) {
                continue;
            }
            self.watches.entry(module.object).or_insert_with(|| {
                PrearmWatch::new(declared.get(&module.object).cloned().unwrap_or_default())
            });
        }
    }

    /// Installs a watch without the pin-alias precondition, for the
    /// publication-deferral twin only: the twin drives production
    /// transitions, re-rendering and merge reads over it. Watch creation
    /// itself (`create_watches`, pin-gated) is covered by the pre-arm
    /// packet tests; the deferral bug is about transitions, not creation.
    #[cfg(test)]
    pub(crate) fn install_watch_for_test(&mut self, id: PinnedObjectId, watch: PrearmWatch) {
        self.watches.insert(id, watch);
    }

    /// Whether any watch declares `key`.
    pub(crate) fn declares(&self, key: AttachKey) -> bool {
        self.watches
            .values()
            .any(|watch| watch.declared.contains(&key))
    }

    /// Keeps a declared key's real attach stamp across its slot's
    /// deactivation by an ended `--pid` original's group retirement (see
    /// `ended_pid_stamps`). The first stamp wins, as the session's does.
    pub(crate) fn note_ended_pid_deactivation(&mut self, key: AttachKey, stamp: u64) {
        if self.declares(key) {
            self.ended_pid_stamps.entry(key).or_insert(stamp);
        }
    }

    /// The kept stamp of a declared key deactivated by an ended `--pid`
    /// group retirement, if any.
    pub(crate) fn ended_pid_stamp(&self, key: AttachKey) -> Option<u64> {
        self.ended_pid_stamps.get(&key).copied()
    }

    /// Ends every watch's tracking exactly once (scope end / stop driver).
    pub(crate) fn end_all(&mut self, cause: PrearmWatchEnd, now: Option<u64>) {
        for watch in self.watches.values_mut() {
            watch.end(cause, now);
        }
    }

    /// Clamps every watch's published bound to the first stop (F3), after
    /// all ends have latched.
    pub(crate) fn clamp_all_to_stop(&mut self, stop_ns: Option<u64>) {
        for watch in self.watches.values_mut() {
            watch.clamp_to_stop(stop_ns);
        }
    }

    /// Declared keys of ended watches: no probe for these attaches after
    /// their `until_ns` in this capture (R2-D1-7). The attach path refuses
    /// them; the engine also retires their slots so ordinary retirement
    /// machinery agrees.
    pub(crate) fn ended_declared_keys(&self) -> BTreeSet<AttachKey> {
        self.watches
            .values()
            .filter(|watch| watch.is_ended())
            .flat_map(|watch| watch.declared.iter().copied())
            .collect()
    }

    /// Evidence-assembly merge (R2-D1-5 stage rule): attaches
    /// `attached_at_ns` and `unobserved_windows` onto module records from
    /// real attach-complete stamps. Pure over its inputs; the run/session
    /// path supplies the stamps at capture end.
    ///
    /// * `attached_at_ns` is always set post-assembly: for watched
    ///   modules the max over the declared set's real stamps, and only when
    ///   every required member carries one (any missing stamp leaves the
    ///   instant unknown); over the module's attached slots otherwise; null
    ///   when nothing attached.
    /// * The base `[scope_start_ns, attached_at_ns]` window emits for every
    ///   attached module without an R2-D1-6 proof, except never-mapped
    ///   pre-arm (its watch speaks). Reason is `pre_attach`, or
    ///   `late_discovery` when the module missed the initial build.
    /// * Watched modules additionally disclose attached endpoints outside
    ///   the declared set as one `mapped_unattached` window to their max
    ///   attach instant (R2-D1-2: unproved functions attach only after
    ///   scan corroboration, with the gap disclosed).
    /// * A matching exactness proof replaces the base window with an
    ///   explicitly empty list; it never covers `mapped_unattached`
    ///   endpoints outside the proved interval.
    /// * Anything unboundable (no stamps, no scope start) stays undisclosed:
    ///   absence claims nothing.
    pub(crate) fn assemble(
        &self,
        records: &mut [crate::render::DiscoveredModule],
        plan: &crate::plan::AttachPlan,
        attached: &BTreeMap<u32, u64>,
        first_attached: &BTreeMap<AttachKey, (Option<u64>, u64)>,
        proofs: &BTreeMap<PinnedObjectId, ExactnessProof>,
    ) {
        let objects: BTreeMap<crate::plan::ModuleId, PinnedObjectId> = plan
            .modules
            .iter()
            .map(|module| (module.id, module.object))
            .collect();
        for record in records {
            let object = objects
                .get(&record.id)
                .or_else(|| self.initial_modules.get(&record.id))
                .copied();
            // One that declares nothing, such as that of a file which a scan had
            // hooked before it was learned, says nothing about the hooks.
            let watch = object
                .and_then(|object| self.watches.get(&object))
                .filter(|watch| !watch.declared.is_empty());
            let attached_at = match watch {
                // The declared set's maximum needs every member's real
                // stamp: a subset maximum is not declared-set readiness.
                Some(watch) => {
                    let mut latest: Option<u64> = None;
                    for key in watch.declared.iter() {
                        // A key the plan still resolves reads its current
                        // slot; one an ended-pid group retirement
                        // deactivated reads the stamp kept for it.
                        let stamped_at = match plan.slot_index_for_key(*key) {
                            Some(index) => attached.get(&index).copied(),
                            None => self.ended_pid_stamp(*key),
                        };
                        let Some(stamped_at) = stamped_at else {
                            latest = None;
                            break;
                        };
                        latest = Some(latest.map_or(stamped_at, |known| known.max(stamped_at)));
                    }
                    latest
                }
                None => plan
                    .slots
                    .iter()
                    .filter(|slot| slot.module_ids.contains(&record.id))
                    .filter_map(|slot| attached.get(&slot.index).copied())
                    .max(),
            };
            record.attached_at_ns = Some(attached_at);
            let endpoints = module_endpoints(plan, record.id, watch);
            record.first_attached_at_ns = first_attached_at(&endpoints, first_attached);
            // Each endpoint's first attach is the earliest stamp at its file
            // offset over the endpoint keys plus every plan slot of the
            // module at that offset: a watch declares one object's keys,
            // but the module's undeclared slots on another pinned identity
            // of the same file (the same inode under a second device) may
            // have attached, and counted, first. Only endpoint offsets get
            // a point, so no point follows the module's first attach
            // (`first_attached_at_ns`, the latest endpoint stamp).
            let endpoint_offsets: BTreeSet<u64> =
                endpoints.iter().map(|key| key.file_offset).collect();
            let mut earliest: BTreeMap<u64, (Option<u64>, u64)> = BTreeMap::new();
            let module_keys = plan
                .slots
                .iter()
                .filter(|slot| slot.module_ids.contains(&record.id))
                .filter(|slot| endpoint_offsets.contains(&slot.file_offset))
                .map(AttachKey::of);
            for key in endpoints.iter().copied().chain(module_keys) {
                if let Some(&(began_ns, attached_ns)) = first_attached.get(&key) {
                    earliest
                        .entry(key.file_offset)
                        .and_modify(|known| {
                            if attached_ns < known.1 {
                                *known = (began_ns, attached_ns);
                            }
                        })
                        .or_insert((began_ns, attached_ns));
                }
            }
            let points: Vec<crate::render::FirstAttachPoint> = earliest
                .into_iter()
                .map(
                    |(file_offset, (began_ns, attached_ns))| crate::render::FirstAttachPoint {
                        file_offset,
                        began_ns,
                        attached_ns,
                    },
                )
                .collect();
            record.first_attach_points = (!points.is_empty()).then_some(points);
            let Some(attached_at) = attached_at else {
                continue;
            };
            // A learned file counts as mapped whether or not a live scan
            // saw it: the drain observed its short-lived load, so calls
            // may have run before attach and the window is owed. Only an
            // operator pre-arm no scan ever mapped stays undisclosed.
            let mapped = record.sources.contains(&"scan") || record.first_loaded_by.is_some();
            let never_mapped_prearm = watch.is_some() && !mapped;
            let mut windows = Vec::new();
            let proof_matches = object.is_some_and(|object| {
                proofs.get(&object).is_some_and(|proof| {
                    self.scope_start_ns.is_some_and(|start| {
                        proof.interval_start_ns == start && proof.interval_end_ns == attached_at
                    })
                })
            });
            if !never_mapped_prearm
                && !proof_matches
                && let Some(start) = self.scope_start_ns
            {
                let reason =
                    if object.is_some_and(|object| self.initial_module_objects.contains(&object)) {
                        UnobservedReason::PreAttach
                    } else {
                        UnobservedReason::LateDiscovery
                    };
                windows.push(UnobservedWindow {
                    start_ns: start,
                    end_ns: attached_at,
                    reason,
                });
            }
            if let (Some(watch), Some(start)) = (watch, self.scope_start_ns) {
                let undeclared_max = plan
                    .slots
                    .iter()
                    .filter(|slot| slot.module_ids.contains(&record.id))
                    .filter(|slot| {
                        !watch.declared.contains(&AttachKey {
                            object: slot.object,
                            file_offset: slot.file_offset,
                        })
                    })
                    .filter_map(|slot| attached.get(&slot.index).copied())
                    .max();
                if let Some(end) = undeclared_max {
                    windows.push(UnobservedWindow {
                        start_ns: start,
                        end_ns: end,
                        reason: UnobservedReason::MappedUnattached,
                    });
                }
            }
            if proof_matches || !windows.is_empty() {
                record.unobserved_windows = Some(windows);
            }
        }
    }
}

/// A module's endpoints: the watch's declared set, else every attach
/// point of the module's current slots.
fn module_endpoints(
    plan: &crate::plan::AttachPlan,
    module: crate::plan::ModuleId,
    watch: Option<&PrearmWatch>,
) -> BTreeSet<AttachKey> {
    match watch {
        Some(watch) => watch.declared.iter().copied().collect(),
        None => plan
            .slots
            .iter()
            .filter(|slot| slot.module_ids.contains(&module))
            .map(AttachKey::of)
            .collect(),
    }
}

/// The module's first complete attach instant: per endpoint, the first
/// attach-complete stamp over every slot that ever held that attach point
/// (`first_attached`, kept by the session: a replaced probe keeps its first
/// attach); then the maximum over the endpoints. `None` when there is no
/// endpoint or any endpoint never carried a stamp.
fn first_attached_at(
    endpoints: &BTreeSet<AttachKey>,
    first_attached: &BTreeMap<AttachKey, (Option<u64>, u64)>,
) -> Option<u64> {
    if endpoints.is_empty() {
        return None;
    }
    let mut latest: Option<u64> = None;
    for key in endpoints {
        let (_, first) = first_attached.get(key).copied()?;
        latest = Some(latest.map_or(first, |known| known.max(first)));
    }
    latest
}

#[cfg(test)]
mod tests;
