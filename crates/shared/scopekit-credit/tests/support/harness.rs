//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Verbatim transcriptions of the in-tree pacing logic at base
//! `656260c35`, for differential testing only.
//!
//! The in-tree functions are `pub(crate)`, so this crate's tests cannot
//! link them (and must not touch `src/`). Each item below copies the
//! exact checks, check order and arithmetic of its cited source lines —
//! same types, same saturation, same short-circuits — and the corpus
//! records its outputs. Re-verify every transcription against its cited
//! lines before trusting a green differential; the cited line numbers
//! are the current tree's (exact, `cites.tsv`), the transcribed logic
//! is base `656260c35`'s.

#![allow(dead_code)]

// --- D1: LeafBudget (`reservations.rs:246-295`) -------------------------------

/// Transcribed from `LeafBudget::{new, try_charge, try_charge_n, spent, remaining}` (`src/semantics_objects/journal/reservations.rs:251-295`).
#[derive(Debug, Clone, Copy)]
pub struct LeafT {
    pub remaining: usize,
    pub spent: usize,
}

impl LeafT {
    pub fn new(budget: usize) -> Self {
        Self {
            remaining: budget,
            spent: 0,
        }
    }

    pub fn try_charge(&mut self) -> bool {
        if self.remaining == 0 {
            return false;
        }
        self.remaining -= 1;
        self.spent += 1;
        true
    }

    pub fn try_charge_n(&mut self, n: usize) -> bool {
        if self.remaining < n {
            return false;
        }
        self.remaining -= n;
        self.spent += n;
        true
    }

    pub fn spent(&self) -> usize {
        self.spent
    }

    pub fn remaining(&self) -> usize {
        self.remaining
    }
}

// --- D2: recovery slice credit (`src/semantics_objects/credit.rs:32-80`) -----------------------------

/// Transcribed from `semantics_objects::credit::Credit::{slice, pay, left, spent}` (`src/semantics_objects/credit.rs:44-80`). Holds the
/// service budget by value instead of `&mut`: the in-tree slice borrows
/// it exclusively, so only the final value is observable.
#[derive(Debug, Clone, Copy)]
pub struct SliceT {
    pub left: usize,
    pub budget: usize,
    pub spent_here: usize,
}

impl SliceT {
    pub fn slice(cap: usize, budget: usize) -> Self {
        Self {
            left: cap.min(budget),
            budget,
            spent_here: 0,
        }
    }

    pub fn left(&self) -> usize {
        self.left
    }

    pub fn spent(&self) -> usize {
        self.spent_here
    }

    pub fn pay(&mut self) -> bool {
        if self.left == 0 {
            return false;
        }
        self.left -= 1;
        self.budget = self.budget.saturating_sub(1);
        self.spent_here += 1;
        true
    }
}

// --- D3: InfoRetryBudget (`src/attach/inventory/capture.rs:2067-2118`) -------------------------------

/// Transcribed from `InfoRetryBudget::{new, poll, charge, visit,
/// window_open, spent}`
/// (`src/attach/inventory/capture.rs:2073-2118`). Time is milliseconds
/// on an arbitrary scale; comparisons are verbatim (`<`, `>=`).
/// `samples` counts clock reads (the in-tree `now` has no counter; the
/// transcription counts what the checks would sample).
#[derive(Debug, Clone, Copy)]
pub struct RetryT {
    pub remaining: usize,
    pub deadline: i64,
    pub now: i64,
    pub samples: u64,
}

impl RetryT {
    pub fn new(deadline: i64, now: i64) -> Self {
        Self {
            remaining: 64,
            deadline,
            now,
            samples: 0,
        }
    }

    fn tick(&mut self) -> i64 {
        self.samples += 1;
        self.now
    }

    pub fn poll(&mut self) -> bool {
        self.tick() < self.deadline && self.remaining > 0
    }

    pub fn charge(&mut self) {
        self.remaining -= 1;
    }

    pub fn visit(&mut self) -> bool {
        if self.remaining == 0 {
            return false;
        }
        if self.tick() >= self.deadline {
            return false;
        }
        self.remaining -= 1;
        true
    }

    pub fn window_open(&mut self) -> bool {
        self.tick() < self.deadline
    }

    pub fn spent(&self) -> usize {
        64 - self.remaining
    }
}

// --- D4: ScrubBudget gate (`activation.rs:628-647` + call pattern) --------------
///
/// The call pattern at `:743-835` (`if ops == 0 || expired() { yield }
/// ops -= 1`) transcribed as one gate; `expired()` is
/// `src/attach/inventory/activation.rs:644-646`, the allowance
/// `INFO_SCRUB_OPS_PER_POLL = 257` (`:620`).
#[derive(Debug, Clone, Copy)]
pub struct ScrubT {
    pub ops: u64,
    pub deadline: i64,
    pub now: i64,
    pub samples: u64,
}

impl ScrubT {
    pub fn per_poll(deadline: i64, now: i64) -> Self {
        Self {
            ops: 257,
            deadline,
            now,
            samples: 0,
        }
    }

    pub fn expired(&mut self) -> bool {
        self.samples += 1;
        self.now >= self.deadline
    }

    /// One native call's gate: `ops == 0 || expired()` refuses, else
    /// the call runs and spends one op.
    pub fn gate(&mut self) -> bool {
        if self.ops == 0 || self.expired() {
            return false;
        }
        self.ops -= 1;
        true
    }
}

// --- D5: LeaderExitReadBudget (`src/process/leader_exit.rs:22-57`) --------------------------

/// Transcribed from `LeaderExitReadBudget::{new, spend}`
/// (`src/process/leader_exit.rs:38-51`).
#[derive(Debug, Clone, Copy)]
pub struct LeaderT {
    pub remaining: u32,
    pub deadline: i64,
    pub now: i64,
    pub samples: u64,
}

impl LeaderT {
    pub fn new(remaining: u32, deadline: i64, now: i64) -> Self {
        Self {
            remaining,
            deadline,
            now,
            samples: 0,
        }
    }

    pub fn spend(&mut self, units: u32) -> bool {
        self.samples += 1;
        if self.now >= self.deadline || units > self.remaining {
            return false;
        }
        self.remaining -= units;
        true
    }
}

// --- D6: RecoveryWorkBudget (`inventory_count_eligibility.rs:141-181`) ----------
///
/// Transcribed from `RecoveryWorkBudget::{new, remaining, visit, spend, limit_visits, query}` (`:146-181`).
#[derive(Debug, Clone, Copy)]
pub struct RecoveryT {
    pub visited: usize,
    pub queries: usize,
    pub limit: usize,
}

impl RecoveryT {
    pub fn new() -> Self {
        Self {
            visited: 0,
            queries: 0,
            limit: 128,
        }
    }

    pub fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.visited)
    }

    pub fn visit(&mut self) -> bool {
        self.spend(1)
    }

    pub fn spend(&mut self, count: usize) -> bool {
        let Some(next) = self
            .visited
            .checked_add(count)
            .filter(|next| *next <= self.limit)
        else {
            return false;
        };
        self.visited = next;
        true
    }

    pub fn limit_visits(&mut self, limit: usize) {
        self.limit = limit.min(128);
    }

    pub fn query(&mut self) -> bool {
        if self.queries >= 4 {
            return false;
        }
        self.queries += 1;
        true
    }
}

// --- D7: HolderScanBudget (`inventory_coordinator.rs:1783-1908`) ----------------
///
/// Transcribed from `HolderScanBudget::{try_charge, try_charge_front, charge_against, note_deferral, note_reserved_hold}` (`:1831-1879`)
/// with limit `RESIGHT_VISITS_PER_PASS(1024) *
/// HOLDER_SCAN_UNITS_PER_VISIT(64) = 65536`
/// (`src/discovery/native_binding.rs:651-658`). `Cell`s become plain
/// fields (single-threaded transcription).
#[derive(Debug, Clone, Copy)]
pub struct HolderT {
    pub spent: u64,
    pub deferrals: u64,
    pub reserved: u64,
    pub reserved_holds: u64,
    pub over_limit_attempted: u64,
}

impl HolderT {
    pub const LIMIT: u64 = 1024 * 64;

    pub fn new() -> Self {
        Self {
            spent: 0,
            deferrals: 0,
            reserved: 0,
            reserved_holds: 0,
            over_limit_attempted: 0,
        }
    }

    pub fn set_reservation(&mut self, units: u64) {
        self.reserved = units;
    }

    pub fn try_charge(&mut self, units: u64) -> bool {
        self.charge_against(units, Self::LIMIT.saturating_sub(self.reserved))
    }

    pub fn try_charge_front(&mut self, units: u64) -> bool {
        self.charge_against(units, Self::LIMIT)
    }

    fn charge_against(&mut self, units: u64, cap: u64) -> bool {
        let next = self.spent.saturating_add(units);
        if next > cap {
            if next > Self::LIMIT {
                self.deferrals = self.deferrals.saturating_add(1);
                self.over_limit_attempted = self.over_limit_attempted.max(next);
            } else {
                self.reserved_holds = self.reserved_holds.saturating_add(1);
            }
            return false;
        }
        self.spent = next;
        true
    }
}

// --- D8/D9: FoldStride + cert_unit -------------------------------------------
///
/// `FoldStride::{new, spend_within, unit}`
/// (`src/discovery/inventory_coordinator.rs:2360-2388`) and `cert_unit`
/// (`src/inventory/dashboard_run.rs:605-611`), minus the test-hook fire (the
/// hook has its own tests; the stride tests run without the
/// `test-hook` feature). `FOLD_PLAN_STRIDE = 64` (`src/discovery/inventory_coordinator.rs:2355`).
#[derive(Debug, Clone, Copy)]
pub struct FoldT {
    pub used: u64,
}

impl FoldT {
    pub fn new() -> Self {
        Self { used: 0 }
    }

    pub fn spend_within(&mut self, budget: u64) -> bool {
        if self.used >= budget {
            return false;
        }
        self.used = self.used.saturating_add(1);
        true
    }

    pub fn unit(&mut self, stop: &dyn Fn() -> bool) -> bool {
        self.used = self.used.saturating_add(1);
        self.used.is_multiple_of(64) && stop()
    }
}

/// Transcribed `cert_unit`: the external-counter twin of
/// `FoldT::unit`.
pub fn cert_unit_t(units: &mut u64, stop: &dyn Fn() -> bool) -> bool {
    *units = units.saturating_add(1);
    units.is_multiple_of(64) && stop()
}

// --- D10: JointWorkBudget (`machine.rs:347-358`) --------------------------------
///
/// Transcribed from `JointWorkBudget::{available, spend}`
/// (`src/inventory/semantics/joint/machine.rs:351-358`).
#[derive(Debug, Clone, Copy)]
pub struct JointT {
    pub remaining: usize,
    pub deadline: i64,
    pub now: i64,
    pub samples: u64,
}

impl JointT {
    pub fn new(remaining: usize, deadline: i64, now: i64) -> Self {
        Self {
            remaining,
            deadline,
            now,
            samples: 0,
        }
    }

    pub fn available(&mut self) -> bool {
        if self.remaining == 0 {
            return false;
        }
        self.samples += 1;
        self.now < self.deadline
    }

    pub fn spend(&mut self, actions: usize) {
        self.remaining = self.remaining.saturating_sub(actions);
    }
}

// --- D11: retained/seal/cadence pre-debit loops -------------------------------
/// The `while remaining > 0 { if now >= deadline { break };
/// remaining -= 1; ... }` shape of `poll_retained_classic`
/// (`src/inventory/capture.rs:4068-4073`), the seal-batch
/// `if *remaining == 0 ... *remaining -= 1`
/// (`src/semantics_key_use.rs:1825-2065`), and the cadence stage gate
/// (`src/semantic_capture.rs:2979-2991`). Runs `rounds` iterations
/// with `advance_ms` added to the clock before each deadline check;
/// returns (iterations run, samples).
pub fn retained_loop_t(
    remaining: &mut usize,
    deadline: i64,
    now: &mut i64,
    advance_ms: i64,
    rounds: usize,
    samples: &mut u64,
) -> usize {
    let mut ran = 0;
    for _ in 0..rounds {
        if *remaining == 0 {
            break;
        }
        *now += advance_ms;
        *samples += 1;
        if *now >= deadline {
            break;
        }
        *remaining -= 1;
        ran += 1;
    }
    ran
}

// --- D12: cgroup charge (`src/scope/inventory_cgroup.rs:210-221`) --------------------------
/// Transcribed from `charge()`
/// (`src/scope/inventory_cgroup.rs:210-221`).
pub fn cgroup_charge_t(used: &mut usize, amount: usize, limit: usize) -> bool {
    if amount > limit.saturating_sub(*used) {
        return false;
    }
    *used += amount;
    true
}

// --- D13: cadence accept debit (`semantic_capture.rs:3433-3437`) -----------------
/// Transcribed from the join-cost debit: `if *budget < cost { Yield }
/// *budget -= cost`. No deadline here: the scan deadline was enforced
/// upstream (`:3218`) and stays there.
pub fn accept_debit_t(budget: &mut usize, cost: usize) -> bool {
    if *budget < cost {
        return false;
    }
    *budget -= cost;
    true
}

// --- D14: ScanPassOwner Detailed counter core (`scan_pass.rs:2359-2381`) --------
/// The `DetailedLegacy` arm of `charge_work` plus the sticky stop
/// latch (`set_scan_stop`, `:2251-2260`), minus windows, collection
/// checkpoint and deadlines (policy that stays in the owner).
#[derive(Debug, Clone, Copy)]
pub struct ScanT {
    pub work_units: u64,
    pub work_ceiling: u64,
    pub stopped: bool,
}

impl ScanT {
    pub fn new(work_ceiling: u64) -> Self {
        Self {
            work_units: 0,
            work_ceiling,
            stopped: false,
        }
    }

    pub fn charge(&mut self, units: u64) -> bool {
        if self.stopped {
            return false;
        }
        if self.work_ceiling == 0 {
            self.stopped = true;
            return false;
        }
        let Some(next) = self.work_units.checked_add(units) else {
            self.stopped = true;
            return false;
        };
        if next > self.work_ceiling {
            self.stopped = true;
            return false;
        }
        self.work_units = next;
        true
    }
}

// --- D15: fold_step control skeleton (`provider_info.rs:637-736`) ----------------
/// The control flow of `InfoJoin::fold_step`: queue pop, per-phase
/// `take(quota)` slices with `remaining -= took.max(1)`, phase advance
/// on short takes, and the
/// `fold_cursor.is_some() || !fold_queue.is_empty()` return. Driven by
/// per-caller row counts (tokens, mechanisms); each phase visit takes
/// up to `quota` of its phase's remaining rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoldPhase {
    Tokens,
    Mechanisms,
}

#[derive(Debug, Clone)]
pub struct FoldStepT {
    pub queue: std::collections::VecDeque<(usize, usize)>,
    pub cursor: Option<(FoldPhase, usize, usize)>,
    pub visits: u64,
}

impl FoldStepT {
    pub fn new(callers: Vec<(usize, usize)>) -> Self {
        Self {
            queue: callers.into(),
            cursor: None,
            visits: 0,
        }
    }

    /// One step with `bound` units. Returns more-pending; visits
    /// accumulate in `self.visits` like the real join's `fold_visits`.
    pub fn fold_step(&mut self, bound: usize) -> bool {
        let mut remaining = bound;
        while remaining > 0 {
            if self.cursor.is_none() {
                let Some((tokens, mechanisms)) = self.queue.pop_front() else {
                    return false;
                };
                self.cursor = Some((FoldPhase::Tokens, tokens, mechanisms));
            }
            let quota = remaining;
            let Some((phase, tokens, mechanisms)) = &mut self.cursor else {
                return !self.queue.is_empty();
            };
            let left = match phase {
                FoldPhase::Tokens => tokens,
                FoldPhase::Mechanisms => mechanisms,
            };
            let took = (*left).min(quota);
            *left -= took;
            self.visits += took as u64;
            remaining -= took.max(1);
            // Verbatim in-tree shape (nested `if` under `match`).
            #[allow(clippy::collapsible_match)]
            match self.cursor {
                Some((FoldPhase::Tokens, _, _)) => {
                    if took < quota {
                        let (_, tokens, mechanisms) = self.cursor.take().unwrap();
                        self.cursor = Some((FoldPhase::Mechanisms, tokens, mechanisms));
                    }
                }
                Some((FoldPhase::Mechanisms, _, _)) => {
                    if took < quota {
                        self.cursor = None;
                    }
                }
                None => {}
            }
        }
        self.cursor.is_some() || !self.queue.is_empty()
    }
}

// --- D16: find_line admit model (`metered_io.rs:319-374`) --------------------------
/// The admit sequence of `find_line` over a fixture file of `total`
/// fixed-length rows (`ROW_LEN` bytes each, newline-terminated): the
/// open buys 2 units, each 4 KiB chunk read buys 1 (including the final
/// empty read, which can still refuse), and every 64 examined rows buy
/// 1 (`rows += 1; if rows % 64 == 0 && !admit() { refuse }`,
/// `:350-353`). Runs against the shared `budget`; returns (completed,
/// rows examined, admitted). A refusal stops immediately with what was
/// examined so far.
pub const FIND_ROW_LEN: usize = 16;
pub const FIND_CHUNK_ROWS: u64 = 4096 / FIND_ROW_LEN as u64;

pub fn rows_admit_t(budget: &mut usize, total: u64) -> (bool, u64, u64) {
    let mut examined = 0u64;
    let mut admitted = 0u64;
    // The open (with its close): two units up front.
    for _ in 0..2 {
        if *budget == 0 {
            return (false, examined, admitted);
        }
        *budget -= 1;
        admitted += 1;
    }
    // One paid read per chunk, rows examined as their newlines land.
    let mut rows_left = total;
    while rows_left > 0 {
        if *budget == 0 {
            return (false, examined, admitted);
        }
        *budget -= 1;
        admitted += 1;
        for _ in 0..rows_left.min(FIND_CHUNK_ROWS) {
            examined += 1;
            rows_left -= 1;
            if examined.is_multiple_of(64) {
                if *budget == 0 {
                    return (false, examined, admitted);
                }
                *budget -= 1;
                admitted += 1;
            }
        }
    }
    // The final empty read at end of file: still paid, still refusable.
    if *budget == 0 {
        return (false, examined, admitted);
    }
    *budget -= 1;
    admitted += 1;
    (true, examined, admitted)
}

// --- D17: UnboundedProbeBudget (manifest `crates/manifest/src/identity.rs:1219-1236`) ------------------
/// Transcribed verdicts: never expires, always spends.
pub struct UnboundedT;

impl UnboundedT {
    pub fn expired(&mut self) -> bool {
        false
    }

    pub fn spend(&mut self) -> bool {
        true
    }
}

// --- D20: ParseBudget::node (`diff/input.rs:628-634`) ----------------------------
/// Transcribed from `ParseBudget::node`
/// (`src/inventory/diff/input.rs:628-634`).
#[derive(Debug, Clone, Copy)]
pub struct ParseT {
    pub nodes: usize,
    pub limit: usize,
}

impl ParseT {
    pub fn new(limit: usize) -> Self {
        Self { nodes: 0, limit }
    }

    pub fn node(&mut self) -> bool {
        if self.nodes >= self.limit {
            return false;
        }
        self.nodes += 1;
        true
    }
}

// --- D22: ReadyBudget::exhausted (`account_tick.rs:675-694`) -------------------
/// Transcribed from `ReadyBudget::{tick, exhausted}`
/// (`src/run/account_tick.rs:675-694`). `DRAIN_TICK_MAX_RECORDS = 16384`,
/// `DRAIN_TICK_WALL = 50 ms` (`src/run/account_display.rs:450/452`).
#[derive(Debug, Clone, Copy)]
pub struct ReadyT {
    pub max_records: usize,
    pub wall_ms: i64,
}

impl ReadyT {
    pub fn tick() -> Self {
        Self {
            max_records: 16384,
            wall_ms: 50,
        }
    }

    pub fn exhausted(&self, taken: usize, elapsed_ms: i64) -> bool {
        taken >= self.max_records || elapsed_ms >= self.wall_ms
    }
}

// --- D26: member-stop intake (`src/discovery/member_stop.rs:763-789`) --------------------------
/// Bounded intake: at most 64 oldest-first, breaking at the pass
/// deadline. `advance_ms` is added to the clock before each item's
/// deadline check; returns staged count.
pub fn intake_t(pending: usize, deadline: i64, now: &mut i64, advance_ms: i64) -> usize {
    let mut staged = 0;
    for _ in 0..pending.min(64) {
        *now += advance_ms;
        if *now >= deadline {
            break;
        }
        staged += 1;
    }
    staged
}

// --- D29: bare-work patterns ---------------------------------------------------
/// `if work == 0 { Yielded }` + `for _ in 0..work { step }`
/// (`src/plan/conservative_drain.rs:44-59`,
/// `src/discovery/identity/conservative_copy/cursor_reclaim.rs:262-295`):
/// returns steps run,
/// or `None` for the yield.
pub fn reclaim_t(work: usize) -> Option<usize> {
    if work == 0 {
        return None;
    }
    Some(work)
}

/// `quantum = work.min(STRIDE)` slicing
/// (`inventory_coordinator.rs:3045/3072`, `machine.rs:3023/...`).
pub fn quantum_t(work: usize, stride: usize) -> usize {
    work.min(stride)
}

/// `ensure!(work <= QUANTUM)` pre-sized quanta
/// (`semantic_capture.rs:2516`).
pub fn quantum_admit_t(work: usize, quantum: usize) -> bool {
    work <= quantum
}
