//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics.rs
//!
//! Native kernel control state, finite-name evidence and notices. Lives outside the parent ratchet row; included via `mod`.

use super::Session;
use anyhow::{Context as _, Result};
use aya::maps::Array;
use p11scope_ebpf_common::{
    IMAGE_IDENTITY_TICKET_LIMIT, ImageBankSelect, ImageIdentityControl, LOADER_GATE_SLOTS,
    LoaderGateControl, OWNER_BAD_CONTROL, OWNER_BAD_RECORD, OWNER_BOOKKEEPING_FAILED,
    OWNER_CLASSIFIER_FAILED, OWNER_DELETE_FAILED, OWNER_DIRECTORY_MISMATCH, OWNER_LOOKUP_UNKNOWN,
    OWNER_REFUND_FAILED, OWNER_START_COUNT_MISMATCH, OWNER_START_KEY_MISMATCH,
    OWNER_START_ROW_MISSING, OWNER_STATE_DELETE_FAILED, ROOT_BAD_CELL, ROOT_BAD_CONTROL,
    ROOT_CAPACITY, ROOT_CREATE_FAILED, ROOT_EXISTING_CHILD, ROOT_EXIT_CLASSIFIER, ROOT_EXIT_DELETE,
    ROOT_REFUND_FAILED, ROOT_RESERVE_CAS, RootAffiliationControl, ThreadOwnerControl,
    loader_gate::LOADER_GATE_ROW_FORMAT,
};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};

/// Native kernel control state: OWNER_CTL (call-ownership accounting),
/// COOKIE_CTL (lifetime identity tickets) and ROOT_CTL (owned-root
/// affiliation). Read at every evidence snapshot and at terminal, because
/// a poisoned owner makes every program refuse at its scope gate: without
/// this read a halted capture would look like a quiet one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelControl {
    /// `OWNER_CTL.poison` sticky reason bits; nonzero halts all capture.
    pub owner_poison: u64,
    pub owner_admission_failures: u64,
    /// `COOKIE_CTL.unavailable`: identity allocations/reads refused,
    /// including every fork record dropped once the budget is spent.
    pub identity_unavailable: u64,
    pub identity_budget_exhausted: bool,
    /// `ROOT_CTL.failure_flags` sticky reason bits.
    pub root_failures: u64,
}

pub(super) const OWNER_POISON_NAMES: [(u64, &str); 12] = [
    (OWNER_BAD_CONTROL, "bad_control"),
    (OWNER_LOOKUP_UNKNOWN, "lookup_unknown"),
    (OWNER_BAD_RECORD, "bad_record"),
    (OWNER_DELETE_FAILED, "delete_failed"),
    (OWNER_BOOKKEEPING_FAILED, "bookkeeping_failed"),
    (OWNER_REFUND_FAILED, "refund_failed"),
    (OWNER_CLASSIFIER_FAILED, "classifier_failed"),
    (OWNER_STATE_DELETE_FAILED, "state_delete_failed"),
    (OWNER_START_KEY_MISMATCH, "start_key_mismatch"),
    (OWNER_START_COUNT_MISMATCH, "start_count_mismatch"),
    (OWNER_START_ROW_MISSING, "start_row_missing"),
    (OWNER_DIRECTORY_MISMATCH, "directory_mismatch"),
];

const ROOT_FAILURE_NAMES: [(u64, &str); 9] = [
    (ROOT_BAD_CONTROL, "bad_control"),
    (ROOT_CAPACITY, "capacity"),
    (ROOT_RESERVE_CAS, "reserve_contention"),
    (ROOT_CREATE_FAILED, "create_failed"),
    (ROOT_EXISTING_CHILD, "existing_child"),
    (ROOT_BAD_CELL, "bad_cell"),
    (ROOT_EXIT_CLASSIFIER, "exit_classifier"),
    (ROOT_EXIT_DELETE, "exit_delete"),
    (ROOT_REFUND_FAILED, "refund_failed"),
];

/// Finite, sorted, duplicate-free reason names for a sticky bitmask. Bits
/// outside the known set become the single name `unknown`: the raw mask is
/// never published.
fn reason_names(bits: u64, names: &[(u64, &'static str)]) -> Vec<&'static str> {
    let known = names.iter().fold(0, |mask, (bit, _)| mask | bit);
    let mut out: Vec<&'static str> = names
        .iter()
        .filter(|(bit, _)| bits & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    if bits & !known != 0 {
        out.push("unknown");
    }
    out.sort_unstable();
    out.dedup();
    out
}

impl KernelControl {
    /// Decode the three control cells. A cell the object does not carry
    /// (an Inventory flavor) contributes nothing.
    pub fn from_cells(
        owner: Option<ThreadOwnerControl>,
        cookie: Option<ImageIdentityControl>,
        root: Option<RootAffiliationControl>,
    ) -> Self {
        Self {
            owner_poison: owner.map_or(0, |owner| owner.poison),
            owner_admission_failures: owner.map_or(0, |owner| owner.admission_failures),
            identity_unavailable: cookie.map_or(0, |cookie| cookie.unavailable),
            identity_budget_exhausted: cookie
                .is_some_and(|cookie| cookie.next_ticket >= cookie.limit.max(1)),
            root_failures: root.map_or(0, |root| root.failure_flags),
        }
    }

    pub fn halted(&self) -> bool {
        self.owner_poison != 0
    }

    /// The published, finite form: reason names and counts only.
    pub fn evidence(&self) -> KernelControlEvidence {
        KernelControlEvidence {
            capture_halted: self.halted(),
            owner_poison: reason_names(self.owner_poison, &OWNER_POISON_NAMES),
            owner_admission_failures: self.owner_admission_failures,
            identity_unavailable: self.identity_unavailable,
            identity_budget_exhausted: self.identity_budget_exhausted,
            root_affiliation_failures: reason_names(self.root_failures, &ROOT_FAILURE_NAMES),
        }
    }
}

/// `evidence.kernel_control` (observed-profile-v3): finite names and counts.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct KernelControlEvidence {
    /// True exactly when `owner_poison` is non-empty: every probe has refused
    /// capture since the poison, so nothing after it was counted.
    pub capture_halted: bool,
    pub owner_poison: Vec<&'static str>,
    pub owner_admission_failures: u64,
    pub identity_unavailable: u64,
    /// Informational on its own; the refusals it causes are counted in
    /// `identity_unavailable`.
    pub identity_budget_exhausted: bool,
    pub root_affiliation_failures: Vec<&'static str>,
}

impl KernelControlEvidence {
    /// No halt, refusal or failure: the kernel side lost nothing.
    pub fn complete(&self) -> bool {
        !self.capture_halted
            && self.owner_poison.is_empty()
            && self.owner_admission_failures == 0
            && self.identity_unavailable == 0
            && self.root_affiliation_failures.is_empty()
    }
}

/// L4b loader transitions: capture-wide saturating u64 totals read from
/// the session's single native loader-gate control cell. RED stub: the
/// shapes below encode the approved counter contract; the mapping lands
/// with the snapshot linkage.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct LoaderTransitions {
    /// Successful gate admissions.
    pub arms: u64,
    /// Acknowledged row reclaims.
    pub reclaims: u64,
    /// Peak simultaneous retained rows.
    pub retained_peak: u64,
    /// Post-cutover counted refusals.
    pub refusals: u64,
    /// Accounting update losses (bounds, not exact facts, when nonzero).
    pub update_losses: u64,
    /// Invalid row words observed (also counted in `refusals`).
    pub corrupt: u64,
    /// Bounded-retry exhaustions (also counted in `refusals`).
    pub undecided: u64,
}

impl LoaderTransitions {
    /// Map the gate control cell to published totals. `None` (map absent
    /// or control malformed) stays `None`: a refused field never links,
    /// and absence is never published as zero. Only the seven approved
    /// F1 totals leave this function; `limit`, `cutover`, `retired`,
    /// `retained` and `format` stay private. A v1 control word (wrong
    /// size or format) never links against this mapping.
    pub fn from_control(control: Option<LoaderGateControl>) -> Option<Self> {
        let control = control?;
        if control.limit != u64::from(LOADER_GATE_SLOTS) {
            return None;
        }
        if control.format != LOADER_GATE_ROW_FORMAT {
            return None;
        }
        Some(Self {
            arms: control.admitted,
            reclaims: control.reclaims,
            retained_peak: control.retained_peak,
            refusals: control.refusals,
            update_losses: control.update_losses,
            corrupt: control.corrupt,
            undecided: control.undecided,
        })
    }
}

/// L4b image transitions: capture-wide saturating u64 totals derived
/// from the native image-bank selection cell plus the live per-bank
/// watermarks, without spending a ticket. RED stub: the shapes below
/// encode the approved counter contract; the derivation lands with the
/// snapshot linkage.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ImageTransitions {
    /// Allocated ticket-number watermark (folded plus live).
    pub tickets_issued: u64,
    /// Completed bank cuts.
    pub bank_cuts: u64,
    /// Bank quota refusals.
    pub bank_refusals: u64,
    /// Accounting update losses (bounds, not exact facts, when nonzero).
    pub update_losses: u64,
}

impl ImageTransitions {
    /// Derive the published totals. `None` unless the bank producer
    /// (SELECT) and both bank controls are present and valid: a refused
    /// field never links, and absence is never published as zero. The
    /// issuance watermark adds the folded total to the live per-bank
    /// watermarks without spending a ticket; a folded bank contributes
    /// through the folded total only, never twice. Only the four
    /// approved F2 totals leave this function.
    pub fn from_cells(
        select: Option<ImageBankSelect>,
        bank_a: Option<ImageIdentityControl>,
        bank_b: Option<ImageIdentityControl>,
    ) -> Option<Self> {
        let select = select?;
        let bank_a = bank_a?;
        let bank_b = bank_b?;
        for bank in [&bank_a, &bank_b] {
            if bank.limit != IMAGE_IDENTITY_TICKET_LIMIT || bank.next_ticket > bank.limit {
                return None;
            }
        }
        let live = |folded: u64, next_ticket: u64| {
            if folded == 0 { next_ticket } else { 0 }
        };
        let tickets_issued = select
            .folded_issued
            .saturating_add(live(select.folded[0], bank_a.next_ticket));
        let tickets_issued =
            tickets_issued.saturating_add(live(select.folded[1], bank_b.next_ticket));
        Some(Self {
            tickets_issued,
            bank_cuts: select.cuts,
            bank_refusals: select.refusals,
            update_losses: select.update_losses,
        })
    }
}

/// One `Array` control cell, when the loaded object carries it.
pub(super) fn control_cell<T: aya::Pod>(session: &Session, name: &str) -> Result<Option<T>> {
    let Some(map) = session.ebpf.map(name) else {
        return Ok(None);
    };
    let cell: Array<_, T> = Array::try_from(map).with_context(|| format!("{name} control map"))?;
    Ok(Some(
        cell.get(&0, 0)
            .with_context(|| format!("{name} control cell"))?,
    ))
}

static HALT_NOTICE: AtomicBool = AtomicBool::new(false);
static IDENTITY_NOTICE: AtomicBool = AtomicBool::new(false);

/// One stderr line the first time a halt or an identity refusal is seen, so
/// the operator learns when capture stopped, not only from the final report.
pub(super) fn notice_kernel_control(control: &KernelControl) {
    if control.halted() && !HALT_NOTICE.swap(true, Ordering::Relaxed) {
        eprintln!(
            "p11scope: kernel capture halted: in-kernel call ownership accounting \
             stopped all capture ({}); nothing after this point is counted and \
             the report is PARTIAL",
            reason_names(control.owner_poison, &OWNER_POISON_NAMES).join(", ")
        );
    }
    if let Some(line) = identity_notice_line(control)
        && !IDENTITY_NOTICE.swap(true, Ordering::Relaxed)
    {
        eprintln!("{line}");
    }
}

/// The one stderr line for the first sighted identity refusal, so the
/// operator learns when capture thinned, not only from the final
/// report. `None` while nothing was refused. Pure, so tests pin the
/// wording without capturing stderr; the caller prints it once.
pub(super) fn identity_notice_line(control: &KernelControl) -> Option<String> {
    if control.identity_unavailable == 0 {
        return None;
    }
    let spent = if control.identity_budget_exhausted {
        format!("; lifetime budget of {IMAGE_IDENTITY_TICKET_LIMIT} identities spent")
    } else {
        String::new()
    };
    Some(format!(
        "p11scope: kernel could not give a process an identity ({} refused so far{}); \
         its calls and fork records are not captured and the report is PARTIAL",
        control.identity_unavailable, spent,
    ))
}

/// Kernel control state alone (OWNER_CTL/COOKIE_CTL/ROOT_CTL),
/// without touching EVIDENCE: the long-run identity-health sync must
/// survive unrelated evidence-cell failures that fail
/// [`kernel_evidence`] and would otherwise discard a readable spent
/// COOKIE_CTL. Missing control maps (Inventory flavors) still read as
/// default, like the combined read.
pub fn kernel_control(session: &Session) -> Result<KernelControl> {
    let control = KernelControl::from_cells(
        control_cell::<ThreadOwnerControl>(session, "OWNER_CTL")?,
        control_cell::<ImageIdentityControl>(session, "COOKIE_CTL")?,
        control_cell::<RootAffiliationControl>(session, "ROOT_CTL")?,
    );
    notice_kernel_control(&control);
    Ok(control)
}
