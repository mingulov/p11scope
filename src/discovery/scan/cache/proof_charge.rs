//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The pass budget as the owner of each open's proof meter.
use super::*;
use p11scope_manifest::elf::{ProofCharge, ProofSpend, RawScanElfFacts};

/// An open's proof spend lands on the pass budget on every outcome:
/// both legs debit saturatingly (a refusal keeps its work), and an
/// over-budget charge refuses like any other pass stop.
impl ProofCharge for CaptureWorkBudget {
    fn charge_proof(&mut self, spend: ProofSpend) -> Result<(), String> {
        let io = debit_window_io(self, spend.bytes);
        io.and(self.spend(spend.steps).map_err(str::to_string))
    }
}

/// The retained-snapshot arm of the raw scan: the snapshot's bytes
/// were charged as they were read; its table entries are spent
/// before the proof, the open's one meter is charged on every
/// outcome, and the rest of the facts' work is returned to spend.
pub(in crate::discovery::scan) fn snapshot_raw_scan_facts(
    snapshot: &ElfSnapshot,
    wanted: &[&str],
    budget: &mut CaptureWorkBudget,
) -> Result<(RawScanElfFacts, u64), String> {
    let pre_entries = snapshot.table_bounds().table_entries();
    if pre_entries > 0 {
        budget.spend(pre_entries).map_err(str::to_string)?;
    }
    let (result, charged) = ProofMeter::run(budget, |m| snapshot.raw_scan_facts(wanted, m));
    let facts = result?;
    charged?;
    let work_rest = facts.work_units.saturating_sub(pre_entries);
    Ok((facts, work_rest))
}
