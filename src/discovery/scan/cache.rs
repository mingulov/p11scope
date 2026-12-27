//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan.rs

use super::*;
use p11scope_manifest::validate::INTERFACE_GETTER_NAMES;
use {scopekit_elf::ProofMeter, scopekit_procfs::metered};

mod expiry;
mod preopen;
mod resume_cursors;
mod retained_facts;
mod table_replay;
pub(crate) use self::expiry::*;
pub(crate) use self::preopen::*;
pub(in crate::discovery::scan) use self::resume_cursors::*;
pub(crate) use self::retained_facts::*;
pub(in crate::discovery::scan) use self::table_replay::*;

pub(crate) fn target_layout(abi: ElfAbi) -> LinuxLayout {
    match abi {
        ElfAbi::Lp64 => LinuxLayout::Lp64,
        ElfAbi::Ilp32 => LinuxLayout::Ilp32,
    }
}

pub(crate) fn read_elf_snapshot(
    file: &File,
    budget: &mut CaptureWorkBudget,
) -> Result<ElfSnapshot, String> {
    read_elf_snapshot_with(
        file,
        budget,
        CaptureWorkBudget::check_deadline_now,
        |file, bytes, offset| {
            #[cfg(test)]
            let _around = AroundElfRead::begin();
            file.read_at(bytes, offset)
        },
    )
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadMoment {
    Before,
    After,
}

#[cfg(test)]
type ElfReadHook = Box<dyn FnMut(ReadMoment)>;

#[cfg(test)]
thread_local! {
    static AROUND_ELF_READ: std::cell::RefCell<Option<ElfReadHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs `hook` around every read of [`read_elf_snapshot`] on this thread.
#[cfg(test)]
pub(crate) fn hook_elf_reads_for_test(hook: Option<ElfReadHook>) {
    AROUND_ELF_READ.with(|slot| *slot.borrow_mut() = hook);
}

#[cfg(test)]
struct AroundElfRead;

#[cfg(test)]
impl AroundElfRead {
    fn begin() -> Self {
        Self::run_hook(ReadMoment::Before);
        Self
    }

    fn run_hook(moment: ReadMoment) {
        AROUND_ELF_READ.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook(moment);
            }
        });
    }
}

#[cfg(test)]
impl Drop for AroundElfRead {
    fn drop(&mut self) {
        Self::run_hook(ReadMoment::After);
    }
}

pub(super) fn read_elf_snapshot_with(
    file: &File,
    budget: &mut CaptureWorkBudget,
    mut deadline: impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
    mut reader: impl FnMut(&File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<ElfSnapshot, String> {
    // v0.8.0: no whole-size gate here. Chunked reads enforce the
    // per-operation and capture allowances incrementally, so a large
    // object degrades through the I/O ceiling's named gap instead.
    let mut operation_bytes = 0u64;
    ElfSnapshot::read_with_reader(file, |file, bytes, offset| {
        if let Some(reason) = deadline(budget) {
            return Err(std::io::Error::other(reason));
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        // Probe EOF before spending allowance: the terminating call
        // needs zero bytes, and asking the budget for a nonzero want
        // at a spent ceiling would latch a pass stop for a read that
        // already holds every byte. An exactly-spent allowance ends
        // the read here instead of refusing it as a shortfall.
        if scopekit_heldfile::eof_at(file, offset)? {
            return Ok(0);
        }
        let allowed = budget.allowed_io(operation_bytes, bytes.len());
        if allowed == 0 {
            let reason = budget.io_shortfall_reason(operation_bytes);
            return Err(std::io::Error::other(reason));
        }
        let read = reader(file, &mut bytes[..allowed], offset)?;
        // One charging rule for file-content reads: bytes debit the
        // inventory window (the per-operation leg is enforced above),
        // while parsed entries charge work through `spend`. Converting
        // the bytes to collection work here too would double-charge a
        // large snapshot against the small cgroup work allowance.
        budget.record_window_io(read);
        operation_bytes += read as u64;
        Ok(read)
    })
}

pub(super) fn read_raw_scan_facts_budgeted(
    file: &File,
    wanted: &[&str],
    budget: &mut CaptureWorkBudget,
) -> Result<ElfExportFacts, String> {
    // Before the read: the facts are at least this old.
    let read_ns = budget.file_facts_now();
    let (facts, work_rest) = if budget.retained_mapped_identity(file).is_some() {
        let snapshot = read_elf_snapshot(file, budget)?;
        proof_charge::snapshot_raw_scan_facts(&snapshot, wanted, budget)?
    } else {
        // Both policies bound the tables before the parse and debit
        // the remainder after; no whole-file gate is introduced for
        // sparse objects.
        if matches!(budget.policy(), DiscoveryPolicy::Inventory(_))
            && !budget.pass_owner_ref().has_active_scan()
        {
            return Err("read failed: inventory discovery requires an active scan".into());
        }
        // The header probe refuses over-cap header tables with the named
        // gap before any retention, charging only the probe bytes it read.
        // Spans are only sized there; they refuse here, against the whole
        // production window the walk would be charged to — never a fixed
        // per-span cap, and never the remaining bytes (a refusal cached
        // under a drained window would skip a real file later). The
        // refusal charges only the probe and caches per object, so a
        // later object in the same pass still scans.
        let (gated, probe_bytes) = scopekit_elf::read_table_bounds(file);
        let bounds = match gated {
            Ok(bounds) => bounds,
            Err(reason) => {
                budget.record_io(usize::try_from(probe_bytes).unwrap_or(usize::MAX));
                return Err(reason);
            }
        };
        let window_bytes = match budget.policy() {
            DiscoveryPolicy::Inventory(_) => INVENTORY_WINDOW_IO_BYTES,
            DiscoveryPolicy::DetailedLegacy => DETAILED_CAPTURE_IO_BYTES,
        };
        if let Some(reason) = bounds.span_refusal(window_bytes) {
            budget.record_io(usize::try_from(probe_bytes).unwrap_or(usize::MAX));
            return Err(reason);
        }
        let pre_bytes = bounds.table_bytes();
        if pre_bytes > 0 {
            debit_window_io(budget, pre_bytes)?;
        }
        let pre_entries = bounds.table_entries();
        if pre_entries > 0 {
            budget.spend(pre_entries).map_err(str::to_string)?;
        }
        // The open's one meter spans every proof arm (ranged, fallback,
        // refusal); `run` charges it below on every outcome, and the
        // proof's own reason wins over a drained window.
        let (result, charged) = ProofMeter::run(budget, |m| {
            scopekit_elf::read_raw_scan_facts_bounded(
                file,
                wanted,
                &INTERFACE_GETTER_NAMES,
                u64::MAX,
                m,
            )
        });
        let facts = result?;
        charged?;
        debit_window_io(budget, facts.structural_bytes.saturating_sub(pre_bytes))?;
        let work_rest = facts.work_units.saturating_sub(pre_entries);
        (facts, work_rest)
    };
    budget.spend(work_rest).map_err(str::to_string)?;
    if let Some(reason) = budget.check_deadline_now() {
        return Err(reason.into());
    }
    Ok(ElfExportFacts {
        abi: facts.abi,
        exports: facts.exports,
        definition_exports: facts.definition_exports,
        getter_present: facts.marker_present,
        witness_fault: facts.witness_fault,
        excluded_anchor_ranges: facts.excluded_anchor_ranges,
        plain: Plain::No,
        read_ns,
    })
}

/// The cached inspection of one file: exactly what `inspect_file_with_reader`
/// returns. Only the digest-sized result is kept, never the file bytes.
pub(crate) type InspectedFile = InspectedObject;

mod eviction;
pub(super) mod proof_charge;
pub(super) use self::eviction::{TouchedKeys, evict_untouched};
