//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Ruling (a): each open's one proof meter is charged to the pass
//! budget on every arm of the raw scan, refusals included.
use super::*;
use crate::discovery::scan::cache::proof_charge::snapshot_raw_scan_facts;

const CAP: u64 = scopekit_elf::MAX_HASH_CHAIN_SYMBOLS as u64;
const WANTED: &[&str] = &["C_GetFunctionList"];

/// A real provider whose GNU chain is relocated past EOF under the
/// last load and headed into a 4 MiB zero run: resolving a wanted
/// name walks past the per-open step allowance and refuses with the
/// exhaustion text, while a metadata-only query succeeds.
fn hostile_gnu_chain_provider() -> ElfExportFactsFixture {
    let fixture = ElfExportFactsFixture::new_provider();
    let path = fixture.path.clone();
    let mut bytes = std::fs::read(&path).unwrap();
    let u16at = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let u32at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let u64at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let (phoff, shoff) = (u64at(32) as usize, u64at(40) as usize);
    let (phnum, shnum) = (u16at(56) as usize, u16at(60) as usize);
    let gnu = (0..shnum)
        .map(|i| shoff + i * 64)
        .find(|at| u32at(at + 4) == 0x6fff_fff6)
        .expect("the fixture carries a GNU hash");
    let (gnu_off, gnu_size) = (u64at(gnu + 24) as usize, u64at(gnu + 32) as usize);
    let (symoff, bloom, nbuckets) = (u32at(gnu_off + 4), u32at(gnu_off + 8), u32at(gnu_off));
    assert!(symoff >= 1, "the fixture heads a real chain");
    let mut last_load = None;
    for i in 0..phnum {
        let at = phoff + i * 56;
        if u32at(at) == 1 && last_load.is_none_or(|(_, v)| u64at(at + 16) > v) {
            last_load = Some((at, u64at(at + 16)));
        }
    }
    let (load_at, load_vaddr) = last_load.expect("a load segment");
    let (load_off, load_filesz, load_memsz) =
        (u64at(load_at + 8), u64at(load_at + 32), u64at(load_at + 40));
    let dyn_sec = (0..shnum)
        .map(|i| shoff + i * 64)
        .find(|at| u32at(at + 4) == 6)
        .expect("a dynamic section");
    let mut gnu_tag_ats = Vec::new();
    for at in (u64at(dyn_sec + 24) as usize
        ..u64at(dyn_sec + 24) as usize + u64at(dyn_sec + 32) as usize)
        .step_by(16)
    {
        if u32at(at) == 0x6fff_fef5 {
            gnu_tag_ats.push(at);
        }
        if u32at(at) == 0 {
            break;
        }
    }
    // Relocate past EOF under the last load, headed into a zero run:
    // in place, following sections' bytes would end the walk early.
    let ext = 4 * 1024 * 1024usize;
    let new_off = (bytes.len() + 0xfff) & !0xfff;
    bytes.resize(new_off + gnu_size + ext, 0);
    bytes.copy_within(gnu_off..gnu_off + gnu_size, new_off);
    let new_buckets = new_off + 16 + bloom as usize * 8;
    let new_chain = new_buckets + nbuckets as usize * 4;
    bytes[new_buckets..new_buckets + 4].copy_from_slice(&symoff.to_le_bytes());
    bytes[new_chain..new_off + gnu_size].fill(0);
    let new_vaddr = load_vaddr + (new_off as u64 - load_off);
    let grown = (new_off as u64 - load_off) + gnu_size as u64 + ext as u64;
    bytes[load_at + 32..load_at + 40].copy_from_slice(&grown.to_le_bytes());
    bytes[load_at + 40..load_at + 48]
        .copy_from_slice(&(load_memsz + (grown - load_filesz)).to_le_bytes());
    bytes[gnu + 16..gnu + 24].copy_from_slice(&new_vaddr.to_le_bytes());
    bytes[gnu + 24..gnu + 32].copy_from_slice(&(new_off as u64).to_le_bytes());
    bytes[gnu + 32..gnu + 40].copy_from_slice(&(gnu_size as u64 + ext as u64).to_le_bytes());
    for at in gnu_tag_ats {
        bytes[at + 8..at + 16].copy_from_slice(&new_vaddr.to_le_bytes());
    }
    std::fs::write(&path, &bytes).unwrap();
    fixture
}

/// The meter's spend for one refused proof over `file` (exactly one
/// allowance: the proof stops at the cap, never past it).
fn refused_spend(file: &File) -> scopekit_elf::ProofSpend {
    let snapshot = ElfSnapshot::read(file).unwrap();
    let (result, spend) = ProofMeter::tallied(|m| {
        snapshot.raw_scan_facts(
            WANTED,
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            m,
        )
    });
    assert!(
        result
            .unwrap_err()
            .contains("hash-work budget was exhausted")
    );
    assert_eq!((spend.steps, spend.exhausted), (CAP, true));
    spend
}

/// DS F2: the cache's unretained arm charges the refused proof's
/// whole meter: the pass work counter rises by exactly the chain
/// steps the open spent.
#[test]
fn scan_cache_err_arm_debits_refusal_hash_spend() {
    let fixture = hostile_gnu_chain_provider();
    let file = File::open(&fixture.path).unwrap();
    let mut budget = CaptureWorkBudget::default();
    read_raw_scan_facts_budgeted(&file, &[], &mut budget).unwrap();
    let base_work = budget.work_units_count();
    let error = read_raw_scan_facts_budgeted(&file, WANTED, &mut budget).unwrap_err();
    assert!(
        error.contains("hash-work budget was exhausted"),
        "the refusal names exhaustion: {error}"
    );
    let entries = ElfSnapshot::read(&file)
        .unwrap()
        .table_bounds()
        .table_entries();
    assert_eq!(
        budget.work_units_count() - base_work,
        entries + refused_spend(&file).steps,
        "the table entries and the refused proof's chain steps, nothing dropped"
    );
}

/// DS F6 / savant 4: the retained-snapshot arm charges the refused
/// proof's chain steps exactly once; its hash bytes were read from
/// the snapshot, already charged as I/O, so the window is untouched.
#[test]
fn scan_cache_snapshot_arm_debits_refusal_hash_spend() {
    let fixture = hostile_gnu_chain_provider();
    let file = File::open(&fixture.path).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    let entries = snapshot.table_bounds().table_entries();
    let mut budget = CaptureWorkBudget::default();
    let error = snapshot_raw_scan_facts(&snapshot, WANTED, &mut budget).unwrap_err();
    assert!(
        error.contains("hash-work budget was exhausted"),
        "the refusal names exhaustion: {error}"
    );
    let spend = refused_spend(&file);
    assert!(
        spend.bytes > 0,
        "the proof read hash bytes from the snapshot"
    );
    assert_eq!(
        (budget.work_units_count(), budget.attempted_io_bytes()),
        (entries + spend.steps, 0),
        "steps once, no second debit of the snapshot's bytes"
    );
}

/// A work-ceiling refusal surfaces as the snapshot arm's outcome
/// error and latches the pass stop: the table entries were admitted,
/// the proof's steps refuse, and every later charge refuses too.
#[test]
fn scan_cache_snapshot_arm_refuses_a_work_ceiling_charge() {
    let fixture = hostile_gnu_chain_provider();
    let file = File::open(&fixture.path).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    let entries = snapshot.table_bounds().table_entries();
    let mut budget = CaptureWorkBudget::with_work_ceiling(entries + 1);
    let error = snapshot_raw_scan_facts(&snapshot, WANTED, &mut budget).unwrap_err();
    assert!(error.contains("hash-work budget was exhausted"), "{error}");
    assert_eq!(budget.work_units_count(), entries);
    assert!(
        budget.spend(0).is_err(),
        "the refusal latched the pass stop"
    );
}

/// Both legs of the pass budget's charge, pinned on the impl: the
/// I/O leg saturates the window and refuses past it while the work
/// leg is still charged; a work refusal latches the stop.
#[test]
fn proof_charge_debits_both_legs_and_latches_a_refusal() {
    use scopekit_elf::{ProofCharge as _, ProofSpend};
    let spend = |bytes, steps| ProofSpend {
        bytes,
        steps,
        exhausted: false,
    };
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(budget.charge_proof(spend(7, 5)), Ok(()));
    assert_eq!(
        (budget.work_units_count(), budget.attempted_io_bytes()),
        (5, 7)
    );
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 4,
        total_bytes: 4,
    });
    assert_eq!(
        budget.charge_proof(spend(9, 3)),
        Err(format!("read failed: {IO_CEILING_REASON}"))
    );
    assert_eq!(
        (budget.work_units_count(), budget.attempted_io_bytes()),
        (3, 4)
    );
    let mut budget = CaptureWorkBudget::with_work_ceiling(2);
    assert!(budget.charge_proof(spend(0, 3)).is_err());
    assert_eq!(budget.work_units_count(), 0);
    assert!(
        budget.charge_proof(spend(0, 0)).is_err(),
        "the stop is latched"
    );
}
