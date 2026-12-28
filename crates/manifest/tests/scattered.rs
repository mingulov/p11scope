//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Scattered (ranged) inspections: tables past the prefix retention
//! prove from positioned reads instead of refusing.
use p11scope_manifest::identity::{
    IdentityKind, ProofGapReason, RefusalCause, inspect_file_with_reader_bounded,
    inspect_scattered_with_reader,
};
use scopekit_elf::{
    MAX_BOUNDED_PROOF_BYTES, ProofMeter, ProofSpend, is_gate_refusal_reason, needed_libraries,
    read_export_facts, read_export_facts_bounded, read_raw_scan_facts_bounded,
};
use scopekit_heldfile::open_object;
use std::cell::Cell;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

include!("scattered/provider_file.rs");

#[test]
fn scattered_layout_proves_exports_past_the_retention() {
    let d = tmpdir("scattered-past-retention");
    let path = write_scattered(&d, "libpast.so", true, 72, false);
    assert!(still_exports(&path), "the loader resolves the export");
    let file = open_object(&path).unwrap();
    let total = Cell::new(0u64);
    let past = Cell::new(0u64);
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| {
                let read = file.read_at(bytes, offset)?;
                total.set(total.get() + read as u64);
                if offset >= MAX_BOUNDED_PROOF_BYTES {
                    past.set(past.get() + read as u64);
                }
                Ok(read)
            },
            WANTED,
            m,
        )
    })
    .unwrap();
    assert!(bounded.scattered, "the scattered pass proved it");
    assert!(bounded.exports_authoritative);
    assert!(!bounded.grew);
    assert_eq!(
        bounded.inspected.exports,
        [("C_GetFunctionList".to_string(), CODE_OFF)]
    );
    assert_eq!(bounded.inspected.identity.kind, IdentityKind::Unavailable);
    let note = bounded.inspected.identity.note.as_deref().unwrap();
    assert!(
        note.contains("scattered proof"),
        "identity gap named: {note}"
    );
    assert_eq!(bounded.partial_reason(), None);
    // The pass went past the retention, but only for the tables: a
    // few hundred bytes, never a second copy of the file.
    assert!(past.get() > 0, "the proof read past the retention");
    assert!(
        past.get() < 64 * 1024,
        "past-retention reads stay tiny: {}",
        past.get()
    );
    assert!(
        total.get() < MAX_BOUNDED_PROOF_BYTES + 64 * 1024,
        "no second copy: {}",
        total.get()
    );
}

#[test]
fn scattered_decoy_dynsym_doubts_while_the_loader_exports() {
    let d = tmpdir("scattered-decoy");
    let path = write_scattered(&d, "libdecoy.so", true, 0, false);
    assert!(still_exports(&path), "the loader still resolves");
    let file = open_object(&path).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            WANTED,
            m,
        )
    })
    .unwrap();
    assert!(bounded.scattered);
    assert!(bounded.inspected.exports.is_empty());
    assert!(
        !bounded.exports_authoritative,
        "an emptied section table over a live runtime table doubts"
    );
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("disagree"),
        "the gap names the disagreement: {reason}"
    );
}

#[test]
fn scattered_lowered_nchain_doubts_past_the_retention() {
    use std::io::{Seek as _, Write as _};
    let d = tmpdir("scattered-hash-decoy");
    let path = write_scattered(&d, "libhashdecoy.so", true, 72, false);
    // Lower nchain 3 -> 1 and truncate the section table to one
    // entry: bare nchain would bound the runtime at one symbol and
    // clear the blind walk, while the loader still resolves through
    // the live chains.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.seek(std::io::SeekFrom::Start(HASH_OFF + 4)).unwrap();
    file.write_all(&1u32.to_le_bytes()).unwrap();
    file.seek(std::io::SeekFrom::Start(SH_OFF + 64 + 32))
        .unwrap();
    file.write_all(&24u64.to_le_bytes()).unwrap();
    drop(file);
    assert!(still_exports(&path), "the loader still resolves");
    let file = open_object(&path).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            WANTED,
            m,
        )
    })
    .unwrap();
    assert!(bounded.scattered, "the scattered pass ran");
    assert!(bounded.inspected.exports.is_empty());
    assert!(
        !bounded.exports_authoritative,
        "a lowered nchain past the retention doubts"
    );
}

#[test]
fn scattered_static_layout_proves_its_negative() {
    let d = tmpdir("scattered-static");
    let path = write_scattered(&d, "libstatic.so", false, 0, false);
    assert!(!loads(&path), "the loader cannot use the static twin");
    let file = open_object(&path).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            WANTED,
            m,
        )
    })
    .unwrap();
    assert!(bounded.scattered);
    assert!(bounded.inspected.exports.is_empty());
    assert!(
        bounded.exports_authoritative,
        "no dynamic segment means no dynamic exports by construction"
    );
}

#[test]
fn scattered_grown_file_refuses_as_torn() {
    let d = tmpdir("scattered-torn");
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&so)
        .unwrap();
    let grown = Cell::new(false);
    // Deterministic growth: the first read extends the same inode, so
    // the fetch pin (taken before any read) mismatches at the first
    // check — the length alone proves the race, no timing involved.
    let error = metered(|m| {
        inspect_scattered_with_reader(
            &file,
            |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
                if !grown.get() {
                    grown.set(true);
                    file.set_len(50 * 1024 * 1024 * 1024).unwrap();
                }
                file.read_at(bytes, offset)
            },
            WANTED,
            16 * 1024,
            m,
        )
    })
    .unwrap_err();
    assert!(
        error.contains("file changed during read"),
        "torn reads refuse by name: {error}"
    );
}

/// A grown sectionless file doubts: the prefix parses but cannot
/// establish exports without sections, and the scattered mirror
/// doubts too — the loader resolves dynamic symbols without
/// sections, so the miss cannot clear as a negative (a stripped
/// provider must file a gap, never a silent negative). Pins the
/// parsed-but-unproven dispatch: without it no attempt is named.
#[test]
fn scattered_grown_sectionless_file_doubts_without_sections() {
    let d = tmpdir("scattered-grown-sectionless");
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed");
    let mut bytes = std::fs::read(&so).unwrap();
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let grown = d.join("sectionless-grown.so");
    std::fs::write(&grown, &bytes).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&grown)
        .unwrap()
        .set_len(FILE_LEN)
        .unwrap();
    let file = open_object(&grown).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            WANTED,
            m,
        )
    })
    .unwrap();
    assert!(
        !bounded.scattered,
        "the examined-but-unproven prefix stands"
    );
    assert!(!bounded.exports_authoritative);
    let attempt = bounded
        .scattered_attempt
        .as_ref()
        .expect("the parsed-but-unproven arm names its scattered attempt");
    assert!(
        attempt.detail.starts_with("scattered proof only:"),
        "the attempt carries the scattered verdict: {attempt}"
    );
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::ScatteredDoubt),
        "a sectionless dynamic file files scattered doubt"
    );
}

#[test]
fn export_facts_prove_past_the_retention_without_mapping() {
    let d = tmpdir("scattered-export-facts");
    let path = write_scattered(&d, "libpast.so", true, 72, false);
    let file = open_object(&path).unwrap();
    // Both the unreserved and the reserved queries prove from the
    // fetched tables; the charge is moved bytes, not the file.
    for facts in [
        metered(|m| read_export_facts(&file, WANTED, m)).unwrap(),
        metered(|m| read_export_facts_bounded(&file, WANTED, u64::MAX, m)).unwrap(),
    ] {
        assert_eq!(
            facts.1,
            [("C_GetFunctionList".to_string(), CODE_OFF)],
            "exports prove past the retention"
        );
        assert!(
            facts.2 < 64 * 1024,
            "the charge is moved tables, not the file: {}",
            facts.2
        );
    }
    // The decoy twin refuses instead of clearing as a negative.
    let path = write_scattered(&d, "libdecoy.so", true, 0, false);
    let file = open_object(&path).unwrap();
    let error = metered(|m| read_export_facts(&file, WANTED, m)).unwrap_err();
    assert!(error.contains("disagree"), "decoys refuse by name: {error}");
}

#[test]
fn needed_libraries_prove_past_the_retention() {
    let d = tmpdir("scattered-needed");
    // No dlopen control here: the loader would fail the missing
    // `libdep.so`, which is exactly why the parse must name it.
    let path = write_scattered(&d, "libneeded.so", true, 72, true);
    let file = open_object(&path).unwrap();
    assert_eq!(
        metered(|m| needed_libraries(&file, m)).unwrap(),
        ["libdep.so"]
    );
    // The decoy twin names nothing without agreement.
    let path = write_scattered(&d, "libdecoy.so", true, 0, true);
    let file = open_object(&path).unwrap();
    let error = metered(|m| needed_libraries(&file, m)).unwrap_err();
    assert!(
        error.contains("needed libraries are unproven"),
        "decoy needs refuse by name: {error}"
    );
}

/// The loader ignores the length of the dynamic segment and stops at its
/// terminator, so an odd length must not hide the names, in no size of file.
#[test]
fn an_odd_dynamic_segment_length_names_the_same_libraries_in_every_size() {
    let d = tmpdir("scattered-odd-dynamic");
    let src = d.join("provider.c");
    std::fs::write(&src, "int answer(void){return 42;}\n").unwrap();
    let so = d.join("provider.so");
    let mut gcc = Command::new("gcc");
    gcc.args(["-shared", "-fPIC", "-Wl,--no-as-needed", "-lm", "-o"]);
    assert!(gcc.arg(&so).arg(&src).status().unwrap().success());
    let mut bytes = std::fs::read(&so).unwrap();
    let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let table = word(32) as usize;
    let count = usize::from(u16::from_le_bytes(bytes[56..58].try_into().unwrap()));
    let dynamic = (0..count)
        .map(|index| table + index * 56)
        .find(|at| bytes[*at..at + 4] == 2u32.to_le_bytes())
        .unwrap();
    bytes[dynamic + 32] += 7;
    std::fs::write(&so, &bytes).unwrap();

    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .open(&so)
        .unwrap();
    let small = metered(|m| needed_libraries(&file, m)).unwrap();
    assert!(small.iter().any(|name| name == "libm.so.6"), "{small:?}");
    file.set_len(MAX_BOUNDED_PROOF_BYTES + 1).unwrap();
    assert_eq!(metered(|m| needed_libraries(&file, m)), Ok(small));
}

#[test]
fn raw_scan_facts_decline_past_tables_with_a_cacheable_gap() {
    let d = tmpdir("scattered-raw-scan-decline");
    let path = write_scattered(&d, "libpast.so", true, 72, false);
    let file = open_object(&path).unwrap();
    // Tables past the retention: the anchors cannot prove, so the
    // scan declines with a gate-family refusal the scan caches per
    // file identity — a named gap, never a silent skip or a crash.
    let error = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            WANTED,
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap_err();
    assert!(
        error.starts_with("ELF tables are past the "),
        "the decline names the retention: {error}"
    );
    assert!(
        is_gate_refusal_reason(&error),
        "the scan caches the decline: {error}"
    );
}

#[test]
fn sparse_two_gig_provider_proves_without_following_stat() {
    let d = tmpdir("scattered-two-gig");
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "#include <string.h>\nunsigned long C_GetFunctionList(void **p){return strlen((const char *)p);}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed");
    // A small provider in a huge sparse file: every query must prove
    // from the small tables, never retain by the stat length (a
    // stat-sized retention dies under the RED's address-space cap).
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&so)
        .unwrap();
    file.set_len(2 * 1024 * 1024 * 1024).unwrap();
    let (abi, exports, charged) = metered(|m| read_export_facts(&file, WANTED, m)).unwrap();
    assert_eq!(abi, scopekit_elf::ElfAbi::Lp64);
    assert!(
        exports.iter().any(|(name, _)| name == "C_GetFunctionList"),
        "exports prove: {exports:?}"
    );
    assert!(charged < 1024 * 1024, "charge is tables: {charged}");
    let needed = metered(|m| needed_libraries(&file, m)).unwrap();
    assert!(needed.iter().any(|name| name == "libc.so.6"), "{needed:?}");
    // Small tables in a huge file parse complete from the prefix.
    let facts = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            WANTED,
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap();
    assert!(
        facts
            .exports
            .iter()
            .any(|(name, _)| name == "C_GetFunctionList"),
        "prefix-complete facts parse: {:?}",
        facts.exports
    );
}

/// The first defined dynamic symbol's name field, so the witness
/// test can make exactly one name unreadable.
fn first_defined_name_field(bytes: &[u8]) -> usize {
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    for index in 0..shnum {
        let entry = &bytes[shoff + index * 64..shoff + (index + 1) * 64];
        if u32::from_le_bytes(entry[4..8].try_into().unwrap()) != 11 {
            continue;
        }
        let off = u64::from_le_bytes(entry[24..32].try_into().unwrap()) as usize;
        let size = u64::from_le_bytes(entry[32..40].try_into().unwrap()) as usize;
        for symbol in 0..size / 24 {
            let shndx = u16::from_le_bytes(
                bytes[off + symbol * 24 + 6..off + symbol * 24 + 8]
                    .try_into()
                    .unwrap(),
            );
            if shndx != 0 && shndx < 0xff00 {
                return off + symbol * 24;
            }
        }
    }
    panic!("the provider defines a dynamic symbol");
}

/// Every gap name classifies from real proof output: a reworded
/// reason breaks here instead of silently misfiling its gaps.
#[test]
fn proof_gap_names_classify_from_real_proof_output() {
    let d = tmpdir("scattered-gap-names");
    // Past the retention with unestablished tables.
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    // A sectionless file (the prefix cannot establish exports
    // without sections), already past the retention and stable for
    // the capped sweep, then growing through the scattered fetch:
    // the sweep's pin matches (no re-validation runs), the
    // scattered pin tears on the moving size, and the prefix story
    // — tables past the retention unestablished — stands. Growth
    // starts on the fetch's first low re-read after the sweep and
    // never stops, so wherever the fetch pins, the tear lands
    // deterministically, all sparse.
    use std::cell::Cell;
    let mut bytes = std::fs::read(&so).unwrap();
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let grown = d.join("sectionless-growing.so");
    std::fs::write(&grown, &bytes).unwrap();
    // Read-write: the growing reader extends the same inode mid-read.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&grown)
        .unwrap();
    file.set_len(50 * 1024 * 1024 * 1024).unwrap();
    let swept = Cell::new(0u64);
    let next_len = Cell::new(51 * 1024 * 1024 * 1024);
    let reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        let end = offset.saturating_add(bytes.len() as u64);
        if end <= 1024 * 1024 && swept.get() > 64 * 1024 * 1024 {
            file.set_len(next_len.get()).unwrap();
            next_len.set(next_len.get() + 1024 * 1024 * 1024);
        }
        swept.set(swept.get().max(end));
        file.read_at(bytes, offset)
    };
    let bounded = metered(|m| inspect_file_with_reader_bounded(&file, reader, WANTED, m)).unwrap();
    assert!(
        next_len.get() > 51 * 1024 * 1024 * 1024,
        "the growth landed during the scattered fetch"
    );
    assert!(
        !bounded.grew,
        "nothing moved during the capped sweep itself"
    );
    assert!(!bounded.exports_authoritative);
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("changed during read"),
        "the attempt tears: {reason}"
    );
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::PastRetention),
        "growing files file past-retention gaps: {reason}"
    );
    // Disagreeing views doubt.
    let path = write_scattered(&d, "libdecoy.so", true, 0, false);
    let file = open_object(&path).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            WANTED,
            m,
        )
    })
    .unwrap();
    let reason = bounded.partial_reason().unwrap();
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::ScatteredDoubt),
        "decoys file scattered-doubt gaps: {reason}"
    );
    // A grown in-retention decoy: the prefix parses (valid tables
    // within the retention) but the views disagree, so the Ok arm
    // stands its prefix with a disagreement attempt. The front names
    // past-retention; only the attempt-first rule files scattered
    // doubt — a front-match classifier misfiles this case.
    let mut bytes = std::fs::read(&so).unwrap();
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let shentsize = u16::from_le_bytes(bytes[62..64].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let mut dynsym = None;
    for index in 0..shnum {
        let at = shoff + index * shentsize;
        if u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) == 11 {
            dynsym = Some(at);
            break;
        }
    }
    let at = dynsym.expect("the fixture links a dynsym section");
    bytes[at + 32..at + 40].copy_from_slice(&0u64.to_le_bytes());
    let grown_decoy = d.join("decoy-grown.so");
    std::fs::write(&grown_decoy, &bytes).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&grown_decoy)
        .unwrap()
        .set_len(FILE_LEN)
        .unwrap();
    let file = open_object(&grown_decoy).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            WANTED,
            m,
        )
    })
    .unwrap();
    assert!(!bounded.exports_authoritative);
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.starts_with("scattered proof only:") && reason.contains("; prefix proof only:"),
        "the sentence starts with the cause the gap is named for, then the prefix: {reason}"
    );
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::ScatteredDoubt),
        "grown in-retention decoys file scattered doubt from the attempt: {reason}"
    );
    // An unreadable name faults the witness (the export still drops
    // out, so the miss cannot clear).
    let mut bytes = std::fs::read(&so).unwrap();
    let field = first_defined_name_field(&bytes);
    bytes[field..field + 4].copy_from_slice(&0x00ff_ffff_u32.to_le_bytes());
    let faulted = d.join("faulted.so");
    std::fs::write(&faulted, &bytes).unwrap();
    let file = open_object(&faulted).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            WANTED,
            m,
        )
    })
    .unwrap();
    assert!(bounded.inspected.witness_fault);
    let reason = bounded.partial_reason().unwrap();
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::WitnessFault),
        "faulted walks file witness gaps: {reason}"
    );
    // A grown faulted walk faults its scattered attempt too: the
    // witness fault names the gap, never the retention.
    let grown_faulted = d.join("faulted-grown.so");
    std::fs::write(&grown_faulted, &bytes).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&grown_faulted)
        .unwrap()
        .set_len(FILE_LEN)
        .unwrap();
    let file = open_object(&grown_faulted).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            WANTED,
            m,
        )
    })
    .unwrap();
    assert!(!bounded.exports_authoritative);
    let reason = bounded.partial_reason().unwrap();
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::WitnessFault),
        "grown faulted walks file witness gaps: {reason}"
    );
    // Refusals file refused gaps.
    let mut magic = vec![0u8; 128];
    magic[..4].copy_from_slice(b"\x7fELF");
    let refused = d.join("magic-only");
    std::fs::write(&refused, &magic).unwrap();
    let file = open_object(&refused).unwrap();
    let error = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            WANTED,
            m,
        )
    })
    .unwrap_err();
    assert_eq!(
        error.gap,
        ProofGapReason::Refused(RefusalCause::Tables),
        "refusals file refused gaps: {error}"
    );
    // Authoritative proofs file nothing.
    let path = write_scattered(&d, "libpast.so", true, 72, false);
    let file = open_object(&path).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            WANTED,
            m,
        )
    })
    .unwrap();
    assert!(bounded.exports_authoritative);
    assert_eq!(bounded.gap_reason(), None);
}

#[test]
fn fifo_facts_refuse_without_reading() {
    use std::os::unix::ffi::OsStrExt as _;
    let d = tmpdir("scattered-fifo");
    let path = d.join("stream");
    let _ = std::fs::remove_file(&path);
    // SAFETY: mkfifo on a private path; checked before use.
    assert_eq!(
        unsafe {
            libc::mkfifo(
                std::ffi::CString::new(path.as_os_str().as_bytes())
                    .unwrap()
                    .as_ptr(),
                0o600,
            )
        },
        0
    );
    // RDWR opens without a writer present; positioned reads fail.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    metered(|m| read_export_facts(&file, WANTED, m)).unwrap_err();
    metered(|m| needed_libraries(&file, m)).unwrap_err();
    metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            WANTED,
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap_err();
}

/// Savant F3 (fix4 ruling B), ruling (a): the raw-scan fast path runs
/// the full hash proof through the caller's reader, and its I/O and
/// chain steps land on the open's one meter (never folded into the
/// structural facts, never dropped): a metadata-only query spends
/// nothing, a named query spends bytes and steps.
#[test]
fn rawscan_fast_path_charges_hash_proof_io() {
    let d = tmpdir("rawscan-hash-charge");
    let path = gcc_provider(&d);
    let file = std::fs::File::open(&path).unwrap();
    let (meta, meta_spend) = ProofMeter::tallied(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    });
    meta.unwrap();
    assert_eq!(
        meta_spend,
        ProofSpend::default(),
        "metadata-only spends nothing"
    );
    let file = std::fs::File::open(&path).unwrap();
    let (named, spend) = ProofMeter::tallied(|m| {
        read_raw_scan_facts_bounded(
            &file,
            WANTED,
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    });
    assert_eq!(named.unwrap().exports.len(), 1, "the getter resolves");
    assert!(
        spend.bytes > 0 && spend.steps > 0 && !spend.exhausted,
        "the named query's hash proof spends on the meter: {spend:?}"
    );
}

/// nb4: a metadata-only query (`wanted == []`) charges no hash
/// proof on the ranged arm, exactly like the bytes arm — the two
/// arms mirror field for field.
#[test]
fn rawscan_metadata_only_charges_no_hash_proof() {
    let d = tmpdir("rawscan-meta-no-proof");
    let path = gcc_provider(&d);
    let file = std::fs::File::open(&path).unwrap();
    let meta = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let snapshot = metered(|m| {
        scopekit_elf::ElfSnapshot::read(&file)
            .unwrap()
            .raw_scan_facts(&[], &p11scope_manifest::validate::INTERFACE_GETTER_NAMES, m)
    })
    .unwrap();
    assert_eq!(
        meta.structural_bytes, snapshot.structural_bytes,
        "metadata-only charges mirror the bytes arm: {} vs {}",
        meta.structural_bytes, snapshot.structural_bytes
    );
    assert_eq!(
        meta.work_units, snapshot.work_units,
        "metadata-only work mirrors the bytes arm: {} vs {}",
        meta.work_units, snapshot.work_units
    );
}

/// B2, ruling (a): the export-facts arm's hash proof spends on the
/// open's meter; the facts' own charge stays the table bytes, the
/// same for a named and a metadata-only query over one file.
#[test]
fn export_facts_from_bytes_charges_hash_bytes() {
    let d = tmpdir("export-facts-hash-charge");
    let path = gcc_provider(&d);
    let file = std::fs::File::open(&path).unwrap();
    let (meta, meta_spend) = ProofMeter::tallied(|m| read_export_facts(&file, &[], m));
    let (_, _, meta_charged) = meta.unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let (named, spend) = ProofMeter::tallied(|m| read_export_facts(&file, WANTED, m));
    let (_, exports, named_charged) = named.unwrap();
    assert_eq!(exports.len(), 1, "the getter resolves");
    assert_eq!(named_charged, meta_charged, "the facts charge only tables");
    assert!(
        spend.bytes > meta_spend.bytes && spend.steps > meta_spend.steps,
        "the named query's hash proof spends on the meter: {spend:?} vs {meta_spend:?}"
    );
}
