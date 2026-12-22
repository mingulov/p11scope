//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/fanotify.rs

use super::*;
use p11scope_manifest::identity::{ProofRefusal, RefusalCause};

/// Kernel identity of the opened file behind a held fd.
#[cfg(test)]
pub(crate) fn file_identity(file: &std::fs::File) -> Result<(u64, u64), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    Ok((meta.dev(), meta.ino()))
}

/// Check-once generation key: an in-place rewrite is a new generation and
/// is re-checked, so a file first seen mid-write is not negative forever.
/// Mirrors the pin bracket (`ino`, `size`, `ctime`) plus the device.
pub(crate) type FileGeneration = (u64, u64, u64, i64, i64);

/// `(st_dev, st_ino, size, ctime seconds, ctime nanoseconds)` of a held fd.
pub(crate) fn file_generation(file: &std::fs::File) -> Result<FileGeneration, String> {
    use std::os::unix::fs::MetadataExt;
    let meta = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    Ok((
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.ctime(),
        meta.ctime_nsec(),
    ))
}

/// The one provider test, over held bytes only: ELF magic, then the shared
/// bounded export parse, then the entry-point predicate below. No vendor
/// or path list, no execution.
///
/// Returns `Ok(false)` only for certain negatives (not a regular file,
/// not ELF, no entry-point export). I/O failures return `Err`: the
/// caller must NOT cache them (a transient stall retries on the next
/// open). Never blocks: the fd is non-blocking and every read is
/// bounded, so a fifo or a stalled pseudo-file cannot wedge the drain.
#[cfg(test)]
pub(crate) fn check_elf_provider(file: &std::fs::File) -> Result<bool, String> {
    let proved = scopekit_elf::ProofMeter::tallied(|m| prove_with_loader(file, || (None, None), m));
    let proof = proved.0.map_err(|refusal| refusal.detail)?;
    Ok(matches!(proof, Proof::Provider(_)))
}

/// A loader's program, or the finite reason it is unknown.
pub(crate) type LoaderNaming = (Option<String>, Option<&'static str>);

/// What one look at a file's held bytes established, short of a
/// refusal.
#[derive(Debug)]
pub(crate) enum Proof {
    /// A provider, with whatever `name_loader` returned.
    Provider(LoaderNaming),
    /// Not a regular file, or its start was read and is neither ELF
    /// nor still unwritten.
    NotElf,
    /// No entry point, in a file that is ELF or whose start cannot say
    /// yet (too short, or still zero): if it moved under the look, the
    /// next bytes may hold a provider.
    NoProvider,
}

/// The provider test with loader naming in the middle: the cheap byte
/// tests (file type, ELF magic, the export-name prefilter) run first, so
/// the overwhelming majority of opens — data files, non-provider
/// libraries — are refused without touching procfs; only an ELF that may
/// export an entry point names its loader, and it does so before the
/// full export parse spends time a one-shot loader does not have.
/// The full parse is bounded: files past the retention are proven
/// from their leading prefix, and a found entry point stays a sound
/// positive from real bytes. [`Proof::NotElf`] and
/// [`Proof::NoProvider`] are certain negatives about the bytes read
/// (whole proof, no entry point); `Err` an I/O failure or an
/// unproven partial proof, which the caller parks only when the file
/// sat still under it (a racing file retries on the next open).
/// The proof spends from the open's `meter` (its owner charges it on
/// every outcome, so per-event proof work never mints a free
/// allowance).
pub(crate) fn prove_with_loader(
    file: &std::fs::File,
    name_loader: impl FnOnce() -> LoaderNaming,
    meter: &mut scopekit_elf::ProofMeter,
) -> Result<Proof, ProofRefusal> {
    use std::os::unix::fs::FileExt;
    let file_type = file
        .metadata()
        .map_err(|error| {
            ProofRefusal::refused(RefusalCause::Stat, format!("metadata failed: {error}"))
        })?
        .file_type();
    if !file_type.is_file() {
        return Ok(Proof::NotElf);
    }
    // SAFETY: fcntl on our own event fd; preserves existing flags.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags >= 0 {
        unsafe {
            libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    let mut magic = [0u8; ELF_MAGIC_LEN];
    let read = file.read_at(&mut magic, 0).map_err(|error| {
        ProofRefusal::refused(RefusalCause::Read, format!("magic read failed: {error}"))
    })?;
    // A linker may write the header last: zeros are not yet a start.
    if read < 4 || magic[0..4] == [0; 4] {
        return Ok(Proof::NoProvider);
    }
    if magic[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Ok(Proof::NotElf);
    }
    if !elf_may_export_entry_points_metered(file, meter)
        .map_err(|detail| ProofRefusal::refused(RefusalCause::Read, detail))?
    {
        return Ok(Proof::NoProvider);
    }
    let loader = name_loader();
    let bounded = p11scope_manifest::identity::inspect_file_with_reader_bounded(
        file,
        |file, bytes, offset| file.read_at(bytes, offset),
        &crate::discovery::scan::standard_function_names(),
        meter,
    )
    .map_err(|refusal| ProofRefusal {
        detail: format!("identify failed: {refusal}"),
        ..refusal
    })?;
    // Authority gates both verdicts: a section-walk positive over
    // disagreeing views is a decoy, not a provider — doubt it like a
    // negative, never trust it before the agreement bit.
    if bounded.exports_authoritative {
        if exports_entry_point(&bounded.inspected.exports) {
            return Ok(Proof::Provider(loader));
        }
        return Ok(Proof::NoProvider);
    }
    // Not authoritative, so the proof names both halves of its doubt.
    let refusal = bounded.refusal().unwrap_or_else(|| {
        ProofRefusal::refused(RefusalCause::NoSymbolTable, "exports proof is partial")
    });
    Err(ProofRefusal {
        detail: format!("identify failed: {}", refusal.detail),
        ..refusal
    })
}

/// Whether an export list proves a PKCS#11 provider: an entry-point
/// name, exact or version-suffixed (`C_GetFunctionList@@NSS_3.4`).
/// No vendor or path list is consulted.
pub(crate) fn exports_entry_point(exports: &[(String, u64)]) -> bool {
    const ENTRY_POINTS: [&str; 3] = ["C_GetFunctionList", "C_GetInterface", "C_GetInterfaceList"];
    exports.iter().any(|(name, _)| {
        ENTRY_POINTS.iter().any(|entry| {
            name == entry
                || name
                    .strip_prefix(entry)
                    .is_some_and(|rest| rest.starts_with('@'))
        })
    })
}

/// Cheap sound pre-test before the whole-file parse: walks the ELF
/// header, program headers and `PT_DYNAMIC` (bounded preads) to find
/// the dynamic string table, and searches it for a PKCS#11
/// entry-point name. Every byte read and every table or symbol step
/// spends from the open's `meter`, the same account the full parse
/// uses; a refused step doubts. `Ok(false)` only when the table is found, holds
/// no name, and every symbol the hash tables reach names a string
/// inside it (an export needs its name there, so none can exist);
/// every parse doubt or I/O failure returns `Ok(true)`/`Err` and falls
/// through to the full authoritative parse, never a false negative.
pub(super) fn elf_may_export_entry_points_metered(
    file: &std::fs::File,
    meter: &mut scopekit_elf::ProofMeter,
) -> Result<bool, String> {
    use std::os::unix::fs::FileExt as _;
    let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset| file.read_at(bytes, offset);
    elf_may_export_entry_points_with(file, &mut reader, meter)
}

/// [`elf_may_export_entry_points_metered`] on a fresh tally (tests).
#[cfg(test)]
pub(super) fn elf_may_export_entry_points(file: &std::fs::File) -> Result<bool, String> {
    scopekit_elf::ProofMeter::tallied(|meter| elf_may_export_entry_points_metered(file, meter)).0
}

/// One pre-filter read through `reader`, its moved bytes charged.
pub(super) fn metered_read(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    meter: &mut scopekit_elf::ProofMeter,
    bytes: &mut [u8],
    offset: u64,
) -> std::io::Result<usize> {
    let got = reader(file, bytes, offset)?;
    meter.charge_bytes(got as u64);
    Ok(got)
}

pub(super) fn elf_may_export_entry_points_with(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    meter: &mut scopekit_elf::ProofMeter,
) -> Result<bool, String> {
    const EHDR_64: usize = 64;
    const PHDR_64: usize = 56;
    const DYNAMIC_ENTRY: usize = 16;
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const DT_HASH: i64 = 4;
    const DT_STRTAB: i64 = 5;
    const DT_SYMTAB: i64 = 6;
    const DT_STRSZ: i64 = 10;
    const DT_GNU_HASH: i64 = 0x6fff_fef5;
    const MAX_PHNUM: usize = 64;
    // Real program entries are 56 bytes (64-bit); anything wider
    // falls through to the full parse instead of sizing one read.
    const MAX_PHENTSIZE: usize = 256;
    const MAX_DYNAMIC: usize = 64;
    const MAX_STRTAB: usize = 1024 * 1024;
    let mut ehdr = [0u8; EHDR_64];
    if metered_read(file, reader, meter, &mut ehdr, 0).map_err(|error| format!("ehdr: {error}"))?
        < EHDR_64
    {
        return Ok(true);
    }
    if ehdr[0..4] != [0x7f, b'E', b'L', b'F'] || ehdr[4] != 2 || ehdr[5] != 1 {
        return Ok(true);
    }
    let word =
        |at: usize| -> u64 { u64::from_le_bytes(ehdr[at..at + 8].try_into().unwrap_or([0; 8])) };
    let half = |at: usize| -> usize {
        u16::from_le_bytes(ehdr[at..at + 2].try_into().unwrap_or([0; 2])) as usize
    };
    // Relocatable objects and core dumps can never be loaded as a
    // provider: certain negatives. Without this arm every `.o` a build
    // opens (thousands per minute on a busy host) fell through to the
    // full inspect and the single drain thread fell minutes behind.
    let e_type = half(0x10);
    if e_type == 1 || e_type == 4 {
        return Ok(false);
    }
    let (phoff, phentsize, phnum) = (word(0x20), half(0x36), half(0x38));
    if !(PHDR_64..=MAX_PHENTSIZE).contains(&phentsize) || phnum == 0 || phnum > MAX_PHNUM {
        return Ok(true);
    }
    // One bounded read for all program headers (the drain runs this on
    // every distinct ELF a busy system opens; per-header reads cost
    // more than the parse).
    let mut phdrs = vec![0u8; phnum * phentsize];
    if metered_read(file, reader, meter, &mut phdrs, phoff)
        .map_err(|error| format!("phdr: {error}"))?
        < phdrs.len()
    {
        return Ok(true);
    }
    let mut segments = Vec::new();
    let (mut dynamic, mut dynamics) = (None, 0);
    for index in 0..phnum {
        let phdr = &phdrs[index * phentsize..index * phentsize + PHDR_64];
        let field = |at: usize| -> u64 {
            u64::from_le_bytes(phdr[at..at + 8].try_into().unwrap_or([0; 8]))
        };
        let tag = u32::from_le_bytes(phdr[0..4].try_into().unwrap_or([0; 4]));
        if tag == PT_LOAD {
            segments.push(scopekit_elf::LoadSegment {
                vaddr: field(0x10),
                offset: field(0x08),
                filesz: field(0x20),
                memsz: field(0x28),
                executable: phdr[4] & 1 != 0,
            });
        } else if tag == PT_DYNAMIC {
            dynamics += 1;
            dynamic.get_or_insert((field(0x08), field(0x10), field(0x20)));
        }
    }
    let Some((dyn_offset, dyn_vaddr, dyn_size)) = dynamic else {
        return Ok(false);
    };
    if dyn_size as usize > MAX_DYNAMIC * DYNAMIC_ENTRY {
        return Ok(true);
    }
    // Every read below stands for loader memory, so it translates
    // through the one loader view: an overlapping (page-rounded) or
    // wrapping layout, a second `PT_DYNAMIC` (glibc keeps the last),
    // or a dynamic array the loader does not read at `p_offset`,
    // doubts (the full parse decides), never a certain negative.
    let loader = scopekit_elf::LoaderView::new(segments).dynamic_segments(dynamics);
    if !loader.dynamic_segment_agrees(dyn_vaddr, dyn_offset, dyn_size) {
        return Ok(true);
    }
    let (mut strtab, mut strsz) = (None, None);
    let mut tables = SymbolTables::default();
    // One bounded read for the whole dynamic array, like the phdrs.
    let mut dynamics = vec![0u8; dyn_size as usize];
    if metered_read(file, reader, meter, &mut dynamics, dyn_offset)
        .map_err(|error| format!("dynamic: {error}"))?
        < dynamics.len()
    {
        return Ok(true);
    }
    let mut saw_null = false;
    for index in 0..MAX_DYNAMIC {
        let Some(entry) = dynamics.get(index * DYNAMIC_ENTRY..(index + 1) * DYNAMIC_ENTRY) else {
            break;
        };
        let tag = i64::from_le_bytes(entry[0..8].try_into().unwrap_or([0; 8]));
        let value = u64::from_le_bytes(entry[8..16].try_into().unwrap_or([0; 8]));
        if tag == 0 {
            saw_null = true;
            break;
        }
        if tag == DT_STRTAB {
            strtab = Some(value);
        } else if tag == DT_STRSZ {
            strsz = Some(value);
        } else if tag == DT_SYMTAB {
            tables.symtab = Some(value);
        } else if tag == DT_HASH {
            tables.sysv_hash = Some(value);
        } else if tag == DT_GNU_HASH {
            tables.gnu_hash = Some(value);
        }
    }
    // No terminator inside the bytes read: the loader maps the whole
    // image and uses entries past the bounded window, so any tags the
    // window did see may be decoys a later entry overrides — doubt
    // before interpreting any tag, whether or not both string-table
    // tags were found.
    if !saw_null {
        return Ok(true);
    }
    let Some(strtab) = strtab else {
        // A terminated window with no string table is a certain
        // negative: the loader saw the same whole table and found no
        // names to resolve.
        return Ok(false);
    };
    // The loader never reads `DT_STRSZ`: without it the names it
    // compares have no declared bound, so doubt.
    let Some(strsz) = strsz else {
        return Ok(true);
    };
    if strsz == 0 || strsz as usize > MAX_STRTAB {
        return Ok(true);
    }
    // The loader's whole [DT_STRTAB, +DT_STRSZ) span, bridging exactly contiguous loads.
    let Some(strtab_offset) = loader.file_offset(strtab, strsz) else {
        return Ok(true);
    };
    let mut names = vec![0u8; strsz as usize];
    if metered_read(file, reader, meter, &mut names, strtab_offset)
        .map_err(|error| format!("strtab: {error}"))?
        != strsz as usize
    {
        return Ok(true);
    }
    // The span is scanned once, here, and consumed: the symbol walk
    // below sees only the facts, never the bytes, so it cannot rescan.
    let Some(span) = name_span::NameSpan::scan(names, meter) else {
        return Ok(true);
    };
    if span.holds_entry_name() {
        return Ok(true);
    }
    // No entry name in the declared span is a negative only when every
    // name the loader can compare ends inside it: the loader never
    // checks `st_name` against `DT_STRSZ`, so a name past it resolves.
    names_confined(file, reader, meter, &loader, tables, &span).map(|confined| !confined)
}

/// The dynamic symbol and hash tables the loader looks names up in.
#[derive(Clone, Copy, Default)]
pub(super) struct SymbolTables {
    pub(super) symtab: Option<u64>,
    pub(super) sysv_hash: Option<u64>,
    pub(super) gnu_hash: Option<u64>,
}

/// Whether every symbol the loader's hash tables can reach names a
/// string NUL-terminated inside `names` (the declared string table).
/// A missing table, an untranslatable or short read, a hash value
/// outside its table, a bound crossed or a refused step answers
/// `false` (doubt). Every present table is checked, whichever one a
/// loader prefers. Linear: `span` holds only the precomputed last NUL,
/// so each symbol is one comparison. Each read's length is capped
/// before it is issued and its moved bytes are charged when it
/// returns; every table word, GNU bucket, chain word and symbol spends
/// one step after the cap check and before the read it pays for.
pub(super) fn names_confined(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    meter: &mut scopekit_elf::ProofMeter,
    loader: &scopekit_elf::LoaderView,
    tables: SymbolTables,
    span: &name_span::NameSpan,
) -> Result<bool, String> {
    // `Elf64_Sym`: the loader ignores `DT_SYMENT`.
    const SYMBOL: u64 = 24;
    const MAX_SYMBOLS: u64 = 1 << 17;
    const MAX_CHAIN_RUN: u64 = 1024;
    // Every read (tables and symbols) fits `MAX_SYMBOLS` symbols; a
    // spend is only made for a read that fits, so an oversized table
    // doubts without exhausting the meter.
    let fits = |len: u64| len <= MAX_SYMBOLS * SYMBOL;
    let mut read = |meter: &mut scopekit_elf::ProofMeter,
                    vaddr: u64,
                    len: u64|
     -> Result<Option<Vec<u8>>, String> {
        if len > MAX_SYMBOLS * SYMBOL {
            return Ok(None);
        }
        let Some(offset) = loader.file_offset(vaddr, len) else {
            return Ok(None);
        };
        let mut bytes = vec![0u8; len as usize];
        let got = metered_read(file, reader, meter, &mut bytes, offset)
            .map_err(|error| format!("symbols: {error}"))?;
        Ok((got == bytes.len()).then_some(bytes))
    };
    let word = |bytes: &[u8], index: u64| {
        let at = index as usize * 4;
        u64::from(u32::from_le_bytes(
            bytes[at..at + 4].try_into().unwrap_or([0; 4]),
        ))
    };
    let Some(symtab) = tables.symtab else {
        return Ok(false);
    };
    if tables.sysv_hash.is_none() && tables.gnu_hash.is_none() {
        return Ok(false);
    }
    let mut count = 0;
    if let Some(hash) = tables.sysv_hash {
        let Some(head) = read(meter, hash, 8)? else {
            return Ok(false);
        };
        let (nbucket, nchain) = (word(&head, 0), word(&head, 1));
        // Buckets and chains hold symbol indices (0 ends a chain); the
        // loader follows them unchecked, so each must stay below `nchain`.
        let words = nbucket + nchain;
        if !fits(words * 4) || !meter.spend_steps(words) {
            return Ok(false);
        }
        let Some(table) = read(meter, hash.saturating_add(8), words * 4)? else {
            return Ok(false);
        };
        let outside = |value: u64| value != 0 && value >= nchain;
        if (0..words).any(|index| outside(word(&table, index))) {
            return Ok(false);
        }
        count = nchain;
    }
    if let Some(hash) = tables.gnu_hash {
        let Some(head) = read(meter, hash, 16)? else {
            return Ok(false);
        };
        let (nbuckets, symoffset, bloom) = (word(&head, 0), word(&head, 1), word(&head, 2));
        let buckets_at = hash.saturating_add(16 + bloom * 8);
        if !fits(nbuckets * 4) || !meter.spend_steps(nbuckets) {
            return Ok(false);
        }
        let Some(buckets) = read(meter, buckets_at, nbuckets * 4)? else {
            return Ok(false);
        };
        // A nonzero bucket below `symoffset` indexes before the chain
        // array: doubt, like the authoritative parse.
        let starts = (0..nbuckets).map(|index| word(&buckets, index));
        if starts.clone().any(|start| start != 0 && start < symoffset) {
            return Ok(false);
        }
        // Chains run contiguously to an end bit, so the last bucket's
        // run ends past every symbol any bucket reaches.
        if let Some(start) = starts.max().filter(|last| *last != 0) {
            let chain_at = buckets_at.saturating_add(nbuckets * 4);
            let mut index = start;
            loop {
                if index - start >= MAX_CHAIN_RUN || !meter.spend_steps(1) {
                    return Ok(false);
                }
                let at = chain_at.saturating_add((index - symoffset) * 4);
                let Some(value) = read(meter, at, 4)? else {
                    return Ok(false);
                };
                if word(&value, 0) & 1 == 1 {
                    break;
                }
                index += 1;
            }
            count = count.max(index + 1);
        }
    }
    if count == 0 {
        // No symbol is reachable, so no name can resolve.
        return Ok(true);
    }
    if !fits(count * SYMBOL) || !meter.spend_steps(count) {
        return Ok(false);
    }
    let Some(symbols) = read(meter, symtab, count * SYMBOL)? else {
        return Ok(false);
    };
    let (symbols, _) = symbols.as_chunks::<{ SYMBOL as usize }>();
    Ok(symbols.iter().all(|symbol| {
        span.terminates(u32::from_le_bytes([symbol[0], symbol[1], symbol[2], symbol[3]]) as usize)
    }))
}

/// The `-v` line for one unproven examination: the gap's fixed name,
/// the file and the full reason. The default output carries the gap
/// row only.
pub(crate) fn proof_gap_line(path: Option<&str>, refusal: &ProofRefusal) -> String {
    format!(
        "p11scope: learned provider file not examined ({}): {}: {}",
        refusal.gap.name(),
        path.unwrap_or("(path unknown)"),
        refusal.detail
    )
}

/// Display spelling for a held event fd: its readlink at this instant.
pub(crate) fn display_path_for(file: &std::fs::File) -> Option<String> {
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
}

/// Names a program from a bare pid. On its own this binds nothing:
/// production naming goes through `loader_exe_for_pidfd`, which
/// brackets this read with pidfd liveness so a recycled pid is never
/// named. A dead loader resolves to the one finite reason.
pub(crate) fn resolve_loader_exe(pid: u32) -> (Option<String>, Option<&'static str>) {
    if pid == 0 {
        return (None, Some(LOADER_EXE_UNREADABLE_REASON));
    }
    match std::fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(path) => (Some(path.to_string_lossy().into_owned()), None),
        Err(_) => (None, Some(LOADER_EXE_UNREADABLE_REASON)),
    }
}
