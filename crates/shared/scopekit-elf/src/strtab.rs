//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The cheap sound name pre-test before a whole-file parse (product
//! `fanotify::elf_may_export_entry_points_with` at v0.8.1, ported with
//! caller-chosen names): walk the ELF header, program headers and
//! `PT_DYNAMIC` through the one loader view to find the dynamic string
//! table, and search it for the names. `Ok(false)` only when the table
//! is found, holds no name, and every symbol the hash tables reach names
//! a string inside it (an export needs its name there, so none can
//! exist); every parse doubt falls through to the full authoritative
//! parse with `Ok(true)`, never a false negative. Every byte read and
//! every table or symbol step spends from the caller's meter. I/O
//! failures return `Err`.

use crate::{ElfError, StrtabPhase};

fn strtab_error(phase: StrtabPhase, error: std::io::Error) -> ElfError {
    ElfError::StrtabRead {
        phase,
        detail: error.to_string(),
    }
}

/// Whether `file` may export one of `names` (product
/// `elf_may_export_entry_points` on a fresh tally). Tests only, like the
/// product's own fresh-tally entry: production spends from the open's
/// meter through [`may_export_names_metered`].
#[cfg(test)]
pub(crate) fn may_export_names(file: &std::fs::File, names: &[&[u8]]) -> Result<bool, ElfError> {
    crate::owner::elf::ProofMeter::tallied(|meter| may_export_names_metered(file, names, meter)).0
}

/// The prefilter spending from the open's `meter`, the same
/// account the full parse uses (product
/// `elf_may_export_entry_points_metered`); a refused step doubts.
pub fn may_export_names_metered(
    file: &std::fs::File,
    names: &[&[u8]],
    meter: &mut crate::owner::elf::ProofMeter,
) -> Result<bool, ElfError> {
    use std::os::unix::fs::FileExt as _;
    let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset| file.read_at(bytes, offset);
    may_export_names_with(file, &mut reader, names, meter)
}

/// One pre-filter read through `reader`, its moved bytes charged.
fn metered_read(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    meter: &mut crate::owner::elf::ProofMeter,
    bytes: &mut [u8],
    offset: u64,
) -> std::io::Result<usize> {
    let got = reader(file, bytes, offset)?;
    meter.charge_bytes(got as u64);
    Ok(got)
}

fn may_export_names_with(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    entry_names: &[&[u8]],
    meter: &mut crate::owner::elf::ProofMeter,
) -> Result<bool, ElfError> {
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
    if metered_read(file, reader, meter, &mut ehdr, 0)
        .map_err(|error| strtab_error(StrtabPhase::Ehdr, error))?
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
        .map_err(|error| strtab_error(StrtabPhase::Phdr, error))?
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
            segments.push(crate::owner::elf::LoadSegment {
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
    let loader = crate::owner::elf::LoaderView::new(segments).dynamic_segments(dynamics);
    if !loader.dynamic_segment_agrees(dyn_vaddr, dyn_offset, dyn_size) {
        return Ok(true);
    }
    let (mut strtab, mut strsz) = (None, None);
    let mut tables = SymbolTables::default();
    // One bounded read for the whole dynamic array, like the phdrs.
    let mut dynamics = vec![0u8; dyn_size as usize];
    if metered_read(file, reader, meter, &mut dynamics, dyn_offset)
        .map_err(|error| strtab_error(StrtabPhase::Dynamic, error))?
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
    // The loader's whole `[DT_STRTAB, + DT_STRSZ)` through one load.
    let Some(strtab_offset) = loader.file_offset(strtab, strsz) else {
        return Ok(true);
    };
    let mut names = vec![0u8; strsz as usize];
    if metered_read(file, reader, meter, &mut names, strtab_offset)
        .map_err(|error| strtab_error(StrtabPhase::Strtab, error))?
        != strsz as usize
    {
        return Ok(true);
    }
    // The span is scanned once, here, and consumed: the symbol walk
    // below sees only the facts, never the bytes, so it cannot rescan.
    let Some(span) = name_span::NameSpan::scan(names, entry_names, meter) else {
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

/// The declared string table's facts, computed by one bounded pass
/// that consumes the bytes. Its own module, so nothing outside it can
/// reach the span: the symbol walk is linear by construction.
mod name_span {
    /// What the pre-filter knows about the declared string table.
    pub(super) struct NameSpan {
        entry_name: bool,
        last_nul: Option<usize>,
    }

    #[cfg(test)]
    thread_local! {
        /// Span elements the construction's iterators yielded on this
        /// thread (test-only, independent of the meter).
        pub(super) static SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    /// One inspected span element (a 5-byte window forward, a byte
    /// backward): counted in tests, nothing in a build.
    #[inline(always)]
    fn tick<T>(_: &T) {
        #[cfg(test)]
        SCANNED.with(|scanned| scanned.set(scanned.get() + 1));
    }

    impl NameSpan {
        /// Spends one step, then scans `names` forward once for an
        /// entry name and backward once for its last NUL. `None` when
        /// the step is refused (doubt).
        pub(super) fn scan(
            names: Vec<u8>,
            entry_names: &[&[u8]],
            meter: &mut crate::owner::elf::ProofMeter,
        ) -> Option<Self> {
            if !meter.spend_steps(1) {
                return None;
            }
            let entry_name = entry_scan(&names, entry_names);
            let last_nul = names.iter().inspect(tick).rposition(|byte| *byte == 0);
            Some(Self {
                entry_name,
                last_nul,
            })
        }

        pub(super) fn holds_entry_name(&self) -> bool {
            self.entry_name
        }

        /// Whether a name starting at `offset` is NUL-terminated inside
        /// the span: a NUL sits in `[offset, len)` iff `offset <= last_nul`.
        pub(super) fn terminates(&self, offset: usize) -> bool {
            self.last_nul.is_some_and(|last| offset <= last)
        }
    }

    /// Suffix-shared string tables store an entry name inside a longer
    /// token (`PrefixC_GetFunctionList`): search at any offset, requiring
    /// only the trailing delimiter (NUL or the version `@`). A longer name
    /// that merely contains an entry name mid-word still passes this
    /// pre-test and is refused by the full parse; the pre-test must never
    /// refuse a real provider. The product scans once for the names'
    /// shared `C_Get` prefix; for caller-chosen names (no shared prefix)
    /// each name is searched at every offset, the same hit set. An empty
    /// name never matches.
    fn entry_scan(names: &[u8], entry_names: &[&[u8]]) -> bool {
        entry_names.iter().any(|entry| {
            !entry.is_empty()
                && names
                    .windows(entry.len())
                    .inspect(tick)
                    .enumerate()
                    .any(|(at, window)| {
                        window == *entry
                            && matches!(names.get(at + entry.len()), None | Some(0) | Some(b'@'))
                    })
        })
    }
}

/// The dynamic symbol and hash tables the loader looks names up in.
#[derive(Clone, Copy, Default)]
struct SymbolTables {
    symtab: Option<u64>,
    sysv_hash: Option<u64>,
    gnu_hash: Option<u64>,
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
fn names_confined(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    meter: &mut crate::owner::elf::ProofMeter,
    loader: &crate::owner::elf::LoaderView,
    tables: SymbolTables,
    span: &name_span::NameSpan,
) -> Result<bool, ElfError> {
    // `Elf64_Sym`: the loader ignores `DT_SYMENT`.
    const SYMBOL: u64 = 24;
    const MAX_SYMBOLS: u64 = 1 << 17;
    const MAX_CHAIN_RUN: u64 = 1024;
    // Every read (tables and symbols) fits `MAX_SYMBOLS` symbols; a
    // spend is only made for a read that fits, so an oversized table
    // doubts without exhausting the meter.
    let fits = |len: u64| len <= MAX_SYMBOLS * SYMBOL;
    let mut read = |meter: &mut crate::owner::elf::ProofMeter,
                    vaddr: u64,
                    len: u64|
     -> Result<Option<Vec<u8>>, ElfError> {
        if len > MAX_SYMBOLS * SYMBOL {
            return Ok(None);
        }
        let Some(offset) = loader.file_offset(vaddr, len) else {
            return Ok(None);
        };
        let mut bytes = vec![0u8; len as usize];
        let got = metered_read(file, reader, meter, &mut bytes, offset)
            .map_err(|error| strtab_error(StrtabPhase::Symbols, error))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture;

    const NAMES: &[&[u8]] = &[b"alpha", b"beta_function", b"gamma"];

    fn run(bytes: &[u8]) -> Result<bool, ElfError> {
        let dir = fixture::unique_dir("strtab");
        let path = fixture::write_file(&dir, "case.so", bytes);
        let file = std::fs::File::open(&path).unwrap();
        let outcome = may_export_names(&file, NAMES);
        let _ = std::fs::remove_dir_all(&dir);
        outcome
    }

    #[test]
    fn hits_need_only_a_trailing_delimiter() {
        // NUL-terminated hit.
        assert_eq!(run(&fixture::strtab_fixture(b"\0alpha\0other\0")), Ok(true));
        // Version-suffixed hit.
        assert_eq!(
            run(&fixture::strtab_fixture(b"\0beta_function@VER_1\0")),
            Ok(true)
        );
        // Hit at the exact end of the table.
        assert_eq!(run(&fixture::strtab_fixture(b"\0gamma")), Ok(true));
        // Suffix-shared: the name inside a longer token still hits.
        assert_eq!(run(&fixture::strtab_fixture(b"\0prefixalpha\0")), Ok(true));
        // Mid-word containment without a delimiter is not a hit.
        assert_eq!(
            run(&fixture::strtab_fixture(b"\0prefixalphax\0")),
            Ok(false)
        );
        // Absent names are a certain negative.
        assert_eq!(run(&fixture::strtab_fixture(b"\0delta\0")), Ok(false));
    }

    #[test]
    fn relocatable_core_and_dynamic_less_are_certain_negatives() {
        let mut rel_file = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u16(&mut rel_file, 0x10, 1); // ET_REL
        assert_eq!(run(&rel_file), Ok(false));
        let mut core = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u16(&mut core, 0x10, 4); // ET_CORE
        assert_eq!(run(&core), Ok(false));
        // ET_EXEC with the name still hits (only REL/CORE are negative).
        let mut exec = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u16(&mut exec, 0x10, 2);
        assert_eq!(run(&exec), Ok(true));
        // No PT_DYNAMIC: no names can exist.
        let mut nodyn = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u32(&mut nodyn, 120, 1);
        assert_eq!(run(&nodyn), Ok(false));
        // Dynamic array without STRTAB/STRSZ: no table to search.
        let mut nostrtab = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u64(&mut nostrtab, 0x200, 99);
        assert_eq!(run(&nostrtab), Ok(false));
        // v0.8.1: no DT_STRSZ doubts (the loader never reads it, so the
        // names it compares have no declared bound).
        let mut nostrsz = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u64(&mut nostrsz, 0x210, 99);
        assert_eq!(run(&nostrsz), Ok(true));
    }

    #[test]
    fn every_parse_doubt_falls_through() {
        let good = fixture::strtab_fixture(b"\0delta\0");
        let mut bit32 = good.clone();
        bit32[4] = 1;
        let mut big_endian = good.clone();
        big_endian[5] = 2;
        let mut bad_magic = good.clone();
        bad_magic[0] = 0;
        let mut small_entsize = good.clone();
        fixture::put_u16(&mut small_entsize, 0x36, 55);
        let mut no_phdrs = good.clone();
        fixture::put_u16(&mut no_phdrs, 0x38, 0);
        let mut many_phdrs = good.clone();
        fixture::put_u16(&mut many_phdrs, 0x38, 65);
        let mut huge_dynamic = good.clone();
        fixture::put_u64(&mut huge_dynamic, 152, 65 * 16);
        let mut zero_strsz = good.clone();
        fixture::put_u64(&mut zero_strsz, 0x218, 0);
        let mut huge_strsz = good.clone();
        fixture::put_u64(&mut huge_strsz, 0x218, 1024 * 1024 + 1);
        let mut untranslatable = good.clone();
        fixture::put_u64(&mut untranslatable, 0x208, 0x900000);
        for (case, bytes) in [
            ("32-bit", bit32),
            ("big-endian", big_endian),
            ("bad-magic", bad_magic),
            ("short", good[..32].to_vec()),
            ("small-entsize", small_entsize),
            ("no-phdrs", no_phdrs),
            ("many-phdrs", many_phdrs),
            ("short-phdrs", good[..100].to_vec()),
            ("huge-dynamic", huge_dynamic),
            ("zero-strsz", zero_strsz),
            ("huge-strsz", huge_strsz),
            ("untranslatable", untranslatable),
        ] {
            assert_eq!(run(&bytes), Ok(true), "{case}");
        }
        // Boundary: 64 program headers still parse; a 1 MiB strsz still reads.
        let mut max_phdrs = good.clone();
        fixture::put_u16(&mut max_phdrs, 0x38, 64);
        assert_eq!(run(&max_phdrs), Ok(true), "short table read falls through");
        let mut max_strsz = fixture::strtab_fixture(&vec![0u8; 1024 * 1024]);
        assert_eq!(
            run(&max_strsz),
            Ok(false),
            "a 1 MiB zero table holds no name"
        );
        max_strsz[0x400..0x400 + 5].copy_from_slice(b"alpha");
        max_strsz[0x405] = 0;
        assert_eq!(run(&max_strsz), Ok(true));
    }

    #[test]
    fn oversized_tables_refuse_before_reading() {
        // 65 program headers with the bytes present: refused by count,
        // never read.
        let mut file = fixture::strtab_fixture(b"\0delta\0");
        fixture::put_u16(&mut file, 0x38, 65);
        file.resize(64 + 65 * 56 + 64, 0);
        assert_eq!(run(&file), Ok(true));
        // An oversized dynamic array with the bytes present: refused
        // by size, never read.
        let mut file = fixture::strtab_fixture(b"\0delta\0");
        fixture::put_u64(&mut file, 152, 65 * 16);
        file.resize(0x200 + 65 * 16 + 64, 0);
        assert_eq!(run(&file), Ok(true));
    }

    #[test]
    fn dynamic_null_terminates_the_tag_scan() {
        // STRTAB/STRSZ past a DT_NULL are invisible: no table to search.
        let mut file = fixture::strtab_fixture(b"\0alpha\0");
        for (index, (tag, val)) in [(0i64, 0u64), (5, 0x400400), (10, 7)].iter().enumerate() {
            fixture::put_u64(&mut file, 0x200 + index * 16, *tag as u64);
            fixture::put_u64(&mut file, 0x200 + index * 16 + 8, *val);
        }
        assert_eq!(run(&file), Ok(false));
    }

    #[test]
    fn empty_names_never_match_and_type_rules_first() {
        let file = fixture::strtab_fixture(b"\0alpha\0");
        let dir = fixture::unique_dir("strtab-empty");
        let path = fixture::write_file(&dir, "case.so", &file);
        let handle = std::fs::File::open(&path).unwrap();
        assert_eq!(may_export_names(&handle, &[b""]), Ok(false));
        assert_eq!(may_export_names(&handle, &[]), Ok(false));
        let _ = std::fs::remove_dir_all(&dir);
        // REL is negative even when the headers are otherwise garbage:
        // the type check precedes every span read.
        let mut rel = fixture::strtab_fixture(b"\0alpha\0");
        fixture::put_u16(&mut rel, 0x10, 1);
        fixture::put_u16(&mut rel, 0x36, 0);
        fixture::put_u16(&mut rel, 0x38, 999);
        assert_eq!(run(&rel), Ok(false));
    }

    #[test]
    fn io_failures_are_errors_not_negatives() {
        // A directory fd fails the header pread: the caller must retry,
        // never cache this.
        let dir = fixture::unique_dir("strtab-dir");
        let file = std::fs::File::open(&dir).unwrap();
        let error = may_export_names(&file, NAMES).unwrap_err();
        assert!(matches!(
            error,
            ElfError::StrtabRead {
                phase: StrtabPhase::Ehdr,
                ..
            }
        ));
        assert!(error.reason().starts_with("ehdr: "));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn negatives_need_the_loader_layout_proven() {
        // Each layout proof stands on its own: a fixture that is a
        // certain negative once the proof holds, broken in that proof
        // alone, must doubt.
        let good = fixture::strtab_fixture(b"\0delta\0");
        assert_eq!(run(&good), Ok(false));
        // An empty DT_STRSZ names no table: doubt, even when no symbol
        // reaches a name (nchain 0 confines everything vacuously).
        let mut no_chain = good.clone();
        fixture::put_u32(&mut no_chain, 0x304, 0);
        assert_eq!(run(&no_chain), Ok(false));
        let mut empty = no_chain.clone();
        fixture::put_u64(&mut empty, 0x218, 0);
        assert_eq!(run(&empty), Ok(true));
        // The whole [DT_STRTAB, + DT_STRSZ) must sit in one load: a
        // readable span ending at the load's end is a negative, one
        // byte-range past it doubts.
        let mut at_end = good.clone();
        at_end.resize(0x2100, 0);
        fixture::put_u64(&mut at_end, 0x218, 0x2000 - 0x400);
        assert_eq!(run(&at_end), Ok(false));
        let mut past = at_end.clone();
        fixture::put_u64(&mut past, 0x218, 0x2100 - 0x400);
        assert_eq!(run(&past), Ok(true));
        // The loader reads PT_DYNAMIC at its vaddr: an array that does
        // not translate to its p_offset doubts.
        let mut shifted = good.clone();
        fixture::put_u64(&mut shifted, 136, 0x400208);
        assert_eq!(run(&shifted), Ok(true));
    }

    #[test]
    fn negatives_need_every_reached_name_confined() {
        // v0.8.1: a certain negative also needs every symbol the hash
        // tables reach to name a string NUL-terminated inside the table
        // (the loader never checks `st_name` against `DT_STRSZ`).
        let good = fixture::strtab_fixture(b"\0delta\0");
        assert_eq!(run(&good), Ok(false));
        let mut last = good.clone();
        fixture::put_u32(&mut last, 0x340, 6); // the final NUL: confined
        assert_eq!(run(&last), Ok(false));
        let mut past = good.clone();
        fixture::put_u32(&mut past, 0x340, 7); // past the last NUL
        assert_eq!(run(&past), Ok(true));
        let mut no_symtab = good.clone();
        fixture::put_u64(&mut no_symtab, 0x220, 99);
        assert_eq!(run(&no_symtab), Ok(true));
        let mut no_hash = good.clone();
        fixture::put_u64(&mut no_hash, 0x230, 99);
        assert_eq!(run(&no_hash), Ok(true));
        // A hash value outside its chain table doubts.
        let mut outside = good.clone();
        fixture::put_u32(&mut outside, 0x308, 5);
        assert_eq!(run(&outside), Ok(true));
        // A second PT_DYNAMIC doubts the layout (glibc keeps the last).
        let mut two = good.clone();
        let dynamic = two[120..176].to_vec();
        two[176..232].copy_from_slice(&dynamic);
        fixture::put_u16(&mut two, 56, 3);
        assert_eq!(run(&two), Ok(true));
        // A refused step doubts: the meter is the caller's.
        let dir = fixture::unique_dir("strtab-meter");
        let path = fixture::write_file(&dir, "case.so", &good);
        let file = std::fs::File::open(&path).unwrap();
        assert_eq!(
            may_export_names_metered(
                &file,
                NAMES,
                &mut crate::owner::elf::ProofMeter::with_steps(0)
            ),
            Ok(true)
        );
        assert_eq!(
            may_export_names_metered(&file, NAMES, &mut crate::ProofMeter::for_test()),
            Ok(false)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn symbol_read_failures_name_their_phase() {
        let error = ElfError::StrtabRead {
            phase: StrtabPhase::Symbols,
            detail: "EIO".to_string(),
        };
        assert_eq!(error.reason(), "symbols: EIO");
    }
}
