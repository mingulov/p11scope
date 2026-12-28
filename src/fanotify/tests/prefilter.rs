//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Fanotify learn-drain tests (entry-point pre-filter): the loader
//! never bounds a symbol name by `DT_STRSZ`, so the pre-filter's
//! certain negative needs every reachable name inside the span.

/// Builds a shared object from C source in `dir`; returns its bytes.
fn shared_object(dir: &std::path::Path, name: &str, body: &str) -> Vec<u8> {
    let c = dir.join(format!("{name}.c"));
    let so = dir.join(format!("lib{name}.so"));
    std::fs::write(&c, body).unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    std::fs::read(&so).unwrap()
}

/// The file offset of the first dynamic entry tagged `tag`.
fn dynamic_entry(bytes: &[u8], tag: u64) -> usize {
    let u64at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let phoff = u64at(32) as usize;
    let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    let dynamic = (0..phnum)
        .map(|index| phoff + index * 56)
        .find(|at| u32::from_le_bytes(bytes[*at..*at + 4].try_into().unwrap()) == 2)
        .expect("a dynamic segment");
    (u64at(dynamic + 8) as usize..)
        .step_by(16)
        .take_while(|at| u64at(*at) != 0)
        .find(|at| u64at(*at) == tag)
        .expect("the dynamic tag")
}

/// Whether the live loader resolves `C_GetFunctionList` in `path`.
fn loader_resolves(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let name = std::ffi::CString::new("C_GetFunctionList").unwrap();
    // SAFETY: a private fixture path, `RTLD_NOW` resolution, closed
    // before return; only the symbol's presence is read.
    unsafe {
        let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if handle.is_null() {
            return false;
        }
        let found = !libc::dlsym(handle, name.as_ptr()).is_null();
        libc::dlclose(handle);
        found
    }
}

/// Devin fix8 F1: a provider whose `DT_STRSZ` is cut to one byte keeps
/// `C_GetFunctionList` past the declared span; the live loader still
/// resolves it, so the pre-filter must doubt. A plain object cut the
/// same way doubts too, an uncut plain object stays a certain
/// negative, and a provider with no `DT_STRSZ` at all (the loader
/// never reads it) doubts.
#[test]
fn learn_prefilter_doubts_a_name_past_the_declared_string_table() {
    let dir = tempfile::tempdir().unwrap();
    let verdict = |bytes: &[u8], name: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        (
            loader_resolves(&path),
            super::elf_may_export_entry_points(&file).unwrap(),
        )
    };
    let patched = |bytes: &[u8], at: usize, value: u64| {
        let mut bytes = bytes.to_vec();
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        bytes
    };
    let provider = shared_object(
        dir.path(),
        "cutprovider",
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    );
    let plain = shared_object(dir.path(), "cutplain", "int unrelated(void){return 1;}\n");
    let strsz = |bytes: &[u8]| dynamic_entry(bytes, 10);
    assert_eq!(verdict(&provider, "provider.so"), (true, true));
    assert_eq!(verdict(&plain, "plain.so"), (false, false));
    let cut = patched(&provider, strsz(&provider) + 8, 1);
    assert_eq!(
        verdict(&cut, "provider-cut.so"),
        (true, true),
        "the loader resolves a name past DT_STRSZ: never a certain negative"
    );
    let cut = patched(&plain, strsz(&plain) + 8, 1);
    assert_eq!(verdict(&cut, "plain-cut.so"), (false, true));
    // DT_STRSZ retagged as an OS tag no loader reads.
    let untagged = patched(&provider, strsz(&provider), 0x6000_0000);
    assert_eq!(
        verdict(&untagged, "provider-nostrsz.so"),
        (true, true),
        "no declared size: names are unbounded, so doubt"
    );
}

/// A synthetic image: one identity load over `image`, read back
/// through the pre-filter's reader shape.
struct Image {
    image: Vec<u8>,
    /// The longest single read the check asked for.
    largest: std::cell::Cell<usize>,
    /// The last check's meter spend (bytes moved, steps walked).
    spent: std::cell::Cell<scopekit_elf::ProofSpend>,
    /// Bytes the last check's reader actually returned and span bytes
    /// its one scan inspected, counted here, independent of the meter.
    read: std::cell::Cell<u64>,
    scanned: std::cell::Cell<u64>,
}

impl Image {
    fn new(len: usize) -> Self {
        Self {
            image: vec![0; len],
            largest: std::cell::Cell::new(0),
            spent: std::cell::Cell::new(Default::default()),
            read: std::cell::Cell::new(0),
            scanned: std::cell::Cell::new(0),
        }
    }

    fn words(&mut self, at: usize, words: &[u32]) {
        for (index, word) in words.iter().enumerate() {
            let at = at + index * 4;
            self.image[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
    }

    /// `Elf64_Sym` entries at `at`, one per `st_name`.
    fn symbols(&mut self, at: usize, names: &[u32]) {
        for (index, name) in names.iter().enumerate() {
            let at = at + index * 24;
            self.image[at..at + 4].copy_from_slice(&name.to_le_bytes());
        }
    }

    fn confined(&self, tables: super::SymbolTables, names: &[u8]) -> bool {
        self.confined_in(self.image.len() as u64, tables, names)
    }

    /// As [`Self::confined`], with a load of `load` bytes (longer than
    /// the image: reads past its end come back short).
    fn confined_in(&self, load: u64, tables: super::SymbolTables, names: &[u8]) -> bool {
        let loader = scopekit_elf::LoaderView::new(vec![scopekit_elf::LoadSegment {
            vaddr: 0,
            offset: 0,
            filesz: load,
            memsz: load,
            executable: false,
        }]);
        let file = tempfile::tempfile().unwrap();
        self.read.set(0);
        let mut reader = |_: &std::fs::File, bytes: &mut [u8], offset: u64| {
            self.largest.set(self.largest.get().max(bytes.len()));
            let rest = self.image.get(offset as usize..).unwrap_or(&[]);
            let len = bytes.len().min(rest.len());
            bytes[..len].copy_from_slice(&rest[..len]);
            self.read.set(self.read.get() + len as u64);
            Ok(len)
        };
        super::name_span::SCANNED.with(|scanned| scanned.set(0));
        let (confined, spent) = scopekit_elf::ProofMeter::tallied(|meter| {
            let Some(span) = super::name_span::NameSpan::scan(names.to_vec(), meter) else {
                return Ok(false);
            };
            super::names_confined(&file, &mut reader, meter, &loader, tables, &span)
        });
        self.spent.set(spent);
        self.scanned
            .set(super::name_span::SCANNED.with(std::cell::Cell::get));
        confined.unwrap()
    }
}

/// `\0foo\0bar\0`: names at 1 and 5 end inside; 9 is past the span,
/// and 6 runs to the span's end with no NUL.
const NAMES: &[u8] = b"\0foo\0bar\0";
const SYMTAB: u64 = 0x1000;
const SYSV: u64 = 0x100;
const GNU: u64 = 0x400;

fn sysv(hash: u64) -> super::SymbolTables {
    super::SymbolTables {
        symtab: Some(SYMTAB),
        sysv_hash: Some(hash),
        gnu_hash: None,
    }
}

fn gnu(hash: u64) -> super::SymbolTables {
    super::SymbolTables {
        symtab: Some(SYMTAB),
        sysv_hash: None,
        gnu_hash: Some(hash),
    }
}

/// SysV: `nchain` symbols are reachable, the last included; a bucket
/// or chain index at or past `nchain` doubts; tables missing doubt.
#[test]
fn learn_prefilter_sysv_names_stay_inside_the_span() {
    let image = |last_name: u32, chain_value: u32| {
        let mut image = Image::new(0x2000);
        // nbucket 1, nchain 3: bucket -> 2 -> 1 -> 0.
        image.words(SYSV as usize, &[1, 3, 2, 0, chain_value, 1]);
        image.symbols(SYMTAB as usize, &[0, 1, last_name]);
        image
    };
    assert!(image(5, 0).confined(sysv(SYSV), NAMES), "healthy");
    assert!(
        image(8, 0).confined(sysv(SYSV), NAMES),
        "empty name at the last NUL"
    );
    assert!(
        !image(9, 0).confined(sysv(SYSV), NAMES),
        "last past the span"
    );
    assert!(!image(6, 0).confined(sysv(SYSV), b"\0foo\0bar"), "no NUL");
    assert!(
        !image(5, 3).confined(sysv(SYSV), NAMES),
        "chain index = nchain"
    );
    let mut bucket = image(5, 0);
    bucket.words(SYSV as usize + 8, &[3]);
    assert!(!bucket.confined(sysv(SYSV), NAMES), "bucket index = nchain");
    let tables = super::SymbolTables {
        symtab: None,
        ..sysv(SYSV)
    };
    assert!(!image(5, 0).confined(tables, NAMES), "no symbol table");
    let tables = super::SymbolTables {
        sysv_hash: None,
        ..sysv(SYSV)
    };
    assert!(!image(5, 0).confined(tables, NAMES), "no hash table");
    assert!(
        !image(5, 0).confined(sysv(0x1ffc), NAMES),
        "a hash table past the image"
    );
    let mut empty = Image::new(0x2000);
    empty.words(SYSV as usize, &[1, 0, 0]);
    assert!(empty.confined(sysv(SYSV), NAMES), "no symbol at all");
    // Symbols the load maps but the file ends before: a short read.
    let tables = super::SymbolTables {
        symtab: Some(0x2000 - 24),
        ..sysv(SYSV)
    };
    assert!(
        !image(5, 0).confined_in(0x3000, tables, NAMES),
        "short read"
    );
    // A chain table past the read cap doubts without reading it.
    let mut huge = Image::new(0x2000);
    huge.words(SYSV as usize, &[1, 1 << 20]);
    assert!(!huge.confined(sysv(SYSV), NAMES), "a table past the cap");
    assert!(huge.largest.get() <= 24 << 17, "{}", huge.largest.get());
}

/// GNU: the last bucket's run ends at the last reachable symbol (end
/// bit), so a bad name at that run's end doubts; a bucket below
/// `symoffset`, a run past the walk cap, or a count past the symbol
/// cap doubts; empty buckets reach nothing.
#[test]
fn learn_prefilter_gnu_names_stay_inside_the_span() {
    // nbuckets 2, symoffset 1, bloom 1: buckets at +24, chain at +32.
    let image = |buckets: [u32; 2], chain: &[u32], names: &[u32]| {
        let mut image = Image::new(0x2000);
        image.words(GNU as usize, &[2, 1, 1, 6, 0, 0, buckets[0], buckets[1]]);
        image.words(GNU as usize + 32, chain);
        image.symbols(SYMTAB as usize, names);
        image
    };
    // Bucket 1 -> symbol 1 (end), bucket 2 -> symbols 2, 3 (end).
    let healthy = image([1, 2], &[1, 0, 1], &[0, 1, 5, 1]);
    assert!(healthy.confined(gnu(GNU), NAMES), "healthy");
    let bad_end = image([1, 2], &[1, 0, 1], &[0, 1, 5, 9]);
    assert!(
        !bad_end.confined(gnu(GNU), NAMES),
        "a bad name at the run's end"
    );
    let bad_first = image([1, 2], &[1, 0, 1], &[0, 9, 5, 1]);
    assert!(
        !bad_first.confined(gnu(GNU), NAMES),
        "a bad name in bucket 1"
    );
    let mut below = image([1, 2], &[1, 0, 1], &[0, 1, 5, 1]);
    below.words(GNU as usize, &[2, 3]);
    assert!(!below.confined(gnu(GNU), NAMES), "a bucket below symoffset");
    // Any nonzero bucket below `symoffset`, not only the last one.
    let mut mixed = image([2, 3], &[1, 0, 0], &[0, 1, 5, 1]);
    mixed.words(GNU as usize, &[2, 3]);
    assert!(!mixed.confined(gnu(GNU), NAMES), "a first bucket below");
    let mut level = image([3, 3], &[1, 0, 0], &[0, 1, 5, 1]);
    level.words(GNU as usize, &[2, 3]);
    assert!(level.confined(gnu(GNU), NAMES), "both at symoffset");
    let empty = image([0, 0], &[], &[9]);
    assert!(
        empty.confined(gnu(GNU), NAMES),
        "empty buckets reach nothing"
    );
    // Both tables present: each is checked, so SysV's wider reach
    // (all four symbols) still sees the bad last name GNU never does.
    let mut both = image([1, 0], &[1], &[0, 1, 5, 9]);
    both.words(SYSV as usize, &[1, 4, 0, 0, 0, 0, 0]);
    let tables = super::SymbolTables {
        sysv_hash: Some(SYSV),
        ..gnu(GNU)
    };
    assert!(!both.confined(tables, NAMES), "the wider table decides");
}

/// The walk and the symbol count are bounded: a run with no end bit
/// within 1024 words, or a count past 1 << 17 symbols, doubts even
/// when every name it would read is inside the span; the twins just
/// inside each bound stay confined.
#[test]
fn learn_prefilter_bounds_the_symbol_walk() {
    let tables = super::SymbolTables {
        symtab: Some(0x10_0000),
        ..gnu(GNU)
    };
    // One bucket starting at `start`; the run's end bit sits on chain
    // index `end` (symbol `end + 1`). Every name is 0 (inside).
    let image = |start: u32, end: usize| {
        let mut image = Image::new(0x10_0000 + (end + 2) * 24);
        image.words(GNU as usize, &[1, 1, 1, 6, 0, 0, start]);
        image.words(GNU as usize + 28 + end * 4, &[1]);
        image
    };
    assert!(
        image(1, 1023).confined(tables, NAMES),
        "the end bit on the cap's last word"
    );
    assert!(
        !image(1, 1024).confined(tables, NAMES),
        "the end bit one word past the cap"
    );
    let cap = 1usize << 17;
    assert!(
        image((cap - 1) as u32, cap - 2).confined(tables, NAMES),
        "exactly the symbol cap"
    );
    let past = image(cap as u32, cap - 1);
    assert!(!past.confined(tables, NAMES), "one symbol past the cap");
    assert!(past.largest.get() <= 24 << 17, "{}", past.largest.get());
}

/// The crafted worst case for the per-symbol check stays linear:
/// 131072 symbols over a 1 MiB span whose only NUL is its last byte
/// cost one step per table word, one per symbol and one for the span
/// (exact spend, counted, not timed). Independent of the meter, the
/// reader returned exactly the tables and symbols once, and the span's
/// iterators yielded each 5-byte window once forward and one byte
/// backward: the symbol walk holds only the span's facts, so a
/// per-symbol rescan cannot be written there (a compile error), and a
/// re-read or an extra pass shows in these counts.
#[test]
fn learn_prefilter_name_check_is_linear_in_symbols() {
    let nchain = 1u32 << 17;
    let symtab = 0x10_0000u64;
    let mut image = Image::new(symtab as usize + nchain as usize * 24);
    image.words(SYSV as usize, &[1, nchain]);
    let mut names = vec![b'a'; 1 << 20];
    *names.last_mut().unwrap() = 0;
    let tables = super::SymbolTables {
        symtab: Some(symtab),
        ..sysv(SYSV)
    };
    assert!(image.confined(tables, &names), "every name ends at the NUL");
    let words = 1 + u64::from(nchain);
    assert_eq!(
        image.spent.get(),
        scopekit_elf::ProofSpend {
            bytes: 8 + words * 4 + u64::from(nchain) * 24,
            steps: words + 1 + u64::from(nchain),
            exhausted: false,
        }
    );
    assert_eq!(image.read.get(), 8 + words * 4 + u64::from(nchain) * 24);
    assert_eq!(image.scanned.get(), (names.len() - 4) as u64 + 1);
}

/// The span step is the first spend: refused, the check doubts before
/// any scan or read. An oversized table doubts at its read cap before
/// spending, so the open's meter is not exhausted by work never done.
#[test]
fn learn_prefilter_span_step_and_caps_come_before_work() {
    let (span, spent) = scopekit_elf::ProofMeter::tallied(|meter| {
        assert!(meter.spend_steps(1 << 20));
        super::name_span::SCANNED.with(|scanned| scanned.set(0));
        super::name_span::NameSpan::scan(NAMES.to_vec(), meter).is_some()
    });
    assert!(!span, "a refused span step doubts");
    assert!(spent.exhausted);
    assert_eq!(
        super::name_span::SCANNED.with(std::cell::Cell::get),
        0,
        "no scan"
    );
    // The read cap is 2^17 symbols of 24 bytes = 786432 words.
    let mut sysv_over = Image::new(0x2000);
    sysv_over.words(SYSV as usize, &[786_433 - 4, 4]);
    let mut gnu_over = Image::new(0x2000);
    gnu_over.words(GNU as usize, &[786_433, 1, 0]);
    let nchain = (1u32 << 17) + 1;
    let mut symbols_over = Image::new(0x9_0000);
    symbols_over.words(SYSV as usize, &[0, nchain]);
    let table = 8 + u64::from(nchain) * 4;
    for (name, case, tables, bytes, steps) in [
        ("SysV table", &sysv_over, sysv(SYSV), 8, 1),
        ("GNU buckets", &gnu_over, gnu(GNU), 16, 1),
        (
            "symbols",
            &symbols_over,
            sysv(SYSV),
            table,
            1 + u64::from(nchain),
        ),
    ] {
        assert!(!case.confined(tables, NAMES), "{name} doubts");
        assert_eq!(
            case.spent.get(),
            scopekit_elf::ProofSpend {
                bytes,
                steps,
                exhausted: false,
            },
            "{name}"
        );
        assert_eq!(case.read.get(), bytes, "{name}");
    }
}

/// Every spend site refuses on the open's shared account before the
/// work it pays for: GNU buckets, the chain word and the symbols, sized
/// so each crosses the 1 << 20 allowance in turn after the span step
/// and a full SysV table (the span step, the first spend, is pinned by
/// `learn_prefilter_span_step_and_caps_come_before_work`). The exact bytes read show where each
/// stopped; the twin spending exactly the allowance stays confined.
#[test]
fn learn_prefilter_doubts_on_a_refused_step() {
    const ALLOWANCE: u64 = 1 << 20;
    let (gnu_at, symtab) = (0x40_0000usize, 0x60_0000u64);
    // SysV: nbucket + nchain = 786432 words, nchain 4, all zero.
    let sysv_words = 786_432u64;
    let image = |gnu_buckets: u64| {
        let mut image = Image::new(symtab as usize + 4 * 24);
        image.words(SYSV as usize, &[(sysv_words - 4) as u32, 4]);
        image.words(gnu_at, &[gnu_buckets as u32, 1, 1, 6, 0, 0, 1]);
        let chain = gnu_at + 24 + gnu_buckets as usize * 4;
        image.words(chain, &[1]);
        image
    };
    let tables = super::SymbolTables {
        symtab: Some(symtab),
        sysv_hash: Some(SYSV),
        gnu_hash: Some(gnu_at as u64),
    };
    // Steps: 1 span + SysV words + GNU buckets + 1 chain + 4 symbols.
    let exact = ALLOWANCE - sysv_words - 6;
    // Bytes: both headers and the SysV table, then GNU buckets, the
    // chain word and the four symbols, as far as each case gets.
    let base = 8 + sysv_words * 4 + 16;
    let fits = image(exact);
    assert!(fits.confined(tables, NAMES), "exactly the allowance");
    assert_eq!(
        fits.spent.get(),
        scopekit_elf::ProofSpend {
            bytes: base + exact * 4 + 4 + 4 * 24,
            steps: ALLOWANCE,
            exhausted: false,
        }
    );
    for (extra, site, bucket_bytes, chain_bytes) in [
        (1, "symbols", true, 4),
        (4, "symbols", true, 4),
        (5, "chain word", true, 0),
        (6, "GNU buckets", false, 0),
    ] {
        let buckets = exact + extra;
        let refused = image(buckets);
        assert!(!refused.confined(tables, NAMES), "{site} refused");
        let bytes = base + if bucket_bytes { buckets * 4 } else { 0 } + chain_bytes;
        assert_eq!(
            (refused.spent.get().bytes, refused.spent.get().exhausted),
            (bytes, true),
            "{site} stops before its work"
        );
    }
}

/// The certain negatives before any table: a core file, and a
/// dynamic object with no `PT_DYNAMIC`, each charge exactly the
/// header bytes they read; their twins doubt.
#[test]
fn learn_prefilter_header_negatives_and_twins() {
    let dir = tempfile::tempdir().unwrap();
    let elf = |e_type: u16, phdr: Option<u32>| {
        let mut bytes = vec![0u8; 64];
        bytes[0..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
        bytes[0x10..0x12].copy_from_slice(&e_type.to_le_bytes());
        if let Some(kind) = phdr {
            bytes[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
            bytes[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
            bytes[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
            let mut entry = [0u8; 56];
            entry[0..4].copy_from_slice(&kind.to_le_bytes());
            // No load maps the dynamic array: doubt (twin of PT_LOAD).
            entry[0x08..0x10].copy_from_slice(&0x1000u64.to_le_bytes());
            entry[0x20..0x28].copy_from_slice(&16u64.to_le_bytes());
            bytes.extend_from_slice(&entry);
        }
        let path = dir.path().join(format!("hdr-{e_type}-{phdr:?}"));
        std::fs::write(&path, &bytes).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let (verdict, spent) = scopekit_elf::ProofMeter::tallied(|meter| {
            super::elf_may_export_entry_points_metered(&file, meter)
        });
        (verdict.unwrap(), spent.bytes)
    };
    assert_eq!(elf(4, None), (false, 64), "a core file");
    assert_eq!(elf(3, None), (true, 64), "no program headers doubts");
    assert_eq!(elf(3, Some(1)), (false, 120), "no PT_DYNAMIC");
    assert_eq!(elf(3, Some(2)), (true, 120), "an unreadable PT_DYNAMIC");
}

/// Devin fix10 F1/F2: the loader maps whole pages and glibc keeps the
/// last `PT_DYNAMIC`, so a real object with a second `PT_DYNAMIC`, or
/// with an extra load whose exact range only touches the first load's
/// end but shares its page, doubts; the unpatched object, and the same
/// extra load on its own page, stay certain negatives. The live loader
/// accepts a second `PT_DYNAMIC` (a provider so patched resolves).
#[test]
fn learn_prefilter_doubts_a_second_dynamic_or_a_shared_page() {
    let dir = tempfile::tempdir().unwrap();
    let verdict = |bytes: &[u8], name: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        super::elf_may_export_entry_points(&std::fs::File::open(&path).unwrap()).unwrap()
    };
    let u64at = |bytes: &[u8], at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let headers = |bytes: &[u8]| {
        let phoff = u64at(bytes, 32) as usize;
        let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
        (0..phnum).map(move |index| phoff + index * 56)
    };
    let kind = |bytes: &[u8], at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    // The first PT_NOTE header becomes the patched one (losing
    // PT_GNU_STACK would ask the loader for an executable stack).
    let spare = |bytes: &[u8]| {
        headers(bytes)
            .find(|at| kind(bytes, *at) == 4)
            .expect("a PT_NOTE header")
    };
    let second_dynamic = |bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        let dynamic = headers(&bytes).find(|at| kind(&bytes, *at) == 2).unwrap();
        let at = spare(&bytes);
        bytes.copy_within(dynamic..dynamic + 56, at);
        bytes
    };
    let extra_load = |bytes: &[u8], lift: u64| {
        let mut bytes = bytes.to_vec();
        let first = headers(&bytes).find(|at| kind(&bytes, *at) == 1).unwrap();
        let end = u64at(&bytes, first + 16) + u64at(&bytes, first + 32);
        assert_ne!(end % 4096, 0, "the first load ends inside a page");
        let at = spare(&bytes);
        let mut entry = [0u8; 56];
        entry[0..4].copy_from_slice(&1u32.to_le_bytes());
        entry[4..8].copy_from_slice(&4u32.to_le_bytes());
        entry[0x08..0x10].copy_from_slice(&end.to_le_bytes());
        entry[0x10..0x18].copy_from_slice(&(end + lift).to_le_bytes());
        entry[0x18..0x20].copy_from_slice(&(end + lift).to_le_bytes());
        entry[0x20..0x28].copy_from_slice(&16u64.to_le_bytes());
        entry[0x28..0x30].copy_from_slice(&16u64.to_le_bytes());
        entry[0x30..0x38].copy_from_slice(&4096u64.to_le_bytes());
        bytes[at..at + 56].copy_from_slice(&entry);
        bytes
    };
    let plain = shared_object(dir.path(), "pageplain", "int unrelated(void){return 1;}\n");
    let provider = shared_object(
        dir.path(),
        "pageprovider",
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    );
    assert!(!verdict(&plain, "plain.so"), "the twin: a certain negative");
    assert!(
        verdict(&second_dynamic(&plain), "plain-2dyn.so"),
        "a second PT_DYNAMIC doubts"
    );
    let twin = second_dynamic(&provider);
    let path = dir.path().join("provider-2dyn.so");
    std::fs::write(&path, &twin).unwrap();
    assert!(
        loader_resolves(&path),
        "the loader accepts a second PT_DYNAMIC"
    );
    assert!(
        verdict(&extra_load(&plain, 0), "plain-touch.so"),
        "exact ranges touch, pages overlap: doubt"
    );
    assert!(
        !verdict(&extra_load(&plain, 0x100_0000), "plain-ownpage.so"),
        "the same load on its own page stays a certain negative"
    );
}

/// A dynamic string table split across two exactly contiguous loads:
/// the loader reads one span, so a file with no entry name in it is
/// a certain negative, not a doubt (a redistributed interpreter with
/// this layout filed a settled refused gap on every open). The base
/// image mirrors the real trigger: `ET_EXEC` with a `RW` first load
/// into a `R` second load; bridging must not depend on permissions.
/// The twins keep plain layouts and still doubt: a memory gap and a
/// skewed file offset at the seam. A delimited entry name past the
/// seam admits (with the negative above, this pins the scan covers
/// the bridged bytes); the mid-word fragment pins the delimiter rule
/// rejects a bare occurrence on those bytes. Fully synthetic bytes:
/// no toolchain dependency.
#[test]
fn learn_prefilter_clears_a_string_table_split_across_contiguous_loads() {
    // The second load's (vaddr, offset); filesz is 0x1000 throughout.
    let image = |second: (u64, u64)| {
        let mut bytes = vec![0u8; 0x3000];
        bytes[0..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
        bytes[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
        bytes[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
        bytes[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        bytes[0x38..0x3a].copy_from_slice(&3u16.to_le_bytes());
        let mut phdr = |at: usize, kind: u32, flags: u32, offset: u64, vaddr: u64, filesz: u64| {
            bytes[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&offset.to_le_bytes());
            bytes[at + 16..at + 24].copy_from_slice(&vaddr.to_le_bytes());
            bytes[at + 32..at + 40].copy_from_slice(&filesz.to_le_bytes());
            bytes[at + 40..at + 48].copy_from_slice(&filesz.to_le_bytes());
            bytes[at + 48..at + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        phdr(0x40, 1, 6, 0x1000, 0x1000, 0x1000);
        phdr(0x40 + 56, 1, 4, second.1, second.0, 0x1000);
        phdr(0x40 + 112, 2, 4, 0x1000, 0x1000, 96);
        let mut dyn_entry = |at: usize, tag: i64, value: u64| {
            bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        };
        dyn_entry(0x1000, 6, 0x2100);
        dyn_entry(0x1010, 5, 0x1c00);
        dyn_entry(0x1020, 10, 0x800);
        dyn_entry(0x1030, 0x6fff_fef5, 0x2200);
        dyn_entry(0x1040, 11, 24);
        dyn_entry(0x1050, 0, 0);
        // The declared span across the seam: ordinary names plus a
        // mid-word entry-name fragment no trailing delimiter
        // completes, NUL-terminated at its end.
        let span = b"\x00libc.so.6\x00xxC_GetFunctionListyy\x00unrelated\x00";
        bytes[0x1c00..0x1c00 + span.len()].copy_from_slice(span);
        bytes[0x23ff] = 0;
        // A GNU hash with one zero bucket: no symbol is reachable.
        bytes[0x2200..0x2204].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x2204..0x2208].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x2208..0x220c].copy_from_slice(&1u32.to_le_bytes());
        bytes
    };
    let dir = tempfile::tempdir().unwrap();
    let verdict = |bytes: &[u8], name: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        super::elf_may_export_entry_points(&std::fs::File::open(&path).unwrap()).unwrap()
    };
    assert!(
        !verdict(&image((0x2000, 0x2000)), "split.so"),
        "contiguous loads carry the span: a certain negative"
    );
    // The same span as a shared object with uniform permissions also
    // clears: neither the object type nor the seam's permissions
    // change the verdict.
    let mut shared = image((0x2000, 0x2000));
    shared[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
    shared[0x44..0x48].copy_from_slice(&4u32.to_le_bytes());
    assert!(
        !verdict(&shared, "split-dyn.so"),
        "the ET_DYN uniform-permission shape clears too"
    );
    assert!(
        verdict(&image((0x3000, 0x2000)), "split-gap.so"),
        "a memory gap at the seam doubts"
    );
    assert!(
        verdict(&image((0x2000, 0x3000)), "split-skew.so"),
        "a skewed file offset at the seam doubts"
    );
    // A delimited entry name past the seam (file 0x2100, past the
    // 0x2000 file seam) admits: with the negative above sharing the
    // layout, the pair pins the scan covers the bridged bytes rather
    // than doubting on translation or reading short.
    let mut past = image((0x2000, 0x2000));
    past[0x2100..0x2100 + 18].copy_from_slice(b"C_GetFunctionList\x00");
    assert!(
        verdict(&past, "split-past-seam-name.so"),
        "a delimited name past the seam admits"
    );
}

/// NSS hands out its tables under names of its own. A library that has only
/// such a getter is a provider when it is opened, as it is for a scan.
#[test]
fn learn_a_library_with_only_an_nss_getter_is_a_provider() {
    let dir = tempfile::tempdir().unwrap();
    let mut number = 0;
    let mut is_provider = |body: &str| {
        number += 1;
        let name = format!("nss{number}");
        shared_object(dir.path(), &name, body);
        let file = std::fs::File::open(dir.path().join(format!("lib{name}.so"))).unwrap();
        super::check_elf_provider(&file).unwrap()
    };
    for getter in [
        "NSC_GetFunctionList",
        "NSC_GetInterfaceList",
        "NSC_GetInterface",
        "FC_GetFunctionList",
        "FC_GetInterfaceList",
        "FC_GetInterface",
    ] {
        let body = format!("unsigned long {getter}(void) {{ return 5; }}\n");
        assert!(is_provider(&body), "{getter}");
    }
    // Another prefix can stand for a function with other arguments.
    assert!(!is_provider(
        "int log_C_GetFunctionList(void) { return 5; }\n"
    ));
    // It has PKCS#11 functions, but hands out no table.
    assert!(!is_provider("int NSC_Sign(void) { return 5; }\n"));
}
