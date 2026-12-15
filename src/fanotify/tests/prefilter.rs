//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
}

impl Image {
    fn new(len: usize) -> Self {
        Self {
            image: vec![0; len],
            largest: std::cell::Cell::new(0),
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
        let loader =
            p11scope_manifest::elf::LoaderView::new(vec![p11scope_manifest::elf::LoadSegment {
                vaddr: 0,
                offset: 0,
                filesz: load,
                memsz: load,
                executable: false,
            }]);
        let file = tempfile::tempfile().unwrap();
        let mut reader = |_: &std::fs::File, bytes: &mut [u8], offset: u64| {
            self.largest.set(self.largest.get().max(bytes.len()));
            let rest = self.image.get(offset as usize..).unwrap_or(&[]);
            let len = bytes.len().min(rest.len());
            bytes[..len].copy_from_slice(&rest[..len]);
            Ok(len)
        };
        super::names_confined(&file, &mut reader, &loader, tables, names).unwrap()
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
        !image(9, 0).confined(sysv(SYSV), NAMES),
        "last past the span"
    );
    assert!(!image(6, 0).confined(sysv(SYSV), b"\0foo\0bar"), "no NUL");
    assert!(
        !image(5, 3).confined(sysv(SYSV), NAMES),
        "chain index = nchain"
    );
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
        image(1, 1000).confined(tables, NAMES),
        "a run inside the cap"
    );
    assert!(
        !image(1, 1050).confined(tables, NAMES),
        "a run past the cap"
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
