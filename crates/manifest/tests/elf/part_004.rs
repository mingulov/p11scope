
#[test]
fn bounded_exports_writer_thread_racing_read_stays_bounded() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let d = tmp("elf-bounded-race");
    let provider = cc_so(&d, "provider", provider_source());
    // A writer thread hammers the length for the whole query; the
    // exact interleaving is scheduling, but every outcome completes
    // on bounded retention with a named gap or a sound proof.
    let done = Arc::new(AtomicBool::new(false));
    let iterations = Arc::new(AtomicUsize::new(0));
    let writer = {
        let done = Arc::clone(&done);
        let iterations = Arc::clone(&iterations);
        let handle = std::fs::OpenOptions::new()
            .write(true)
            .open(&provider)
            .unwrap();
        std::thread::spawn(move || {
            let mut big = false;
            while !done.load(Ordering::Relaxed) {
                big = !big;
                let len = if big {
                    50 * 1024 * 1024 * 1024
                } else {
                    51 * 1024 * 1024 * 1024
                };
                if handle.set_len(len).is_err() {
                    break;
                }
                iterations.fetch_add(1, Ordering::Relaxed);
            }
        })
    };
    // Wait until the writer is hot: the read must overlap live
    // hammering (a 15 KiB read otherwise finishes before thread
    // startup and the race never happens). From here the file only
    // ever reads 50+ GiB, so the capped read deterministically hits
    // over-cap and proves the held prefix.
    while iterations.load(Ordering::Relaxed) < 50 {
        std::thread::yield_now();
    }
    let file = std::fs::File::open(&provider).unwrap();
    let wanted = ["C_GetFunctionList"];
    let outcome = metered(|m| exports_matching_bounded(&file, &wanted, m));
    done.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    match outcome {
        Ok((exports, _)) => assert_eq!(exports.len(), 1, "a sound prefix proof finds the export"),
        Err(error) => assert!(
            error.contains("changed during read"),
            "a torn read names itself: {error}"
        ),
    }
}

#[test]
fn snapshot_read_capped_declines_past_the_cap_with_an_exact_envelope() {
    // Launch's whole-read shape: under the cap the snapshot parses
    // whole; past it — statically huge or grown — the read declines
    // after exactly cap + 1 bytes, never sizing from stat.
    const CAP: u64 = 256 * 1024 * 1024;
    let d = tmp("elf-read-capped");
    let provider = cc_so(&d, "provider", provider_source());
    let small_len = std::fs::metadata(&provider).unwrap().len();
    assert!(small_len < CAP);
    let file = std::fs::File::open(&provider).unwrap();
    assert!(
        ElfSnapshot::read_capped(&file, CAP).unwrap().is_some(),
        "under-cap files snapshot whole"
    );
    drop(file);
    // The cap edge admits exactly: a file of exactly `cap` bytes
    // reads whole, one byte past declines.
    let file = std::fs::File::open(&provider).unwrap();
    assert!(
        ElfSnapshot::read_capped(&file, small_len)
            .unwrap()
            .is_some(),
        "a file of exactly the cap reads whole"
    );
    assert!(
        ElfSnapshot::read_capped(&file, small_len - 1)
            .unwrap()
            .is_none(),
        "one byte past the cap declines"
    );
    drop(file);
    for grown in [300 * 1024 * 1024u64, 50 * 1024 * 1024 * 1024u64] {
        std::fs::OpenOptions::new()
            .write(true)
            .open(&provider)
            .unwrap()
            .set_len(grown)
            .unwrap();
        let file = std::fs::File::open(&provider).unwrap();
        assert!(
            ElfSnapshot::read_capped(&file, CAP).unwrap().is_none(),
            "a {grown}-byte file declines"
        );
        let max_end = std::cell::Cell::new(0u64);
        let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
            max_end.set(max_end.get().max(offset + bytes.len() as u64));
            file.read_at(bytes, offset)
        };
        assert!(
            ElfSnapshot::read_capped_with_reader(&file, &mut reader, CAP)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            max_end.get(),
            CAP + 1,
            "the decline moves exactly cap + 1 bytes for a {grown}-byte file"
        );
    }
}

#[test]
fn sectionless_static_exports_are_an_authoritative_skip() {
    // A sectionless file without a dynamic segment has no dynamic
    // exports by construction: the empty exports walk is a certain
    // negative, not doubt. The defined-symbol walk still doubts
    // (its view is purely section-driven), and a sectionless file
    // WITH a dynamic segment still doubts everywhere (segment-side
    // exports may hide from the section-driven walk).
    fn put16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn has_dynamic_segment(bytes: &[u8]) -> bool {
        let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
        let phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
        (0..phnum).any(|index| {
            let at = phoff + index * phentsize;
            u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) == 2
        })
    }
    let d = tmp("elf-sectionless-authority");
    // Hand-built static executable: one PT_LOAD, no dynamic
    // segment, no section table (shoff/shnum zero-filled).
    let mut bytes = vec![0u8; 0x110];
    bytes[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    put16(&mut bytes, 16, 2);
    put16(&mut bytes, 18, 62);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 32, 64);
    put16(&mut bytes, 52, 64);
    put16(&mut bytes, 54, 56);
    put16(&mut bytes, 56, 1);
    put32(&mut bytes, 64, 1);
    put32(&mut bytes, 68, 5);
    for (at, value) in [
        (72, 0u64),
        (80, 0x400_000),
        (88, 0x400_000),
        (96, 0x110),
        (104, 0x110),
        (112, 0x1000),
    ] {
        put64(&mut bytes, at, value);
    }
    assert!(!has_dynamic_segment(&bytes), "the fixture is static");
    let path = d.join("static-sectionless");
    std::fs::write(&path, &bytes).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let wanted = ["C_GetFunctionList"];
    let (exports, authoritative) =
        metered(|m| exports_matching_bounded(&file, &wanted, m)).unwrap();
    assert!(exports.is_empty());
    assert!(
        authoritative,
        "a static sectionless file proves its exports negative"
    );
    let (missing, authoritative) =
        metered(|m| symbol_file_offset_bounded(&file, "entry_point", m)).unwrap();
    assert_eq!(missing, None);
    assert!(
        !authoritative,
        "the defined-symbol walk doubts sectionless files"
    );
    // Dynamic twin: the same shape with a dynamic segment doubts
    // everywhere.
    let provider = cc_so(&d, "provider", provider_source());
    let mut bytes = std::fs::read(&provider).unwrap();
    assert!(has_dynamic_segment(&bytes), "the provider is dynamic");
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let path = d.join("dynamic-sectionless.so");
    std::fs::write(&path, &bytes).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let (exports, authoritative) =
        metered(|m| exports_matching_bounded(&file, &wanted, m)).unwrap();
    assert!(exports.is_empty());
    assert!(
        !authoritative,
        "a dynamic sectionless file proves no exports negative"
    );
    let (missing, authoritative) =
        metered(|m| symbol_file_offset_bounded(&file, "C_GetFunctionList", m)).unwrap();
    assert_eq!(missing, None);
    assert!(
        !authoritative,
        "the defined-symbol walk doubts sectionless files"
    );
}

/// The loader resolves an export through the dynamic segment while
/// the section-driven walk looks at an emptied or truncated section
/// table: the miss doubts instead of clearing as a negative.
fn still_exports(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let name = std::ffi::CString::new("C_GetFunctionList").unwrap();
    // SAFETY: a private fixture path, `RTLD_NOW` resolution, closed
    // before return; only the symbol's presence is read.
    unsafe {
        let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        assert!(!handle.is_null(), "the fixture loads");
        let symbol = libc::dlsym(handle, name.as_ptr());
        let found = !symbol.is_null();
        libc::dlclose(handle);
        found
    }
}

#[test]
fn decoy_dynsym_section_doubts_while_the_loader_exports() {
    let d = tmp("elf-decoy-dynsym");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let (start, size, _) = section_table(&original);
    let index = section_index(&original, elf::SHT_DYNSYM).expect("fixture has a dynsym");
    let entry = start + index * size;
    // Empty and one-entry section tables over the live runtime
    // table: the walk is blind but the loader resolves, so the
    // answer doubts instead of caching a negative.
    for (name, sh_size) in [("empty", 0u64), ("truncated", 24u64)] {
        let mut decoy = original.clone();
        decoy[entry + 32..entry + 40].copy_from_slice(&sh_size.to_le_bytes());
        let path = d.join(format!("decoy-{name}.so"));
        std::fs::write(&path, &decoy).unwrap();
        assert!(still_exports(&path), "the {name} file still exports");
        let file = std::fs::File::open(&path).unwrap();
        let (exports, authoritative) =
            metered(|m| exports_matching_bounded(&file, &["C_GetFunctionList"], m)).unwrap();
        assert!(exports.is_empty(), "the section walk is blind");
        assert!(
            !authoritative,
            "a {name} section table over a live runtime table doubts"
        );
    }
}

fn raw_scan_oracle(path: &Path, wanted: &[&str]) -> Result<RawScanElfFacts, String> {
    let file = scopekit_heldfile::open_object(path).unwrap();
    let snapshot = ElfSnapshot::read(&file)?;
    metered(|m| snapshot.raw_scan_facts(wanted, &p11scope_manifest::validate::INTERFACE_GETTER_NAMES, m))
}

/// The raw-scan fast path must equal the whole-file snapshot oracle
/// exactly — same facts struct (ranges, exports, witnesses, charges)
/// or byte-identical errors. Any fast-path doubt falls back to the
/// contiguous read, so a mismatch is a mirror bug, never a verdict.
fn assert_raw_scan_matches_oracle(path: &Path, wanted: &[&str]) {
    let file = scopekit_heldfile::open_object(path).unwrap();
    let seen = metered(|m| read_raw_scan_facts_bounded(&file, wanted, &p11scope_manifest::validate::INTERFACE_GETTER_NAMES, u64::MAX, m));
    match (raw_scan_oracle(path, wanted), seen) {
        (Ok(expected), Ok(seen)) => {
            assert_eq!(seen, expected, "facts for {}", path.display())
        }
        (Err(expected), Err(seen)) => {
            assert_eq!(seen, expected, "error for {}", path.display())
        }
        (expected, seen) => panic!(
            "oracle/fast-path disposition differs for {}: {expected:?} vs {seen:?}",
            path.display()
        ),
    }
}

#[test]
fn raw_scan_fast_path_matches_snapshot_on_provider_and_system_objects() {
    let d = tmp("elf-raw-scan-oracle");
    let provider = cc_so(&d, "provider", provider_source());
    assert_raw_scan_matches_oracle(&provider, REGISTRY);
    let exe = cc_exe(&d, "tool", "int main(void){return 0;}\n");
    assert_raw_scan_matches_oracle(&exe, REGISTRY);

    let ilp32 = d.join("provider32.so");
    let ok = Command::new("gcc")
        .args(["-m32", "-shared", "-fPIC", "-o"])
        .arg(&ilp32)
        .arg("-x")
        .arg("c")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(provider_source().as_bytes())?;
            child.wait()
        })
        .map(|status| status.success())
        .unwrap_or(false);
    assert!(ok, "the W7 test environment requires gcc -m32");
    let file = scopekit_heldfile::open_object(&ilp32).unwrap();
    let facts = metered(|m| read_raw_scan_facts_bounded(&file, REGISTRY, &p11scope_manifest::validate::INTERFACE_GETTER_NAMES, u64::MAX, m)).unwrap();
    assert_eq!(facts.abi, ElfAbi::Ilp32);
    assert_raw_scan_matches_oracle(&ilp32, REGISTRY);

    assert_raw_scan_matches_oracle(Path::new("/bin/sh"), REGISTRY);
    assert_raw_scan_matches_oracle(Path::new("/bin/true"), REGISTRY);

    let mut saw_libc = false;
    for candidate in [
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
        "/usr/lib/libc.so.6",
    ] {
        if !Path::new(candidate).exists() {
            continue;
        }
        saw_libc = true;
        assert_raw_scan_matches_oracle(Path::new(candidate), &["malloc", "printf", "calloc"]);
    }
    assert!(saw_libc, "the test environment must provide a libc");

    for optional in [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so",
    ] {
        if !Path::new(optional).exists() {
            eprintln!("SKIP: {optional} not installed");
            continue;
        }
        assert_raw_scan_matches_oracle(Path::new(optional), REGISTRY);
    }
}

#[test]
fn raw_scan_fast_path_reads_tables_not_files() {
    // A 20 MiB file with small tables: the fast path moves the
    // tables (kilobytes), never the file. Fails on the whole-read
    // path, which retains all 20 MiB.
    let d = tmp("elf-raw-scan-byte-count");
    let provider = cc_so(&d, "provider", provider_source());
    let mut bytes = std::fs::read(&provider).unwrap();
    bytes.extend_from_slice(&vec![0u8; 20 * 1024 * 1024]);
    let path = d.join("padded.so");
    std::fs::write(&path, &bytes).unwrap();
    let expected = raw_scan_oracle(&provider, REGISTRY).unwrap();
    assert_eq!(
        raw_scan_oracle(&path, REGISTRY).unwrap(),
        expected,
        "trailing zeros are provably irrelevant"
    );
    let file = scopekit_heldfile::open_object(&path).unwrap();
    let mut moved = 0u64;
    let seen = metered(|m| {
        read_raw_scan_facts_bounded_with_reader(
            &file,
            REGISTRY, &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            |file, buf, offset| {
                let read = file.read_at(buf, offset)?;
                moved = moved.saturating_add(read as u64);
                Ok(read)
            },
            m,
        )
    })
    .unwrap();
    assert_eq!(seen, expected);
    assert!(
        moved < 1024 * 1024,
        "moved {moved} of {}: tables, not the file",
        bytes.len()
    );
}

fn many_exports_source(count: usize) -> String {
    (0..count)
        .map(|i| format!("void fix4_export_{i:05}(void){{}}\n"))
        .collect()
}

fn many_exports_wanted(count: usize) -> Vec<String> {
    (0..count).map(|i| format!("fix4_export_{i:05}")).collect()
}

/// The controller's 8192-shape through both whole-file export APIs:
/// every distinct export comes back, never a capped prefix.
fn assert_all_distinct_exports_returned(path: &Path, count: usize) {
    let wanted = many_exports_wanted(count);
    let borrowed: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let file = scopekit_heldfile::open_object(path).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    let mut index = snapshot.exports_matching(&borrowed).unwrap();
    index.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let names: Vec<&str> = index.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, borrowed, "snapshot API returns all {count}");
    let file = scopekit_heldfile::open_object(path).unwrap();
    let mut direct = scopekit_elf::exports_matching(&file, &borrowed).unwrap();
    direct.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(direct, index, "file API agrees with the snapshot API");
}

#[test]
fn exports_matching_returns_all_8192_distinct_exports() {
    let d = tmp("elf-exports-8192");
    let provider = cc_so(&d, "many8192", &many_exports_source(8192));
    assert_all_distinct_exports_returned(&provider, 8192);
}

#[test]
fn exports_matching_returns_all_16384_distinct_exports() {
    let d = tmp("elf-exports-16384");
    let provider = cc_so(&d, "many16384", &many_exports_source(16384));
    assert_all_distinct_exports_returned(&provider, 16384);
}

/// Duplicate one dynsym definition over the table tail: `copies`
/// extra twins of the first definition, so the name matches
/// `copies + 1` times. Returns the duplicated name.
fn duplicate_dynsym_tail(path: &Path, copies: usize) -> String {
    let mut bytes = std::fs::read(path).unwrap();
    let (shoff, entsize, count) = section_table(&bytes);
    let mut dynsym_at = None;
    for index in 0..count {
        let at = shoff + index * entsize;
        let kind = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
        if kind == elf::SHT_DYNSYM {
            dynsym_at = Some(at);
            break;
        }
    }
    let at = dynsym_at.expect("fixture carries .dynsym");
    let off = u64::from_le_bytes(bytes[at + 24..at + 32].try_into().unwrap()) as usize;
    let size = u64::from_le_bytes(bytes[at + 32..at + 40].try_into().unwrap()) as usize;
    let entries = size / 24;
    assert!(entries > copies + 1, "dynsym holds the flood");
    // First true definition (entry 0 is the null symbol; imports,
    // absolute markers, and mapping symbols never match the walk).
    let mut donor = None;
    for index in 1..entries {
        let entry = off + index * 24;
        let shndx = u16::from_le_bytes(bytes[entry + 6..entry + 8].try_into().unwrap());
        let kind = bytes[entry + 4] & 0xf;
        let defined = shndx != elf::SHN_UNDEF
            && (shndx < elf::SHN_LORESERVE || shndx == elf::SHN_XINDEX)
            && (kind == elf::STT_FUNC || kind == elf::STT_OBJECT);
        if defined {
            donor = Some(entry);
            break;
        }
    }
    let donor = donor.expect("fixture defines a symbol");
    let name_off = u32::from_le_bytes(bytes[donor..donor + 4].try_into().unwrap()) as usize;
    let link = u32::from_le_bytes(bytes[at + 40..at + 44].try_into().unwrap()) as usize;
    let str_at = shoff + link * entsize;
    let str_off = u64::from_le_bytes(bytes[str_at + 24..str_at + 32].try_into().unwrap()) as usize;
    let name_end = bytes[str_off + name_off..]
        .iter()
        .position(|byte| *byte == 0)
        .unwrap();
    let name = String::from_utf8(bytes[str_off + name_off..str_off + name_off + name_end].to_vec())
        .unwrap();
    let donor_bytes = bytes[donor..donor + 24].to_vec();
    for index in 0..copies {
        let at = off + (entries - 1 - index) * 24;
        bytes[at..at + 24].copy_from_slice(&donor_bytes);
    }
    std::fs::write(path, &bytes).unwrap();
    name
}

const DUPLICATE_FLOOD_REFUSAL: &str =
    "duplicate export flood past the per-name bound; exports unproven";
const FUNCTION_STARTS_FLOOD_REFUSAL: &str = "function starts past the bound; starts unproven";

#[test]
fn exports_matching_refuses_duplicate_floods_loudly() {
    // Twenty twins of one name: every export API refuses with the
    // named reason — never a silent capped prefix.
    let d = tmp("elf-exports-flood");
    let provider = cc_so(&d, "donor64", &many_exports_source(64));
    let path = d.join("flood.so");
    std::fs::copy(&provider, &path).unwrap();
    let name = duplicate_dynsym_tail(&path, 19);
    let wanted = [&*name];
    let file = scopekit_heldfile::open_object(&path).unwrap();
    assert_eq!(
        scopekit_elf::exports_matching(&file, &wanted).unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL
    );
    let file = scopekit_heldfile::open_object(&path).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    assert_eq!(
        snapshot.exports_matching(&wanted).unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL
    );
    let file = scopekit_heldfile::open_object(&path).unwrap();
    assert_eq!(
        metered(|m| scopekit_elf::exports_matching_bounded(&file, &wanted, m))
            .unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL
    );
}

#[test]
fn raw_scan_fallback_matches_oracle_on_corrupt_and_truncated_tables() {
    // Every mutant the fast path cannot hold whole — corrupt
    // headers, truncations, sizes no parser accepts, links no
    // strings parse resolves — falls back to the contiguous read:
    // same facts or byte-identical errors, never a third verdict.
    let d = tmp("elf-raw-scan-fallback");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let mut mutants: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut bad_magic = original.clone();
    bad_magic[0] = 0;
    mutants.push(("bad-magic", bad_magic));
    // Sections with no resolvable name table: both paths walk
    // with empty names (the contiguous parse does not refuse), so
    // this pins oracle equivalence, not the fast path's decline.
    // The fast path still declines before walking nameless — see
    // the shstrtab fetch arm — as defense in depth.
    let mut no_shstrndx = original.clone();
    no_shstrndx[62..64].copy_from_slice(&0u16.to_le_bytes());
    mutants.push(("shstrndx-zero", no_shstrndx));
    for cut in [64, 512, 4096, original.len() / 2, original.len() - 100] {
        mutants.push(("truncated", original[..cut.min(original.len())].to_vec()));
    }
    // A dynamic-symbol size that is not a whole number of entries:
    // the contiguous parse refuses, so the fast path must decline.
    let mut sized = original.clone();
    if let Some((entry, _)) = section_offset_mut(&mut sized, elf::SHT_DYNSYM) {
        let at = entry + 32;
        let size = u64::from_le_bytes(sized[at..at + 8].try_into().unwrap());
        sized[at..at + 8].copy_from_slice(&(size + 1).to_le_bytes());
        mutants.push(("dynsym-size-plus-one", sized));
    }
    // A dynamic-symbol table linked to a non-string table: the
    // contiguous strings parse refuses, so the fast path declines.
    {
        let (shoff, entsize, count) = section_table(&original);
        let mut bytes = original.clone();
        for index in 0..count {
            let at = shoff + index * entsize;
            let kind = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
            if kind == elf::SHT_DYNSYM {
                bytes[at + 40..at + 44]
                    .copy_from_slice(&u32::try_from(index).unwrap().to_le_bytes());
                break;
            }
        }
        mutants.push(("dynsym-link-to-self", bytes));
    }
    assert_eq!(
        mutants.len(),
        9,
        "the provider fixture must carry the mutated tables"
    );
    for (name, bytes) in &mutants {
        let path = d.join(format!("mutant-{name}"));
        std::fs::write(&path, bytes).unwrap();
        assert_raw_scan_matches_oracle(&path, REGISTRY);
    }
    // A name duplicated within the per-name bound parses on both
    // paths with every twin kept; one past it refuses identically.
    // The wanted list names the flood: otherwise the walk never
    // matches it and the mutant exercises nothing.
    let donor64 = cc_so(&d, "donor64", &many_exports_source(64));
    for (copies, tag) in [(15, "flood-16-kept"), (16, "flood-17-refused")] {
        let path = d.join(format!("mutant-{tag}"));
        std::fs::copy(&donor64, &path).unwrap();
        let name = duplicate_dynsym_tail(&path, copies);
        let wanted = [&*name];
        assert_raw_scan_matches_oracle(&path, &wanted);
        let file = scopekit_heldfile::open_object(&path).unwrap();
        let seen = metered(|m| read_raw_scan_facts_bounded(&file, &wanted, &p11scope_manifest::validate::INTERFACE_GETTER_NAMES, u64::MAX, m));
        if copies == 15 {
            assert_eq!(seen.unwrap().exports.len(), 16, "16 twins kept");
        } else {
            assert_eq!(seen.unwrap_err(), DUPLICATE_FLOOD_REFUSAL);
        }
    }
}
