//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fanotify learn-drain tests (events).
use super::*;

/// The operator off switch disables learning only for exactly
/// `P11SCOPE_DISABLE_FILE_LEARNING=1`; unset and every other value
/// keep the default (learning on).
#[test]
fn file_learning_off_switch_requires_exact_one() {
    assert_eq!(
        super::DISABLE_FILE_LEARNING_ENV,
        "P11SCOPE_DISABLE_FILE_LEARNING"
    );
    assert!(super::file_learning_disabled(Some("1")));
    assert!(!super::file_learning_disabled(None));
    assert!(!super::file_learning_disabled(Some("")));
    assert!(!super::file_learning_disabled(Some("0")));
    assert!(!super::file_learning_disabled(Some("true")));
    assert!(!super::file_learning_disabled(Some(" 1")));
}
/// The mount-namespace scope gap fires only when both namespace
/// links read and differ; an unreadable link (an unprivileged
/// observer cannot read `/proc/1/ns/mnt`) never files a false gap.
#[test]
fn mount_namespace_gap_requires_two_readable_different_links() {
    assert!(super::mount_namespaces_differ(
        Some("mnt:[4026532000]"),
        Some("mnt:[4026531832]"),
    ));
    assert!(!super::mount_namespaces_differ(
        Some("mnt:[4026531832]"),
        Some("mnt:[4026531832]"),
    ));
    assert!(!super::mount_namespaces_differ(
        None,
        Some("mnt:[4026531832]"),
    ));
    assert!(!super::mount_namespaces_differ(
        Some("mnt:[4026532000]"),
        None,
    ));
    assert!(!super::mount_namespaces_differ(None, None));
}
/// A non-ELF open drains and closes: the classifier says no, the file
/// is recorded by identity only, and the second sighting needs no
/// check. The cache retains no path (privacy twin).
#[test]
fn learn_fd_event_closes_non_elf_without_naming_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, b"not an elf file at all").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    assert!(!super::check_elf_provider(&file).unwrap());
    let generation = super::file_generation(&file).unwrap();
    let mut cache = super::LearnCache::new();
    assert!(cache.needs_check(generation));
    cache.note_decided(generation, false);
    assert!(
        !cache.needs_check(generation),
        "each file generation is checked once: {generation:?}"
    );
    assert_eq!(cache.decided_provider(generation), Some(false));
    assert!(
        !format!("{cache:?}").contains("notes"),
        "a negative entry must not retain the path: {cache:?}"
    );
}
/// An ELF without PKCS#11 entry points goes to the negative set
/// silently: no candidate, no display path, no gap.
#[test]
fn learn_elf_without_entry_points_goes_negative_silently() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("plain.c");
    let so = dir.path().join("libplain.so");
    std::fs::write(&c, "int unrelated(void){return 1;}\n").unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let file = std::fs::File::open(&so).unwrap();
    assert!(!super::check_elf_provider(&file).unwrap());
    let (dev, ino) = super::file_identity(&file).unwrap();
    assert_ne!((dev, ino), (0, 0));
}
/// A provider-positive fd reports its readlink display path and the
/// loading program's exe; the held fd stays open for the pin worker.
#[test]
fn learn_provider_fd_reports_display_path_and_loader() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("vendor.c");
    let so = dir.path().join("libvendor.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let file = std::fs::File::open(&so).unwrap();
    assert!(
        super::check_elf_provider(&file).unwrap(),
        "the entry-point export proves a provider"
    );
    let display = super::display_path_for(&file).unwrap();
    assert!(
        display.ends_with("libvendor.so"),
        "display is the readlink path: {display}"
    );
    let (exe, reason) = super::resolve_loader_exe(std::process::id());
    let own = std::fs::read_link("/proc/self/exe")
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(exe.as_deref(), Some(own.as_str()));
    assert_eq!(reason, None);
    // The held fd is still open: the pin worker opens /proc/self/fd/N.
    let reopened = std::fs::File::open(format!("/proc/self/fd/{}", file.as_raw_fd()));
    assert!(reopened.is_ok());
}
/// A fifo answers `not a provider` without blocking: the drain must
/// never pread a non-regular file (a blocking fifo read would wedge
/// the single drain thread).
#[test]
fn learn_fifo_is_a_fast_certain_negative() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("pipe");
    let path = std::ffi::CString::new(fifo.to_string_lossy().into_owned()).unwrap();
    // SAFETY: mkfifo on an owned path; mode bits only.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o644) }, 0);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fifo)
        .unwrap();
    assert!(!super::check_elf_provider(&file).unwrap());
}
/// An unidentifiable file is an error, never a cached negative: the
/// drain retries it on the next open instead of missing a file that
/// was mid-write at first sight.
#[test]
fn learn_unidentifiable_file_is_uncached() {
    let dir = tempfile::tempdir().unwrap();
    let broken = dir.path().join("broken.so");
    std::fs::write(&broken, [0x7fu8, b'E', b'L', b'F', 2, 1, 1, 0]).unwrap();
    let file = std::fs::File::open(&broken).unwrap();
    assert!(super::check_elf_provider(&file).is_err());
}
/// A partial proof is doubt, never a negative: a dynamic file
/// whose section table is stripped still carries a dynamic
/// segment the section-driven walk cannot see, so its empty
/// exports answer retries instead of caching `not a provider`.
#[test]
fn learn_partial_proof_is_doubt_never_a_negative() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("vendor.c");
    let so = dir.path().join("libvendor.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let mut bytes = std::fs::read(&so).unwrap();
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let stripped = dir.path().join("libstripped.so");
    std::fs::write(&stripped, &bytes).unwrap();
    let file = std::fs::File::open(&stripped).unwrap();
    let error = super::check_elf_provider(&file)
        .expect_err("a section-less dynamic file proves no negative: the walk cannot see it");
    assert!(
        error.contains("unproven"),
        "the doubt names its reason: {error}"
    );
}
/// Fifty gibibytes of sparse file with a provider header prove on
/// bounded memory: the drain retains one capped prefix, finds the
/// real export in it, and never grows a whole-file buffer.
#[test]
fn learn_fifty_gigabyte_prefix_proves_on_bounded_memory() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("vendor.c");
    let so = dir.path().join("libvendor.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let bytes = std::fs::read(&so).unwrap();
    let grown = dir.path().join("libgrown.so");
    std::fs::write(&grown, &bytes).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&grown)
        .unwrap();
    file.set_len(50 * 1024 * 1024 * 1024).unwrap();
    drop(file);
    let file = std::fs::File::open(&grown).unwrap();
    assert!(
        super::check_elf_provider(&file).unwrap(),
        "the fifty-gigabyte prefix proves the real export"
    );
}
/// Fifty gibibytes of magic over zeros refuse without retention:
/// the header probe rules the format before any prefix read.
#[test]
fn learn_fifty_gigabyte_magic_only_refuses_fast() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("magic-only.so");
    std::fs::write(&path, [0x7fu8, b'E', b'L', b'F', 0, 0, 0, 0]).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(50 * 1024 * 1024 * 1024).unwrap();
    drop(file);
    let file = std::fs::File::open(&path).unwrap();
    let error =
        super::check_elf_provider(&file).expect_err("magic over zeros is not an ELF object");
    assert!(
        error.contains("not parseable") || error.contains("identify failed"),
        "the refusal names the format: {error}"
    );
}
/// The entry-point pre-filter agrees with the full parse: providers
/// pass, plain ELFs refuse, and anything doubtful fails open to the
/// full authoritative check.
#[test]
fn learn_prefilter_admits_only_possible_providers() {
    let dir = tempfile::tempdir().unwrap();
    let build = |name: &str, body: &str| {
        let c = dir.path().join(format!("{name}.c"));
        let so = dir.path().join(format!("lib{name}.so"));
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
        std::fs::File::open(&so).unwrap()
    };
    let provider = build(
        "prefilter_vendor",
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    );
    assert!(super::elf_may_export_entry_points(&provider).unwrap());
    let plain = build("prefilter_plain", "int unrelated(void){return 1;}\n");
    assert!(!super::elf_may_export_entry_points(&plain).unwrap());
    let truncated = dir.path().join("truncated.so");
    std::fs::write(&truncated, [0x7fu8, b'E', b'L', b'F', 2, 1, 1, 0]).unwrap();
    let file = std::fs::File::open(&truncated).unwrap();
    assert!(super::elf_may_export_entry_points(&file).unwrap());
}
/// Savant 1 / Devin F1: the pre-filter's certain negative holds only
/// over the bytes the loader reads, so its string-table read goes
/// through the one loader view. A non-provider stays a certain
/// negative, while an overlapping load over the string table, a
/// dynamic array the loader reads elsewhere, or a string range
/// crossing its load's edge each doubt (the full parse decides).
#[test]
fn learn_prefilter_doubts_every_unplain_loader_translation() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("plainview.c");
    let so = dir.path().join("libplainview.so");
    std::fs::write(&c, "int unrelated(void){return 1;}\n").unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let bytes = std::fs::read(&so).unwrap();
    let u64at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let u32at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let phoff = u64at(32) as usize;
    let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    let phdr = |kind: u32| {
        (0..phnum)
            .map(|index| phoff + index * 56)
            .find(|at| u32at(*at) == kind)
            .unwrap()
    };
    let dynamic = phdr(2);
    let strtab = (u64at(dynamic + 8) as usize..)
        .step_by(16)
        .find(|at| u64at(*at) == 5)
        .map(|at| u64at(at + 8))
        .unwrap();
    // The load holding the string table.
    let load = (0..phnum)
        .map(|index| phoff + index * 56)
        .find(|at| {
            u32at(*at) == 1 && (u64at(at + 16)..u64at(at + 16) + u64at(at + 32)).contains(&strtab)
        })
        .unwrap();
    let verdict = |patch: &dyn Fn(&mut Vec<u8>), name: &str| {
        let mut patched = bytes.clone();
        patch(&mut patched);
        let path = dir.path().join(name);
        std::fs::write(&path, &patched).unwrap();
        super::elf_may_export_entry_points(&std::fs::File::open(&path).unwrap()).unwrap()
    };
    let put = |bytes: &mut Vec<u8>, at: usize, value: u64| {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    };
    assert!(
        !verdict(&|_| {}, "control.so"),
        "a non-provider is a certain negative"
    );
    // GNU_STACK becomes a later PT_LOAD over the string table.
    let stack = phdr(0x6474_e551);
    let overlap = |bytes: &mut Vec<u8>| {
        bytes[stack..stack + 4].copy_from_slice(&1u32.to_le_bytes());
        put(bytes, stack + 8, 0);
        put(bytes, stack + 16, strtab);
        put(bytes, stack + 32, 0x10);
        put(bytes, stack + 40, 0x10);
    };
    assert!(
        verdict(&overlap, "overlap.so"),
        "an overlapping load doubts"
    );
    let moved = |bytes: &mut Vec<u8>| put(bytes, dynamic + 16, u64at(dynamic + 16) + 0x10_0000);
    assert!(verdict(&moved, "moved.so"), "a moved dynamic array doubts");
    let cut = strtab - u64at(load + 16) + 1;
    let crossing = |bytes: &mut Vec<u8>| {
        put(bytes, load + 32, cut);
        put(bytes, load + 40, cut);
    };
    assert!(
        verdict(&crossing, "crossing.so"),
        "a string range past its load doubts"
    );
}
/// Absurd program-entry widths fall through after the header: a
/// 4096-byte `e_phentsize` must never size its 256 KiB read on the
/// drain thread, while the 256-byte cap edge still reads. Doubt
/// either way — the full parse decides.
#[test]
fn learn_prefilter_falls_through_past_wide_program_entries() {
    use std::cell::Cell;
    use std::os::unix::fs::FileExt as _;
    let dir = tempfile::tempdir().unwrap();
    for (phentsize, reads_phdrs) in [(4096u16, false), (256u16, true)] {
        let mut ehdr = [0u8; 64];
        ehdr[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        ehdr[4] = 2;
        ehdr[5] = 1;
        ehdr[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        ehdr[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        ehdr[0x36..0x38].copy_from_slice(&phentsize.to_le_bytes());
        ehdr[0x38..0x3a].copy_from_slice(&64u16.to_le_bytes());
        let path = dir.path().join(format!("wide-{phentsize}.so"));
        std::fs::write(&path, ehdr).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let max_end = Cell::new(0u64);
        let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
            max_end.set(max_end.get().max(offset + bytes.len() as u64));
            file.read_at(bytes, offset)
        };
        let (outcome, _) = scopekit_elf::ProofMeter::tallied(|meter| {
            super::elf_may_export_entry_points_with(&file, &mut reader, meter)
        });
        let outcome = outcome.unwrap();
        assert!(outcome, "doubt falls through to the full parse");
        if reads_phdrs {
            assert!(
                max_end.get() > 64,
                "the cap edge still reads: {}",
                max_end.get()
            );
        } else {
            assert_eq!(
                max_end.get(),
                64,
                "no read past the header: {}",
                max_end.get()
            );
        }
    }
}
/// A truncated `PT_DYNAMIC` doubts instead of clearing: the
/// runtime loader uses entries past a short `p_filesz`, so a scan
/// that never saw `DT_NULL` is unproven, never "not a provider".
/// Only a real `DT_NULL` with no string table is a certain
/// negative — and the loader agrees in both directions.
#[test]
fn learn_prefilter_doubts_a_truncated_dynamic_table() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("truncdyn.c");
    let so = dir.path().join("libtruncdyn.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let bytes = std::fs::read(&so).unwrap();
    let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    let dynamic = (0..phnum)
        .map(|index| phoff + index * phentsize)
        .find(|at| u32::from_le_bytes(bytes[*at..*at + 4].try_into().unwrap()) == 2)
        .expect("the provider links a dynamic segment");
    let dyn_off = u64::from_le_bytes(bytes[dynamic + 8..dynamic + 16].try_into().unwrap());
    let resolve = |path: &std::path::Path| {
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let name = std::ffi::CString::new("C_GetFunctionList").unwrap();
        // SAFETY: a private fixture path, `RTLD_NOW` resolution,
        // closed before return; only the symbol's presence is read.
        unsafe {
            let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            assert!(!handle.is_null(), "the fixture loads");
            let symbol = libc::dlsym(handle, name.as_ptr());
            let found = !symbol.is_null();
            libc::dlclose(handle);
            found
        }
    };
    // Truncate the segment's file size to one entry: the loader
    // still resolves the export past it, so the pre-filter must
    // doubt, never clear.
    let mut truncated = bytes.clone();
    truncated[dynamic + 32..dynamic + 40].copy_from_slice(&16u64.to_le_bytes());
    let path = dir.path().join("libtruncated.so");
    std::fs::write(&path, &truncated).unwrap();
    assert!(resolve(&path), "the truncated file still exports");
    let file = std::fs::File::open(&path).unwrap();
    assert!(
        super::elf_may_export_entry_points(&file).unwrap(),
        "a scan that never saw DT_NULL doubts"
    );
    // Control: a genuinely empty dynamic table (DT_NULL first)
    // is a certain negative — no string table means no dynamic
    // name can resolve. (Not dlopened: the loader itself faults
    // on an empty table instead of reporting no symbols; the
    // pre-filter's contract is over the bytes it read, which do
    // show the whole table.)
    let mut emptied = bytes.clone();
    let at = dyn_off as usize;
    emptied[at..at + 8].copy_from_slice(&0i64.to_le_bytes());
    let path = dir.path().join("libemptied.so");
    std::fs::write(&path, &emptied).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    assert!(
        !super::elf_may_export_entry_points(&file).unwrap(),
        "DT_NULL with no string table is a certain negative"
    );
}
/// Both string-table tags in a truncated window still doubt when
/// no `DT_NULL` was seen: the tags may be decoys a later real
/// entry overrides for the loader. The loader agrees the file is
/// a provider.
#[test]
fn learn_prefilter_doubts_decoy_tags_without_a_terminator() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("decoydyn.c");
    let so = dir.path().join("libdecoydyn.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let bytes = std::fs::read(&so).unwrap();
    let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    let tag_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let dynamic = (0..phnum)
        .map(|index| phoff + index * phentsize)
        .find(|at| tag_at(*at) == 2)
        .expect("the provider links a dynamic segment");
    // A mapped address for the decoy string table: the first
    // load segment's base, whose first byte is ELF magic — no
    // entry name lives there.
    let load = (0..phnum)
        .map(|index| phoff + index * phentsize)
        .find(|at| tag_at(*at) == 1)
        .expect("the provider links a load segment");
    let load_vaddr = u64::from_le_bytes(bytes[load + 16..load + 24].try_into().unwrap());
    let dyn_off = u64::from_le_bytes(bytes[dynamic + 8..dynamic + 16].try_into().unwrap());
    let resolve = |path: &std::path::Path| {
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let name = std::ffi::CString::new("C_GetFunctionList").unwrap();
        // SAFETY: a private fixture path, `RTLD_NOW` resolution,
        // closed before return; only the symbol's presence is read.
        unsafe {
            let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            assert!(!handle.is_null(), "the fixture loads");
            let symbol = libc::dlsym(handle, name.as_ptr());
            let found = !symbol.is_null();
            libc::dlclose(handle);
            found
        }
    };
    // Decoy both tags into the first two entries and shrink the
    // window to them: the real entries (and DT_NULL) stay later
    // in the mapped image, where the loader still uses them.
    let mut decoyed = bytes.clone();
    let at = dyn_off as usize;
    decoyed[at..at + 8].copy_from_slice(&5i64.to_le_bytes());
    decoyed[at + 8..at + 16].copy_from_slice(&load_vaddr.to_le_bytes());
    decoyed[at + 16..at + 24].copy_from_slice(&10i64.to_le_bytes());
    decoyed[at + 24..at + 32].copy_from_slice(&1u64.to_le_bytes());
    decoyed[dynamic + 32..dynamic + 40].copy_from_slice(&32u64.to_le_bytes());
    let path = dir.path().join("libdecoyed.so");
    std::fs::write(&path, &decoyed).unwrap();
    assert!(resolve(&path), "the loader still resolves past the decoys");
    let file = std::fs::File::open(&path).unwrap();
    assert!(
        super::elf_may_export_entry_points(&file).unwrap(),
        "decoy tags without DT_NULL doubt, never clear"
    );
}
/// A section-only decoy positive doubts: the section walk finds a
/// defined `C_GetFunctionList` the loader cannot resolve (its
/// dynamic view still holds the weak undefined reference), so the
/// views disagree and authority gates the positive. The loader
/// agrees: the file loads, the unrelated export resolves, the
/// entry point stays absent.
#[test]
fn learn_proof_doubts_a_section_only_decoy_positive() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("sectiondecoy.c");
    let so = dir.path().join("libsectiondecoy.so");
    std::fs::write(
        &c,
        "__attribute__((weak)) unsigned long C_GetFunctionList(void **out);\n\
         void *held;\n\
         unsigned long unrelated_export(void){ held = (void *)C_GetFunctionList; return 7; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-O0", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let bytes = std::fs::read(&so).unwrap();
    let shoff = u64::from_le_bytes(bytes[0x28..0x30].try_into().unwrap()) as usize;
    let shentsize = u16::from_le_bytes(bytes[0x3A..0x3C].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(bytes[0x3C..0x3E].try_into().unwrap()) as usize;
    let sh_at = |i: usize| shoff + i * shentsize;
    let sh_type = |i: usize| {
        let at = sh_at(i);
        u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap())
    };
    let sh_span = |i: usize| {
        let at = sh_at(i);
        (
            u64::from_le_bytes(bytes[at + 24..at + 32].try_into().unwrap()) as usize,
            u64::from_le_bytes(bytes[at + 32..at + 40].try_into().unwrap()) as usize,
        )
    };
    let sh_link = |i: usize| {
        let at = sh_at(i);
        u32::from_le_bytes(bytes[at + 40..at + 44].try_into().unwrap()) as usize
    };
    let dynsym_i = (0..shnum)
        .find(|i| sh_type(*i) == 11)
        .expect("a dynamic symbol section");
    let str_i = sh_link(dynsym_i);
    let (sym_off, sym_size) = sh_span(dynsym_i);
    let (str_off, str_size) = sh_span(str_i);
    let entry_name = |n: usize| {
        let name_off = u32::from_le_bytes(
            bytes[sym_off + n * 24..sym_off + n * 24 + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        let start = str_off + name_off;
        let end = bytes[start..str_off + str_size]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap()
            + start;
        &bytes[start..end]
    };
    let entries = sym_size / 24;
    let target = (0..entries)
        .find(|n| entry_name(*n) == b"C_GetFunctionList")
        .expect("the weak undefined entry");
    let donor = (0..entries)
        .find(|n| entry_name(*n) == b"unrelated_export")
        .expect("the unrelated definition");
    let donor_at = sym_off + donor * 24;
    let donor_ndx = bytes[donor_at + 6..donor_at + 8].to_vec();
    let donor_val = bytes[donor_at + 8..donor_at + 16].to_vec();
    // Decoy copies at end of file: the target entry becomes a
    // defined global aliasing the donor, and both section headers
    // move to the copies. The dynamic segment still names the
    // original tables.
    let mut decoyed = bytes.clone();
    let sym_copy = decoyed.len();
    decoyed.extend_from_slice(&bytes[sym_off..sym_off + sym_size]);
    let str_copy = decoyed.len();
    decoyed.extend_from_slice(&bytes[str_off..str_off + str_size]);
    let target_at = sym_copy + target * 24;
    decoyed[target_at + 4] = 0x12;
    decoyed[target_at + 6..target_at + 8].copy_from_slice(&donor_ndx);
    decoyed[target_at + 8..target_at + 16].copy_from_slice(&donor_val);
    let at = sh_at(dynsym_i);
    decoyed[at + 24..at + 32].copy_from_slice(&(sym_copy as u64).to_le_bytes());
    let at = sh_at(str_i);
    decoyed[at + 24..at + 32].copy_from_slice(&(str_copy as u64).to_le_bytes());
    let path = dir.path().join("libsectiondecoy.so");
    std::fs::write(&path, &decoyed).unwrap();
    let present = |path: &std::path::Path, symbol: &str| {
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let name = std::ffi::CString::new(symbol).unwrap();
        // SAFETY: a private fixture path, `RTLD_NOW` resolution,
        // closed before return; only the symbol's presence is read.
        unsafe {
            let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            assert!(!handle.is_null(), "the fixture loads");
            let found = !libc::dlsym(handle, name.as_ptr()).is_null();
            libc::dlclose(handle);
            found
        }
    };
    assert!(present(&path, "unrelated_export"), "the donor resolves");
    assert!(
        !present(&path, "C_GetFunctionList"),
        "the loader cannot resolve the decoy"
    );
    // Section-view control, read straight from the bytes: the
    // repointed table defines the entry point.
    let at = sh_at(dynsym_i);
    let moved = u64::from_le_bytes(decoyed[at + 24..at + 32].try_into().unwrap()) as usize;
    let ndx = u16::from_le_bytes(
        decoyed[moved + target * 24 + 6..moved + target * 24 + 8]
            .try_into()
            .unwrap(),
    );
    assert_ne!(ndx, 0, "the section view defines the entry point");
    let file = std::fs::File::open(&path).unwrap();
    let proved =
        scopekit_elf::ProofMeter::tallied(|m| super::prove_with_loader(&file, || (None, None), m))
            .0;
    assert!(
        proved.is_err(),
        "a section-only decoy positive doubts, got {proved:?}"
    );
}
/// A loader that already exited resolves to the one finite reason,
/// never to a reused pid's executable.
#[test]
fn learn_dead_loader_exe_is_a_finite_reason() {
    let (exe, reason) = super::resolve_loader_exe(u32::MAX);
    assert_eq!(exe, None);
    assert_eq!(reason, Some(super::LOADER_EXE_UNREADABLE_REASON));
}
/// A still-live loader is named through its pidfd bracket; once it
/// exits, the same pidfd yields only the finite unknown — an
/// exited (potentially recycled) pid is never named.
#[test]
fn learn_loader_exe_brackets_pidfd_liveness() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    // The child is this program until its exec completes.
    let own = std::env::current_exe().unwrap();
    let link = format!("/proc/{}/exe", child.id());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::fs::read_link(&link).is_ok_and(|exe| exe == own) {
        assert!(
            std::time::Instant::now() < deadline,
            "the child never ran sleep"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let pidfd = test_pidfd(child.id());
    let (exe, reason) = super::loader_exe_for_pidfd(pidfd.as_fd());
    assert_eq!(reason, None, "live loader names without a reason");
    assert!(
        exe.as_deref().is_some_and(|exe| exe.ends_with("sleep")),
        "the live sleeper is named: {exe:?}"
    );
    child.kill().unwrap();
    child.wait().unwrap();
    // The pidfd turns readable at exit; give the bracket a moment
    // only if the scheduler has not delivered it yet.
    for _ in 0..200 {
        if super::pidfd_exited(pidfd.as_fd()) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        super::pidfd_exited(pidfd.as_fd()),
        "exit makes the pidfd readable"
    );
    let (exe, reason) = super::loader_exe_for_pidfd(pidfd.as_fd());
    assert_eq!(exe, None, "an exited loader is never named");
    assert_eq!(reason, Some(super::LOADER_EXE_UNREADABLE_REASON));
}
/// The mount pin captures the live loader's incarnation from its
/// pidfd; once the loader exits, the same pidfd captures nothing —
/// an exited (potentially recycled) pid is never pinned.
#[test]
fn learn_loader_mount_pin_needs_a_live_pidfd() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pidfd = test_pidfd(child.id());
    let pin = super::capture_loader_mount_pin(pidfd.as_fd());
    assert_eq!(pin.map(|pin| pin.pid()), Some(child.id()));
    assert_eq!(pin.map(|pin| pin.verify()), Some(Ok(())));
    child.kill().unwrap();
    child.wait().unwrap();
    // The pidfd turns readable at exit; give the bracket a moment
    // only if the scheduler has not delivered it yet.
    for _ in 0..200 {
        if super::pidfd_exited(pidfd.as_fd()) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(
        super::capture_loader_mount_pin(pidfd.as_fd()),
        None,
        "an exited loader is never pinned"
    );
}
/// The drain confines a dead loader's metadata pid to the tally: a
/// provider opened by an already-exited loader still tallies its
/// event-time pid on the `Load` message, but the candidate carries
/// no mount pin — the metadata pid never authorizes a lookup.
#[test]
fn learn_dead_loader_metadata_pid_tallies_but_pins_nothing() {
    use std::os::unix::io::IntoRawFd as _;
    // A provider-positive fixture: one entry export is enough.
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("m3.c");
    let so = dir.path().join("libm3.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success(),
        "the fixture provider must compile"
    );
    // The metadata pid: a live process that is never the loader.
    let mut live = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let metadata_pid = live.id();
    // The event pidfd: already exited before the drain runs.
    let mut dead = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let pidfd = test_pidfd(dead.id());
    dead.kill().unwrap();
    dead.wait().unwrap();
    for _ in 0..200 {
        if super::pidfd_exited(pidfd.as_fd()) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        super::pidfd_exited(pidfd.as_fd()),
        "exit makes the pidfd readable"
    );
    let (tx, rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let null = std::fs::File::open("/dev/null").unwrap();
    let mut ctx = super::DrainCtx {
        group: std::os::unix::io::AsRawFd::as_raw_fd(&null),
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: super::FANOTIFY_META_LEN,
        fionread_exact: true,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    // The drain takes ownership of both kernel-handed fds.
    let file = std::fs::File::open(&so).unwrap();
    let event = super::ParsedFanotifyEvent {
        fd: file.into_raw_fd(),
        pid: metadata_pid as i32,
        pidfd: Some(pidfd.into_raw_fd()),
        overflow: false,
        total_len: 32,
    };
    assert!(
        ctx.process_event(event, super::SendWindow::Live),
        "the proved provider sends"
    );
    // The live child served its purpose (its pid is already
    // tallied into the buffered messages); reap it before asserting.
    live.kill().unwrap();
    live.wait().unwrap();
    match rx.try_recv().expect("the tally load arrives first") {
        super::LearnMsg::Load { pid, .. } => assert_eq!(
            pid, metadata_pid,
            "the tally keeps the event-time metadata pid"
        ),
        _ => panic!("expected the tally Load first"),
    }
    match rx.try_recv().expect("the candidate arrives second") {
        super::LearnMsg::Candidate(candidate) => assert_eq!(
            candidate.loader_pid, None,
            "a dead pidfd pins nothing: the metadata pid never authorizes the lookup"
        ),
        _ => panic!("expected the candidate second"),
    }
}
/// A settled proof that stays unproven files its named gap: the
/// drain sends exactly one `ProofGap` carrying the classifier's
/// verdict for the real error — faithful transport, no silent park.
#[test]
fn learn_settled_doubt_files_its_named_gap() {
    use std::os::unix::io::IntoRawFd as _;
    // A section-less dynamic file: the walk cannot see it, so the
    // proof doubts on bytes that sit still.
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("vendor.c");
    let so = dir.path().join("libvendor.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success(),
        "the fixture provider must compile"
    );
    let mut bytes = std::fs::read(&so).unwrap();
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let stripped = dir.path().join("libstripped.so");
    std::fs::write(&stripped, &bytes).unwrap();
    // The classifier's verdict for the real error, computed on a
    // separately opened handle: the send must carry exactly this.
    let probe = std::fs::File::open(&stripped).unwrap();
    let error =
        scopekit_elf::ProofMeter::tallied(|m| super::prove_with_loader(&probe, || (None, None), m))
            .0
            .expect_err("the section-less file proves no negative");
    let expected = error.gap;
    assert_eq!(
        crate::fanotify::proof_gap_line(Some("/lib/x.so"), &error),
        format!(
            "p11scope: learned provider file not examined ({}): /lib/x.so: {}",
            error.gap.name(),
            error.detail
        )
    );
    let mut live = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let metadata_pid = live.id();
    let (tx, rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let null = std::fs::File::open("/dev/null").unwrap();
    let mut ctx = super::DrainCtx {
        group: std::os::unix::io::AsRawFd::as_raw_fd(&null),
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: super::FANOTIFY_META_LEN,
        fionread_exact: true,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    // The drain takes ownership of the kernel-handed fd.
    let file = std::fs::File::open(&stripped).unwrap();
    let event = super::ParsedFanotifyEvent {
        fd: file.into_raw_fd(),
        pid: metadata_pid as i32,
        pidfd: None,
        overflow: false,
        total_len: 32,
    };
    assert!(
        ctx.process_event(event, super::SendWindow::Live),
        "the doubted file sends its gap"
    );
    live.kill().unwrap();
    live.wait().unwrap();
    match rx.try_recv().expect("the gap arrives") {
        super::LearnMsg::ProofGap { reason } => assert_eq!(
            reason, expected,
            "the drain carries the classifier's verdict"
        ),
        _ => panic!("expected the ProofGap message"),
    }
    assert!(
        rx.try_recv().is_err(),
        "one settled doubt files exactly one gap"
    );
    assert_eq!(ctx.stats.doubted, 1);
}
