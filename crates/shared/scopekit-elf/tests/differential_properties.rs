//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Live property cross-checks: the ported `src/`-private parsers against
//! independent in-tree oracles on real files. Each property is one
//! directional implication the port must preserve; the recorded corpus
//! (`differential_recorded.rs`) pins exact branch outcomes on crafted
//! inputs. The `C_*` names are the observer's entry-point vocabulary,
//! passed as opaque data.
//!
//! P1 needed bytes vs the manifest `DT_NEEDED` list (well-formed files).
//! P2 prefilter soundness: certain-negative implies no wanted export.
//! P3 retained interpreter vs the snapshot interpreter + ABI.
//! P4 launch sniff: negative implies the manifest parse refuses.
//! P5 loader state vs the recomputed manifest primitive composition.

use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;

#[path = "support/fixture.rs"]
mod fixture;

use fixture as fx;

const APP_NAMES: &[&[u8]] = &[
    b"C_GetFunctionList",
    b"C_GetInterface",
    b"C_GetInterfaceList",
];
const APP_WANTED: &[&str] = &["C_GetFunctionList", "C_GetInterface", "C_GetInterfaceList"];

fn limits() -> scopekit_elf::NeededLimits {
    scopekit_elf::NeededLimits {
        max_analysis_bytes: 1024 * 1024,
        max_capture_bytes: 64 * 1024 * 1024,
        max_name_bytes: 255,
    }
}

struct Files {
    dir: PathBuf,
    paths: Vec<(String, PathBuf)>,
}

impl Files {
    fn build(tag: &str) -> Self {
        let dir = fx::unique_dir(&format!("diff-props-{tag}"));
        let mut paths = vec![
            ("provider".to_string(), fx::gcc_provider(&dir, "provider")),
            (
                "getters".to_string(),
                fx::gcc_getter_provider(&dir, "getters"),
            ),
            ("exe".to_string(), fx::gcc_exe(&dir, "exe")),
            (
                "libc-user".to_string(),
                fx::gcc_libc_provider(&dir, "libcuser"),
            ),
            (
                "rdebug".to_string(),
                fx::gcc_rdebug_provider(&dir, "rdebug", 64),
            ),
            (
                "provider32".to_string(),
                fx::gcc32_provider(&dir, "provider32"),
            ),
        ];
        for candidate in ["/bin/sh", "/bin/true"] {
            if std::path::Path::new(candidate).exists() {
                paths.push((candidate.to_string(), PathBuf::from(candidate)));
            }
        }
        assert!(paths.len() > 6, "a system shell is required");
        for candidate in [
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/lib64/libc.so.6",
            "/usr/lib/libc.so.6",
            "/lib64/ld-linux-x86-64.so.2",
            "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        ] {
            if std::path::Path::new(candidate).exists() {
                paths.push((candidate.to_string(), PathBuf::from(candidate)));
            }
        }
        Self { dir, paths }
    }

    fn open(&self, path: &PathBuf) -> std::fs::File {
        std::fs::File::open(path).unwrap()
    }
}

/// P1: on well-formed files both `DT_NEEDED` readers succeed with the
/// same names in the same order.
#[test]
fn p1_needed_bytes_match_manifest_list() {
    let files = Files::build("p1");
    for (name, path) in &files.paths {
        let file = files.open(path);
        let mut charge = 0;
        let mine = scopekit_elf::read_needed(&file, &mut charge, 0, &limits())
            .unwrap_or_else(|e| panic!("{name}: port refuses a well-formed file: {e:?}"));
        let the_manifest = p11scope_manifest::elf::ProofMeter::tallied(|meter| {
            p11scope_manifest::elf::needed_libraries(&file, meter)
        })
        .0
        .unwrap_or_else(|e| panic!("{name}: manifest refuses a well-formed file: {e}"));
        let mine: Vec<String> = mine
            .needed
            .iter()
            .map(|raw| String::from_utf8(raw.clone()).expect("well-formed names are UTF-8"))
            .collect();
        assert_eq!(mine, the_manifest, "{name}");
    }
}

/// P2: a certain-negative prefilter implies no wanted export exists.
#[test]
fn p2_prefilter_negative_implies_no_export() {
    let files = Files::build("p2");
    for (name, path) in &files.paths {
        let file = files.open(path);
        let prefilter = scopekit_elf::ProofMeter::tallied(|meter| {
            scopekit_elf::may_export_names_metered(&file, APP_NAMES, meter)
        })
        .0;
        if prefilter == Ok(false) {
            let exports = p11scope_manifest::elf::exports_matching(&file, APP_WANTED)
                .unwrap_or_else(|e| panic!("{name}: manifest refuses a well-formed file: {e}"));
            assert!(
                exports.is_empty(),
                "{name}: prefilter negative but exports exist: {exports:?}"
            );
        }
    }
}

/// P3: a proven retained interpreter implies the snapshot agrees on
/// the path bytes and the ABI.
#[test]
fn p3_retained_interp_implies_snapshot_agrees() {
    let files = Files::build("p3");
    for (name, path) in &files.paths {
        let file = files.open(path);
        let size = file.metadata().unwrap().len();
        let Ok((interp, abi)) = scopekit_elf::read_bounded_interpreter(&file, size) else {
            continue;
        };
        let bytes = std::fs::read(path).unwrap();
        let snapshot =
            scopekit_elf::ElfSnapshot::from_vec(bytes).expect("port parses its own proof");
        assert_eq!(snapshot.abi(), abi, "{name}: abi");
        assert_eq!(
            snapshot.interpreter().map(<[u8]>::to_vec),
            interp.map(|path| path.as_os_str().as_bytes().to_vec()),
            "{name}: interpreter bytes"
        );
    }
}

/// P4: a negative launch sniff implies the manifest parse refuses.
#[test]
fn p4_launch_negative_implies_parse_refuses() {
    let files = Files::build("p4");
    let mut inputs: Vec<(String, Vec<u8>)> = files
        .paths
        .iter()
        .map(|(name, path)| (name.clone(), std::fs::read(path).unwrap()))
        .collect();
    // Mutants: the implication holds on every input, not just files.
    let base = inputs[0].1.clone();
    for (i, byte) in [0u8, 4, 5, 18, 19].iter().enumerate() {
        let mut mutant = base.clone();
        if let Some(slot) = mutant.get_mut(*byte as usize) {
            *slot = slot.wrapping_add(1 + i as u8);
            inputs.push((format!("mutant-{byte}"), mutant));
        }
    }
    inputs.push(("empty".to_string(), Vec::new()));
    inputs.push(("short".to_string(), base[..10].to_vec()));
    inputs.push(("script".to_string(), b"#!/bin/sh\necho\n".to_vec()));
    for (index, (name, bytes)) in inputs.iter().enumerate() {
        let path = fx::write_file(&files.dir, &format!("p4-{index}"), bytes);
        let file = std::fs::File::open(&path).unwrap();
        if !scopekit_elf::is_conventional_elf(&file) {
            assert!(
                scopekit_elf::ElfSnapshot::from_vec(bytes.clone()).is_err()
                    && p11scope_manifest::elf::ElfSnapshot::read(&file).is_err(),
                "{name}: negative sniff but a parse succeeded"
            );
        }
    }
}

/// P5: the loader-state address equals the recomputed manifest
/// primitive composition on the same bytes.
#[test]
fn p5_loader_state_matches_recomputation() {
    let files = Files::build("p5");
    // The real loader defines `_r_debug`; the fixtures pin the shape.
    let mut saw_some = false;
    for (name, path) in &files.paths {
        let bytes = std::fs::read(path).unwrap();
        let mine = scopekit_elf::ElfSnapshot::from_vec(bytes.clone());
        let old_file = files.open(path);
        let old = p11scope_manifest::elf::ElfSnapshot::read(&old_file);
        match (old, mine) {
            (Ok(a), Ok(b)) => {
                let (offset, size) = match b.abi() {
                    scopekit_elf::ElfAbi::Lp64 => (24u64, 28usize),
                    scopekit_elf::ElfAbi::Ilp32 => (12u64, 16usize),
                };
                let recomputed = a
                    .defined_symbol_virtual_address("_r_debug", size)
                    .map(|found| found.map(|addr| addr + offset));
                let mine = b.loader_state_address();
                match (recomputed, mine) {
                    (Ok(x), Ok(y)) => {
                        assert_eq!(x, y, "{name}");
                        saw_some |= x.is_some();
                    }
                    (Err(x), Err(y)) => assert_eq!(x, y.reason(), "{name}"),
                    (x, y) => panic!("{name}: split: {x:?} vs {y:?}"),
                }
            }
            (Err(_), Err(_)) => {}
            (a, b) => panic!("{name}: constructor split: {} vs {}", a.is_ok(), b.is_ok()),
        }
    }
    assert!(
        saw_some,
        "the rdebug fixture and ld.so must prove _r_debug addresses"
    );
}
