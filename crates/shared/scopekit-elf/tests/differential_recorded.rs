//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Recorded differential tests: the ported crate against outputs the
//! in-tree `src/`-private functions produced in the scratch oracle
//! capture (see `oracle/README.md`). Each corpus line carries a
//! self-contained hex input plus the recorded outcome; replay decodes
//! the input, runs the new crate, and asserts the identical outcome —
//! success values and refusal texts alike.
//!
//! The `C_*` names below are the observer's entry-point vocabulary,
//! passed as opaque data to match the in-tree hardcoded search.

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

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus")
}

/// Corpus lines with headers stripped; asserts the `# cases: N`
/// integrity count.
fn load(suite: &str) -> Vec<String> {
    let text = std::fs::read_to_string(corpus_dir().join(format!("{suite}.txt"))).unwrap();
    let mut declared = None;
    let mut lines = Vec::new();
    for line in text.lines() {
        if let Some(count) = line.strip_prefix("# cases: ") {
            declared = Some(count.trim().parse::<usize>().unwrap());
        } else if line.starts_with('#') {
            continue;
        } else {
            lines.push(line.to_string());
        }
    }
    assert_eq!(
        Some(lines.len()),
        declared,
        "{suite}: corpus case count drifted"
    );
    assert!(!lines.is_empty(), "{suite}: empty corpus");
    lines
}

fn write_input(tag: &str, case: &str, hex: &str) -> (std::fs::File, usize) {
    let bytes = fx::unhex(hex);
    let dir = fx::unique_dir(&format!("recorded-{tag}"));
    let path = fx::write_file(&dir, case, &bytes);
    let len = bytes.len();
    (std::fs::File::open(&path).unwrap(), len)
}

/// R1: bounded `DT_NEEDED` reads against the recorded in-tree outcomes.
#[test]
fn r1_needed_matches_recorded_outcomes() {
    let header = std::fs::read_to_string(corpus_dir().join("needed.txt")).unwrap();
    assert!(
        header.contains("# limits: analysis=1048576 capture=67108864 names=255"),
        "replay honors the recorded limits"
    );
    let limits = scopekit_elf::NeededLimits {
        max_analysis_bytes: 1024 * 1024,
        max_capture_bytes: 64 * 1024 * 1024,
        max_name_bytes: 255,
    };
    for line in load("needed") {
        // ORACLE|needed|<case>|<params>|<hex>|OK|charge=<n>|needed=<csv>|soname=<hex>
        // ORACLE|needed|<case>|<params>|<hex>|ERR|<Variant>|charge=<n>
        let head: Vec<&str> = line.splitn(6, '|').collect();
        assert_eq!(head.len(), 6, "needed line head: {line:.80}");
        let (case, params, hex) = (head[2], head[3], head[4]);
        let tail: Vec<&str> = head[5].split('|').collect();
        let charge0: u64 = params
            .split_whitespace()
            .find_map(|pair| pair.strip_prefix("charge0="))
            .unwrap()
            .parse()
            .unwrap();
        let capture_base: u64 = params
            .split_whitespace()
            .find_map(|pair| pair.strip_prefix("capture_base="))
            .unwrap()
            .parse()
            .unwrap();
        let (file, _) = write_input("needed", case, hex);
        let mut charge = charge0;
        let outcome = scopekit_elf::read_needed(&file, &mut charge, capture_base, &limits);
        match tail[0] {
            "OK" => {
                assert_eq!(tail.len(), 4, "{case}: OK tail");
                let facts = outcome.unwrap_or_else(|e| panic!("{case}: expected Ok, got {e:?}"));
                let recorded_charge: u64 =
                    tail[1].strip_prefix("charge=").unwrap().parse().unwrap();
                assert_eq!(charge, recorded_charge, "{case}: charge");
                let recorded_needed: Vec<Vec<u8>> = tail[2]
                    .strip_prefix("needed=")
                    .unwrap()
                    .split(',')
                    .filter(|name| !name.is_empty())
                    .map(fx::unhex)
                    .collect();
                assert_eq!(facts.needed, recorded_needed, "{case}: needed");
                let recorded_soname = tail[3].strip_prefix("soname=").unwrap();
                assert_eq!(
                    facts.soname.as_deref().map(fx::hex).unwrap_or_default(),
                    recorded_soname,
                    "{case}: soname"
                );
            }
            "ERR" => {
                assert_eq!(tail.len(), 3, "{case}: ERR tail");
                let error = match outcome {
                    Err(error) => error,
                    Ok(value) => panic!("{case}: expected Err, got {value:?}"),
                };
                assert_eq!(format!("{error:?}"), tail[1], "{case}: variant");
                assert_eq!(
                    charge,
                    tail[2]
                        .strip_prefix("charge=")
                        .unwrap()
                        .parse::<u64>()
                        .unwrap(),
                    "{case}: charge"
                );
            }
            other => panic!("{case}: bad outcome {other}"),
        }
    }
}

/// R2: retained-interpreter reads against the recorded outcomes.
#[test]
fn r2_interp_matches_recorded_outcomes() {
    for line in load("interp") {
        // ORACLE|interp|<case>|size=<n>|<hex>|OK|none|<abi>
        // ORACLE|interp|<case>|size=<n>|<hex>|OK|some|<hexpath>|<abi>
        // ORACLE|interp|<case>|size=<n>|<hex>|ERR|<reason>
        let head: Vec<&str> = line.splitn(6, '|').collect();
        assert_eq!(head.len(), 6, "interp line head: {line:.80}");
        let (case, params, hex) = (head[2], head[3], head[4]);
        let size: u64 = params.strip_prefix("size=").unwrap().parse().unwrap();
        let (file, _) = write_input("interp", case, hex);
        let outcome = scopekit_elf::read_bounded_interpreter(&file, size);
        let tail: Vec<&str> = head[5].split('|').collect();
        match tail[0] {
            "OK" => {
                let (interp, abi) =
                    outcome.unwrap_or_else(|e| panic!("{case}: expected Ok, got {e:?}"));
                let abi = match abi {
                    scopekit_elf::ElfAbi::Lp64 => "Lp64",
                    scopekit_elf::ElfAbi::Ilp32 => "Ilp32",
                };
                match tail[1] {
                    "none" => {
                        assert_eq!(tail.len(), 3, "{case}");
                        assert_eq!(interp, None, "{case}");
                        assert_eq!(abi, tail[2], "{case}: abi");
                    }
                    "some" => {
                        assert_eq!(tail.len(), 4, "{case}");
                        let path = interp.unwrap_or_else(|| panic!("{case}: expected Some"));
                        assert_eq!(
                            fx::hex(path.as_os_str().as_bytes()),
                            tail[2],
                            "{case}: path"
                        );
                        assert_eq!(abi, tail[3], "{case}: abi");
                    }
                    other => panic!("{case}: bad OK shape {other}"),
                }
            }
            "ERR" => {
                let error = match outcome {
                    Err(error) => error,
                    Ok(value) => panic!("{case}: expected Err, got {value:?}"),
                };
                assert_eq!(tail.len(), 2, "{case}");
                assert_eq!(error.reason(), tail[1], "{case}");
            }
            other => panic!("{case}: bad outcome {other}"),
        }
    }
}

/// R3: the string-table prefilter against the recorded outcomes (the
/// replay passes the same three names the in-tree search hardcodes).
#[test]
fn r3_strtab_matches_recorded_outcomes() {
    for line in load("strtab") {
        // ORACLE|strtab|<case>||<hex>|OK|<true|false>
        // ORACLE|strtab|<case>||<hex>|ERR|<reason>
        let head: Vec<&str> = line.splitn(6, '|').collect();
        assert_eq!(head.len(), 6, "strtab line head: {line:.80}");
        let (case, hex) = (head[2], head[4]);
        let (file, _) = write_input("strtab", case, hex);
        let outcome = scopekit_elf::ProofMeter::tallied(|meter| {
            scopekit_elf::may_export_names_metered(&file, APP_NAMES, meter)
        })
        .0;
        let tail: Vec<&str> = head[5].split('|').collect();
        match tail[0] {
            "OK" => {
                assert_eq!(tail.len(), 2, "{case}");
                let hit = outcome.unwrap_or_else(|e| panic!("{case}: expected Ok, got {e:?}"));
                assert_eq!(hit.to_string(), tail[1], "{case}");
            }
            "ERR" => {
                let error = match outcome {
                    Err(error) => error,
                    Ok(value) => panic!("{case}: expected Err, got {value}"),
                };
                assert_eq!(tail.len(), 2, "{case}");
                assert_eq!(error.reason(), tail[1], "{case}");
            }
            other => panic!("{case}: bad outcome {other}"),
        }
    }
}

/// R4: the launch sniff against the recorded outcomes.
#[test]
fn r4_launch_matches_recorded_outcomes() {
    for line in load("launch") {
        // ORACLE|launch|<case>||<hex>|OK|<true|false>
        let head: Vec<&str> = line.splitn(6, '|').collect();
        assert_eq!(head.len(), 6, "launch line head: {line:.80}");
        let (case, hex) = (head[2], head[4]);
        let (file, _) = write_input("launch", case, hex);
        let tail: Vec<&str> = head[5].split('|').collect();
        assert_eq!(tail, ["OK", tail[1]], "{case}");
        assert_eq!(
            scopekit_elf::is_conventional_elf(&file).to_string(),
            tail[1],
            "{case}"
        );
    }
}

/// R5: loader-state addresses against the recorded outcomes.
#[test]
fn r5_loader_state_matches_recorded_outcomes() {
    for line in load("loader_state") {
        // ORACLE|loader_state|<case>||<hex>|OK|none
        // ORACLE|loader_state|<case>||<hex>|OK|some|<addr>
        // ORACLE|loader_state|<case>||<hex>|ERR|<reason>
        let head: Vec<&str> = line.splitn(6, '|').collect();
        assert_eq!(head.len(), 6, "loader_state line head: {line:.80}");
        let (case, hex) = (head[2], head[4]);
        let bytes = fx::unhex(hex);
        let snapshot = scopekit_elf::ElfSnapshot::from_vec(bytes)
            .unwrap_or_else(|e| panic!("{case}: corpus bytes must parse: {e:?}"));
        let outcome = snapshot.loader_state_address();
        let tail: Vec<&str> = head[5].split('|').collect();
        match tail[0] {
            "OK" => match tail[1] {
                "none" => {
                    assert_eq!(tail.len(), 2, "{case}");
                    assert_eq!(
                        outcome.unwrap_or_else(|e| panic!("{case}: expected Ok, got {e:?}")),
                        None,
                        "{case}"
                    );
                }
                "some" => {
                    assert_eq!(tail.len(), 3, "{case}");
                    assert_eq!(
                        outcome.unwrap_or_else(|e| panic!("{case}: expected Ok, got {e:?}")),
                        Some(tail[2].parse::<u64>().unwrap()),
                        "{case}"
                    );
                }
                other => panic!("{case}: bad OK shape {other}"),
            },
            "ERR" => {
                let error = match outcome {
                    Err(error) => error,
                    Ok(value) => panic!("{case}: expected Err, got {value:?}"),
                };
                assert_eq!(tail.len(), 2, "{case}");
                assert_eq!(error.reason(), tail[1], "{case}");
            }
            other => panic!("{case}: bad outcome {other}"),
        }
    }
}

/// R6: the acquired-table layout probe against the recorded in-tree
/// outcomes. The port refines the in-tree `Unreadable` refusal into
/// stable per-defect reasons; replay maps every port error back to
/// `Unreadable` and compares ABI names on the `Ok` arm. `Budget` and
/// `Unstable` are environmental (not byte-determined) and skip.
#[test]
fn r6_layout_matches_recorded_outcomes() {
    let mut checked = 0usize;
    for line in load("layout") {
        // ORACLE|layout|<case>||<hex20>|OK|<Ilp32|Lp64>
        // ORACLE|layout|<case>||<hex20>|ERR|<Refusal>
        let head: Vec<&str> = line.splitn(6, '|').collect();
        assert_eq!(head.len(), 6, "layout line head: {line:.80}");
        let (case, hex) = (head[2], head[4]);
        let tail: Vec<&str> = head[5].split('|').collect();
        assert_eq!(tail.len(), 2, "{case}: layout tail");
        if tail[0] == "ERR" && (tail[1] == "Budget" || tail[1] == "Unstable") {
            continue;
        }
        let bytes = fx::unhex(hex);
        let outcome = scopekit_elf::conventional_layout(&bytes);
        match tail[0] {
            "OK" => {
                let abi = outcome.unwrap_or_else(|e| panic!("{case}: expected Ok, got {e:?}"));
                assert_eq!(format!("{abi:?}"), tail[1], "{case}: abi");
            }
            "ERR" => {
                assert_eq!(tail[1], "Unreadable", "{case}: refusal");
                assert!(outcome.is_err(), "{case}: expected Err, got {outcome:?}");
            }
            other => panic!("{case}: bad outcome {other}"),
        }
        checked += 1;
    }
    assert!(checked >= 1, "layout: no byte-determined case replayed");
}
