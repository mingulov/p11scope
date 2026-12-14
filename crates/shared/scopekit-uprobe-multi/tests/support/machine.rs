//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared harness for the inventory tests: script runner, strict machine
//! block parser, and a self-cleaning scratch dir. Included via `#[path]`
//! by `callers_closure` and `callers_negatives`. Tests decide on the
//! parsed machine record only, never on prose.

use std::path::{Path, PathBuf};
use std::process::Command;

pub fn script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join("check-callers.py")
}

/// Parsed `@@@` machine block: verdict, exact counts, failure codes.
#[derive(Debug, PartialEq, Eq)]
pub struct Verdict {
    pub ok: bool,
    pub universe: usize,
    pub cited: usize,
    pub ported: usize,
    pub mirror_rows: usize,
    pub failures: Vec<(String, String)>,
}

/// Strict parse: every machine line matches `@@@key: value` with a known
/// key; each scalar key appears exactly once; unknown keys fail.
pub fn parse_machine(stdout: &str) -> Verdict {
    let mut ok: Option<bool> = None;
    let mut universe: Option<usize> = None;
    let mut cited: Option<usize> = None;
    let mut ported: Option<usize> = None;
    let mut mirror_rows: Option<usize> = None;
    let mut failures = Vec::new();
    for line in stdout.lines() {
        let Some(body) = line.strip_prefix("@@@") else {
            continue;
        };
        let (key, value) = body
            .split_once(": ")
            .unwrap_or_else(|| panic!("machine line without key: {line:?}"));
        let once = |slot: &mut Option<usize>, text: &str| {
            assert!(slot.is_none(), "duplicate machine key {key:?}");
            *slot = Some(
                text.parse()
                    .unwrap_or_else(|_| panic!("bad machine count {line:?}")),
            );
        };
        match key {
            "verdict" => {
                assert!(ok.is_none(), "duplicate machine key {key:?}");
                ok = Some(match value {
                    "ok" => true,
                    "fail" => false,
                    _ => panic!("bad machine verdict {line:?}"),
                });
            }
            "universe" => once(&mut universe, value),
            "cited" => once(&mut cited, value),
            "ported" => once(&mut ported, value),
            "mirror_rows" => once(&mut mirror_rows, value),
            "failure" => {
                let (code, _) = value
                    .split_once(' ')
                    .unwrap_or_else(|| panic!("machine failure without code {line:?}"));
                assert!(
                    code.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
                    "bad failure code {line:?}"
                );
                failures.push((code.to_string(), value.to_string()));
            }
            _ => panic!("unknown machine key {line:?}"),
        }
    }
    Verdict {
        ok: ok.expect("machine block has a verdict"),
        universe: universe.expect("machine block has universe"),
        cited: cited.expect("machine block has cited"),
        ported: ported.expect("machine block has ported"),
        mirror_rows: mirror_rows.expect("machine block has mirror_rows"),
        failures,
    }
}

/// Run the committed script against `root`; return (exit_ok, verdict).
pub fn run_checker(root: &Path) -> (bool, Verdict) {
    let output = Command::new("python3")
        .arg("-I")
        .arg(script_path())
        .arg(root)
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the inventory script");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let verdict = parse_machine(&stdout);
    assert_eq!(
        output.status.success(),
        verdict.ok,
        "exit status agrees with the machine verdict:\n{stdout}"
    );
    (verdict.ok, verdict)
}
