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
    pub owned: usize,
    pub expected_owned: usize,
    pub failures: Vec<(String, String)>,
}

/// Strict parse: every machine line matches `@@@key: value` with a known
/// key; each scalar key appears exactly once; unknown keys fail.
pub fn parse_machine(stdout: &str) -> Verdict {
    let mut ok: Option<bool> = None;
    let mut universe: Option<usize> = None;
    let mut cited: Option<usize> = None;
    let mut owned: Option<usize> = None;
    let mut expected_owned: Option<usize> = None;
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
            "owned" => once(&mut owned, value),
            "expected_owned" => once(&mut expected_owned, value),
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
        owned: owned.expect("machine block has owned"),
        expected_owned: expected_owned.expect("machine block has expected_owned"),
        failures,
    }
}

// Unconditional: this file compiles only inside test binaries, so every
// #[test] here always runs (a #[cfg(test)] gate could silently vanish).
mod tests {
    use super::parse_machine;

    #[test]
    fn parses_a_full_block() {
        let verdict = parse_machine(
            "prose\n@@@verdict: fail\n@@@universe: 3\n@@@cited: 2\n@@@owned: 1\n@@@expected_owned: 1\n@@@failure: hit-unrowed hit a:1 has no caller row\ntrailing\n",
        );
        assert!(!verdict.ok);
        assert_eq!(verdict.universe, 3);
        assert_eq!(verdict.cited, 2);
        assert_eq!(verdict.owned, 1);
        assert_eq!(verdict.expected_owned, 1);
        assert_eq!(verdict.failures.len(), 1);
        assert_eq!(verdict.failures[0].0, "hit-unrowed");
    }

    #[test]
    #[should_panic(expected = "duplicate machine key")]
    fn duplicate_key_panics() {
        parse_machine(
            "@@@verdict: ok\n@@@universe: 1\n@@@universe: 1\n@@@cited: 1\n@@@owned: 1\n@@@expected_owned: 1\n",
        );
    }

    #[test]
    #[should_panic(expected = "duplicate machine key")]
    fn duplicate_verdict_panics() {
        parse_machine(
            "@@@verdict: ok\n@@@verdict: ok\n@@@universe: 1\n@@@cited: 1\n@@@owned: 1\n@@@expected_owned: 1\n",
        );
    }

    #[test]
    #[should_panic(expected = "bad machine verdict")]
    fn bad_verdict_value_panics() {
        parse_machine(
            "@@@verdict: maybe\n@@@universe: 1\n@@@cited: 1\n@@@owned: 1\n@@@expected_owned: 1\n",
        );
    }

    #[test]
    #[should_panic(expected = "unknown machine key")]
    fn unknown_key_panics() {
        parse_machine(
            "@@@verdict: ok\n@@@universe: 1\n@@@cited: 1\n@@@owned: 1\n@@@expected_owned: 1\n@@@bogus: 1\n",
        );
    }

    #[test]
    #[should_panic(expected = "bad machine count")]
    fn bad_count_panics() {
        parse_machine(
            "@@@verdict: ok\n@@@universe: many\n@@@cited: 1\n@@@owned: 1\n@@@expected_owned: 1\n",
        );
    }

    #[test]
    #[should_panic(expected = "machine block has a verdict")]
    fn missing_verdict_panics() {
        parse_machine("@@@universe: 1\n@@@cited: 1\n@@@owned: 1\n@@@expected_owned: 1\n");
    }

    #[test]
    #[should_panic(expected = "machine block has universe")]
    fn missing_universe_panics() {
        parse_machine("@@@verdict: ok\n@@@cited: 1\n@@@owned: 1\n@@@expected_owned: 1\n");
    }

    #[test]
    #[should_panic(expected = "machine block has cited")]
    fn missing_cited_panics() {
        parse_machine("@@@verdict: ok\n@@@universe: 1\n@@@owned: 1\n@@@expected_owned: 1\n");
    }

    #[test]
    #[should_panic(expected = "machine block has owned")]
    fn missing_owned_panics() {
        parse_machine("@@@verdict: ok\n@@@universe: 1\n@@@cited: 1\n@@@expected_owned: 1\n");
    }

    #[test]
    #[should_panic(expected = "machine block has expected_owned")]
    fn missing_expected_owned_panics() {
        parse_machine("@@@verdict: ok\n@@@universe: 1\n@@@cited: 1\n@@@owned: 1\n");
    }

    #[test]
    #[should_panic(expected = "machine failure without code")]
    fn codeless_failure_panics() {
        parse_machine(
            "@@@verdict: fail\n@@@universe: 1\n@@@cited: 1\n@@@owned: 1\n@@@expected_owned: 1\n@@@failure: oops\n",
        );
    }

    #[test]
    #[should_panic(expected = "bad failure code")]
    fn bad_failure_code_panics() {
        parse_machine(
            "@@@verdict: fail\n@@@universe: 1\n@@@cited: 1\n@@@owned: 1\n@@@expected_owned: 1\n@@@failure: BAD details here\n",
        );
    }

    #[test]
    #[should_panic(expected = "machine line without key")]
    fn keyless_machine_line_panics() {
        parse_machine(
            "@@@verdict: ok\n@@@universe: 1\n@@@cited: 1\n@@@owned: 1\n@@@expected_owned: 1\n@@@garbage-no-colon\n",
        );
    }
}

/// The committed script invoked against `root`; callers add
/// `--crate-dir` and environment before running it with [`run`].
pub fn checker_cmd(root: &Path) -> Command {
    let mut command = Command::new("python3");
    command
        .arg("-I")
        .arg(script_path())
        .arg(root)
        .env("LC_ALL", "C");
    command
}

/// Run a configured checker command; return (exit_ok, verdict).
pub fn run(command: &mut Command) -> (bool, Verdict) {
    let output = command.output().expect("python3 runs the inventory script");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let verdict = parse_machine(&stdout);
    assert_eq!(
        output.status.success(),
        verdict.ok,
        "exit status agrees with the machine verdict:\n{stdout}"
    );
    (verdict.ok, verdict)
}

/// Run the committed script against `root` with an explicit crate dir.
pub fn run_checker(root: &Path, lane: &Path) -> (bool, Verdict) {
    let mut command = checker_cmd(root);
    command.arg("--crate-dir").arg(lane);
    run(&mut command)
}
