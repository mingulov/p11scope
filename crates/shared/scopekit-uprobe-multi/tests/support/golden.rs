//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Pinned behavioral golden: the port's outcomes must equal the base
//! behavior recorded in `tests/data/<name>.txt`, line for line. Each
//! golden line is `<label>\t<outcome>`; labels pin the harness inputs
//! (a changed corpus fails even when outcomes agree) and outcomes pin
//! the behavior. Re-record with `SCOPEKIT_RECORD_GOLDEN=1` and review
//! the diff: the recorded values become the contract. Included via
//! `#[path]` by the golden differential tests.

use std::path::PathBuf;

/// Render golden rows; labels and outcomes must be separator-free.
fn render_golden(labels: &[String], lines: &[String]) -> String {
    assert_eq!(labels.len(), lines.len(), "one line per label");
    assert!(!labels.is_empty(), "golden corpus is nonempty");
    for label in labels {
        assert!(
            !label.contains(['\t', '\n']),
            "golden label has no separators: {label:?}"
        );
    }
    for line in lines {
        assert!(
            !line.contains(['\t', '\n']),
            "golden outcome is one line: {line:?}"
        );
    }
    let mut text = String::new();
    for (label, line) in labels.iter().zip(lines) {
        text.push_str(label);
        text.push('\t');
        text.push_str(line);
        text.push('\n');
    }
    text
}

/// Parse golden rows; every row carries exactly one tab.
fn parse_golden(path: &std::path::Path, text: &str) -> (Vec<String>, Vec<String>) {
    let mut labels = Vec::new();
    let mut lines = Vec::new();
    for (index, row) in text.lines().enumerate() {
        let (label, line) = row
            .split_once('\t')
            .unwrap_or_else(|| panic!("golden {} line {} has no tab", path.display(), index + 1));
        labels.push(label.to_string());
        lines.push(line.to_string());
    }
    (labels, lines)
}

/// Compare `(labels, lines)` against the golden, or record it.
pub fn check_or_record(name: &str, labels: &[String], lines: &[String]) {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "data",
        &format!("{name}.txt"),
    ]
    .iter()
    .collect();
    if std::env::var_os("SCOPEKIT_RECORD_GOLDEN").is_some() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("golden dir creates");
        }
        std::fs::write(&path, render_golden(labels, lines)).expect("golden records");
        eprintln!(
            "RECORDED {} golden lines to {} (review the diff: these values are now the contract)",
            labels.len(),
            path.display()
        );
        return;
    }
    let golden = std::fs::read_to_string(&path)
        .expect("golden exists; record it with SCOPEKIT_RECORD_GOLDEN=1");
    let (golden_labels, golden_lines) = parse_golden(&path, &golden);
    assert_eq!(
        labels, &golden_labels,
        "golden cases match; re-record intentionally and review the diff"
    );
    assert_eq!(lines.len(), golden_lines.len(), "one outcome per case");
    for (index, ((label, new), old)) in labels.iter().zip(lines).zip(&golden_lines).enumerate() {
        assert_eq!(new, old, "golden case {index}: {label}");
    }
}

// Unconditional: this file compiles only inside test binaries, so every
// #[test] here always runs (a #[cfg(test)] gate could silently vanish).
mod tests {
    use super::{check_or_record, parse_golden, render_golden};
    use std::panic::AssertUnwindSafe;
    use std::path::PathBuf;

    #[test]
    fn render_round_trips() {
        let labels = ["a".to_string(), "b".to_string()];
        let lines = ["1".to_string(), "2".to_string()];
        let (parsed_labels, parsed_lines) =
            parse_golden(&PathBuf::from("unit"), &render_golden(&labels, &lines));
        assert_eq!(parsed_labels, labels);
        assert_eq!(parsed_lines, lines);
    }

    #[test]
    #[should_panic(expected = "golden label has no separators")]
    fn tabbed_label_panics() {
        render_golden(&["a\tb".to_string()], &["1".to_string()]);
    }

    #[test]
    #[should_panic(expected = "golden outcome is one line")]
    fn multiline_outcome_panics() {
        render_golden(&["a".to_string()], &["1\n2".to_string()]);
    }

    #[test]
    #[should_panic(expected = "has no tab")]
    fn tabless_row_panics() {
        parse_golden(&PathBuf::from("unit"), "no-tab-here\n");
    }

    #[test]
    #[should_panic(expected = "one line per label")]
    fn render_len_mismatch_panics() {
        render_golden(&["a".to_string(), "b".to_string()], &["1".to_string()]);
    }

    #[test]
    #[should_panic(expected = "golden corpus is nonempty")]
    fn render_empty_panics() {
        let empty: Vec<String> = Vec::new();
        render_golden(&empty, &empty);
    }

    #[test]
    fn missing_golden_panics() {
        if std::env::var_os("SCOPEKIT_RECORD_GOLDEN").is_some() {
            eprintln!("skipped under record mode");
            return;
        }
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            check_or_record("no-such-golden-xyz", &["a".to_string()], &["1".to_string()])
        }));
        let message = result.unwrap_err();
        let text = message
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| message.downcast_ref::<&str>().map(ToString::to_string))
            .expect("panic carries a message");
        assert!(
            text.contains("record it with SCOPEKIT_RECORD_GOLDEN=1"),
            "missing golden names the remedy: {text}"
        );
    }

    #[test]
    fn lines_len_mismatch_panics() {
        if std::env::var_os("SCOPEKIT_RECORD_GOLDEN").is_some() {
            eprintln!("skipped under record mode");
            return;
        }
        let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "data", "api.txt"]
            .iter()
            .collect();
        let golden = std::fs::read_to_string(&path).expect("api golden exists");
        let (labels, _) = parse_golden(&path, &golden);
        let empty: Vec<String> = Vec::new();
        let result =
            std::panic::catch_unwind(AssertUnwindSafe(|| check_or_record("api", &labels, &empty)));
        assert!(result.is_err(), "short outcomes must panic");
    }

    #[test]
    fn label_mismatch_panics() {
        // Bogus labels with REAL outcomes: only the labels assertion
        // can fire, isolating it from the outcome assertions.
        if std::env::var_os("SCOPEKIT_RECORD_GOLDEN").is_some() {
            eprintln!("skipped under record mode");
            return;
        }
        let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "data", "api.txt"]
            .iter()
            .collect();
        let golden = std::fs::read_to_string(&path).expect("api golden exists");
        let (labels, lines) = parse_golden(&path, &golden);
        let bogus = vec!["bogus".to_string(); labels.len()];
        let result =
            std::panic::catch_unwind(AssertUnwindSafe(|| check_or_record("api", &bogus, &lines)));
        assert!(result.is_err(), "mismatched labels must panic");
    }

    #[test]
    fn outcome_mismatch_panics() {
        if std::env::var_os("SCOPEKIT_RECORD_GOLDEN").is_some() {
            eprintln!("skipped under record mode");
            return;
        }
        let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "data", "api.txt"]
            .iter()
            .collect();
        let golden = std::fs::read_to_string(&path).expect("api golden exists");
        let (labels, _) = parse_golden(&path, &golden);
        let wrong = vec!["wrong".to_string(); labels.len()];
        let result =
            std::panic::catch_unwind(AssertUnwindSafe(|| check_or_record("api", &labels, &wrong)));
        assert!(result.is_err(), "mismatched outcomes must panic");
    }
}
