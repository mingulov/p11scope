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

/// Compare `(labels, lines)` against the golden, or record it.
pub fn check_or_record(name: &str, labels: &[String], lines: &[String]) {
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
        let mut text = String::new();
        for (label, line) in labels.iter().zip(lines) {
            text.push_str(label);
            text.push('\t');
            text.push_str(line);
            text.push('\n');
        }
        std::fs::write(&path, text).expect("golden records");
        eprintln!(
            "RECORDED {} golden lines to {} (review the diff: these values are now the contract)",
            labels.len(),
            path.display()
        );
        return;
    }
    let golden = std::fs::read_to_string(&path)
        .expect("golden exists; record it with SCOPEKIT_RECORD_GOLDEN=1");
    let mut golden_labels = Vec::new();
    let mut golden_lines = Vec::new();
    for (index, row) in golden.lines().enumerate() {
        let (label, line) = row
            .split_once('\t')
            .unwrap_or_else(|| panic!("golden {} line {} has no tab", path.display(), index + 1));
        golden_labels.push(label.to_string());
        golden_lines.push(line.to_string());
    }
    assert_eq!(
        labels, &golden_labels,
        "golden cases match; re-record intentionally and review the diff"
    );
    assert_eq!(lines.len(), golden_lines.len(), "one outcome per case");
    for (index, ((label, new), old)) in labels.iter().zip(lines).zip(&golden_lines).enumerate() {
        assert_eq!(new, old, "golden case {index}: {label}");
    }
}
