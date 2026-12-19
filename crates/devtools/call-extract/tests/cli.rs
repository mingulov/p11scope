//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! CLI shape: usage errors, JSON envelope, per-file typed errors.

use std::process::Command;

fn binary() -> std::path::PathBuf {
    let mut path = std::env::current_exe().expect("test exe");
    path.pop();
    if path.file_name().is_some_and(|name| name == "deps") {
        path.pop();
    }
    path.join("call-extract")
}

#[test]
fn usage_errors_exit_2() {
    for args in [vec![], vec!["--calls", "read"], vec!["only-a-file.rs"]] {
        let output = Command::new(binary()).args(&args).output().expect("run");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn json_envelope_and_file_error() {
    let dir = std::env::temp_dir().join(format!("call-extract-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ok = dir.join("ok-κ.rs");
    std::fs::write(&ok, "fn g() { std::fs::read(\"quoted\\nfile\"); }\n").unwrap();
    let bad = dir.join("bad.rs");
    std::fs::write(&bad, "fn broken( {\n").unwrap();
    let missing = dir.join("missing.rs");
    let files = [&ok, &bad, &missing, &ok].map(|p| p.to_str().unwrap());
    let output = Command::new(binary())
        .args(["--calls", "read", "--methods", "open"])
        .args(files)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schema"], 1);
    let mut canonical = serde_json::to_vec(&json).unwrap();
    canonical.push(b'\n');
    assert_eq!(output.stdout, canonical, "schema-1 canonical wire bytes");
    let actual_files: Vec<_> = json["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        actual_files, files,
        "input order and repetition must survive"
    );
    assert!(json["files"][0]["error"].is_null());
    assert_eq!(json["files"][1]["error"]["code"], "parse-error");
    assert_eq!(json["files"][2]["error"]["code"], "read-error");
    assert_eq!(json["files"][0]["calls"].as_array().unwrap().len(), 1);
    assert_eq!(
        json["files"][0]["calls"][0]["args"][0]["text"],
        r#""quoted\nfile""#
    );
    assert_eq!(json["files"][0], json["files"][3]);
    std::fs::remove_dir_all(&dir).unwrap();
}
