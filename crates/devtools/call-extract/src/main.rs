//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `call-extract` CLI: syn-based call inventory as JSON.
//!
//! Usage: `call-extract --calls <csv> --methods <csv> FILE...`
//! `--calls` lists final path segments to report (API and wrapper
//! names); `--methods` lists method names to report. Prints one JSON
//! document `{"schema": 1, "files": [...]}` to stdout. Exit 0 (even
//! with per-file errors, which are typed inside); 2 on usage errors.

use std::collections::HashSet;
use std::path::PathBuf;

use p11scope_call_extract::extract::{Config, extract_file};

fn usage() -> ! {
    eprintln!("usage: call-extract --calls <csv> --methods <csv> FILE...");
    std::process::exit(2);
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut calls: Option<String> = None;
    let mut methods: Option<String> = None;
    let mut files: Vec<PathBuf> = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--calls" => calls = args.next(),
            "--methods" => methods = args.next(),
            other if other.starts_with("--calls=") => {
                calls = Some(other["--calls=".len()..].to_string());
            }
            other if other.starts_with("--methods=") => {
                methods = Some(other["--methods=".len()..].to_string());
            }
            other if other.starts_with('-') => usage(),
            _ => files.push(PathBuf::from(arg)),
        }
    }
    let (Some(calls), Some(methods)) = (calls, methods) else {
        usage();
    };
    if files.is_empty() {
        usage();
    }
    let split = |csv: &str| {
        csv.split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect::<HashSet<String>>()
    };
    let config = Config {
        path_names: split(&calls),
        method_names: split(&methods),
    };
    let docs: Vec<_> = files
        .iter()
        .map(|path| extract_file(path, &config))
        .collect();
    let output = serde_json::json!({ "schema": 1, "files": docs });
    println!("{}", serde_json::to_string(&output).expect("json"));
}
