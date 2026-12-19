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
use std::io::{BufWriter, Write};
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
    let stdout = std::io::stdout().lock();
    let mut output = BufWriter::new(stdout);
    write_inventory(&mut output, &files, &config).expect("write JSON inventory");
}

fn write_inventory(
    output: &mut impl Write,
    files: &[PathBuf],
    config: &Config,
) -> std::io::Result<()> {
    // Match the schema-1 serde_json::Value wire order. A directly
    // serialized FileDoc would instead use declaration order.
    output.write_all(br#"{"files":["#)?;
    for (index, path) in files.iter().enumerate() {
        if index != 0 {
            output.write_all(b",")?;
        }
        let doc = serde_json::to_value(extract_file(path, config)).expect("json");
        serde_json::to_writer(&mut *output, &doc)?;
    }
    output.write_all(b"],\"schema\":1}\n")?;
    output.flush()
}
