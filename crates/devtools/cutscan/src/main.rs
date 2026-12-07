//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! cutscan command line: thin JSON wrapper over the library queries
//! used by `scripts/dev/cut-items.py`.

use std::path::PathBuf;
use std::process::ExitCode;

use p11scope_cutscan::{self as cutscan, Span};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("items") if args.len() == 3 => cutscan::items(&args[2])
            .and_then(|items| to_json(&serde_json::json!({ "items": items }))),
        Some("members") if args.len() == 5 => args[3]
            .parse::<u32>()
            .ok()
            .zip(args[4].parse::<u32>().ok())
            .map(|(start, end)| {
                cutscan::members(&args[2], start, end)
                    .and_then(|members| to_json(&serde_json::json!({ "members": members })))
            })
            .unwrap_or_else(|| Err("members needs integer start/end".to_string())),
        Some("widen") if args.len() >= 5 => parse_spans(&args[4..]).and_then(|spans| {
            cutscan::widen(&args[2], &args[3], &spans)
                .and_then(|edits| to_json(&serde_json::json!({ "edits": edits })))
        }),
        Some("check") if args.len() >= 4 => parse_spans(&args[3..]).and_then(|spans| {
            cutscan::check_spans(&args[2], &spans)
                .and_then(|()| to_json(&serde_json::json!({ "ok": true })))
        }),
        Some("mods") if args.len() == 3 => {
            let path = &args[2];
            match std::fs::read_to_string(path) {
                Err(error) => Err(format!("cannot read {path}: {error}")),
                Ok(text) => cutscan::mods::mods_of_source(&text)
                    .map_err(|error| format!("{path}: {error}"))
                    .and_then(|decls| to_json(&serde_json::json!({ "mods": decls }))),
            }
        }
        Some("depcheck") if args.len() >= 5 => parse_depcheck_rest(&args[5..]).and_then(
            |(cfgs, out_dirs, allowlist)| {
                read_allowlist(allowlist.as_deref()).and_then(|allow| {
                    cutscan::depcheck(&args[2], &args[3], &args[4], &cfgs, &out_dirs, &allow)
                        .and_then(|count| {
                            to_json(&serde_json::json!({ "ok": true, "files": count }))
                        })
                })
            },
        ),
        _ => Err("usage: cutscan items <file> | members <file> <start> <end> | widen <file> <pub-super-to> <start:end>... | check <file> <start:end>... | mods <file> | depcheck <source-root> <crate-root> <depinfo> [--cfg NAME]... [--out-dir PATH]... [--allowlist PATH]".to_string()),
    };
    match result {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("cutscan: {message}");
            ExitCode::FAILURE
        }
    }
}

fn to_json(value: &serde_json::Value) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|error| error.to_string())
}

/// Parsed `depcheck` tail flags: cfg universe, OUT_DIR candidates,
/// and the optional allowlist path.
type DepcheckRest = (Vec<String>, Vec<PathBuf>, Option<String>);

/// Parse repeatable `--cfg NAME` flags (the dep-info unit's cfg
/// universe), `--out-dir PATH` flags (its OUT_DIR candidates), and
/// one `--allowlist PATH` flag (its data-row authorizations).
fn parse_depcheck_rest(args: &[String]) -> Result<DepcheckRest, String> {
    let mut cfgs = Vec::new();
    let mut out_dirs = Vec::new();
    let mut allowlist = None;
    let mut index = 0;
    while index < args.len() {
        let flag = &args[index];
        if flag != "--cfg" && flag != "--out-dir" && flag != "--allowlist" {
            return Err(format!(
                "depcheck takes only --cfg NAME, --out-dir PATH and --allowlist PATH flags, got {flag:?}"
            ));
        }
        index += 1;
        let Some(value) = args.get(index) else {
            return Err(format!("depcheck {flag} needs a value"));
        };
        if flag == "--cfg" {
            cfgs.push(value.clone());
        } else if flag == "--out-dir" {
            out_dirs.push(PathBuf::from(value));
        } else if allowlist.replace(value.clone()).is_some() {
            return Err("depcheck takes only one --allowlist".to_string());
        }
        index += 1;
    }
    Ok((cfgs, out_dirs, allowlist))
}

/// Read and parse the JSON allowlist, or an empty one when no path
/// is given (every data site then refuses).
fn read_allowlist(path: Option<&str>) -> Result<cutscan::mods::Allowlist, String> {
    let Some(path) = path else {
        return Ok(cutscan::mods::Allowlist::default());
    };
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    cutscan::mods::Allowlist::parse(&text)
}

fn parse_spans(args: &[String]) -> Result<Vec<Span>, String> {
    args.iter()
        .map(|arg| {
            let (start, end) = arg
                .split_once(':')
                .ok_or_else(|| format!("span {arg:?} is not start:end"))?;
            let (start, end) = (
                start
                    .parse::<u32>()
                    .map_err(|_| format!("span {arg:?} is not start:end"))?,
                end.parse::<u32>()
                    .map_err(|_| format!("span {arg:?} is not start:end"))?,
            );
            if start == 0 || end < start {
                return Err(format!("span {arg:?} is empty or reversed"));
            }
            Ok(Span { start, end })
        })
        .collect()
}
