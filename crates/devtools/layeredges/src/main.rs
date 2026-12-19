//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The `layeredges` command line: `layers` and `hot` checks (plus `--emit`
//! to print the observed table for a ratchet update).
//!
//! Exit codes: 0 on the affirmative verdict (no records), 1 on a negative
//! verdict (records on stdout), 2 on usage or processing errors. Exit 1
//! and 2 both carry a strict-schema JSON report on stdout
//! (`ok: false` plus typed records or one error record), so wrappers
//! classify failures from records, never from stderr text.
//!
//! ```text
//! layeredges layers --tree DIR --ratchet FILE
//! layeredges layers --tree DIR --ratchet FILE --emit
//! layeredges hot --tree DIR --ratchet FILE
//! layeredges hot --tree DIR --ratchet FILE --emit
//! ```

use std::path::PathBuf;

use p11scope_layeredges::{hotpath, layers};

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return fail("layeredges", "");
    }
    match args[0].as_str() {
        "layers" => cmd_layers(&args[1..]),
        "hot" => cmd_hot(&args[1..]),
        "-h" | "--help" | "help" => {
            usage();
            0
        }
        other => {
            usage();
            fail("layeredges", &format!("unknown subcommand {other:?}"))
        }
    }
}

struct Options {
    tree: PathBuf,
    ratchet: PathBuf,
    emit: bool,
}

fn parse_options(sub: &str, args: &[String]) -> Result<Options, String> {
    let mut tree: Option<PathBuf> = None;
    let mut ratchet: Option<PathBuf> = None;
    let mut emit = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tree" => {
                i += 1;
                tree = Some(PathBuf::from(args.get(i).ok_or("--tree needs a value")?));
            }
            "--ratchet" => {
                i += 1;
                ratchet = Some(PathBuf::from(args.get(i).ok_or("--ratchet needs a value")?));
            }
            "--emit" => emit = true,
            other => return Err(format!("{sub}: unknown flag {other:?}")),
        }
        i += 1;
    }
    Ok(Options {
        tree: tree.ok_or(format!("{sub}: missing --tree DIR"))?,
        ratchet: ratchet.ok_or(format!("{sub}: missing --ratchet FILE"))?,
        emit,
    })
}

fn cmd_layers(args: &[String]) -> i32 {
    let opts = match parse_options("layers", args) {
        Ok(opts) => opts,
        Err(message) => {
            usage();
            return fail("layers", &message);
        }
    };
    if opts.emit {
        return match layers::emit_edges(&opts.tree, &opts.ratchet) {
            Ok(text) => {
                print!("{text}");
                0
            }
            Err(e) => fail("layers", &e.to_string()),
        };
    }
    match layers::check(&opts.tree, &opts.ratchet) {
        Ok(records) => verdict(&records),
        Err(e) => fail("layers", &e.to_string()),
    }
}

fn cmd_hot(args: &[String]) -> i32 {
    let opts = match parse_options("hot", args) {
        Ok(opts) => opts,
        Err(message) => {
            usage();
            return fail("hot", &message);
        }
    };
    if opts.emit {
        return match hotpath::emit(&opts.tree, &opts.ratchet) {
            Ok(text) => {
                print!("{text}");
                0
            }
            Err(e) => fail("hot", &e.to_string()),
        };
    }
    match hotpath::check(&opts.tree, &opts.ratchet) {
        Ok(records) => verdict(&records),
        Err(e) => fail("hot", &e.to_string()),
    }
}

fn verdict<T: serde::Serialize>(records: &[T]) -> i32 {
    let ok = records.is_empty();
    let report = serde_json::json!({"ok": ok, "records": records});
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("records serialize")
    );
    if ok { 0 } else { 1 }
}

fn fail(check: &str, message: &str) -> i32 {
    let report = serde_json::json!({
        "ok": false,
        "records": [{"kind": "error", "check": check, "message": message}],
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("error serializes")
    );
    eprintln!("layeredges {check}: error: {message}");
    2
}

fn usage() {
    eprintln!("usage:");
    eprintln!("  layeredges layers --tree DIR --ratchet FILE");
    eprintln!("  layeredges layers --tree DIR --ratchet FILE --emit");
    eprintln!("  layeredges hot --tree DIR --ratchet FILE");
    eprintln!("  layeredges hot --tree DIR --ratchet FILE --emit");
}
