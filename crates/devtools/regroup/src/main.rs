//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The `regroup` command line: `plan`, `apply`, `lift`, `verify`.
//!
//! Exit codes: 0 on the affirmative verdict, 1 on a negative verdict
//! (refusals, not-regroup-only: typed records on stdout), 2 on usage
//! or processing errors.
//!
//! ```text
//! regroup plan --spec SPEC --tree DIR [--component NAME]...
//! regroup apply --spec SPEC --tree DIR [--component NAME]... [--configs FILE]
//! regroup apply --spec SPEC --tree DIR [--component NAME]... --inverse --reference DIR
//! regroup lift --spec SPEC --tree DIR [--component NAME]... [--configs FILE]
//! regroup lift --spec SPEC --tree DIR [--component NAME]... --inverse --reference DIR
//! regroup verify --spec SPEC --base DIR --head DIR [--component NAME]...
//! ```

use std::path::PathBuf;

use p11scope_regroup::{RegroupError, cargo, configs, report::Report};

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return 2;
    }
    match args[0].as_str() {
        "plan" => cmd_plan(&args[1..]),
        "apply" => cmd_apply(&args[1..]),
        "lift" => cmd_lift(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "-h" | "--help" | "help" => {
            usage();
            0
        }
        other => {
            eprintln!("regroup: unknown subcommand {other:?}");
            usage();
            2
        }
    }
}

fn usage() {
    eprintln!(
        "usage:\n\
         \x20 regroup plan --spec SPEC --tree DIR [--component NAME]...\n\
         \x20 regroup apply --spec SPEC --tree DIR [--component NAME]... [--configs FILE]\n\
         \x20 regroup apply --spec SPEC --tree DIR [--component NAME]... --inverse --reference DIR\n\
         \x20 regroup lift --spec SPEC --tree DIR [--component NAME]... [--configs FILE]\n\
         \x20 regroup lift --spec SPEC --tree DIR [--component NAME]... --inverse --reference DIR\n\
         \x20 regroup verify --spec SPEC --base DIR --head DIR [--component NAME]..."
    );
}

/// `--name value` or `--name=value`.
fn opt(args: &[String], name: &str) -> Option<String> {
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix(&format!("{name}=")) {
            return Some(value.to_owned());
        }
        if arg == name {
            return iter.next().cloned();
        }
    }
    None
}

/// Every `--name value` occurrence.
fn opts(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix(&format!("{name}=")) {
            out.push(value.to_owned());
        } else if arg == name
            && let Some(value) = iter.next()
        {
            out.push(value.clone());
        }
    }
    out
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|arg| arg == name)
}

fn cmd_plan(args: &[String]) -> i32 {
    let Some(spec) = opt(args, "--spec") else {
        eprintln!("regroup plan: missing --spec");
        return 2;
    };
    let Some(tree) = opt(args, "--tree") else {
        eprintln!("regroup plan: missing --tree");
        return 2;
    };
    let names = opts(args, "--component");
    match p11scope_regroup::plan::plan(&PathBuf::from(spec), &PathBuf::from(tree), &names) {
        Ok(report) => emit(report),
        Err(error) => fail(error),
    }
}

fn cmd_apply(args: &[String]) -> i32 {
    let Some(spec) = opt(args, "--spec") else {
        eprintln!("regroup apply: missing --spec");
        return 2;
    };
    let Some(tree) = opt(args, "--tree") else {
        eprintln!("regroup apply: missing --tree");
        return 2;
    };
    let names = opts(args, "--component");
    let inverse = flag(args, "--inverse");
    let reference = opt(args, "--reference").map(PathBuf::from);
    let configs_path = opt(args, "--configs");
    if inverse && configs_path.is_some() {
        eprintln!("regroup apply: --configs is not for --inverse");
        return 2;
    }
    let configs = match configs_path {
        Some(path) => match configs::load(&PathBuf::from(path)) {
            Ok(configs) => configs,
            Err(error) => return fail(error),
        },
        None => configs::default_configs(),
    };
    let prefix = cargo::cargo_prefix();
    match p11scope_regroup::apply::apply(
        &PathBuf::from(spec),
        &PathBuf::from(tree),
        &names,
        &configs,
        &prefix,
        inverse,
        reference.as_deref(),
    ) {
        Ok(report) => emit(report),
        Err(error) => fail(error),
    }
}

fn cmd_lift(args: &[String]) -> i32 {
    let Some(spec) = opt(args, "--spec") else {
        eprintln!("regroup lift: missing --spec");
        return 2;
    };
    let Some(tree) = opt(args, "--tree") else {
        eprintln!("regroup lift: missing --tree");
        return 2;
    };
    let names = opts(args, "--component");
    let inverse = flag(args, "--inverse");
    let reference = opt(args, "--reference").map(PathBuf::from);
    let configs_path = opt(args, "--configs");
    if inverse && configs_path.is_some() {
        eprintln!("regroup lift: --configs is not for --inverse");
        return 2;
    }
    let configs = match configs_path {
        Some(path) => match configs::load(&PathBuf::from(path)) {
            Ok(configs) => configs,
            Err(error) => return fail(error),
        },
        None => configs::default_configs(),
    };
    let prefix = cargo::cargo_prefix();
    match p11scope_regroup::lift::lift(
        &PathBuf::from(spec),
        &PathBuf::from(tree),
        &names,
        &configs,
        &prefix,
        inverse,
        reference.as_deref(),
    ) {
        Ok(report) => emit(report),
        Err(error) => fail(error),
    }
}

fn cmd_verify(args: &[String]) -> i32 {
    let Some(spec) = opt(args, "--spec") else {
        eprintln!("regroup verify: missing --spec");
        return 2;
    };
    let Some(base) = opt(args, "--base") else {
        eprintln!("regroup verify: missing --base");
        return 2;
    };
    let Some(head) = opt(args, "--head") else {
        eprintln!("regroup verify: missing --head");
        return 2;
    };
    let names = opts(args, "--component");
    match p11scope_regroup::verify::verify(
        &PathBuf::from(spec),
        &PathBuf::from(base),
        &PathBuf::from(head),
        &names,
    ) {
        Ok(report) => emit(report),
        Err(error) => fail(error),
    }
}

/// Print the JSON report; 0 when affirmative, 1 otherwise.
fn emit(report: Report) -> i32 {
    println!("{}", report.render());
    if report.ok { 0 } else { 1 }
}

fn fail(error: RegroupError) -> i32 {
    eprintln!("regroup: error: {error}");
    2
}
