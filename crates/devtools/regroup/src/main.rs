//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The `regroup` command line: `plan`, `apply`, `lift`, `verify`.
//!
//! Exit codes: 0 on the affirmative verdict, 1 on a negative verdict
//! (refusals, not-regroup-only: typed records on stdout), 2 on usage
//! or processing errors. Exit 2 also carries a strict-schema JSON
//! report on stdout (`ok: false` plus one typed record), so wrappers
//! classify failures from records, never from stderr text.
//! `--help` alone prints text and exits 0 (no run, no report).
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

use p11scope_regroup::{
    RegroupError, cargo, configs,
    report::{Record, Report},
};

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return fail(
            "regroup",
            "",
            RegroupError::Usage("no subcommand".to_string()),
        );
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
            usage();
            fail(
                "regroup",
                "",
                RegroupError::Usage(format!("unknown subcommand {other:?}")),
            )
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
        return fail(
            "plan",
            "",
            RegroupError::Usage("regroup plan: missing --spec".to_string()),
        );
    };
    let Some(tree) = opt(args, "--tree") else {
        return fail(
            "plan",
            &spec,
            RegroupError::Usage("regroup plan: missing --tree".to_string()),
        );
    };
    let names = opts(args, "--component");
    let spec_path = PathBuf::from(&spec);
    match p11scope_regroup::plan::plan(&spec_path, &PathBuf::from(tree), &names) {
        Ok(report) => emit(report),
        Err(error) => fail("plan", &spec, error),
    }
}

fn cmd_apply(args: &[String]) -> i32 {
    let Some(spec) = opt(args, "--spec") else {
        return fail(
            "apply",
            "",
            RegroupError::Usage("regroup apply: missing --spec".to_string()),
        );
    };
    let Some(tree) = opt(args, "--tree") else {
        return fail(
            "apply",
            &spec,
            RegroupError::Usage("regroup apply: missing --tree".to_string()),
        );
    };
    let names = opts(args, "--component");
    let inverse = flag(args, "--inverse");
    let reference = opt(args, "--reference").map(PathBuf::from);
    let configs_path = opt(args, "--configs");
    if inverse && configs_path.is_some() {
        return fail(
            "apply",
            &spec,
            RegroupError::Usage("regroup apply: --configs is not for --inverse".to_string()),
        );
    }
    let configs = match configs_path {
        Some(path) => match configs::load(&PathBuf::from(path)) {
            Ok(configs) => configs,
            Err(error) => return fail("apply", &spec, error),
        },
        None => configs::default_configs(),
    };
    let prefix = cargo::cargo_prefix();
    let spec_path = PathBuf::from(&spec);
    match p11scope_regroup::apply::apply(
        &spec_path,
        &PathBuf::from(tree),
        &names,
        &configs,
        &prefix,
        inverse,
        reference.as_deref(),
    ) {
        Ok(report) => emit(report),
        Err(error) => fail("apply", &spec, error),
    }
}

fn cmd_lift(args: &[String]) -> i32 {
    let Some(spec) = opt(args, "--spec") else {
        return fail(
            "lift",
            "",
            RegroupError::Usage("regroup lift: missing --spec".to_string()),
        );
    };
    let Some(tree) = opt(args, "--tree") else {
        return fail(
            "lift",
            &spec,
            RegroupError::Usage("regroup lift: missing --tree".to_string()),
        );
    };
    let names = opts(args, "--component");
    let inverse = flag(args, "--inverse");
    let reference = opt(args, "--reference").map(PathBuf::from);
    let configs_path = opt(args, "--configs");
    if inverse && configs_path.is_some() {
        return fail(
            "lift",
            &spec,
            RegroupError::Usage("regroup lift: --configs is not for --inverse".to_string()),
        );
    }
    let configs = match configs_path {
        Some(path) => match configs::load(&PathBuf::from(path)) {
            Ok(configs) => configs,
            Err(error) => return fail("lift", &spec, error),
        },
        None => configs::default_configs(),
    };
    let prefix = cargo::cargo_prefix();
    let spec_path = PathBuf::from(&spec);
    match p11scope_regroup::lift::lift(
        &spec_path,
        &PathBuf::from(tree),
        &names,
        &configs,
        &prefix,
        inverse,
        reference.as_deref(),
    ) {
        Ok(report) => emit(report),
        Err(error) => fail("lift", &spec, error),
    }
}

fn cmd_verify(args: &[String]) -> i32 {
    let Some(spec) = opt(args, "--spec") else {
        return fail(
            "verify",
            "",
            RegroupError::Usage("regroup verify: missing --spec".to_string()),
        );
    };
    let Some(base) = opt(args, "--base") else {
        return fail(
            "verify",
            &spec,
            RegroupError::Usage("regroup verify: missing --base".to_string()),
        );
    };
    let Some(head) = opt(args, "--head") else {
        return fail(
            "verify",
            &spec,
            RegroupError::Usage("regroup verify: missing --head".to_string()),
        );
    };
    let names = opts(args, "--component");
    let spec_path = PathBuf::from(&spec);
    match p11scope_regroup::verify::verify(
        &spec_path,
        &PathBuf::from(base),
        &PathBuf::from(head),
        &names,
    ) {
        Ok(report) => emit(report),
        Err(error) => fail("verify", &spec, error),
    }
}

/// Print the JSON report; 0 when affirmative, 1 otherwise.
fn emit(report: Report) -> i32 {
    println!("{}", report.render());
    if report.ok { 0 } else { 1 }
}

/// Hard failure: a strict-schema JSON report on stdout (`ok: false`
/// plus one typed record mirroring the error class) and exit 2.
/// The stderr line stays for humans; machines read the report.
fn fail(subcommand: &'static str, spec: &str, error: RegroupError) -> i32 {
    let mut report = Report::new(subcommand, &PathBuf::from(spec), &[]);
    report.refuse();
    let detail = error.to_string();
    match &error {
        RegroupError::Io { file, .. } => {
            let file = PathBuf::from(file);
            report.push(Record::site("io_error", &file, 1, 1, detail));
        }
        RegroupError::Schema { file, .. } => {
            let file = PathBuf::from(file);
            report.push(Record::site("schema_error", &file, 1, 1, detail));
        }
        RegroupError::Parse { file, .. } => {
            let file = PathBuf::from(file);
            report.push(Record::site("parse_error", &file, 1, 1, detail));
        }
        RegroupError::Cargo { .. } => {
            report.push(Record::plain("cargo_error", detail));
        }
        RegroupError::Usage(_) => {
            report.push(Record::plain("usage_error", detail));
        }
    }
    println!("{}", report.render());
    eprintln!("regroup: error: {error}");
    2
}

#[cfg(test)]
mod cli_tests {
    use super::{cmd_plan, flag, opt, opts};

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| word.to_string()).collect()
    }

    #[test]
    fn opt_reads_space_and_equals_forms() {
        let argv = args(&["--spec", "a.toml", "--tree=b"]);
        assert_eq!(opt(&argv, "--spec"), Some("a.toml".to_string()));
        assert_eq!(opt(&argv, "--tree"), Some("b".to_string()));
        assert_eq!(opt(&argv, "--missing"), None);
    }

    #[test]
    fn opts_collects_repeated_components() {
        let argv = args(&["--component", "x", "--component=y"]);
        assert_eq!(
            opts(&argv, "--component"),
            vec!["x".to_string(), "y".to_string()]
        );
        assert!(opts(&argv, "--missing").is_empty());
    }

    #[test]
    fn flag_detects_presence_only() {
        let argv = args(&["--inverse"]);
        assert!(flag(&argv, "--inverse"));
        assert!(!flag(&argv, "--configs"));
    }

    #[test]
    fn plan_without_spec_is_a_usage_error() {
        assert_eq!(cmd_plan(&[]), 2);
        assert_eq!(cmd_plan(&args(&["--spec", "s.toml"])), 2);
    }
}
