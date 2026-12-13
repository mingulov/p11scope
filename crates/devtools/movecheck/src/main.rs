//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The `movecheck` command line: verify a revision range move-only, or
//! inventory (`items`), classify (`kind`) and map (`where`) split files.
//!
//! Exit codes: 0 on success (verify only when the comparison is
//! move-only), 1 when verify reports a violation, 2 on usage or
//! processing errors (including typed refusals).

use std::path::PathBuf;

use p11scope_movecheck::{MoveError, git, items, kind, moves};

fn main() {
    std::process::exit(run(&std::env::args().collect::<Vec<_>>()));
}

fn run(args: &[String]) -> i32 {
    if args.len() < 2 {
        return usage();
    }
    match args[1].as_str() {
        "items" => cmd_items(&args[2..]),
        "kind" => cmd_kind(&args[2..]),
        "where" => cmd_where(&args[2..]),
        "-h" | "--help" | "help" => {
            print_help();
            0
        }
        "--version" => {
            println!("movecheck {}", env!("CARGO_PKG_VERSION"));
            0
        }
        flag if flag.starts_with('-') => cmd_verify(args),
        other => {
            eprintln!("movecheck: unknown subcommand {other}");
            usage()
        }
    }
}

fn print_help() {
    println!(
        "movecheck: verify a split commit move-only\n\
         \n\
         usage:\n  \
         movecheck --base REV --head REV [--json]\n  \
         movecheck items <file> [--json]\n  \
         movecheck kind <file> [--rev REV] [--json]\n  \
         movecheck where --base REV --head REV <file> [--json]\n\
         \n\
         exit codes: 0 move-only (verify) or success, 1 violations, 2 errors"
    );
}

fn usage() -> i32 {
    eprintln!(
        "usage: movecheck --base REV --head REV [--json] | items <file> | kind <file> | where --base REV --head REV <file>\n       run from anywhere inside the worktree; git queries always anchor at its top level"
    );
    2
}

/// A `--flag value` option plus `--json` / `--rev` handling shared by the
/// subcommands.
struct Options {
    base: Option<String>,
    head: Option<String>,
    rev: Option<String>,
    json: bool,
    positional: Vec<String>,
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut opts = Options {
        base: None,
        head: None,
        rev: None,
        json: false,
        positional: Vec::new(),
    };
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--base" => {
                index += 1;
                opts.base = Some(arg_value(args, index, "--base")?);
            }
            "--head" => {
                index += 1;
                opts.head = Some(arg_value(args, index, "--head")?);
            }
            "--rev" => {
                index += 1;
                opts.rev = Some(arg_value(args, index, "--rev")?);
            }
            "--json" => opts.json = true,
            other if other.starts_with('-') => return Err(format!("unknown flag {other}")),
            other => opts.positional.push(other.to_owned()),
        }
        index += 1;
    }
    Ok(opts)
}

fn arg_value(args: &[String], index: usize, flag: &str) -> Result<String, String> {
    args.get(index)
        .cloned()
        .ok_or_else(|| format!("{flag} needs a value"))
}

fn report_error(error: MoveError) -> i32 {
    eprintln!("movecheck: error: {error}");
    2
}

/// The repository top level, resolved once per git-backed command so
/// every query below runs there. Outside a worktree this is the clear
/// refusal (rev-parse names the problem).
fn toplevel() -> Result<std::path::PathBuf, MoveError> {
    git::repo_toplevel()
}

/// The module graphs of both compared revisions: roots, ownership
/// and edges for every declaration the proof may resolve.
fn revision_graphs(
    top: &std::path::Path,
    base: &str,
    head: &str,
) -> Result<
    (
        p11scope_movecheck::resolve::ModuleGraph,
        p11scope_movecheck::resolve::ModuleGraph,
    ),
    MoveError,
> {
    let base_graph = git::revision_graph(top, base)?;
    let head_graph = git::revision_graph(top, head)?;
    Ok((base_graph, head_graph))
}

fn cmd_verify(args: &[String]) -> i32 {
    let opts = match parse_options(&args[1..]) {
        Ok(opts) => opts,
        Err(problem) => {
            eprintln!("movecheck: {problem}");
            return usage();
        }
    };
    let (Some(base), Some(head)) = (opts.base, opts.head) else {
        eprintln!("movecheck: verify needs --base REV and --head REV");
        return usage();
    };
    if !opts.positional.is_empty() {
        eprintln!("movecheck: verify takes no file arguments");
        return usage();
    }
    let top = match toplevel() {
        Ok(top) => top,
        Err(error) => return report_error(error),
    };
    let revisions = match git::read_revision_files(&top, &base, &head) {
        Ok(revisions) => revisions,
        Err(error) => return report_error(error),
    };
    let (base_graph, head_graph) = match revision_graphs(&top, &base, &head) {
        Ok(graphs) => graphs,
        Err(error) => return report_error(error),
    };
    let options = moves::VerifyOptions {
        base_rev: base,
        head_rev: head,
        base_graph,
        head_graph,
        scope_files: Vec::new(),
    };
    let report = match moves::verify_files(&revisions.base, &revisions.head, &options) {
        Ok(report) => report,
        Err(error) => return report_error(error),
    };
    if opts.json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(error) => {
                eprintln!("movecheck: cannot render JSON: {error}");
                return 2;
            }
        }
    } else {
        print_report(&report);
    }
    if report.move_only { 0 } else { 1 }
}

fn print_report(report: &moves::MoveReport) {
    println!("movecheck: {}..{}", report.base, report.head);
    println!("files: {}", report.files.len());
    for file in &report.files {
        println!("  {} {}", file.status, file.path);
    }
    println!(
        "items: base {} head {}",
        report.items_base, report.items_head
    );
    println!("moved: {}", report.moved.len());
    for moved in &report.moved {
        println!(
            "  {} {}: {} -> {}",
            moved.kind, moved.name, moved.from, moved.to
        );
    }
    println!("allowed: {}", report.allowed.len());
    for entry in &report.allowed {
        println!("  {:?} {} {}", entry.kind, entry.site, entry.detail);
    }
    println!("renamed tests: {}", report.renamed_tests.len());
    for renamed in &report.renamed_tests {
        println!(
            "  {}: {} (+{})",
            renamed.file, renamed.name, renamed.added_segment
        );
    }
    for (root, path) in &report.pub_in_paths {
        println!("pub(in) for {root}: {path}");
    }
    println!("violations: {}", report.violations.len());
    for violation in &report.violations {
        if violation.detail.is_empty() {
            println!("  {:?} {}", violation.kind, violation.site);
        } else {
            println!(
                "  {:?} {} {}",
                violation.kind, violation.site, violation.detail
            );
        }
    }
    println!(
        "verdict: {}",
        if report.move_only {
            "MOVE-ONLY".to_owned()
        } else {
            format!("{} VIOLATIONS", report.violations.len())
        }
    );
}

fn cmd_items(args: &[String]) -> i32 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(problem) => {
            eprintln!("movecheck items: {problem}");
            return usage();
        }
    };
    if opts.positional.len() != 1
        || opts.base.is_some()
        || opts.head.is_some()
        || opts.rev.is_some()
    {
        eprintln!("movecheck items: usage: movecheck items <file> [--json]");
        return 2;
    }
    let rows = match items::inventory(&PathBuf::from(&opts.positional[0])) {
        Ok(rows) => rows,
        Err(error) => return report_error(error),
    };
    if opts.json {
        match serde_json::to_string_pretty(&rows) {
            Ok(json) => println!("{json}"),
            Err(error) => {
                eprintln!("movecheck: cannot render JSON: {error}");
                return 2;
            }
        }
        return 0;
    }
    println!("kind\tname\tstart\tend\tlines\tcfg\tvis\tenvelope");
    for row in &rows {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            row.kind, row.name, row.start, row.end, row.lines, row.cfg, row.vis, row.envelope
        );
    }
    0
}

fn cmd_kind(args: &[String]) -> i32 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(problem) => {
            eprintln!("movecheck kind: {problem}");
            return usage();
        }
    };
    if opts.positional.len() != 1 || opts.base.is_some() || opts.head.is_some() {
        eprintln!("movecheck kind: usage: movecheck kind <file> [--rev REV] [--json]");
        return 2;
    }
    let rev = opts.rev.unwrap_or_else(|| "HEAD".to_owned());
    let top = match toplevel() {
        Ok(top) => top,
        Err(error) => return report_error(error),
    };
    let rel = match repo_relative(&top, &opts.positional[0]) {
        Ok(rel) => rel,
        Err(error) => return report_error(error),
    };
    let row = match kind::kind_of(&top, &rel, &rev) {
        Ok(row) => row,
        Err(error) => return report_error(error),
    };
    if opts.json {
        match serde_json::to_string_pretty(&row) {
            Ok(json) => println!("{json}"),
            Err(error) => {
                eprintln!("movecheck: cannot render JSON: {error}");
                return 2;
            }
        }
        return 0;
    }
    println!("file: {}", row.file);
    println!("row: {}", row.row);
    println!(
        "path-loaded: {}",
        if row.path_loaded { "yes" } else { "no" }
    );
    println!("decl: {}", row.decl);
    println!("child-dir: {}", row.child_dir);
    0
}

/// Resolve a worktree path to a repo-relative path. Relative inputs
/// resolve against the caller's cwd (so subdirectories work) and are
/// then relativized to the already-resolved top level.
fn repo_relative(top: &std::path::Path, path: &str) -> Result<String, MoveError> {
    let absolute = PathBuf::from(path);
    let absolute = if absolute.is_absolute() {
        absolute
    } else {
        std::env::current_dir()
            .map_err(|error| {
                MoveError::Usage(format!("cannot read the working directory: {error}"))
            })?
            .join(path)
    };
    let relative = absolute.strip_prefix(top).map_err(|_| {
        MoveError::Usage(format!(
            "{path} is outside the repository at {}",
            top.display()
        ))
    })?;
    Ok(relative.to_string_lossy().replace('\\', "/"))
}

fn cmd_where(args: &[String]) -> i32 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(problem) => {
            eprintln!("movecheck where: {problem}");
            return usage();
        }
    };
    let (Some(base), Some(head)) = (opts.base, opts.head) else {
        eprintln!("movecheck where: needs --base REV and --head REV");
        return usage();
    };
    if opts.positional.len() != 1 {
        eprintln!("movecheck where: usage: movecheck where --base REV --head REV <file> [--json]");
        return 2;
    }
    let top = match toplevel() {
        Ok(top) => top,
        Err(error) => return report_error(error),
    };
    let revisions = match git::read_revision_files(&top, &base, &head) {
        Ok(revisions) => revisions,
        Err(error) => return report_error(error),
    };
    let (base_graph, head_graph) = match revision_graphs(&top, &base, &head) {
        Ok(graphs) => graphs,
        Err(error) => return report_error(error),
    };
    let options = moves::VerifyOptions {
        base_rev: base,
        head_rev: head,
        base_graph,
        head_graph,
        scope_files: Vec::new(),
    };
    let rel = match repo_relative(&top, &opts.positional[0]) {
        Ok(rel) => rel,
        Err(error) => return report_error(error),
    };
    let rows = match moves::where_moved(&rel, &revisions.base, &revisions.head, &options) {
        Ok(rows) => rows,
        Err(error) => return report_error(error),
    };
    if opts.json {
        match serde_json::to_string_pretty(&rows) {
            Ok(json) => println!("{json}"),
            Err(error) => {
                eprintln!("movecheck: cannot render JSON: {error}");
                return 2;
            }
        }
        return 0;
    }
    for row in &rows {
        match (&row.head, row.head_line) {
            (Some(head), Some(line)) => {
                println!("{} {} [{}] -> {head}:{line}", row.kind, row.name, row.chain);
            }
            _ => println!("{} {} [{}] -> (missing)", row.kind, row.name, row.chain),
        }
    }
    0
}
