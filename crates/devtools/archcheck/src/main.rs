// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The `archcheck` command line: `moves`, `layers`, `census`, `api`,
//! `sites`. See the plan's "Names shared between packets" for the exact
//! argument shapes.
//!
//! Exit codes: 0 on success (`moves` only when the comparison is
//! move-only), 1 when `moves` reports a difference, 2 on usage or
//! processing errors.

use std::path::PathBuf;

use p11scope_archcheck::{ArchError, api, census, layers, moves, sites};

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
        "moves" => cmd_moves(&args[1..]),
        "layers" => cmd_layers(&args[1..]),
        "census" => cmd_census(&args[1..]),
        "api" => cmd_api(&args[1..]),
        "sites" => cmd_sites(&args[1..]),
        "-h" | "--help" | "help" => {
            usage();
            0
        }
        other => {
            eprintln!("archcheck: unknown subcommand {other:?}");
            usage();
            2
        }
    }
}

fn usage() {
    eprintln!(
        "usage:\n\
         \x20 archcheck moves --base DIR --head DIR --files F... [--json]\n\
         \x20 archcheck layers --src DIR --table FILE [--json]\n\
         \x20 archcheck census --src DIR --owners FILE [--json]\n\
         \x20 archcheck api --crate DIR [--json]\n\
         \x20 archcheck sites --src DIR (--call SUFFIX | --allow LINT) [--json]"
    );
}

fn fail(error: ArchError) -> i32 {
    eprintln!("archcheck: error: {error}");
    2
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

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|arg| arg == name)
}

/// Every non-flag token after the first `--files`, up to the next flag.
fn files_after(args: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut take = false;
    for arg in args {
        if take {
            if arg.starts_with("--") {
                break;
            }
            out.push(PathBuf::from(arg));
        } else if arg == "--files" {
            take = true;
        }
    }
    out
}

fn cmd_moves(args: &[String]) -> i32 {
    let Some(base) = opt(args, "--base") else {
        eprintln!("archcheck moves: missing --base DIR");
        return 2;
    };
    let Some(head) = opt(args, "--head") else {
        eprintln!("archcheck moves: missing --head DIR");
        return 2;
    };
    let files = files_after(args);
    if files.is_empty() {
        eprintln!("archcheck moves: missing --files F...");
        return 2;
    }
    let report = match moves::verify(&PathBuf::from(&base), &PathBuf::from(&head), &files) {
        Ok(report) => report,
        Err(error) => return fail(error),
    };
    if flag(args, "--json") {
        let document = serde_json::json!({
            "schema": moves::SCHEMA,
            "base": base,
            "head": head,
            "files": files.iter().map(|file| file.display().to_string()).collect::<Vec<_>>(),
            "items_base": report.items_base,
            "items_head": report.items_head,
            "moved": report.moved,
            "changed": report.changed,
            "missing": report.missing,
            "extra": report.extra,
            "visibility_widened": report.visibility_widened,
            "reexports_added": report.reexports_added,
            "mods_created": report.mods_created,
            "move_only": report.is_move_only(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).unwrap_or_default()
        );
    } else {
        println!(
            "move-only: {}",
            if report.is_move_only() { "yes" } else { "no" }
        );
        println!(
            "items: base {} head {} moved {}",
            report.items_base, report.items_head, report.moved
        );
        println!(
            "visibility widened: {} re-exports added: {} mods created: {}",
            report.visibility_widened, report.reexports_added, report.mods_created
        );
        for (title, list) in [
            ("changed", &report.changed),
            ("missing", &report.missing),
            ("extra", &report.extra),
        ] {
            println!("{title} ({}):", list.len());
            for entry in list {
                println!("  {entry}");
            }
        }
    }
    if report.is_move_only() { 0 } else { 1 }
}

fn cmd_layers(args: &[String]) -> i32 {
    let Some(src) = opt(args, "--src") else {
        eprintln!("archcheck layers: missing --src DIR");
        return 2;
    };
    let Some(table) = opt(args, "--table") else {
        eprintln!("archcheck layers: missing --table FILE");
        return 2;
    };
    let table = match layers::load_table(&PathBuf::from(&table)) {
        Ok(table) => table,
        Err(error) => return fail(error),
    };
    let edges = match layers::upward_edges(&PathBuf::from(&src), &table) {
        Ok(edges) => edges,
        Err(error) => return fail(error),
    };
    if flag(args, "--json") {
        let document = serde_json::json!({ "schema": layers::SCHEMA, "src": src, "edges": edges });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).unwrap_or_default()
        );
    } else {
        println!("upward edge groups: {}", edges.len());
        for edge in &edges {
            println!(
                "  {} -> {} ({} -> {}): {} [{}]",
                edge.from_module,
                edge.to_module,
                edge.from_layer,
                edge.to_layer,
                edge.count,
                edge.sample
            );
        }
    }
    0
}

/// The `--owners` table (`architecture/paced-fields.toml`, owned by M3.1;
/// exemptions are accepted and ignored here: this tool reports every
/// collection field and lets the census test match exemptions).
#[derive(Debug, serde::Deserialize)]
struct OwnersFile {
    schema: String,
    owners: Vec<String>,
}

fn cmd_census(args: &[String]) -> i32 {
    let Some(src) = opt(args, "--src") else {
        eprintln!("archcheck census: missing --src DIR");
        return 2;
    };
    let Some(owners_path) = opt(args, "--owners") else {
        eprintln!("archcheck census: missing --owners FILE");
        return 2;
    };
    let text = match std::fs::read_to_string(&owners_path) {
        Ok(text) => text,
        Err(error) => {
            return fail(ArchError::Io {
                file: owners_path,
                error,
            });
        }
    };
    let owners_file: OwnersFile = match toml::from_str(&text) {
        Ok(parsed) => parsed,
        Err(error) => {
            return fail(ArchError::Schema {
                file: owners_path,
                message: format!("invalid owners table: {error}"),
            });
        }
    };
    if owners_file.schema != "p11scope-paced-fields/1" {
        return fail(ArchError::Schema {
            file: owners_path,
            message: format!(
                "expected schema \"p11scope-paced-fields/1\", found {:?}",
                owners_file.schema
            ),
        });
    }
    let src = PathBuf::from(&src);
    let fields = match census::collection_fields(&src, &owners_file.owners) {
        Ok(fields) => fields,
        Err(error) => return fail(error),
    };
    let admit_sites = match census::admit_sites(&src) {
        Ok(sites) => sites,
        Err(error) => return fail(error),
    };
    if flag(args, "--json") {
        let document = serde_json::json!({
            "schema": census::SCHEMA,
            "src": src.display().to_string(),
            "fields": fields,
            "admit_sites": admit_sites,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).unwrap_or_default()
        );
    } else {
        println!("collection fields: {}", fields.len());
        for field in &fields {
            println!(
                "  {}::{}: {} [{}]{}{} ({}:{})",
                field.owner,
                field.field,
                field.ty,
                field.container,
                if field.metered { " metered" } else { "" },
                if field.optional { " optional" } else { "" },
                field.file,
                field.line
            );
        }
        println!("admit sites: {}", admit_sites.len());
        for site in &admit_sites {
            println!(
                "  {} ({}:{} param {})",
                site.function, site.file, site.line, site.param
            );
        }
    }
    0
}

fn cmd_api(args: &[String]) -> i32 {
    let Some(crate_root) = opt(args, "--crate") else {
        eprintln!("archcheck api: missing --crate DIR");
        return 2;
    };
    let items = match api::public_items(&PathBuf::from(&crate_root)) {
        Ok(items) => items,
        Err(error) => return fail(error),
    };
    if flag(args, "--json") {
        let document = serde_json::json!({
            "schema": api::SCHEMA,
            "crate": crate_root,
            "items": items,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).unwrap_or_default()
        );
    } else {
        println!("public items: {}", items.len());
        for item in &items {
            println!(
                "  {} [{}] {} ({}:{})",
                item.path, item.kind, item.signature, item.file, item.line
            );
        }
    }
    0
}

fn cmd_sites(args: &[String]) -> i32 {
    let Some(src) = opt(args, "--src") else {
        eprintln!("archcheck sites: missing --src DIR");
        return 2;
    };
    let call = opt(args, "--call");
    let allow = opt(args, "--allow");
    let (mode, query, sites) = match (call, allow) {
        (Some(suffix), None) => {
            let found = match sites::calls_of(&PathBuf::from(&src), &suffix) {
                Ok(found) => found,
                Err(error) => return fail(error),
            };
            ("calls", suffix, found)
        }
        (None, Some(lint)) => {
            let found = match sites::allow_attrs(&PathBuf::from(&src), &lint) {
                Ok(found) => found,
                Err(error) => return fail(error),
            };
            ("allow", lint, found)
        }
        _ => {
            eprintln!("archcheck sites: need exactly one of --call SUFFIX and --allow LINT");
            return 2;
        }
    };
    if flag(args, "--json") {
        let document = serde_json::json!({
            "schema": sites::SCHEMA,
            "src": src,
            "mode": mode,
            "query": query,
            "sites": sites,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).unwrap_or_default()
        );
    } else {
        println!("sites ({mode} {query}): {}", sites.len());
        for site in &sites {
            println!(
                "  {}:{} {} [{}]",
                site.file, site.line, site.text, site.context
            );
        }
    }
    0
}
