//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Driver-environment closure: every Python/shell/`env` spawn that could
//! hide an `LLVM_PROFILE_FILE` scrub from the coverage `rest` partition
//! must be dispositioned, and the disposition set must stay complete.
//!
//! Under `cargo llvm-cov` an instrumented binary spawned without
//! `LLVM_PROFILE_FILE` writes `default_*.profraw` into its cwd. The Rust
//! side of that class is pinned by `coverage_env_closure`; this test
//! covers the driver side: `sudo`/`su`/`runuser`/`setpriv` wrappers,
//! `env -i`/`-u`, `LLVM_PROFILE_FILE` overrides and removals, `sh -c`
//! bodies, `shell=True` strings, computed programs, `os.environ`
//! mutations and embedded fixture scripts. The inventory comes from
//! `tests/scan_driver_env.py` (run live, so it can never go stale);
//! this test checks it is unchanged (hash plus mechanical counts),
//! re-derives rest reachability (every `.rs` file except
//! `tests/artifact_contracts.rs`, through script edges and imports),
//! and requires a verdict for every site:
//!
//! - a rest-reached site must have a `manual` row in
//!   `tests/coverage_driver_dispositions.tsv` with matching program
//!   and env columns (a human read the cited code); the evidence
//!   opens with `(a)` (the child environment preserves the variable)
//!   or `(b)` (foreign with proof), and every `(a)` site must have a
//!   rest path that never enters a scrubbed file;
//! - a rest-unreached non-wrapper spawn whose env proves `inherit/ok`
//!   and shares its line with no wrapper row takes `R-inherit`;
//! - any other rest-unreached site takes `R-unreached` (it cannot run
//!   in `rest`; the contracts/python/scripts jobs run no `llvm-cov`);
//! - every `rs-shebang` row takes `R-shebang`: the embedded script
//!   text near the shebang must contain no scrub keywords.
//!
//! `llvm_scrubs` and `preexec_clashes` must stay empty, the
//! `unresolved` and `scrubbed_roots` sets must equal their pins, and
//! every scrubbed-reachable rest-reached site must be manual (rules
//! never cover a site under a scrubbed ancestor). A new, moved or
//! edited site fails here until a human dispositions it; the ignored
//! `dump_driver_counts` test prints the mechanical pins for review.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;

const SCANNER: &str = "tests/scan_driver_env.py";
const DISPOSITIONS_TSV: &str = include_str!("coverage_driver_dispositions.tsv");
const COUNTS_TSV: &str = include_str!("coverage_driver_counts.tsv");

/// sha256 over the canonical inventory (sorted site/edge/import lines).
const SITE_HASH: &str = "4c1606957c939a788b2feeb4b6189cec1d4bc85a1b6bf2db49b9af5cdda28429";

/// sha256 over the sorted scanned-file set (one path per line).
const SCANNED_HASH: &str = "e6f8484172bae248b3ff2346f58e28da3feb423ce5c45f6990c93dde750f3eb8";

/// Pinned scanned-file count (catches add/remove without hashing).
const SCANNED_COUNT: usize = 2404;

/// Rest-executed files the edge graph cannot see (evidence below):
/// basename/PATH-executed fixtures, seeded into reachability so a
/// site appearing in one fails undispositioned instead of taking
/// `R-unreached`. `driver_closure` asserts every entry is scanned.
const EXECUTED: &[&str] = &[
    // tests/bpf_build_tools.rs: linked (`:27`), selected (`:51`,
    // `:172`, `:274`, `:288`, `:364`), PATH-decoy/fallback
    // (`:61`, `:196`, `:236`), negative selection (`:351-355`).
    "tests/fixtures/bpf-build-tools/fallback/cargo",
    "tests/fixtures/bpf-build-tools/path-decoy/cargo",
    "tests/fixtures/bpf-build-tools/query-empty-rustc",
    "tests/fixtures/bpf-build-tools/query-failure-rustc",
    "tests/fixtures/bpf-build-tools/query-missing-lib-rustc",
    "tests/fixtures/bpf-build-tools/query-multiline-rustc",
    "tests/fixtures/bpf-build-tools/query-relative-rustc",
    "tests/fixtures/bpf-build-tools/recording-rustc",
    "tests/fixtures/bpf-build-tools/selected-cargo",
    "tests/fixtures/bpf-build-tools/selected-rustc",
];

/// Constructs that scrub (or override) the child's environment.
const WRAPPER_CONSTRUCTS: &[&str] = &[
    "py-sudo",
    "py-su",
    "py-runuser",
    "py-chroot",
    "py-setpriv",
    "sh-sudo",
    "sh-su",
    "sh-runuser",
    "sh-chroot",
    "sh-setpriv",
    "sh-sudo-var",
    "py-env-i",
    "sh-env-i",
    "py-env-u-llvm",
    "sh-env-u-llvm",
    "py-env-llvm",
    "sh-env-llvm",
    "sh-unset-llvm",
    "sh-unexport-llvm",
];

/// Subprocess calls with an explicit `env=` shape row.
const ENV_FAMILY: &[&str] = &[
    "run-env",
    "popen-env",
    "call-env",
    "check-call-env",
    "check-output-env",
];

/// Scanner failure markers: unscanned content fails flat.
const FAILURE_CONSTRUCTS: &[&str] = &[
    "py-unreadable",
    "py-unparseable",
    "sh-unreadable",
    "sh-py-unparseable",
    "sh-unbalanced",
    "unknown-interpreter",
];

/// Pinned `(file, line, raw)` triples the scanner could not resolve.
const UNRESOLVED: &[(&str, u64, &str)] = &[(
    "tests/python/test_upgrade_regenerate.py",
    0,
    "$1/capture-env.sh",
)];

/// Suites launched through an `env_clear` chain (change = review).
const SCRUBBED_ROOTS: &[&str] = &[
    "scripts/build-release.sh",
    "scripts/receipt-build-subject.py",
    "tests/python/test_receipt_borrowed_descriptor_admission.py",
    "tests/python/test_receipt_discovery_api.py",
    "tests/python/test_receipt_input_v1_contract.py",
    "tests/python/test_receipt_ledger.py",
    "tests/python/test_receipt_semantic_close.py",
    "tests/python/test_receipt_semantic_dup.py",
    "tests/python/test_receipt_semantic_dup2.py",
    "tests/python/test_receipt_semantic_exec.py",
    "tests/python/test_receipt_semantic_fd_table_mutator.py",
    "tests/python/test_receipt_semantic_open_description.py",
    "tests/python/test_receipt_semantic_syscall.py",
    "tests/python/test_receipt_semantic_topology.py",
];

/// Directories the scanner never descends into (mirrored exactly).
const SKIP_DIRS: &[&str] = &["target", ".git", "third-party", "spike"];

/// One inventoried site.
#[derive(Clone, Debug)]
struct Site {
    file: String,
    scope: String,
    occurrence: u64,
    line: u64,
    construct: String,
    program: String,
    env: String,
}

/// One human disposition row.
#[derive(Clone, Debug)]
struct Disposition {
    file: String,
    scope: String,
    occurrence: u64,
    construct: String,
    program: String,
    env: String,
    evidence: String,
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Run the scanner live and parse its JSON inventory.
fn run_scanner(root: &std::path::Path) -> serde_json::Value {
    let output = Command::new("python3")
        .arg("-I")
        .arg(SCANNER)
        .current_dir(root)
        .output()
        .expect("driver closure: cannot run tests/scan_driver_env.py");
    assert!(
        output.status.success(),
        "driver closure: scanner failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("driver closure: scanner printed invalid JSON")
}

fn parse_sites(inventory: &serde_json::Value) -> Vec<Site> {
    inventory["sites"]
        .as_array()
        .expect("sites must be an array")
        .iter()
        .map(|site| Site {
            file: site["file"].as_str().expect("site.file").to_string(),
            scope: site["scope"].as_str().expect("site.scope").to_string(),
            occurrence: site["occurrence"].as_u64().expect("site.occurrence"),
            line: site["line"].as_u64().expect("site.line"),
            construct: site["construct"]
                .as_str()
                .expect("site.construct")
                .to_string(),
            program: site["program"].as_str().expect("site.program").to_string(),
            env: site["env"].as_str().expect("site.env").to_string(),
        })
        .collect()
}

fn parse_pairs(inventory: &serde_json::Value, key: &str) -> Vec<(String, String)> {
    let empty = Vec::new();
    inventory[key]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .map(|pair| {
            let pair = pair.as_array().expect("edge pair");
            (
                pair[0].as_str().expect("edge from").to_string(),
                pair[1].as_str().expect("edge to").to_string(),
            )
        })
        .collect()
}

/// Canonical hash input: sorted site/edge/import lines.
fn canonical_lines(
    sites: &[Site],
    edges: &[(String, String)],
    imports: &[(String, String)],
) -> Vec<String> {
    let mut lines = Vec::new();
    for site in sites {
        lines.push(
            [
                "S",
                site.file.as_str(),
                site.scope.as_str(),
                &site.occurrence.to_string(),
                site.construct.as_str(),
                site.program.as_str(),
                site.env.as_str(),
            ]
            .join("\0"),
        );
    }
    for (from, to) in edges {
        lines.push(["E", from.as_str(), to.as_str()].join("\0"));
    }
    for (from, to) in imports {
        lines.push(["I", from.as_str(), to.as_str()].join("\0"));
    }
    lines.sort();
    lines
}

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Every `.rs` file except `tests/artifact_contracts.rs` (rest roots).
fn rust_roots(root: &std::path::Path) -> BTreeSet<String> {
    let mut roots = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || name == "__pycache__" {
                continue;
            }
            let path = entry.path();
            if path.is_dir() {
                if !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push(path);
                }
                continue;
            }
            if !name.ends_with(".rs") {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .expect("walk stays under root")
                .to_string_lossy()
                .into_owned();
            if rel != "tests/artifact_contracts.rs" {
                roots.insert(rel);
            }
        }
    }
    roots
}

/// Fixpoint closure of `seeds` through `adj`, never entering `avoid`.
fn close_avoiding(
    seeds: &BTreeSet<String>,
    adj: &BTreeMap<String, Vec<String>>,
    avoid: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack: Vec<String> = seeds.iter().cloned().collect();
    while let Some(next) = stack.pop() {
        if avoid.contains(&next) || !seen.insert(next.clone()) {
            continue;
        }
        if let Some(targets) = adj.get(&next) {
            stack.extend(targets.iter().cloned());
        }
    }
    seen
}

/// Scrubbed roots that can spawn (fail-closed list).
///
/// Only Python roots are checked (`spawn_free` is per-Python-file):
/// a root missing from the map flags like a spawn (a dropped file
/// hides the same fact). Shell roots legitimately spawn (drivers);
/// reached ones are per-site reviewed instead. The transitive
/// closure is deliberately not enforced file-globally: closure
/// files span scrubbed and unscrubbed entries (ten legitimate
/// spawns under the rest path), which needs mode-sensitive
/// reachability, an escalated owner decision.
fn scrubbed_root_spawns(
    scrubbed: &BTreeSet<String>,
    spawn_free: &BTreeMap<String, bool>,
) -> Vec<String> {
    let mut offenders: Vec<String> = scrubbed
        .iter()
        .filter(|root| root.ends_with(".py"))
        .filter(|root| spawn_free.get(root.as_str()) != Some(&true))
        .cloned()
        .collect();
    offenders.sort();
    offenders
}

/// Fixpoint closure of `seeds` through `adj`.
fn close(seeds: &BTreeSet<String>, adj: &BTreeMap<String, Vec<String>>) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack: Vec<String> = seeds.iter().cloned().collect();
    while let Some(next) = stack.pop() {
        if !seen.insert(next.clone()) {
            continue;
        }
        if let Some(targets) = adj.get(&next) {
            stack.extend(targets.iter().cloned());
        }
    }
    seen
}

fn parse_dispositions() -> Vec<Disposition> {
    let mut rows = Vec::new();
    for (index, line) in DISPOSITIONS_TSV.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("file\t") {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            fields.len(),
            8,
            "dispositions line {}: want 8 tab fields, got {}",
            index + 1,
            fields.len()
        );
        assert_eq!(
            fields[6],
            "manual",
            "dispositions line {}: verdict must be manual",
            index + 1
        );
        rows.push(Disposition {
            file: fields[0].to_string(),
            scope: fields[1].to_string(),
            occurrence: fields[2].parse().expect("occurrence must be a number"),
            construct: fields[3].to_string(),
            program: fields[4].to_string(),
            env: fields[5].to_string(),
            evidence: fields[7].to_string(),
        });
    }
    rows
}

fn parse_counts() -> (usize, BTreeMap<String, usize>, BTreeMap<String, usize>) {
    let mut total = None;
    let mut constructs = BTreeMap::new();
    let mut files = BTreeMap::new();
    for (index, line) in COUNTS_TSV.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            fields.len(),
            3,
            "counts line {}: want 3 tab fields",
            index + 1
        );
        let count: usize = fields[2].parse().expect("count must be a number");
        match fields[0] {
            "total" => total = Some(count),
            "construct" => {
                constructs.insert(fields[1].to_string(), count);
            }
            "file" => {
                files.insert(fields[1].to_string(), count);
            }
            section => panic!("counts line {}: unknown section {section}", index + 1),
        }
    }
    (total.expect("counts must pin a total"), constructs, files)
}

/// Whether `word` appears with word boundaries (ASCII alnum plus `_`).
fn has_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let needle = word.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return false;
    }
    let is_word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    bytes
        .windows(needle.len())
        .enumerate()
        .any(|(pos, window)| {
            window == needle
                && (pos == 0 || !is_word(bytes[pos - 1]))
                && (pos + needle.len() == bytes.len() || !is_word(bytes[pos + needle.len()]))
        })
}

/// Unescape the common Rust string escapes (single pass).
fn unescape_common(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(next) = chars.next() {
        if next != '\\' {
            out.push(next);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Embedded fixture scripts must not hide a scrub: no `sudo`, `env -i`
/// / `env -u`, `LLVM_PROFILE_FILE`, or an `unset` paired with the
/// variable, in the shebang line plus surrounding string lines.
fn shebang_region_clean(root: &std::path::Path, file: &str, line: u64) -> bool {
    let text = match std::fs::read_to_string(root.join(file)) {
        Ok(text) => text,
        Err(_) => return false,
    };
    let lines: Vec<&str> = text.lines().collect();
    if line == 0 || line as usize > lines.len() {
        return false;
    }
    let start = line.saturating_sub(3) as usize;
    let end = (line as usize + 10).min(lines.len());
    // Fixture scripts are usually one Rust string with `\n` escapes;
    // without unescaping, the `n` of `\nsudo` glues to the keyword
    // and word matching misses it. (`\xNN`/`\u{...}` stay escaped:
    // the shebang row's content hash still trips on any such edit,
    // and a human reviews the new literal.)
    let region = unescape_common(&lines[start..end].join("\n")).to_lowercase();
    if has_word(&region, "sudo") {
        return false;
    }
    for probe in ["env -i", "env -u", "llvm_profile_file"] {
        if region.contains(probe) {
            return false;
        }
    }
    if has_word(&region, "unset") && region.contains("llvm") {
        return false;
    }
    true
}

/// Verdict for one site: `None` means undispositioned (fails).
fn verdict(
    site: &Site,
    reached: &BTreeSet<String>,
    manual: &BTreeMap<(String, String, u64, String), &Disposition>,
    wrapper_lines: &BTreeSet<(String, u64)>,
) -> Option<&'static str> {
    if site.construct == "rs-shebang" {
        // Content-checked by the caller; the verdict is structural.
        return Some("R-shebang");
    }
    let key = (
        site.file.clone(),
        site.scope.clone(),
        site.occurrence,
        site.construct.clone(),
    );
    if let Some(row) = manual.get(&key) {
        if row.program == site.program && row.env == site.env {
            return Some("manual");
        }
        return None;
    }
    if reached.contains(&site.file) {
        return None;
    }
    if ENV_FAMILY.contains(&site.construct.as_str())
        && site.env.ends_with("inherit/ok")
        && !WRAPPER_CONSTRUCTS.contains(&site.construct.as_str())
        && !wrapper_lines.contains(&(site.file.clone(), site.line))
    {
        return Some("R-inherit");
    }
    Some("R-unreached")
}

#[test]
fn driver_closure() {
    let root = workspace_root();
    let inventory = run_scanner(&root);
    let sites = parse_sites(&inventory);
    let edges = parse_pairs(&inventory, "edges");
    let imports = parse_pairs(&inventory, "imports");
    let mut failures: Vec<String> = Vec::new();

    // Freshness and completeness pins: any new, moved or edited site,
    // edge or import fails until a human re-pins the reviewed tree.
    let mut canonical = canonical_lines(&sites, &edges, &imports);
    canonical.sort();
    let hash = sha256_hex(&(canonical.join("\n") + "\n"));
    if hash != SITE_HASH {
        failures.push(format!(
            "inventory hash drift: got {hash}, pinned {SITE_HASH} \
             (run dump_driver_counts, review the diff, re-pin)"
        ));
    }
    let mut scanned: Vec<String> = inventory["scanned"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|path| path.as_str().expect("scanned path").to_string())
        .collect();
    scanned.sort();
    let scanned_hash = sha256_hex(&(scanned.join("\n") + "\n"));
    if scanned_hash != SCANNED_HASH {
        failures.push(format!(
            "scanned-set drift: got {scanned_hash} ({} files), pinned \
             {SCANNED_HASH} ({SCANNED_COUNT} files) (run \
             dump_driver_counts, review the diff, re-pin)",
            scanned.len()
        ));
    }
    if scanned.len() != SCANNED_COUNT {
        failures.push(format!(
            "scanned count drift: got {}, pinned {SCANNED_COUNT}",
            scanned.len()
        ));
    }
    let scanned_set: BTreeSet<&str> = scanned.iter().map(String::as_str).collect();
    for executed in EXECUTED {
        if !scanned_set.contains(executed) {
            failures.push(format!(
                "executed but unscanned: {executed} (the partition runs \
                 it; the inventory must cover it)"
            ));
        }
    }
    let (total, construct_counts, file_counts) = parse_counts();
    if sites.len() != total {
        failures.push(format!(
            "site total drift: got {}, pinned {total}",
            sites.len()
        ));
    }
    let mut got_constructs: BTreeMap<String, usize> = BTreeMap::new();
    let mut got_files: BTreeMap<String, usize> = BTreeMap::new();
    for site in &sites {
        *got_constructs.entry(site.construct.clone()).or_insert(0) += 1;
        *got_files.entry(site.file.clone()).or_insert(0) += 1;
    }
    if got_constructs != construct_counts {
        failures.push("per-construct count drift (got vs pinned):".to_string());
        let mut keys: BTreeSet<&String> = got_constructs
            .keys()
            .chain(construct_counts.keys())
            .collect();
        for key in std::mem::take(&mut keys) {
            let got = got_constructs.get(key).copied().unwrap_or(0);
            let pinned = construct_counts.get(key).copied().unwrap_or(0);
            if got != pinned {
                failures.push(format!("  {key}: got {got}, pinned {pinned}"));
            }
        }
    }
    if got_files != file_counts {
        failures.push("per-file count drift (got vs pinned):".to_string());
        let mut keys: BTreeSet<&String> = got_files.keys().chain(file_counts.keys()).collect();
        for key in std::mem::take(&mut keys) {
            let got = got_files.get(key).copied().unwrap_or(0);
            let pinned = file_counts.get(key).copied().unwrap_or(0);
            if got != pinned {
                failures.push(format!("  {key}: got {got}, pinned {pinned}"));
            }
        }
    }

    // Flat failures: unscanned content and LLVM-targeting removals.
    for site in &sites {
        if FAILURE_CONSTRUCTS.contains(&site.construct.as_str()) {
            failures.push(format!(
                "unscanned content: {}:{} [{}] {}",
                site.file, site.line, site.scope, site.construct
            ));
        }
    }
    for key in ["llvm_scrubs", "preexec_clashes"] {
        let entries = inventory[key].as_array().cloned().unwrap_or_default();
        if !entries.is_empty() {
            failures.push(format!("{key} must stay empty: {entries:?}"));
        }
    }

    // Pinned sets: every entry reviewed, every change reviewed.
    let mut got_unresolved: BTreeSet<(String, u64, String)> = BTreeSet::new();
    for entry in inventory["unresolved"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let entry = entry.as_array().expect("unresolved triple");
        got_unresolved.insert((
            entry[0].as_str().expect("unresolved file").to_string(),
            entry[1].as_u64().expect("unresolved line"),
            entry[2].as_str().expect("unresolved raw").to_string(),
        ));
    }
    let pinned_unresolved: BTreeSet<(String, u64, String)> = UNRESOLVED
        .iter()
        .map(|(file, line, raw)| (file.to_string(), *line, raw.to_string()))
        .collect();
    if got_unresolved != pinned_unresolved {
        failures.push(format!(
            "unresolved drift: got {got_unresolved:?}, pinned {pinned_unresolved:?}"
        ));
    }
    let got_scrubbed: BTreeSet<String> = inventory["scrubbed_roots"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|root| root.as_str().expect("scrubbed root").to_string())
        .collect();
    let pinned_scrubbed: BTreeSet<String> =
        SCRUBBED_ROOTS.iter().map(|root| root.to_string()).collect();
    if got_scrubbed != pinned_scrubbed {
        failures.push(format!(
            "scrubbed_roots drift: got {got_scrubbed:?}, pinned {pinned_scrubbed:?}"
        ));
    }
    let spawn_free: BTreeMap<String, bool> = inventory["spawn_free"]
        .as_object()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|(file, free)| (file, free.as_bool().expect("spawn_free bool")))
        .collect();
    for root in scrubbed_root_spawns(&pinned_scrubbed, &spawn_free) {
        failures.push(format!(
            "scrubbed py root can spawn: {root} (a suite launched with a \
             cleared environment must reach no spawn at all)"
        ));
    }

    // Reachability, re-derived (never trusted from the scanner).
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (from, to) in edges.iter().chain(imports.iter()) {
        adj.entry(from.clone()).or_default().push(to.clone());
    }
    let mut seeds = rust_roots(&root);
    seeds.extend(EXECUTED.iter().map(|path| path.to_string()));
    let reached = close(&seeds, &adj);
    let scrubbed_reachable = close(&pinned_scrubbed, &adj);
    // Rest paths that never enter a scrubbed file: an (a) verdict
    // (the child environment preserves the variable) is only sound
    // on such a path.
    let clean_reach = close_avoiding(&seeds, &adj, &pinned_scrubbed);
    if !reached.contains("scripts/build-release.sh") {
        failures.push(
            "must-reach: scripts/build-release.sh is executed by the rest \
             release-seal fixture (tests/fixtures/release-seal/fixture.py) \
             but no edge reaches it"
                .to_string(),
        );
    }
    // The release-seal edge itself, not just the target: three other
    // files reference build-release.sh (artifact_contracts.rs and two
    // release-job suites), so target reachability alone would stay
    // green if the one rest-executed edge silently vanished.
    let seal_edge = edges.iter().any(|(from, to)| {
        from == "tests/fixtures/release-seal/fixture.py" && to == "scripts/build-release.sh"
    });
    if !seal_edge {
        failures.push(
            "must-reach: release-seal edge \
             tests/fixtures/release-seal/fixture.py -> \
             scripts/build-release.sh missing (only the rest-executed \
             edge covers the rest path)"
                .to_string(),
        );
    }

    // Verdicts.
    let dispositions = parse_dispositions();
    let mut manual: BTreeMap<(String, String, u64, String), &Disposition> = BTreeMap::new();
    for row in &dispositions {
        let key = (
            row.file.clone(),
            row.scope.clone(),
            row.occurrence,
            row.construct.clone(),
        );
        if manual.insert(key, row).is_some() {
            failures.push(format!(
                "duplicate disposition row: {} [{}] {} #{}",
                row.file, row.scope, row.construct, row.occurrence
            ));
        }
    }
    let wrapper_lines: BTreeSet<(String, u64)> = sites
        .iter()
        .filter(|site| WRAPPER_CONSTRUCTS.contains(&site.construct.as_str()))
        .map(|site| (site.file.clone(), site.line))
        .collect();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for site in &sites {
        match verdict(site, &reached, &manual, &wrapper_lines) {
            Some(rule) => {
                *counts.entry(rule).or_insert(0) += 1;
            }
            None => {
                let key = (
                    site.file.clone(),
                    site.scope.clone(),
                    site.occurrence,
                    site.construct.clone(),
                );
                if manual.contains_key(&key) {
                    failures.push(format!(
                        "disposition drift: {}:{} [{}] {} #{} program/env no \
                         longer match the pinned row",
                        site.file, site.line, site.scope, site.construct, site.occurrence
                    ));
                } else {
                    failures.push(format!(
                        "undispositioned: {}:{} [{}] {} #{} program={:?} \
                         env={:?} (paste a TSV row skeleton: \
                         {}\\t{}\\t{}\\t{}\\t{}\\t{}\\tmanual\\tEVIDENCE)",
                        site.file,
                        site.line,
                        site.scope,
                        site.construct,
                        site.occurrence,
                        site.program,
                        site.env,
                        site.file,
                        site.scope,
                        site.occurrence,
                        site.construct,
                        site.program,
                        site.env
                    ));
                }
            }
        }
        if site.construct == "rs-shebang" && !shebang_region_clean(&root, &site.file, site.line) {
            failures.push(format!(
                "R-shebang content: scrub keyword near {}:{}",
                site.file, site.line
            ));
        }
        if scrubbed_reachable.contains(&site.file)
            && reached.contains(&site.file)
            && verdict(site, &reached, &manual, &wrapper_lines) != Some("manual")
        {
            failures.push(format!(
                "scrubbed-and-reached site takes a rule verdict: {}:{} [{}] {}",
                site.file, site.line, site.scope, site.construct
            ));
        }
        if verdict(site, &reached, &manual, &wrapper_lines) == Some("manual") {
            let key = (
                site.file.clone(),
                site.scope.clone(),
                site.occurrence,
                site.construct.clone(),
            );
            let row = manual.get(&key).expect("manual verdict implies a row");
            let tagged_a = row.evidence.starts_with("(a) ");
            let tagged_b = row.evidence.starts_with("(b) ");
            if !tagged_a && !tagged_b {
                failures.push(format!(
                    "untagged manual row (evidence must open with (a)/(b)): \
                     {} [{}] {} #{}",
                    row.file, row.scope, row.construct, row.occurrence
                ));
            } else if tagged_a && !clean_reach.contains(&site.file) {
                failures.push(format!(
                    "inherit-claim site with no unscrubbed rest path: {}:{} \
                     [{}] {} (every rest path enters a scrubbed file)",
                    site.file, site.line, site.scope, site.construct
                ));
            }
        }
    }
    // A disposition without a site is stale (fails, like F1's pins).
    for row in &dispositions {
        let found = sites.iter().any(|site| {
            site.file == row.file
                && site.scope == row.scope
                && site.occurrence == row.occurrence
                && site.construct == row.construct
        });
        if !found {
            failures.push(format!(
                "stale disposition (no such site): {} [{}] {} #{}",
                row.file, row.scope, row.construct, row.occurrence
            ));
        }
    }

    let verdict_pins = [
        ("manual", 212),
        ("R-inherit", 185),
        ("R-unreached", 1998),
        ("R-shebang", 78),
    ];
    for (rule, pinned) in verdict_pins {
        let got = counts.get(rule).copied().unwrap_or(0);
        if got != pinned {
            failures.push(format!(
                "verdict drift: {rule} got {got}, pinned {pinned} \
                 (a rule change reclassified sites; review it)"
            ));
        }
    }
    println!(
        "driver closure: {} sites (manual={}, R-inherit={}, R-unreached={}, \
         R-shebang={}), {} reached files",
        sites.len(),
        counts.get("manual").copied().unwrap_or(0),
        counts.get("R-inherit").copied().unwrap_or(0),
        counts.get("R-unreached").copied().unwrap_or(0),
        counts.get("R-shebang").copied().unwrap_or(0),
        reached.len()
    );
    assert!(
        failures.is_empty(),
        "driver closure failures:\n{}",
        failures.join("\n")
    );
}

/// Print the mechanical pins (hash plus counts TSV body) for review.
/// Review the diff before pasting into `SITE_HASH` / the counts file.
#[test]
#[ignore]
fn dump_driver_counts() {
    let root = workspace_root();
    let inventory = run_scanner(&root);
    let sites = parse_sites(&inventory);
    let edges = parse_pairs(&inventory, "edges");
    let imports = parse_pairs(&inventory, "imports");
    let mut canonical = canonical_lines(&sites, &edges, &imports);
    canonical.sort();
    println!("SITE_HASH: {}", sha256_hex(&(canonical.join("\n") + "\n")));
    let scanned_values = inventory["scanned"].as_array().cloned().unwrap_or_default();
    let mut scanned: Vec<&str> = scanned_values
        .iter()
        .map(|path| path.as_str().expect("scanned path"))
        .collect();
    scanned.sort();
    println!("SCANNED_HASH: {}", sha256_hex(&(scanned.join("\n") + "\n")));
    println!("SCANNED_COUNT: {}", scanned.len());
    println!("total\tall\t{}", sites.len());
    let mut constructs: BTreeMap<&str, usize> = BTreeMap::new();
    let mut files: BTreeMap<&str, usize> = BTreeMap::new();
    for site in &sites {
        *constructs.entry(site.construct.as_str()).or_insert(0) += 1;
        *files.entry(site.file.as_str()).or_insert(0) += 1;
    }
    for (key, count) in &constructs {
        println!("construct\t{key}\t{count}");
    }
    for (key, count) in &files {
        println!("file\t{key}\t{count}");
    }
}

#[cfg(test)]
mod verdict_tests {
    use super::{
        Disposition, Site, close, close_avoiding, has_word, parse_counts, parse_dispositions,
        shebang_region_clean, unescape_common, verdict,
    };
    use std::collections::{BTreeMap, BTreeSet};

    fn site(file: &str, construct: &str, env: &str) -> Site {
        Site {
            file: file.to_string(),
            scope: "f".to_string(),
            occurrence: 0,
            line: 10,
            construct: construct.to_string(),
            program: "p".to_string(),
            env: env.to_string(),
        }
    }

    fn manual_row() -> Disposition {
        Disposition {
            file: "r.py".to_string(),
            scope: "f".to_string(),
            occurrence: 0,
            construct: "run-dynamic".to_string(),
            program: "p".to_string(),
            env: "-".to_string(),
            evidence: "read".to_string(),
        }
    }

    fn table(rows: &[Disposition]) -> BTreeMap<(String, String, u64, String), &Disposition> {
        rows.iter()
            .map(|row| {
                (
                    (
                        row.file.clone(),
                        row.scope.clone(),
                        row.occurrence,
                        row.construct.clone(),
                    ),
                    row,
                )
            })
            .collect()
    }

    #[test]
    fn reached_site_needs_manual() {
        let reached: BTreeSet<String> = ["r.py".to_string()].into_iter().collect();
        let empty = BTreeSet::new();
        // Reached, no manual row: undispositioned.
        assert_eq!(
            verdict(
                &site("r.py", "run-env", "e => inherit/ok"),
                &reached,
                &table(&[]),
                &empty
            ),
            None
        );
        // Reached with a matching manual row: covered.
        let rows = [manual_row()];
        assert_eq!(
            verdict(
                &site("r.py", "run-dynamic", "-"),
                &reached,
                &table(&rows),
                &empty
            ),
            Some("manual")
        );
    }

    #[test]
    fn manual_drift_fails() {
        let reached: BTreeSet<String> = ["r.py".to_string()].into_iter().collect();
        let rows = [manual_row()];
        let mut changed = site("r.py", "run-dynamic", "-");
        changed.program = "other".to_string();
        assert_eq!(
            verdict(&changed, &reached, &table(&rows), &BTreeSet::new()),
            None
        );
    }

    #[test]
    fn inherit_rule_needs_unreached_env_family_and_clean_line() {
        let reached = BTreeSet::new();
        let empty = BTreeSet::new();
        let inherit = site("u.py", "run-env", "env => inherit/ok");
        assert_eq!(
            verdict(&inherit, &reached, &table(&[]), &empty),
            Some("R-inherit")
        );
        // Dynamic programs never take R-inherit (the program could
        // be a wrapper at runtime).
        let dynamic = site("u.py", "run-dynamic", "env => inherit/ok");
        assert_eq!(
            verdict(&dynamic, &reached, &table(&[]), &empty),
            Some("R-unreached")
        );
        // A wrapper row on the same line blocks R-inherit.
        let blocked: BTreeSet<(String, u64)> = [("u.py".to_string(), 10)].into_iter().collect();
        assert_eq!(
            verdict(&inherit, &reached, &table(&[]), &blocked),
            Some("R-unreached")
        );
        // Opaque env is not inherit/ok.
        let opaque = site("u.py", "run-env", "e => opaque/unknown");
        assert_eq!(
            verdict(&opaque, &reached, &table(&[]), &empty),
            Some("R-unreached")
        );
    }

    #[test]
    fn word_match_respects_boundaries() {
        assert!(has_word("sudo -n true", "sudo"));
        assert!(has_word("x sudo", "sudo"));
        assert!(!has_word("pseudo", "sudo"));
        assert!(!has_word("sudoers", "sudo"));
        assert!(!has_word("", "sudo"));
    }

    #[test]
    fn closure_is_transitive() {
        let adj: BTreeMap<String, Vec<String>> = [
            ("a".to_string(), vec!["b".to_string()]),
            ("b".to_string(), vec!["c".to_string()]),
        ]
        .into_iter()
        .collect();
        let seeds: BTreeSet<String> = ["a".to_string()].into_iter().collect();
        let seen = close(&seeds, &adj);
        assert!(seen.contains("c"));
        assert_eq!(seen.len(), 3);
    }

    #[test]
    fn avoid_closure_skips_scrubbed() {
        let adj: BTreeMap<String, Vec<String>> = [
            ("a".to_string(), vec!["s".to_string(), "c".to_string()]),
            ("s".to_string(), vec!["t".to_string()]),
        ]
        .into_iter()
        .collect();
        let seeds: BTreeSet<String> = ["a".to_string()].into_iter().collect();
        let avoid: BTreeSet<String> = ["s".to_string()].into_iter().collect();
        let seen = close_avoiding(&seeds, &adj, &avoid);
        assert!(seen.contains("c"));
        assert!(!seen.contains("s"));
        assert!(!seen.contains("t"));
    }

    #[test]
    fn dispositions_parse() {
        let rows = parse_dispositions();
        assert_eq!(rows.len(), 212, "disposition row count pin");
        assert!(rows.iter().all(|row| !row.evidence.is_empty()));
        assert!(
            rows.iter()
                .all(|row| row.evidence.starts_with("(a) ") || row.evidence.starts_with("(b) ")),
            "every disposition carries an (a)/(b) class tag"
        );
    }

    /// A Rust file embedding one shell fixture script. The shebang is
    /// assembled at runtime: a literal `#!/bin/sh` in this guard would
    /// make the scanner row the guard itself.
    fn fixture_script(body: &str) -> String {
        let shebang = ["#!", "/bin/sh"].concat();
        format!("fn f() {{\n    let s = \"{shebang}\\n{body}\\n\";\n}}\n")
    }

    #[test]
    fn shebang_region_flags_keywords() {
        let dir =
            std::env::temp_dir().join(format!("driver-closure-shebang-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let clean = dir.join("clean.rs");
        std::fs::write(&clean, fixture_script("exit 0")).expect("write clean");
        let dirty = dir.join("dirty.rs");
        std::fs::write(&dirty, fixture_script("sudo -n true")).expect("write dirty");
        let unset = dir.join("unset.rs");
        std::fs::write(&unset, fixture_script("unset LLVM_PROFILE_FILE")).expect("write unset");
        assert!(shebang_region_clean(&dir, "clean.rs", 2));
        assert!(!shebang_region_clean(&dir, "dirty.rs", 2));
        assert!(!shebang_region_clean(&dir, "unset.rs", 2));
        assert!(!shebang_region_clean(&dir, "missing.rs", 2));
        std::fs::remove_dir_all(&dir).expect("fixture cleanup");
    }

    #[test]
    fn unescape_splits_glued_keywords() {
        // Single-line Rust strings glue the `n` of `\n` to the next
        // word; the content check must still see the keyword.
        assert_eq!(unescape_common("a\\nsudo b"), "a\nsudo b");
        assert!(has_word(&unescape_common("sh\\nsudo"), "sudo"));
        assert!(!has_word(&unescape_common("pseudo"), "sudo"));
        assert_eq!(unescape_common("a\\\\nb"), "a\\nb");
    }

    #[test]
    fn counts_parse() {
        let (total, constructs, files) = parse_counts();
        assert_eq!(total, 2473, "site total pin");
        assert_eq!(constructs.get("sh-sudo"), Some(&258));
        assert_eq!(constructs.values().sum::<usize>(), total);
        assert_eq!(files.values().sum::<usize>(), total);
    }

    #[test]
    fn executed_sorted_unique() {
        let mut sorted = super::EXECUTED.to_vec();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted, super::EXECUTED, "EXECUTED stays sorted/unique");
    }

    #[test]
    fn scrubbed_root_spawn_check() {
        let scrubbed: BTreeSet<String> = ["a.py", "b.py", "c.sh"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let free: BTreeMap<String, bool> =
            [("a.py".to_string(), true), ("b.py".to_string(), false)]
                .into_iter()
                .collect();
        assert_eq!(
            super::scrubbed_root_spawns(&scrubbed, &free),
            vec!["b.py".to_string()]
        );
        let empty: BTreeMap<String, bool> = BTreeMap::new();
        assert_eq!(
            super::scrubbed_root_spawns(&scrubbed, &empty),
            vec!["a.py".to_string(), "b.py".to_string()]
        );
    }
}
