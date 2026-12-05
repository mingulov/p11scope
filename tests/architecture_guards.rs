//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Architecture guards (v0.8.0 P0): the allowlist-v1 byte-identity pin.
//!
//! Golden renderer snapshots land in this file after the port, mem-b2,
//! handle-table and keyrow-yield lanes land; Wave 0 carries only the sha pin.

use sha2::{Digest as _, Sha256};
use std::path::PathBuf;

#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
#[path = "../src/test_support/test_paths.rs"]
mod test_paths;

/// Pinned sha256 of `docs/privacy/allowlist-v1.md` (Global Constraints).
const ALLOWLIST_V1_SHA256: &str =
    "26940546a4962008778650f66550d93e62f6228decc166fe8fba845a70b0df6e";

#[test]
fn allowlist_v1_sha256_pin() {
    let bytes =
        std::fs::read("docs/privacy/allowlist-v1.md").expect("read docs/privacy/allowlist-v1.md");
    let digest = Sha256::digest(&bytes);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(
        hex, ALLOWLIST_V1_SHA256,
        "docs/privacy/allowlist-v1.md changed: got {hex}, want {ALLOWLIST_V1_SHA256}"
    );
}

use std::collections::BTreeSet;

/// Files that may change `RLIMIT_NOFILE` anywhere: the shared helper is
/// the only test-side owner, and the integration-test crate cannot link a
/// `cfg(test)` lib module.
const SETRLIMIT_ALLOWED_FILES: &[&str] = &[
    "src/test_support/isolation.rs",
    "tests/capture_stderr_delivery.rs",
];

/// Exact whitespace-normalized statements after
/// `libc::setrlimit(libc::RLIMIT_NOFILE` for the production raise sites
/// reserved for their own lane. Matching the whole statement keeps a new
/// raw change in a test module of the same file from hiding behind the
/// file-level allowance.
const SETRLIMIT_ALLOWED_SITES: &[(&str, &str)] = &[
    (
        "src/fd_budget.rs",
        ",&next)}!=0{returnErr(std::io::Error::last_os_error().to_string());}Ok(())",
    ),
    (
        "src/process.rs",
        ",&raised)}==0{Ok(limit.rlim_max.min(usize::MAXaslibc::rlim_t)asusize)}else{Ok(limit.rlim_cur.min(usize::MAXaslibc::rlim_t)asusize)}",
    ),
];

/// Every remaining specialized re-exec child gate that is not a plain
/// isolated test body (readiness protocols, watchdogs, PTY fixtures), so a
/// new gate must use `src/test_support/isolation.rs` instead.
const CHILD_GATES_ALLOWED: &[(&str, &str)] = &[
    (
        "src/discovery/noise.rs",
        "P11SCOPE_DISCOVERY_NOISE_REPORT_CHILD",
    ),
    ("src/inventory/capture_tests.rs", "P11SCOPE_COUNT_CHILD"),
    ("src/inventory/capture_tests.rs", "P11SCOPE_STOPFLAG_CHILD"),
    (
        "src/inventory/dashboard_tests.rs",
        "P11SCOPE_DASHBOARD_STDIO_CHILD",
    ),
    (
        "src/inventory/diff/input_tests.rs",
        "P11SCOPE_DIFF_FIFO_CHILD",
    ),
    ("src/inventory/mod.rs", "P11SCOPE_CGROUP_STOP_TEST_CHILD"),
    ("src/inventory/mod.rs", "P11SCOPE_DASHBOARD_CANCEL_CHILD"),
    ("src/inventory/mod.rs", "P11SCOPE_NAMESPACE_OUTPUT_CHILD"),
    (
        "src/metrics/counter_reader.rs",
        "P11SCOPE_A27_SOFT1024_CHILD",
    ),
    (
        "src/metrics/counter_reader.rs",
        "P11SCOPE_SOFT1024_CHILD_DONE",
    ),
    (
        "src/run/cancellation_tests.rs",
        "P11SCOPE_CANCEL_MARKER_CHILD",
    ),
    (
        "src/run/diagnostics.rs",
        "P11SCOPE_CLEANUP_DIAGNOSTIC_CHILD",
    ),
    (
        "src/test_support/isolation.rs",
        "P11SCOPE_TEST_ISOLATED_CHILD",
    ),
    (
        "tests/identity_iter_standalone.rs",
        "P11SCOPE_PROBE_SHADOW_CHILD",
    ),
];

fn rust_sources(root: &str) -> Vec<(String, String)> {
    fn visit(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("read source directory") {
            let path = entry.expect("source entry").path();
            if path.is_dir() {
                visit(&path, out);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let relative = path
                    .strip_prefix(std::env::current_dir().expect("workspace root"))
                    .expect("source path under the workspace")
                    .to_string_lossy()
                    .into_owned();
                if relative != "tests/architecture_guards.rs" {
                    let text = std::fs::read_to_string(&path).expect("read Rust source");
                    out.push((relative, text));
                }
            }
        }
    }
    let mut out = Vec::new();
    visit(
        &std::path::Path::new(root)
            .canonicalize()
            .expect("canonical source root"),
        &mut out,
    );
    out.sort();
    out
}

fn setrlimit_violations(sources: &[(String, String)]) -> Vec<String> {
    let needle = concat!("libc::setrlimit(", "libc::RLIMIT_NOFILE");
    let mut violations = Vec::new();
    for (path, text) in sources {
        if SETRLIMIT_ALLOWED_FILES.contains(&path.as_str()) {
            continue;
        }
        // Whitespace-normalized copy (comment-only lines dropped) so a call
        // split across lines is matched too. `line_starts` maps compact
        // offsets back to source lines for the report.
        let mut compact = String::new();
        let mut line_starts = vec![(0usize, 1usize)];
        for (index, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            line_starts.push((compact.len(), index + 1));
            compact.extend(line.chars().filter(|character| !character.is_whitespace()));
        }
        let mut search = 0;
        while let Some(offset) = compact[search..].find(needle) {
            let at = search + offset;
            let allowed = SETRLIMIT_ALLOWED_SITES.iter().any(|(site, suffix)| {
                *site == path.as_str() && compact[at + needle.len()..].starts_with(suffix)
            });
            if !allowed {
                let line = line_starts
                    .iter()
                    .rev()
                    .find(|(start, _)| *start <= at)
                    .map(|(_, line)| *line)
                    .unwrap_or(1);
                violations.push(format!("{path}:{line}"));
            }
            search = at + needle.len();
        }
    }
    violations
}

fn child_gate_violations(sources: &[(String, String)]) -> Vec<String> {
    let allowed: BTreeSet<(&str, &str)> = CHILD_GATES_ALLOWED.iter().copied().collect();
    let mut violations = Vec::new();
    for (path, text) in sources {
        for (line_number, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            let mut rest = line;
            while let Some(quote) = rest.find('"') {
                rest = &rest[quote + 1..];
                if let Some(name) = rest.strip_prefix("P11SCOPE_") {
                    let end = name
                        .find(|character: char| {
                            !(character.is_ascii_uppercase()
                                || character.is_ascii_digit()
                                || character == '_')
                        })
                        .unwrap_or(name.len());
                    let name = format!("P11SCOPE_{}", &name[..end]);
                    if name.contains("CHILD") && !allowed.contains(&(path.as_str(), name.as_str()))
                    {
                        violations.push(format!("{path}:{} {name}", line_number + 1));
                    }
                }
            }
        }
    }
    violations
}

#[test]
fn raw_fd_limit_guards_stay_in_the_shared_helper() {
    let sources = rust_sources("src");
    let mut sources = sources;
    sources.extend(rust_sources("tests"));
    assert_eq!(
        setrlimit_violations(&sources),
        Vec::<String>::new(),
        "setrlimit(RLIMIT_NOFILE) outside src/test_support/isolation.rs"
    );
}

#[test]
fn reexec_child_gates_stay_in_the_shared_helper() {
    let mut sources = rust_sources("src");
    sources.extend(rust_sources("tests"));
    assert_eq!(
        child_gate_violations(&sources),
        Vec::<String>::new(),
        "a new re-exec child gate must use src/test_support/isolation.rs"
    );
}

#[test]
fn isolation_architecture_guard_detects_planted_violations() {
    let planted = vec![(
        "src/planted.rs".to_string(),
        "let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };\n\
         const CHILD: &str = \"P11SCOPE_PLANTED_CHILD\";"
            .to_string(),
    )];
    assert_eq!(
        setrlimit_violations(&planted),
        vec!["src/planted.rs:1".to_string()]
    );
    assert_eq!(
        child_gate_violations(&planted),
        vec!["src/planted.rs:2 P11SCOPE_PLANTED_CHILD".to_string()]
    );
    // A production-file allowance is per statement, so a test module in
    // that file cannot add a raw limit change under its cover.
    let planted_in_production_file = vec![(
        "src/fd_budget.rs".to_string(),
        "mod tests {\n    fn raw() {\n        let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &saved) };\n    }\n}"
            .to_string(),
    )];
    assert_eq!(
        setrlimit_violations(&planted_in_production_file),
        vec!["src/fd_budget.rs:3".to_string()]
    );
    // A call split across lines is still one statement to the scanner.
    let planted_multiline = vec![(
        "src/planted.rs".to_string(),
        "let _ = unsafe {\n    libc::setrlimit(\n        libc::RLIMIT_NOFILE,\n        &saved,\n    )\n};"
            .to_string(),
    )];
    assert_eq!(
        setrlimit_violations(&planted_multiline),
        vec!["src/planted.rs:2".to_string()]
    );
    let allowed = vec![(
        "src/test_support/isolation.rs".to_string(),
        "libc::setrlimit(libc::RLIMIT_NOFILE, &next);\n\
         const CHILD_ENV: &str = \"P11SCOPE_TEST_ISOLATED_CHILD\";"
            .to_string(),
    )];
    assert!(setrlimit_violations(&allowed).is_empty());
    assert!(child_gate_violations(&allowed).is_empty());
}

/// The collectors whose deep-scan cap decision must go through the one
/// census rule, with the marker that starts each file's inline test
/// module (production text is everything before it).
const CENSUS_COLLECTORS: &[(&str, &str)] = &[
    ("src/inspect_system.rs", "#[cfg(test)]\nmod tests {"),
    (
        "src/inspect_system/inventory_cgroup.rs",
        "#[cfg(test)]\nmod tests {",
    ),
];

/// One owner for the census cap rule: `census_over_cap` is defined once,
/// counts user processes through `user_process_pids`, and every collector
/// calls it instead of comparing a raw pid count with its cap.
/// `production_overrides` substitutes helper-read production text per
/// collector (the real test reads through the helper so splits stay
/// covered); collectors without an override are cut at their inline
/// test marker (the planted test passes synthetic sources).
fn census_cap_violations(
    sources: &[(String, String)],
    production_overrides: &[(&str, &str)],
) -> Vec<String> {
    let mut violations = Vec::new();
    let owners: Vec<&(String, String)> = sources
        .iter()
        .filter(|(_, text)| text.contains("fn census_over_cap("))
        .collect();
    if owners.len() != 1 {
        violations.push(format!(
            "census_over_cap defined {} times (want exactly once)",
            owners.len()
        ));
    }
    for (path, text) in &owners {
        let body = &text[text.find("fn census_over_cap(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap_or(body.len())];
        if !body.contains("user_process_pids(") {
            violations.push(format!(
                "{path}: census_over_cap does not count user processes"
            ));
        }
    }
    for (collector, test_marker) in CENSUS_COLLECTORS {
        let production;
        if let Some((_, supplied)) = production_overrides
            .iter()
            .find(|(path, _)| path == collector)
        {
            production = supplied.to_string();
        } else {
            let Some((_, text)) = sources.iter().find(|(path, _)| path == collector) else {
                violations.push(format!("{collector}: missing"));
                continue;
            };
            production = text.split(test_marker).next().unwrap_or(text).to_string();
        };
        // The owner's own body is the rule itself, not a bypass of it.
        let production = match production.find("fn census_over_cap(") {
            Some(start) => {
                let end = production[start..]
                    .find("\n}\n")
                    .map_or(production.len(), |end| start + end);
                format!("{}{}", &production[..start], &production[end..])
            }
            None => production,
        };
        let compact: String = production
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(|line| line.chars().filter(|character| !character.is_whitespace()))
            .collect();
        if !compact.contains("census_over_cap(") {
            violations.push(format!(
                "{collector}: cap decision bypasses census_over_cap"
            ));
        }
        for raw in [".len()>cap", ".len()>max_scan_pids"] {
            if compact.contains(raw) {
                violations.push(format!("{collector}: raw census comparison `{raw}`"));
            }
        }
    }
    violations
}

#[test]
fn census_cap_rule_has_one_owner() {
    let sources = rust_sources("src");
    let overrides = [
        (
            "src/inspect_system.rs",
            split_sources::production("src/inspect_system.rs"),
        ),
        (
            "src/inspect_system/inventory_cgroup.rs",
            split_sources::production("src/inspect_system/inventory_cgroup.rs"),
        ),
    ];
    for (collector, _) in CENSUS_COLLECTORS {
        assert!(
            overrides.iter().any(|(path, _)| path == collector),
            "census test must read every collector through the helper: {collector} unlisted"
        );
    }
    assert_eq!(
        census_cap_violations(&sources, &overrides),
        Vec::<String>::new(),
        "every collector's deep-scan cap must go through census_over_cap"
    );
}

#[test]
fn census_cap_guard_detects_planted_violations() {
    let owner = (
        "src/inspect_system.rs".to_string(),
        "pub(crate) fn census_over_cap(pids: &[u32], proc_root: &Path, cap: usize) -> bool {\n    \
         user_process_pids(pids, proc_root).len() > cap\n}\n\
         fn collect() { let cap_hit = census_over_cap(&pids, root, cap); }\n\
         #[cfg(test)]\nmod tests {\n    fn twin() { assert!(pids.len() > cap); }\n}\n"
            .to_string(),
    );
    let cgroup = (
        "src/inspect_system/inventory_cgroup.rs".to_string(),
        "fn collect() { let cap_hit = census_over_cap(&pids, root, cap); }\n".to_string(),
    );
    assert!(census_cap_violations(&[owner.clone(), cgroup.clone()], &[]).is_empty());
    // A collector comparing its raw pid count with the cap.
    let raw = (
        "src/inspect_system/inventory_cgroup.rs".to_string(),
        "fn collect() {\n    let cap_hit = pids.len()\n        > cap;\n}\n".to_string(),
    );
    assert_eq!(
        census_cap_violations(&[owner.clone(), raw], &[]),
        vec![
            "src/inspect_system/inventory_cgroup.rs: cap decision bypasses census_over_cap"
                .to_string(),
            "src/inspect_system/inventory_cgroup.rs: raw census comparison `.len()>cap`"
                .to_string(),
        ]
    );
    // A second owner, and an owner that counts every pid.
    let second = (
        "src/discovery/census.rs".to_string(),
        "fn census_over_cap(pids: &[u32], cap: usize) -> bool {\n    pids.len() > cap\n}\n"
            .to_string(),
    );
    assert_eq!(
        census_cap_violations(&[owner, cgroup, second], &[]),
        vec![
            "census_over_cap defined 2 times (want exactly once)".to_string(),
            "src/discovery/census.rs: census_over_cap does not count user processes".to_string(),
        ]
    );
}

/// Production head of `text`: before the first test-module marker, or the
/// whole text when no marker is present. The walk finds split children
/// as files, so each file is read raw; test-only files are skipped by
/// path, never read.
fn production_head(text: &str) -> &str {
    const MOD: &str = "#[cfg(test)]\nmod tests";
    const PUB: &str = "pub(crate) mod tests";
    let mut end = text.len();
    if let Some(at) = text.find(MOD) {
        end = end.min(at);
    }
    if let Some(at) = text.find(PUB) {
        end = end.min(at);
    }
    &text[..end]
}

/// Lines of `text` covered by `#[cfg(test)]`-gated file-backed module
/// declarations (wiring only, never logic): the attribute lines plus
/// the `mod` line. Everything else that names the helper is real use.
fn gated_mod_lines(text: &str) -> std::collections::BTreeSet<usize> {
    use syn::spanned::Spanned as _;
    let mut lines = std::collections::BTreeSet::new();
    let Ok(ast) = syn::parse_file(text) else {
        return lines;
    };
    struct Find<'a> {
        lines: &'a mut std::collections::BTreeSet<usize>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Find<'_> {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if node.content.is_none()
                && node.attrs.iter().any(|attr| {
                    attr.path().is_ident("cfg")
                        && matches!(&attr.meta, syn::Meta::List(list) if list.tokens.to_string().trim() == "test")
                })
            {
                // The item span starts at its attributes; the module
                // name's own span is the `mod` line.
                self.lines.insert(node.ident.span().start().line);
                for attr in &node.attrs {
                    self.lines.insert(attr.span().start().line);
                }
            }
            syn::visit::visit_item_mod(self, node);
        }
    }
    let mut find = Find { lines: &mut lines };
    syn::visit::visit_file(&mut find, &ast);
    lines
}

/// Offending production lines of one file for rule H8: lines that name
/// the helper outside gated module declarations.
fn h8_file_lines(text: &str) -> Vec<usize> {
    let head = production_head(text);
    if !head.contains("split_sources") {
        return Vec::new();
    }
    let gated = gated_mod_lines(text);
    head.lines()
        .enumerate()
        .filter(|(index, line)| line.contains("split_sources") && !gated.contains(&(index + 1)))
        .map(|(index, _)| index + 1)
        .collect()
}

fn h8_violations(sources: &[(String, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    for (path, text) in sources {
        if test_paths::is_test_path(path) {
            continue;
        }
        let lines = h8_file_lines(text);
        if !lines.is_empty() {
            violations.push(format!(
                "{path}: production names split_sources at {lines:?}"
            ));
        }
    }
    violations
}

/// Rule H8: production code never names the test-only split-source reader.
/// Test-only files per `architecture/test-paths.txt` may name it;
/// every other file under `src/` must not name it in production text.
#[test]
fn production_code_never_names_split_sources() {
    let violations = h8_violations(&rust_sources("src"));
    assert!(
        violations.is_empty(),
        "production code must never name split_sources (rule H8):\n{}",
        violations.join("\n")
    );
}

#[test]
fn h8_guard_detects_planted_violations() {
    let gated_wiring = (
        "src/wired.rs".to_string(),
        "#[cfg(test)]\npub(crate) mod split_sources;\nfn production() {}\n".to_string(),
    );
    assert!(h8_violations(&[gated_wiring]).is_empty());
    let ungated_wiring = (
        "src/wired.rs".to_string(),
        "pub(crate) mod split_sources;\nfn production() {}\n".to_string(),
    );
    assert_eq!(
        h8_violations(&[ungated_wiring]),
        vec!["src/wired.rs: production names split_sources at [1]".to_string()]
    );
    let real_use = (
        "src/wired.rs".to_string(),
        "use crate::test_support::split_sources;\nfn production() {}\n".to_string(),
    );
    assert_eq!(
        h8_violations(&[real_use]),
        vec!["src/wired.rs: production names split_sources at [1]".to_string()]
    );
    // Built with concat! so this file's own text never contains a
    // helper-call-shaped string for the swap checker to trip on.
    let helper_call = (
        "src/wired.rs".to_string(),
        concat!(
            "fn production() {\n    let _ = split_sources",
            "::read(\"src/a.rs\");\n}\n"
        )
        .to_string(),
    );
    assert_eq!(
        h8_violations(&[helper_call]),
        vec!["src/wired.rs: production names split_sources at [2]".to_string()]
    );
    let inline_mod = (
        "src/wired.rs".to_string(),
        "fn production() {}\n#[cfg(test)]\nmod tests {\n    use super::split_sources;\n}\n"
            .to_string(),
    );
    assert!(h8_violations(&[inline_mod]).is_empty());
}

/// Every `include_str!`/`include_bytes!` of a `.rs` file under `src/`
/// resolves its target relative to the containing file; this lists the
/// remaining (unswapped) sites by containing file with the ceiling count
/// and reason. Listed counts may only fall as swaps land; a new site in
/// a new file fails. R16 manifest-relative forms never name `.rs` and
/// are ignored (a `.rs` one fails loudly instead).
const SPLIT_SOURCES_ALLOW: &[(&str, usize, &str)] = &[
    (
        "src/attach.rs",
        33,
        "reads src/main plus will-split files; the count falls as swaps land",
    ),
    (
        "src/attach/continuation_guard_tests.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/attach/counter_banks.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/attach/host_btf.rs",
        1,
        "reads only files that never split",
    ),
    (
        "src/attach/identity_iter.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/attach/image_bank_proof.rs",
        22,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/attach/inventory/capture/tests.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/attach/prearm_witness.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/caller_registry.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/caller_registry/instance_input.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/engine_counter_tests.rs",
        3,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/engine_tests.rs",
        37,
        "reads small test files plus will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/inventory_coordinator/semantics/joint.rs",
        3,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/overlay_witness.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/pause.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/discovery/scan.rs",
        10,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/doctor.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/inspect.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/inventory/joint_stop_races_privileged_tests.rs",
        3,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/inventory/mod.rs",
        7,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/inventory/present_key_ops_tests.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/inventory/semantics.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/inventory/semantics/joint_cells.rs",
        3,
        "reads will-split machine files plus joint_cells_tests.rs, which never splits; the count falls as swaps land",
    ),
    ("src/keymeta.rs", 1, "reads only files that never split"),
    (
        "src/metrics.rs",
        3,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/metrics/selected_detail_driver.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/output.rs",
        13,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/pidns.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/render.rs",
        2,
        "reads run.rs plus a test-only runtime; the count falls as its swap lands",
    ),
    (
        "src/run.rs",
        57,
        "reads src/lib plus will-split files; the count falls as swaps land",
    ),
    (
        "src/run/capture_loop_tests.rs",
        9,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/semantic_capture/tests.rs",
        2,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/semantics_objects/credit.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/semantics_objects/journal/reservations.rs",
        5,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/semantics_objects/state.rs",
        1,
        "readers of will-split files; the count falls as swaps land",
    ),
    (
        "src/test_support/split_sources_twin.rs",
        1,
        "twin test comparing old vs new; deleted before tests-out",
    ),
    (
        "src/uretprobe_hazard.rs",
        4,
        "readers of will-split files; the count falls as swaps land",
    ),
];

/// Extract the string target of an `include_str!(...)` token list.
/// Returns `None` for non-literal arguments (fail closed at the call
/// site, which panics naming the file and line).
fn extract_include_target(tokens: &proc_macro2::TokenStream) -> Option<String> {
    syn::parse2::<syn::LitStr>(tokens.clone())
        .ok()
        .map(|lit| lit.value())
}

/// The `/...` path of exactly `concat!(env!(VAR), "/...")` for the
/// given `VAR`, or `None` for anything else. Canonical forms only (no
/// trailing comma, no other callee), so near-misses fail closed at
/// the call site.
fn env_concat_target(tokens: &proc_macro2::TokenStream, var: &str) -> Option<String> {
    use proc_macro2::{Delimiter, TokenTree};
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let [
        TokenTree::Ident(concat),
        TokenTree::Punct(bang),
        TokenTree::Group(args),
    ] = &trees[..]
    else {
        return None;
    };
    if concat != "concat" || bang.as_char() != '!' || args.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let inner: Vec<TokenTree> = args.stream().into_iter().collect();
    let [
        TokenTree::Ident(env),
        TokenTree::Punct(bang),
        TokenTree::Group(manifest),
        TokenTree::Punct(comma),
        TokenTree::Literal(path),
    ] = &inner[..]
    else {
        return None;
    };
    if env != "env"
        || bang.as_char() != '!'
        || manifest.delimiter() != Delimiter::Parenthesis
        || comma.as_char() != ','
    {
        return None;
    }
    let key: Vec<TokenTree> = manifest.stream().into_iter().collect();
    let [TokenTree::Literal(key)] = &key[..] else {
        return None;
    };
    let key: syn::LitStr = syn::parse_str(&key.to_string()).ok()?;
    if key.value() != var {
        return None;
    }
    let path: syn::LitStr = syn::parse_str(&path.to_string()).ok()?;
    Some(path.value())
}

/// The `/...` path of the canonical R16 form
/// `concat!(env!("CARGO_MANIFEST_DIR"), "/...")`.
fn r16_target(tokens: &proc_macro2::TokenStream) -> Option<String> {
    env_concat_target(tokens, "CARGO_MANIFEST_DIR")
}

/// What an include macro's argument list means: a literal target, the
/// canonical R16 manifest-relative form (never counted: R16 never
/// names `.rs`), or a build-output include (never counted: generated
/// artifacts are not split targets).
enum IncludeArg {
    Literal(String),
    ManifestRelative(String),
    BuildOutput,
}

fn include_arg(tokens: &proc_macro2::TokenStream) -> Option<IncludeArg> {
    if let Some(target) = extract_include_target(tokens) {
        return Some(IncludeArg::Literal(target));
    }
    if let Some(target) = r16_target(tokens) {
        return Some(IncludeArg::ManifestRelative(target));
    }
    if env_concat_target(tokens, "OUT_DIR").is_some() {
        return Some(IncludeArg::BuildOutput);
    }
    None
}

/// Record one include invocation's `.rs` literal target, if any. R16
/// manifest-relative forms are ignored unless they name `.rs` (which
/// panics: `.rs` readers swap to the helper instead); build-output
/// includes are always ignored. Anything else panics naming file and
/// line.
fn record_include_arg(
    path: &str,
    line: usize,
    macro_name: &str,
    tokens: &proc_macro2::TokenStream,
    out: &mut Vec<(usize, String)>,
) {
    match include_arg(tokens) {
        Some(IncludeArg::Literal(target)) if target.ends_with(".rs") => {
            out.push((line, target));
        }
        Some(IncludeArg::Literal(_)) | Some(IncludeArg::BuildOutput) => {}
        Some(IncludeArg::ManifestRelative(target)) => {
            if target.ends_with(".rs") {
                panic!("{path}:{line}: R16 manifest-relative include of .rs (swap it instead)");
            }
        }
        None => panic!("{path}:{line}: unparseable {macro_name}! invocation"),
    }
}

/// True when a macro path is exactly unqualified `include_str` or
/// `include_bytes`.
fn is_plain_include(path: &syn::Path) -> bool {
    path.leading_colon.is_none()
        && path.segments.len() == 1
        && (path.segments[0].ident == "include_str" || path.segments[0].ident == "include_bytes")
}

/// True when a macro path names an include macro in a qualified or
/// leading-colon spelling (fail-closed: reviewed explicitly, never
/// silently counted or ignored).
fn is_qualified_include(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|segment| segment.ident == "include_str" || segment.ident == "include_bytes")
        && !is_plain_include(path)
}

/// Scan a token stream for `include_str!`/`include_bytes!` calls
/// (used inside opaque macro bodies, where the AST visitor cannot
/// recurse as code). Appends `(line, target)` for `.rs` literal
/// targets; panics naming file and line on qualified spellings,
/// non-literal arguments or R16 forms naming `.rs`.
fn scan_tokens_for_includes(
    path: &str,
    tokens: &proc_macro2::TokenStream,
    out: &mut Vec<(usize, String)>,
) {
    use proc_macro2::{Delimiter, TokenTree};
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < trees.len() {
        match &trees[index] {
            TokenTree::Ident(ident) if ident == "include_str" || ident == "include_bytes" => {
                let qualified = index >= 2
                    && matches!(trees[index - 2], TokenTree::Punct(_))
                    && matches!(trees[index - 1], TokenTree::Punct(_));
                let line = ident.span().start().line;
                let bang = trees.get(index + 1);
                let group = trees.get(index + 2);
                match (bang, group) {
                    (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(group)))
                        if bang.as_char() == '!' && group.delimiter() == Delimiter::Parenthesis =>
                    {
                        if qualified {
                            panic!("{path}:{line}: qualified {}! spelling (fail closed)", ident);
                        }
                        record_include_arg(path, line, &ident.to_string(), &group.stream(), out);
                        index += 3;
                        continue;
                    }
                    _ => {}
                }
            }
            TokenTree::Group(group) => {
                scan_tokens_for_includes(path, &group.stream(), out);
            }
            _ => {}
        }
        index += 1;
    }
}

struct IncludeFind<'a> {
    path: &'a str,
    out: Vec<(usize, String)>,
}

/// Handle one macro node for `IncludeFind`: direct include check
/// plus a token scan for nested invocations (e.g.
/// `assert!(include_str!(...))`, which lives in statement tokens).
fn visit_include_mac(find: &mut IncludeFind<'_>, mac: &syn::Macro) {
    use syn::spanned::Spanned as _;
    if is_plain_include(&mac.path) {
        let line = mac.path.span().start().line;
        let name = mac
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_else(|| "include".to_string());
        record_include_arg(find.path, line, &name, &mac.tokens, &mut find.out);
    } else if is_qualified_include(&mac.path) {
        let line = mac.path.span().start().line;
        panic!(
            "{}:{line}: qualified include! spelling (fail closed)",
            find.path
        );
    }
    scan_tokens_for_includes(find.path, &mac.tokens, &mut find.out);
}

impl<'ast> syn::visit::Visit<'ast> for IncludeFind<'_> {
    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        visit_include_mac(self, &node.mac);
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        visit_include_mac(self, &node.mac);
        syn::visit::visit_item_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        visit_include_mac(self, &node.mac);
        syn::visit::visit_stmt_macro(self, node);
    }
}

/// Every `(line, `.rs` target)` of `include_str!` and `include_bytes!`
/// in `text`, via `syn` macro paths (whitespace/multiline tolerant).
/// Qualified spellings, non-literal arguments and R16 forms naming
/// `.rs` panic naming file and line (fail closed).
fn include_rs_hits_in(path: &str, text: &str) -> Vec<(usize, String)> {
    if !text.contains("include_str") && !text.contains("include_bytes") {
        return Vec::new();
    }
    let ast =
        syn::parse_file(text).unwrap_or_else(|error| panic!("{path}: cannot parse Rust: {error}"));
    let mut find = IncludeFind {
        path,
        out: Vec::new(),
    };
    syn::visit::visit_file(&mut find, &ast);
    find.out
}

fn include_rs_targets_in(path: &str, text: &str) -> Vec<String> {
    include_rs_hits_in(path, text)
        .into_iter()
        .map(|(_, target)| target)
        .collect()
}

#[test]
fn include_find_finds_nested_in_assert() {
    let snippet = "fn f() { assert!(include_str!(\"a.rs\").contains(\"x\")); }";
    let ast: syn::File = syn::parse_str(snippet).expect("snippet parses");
    let mut find = IncludeFind {
        path: "<snippet>",
        out: Vec::new(),
    };
    syn::visit::visit_file(&mut find, &ast);
    assert_eq!(
        find.out.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
        vec!["a.rs"]
    );
}

#[test]
fn include_target_extraction_tolerates_whitespace() {
    for snippet in [
        "fn f() { let x = include_str!(\"a.rs\"); }",
        "fn f() { let x = include_str!(  \"a.rs\"  ); }",
        "fn f() { let x = include_str!(\n    \"a.rs\"\n); }",
        "fn f() { let x = include_bytes!(\"a.rs\"); }",
    ] {
        let ast: syn::File = syn::parse_str(snippet).expect("snippet parses");
        let mut find = IncludeFind {
            path: "<snippet>",
            out: Vec::new(),
        };
        syn::visit::visit_file(&mut find, &ast);
        assert_eq!(
            find.out.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
            vec!["a.rs"],
            "snippet: {snippet:?}"
        );
    }
    let concat: syn::Expr =
        syn::parse_str("include_str!(concat!(\"a\", \".rs\"))").expect("snippet parses");
    if let syn::Expr::Macro(mac) = concat {
        assert!(extract_include_target(&mac.mac.tokens).is_none());
    } else {
        panic!("expected a macro expression");
    }
}

#[test]
fn r16_form_parses_only_the_canonical_shape() {
    let canonical: syn::Expr = syn::parse_str(
        "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/tests/fixtures/x.json\"))",
    )
    .expect("snippet parses");
    if let syn::Expr::Macro(mac) = canonical {
        assert_eq!(
            r16_target(&mac.mac.tokens).as_deref(),
            Some("/tests/fixtures/x.json")
        );
    } else {
        panic!("expected a macro expression");
    }
    for snippet in [
        "include_str!(concat!(\"a\", \".rs\"))",
        "include_str!(concat!(env!(\"OUT_DIR\"), \"/x\"))",
        "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/x\",))",
        "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\")))",
        "include_str!(env!(\"CARGO_MANIFEST_DIR\"))",
    ] {
        let expr: syn::Expr = syn::parse_str(snippet).expect("snippet parses");
        if let syn::Expr::Macro(mac) = expr {
            assert!(
                r16_target(&mac.mac.tokens).is_none(),
                "snippet must not parse as R16: {snippet:?}"
            );
        } else {
            panic!("expected a macro expression");
        }
    }
}

#[test]
fn out_dir_concat_form_is_always_ignored() {
    let mut out = Vec::new();
    for suffix in ["/p11scope-ebpf-identity", "/generated.rs"] {
        let snippet: syn::Expr = syn::parse_str(&format!(
            "include_bytes!(concat!(env!(\"OUT_DIR\"), \"{suffix}\"))"
        ))
        .expect("snippet parses");
        if let syn::Expr::Macro(mac) = snippet {
            record_include_arg("<snippet>", 1, "include_bytes", &mac.mac.tokens, &mut out);
        } else {
            panic!("expected a macro expression");
        }
    }
    assert!(out.is_empty());
}

#[test]
fn r16_manifest_form_is_ignored_unless_it_names_rs() {
    let mut out = Vec::new();
    let snippet: syn::Expr = syn::parse_str(
        "include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/tests/fixtures/x.json\"))",
    )
    .expect("snippet parses");
    if let syn::Expr::Macro(mac) = snippet {
        record_include_arg("<snippet>", 1, "include_str", &mac.mac.tokens, &mut out);
    } else {
        panic!("expected a macro expression");
    }
    assert!(out.is_empty());
}

#[test]
#[should_panic(expected = "R16 manifest-relative include of .rs")]
fn r16_form_naming_rs_panics() {
    let mut out = Vec::new();
    let snippet: syn::Expr =
        syn::parse_str("include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/a.rs\"))")
            .expect("snippet parses");
    if let syn::Expr::Macro(mac) = snippet {
        record_include_arg("<snippet>", 1, "include_str", &mac.mac.tokens, &mut out);
    } else {
        panic!("expected a macro expression");
    }
}

fn resolve_include(containing: &str, target: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let joined = std::path::Path::new(containing)
        .parent()
        .unwrap_or_else(|| std::path::Path::new(""))
        .join(target);
    for component in joined.components() {
        use std::path::Component as C;
        match component {
            C::CurDir => {}
            C::ParentDir => {
                parts.pop();
            }
            C::Normal(part) => parts.push(part.to_str().unwrap_or("")),
            C::RootDir | C::Prefix(_) => {}
        }
    }
    parts.join("/")
}

/// Violations of the include allow table against observed per-file
/// counts: files outside the table fail; listed counts may only fall
/// (swaps remove sites, never add); every row needs its reason.
fn allow_violations(
    actual: &std::collections::HashMap<String, usize>,
    allow: &[(&str, usize, &str)],
) -> Vec<String> {
    let mut violations = Vec::new();
    for (path, count) in actual {
        if !allow.iter().any(|(allowed, _, _)| allowed == path) {
            violations.push(format!(
                "{path}: {count} include! of src/.rs not in allow table"
            ));
        }
    }
    for (allowed, expected, reason) in allow {
        assert!(!reason.is_empty(), "{allowed} allow row needs a reason");
        let seen = actual.get(*allowed).copied().unwrap_or(0);
        if seen > *expected {
            violations.push(format!(
                "{allowed}: allow table says {expected}, found {seen}"
            ));
        }
    }
    violations
}

#[test]
fn no_unlisted_include_of_src_rs() {
    use std::collections::HashMap;
    let mut actual: HashMap<String, usize> = HashMap::new();
    for root in ["src", "tests", "crates"] {
        for (path, text) in rust_sources(root) {
            let mut count = 0;
            for target in include_rs_targets_in(&path, &text) {
                if resolve_include(&path, &target).starts_with("src/") {
                    count += 1;
                }
            }
            if count > 0 {
                actual.insert(path, count);
            }
        }
    }
    let violations = allow_violations(&actual, SPLIT_SOURCES_ALLOW);
    assert!(
        violations.is_empty(),
        "unlisted include! of src/.rs:\n{}",
        violations.join("\n")
    );
}

#[test]
fn allow_table_only_shrinks() {
    use std::collections::HashMap;
    let allow = &[("src/a.rs", 3, "reason"), ("src/gone.rs", 2, "reason")];
    let over: HashMap<String, usize> = [("src/a.rs".to_string(), 4)].into_iter().collect();
    assert_eq!(
        allow_violations(&over, allow),
        vec!["src/a.rs: allow table says 3, found 4".to_string()]
    );
    let equal: HashMap<String, usize> = [("src/a.rs".to_string(), 3)].into_iter().collect();
    assert!(allow_violations(&equal, allow).is_empty());
    let under: HashMap<String, usize> = [("src/a.rs".to_string(), 1)].into_iter().collect();
    assert!(allow_violations(&under, allow).is_empty());
    let empty: HashMap<String, usize> = HashMap::new();
    assert!(allow_violations(&empty, allow).is_empty());
    let novel: HashMap<String, usize> = [("src/new.rs".to_string(), 1)].into_iter().collect();
    assert_eq!(
        allow_violations(&novel, allow),
        vec!["src/new.rs: 1 include! of src/.rs not in allow table".to_string()]
    );
}

#[test]
#[should_panic(expected = "allow row needs a reason")]
fn allow_row_without_reason_panics() {
    use std::collections::HashMap;
    let allow = &[("src/a.rs", 1, "")];
    let actual: HashMap<String, usize> = HashMap::new();
    let _ = allow_violations(&actual, allow);
}

/// Every file named by a `#[path = "..."]` attribute in `sources`
/// (resolved repo-relative). Non-literal arguments panic naming the
/// file (fail closed).
fn path_loaded_files(sources: &[(String, String)]) -> std::collections::BTreeSet<String> {
    struct Find<'a> {
        path: &'a str,
        out: Vec<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Find<'_> {
        fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
            if node.path().is_ident("path") {
                let syn::Meta::NameValue(named) = &node.meta else {
                    panic!("{}: unparseable #[path] attribute", self.path);
                };
                let syn::Expr::Lit(literal) = &named.value else {
                    panic!("{}: unparseable #[path] attribute", self.path);
                };
                let syn::Lit::Str(value) = &literal.lit else {
                    panic!("{}: unparseable #[path] attribute", self.path);
                };
                self.out.push(value.value());
            }
            syn::visit::visit_attribute(self, node);
        }
    }
    let mut loaded = std::collections::BTreeSet::new();
    for (path, text) in sources {
        let ast = syn::parse_file(text)
            .unwrap_or_else(|error| panic!("{path}: cannot parse Rust: {error}"));
        let mut find = Find {
            path,
            out: Vec::new(),
        };
        syn::visit::visit_file(&mut find, &ast);
        for target in find.out {
            loaded.insert(resolve_include(path, &target));
        }
    }
    loaded
}

/// Plain file-backed `mod` declarations without `#[path]` in `text`:
/// `(line, name)` pairs. Only the module name's own span locates the
/// line (item spans start at the attributes).
fn plain_mods_in(text: &str) -> Vec<(usize, String)> {
    use syn::spanned::Spanned as _;
    let mut out = Vec::new();
    let Ok(ast) = syn::parse_file(text) else {
        return out;
    };
    struct Find {
        out: Vec<(usize, String)>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Find {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if node.content.is_none() && !node.attrs.iter().any(|attr| attr.path().is_ident("path"))
            {
                self.out
                    .push((node.ident.span().start().line, node.ident.to_string()));
            }
            syn::visit::visit_item_mod(self, node);
        }
    }
    let mut find = Find { out: Vec::new() };
    syn::visit::visit_file(&mut find, &ast);
    find.out
}

/// The R4 trap: in a non-`mod.rs` file loaded through `#[path]`, a
/// plain `mod x;` loads beside the file, silently ignoring a
/// `<stem>/x.rs` child of the same name. Every such declaration
/// fails; split children of these files use the `#[path]` form.
/// `mod.rs` files are exempt (their plain mods resolve beside them
/// by definition), as are files outside `sources`.
fn mod_trap_violations(sources: &[(String, String)]) -> Vec<String> {
    let by_path: std::collections::HashMap<&str, &str> = sources
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let loaded = path_loaded_files(sources);
    let mut violations = Vec::new();
    for path in &loaded {
        let Some(text) = by_path.get(path.as_str()) else {
            continue;
        };
        if path.ends_with("/mod.rs") {
            continue;
        }
        let stem = path.strip_suffix(".rs").unwrap_or(path.as_str());
        for (line, name) in plain_mods_in(text) {
            let child = format!("{stem}/{name}.rs");
            if by_path.contains_key(child.as_str()) {
                violations.push(format!(
                    "{path}:{line}: plain `mod {name};` shadows {child} (use #[path])"
                ));
            }
        }
    }
    violations.sort();
    violations
}

#[test]
fn no_plain_mod_shadows_a_stem_child_in_path_loaded_files() {
    let mut sources = rust_sources("src");
    sources.extend(rust_sources("tests"));
    sources.extend(rust_sources("crates"));
    assert_eq!(
        mod_trap_violations(&sources),
        Vec::<String>::new(),
        "plain `mod` in a #[path]-loaded file shadows a stem child (R4)"
    );
}

#[test]
fn mod_trap_guard_detects_planted_traps() {
    let loader = (
        "src/loader.rs".to_string(),
        "#[path = \"loaded.rs\"]\nmod loaded;\n".to_string(),
    );
    let trapped = (
        "src/loaded.rs".to_string(),
        "mod part;\nfn x() {}\n".to_string(),
    );
    let stem = (
        "src/loaded/part.rs".to_string(),
        "fn part() {}\n".to_string(),
    );
    assert_eq!(
        mod_trap_violations(&[loader.clone(), trapped.clone(), stem.clone()]),
        vec![
            "src/loaded.rs:1: plain `mod part;` shadows src/loaded/part.rs (use #[path])"
                .to_string()
        ]
    );
    // An explicit #[path] declaration is the fix, not a trap.
    let pathed = (
        "src/loaded.rs".to_string(),
        "#[path = \"loaded/part.rs\"]\nmod part;\n".to_string(),
    );
    assert!(mod_trap_violations(&[loader.clone(), pathed, stem.clone()]).is_empty());
    // A plain mod with no stem file resolves beside the file: fine.
    let unshadowed = (
        "src/loaded.rs".to_string(),
        "mod other;\nfn x() {}\n".to_string(),
    );
    assert!(mod_trap_violations(&[loader.clone(), unshadowed, stem]).is_empty());
    // `mod.rs` children always resolve beside the file.
    let root_loader = (
        "src/root.rs".to_string(),
        "#[path = \"sub/mod.rs\"]\nmod sub;\n".to_string(),
    );
    let mod_rs = (
        "src/sub/mod.rs".to_string(),
        "mod part;\nfn x() {}\n".to_string(),
    );
    let sub_part = ("src/sub/part.rs".to_string(), "fn part() {}\n".to_string());
    assert!(mod_trap_violations(&[root_loader, mod_rs, sub_part]).is_empty());
}

/// True when a string literal value names a Rust item start (free or
/// member): `fn`/`struct`/`enum`/`mod`/`impl`/`const`/`static`/`type`/
/// `trait`/`union` plus a name, or a bare generic end (`"\nfn "`,
/// `"\nimpl"`, ...). Mirrors the Python verifier's item pattern; the
/// equality check keeps both honest.
fn is_item_marker(value: &str) -> bool {
    const KINDS: &[&str] = &[
        "fn", "struct", "enum", "mod", "impl", "const", "static", "type", "trait", "union",
    ];
    if KINDS.contains(&value.trim()) {
        return true;
    }
    // Char-based scan (byte indices would panic inside multi-byte text).
    // Character classes are Unicode-aware to match the Python verifier.
    let chars: Vec<(usize, char)> = value.char_indices().collect();
    for (pos, (byte_idx, _)) in chars.iter().enumerate() {
        let boundary = pos == 0 || {
            let prev = chars[pos - 1].1;
            !(prev.is_alphanumeric() || prev == '_' || prev == '#')
        };
        if !boundary {
            continue;
        }
        let rest = &value[*byte_idx..];
        for kind in KINDS {
            if let Some(after) = rest.strip_prefix(kind) {
                let mut tail = after.chars();
                match tail.next() {
                    Some(next) if next == ' ' || next == '\t' || next == '\n' => {
                        let name: String = tail.collect();
                        let name = name.trim_start();
                        if name
                            .chars()
                            .next()
                            .is_some_and(|c| c == '_' || c.is_alphabetic())
                        {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    false
}

/// Escape a TSV target (newlines/tabs/backslashes) to keep rows single-line.
/// Must match the Python verifier's escaping exactly (equality enforces it).
fn escape_target(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
        .replace('\r', "\\r")
}

struct ReaderFind {
    out: Vec<(usize, &'static str, String)>,
    in_attr: bool,
}

/// Cut-call verbs whose string arguments are inventoried as item spans.
/// Must match the Python verifier's verb set (equality enforces it).
const ITEM_CUT_VERBS: &[&str] = &["split_once", "split", "find", "rfind"];

/// Read-call verbs whose `.rs` literal arguments are inventoried.
/// Must match the Python verifier's verb set (equality enforces it).
/// Path builders (`join`/`from`/`new`/`push`) are included so two-step
/// reads (`Path::new(..).join("src/x.rs")` then `read_to_string(&p)`)
/// are tracked at the literal that names the file.
const READ_VERBS: &[&str] = &[
    "read",
    "read_to_string",
    "open",
    "join",
    "from",
    "new",
    "push",
];

/// True for repository source paths (plus the root build script): the
/// only `.rs` literals inventoried as reads. Bare fixture names
/// (`"café.rs"`) never match, so fixture writes stay untracked.
fn is_source_path(target: &str) -> bool {
    target == "build.rs"
        || target.starts_with("src/")
        || target.starts_with("crates/")
        || target.starts_with("tests/")
        || target.starts_with("build_support/")
        || target.starts_with("examples/")
}

fn lit_line(lit: &syn::LitStr) -> usize {
    lit.span().start().line
}

fn call_string_args(
    args: &syn::punctuated::Punctuated<syn::Expr, syn::token::Comma>,
) -> Vec<&syn::LitStr> {
    let mut out = Vec::new();
    for arg in args {
        if let syn::Expr::Lit(literal) = arg
            && let syn::Lit::Str(text) = &literal.lit
        {
            out.push(text);
        }
    }
    out
}

impl<'ast> syn::visit::Visit<'ast> for ReaderFind {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*node.func
            && let Some(last) = path.path.segments.last()
        {
            let name = last.ident.to_string();
            if ITEM_CUT_VERBS.contains(&name.as_str()) {
                for lit in call_string_args(&node.args) {
                    // Literals containing `mod tests` are mod markers
                    // (emitted by `visit_lit_str`), never item spans.
                    if !lit.value().contains("mod tests") && is_item_marker(&lit.value()) {
                        self.out.push((lit_line(lit), "item_cut", lit.value()));
                    }
                }
            }
            if READ_VERBS.contains(&name.as_str()) {
                for lit in call_string_args(&node.args) {
                    if lit.value().ends_with(".rs") && is_source_path(&lit.value()) {
                        self.out.push((lit_line(lit), "rs_literal", lit.value()));
                    }
                }
            }
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if ITEM_CUT_VERBS.contains(&name.as_str()) {
            for lit in call_string_args(&node.args) {
                if !lit.value().contains("mod tests") && is_item_marker(&lit.value()) {
                    self.out.push((lit_line(lit), "item_cut", lit.value()));
                }
            }
        }
        if READ_VERBS.contains(&name.as_str()) {
            for lit in call_string_args(&node.args) {
                if lit.value().ends_with(".rs") && is_source_path(&lit.value()) {
                    self.out.push((lit_line(lit), "rs_literal", lit.value()));
                }
            }
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        // Doc prose (`/// ... mod tests ...`) is documentation, not a
        // cut marker: literals inside attributes are never inventoried.
        let was_in_attr = self.in_attr;
        self.in_attr = true;
        syn::visit::visit_attribute(self, node);
        self.in_attr = was_in_attr;
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        // `mod tests` markers: any code string literal containing them
        // (cut markers, marker constants and test-data strings alike;
        // the review assigns swap/stay). Multi-line raw strings report
        // at literal start, exactly like the Python verifier.
        if !self.in_attr && node.value().contains("mod tests") {
            self.out
                .push((lit_line(node), "mod_tests_cut", String::new()));
        }
    }

    /// Macro interiors (`assert!(read(...))`, `vec![...]`, ...): the AST
    /// walk never sees inside token streams, so scan them at token level
    /// for the same three families (reads, mod markers, item cuts). All
    /// three macro positions (expression, item, statement) are covered.
    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        scan_tokens_for_readers(&node.mac.tokens, &mut self.out);
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        scan_tokens_for_readers(&node.mac.tokens, &mut self.out);
        syn::visit::visit_item_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        scan_tokens_for_readers(&node.mac.tokens, &mut self.out);
        syn::visit::visit_stmt_macro(self, node);
    }
}

/// Token-level reader scan for macro interiors (mirrors the AST visitors
/// above; see `visit_mac`). Emits `(line, form, target)` with unescaped
/// literal values.
fn scan_tokens_for_readers(
    tokens: &proc_macro2::TokenStream,
    out: &mut Vec<(usize, &'static str, String)>,
) {
    use proc_macro2::{Delimiter, TokenTree};
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < trees.len() {
        match &trees[index] {
            TokenTree::Ident(name) if READ_VERBS.contains(&name.to_string().as_str()) => {
                if let Some(TokenTree::Group(group)) = trees.get(index + 1)
                    && group.delimiter() == Delimiter::Parenthesis
                {
                    for token in group.stream().into_iter().take(1) {
                        if let TokenTree::Literal(literal) = token
                            && let Ok(text) = syn::parse_str::<syn::LitStr>(&literal.to_string())
                            && text.value().ends_with(".rs")
                            && is_source_path(&text.value())
                        {
                            out.push((literal.span().start().line, "rs_literal", text.value()));
                        }
                    }
                }
            }
            TokenTree::Ident(name) if ITEM_CUT_VERBS.contains(&name.to_string().as_str()) => {
                if let Some(TokenTree::Group(group)) = trees.get(index + 1)
                    && group.delimiter() == Delimiter::Parenthesis
                {
                    for token in group.stream().into_iter().take(1) {
                        if let TokenTree::Literal(literal) = token
                            && let Ok(text) = syn::parse_str::<syn::LitStr>(&literal.to_string())
                        {
                            let value = text.value();
                            if !value.contains("mod tests") && is_item_marker(&value) {
                                out.push((literal.span().start().line, "item_cut", value));
                            }
                        }
                    }
                }
            }
            TokenTree::Literal(literal) => {
                if let Ok(text) = syn::parse_str::<syn::LitStr>(&literal.to_string())
                    && text.value().contains("mod tests")
                {
                    out.push((literal.span().start().line, "mod_tests_cut", String::new()));
                }
                // Recurse into groups below handles nesting; literals have
                // no children, so nothing more to do here.
            }
            TokenTree::Group(group) => {
                scan_tokens_for_readers(&group.stream(), out);
            }
            _ => {}
        }
        index += 1;
    }
}

/// Print syn-generated inventory rows for Rust files at a base commit.
///
/// Run once per base to (re)generate the Rust rows of
/// `scripts/dev/reader-inventory.tsv`:
/// `SYN_INVENTORY_BASE=<sha> cargo test -p p11scope --test
/// architecture_guards print_syn_inventory -- --ignored --nocapture`.
/// Emits tab-separated `file<TAB>line<TAB>form<TAB>target` on stdout
/// (decisions/reasons are added by review). Non-Rust rows (Python/shell)
/// come from the pattern pass documented in `reader-swap-check.py`.
#[test]
#[ignore]
fn print_syn_inventory() {
    let base = std::env::var("SYN_INVENTORY_BASE")
        .unwrap_or_else(|_| panic!("set SYN_INVENTORY_BASE=<sha> to generate inventory"));
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let list = std::process::Command::new("git")
        .args([
            "-C",
            root.to_str().expect("manifest dir"),
            "ls-tree",
            "-r",
            "--name-only",
            &base,
            "--",
            "src",
            "tests",
            "crates",
            "scripts",
        ])
        .output()
        .unwrap_or_else(|error| panic!("git ls-tree failed: {error}"));
    assert!(
        list.status.success(),
        "git ls-tree failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let mut rows: Vec<(String, usize, String, String)> = Vec::new();
    for path in String::from_utf8_lossy(&list.stdout).lines() {
        if !path.ends_with(".rs") {
            continue;
        }
        let show = std::process::Command::new("git")
            .args([
                "-C",
                root.to_str().expect("manifest dir"),
                "show",
                &format!("{base}:{path}"),
            ])
            .output()
            .unwrap_or_else(|error| panic!("git show {path} failed: {error}"));
        assert!(
            show.status.success(),
            "git show {path} failed: {}",
            String::from_utf8_lossy(&show.stderr)
        );
        let text = String::from_utf8(show.stdout).unwrap_or_else(|_| panic!("{path}: not UTF-8"));
        let ast = syn::parse_file(&text)
            .unwrap_or_else(|error| panic!("{path}: cannot parse Rust: {error}"));
        let mut includes = IncludeFind {
            path,
            out: Vec::new(),
        };
        syn::visit::visit_file(&mut includes, &ast);
        for (line, target) in includes.out {
            rows.push((path.to_string(), line, "include_str_rs".to_string(), target));
        }
        let mut find = ReaderFind {
            out: Vec::new(),
            in_attr: false,
        };
        syn::visit::visit_file(&mut find, &ast);
        for (line, form, target) in find.out {
            // The include walk above already emits include rows; the
            // reader walk never emits that form.
            rows.push((path.to_string(), line, form.to_string(), target));
        }
    }
    rows.sort();
    for (path, line, form, target) in rows {
        println!("{path}\t{line}\t{form}\t{}", escape_target(&target));
    }
}
