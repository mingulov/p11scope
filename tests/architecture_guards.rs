//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Architecture guards (v0.8.0 P0): the allowlist-v1 byte-identity pin.
//!
//! Golden renderer snapshots land in this file after the port, mem-b2,
//! handle-table and keyrow-yield lanes land; Wave 0 carries only the sha pin.

use sha2::{Digest as _, Sha256};

// Split children (change 9): this file is a test-target root, so plain
// `mod` declarations would resolve beside it; the `#[path]` form keeps
// the children in their stem directory.
#[path = "architecture_guards/include_allow.rs"]
mod include_allow;
#[path = "architecture_guards/mod_guard.rs"]
mod mod_guard;
#[path = "architecture_guards/reader_scan.rs"]
mod reader_scan;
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
        "crates/shared/scopekit-hostenv/src/fd.rs",
        ",&next)}!=0{returnErr(io::Error::last_os_error());}Ok(())",
    ),
    (
        "crates/shared/scopekit-hostenv/src/fd.rs",
        ",&raised)}==0{Ok(hard.min(usize::MAXaslibc::rlim_t)asusize)}else{Ok(soft.min(usize::MAXaslibc::rlim_t)asusize)}",
    ),
    // Test-only lowered-soft raise probe (the child helper in fd.rs tests).
    ("crates/shared/scopekit-hostenv/src/fd.rs", ",&next)==0}};"),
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
    ("src/inventory/tests.rs", "P11SCOPE_CGROUP_STOP_TEST_CHILD"),
    ("src/inventory/tests.rs", "P11SCOPE_DASHBOARD_CANCEL_CHILD"),
    ("src/inventory/tests.rs", "P11SCOPE_NAMESPACE_OUTPUT_CHILD"),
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
    sources.extend(rust_sources("crates/shared"));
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

/// Lines of `text` covered by `#[cfg(test)]`-gated module declarations.
/// File-backed declarations contribute wiring only (the attribute
/// lines plus the `mod` line); inline modules contribute their whole
/// span, since the gate covers the body too. Everything else that
/// names the helper is real use.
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
            let gated = node.attrs.iter().any(|attr| {
                attr.path().is_ident("cfg")
                    && matches!(&attr.meta, syn::Meta::List(list) if list.tokens.to_string().trim() == "test")
            });
            if gated {
                // The item span starts at its attributes; the module
                // name's own span is the `mod` line.
                for attr in &node.attrs {
                    self.lines.insert(attr.span().start().line);
                }
                if node.content.is_none() {
                    self.lines.insert(node.ident.span().start().line);
                } else {
                    let start = node.ident.span().start().line;
                    let end = node.span().end().line;
                    for line in start..=end {
                        self.lines.insert(line);
                    }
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
/// the helper outside gated module declarations. The head comes from
/// the reader (the walk finds split children as files; test-only files
/// are skipped by path, never read), and gating is computed on that
/// same head, so both sides share production coordinates (the reader
/// strips gated declarations, which would shift source line numbers).
/// Reported lines are production lines for the same reason.
fn h8_file_lines(path: &str, text: &str) -> Vec<usize> {
    let head = split_sources::production_of_one(path, text);
    if !head.contains("split_sources") {
        return Vec::new();
    }
    let gated = gated_mod_lines(&head);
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
        let lines = h8_file_lines(path, text);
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
    // An inline test module under another name is test code too: its
    // body never reports (the depcheck-twin shape).
    let inline_named_test_mod = (
        "src/wired.rs".to_string(),
        "fn production() {}\n#[cfg(test)]\nmod twin_tests {\n    use super::split_sources;\n}\n"
            .to_string(),
    );
    assert!(h8_violations(&[inline_named_test_mod]).is_empty());
    // Gating shares the head's coordinates: stripped declarations
    // above must not shift the inline body onto production lines
    // (the shifted mention would otherwise report).
    let stripped_shifted_mod = (
        "src/wired.rs".to_string(),
        "#[cfg(test)]\nmod a;\n#[cfg(test)]\nmod b;\nfn production() {}\nfn more() {}\n#[cfg(test)]\nmod twin {\n    use super::split_sources;\n}\n"
            .to_string(),
    );
    assert!(h8_violations(&[stripped_shifted_mod]).is_empty());
    // Exotic gated visibility the line strip misses still counts as
    // wiring via the parsed gate (the strip backstop).
    let exotic_wiring = (
        "src/wired.rs".to_string(),
        "#[cfg(test)]\npub(in crate) mod split_sources;\nfn production() {}\n".to_string(),
    );
    assert!(h8_violations(&[exotic_wiring]).is_empty());
}

/// Refusal kinds `movecheck` prints that the split-proof refusal allowlist
/// may name. Pinned so a tool rewording breaks loudly here and in the
/// gate's exact match instead of silently mismatching.
const MOVECHECK_REFUSAL_KINDS: [&str; 4] = [
    "`#[path]` attribute in a compared file (loader unmodeled)",
    "inline module inner attributes",
    "use super::*; in a split root (facade provenance unprovable)",
    "file-level inner attributes changed (module docs and inner attrs are pinned byte-exact)",
];

/// Data rows of a movecheck allowlist TSV text
/// (`architecture/movecheck-refusals.tsv`,
/// `architecture/movecheck-nonmoves.tsv`, or the data lines of
/// `architecture/movecheck-range.tsv`): (1-based line number, line)
/// with `#` comments and blank lines skipped. All three files share the
/// `#` comment and blank-line shape; only the column contract differs.
fn refusals_data_rows(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            if line.is_empty() || line.starts_with('#') {
                None
            } else {
                Some((index + 1, line))
            }
        })
        .collect()
}

/// Validate `architecture/movecheck-refusals.tsv` text: one
/// `sha<tab>kind<tab>proof` row per line (`#` comments and blank lines
/// skipped), full-length unique lowercase SHAs, known kinds, `path:line`
/// proofs with a numeric positive line. Every violation names its 1-based
/// line; empty means consistent.
fn refusals_violations(text: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (number, line) in refusals_data_rows(text) {
        let columns: Vec<&str> = line.split('\t').collect();
        if columns.len() != 3 {
            violations.push(format!("line {number}: want sha<tab>kind<tab>proof"));
            continue;
        }
        let (sha, kind, proof) = (columns[0], columns[1], columns[2]);
        if sha.len() != 40
            || !sha
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            violations.push(format!("line {number}: SHA is not 40 hex digits"));
        } else if !seen.insert(sha.to_owned()) {
            violations.push(format!("line {number}: duplicate SHA {sha}"));
        }
        if !MOVECHECK_REFUSAL_KINDS.contains(&kind) {
            violations.push(format!("line {number}: unknown refusal kind {kind:?}"));
        }
        let proof_ok = match proof.rsplit_once(':') {
            Some((path, digits)) => !path.is_empty() && digits.parse::<u32>().is_ok_and(|n| n > 0),
            None => false,
        };
        if !proof_ok {
            violations.push(format!("line {number}: proof is not path:line"));
        }
    }
    violations
}

/// The committed movecheck refusal allowlist parses: full-length unique
/// SHAs, known refusal kinds, `path:line` proofs.
#[test]
fn movecheck_refusals_allowlist_is_consistent() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("architecture/movecheck-refusals.tsv"))
        .expect("cannot read architecture/movecheck-refusals.tsv");
    let violations = refusals_violations(&text);
    assert!(
        violations.is_empty(),
        "movecheck-refusals.tsv is inconsistent:\n{}",
        violations.join("\n")
    );
}

#[test]
fn movecheck_refusal_kinds_pin_fourth_kind() {
    assert_eq!(MOVECHECK_REFUSAL_KINDS.len(), 4);
    assert!(MOVECHECK_REFUSAL_KINDS.contains(
        &"file-level inner attributes changed (module docs and inner attrs are pinned byte-exact)"
    ));
}

#[test]
fn movecheck_refusals_guard_detects_planted_violations() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let good = format!("# comment\n\n{sha}\tinline module inner attributes\tdocs/plan.md:117\n");
    assert!(refusals_violations(&good).is_empty());
    for kind in MOVECHECK_REFUSAL_KINDS {
        let row = format!("{sha}\t{kind}\tdocs/plan.md:117\n");
        assert!(
            refusals_violations(&row).is_empty(),
            "pinned refusal kind rejected: {kind}"
        );
    }
    assert_eq!(
        refusals_violations("only\two columns\n"),
        vec!["line 1: want sha<tab>kind<tab>proof".to_string()]
    );
    assert_eq!(
        refusals_violations("a\tb\tc\td\n"),
        vec!["line 1: want sha<tab>kind<tab>proof".to_string()]
    );
    assert_eq!(
        refusals_violations("abc123\tinline module inner attributes\tx:1\n"),
        vec!["line 1: SHA is not 40 hex digits".to_string()]
    );
    assert_eq!(
        refusals_violations(
            "g000000000000000000000000000000000000000\tinline module inner attributes\tx:1\n"
        ),
        vec!["line 1: SHA is not 40 hex digits".to_string()]
    );
    assert_eq!(
        refusals_violations(
            "A000000000000000000000000000000000000000\tinline module inner attributes\tx:1\n"
        ),
        vec!["line 1: SHA is not 40 hex digits".to_string()]
    );
    assert_eq!(
        refusals_violations(&format!("{sha}\tsomething else\tx:1\n")),
        vec!["line 1: unknown refusal kind \"something else\"".to_string()]
    );
    assert_eq!(
        refusals_violations(&format!("{sha}\tinline module inner attributes\t\n")),
        vec!["line 1: proof is not path:line".to_string()]
    );
    assert_eq!(
        refusals_violations(&format!(
            "{sha}\tinline module inner attributes\tno-colon\n"
        )),
        vec!["line 1: proof is not path:line".to_string()]
    );
    for bad in ["x:", "x:nope", "x:0", "x:1junk", "x:1:extra", ":1"] {
        assert_eq!(
            refusals_violations(&format!("{sha}\tinline module inner attributes\t{bad}\n")),
            vec!["line 1: proof is not path:line".to_string()],
            "proof {bad:?} must fail"
        );
    }
    let twice = format!(
        "{sha}\tinline module inner attributes\tx:1\n{sha}\tinline module inner attributes\tx:1\n"
    );
    assert_eq!(
        refusals_violations(&twice),
        vec![format!("line 2: duplicate SHA {sha}")]
    );
}

/// sha256 over the immutable byte epoch of the approved refusal rows.
/// Keep in sync with SPLIT_REFUSALS_EPOCH_PIN in
/// `.github/workflows/split-proof.yml`. This pin never changes.
const MOVECHECK_REFUSALS_EPOCH_PIN: &str =
    "664256390b86f609e681214298809d8e322d2e6f392570ee0c0f404c03a509b4";

/// sha256 over the current working refusal allowlist. Keep in sync with
/// SPLIT_REFUSALS_PIN in `.github/workflows/split-proof.yml`; a removal
/// updates this pin, never the immutable epoch pin.
const MOVECHECK_REFUSALS_PIN: &str =
    "bb64aa43569a68913d34a098ff12736c8ba7d6f05c2fb21f525aa453a04a5fe0";

/// Approved allowlist size at the merged-split epoch.
const MOVECHECK_REFUSALS_EPOCH_ROWS: usize = 22;

fn sha256_hex(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Validate the immutable epoch pin, the working-copy pin, the approved
/// epoch size, and the working copy's byte-identity-or-strict-subset
/// relation to the epoch. A subset keeps the epoch row order: this is
/// stricter than set membership and makes row edits or reorderings loud.
fn epoch_violations(
    current_text: &str,
    epoch_text: &str,
    current_pin: &str,
    epoch_pin: &str,
    expected_epoch_rows: usize,
) -> Vec<String> {
    let mut violations = Vec::new();
    let current_hex = sha256_hex(current_text);
    if current_hex != current_pin {
        violations.push(format!(
            "working allowlist differs from its pin (want {current_pin}, got {current_hex})"
        ));
    }
    let epoch_hex = sha256_hex(epoch_text);
    if epoch_hex != epoch_pin {
        violations.push(format!(
            "immutable epoch differs from its pin (want {epoch_pin}, got {epoch_hex})"
        ));
    }
    let epoch_rows: Vec<&str> = refusals_data_rows(epoch_text)
        .into_iter()
        .map(|(_, line)| line)
        .collect();
    if epoch_rows.len() != expected_epoch_rows {
        violations.push(format!(
            "immutable epoch holds {} rows (want {})",
            epoch_rows.len(),
            expected_epoch_rows
        ));
    }
    if current_text == epoch_text {
        return violations;
    }
    let current_rows: Vec<(usize, &str)> = refusals_data_rows(current_text);
    if current_rows.len() >= epoch_rows.len() {
        violations.push(format!(
            "working allowlist is not byte-identical to the epoch and is not a strict subset ({} rows, epoch {})",
            current_rows.len(),
            epoch_rows.len()
        ));
    }
    let mut position = 0;
    for (number, row) in current_rows {
        let found = epoch_rows
            .iter()
            .enumerate()
            .skip(position)
            .find_map(|(index, epoch_row)| (*epoch_row == row).then_some(index));
        match found {
            Some(index) => position = index + 1,
            None => violations.push(format!(
                "line {number}: row is outside the immutable epoch or out of order"
            )),
        }
    }
    violations
}

/// Both committed refusal files parse: full-length unique SHAs, known
/// refusal kinds, `path:line` proofs.
#[test]
fn movecheck_refusals_epoch_files_are_consistent() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for file in [
        "architecture/movecheck-refusals.tsv",
        "architecture/movecheck-refusals-epoch.tsv",
    ] {
        let text = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|error| panic!("cannot read {file}: {error}"));
        let violations = refusals_violations(&text);
        assert!(
            violations.is_empty(),
            "{file} is inconsistent:\n{}",
            violations.join("\n")
        );
    }
}

/// The committed working allowlist matches its pin and is byte-identical
/// to the pinned immutable epoch or a strict subset of its exact rows.
#[test]
fn movecheck_refusals_epoch_is_pinned_and_shrink_only() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let current = std::fs::read_to_string(root.join("architecture/movecheck-refusals.tsv"))
        .expect("cannot read architecture/movecheck-refusals.tsv");
    let epoch = std::fs::read_to_string(root.join("architecture/movecheck-refusals-epoch.tsv"))
        .expect("cannot read architecture/movecheck-refusals-epoch.tsv");
    let violations = epoch_violations(
        &current,
        &epoch,
        MOVECHECK_REFUSALS_PIN,
        MOVECHECK_REFUSALS_EPOCH_PIN,
        MOVECHECK_REFUSALS_EPOCH_ROWS,
    );
    assert!(
        violations.is_empty(),
        "movecheck refusal rows left their epoch:\n{}",
        violations.join("\n")
    );
}

/// The workflow carries the same immutable epoch pin and working-copy pin
/// as this guard, so a pin edit cannot drift between the two consumers.
#[test]
fn movecheck_refusals_workflow_pins_match() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workflow = std::fs::read_to_string(root.join(".github/workflows/split-proof.yml"))
        .expect("cannot read .github/workflows/split-proof.yml");
    for (name, pin) in [
        ("SPLIT_REFUSALS_EPOCH_PIN", MOVECHECK_REFUSALS_EPOCH_PIN),
        ("SPLIT_REFUSALS_PIN", MOVECHECK_REFUSALS_PIN),
    ] {
        assert!(
            workflow.contains(&format!("{name}: {pin}")),
            "split-proof.yml does not pin {name} to {pin}"
        );
    }
}

#[test]
fn movecheck_refusals_epoch_detects_pin_and_subset_drift() {
    let sha1 = "1000000000000000000000000000000000000000";
    let sha2 = "2000000000000000000000000000000000000000";
    let sha3 = "3000000000000000000000000000000000000000";
    let foreign = "4000000000000000000000000000000000000000";
    let kind = "inline module inner attributes";
    let row1 = format!("{sha1}\t{kind}\ttmp/proof.md:1");
    let row2 = format!("{sha2}\t{kind}\ttmp/proof.md:2");
    let row3 = format!("{sha3}\t{kind}\ttmp/proof.md:3");
    let foreign_row = format!("{foreign}\t{kind}\ttmp/proof.md:4");
    let epoch = format!("# epoch\n{row1}\n{row2}\n{row3}\n");
    let epoch_pin = sha256_hex(&epoch);

    let exact = epoch.clone();
    assert!(
        epoch_violations(&exact, &epoch, &sha256_hex(&exact), &epoch_pin, 3).is_empty(),
        "the byte-identical epoch must be accepted"
    );

    let subset = format!("# changed comment\n{row1}\n{row3}\n");
    assert!(
        epoch_violations(&subset, &epoch, &sha256_hex(&subset), &epoch_pin, 3).is_empty(),
        "removing a row in order must be accepted"
    );

    let replaced = format!("# epoch\n{row1}\n{foreign_row}\n{row3}\n");
    let replaced_violations =
        epoch_violations(&replaced, &epoch, &sha256_hex(&replaced), &epoch_pin, 3);
    assert_eq!(
        replaced_violations,
        vec![
            "working allowlist is not byte-identical to the epoch and is not a strict subset (3 rows, epoch 3)".to_string(),
            "line 3: row is outside the immutable epoch or out of order".to_string(),
        ],
        "a same-count replacement must fail even when pins are updated"
    );

    let smaller_replacement = format!("# epoch\n{foreign_row}\n{row3}\n");
    let smaller_violations = epoch_violations(
        &smaller_replacement,
        &epoch,
        &sha256_hex(&smaller_replacement),
        &epoch_pin,
        3,
    );
    assert_eq!(
        smaller_violations,
        vec!["line 2: row is outside the immutable epoch or out of order".to_string()],
        "a foreign row must fail even when the count shrinks"
    );

    let reordered_subset = format!("# epoch\n{row2}\n{row1}\n");
    let reordered_violations = epoch_violations(
        &reordered_subset,
        &epoch,
        &sha256_hex(&reordered_subset),
        &epoch_pin,
        3,
    );
    assert_eq!(
        reordered_violations,
        vec!["line 3: row is outside the immutable epoch or out of order".to_string()],
        "row order must stay anchored to the epoch"
    );

    let wrong_pin_violations = epoch_violations(&exact, &epoch, &"0".repeat(64), &epoch_pin, 3);
    assert_eq!(
        wrong_pin_violations,
        vec![format!(
            "working allowlist differs from its pin (want {}, got {})",
            "0".repeat(64),
            sha256_hex(&exact)
        )],
        "a wrong working-copy pin must fail"
    );
    let wrong_epoch_violations =
        epoch_violations(&exact, &epoch, &sha256_hex(&exact), &"0".repeat(64), 3);
    assert_eq!(
        wrong_epoch_violations,
        vec![format!(
            "immutable epoch differs from its pin (want {}, got {})",
            "0".repeat(64),
            sha256_hex(&epoch)
        )],
        "a wrong epoch pin must fail"
    );

    let wrong_count_violations =
        epoch_violations(&exact, &epoch, &sha256_hex(&exact), &epoch_pin, 2);
    assert_eq!(
        wrong_count_violations,
        vec!["immutable epoch holds 3 rows (want 2)".to_string()],
        "an epoch row-count change must fail"
    );

    let comment_only = format!("# changed comment\n{row1}\n{row2}\n{row3}\n");
    let comment_only_violations = epoch_violations(
        &comment_only,
        &epoch,
        &sha256_hex(&comment_only),
        &epoch_pin,
        3,
    );
    assert_eq!(
        comment_only_violations,
        vec!["working allowlist is not byte-identical to the epoch and is not a strict subset (3 rows, epoch 3)".to_string()],
        "a same-row-count byte change must fail even when every row is in the epoch"
    );
}

/// Validate `architecture/movecheck-nonmoves.tsv` text: one
/// `sha<tab>reason` row per line (`#` comments and blank lines skipped),
/// full-length unique lowercase SHAs, non-empty reasons. Every violation
/// names its 1-based line; empty means consistent.
fn nonmoves_violations(text: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (number, line) in refusals_data_rows(text) {
        let columns: Vec<&str> = line.split('\t').collect();
        if columns.len() != 2 {
            violations.push(format!("line {number}: want sha<tab>reason"));
            continue;
        }
        let (sha, reason) = (columns[0], columns[1]);
        if sha.len() != 40
            || !sha
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            violations.push(format!("line {number}: SHA is not 40 hex digits"));
        } else if !seen.insert(sha.to_owned()) {
            violations.push(format!("line {number}: duplicate SHA {sha}"));
        }
        if reason.is_empty() {
            violations.push(format!("line {number}: reason is empty"));
        }
    }
    violations
}

/// The committed movecheck non-move allowlist parses: full-length unique
/// SHAs, non-empty reasons.
#[test]
fn movecheck_nonmoves_allowlist_is_consistent() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("architecture/movecheck-nonmoves.tsv"))
        .expect("cannot read architecture/movecheck-nonmoves.tsv");
    let violations = nonmoves_violations(&text);
    assert!(
        violations.is_empty(),
        "movecheck-nonmoves.tsv is inconsistent:\n{}",
        violations.join("\n")
    );
}

#[test]
fn movecheck_nonmoves_guard_detects_planted_violations() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let good = format!("# comment\n\n{sha}\tordinary behavior change\n");
    assert!(nonmoves_violations(&good).is_empty());
    assert_eq!(
        nonmoves_violations("only one column\n"),
        vec!["line 1: want sha<tab>reason".to_string()]
    );
    assert_eq!(
        nonmoves_violations("a\tb\tc\n"),
        vec!["line 1: want sha<tab>reason".to_string()]
    );
    assert_eq!(
        nonmoves_violations("abc123\tsome reason\n"),
        vec!["line 1: SHA is not 40 hex digits".to_string()]
    );
    assert_eq!(
        nonmoves_violations("g000000000000000000000000000000000000000\tsome reason\n"),
        vec!["line 1: SHA is not 40 hex digits".to_string()]
    );
    assert_eq!(
        nonmoves_violations("A000000000000000000000000000000000000000\tsome reason\n"),
        vec!["line 1: SHA is not 40 hex digits".to_string()]
    );
    assert_eq!(
        nonmoves_violations(&format!("{sha}\t\n")),
        vec!["line 1: reason is empty".to_string()]
    );
    let twice = format!("{sha}\tone\n{sha}\ttwo\n");
    assert_eq!(
        nonmoves_violations(&twice),
        vec![format!("line 2: duplicate SHA {sha}")]
    );
}

/// sha256 over the immutable byte epoch of the approved non-move rows.
/// Keep in sync with SPLIT_NONMOVES_EPOCH_PIN in
/// `.github/workflows/split-proof.yml`. This pin never changes.
const MOVECHECK_NONMOVES_EPOCH_PIN: &str =
    "424c058cd8fa2c1dbc1fd280757539e6a45f86eaa22624229db41bab9a1ded82";

/// sha256 over the current working non-move allowlist. Keep in sync with
/// SPLIT_NONMOVES_PIN in `.github/workflows/split-proof.yml`; a removal
/// updates this pin, never the immutable epoch pin.
const MOVECHECK_NONMOVES_PIN: &str =
    "1fba753368b92a2a9daf0fe89fceff1a05675c06d38ce44e2397337bd89de84a";

/// Approved non-move allowlist size at the merged-split epoch.
const MOVECHECK_NONMOVES_EPOCH_ROWS: usize = 90;

/// Both committed non-move files parse: full-length unique SHAs,
/// non-empty reasons.
#[test]
fn movecheck_nonmoves_epoch_files_are_consistent() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for file in [
        "architecture/movecheck-nonmoves.tsv",
        "architecture/movecheck-nonmoves-epoch.tsv",
    ] {
        let text = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|error| panic!("cannot read {file}: {error}"));
        let violations = nonmoves_violations(&text);
        assert!(
            violations.is_empty(),
            "{file} is inconsistent:\n{}",
            violations.join("\n")
        );
    }
}

/// The committed working non-move allowlist matches its pin and is
/// byte-identical to the pinned immutable epoch or a strict subset of
/// its exact rows.
#[test]
fn movecheck_nonmoves_epoch_is_pinned_and_shrink_only() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let current = std::fs::read_to_string(root.join("architecture/movecheck-nonmoves.tsv"))
        .expect("cannot read architecture/movecheck-nonmoves.tsv");
    let epoch = std::fs::read_to_string(root.join("architecture/movecheck-nonmoves-epoch.tsv"))
        .expect("cannot read architecture/movecheck-nonmoves-epoch.tsv");
    let violations = epoch_violations(
        &current,
        &epoch,
        MOVECHECK_NONMOVES_PIN,
        MOVECHECK_NONMOVES_EPOCH_PIN,
        MOVECHECK_NONMOVES_EPOCH_ROWS,
    );
    assert!(
        violations.is_empty(),
        "movecheck non-move rows left their epoch:\n{}",
        violations.join("\n")
    );
}

/// The workflow carries the same immutable epoch pin and working-copy pin
/// as this guard, so a pin edit cannot drift between the two consumers.
#[test]
fn movecheck_nonmoves_workflow_pins_match() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workflow = std::fs::read_to_string(root.join(".github/workflows/split-proof.yml"))
        .expect("cannot read .github/workflows/split-proof.yml");
    for (name, pin) in [
        ("SPLIT_NONMOVES_EPOCH_PIN", MOVECHECK_NONMOVES_EPOCH_PIN),
        ("SPLIT_NONMOVES_PIN", MOVECHECK_NONMOVES_PIN),
    ] {
        assert!(
            workflow.contains(&format!("{name}: {pin}")),
            "split-proof.yml does not pin {name} to {pin}"
        );
    }
}

#[test]
fn movecheck_nonmoves_epoch_detects_pin_and_subset_drift() {
    let sha1 = "1000000000000000000000000000000000000000";
    let sha2 = "2000000000000000000000000000000000000000";
    let sha3 = "3000000000000000000000000000000000000000";
    let foreign = "4000000000000000000000000000000000000000";
    let row1 = format!("{sha1}\tone");
    let row2 = format!("{sha2}\ttwo");
    let row3 = format!("{sha3}\tthree");
    let foreign_row = format!("{foreign}\tforeign");
    let epoch = format!("# epoch\n{row1}\n{row2}\n{row3}\n");
    let epoch_pin = sha256_hex(&epoch);

    let exact = epoch.clone();
    assert!(
        epoch_violations(&exact, &epoch, &sha256_hex(&exact), &epoch_pin, 3).is_empty(),
        "the byte-identical epoch must be accepted"
    );

    let subset = format!("# changed comment\n{row1}\n{row3}\n");
    assert!(
        epoch_violations(&subset, &epoch, &sha256_hex(&subset), &epoch_pin, 3).is_empty(),
        "removing a row in order must be accepted"
    );

    let replaced = format!("# epoch\n{row1}\n{foreign_row}\n{row3}\n");
    let replaced_violations =
        epoch_violations(&replaced, &epoch, &sha256_hex(&replaced), &epoch_pin, 3);
    assert_eq!(
        replaced_violations,
        vec![
            "working allowlist is not byte-identical to the epoch and is not a strict subset (3 rows, epoch 3)".to_string(),
            "line 3: row is outside the immutable epoch or out of order".to_string(),
        ],
        "a same-count replacement must fail even when pins are updated"
    );

    let smaller_replacement = format!("# epoch\n{foreign_row}\n{row3}\n");
    let smaller_violations = epoch_violations(
        &smaller_replacement,
        &epoch,
        &sha256_hex(&smaller_replacement),
        &epoch_pin,
        3,
    );
    assert_eq!(
        smaller_violations,
        vec!["line 2: row is outside the immutable epoch or out of order".to_string()],
        "a foreign row must fail even when the count shrinks"
    );

    let reordered_subset = format!("# epoch\n{row2}\n{row1}\n");
    let reordered_violations = epoch_violations(
        &reordered_subset,
        &epoch,
        &sha256_hex(&reordered_subset),
        &epoch_pin,
        3,
    );
    assert_eq!(
        reordered_violations,
        vec!["line 3: row is outside the immutable epoch or out of order".to_string()],
        "row order must stay anchored to the epoch"
    );

    let wrong_pin_violations = epoch_violations(&exact, &epoch, &"0".repeat(64), &epoch_pin, 3);
    assert_eq!(
        wrong_pin_violations,
        vec![format!(
            "working allowlist differs from its pin (want {}, got {})",
            "0".repeat(64),
            sha256_hex(&exact)
        )],
        "a wrong working-copy pin must fail"
    );
    let wrong_epoch_violations =
        epoch_violations(&exact, &epoch, &sha256_hex(&exact), &"0".repeat(64), 3);
    assert_eq!(
        wrong_epoch_violations,
        vec![format!(
            "immutable epoch differs from its pin (want {}, got {})",
            "0".repeat(64),
            sha256_hex(&epoch)
        )],
        "a wrong epoch pin must fail"
    );

    let wrong_count_violations =
        epoch_violations(&exact, &epoch, &sha256_hex(&exact), &epoch_pin, 2);
    assert_eq!(
        wrong_count_violations,
        vec!["immutable epoch holds 3 rows (want 2)".to_string()],
        "an epoch row-count change must fail"
    );

    let comment_only = format!("# changed comment\n{row1}\n{row2}\n{row3}\n");
    let comment_only_violations = epoch_violations(
        &comment_only,
        &epoch,
        &sha256_hex(&comment_only),
        &epoch_pin,
        3,
    );
    assert_eq!(
        comment_only_violations,
        vec!["working allowlist is not byte-identical to the epoch and is not a strict subset (3 rows, epoch 3)".to_string()],
        "a same-row-count byte change must fail even when every row is in the epoch"
    );
}

/// No commit is approved as both a refused split and a non-move: the
/// two allowlists name disjoint SHAs.
#[test]
fn movecheck_nonmoves_and_refusals_are_disjoint() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let shas_of = |file: &str| {
        let text = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|error| panic!("cannot read {file}: {error}"));
        refusals_data_rows(&text)
            .into_iter()
            .filter_map(|(_, line)| line.split('\t').next().map(str::to_owned))
            .collect::<std::collections::BTreeSet<_>>()
    };
    let refusals = shas_of("architecture/movecheck-refusals.tsv");
    let nonmoves = shas_of("architecture/movecheck-nonmoves.tsv");
    let both: Vec<_> = refusals.intersection(&nonmoves).collect();
    assert!(
        both.is_empty(),
        "commits listed in both allowlists: {}",
        both.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
}

/// Validate `architecture/movecheck-range.tsv` text: a `base<tab>sha`
/// line, an `end<tab>sha` line, then one full SHA per row (`#` comments
/// and blank lines skipped), unique non-empty rows, end inside the rows,
/// base outside them. Every violation names its 1-based line.
fn range_ledger_violations(text: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let data = refusals_data_rows(text);
    let mut rows: Vec<(usize, &str)> = Vec::new();
    let mut base: Option<(usize, &str)> = None;
    let mut end: Option<(usize, &str)> = None;
    for (number, line) in data {
        if base.is_none() {
            match line.strip_prefix("base\t") {
                Some(sha) => base = Some((number, sha)),
                None => violations.push(format!(
                    "line {number}: first data line is not base<tab>sha"
                )),
            }
        } else if end.is_none() {
            match line.strip_prefix("end\t") {
                Some(sha) => end = Some((number, sha)),
                None => violations.push(format!(
                    "line {number}: second data line is not end<tab>sha"
                )),
            }
        } else {
            rows.push((number, line));
        }
    }
    let is_sha = |value: &str| {
        value.len() == 40
            && value
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    match base {
        Some((_, sha)) if is_sha(sha) => {}
        Some((number, _)) => {
            violations.push(format!("line {number}: base is not a full SHA"));
        }
        None => violations.push("range ledger is missing its base line".to_string()),
    }
    match end {
        Some((_, sha)) if is_sha(sha) => {}
        Some((number, _)) => {
            violations.push(format!("line {number}: end is not a full SHA"));
        }
        None => violations.push("range ledger is missing its end line".to_string()),
    }
    if rows.is_empty() {
        violations.push("range ledger holds no commits".to_string());
    }
    let mut seen = std::collections::BTreeSet::new();
    for (number, line) in &rows {
        if !is_sha(line) {
            violations.push(format!("line {number}: row is not a full SHA"));
        } else if !seen.insert(line.to_string()) {
            violations.push(format!("line {number}: duplicate commit {line}"));
        }
    }
    if let (Some((_, base)), Some((_, end))) = (base, end)
        && is_sha(base)
        && is_sha(end)
        && !rows.is_empty()
    {
        let row_shas: std::collections::BTreeSet<&str> =
            rows.iter().map(|(_, line)| *line).collect();
        if !row_shas.contains(end) {
            violations.push("range end is not in the recorded rows".to_string());
        }
        if row_shas.contains(base) {
            violations.push("range base is in the recorded rows".to_string());
        }
    }
    violations
}

/// Compare recorded ledger rows against a live `git rev-list base..end`
/// listing: count first, then the first SHA divergence. Empty means the
/// live history still matches the frozen proof exactly.
fn range_drift_violations(recorded: &[String], live: &[String]) -> Vec<String> {
    if recorded.len() != live.len() {
        return vec![format!(
            "range count-mismatch: ledger records {} commits, live range lists {}",
            recorded.len(),
            live.len()
        )];
    }
    for (index, (want, got)) in recorded.iter().zip(live.iter()).enumerate() {
        if want != got {
            return vec![format!(
                "range sha-mismatch at {}: want {want} got {got}",
                index + 1
            )];
        }
    }
    Vec::new()
}

/// sha256 over the frozen range ledger. Keep in sync with SPLIT_RANGE_PIN
/// in `.github/workflows/split-proof.yml`. This pin never changes: the
/// proven range is immutable, and post-end commits are out of scope.
const MOVECHECK_RANGE_PIN: &str =
    "49be21da4c6691028af0e609770ba7fd8894536046309f2c60ccede3cc24d7fd";

/// Frozen range endpoints: the gate's merge-base rule pinned, and the
/// 0.8.0 candidate containing every M1 split claim.
const MOVECHECK_RANGE_BASE: &str = "6636e88e0f815f60701309df230a7efe15293210";
const MOVECHECK_RANGE_END: &str = "7c26b49bdd7ac7abb3da7af8f16fae8531e2e371";

/// Frozen range size: `git rev-list base..end` must list exactly this many.
const MOVECHECK_RANGE_ROWS: usize = 186;

/// The committed range ledger parses and matches its pin, endpoints,
/// and size.
#[test]
fn movecheck_range_ledger_is_consistent() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("architecture/movecheck-range.tsv"))
        .expect("cannot read architecture/movecheck-range.tsv");
    let violations = range_ledger_violations(&text);
    assert!(
        violations.is_empty(),
        "movecheck-range.tsv is inconsistent:\n{}",
        violations.join("\n")
    );
    assert_eq!(
        sha256_hex(&text),
        MOVECHECK_RANGE_PIN,
        "range ledger drifted from its pin"
    );
    let data: Vec<&str> = refusals_data_rows(&text)
        .into_iter()
        .map(|(_, line)| line)
        .collect();
    assert_eq!(
        data[0],
        format!("base\t{}", MOVECHECK_RANGE_BASE),
        "range base drifted"
    );
    assert_eq!(
        data[1],
        format!("end\t{}", MOVECHECK_RANGE_END),
        "range end drifted"
    );
    assert_eq!(
        data.len() - 2,
        MOVECHECK_RANGE_ROWS,
        "range row count drifted"
    );
}

/// The workflow carries the same frozen range pin as this guard.
#[test]
fn movecheck_range_workflow_pin_matches() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workflow = std::fs::read_to_string(root.join(".github/workflows/split-proof.yml"))
        .expect("cannot read .github/workflows/split-proof.yml");
    assert!(
        workflow.contains(&format!("SPLIT_RANGE_PIN: {MOVECHECK_RANGE_PIN}")),
        "split-proof.yml does not pin SPLIT_RANGE_PIN to {MOVECHECK_RANGE_PIN}"
    );
}

#[test]
fn movecheck_range_guard_detects_planted_violations() {
    let base = "1000000000000000000000000000000000000000";
    let end = "2000000000000000000000000000000000000000";
    let other = "3000000000000000000000000000000000000000";
    let good = format!("# comment\n\nbase\t{base}\nend\t{end}\n{end}\n{other}\n");
    assert!(range_ledger_violations(&good).is_empty());
    assert_eq!(
        range_ledger_violations(&format!("end\t{end}\n{end}\n")),
        vec![
            "line 1: first data line is not base<tab>sha".to_string(),
            "line 2: first data line is not base<tab>sha".to_string(),
            "range ledger is missing its base line".to_string(),
            "range ledger is missing its end line".to_string(),
            "range ledger holds no commits".to_string(),
        ]
    );
    assert_eq!(
        range_ledger_violations(&format!("base\t{base}\n{end}\n")),
        vec![
            "line 2: second data line is not end<tab>sha".to_string(),
            "range ledger is missing its end line".to_string(),
            "range ledger holds no commits".to_string(),
        ]
    );
    assert_eq!(
        range_ledger_violations(&format!("base\tabc\nend\t{end}\n{end}\n")),
        vec!["line 1: base is not a full SHA".to_string()]
    );
    assert_eq!(
        range_ledger_violations(&format!("base\t{base}\nend\txyz\n{end}\n")),
        vec!["line 2: end is not a full SHA".to_string()]
    );
    assert_eq!(
        range_ledger_violations(&format!("base\t{base}\nend\t{end}\n")),
        vec!["range ledger holds no commits".to_string()]
    );
    assert_eq!(
        range_ledger_violations(&format!("base\t{base}\nend\t{end}\n{end}\nxyz\n")),
        vec!["line 4: row is not a full SHA".to_string()]
    );
    assert_eq!(
        range_ledger_violations(&format!(
            "base\t{base}\nend\t{end}\n{end}\n{other}\n{other}\n"
        )),
        vec![format!("line 5: duplicate commit {other}")]
    );
    assert_eq!(
        range_ledger_violations(&format!("base\t{base}\nend\t{end}\n{other}\n")),
        vec!["range end is not in the recorded rows".to_string()]
    );
    assert_eq!(
        range_ledger_violations(&format!("base\t{base}\nend\t{end}\n{end}\n{base}\n")),
        vec!["range base is in the recorded rows".to_string()]
    );
}

#[test]
fn movecheck_range_drift_detects_count_and_sha_changes() {
    let recorded = vec!["a".to_string(), "b".to_string()];
    assert!(range_drift_violations(&recorded, &recorded).is_empty());
    assert_eq!(
        range_drift_violations(&recorded, &["a".to_string()]),
        vec!["range count-mismatch: ledger records 2 commits, live range lists 1".to_string()]
    );
    assert_eq!(
        range_drift_violations(&recorded, &["a".to_string(), "c".to_string()]),
        vec!["range sha-mismatch at 2: want b got c".to_string()]
    );
}

/// Every allowlist row names a commit inside the frozen range.
#[test]
fn movecheck_allowlist_rows_are_inside_the_frozen_range() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ledger = std::fs::read_to_string(root.join("architecture/movecheck-range.tsv"))
        .expect("cannot read architecture/movecheck-range.tsv");
    let in_range: std::collections::BTreeSet<&str> = refusals_data_rows(&ledger)
        .into_iter()
        .skip(2)
        .map(|(_, line)| line)
        .collect();
    for file in [
        "architecture/movecheck-refusals.tsv",
        "architecture/movecheck-nonmoves.tsv",
    ] {
        let text = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|error| panic!("cannot read {file}: {error}"));
        let outside: Vec<&str> = refusals_data_rows(&text)
            .into_iter()
            .filter_map(|(_, line)| line.split('\t').next())
            .filter(|sha| !in_range.contains(sha))
            .collect();
        assert!(
            outside.is_empty(),
            "{file} names commits outside the frozen range: {}",
            outside.join(", ")
        );
    }
}

/// The live checkout still contains the frozen proof: end is an ancestor
/// of HEAD, base is an ancestor of end, and the live list is byte-equal
/// to the recorded one.
#[test]
fn movecheck_range_matches_live_history() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ledger = std::fs::read_to_string(root.join("architecture/movecheck-range.tsv"))
        .expect("cannot read architecture/movecheck-range.tsv");
    let data: Vec<&str> = refusals_data_rows(&ledger)
        .into_iter()
        .map(|(_, line)| line)
        .collect();
    let base = data[0].strip_prefix("base\t").expect("base line shape");
    let end = data[1].strip_prefix("end\t").expect("end line shape");
    let recorded: Vec<String> = data[2..].iter().map(ToString::to_string).collect();
    let ancestor = |rev: &str, of: &str| {
        std::process::Command::new("git")
            .args(["merge-base", "--is-ancestor", rev, of])
            .current_dir(&root)
            .status()
            .expect("cannot run git merge-base")
            .success()
    };
    assert!(
        ancestor(end, "HEAD"),
        "range end {end} is not an ancestor of HEAD"
    );
    assert!(
        ancestor(base, end),
        "range base {base} is not an ancestor of {end}"
    );
    let output = std::process::Command::new("git")
        .args(["rev-list", &format!("{base}..{end}")])
        .current_dir(&root)
        .output()
        .expect("cannot run git rev-list");
    assert!(output.status.success(), "git rev-list base..end failed");
    let live: Vec<String> = String::from_utf8(output.stdout)
        .expect("rev-list output is not UTF-8")
        .lines()
        .map(ToString::to_string)
        .collect();
    let violations = range_drift_violations(&recorded, &live);
    assert!(
        violations.is_empty(),
        "live history left the frozen range:\n{}",
        violations.join("\n")
    );
}
