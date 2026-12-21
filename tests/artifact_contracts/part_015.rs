
/// The usage text is the contract for the manifest-free CLI, and the binary must
/// keep the exit codes that contract implies: 2 for a usage error, 0 for `--help`,
/// 1 with a single line for a target that cannot be read at all.
#[test]
fn usage_documents_every_subcommand_and_capture_needs_no_manifest() {
    for line in [
        "p11scope profile",
        "p11scope trace",
        "p11scope run",
        "--pause never|auto|always",
        "-- CMD [ARGS...]",
        "p11scope inspect --pid",
        "p11scope doctor",
        "p11scope-discover --module",
    ] {
        assert!(
            p11scope::cli::USAGE.contains(line),
            "{line} missing from usage"
        );
    }
    assert!(
        p11scope::cli::USAGE
            .contains("discovery scans the target's mapped memory - no manifest and no helper")
    );

    let bin = env!("CARGO_BIN_EXE_p11scope");
    let help = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run --help");
    assert_eq!(help.status.code(), Some(0));
    // Exit-0 help goes to stdout (F2, fixed by the usability pass Task 2).
    assert!(String::from_utf8_lossy(&help.stdout).contains("p11scope inspect"));
    assert!(help.stderr.is_empty());

    let no_pid = Command::new(bin)
        .arg("inspect")
        .output()
        .expect("run inspect");
    let stderr = String::from_utf8_lossy(&no_pid.stderr);
    assert_eq!(no_pid.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--pid"), "{stderr}");

    // `run` refuses at the same usage exit code as every other subcommand: a
    // command it was never given, and a scope flag it does not have.
    for (arguments, expected) in [
        (vec!["run"], "-- CMD [ARGS...]"),
        (vec!["run", "--", ""], "-- CMD [ARGS...]"),
        (
            vec!["run", "--pid", "1", "--", "/bin/true"],
            "run has no --pid, --cgroup, or --system",
        ),
        (
            vec!["run", "--system", "--", "/bin/true"],
            "run has no --pid, --cgroup, or --system",
        ),
        (
            vec!["run", "--pause", "sometimes", "--", "/bin/true"],
            "never|auto|always",
        ),
        (
            vec!["profile", "--pid", "1", "--pause", "auto"],
            "`p11scope run`",
        ),
    ] {
        let refused = Command::new(bin)
            .args(&arguments)
            .output()
            .expect("run p11scope");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(2), "{arguments:?}: {stderr}");
        assert!(stderr.contains(expected), "{arguments:?}: {stderr}");
    }

    // A pid that names nothing: one line, exit 1, never a panic or a backtrace.
    let gone = Command::new(bin)
        .args(["inspect", "--pid", "2147483632"])
        .output()
        .expect("run inspect on a dead pid");
    let stderr = String::from_utf8_lossy(&gone.stderr);
    assert_eq!(gone.status.code(), Some(1), "{stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
}

#[test]
fn operator_docs_preserve_semantic_authority_limits() {
    for (path, statement) in [
        (
            "docs/overview.md",
            "Live and terminal evidence are PARTIAL while scan-only semantic claims without layout evidence remain",
        ),
        (
            "docs/usage.md",
            "P11Lab joins reject scan-only modules without layout evidence, and conflict modules",
        ),
        (
            "CHANGELOG.md",
            "Manifest-free (scan-only) function slots are semantics-unverified and count-only",
        ),
    ] {
        assert!(
            read(path)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains(statement),
            "{path} is missing: {statement}"
        );
    }
}

/// The reload-disclosure linkage publication has its own allowlist-v3 row: the
/// status paragraph lists the section, its anchor matches the heading, and the
/// row names the exact field, its ledger source, the labels-and-counts output
/// and the never-published subjects.
#[test]
fn allowlist_v3_names_the_reload_disclosure_linkage_row() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## Reload-disclosure linkage publication (B17 leg 2, 2026-11-04)";
    assert!(
        text.lines().any(|line| line == heading),
        "allowlist-v3 lost the reload-disclosure linkage section"
    );
    assert!(
        text.contains(
            "[reload-disclosure linkage publication](#reload-disclosure-linkage-publication-b17-leg-2-2026-11-04)"
        ),
        "the status paragraph must list the reload-disclosure linkage section"
    );
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in [
        "instance_reload_not_excluded",
        "reload_not_excluded",
        "continued_across_global",
        "`mN`/`iN`",
        "No router ID, file slot",
        "absent (never null)",
    ] {
        assert!(
            flat.contains(marker),
            "the linkage row must name {marker:?}"
        );
    }
}

/// App identity (owner ruling 2026-11-08): allowlist-v3 carries the
/// implemented hint section — comm, narrow argv token, and cgroup leaf —
/// with its heading, status-paragraph link, and the fixed publication
/// shape. The argv grammar pins (`-c`/`-e` refusal, no flag value) must
/// not silently leave the contract.
#[test]
fn allowlist_v3_names_the_app_identity_hint_rows() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## App identity hints (owner ruling 2026-11-08)";
    assert!(
        text.lines().any(|line| line == heading),
        "allowlist-v3 lost the app identity hints section"
    );
    assert!(
        text.contains("[app identity hints](#app-identity-hints-owner-ruling-2026-11-08)"),
        "the status paragraph must list the app identity hints section"
    );
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in [
        "Caller app hint from comm",
        "Caller app hint from argv",
        "Caller app hint from cgroup leaf",
        "app_hint",
        "no `-c`/`-e` text",
        "no flag value",
        "non-interpreter exes get no read",
    ] {
        assert!(flat.contains(marker), "the hint rows must name {marker:?}");
    }
}

/// The caller launcher chain has its own allowlist-v3 row: the status
/// paragraph lists the section, its anchor matches the heading, and the
/// row names the exact fields, the same-line stat source, the published
/// outputs and the never-read subjects.
#[test]
fn allowlist_v3_names_the_caller_launcher_chain_row() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## Caller launcher chain (v0.7.0)";
    assert!(
        text.lines().any(|line| line == heading),
        "allowlist-v3 lost the caller launcher chain section"
    );
    assert!(
        text.contains("[caller launcher chain](#caller-launcher-chain-v070)"),
        "the status paragraph must list the caller launcher chain section"
    );
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in [
        "launched_by",
        "launched_by_gap",
        "launched_by_origin",
        "launched_by_unit",
        "field 4",
        "No `cmdline`, `environ`",
        "launcher exited before read",
        "launcher exe unreadable",
        "launcher hidden by /proc hidepid",
        "parent chain truncated after 4 ancestors",
        "parent chain not sampled in cgroup transaction",
        "never read or published",
    ] {
        assert!(flat.contains(marker), "the chain row must name {marker:?}");
    }
}

/// The pid-scope caller executable has its own allowlist-v3 row: the
/// status paragraph lists the section, its anchor matches the heading,
/// and the row names the published field, the pin binding, the two
/// failure reasons and the mid-capture exec limitation.
#[test]
fn allowlist_v3_names_the_pid_scope_caller_row() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## Pid-scope caller executable (v0.7.0)";
    assert!(
        text.lines().any(|line| line == heading),
        "allowlist-v3 lost the pid-scope caller executable section"
    );
    assert!(
        text.contains("[pid-scope caller executable](#pid-scope-caller-executable-v070)"),
        "the status paragraph must list the pid-scope caller executable section"
    );
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in [
        "capture.caller",
        "still_the_same",
        "target exe link unreadable",
        "target exited before its exe link was read",
        "mid-capture exec",
    ] {
        assert!(flat.contains(marker), "the caller row must name {marker:?}");
    }
}

/// The foreign target-root path in gap reasons has its own allowlist-v3
/// row: the status paragraph lists the section, its anchor matches the
/// heading, and the row names the `/proc/<pid>/root` source, the
/// per-object and concise-fold outputs, and the never-published subjects.
#[test]
fn allowlist_v3_names_the_foreign_target_root_row() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## Foreign target root path in gap reasons (v0.7.0)";
    assert!(
        text.lines().any(|line| line == heading),
        "allowlist-v3 lost the foreign target root section"
    );
    assert!(
        text.contains(
            "[foreign target root path in gap reasons](#foreign-target-root-path-in-gap-reasons-v070)"
        ),
        "the status paragraph must list the foreign target root section"
    );
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in [
        "target root",
        "/proc/<pid>/root",
        "differs from the observer root",
        "per-object",
        "concise",
        "No PID, argv, environ",
    ] {
        assert!(flat.contains(marker), "the root row must name {marker:?}");
    }
}

/// F16 residual (review item 1): the allowlist-v3 PQC section states the
/// implemented publication rule — the field publishes the classified code
/// `1..=12` whenever the word is in range, whatever the key type, and only
/// the combined label needs the same-view PQC key type — and names the
/// selector-`0x061d`-driven read. The old "the field reads unknown" sentence
/// contradicted the projection (`metadata_field` publishes the scalar
/// beside any key type) and must not return.
#[test]
fn allowlist_v3_pqc_field_publishes_classified_code() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## PQC parameter-set metadata (F16, 2026-11-06)";
    let section = text
        .split_once(heading)
        .expect("allowlist-v3 keeps the F16 PQC section")
        .1;
    assert!(
        section.contains(
            "publishes the classified code `1..=12` whenever the word is in range, \
             whatever the key type"
        ),
        "the P1 failure cell must state the scalar publishes beside any key type"
    );
    assert!(
        section.contains("selector-`0x061d`-driven"),
        "the P1 source cell must name the selector-driven read"
    );
    assert!(
        !section.contains("the field reads unknown"),
        "the contradicted 'field reads unknown' sentence must stay out"
    );
}

/// F16 residual (review item 2): the allowlist-v3 field counts admit the
/// seventh F16 field, the vocabulary table carries the PQC key-type codes
/// and the parameter-set row, and the F16 section cites the v5 schema for
/// the eighteen labels instead of dangling capture-contract sections.
#[test]
fn allowlist_v3_pqc_counts_seven_fields() {
    let text = read("docs/privacy/allowlist-v3.md");
    assert!(
        text.matches("seven with F16").count() >= 7,
        "every normative six-field count needs its seven-with-F16 note"
    );
    let vocab = between(
        &text,
        "## Finite attribute vocabulary",
        "## Requested values and GetAttributeValue results",
    );
    assert!(
        vocab.contains("0x49") && vocab.contains("PKCS #11 3.2"),
        "the vocabulary table must carry the PQC key-type codes"
    );
    assert!(
        vocab.contains("| Parameter set |"),
        "the vocabulary table must carry the parameter-set row"
    );
    assert!(
        !text.contains("Section 5 of the capture contract")
            && !text.contains("contract Section 10"),
        "no dangling capture-contract section references"
    );
    let heading = "## PQC parameter-set metadata (F16, 2026-11-06)";
    let section = text
        .split_once(heading)
        .expect("allowlist-v3 keeps the F16 PQC section")
        .1;
    assert!(
        section.contains("inventory-v1-object-observations-v5.schema.json")
            && section.contains("$defs/metadata_label"),
        "the eighteen labels resolve through the v5 schema"
    );
}

/// The release docs describe one version: the CHANGELOG has exactly one heading
/// for the version Cargo.toml builds (other headings are older releases or an
/// `[Unreleased]` section), and README/usage point at its known limitations and
/// qualification record instead of carrying candidate or branch status of their
/// own (review 2026-09-26 B HIGH-6, F-RB3/F-RB4).
#[test]
fn release_docs_describe_the_built_version() {
    keyops_run_recorded("release_docs_describe_the_built_version", || {
        let manifest = read("Cargo.toml");
        let version = manifest
            .split("\n[")
            .find(|section| section.starts_with("[package]") || section.starts_with("package]"))
            .expect("root [package] section")
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once('=')?;
                (key.trim() == "version").then(|| value.trim().trim_matches('"').to_string())
            })
            .expect("root package version");
        let changelog = read("CHANGELOG.md");
        let headings: Vec<&str> = changelog
            .lines()
            .filter(|line| line.starts_with("## "))
            .collect();
        let current = format!("## [{version}]");
        let named: Vec<&str> = headings
            .iter()
            .copied()
            .filter(|line| *line == current || line.starts_with(&format!("{current} - ")))
            .collect();
        if named.len() != 1 {
            keyops_fail(
                Some("qual-heading-once"),
                Some("qual"),
                format!("CHANGELOG.md must hold exactly one heading for {version}: {headings:?}"),
            );
        }
        for heading in &headings {
            if !heading.starts_with("## [") {
                keyops_fail(
                    Some("qual-heading-shape"),
                    Some("qual"),
                    format!(
                        "CHANGELOG.md headings are `## [Unreleased]` or `## [x.y.z] - date`: {heading:?}"
                    ),
                );
            }
        }
        let released = &named[0][current.len()..];
        if !release_heading_dated(released) {
            keyops_fail(
                Some("qual-release-format"),
                Some("qual"),
                format!("the built version's heading must read ` - YYYY-MM-DD`: {released:?}"),
            );
        }
        let current_heading = named[0];
        let current_at = changelog
            .find(current_heading)
            .expect("current release heading byte position");
        let after_heading = &changelog[current_at + current_heading.len()..];
        let next_release = after_heading
            .find("\n## [")
            .map(|at| at + 1)
            .unwrap_or(after_heading.len());
        let current_release = &after_heading[..next_release];
        let qualification_at = current_release
            .find("### Qualification of this release")
            .expect("current release carries its qualification subsection");
        let before_qualification = &current_release[..qualification_at];
        if !before_qualification.contains("### Known limitations") {
            keyops_fail(
                Some("qual-known-before-qual"),
                Some("qual"),
                "the current release's known-limitations subsection precedes qualification"
                    .to_string(),
            );
        }
        let after_qualification_heading = &current_release[qualification_at..];
        let subsection_end = after_qualification_heading
            .find("\n### ")
            .or_else(|| after_qualification_heading.find("\n## "))
            .map(|at| at + 1)
            .unwrap_or(after_qualification_heading.len());
        let qualification = &after_qualification_heading[..subsection_end];
        let release_notes_link = format!("(docs/releases/v{version}.md#verification-record)");
        if !qualification.contains(&release_notes_link) {
            keyops_fail(
                Some("qual-link-record"),
                Some("qual"),
                format!("the current qualification subsection must link {release_notes_link}"),
            );
        }
        let release_notes = read(&format!("docs/releases/v{version}.md"));
        let verification = release_notes
            .split_once("## Verification record")
            .expect("release notes carry a verification record")
            .1
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        for required in [
            "the tag identity, hosted CI runs on the tagged commit",
            "toolchain versions, artifact hashes and the container digest",
            "after the tag is published",
        ] {
            if !verification.contains(required) {
                keyops_fail(
                    Some("qual-verification-content"),
                    Some("qual"),
                    format!("the verification-record target lacks required content {required:?}"),
                );
            }
        }

        let readme = read("README.md");
        let usage = read("docs/usage.md");
        if !readme.contains(&format!("**Status: v{version}**")) {
            keyops_fail(
                Some("qual-readme-status"),
                Some("qual"),
                format!("README must carry **Status: v{version}**"),
            );
        }
        if !usage.contains(&format!("**Status: v{version}.**")) {
            keyops_fail(
                Some("qual-usage-status"),
                Some("qual"),
                format!("usage must carry **Status: v{version}.**"),
            );
        }
        if !readme.lines().any(|line| line == "## Install") {
            keyops_fail(
                Some("qual-install"),
                Some("qual"),
                "README must carry ## Install".to_string(),
            );
        }
        for (path, text, prefix) in [
            ("README.md", &readme, "CHANGELOG.md"),
            ("docs/usage.md", &usage, "../CHANGELOG.md"),
        ] {
            for anchor in ["#known-limitations", "#qualification-of-this-release"] {
                if !text.contains(&format!("({prefix}{anchor})")) {
                    keyops_fail(
                        Some("qual-doc-anchors"),
                        Some("qual"),
                        format!("{path} must link {prefix}{anchor}"),
                    );
                }
            }
            let flat = text
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            for stale in [
                "unreleased",
                "current candidate",
                "this branch",
                "w3 tip",
                "frozen pre-w3",
                "exact-tip runtime qualification",
                "pkcs11-proxy-ng` git revision",
            ] {
                if flat.contains(stale) {
                    keyops_fail(
                        Some("qual-doc-stale"),
                        Some("qual"),
                        format!("{path} still carries pre-release status wording: {stale:?}"),
                    );
                }
            }
        }
    });
}

/// Release documentation must be unconditional. Lane-dependent fixed claims
/// are written only by the final docs pass on the tag SHA, never left as
/// markers or candidate conditionals in the source tree.
#[test]
fn release_docs_carry_no_conditional_markers() {
    keyops_run_recorded("release_docs_carry_no_conditional_markers", || {
        let mut offenders = Vec::new();
        for path in keyops_surface_files() {
            let text = read(path.to_str().expect("UTF-8 documentation path"));
            for marker in [
                "DEPENDS:",
                "KI-PROXY",
                "tagged candidate",
                "If the tagged candidate",
                "Conditional entry for the controller",
            ] {
                if text.contains(marker) {
                    offenders.push((
                        path.to_str().expect("UTF-8 documentation path").to_string(),
                        format!("{} contains {marker:?}", path.display()),
                    ));
                }
            }
        }
        if !offenders.is_empty() {
            let all = offenders
                .iter()
                .map(|(_, line)| line.clone())
                .collect::<Vec<_>>()
                .join("\n");
            keyops_fail(
                Some(&offenders[0].0),
                Some("marker"),
                format!("conditional release documentation remains:\n{all}"),
            );
        }
    });
}

/// KI-01 must remain true whether or not the proxy outer-layer fix reaches
/// the tag, and the start-stall tag gate must not reappear as a known issue.
#[test]
fn current_known_issues_keep_proxy_and_start_stall_truth() {
    keyops_run_recorded(
        "current_known_issues_keep_proxy_and_start_stall_truth",
        || {
            let limitations = read("docs/known-limitations.md");
            let ki01 = between(&limitations, "<a id=\"ki-01\"></a>", "<a id=\"ki-02\"></a>");
            for required in [
                "When a tool loads `p11-kit-proxy.so`, `p11scope run` counts the calls",
                "that reach the real providers exactly.",
                "The calls the tool makes into the",
                "proxy itself can be missed for a whole run on some hosts.",
                "Since: v0.7.1 in some runs.",
                "pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so",
            ] {
                if !ki01.contains(required) {
                    keyops_fail(
                        Some("ki01-required"),
                        Some("ki03"),
                        format!("KI-01 lacks conservative required wording {required:?}"),
                    );
                }
            }
            for forbidden in [
                "KI-PROXY",
                "Since: v0.7.1 behaves the same",
                "If the tagged candidate",
            ] {
                if ki01.contains(forbidden) {
                    keyops_fail(
                        Some("ki01-forbidden"),
                        Some("ki03"),
                        format!(
                            "KI-01 must not contain conditional or contradictory wording {forbidden:?}"
                        ),
                    );
                }
            }

            let ki03 = between(&limitations, "<a id=\"ki-03\"></a>", "<a id=\"ki-04\"></a>")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            for required in [
                "`in_flight_at_end` may read 1",
                "counted rows may show `in_flight`",
                "although every call returned",
                "Since: v0.7.1 behaves the same.",
                "Planned fix: a later release.",
            ] {
                if !ki03.contains(required) {
                    keyops_fail(
                        Some("ki03-required"),
                        Some("ki03"),
                        format!("KI-03 lacks the proxy phantom-in-flight wording {required:?}"),
                    );
                }
            }

            if limitations.contains("<a id=\"ki-10\"></a>") || limitations.contains("### KI-10:") {
                keyops_fail(
                    Some("ki10-absent"),
                    Some("ki03"),
                    "the start stall is a tag gate and must not reappear as KI-10".to_string(),
                );
            }
        },
    );
}

/// Key-operations truth registry: exact claim units (controller design ruling,
/// re-cut on the integrated tree).
///
/// Each row pins one claim unit: (file, anchor lines, exact full normalized text).
/// Anchors are exact full lines matched by equality: `after` disambiguates, then the
/// scope runs from the line equal to `start` (inclusive) to the line equal to `end`
/// (exclusive). Shapes: `units` (headings, `<a>` ids, `- ` bullets, paragraphs, in
/// order), `table_rows` (`|` lines minus separators). Normalization collapses every
/// whitespace run to one space. Comparison is whole-unit ordered exact equality:
/// any edit, move, addition, removal or duplication inside a scope fails until the
/// row carries the new wording with new evidence.
///
/// Scanner rule (reverse direction): the lane-owned surface is exactly the scopes
/// below plus the forbidden/producer/line/help rows. Every unit extracted from a
/// scope must equal its row in order; unmapped units fail. Claim-like lines outside
/// registered scopes are out of surface and listed as a stated limitation; removed
/// false claims are matched as complete normalized sentences against each of the
/// three release-text streams (allowlist grammar: paragraphs, headings, lists,
/// code spans, fenced blocks, plain links). Anything else refuses typed.
///
/// Quoted product strings compare by exact equality against the producer literal
/// (Rust-unescaped, `{placeholders}` substituted) through shared constants, or
/// against generated `--help` output. Forbidden needles are always complete
/// normalized claims, never fragments.
struct KeyopsUnitRow {
    id: &'static str,
    class: &'static str,
    file: &'static str,
    after: Option<&'static str>,
    start: &'static str,
    end: Option<&'static str>,
    shape_is_table: bool,
    index: usize,
    parts: &'static [&'static str],
    evidence: &'static str,
}
// `parts` joins to the expected unit text; quote rows share their quoted
// string with the QUOTES table through the Q_* constants (single source).
const Q_REFUSED_PLAIN: &str = "key operations: the function table of <path> cannot be verified without --manifest; rerun with --manifest";
const Q_REFUSED_MANIFEST: &str = "key operations: the function table of <path> cannot be verified from the supplied --manifest inputs; check the manifest";
const Q_MANIFEST_NEEDS: &str = "key operations: requested, but per-key tracking needs --manifest";
const Q_RETIRE_REASON: &str =
    "counting probes were retired mid-capture; calls in the retire window were not observed";
const Q_PARANOID_REASON: &str = "4 - uprobe-multi links are not gated; this process holds CAP_SYS_ADMIN for the singles fallback";
