//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed gap, refusal, skip, deferral and coverage kinds.
//!
//! Beside-built owner (v0.7.3 lane `v073-beside-records`, base
//! "810cadbdb"): this module will own every record kind once the wave 4B
//! producer switches land. Until the switch it is declared
//! `#[cfg(test)]` and changes no shipped byte.
//!
//! Old owners, all mirrored live (`MIRRORS.toml`, `CALLERS.md`):
//! `plan` (refusal kinds and classifiers), `discovery::scan` and
//! `render` (skip vocabulary and the capture projection),
//! `discovery::{inventory_coordinator, handle_table, identity}` and
//! `discovery::engine` (deferral vocabulary), `discovery::caller_registry`
//! and `render` (coverage vocabulary and the verdict gate).
//!
//! Same behaviour as the old owners: same bounds, same refusals, same
//! text. Every port is byte-identical; the differential tests call the
//! old items directly. No PKCS#11 name appears here: function-name
//! recognition stays in `kinds` (taken as a verdict input), and the
//! manifest selection types appear only in one coverage fixture.

pub(crate) mod catalogue;
pub(crate) mod coverage;
pub(crate) mod deferral;
pub(crate) mod gap;
pub(crate) mod refusal;
pub(crate) mod skip;

#[cfg(test)]
mod tests {
    use std::process::Command;

    /// Every lane file carries its SPDX identity: comment-capable files
    /// inline, commentless files (strict JSON, byte-exact TSV) through
    /// an adjacent `.license` sidecar. A new file without either fails.
    #[test]
    fn license_annotations_cover_every_lane_file() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let inline: &[(&str, &str)] = &[
            ("rs", "SPDX-License-Identifier: GPL-3.0-or-later"),
            ("sh", "SPDX-License-Identifier: GPL-3.0-or-later"),
            ("py", "SPDX-License-Identifier: GPL-3.0-or-later"),
            ("md", "SPDX-License-Identifier: GPL-3.0-or-later"),
            ("toml", "SPDX-License-Identifier: GPL-3.0-or-later"),
        ];
        let mut checked = 0;
        for dir in ["src/records", "architecture"] {
            let entries = std::fs::read_dir(root.join(dir)).expect("read lane dir");
            for entry in entries {
                let path = entry.expect("dir entry").path();
                if !path.is_file() {
                    continue;
                }
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if name.ends_with(".license") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("read lane file");
                let covered = match path.extension().and_then(|ext| ext.to_str()) {
                    Some(ext) if inline.iter().any(|(wanted, _)| *wanted == ext) => {
                        let marker = inline.iter().find(|(wanted, _)| *wanted == ext).unwrap().1;
                        text.lines().take(3).any(|line| line.contains(marker))
                    }
                    _ => {
                        let sidecar = path.with_extension(format!(
                            "{}.license",
                            path.extension().and_then(|ext| ext.to_str()).unwrap_or("")
                        ));
                        sidecar.is_file()
                            && std::fs::read_to_string(&sidecar)
                                .map(|side| {
                                    side.contains("SPDX-License-Identifier:")
                                        && side.contains("SPDX-FileCopyrightText:")
                                })
                                .unwrap_or(false)
                    }
                };
                assert!(covered, "no SPDX annotation for {}", path.display());
                checked += 1;
            }
        }
        assert!(
            checked >= 10,
            "lane file coverage went backwards: {checked}"
        );
    }

    /// The resolver's attribution rules, pinned on a fixture tree:
    /// match/if-let/for bindings, aliased and re-exported imports,
    /// super-relative and qualified paths, constructors, fields,
    /// method chains, adapters, Self receivers, foreign-method drops
    /// and comment/string traps. The expected rows are exact.
    #[test]
    fn resolver_fixture_pins_attribution_rules() {
        let dir =
            std::env::temp_dir().join(format!("records-resolver-fixture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("fixture dir");
        for (name, content) in [
            ("src/lib.rs", FIXTURE_LIB_RS),
            ("src/owner.rs", FIXTURE_OWNER_RS),
            ("src/mid.rs", FIXTURE_MID_RS),
            ("src/user.rs", FIXTURE_USER_RS),
            ("MIRRORS.toml", FIXTURE_MIRRORS_TOML),
        ] {
            std::fs::write(dir.join(name), content).expect("write fixture");
        }
        let root = env!("CARGO_MANIFEST_DIR");
        let output = Command::new("python3")
            .arg("-I")
            .arg(format!("{root}/src/records/callers_resolve.py"))
            .arg("--root")
            .arg(&dir)
            .arg("--mirrors")
            .arg(dir.join("MIRRORS.toml"))
            .arg("--files")
            .args(["src/lib.rs", "src/owner.rs", "src/mid.rs", "src/user.rs"])
            .output()
            .expect("run resolver");
        assert!(
            output.status.success(),
            "resolver failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("resolver output is UTF-8");
        assert_eq!(got, FIXTURE_EXPECTED, "fixture dir: {}", dir.display());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The real-tree twins: the match-bound `reason.code()`/`detail()`
    /// pair is listed with resolved receivers, and the foreign
    /// `ours.state()` calls are not listed at all.
    #[test]
    fn resolver_real_tree_twins() {
        let root = env!("CARGO_MANIFEST_DIR");
        let list = std::fs::read_to_string(format!("{root}/src/records/callers.tsv"))
            .expect("read caller list");
        for row in [
            "src/inventory/mod.rs:11879:U:UnknownReason::code\n",
            "src/inventory/mod.rs:11879:U:UnknownReason::detail\n",
        ] {
            assert!(list.contains(row), "missing positive twin {row:?}");
        }
        for line in [3776, 3814] {
            let prefix = format!("src/inventory/dashboard_tests.rs:{line}:");
            for row in list.lines().filter(|row| row.starts_with(&prefix)) {
                assert!(
                    !row.ends_with(":UseCoverage::state"),
                    "foreign negative twin listed: {row:?}"
                );
            }
        }
        assert!(
            list.contains(":M:"),
            "the conservative M tag went extinct; check the resolver"
        );
    }

    /// The caller inventory is exact: the committed grep script's output
    /// equals the checked-in list byte for byte. Regenerate with
    /// `src/records/callers.sh > src/records/callers.tsv` and review the
    /// diff: a new caller joins the switch list, a lost one is a bug.
    #[test]
    fn caller_inventory_is_exact() {
        let root = env!("CARGO_MANIFEST_DIR");
        let script = format!("{root}/src/records/callers.sh");
        let output = Command::new("bash")
            .arg(&script)
            .current_dir(root)
            .output()
            .expect("run callers.sh");
        assert!(
            output.status.success(),
            "callers.sh failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("callers.sh output is UTF-8");
        let want =
            std::fs::read_to_string(format!("{root}/src/records/callers.tsv")).expect("read list");
        assert_eq!(got, want, "caller list drifted; regenerate and review");
    }

    const FIXTURE_LIB_RS: &str = r##"pub mod owner;
pub mod user;
pub mod mid;
"##;

    const FIXTURE_OWNER_RS: &str = r##"pub(crate) enum UnknownReason {
    ScanOnly,
    CapacityLimited(&'static str),
}

impl UnknownReason {
    pub(crate) const fn code(&self) -> &'static str {
        match self {
            Self::ScanOnly => "scan_only",
            Self::CapacityLimited(_) => "capacity_limited",
        }
    }
    pub(crate) fn text(&self) -> String {
        "x".to_string()
    }
}

pub(crate) enum UseCoverage {
    Counted { since_ns: u64 },
    Unknown(UnknownReason),
}

impl UseCoverage {
    pub(crate) const fn state(&self) -> &'static str {
        "unknown"
    }
    pub(crate) fn reason_cloned(&self) -> Option<UnknownReason> {
        None
    }
}

pub(crate) struct Holder {
    pub reason: UnknownReason,
}

pub(crate) fn make_reason() -> UnknownReason {
    UnknownReason::ScanOnly
}
"##;

    const FIXTURE_MID_RS: &str = r##"pub use crate::owner::UseCoverage;
"##;

    const FIXTURE_USER_RS: &str = r##"use crate::mid::UseCoverage;
use crate::owner::{Holder, UnknownReason as Mine, make_reason};

pub struct Promoter;

impl Promoter {
    pub(crate) fn new() -> Self {
        Self
    }
    pub(crate) fn state(&self) -> u8 {
        0
    }
}

pub struct Status {
    pub code: u8,
}

impl Status {
    pub(crate) fn code(&self) -> u8 {
        self.code
    }
}

// 1: match-bound through an imported type.
fn via_match(coverage: &UseCoverage) -> &'static str {
    match coverage {
        UseCoverage::Counted { .. } => "counted",
        UseCoverage::Unknown(reason) => reason.code(),
    }
}

// 2: foreign constructor.
fn foreign_new() -> u8 {
    let mut ours = Promoter::new();
    ours.state()
}

// 3: aliased import.
fn aliased(reason: &Mine) -> &'static str {
    reason.code()
}

// 4: free function + unwrap adapter + field.
fn composed() -> &'static str {
    let holder = Holder { reason: make_reason() };
    let again = Some(holder.reason).unwrap();
    again.code()
}

// 5: for-iter over a vec.
fn iterated(reasons: Vec<Mine>) -> &'static str {
    let mut out = "";
    for reason in reasons {
        out = reason.code();
    }
    out
}

// 6: if-let and while-let.
fn conditional(opt: Option<UseCoverage>) -> &'static str {
    if let Some(coverage) = opt {
        if let UseCoverage::Unknown(reason) = coverage {
            return reason.code();
        }
    }
    "none"
}

// 7: method chain with known returns.
fn chained(coverage: &UseCoverage) -> &'static str {
    coverage.reason_cloned().unwrap().code()
}

// 8: guard + ref binding + or-pattern.
fn guarded(coverage: &UseCoverage, flag: bool) -> &'static str {
    match coverage {
        UseCoverage::Unknown(ref reason) if flag => reason.code(),
        UseCoverage::Counted { .. } | UseCoverage::Unknown(_) => "other",
    }
}

// 9: Self receiver inside the mirrored impl (in owner.rs instead).
// 10: unresolved and foreign receivers stay conservative or drop.
fn conservative(mystery: mystery::Unknown, status: Status) -> u8 {
    let unknown = mystery.code();
    let _ = unknown;
    status.code()
}

// 11: non-code traps must not match.
// reason.code() in a comment must not match.
/* reason.code() in a block comment must not match.
   reason.code() still comment. */
/// reason.code() in a doc comment must not match.
fn traps() {
    let _ = "reason.code()";
    let _ = r#"reason.code()"#;
    let _ = 'a';
    let url = "http://example.com/x";
    let _ = url;
}

// 12: super-relative import inside an inline module.
mod inner {
    use super::Holder;

    pub fn via_super(holder: &Holder) -> &'static str {
        holder.reason.code()
    }
}

// 13: fully qualified pattern.
fn qualified(coverage: &crate::owner::UseCoverage) -> &'static str {
    match coverage {
        crate::owner::UseCoverage::Unknown(reason) => reason.code(),
        _ => "other",
    }
}

// 14: re-export use.
fn reexported(coverage: &UseCoverage) -> &'static str {
    coverage.state()
}

// 15: lifetime-carrying reference.
fn lifetimed(reason: &'static Mine) -> &'static str {
    reason.code()
}

// 16: Box constructor.
fn boxed(reason: Mine) -> &'static str {
    let held = Box::new(reason);
    held.code()
}

// 17: Self receiver.
impl Holder {
    fn self_code(&self) -> &'static str {
        self.reason.code()
    }
}
"##;

    const FIXTURE_MIRRORS_TOML: &str = r##"schema = 1
crate = "fixture"
[[mirrors]]
old_file = "src/owner.rs"
item = "UnknownReason"
live = true
state = "mirrored"
[[mirrors]]
old_file = "src/owner.rs"
item = "UnknownReason::code"
live = true
state = "mirrored"
[[mirrors]]
old_file = "src/owner.rs"
item = "UseCoverage"
live = true
state = "mirrored"
[[mirrors]]
old_file = "src/owner.rs"
item = "UseCoverage::state"
live = true
state = "mirrored"
"##;

    const FIXTURE_EXPECTED: &str = "src/mid.rs:1:U:UseCoverage\n\
         src/owner.rs:1:D:UnknownReason\n\
         src/owner.rs:6:U:UnknownReason\n\
         src/owner.rs:7:D:UnknownReason::code\n\
         src/owner.rs:18:D:UseCoverage\n\
         src/owner.rs:20:U:UnknownReason\n\
         src/owner.rs:23:U:UseCoverage\n\
         src/owner.rs:24:D:UseCoverage::state\n\
         src/owner.rs:27:U:UnknownReason\n\
         src/owner.rs:33:U:UnknownReason\n\
         src/owner.rs:36:U:UnknownReason\n\
         src/owner.rs:37:U:UnknownReason\n\
         src/user.rs:1:U:UseCoverage\n\
         src/user.rs:2:U:UnknownReason\n\
         src/user.rs:26:U:UseCoverage\n\
         src/user.rs:28:U:UseCoverage\n\
         src/user.rs:29:U:UnknownReason::code\n\
         src/user.rs:29:U:UseCoverage\n\
         src/user.rs:40:U:UnknownReason\n\
         src/user.rs:41:U:UnknownReason::code\n\
         src/user.rs:48:U:UnknownReason::code\n\
         src/user.rs:52:U:UnknownReason\n\
         src/user.rs:55:U:UnknownReason::code\n\
         src/user.rs:61:U:UseCoverage\n\
         src/user.rs:63:U:UseCoverage\n\
         src/user.rs:64:U:UnknownReason::code\n\
         src/user.rs:71:U:UseCoverage\n\
         src/user.rs:72:U:UnknownReason::code\n\
         src/user.rs:76:U:UseCoverage\n\
         src/user.rs:78:U:UnknownReason::code\n\
         src/user.rs:78:U:UseCoverage\n\
         src/user.rs:79:U:UseCoverage\n\
         src/user.rs:86:M:UnknownReason::code\n\
         src/user.rs:109:U:UnknownReason::code\n\
         src/user.rs:114:U:UseCoverage\n\
         src/user.rs:116:U:UnknownReason::code\n\
         src/user.rs:116:U:UseCoverage\n\
         src/user.rs:122:U:UseCoverage\n\
         src/user.rs:123:U:UseCoverage::state\n\
         src/user.rs:128:U:UnknownReason::code\n\
         src/user.rs:132:U:UnknownReason\n\
         src/user.rs:134:U:UnknownReason::code\n\
         src/user.rs:140:U:UnknownReason::code\n";
}
