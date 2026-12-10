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
//!
//! The caller-inventory pin compares per-item counts: a regen that
//! loses one call site and gains another nets zero and stays
//! silent, so a quiet zero-diff deserves the same suspicion as a
//! loud one — diff the site lists behind the counts (see
//! `CALLERS.md`).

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

    /// Live (bare, method-full-path) mirrors from a MIRRORS.toml
    /// (strict mini-parse: anything unexpected fails loudly).
    fn read_mirror_sets(path: &std::path::Path) -> (Vec<String>, Vec<String>) {
        let toml = std::fs::read_to_string(path).expect("read mirrors");
        let mut bare = Vec::new();
        let mut methods = Vec::new();
        let mut item: Option<String> = None;
        let mut live = false;
        let mut flush = |item: &mut Option<String>, live: &mut bool| {
            if std::mem::replace(live, false) {
                if let Some(name) = item.take() {
                    if name.contains("::") {
                        methods.push(name);
                    } else {
                        bare.push(name);
                    }
                }
            } else {
                item.take();
            }
        };
        for line in toml.lines() {
            let line = line.trim();
            if line == "[[mirrors]]" {
                flush(&mut item, &mut live);
            } else if let Some(value) = line.strip_prefix("item = ") {
                item = Some(value.trim().trim_matches('"').to_string());
            } else if let Some(value) = line.strip_prefix("live = ") {
                live = value.trim() == "true";
            } else if line.is_empty()
                || line.starts_with('#')
                || line.starts_with("old")
                || line.starts_with("state")
                || line.starts_with("schema")
                || line.starts_with("crate")
            {
                continue;
            } else {
                panic!("unexpected mirrors line: {line:?}");
            }
        }
        flush(&mut item, &mut live);
        (bare, methods)
    }

    /// The caller counts are exact: the probe script's per-item use
    /// counts equal the checked-in list byte for byte. Counts
    /// survive code moves; a lost caller drops its item, a new
    /// caller raises it. Regenerate on this host with
    /// `muse/bin/p11-lock bash src/records/callers.sh --sites-out
    /// /tmp/sites.tsv > src/records/caller_counts.tsv` (CI runs it
    /// unwrapped), and review the diff: a new caller joins the
    /// switch list, a lost one is a bug. Minutes-long: only the
    /// records-inventory CI cell runs this; the default suite
    /// keeps the fast shape/marker pins below.
    #[ignore = "compiler inventory takes minutes; run by the records-inventory CI cell"]
    #[test]
    fn caller_counts_are_exact() {
        let root = env!("CARGO_MANIFEST_DIR");
        let script = format!("{root}/src/records/callers.sh");
        let dir = std::env::temp_dir().join(format!("records-probe-counts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("counts dir");
        let sites = dir.join("sites.tsv");
        let output = Command::new("bash")
            .arg(&script)
            .arg("--sites-out")
            .arg(&sites)
            .current_dir(root)
            .output()
            .expect("run callers.sh");
        assert!(
            output.status.success(),
            "callers.sh failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("callers.sh output is UTF-8");
        let want = std::fs::read_to_string(format!("{root}/src/records/caller_counts.tsv"))
            .expect("read counts");
        assert_eq!(got, want, "caller counts drifted; regenerate and review");
        // Positive twin: the production reason.code()/detail()
        // pair is listed (anchored by exact source text under
        // src/inventory/**, so moves never re-pin it; an edit to
        // the twin site fails loud).
        let anchor = "Some(reason.code()), reason.detail())";
        fn inventory_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let entries = std::fs::read_dir(dir).expect("read inventory dir");
            for entry in entries {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    inventory_rs_files(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }
        let inventory_dir = std::path::Path::new(root).join("src/inventory");
        let mut twin_files = Vec::new();
        inventory_rs_files(&inventory_dir, &mut twin_files);
        twin_files.sort();
        let mut twin_hits: Vec<(String, usize)> = Vec::new();
        for path in &twin_files {
            let text = std::fs::read_to_string(path).expect("read twin file");
            for (index, line) in text.lines().enumerate() {
                if line.contains(anchor) {
                    let rel = path
                        .strip_prefix(root)
                        .expect("twin path under root")
                        .to_string_lossy()
                        .into_owned();
                    twin_hits.push((rel, index + 1));
                }
            }
        }
        assert_eq!(
            twin_hits.len(),
            1,
            "twin anchor must be unique: {twin_hits:?}"
        );
        let sites_text = std::fs::read_to_string(&sites).expect("read sites");
        for method in ["UnknownReason::code", "UnknownReason::detail"] {
            let row = format!("{}:{}:U:{method}\n", twin_hits[0].0, twin_hits[0].1);
            assert!(sites_text.contains(&row), "missing positive twin {row:?}");
        }
        // Negative twins: foreign ours.state() calls stay unlisted
        // (discovered by pattern, so moves never re-pin them; a
        // vanished pattern fails instead of passing vacuously).
        let dash = std::fs::read_to_string(format!("{root}/src/inventory/dashboard_tests.rs"))
            .expect("read twin file");
        let foreign: Vec<usize> = dash
            .lines()
            .enumerate()
            .filter(|(_, line)| line.contains("ours.state()"))
            .map(|(index, _)| index + 1)
            .collect();
        assert!(!foreign.is_empty(), "negative twin pattern vanished");
        for line in foreign {
            let prefix = format!("src/inventory/dashboard_tests.rs:{line}:");
            for row in sites_text.lines().filter(|row| row.starts_with(&prefix)) {
                assert!(
                    !row.ends_with(":UseCoverage::state"),
                    "foreign negative twin listed: {row:?}"
                );
            }
        }
        // Sites shape: every row names exactly a mirrored item
        // (never a bare method identifier), `U` rows carry nothing
        // else.
        let (bare, methods) = read_mirror_sets(std::path::Path::new(&format!(
            "{root}/src/records/MIRRORS.toml"
        )));
        let mut items: Vec<String> = bare;
        items.extend(methods);
        items.sort_by_key(|item| std::cmp::Reverse(item.len()));
        assert!(!sites_text.is_empty(), "sites list is empty");
        for line in sites_text.lines() {
            let rest = line.splitn(4, ':').nth(3).expect("row shape");
            items
                .iter()
                .find(|item| rest == *item)
                .unwrap_or_else(|| panic!("row names no mirrored item: {line:?}"));
            assert_eq!(
                line.split(':').nth(2),
                Some("U"),
                "non-U site row: {line:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Counts-file shape (fast, default suite): one `item:count`
    /// row per live mirror, byte-sorted, counts numeric. Catches
    /// a hand-edited or truncated counts file in seconds; the
    /// ignored test above pins the values.
    #[test]
    fn caller_counts_shape_is_exact() {
        use std::collections::BTreeSet;
        let root = env!("CARGO_MANIFEST_DIR");
        let (bare, methods) = read_mirror_sets(std::path::Path::new(&format!(
            "{root}/src/records/MIRRORS.toml"
        )));
        let mut items: Vec<String> = bare;
        items.extend(methods);
        items.sort();
        let text = std::fs::read_to_string(format!("{root}/src/records/caller_counts.tsv"))
            .expect("read counts");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), items.len(), "counts row count drifted");
        let mut seen = BTreeSet::new();
        let mut previous: Option<&str> = None;
        for line in &lines {
            let (item, count) = line.rsplit_once(':').expect("row shape");
            assert!(
                count.parse::<u32>().is_ok(),
                "counts row not numeric: {line:?}"
            );
            assert!(
                items.iter().any(|known| known == item),
                "row names no mirror: {line:?}"
            );
            assert!(seen.insert(item.to_string()), "duplicate row: {line:?}");
            if let Some(prev) = previous {
                assert!(prev < item, "counts not sorted: {prev:?} before {item:?}");
            }
            previous = Some(item);
        }
        assert_eq!(seen.len(), items.len(), "counts miss mirrors");
    }

    /// Every marker line declares its item (fast, default suite):
    /// the probe's own insertion gate over the real tree, so a
    /// moved declaration fails here in seconds (update the
    /// CALLERS.md marker) instead of after a quarter-hour probe.
    /// The unique declaration match must start on the marker
    /// line in comment/string-blanked text: a comment/string
    /// pseudo-declaration never satisfies the gate.
    #[test]
    fn inventory_markers_declare_mirrored_items() {
        let root = env!("CARGO_MANIFEST_DIR");
        let output = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(format!(
                "import sys\nsys.path.insert(0, {proberoot:?})\
                 \nimport deprecated_probe as d\
                 \nmirrors = d.parse_mirrors({mirrors:?})\
                 \nmarkers = d.parse_markers({callers:?})\
                 \nbad = []\nfor old_file, item in mirrors:\n lineno = markers[(old_file, item)]\
                 \n with open({root:?} + '/' + old_file, 'rb') as handle:\n  blanked = d._strip_to_braces(handle.read().decode('utf-8', 'replace'))\
                 \n matches = list(d.decl_pattern(item).finditer(blanked))\
                 \n start = blanked.count(chr(10), 0, matches[0].start()) + 1 if len(matches) == 1 else None\
                 \n if start != lineno:\n  bad.append(f'{{old_file}}:{{lineno}} {{item}} match={{start}}')\
                 \nassert not bad, bad\nsys.__stdout__.write(f'MARKERS-OK={{len(mirrors)}}\\n')\n",
                proberoot = format!("{root}/src/records"),
                mirrors = format!("{root}/src/records/MIRRORS.toml"),
                callers = format!("{root}/src/records/CALLERS.md"),
            ))
            .current_dir(root)
            .output()
            .expect("run marker gate");
        assert!(
            output.status.success(),
            "marker gate failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("gate output is UTF-8");
        let (bare, methods) = read_mirror_sets(std::path::Path::new(&format!(
            "{root}/src/records/MIRRORS.toml"
        )));
        assert_eq!(got, format!("MARKERS-OK={}\n", bare.len() + methods.len()));
    }

    /// Diagnostic attribution pins (fast, default suite): every
    /// message shape the collector handles, plus the field
    /// exclusion and both refusal shapes.
    #[test]
    fn inventory_message_attribution_pins_shapes() {
        let root = env!("CARGO_MANIFEST_DIR");
        let output = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(format!(
                "import sys\nsys.path.insert(0, {proberoot:?})\
                 \nimport deprecated_probe as d\nmirrors = d.parse_mirrors({mirrors:?})\
                 \nitems = {{i for _, i in mirrors}}\nbare = {{i for _, i in mirrors if '::' not in i}}\
                 \ncases = [\
                 \n ('use of deprecated function `a::is_growth_omission`: n', 'is_growth_omission'),\
                 \n ('use of deprecated constant `a::WORK_CEILING_REASON`: n', 'WORK_CEILING_REASON'),\
                 \n ('use of deprecated struct `a::Skipped`: n', 'Skipped'),\
                 \n ('use of deprecated enum `a::b::UnknownReason`: n', 'UnknownReason'),\
                 \n ('use of deprecated method `a::UnknownReason::code`: n', 'UnknownReason::code'),\
                 \n ('use of deprecated unit variant `a::UnknownReason::ScanOnly`: n', 'UnknownReason'),\
                 \n ('use of deprecated tuple variant `a::ScanStopKind::X`: n', 'ScanStopKind'),\
                 \n ('use of deprecated struct variant `a::UseCoverage::Counted`: n', 'UseCoverage'),\
                 \n ('use of deprecated variant `a::UseCoverage::Counted`: n', 'UseCoverage'),\
                 \n ('use of deprecated field `a::Skipped::subject`: n', None),\
                 \n]\
                 \nfor text, want in cases:\n got = d.attribute_message(text, items, bare)\n assert got == want, (text, got)\
                 \nfor text, reason in [\
                 \n ('use of deprecated function `a::Nope`: n', 'probe-message-unattributed'),\
                 \n ('total garbage', 'probe-message-shape'),\
                 \n]:\
                 \n try:\n  d.attribute_message(text, items, bare)\n except d.Refusal as refusal:\n  assert refusal.reason == reason, (text, refusal.reason)\
                 \n else:\n  raise SystemExit(f'MISS={{text}}')\
                 \nsys.__stdout__.write('ATTRIB-OK\\n')\n",
                proberoot = format!("{root}/src/records"),
                mirrors = format!("{root}/src/records/MIRRORS.toml"),
            ))
            .current_dir(root)
            .output()
            .expect("run attribution pins");
        assert!(
            output.status.success(),
            "attribution pins failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("pins output is UTF-8");
        assert_eq!(got, "ATTRIB-OK\n");
    }

    const OWN_SPAN_GOOD_RS: &str = r##"pub enum Old {
    A,
    B(u32),
}
// } stray brace in comment {
/* { block comment } */
const S: &str = "{";
const R: &str = r#"} "#;
macro_rules! maker {
    () => { mod fake {} };
}
pub struct Unit;

pub fn helper() {}

impl Old {
    fn f(&self) {
        let s = "}";
        let _ = s;
    }
}
"##;

    const OWN_SPAN_TWIN_RS: &str = r##"pub enum Old { A }
mod m {
 enum Old { B }
}
"##;

    const OWN_SPAN_NESTED_RS: &str = r##"pub enum Old { A }
mod m {
 impl Old {}
}
"##;

    /// Own-span pins (fast, default suite): declaration and impl
    /// spans over a fixture (braces inside strings, comments and
    /// macros never split a span), single-line unit structs, and
    /// the nested-twin/nested-impl refusals.
    #[test]
    fn inventory_own_spans_pin_impls() {
        let root = env!("CARGO_MANIFEST_DIR");
        let dir = std::env::temp_dir().join(format!("records-probe-spans-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("spans dir");
        std::fs::write(dir.join("good.rs"), OWN_SPAN_GOOD_RS).expect("write good");
        std::fs::write(dir.join("twin.rs"), OWN_SPAN_TWIN_RS).expect("write twin");
        std::fs::write(dir.join("nested.rs"), OWN_SPAN_NESTED_RS).expect("write nested");
        let output = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(format!(
                "import sys\nsys.path.insert(0, {proberoot:?})\
                 \nimport deprecated_probe as d\ntmp = {tmp:?}\
                 \nmirrors = [('good.rs', 'Old'), ('good.rs', 'Unit'), ('good.rs', 'helper')]\
                 \nmarkers = {{('good.rs', 'Old'): 1, ('good.rs', 'Unit'): 12, ('good.rs', 'helper'): 14}}\
                 \nspans = d.own_spans(tmp, mirrors, markers)\
                 \nassert spans == {{('good.rs', 'Old'): [(1, 4), (16, 21)], ('good.rs', 'Unit'): [(12, 12)]}}, spans\
                 \ntry:\n d.own_spans(tmp, [('twin.rs', 'Old')], {{('twin.rs', 'Old'): 1}})\
                 \nexcept d.Refusal as refusal:\n assert refusal.reason == 'probe-nested-twin-ambiguous', refusal.reason\
                 \nelse:\n raise SystemExit('MISS nested twin')\
                 \ntry:\n d.own_spans(tmp, [('nested.rs', 'Old')], {{('nested.rs', 'Old'): 1}})\
                 \nexcept d.Refusal as refusal:\n assert refusal.reason == 'probe-nested-impl-ambiguous', refusal.reason\
                 \nelse:\n raise SystemExit('MISS nested impl')\
                 \nsys.__stdout__.write('SPANS-OK\\n')\n",
                proberoot = format!("{root}/src/records"),
                tmp = dir.to_string_lossy().into_owned(),
            ))
            .current_dir(root)
            .output()
            .expect("run span pins");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            output.status.success(),
            "span pins failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("pins output is UTF-8");
        assert_eq!(got, "SPANS-OK\n");
    }

    const FIXTURE_ROOT_TOML: &str = r##"[package]
name = "fxroot"
version = "0.0.0"
edition = "2021"

[lib]
name = "fxroot"
path = "src/lib.rs"

[workspace]
members = ["consumer"]
"##;

    const FIXTURE_LIB_RS: &str = "pub const OLD_ITEM: u32 = 7;\n";

    const FIXTURE_MIRRORS_TOML: &str = r##"schema = 1
crate = "fxrecords"

[[mirrors]]
old_file = "src/lib.rs"
item = "OLD_ITEM"
live = true
"##;

    const FIXTURE_CALLERS_MD: &str = r##"# Fixture callers

| site | notes | disposition |
|---|---|---|
| `src/lib.rs:1` `OLD_ITEM` | fixture | PORTED (x) |
"##;

    const FIXTURE_CONSUMER_TOML: &str = r##"[package]
name = "fxconsumer"
version = "0.0.0"
edition = "2021"

[dev-dependencies]
fxroot = { path = ".." }
"##;

    const FIXTURE_CONSUMER_LIB_RS: &str = "// fixture consumer lib\n";

    const FIXTURE_CONSUMER_TEST_RS: &str = r##"const COMBO: u32 = fxroot::OLD_ITEM + 1;

#[test]
fn uses_old() {
    let value = fxroot::OLD_ITEM;
    assert_eq!(value, 7);
    assert_eq!(COMBO, 8);
}
"##;

    const FIXTURE_CARGO_SH: &str = "#!/bin/sh\nexec cargo \"$@\"\n";

    const FIXTURE_ALIAS_ROOT_TOML: &str = r##"[package]
name = "fxroot"
version = "0.0.0"
edition = "2021"

[lib]
name = "fxroot"
path = "src/lib.rs"

[workspace]
members = ["bridge", "user"]
"##;

    const FIXTURE_ALIAS_TYPE_LIB_RS: &str = "pub struct OldType(pub u32);\n";

    const FIXTURE_ALIAS_TYPE_MIRRORS_TOML: &str = r##"schema = 1
crate = "fxrecords"

[[mirrors]]
old_file = "src/lib.rs"
item = "OldType"
live = true
"##;

    const FIXTURE_ALIAS_TYPE_CALLERS_MD: &str = r##"# Fixture callers

| site | notes | disposition |
|---|---|---|
| `src/lib.rs:1` `OldType` | fixture | PORTED (x) |
"##;

    const FIXTURE_ALIAS_TYPE_BRIDGE_LIB_RS: &str = "pub type Alias = fxroot::OldType;\n";

    const FIXTURE_ALIAS_TYPE_USER_LIB_RS: &str = r##"pub fn use_alias(_: fxbridge::Alias) {}
"##;

    const FIXTURE_ALIAS_CONST_LIB_RS: &str = "pub const OLD_ITEM: u32 = 7;\n";

    const FIXTURE_ALIAS_CONST_MIRRORS_TOML: &str = r##"schema = 1
crate = "fxrecords"

[[mirrors]]
old_file = "src/lib.rs"
item = "OLD_ITEM"
live = true
"##;

    const FIXTURE_ALIAS_CONST_CALLERS_MD: &str = r##"# Fixture callers

| site | notes | disposition |
|---|---|---|
| `src/lib.rs:1` `OLD_ITEM` | fixture | PORTED (x) |
"##;

    const FIXTURE_ALIAS_CONST_BRIDGE_LIB_RS: &str = "pub const K: u32 = fxroot::OLD_ITEM;\n";

    const FIXTURE_ALIAS_CONST_USER_LIB_RS: &str = r##"pub fn use_k() -> u32 {
    fxbridge::K
}
"##;

    const FIXTURE_PANIC_ROOT_TOML: &str = r##"[package]
name = "fxroot"
version = "0.0.0"
edition = "2021"

[lib]
name = "fxroot"
path = "src/lib.rs"

[workspace]
members = ["panicdep"]
"##;

    const FIXTURE_PANIC_DEPENDENTS_TOML: &str = r##"[[dependents]]
name = "fxpanicdep"
[[dependents.edges]]
name = "fxroot"
kind = "normal"
target = ""
optional = false
features = []
uses_default_features = true
rename = ""
"##;

    const FIXTURE_PANIC_DEP_TOML: &str = r##"[package]
name = "fxpanicdep"
version = "0.0.0"
edition = "2021"

[dependencies]
fxroot = { path = ".." }
"##;

    const FIXTURE_PANIC_DEP_LIB_RS: &str = r##"pub fn use_old() -> u32 {
    fxroot::OLD_ITEM
}
"##;

    const FIXTURE_PANIC_BUILD_RS: &str = r##"fn main() {
    panic!("intentional fixture build-script panic");
}
"##;

    const FIXTURE_DEPENDENTS_TOML: &str = r##"[[dependents]]
name = "fxconsumer"
[[dependents.edges]]
name = "fxroot"
kind = "dev"
target = ""
optional = false
features = []
uses_default_features = true
rename = ""
"##;

    const FIXTURE_BRIDGE_ROOT_TOML: &str = r##"[package]
name = "fxroot"
version = "0.0.0"
edition = "2021"

[lib]
name = "fxroot"
path = "src/lib.rs"

[workspace]
members = ["bridge", "user"]
"##;

    const FIXTURE_BRIDGE_ROOT_LIB_RS: &str =
        "pub const OLD_ITEM: u32 = 7;\npub const GLOB_ITEM: u32 = 8;\n";

    const FIXTURE_BRIDGE_MIRRORS_TOML: &str = r##"schema = 1
crate = "fxrecords"

[[mirrors]]
old_file = "src/lib.rs"
item = "OLD_ITEM"
live = true

[[mirrors]]
old_file = "src/lib.rs"
item = "GLOB_ITEM"
live = true
"##;

    const FIXTURE_BRIDGE_CALLERS_MD: &str = r##"# Fixture callers

| site | notes | disposition |
|---|---|---|
| `src/lib.rs:1` `OLD_ITEM` | fixture | PORTED (x) |
| `src/lib.rs:2` `GLOB_ITEM` | fixture | PORTED (x) |
"##;

    const FIXTURE_BRIDGE_DEPENDENTS_TOML: &str = r##"[[dependents]]
name = "fxbridge"
[[dependents.edges]]
name = "fxroot"
kind = "normal"
target = ""
optional = false
features = []
uses_default_features = true
rename = ""
[[dependents]]
name = "fxuser"
[[dependents.edges]]
name = "fxbridge"
kind = "normal"
target = ""
optional = false
features = []
uses_default_features = true
rename = ""
"##;

    const FIXTURE_BRIDGE_TOML: &str = r##"[package]
name = "fxbridge"
version = "0.0.0"
edition = "2021"

[dependencies]
fxroot = { path = ".." }
"##;

    const FIXTURE_BRIDGE_LIB_RS: &str = r##"pub use fxroot::OLD_ITEM;
pub extern crate fxroot as fxa;
pub use fxroot::*;
macro_rules! reexport {
    () => {
        pub use fxroot::OLD_ITEM as MACRO_ITEM;
    };
}
reexport!();
"##;

    const FIXTURE_BRIDGE_USER_TOML: &str = r##"[package]
name = "fxuser"
version = "0.0.0"
edition = "2021"

[dependencies]
fxbridge = { path = "../bridge" }
"##;

    const FIXTURE_BRIDGE_USER_LIB_RS: &str = r##"pub fn use_all() -> u32 {
    let direct = fxbridge::OLD_ITEM;
    let aliased = fxbridge::fxa::OLD_ITEM;
    let globbed = fxbridge::GLOB_ITEM;
    let macroed = fxbridge::MACRO_ITEM;
    direct + aliased + globbed + macroed
}
"##;

    /// Build a fixture workspace: files, lockfile, git index.
    /// Returns the scratch dir (for cleanup) and the root.
    fn setup_inventory_fixture(
        tag: &str,
        files: &[(&str, &str)],
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("records-probe-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = dir.join("fx");
        for (name, content) in files {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("fixture dir");
            std::fs::write(&path, content).expect("write fixture");
        }
        std::fs::set_permissions(
            root.join("scripts/cargo.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("chmod stub");
        let status = Command::new("cargo")
            .arg("generate-lockfile")
            .arg("--offline")
            .current_dir(&root)
            .status()
            .expect("generate lockfile");
        assert!(status.success(), "fixture lockfile failed");
        for args in [&["init", "-q"][..], &["add", "-A"][..]] {
            let status = Command::new("git")
                .args(args)
                .current_dir(&root)
                .status()
                .expect("git fixture");
            assert!(status.success(), "git {args:?} failed");
        }
        (dir, root)
    }

    /// Run the real inventory (`--only default`) over a
    /// fixture workspace; returns (counts, sites).
    fn run_fixture_inventory(
        what: &str,
        root: &std::path::Path,
        work: &std::path::Path,
        sites: &std::path::Path,
    ) -> (String, String) {
        let output = Command::new("python3")
            .arg("-I")
            .arg(format!(
                "{}/src/records/deprecated_probe.py",
                env!("CARGO_MANIFEST_DIR")
            ))
            .arg("--root")
            .arg(root)
            .arg("--mirrors")
            .arg("MIRRORS.toml")
            .arg("--callers")
            .arg("CALLERS.md")
            .arg("--dependents")
            .arg("DEPENDENTS.toml")
            .arg("--work")
            .arg(work)
            .arg("inventory")
            .arg("--only")
            .arg("default")
            .arg("--sites-out")
            .arg(sites)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("run fixture inventory");
        assert!(
            output.status.success(),
            "{what} inventory failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("counts are UTF-8");
        let sites_text = std::fs::read_to_string(sites).expect("read sites");
        (got, sites_text)
    }

    /// Run the real inventory (`--only default`) over a
    /// fixture workspace expecting refusal; returns
    /// (exit code, stderr).
    fn run_fixture_inventory_refusal(
        root: &std::path::Path,
        work: &std::path::Path,
        sites: &std::path::Path,
    ) -> (Option<i32>, String) {
        let output = Command::new("python3")
            .arg("-I")
            .arg(format!(
                "{}/src/records/deprecated_probe.py",
                env!("CARGO_MANIFEST_DIR")
            ))
            .arg("--root")
            .arg(root)
            .arg("--mirrors")
            .arg("MIRRORS.toml")
            .arg("--callers")
            .arg("CALLERS.md")
            .arg("--dependents")
            .arg("DEPENDENTS.toml")
            .arg("--work")
            .arg(work)
            .arg("inventory")
            .arg("--only")
            .arg("default")
            .arg("--sites-out")
            .arg(sites)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("run fixture inventory");
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// Reverse-dependency coverage (default suite): uses in a
    /// workspace member that dev-depends on the root are counted,
    /// including a composite `const` initializer (which a
    /// transparent-alias rule must not mistake for a bridge).
    /// Runs the real inventory (`--only default`) over a tiny
    /// two-crate fixture workspace and pins the exact rows and
    /// count. Narrowing the check plan to the root package
    /// drops the rows and fails this test.
    #[test]
    fn inventory_counts_reverse_dependent_uses() {
        let (dir, root) = setup_inventory_fixture(
            "fixture",
            &[
                ("Cargo.toml", FIXTURE_ROOT_TOML),
                ("src/lib.rs", FIXTURE_LIB_RS),
                ("MIRRORS.toml", FIXTURE_MIRRORS_TOML),
                ("CALLERS.md", FIXTURE_CALLERS_MD),
                ("DEPENDENTS.toml", FIXTURE_DEPENDENTS_TOML),
                ("consumer/Cargo.toml", FIXTURE_CONSUMER_TOML),
                ("consumer/src/lib.rs", FIXTURE_CONSUMER_LIB_RS),
                ("consumer/tests/t.rs", FIXTURE_CONSUMER_TEST_RS),
                ("scripts/cargo.sh", FIXTURE_CARGO_SH),
            ],
        );
        let (got, sites_text) =
            run_fixture_inventory("fixture", &root, &dir.join("work"), &dir.join("sites.tsv"));
        assert_eq!(got, "OLD_ITEM:2\n", "fixture counts wrong");
        assert_eq!(
            sites_text, "consumer/tests/t.rs:1:U:OLD_ITEM\nconsumer/tests/t.rs:5:U:OLD_ITEM\n",
            "fixture sites wrong"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Bridge uses count through re-exports (default suite):
    /// a member that only names the root through a bridge
    /// member (`pub use`, `pub extern crate`, glob and
    /// macro-generated forms) is discovered transitively,
    /// and the lint fires at its use sites. Runs the real
    /// inventory (`--only default`) over a three-crate
    /// fixture and pins the exact rows and count.
    #[test]
    fn inventory_bridge_uses_count_through_reexports() {
        let (dir, root) = setup_inventory_fixture(
            "bridge",
            &[
                ("Cargo.toml", FIXTURE_BRIDGE_ROOT_TOML),
                ("src/lib.rs", FIXTURE_BRIDGE_ROOT_LIB_RS),
                ("MIRRORS.toml", FIXTURE_BRIDGE_MIRRORS_TOML),
                ("CALLERS.md", FIXTURE_BRIDGE_CALLERS_MD),
                ("DEPENDENTS.toml", FIXTURE_BRIDGE_DEPENDENTS_TOML),
                ("bridge/Cargo.toml", FIXTURE_BRIDGE_TOML),
                ("bridge/src/lib.rs", FIXTURE_BRIDGE_LIB_RS),
                ("user/Cargo.toml", FIXTURE_BRIDGE_USER_TOML),
                ("user/src/lib.rs", FIXTURE_BRIDGE_USER_LIB_RS),
                ("scripts/cargo.sh", FIXTURE_CARGO_SH),
            ],
        );
        let (got, sites_text) =
            run_fixture_inventory("bridge", &root, &dir.join("work"), &dir.join("sites.tsv"));
        assert_eq!(got, "GLOB_ITEM:1\nOLD_ITEM:5\n", "bridge counts wrong");
        assert_eq!(
            sites_text,
            "bridge/src/lib.rs:1:U:OLD_ITEM\n\
             bridge/src/lib.rs:6:U:OLD_ITEM\n\
             user/src/lib.rs:2:U:OLD_ITEM\n\
             user/src/lib.rs:3:U:OLD_ITEM\n\
             user/src/lib.rs:4:U:GLOB_ITEM\n\
             user/src/lib.rs:5:U:OLD_ITEM\n",
            "bridge sites wrong"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Alias bridges refuse (default suite): a
    /// transparent `type`/`const` re-binding of a mirrored
    /// item hides downstream uses from the deprecation
    /// signal, so the real inventory over a fixture with a
    /// type alias (plus a silent downstream use) and over
    /// one with a const binding must both refuse with
    /// exit 2 and `probe-alias-bridge` instead of
    /// undercounting.
    #[test]
    fn inventory_alias_bridge_refuses() {
        for (tag, lib, mirrors, callers, bridge_lib, user_lib) in [
            (
                "aliastype",
                FIXTURE_ALIAS_TYPE_LIB_RS,
                FIXTURE_ALIAS_TYPE_MIRRORS_TOML,
                FIXTURE_ALIAS_TYPE_CALLERS_MD,
                FIXTURE_ALIAS_TYPE_BRIDGE_LIB_RS,
                FIXTURE_ALIAS_TYPE_USER_LIB_RS,
            ),
            (
                "aliasconst",
                FIXTURE_ALIAS_CONST_LIB_RS,
                FIXTURE_ALIAS_CONST_MIRRORS_TOML,
                FIXTURE_ALIAS_CONST_CALLERS_MD,
                FIXTURE_ALIAS_CONST_BRIDGE_LIB_RS,
                FIXTURE_ALIAS_CONST_USER_LIB_RS,
            ),
        ] {
            let (dir, root) = setup_inventory_fixture(
                tag,
                &[
                    ("Cargo.toml", FIXTURE_ALIAS_ROOT_TOML),
                    ("src/lib.rs", lib),
                    ("MIRRORS.toml", mirrors),
                    ("CALLERS.md", callers),
                    ("DEPENDENTS.toml", FIXTURE_BRIDGE_DEPENDENTS_TOML),
                    ("bridge/Cargo.toml", FIXTURE_BRIDGE_TOML),
                    ("bridge/src/lib.rs", bridge_lib),
                    ("user/Cargo.toml", FIXTURE_BRIDGE_USER_TOML),
                    ("user/src/lib.rs", user_lib),
                    ("scripts/cargo.sh", FIXTURE_CARGO_SH),
                ],
            );
            let (code, stderr) =
                run_fixture_inventory_refusal(&root, &dir.join("work"), &dir.join("sites.tsv"));
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(code, Some(2), "{tag} must refuse with exit 2: {stderr}");
            assert!(
                stderr.contains("probe-alias-bridge"),
                "{tag} must name probe-alias-bridge: {stderr}"
            );
        }
    }

    /// Build-script failure refuses end to end (default
    /// suite): a dependent whose build script panics
    /// exits 101 with no rustc error envelope, so the
    /// real inventory must refuse with exit 2 and
    /// `probe-check-failed` instead of emitting zeros.
    #[test]
    fn inventory_build_script_failure_refuses() {
        let (dir, root) = setup_inventory_fixture(
            "panicdep",
            &[
                ("Cargo.toml", FIXTURE_PANIC_ROOT_TOML),
                ("src/lib.rs", FIXTURE_LIB_RS),
                ("MIRRORS.toml", FIXTURE_MIRRORS_TOML),
                ("CALLERS.md", FIXTURE_CALLERS_MD),
                ("DEPENDENTS.toml", FIXTURE_PANIC_DEPENDENTS_TOML),
                ("panicdep/Cargo.toml", FIXTURE_PANIC_DEP_TOML),
                ("panicdep/src/lib.rs", FIXTURE_PANIC_DEP_LIB_RS),
                ("panicdep/build.rs", FIXTURE_PANIC_BUILD_RS),
                ("scripts/cargo.sh", FIXTURE_CARGO_SH),
            ],
        );
        let (code, stderr) =
            run_fixture_inventory_refusal(&root, &dir.join("work"), &dir.join("sites.tsv"));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, Some(2), "build panic must refuse: {stderr}");
        assert!(
            stderr.contains("probe-check-failed"),
            "build panic must name probe-check-failed: {stderr}"
        );
    }

    /// Dependent allowlist pins (default suite, only
    /// `cargo metadata`): discovery comes from the resolve
    /// graph (transitive), and the checked-in allowlist must
    /// match it exactly and pin every member's full edge
    /// set — an unlisted dependent, a stale entry, a
    /// nonmember reverse user (excluded or outside), a
    /// changed edge (every pin key: kind, optional,
    /// target, defaults, features, rename, indirect hop)
    /// and a featured member (`[features]`, optional dep,
    /// `required-features`) all refuse with their typed
    /// reasons. Suppression (attributes, `[lints]`) still
    /// refuses, including in a member nested inside an
    /// unchecked member's directory and in a `#[path]`-
    /// included file outside the source roots; a
    /// noise-only repo and a clean nested repo pass.
    #[test]
    fn inventory_dependent_allowlist_pins() {
        let root = env!("CARGO_MANIFEST_DIR");
        let output = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(format!(
                "import sys, tempfile, os\nsys.path.insert(0, {proberoot:?})\
                 \nimport deprecated_probe as d\
                 \nchecked = d.check_reverse_dependents({root:?})\
                 \nassert checked == {{'p11scope': True, 'scopekit-hostenv': False}}, checked\
                 \ndef mkrepo(files):\
                 \n tmp = tempfile.mkdtemp(prefix='depallow-')\
                 \n for rel, text in files.items():\
                 \n  full = os.path.join(tmp, rel)\
                 \n  os.makedirs(os.path.dirname(full), exist_ok=True)\
                 \n  open(full, 'w').write(text)\
                 \n return tmp\
                 \nROOT_TOML = '[package]\\nname = \"r\"\\nversion = \"0.0.0\"\\n[workspace]\\nmembers = [\"a\"]\\n'\
                 \nROOT_TOML_EMPTY = '[package]\\nname = \"r\"\\nversion = \"0.0.0\"\\n[workspace]\\nmembers = []\\n'\
                 \nROOT_TOML_LINTS = '[package]\\nname = \"r\"\\nversion = \"0.0.0\"\\n[workspace]\\nmembers = [\"a\"]\\n[workspace.lints.rust]\\ndeprecated = \"allow\"\\n'\
                 \nROOT_TOML_RW = '[package]\\nname = \"r\"\\nversion = \"0.0.0\"\\n[workspace]\\nmembers = [\"a\"]\\n[workspace.dependencies]\\nrr = {{ package = \"r\", path = \".\" }}\\n'\
                 \nA_EDGE = '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[dev-dependencies]\\nr = {{ path = \"..\" }}\\n'\
                 \nA_NORMAL = '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[dependencies]\\nr = {{ path = \"..\" }}\\n'\
                 \nA_OPTIONAL = '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[dependencies]\\nr = {{ path = \"..\", optional = true }}\\n'\
                 \nA_TARGET = '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[target.\"cfg(unix)\".dependencies]\\nr = {{ path = \"..\" }}\\n'\
                 \nA_NODEFAULTS = '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[dev-dependencies]\\nr = {{ path = \"..\", default-features = false }}\\n'\
                 \nA_FEATURES = '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[dev-dependencies]\\nr = {{ path = \"..\", features = [\"big\"] }}\\n'\
                 \nA_RENAMED = '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[dev-dependencies]\\nrr = {{ package = \"r\", path = \"..\" }}\\n'\
                 \nROOT_TOML_BIG = '[package]\\nname = \"r\"\\nversion = \"0.0.0\"\\n[workspace]\\nmembers = [\"a\"]\\n[features]\\nbig = []\\n'\
                 \nA_REQFEAT = '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[dependencies]\\nr = {{ path = \"..\" }}\\n[[test]]\\nname = \"t\"\\npath = \"tests/t.rs\"\\nrequired-features = [\"nope\"]\\n'\
                 \nA_FEATTABLE = '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[features]\\nbig = []\\n[dependencies]\\nr = {{ path = \"..\" }}\\n'\
                 \nROOT_TOML_EXCL = '[package]\\nname = \"r\"\\nversion = \"0.0.0\"\\n[workspace]\\nmembers = [\"a\"]\\nexclude = [\"ext\"]\\n'\
                 \nA_TO_EXT = '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[dependencies]\\next = {{ path = \"../ext\" }}\\n'\
                 \nEXT_TOML = '[package]\\nname = \"ext\"\\nversion = \"0.0.0\"\\n[dependencies]\\nr = {{ path = \"..\" }}\\n'\
                 \nEXT_LIB = '#![allow(deprecated)]\\npub fn f() -> u32 {{\\n r::OLD_ITEM\\n}}\\n'\
                 \ndef edge(dep, kind, optional=False, target=''):\n return '[[dependents.edges]]\\nname = \"%s\"\\nkind = \"%s\"\\ntarget = \"%s\"\\noptional = %s\\nfeatures = []\\nuses_default_features = true\\nrename = \"\"\\n' % (dep, kind, target, 'true' if optional else 'false')\
                 \ndef dep(name, edges):\n return '[[dependents]]\\nname = \"%s\"\\n%s' % (name, edges)\
                 \nDEPS_EMPTY = '# no dependents\\n'\
                 \nDEPS_A_DEV = dep('a', edge('r', 'dev'))\
                 \nDEPS_A_NORMAL = dep('a', edge('r', 'normal'))\
                 \nDEPS_AB = dep('a', edge('r', 'dev')) + dep('b', edge('a', 'normal'))\
                 \nA_PLAIN = '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n'\
                 \nB_PLAIN = '[package]\\nname = \"b\"\\nversion = \"0.0.0\"\\n[dependencies]\\na = {{ path = \"../a\" }}\\n'\
                 \nB_OPTIONAL = '[package]\\nname = \"b\"\\nversion = \"0.0.0\"\\n[dependencies]\\na = {{ path = \"../a\", optional = true }}\\n'\
                 \nC_PLAIN = '[package]\\nname = \"c\"\\nversion = \"0.0.0\"\\n'\
                 \nROOT_TOML_AC = '[package]\\nname = \"r\"\\nversion = \"0.0.0\"\\n[workspace]\\nmembers = [\"a\", \"c\"]\\n'\
                 \nROOT_TOML_NESTED = '[package]\\nname = \"r\"\\nversion = \"0.0.0\"\\n[workspace]\\nmembers = [\"a\", \"a/b\"]\\n'\
                 \nB_NESTED = '[package]\\nname = \"b\"\\nversion = \"0.0.0\"\\n[dev-dependencies]\\nr = {{ path = \"../..\" }}\\n'\
                 \nBASE = {{'Cargo.toml': ROOT_TOML, 'src/lib.rs': '// root\\n', 'a/Cargo.toml': A_EDGE, 'a/src/lib.rs': '// member\\n'}}\
                 \ndef repo(extra):\n merged = dict(BASE)\n merged.update(extra)\n return merged\
                 \nimport shutil\
                 \nfor name, files, deps, reason in [\
                 \n ('unlisted', repo({{}}), DEPS_EMPTY, 'probe-unlisted-dependent'),\
                 \n ('unlisted-renamed-workspace', repo({{'Cargo.toml': ROOT_TOML_RW, 'a/Cargo.toml': '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[dev-dependencies]\\nrr.workspace = true\\n'}}), DEPS_EMPTY, 'probe-unlisted-dependent'),\
                 \n ('stale', {{'Cargo.toml': ROOT_TOML_EMPTY, 'src/lib.rs': '// root\\n'}}, dep('ghost', edge('r', 'dev')), 'probe-stale-dependent'),\
                 \n ('nonmember-excluded', repo({{'Cargo.toml': ROOT_TOML_EXCL, 'a/Cargo.toml': A_TO_EXT, 'ext/Cargo.toml': EXT_TOML, 'ext/src/lib.rs': EXT_LIB}}), dep('a', 'edges = []\\n'), 'probe-nonmember-dependent'),\
                 \n ('optional-edge', repo({{'a/Cargo.toml': A_OPTIONAL}}), DEPS_A_NORMAL, 'probe-dependent-edge-changed'),\
                 \n ('target-edge', repo({{'a/Cargo.toml': A_TARGET}}), DEPS_A_NORMAL, 'probe-dependent-edge-changed'),\
                 \n ('kind-edge', repo({{}}), DEPS_A_NORMAL, 'probe-dependent-edge-changed'),\
                 \n ('defaults-edge', repo({{'a/Cargo.toml': A_NODEFAULTS}}), DEPS_A_DEV, 'probe-dependent-edge-changed'),\
                 \n ('features-edge', repo({{'Cargo.toml': ROOT_TOML_BIG, 'a/Cargo.toml': A_FEATURES}}), DEPS_A_DEV, 'probe-dependent-edge-changed'),\
                 \n ('rename-edge', repo({{'a/Cargo.toml': A_RENAMED}}), DEPS_A_DEV, 'probe-dependent-edge-changed'),\
                 \n ('indirect-optional-hop', repo({{'Cargo.toml': '[package]\\nname = \"r\"\\nversion = \"0.0.0\"\\n[workspace]\\nmembers = [\"a\", \"b\"]\\n', 'b/Cargo.toml': B_OPTIONAL, 'b/src/lib.rs': '// indirect\\n'}}), DEPS_AB, 'probe-dependent-edge-changed'),\
                 \n ('optional-third-party', repo({{'Cargo.toml': ROOT_TOML_AC, 'a/Cargo.toml': '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[dev-dependencies]\\nr = {{ path = \"..\" }}\\n[dependencies]\\nc = {{ path = \"../c\", optional = true }}\\n', 'c/Cargo.toml': C_PLAIN, 'c/src/lib.rs': '// c\\n'}}), dep('a', edge('r', 'dev') + edge('c', 'normal', optional=True)), 'probe-dependent-featured'),\
                 \n ('required-features', repo({{'a/Cargo.toml': A_REQFEAT, 'a/tests/t.rs': '#[test]\\nfn t() {{}}\\n'}}), DEPS_A_NORMAL, 'probe-dependent-featured'),\
                 \n ('features-table', repo({{'a/Cargo.toml': A_FEATTABLE}}), DEPS_A_NORMAL, 'probe-dependent-featured'),\
                 \n ('nested-allow', repo({{'Cargo.toml': ROOT_TOML_NESTED, 'a/Cargo.toml': A_PLAIN, 'a/src/lib.rs': '// outer\\n', 'a/b/Cargo.toml': B_NESTED, 'a/b/src/lib.rs': '#![allow(deprecated)]\\n'}}), dep('b', edge('r', 'dev')), 'probe-allow-deprecated'),\
                 \n ('path-include-allow', repo({{'a/src/lib.rs': '#[path = \"../../shared/evil.rs\"]\\nmod evil;\\n', 'shared/evil.rs': '#![allow(deprecated)]\\n'}}), DEPS_A_DEV, 'probe-allow-deprecated'),\
                 \n ('allow-deprecated', repo({{'a/src/lib.rs': '#[allow(deprecated)]\\nfn f() {{}}\\n'}}), DEPS_A_DEV, 'probe-allow-deprecated'),\
                 \n ('allow-warnings', repo({{'a/src/lib.rs': '#![allow(warnings)]\\n'}}), DEPS_A_DEV, 'probe-allow-warnings'),\
                 \n ('expect-deprecated', repo({{'a/src/lib.rs': '#[expect(deprecated)]\\nfn f() {{}}\\n'}}), DEPS_A_DEV, 'probe-allow-deprecated'),\
                 \n ('lints-allow', repo({{'a/Cargo.toml': A_EDGE + '[lints.rust]\\ndeprecated = \"allow\"\\n'}}), DEPS_A_DEV, 'probe-allow-deprecated'),\
                 \n ('lints-warnings-table', repo({{'a/Cargo.toml': A_EDGE + '[lints.rust]\\nwarnings = {{ level = \"allow\", priority = -1 }}\\n'}}), DEPS_A_DEV, 'probe-allow-warnings'),\
                 \n ('lints-workspace-inherit', repo({{'Cargo.toml': ROOT_TOML_LINTS, 'a/Cargo.toml': '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[lints]\\nworkspace = true\\n[dev-dependencies]\\nr = {{ path = \"..\" }}\\n'}}), DEPS_A_DEV, 'probe-allow-deprecated'),\
                 \n]:\
                 \n files['DEPENDENTS.toml'] = deps\
                 \n tmp = mkrepo(files)\
                 \n try:\n  d.check_reverse_dependents(tmp, os.path.join(tmp, 'DEPENDENTS.toml'))\
                 \n except d.Refusal as refusal:\n  assert refusal.reason == reason, (name, refusal.reason)\
                 \n else:\n  raise SystemExit(f'MISS={{name}}')\
                 \n finally:\n  shutil.rmtree(tmp, ignore_errors=True)\
                 \n extdir = tempfile.mkdtemp(prefix='depext-')\
                 \n os.makedirs(os.path.join(extdir, 'src'))\
                 \n g2files = repo({{'a/Cargo.toml': '[package]\\nname = \"a\"\\nversion = \"0.0.0\"\\n[dependencies]\\next = {{ path = \"' + extdir + '\" }}\\n', 'DEPENDENTS.toml': dep('a', 'edges = []\\n')}})\
                 \n g2 = mkrepo(g2files)\
                 \n open(os.path.join(extdir, 'Cargo.toml'), 'w').write('[package]\\nname = \"ext\"\\nversion = \"0.0.0\"\\n[dependencies]\\nr = {{ path = \"' + g2 + '\" }}\\n')\
                 \n open(os.path.join(extdir, 'src/lib.rs'), 'w').write('// outside\\n')\
                 \n try:\n  d.check_reverse_dependents(g2, os.path.join(g2, 'DEPENDENTS.toml'))\
                 \n except d.Refusal as refusal:\n  assert refusal.reason == 'probe-nonmember-dependent', refusal.reason\
                 \n else:\n  raise SystemExit('MISS=nonmember-outside')\
                 \n finally:\n  shutil.rmtree(g2, ignore_errors=True)\n  shutil.rmtree(extdir, ignore_errors=True)\
                 \nclean = mkrepo(repo({{'a/Cargo.toml': A_EDGE + '[lints.rust]\\ndeprecated = \"warn\"\\n', 'a/src/lib.rs': '// allow(deprecated) in comment\\nconst S: &str = \"allow(warnings)\";\\npub use other::thing;\\n', 'DEPENDENTS.toml': DEPS_A_DEV}}))\
                 \ntry:\n got = d.check_reverse_dependents(clean, os.path.join(clean, 'DEPENDENTS.toml'))\n assert got == {{'r': True, 'a': False}}, got\
                 \nfinally:\n shutil.rmtree(clean, ignore_errors=True)\
                 \ntransitive = mkrepo(repo({{'Cargo.toml': '[package]\\nname = \"r\"\\nversion = \"0.0.0\"\\n[workspace]\\nmembers = [\"a\", \"b\"]\\n', 'b/Cargo.toml': '[package]\\nname = \"b\"\\nversion = \"0.0.0\"\\n[dependencies]\\na = {{ path = \"../a\" }}\\n', 'b/src/lib.rs': '// indirect\\n', 'DEPENDENTS.toml': DEPS_AB}}))
                 \ntry:\n got = d.check_reverse_dependents(transitive, os.path.join(transitive, 'DEPENDENTS.toml'))\n assert got == {{'r': True, 'a': False, 'b': False}}, got\
                 \nfinally:\n shutil.rmtree(transitive, ignore_errors=True)\
                 \nnested = mkrepo(repo({{'Cargo.toml': ROOT_TOML_NESTED, 'a/Cargo.toml': A_PLAIN, 'a/src/lib.rs': '// outer\\n', 'a/b/Cargo.toml': B_NESTED, 'a/b/src/lib.rs': '// nested\\n', 'DEPENDENTS.toml': dep('b', edge('r', 'dev'))}}))
                 \ntry:\n got = d.check_reverse_dependents(nested, os.path.join(nested, 'DEPENDENTS.toml'))\n assert got == {{'r': True, 'b': False}}, got\
                 \nfinally:\n shutil.rmtree(nested, ignore_errors=True)\
                 \nsys.__stdout__.write('GUARD-OK\\n')\n",
                proberoot = format!("{root}/src/records"),
            ))
            .current_dir(root)
            .output()
            .expect("run guard pins");
        assert!(
            output.status.success(),
            "guard pins failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("pins output is UTF-8");
        assert_eq!(got, "GUARD-OK\n");
    }

    /// Twin-declaration refusal (default suite, no cargo): a
    /// second declaration of a mirrored item (e.g. a
    /// cfg-gated twin) refuses instead of staying
    /// un-instrumented; a commented-out declaration (zero
    /// matches) refuses too; a marker line that only names
    /// the item in a comment or string refuses as stale
    /// (the match must start on the marker line in
    /// comment/string-blanked text); a unique declaration
    /// inserts once.
    #[test]
    fn inventory_twin_declaration_refuses() {
        let root = env!("CARGO_MANIFEST_DIR");
        let output = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(format!(
                "import sys, tempfile, os, shutil\nsys.path.insert(0, {proberoot:?})\
                 \nimport deprecated_probe as d\
                 \ntmp = tempfile.mkdtemp(prefix='twindecl-')\
                 \ntry:\n os.makedirs(os.path.join(tmp, 'src'))\
                 \n open(os.path.join(tmp, 'src/twin.rs'), 'w').write('pub const OLD_ITEM: u32 = 1;\\n#[cfg(feature = \"alt\")]\\npub const OLD_ITEM: u32 = 2;\\n')\
                 \n open(os.path.join(tmp, 'src/meth.rs'), 'w').write('impl A {{\\nfn code(&self) {{}}\\n}}\\nimpl B {{\\nfn code(&self) {{}}\\n}}\\n')\
                 \n open(os.path.join(tmp, 'src/ok.rs'), 'w').write('pub const SOLO: u32 = 1;\\n')\
                 \n open(os.path.join(tmp, 'src/gone.rs'), 'w').write('// pub const OLD_ITEM: u32 = 1;\\n')\
                 \n open(os.path.join(tmp, 'src/decoy.rs'), 'w').write('// shape: pub const OLD_ITEM: u32 = 1;\\npub const DECOY: u32 = 0;\\npub const OLD_ITEM: u32 = 7;\\n')\
                 \n open(os.path.join(tmp, 'src/strmark.rs'), 'w').write('const S: &str = \"pub const OLD_ITEM: u32 = 1;\";\\npub const OLD_ITEM: u32 = 7;\\n')\
                 \n open(os.path.join(tmp, 'src/rawmark.rs'), 'w').write('const S: &str = r\"pub const OLD_ITEM: u32 = 1;\";\\npub const OLD_ITEM: u32 = 7;\\n')\
                 \n for name, mirrors, markers, reason in [\
                 \n  ('const', [('src/twin.rs', 'OLD_ITEM')], {{('src/twin.rs', 'OLD_ITEM'): 1}}, 'probe-twin-declaration'),\
                 \n  ('method', [('src/meth.rs', 'A::code')], {{('src/meth.rs', 'A::code'): 2}}, 'probe-twin-declaration'),\
                 \n  ('commented', [('src/gone.rs', 'OLD_ITEM')], {{('src/gone.rs', 'OLD_ITEM'): 1}}, 'probe-twin-declaration'),\
                 \n  ('comment-marker', [('src/decoy.rs', 'OLD_ITEM')], {{('src/decoy.rs', 'OLD_ITEM'): 1}}, 'probe-marker-stale'),\
                 \n  ('string-marker', [('src/strmark.rs', 'OLD_ITEM')], {{('src/strmark.rs', 'OLD_ITEM'): 1}}, 'probe-marker-stale'),\
                 \n  ('raw-string-marker', [('src/rawmark.rs', 'OLD_ITEM')], {{('src/rawmark.rs', 'OLD_ITEM'): 1}}, 'probe-marker-stale'),\
                 \n ]:\
                 \n  try:\n   d.insert_deprecated(tmp, mirrors, markers)\
                 \n  except d.Refusal as refusal:\n   assert refusal.reason == reason, (name, refusal.reason)\
                 \n  else:\n   raise SystemExit(f'MISS={{name}}')\
                 \n n = d.insert_deprecated(tmp, [('src/ok.rs', 'SOLO')], {{('src/ok.rs', 'SOLO'): 1}})\
                 \n assert n == 1, n\
                 \nfinally:\n shutil.rmtree(tmp, ignore_errors=True)\
                 \nsys.__stdout__.write('TWIN-OK\\n')\n",
                proberoot = format!("{root}/src/records"),
            ))
            .current_dir(root)
            .output()
            .expect("run twin pins");
        assert!(
            output.status.success(),
            "twin pins failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("pins output is UTF-8");
        assert_eq!(got, "TWIN-OK\n");
    }

    /// Metadata pins `--all-features` (default
    /// suite, no cargo): discovery must not depend on
    /// host feature evaluation, so the metadata argv is
    /// pinned (a mutant dropping the flag fails here).
    #[test]
    fn inventory_metadata_pins_all_features() {
        let root = env!("CARGO_MANIFEST_DIR");
        let output = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(format!(
                "import sys\nsys.path.insert(0, {proberoot:?})\
                 \nimport deprecated_probe as d\
                 \ncalls = []\
                 \norig = d.subprocess.run\
                 \ndef fake(cmd, **kw):\n calls.append(cmd)\n return type('P', (), {{'returncode': 0, 'stdout': '{{\"packages\": [], \"workspace_members\": [], \"resolve\": {{\"nodes\": []}}}}'}})()\
                 \nd.subprocess.run = fake\
                 \ntry:\n  d.cargo_metadata('/nowhere')\
                 \nfinally:\n  d.subprocess.run = orig\
                 \nassert len(calls) == 1, len(calls)\
                 \nassert '--all-features' in calls[0], calls[0]\
                 \nsys.__stdout__.write('ARGV-OK\\n')\n",
                proberoot = format!("{root}/src/records"),
            ))
            .current_dir(root)
            .output()
            .expect("run argv pins");
        assert!(
            output.status.success(),
            "argv pins failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("pins output is UTF-8");
        assert_eq!(got, "ARGV-OK\n");
    }

    /// Sanitised probe environment (default suite, no
    /// cargo): every flag-bearing variable is dropped
    /// (compiler wrappers included), only the allowlisted
    /// pass-through survives, the probe sets its own
    /// flags, the check command pins an empty config
    /// rustflags, and a `.cargo/config` that sets
    /// rustflags refuses (directly and through `run_check`,
    /// before any spawn), as does one that selects a
    /// compiler wrapper.
    #[test]
    fn inventory_probe_env_sanitised() {
        let root = env!("CARGO_MANIFEST_DIR");
        let output = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(format!(
                "import sys, os, tempfile, shutil\nsys.path.insert(0, {proberoot:?})\
                 \nimport deprecated_probe as d\
                 \nsaved = dict(os.environ)\
                 \ntry:\
                 \n dirty = {{'RUSTFLAGS': '-A deprecated', 'CARGO_ENCODED_RUSTFLAGS': '-A\\x1fwarnings', 'CARGO_BUILD_RUSTFLAGS': '--cap-lints=allow', 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS': '-A warnings', 'RUSTC_WRAPPER': 'wrap', 'RUSTC_WORKSPACE_WRAPPER': 'wwrap', 'SOME_JUNK': '1'}}\
                 \n keep = {{'PATH': '/x/bin', 'HOME': '/home/t', 'TMPDIR': '/tmp/t', 'CARGO_NET_OFFLINE': 'true'}}\
                 \n os.environ.update(dirty)\n os.environ.update(keep)\
                 \n env = d.probe_env('/work')\
                 \n assert env['RUSTFLAGS'] == '--cap-lints=warn', env.get('RUSTFLAGS')\
                 \n for var in dirty:\n  assert var not in env or var == 'RUSTFLAGS', var\
                 \n for var, value in keep.items():\n  assert env[var] == value, (var, env.get(var))\
                 \n assert env['CARGO_TARGET_DIR'] == '/work/target', env.get('CARGO_TARGET_DIR')\
                 \n assert env['CARGO_BUILD_JOBS'] == '2', env.get('CARGO_BUILD_JOBS')\
                 \n cmd = d.check_command(['-p', 'r'])\
                 \n assert '--config' in cmd and 'build.rustflags=[]' in cmd, cmd\
                 \n dirty = tempfile.mkdtemp(prefix='cargocfg-')\
                 \n os.makedirs(os.path.join(dirty, '.cargo'))\
                 \n open(os.path.join(dirty, '.cargo', 'config.toml'), 'w').write('[build]\\nrustflags = [\"-A\", \"deprecated\"]\\n')\
                 \n try:\n  d.check_cargo_config_clean(dirty)\
                 \n except d.Refusal as refusal:\n  assert refusal.reason == 'probe-config-rustflags', refusal.reason\
                 \n else:\n  raise SystemExit('MISS config-direct')\
                 \n try:\n  d.run_check(dirty, 'wiring', ['-p', 'nope'], '/nonexistent-work-xyz')\
                 \n except d.Refusal as refusal:\n  assert refusal.reason == 'probe-config-rustflags', refusal.reason\
                 \n else:\n  raise SystemExit('MISS config-wiring')\
                 \n finally:\n  shutil.rmtree(dirty, ignore_errors=True)\
                 \n wrap = tempfile.mkdtemp(prefix='cargowrap-')\
                 \n os.makedirs(os.path.join(wrap, '.cargo'))\
                 \n open(os.path.join(wrap, '.cargo', 'config.toml'), 'w').write('[build]\\nrustc-wrapper = \"sccache\"\\n')\
                 \n try:\n  d.check_cargo_config_clean(wrap)\
                 \n except d.Refusal as refusal:\n  assert refusal.reason == 'probe-config-rustc-wrapper', refusal.reason\
                 \n else:\n  raise SystemExit('MISS config-wrapper')\
                 \n open(os.path.join(wrap, '.cargo', 'config.toml'), 'w').write('[build]\\nrustc-workspace-wrapper = \"wwrap\"\\n')\
                 \n try:\n  d.check_cargo_config_clean(wrap)\
                 \n except d.Refusal as refusal:\n  assert refusal.reason == 'probe-config-rustc-wrapper', refusal.reason\
                 \n else:\n  raise SystemExit('MISS config-workspace-wrapper')\
                 \n shutil.rmtree(wrap, ignore_errors=True)\
                 \n os.environ['SOME_JUNK'] = '1'\
                 \n calls = []\
                 \n orig = d.subprocess.run\
                 \n def fake(cmd, **kw):\n  calls.append(kw)\n  return type('P', (), {{'returncode': 0, 'stdout': '{{\"reason\": \"compiler-artifact\"}}'}})()\
                 \n d.subprocess.run = fake\
                 \n try:\n  assert d.run_check(tempfile.mkdtemp(prefix='envpass-'), 'w', ['-p', 'x'], '/work') == []\
                 \n finally:\n  d.subprocess.run = orig\
                 \n assert len(calls) == 1, len(calls)\
                 \n child = calls[0].get('env', {{}})\
                 \n assert child.get('RUSTFLAGS') == '--cap-lints=warn', child.get('RUSTFLAGS')\
                 \n assert 'SOME_JUNK' not in child, 'junk leaked'\
                 \nfinally:\n os.environ.clear()\n os.environ.update(saved)\
                 \nsys.__stdout__.write('ENV-OK\\n')\n",
                proberoot = format!("{root}/src/records"),
            ))
            .current_dir(root)
            .output()
            .expect("run env pins");
        assert!(
            output.status.success(),
            "env pins failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("pins output is UTF-8");
        assert_eq!(got, "ENV-OK\n");
    }

    /// Alias spans match syn (default suite, no
    /// cargo): the probe's blanked-text alias locator
    /// must agree exactly with syn's own items on
    /// adversarial snippets (transparent and composite
    /// bindings, pathed/`&` targets, const-fn,
    /// const-generics, lifetimes, trait and extern
    /// items, comments/strings). Macro bodies are
    /// python-only: syn sees opaque tokens there while
    /// the probe covers them textually (fail-closed).
    #[test]
    fn inventory_alias_spans_match_syn() {
        const SNIPPETS: &[&str] = &[
            "pub type A = Old;\npub const K: u32 = OLD;\npub static S: &str = NAME;\n",
            "const C: [u32; 3] = [A, B, C];\nstatic T: T = {\n build()\n};\nconst B: bool = 1 == 2;\n",
            "pub const fn f() -> u32 {\n 1\n}\nfn g() -> &'static str {\n let x = 1;\n x = 2;\n \"s\"\n}\nfn h<T: 'static>(t: T) -> T {\n t\n}\n",
            "struct S<const N: usize>;\nfn g<const N: usize>() -> usize {\n N\n}\n",
            "trait T {\n type A;\n type B = Old;\n const X: u32;\n const Y: u32 = OLD;\n}\n",
            "fn f() {\n const K: u32 = OLD;\n type A = Old;\n let _ = K;\n}\n",
            "pub type A = crate::m::Old;\nconst F: fn() = S::m;\nstatic R: &u32 = &OLD;\nstatic X: &u32 = &mutx;\nconst D: u32 = *P;\nstatic M: &u32 = &mut OLD;\n",
            "// pub type A = Old;\nconst S: &str = \"pub const K = OLD;\";\n/* static X = Y; */\n",
            "extern \"C\" {\n static X: u32;\n}\n",
            "pub type A<T = Old> = Vec<T>;\n",
            "pub type A =\n Old;\n",
        ];
        const MACRO_SNIPPET: &str = "macro_rules! m { () => { pub type A = Old; }; }\nm!();\n";
        type Span = (String, String, usize, usize, Option<String>);
        fn syn_alias_spans(src: &str) -> Vec<Span> {
            use syn::spanned::Spanned as _;
            fn path_text(path: &syn::Path) -> Option<String> {
                let mut parts = Vec::new();
                for seg in path.segments.iter() {
                    if !matches!(seg.arguments, syn::PathArguments::None) {
                        return None;
                    }
                    parts.push(seg.ident.to_string());
                }
                let mut text = parts.join("::");
                if path.leading_colon.is_some() {
                    text = format!("::{text}");
                }
                Some(text)
            }
            fn type_target(ty: &syn::Type) -> Option<String> {
                if let syn::Type::Path(tp) = ty
                    && tp.qself.is_none()
                {
                    return path_text(&tp.path);
                }
                None
            }
            fn expr_target(expr: &syn::Expr) -> Option<String> {
                match expr {
                    syn::Expr::Path(p) => {
                        if p.qself.is_none() {
                            path_text(&p.path)
                        } else {
                            None
                        }
                    }
                    syn::Expr::Reference(r) => match r.expr.as_ref() {
                        syn::Expr::Path(p) if p.qself.is_none() => path_text(&p.path),
                        _ => None,
                    },
                    _ => None,
                }
            }
            struct Collector {
                spans: Vec<Span>,
            }
            impl<'ast> syn::visit::Visit<'ast> for Collector {
                fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
                    let span = node.span();
                    self.spans.push((
                        "type".to_string(),
                        node.ident.to_string(),
                        span.start().line,
                        span.end().line,
                        type_target(&node.ty),
                    ));
                    syn::visit::visit_item_type(self, node);
                }
                fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
                    let span = node.span();
                    self.spans.push((
                        "const".to_string(),
                        node.ident.to_string(),
                        span.start().line,
                        span.end().line,
                        expr_target(&node.expr),
                    ));
                    syn::visit::visit_item_const(self, node);
                }
                fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
                    let span = node.span();
                    self.spans.push((
                        "static".to_string(),
                        node.ident.to_string(),
                        span.start().line,
                        span.end().line,
                        expr_target(&node.expr),
                    ));
                    syn::visit::visit_item_static(self, node);
                }
                fn visit_trait_item_type(&mut self, node: &'ast syn::TraitItemType) {
                    if let Some((_, ty)) = &node.default {
                        let span = node.span();
                        self.spans.push((
                            "type".to_string(),
                            node.ident.to_string(),
                            span.start().line,
                            span.end().line,
                            type_target(ty),
                        ));
                    }
                    syn::visit::visit_trait_item_type(self, node);
                }
                fn visit_trait_item_const(&mut self, node: &'ast syn::TraitItemConst) {
                    if let Some((_, expr)) = &node.default {
                        let span = node.span();
                        self.spans.push((
                            "const".to_string(),
                            node.ident.to_string(),
                            span.start().line,
                            span.end().line,
                            expr_target(expr),
                        ));
                    }
                    syn::visit::visit_trait_item_const(self, node);
                }
            }
            let file: syn::File = syn::parse_str(src).expect("oracle snippet parses");
            let mut collector = Collector { spans: Vec::new() };
            use syn::visit::Visit as _;
            collector.visit_file(&file);
            collector.spans.sort();
            collector.spans
        }
        let root = env!("CARGO_MANIFEST_DIR");
        let dir = std::env::temp_dir().join(format!("records-alias-oracle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("oracle dir");
        let mut paths = Vec::new();
        for (index, snippet) in SNIPPETS.iter().enumerate() {
            let path = dir.join(format!("snip{index}.rs"));
            std::fs::write(&path, snippet).expect("write snippet");
            paths.push(path);
        }
        let macro_path = dir.join("macro.rs");
        std::fs::write(&macro_path, MACRO_SNIPPET).expect("write macro");
        let mut command = Command::new("python3");
        command.arg("-I").arg("-c").arg(format!(
            "import sys, json\nsys.path.insert(0, {proberoot:?})\
             \nimport deprecated_probe as d\
             \npaths = sys.argv[1:]\
             \nout = []\
             \nfor path in paths:\
             \n with open(path) as handle:\n  text = handle.read()\
             \n out.append([[k, n, s, e, t] for (k, n, s, e, t) in d.alias_spans(d._strip_to_braces(text))])\
             \nsys.__stdout__.write(json.dumps(out))\n",
            proberoot = format!("{root}/src/records"),
        ));
        for path in paths.iter().chain(std::iter::once(&macro_path)) {
            command.arg(path);
        }
        let output = command.current_dir(root).output().expect("run oracle");
        assert!(
            output.status.success(),
            "oracle pins failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got: Vec<Vec<Span>> =
            serde_json::from_str(&String::from_utf8(output.stdout).expect("utf-8"))
                .expect("oracle json");
        assert_eq!(got.len(), SNIPPETS.len() + 1, "oracle arity");
        for (index, snippet) in SNIPPETS.iter().enumerate() {
            let mut python = got[index].clone();
            python.sort();
            let ours = syn_alias_spans(snippet);
            assert_eq!(python, ours, "snippet {index} diverges from syn");
        }
        assert_eq!(
            got[SNIPPETS.len()],
            vec![(
                "type".to_string(),
                "A".to_string(),
                1,
                1,
                Some("Old".to_string())
            )],
            "macro-body alias span"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cargo check failure refuses (default suite, fast
    /// cargo failure, no compile): a probe-shaped tree
    /// whose manifest cannot resolve (dangling path
    /// dependency) refuses instead of yielding an
    /// all-zero counts file; stubbed runs pin the rules
    /// (empty/non-JSON stdout, 101 or silent-nonzero
    /// without errors refuse; 101 with an error envelope
    /// keeps the tree-not-clean reason).
    #[test]
    fn inventory_probe_check_failure_refuses() {
        let root = env!("CARGO_MANIFEST_DIR");
        let output = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(format!(
                "import sys, os, tempfile, shutil\nsys.path.insert(0, {proberoot:?})\
                 \nimport deprecated_probe as d\
                 \ntmp = tempfile.mkdtemp(prefix='checkfail-')\
                 \ntry:\
                 \n os.makedirs(os.path.join(tmp, 'src'))\
                 \n os.makedirs(os.path.join(tmp, 'scripts'))\
                 \n open(os.path.join(tmp, 'Cargo.toml'), 'w').write('[package]\\nname = \"r\"\\nversion = \"0.0.0\"\\n[dependencies]\\ngone = {{ path = \"missing\" }}\\n')\
                 \n open(os.path.join(tmp, 'src', 'lib.rs'), 'w').write('// r\\n')\
                 \n open(os.path.join(tmp, 'scripts', 'cargo.sh'), 'w').write('#!/bin/sh\\nexec cargo \"$@\"\\n')\
                 \n os.chmod(os.path.join(tmp, 'scripts', 'cargo.sh'), 0o755)\
                 \n try:\n  d.run_check(tmp, 'f3', ['--all-targets'], tmp)\
                 \n except d.Refusal as refusal:\n  assert refusal.reason == 'probe-check-failed', refusal.reason\
                 \n else:\n  raise SystemExit('MISS checkfail')\
                 \n orig = d.subprocess.run\
                 \n ART = '{{\"reason\": \"compiler-artifact\"}}\\n'\
                 \n ERR = '{{\"reason\": \"compiler-message\", \"message\": {{\"level\": \"error\", \"message\": \"boom\", \"code\": null, \"spans\": []}}}}\\n'\
                 \n def fake_for(code, out):\n  return lambda cmd, **kw: type('P', (), {{'returncode': code, 'stdout': out, 'stderr': 'cargo exploded\\n'}})()\
                 \n for name, code, out, reason in [('empty', 0, '', 'probe-check-failed'), ('nonjson', 0, 'cargo says hi\\n', 'probe-check-failed'), ('rc101', 101, ART, 'probe-check-failed'), ('rc1-silent', 1, '', 'probe-check-failed'), ('rc101-err', 101, ART + ERR, 'probe-tree-not-clean')]:\
                 \n  d.subprocess.run = fake_for(code, out)\
                 \n  try:\n   d.run_check(tmp, 'stub-' + name, ['-p', 'r'], tmp)\
                 \n  except d.Refusal as refusal:\n   assert refusal.reason == reason, (name, refusal.reason)\
                 \n  else:\n   raise SystemExit(f'MISS stub-{{name}}')\
                 \n  finally:\n   d.subprocess.run = orig\
                 \nfinally:\n shutil.rmtree(tmp, ignore_errors=True)\
                 \nsys.__stdout__.write('CHECKFAIL-OK\\n')\n",
                proberoot = format!("{root}/src/records"),
            ))
            .current_dir(root)
            .output()
            .expect("run checkfail pins");
        assert!(
            output.status.success(),
            "checkfail pins failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("pins output is UTF-8");
        assert_eq!(got, "CHECKFAIL-OK\n");
    }
}
