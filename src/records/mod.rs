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
        // pair is listed (anchored by exact source text, so moves
        // never re-pin it; an edit to the twin site fails loud).
        let anchor = "Some(reason.code()), reason.detail())";
        let mod_rs = std::fs::read_to_string(format!("{root}/src/inventory/mod.rs"))
            .expect("read twin file");
        let twin_lines: Vec<usize> = mod_rs
            .lines()
            .enumerate()
            .filter(|(_, line)| line.contains(anchor))
            .map(|(index, _)| index + 1)
            .collect();
        assert_eq!(
            twin_lines.len(),
            1,
            "twin anchor must be unique: {twin_lines:?}"
        );
        let sites_text = std::fs::read_to_string(&sites).expect("read sites");
        for method in ["UnknownReason::code", "UnknownReason::detail"] {
            let row = format!("src/inventory/mod.rs:{}:U:{method}\n", twin_lines[0]);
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
    #[test]
    fn inventory_markers_declare_mirrored_items() {
        let root = env!("CARGO_MANIFEST_DIR");
        let output = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(format!(
                "import sys\nsys.path.insert(0, {proberoot:?})\
                 \nimport deprecated_probe\nmirrors = deprecated_probe.parse_mirrors({mirrors:?})\
                 \nmarkers = deprecated_probe.parse_markers({callers:?})\
                 \nbad = []\nfor old_file, item in mirrors:\n lineno = markers[(old_file, item)]\
                 \n with open({root:?} + '/' + old_file, 'rb') as handle:\n  raw = handle.read().splitlines()[lineno - 1].decode('utf-8', 'replace')\
                 \n if not deprecated_probe.marker_declares(item, raw):\n  bad.append(f'{{old_file}}:{{lineno}} {{item}}')\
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
}
