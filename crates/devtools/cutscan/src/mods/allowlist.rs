//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/cutscan/src/mods.rs

use super::*;

/// One explicit allowlist row: a site plus its kind, detail, and
/// human reason. Triple rows authorize an include-family use by
/// exact `(including file, macro kind, literal target-or-suffix)`.
/// Shape rows authorize one `use`/macro token hit by exact site.
/// Every row must be consumed every run — an unconsumed row is a
/// stale-row error, never silently kept.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AllowRow {
    /// Including file (bare, for triple kinds) or `rel/path.rs:LINE`
    /// (for `use-alias`/`macro-def` shape rows).
    pub site: String,
    /// `include`, `include_str`, `include_bytes`,
    /// `include_bytes_aligned`, `attribute-doc`, `use-alias`, or
    /// `macro-def`.
    pub kind: String,
    /// Recorded target-or-suffix, use rendering, or macro name.
    pub detail: String,
    /// Human reason, reviewed per row.
    pub reason: String,
}

/// Parsed allowlist with consumption tracking.
#[derive(Clone, Debug, Default)]
pub struct Allowlist {
    pub rows: Vec<AllowRow>,
}

impl Allowlist {
    /// Parse the committed JSON allowlist (`{"version": 2, ...}`).
    /// Anything malformed (bad JSON, wrong version, bad site shape,
    /// unknown kind, empty detail/reason) is a typed refusal: the
    /// authorization basis must never be guessed. Triple rows carry
    /// a bare including file; shape rows carry `file:LINE`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|error| format!("allowlist: bad JSON: {error}"))?;
        if value.get("version") != Some(&serde_json::Value::from(2)) {
            return Err("allowlist: want {\"version\": 2}".to_string());
        }
        let Some(list) = value.get("rows").and_then(serde_json::Value::as_array) else {
            return Err("allowlist: missing \"rows\" array".to_string());
        };
        let mut rows = Vec::new();
        for (index, entry) in list.iter().enumerate() {
            let row: AllowRow = serde_json::from_value(entry.clone())
                .map_err(|error| format!("allowlist row {index}: bad shape: {error}"))?;
            let triple = matches!(
                row.kind.as_str(),
                "include"
                    | "include_str"
                    | "include_bytes"
                    | "include_bytes_aligned"
                    | "attribute-doc"
            );
            let shaped = row.kind.as_str() == "use-alias" || row.kind.as_str() == "macro-def";
            let bad_site = if triple {
                row.site.contains(':') || row.site.is_empty()
            } else if shaped {
                match row.site.rsplit_once(':') {
                    Some((_, line)) => line.parse::<u32>().map_or(true, |line| line < 1),
                    None => true,
                }
            } else {
                true
            };
            if bad_site || row.detail.is_empty() || row.reason.is_empty() {
                return Err(format!(
                    "allowlist row {index}: bad site/kind/detail/reason"
                ));
            }
            rows.push(row);
        }
        Ok(Allowlist { rows })
    }

    /// Consume the row exactly matching `site`/`kind`/`detail`,
    /// recording its index in `used`. Returns false when no row
    /// matches (the caller refuses the site).
    pub fn consume(
        &self,
        used: &mut std::collections::HashSet<usize>,
        site: &str,
        kind: &str,
        detail: &str,
    ) -> bool {
        for (index, row) in self.rows.iter().enumerate() {
            if row.site == site && row.kind == kind && row.detail == detail {
                used.insert(index);
                return true;
            }
        }
        false
    }

    /// Consume the triple row exactly matching `(file, kind,
    /// detail)` — lineless, so identical sites share one row, and no
    /// row authorizes another target.
    pub fn consume_triple(
        &self,
        used: &mut std::collections::HashSet<usize>,
        file: &str,
        kind: &str,
        detail: &str,
    ) -> bool {
        self.consume(used, file, kind, detail)
    }

    /// Staleness error for allowlist rows of `kinds` never consumed
    /// this run, or `Ok` when every such row fired.
    pub fn check_stale(
        &self,
        used: &std::collections::HashSet<usize>,
        kinds: &[&str],
        crate_rel: &str,
    ) -> Result<(), String> {
        let mut stale: Vec<String> = Vec::new();
        for (index, row) in self.rows.iter().enumerate() {
            if kinds.contains(&row.kind.as_str()) && !used.contains(&index) {
                stale.push(format!("{} ({})", row.site, row.kind));
            }
        }
        stale.sort();
        if stale.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "depcheck {crate_rel}: stale allowlist row(s): {}",
                stale.join(", ")
            ))
        }
    }
}

/// Committed shape gate over a walked closure: `use` items naming
/// the include family refuse (R2), `macro_rules!` bodies mentioning
/// include/concat or any nested invocation refuse (R3), and known
/// include-family invocations in unmodelable shapes (non-literal
/// without a recorded literal) refuse absolutely. Literal and
/// concat-suffix sites belong to depcheck's triple rows, not here.
/// Refusals name the site; R2/R3 take allowlist rows, absolute shapes
/// do not (remove the code). Unrecognized macro names (no `include`
/// substring) are invisible to both scanner and gate and stay
/// diff-backstopped.
pub fn check_include_shapes(
    closure: &LenientClosure,
    crate_rel: &str,
    allow: &Allowlist,
) -> Result<(), String> {
    let mut used: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut violations: Vec<String> = Vec::new();
    for (rel, raw) in &closure.raw {
        let site = format!("{rel}:{}", raw.line);
        let last = raw.path.rsplit("::").next().unwrap_or(&raw.path);
        let known = last == "include"
            || last == "include_str"
            || last == "include_bytes"
            || last == "include_bytes_aligned";
        if !known {
            // Adjacent-but-unknown macro names refuse absolutely:
            // no row can authorize an unknowable expansion.
            violations.push(format!(
                "{site}: unmodeled include-adjacent macro {}",
                raw.path
            ));
            continue;
        }
        // Known-macro sites with a recorded literal (target or
        // concat suffix) belong to depcheck's triple rows. Shapes
        // without one (non-concat dynamic arguments) refuse
        // absolutely: no triple can name them.
        if matches!(raw.shape, LenientArgShape::Other) {
            violations.push(format!("{site}: unmodelable {} arguments refuse", raw.path));
        }
    }
    for (rel, hit) in &closure.use_aliases {
        // R2: aliases make macro identity unprovable from syntax.
        let site = format!("{rel}:{}", hit.line);
        if !allow.consume(&mut used, &site, "use-alias", &hit.path) {
            violations.push(format!("{site}: use of the include family refuses"));
        }
    }
    for (rel, hit) in &closure.macro_defs {
        // R3: macro bodies mentioning include/concat expand
        // unknowably.
        let site = format!("{rel}:{}", hit.line);
        if !allow.consume(&mut used, &site, "macro-def", &hit.name) {
            violations.push(format!(
                "{site}: macro_rules! {} mentions include/concat and refuses",
                hit.name
            ));
        }
    }
    violations.sort();
    violations.dedup();
    if !violations.is_empty() {
        return Err(format!(
            "depcheck {crate_rel}: refused include shape(s): {}",
            violations.join("; ")
        ));
    }
    allow.check_stale(&used, &["use-alias", "macro-def"], crate_rel)
}
