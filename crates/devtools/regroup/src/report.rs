//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed JSON reports with a strict schema. Every subcommand prints exactly
//! one report to stdout; callers decide from records, never from log text.
//!
//! ```json
//! {
//!   "schema": "regroup-report/1",
//!   "subcommand": "verify",
//!   "ok": true,
//!   "spec": "architecture/components/engine.toml",
//!   "components": ["trace"],
//!   "summary": {"sites_rewritten": 155},
//!   "records": [
//!     {"kind": "site_rewritten", "file": "src/discovery/engine.rs",
//!      "line": 16618, "column": 41, "detail": "trace.trace_seeds"}
//!   ]
//! }
//! ```

use std::collections::BTreeMap;

use serde::Serialize;

/// Report schema tag. Consumers must check it before reading records.
pub const REPORT_SCHEMA: &str = "regroup-report/1";

/// One JSON report printed by a subcommand.
#[derive(Debug, Serialize)]
pub struct Report {
    /// Always [`REPORT_SCHEMA`].
    pub schema: &'static str,
    /// The subcommand that produced this report.
    pub subcommand: &'static str,
    /// True for the affirmative verdict (planned clean, applied, lifted,
    /// regroup-only). False carries refusal/negative records (exit 1).
    pub ok: bool,
    /// Spec file path (display form).
    pub spec: String,
    /// Selected component field names, in spec order.
    pub components: Vec<String>,
    /// Small per-command counters.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub summary: BTreeMap<String, u64>,
    /// The typed records this report decides from.
    #[serde(default)]
    pub records: Vec<Record>,
}

/// One typed record. `kind` selects the meaning; `file`/`line`/`column`
/// name the site when there is one (line and column are 1-based; column
/// counts Unicode scalar values).
#[derive(Debug, Serialize, Clone)]
pub struct Record {
    /// Record kind (see each subcommand's list).
    pub kind: &'static str,
    /// Tree-relative file path, when the record names a site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// 1-based line number, when the record names a site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// 1-based column number, when the record names a site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    /// Human-readable detail; never decided from.
    #[serde(default)]
    pub detail: String,
}

impl Record {
    /// A record without a site.
    pub fn plain(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            file: None,
            line: None,
            column: None,
            detail: detail.into(),
        }
    }

    /// A record naming a whole file (no line/column).
    pub fn file(
        kind: &'static str,
        file: &std::path::Path,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            file: Some(file.display().to_string()),
            line: None,
            column: None,
            detail: detail.into(),
        }
    }

    /// A record naming a site.
    pub fn site(
        kind: &'static str,
        file: &std::path::Path,
        line: usize,
        column: usize,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            file: Some(file.display().to_string()),
            line: Some(line),
            column: Some(column),
            detail: detail.into(),
        }
    }
}

impl Report {
    /// A new affirmative report.
    pub fn new(subcommand: &'static str, spec: &std::path::Path, components: &[String]) -> Self {
        Self {
            schema: REPORT_SCHEMA,
            subcommand,
            ok: true,
            spec: spec.display().to_string(),
            components: components.to_vec(),
            summary: BTreeMap::new(),
            records: Vec::new(),
        }
    }

    /// Mark the report negative (exit 1).
    pub fn refuse(&mut self) {
        self.ok = false;
    }

    /// Push a record.
    pub fn push(&mut self, record: Record) {
        self.records.push(record);
    }

    /// Bump a summary counter.
    pub fn count(&mut self, key: &str, by: u64) {
        *self.summary.entry(key.to_string()).or_insert(0) += by;
    }

    /// Render the report as JSON.
    pub fn render(&self) -> String {
        serde_json::to_string_pretty(self).expect("report serializes")
    }
}
