//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed records for the atomicity policy: the expected site table and the
//! non-counter-write allowlist, both loaded from
//! `tests/bpf_atomic_sites.toml`.
//!
//! Schema: `[[site]]` entries carry `lang` (`rust`|`c`), `file`, `function`
//! and `via` (`sink:<callee>` for the shared atomic path, `allow:<id>` for
//! an allowlisted write). `[[allow]]` entries carry `id`, `lang`, `file`,
//! `function`, `shape` (scanner-derived shape string), `rhs` (expected
//! right-hand-side descriptor), a `role` from the fixed taxonomy below,
//! and a one-line `reason`. Every allow entry must be consumed by at
//! least one real site; stale entries fail.
//!
//! Roles: `owned` (exactly one writer by construction: this-thread keys,
//! single-owner leases, single-threaded walks, guards that withhold
//! contenders), `claimed` (exactly one writer by atomic protocol:
//! CAS-claim/seqlock winners), `idempotent` (every writer stores the same
//! value), `last-wins` (any racing value is acceptable: diagnostics,
//! proof observations, best-effort extrema).

use std::collections::BTreeSet;

use super::{Site, read_source, repo_root};

const TABLE_PATH: &str = "tests/bpf_atomic_sites.toml";

/// Fixed allow-role taxonomy: a new role needs a loader change, so the
/// report's role table can never silently gain a fifth bucket.
pub const ALLOW_ROLES: &[&str] = &["owned", "claimed", "idempotent", "last-wins"];

#[derive(Clone, Debug)]
pub struct AllowEntry {
    pub id: String,
    pub lang: String,
    pub file: String,
    pub function: String,
    pub shape: String,
    pub rhs: String,
    pub role: String,
    pub reason: String,
}

pub struct Allowlist {
    sites: BTreeSet<Site>,
    entries: Vec<AllowEntry>,
    used: Vec<bool>,
}

fn get_string(table: &toml::Table, key: &str, what: &str) -> String {
    match table.get(key) {
        Some(toml::Value::String(text)) => text.clone(),
        other => panic!("{TABLE_PATH}: {what} needs string {key}, got {other:?}"),
    }
}

fn get_array<'a>(doc: &'a toml::Table, key: &str) -> &'a [toml::Value] {
    match doc.get(key) {
        Some(toml::Value::Array(items)) => items,
        other => panic!("{TABLE_PATH}: needs array {key}, got {other:?}"),
    }
}

impl Allowlist {
    /// Load the records for one language only: each driver asserts exact
    /// site-set equality plus full allowlist consumption for its own
    /// language, so an unfiltered load would always drift.
    pub fn load_lang(lang: &str) -> Self {
        let text = read_source(&repo_root(), TABLE_PATH);
        let doc: toml::Table = text
            .parse()
            .unwrap_or_else(|err| panic!("parse {TABLE_PATH}: {err}"));
        let mut sites = BTreeSet::new();
        for (index, item) in get_array(&doc, "site").iter().enumerate() {
            let table = item
                .as_table()
                .unwrap_or_else(|| panic!("{TABLE_PATH}: site[{index}] is not a table"));
            let entry_lang = get_string(table, "lang", &format!("site[{index}]"));
            assert!(
                entry_lang == "rust" || entry_lang == "c",
                "{TABLE_PATH}: site[{index}] bad lang {entry_lang:?}"
            );
            if entry_lang != lang {
                continue;
            }
            let via = get_string(table, "via", &format!("site[{index}]"));
            assert!(
                via.starts_with("sink:") || via.starts_with("allow:"),
                "{TABLE_PATH}: site[{index}] bad via {via:?}"
            );
            let site = Site {
                file: get_string(table, "file", &format!("site[{index}]")),
                function: get_string(table, "function", &format!("site[{index}]")),
                via,
            };
            assert!(
                sites.insert(site.clone()),
                "{TABLE_PATH}: duplicate site[{index}] {site:?}"
            );
        }
        let mut entries = Vec::new();
        for (index, item) in get_array(&doc, "allow").iter().enumerate() {
            let table = item
                .as_table()
                .unwrap_or_else(|| panic!("{TABLE_PATH}: allow[{index}] is not a table"));
            let entry = AllowEntry {
                id: get_string(table, "id", &format!("allow[{index}]")),
                lang: get_string(table, "lang", &format!("allow[{index}]")),
                file: get_string(table, "file", &format!("allow[{index}]")),
                function: get_string(table, "function", &format!("allow[{index}]")),
                shape: get_string(table, "shape", &format!("allow[{index}]")),
                rhs: get_string(table, "rhs", &format!("allow[{index}]")),
                role: get_string(table, "role", &format!("allow[{index}]")),
                reason: get_string(table, "reason", &format!("allow[{index}]")),
            };
            assert!(
                ALLOW_ROLES.contains(&entry.role.as_str()),
                "{TABLE_PATH}: allow[{index}] bad role {:?}",
                entry.role
            );
            assert!(
                entry.lang == "rust" || entry.lang == "c",
                "{TABLE_PATH}: allow[{index}] bad lang"
            );
            if entry.lang != lang {
                continue;
            }
            assert!(
                !entry.reason.trim().is_empty() && !entry.reason.contains('\n'),
                "{TABLE_PATH}: allow[{index}] needs a one-line reason"
            );
            assert!(
                !entries
                    .iter()
                    .any(|prior: &AllowEntry| prior.id == entry.id),
                "{TABLE_PATH}: duplicate allow id {:?}",
                entry.id
            );
            entries.push(entry);
        }
        let ids: BTreeSet<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
        for site in &sites {
            if let Some(id) = site.via.strip_prefix("allow:") {
                assert!(
                    ids.contains(id),
                    "{TABLE_PATH}: site {site:?} references unknown allow id {id:?}"
                );
            }
        }
        let used = vec![false; entries.len()];
        Self {
            sites,
            entries,
            used,
        }
    }

    pub fn expected_sites(&self) -> BTreeSet<Site> {
        self.sites.clone()
    }

    /// Consume the allow entry matching a concrete write. Returns the id on
    /// match; `rhs` is the scanner-derived right-hand-side descriptor.
    pub fn consume(
        &mut self,
        lang: &str,
        file: &str,
        function: &str,
        shape: &str,
        rhs: &str,
    ) -> Option<String> {
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.lang == lang
                && entry.file == file
                && entry.function == function
                && entry.shape == shape
                && entry.rhs == rhs
            {
                self.used[index] = true;
                return Some(entry.id.clone());
            }
        }
        None
    }

    pub fn unused(&self) -> Vec<String> {
        self.entries
            .iter()
            .zip(self.used.iter())
            .filter(|(_, used)| !**used)
            .map(|(entry, _)| format!("{} ({}:{})", entry.id, entry.file, entry.function))
            .collect()
    }

    pub fn roles(&self) -> BTreeSet<String> {
        self.entries
            .iter()
            .map(|entry| entry.role.clone())
            .collect()
    }

    /// Empty records for RED controls: no allow entries, so every
    /// mutable map-value access in a snippet is a violation.
    pub fn empty() -> Self {
        Self {
            sites: BTreeSet::new(),
            entries: Vec::new(),
            used: Vec::new(),
        }
    }
}

#[test]
fn allow_roles_cover_taxonomy() {
    let mut roles = Allowlist::load_lang("rust").roles();
    roles.extend(Allowlist::load_lang("c").roles());
    let expected: BTreeSet<String> = ALLOW_ROLES.iter().map(|role| role.to_string()).collect();
    assert_eq!(
        roles, expected,
        "taxonomy drift: every role needs a witness"
    );
}
