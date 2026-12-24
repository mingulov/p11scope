//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/diff/compare.rs

use super::*;

pub(super) fn exe_path(c: &input::Caller) -> Option<&str> {
    c.image
        .exe
        .as_ref()?
        .path
        .as_deref()
        .filter(|p| !p.is_empty())
}
pub(super) fn presence(before_empty: bool, after_empty: bool) -> Presence {
    if before_empty {
        Presence::AfterOnly
    } else if after_empty {
        Presence::BeforeOnly
    } else {
        Presence::Both
    }
}
pub(super) fn encoded<T: Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).expect("typed inventory evidence is serializable")
}
pub(super) fn sorted<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort();
    v
}
pub(super) fn mapped<T: Copy + Ord>(indexes: &[usize], map: &[T]) -> Vec<T> {
    sorted(indexes.iter().map(|&i| map[i]).collect())
}
pub(super) fn sort_full<T: Serialize>(rows: &mut Vec<T>) {
    let mut indexed: Vec<_> = std::mem::take(rows)
        .into_iter()
        .map(|r| (encoded(&r), r))
        .collect();
    indexed.sort_by(|a, b| a.0.cmp(&b.0));
    *rows = indexed.into_iter().map(|(_, r)| r).collect();
}
pub(super) fn caller_evidence(c: &input::Caller) -> CallerEvidence {
    CallerEvidence {
        pid: c.pid,
        start_time: c.start_time,
        start_time_unit: c.start_time_unit.clone(),
        image: ImageEvidence {
            authority: c.image.authority.clone(),
            exe: c.image.exe.clone(),
            exec_observed: c.image.exec_observed,
        },
        lifecycle: c.lifecycle.clone(),
        lifecycle_reason: c.lifecycle_reason.clone(),
        first_seen_ns: c.first_seen_ns,
        last_seen_ns: c.last_seen_ns,
        retired: c.retired,
    }
}
pub(super) fn module_evidence(m: &input::Module) -> ModuleEvidence {
    let mut paths = m.paths.clone();
    paths.sort();
    paths.dedup();
    let mut admission = m.admission.clone();
    admission.reasons.sort();
    admission.reasons.dedup();
    ModuleEvidence {
        paths,
        identity: PhysicalIdentity {
            device: Device {
                major: m.device_major,
                minor: m.device_minor,
            },
            inode: m.inode,
            sha256: m.sha256.clone(),
            build_id: m.build_id.clone(),
            source: m.identity_source.clone(),
        },
        admission,
        lifecycle: m.lifecycle.clone(),
        unloaded_observed: m.unloaded_observed,
        unbound_use: m.unbound_use.clone(),
        departed_use: m.departed_use.clone(),
    }
}
pub(super) fn caller_keys(c: &input::Caller) -> Vec<Vec<u8>> {
    let mut full = caller_evidence(c);
    full.first_seen_ns = 0;
    full.last_seen_ns = 0;
    vec![
        encoded(&(
            full.pid,
            full.start_time,
            &full.start_time_unit,
            &full.image,
        )),
        encoded(&(&full.lifecycle, &full.lifecycle_reason, full.retired)),
        encoded(&full),
    ]
}
/// Of the entry totals only `count` is compared. Older captures split it
/// into two further fields; that is the writer's age, not an observation.
pub(super) fn counted_alone(entries: &mut input::DepartedEntries) {
    entries.logical = entries.count;
    entries.forwarding = 0;
}

pub(super) fn module_keys(m: &input::Module, ignore_departed_use: bool) -> Vec<Vec<u8>> {
    let mut full = module_evidence(m);
    if let Some(h) = &mut full.admission.history {
        for a in h {
            a.at_ns = 0;
        }
    }
    if let Some(u) = &mut full.unbound_use {
        u.first_ns = 0;
    }
    if let Some(d) = &mut full.departed_use {
        counted_alone(&mut d.entries);
    }
    if ignore_departed_use {
        // Mixed-version comparison only: the pre-fold side cannot
        // carry this aggregate, so its presence is format, not
        // observation. Rendered evidence keeps the parsed value;
        // only the compared ranks drop it.
        full.departed_use = None;
    }
    vec![
        encoded(&full.identity),
        encoded(&full.paths),
        encoded(&full.admission),
        encoded(&(
            &full.lifecycle,
            full.unloaded_observed,
            &full.unbound_use,
            &full.departed_use,
        )),
        encoded(&(
            &full.identity,
            &full.paths,
            &full.admission,
            &full.lifecycle,
            full.unloaded_observed,
            &full.unbound_use,
            &full.departed_use,
        )),
    ]
}
pub(super) fn edge_keys(e: &input::Edge) -> Vec<Vec<u8>> {
    let mut mapping = e.mapping.clone();
    mapping.first_seen_ns = 0;
    mapping.last_seen_ns = 0;
    let mut entries = e.entries.clone();
    entries.first_seen_ns = None;
    entries.last_seen_ns = None;
    let mut coverage = e.coverage.clone();
    if let Some(c) = &mut coverage {
        c.since_ns = None;
        c.first_ns = None;
        // Until when a row was counted is a time like the others; a watch
        // that ended differs from one that goes on.
        c.until_ns = c.until_ns.filter(|_| c.state.raw != "counted").map(|_| 0);
    }
    vec![
        encoded(&mapping),
        encoded(&entries),
        encoded(&coverage),
        encoded(&e.semantics),
    ]
}
pub(super) fn ranks(
    before: &Snapshot,
    after: &Snapshot,
    ignore_departed_use: bool,
) -> (Ranks, Ranks) {
    let keys: Vec<_> = [before, after]
        .into_iter()
        .map(|s| {
            s.callers
                .iter()
                .map(caller_keys)
                .chain(
                    s.modules
                        .iter()
                        .map(|m| module_keys(m, ignore_departed_use)),
                )
                .chain(s.edges.iter().map(edge_keys))
                .collect::<Vec<_>>()
        })
        .collect();
    let rank: BTreeMap<&[u8], usize> = keys
        .iter()
        .flatten()
        .flatten()
        .map(Vec::as_slice)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .enumerate()
        .map(|(i, k)| (k, i))
        .collect();
    let mut outputs = Vec::new();
    for (s, keys) in [before, after].into_iter().zip(&keys) {
        let values: Vec<Vec<usize>> = keys
            .iter()
            .map(|row| row.iter().map(|k| rank[k.as_slice()]).collect())
            .collect();
        let callers = values[..s.callers.len()]
            .iter()
            .map(|r| CallerRanks {
                population: r[0],
                lifecycle: r[1],
                full: r[2],
            })
            .collect();
        let modules = values[s.callers.len()..s.callers.len() + s.modules.len()]
            .iter()
            .map(|r| ModuleRanks {
                physical: r[0],
                paths: r[1],
                admission: r[2],
                lifecycle: r[3],
                full: r[4],
            })
            .collect();
        let edges = values[s.callers.len() + s.modules.len()..]
            .iter()
            .map(|r| EdgeRanks {
                mapping: r[0],
                entries: r[1],
                coverage: r[2],
                semantics: r[3],
            })
            .collect();
        outputs.push(Ranks {
            callers,
            modules,
            edges,
        });
    }
    let mut iter = outputs.into_iter();
    (iter.next().unwrap(), iter.next().unwrap())
}
// Normalize-first/full-fact-tie sorting; identical facts reuse a value ref while
// the source-index map and sorted occurrences keep every source row.
pub(super) fn pool<T: Serialize + Eq, K: Ord>(rows: Vec<T>, keys: Vec<K>) -> (Vec<T>, Vec<usize>) {
    let mut ordered: Vec<_> = rows
        .into_iter()
        .zip(keys)
        .enumerate()
        .map(|(i, (row, key))| {
            let full = encoded(&row);
            (key, full, i, row)
        })
        .collect();
    ordered.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    let mut source = vec![0; ordered.len()];
    let mut facts = Vec::new();
    for (_, _, i, row) in ordered {
        if facts.last() != Some(&row) {
            facts.push(row);
        }
        source[i] = facts.len() - 1;
    }
    (facts, source)
}
pub(super) fn edge_fact(s: &Snapshot, r: &Ranks, i: usize) -> EdgeFact {
    let e = &s.edges[i];
    let v = r.edges[i];
    EdgeFact {
        caller: r.callers[e.caller].full,
        module: r.modules[e.module].full,
        mapping: v.mapping,
        entries: v.entries,
        coverage: v.coverage,
        semantics: v.semantics,
    }
}
