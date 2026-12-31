//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system/assemble.rs

use super::*;
use crate::discovery::scan::published_walk;

pub(in crate::inspect_system) fn observation_of(pid: u32, scanned: &ScannedModule) -> Observation {
    Observation {
        pid,
        path: scanned.path.clone(),
        exports: scanned.exports.clone(),
        tables: scanned.tables.clone(),
        walks: Vec::new(),
        interfaces: scanned.interfaces.clone(),
        double_loaded: scanned.double_loaded,
        evidence: ObservationEvidence::DeepScan,
    }
}

/// [`observation_of`] with each walk judged by the module's own exports, as
/// the plan of the hooks judges it.
pub(in crate::inspect_system) fn judged_observation(
    pid: u32,
    module: &ReconciledModule,
) -> Observation {
    let scanned = &module.scanned;
    #[expect(
        clippy::disallowed_fields,
        reason = "the numbers of the scan, for its own rows"
    )]
    let exports = crate::discovery::scan::ObjectExports {
        object: scanned.key,
        symbols: &module.exports,
        getter_present: module.getter_present,
        witness_fault: module.witness_fault,
    };
    let walks = (0..scanned.tables.len())
        .map(|index| published_walk(index, &scanned.tables, &scanned.interfaces, &exports))
        .collect();
    Observation {
        walks,
        ..observation_of(pid, scanned)
    }
}

/// A maps-matched member's observation: the confirmed mapping only.
pub(in crate::inspect_system) fn matched_observation(
    pid: u32,
    matched: &MatchedObject,
) -> Observation {
    Observation {
        pid,
        path: matched.path.clone(),
        exports: Vec::new(),
        tables: Vec::new(),
        walks: Vec::new(),
        interfaces: Vec::new(),
        double_loaded: matched.double_loaded,
        evidence: ObservationEvidence::MapsMatch,
    }
}

/// Split gaps into real losses (`skipped`) and verified absence (`notes`)
/// on the scan's own truncating vocabulary, after folding exact repeats
/// into one record that counts them and collapsing the generic
/// unreadable-member record to one pid-less entry. Bind gaps are always
/// losses — they name refused entries, never verified absence — so they
/// bypass the vocabulary check entirely and a pathname containing the
/// absence marker cannot reclassify them. Pure, so the split is
/// unit-testable.
pub(in crate::inspect_system) fn split_gaps(
    gaps: Vec<PidGap>,
    bind_gaps: Vec<PidGap>,
) -> (Vec<PidGap>, Vec<PidGap>) {
    // The record and whether it is a loss, by what makes it the same gap.
    let mut kept: BTreeMap<(Option<u32>, String, String), (PidGap, bool)> = BTreeMap::new();
    let mut generic_seen = false;
    let gaps = gaps.into_iter().map(|gap| (gap, false));
    let bind_gaps = bind_gaps.into_iter().map(|gap| (gap, true));
    for (mut gap, bind) in gaps.chain(bind_gaps) {
        if gap.generic {
            gap.pid = None;
        }
        let key = (gap.pid, gap.subject.clone(), gap.reason.clone());
        if let Some((first, _)) = kept.get_mut(&key) {
            first.repeats = first.repeats.saturating_add(gap.repeats);
            continue;
        }
        if gap.generic {
            if generic_seen {
                continue;
            }
            generic_seen = true;
        }
        let loss = bind || scan_skip_truncates(&gap.reason);
        kept.insert(key, (gap, loss));
    }
    let mut skipped = Vec::new();
    let mut notes = Vec::new();
    for (gap, loss) in kept.into_values() {
        if loss {
            skipped.push(gap);
        } else {
            notes.push(gap);
        }
    }
    let by_gap = |left: &PidGap, right: &PidGap| {
        (left.pid.is_none(), left.pid, &left.subject, &left.reason).cmp(&(
            right.pid.is_none(),
            right.pid,
            &right.subject,
            &right.reason,
        ))
    };
    skipped.sort_by(by_gap);
    notes.sort_by(by_gap);
    (skipped, notes)
}

/// One pass-level note for processes examined and classified as kernel
/// threads with no user memory (verified absence, counted on the pass
/// budget), whether excluded before the deep-scan cap or classified by a
/// deep scan. `None` when none was classified, so deterministic runs see
/// no new record. A note, never a loss: kernel threads cannot load providers.
pub(in crate::inspect_system) fn kernel_thread_absence_note(absences: u64) -> Option<PidGap> {
    if absences == 0 {
        return None;
    }
    let reason = if absences == 1 {
        "1 process examined is a kernel thread with no user memory to scan".to_string()
    } else {
        format!("{absences} processes examined are kernel threads with no user memory to scan")
    };
    Some(PidGap::scope(Skipped {
        subject: "kernel threads".into(),
        reason,
    }))
}

/// Group catalog objects into discovered relationships: one path observed
/// as two objects that are not one, and one object observed under two
/// paths. Pure over the object list, so the grouping is unit-testable.
pub(in crate::inspect_system) fn build_relationships(
    objects: &[CatalogObject],
) -> Vec<Relationship> {
    let mut relationships = Vec::new();
    // Same path, distinct objects: group by observation path (an object
    // observed under two spellings shares each of them), keep groups with
    // more than one distinct file, by its identity and its digest: the
    // numbers of a container that ended go to the next one. An unpinned record carries its index as well:
    // no digest was proven, so each is distinct from everything,
    // including a second unpinned observation — unproven, never merged.
    let mut by_path: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, object) in objects.iter().enumerate() {
        let mut paths: Vec<&str> = object
            .observations
            .iter()
            .map(|observation| observation.path.as_str())
            .collect();
        paths.sort_unstable();
        paths.dedup();
        for path in paths {
            by_path.entry(path).or_default().push(index);
        }
    }
    for (path, members) in &by_path {
        if members.len() < 2 {
            continue;
        }
        let mut identities = BTreeSet::new();
        for &index in members {
            let object = &objects[index];
            identities.insert((
                object.identity,
                object.sha256.clone(),
                object.sha256.is_none().then_some(index),
            ));
        }
        if identities.len() < 2 {
            continue;
        }
        relationships.push(Relationship::SamePath {
            path: path.to_string(),
            members: members
                .iter()
                .map(|&index| {
                    let mut pids: Vec<u32> = objects[index]
                        .mappings
                        .iter()
                        .map(|(pid, _)| *pid)
                        .collect();
                    pids.sort_unstable();
                    pids.dedup();
                    RelationshipMember {
                        object: index,
                        sha256: objects[index].sha256.clone(),
                        pids,
                    }
                })
                .collect(),
        });
    }
    // Aliases across views: one pinned object observed under distinct
    // path spellings (the absorb merged them on proven identity).
    for (index, object) in objects.iter().enumerate() {
        let mut paths: Vec<&str> = object
            .observations
            .iter()
            .map(|observation| observation.path.as_str())
            .collect();
        paths.sort_unstable();
        paths.dedup();
        if paths.len() < 2 {
            continue;
        }
        let mut pids: Vec<u32> = object.mappings.iter().map(|(pid, _)| *pid).collect();
        pids.sort_unstable();
        pids.dedup();
        relationships.push(Relationship::Alias {
            object: index,
            sha256: object.sha256.clone(),
            paths: paths.into_iter().map(str::to_string).collect(),
            pids,
        });
    }
    relationships
}

/// The empty-machine explanation (D2): what was scanned, which caps hit,
/// and where to look next. Rendered in both text and JSON.
pub(in crate::inspect_system) fn empty_explanation(
    collection: &Collection,
    matched: usize,
    skipped: &[PidGap],
) -> String {
    let unreadable = collection.unreadable();
    let exited = collection
        .members
        .iter()
        .filter(|member| matches!(member.status, MemberStatus::Exited))
        .count();
    let not_selected = collection
        .enumerated
        .len()
        .saturating_sub(collection.selected.len());
    let mut parts = vec![format!(
        "deep-scanned {} of {} enumerated processes ({unreadable} unreadable, {exited} exited \
         before scan, {not_selected} past the {} scan cap, {matched} of them attributed by maps \
         identity)",
        collection.scanned(),
        collection.enumerated.len(),
        collection.cap,
    )];
    if collection.cap_hit {
        parts.push(format!(
            "the scan cap hit: only {} of {} processes were deep-scanned; re-run with \
             --max-scan-pids <n> to cover more",
            collection.selected.len(),
            collection.enumerated.len(),
        ));
    }
    if !skipped.is_empty() {
        parts.push(format!(
            "{} gap{} listed under skipped",
            skipped.len(),
            if skipped.len() == 1 { "" } else { "s" }
        ));
    }
    let denied = collection.members.iter().any(|member| {
        matches!(&member.status, MemberStatus::Unreadable { reason }
            if reason.contains("Permission denied") || reason.contains("not permitted"))
    }) || collection
        .scope_gaps
        .iter()
        .any(|gap| gap.reason.contains("Permission denied"));
    // Under confinement sudo cannot help: the fix is the observer profile,
    // not privilege. The named gap beside this explanation carries the label.
    if skipped
        .iter()
        .any(|gap| gap.subject == crate::process_access::CHECK_NAME)
    {
        parts.push(format!(
            "some processes could not be read (permission denied); their modules are unknown, \
             not absent - {}",
            crate::process_access::FIX
        ));
    } else if denied {
        parts.push(format!(
            "some processes could not be read (permission denied); their modules are unknown, \
             not absent - {}",
            crate::caps::Rights::current()
                .read_fix(&crate::caps::current_binary(), "inspect --system")
        ));
    }
    parts.push(
        "where next: load a PKCS#11 provider in a process, then re-run `p11scope inspect \
         --system`; `p11scope doctor` checks host readiness"
            .to_string(),
    );
    format!("No PKCS#11 modules discovered: {}", parts.join("; "))
}

/// The order of the objects in the catalog.
pub(in crate::inspect_system) fn sort_objects(objects: &mut [CatalogObject]) {
    #[expect(clippy::disallowed_fields, reason = "an order of the rows")]
    objects.sort_by(|left, right| {
        (
            &left.path,
            left.key.device.major,
            left.key.device.minor,
            left.key.inode,
            left.sha256.as_deref().unwrap_or(""),
        )
            .cmp(&(
                &right.path,
                right.key.device.major,
                right.key.device.minor,
                right.key.inode,
                right.sha256.as_deref().unwrap_or(""),
            ))
    });
}
