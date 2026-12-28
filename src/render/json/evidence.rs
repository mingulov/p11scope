//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/render/json.rs
//!
//! Versioned evidence envelope. Lives outside the parent ratchet
//! row; included via `mod`.

use super::{
    Evidence, exit_mappings_split_json, insert_exit_rescan_counts, static_hint_split_json,
};

pub(crate) fn versioned_evidence(ev: &Evidence) -> serde_json::Value {
    let mut evidence = serde_json::to_value(ev).expect("Evidence serializes");
    let object = evidence.as_object_mut().expect("Evidence is an object");
    object.insert(
        "interface_selection".into(),
        serde_json::to_value(&ev.interface_selection).expect("selection evidence serializes"),
    );
    object.insert(
        "attach_mechanisms".into(),
        serde_json::json!(ev.attach_mechanisms),
    );
    object.insert(
        "attach_backend".into(),
        serde_json::to_value(&ev.attach_backend).expect("attach backend evidence serializes"),
    );
    insert_engine_evidence(object, ev);
    evidence
}

/// What the engine counts beside the serialized fields, the same in the
/// profile and the metrics evidence.
pub(super) fn insert_engine_evidence(
    object: &mut serde_json::Map<String, serde_json::Value>,
    ev: &Evidence,
) {
    object.insert("unseen_programs".into(), ev.unseen.json());
    object.insert(
        "pid_descendant_gaps".into(),
        ev.pid_descendant_gaps().into(),
    );
    object.insert("pid_descendant_gaps_admitted".into(), ev.read_late.into());
    insert_exit_rescan_counts(object, ev);
    object.insert(
        "member_stop_attached".into(),
        ev.member_stop_attached.into(),
    );
    object.insert(
        "member_stop_unattached".into(),
        ev.member_stop_unattached.into(),
    );
    object.insert("multi_rebuild_gaps".into(), ev.multi_rebuild_gaps.into());
    object.insert(
        "learned_staged_files".into(),
        ev.learned_staged_files.into(),
    );
    object.insert("learned_event_loss".into(), ev.learned_event_loss.into());
    object.insert("learned_cap_skipped".into(), ev.learned_cap_skipped.into());
    object.insert("learned_proof_gaps".into(), ev.learned_proof_gaps.into());
    // 6.14 Option B: present if and only if extensive mode armed. The
    // label and scope ride every publication (Row C); the counts never
    // feed shares, verdicts, or completeness.
    if let Some(hints) = ev.gap_exe_hints {
        object.insert("gap_exe_hints".into(), static_hint_split_json(&hints));
    }
    // 7.10b: the PID target-exec split rides the same shape. Present
    // if and only if the PID consumer armed; absent, never null,
    // otherwise. The counts never feed shares, verdicts, or
    // completeness.
    if let Some(hints) = ev.target_exec_hints {
        object.insert("target_exec_hints".into(), static_hint_split_json(&hints));
    }
    // 6.14 Option A: present if and only if extensive mode armed. A
    // kernel exit-time observation, not a hint: no label or scope
    // rides it, only the two counts, which never feed shares,
    // verdicts, or completeness.
    if let Some(split) = ev.discovery.gap_exit_mappings {
        object.insert("gap_exit_mappings".into(), exit_mappings_split_json(&split));
    }
}
