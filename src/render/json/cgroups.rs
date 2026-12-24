//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render/json.rs

use super::*;

pub(in crate::render) fn templates_out(state: &crate::semantics::State) -> Vec<TemplateOut> {
    state
        .templates()
        .values()
        .map(|t| TemplateOut {
            names: t.names.clone(),
            aliased: t.aliased,
            role: t.role,
            requested: true,
            attr_types: t
                .attr_types
                .iter()
                .map(|&ty| AttrTypeOut {
                    attr_type: ty,
                    attr_type_hex: format!("0x{ty:x}"),
                })
                .collect(),
            policy_booleans: PolicyBooleansOut {
                observed_true: POLICY_BOOL_NAMES
                    .iter()
                    .filter(|(bit, _)| t.bools_true & bit != 0)
                    .map(|(_, name)| *name)
                    .collect(),
                observed_false: POLICY_BOOL_NAMES
                    .iter()
                    .filter(|(bit, _)| t.bools_false & bit != 0)
                    .map(|(_, name)| *name)
                    .collect(),
            },
            truncated: t.truncated,
        })
        .collect()
}

#[derive(Serialize)]
pub(in crate::render) struct SessionsOut {
    pub(in crate::render) opened: u64,
    pub(in crate::render) inherited: u64,
    pub(in crate::render) closed: u64,
    pub(in crate::render) async_opened: u64,
    pub(in crate::render) peak_concurrent: u64,
    /// `opened + inherited - closed`: tracked arithmetic balance at capture end.
    pub(in crate::render) balance: u64,
}

/// One mechanism id's calls/errors, scoped to one cgroup —
/// `semantics::MechCallStat` rendered.
#[derive(Serialize)]
pub(in crate::render) struct CgroupMechOut {
    pub(in crate::render) mechanism: u64,
    pub(in crate::render) mechanism_hex: String,
    /// The `CKM_*` name when the id is a known standard or listed
    /// vendor mechanism, else null — never guessed. Same meaning as
    /// the top-level rows' `name`.
    pub(in crate::render) name: Option<&'static str>,
    /// The BPF return path found this id in `MECH_SHAPE` (registry
    /// membership). `false` marks an unregistered publication:
    /// numeric id plus call/error counts only, never decoded — the
    /// same flag as the top-level `mechanisms[]` rows, independent of
    /// the display-only name above.
    pub(in crate::render) registered: bool,
    /// Attribution basis for this cgroup's observations of the id,
    /// with the root-row rule: `"standard_layout"` when every
    /// observation in this cgroup came through a standard-layout
    /// slot, `"manifest"` when a confirmed slot contributed here.
    pub(in crate::render) attribution_basis: &'static str,
    pub(in crate::render) calls: u64,
    pub(in crate::render) errors: u64,
}

/// One `cgroup_id`'s breakdown — `semantics::CgroupStat` rendered. Exists
/// so one node-wide attach over a cgroup shared by several containers/pods
/// (e.g. two sharing one overlay2 image layer, hence one inode) can still
/// be split back out per container: see `docs/schema/observed-profile-v2.md`
/// and `docs/privacy/allowlist-v1.md`'s `cgroup_id` entry.
#[derive(Serialize)]
pub(in crate::render) struct CgroupOut {
    /// The raw kernel cgroup id — a directory inode number, not a
    /// sensitive value (see the allowlist doc). Verbatim, so a consumer
    /// can cross-reference it against its own container/pod inventory.
    pub(in crate::render) cgroup_id: u64,
    /// Best-effort label resolved by matching `cgroup_id` against
    /// `/sys/fs/cgroup` directory inodes at report time (`scope::label`).
    /// `null` when it cannot be resolved — e.g. the cgroup was already
    /// removed by report time (container exited mid-capture). Absent is
    /// fine; this never guesses, so a present label is always trustworthy.
    pub(in crate::render) label: Option<String>,
    /// Plain workload label parsed from the resolved path
    /// ([`crate::caller_metadata::workload_label_for_cgroup_path`]):
    /// pod UID + container id, lone container id, systemd unit, or the
    /// raw path for unknown shapes. `null` exactly when `label` is.
    pub(in crate::render) workload: Option<String>,
    /// Every event observed with this `cgroup_id`, regardless of kind.
    pub(in crate::render) calls: u64,
    pub(in crate::render) errors: u64,
    /// Calls counted for events whose process missed admission (including
    /// a zero identity cookie, a zero pid, a stale exec generation, a full
    /// history registry, or a closed generation): a subset of `calls`
    /// above, grouped per pod/unit in `-v` text.
    pub(in crate::render) unadmitted: u64,
    /// The subset of `calls` a mechanism could be attributed to.
    pub(in crate::render) mechanisms: Vec<CgroupMechOut>,
}

pub(in crate::render) fn cgroups_out(state: &crate::semantics::State) -> Vec<CgroupOut> {
    cgroups_out_with_live_root(state, std::path::Path::new("/sys/fs/cgroup"))
}

/// [`cgroups_out`] against an explicit live root: the test seam. The
/// live walk runs under `live_root`, so fixture cgroups resolve
/// without touching the host's `/sys/fs/cgroup`.
pub(in crate::render) fn cgroups_out_with_live_root(
    state: &crate::semantics::State,
    live_root: &std::path::Path,
) -> Vec<CgroupOut> {
    state
        .cgroups()
        .iter()
        .map(|(&cgroup_id, c)| {
            // Live first (current truth), retained fallback (exited
            // pods under churn); never a guess either way.
            let label = crate::scope::label(live_root, cgroup_id)
                .or_else(|| state.retained_cgroup_path(cgroup_id));
            let workload = label
                .as_deref()
                .map(crate::caller_metadata::workload_label_for_cgroup_path);
            CgroupOut {
                cgroup_id,
                label,
                workload,
                calls: c.calls,
                errors: c.errors,
                unadmitted: c.unadmitted,
                mechanisms: c
                    .mechanisms
                    .iter()
                    .map(|(&mechanism, m)| CgroupMechOut {
                        mechanism,
                        mechanism_hex: format!("0x{mechanism:x}"),
                        name: mechanism_name(mechanism),
                        registered: !m.unregistered,
                        attribution_basis: if m.attributed_standard_layout
                            && !m.attributed_confirmed
                        {
                            "standard_layout"
                        } else {
                            "manifest"
                        },
                        calls: m.calls,
                        errors: m.errors,
                    })
                    .collect(),
            }
        })
        .collect()
}

/// `-v` per-cgroup section for the final profile frame: one row per
/// cgroup with its workload label and counts, unknown paths degraded
/// to their numeric id, and kernel-dropped completions named as
/// unattributable. Empty when the state holds no cgroup rows.
/// Renders from the same rows the JSON report carries, so text and
/// JSON cannot drift.
pub(crate) fn cgroup_verbose_section(
    state: &crate::semantics::State,
    ev: &Evidence,
    passed_on: Option<&str>,
) -> String {
    cgroup_verbose_section_with_live_root(
        state,
        ev,
        passed_on,
        std::path::Path::new("/sys/fs/cgroup"),
    )
}

/// [`cgroup_verbose_section`] against an explicit live root: the test
/// seam. Fixture cgroups resolve without touching the host's
/// `/sys/fs/cgroup`, so a fixture inode can never collide with a live
/// host cgroup id.
pub(in crate::render) fn cgroup_verbose_section_with_live_root(
    state: &crate::semantics::State,
    ev: &Evidence,
    passed_on: Option<&str>,
    live_root: &std::path::Path,
) -> String {
    let rows = cgroups_out_with_live_root(state, live_root);
    if rows.is_empty() {
        return String::new();
    }
    let mut out = format!("Cgroups ({}):\n", rows.len());
    let mut missed = 0u64;
    for row in rows {
        missed = missed.saturating_add(row.unadmitted);
        let name = row
            .workload
            .unwrap_or_else(|| format!("cgroup {} (unknown)", row.cgroup_id));
        let mut line = format!(
            "  {}: {} calls, {} errors",
            escape_controls(&name),
            row.calls,
            row.errors
        );
        if row.unadmitted > 0 {
            line.push_str(&format!(", {} unadmitted", row.unadmitted));
        }
        out.push_str(&line);
        out.push('\n');
    }
    if let Some(sentence) = passed_on {
        out.push_str(&format!("  {sentence}\n"));
    }
    if missed > 0 || ev.semantic_capture_failures > 0 || ev.kernel_control.identity_unavailable > 0
    {
        out.push_str(&format!(
            "  ({} calls above missed process admission; {} semantic capture failures, {} kernel identity refusals; dropped calls carry no per-pod data)\n",
            missed, ev.semantic_capture_failures, ev.kernel_control.identity_unavailable
        ));
    }
    out
}
