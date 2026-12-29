//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the user is told about hooks that could not be set.

use super::*;
use std::collections::BTreeMap;

/// Prints every attach failure — shared by `profile` and `trace`, which
/// each attach the same way. A capture that attached at least one probe
/// still gets each per-slot failure printed (it is real evidence of a
/// PARTIAL capture, kept as-is). But when literally nothing attached,
/// N copies of the same generic per-slot line leave the operator to
/// work out on their own that this means "the environment can't do BPF
/// attach at all" — so that case also gets one synthesized, actionable
/// summary line naming the likely causes, not just a wall of identical
/// failures. This is in addition to `Session::start`'s own hint (fired
/// only when the *earlier* map-creation/program-load stage fails
/// outright); this one covers the case where that stage succeeds but
/// every individual uprobe attach is refused (e.g. `perf_event_open`
/// blocked by `perf_event_paranoid`).
pub(super) fn report_attach_failures(session: &Session, plan: &crate::plan::AttachPlan) {
    let library_of = |slot| {
        let slot = plan.slots.iter().find(|it| it.index == slot)?;
        Some(slot.object_path.as_str())
    };
    for line in attach_failure_lines(session.attach_failures(), library_of) {
        emit_capture_diagnostic(&line);
    }
    for kept in session.kept_hooks().values() {
        emit_capture_diagnostic(&format!("p11scope: {}", render::escape_controls(kept)));
    }
    if session.attached_probes() == 0
        && let Some((_, first)) = session.attach_failures().first()
    {
        emit_capture_diagnostic(&format_total_attach_refusal(
            session.attach_failures().len(),
            session.attached_probes() + session.attach_failures().len(),
            first,
        ));
    }
}

/// One line for each failure, but one for all functions of a library whose file
/// cannot be linked.
pub(super) fn attach_failure_lines<'a>(
    failures: &[(u32, String)],
    library_of: impl Fn(u32) -> Option<&'a str>,
) -> Vec<String> {
    let unsafe_to_link = scopekit_uprobe_multi::UnsafeToClose.to_string();
    let mut lines = Vec::new();
    let mut refused: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
    for (slot, message) in failures {
        match library_of(*slot).filter(|_| message.contains(&unsafe_to_link)) {
            Some(library) => drop(refused.entry(library).or_default().insert(*slot)),
            None => lines.push(format_attach_failure(*slot, message)),
        }
    }
    lines.extend(refused.into_iter().map(|(library, slots)| {
        let library = render::escape_controls(library);
        let count = slots.len();
        format!("attach failed ({count} functions of {library}): {unsafe_to_link}")
    }));
    lines
}

/// The per-slot attach diagnostic. The failure message embeds the module's
/// `/proc/<pid>/maps` filename (attach.rs builds it from `slot.object_path`),
/// which the target controls, so this terminal boundary escapes control bytes
/// — and the stored `attach_failures` evidence keeps the same escaped form.
pub(super) fn format_attach_failure(slot: u32, message: &str) -> String {
    format!(
        "attach failed (slot {slot}): {}",
        render::escape_controls(message)
    )
}
