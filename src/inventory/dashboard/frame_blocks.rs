//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/dashboard.rs

use super::*;

/// Render the visible edge window as whole edge blocks: `^ +K more
/// above` when scrolled, then blocks, then `v +M more below` when the
/// room runs out. Every block carries full exact state labels (items
/// wrap on ` | ` boundaries, never mid-label); summary expandable
/// detail shaves to the remaining room via [`fit_edge_block`], so a
/// short viewport narrows detail — always with explicit markers —
/// instead of rejecting whole edges. The evidence page renders the
/// compact counter blocks instead (shaved summary facts stay
/// reachable there).
/// Returns the window lines plus the count of edge blocks actually
/// emitted (the header range derives from this count, never from
/// re-parsing rendered text).
pub(super) fn render_edge_window(
    presentation: &Presentation,
    width: usize,
    room: usize,
    scroll: usize,
    evidence: bool,
    selected: Option<PromotionPair>,
) -> (Vec<String>, usize) {
    let total = presentation.edges.len();
    let mut lines = Vec::new();
    if total == 0 {
        lines.push(truncate_cell("(no edges captured)", width));
        return (lines, 0);
    }
    let above = scroll.min(total);
    if above > 0 {
        lines.push(truncate_cell(&format!("^ +{above} more above"), width));
    }
    let mut shown = 0;
    for edge in presentation.edges.iter().skip(scroll) {
        let remaining_after = total - scroll - shown - 1;
        // Reserve one line for the `more below` marker when edges
        // remain after this block.
        let reserve = usize::from(remaining_after > 0);
        let budget = room.saturating_sub(lines.len() + reserve);
        let marked =
            selected.is_some_and(|pair| pair == PromotionPair::new(edge.caller.0, edge.module.0));
        let block = if evidence {
            fit_evidence_block(presentation, edge, width, budget, marked)
        } else {
            fit_edge_block(presentation, edge, width, budget, marked)
        };
        let Some(block) = block else {
            break;
        };
        shown += 1;
        lines.extend(block);
    }
    if shown == 0 {
        // Nothing fits at this scroll position (tight room, tall
        // minimal blocks): say so honestly instead of showing bare
        // markers under a range that claims an edge. The footer keeps
        // the scroll position, so this line can never strand a reader.
        return (
            vec![truncate_cell(
                "(no edges fit here; scroll or enlarge the terminal)",
                width,
            )],
            0,
        );
    }
    let hidden_below = total.saturating_sub(scroll + shown);
    if hidden_below > 0 {
        // The reservation above guarantees this fits.
        if lines.len() < room {
            lines.push(truncate_cell(
                &format!("v +{hidden_below} more below (scroll down)"),
                width,
            ));
        }
    }
    (lines, shown)
}

/// Render the visible gaps window as whole gap blocks over the
/// coverage ledger: every gap in presentation order with its
/// caller/module attribution. Same packing and honesty rules as
/// [`render_edge_window`]: directional markers, whole blocks only,
/// and an honest line when nothing fits or no gap exists — except
/// the FIRST visible record, which pages within itself (F6d): when
/// its wrapped block exceeds the budget, or the state holds a
/// within-record offset, the window shows the head (or an explicit
/// continuation head) plus a body slice with an explicit
/// continuation marker, consuming the window for that frame. Tall
/// records thus span frames instead of vanishing behind "no gaps
/// fit", and every line stays reachable by repeated Down.
pub(super) fn render_gap_window(
    presentation: &Presentation,
    width: usize,
    room: usize,
    scroll: usize,
    gap_line: usize,
) -> (Vec<String>, usize) {
    let total = presentation.gaps.len();
    let mut lines = Vec::new();
    if total == 0 {
        lines.push(truncate_cell("(no coverage gaps)", width));
        return (lines, 0);
    }
    let above = scroll.min(total);
    if above > 0 {
        lines.push(truncate_cell(&format!("^ +{above} more above"), width));
    }
    let mut shown = 0;
    let mut first = true;
    for (index, gap) in presentation.gaps.iter().enumerate().skip(scroll) {
        let remaining_after = total - scroll - shown - 1;
        // Reserve one line for the `more below` marker when gaps
        // remain after this block.
        let reserve = usize::from(remaining_after > 0);
        let budget = room.saturating_sub(lines.len() + reserve);
        if first {
            first = false;
            // A paged record consumes the window: the next frame (or
            // the next record) comes from scrolling. Only a record
            // shown whole lets later records pack behind it.
            match render_first_gap_record(&mut lines, gap, index, total, width, budget, gap_line) {
                FirstGapOutcome::Whole => {
                    shown += 1;
                }
                FirstGapOutcome::Paged => {
                    shown += 1;
                    break;
                }
                FirstGapOutcome::Unshown => break,
            }
            continue;
        }
        let Some(block) = fit_gap_block(gap, index, total, width, budget) else {
            break;
        };
        shown += 1;
        lines.extend(block);
    }
    if shown == 0 {
        return (
            vec![truncate_cell(
                "(no gaps fit here; scroll or enlarge the terminal)",
                width,
            )],
            0,
        );
    }
    let hidden_below = total.saturating_sub(scroll + shown);
    if hidden_below > 0 {
        // The reservation above guarantees this fits.
        if lines.len() < room {
            lines.push(truncate_cell(
                &format!("v +{hidden_below} more below (scroll down)"),
                width,
            ));
        }
    }
    (lines, shown)
}

/// Render one edge's block within `budget` rows, shaving expandable
/// detail until it fits: mechanism rows shrink 8→0 first (the longest,
/// least dense rows), then evidence hides, then gaps hide — each
/// stage with explicit markers. Secondary identity yields last to the
/// evidence page. `None` when even the established minimal block
/// (identity, states, counts, operations, markers) exceeds the budget;
/// the window then stops honestly instead of cropping a block.
/// The full-detail stage renders first, so roomy viewports pay
/// exactly one render; only tight rooms walk the shave stages.
pub(super) fn fit_edge_block(
    presentation: &Presentation,
    edge: &crate::inventory_present::EdgeView,
    width: usize,
    budget: usize,
    selected: bool,
) -> Option<Vec<String>> {
    // Every fit stage sees the same immutable facts. Resolve/collect them
    // once; tighter layouts only change how much of them is displayed.
    let context = EdgeRenderContext {
        children: presentation.semantic_children(edge.caller, edge.module),
        riding_gaps: riding_gaps(presentation, edge),
    };
    let full = BlockBudget {
        instance_rows: DASHBOARD_MAX_INSTANCES,
        mech_rows: DASHBOARD_MAX_MECHS,
        show_evidence: true,
        show_gaps: true,
        show_identity: true,
    };
    let block = render_edge_block(presentation, edge, &context, width, full, selected);
    if block.len() <= budget {
        return Some(block);
    }
    for mech_rows in (0..DASHBOARD_MAX_MECHS).rev() {
        let stage = BlockBudget {
            instance_rows: DASHBOARD_MAX_INSTANCES,
            mech_rows,
            show_evidence: true,
            show_gaps: true,
            show_identity: true,
        };
        let block = render_edge_block(presentation, edge, &context, width, stage, selected);
        if block.len() <= budget {
            return Some(block);
        }
    }
    for (show_evidence, show_gaps) in [(false, true), (false, false)] {
        let stage = BlockBudget {
            instance_rows: DASHBOARD_MAX_INSTANCES,
            mech_rows: 0,
            show_evidence,
            show_gaps,
            show_identity: true,
        };
        let block = render_edge_block(presentation, edge, &context, width, stage, selected);
        if block.len() <= budget {
            return Some(block);
        }
    }
    // New secondary identity details must not increase the established
    // minimum whole-edge summary block. They remain on the evidence page.
    for instance_rows in (0..=DASHBOARD_MAX_INSTANCES).rev() {
        let compact = BlockBudget {
            instance_rows,
            mech_rows: 0,
            show_evidence: false,
            show_gaps: false,
            show_identity: false,
        };
        let block = render_edge_block(presentation, edge, &context, width, compact, selected);
        if block.len() <= budget {
            return Some(block);
        }
    }
    None
}

/// Dashboard mechanism facts: the count plus one item per mechanism
/// (bounded by the block budget — full detail shows
/// [`DASHBOARD_MAX_MECHS`], tight rooms shave toward zero — with an
/// explicit `+N more mechs` marker past the shown rows: bounded,
/// never silent). Each shown mech mirrors its snapshot segment —
/// verbatim id, name, operation categories, counts, recency,
/// provenance — so every dashboard edge's facts compare against its
/// JSON edge (F6/C1).
pub(crate) const DASHBOARD_MAX_MECHS: usize = 8;
pub(super) const DASHBOARD_MAX_INSTANCES: usize = 8;

pub(super) fn semantic_mech_items(
    mechanisms: &[crate::inventory_present::MechanismView],
    mech_rows: usize,
) -> Vec<String> {
    let mut items = vec![if mechanisms.is_empty() {
        "mechs 0: none".to_string()
    } else {
        format!("mechs {}", mechanisms.len())
    }];
    for mech in mechanisms.iter().take(mech_rows) {
        let id = match mech.name {
            Some(name) => format!("{name}/0x{:x}", mech.id),
            None => crate::mechanism_names::mechanism_label(mech.id),
        };
        let by = escape_controls(&mech.functions.join(",")).into_owned();
        let rv = mech
            .returns
            .iter()
            .map(|&rv| crate::semantics_edge::rv_label(rv))
            .collect::<Vec<_>>()
            .join(",");
        items.push(format!(
            "mech [{id} {} calls={} errors={} last={} by=[{by}] rv=[{rv}]{}]",
            mech.operations.join(","),
            mech.calls,
            mech.errors,
            mech.last_seen_ns,
            if mech.truncated { " truncated" } else { "" },
        ));
    }
    let hidden = mechanisms.len().saturating_sub(mech_rows);
    if hidden > 0 {
        items.push(format!("+{hidden} more mechs"));
    }
    items
}

/// The nine operation-evidence counters as compact `ev {short}={n}`
/// items — one item per counter so narrow viewports wrap instead of
/// truncating. Short keys (legend; full JSON key → dashboard key):
/// `state_reconciliations` → `reconc`,
/// `session_cancel_ambiguities` → `cancel_amb`,
/// `session_cancel_unknown_flags` → `cancel_flags`,
/// `operation_state_imports` → `op_imports`,
/// `auth_state_ambiguities` → `auth_amb`,
/// `semantic_capture_failures` → `cap_fail`,
/// `async_duplicates` → `async_dup`,
/// `async_evictions` → `async_evict`,
/// `unmatched_closes` → `unmatch_close`.
pub(super) fn evidence_items(operations: &crate::inventory_present::OperationsView) -> Vec<String> {
    let evidence = operations.evidence;
    [
        ("reconc", evidence.state_reconciliations),
        ("cancel_amb", evidence.session_cancel_ambiguities),
        ("cancel_flags", evidence.session_cancel_unknown_flags),
        ("op_imports", evidence.operation_state_imports),
        ("auth_amb", evidence.auth_state_ambiguities),
        ("cap_fail", evidence.semantic_capture_failures),
        ("async_dup", evidence.async_duplicates),
        ("async_evict", evidence.async_evictions),
        ("unmatch_close", evidence.unmatched_closes),
    ]
    .iter()
    .map(|(short, value)| format!("ev {short}={value}"))
    .collect()
}

/// Gaps that name this edge: global gaps (no caller/module) ride
/// every block, caller gaps ride their caller's blocks, and
/// module-qualified gaps ride exactly their edge. Coverage holes are
/// edge-relevant regardless of semantic state, so unknown edges show
/// them too — the bare semantic label stays bare; gaps are coverage
/// rows, not semantic detail.
pub(super) fn riding_gaps<'a>(
    presentation: &'a Presentation,
    edge: &crate::inventory_present::EdgeView,
) -> Vec<&'a crate::inventory_present::GapView> {
    presentation
        .gaps
        .iter()
        .filter(|gap| {
            gap.caller.is_none_or(|caller| caller == edge.caller)
                && gap.module.is_none_or(|module| module == edge.module)
        })
        .collect()
}

/// One gap as its snapshot line verbatim (`gap [{subject}] {reason}`
/// plus the budget clause when the gap records a refusal, or the
/// `(N times)` count when merged re-arms share one row),
/// control-escaped for the terminal.
pub(super) fn gap_item(gap: &crate::inventory_present::GapView) -> String {
    let subject = escape_controls(&gap.subject);
    let reason = escape_controls(&gap.reason);
    // Like the snapshot text: a merged re-arm row shows its count.
    let merged_rearms =
        gap.subject == crate::inventory_semantics::RUNNING_REARM_SUBJECT && gap.repeats > 1;
    match gap.budget {
        Some(refusal) => format!(
            "gap [{subject}] {reason} (budget {}: limit {}, requested {})",
            refusal.resource, refusal.limit, refusal.requested,
        ),
        None if merged_rearms => format!("gap [{subject}] {reason} ({} times)", gap.repeats),
        None => format!("gap [{subject}] {reason}"),
    }
}

/// Reserve the physical reference before truncating its independent label.
pub(super) fn identity_cell(prefix: &str, label: &str, id: &str, width: usize) -> String {
    let suffix = format!(" [{id}]");
    let label_width = width.saturating_sub(suffix.width());
    let text = truncate_cell(&format!("{prefix}{label}"), label_width);
    truncate_cell(&format!("{text}{suffix}"), width)
}

/// Reserve the `module ` prefix and the physical reference, then
/// tail-truncate only the provider path: the row keeps its kind, its
/// full file name whenever the width allows it, and its id. The
/// `[dev major:minor ino inode]` / container-origin suffix (`extra`,
/// from [`crate::inventory_present::module_display_parts`]) is kept only
/// when it fits alongside the (possibly truncated) path; rows stay
/// distinct via `[id]` and unbounded snapshots/JSON keep the full label.
pub(super) fn identity_path_cell(
    prefix: &str,
    path: &str,
    extra: &str,
    id: &str,
    width: usize,
) -> String {
    let suffix = format!(" [{id}]");
    let label_width = width
        .saturating_sub(suffix.width())
        .saturating_sub(prefix.width());
    let candidate = if path.width() <= label_width {
        path.to_string()
    } else {
        truncate_path_tail(path, label_width)
    };
    let text = if candidate.width() + extra.width() <= label_width {
        format!("{candidate}{extra}")
    } else {
        candidate
    };
    truncate_cell(&format!("{prefix}{text}{suffix}"), width)
}

/// Independently budget the application and module around the arrow.
/// A selected edge (the promotion cursor) takes a `> ` marker, budgeted
/// from the same width so marked and unmarked lines share the layout.
/// Unselected lines render exactly as before.
pub(super) fn edge_identity_line(
    presentation: &Presentation,
    edge: &crate::inventory_present::EdgeView,
    width: usize,
    selected: bool,
) -> String {
    let marker = if selected { "> " } else { "" };
    let separator = " -> ";
    let available = width
        .saturating_sub(separator.width())
        .saturating_sub(marker.width());
    let app_width = available / 2;
    let module_width = available - app_width;
    let app = identity_cell(
        "",
        &crate::inventory_present::application_label(presentation, edge.caller),
        &edge.caller.label(),
        app_width,
    );
    let (module_path, module_extra) =
        crate::inventory_present::module_display_parts(presentation, edge.module);
    let module = identity_path_cell(
        "",
        &module_path,
        &module_extra,
        &edge.module.label(),
        module_width,
    );
    truncate_cell(&format!("{marker}{app}{separator}{module}"), width)
}

/// Retained identity details only; a dangling ID never borrows a current PID.
pub(super) fn secondary_identity_items(
    presentation: &Presentation,
    edge: &crate::inventory_present::EdgeView,
) -> Vec<String> {
    let Ok(index) = presentation
        .callers
        .binary_search_by_key(&edge.caller, |caller| caller.id)
    else {
        return Vec::new();
    };
    let caller = &presentation.callers[index];
    let mut items = vec![format!(
        "pid {} incarnation {}",
        caller.pid, caller.incarnation
    )];
    if let Some(lifecycle) = crate::inventory_present::caller_lifecycle_label(caller) {
        items.push(lifecycle.into());
    }
    if let Some(metadata) = presentation.caller_metadata.metadata(caller.id) {
        items.push(crate::caller_metadata::consumer::detail(
            metadata,
            presentation.ended_ns,
        ));
    }
    items
}

/// Greedy wrap on item boundaries; no item is split mid-label.
/// Overlong single items truncate with the cell marker (gap text
/// that must survive whole uses [`wrap_words`] on the gaps page).
pub(super) fn wrap_items(width: usize, items: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::from("  ");
    for item in items {
        let piece = if current.len() > 2 {
            format!(" | {item}")
        } else {
            item.clone()
        };
        if current.width() + piece.width() <= width {
            current.push_str(&piece);
        } else {
            if current.len() > 2 {
                lines.push(truncate_cell(&current, width));
            }
            current = format!("  {item}");
            if current.width() > width {
                lines.push(truncate_cell(&current, width));
                current = String::from("  ");
            }
        }
    }
    if current.len() > 2 {
        lines.push(truncate_cell(&current, width));
    }
    lines
}

/// Immutable lookups shared by every fit attempt for one physical edge.
pub(super) struct EdgeRenderContext<'a> {
    pub(super) children: crate::inventory_present::SemanticChildren<'a>,
    pub(super) riding_gaps: Vec<&'a crate::inventory_present::GapView>,
}
