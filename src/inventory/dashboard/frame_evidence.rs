//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/dashboard.rs

use super::*;

/// One edge as an identity line plus wrapped exact state items.
/// Item order is stable: base states, mechanism facts, evidence
/// counters, riding gaps, operation aggregates, active machines.
/// Expandable detail (mech rows, evidence, gaps) follows `budget`;
/// hidden detail counts itself in a marker in the same slot its rows
/// would occupy, so shaved blocks pack like full ones.
pub(super) fn render_edge_block(
    presentation: &Presentation,
    edge: &crate::inventory_present::EdgeView,
    context: &EdgeRenderContext<'_>,
    width: usize,
    budget: BlockBudget,
    selected: bool,
) -> Vec<String> {
    let mut lines = vec![edge_identity_line(presentation, edge, width, selected)];
    let mut items = vec![
        format!("mapping {}", edge.mapping.label()),
        format!("presence {}", edge.presence.label()),
        format!("capture {}", edge.capture.label()),
        format!("activity {}", edge.activity.label()),
        // `?` where the count is not a fact; the full coverage label
        // (state, instant, reason) is on the evidence page, so the
        // summary block keeps its 80x14 fit.
        format!(
            "entries {}",
            crate::inventory_present::entries_display(edge)
        ),
        format!("semantics {}", edge.semantics.label),
    ];
    if let Some(operations) = edge.semantics.operations.as_ref() {
        items.extend(semantic_mech_items(
            &edge.semantics.mechanisms,
            budget.mech_rows,
            presentation.ended_ns,
        ));
        let evidence = evidence_items(operations);
        if budget.show_evidence {
            items.extend(evidence);
        } else {
            items.push(format!("evidence +{} hidden", evidence.len()));
        }
    }
    let riding = &context.riding_gaps;
    if budget.show_gaps {
        items.extend(
            riding
                .iter()
                .map(|gap| crate::inventory_present::gap_text_line(gap)),
        );
    } else if !riding.is_empty() {
        items.push(format!("gaps +{} hidden", riding.len()));
    }
    if let Some(operations) = edge.semantics.operations.as_ref() {
        // Two items (not one long line) so 80-column viewports wrap
        // instead of truncating; each label names its own counter.
        items.push(format!(
            "ops calls={} started={} completed={} cancelled={}",
            operations.calls, operations.started, operations.completed, operations.cancelled,
        ));
        items.push(format!(
            "ops failed={} unknown={} orphans={} dropped={} last={} ago",
            operations.failed,
            operations.unknown,
            operations.orphans,
            operations.dropped,
            crate::inventory_present::age(operations.last_seen_ns, presentation.ended_ns),
        ));
        let active = if operations.active.is_empty() {
            "active none".to_string()
        } else {
            format!(
                "active {}",
                operations
                    .active
                    .iter()
                    .map(|op| format!("{}:{}x{}", op.category, op.state, op.count))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        items.push(active);
    }
    if budget.show_identity {
        items.extend(secondary_identity_items(presentation, edge));
    }
    lines.extend(wrap_items(width, &items));
    for child in context.children.clone().take(budget.instance_rows) {
        let instance = child.instance;
        let child = child.semantic;
        let mut items = vec![
            format!(
                "instance {} {}",
                child.instance.label(),
                instance.state.label()
            ),
            format!(
                "api_returns={}{}",
                child
                    .api_returns
                    .map_or_else(|| "unknown".into(), |n| n.to_string()),
                if child.saturated { " (saturated)" } else { "" }
            ),
            format!("historical_only_returns={}", child.historical_only_returns),
            format!("semantics {}", child.semantics.label),
            format!("coverage lossy={}", child.lossy),
        ];
        items.extend(
            child
                .reasons
                .iter()
                .map(|reason| format!("reason {reason}")),
        );
        if let Some(ops) = &child.semantics.operations {
            items.extend(semantic_mech_items(
                &child.semantics.mechanisms,
                budget.mech_rows,
                presentation.ended_ns,
            ));
            items.push(format!(
                "ops calls={} started={} completed={} cancelled={}",
                ops.calls, ops.started, ops.completed, ops.cancelled
            ));
            items.push(format!(
                "ops failed={} unknown={} orphans={} dropped={}",
                ops.failed, ops.unknown, ops.orphans, ops.dropped
            ));
            items.push(format!(
                "active {}",
                if ops.active.is_empty() {
                    "none".into()
                } else {
                    ops.active
                        .iter()
                        .map(|op| format!("{}:{}x{}", op.category, op.state, op.count))
                        .collect::<Vec<_>>()
                        .join(",")
                }
            ));
            if budget.show_evidence {
                items.extend(evidence_items(ops));
            } else {
                items.push(format!("evidence +{} hidden", evidence_items(ops).len()));
            }
        }
        lines.extend(wrap_items(width, &items));
    }
    let hidden = context.children.len().saturating_sub(budget.instance_rows);
    if hidden > 0 {
        lines.extend(wrap_items(width, &[format!("instances +{hidden} hidden")]));
    }
    lines
}

/// One edge's evidence block: the identity line, the edge's usage
/// coverage (state, instant, reason — the summary page shows only the
/// compact `entries` form), plus all nine operation-evidence counters
/// (or the bare semantic label when the edge holds no operations).
/// Operation aggregates stay on the summary page, which already shows
/// them at 80x14 — this page answers the counters alone, so its blocks
/// fit tight rooms.
pub(super) fn render_evidence_block(
    presentation: &Presentation,
    edge: &crate::inventory_present::EdgeView,
    width: usize,
    selected: bool,
) -> Vec<String> {
    let mut lines = vec![edge_identity_line(presentation, edge, width, selected)];
    let mut items = vec![coverage_item(presentation, edge)];
    match edge.semantics.operations.as_ref() {
        Some(operations) => items.extend(evidence_items(operations)),
        None => items.push(format!("semantics {}", edge.semantics.label)),
    }
    items.extend(secondary_identity_items(presentation, edge));
    lines.extend(wrap_items(width, &items));
    lines
}

/// The edge's coverage item (`coverage <label>`), control-escaped: a
/// loss reason may carry producer text.
pub(crate) fn coverage_item(
    presentation: &crate::inventory_present::Presentation,
    edge: &crate::inventory_present::EdgeView,
) -> String {
    format!(
        "coverage {}",
        escape_controls(&crate::inventory_present::coverage_label_for_edge_at(
            edge,
            presentation.ended_ns
        ))
    )
}

/// One evidence block within `budget` rows, or `None` when even the
/// compact block exceeds it (the window then stops honestly instead
/// of cropping a block).
pub(super) fn fit_evidence_block(
    presentation: &Presentation,
    edge: &crate::inventory_present::EdgeView,
    width: usize,
    budget: usize,
    selected: bool,
) -> Option<Vec<String>> {
    let block = render_evidence_block(presentation, edge, width, selected);
    (block.len() <= budget).then_some(block)
}

/// Greedy word-wrap for gap text in display cells; overlong words split
/// on character boundaries. A glyph too wide for the viewport is marked.
pub(super) fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    let mut current = String::new();
    let push_word = |lines: &mut Vec<String>, current: &mut String, word: &str| {
        if current.is_empty() {
            current.push_str(word);
            return;
        }
        if current.width() + 1 + word.width() <= width {
            current.push(' ');
            current.push_str(word);
            return;
        }
        lines.push(std::mem::take(current));
        current.push_str(word);
    };
    for word in text.split_whitespace() {
        if word.width() <= width {
            push_word(&mut lines, &mut current, word);
            continue;
        }
        // An overlong word: flush the line, then split the word on
        // char boundaries.
        if !current.is_empty() {
            lines.push(std::mem::take(&mut current));
        }
        let mut chunk = String::new();
        for ch in word.chars() {
            let mut candidate = chunk.clone();
            candidate.push(ch);
            if candidate.width() > width {
                if !chunk.is_empty() {
                    lines.push(std::mem::take(&mut chunk));
                }
                if ch.to_string().width() > width {
                    // A single glyph cannot fit this degenerate viewport.
                    lines.push(TRUNCATION_MARK.into());
                    continue;
                }
            }
            chunk.push(ch);
        }
        current = chunk;
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// How the first visible gap record rendered: whole (later
/// records may pack behind it), paged (a head plus a body slice —
/// the record consumes the window), or unshown (the budget cannot
/// even name the record — the window stops honestly).
pub(super) enum FirstGapOutcome {
    Whole,
    Paged,
    Unshown,
}

/// Effective within-record offset (F6e): the stored offset clamped
/// to the record's wrapped body at the live width, measured with the
/// SAME block construction the renderer uses. The continuation head
/// AND the footer both use this, so a stale offset — a resize that
/// rewrapped the body shorter, or a rescan that replaced the record
/// under the scroll — renders identically in both places.
pub(super) fn effective_gap_line(
    gap: &crate::inventory_present::GapView,
    index: usize,
    total: usize,
    width: usize,
    gap_line: usize,
) -> usize {
    let body = gap_block_lines(gap, index, total, width)
        .len()
        .saturating_sub(1);
    gap_line.min(body.saturating_sub(1))
}

/// Render the FIRST visible gap record (F6d): whole when it fits at
/// offset zero (later records pack behind it, exactly as before),
/// else a within-record page — the head (or an explicit
/// continuation head naming the skipped lines) plus a body slice,
/// plus an explicit continuation marker when body remains below.
/// The offset clamps defensively (a rescan may have replaced the
/// record under the scroll). Appends at most `budget` lines.
/// `Unshown` only when the budget holds no head line at all.
pub(super) fn render_first_gap_record(
    lines: &mut Vec<String>,
    gap: &crate::inventory_present::GapView,
    index: usize,
    total: usize,
    width: usize,
    budget: usize,
    gap_line: usize,
) -> FirstGapOutcome {
    let block = gap_block_lines(gap, index, total, width);
    // The block always holds a head plus at least one body line
    // (`wrap_words` never returns empty).
    let (head, body) = block.split_first().expect("a gap block names its gap");
    if gap_line == 0 && block.len() <= budget {
        lines.extend(block);
        return FirstGapOutcome::Whole;
    }
    if budget < 2 {
        return FirstGapOutcome::Unshown;
    }
    let offset = effective_gap_line(gap, index, total, width, gap_line);
    if offset == 0 {
        lines.push(head.clone());
    } else {
        lines.push(truncate_cell(
            &format!(
                "gap {}/{} (+{offset} lines above) {}",
                index + 1,
                total,
                gap_head_attribution(gap),
            ),
            width,
        ));
    }
    let remaining = body.len() - offset;
    if remaining < budget {
        // Tail page: the head plus every remaining body line.
        lines.extend(body[offset..].iter().cloned());
        return FirstGapOutcome::Paged;
    }
    // Middle page: the head, a body slice, and the continuation
    // marker. Production budgets are always >= 5 here (rooms >= 7
    // minus at most two marker/reserve lines), so the slice always
    // advances; a degenerate budget still terminates (the Down
    // handler steps at least one line per key).
    let take = budget.saturating_sub(2);
    lines.extend(body[offset..offset + take].iter().cloned());
    let below = remaining - take;
    lines.push(truncate_cell(
        &format!("(continued: +{below} more lines below in this gap; scroll down)"),
        width,
    ));
    FirstGapOutcome::Paged
}

/// One gap's full ledger block: a column-0 attribution line
/// (position, caller, module, pid) plus the snapshot gap line
/// verbatim, word-wrapped — never truncated, so every gap's full
/// text stays reachable. Always at least two lines (head + body:
/// `wrap_words` never returns empty). The gaps-page Down handler
/// measures record boundaries with this SAME construction, so
/// paging and rendering always agree.
/// The attribution tail shared by a gap head and its
/// continuation head (`caller … module …[ pid …]`).
pub(super) fn gap_head_attribution(gap: &crate::inventory_present::GapView) -> String {
    let caller = gap
        .caller
        .map(|caller| caller.label())
        .unwrap_or_else(|| "*".to_string());
    let module = gap
        .module
        .map(|module| module.label())
        .unwrap_or_else(|| "*".to_string());
    let mut attribution = format!("caller {caller} module {module}");
    if let Some(pid) = gap.pid {
        attribution.push_str(&format!(" pid {pid}"));
    }
    attribution
}

pub(super) fn gap_block_lines(
    gap: &crate::inventory_present::GapView,
    index: usize,
    total: usize,
    width: usize,
) -> Vec<String> {
    let head = format!("gap {}/{} {}", index + 1, total, gap_head_attribution(gap),);
    let mut block = vec![truncate_cell(&head, width)];
    for line in wrap_words(
        &crate::inventory_present::gap_text_line(gap),
        width.saturating_sub(2).max(1),
    ) {
        block.push(truncate_cell(&format!("  {line}"), width));
    }
    block
}

/// One gap's ledger block within `budget` rows. `None` when the
/// wrapped block exceeds `budget` (the window then stops honestly
/// instead of cropping). Only non-first records use this: the
/// first visible record pages within itself (F6d) instead.
pub(super) fn fit_gap_block(
    gap: &crate::inventory_present::GapView,
    index: usize,
    total: usize,
    width: usize,
    budget: usize,
) -> Option<Vec<String>> {
    let block = gap_block_lines(gap, index, total, width);
    (block.len() <= budget).then_some(block)
}

/// The 1-based visible item range named in the table header/footer
/// (edges, or gaps on the gaps page). Derived from the
/// emitted-block COUNT the window returns, not from arithmetic over
/// the scroll or by re-parsing rendered text — the header can never
/// claim items the frame does not show, and a future reformat cannot
/// silently degrade the range. An empty window names 0-0 (nothing
/// shown) alongside the window's honest message; the footer still
/// carries the scroll position.
pub(super) fn visible_item_range(shown: usize, total: usize, scroll: usize) -> (usize, usize) {
    if total == 0 || shown == 0 {
        return (0, 0);
    }
    (scroll + 1, scroll + shown)
}
