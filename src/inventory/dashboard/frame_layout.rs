//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard.rs

use super::*;

/// Render one full dashboard frame as ANSI bytes: cursor-home plus
/// content lines, each cleared to end-of-line so shorter redraws
/// never leave ghosts. Pure function of (frame, viewport, state):
/// the same inputs render the same bytes, byte for byte. Monochrome
/// (cursor/clear only, no SGR colors) by U1 design.
///
/// Layout (full, `width >= 80`, `height >= 14`): 3-line header with
/// FULL totals plus coverage (gap/refusal/suppressed counts visible
/// without scrolling on 80×24), a scrollable edge table in whole
/// edge blocks, a bounded log tail, and a footer naming the view
/// window. Scrolling narrows only the visible window; every total
/// still covers the whole capture. Small terminals get the stated
/// compact window instead (totals, coverage and scrollable associations) — never a crash, never corruption.
pub(crate) fn render_frame(
    frame: &DisplayFrame,
    viewport: Viewport,
    state: &DashboardState,
) -> Vec<u8> {
    let width = viewport.width.max(1);
    let height = viewport.height.max(1);
    let mut lines = if width < MIN_FULL_WIDTH || height < MIN_FULL_HEIGHT {
        render_minimal(frame, width, height, state)
    } else {
        render_full(frame, width, height, state)
    };
    // Full repaints only: pad short frames so every row is rewritten
    // (a shorter redraw must never leave a previous taller frame's
    // rows stale on screen).
    while lines.len() < height {
        lines.push(String::new());
    }
    let mut out = Vec::with_capacity(lines.iter().map(|line| line.len() + 8).sum());
    out.extend_from_slice(b"\x1b[H");
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\x1b[K");
    }
    out
}

/// The folded-departed accounting line for both dashboard headers:
/// `departed: N callers, M calls (folded)`. Present exactly while the
/// run has retired caller rows — one pass after a caller exits its row
/// leaves the live list, but its calls stay on screen here and in the
/// folded header totals. Nouns stay invariant, like the totals lines.
/// N counts every retired caller, including rows that exited without
/// attributed calls (the concise snapshot splits those out instead);
/// M folds only from rows that carried calls.
pub(super) fn departed_line(
    budgets: &crate::inventory_present::BudgetView,
    width: usize,
) -> Option<String> {
    (budgets.callers_retired > 0).then(|| {
        truncate_cell(
            &format!(
                "departed: {} callers, {} calls (folded)",
                budgets.callers_retired, budgets.edges_folded_entries,
            ),
            width,
        )
    })
}

/// Compact terminals prioritize identifiable associations over observer logs.
/// Below the useful window size, only bounded totals and coverage remain.
pub(super) fn render_minimal(
    frame: &DisplayFrame,
    width: usize,
    height: usize,
    state: &DashboardState,
) -> Vec<String> {
    let presentation = frame.presentation.as_ref();
    let budgets = &presentation.budgets;
    let provider_gaps = crate::inventory_present::provider_gap_total(presentation);
    // The provider segment matches the concise line's words, so a
    // downgraded info feed reads the same live and final; the compact
    // log-loss form counts it as `p` beside the `g`/`r`/`s` family.
    // Zero stays out everywhere, like every concise segment.
    let provider_words = if provider_gaps > 0 {
        format!(" provider info: {provider_gaps} refused")
    } else {
        String::new()
    };
    let provider_compact = if provider_gaps > 0 {
        format!(" {provider_gaps}p")
    } else {
        String::new()
    };
    // Settled aggregates awaiting disclosure read beside the
    // retained gaps, so a live view with known-but-undisclosed
    // loss never reports a clean zero. Zero stays out everywhere,
    // like every concise segment. Compact letter `a` (pending
    // aggregates) joins the g/r/s/p family.
    let pending = presentation.pending_aggregate_loss;
    let pending_words = if pending > 0 {
        format!(" {pending} pending")
    } else {
        String::new()
    };
    let pending_compact = if pending > 0 {
        format!(" {pending}a")
    } else {
        String::new()
    };
    let coverage = if frame.log.dropped_lines > 0 || frame.log.dropped_bytes > 0 {
        let dropped = format!(
            "; dropped {}L {}B",
            frame.log.dropped_lines, frame.log.dropped_bytes,
        );
        let coverage = format!(
            "coverage: {}g {}r {}s{provider_compact}{pending_compact}",
            presentation.gaps.len(),
            budgets.refusals(),
            presentation.gaps_suppressed,
        );
        // Reserve log-loss accounting before truncating coverage. Large
        // coverage counters must not silently hide observer-log loss.
        format!(
            "{}{}",
            truncate_cell(&coverage, width.saturating_sub(dropped.width())),
            dropped,
        )
    } else {
        format!(
            "coverage: {} gaps{} {} refusals {} suppressed{provider_words}",
            presentation.gaps.len(),
            pending_words,
            budgets.refusals(),
            presentation.gaps_suppressed,
        )
    };
    let mut lines = vec![
        truncate_cell(
            &format!("p11scope inventory {} (minimal)", presentation.scope_label),
            width,
        ),
        truncate_cell(
            &format!(
                "totals: {} callers {} modules {} edges",
                presentation
                    .callers
                    .len()
                    .saturating_add(budgets.callers_retired as usize),
                presentation.modules.len(),
                presentation
                    .edges
                    .len()
                    .saturating_add(budgets.edges_folded as usize)
            ),
            width,
        ),
        truncate_cell(&coverage, width),
    ];
    // The departed line takes its row from the association window,
    // like the promotion line does.
    let departed = departed_line(budgets, width);
    let departed_room = usize::from(departed.is_some());
    if let Some(line) = departed {
        lines.push(line);
    }
    if width >= 30 && height >= 8 {
        let total = state.items_total(presentation);
        let scroll = state.scroll.min(total.saturating_sub(1));
        // The promotion status line (present only while enabled) takes
        // its row from the association window, like the projection line
        // does in the full layout.
        let promo_line = state
            .promotion
            .status_line()
            .map(|line| truncate_cell(&line, width));
        let promo_room = usize::from(promo_line.is_some());
        let room = height
            .saturating_sub(4)
            .saturating_sub(departed_room)
            .saturating_sub(promo_room);
        // Disabled never marks: only an enabled control holds a cursor.
        let selected = state
            .promotion
            .enabled
            .then_some(state.promotion.selected)
            .flatten();
        let (mut window, shown) = match state.detail {
            DetailPage::Summary => {
                render_compact_edge_window(presentation, width, room, scroll, selected)
            }
            DetailPage::Evidence => {
                render_edge_window(presentation, width, room, scroll, true, selected)
            }
            DetailPage::Gaps => {
                render_gap_window(presentation, width, room, scroll, state.gap_line)
            }
        };
        let (first, last) = visible_item_range(shown, total, scroll);
        if let Some(line) = promo_line {
            lines.push(line);
        }
        lines.append(&mut window);
        while lines.len() < height - 1 {
            lines.push(String::new());
        }
        let offset = if state.detail == DetailPage::Gaps {
            presentation.gaps.get(scroll).map_or(0, |gap| {
                effective_gap_line(gap, scroll, total, width, state.gap_line)
            })
        } else {
            0
        };
        let continuation = if offset > 0 {
            format!(" +{offset}")
        } else {
            String::new()
        };
        let keys = if state.promotion.enabled && state.detail != DetailPage::Gaps {
            "j/k tab d x q quit"
        } else {
            "j/k tab q quit"
        };
        lines.push(truncate_cell(
            &format!(
                "{} {first}-{last}/{total}{continuation} | {keys}",
                state.detail.label()
            ),
            width,
        ));
    } else {
        lines.push(truncate_cell(
            "enlarge terminal for associations | q quit",
            width,
        ));
    }
    lines.truncate(height);
    lines
}

/// Three lines per complete association, with directional markers when room
/// permits. Visible ranges derive from emitted blocks, never from total rows.
pub(super) fn render_compact_edge_window(
    presentation: &Presentation,
    width: usize,
    room: usize,
    scroll: usize,
    selected: Option<PromotionPair>,
) -> (Vec<String>, usize) {
    let total = presentation.edges.len();
    if total == 0 {
        return (vec![truncate_cell("(no edges captured)", width)], 0);
    }
    let scroll = scroll.min(total - 1);
    let mut lines = Vec::new();
    // At height 8, an above marker takes the one spare line. Markers must
    // never displace the first complete association.
    if scroll > 0 && room >= 4 {
        lines.push(truncate_cell(&format!("^ +{scroll} more above"), width));
    }
    let mut shown = 0;
    for edge in presentation.edges.iter().skip(scroll) {
        if room.saturating_sub(lines.len()) < 3 {
            break;
        }
        // The promotion cursor marks the application line with `> `,
        // budgeted from the same width; unmarked lines keep their bytes.
        let marked =
            selected.is_some_and(|pair| pair == PromotionPair::new(edge.caller.0, edge.module.0));
        let head_width = if marked {
            width.saturating_sub(2)
        } else {
            width
        };
        let head = identity_cell(
            "application ",
            &crate::inventory_present::application_label(presentation, edge.caller),
            &edge.caller.label(),
            head_width,
        );
        lines.push(if marked { format!("> {head}") } else { head });
        let (module_path, module_extra) =
            crate::inventory_present::module_display_parts(presentation, edge.module);
        lines.push(identity_path_cell(
            "module ",
            &module_path,
            &module_extra,
            &edge.module.label(),
            width,
        ));
        lines.push(truncate_cell(
            &crate::inventory_present::observation_label_at(edge, presentation.ended_ns),
            width,
        ));
        shown += 1;
        let below = total - scroll - shown;
        if below > 0 && room.saturating_sub(lines.len()) < 4 {
            if lines.len() < room {
                lines.push(truncate_cell(&format!("v +{below} more below"), width));
            }
            break;
        }
    }
    if shown == 0 {
        return (
            vec![truncate_cell("(no edges fit; enlarge terminal)", width)],
            0,
        );
    }
    (lines, shown)
}

/// The H9 projection summary line, or `None` while no publication
/// exists. Reads only the shared projection: revision, status (plus
/// reason unless `none`), row counts, refusals, and per-category
/// completed/failed/active totals with their units. Important fields
/// come first: narrow terminals truncate the category tail, never
/// the revision or status. Fields are spelled out (sessions, keys,
/// per-key rows, unattributed rows, revision, refused), not
/// abbreviated.
pub(super) fn object_keys_line(
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Option<String> {
    use crate::key_operation_projection::ObsStatus;
    if observations.status == ObsStatus::Unavailable {
        return None;
    }
    let status = if observations.reason == "none" {
        observations.status.label().to_string()
    } else {
        format!("{} ({})", observations.status.label(), observations.reason)
    };
    // Per-category terminals come from the shared tally (H9 §82:
    // each operation counts once); the dashboard keeps its own
    // compact rendering.
    let tallies: Vec<String> = crate::inventory_present::key_operation_tallies(observations)
        .into_iter()
        .map(|tally| {
            format!(
                "{} {}/{}/{} {}",
                tally.category, tally.completed, tally.failed, tally.active, tally.unit
            )
        })
        .collect();
    let refused = observations
        .budgets
        .key_refused
        .saturating_add(observations.budgets.object_refused);
    Some(format!(
        "keys revision {} {} | {} sessions {} keys {} per-key rows {} unattributed rows {} refused | {}",
        observations.revision,
        status,
        observations.sessions.len(),
        observations.objects.len(),
        observations.key_operations.len(),
        observations.unknown_key_operations.len(),
        refused,
        tallies.join(", "),
    ))
}

pub(super) fn render_full(
    frame: &DisplayFrame,
    width: usize,
    height: usize,
    state: &DashboardState,
) -> Vec<String> {
    let presentation = frame.presentation.as_ref();
    let budgets = &presentation.budgets;
    let provider_gaps = crate::inventory_present::provider_gap_total(presentation);
    // The provider segment matches the concise line's words, like the
    // minimal header; zero stays out.
    let provider_words = if provider_gaps > 0 {
        format!(" provider info: {provider_gaps} refused")
    } else {
        String::new()
    };
    let pending = presentation.pending_aggregate_loss;
    let pending_words = if pending > 0 {
        format!(" {pending} pending")
    } else {
        String::new()
    };
    let total = state.items_total(presentation);
    let scroll = state.scroll.min(total.saturating_sub(1));
    // The H9 projection line shows only while a publication exists
    // (absent = unavailable, exactly like today); when shown it
    // takes its row from the edge window so headers, log and footer
    // stay pinned.
    let object_line = object_keys_line(&presentation.object_observations).map(|mut line| {
        // Cut off last on a narrow terminal, so it stands before the tallies.
        if crate::inventory_present::key_operations_sentence(
            presentation,
            &presentation.object_observations,
        )
        .is_some()
        {
            line = line.replacen(" | ", " | counted at each provider | ", 1);
        }
        truncate_cell(&line, width)
    });
    let extra = usize::from(object_line.is_some());
    // The promotion status line shows only while the control is enabled
    // (absent = read-only, exactly like today); when shown it takes its
    // row from the edge window so headers, log and footer stay pinned.
    let promo_line = state
        .promotion
        .status_line()
        .map(|line| truncate_cell(&line, width));
    let extra_promo = usize::from(promo_line.is_some());
    let mut lines = vec![
        truncate_cell(
            &format!(
                "p11scope inventory {} | {} passes | {} callers {} modules {} edges",
                presentation.scope_label,
                presentation.passes,
                presentation
                    .callers
                    .len()
                    .saturating_add(budgets.callers_retired as usize),
                presentation.modules.len(),
                presentation
                    .edges
                    .len()
                    .saturating_add(budgets.edges_folded as usize),
            ),
            width,
        ),
        truncate_cell(
            &format!(
                "coverage: {} gaps{} {} refusals {} suppressed{} | endpoints {}/{} | attach {}/{} | semantic {} ({} held, {} unknown, {} refused)",
                presentation.gaps.len(),
                pending_words,
                budgets.refusals(),
                presentation.gaps_suppressed,
                provider_words,
                budgets.endpoints_occupied,
                budgets.endpoints_limit,
                budgets.inventory_endpoints_occupied,
                budgets.inventory_endpoints_limit,
                crate::inventory_present::semantic_status(budgets),
                budgets.semantic_occupied,
                budgets.semantic_unknown_edges,
                budgets.semantic_refused,
            ),
            width,
        ),
        truncate_cell(
            &format!(
                "budgets: {} | callers {}/{} refused {} | modules {}/{} refused {} | edges {}/{} refused {} | counters observed {} saturated {} | retained {}/{} suppressed {}",
                crate::inventory_present::semantic_resource_line(
                    &budgets.instance_semantic_resources
                ),
                budgets.callers_occupied,
                budgets.callers_limit,
                budgets.callers_refused,
                budgets.modules_occupied,
                budgets.modules_limit,
                budgets.modules_refused,
                budgets.edges_occupied,
                budgets.edges_limit,
                budgets.edges_refused,
                budgets.counters_observed,
                budgets.counters_saturated,
                budgets.retained,
                budgets.retained_limit,
                budgets.retained_suppressed,
            ),
            width,
        ),
    ];
    // The departed line takes its row from the edge window, like the
    // projection and promotion lines do.
    let departed = departed_line(budgets, width);
    let extra_departed = usize::from(departed.is_some());
    if let Some(line) = departed {
        lines.push(line);
    }
    if let Some(line) = object_line {
        lines.push(line);
    }
    if let Some(line) = promo_line {
        lines.push(line);
    }
    let edge_room = detail_room(height)
        .saturating_sub(extra_departed)
        .saturating_sub(extra)
        .saturating_sub(extra_promo);
    let log_rows = detail_log_rows(height);
    let kind = match state.detail {
        DetailPage::Gaps => "gaps",
        DetailPage::Summary | DetailPage::Evidence => "edges",
    };
    // Disabled never marks: only an enabled control holds a cursor.
    let selected = state
        .promotion
        .enabled
        .then_some(state.promotion.selected)
        .flatten();
    let (mut edge_lines, shown) = match state.detail {
        DetailPage::Summary => {
            render_edge_window(presentation, width, edge_room, scroll, false, selected)
        }
        DetailPage::Evidence => {
            render_edge_window(presentation, width, edge_room, scroll, true, selected)
        }
        DetailPage::Gaps => {
            render_gap_window(presentation, width, edge_room, scroll, state.gap_line)
        }
    };
    let (first, last) = visible_item_range(shown, total, scroll);
    lines.push(truncate_cell(
        &format!("--- {kind} {first}-{last} of {total} [{}] (scroll narrows this view only; totals above cover everything) ---", state.detail.label()),
        width,
    ));
    lines.append(&mut edge_lines);
    // Pad a short window so the log tail + footer stay pinned to the
    // bottom rows regardless of content. The target counts the
    // departed, projection and promotion lines when shown, against
    // the shrunken window.
    while lines.len() < 3 + extra_departed + extra + extra_promo + 1 + edge_room {
        lines.push(String::new());
    }
    let log_header = if frame.log.dropped_lines > 0 || frame.log.dropped_bytes > 0 {
        format!(
            "--- observer log (last {}; +{} dropped lines, +{} dropped bytes) ---",
            frame.log.lines.len().min(log_rows),
            frame.log.dropped_lines,
            frame.log.dropped_bytes
        )
    } else {
        format!(
            "--- observer log (last {}) ---",
            frame.log.lines.len().min(log_rows)
        )
    };
    lines.push(truncate_cell(&log_header, width));
    let tail: Vec<String> = frame
        .log
        .lines
        .iter()
        .rev()
        .take(log_rows)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|line| truncate_cell(line, width))
        .collect();
    // Pad short tails so the footer stays on the last row.
    for _ in tail.len()..log_rows {
        lines.push(String::new());
    }
    lines.extend(tail);
    let max_scroll = total.saturating_sub(1);
    // Within-record paging (F6d) names its line offset: two frames
    // mid-record would otherwise carry identical footers. The footer
    // names the EFFECTIVE offset (F6e) — the stored offset clamped
    // to the record's wrapped body at the live width, the SAME clamp
    // the continuation head uses — so a stale offset (a resize, or a
    // rescan that shrank the record) can never disagree with the
    // head. A clamp to zero drops the suffix: the head is plain.
    let gap_offset = if state.detail == DetailPage::Gaps && state.gap_line > 0 {
        presentation.gaps.get(scroll).map_or(0, |gap| {
            effective_gap_line(gap, scroll, total, width, state.gap_line)
        })
    } else {
        0
    };
    let position = if gap_offset > 0 {
        format!("scroll {scroll}/{max_scroll} line +{gap_offset}")
    } else {
        format!("scroll {scroll}/{max_scroll}")
    };
    let keys = if state.promotion.enabled && state.detail != DetailPage::Gaps {
        "j/k scroll, tab details, d promote, x cancel, q quit"
    } else {
        "j/k scroll, tab details, q quit"
    };
    lines.push(truncate_cell(
        &format!("{position} | showing {kind} {first}-{last} of {total} | {keys}"),
        width,
    ));
    lines.truncate(height);
    lines
}

/// Observer-log rows for a full-layout height: the log adapts to
/// short terminals and the detail window takes the rest. At the
/// minimal full height (14) the log yields its second row so the
/// window keeps a 5-row middle budget: one observed edge (identity,
/// states, counts, operations) plus both scroll markers. The log
/// still shows its latest line and the drop counts below.
pub(super) fn detail_log_rows(height: usize) -> usize {
    if height >= 20 {
        4
    } else if height >= 15 {
        2
    } else {
        1
    }
}

/// Detail-window rows for a full-layout height: header (3) +
/// table header (1) + log header (1) + log rows + footer (1) come
/// off the top, at least two rows remain. Full layout needs
/// height >= 14, so production rooms are always >= 7.
pub(super) fn detail_room(height: usize) -> usize {
    height
        .saturating_sub(3 + 1 + 1 + detail_log_rows(height) + 1)
        .max(2)
}

/// Per-edge detail budget: how much of an edge's expandable detail
/// (mechanism rows, evidence counters, gap rows) its block may show.
/// [`fit_edge_block`] shaves this budget stage by stage until the
/// block fits the window's remaining room — every hidden fact stays
/// explicitly counted by a marker, never silently dropped.
#[derive(Debug, Clone, Copy)]
pub(super) struct BlockBudget {
    /// Instance children shown; hidden children retain an explicit count.
    pub(super) instance_rows: usize,
    /// Mechanism rows shown (of the edge's total; the rest collapse
    /// into the `+N more mechs` marker).
    pub(super) mech_rows: usize,
    /// Whether the nine `ev …` counters render (else an
    /// `evidence +N hidden` marker counts them).
    pub(super) show_evidence: bool,
    /// Whether riding gap rows render (else a `gaps +N hidden`
    /// marker counts them).
    pub(super) show_gaps: bool,
    /// Secondary retained PID/incarnation/lifecycle; the evidence page always
    /// carries these when a tight summary yields their rows.
    pub(super) show_identity: bool,
}
