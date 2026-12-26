
#[test]
fn d3_divergent_fixture_displays_at_80x14_with_honest_budgets() {
    // F6 display leg: the SAME divergent fixture at the minimal full
    // viewport (80x14, 7-row edge window). Every edge is reachable via
    // scroll with its identity, states, counts, and operations; the
    // tight room shaves expandable detail (mechanism rows, evidence
    // counters, gap rows) with explicit markers instead of rejecting
    // whole blocks — and every shaved fact stays reachable across
    // frames: the evidence page carries the nine counters per edge,
    // the gaps page every gap's whole line. Exact item matches pin
    // the 80-column fit (a truncated item could never match whole).
    let mut harness = divergent_harness();
    let document = render(&mut harness);
    let presentation = presentation_for(&harness, &document);
    let frame = crate::inventory_dashboard::DisplayFrame {
        presentation: std::sync::Arc::new(presentation.clone()),
        log: crate::inventory_dashboard::LogTail::bounded().snapshot(),
    };
    let edges = document["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 7, "the divergent fixture has seven edges");
    let gaps = document["gaps"].as_array().unwrap();
    for (index, edge_json) in edges.iter().enumerate() {
        let caller = edge_json["caller"].as_str().unwrap();
        let module = edge_json["module"].as_str().unwrap();
        let mut state = DashboardState::new();
        for _ in 0..index {
            state.scroll_down(edges.len());
        }
        let bytes = render_frame(
            &frame,
            Viewport {
                width: 80,
                height: 14,
            },
            &state,
        );
        let text = String::from_utf8_lossy(bytes.as_ref()).into_owned();
        assert_eq!(text.lines().count(), 14, "scroll {index} fills 80x14");
        assert!(
            !text.contains("no edges fit"),
            "scroll {index} shows its edge: {text}"
        );
        let blocks = dashboard_edge_blocks(&text);
        assert_eq!(blocks.len(), 1, "scroll {index} shows one block: {text}");
        let block = blocks
            .get(&(caller.to_string(), module.to_string()))
            .unwrap_or_else(|| panic!("scroll {index} shows {caller}->{module}: {text}"));
        let view = presentation
            .edges
            .iter()
            .find(|edge| edge.caller.label() == caller && edge.module.label() == module)
            .unwrap();
        for (state, name) in [
            (view.presence.label(), "presence"),
            (view.capture.label(), "capture"),
            (view.activity.label(), "activity"),
        ] {
            assert!(
                block.contains(&format!("{name} {state}")),
                "scroll {index} {name}: {block}"
            );
        }
        assert!(
            block.contains(&format!(
                "mapping {}",
                edge_json["mapping"]["state"].as_str().unwrap()
            )),
            "scroll {index} mapping: {block}"
        );
        assert!(
            block.contains(&format!("entries {}", json_entries_display(edge_json))),
            "scroll {index} entries: {block}"
        );
        let label = edge_json["semantics"].as_str().unwrap();
        assert!(
            block.contains(&format!("semantics {label}")),
            "scroll {index} label: {block}"
        );
        let items = dashboard_items(block);
        // Riding gaps hide behind an explicitly counted marker.
        let riding = gaps
            .iter()
            .filter(|gap| {
                (gap["caller"].is_null() || gap["caller"].as_str() == Some(caller))
                    && (gap["module"].is_null() || gap["module"].as_str() == Some(module))
            })
            .count();
        assert!(
            riding > 0,
            "the divergent fixture names every edge in a gap"
        );
        assert!(
            items
                .iter()
                .any(|item| item == &format!("gaps +{riding} hidden")),
            "scroll {index} gap marker: {block}"
        );
        assert!(
            !block.contains("gap ["),
            "scroll {index} shows no gap rows: {block}"
        );
        if edge_json["operations"].is_null() {
            assert!(
                !block.contains("mechs ")
                    && !block.contains("ops ")
                    && !block.contains("active ")
                    && !block.contains("ev ")
                    && !block.contains("evidence "),
                "scroll {index} bare label: {block}"
            );
        } else {
            // Mechanism rows shave to zero; the count and the hidden
            // rows stay explicit.
            let mechs = edge_json["mechanisms"]
                .as_array()
                .map(Vec::len)
                .unwrap_or(0);
            if mechs == 0 {
                assert!(
                    items.iter().any(|item| item == "mechs 0: none"),
                    "scroll {index} empty mechs: {block}"
                );
            } else {
                assert!(
                    items.iter().any(|item| item == &format!("mechs {mechs}")),
                    "scroll {index} mech count: {block}"
                );
                assert!(
                    items
                        .iter()
                        .any(|item| item == &format!("+{mechs} more mechs")),
                    "scroll {index} mech marker: {block}"
                );
            }
            assert!(
                !block.contains("mech ["),
                "scroll {index} shows no mech rows: {block}"
            );
            // Operations render whole; evidence hides counted.
            let ops = &edge_json["operations"];
            for expected in [
                format!(
                    "ops calls={} started={} completed={} cancelled={}",
                    ops["calls"], ops["started"], ops["completed"], ops["cancelled"],
                ),
                format!(
                    "ops failed={} unknown={} orphans={} dropped={} last={} ago",
                    ops["failed"],
                    ops["unknown"],
                    ops["orphans"],
                    ops["dropped"],
                    crate::inventory_present::age(
                        ops["last_seen_ns"].as_u64().unwrap(),
                        presentation.ended_ns,
                    ),
                ),
            ] {
                assert!(
                    items.iter().any(|item| item == &expected),
                    "scroll {index} {expected}: {block}"
                );
            }
            assert!(
                items.iter().any(|item| item == "active none"),
                "scroll {index} idle active: {block}"
            );
            assert!(
                items.iter().any(|item| item == "evidence +9 hidden"),
                "scroll {index} evidence marker: {block}"
            );
            assert!(
                !block.contains("ev "),
                "scroll {index} shows no ev rows: {block}"
            );
        }
        // The header range names exactly the shown edge; markers point
        // both directions except at the ends.
        assert!(
            text.contains(&format!("--- edges {}-{} of 7", index + 1, index + 1)),
            "scroll {index} honest range: {text}"
        );
        assert!(
            text.contains(&format!("scroll {index}/6")),
            "scroll {index} honest footer: {text}"
        );
        assert_eq!(
            text.contains("more above"),
            index > 0,
            "scroll {index} above marker: {text}"
        );
        assert_eq!(
            text.contains("more below"),
            index + 1 < edges.len(),
            "scroll {index} below marker: {text}"
        );
    }
    // Evidence page: the same 80x14 viewport, scrolled per edge —
    // the nine counters the summary hides behind `evidence +9
    // hidden`, matched whole against each shown block's OWN JSON
    // edge. Compact blocks may pack two per frame; the range names
    // exactly the shown run.
    for index in 0..edges.len() {
        let state = DashboardState {
            scroll: index,
            detail: DetailPage::Evidence,
            gap_line: 0,
            ..DashboardState::new()
        };
        let bytes = render_frame(
            &frame,
            Viewport {
                width: 80,
                height: 14,
            },
            &state,
        );
        let text = String::from_utf8_lossy(bytes.as_ref()).into_owned();
        assert_eq!(
            text.lines().count(),
            14,
            "evidence scroll {index} fills 80x14"
        );
        assert!(
            !text.contains("no edges fit"),
            "evidence scroll {index} shows its edge: {text}"
        );
        let blocks = dashboard_edge_blocks(&text);
        assert!(!blocks.is_empty(), "evidence scroll {index}: {text}");
        let shown_keys: Vec<(String, String)> = blocks.keys().cloned().collect();
        let expected_keys: Vec<(String, String)> = edges[index..index + blocks.len()]
            .iter()
            .map(|edge| {
                (
                    edge["caller"].as_str().unwrap().to_string(),
                    edge["module"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            shown_keys, expected_keys,
            "evidence scroll {index} shows one contiguous run: {text}"
        );
        for ((caller, module), block) in &blocks {
            let edge_json = edges
                .iter()
                .find(|edge| {
                    edge["caller"].as_str() == Some(caller)
                        && edge["module"].as_str() == Some(module)
                })
                .unwrap();
            let items = dashboard_items(block);
            if edge_json["operations"].is_null() {
                let label = edge_json["semantics"].as_str().unwrap();
                assert!(
                    items
                        .iter()
                        .any(|item| item == &format!("semantics {label}")),
                    "evidence {caller}->{module} bare label: {block}"
                );
                assert!(
                    !block.contains("ev ") && !block.contains("hidden"),
                    "evidence {caller}->{module} shows no counters: {block}"
                );
            } else {
                let evidence = &edge_json["operations"]["evidence"];
                for (full, short) in EVIDENCE_SHORT_KEYS {
                    let expected = format!("ev {short}={}", evidence[full]);
                    assert!(
                        items.iter().any(|item| item == &expected),
                        "evidence {caller}->{module} {expected}: {block}"
                    );
                }
                assert!(
                    !block.contains("hidden"),
                    "evidence {caller}->{module} shows all counters: {block}"
                );
            }
        }
        let last = index + blocks.len();
        assert!(
            text.contains(&format!("--- edges {}-{last} of 7 [evidence]", index + 1)),
            "evidence scroll {index} honest range: {text}"
        );
        assert!(
            text.contains(&format!("scroll {index}/6")),
            "evidence scroll {index} honest footer: {text}"
        );
        assert_eq!(
            text.contains("more above"),
            index > 0,
            "evidence scroll {index} above marker: {text}"
        );
        assert_eq!(
            text.contains("more below"),
            last < edges.len(),
            "evidence scroll {index} below marker: {text}"
        );
    }
    // Gaps page: the same 80x14 viewport, scrolled per gap — every
    // gap's whole snapshot line with exact attribution, including
    // the rows the summary hides behind `gaps +N hidden`.
    for index in 0..gaps.len() {
        let state = DashboardState {
            scroll: index,
            detail: DetailPage::Gaps,
            gap_line: 0,
            ..DashboardState::new()
        };
        let bytes = render_frame(
            &frame,
            Viewport {
                width: 80,
                height: 14,
            },
            &state,
        );
        let text = String::from_utf8_lossy(bytes.as_ref()).into_owned();
        assert_eq!(text.lines().count(), 14, "gaps scroll {index} fills 80x14");
        assert!(
            !text.contains("no gaps fit"),
            "gaps scroll {index} shows its gap: {text}"
        );
        let ledger = dashboard_gap_blocks(&text);
        assert!(!ledger.is_empty(), "gaps scroll {index}: {text}");
        for (offset, gap) in gaps[index..].iter().enumerate().take(ledger.len()) {
            let head = dashboard_gap_head(index + offset, gaps.len(), gap);
            assert_eq!(
                ledger
                    .get(&head)
                    .unwrap_or_else(|| panic!("gaps scroll {index} shows {head}: {text}")),
                &dashboard_gap_line(gap),
                "gaps scroll {index} whole text for {head}"
            );
        }
        let last = index + ledger.len();
        assert!(
            text.contains(&format!(
                "--- gaps {}-{last} of {} [gaps]",
                index + 1,
                gaps.len()
            )),
            "gaps scroll {index} honest range: {text}"
        );
        assert!(
            text.contains(&format!("scroll {index}/{}", gaps.len() - 1)),
            "gaps scroll {index} honest footer: {text}"
        );
        assert_eq!(
            text.contains("more above"),
            index > 0,
            "gaps scroll {index} above marker: {text}"
        );
        assert_eq!(
            text.contains("more below"),
            last < gaps.len(),
            "gaps scroll {index} below marker: {text}"
        );
    }
}

#[test]
fn d3_refused_caller_gap_without_edge_matches_all_outputs() {
    // F6: a caller-capacity refusal produces a caller-qualified gap
    // with NO edge (the refused caller never admits, so the gap
    // rides no summary block). The gap still matches across all
    // outputs: JSON, snapshot, the dashboard gaps ledger (proof
    // viewport and 80x14 alike), and the stream.
    let mut limits = RegistryLimits::default_limits();
    limits.max_callers = 1;
    let mut harness = Harness::new(limits).unwrap();
    // The adapter admits the live caller, but the registry — which
    // retains retired incarnations forever — is already full. That
    // is the production churn shape (live admission past retained
    // callers), staged deterministically via divergent bounds.
    harness.coordinator_mut().adapter_mut().set_max_callers(2);
    let spec = ScaleSpec {
        name: "s1-refused-caller",
        callers: 2,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 9970,
    };
    harness.stage_scale(&spec);
    let document = render(&mut harness);
    // Both callers are live-admitted (the adapter view); the
    // registry retained only the first, so the second owns no edge
    // and its mapping died in the gap below.
    assert_eq!(document["callers"].as_array().unwrap().len(), 2);
    assert_eq!(document["edges"].as_array().unwrap().len(), 1);
    assert!(
        document["edges"]
            .as_array()
            .unwrap()
            .iter()
            .all(|edge| edge["caller"] != "c1"),
        "the refused caller owns no edge"
    );
    let gaps = document["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0]["subject"], "caller capacity exhausted");
    assert_eq!(gaps[0]["caller"], "c1");
    assert!(gaps[0]["module"].is_null());
    assert_eq!(gaps[0]["pid"], 9971);
    assert_eq!(gaps[0]["budget"]["resource"], "callers");
    assert_eq!(gaps[0]["budget"]["limit"], 1);
    assert_eq!(gaps[0]["budget"]["requested"], 2);
    assert_eq!(document["budgets"]["callers"]["refused"], 1);
    let presentation = presentation_for(&harness, &document);
    assert_four_way_semantic_agreement(&document, &presentation);
    // The summary names the gap in its coverage counts but no edge
    // block rides it; the gaps ledger shows it whole, at both
    // viewports.
    let frame = crate::inventory_dashboard::DisplayFrame {
        presentation: std::sync::Arc::new(presentation.clone()),
        log: crate::inventory_dashboard::LogTail::bounded().snapshot(),
    };
    let summary = render_frame(
        &frame,
        Viewport {
            width: 200,
            height: 60,
        },
        &DashboardState::new(),
    );
    let summary = String::from_utf8_lossy(&summary);
    assert!(summary.contains("coverage: 1 gaps"), "{summary}");
    assert!(
        !summary.contains("caller capacity exhausted"),
        "no summary block rides an edgeless gap: {summary}"
    );
    for viewport in [
        Viewport {
            width: 200,
            height: 60,
        },
        Viewport {
            width: 80,
            height: 14,
        },
    ] {
        let bytes = render_frame(
            &frame,
            viewport,
            &DashboardState {
                scroll: 0,
                detail: DetailPage::Gaps,
                gap_line: 0,
                ..DashboardState::new()
            },
        );
        let page = String::from_utf8_lossy(&bytes);
        let ledger = dashboard_gap_blocks(&page);
        let head = dashboard_gap_head(0, 1, &gaps[0]);
        assert_eq!(
            head, "gap 1/1 caller c1 module * pid 9971",
            "exact ledger attribution"
        );
        assert_eq!(
            ledger.get(&head).unwrap_or_else(|| panic!(
                "gaps page at {}x{} shows {head}: {page}",
                viewport.width, viewport.height,
            )),
            &dashboard_gap_line(&gaps[0]),
            "whole gap text at {}x{}",
            viewport.width,
            viewport.height,
        );
    }
}

/// Parse the dashboard's per-edge blocks by the reserved physical references
/// in `{app} [cN] -> {module} [mN]` headings. Item lines are indented, so
/// each block's facts attribute to exactly one edge (F6).
fn dashboard_edge_blocks(dashboard: &str) -> BTreeMap<(String, String), String> {
    fn parse_reference(cell: &str, prefix: char) -> Option<String> {
        let (_, reference) = cell.rsplit_once(" [")?;
        let id = reference.strip_suffix(']')?;
        let digits = id.strip_prefix(prefix)?;
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        Some(id.into())
    }
    fn parse_identity(line: &str) -> Option<(String, String)> {
        let line = line.strip_suffix("\x1b[K").unwrap_or(line);
        let (left, right) = line.rsplit_once(" -> ")?;
        Some((parse_reference(left, 'c')?, parse_reference(right, 'm')?))
    }
    let mut blocks: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut current: Option<((String, String), Vec<&str>)> = None;
    let mut flush = |current: &mut Option<((String, String), Vec<&str>)>| {
        if let Some((key, lines)) = current.take() {
            blocks.insert(key, lines.join("\n"));
        }
    };
    for line in dashboard.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            match parse_identity(line) {
                Some(key) => {
                    flush(&mut current);
                    current = Some((key, vec![line]));
                }
                None => flush(&mut current),
            }
            continue;
        }
        if let Some((_, lines)) = current.as_mut() {
            lines.push(line);
        }
    }
    flush(&mut current);
    blocks
}

/// One dashboard gap row as the renderer formats it: the snapshot
/// gap line verbatim (subject, reason, budget clause), built here
/// from the JSON gap independently of the renderer.
fn dashboard_gap_line(gap: &serde_json::Value) -> String {
    let mut line = format!(
        "gap [{}] {}",
        gap["subject"].as_str().unwrap(),
        gap["reason"].as_str().unwrap()
    );
    if !gap["budget"].is_null() {
        line.push_str(&format!(
            " (budget {}: limit {}, requested {})",
            gap["budget"]["resource"].as_str().unwrap(),
            gap["budget"]["limit"],
            gap["budget"]["requested"],
        ));
    }
    line
}

/// One gaps-page block head as the renderer formats it: position,
/// caller/module attribution (`*` when the gap names none), and the
/// pid when the gap carries one — built here from the JSON gap.
fn dashboard_gap_head(index: usize, total: usize, gap: &serde_json::Value) -> String {
    let caller = gap["caller"].as_str().unwrap_or("*");
    let module = gap["module"].as_str().unwrap_or("*");
    let mut head = format!(
        "gap {}/{} caller {} module {}",
        index + 1,
        total,
        caller,
        module
    );
    if let Some(pid) = gap["pid"].as_u64() {
        head.push_str(&format!(" pid {pid}"));
    }
    head
}

/// Parse the dashboard gaps page into head → normalized content:
/// column-0 `gap …` heads with their indented word-wrapped content
/// rejoined (words in order, single spaces — the wrap reflow, so the
/// joined text equals the snapshot gap line when the page shows the
/// gap whole). Edge blocks never parse here (their identity lines
/// name callers, and their gap rows are indented).
fn dashboard_gap_blocks(dashboard: &str) -> BTreeMap<String, String> {
    let clean = dashboard.replace("\x1b[K", "");
    let mut blocks: BTreeMap<String, String> = BTreeMap::new();
    let mut current: Option<(String, Vec<String>)> = None;
    let mut flush = |current: &mut Option<(String, Vec<String>)>| {
        if let Some((head, lines)) = current.take() {
            let normalized = lines
                .join(" ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            blocks.insert(head, normalized);
        }
    };
    for line in clean.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            if line.starts_with("gap ") {
                flush(&mut current);
                current = Some((line.to_string(), Vec::new()));
            } else {
                flush(&mut current);
            }
            continue;
        }
        if let Some((_, lines)) = current.as_mut() {
            lines.push(line.to_string());
        }
    }
    flush(&mut current);
    blocks
}

/// Split a dashboard edge block into its exact pieces: the identity
/// line, then every wrapped item. Item lines rejoin with `|` because
/// the renderer wraps BETWEEN items without repeating the separator;
/// the wrap never splits mid-item, so every piece is whole. Counter
/// assertions match whole pieces, so `ev reconc=0` can never match a
/// `reconc=10`. (Item text in these fixtures carries no `|`; gap rows
/// assert via `contains`, not via this splitter.)
fn dashboard_items(block: &str) -> Vec<String> {
    // Blocks carry the frame's own `\x1b[K` line ends; strip those
    // (and only those) before splitting into exact items.
    let clean = block.replace("\x1b[K", "");
    let mut lines = clean.lines();
    let mut pieces = Vec::new();
    if let Some(identity) = lines.next() {
        pieces.push(identity.trim().to_string());
    }
    let rest: String = lines.collect::<Vec<_>>().join("|");
    pieces.extend(
        rest.split('|')
            .map(|piece| piece.trim().to_string())
            .filter(|piece| !piece.is_empty()),
    );
    pieces
}
