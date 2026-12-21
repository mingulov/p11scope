
/// B2 step 1: the production streamer serializes the same bytes its
/// materialized value does, at both seal sites, both snapshot arms at
/// the early site, on small and large fixtures, healthy and rescue.
/// `to_value` collects through a sorted map, so a key-order or
/// delivery-position bug in `Serialize` shows as a byte mismatch.
/// RED before the streaming writer exists.
#[test]
fn streamed_report_is_byte_identical() {
    use crate::metrics::ConsumerFixture;
    use crate::metrics::selected_detail_driver::SelectionLedger;
    let mut fixture = ConsumerFixture::new();
    let snapshot_with_collection = fixture
        .fresh(CounterMode::Counts, 1, 5, None)
        .expect("counter fixture yields a snapshot");
    assert!(
        snapshot_with_collection.counter_collection().is_some(),
        "the Some arm must actually run the counter transform"
    );
    assert!(
        snapshot_with_collection.legacy_collection().is_none(),
        "counter snapshots carry no legacy gaps; the legacy arm below covers that transform"
    );
    // A legacy snapshot with non-clean gaps, so `with_legacy_snapshot`
    // is not a no-op in every arm (counter snapshots never carry
    // legacy gaps, including the BankGaps fault).
    let legacy_snapshot = crate::metrics::CaptureSnapshot::degraded_legacy(
        "legacy_slots",
        "twin legacy gaps".to_string(),
    );
    assert!(
        legacy_snapshot.legacy_collection().is_some(),
        "the legacy arm must actually run the legacy transform"
    );
    let ledger = SelectionLedger::new();
    let small_reports = reports_fixture();
    let small_state = state_fixture();
    let small_ev = {
        let mut ev = evidence();
        ev.verdict();
        ev
    };
    let large_reports = large_reports(500);
    let large_state = large_state(200);
    let large_ev = large_evidence(500);
    let capture = capture_fixture();
    for (label, reports, state, ev) in [
        ("profile-small", &small_reports, &small_state, &small_ev),
        ("profile-large", &large_reports, &large_state, &large_ev),
    ] {
        for (arm, snapshot_opt, ledger_opt) in [
            ("early-none", None, None),
            ("early-some", Some(&snapshot_with_collection), None),
            (
                "main-ledger",
                Some(&snapshot_with_collection),
                Some(&ledger),
            ),
            ("legacy-gaps", Some(&legacy_snapshot), None),
        ] {
            let base = VersionedEvidence::wrap(ev).into_value();
            let envelope = super::evidence_envelope(base, snapshot_opt, ledger_opt);
            let streamed = super::StreamedProfileReport::new(
                reports, ev, &envelope, state, &capture, None, false, false,
            );
            let materialized =
                serde_json::to_value(&streamed).expect("the profile streamer materializes");
            if arm == "legacy-gaps" {
                assert!(
                    materialized["evidence"].get("legacy_collection").is_some(),
                    "{label}/{arm}: the legacy transform must run"
                );
                assert!(
                    materialized["evidence"].get("counter_collection").is_none(),
                    "{label}/{arm}: a legacy snapshot carries no counter collection"
                );
            }
            if snapshot_opt.is_some_and(|snapshot| snapshot.counter_collection().is_some()) {
                assert!(
                    materialized["evidence"].get("counter_collection").is_some(),
                    "{label}/{arm}: the counter transform must run"
                );
            }
            if ledger_opt.is_some() {
                assert!(
                    materialized["evidence"].get("selected_detail").is_some(),
                    "{label}/{arm}: the ledger transform must run"
                );
            }
            let mut materialized_bytes = Vec::new();
            serde_json::to_writer_pretty(&mut materialized_bytes, &materialized).unwrap();
            let mut streamed_bytes = Vec::new();
            serde_json::to_writer_pretty(&mut streamed_bytes, &streamed).unwrap();
            assert_eq!(
                streamed_bytes, materialized_bytes,
                "{label}/{arm}: streamed bytes must equal materialized bytes"
            );
        }
    }
    for (label, reports, ev) in [
        ("metrics-small", &small_reports, &small_ev),
        ("metrics-large", &large_reports, &large_ev),
    ] {
        for (arm, snapshot_opt, ledger_opt) in [
            ("early-none", None, None),
            ("early-some", Some(&snapshot_with_collection), None),
            (
                "main-ledger",
                Some(&snapshot_with_collection),
                Some(&ledger),
            ),
            ("legacy-gaps", Some(&legacy_snapshot), None),
        ] {
            let envelope = super::evidence_envelope(
                super::metrics_evidence_base_value(ev),
                snapshot_opt,
                ledger_opt,
            );
            let streamed = super::StreamedMetricsReport::new(
                reports, ev, &envelope, &capture, None, false, false,
            );
            let materialized =
                serde_json::to_value(&streamed).expect("the metrics streamer materializes");
            if arm == "legacy-gaps" {
                assert!(
                    materialized["evidence"].get("legacy_collection").is_some(),
                    "{label}/{arm}: the legacy transform must run"
                );
            }
            let mut materialized_bytes = Vec::new();
            serde_json::to_writer_pretty(&mut materialized_bytes, &materialized).unwrap();
            let mut streamed_bytes = Vec::new();
            serde_json::to_writer_pretty(&mut streamed_bytes, &streamed).unwrap();
            assert_eq!(
                streamed_bytes, materialized_bytes,
                "{label}/{arm}: streamed bytes must equal materialized bytes"
            );
        }
    }
    // Rescue (compact + delivery): the fallback streamer carries the
    // mark in sorted position. One large case per lane, with and
    // without the ledger (the main seal without `--select-endpoint`
    // passes `None` there).
    let delivery = serde_json::json!({
        "rescued_after_output_failure": "/tmp/observed.json",
        "output_error": "simulated disk-full on -o write",
    });
    for (label, ledger_opt) in [
        ("profile-large rescue", Some(&ledger)),
        ("profile-large rescue without ledger", None),
    ] {
        let base = VersionedEvidence::wrap(&large_ev).into_value();
        let envelope =
            super::evidence_envelope(base, Some(&snapshot_with_collection), ledger_opt);
        let streamed = super::StreamedProfileReport::new(
            &large_reports,
            &large_ev,
            &envelope,
            &large_state,
            &capture,
            Some(delivery.clone()),
            false,
            false,
        );
        let materialized =
            serde_json::to_value(&streamed).expect("the profile rescue materializes");
        assert!(
            materialized.get("delivery").is_some(),
            "{label}: the rescue must carry delivery"
        );
        assert!(
            materialized["evidence"].get("counter_collection").is_some(),
            "{label}: the rescue must run the counter transform"
        );
        assert_eq!(
            materialized["evidence"].get("selected_detail").is_some(),
            ledger_opt.is_some(),
            "{label}: selected_detail follows the ledger option"
        );
        let mut materialized_bytes = Vec::new();
        serde_json::to_writer(&mut materialized_bytes, &materialized).unwrap();
        let mut streamed_bytes = Vec::new();
        serde_json::to_writer(&mut streamed_bytes, &streamed).unwrap();
        assert_eq!(
            streamed_bytes, materialized_bytes,
            "{label}: streamed bytes must equal materialized bytes"
        );
        // Delivery sorts third, between `cgroups` and `evidence`.
        let text = String::from_utf8(streamed_bytes).expect("rescue bytes are UTF-8");
        let cgroups = text.find("\"cgroups\"").expect("rescue carries cgroups");
        let marked = text.find("\"delivery\"").expect("rescue carries delivery");
        let evidence = text.find("\"evidence\"").expect("rescue carries evidence");
        assert!(
            cgroups < marked && marked < evidence,
            "{label}: delivery must sort between cgroups and evidence"
        );
    }
    for (label, ledger_opt) in [
        ("metrics-large rescue", Some(&ledger)),
        ("metrics-large rescue without ledger", None),
    ] {
        let envelope = super::evidence_envelope(
            super::metrics_evidence_base_value(&large_ev),
            Some(&snapshot_with_collection),
            ledger_opt,
        );
        let streamed = super::StreamedMetricsReport::new(
            &large_reports,
            &large_ev,
            &envelope,
            &capture,
            Some(delivery.clone()),
            false,
            false,
        );
        let materialized =
            serde_json::to_value(&streamed).expect("the metrics rescue materializes");
        assert!(
            materialized.get("delivery").is_some(),
            "{label}: the rescue must carry delivery"
        );
        assert!(
            materialized["evidence"].get("counter_collection").is_some(),
            "{label}: the rescue must run the counter transform"
        );
        assert_eq!(
            materialized["evidence"].get("selected_detail").is_some(),
            ledger_opt.is_some(),
            "{label}: selected_detail follows the ledger option"
        );
        let mut materialized_bytes = Vec::new();
        serde_json::to_writer(&mut materialized_bytes, &materialized).unwrap();
        let mut streamed_bytes = Vec::new();
        serde_json::to_writer(&mut streamed_bytes, &streamed).unwrap();
        assert_eq!(
            streamed_bytes, materialized_bytes,
            "{label}: streamed bytes must equal materialized bytes"
        );
        // Delivery sorts second, between `capture` and `evidence`.
        let text = String::from_utf8(streamed_bytes).expect("rescue bytes are UTF-8");
        let capture_pos = text.find("\"capture\"").expect("rescue carries capture");
        let marked = text.find("\"delivery\"").expect("rescue carries delivery");
        let evidence = text.find("\"evidence\"").expect("rescue carries evidence");
        assert!(
            capture_pos < marked && marked < evidence,
            "{label}: delivery must sort between capture and evidence"
        );
    }
}

/// The section key tables are byte-sorted and match the report key
/// sets exactly (11 profile, 6 metrics). The twin above would catch a
/// misorder as a byte mismatch; this names the table directly.
#[test]
fn section_key_tables_are_sorted() {
    let profile: Vec<&str> = super::PROFILE_KEYS_SORTED
        .iter()
        .map(|key| key.as_str())
        .collect();
    assert_eq!(
        profile,
        [
            "capture",
            "cgroups",
            "evidence",
            "functions",
            "lane",
            "layer_totals",
            "logins",
            "mechanisms",
            "schema",
            "sessions",
            "templates",
        ]
    );
    let mut sorted = profile.clone();
    sorted.sort_unstable();
    assert_eq!(profile, sorted, "the profile key table must be sorted");
    let metrics: Vec<&str> = super::METRICS_KEYS_SORTED
        .iter()
        .map(|key| key.as_str())
        .collect();
    assert_eq!(
        metrics,
        [
            "capture",
            "evidence",
            "functions",
            "lane",
            "layer_totals",
            "schema",
        ]
    );
    let mut sorted = metrics.clone();
    sorted.sort_unstable();
    assert_eq!(metrics, sorted, "the metrics key table must be sorted");
}

/// The R5 section walk runs only when the streamer is built to
/// measure: with `measure: false` the default path pays no tree
/// walk and `largest_section_bytes` stays zero after serializing,
/// while `measure: true` records a largest section in both lanes
/// (non-vacuous: every value costs at least one node).
#[test]
fn streamers_skip_the_section_walk_unless_measuring() {
    let reports = reports_fixture();
    let state = state_fixture();
    let mut ev = evidence();
    ev.verdict();
    let capture = capture_fixture();
    for measure in [false, true] {
        let envelope =
            super::evidence_envelope(VersionedEvidence::wrap(&ev).into_value(), None, None);
        let streamed = super::StreamedProfileReport::new(
            &reports, &ev, &envelope, &state, &capture, None, measure, false,
        );
        let bytes = serde_json::to_vec(&streamed).expect("the profile streamer serializes");
        assert!(!bytes.is_empty(), "measure={measure}: must serialize");
        if measure {
            assert!(
                streamed.largest_section_bytes() > 0,
                "measure=true must record a largest profile section"
            );
        } else {
            assert_eq!(
                streamed.largest_section_bytes(),
                0,
                "measure=false must skip the profile section walk"
            );
        }
    }
    for measure in [false, true] {
        let envelope =
            super::evidence_envelope(super::metrics_evidence_base_value(&ev), None, None);
        let streamed = super::StreamedMetricsReport::new(
            &reports, &ev, &envelope, &capture, None, measure, false,
        );
        let bytes = serde_json::to_vec(&streamed).expect("the metrics streamer serializes");
        assert!(!bytes.is_empty(), "measure={measure}: must serialize");
        if measure {
            assert!(
                streamed.largest_section_bytes() > 0,
                "measure=true must record a largest metrics section"
            );
        } else {
            assert_eq!(
                streamed.largest_section_bytes(),
                0,
                "measure=false must skip the metrics section walk"
            );
        }
    }
}

/// B2 step 3: render adds at most one large section plus the evidence
/// envelope over resident. Interim bound: the envelope carries the
/// skipped/surfaces/aliased lists and is bounded only after B3. Two
/// halves: a tight allocator-peak bound on a moderate fixture for both
/// lanes (the envelope build peaks at its live bytes plus a small
/// constant, so no hidden copy; the streamed peak is envelope live
/// plus the largest section peak plus a small constant; the tree peak
/// must violate that bound for non-vacuity), and an R5 definition pin
/// on the large fixture for both lanes (the recorded envelope plus
/// largest section wins over the tree by a pinned margin; not an
/// allocator peak — the large shape exceeds the tracker's block
/// limit, and its live spike is measured in B4).
#[test]
fn report_render_peak_stays_section_bounded() {
    use crate::metrics::ConsumerFixture;
    use crate::metrics::selected_detail_driver::SelectionLedger;
    use std::io::Write;
    struct CountingWriter {
        bytes: u64,
    }
    impl Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.bytes += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // Tight allocator-peak bound (no fixed slack): every part is
    // measured with the same allocator probe. The envelope build must
    // not hide a copy (its peak is its live bytes plus a small
    // constant), and streaming must hold at most the envelope plus one
    // section (its peak is envelope live plus the largest section peak
    // plus a small constant). The small constant covers map nodes,
    // formatter temps and the forwarding set — never a hidden evidence
    // copy, which would add the whole envelope again.
    const SMALL: u64 = 16 * 1024;
    let mut fixture = ConsumerFixture::new();
    let snapshot = fixture
        .fresh(CounterMode::Counts, 1, 5, None)
        .expect("counter fixture yields a snapshot");
    let ledger = SelectionLedger::new();
    // Allocator-peak half (both lanes, moderate fixture): sized to stay
    // under the peak tracker's 8192-block limit. Larger fixtures go
    // incomplete here; their win rides the estimate half below, which
    // has no block limit.
    let reports = large_reports(50);
    let state = large_state(25);
    let ev = large_evidence(50);
    let capture = capture_fixture();
    // Profile lane.
    {
        // Envelope build: the versioned value is built inside the
        // probe, so a hidden clone shows as peak far above live.
        let (envelope, envelope_peak) = crate::test_alloc::requested_peak_during(|| {
            super::evidence_envelope(
                VersionedEvidence::wrap(&ev).into_value(),
                Some(&snapshot),
                Some(&ledger),
            )
        });
        assert!(
            !envelope_peak.incomplete,
            "profile envelope peak report must be complete"
        );
        let envelope_live = envelope_peak.live_bytes as u64;
        assert!(
            envelope_live > 0,
            "profile envelope must hold live bytes (non-vacuous)"
        );
        drop(envelope);
        assert!(
            envelope_peak.peak_bytes as u64 <= envelope_live.saturating_add(SMALL),
            "profile envelope build must not hide a copy: peak={} live={} small={}",
            envelope_peak.peak_bytes,
            envelope_live,
            SMALL,
        );
        // Largest section peak: build and serialize each non-evidence
        // section on its own.
        let forwarding = super::forwarding_module_ids(&ev, &reports);
        let mut largest_section_peak = 0u64;
        for key in super::PROFILE_KEYS_SORTED {
            let super::ProfileKey::Section(section) = key else {
                continue;
            };
            let (_, section_peak) = crate::test_alloc::requested_peak_during(|| {
                let value = super::profile_section_value(
                    *section,
                    &reports,
                    &ev,
                    &state,
                    &capture,
                    &forwarding,
                    false,
                );
                let mut writer = CountingWriter { bytes: 0 };
                serde_json::to_writer(&mut writer, &value).unwrap();
                writer.bytes
            });
            assert!(
                !section_peak.incomplete,
                "profile section {} peak report must be complete",
                section.as_str(),
            );
            assert_eq!(
                (section_peak.live_bytes, section_peak.live_blocks),
                (0, 0),
                "profile section {} probe must not leak",
                section.as_str(),
            );
            largest_section_peak = largest_section_peak.max(section_peak.peak_bytes as u64);
        }
        assert!(
            largest_section_peak > 0,
            "profile must have a non-empty largest section (non-vacuous)"
        );
        let section_bound = envelope_live
            .saturating_add(largest_section_peak)
            .saturating_add(SMALL);
        let (tree_bytes, tree_peak) = crate::test_alloc::requested_peak_during(|| {
            let mut tree = profile_json(
                &reports,
                VersionedEvidence::wrap(&ev),
                &state,
                &capture,
                false,
            );
            tree = with_counter_snapshot(tree, &snapshot);
            tree = with_legacy_snapshot(tree, &snapshot);
            tree = crate::metrics::selected_detail_driver::with_selected_detail(tree, &ledger);
            let mut writer = CountingWriter { bytes: 0 };
            serde_json::to_writer_pretty(&mut writer, &tree).unwrap();
            writer.bytes
        });
        assert!(tree_bytes > 0, "profile tree serialization must run");
        assert!(
            !tree_peak.incomplete,
            "profile tree peak report must be complete"
        );
        assert_eq!(
            (tree_peak.live_bytes, tree_peak.live_blocks),
            (0, 0),
            "profile tree probe must not leak"
        );
        assert!(
            tree_peak.peak_bytes as u64 > section_bound,
            "profile tree must violate the section bound (non-vacuous): tree_peak={} bound={} envelope_live={} largest_section={} small={}",
            tree_peak.peak_bytes,
            section_bound,
            envelope_live,
            largest_section_peak,
            SMALL,
        );
        let (streamed_bytes, streamed_peak) = crate::test_alloc::requested_peak_during(|| {
            let envelope = super::evidence_envelope(
                VersionedEvidence::wrap(&ev).into_value(),
                Some(&snapshot),
                Some(&ledger),
            );
            let streamed = super::StreamedProfileReport::new(
                &reports, &ev, &envelope, &state, &capture, None, false, false,
            );
            let mut writer = CountingWriter { bytes: 0 };
            serde_json::to_writer_pretty(&mut writer, &streamed).unwrap();
            writer.bytes
        });
        assert!(
            streamed_bytes > 0,
            "profile streamed serialization must run"
        );
        assert_eq!(
            streamed_bytes, tree_bytes,
            "profile streamed must emit the same byte count as the tree"
        );
        assert!(
            !streamed_peak.incomplete,
            "profile streamed peak report must be complete"
        );
        assert_eq!(
            (streamed_peak.live_bytes, streamed_peak.live_blocks),
            (0, 0),
            "profile streamed probe must not leak"
        );
        assert!(
            streamed_peak.peak_bytes as u64 <= section_bound,
            "profile streamed must stay section-bounded: streamed_peak={} bound={} envelope_live={} largest_section={} small={} tree_peak={}",
            streamed_peak.peak_bytes,
            section_bound,
            envelope_live,
            largest_section_peak,
            SMALL,
            tree_peak.peak_bytes,
        );
    }
    // Metrics lane: the same tight bound on its envelope and stream.
    {
        let (envelope, envelope_peak) = crate::test_alloc::requested_peak_during(|| {
            super::evidence_envelope(
                super::metrics_evidence_base_value(&ev),
                Some(&snapshot),
                Some(&ledger),
            )
        });
        assert!(
            !envelope_peak.incomplete,
            "metrics envelope peak report must be complete"
        );
        let envelope_live = envelope_peak.live_bytes as u64;
        assert!(
            envelope_live > 0,
            "metrics envelope must hold live bytes (non-vacuous)"
        );
        drop(envelope);
        assert!(
            envelope_peak.peak_bytes as u64 <= envelope_live.saturating_add(SMALL),
            "metrics envelope build must not hide a copy: peak={} live={} small={}",
            envelope_peak.peak_bytes,
            envelope_live,
            SMALL,
        );
        let forwarding = super::forwarding_module_ids(&ev, &reports);
        let mut largest_section_peak = 0u64;
        for key in super::METRICS_KEYS_SORTED {
            let super::MetricsKey::Section(section) = key else {
                continue;
            };
            let (_, section_peak) = crate::test_alloc::requested_peak_during(|| {
                let value = super::metrics_section_value(
                    *section,
                    &reports,
                    &ev,
                    &capture,
                    &forwarding,
                    false,
                );
                let mut writer = CountingWriter { bytes: 0 };
                serde_json::to_writer(&mut writer, &value).unwrap();
                writer.bytes
            });
            assert!(
                !section_peak.incomplete,
                "metrics section {} peak report must be complete",
                section.as_str(),
            );
            assert_eq!(
                (section_peak.live_bytes, section_peak.live_blocks),
                (0, 0),
                "metrics section {} probe must not leak",
                section.as_str(),
            );
            largest_section_peak = largest_section_peak.max(section_peak.peak_bytes as u64);
        }
        assert!(
            largest_section_peak > 0,
            "metrics must have a non-empty largest section (non-vacuous)"
        );
        let section_bound = envelope_live
            .saturating_add(largest_section_peak)
            .saturating_add(SMALL);
        let (tree_bytes, tree_peak) = crate::test_alloc::requested_peak_during(|| {
            let mut tree = json(&reports, &ev, &capture, false);
            tree = with_counter_snapshot(tree, &snapshot);
            tree = with_legacy_snapshot(tree, &snapshot);
            tree = crate::metrics::selected_detail_driver::with_selected_detail(tree, &ledger);
            let mut writer = CountingWriter { bytes: 0 };
            serde_json::to_writer_pretty(&mut writer, &tree).unwrap();
            writer.bytes
        });
        assert!(tree_bytes > 0, "metrics tree serialization must run");
        assert!(
            !tree_peak.incomplete,
            "metrics tree peak report must be complete"
        );
        assert_eq!(
            (tree_peak.live_bytes, tree_peak.live_blocks),
            (0, 0),
            "metrics tree probe must not leak"
        );
        assert!(
            tree_peak.peak_bytes as u64 > section_bound,
            "metrics tree must violate the section bound (non-vacuous): tree_peak={} bound={} envelope_live={} largest_section={} small={}",
            tree_peak.peak_bytes,
            section_bound,
            envelope_live,
            largest_section_peak,
            SMALL,
        );
        let (streamed_bytes, streamed_peak) = crate::test_alloc::requested_peak_during(|| {
            let envelope = super::evidence_envelope(
                super::metrics_evidence_base_value(&ev),
                Some(&snapshot),
                Some(&ledger),
            );
            let streamed = super::StreamedMetricsReport::new(
                &reports, &ev, &envelope, &capture, None, false, false,
            );
            let mut writer = CountingWriter { bytes: 0 };
            serde_json::to_writer_pretty(&mut writer, &streamed).unwrap();
            writer.bytes
        });
        assert!(
            streamed_bytes > 0,
            "metrics streamed serialization must run"
        );
        assert_eq!(
            streamed_bytes, tree_bytes,
            "metrics streamed must emit the same byte count as the tree"
        );
        assert!(
            !streamed_peak.incomplete,
            "metrics streamed peak report must be complete"
        );
        assert_eq!(
            (streamed_peak.live_bytes, streamed_peak.live_blocks),
            (0, 0),
            "metrics streamed probe must not leak"
        );
        assert!(
            streamed_peak.peak_bytes as u64 <= section_bound,
            "metrics streamed must stay section-bounded: streamed_peak={} bound={} envelope_live={} largest_section={} small={} tree_peak={}",
            streamed_peak.peak_bytes,
            section_bound,
            envelope_live,
            largest_section_peak,
            SMALL,
            tree_peak.peak_bytes,
        );
    }
    // R5 definition pin (both lanes, large fixture, no peak
    // tracker): this half pins how R5 is defined — the envelope plus
    // the largest section, both in `json_value_bytes` units, with the
    // largest section taken from the production streamer's own
    // recording during serialization — not an allocator peak (the
    // large shape exceeds the peak tracker's block limit; its live
    // spike is measured in B4). The fixture stays at 500/200/500 like
    // the byte-diff twin, with many discovery modules so the capture
    // section joins functions and mechanisms as a third large. The win
    // is the tree estimate minus the recorded R5; thresholds sit far
    // below the measured win (see failure text for actuals).
    {
        let big_reports = large_reports(500);
        let big_state = large_state(200);
        let big_ev = large_evidence_many_modules(500, 200);
        let mut tree = profile_json(
            &big_reports,
            VersionedEvidence::wrap(&big_ev),
            &big_state,
            &capture,
            false,
        );
        tree = with_counter_snapshot(tree, &snapshot);
        tree = with_legacy_snapshot(tree, &snapshot);
        tree = crate::metrics::selected_detail_driver::with_selected_detail(tree, &ledger);
        let tree_estimate = crate::memory_counters::json_value_bytes(&tree);
        let envelope = super::evidence_envelope(
            VersionedEvidence::wrap(&big_ev).into_value(),
            Some(&snapshot),
            Some(&ledger),
        );
        let streamer = super::StreamedProfileReport::new(
            &big_reports,
            &big_ev,
            &envelope,
            &big_state,
            &capture,
            None,
            true,
            false,
        );
        let mut writer = CountingWriter { bytes: 0 };
        serde_json::to_writer_pretty(&mut writer, &streamer).unwrap();
        assert!(writer.bytes > 0, "profile R5 pin must serialize");
        let largest = streamer.largest_section_bytes();
        assert!(
            largest > 0,
            "profile R5 pin must record a largest section (non-vacuous)"
        );
        let r5 = crate::memory_counters::json_value_bytes(&envelope).saturating_add(largest);
        assert!(
            tree_estimate > r5.saturating_add(100 * 1024),
            "profile R5 win must exceed 100 KiB: tree={} r5={}",
            tree_estimate,
            r5,
        );
    }
    {
        let big_reports = large_reports(500);
        let big_ev = large_evidence_many_modules(500, 200);
        let mut tree = json(&big_reports, &big_ev, &capture, false);
        tree = with_counter_snapshot(tree, &snapshot);
        tree = with_legacy_snapshot(tree, &snapshot);
        tree = crate::metrics::selected_detail_driver::with_selected_detail(tree, &ledger);
        let tree_estimate = crate::memory_counters::json_value_bytes(&tree);
        let envelope = super::evidence_envelope(
            super::metrics_evidence_base_value(&big_ev),
            Some(&snapshot),
            Some(&ledger),
        );
        let streamer = super::StreamedMetricsReport::new(
            &big_reports,
            &big_ev,
            &envelope,
            &capture,
            None,
            true,
            false,
        );
        let mut writer = CountingWriter { bytes: 0 };
        serde_json::to_writer_pretty(&mut writer, &streamer).unwrap();
        assert!(writer.bytes > 0, "metrics R5 pin must serialize");
        let largest = streamer.largest_section_bytes();
        assert!(
            largest > 0,
            "metrics R5 pin must record a largest section (non-vacuous)"
        );
        let r5 = crate::memory_counters::json_value_bytes(&envelope).saturating_add(largest);
        assert!(
            tree_estimate > r5.saturating_add(20 * 1024),
            "metrics R5 win must exceed 20 KiB: tree={} r5={}",
            tree_estimate,
            r5,
        );
    }
}
fn nullable_check_pair(name: &str, value: &serde_json::Value) {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/nullable-pairs");
    let path = dir.join(format!("{name}.json"));
    let text = serde_json::to_string_pretty(value).expect("pair serializes") + "\n";
    if std::env::var("BLESS").is_ok() {
        std::fs::create_dir_all(&dir).expect("fixture dir");
        std::fs::write(&path, &text).expect("write fixture");
    } else {
        let committed = std::fs::read_to_string(&path)
            .expect("committed fixture exists; BLESS=1 to create");
        assert_eq!(
            committed, text,
            "fixture drift for {name}; re-bless with BLESS=1"
        );
    }
}

fn nullable_evidence_none() -> Evidence {
    use p11scope_manifest::manifest::{
        SelectionNameClass as Name, SelectionVersionClass as Version,
    };
    let mut ev = evidence();
    // evidence() carries unit-test placeholders here; use production
    // values (verdict "PARTIAL", the fixed 64 KiB terminal bound).
    ev.completeness = "PARTIAL";
    ev.scheduling.terminal_drain_bound = 65536;
    // Unknown ring accounts: both subsections omit their keys.
    ev.ring_accounting = super::RingAccountingEvidence::unknown();
    ev.p11scope_env = snapshot_env(|_| None);
    ev.interface_selection.tuples = vec![SelectionTuple {
        module: 0,
        request: SelectionRequest {
            name: Name::ExactStandard,
            version: Version::V3_0,
            flags: 0,
        },
        rv: 1,
        result: None,
        table_match: false,
        inventory_matches: vec![],
        authority: SelectionAuthority::None,
        count: 1,
    }];
    ev.scheduling.resource.start = Default::default();
    ev.scheduling.resource.readiness = Default::default();
    ev.scheduling.resource.end = Default::default();
    ev.scheduling.resource.last_periodic = Default::default();
    ev.scheduling.resource.max_rss_kb = None;
    ev
}

fn nullable_evidence_some() -> Evidence {
    use p11scope_manifest::manifest::{
        SelectionNameClass as Name, SelectionVersionClass as Version,
    };
    let mut ev = evidence();
    ev.completeness = "COMPLETE";
    ev.scheduling.terminal_drain_bound = 65536;
    ev.p11scope_env = snapshot_env(|_| Some("1".to_string()));
    let exact = SelectionRequest {
        name: Name::ExactStandard,
        version: Version::V3_0,
        flags: 0,
    };
    ev.interface_selection.tuples = vec![SelectionTuple {
        module: 0,
        request: exact,
        rv: 0,
        result: Some(exact),
        table_match: true,
        inventory_matches: vec![SelectionMatch {
            surface: 0,
            name_agrees: true,
            version_agrees: true,
        }],
        authority: SelectionAuthority::Inventory,
        count: 1,
    }];
    for sample in [
        &mut ev.scheduling.resource.start,
        &mut ev.scheduling.resource.readiness,
        &mut ev.scheduling.resource.end,
        &mut ev.scheduling.resource.last_periodic,
    ] {
        sample.utime_ms = Some(11);
        sample.stime_ms = Some(7);
        sample.rss_kb = Some(1024);
        sample.read_bytes = Some(4096);
        sample.write_bytes = Some(2048);
    }
    ev.scheduling.resource.max_rss_kb = Some(2048);
    ev.attach_gap_ms = Some(3);
    ev.handoff_child_pid = Some(4242);
    ev
}

fn nullable_caller_none() -> CaptureCaller {
    CaptureCaller {
        exe: None,
        exe_unknown_reason: Some("fixture: exe unreadable"),
        exe_id: None,
        exec_to_exe: None,
    }
}

fn nullable_caller_some(exec_to_exe: Option<String>) -> CaptureCaller {
    CaptureCaller {
        exe: Some("/opt/target/harness".to_string()),
        exe_unknown_reason: None,
        exe_id: Some((8, 42)),
        exec_to_exe,
    }
}
