
fn drive_r4_stop_row(row: &R4Row) {
    use crate::semantics_objects::journal::joint_audit::{
        CAPTURE_ENDED_SUBJECT, FALLBACK_FENCED_SUBJECT, STOP_LOSS_UNATTRIBUTED_SUBJECT,
        capture_ended_reason, stop_loss_unattributed_reason,
    };
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let pre_push_census = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .retained_census_len_for_test();
    match row.push {
        R4Push::Complete => fixture.push_two("C_SignInit", 2),
        R4Push::Endless => fixture.push_two_without_end("C_SignInit", 2),
    }
    if row.begin_only {
        fixture.push_two_begin_only("C_SignInit", 3);
    }
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    // New natives, oldest first: staged (lower ordinals, admitted at
    // the tick) then begin-only (higher ordinals, ingested after).
    // Every seam below returns false on a miss, so a mis-partition
    // fails loudly instead of corrupting the wrong entry.
    let mut opens: Vec<(u64, u64, u64)> = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .retained_starts_for_test();
    opens.sort_by_key(|open| (open.2, open.0, open.1));
    let staged_count = 2;
    let unclaimed_count = usize::from(row.begin_only) * 2;
    assert_eq!(
        opens.len(),
        staged_count + unclaimed_count,
        "{}: control: the pushed calls are all retained",
        row.name,
    );
    let staged: Vec<(u64, u64)> = opens
        .iter()
        .take(staged_count)
        .map(|open| (open.0, open.1))
        .collect();
    let unclaimed: Vec<(u64, u64)> = opens
        .iter()
        .skip(staged_count)
        .map(|open| (open.0, open.1))
        .collect();
    if row.begin_only {
        for native in &staged {
            assert!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter()
                    .open_end_clock_for_test(*native)
                    .is_some()
                    == (row.push == R4Push::Complete),
                "{}: control: staged natives carry the pushed shape",
                row.name,
            );
        }
        for native in &unclaimed {
            assert!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter()
                    .open_end_clock_for_test(*native)
                    .is_none(),
                "{}: control: begin-only natives never grew an END",
                row.name,
            );
        }
    }
    // Exact slot: every pushed call shares the fixture slot for
    // (file 0, C_SignInit); the loss must consume exactly these.
    let expected_slot = fixture.scene.real.h0.0.borrow().io.slot(0, "C_SignInit");
    for native in staged.iter().chain(unclaimed.iter()) {
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .retained_start_slot_for_test(*native),
            Some(expected_slot),
            "{}: control: the pushed call's exact slot",
            row.name,
        );
    }
    let wrong_far = u64::MAX - 1;
    for native in &staged {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut();
        let posed = match row.corrupt {
            R4Corrupt::None => true,
            R4Corrupt::EndPastFrontier => {
                adapter.shift_open_end_past_frontier_for_test(*native, wrong_far)
            }
            R4Corrupt::BeginPastFrontier => {
                adapter.shift_open_begin_past_frontier_for_test(*native, wrong_far)
            }
            R4Corrupt::Abandon => adapter.pose_open_abandon_for_test(*native, 0),
            R4Corrupt::Corroborated => adapter.pose_open_corroborated_for_test(*native, 1),
            R4Corrupt::RawNone => adapter.clear_open_raw_resource_for_test(*native),
            R4Corrupt::MultiClaim => adapter.pose_extra_claim_for_test(*native, u64::MAX),
            R4Corrupt::TwoKeys => adapter.pose_sibling_claim_for_test(*native, u64::MAX),
            R4Corrupt::OriginWrong => adapter.replace_collected_origin_for_test(
                *native,
                Some(
                    crate::semantics_objects::journal::joint_driver::CollectedCallOrigin::scripted(
                        u64::MAX,
                    ),
                ),
            ),
            R4Corrupt::EntryStamp => adapter.patch_open_end_stamp_for_test(*native),
            R4Corrupt::TsShift => {
                let clock = adapter.open_end_clock_for_test(*native);
                clock.is_some_and(|(_, ts, duration)| {
                    adapter.shift_open_end_clock_for_test(
                        *native,
                        ts.saturating_add(1000),
                        duration.saturating_add(1000),
                    )
                })
            }
            R4Corrupt::DurationShift => {
                let clock = adapter.open_end_clock_for_test(*native);
                clock.is_some_and(|(_, ts, duration)| {
                    adapter.shift_open_end_clock_for_test(*native, ts, duration.saturating_add(1))
                })
            }
            R4Corrupt::LedgerBreak => adapter.release_open_ledger_for_test(*native),
            R4Corrupt::FloorDrop => adapter.drop_open_return_floor_for_test(*native),
            R4Corrupt::ClaimRv => adapter.corrupt_claim_rv_for_test(*native),
            R4Corrupt::ImageForeign => {
                adapter.replace_open_image_for_test(*native, (wrong_far, wrong_far - 1))
            }
            R4Corrupt::S1Only => adapter.pose_open_s1only_for_test(*native),
            R4Corrupt::HeadNoNative => true,
            R4Corrupt::OpenDropped | R4Corrupt::OpenDroppedHeadless => {
                adapter.drop_open_for_test(*native)
            }
        };
        assert!(posed, "{}: control: the corruption poses", row.name);
    }
    if matches!(
        row.corrupt,
        R4Corrupt::HeadNoNative | R4Corrupt::OpenDroppedHeadless
    ) {
        let targets: Vec<_> = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feed_targets()
            .collect();
        assert_eq!(targets.len(), 2, "{}: control: two feeds", row.name);
        for target in &targets {
            assert!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry_mut()
                    .clear_joint_staged_head_invocation_for_test(target),
                "{}: control: the head invocation clears",
                row.name,
            );
        }
    }
    let unclaimed_images: Vec<(u64, u64)> = unclaimed
        .iter()
        .map(|native| {
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .retained_start_image_for_test(*native)
                .expect("unclaimed image")
        })
        .collect();
    for native in &unclaimed {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut();
        let posed = match row.unclaimed {
            R4Unclaimed::None => true,
            R4Unclaimed::ForgeStale => adapter.forge_stale_claim_for_test(*native, u64::MAX),
            R4Unclaimed::ForgeStaleForeign => {
                adapter.forge_stale_claim_for_test(*native, u64::MAX)
                    && adapter.replace_open_image_for_test(*native, (wrong_far, wrong_far - 1))
            }
            R4Unclaimed::SiblingKey => adapter.pose_sibling_key_for_test(*native),
            R4Unclaimed::ShiftBegin => {
                adapter.shift_open_begin_past_frontier_for_test(*native, wrong_far)
            }
        };
        assert!(posed, "{}: control: the unclaimed setup poses", row.name);
    }
    let before = fixture.feeds();
    let seal_opens = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .retained_starts_for_test();
    let seal_claims = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    let h0 = fixture.scene.real.h0.clone();
    enum Takes<'a> {
        Native(NativeFrameBirths<'a>),
        Scripted(FailTakesAlways),
    }
    let mut takes = match row.takes {
        R4Takes::StoppedCapture => {
            let _ = h0.0.borrow_mut().capture.stop();
            assert!(
                h0.0.borrow().capture.stop.stopped,
                "{}: control: the capture is stopped",
                row.name,
            );
            Takes::Native(NativeFrameBirths {
                h0: &h0,
                attached: &fixture.attached,
                retained: &mut fixture.births,
                seen: Vec::new(),
                unreadable: false,
            })
        }
        R4Takes::ScriptedStopped => Takes::Scripted(FailTakesAlways {
            refusal: BirthObservationRefusal::Stopped,
        }),
    };
    let mut steps = Vec::new();
    let mut first_err = None;
    let mut completed = false;
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        for _ in 0..16 {
            let sealed = match &mut takes {
                Takes::Native(takes) => frame.seal_next(&mut ports, takes, &fault),
                Takes::Scripted(takes) => frame.seal_next(&mut ports, takes, &fault),
            };
            if let Err(refusal) = sealed {
                first_err = Some(refusal);
                break;
            }
            let delivered = frame.deliver_next(&mut ports);
            match delivered {
                Err(refusal) => {
                    first_err = Some(refusal);
                    break;
                }
                Ok(progress) => {
                    let done = progress == QuantumSealProgress::Complete;
                    steps.push(progress);
                    if done {
                        completed = true;
                        break;
                    }
                }
            }
        }
    }
    drop(takes);
    let feeds = fixture.feeds();
    let registry = fixture.scene.real.scene.coordinator.registry();
    let mut ended: Vec<_> = registry
        .gaps()
        .iter()
        .cloned()
        .chain(registry.staged_gaps_for_test())
        .filter(|gap| gap.subject == CAPTURE_ENDED_SUBJECT)
        .collect();
    ended.sort_by_key(|gap| gap.caller);
    let mut unattributed: Vec<_> = registry
        .gaps()
        .iter()
        .cloned()
        .chain(registry.staged_gaps_for_test())
        .filter(|gap| gap.subject == STOP_LOSS_UNATTRIBUTED_SUBJECT)
        .collect();
    unattributed.sort_by_key(|gap| gap.reason.clone());
    match row.expect {
        R4Expect::Loss { replayed, disposed } => {
            assert_eq!(
                first_err, None,
                "{}: the fallback publishes (got {first_err:?})",
                row.name,
            );
            assert!(completed, "{}: the frame completes", row.name);
            assert_eq!(
                steps,
                vec![
                    QuantumSealProgress::LocalPending,
                    QuantumSealProgress::Complete,
                ],
                "{}: each consumer falls back on its first visit; nothing retries",
                row.name,
            );
            assert_eq!(feeds.len(), 2, "{}: two feeds", row.name);
            assert!(
                feeds
                    .iter()
                    .all(|feed| feed.staged == 0 && feed.fallback && !feed.degraded),
                "{}: both feeds fall back with nothing left staged",
                row.name,
            );
            for feed in &feeds {
                let was = before
                    .iter()
                    .find(|old| old.id == feed.id)
                    .expect("feed persists");
                assert_eq!(
                    feed.reduced - was.reduced,
                    replayed,
                    "{}: exact replayed delta",
                    row.name,
                );
                assert_eq!(
                    feed.disposed - was.disposed,
                    disposed,
                    "{}: exact disposed delta",
                    row.name,
                );
            }
            let units = replayed + disposed;
            let mut expected: Vec<_> = feeds
                .iter()
                .map(|feed| crate::discovery::caller_registry::RegistryGap {
                    caller: Some(feed.caller),
                    module: None,
                    pid: None,
                    subject: CAPTURE_ENDED_SUBJECT.to_string(),
                    reason: capture_ended_reason(BirthObservationRefusal::Stopped, units as usize),
                    budget: None,
                    units: Some(units),
                })
                .collect();
            expected.sort_by_key(|gap| gap.caller);
            assert_eq!(
                ended, expected,
                "{}: one capture-ended gap per feed with exact (instance, count)",
                row.name,
            );
            assert!(
                registry
                    .gaps()
                    .iter()
                    .cloned()
                    .chain(registry.staged_gaps_for_test())
                    .all(|gap| gap.subject != FALLBACK_FENCED_SUBJECT),
                "{}: a capture-ended close never names its calls twice",
                row.name,
            );
            // N1 consistency: the feed's typed disposed counter and the
            // gap's typed units agree on every feed.
            for feed in &feeds {
                let was = before
                    .iter()
                    .find(|old| old.id == feed.id)
                    .expect("feed persists");
                let gap = ended
                    .iter()
                    .find(|gap| gap.caller == Some(feed.caller))
                    .expect("per-feed gap");
                assert_eq!(
                    feed.disposed - was.disposed + (feed.reduced - was.reduced),
                    gap.units.expect("typed units"),
                    "{}: N1: disposed+replayed deltas equal the typed gap units",
                    row.name,
                );
            }
            let mut expected_unattributed: Vec<_> = unclaimed_images
                .iter()
                .take(row.unattributed_rows)
                .map(|image| crate::discovery::caller_registry::RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: STOP_LOSS_UNATTRIBUTED_SUBJECT.to_string(),
                    reason: stop_loss_unattributed_reason(
                        BirthObservationRefusal::Stopped,
                        *image,
                        1,
                    ),
                    budget: None,
                    units: Some(1),
                })
                .collect();
            expected_unattributed.sort_by_key(|gap| gap.reason.clone());
            assert_eq!(
                unattributed, expected_unattributed,
                "{}: exact caller-less per-image rows",
                row.name,
            );
            let owner = fixture.scene.real.scene.coordinator.joint_capture();
            assert!(
                owner.adapter().retained_starts_for_test().is_empty(),
                "{}: the loss consumes every open entry",
                row.name,
            );
            assert_eq!(
                owner.adapter().invocation_claims_for_test().0,
                row.leftover_claims,
                "{}: exact leftover claims",
                row.name,
            );
            // N6: every consumed open released its census member.
            assert_eq!(
                owner.adapter().retained_census_len_for_test(),
                pre_push_census,
                "{}: N6: the retained census balances",
                row.name,
            );
        }
        R4Expect::Refuse => {
            assert_eq!(
                first_err,
                Some(RawQuantumRefusal::DispositionMismatch),
                "{}: the custody check refuses the delivery",
                row.name,
            );
            let owner = fixture.scene.real.scene.coordinator.joint_capture();
            assert_eq!(
                owner.adapter().retained_starts_for_test(),
                seal_opens,
                "{}: B4: a refusal changes no open entry",
                row.name,
            );
            assert_eq!(
                owner.adapter().invocation_claims_for_test(),
                seal_claims,
                "{}: B4: a refusal changes no claim",
                row.name,
            );
            for feed in &feeds {
                let was = before
                    .iter()
                    .find(|old| old.id == feed.id)
                    .expect("feed persists");
                assert_eq!(feed.staged, was.staged, "{}: staged intact", row.name);
                assert_eq!(feed.reduced, was.reduced, "{}: reduced intact", row.name);
                assert_eq!(feed.disposed, was.disposed, "{}: disposed intact", row.name);
            }
            assert!(
                ended.is_empty(),
                "{}: B4: a refusal counts no per-consumer loss (got {ended:?})",
                row.name,
            );
            assert!(
                unattributed.is_empty(),
                "{}: B4: a refusal counts no unattributed loss",
                row.name,
            );
        }
    }
}

#[test]
fn joint_stop_loss_predicate_table_publishes_counted_loss() {
    use R4Corrupt as C;
    use R4Expect as E;
    use R4Push as P;
    use R4Takes as T;
    use R4Unclaimed as U;
    let loss = E::Loss {
        replayed: 0,
        disposed: 1,
    };
    let rows = [
        // Control: a complete entry still replays at stop.
        R4Row {
            name: "complete_replays",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::None,
            unclaimed: U::None,
            expect: E::Loss {
                replayed: 1,
                disposed: 0,
            },
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // S0: END missing.
        R4Row {
            name: "end_none",
            push: P::Endless,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::None,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // S0a: END past the frontier.
        R4Row {
            name: "end_past_frontier",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::EndPastFrontier,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // S0a: BEGIN past the frontier (END-less isolates the
        // ordinal; the END-present shape also breaks the ledger link
        // and refuses, pinned in the custody table).
        R4Row {
            name: "begin_past_frontier_endless",
            push: P::Endless,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::BeginPastFrontier,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // S0a: abandon staged (END present and END-less).
        R4Row {
            name: "abandon_end",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::Abandon,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        R4Row {
            name: "abandon_endless",
            push: P::Endless,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::Abandon,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // S0a: corroborated return.
        R4Row {
            name: "corroborated",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::Corroborated,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // S0a: no resource lineage (END present and END-less).
        R4Row {
            name: "raw_none_end",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::RawNone,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        R4Row {
            name: "raw_none_endless",
            push: P::Endless,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::RawNone,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // S0a: several claims under one key (one staged).
        R4Row {
            name: "multi_claim",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::MultiClaim,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // S0a: a claim under two keys (the sibling claim survives).
        R4Row {
            name: "two_keys",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::TwoKeys,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 2,
            unattributed_rows: 0,
        },
        // Collected origin names another admission (END present and
        // END-less).
        R4Row {
            name: "origin_wrong_end",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::OriginWrong,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        R4Row {
            name: "origin_wrong_endless",
            push: P::Endless,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::OriginWrong,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // END disagrees with BEGIN (continuity stamp only).
        R4Row {
            name: "end_disagree",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::EntryStamp,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // END timestamp disagrees with the admitted return.
        R4Row {
            name: "ts_shift",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::TsShift,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // Other-owner entries skip into the counted difference.
        R4Row {
            name: "s1only_skip",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::S1Only,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // S0b: staged head with no native original.
        R4Row {
            name: "head_no_native",
            push: P::Endless,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::HeadNoNative,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // S0b: staged head with an invocation whose open entry is
        // gone (its claims stay): the unmapped-present arm finds no
        // entry and disposes the counted difference.
        R4Row {
            name: "open_dropped_end",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::OpenDropped,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 2,
            unattributed_rows: 0,
        },
        // S0b: staged head whose open entry is gone (its claims stay).
        R4Row {
            name: "open_dropped",
            push: P::Endless,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::OpenDropped,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 2,
            unattributed_rows: 0,
        },
        R4Row {
            name: "open_dropped_headless",
            push: P::Endless,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::OpenDroppedHeadless,
            unclaimed: U::None,
            expect: loss,
            leftover_claims: 2,
            unattributed_rows: 0,
        },
        // N2: live keys at stop. Stale claimed-but-unstaged opens
        // release silently (the gap counts only the staged call).
        R4Row {
            name: "stale_silent_live_keys",
            push: P::Endless,
            begin_only: true,
            takes: T::ScriptedStopped,
            corrupt: C::None,
            unclaimed: U::ForgeStale,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // N2: live keys at stop. Unclaimed sole-image opens count
        // under their consumer (staged 1 + unclaimed 1 per feed).
        R4Row {
            name: "unclaimed_live_keys",
            push: P::Endless,
            begin_only: true,
            takes: T::ScriptedStopped,
            corrupt: C::None,
            unclaimed: U::None,
            expect: E::Loss {
                replayed: 0,
                disposed: 2,
            },
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // B2: two keys on one image -> caller-less per-image row; the
        // per-consumer gap counts only the staged call.
        R4Row {
            name: "two_keys_one_image_unattributed",
            push: P::Endless,
            begin_only: true,
            takes: T::ScriptedStopped,
            corrupt: C::None,
            unclaimed: U::SiblingKey,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 2,
        },
        // B2: post-frontier open -> caller-less per-image row.
        R4Row {
            name: "post_frontier_unattributed",
            push: P::Endless,
            begin_only: true,
            takes: T::ScriptedStopped,
            corrupt: C::None,
            unclaimed: U::ShiftBegin,
            expect: loss,
            leftover_claims: 0,
            unattributed_rows: 2,
        },
        // Stopped take, live keys (a fixture stop ends takes, not
        // key eras): unclaimed sole-image opens count under their
        // consumer exactly like the scripted-takes twin above.
        R4Row {
            name: "unclaimed_stopped_take",
            push: P::Endless,
            begin_only: true,
            takes: T::StoppedCapture,
            corrupt: C::None,
            unclaimed: U::None,
            expect: E::Loss {
                replayed: 0,
                disposed: 2,
            },
            leftover_claims: 0,
            unattributed_rows: 0,
        },
    ];
    for row in &rows {
        eprintln!("stop-loss loss row: {}", row.name);
        drive_r4_stop_row(row);
    }
}
