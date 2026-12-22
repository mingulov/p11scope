
impl BlockedTwin {
    /// The deferral is neither silent admission nor silent loss.
    fn assert_the_head_deferred(&mut self,
        contexts_before: &BTreeMap<u32, Vec<u16>>,
        before: &BeforeDispatch,
    ) {
        const WHAT: &str = TWIN;
        let Self { engine, owned, owned2, head_pid, .. } = self;
        let head_pid = *head_pid;
        // The twin predicates, mirroring the unit twin on genuine records.
        //
        // Controller ruling (r5, on r3 PARTIAL 62dd42525): the superseded
        // refuse-on-full pins (truncated 1, dropped 1, explicit loss) are
        // re-cut to the approved design section 5.2 defer-not-drop contract
        // (owner 3a2): the all-blocked head defers — no truncation, no
        // dropped age, one unfinished row — and later service ticks admit
        // it. The negative control below pins that the deferral is neither
        // silent admission nor silent loss.
        assert_eq!(
            engine.intake.discovery_truncated, 0,
            "{WHAT}: the all-blocked head defers without truncation"
        );
        assert_eq!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .filter(|skip| skip.subject == "live discovery refresh"
                    && skip.reason
                        == "refresh requests exceeded the bounded pending queue; work remains unfinished")
                .count(),
            1,
            "{WHAT}: the all-blocked head defers into one unfinished row"
        );
        assert!(
            !head_service_state(engine, head_pid, 0).requested,
            "{WHAT}: a deferred head leaves no request behind"
        );
        assert_eq!(
            engine.newcomer.newcomer_ages.dropped_unknown, 0,
            "{WHAT}: a deferred head drops no age; it samples at admission"
        );
        assert!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .any(|skip| skip.subject == "live discovery refresh"
                    && skip.reason.contains("exceeded the bounded pending queue")),
            "{WHAT}: the deferral publishes one unfinished row: {:?}",
            engine.publish.counters.object_skips
        );
        // Negative control: deferral is neither silent admission nor silent
        // loss. At dispatch (no service has run yet) the head holds no view
        // and no loader ticket changed hands — the work is pending, visible
        // only in the one unfinished row above. (Service ticks later may
        // legitimately admit a tracking view for the head; what stays
        // deferred is its service: no request, no arming, no ticket.)
        assert!(
            head_viewless(engine, head_pid),
            "{WHAT}: the deferred head holds no view before service"
        );
        assert_eq!(
            engine.loader.loader_arms, 256,
            "{WHAT}: the deferred head arms nothing before service"
        );
        assert_eq!(
            engine.turnover.deep_scans, before.scans,
            "{WHAT}: the all-blocked deferral runs zero safe scans"
        );
        assert_eq!(
            engine.pressure.pressure_attempts, before.attempts,
            "{WHAT}: no selection was ever attempted"
        );
        assert_eq!(
            engine.pressure.pressure_service_passes, before.passes,
            "{WHAT}: the deferral runs no service transaction"
        );
        // No capacity reset: every obligation survives identical.
        assert_eq!(
            minted_ids(engine),
            (1..=256).collect::<BTreeSet<_>>(),
            "{WHAT}: all 256 contexts survive"
        );
        let contexts_after: BTreeMap<u32, Vec<u16>> = engine
            .view_table.views
            .iter()
            .filter(|view| owned.contains(&view.pid()))
            .map(|view| {
                (
                    view.pid(),
                    engine
                        .loader_registry
                        .ids_for_view(view.id())
                        .iter()
                        .map(|id| id.get())
                        .collect(),
                )
            })
            .collect();
        assert_eq!(
            contexts_after, *contexts_before,
            "{WHAT}: all 256 live contexts survive the deferral identical"
        );
        assert_no_ambient_arms(engine, owned2, WHAT);
        for view in &engine.view_table.views {
            if owned.contains(&view.pid()) {
                assert!(
                    view.still_the_same(),
                    "{WHAT}: retained pid {} stays live",
                    view.pid()
                );
            }
        }
        assert!(
            engine.retire.retirement_intents.is_empty(),
            "{WHAT}: the blocked pass queues no retirements"
        );
    }

    /// Pins the state ordinary service starts from.
    fn pin_the_full_map(&mut self) -> BeforeSuffix {
        const WHAT: &str = TWIN;
        let Self { engine, owned, head_pid, .. } = self;
        let head_pid = *head_pid;
        let minted_before_suffix = minted_ids(engine).len();
        assert_eq!(
            minted_before_suffix, 256,
            "{WHAT}: the suffix starts with all 256 obligations live"
        );
        assert_eq!(
            engine.loader.loader_arms, 256,
            "{WHAT}: the suffix starts with no arming past the checkpoint"
        );
        let probation_before_suffix = engine.turnover.probationary_completions;
        let scans_before_suffix = engine.turnover.deep_scans;
        // At-capacity identity: the exact resident view set enters the
        // suffix here. A lost view is not a retirement: the per-tick
        // census fails on any membership change, so drops can never hide
        // as minted shrinkage. Identity carries each view's allocation
        // generation from the view log (numeric IDs recycle), so a
        // same-id replacement fails even with the pid unchanged.
        let views_before_suffix = suffix_tick_snapshot(engine, Some(head_pid));
        assert_eq!(
            views_before_suffix.views.len(),
            256,
            "{WHAT}: the suffix starts with all 256 owned views resident"
        );
        assert!(
            views_before_suffix
                .views
                .iter()
                .all(|(_, _, generation)| *generation > 0),
            "{WHAT}: every suffix view was allocated through the view log"
        );
        assert!(
            views_before_suffix
                .views
                .iter()
                .all(|(_, pid, _)| owned.contains(pid)),
            "{WHAT}: every suffix view is an owned provider"
        );
        // Lossy arming failures file "live loader arming" skips; the
        // suffix must file none (deferred and unarmable outcomes file
        // nothing and stay allowed).
        let arming_skips_before_suffix = engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live loader arming")
            .count();
        BeforeSuffix {
            views: views_before_suffix,
            minted: minted_before_suffix,
            probation: probation_before_suffix,
            scans: scans_before_suffix,
            arming_skips: arming_skips_before_suffix,
        }
    }

    /// Runs eight full ticks and judges each; returns the lowest armed count.
    fn serve_the_full_map(&mut self, before: &BeforeSuffix, latch: &mut HeadLatch) -> usize {
        const WHAT: &str = TWIN;
        let Self { engine, session, owned, head_pid, .. } = self;
        let head_pid = *head_pid;
        // FIFO progress through ordinary service, driven deterministically:
        // a bounded run of forced full ticks. The force flag only runs the
        // production drain+tick when the ring is idle; the tick itself is
        // ordinary service (enumerate, scan, retire, rescan, rearm), the same
        // tick ambient bursts would trigger, minus storm-timing flakiness.
        //
        // Only progress, the sticky unfinished row and the head's eventual
        // admission are pinned here. The map is deliberately NOT pinned
        // empty: at live-256 the post-retirement
        // rescan systematically defers (the initial scan phase consumes the
        // tick quantum scan-until-expiry over the 256 refreshed views, and
        // retirement detaches add wall-time, so refilled requests are
        // retained while their contexts retire). Once the 256-request
        // rotation nears completion, later ticks may rearm retired owned
        // views through recycled loader slots (slots recycle under
        // pressure with fresh incarnations, per
        // `loader_registry_reuses_freed_slots_and_retires_contexts`; never
        // fresh IDs past 256; hosted traces rearm after near-empty ticks
        // and idle after fully drained ones). Whether rearm lands inside
        // the fixed 8-tick
        // window depends on the host-speed-dependent per-tick prefix, so
        // minted growth is ordinary service here, never a stall: each tick
        // carries a typed verdict (retire, steady, or ledger-proven rearm)
        // instead of a monotonic minted shape. The deterministic unit twin
        // drains
        // because its harness never expires the quantum; requiring
        // convergence here pinned an unachievable state (0 of 256 refilled
        // requests completed in 137s of ambient settling while 170
        // contexts retired). Progress is the serviced prefix advancing:
        // each running tick scans its next quantum-bound prefix, so scan
        // work grows and the live floor drops below the checkpoint.
        let mut minted_floor = before.minted;
        let mut tick_start = before.views.clone();
        // Admission latch: every head queue event replays in ledger
        // order through the shared post function (same one the scripted
        // tests drive). Service is proven only by a `Completed` record
        // for an exact lineage serial, never by absence, and never by an
        // escalation shed.
        for tick in 0..8u32 {
            engine
                .drain_discovery_shallow(session, true)
                .unwrap_or_else(|error| panic!("{WHAT}: suffix drain {tick} failed: {error:#}"));
            engine
                .service_backlog_quantum(session)
                .unwrap_or_else(|error| panic!("{WHAT}: suffix service {tick} failed: {error:#}"));
            // Per-tick census from typed engine state plus the tick's
            // ledger slices: every minted delta must balance against
            // successful prepares/removes, every prepare must target an
            // owned retired slot, and the owned view set must be
            // identical. The head may hold a tracking view (ruling), so
            // identity excludes it; the latch below governs its
            // admission (intake occupancy) and service (completion).
            let out = suffix_quantum_post(engine, owned, head_pid, &tick_start, latch);
            *latch = out.latch;
            let census = out.census;
            let verdict = out.verdict.unwrap_or_else(|reason| {
                // Failure-path-only blame: which resident views left or
                // joined, and the tick's view-log slice (bounded).
                let end_views = suffix_tick_snapshot(engine, Some(head_pid)).views;
                let missing: Vec<_> =
                    tick_start.views.difference(&end_views).take(8).collect();
                let extra: Vec<_> =
                    end_views.difference(&tick_start.views).take(8).collect();
                let vlog = engine.view_log();
                let vslice = vlog.get(tick_start.viewlog_len..).unwrap_or(&[]);
                let vtail: Vec<_> = vslice.iter().rev().take(8).collect();
                panic!(
                    "{WHAT}: suffix tick {tick}: {reason} \
                     (minted {}->{} prepares={} removes={} implicit={} failed={} foreign={} occupied={} \
                     resident_events={} stable={} balanced={} max_per_view={} head_arms={} \
                     map={}->{} rows={} admitted={} \
                     missing={missing:?} extra={extra:?} vlog_tail={vtail:?})",
                    census.minted_before,
                    census.minted_after,
                    census.prepares_ok,
                    census.removes_ok,
                    census.implicit_retires,
                    census.failed_attempts,
                    census.foreign_prepares,
                    census.occupied_prepares,
                    census.resident_view_events,
                    census.views_stable,
                    census.views_balanced,
                    census.max_contexts_per_view,
                    census.head_arm_attempts,
                    census.map_start,
                    census.map_end,
                    census.unfinished_rows,
                    census.head_admitted,
                )
            });
            if let Some(violation) = out.latch_violation {
                panic!("{WHAT}: suffix tick {tick}: {}", violation.reason());
            }
            minted_floor = minted_floor.min(census.minted_after);
            tick_start = suffix_tick_snapshot(engine, Some(head_pid));
            println!(
                "t8: {WHAT}: suffix tick {tick}: map={} views={} minted={} arms={} verdict={verdict:?} prepares={} removes={} implicit={} resident_events={} failed={} head_arms={} admit={} scans={} truncated={} dropped={} head_pid={head_pid}",
                engine.refresh_queue.len(),
                engine.view_table.views.len(),
                census.minted_after,
                engine.loader.loader_arms,
                census.prepares_ok,
                census.removes_ok,
                census.implicit_retires,
                census.resident_view_events,
                census.failed_attempts,
                census.head_arm_attempts,
                match latch {
                    HeadLatch::Unadmitted => "-",
                    HeadLatch::Admitted { .. } => "Q",
                    HeadLatch::Serviced => "S",
                },
                engine.turnover.deep_scans,
                engine.intake.discovery_truncated,
                engine.newcomer.newcomer_ages.dropped_unknown
            );
        }
        minted_floor
    }

    /// Service happened, and the one unfinished row still stands.
    fn assert_the_deferral_is_sticky(&mut self, before: &BeforeSuffix, minted_floor: usize) {
        const WHAT: &str = TWIN;
        let Self { engine, .. } = self;
        assert!(
            minted_floor < before.minted,
            "{WHAT}: the suffix reached a live floor below the checkpoint (FIFO progress)"
        );
        assert!(
            engine.turnover.deep_scans > before.scans,
            "{WHAT}: the suffix performed scan work"
        );
        // The deferral is sticky: later service never erases the unfinished
        // row, and no loss count ever appears — the cgroup scope admits no
        // ambient newcomer to defer past the head's one, so the exact pins
        // stand: truncated and dropped stay 0 while the one unfinished row
        // persists. The exact-once pin stands above, taken before the suffix
        // ran.
        assert_eq!(
            engine.intake.discovery_truncated, 0,
            "{WHAT}: later service files no truncation"
        );
        assert_eq!(
            engine.newcomer.newcomer_ages.dropped_unknown, 0,
            "{WHAT}: later service drops no age"
        );
        assert_eq!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .filter(|skip| skip.subject == "live discovery refresh"
                    && skip.reason
                        == "refresh requests exceeded the bounded pending queue; work remains unfinished")
                .count(),
            1,
            "{WHAT}: the one unfinished row persists across service"
        );
        assert_eq!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .filter(|skip| skip.subject == "live loader arming")
                .count(),
            before.arming_skips,
            "{WHAT}: the suffix files no loader arming loss"
        );
        // A dropped pass would degrade the service the latch judges
        // while leaving no queue record, so any dropped-pass row fails
        // the cell (no aggregate and no published gap).
        assert!(
            dropped_pass_total(engine) == 0 && engine.newcomer.dropped_pass_gap.is_none(),
            "{WHAT}: the suffix files no dropped pass"
        );
    }
}
