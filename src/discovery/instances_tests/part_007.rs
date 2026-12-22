
/// Births-path router tables at two populations (64 and the
/// 4096-key cap): per-pass work over the retry and re-offer tables
/// is a bounded slice, never a sweep of the whole table.
mod births_tables_meter {
    use super::*;
    use crate::attach::image_query::{CompleteEpochs, acquire_test_scan};
    use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;

    /// Per-pass slice both tables share.
    const STRIDE: usize = 64;

    /// One observed file of `identity` (fresh image: `New`).
    fn observe_file(r: &mut InstanceRouter, identity: ImageIdentity, file: u32) {
        let proof = acquire_test_scan(
            domain(),
            identity,
            file,
            CompleteEpochs {
                local: 1,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            load(BASE_A + (identity.task_cookie << 20) + (u64::from(file) << 16)),
            r.fence(),
        )
        .expect("scan acquires");
        let _ = r.observe(proof);
    }

    fn capped(n: usize) -> InstanceRouter {
        InstanceRouter::new(
            domain(),
            RouterLimits {
                observed_keys: n,
                ..RouterLimits::default()
            },
        )
    }

    /// A full retry table of live (observed) entries: one pass of
    /// 64 first calls on unobserved keys arms at the cap 64 times.
    /// Each arm may sweep only a bounded slice; before the cursor,
    /// every arm swept the whole table (64 x 4096 visits).
    #[test]
    fn retry_arms_at_the_cap_sweep_a_bounded_slice_per_pass() {
        let mut seen = Vec::new();
        for n in [64usize, 4096] {
            let mut r = capped(n);
            for k in 0..n as u64 {
                let key = image(1 + k, 1);
                observe_file(&mut r, key, FILE);
                r.note_routed_call(key, FILE, Some(Q::scripted(1)));
            }
            assert_eq!(r.retries.birth_retry.len(), n, "the retry table is full at {n}");
            r.reset_router_visits_for_test();
            for k in 0..STRIDE as u64 {
                r.note_routed_call(image(1 + k, 2), FILE, Some(Q::scripted(2)));
            }
            let visits = r.router_visits_for_test();
            assert!(
                visits <= STRIDE,
                "64 arms at the cap visit {visits} retry rows over {n} live entries"
            );
            assert_eq!(r.retries.birth_retry.len(), n, "live entries are never swept out");
            seen.push(visits);
        }
        assert!(
            seen[1] <= seen[0],
            "cap arms do not grow with the table: {seen:?}"
        );
    }

    /// An arm the full table cannot take is counted, never silent:
    /// the cumulative counter and the undisclosed tally both name
    /// each one, and the tally empties when the Births tail takes it.
    #[test]
    fn unarmed_arms_at_the_cap_are_counted_for_disclosure() {
        let mut r = capped(STRIDE);
        for k in 0..STRIDE as u64 {
            let key = image(1 + k, 1);
            observe_file(&mut r, key, FILE);
            r.note_routed_call(key, FILE, Some(Q::scripted(1)));
        }
        assert_eq!(
            r.counters().retry_unarmed_at_cap,
            0,
            "a table with room arms all"
        );
        for k in 0..10u64 {
            r.note_routed_call(image(1 + k, 2), FILE, Some(Q::scripted(2)));
        }
        assert_eq!(r.retries.birth_retry.len(), STRIDE, "every live retry stays");
        assert_eq!(
            r.counters().retry_unarmed_at_cap,
            10,
            "ten arms failed closed"
        );
        assert_eq!(
            r.take_retry_unarmed_at_cap(),
            10,
            "all ten wait to be disclosed"
        );
        assert_eq!(r.take_retry_unarmed_at_cap(), 0, "taken once");
        assert_eq!(
            r.counters().retry_unarmed_at_cap,
            10,
            "the run total keeps counting"
        );
    }

    /// Budget resumption visits only the entries due this pass: a
    /// table of keys spent three times in one pass visits nothing on
    /// the two quiet passes, then exactly the table on the pass they
    /// all fall due. Before the expiry index, every pass swept the
    /// whole table.
    #[test]
    fn reoffer_resume_visits_only_due_entries() {
        for n in [64usize, 4096] {
            let mut r = router();
            for k in 0..n as u64 {
                let key = image(1 + k, 1);
                for _ in 0..3 {
                    observe_file(&mut r, key, FILE);
                    assert!(r.evict_for_birth_reoffer(key, FILE), "spend {k} of {n}");
                }
            }
            assert_eq!(r.retries.birth_reoffers.len(), n, "{n} spent keys are tabled");
            for quiet in 0..2 {
                r.reset_router_visits_for_test();
                r.resume_reoffer_budgets();
                assert_eq!(
                    r.router_visits_for_test(),
                    0,
                    "quiet pass {quiet} visits no budget rows over {n} entries"
                );
                assert_eq!(r.retries.birth_reoffers.len(), n, "nothing repaid in full yet");
            }
            r.reset_router_visits_for_test();
            r.resume_reoffer_budgets();
            assert_eq!(
                r.router_visits_for_test(),
                n,
                "the due pass visits each repaid entry once"
            );
            assert_eq!(r.retries.birth_reoffers.len(), 0, "every entry repaid out");
        }
    }

    /// The at-cap sweep drops the first corpse after its cursor
    /// (a retry whose key has no observation), resumes after it on
    /// the next arm, keeps live retries, fails closed once the
    /// pass's budget is spent, and refills at the next scan pass.
    #[test]
    fn retry_sweep_resumes_from_its_cursor_and_refills_per_pass() {
        let mut r = capped(4);
        // Two live retries (observed, cookies 1 and 2) and two
        // corpses (first calls before any scan, cookies 3 and 4).
        for cookie in [1u64, 2] {
            observe_file(&mut r, image(cookie, 1), FILE);
        }
        for cookie in [3u64, 4] {
            r.note_routed_call(image(cookie, 1), FILE, Some(Q::scripted(1)));
        }
        assert_eq!(r.retries.birth_retry.len(), 4);
        let key = |cookie: u64| (ImageKey::from(image(cookie, 1)), FILE);
        r.reset_router_visits_for_test();
        r.note_routed_call(image(5, 1), FILE, Some(Q::scripted(2)));
        assert_eq!(r.router_visits_for_test(), 3, "examines 1, 2, then drops 3");
        assert!(
            !r.retries.birth_retry.contains_key(&key(3)),
            "the first corpse goes"
        );
        assert!(r.retries.birth_retry.contains_key(&key(5)), "the new key arms");
        assert_eq!(r.retries.retry_sweep_cursor, Some(key(3)));
        r.reset_router_visits_for_test();
        r.note_routed_call(image(6, 1), FILE, Some(Q::scripted(2)));
        assert_eq!(r.router_visits_for_test(), 1, "resumes after 3: drops 4");
        assert!(!r.retries.birth_retry.contains_key(&key(4)));
        assert!(r.retries.birth_retry.contains_key(&key(6)));
        assert!(
            r.retries.birth_retry.contains_key(&key(1)) && r.retries.birth_retry.contains_key(&key(2)),
            "live retries are never dropped"
        );
        assert_eq!(r.retries.retry_sweep_budget, RETRY_SWEEP_PER_PASS - 4);
        // Leave one row of budget: the table holds live 1 and 2 and
        // the corpses 5 and 6 (first calls, never scanned).
        r.retries.retry_sweep_budget = 1;
        r.reset_router_visits_for_test();
        r.note_routed_call(image(7, 1), FILE, Some(Q::scripted(2)));
        assert_eq!(r.router_visits_for_test(), 1, "one row left to examine");
        assert!(
            !r.retries.birth_retry.contains_key(&key(5)),
            "the next row after 4 is the corpse 5"
        );
        assert!(r.retries.birth_retry.contains_key(&key(7)));
        r.reset_router_visits_for_test();
        r.note_routed_call(image(8, 1), FILE, Some(Q::scripted(2)));
        assert_eq!(
            r.router_visits_for_test(),
            0,
            "a spent budget examines nothing"
        );
        assert!(!r.retries.birth_retry.contains_key(&key(8)), "the arm fails closed");
        r.begin_scan_pass();
        assert_eq!(
            r.retries.retry_sweep_budget, RETRY_SWEEP_PER_PASS,
            "the pass refills"
        );
        r.note_routed_call(image(8, 1), FILE, Some(Q::scripted(3)));
        assert!(
            r.retries.birth_retry.contains_key(&key(8)),
            "the refilled sweep frees a slot"
        );
    }

    /// Differential against the former sweep: a model table that
    /// repays one spend per pass for every key and drops it at zero
    /// answers every re-offer and every outstanding count exactly as
    /// the expiry index does, over a pseudo-random run on a
    /// three-key table with five keys contending.
    #[test]
    fn reoffer_expiry_index_matches_the_sweep_model() {
        use std::collections::BTreeMap;
        let mut r = capped(3);
        let mut model: BTreeMap<u64, u8> = BTreeMap::new();
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut repaid_out = 0usize;
        for step in 0..4000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            if seed.is_multiple_of(3) {
                r.resume_reoffer_budgets();
                let before = model.len();
                model.retain(|_, spent| {
                    *spent -= 1;
                    *spent > 0
                });
                repaid_out += before - model.len();
            } else {
                let cookie = 1 + (seed >> 8) % 5;
                let key = image(cookie, 1);
                if !r.observations.observed.contains_key(&(ImageKey::from(key), FILE)) {
                    observe_file(&mut r, key, FILE);
                }
                let spent = model.get(&cookie).copied().unwrap_or(0);
                let want = spent < 3 && !(spent == 0 && model.len() >= 3);
                if want {
                    model.insert(cookie, spent + 1);
                }
                assert_eq!(
                    r.evict_for_birth_reoffer(key, FILE),
                    want,
                    "step {step}: re-offer of cookie {cookie} at {spent} spent"
                );
            }
            assert_eq!(
                r.retries.birth_reoffers.len(),
                model.len(),
                "step {step}: table size"
            );
            assert_eq!(
                r.retries.reoffer_expiry.len(),
                model.len(),
                "step {step}: index size"
            );
            for cookie in 1..=5u64 {
                assert_eq!(
                    r.reoffer_spent(&(ImageKey::from(image(cookie, 1)), FILE)),
                    model.get(&cookie).copied().unwrap_or(0),
                    "step {step}: outstanding spends of cookie {cookie}"
                );
            }
        }
        assert!(
            repaid_out > 100,
            "non-vacuous: {repaid_out} entries repaid out"
        );
    }

    /// Retirement drops a key's re-offer entry together with its
    /// expiry row (image and task retirement both), so the index
    /// never outlives its table.
    #[test]
    fn retirement_drops_reoffer_expiry_rows() {
        let mut r = router();
        for cookie in [1u64, 2, 3] {
            observe_file(&mut r, image(cookie, 1), FILE);
            assert!(r.evict_for_birth_reoffer(image(cookie, 1), FILE));
        }
        assert_eq!(r.retries.reoffer_expiry.len(), 3);
        r.retire_image(image(1, 1));
        assert_eq!(
            (r.retries.birth_reoffers.len(), r.retries.reoffer_expiry.len()),
            (2, 2),
            "image retirement drops both rows"
        );
        let _ = r.retire_process(2);
        assert_eq!(
            (r.retries.birth_reoffers.len(), r.retries.reoffer_expiry.len()),
            (1, 1),
            "task retirement drops both rows"
        );
    }

    /// A re-arm walks its image in slices from a cursor, peeking one
    /// row past each slice, and stops at the last file observed when
    /// it opened: a file sighted later above it keeps its own retry.
    #[test]
    fn rearm_slices_resume_and_stop_at_the_opened_extent() {
        let mut r = router();
        let fat = image(1, 1);
        for file in 0..10 {
            observe_file(&mut r, fat, file);
        }
        let mut cursor = r.open_rearm(fat).expect("an observed image opens");
        observe_file(&mut r, fat, 20);
        r.note_routed_call(fat, 20, Some(Q::scripted(9)));
        assert!(
            r.birth_sighting_may_offer(fat, 20),
            "file 20 waits with its call"
        );
        let mut slices = Vec::new();
        loop {
            r.reset_router_visits_for_test();
            let slice = r.rearm_image_slice(fat, cursor, 4);
            slices.push((slice.rows, r.router_visits_for_test()));
            match slice.rest {
                Some(next) => cursor = next,
                None => break,
            }
        }
        assert_eq!(
            slices,
            vec![(4, 5), (4, 5), (2, 2)],
            "4 + 4 + 2 rows, each slice peeking one row past its end"
        );
        assert!(
            r.birth_sighting_may_offer(fat, 20),
            "the later sighting above the extent keeps its waiting call"
        );
        assert!(
            r.open_rearm(image(9, 9)).is_none(),
            "an unknown image opens nothing"
        );
        r.retire_image(fat);
        assert!(r.open_rearm(fat).is_none(), "a retired image opens nothing");
        let stale = r.rearm_image_slice(fat, cursor, 4);
        assert_eq!(
            (stale.rows, stale.rest),
            (0, None),
            "a retired image re-arms nothing"
        );
    }

    /// A re-arm opened over an image leaves every retry armed after
    /// it opened to its owner, as if the re-arm had run whole at
    /// open: a file sighted inside the span mid-walk and a first
    /// call routed mid-walk on a waiting retry both keep their
    /// call, while a retry whose call predates the open restarts.
    #[test]
    fn rearm_leaves_retries_armed_after_it_opened() {
        let mut r = router();
        let fat = image(1, 1);
        for file in (0..20).step_by(2) {
            observe_file(&mut r, fat, file);
        }
        // File 4's call predates the open: the re-arm restarts it.
        r.note_routed_call(fat, 4, Some(Q::scripted(1)));
        assert!(r.birth_sighting_may_offer(fat, 4));
        let cursor = r.open_rearm(fat).expect("observed image opens");
        let first = r.rearm_image_slice(fat, cursor, 2);
        assert_eq!((first.rows, first.rearmed), (2, 2), "files 0 and 2");
        let mut cursor = first.rest.expect("more rows");
        // Mid-walk: file 7 is sighted inside the span and calls;
        // waiting file 8 takes its first call.
        observe_file(&mut r, fat, 7);
        r.note_routed_call(fat, 7, Some(Q::scripted(2)));
        r.note_routed_call(fat, 8, Some(Q::scripted(3)));
        let mut rows = first.rows;
        loop {
            let slice = r.rearm_image_slice(fat, cursor, 2);
            rows += slice.rows;
            assert_eq!(slice.rearmed, slice.rows, "every walked row stays armed");
            match slice.rest {
                Some(next) => cursor = next,
                None => break,
            }
        }
        assert_eq!(rows, 11, "ten files open, plus file 7 inside the span");
        assert!(
            !r.birth_sighting_may_offer(fat, 4),
            "a call from before the open restarts with the re-arm"
        );
        assert!(
            r.birth_sighting_may_offer(fat, 7),
            "a file sighted mid-walk keeps its own call"
        );
        assert!(
            r.birth_sighting_may_offer(fat, 8),
            "a first call routed mid-walk keeps its offer"
        );
    }

    /// A sliced re-arm acts as if it ran whole at its open: the
    /// first call routed after the open is the key's usable call,
    /// whether the walk has not reached its row yet (the row held a
    /// call from before the open), has already re-armed it, or the
    /// row held none. A call from before the open restarts only on
    /// a row observed at the open; a row first sighted mid-walk
    /// (behind or ahead of the cursor), never sighted, or past the
    /// span keeps its first call. Once the walk ends, a later call
    /// never displaces the first.
    #[test]
    fn rearm_keeps_the_first_call_routed_after_it_opened() {
        let mut r = router();
        let fat = image(1, 1);
        for file in [0, 2, 3, 5] {
            observe_file(&mut r, fat, file);
        }
        // Calls from before the open: files 0 and 3 (sighted), and
        // pre-armed files 1 and 4 (inside the span, not yet sighted)
        // and 9 (past it).
        for file in [0, 1, 3, 4, 9] {
            r.note_routed_call(fat, file, Some(Q::scripted(10 + u64::from(file))));
        }
        let cursor = r.open_rearm(fat).expect("observed image opens");
        assert_eq!(r.rearm_open_len_for_test(), 1, "the open is tracked");
        let first = r.rearm_image_slice(fat, cursor, 2);
        assert_eq!((first.rows, first.rearmed), (2, 2), "files 0 and 2");
        // Mid-walk: file 1 is sighted behind the cursor and file 4
        // ahead of it, both after their pre-open calls. Then calls:
        // file 3 twice (pre-open call, row not reached), file 2 (row
        // already re-armed), file 5 (no call yet), and second calls
        // on files 1, 4 and 9, which the walk never restarts.
        r.note_routed_call(fat, 4, Some(Q::scripted(24)));
        observe_file(&mut r, fat, 1);
        observe_file(&mut r, fat, 4);
        for (file, call) in [
            (3, 23),
            (3, 33),
            (2, 22),
            (5, 25),
            (1, 21),
            (4, 34),
            (9, 29),
        ] {
            r.note_routed_call(fat, file, Some(Q::scripted(call)));
        }
        let rest = r.rearm_image_slice(fat, first.rest.expect("more rows"), 8);
        assert_eq!(
            (rest.rows, rest.rearmed, rest.rest),
            (3, 3, None),
            "files 3, 4 and 5"
        );
        assert_eq!(
            r.rearm_open_len_for_test(),
            0,
            "the ended walk is forgotten"
        );
        // A later call after the walk never displaces the first.
        r.note_routed_call(fat, 3, Some(Q::scripted(43)));
        assert!(
            !r.birth_sighting_may_offer(fat, 0),
            "a call from before the open restarts with the re-arm"
        );
        observe_file(&mut r, fat, 9);
        for (file, call, label) in [
            (3, 23, "the first post-open call survives the later walk"),
            (2, 22, "a call on a re-armed row is kept"),
            (5, 25, "a first call on a call-less row is kept"),
            (1, 11, "a row sighted behind the walk keeps its first call"),
            (
                4,
                14,
                "a row sighted ahead of the walk keeps its first call",
            ),
            (9, 19, "a row past the walk keeps its first call"),
        ] {
            assert!(r.birth_sighting_may_offer(fat, file), "{label}");
            assert!(r.note_birth_offer(fat, file, Q::scripted(call)), "{label}");
        }
    }

    /// A retry leaves with its key's observation on every path that
    /// drops observations, so no stale retry waits for a sweep: the
    /// re-offer eviction and the coverage and exhaustion clears.
    #[test]
    fn retries_leave_with_their_observation() {
        type DropObservations = fn(&mut InstanceRouter);
        let paths: [(&str, DropObservations); 8] = [
            ("re-offer eviction", |r| {
                for cookie in 1..=3 {
                    assert!(r.evict_for_birth_reoffer(image(cookie, 1), FILE));
                }
            }),
            ("image coverage fault", |r| {
                let _ = r.fail_image_coverage();
            }),
            ("quantum coverage fault", |r| {
                let _ = r.fail_quantum_coverage();
            }),
            ("exhaustion refusal", |r| {
                let _ = r.refuse_exhaustion();
            }),
            // The audit's four observation-dropping arms, one each.
            ("audit authority failure", |r| {
                let _ = r.audit(u64::from(u32::MAX) + 1, 0, r.standing.misses);
                assert!(r.standing.authority_failed);
            }),
            ("audit fence overflow", |r| {
                r.standing.fence = u64::MAX;
                let _ = r.audit(r.standing.fault + 1, 0, r.standing.misses);
                assert!(r.standing.authority_failed);
            }),
            ("audit fault era", |r| {
                let eras = r.counters().eras;
                let _ = r.audit(r.standing.fault + 1, 0, r.standing.misses);
                assert!(!r.standing.authority_failed && r.counters().eras == eras + 1);
            }),
            ("audit miss era", |r| {
                let miss_eras = r.counters().miss_eras;
                let _ = r.audit(r.standing.fault, 0, r.standing.misses + 1);
                assert_eq!(r.counters().miss_eras, miss_eras + 1);
            }),
        ];
        for (path, drop_observations) in paths {
            let mut r = router();
            for cookie in 1..=3 {
                observe_file(&mut r, image(cookie, 1), FILE);
                r.note_routed_call(image(cookie, 1), FILE, Some(Q::scripted(cookie)));
            }
            // A call before any sighting keeps its pre-armed retry.
            r.note_routed_call(image(9, 1), FILE, Some(Q::scripted(9)));
            assert_eq!(
                r.retries.birth_retry.len(),
                4,
                "{path}: three sighted, one pre-armed"
            );
            drop_observations(&mut r);
            assert_eq!(
                r.retries.birth_retry.len(),
                1,
                "{path}: only the pre-armed retry (never observed) stays"
            );
            assert!(
                r.retries.birth_retry
                    .contains_key(&(ImageKey::from(image(9, 1)), FILE))
            );
        }
    }

    /// A re-arm of an image the retirement ledger covers re-arms
    /// nothing even while its rows linger: a later exec's retirement
    /// retires every earlier exec of the task through the ledger
    /// without dropping their observations.
    #[test]
    fn rearm_of_a_ledger_retired_image_walks_nothing() {
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                retired_cookies: 0,
                ..RouterLimits::default()
            },
        );
        let old = image(1, 1);
        for file in 0..4 {
            observe_file(&mut r, old, file);
        }
        let cursor = r.open_rearm(old).expect("observed image opens");
        let _ = r.retire_image(image(1, 2));
        assert!(
            r.observations.observed.contains_key(&(ImageKey::from(old), 0)),
            "the old rows linger"
        );
        r.reset_router_visits_for_test();
        let slice = r.rearm_image_slice(old, cursor, 4);
        assert_eq!(
            (slice.rows, slice.rest),
            (0, None),
            "a retired image re-arms nothing"
        );
        assert_eq!(r.router_visits_for_test(), 0, "and walks nothing");
        assert!(r.open_rearm(old).is_none(), "nor opens");
    }
}
