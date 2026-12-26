
/// The btrfs trap: two different files in different subvolumes show the same
/// maps `00:23 45598` (`i_sb->s_dev`, `i_ino`), while their map_files `stat()`
/// identities differ (0:37 vs 0:47 on the observed host). The maps key alone
/// would join the colliding file's load to the watched file's instance.
#[test]
fn colliding_maps_keys_are_confirmed_by_map_files_identity() {
    const WATCHED: MappedFileIdentity = MappedFileIdentity {
        dev: 37,
        ino: 45598,
    };
    const OTHER: MappedFileIdentity = MappedFileIdentity {
        dev: 47,
        ino: 45598,
    };
    let maps = b"7f0000000000-7f0000001000 r--p 00000000 00:23 45598 /usr/lib/provider.so\n\
7f0000001000-7f0000003000 r-xp 00001000 00:23 45598 /usr/lib/provider.so\n\
7f1000000000-7f1000001000 r--p 00000000 00:23 45598 /home/user/other.so\n\
7f1000001000-7f1000003000 r-xp 00001000 00:23 45598 /home/user/other.so\n";
    let entries = scopekit_procfs::maps::parse_maps(maps).expect("valid maps");
    let candidates = ranges_for(&entries, 0, 0x23, 45598);
    assert_eq!(
        candidates.len(),
        4,
        "the maps key cannot tell the files apart"
    );
    let stat = |start: u64, _end: u64| {
        Ok(if start >= 0x7f10_0000_0000 {
            OTHER
        } else {
            WATCHED
        })
    };

    let confirmed = confirm_identity(candidates.clone(), &[WATCHED], stat).expect("all stat");
    assert_eq!(
        confirmed,
        vec![
            MapRange::new(0x7f00_0000_0000, 0x7f00_0000_1000, 0, false),
            MapRange::new(0x7f00_0000_1000, 0x7f00_0000_3000, 0x1000, true),
        ]
    );

    // A call executing in the colliding file's text: with only the maps key
    // it joins a minted instance (the trap); confirmed ranges keep it out.
    let other_ip = 0x7f10_0000_0000 + TEXT;
    let mut keyed_only = router();
    keyed_only.observe_legacy(observation(1, 0, 0, candidates.clone()));
    joined(keyed_only.route(call(1, stamp(1, 0, 0), other_ip)));
    let mut exact = router();
    exact.observe_legacy(observation(1, 0, 0, confirmed));
    assert_eq!(
        exact.route(call(1, stamp(1, 0, 0), other_ip)),
        Route::Unknown(UnknownReason::IpOutside)
    );
    joined(exact.route(call(2, stamp(1, 0, 0), ip_in(0x7f00_0000_0000))));
    assert_eq!(exact.instances_minted(), 1);

    // An unreadable identity refuses the whole scan; nothing is kept.
    let mut seen = 0;
    let refused = confirm_identity(candidates.clone(), &[WATCHED], |start, end| {
        seen += 1;
        if seen == 3 {
            Err(format!("identity of mapped range {start:x}-{end:x}: gone"))
        } else {
            Ok(WATCHED)
        }
    });
    assert!(refused.is_err());

    // Two containers show one file under two identities: both are kept.
    let both = confirm_identity(candidates.clone(), &[WATCHED, OTHER], stat).unwrap();
    assert_eq!(both, candidates);
}

/// Repeated hook-miss eras over an unchanged load never use up the
/// instance ceiling: the first re-proof of each era whose ranges and local
/// epoch match the previous era reuses that era's instance, so IDs are
/// bounded by distinct loads, not by eras. The reuse is disclosed once
/// (continuity is uncertain across the miss).
#[test]
fn hook_miss_eras_reuse_the_instance_of_an_unchanged_load() {
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            instances: 2,
            ..RouterLimits::default()
        },
    );
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let first = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    for fault in 1..=20u32 {
        r.note_hook_miss_era();
        r.audit(u64::from(fault), 0, 0);
        let (outcome, _) = r.observe_legacy(fresh(
            &r,
            observation(2, u64::from(fault), u64::from(fault), load(BASE_A)),
        ));
        assert_eq!(outcome, ObserveOutcome::Continued, "era {fault}");
        assert_eq!(
            r.route(call(
                u64::from(fault) + 1,
                stamp(2, fault, fault),
                ip_in(BASE_A)
            )),
            Route::Joined(first),
            "era {fault} joins the reused instance"
        );
    }
    assert_eq!(r.instances_minted(), 1);
    assert_eq!(r.counters().eras, 20);
    assert_eq!(r.counters().continued_across_miss_era, 20);
    let disclosed = r.take_reload_not_excluded();
    assert_eq!(disclosed.len(), 1, "the uncertain identity is named once");
    assert_eq!(disclosed[0].ids, vec![first]);
}

/// The reuse is narrow: a changed load, a moved local epoch, or an
/// ordinary (non-miss) fault era still mints.
#[test]
fn hook_miss_era_reuse_needs_the_same_load_and_local_epoch() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let first = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    // Moved load: mints.
    r.note_hook_miss_era();
    r.audit(1, 0, 0);
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(2, 0, 1, load(BASE_B))))
            .0,
        ObserveOutcome::New
    );
    let moved = joined(r.route(call(2, stamp(2, 0, 1), ip_in(BASE_B))));
    assert_ne!(moved, first);
    // Moved local epoch: mints.
    r.note_hook_miss_era();
    r.audit(2, 0, 0);
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(3, 0, 2, load(BASE_B))))
            .0,
        ObserveOutcome::New
    );
    let local = joined(r.route(call(3, stamp(3, 0, 2), ip_in(BASE_B))));
    assert_ne!(local, moved);
    // An ordinary fault era (no hook miss): mints.
    r.audit(3, 0, 0);
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(3, 0, 3, load(BASE_B))))
            .0,
        ObserveOutcome::New
    );
    let ordinary = joined(r.route(call(4, stamp(3, 0, 3), ip_in(BASE_B))));
    assert_ne!(ordinary, local);
    assert_eq!(r.instances_minted(), 4);
    assert_eq!(r.counters().continued_across_miss_era, 0);
}

/// A key not re-proven during one miss era keeps its carry into the next
/// miss era, and an image retired meanwhile never revives through it.
#[test]
fn hook_miss_era_carry_survives_unproven_eras_but_not_retirement() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let first = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    for fault in 1..=3 {
        r.note_hook_miss_era();
        r.audit(fault, 0, 0);
    }
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(2, 0, 3, load(BASE_A))))
            .0,
        ObserveOutcome::Continued
    );
    assert_eq!(
        r.route(call(2, stamp(2, 0, 3), ip_in(BASE_A))),
        Route::Joined(first)
    );
    r.note_hook_miss_era();
    r.audit(4, 0, 0);
    r.retire_image(image(COOKIE, 0));
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(2, 0, 4, load(BASE_A))))
            .0,
        ObserveOutcome::Retired
    );
}

/// A process that ends after a skipped mapping hook leaves no call waiting,
/// however its end shows: neither one made before the hook was skipped nor one
/// made since then, which waits for the next scan.
#[test]
fn a_process_that_ends_after_a_skipped_hook_leaves_no_call_waiting() {
    type End = fn(&mut InstanceRouter) -> Vec<(u64, Route)>;
    let ends: [End; 3] = [
        |r| r.retire_image(image(COOKIE, 0)),
        |r| r.end_task_scans(COOKIE),
        |r| r.retire_process(COOKIE),
    ];
    for (at, end) in ends.into_iter().enumerate() {
        let mut r = router();
        r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
        joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
        r.note_hook_miss_era();
        r.audit(1, 0, 0);
        let before = r.route(call(2, stamp(2, 0, 0), ip_in(BASE_A)));
        assert_eq!(before, Route::Unknown(UnknownReason::FaultEra));
        assert_eq!(
            r.route(call(3, stamp(2, 0, 1), ip_in(BASE_A))),
            Route::Pending
        );
        assert_eq!(
            end(&mut r),
            vec![(3, Route::Unknown(UnknownReason::Retired))],
            "end {at}"
        );
        assert_eq!(r.pending_len(), 0, "end {at}");
    }
}

/// A scan of `cookie` in fault era `fault` (local 2, global `global`).
fn miss_era_observation(
    r: &InstanceRouter,
    cookie: u64,
    global: u64,
    fault: u64,
    base: u64,
) -> StableObservation {
    let mut observation = observation_at(cookie, FILE, 2, global, load(base));
    observation.reading.fault = fault;
    fresh(r, observation)
}

/// The hook-miss carry counts against the same retained-key and private
/// range limits as live observations, and gives way first: after a miss
/// era, new loads evict carried entries before any live one, and a
/// carried re-proof never pushes either total past its limit.
#[test]
fn hook_miss_carry_counts_against_the_key_and_range_limits() {
    let limits = RouterLimits {
        observed_keys: 2,
        ranges: 6,
        ..RouterLimits::default()
    };
    let mut r = InstanceRouter::new(domain(), limits);
    let within = |r: &InstanceRouter, step: &str| {
        let (keys, carry_keys, carry_ranges) = r.retained_keys_and_carry();
        assert!(
            keys + carry_keys <= limits.observed_keys,
            "{step}: {keys} observed + {carry_keys} carried keys"
        );
        assert!(
            r.ranges_retained() + carry_ranges <= limits.ranges,
            "{step}: {} live + {carry_ranges} carried ranges",
            r.ranges_retained()
        );
    };
    for cookie in [0x51, 0x52] {
        assert_eq!(
            r.observe_legacy(miss_era_observation(&r, cookie, 0, 0, BASE_A))
                .0,
            ObserveOutcome::New
        );
    }
    within(&r, "two live keys");
    r.note_hook_miss_era();
    r.audit(1, 0, 0);
    within(&r, "both carried");
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x53, 0, 1, BASE_A))
            .0,
        ObserveOutcome::New,
        "a new load evicts a carried entry, never refuses"
    );
    within(&r, "a new key beside the carry");
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x52, 0, 1, BASE_A))
            .0,
        ObserveOutcome::Continued,
        "the surviving carried key still reuses its instance"
    );
    within(&r, "a carried re-proof");
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x51, 0, 1, BASE_A))
            .0,
        ObserveOutcome::RangeCapacity,
        "the evicted carry is a new load; live ranges are full, so it is \
         refused as any new load is (live state is never evicted for ranges)"
    );
    within(&r, "an evicted carry re-proven");
    assert_eq!(r.instances_minted(), 3);
}

/// At the key limit with live and carried keys both present (and ranges
/// to spare), a new key evicts a carried entry, never the live one.
#[test]
fn hook_miss_carry_gives_way_before_a_live_key_at_the_key_limit() {
    let limits = RouterLimits {
        observed_keys: 3,
        ranges: 100,
        ..RouterLimits::default()
    };
    let mut r = InstanceRouter::new(domain(), limits);
    for cookie in [0x51, 0x52] {
        assert_eq!(
            r.observe_legacy(miss_era_observation(&r, cookie, 0, 0, BASE_A))
                .0,
            ObserveOutcome::New
        );
    }
    r.note_hook_miss_era();
    r.audit(1, 0, 0);
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x53, 0, 1, BASE_A))
            .0,
        ObserveOutcome::New
    );
    let (keys, carry_keys, _) = r.retained_keys_and_carry();
    assert_eq!(
        (keys, carry_keys),
        (1, 2),
        "one live key beside two carried"
    );
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x54, 0, 1, BASE_A))
            .0,
        ObserveOutcome::New,
        "a new key at the limit evicts, never refuses"
    );
    let (keys, carry_keys, carry_ranges) = r.retained_keys_and_carry();
    assert_eq!(
        (keys, carry_keys),
        (2, 1),
        "one carried entry gave way; the live key stayed"
    );
    assert_eq!(
        r.counters().observed_evictions,
        0,
        "no live key was evicted"
    );
    assert!(keys + carry_keys <= limits.observed_keys);
    assert!(r.ranges_retained() + carry_ranges <= limits.ranges);
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x52, 0, 1, BASE_A))
            .0,
        ObserveOutcome::Continued,
        "the surviving carried key still reuses its instance"
    );
    let (keys, carry_keys, carry_ranges) = r.retained_keys_and_carry();
    assert!(keys + carry_keys <= limits.observed_keys);
    assert!(r.ranges_retained() + carry_ranges <= limits.ranges);
    assert_eq!(r.instances_minted(), 4);
}

/// A storage_null move since the carried observation hides an
/// unattributed hook event (a reload the kernel could not record), not
/// only the miss: the re-proof mints, as within one era.
#[test]
fn hook_miss_era_reuse_needs_an_unmoved_storage_null_counter() {
    for (later, expected) in [
        (Some(9), ObserveOutcome::New),
        (Some(7), ObserveOutcome::Continued),
    ] {
        let mut r = router();
        r.note_storage_null(Some(7));
        r.observe_legacy(miss_era_observation(&r, COOKIE, 0, 0, BASE_A));
        r.note_hook_miss_era();
        r.audit(1, 0, 0);
        r.note_storage_null(later);
        assert_eq!(
            r.observe_legacy(miss_era_observation(&r, COOKIE, 0, 1, BASE_A))
                .0,
            expected,
            "storage_null 7 -> {later:?}"
        );
    }
}

/// A reuse that also crosses a global-epoch move inherits the global
/// taint, so calls joined through it count as joined across global.
#[test]
fn hook_miss_era_reuse_across_a_global_move_is_global_tainted() {
    for (global, tainted) in [(5u64, 1u64), (0, 0)] {
        let mut r = router();
        r.observe_legacy(miss_era_observation(&r, COOKIE, 0, 0, BASE_A));
        r.note_hook_miss_era();
        r.audit(1, 0, 0);
        assert_eq!(
            r.observe_legacy(miss_era_observation(&r, COOKIE, global, 1, BASE_A))
                .0,
            ObserveOutcome::Continued
        );
        joined(r.route(call(1, stamp(2, global as u32, 1), ip_in(BASE_A))));
        assert_eq!(
            r.counters().joined_across_global,
            tainted,
            "global 0 -> {global}"
        );
    }
}
