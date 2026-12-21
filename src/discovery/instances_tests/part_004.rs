
#[test]
fn same_epochs_under_unrelated_churn_keep_one_instance() {
    let mut r = router();
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let first = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    // Unrelated churn never reaches the hooks: later scans see the same
    // epochs and ranges, so continuity holds and no new ID is minted.
    for token in 2..50 {
        assert_eq!(
            r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
            ObserveOutcome::Continued
        );
        assert_eq!(
            joined(r.route(call(token, stamp(2, 0, 0), ip_in(BASE_A)))),
            first
        );
    }
    assert_eq!(r.instances_minted(), 1);
}

#[test]
fn local_epoch_move_mints_a_new_instance_and_keeps_the_old_join() {
    // A move of the process's own (local) epoch always mints, even over
    // identical ranges: the witness attributed a mapping change to this
    // process.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation(3, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(3, 0, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    // A late completion stamped at the old epochs still names the old
    // incarnation: it ran while that mapping existed.
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
}

#[test]
fn global_only_move_over_unchanged_mapping_continues() {
    // A move of only the per-file global epoch over the same merged
    // mapping continues the current instance: unattributable churn (other
    // processes' mappings, the observer's own probe) is not a reload.
    let mut r = router();
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    let same = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_eq!(old, same);
    // A late completion stamped at the old epochs still joins the one
    // incarnation: it ran while that mapping existed.
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 1);
    // A global-only move plus a new base is a real remap and mints.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_B))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_B))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
}

#[test]
fn same_address_reload_never_revives_the_old_instance() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let before = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    // dlclose (unmap: +k bumps) and dlopen at the same address (map: +m):
    // identical ranges, different epochs.
    r.observe_legacy(observation(9, 0, 0, load(BASE_A)));
    let after = joined(r.route(call(2, stamp(9, 0, 0), ip_in(BASE_A))));
    assert_ne!(before, after);
    assert!(after > before, "IDs are monotonic, never reused");
}

#[test]
fn observed_absence_breaks_continuity() {
    // A scan that proves the module unmapped breaks continuity for that
    // (image, file) key: the next scan mints even over an unchanged
    // mapping with an unchanged local epoch. Late calls stamped at the
    // old epochs still join the old ID: the break mints forward, it
    // does not rewrite history.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn proven_absence_is_keyed_by_image_and_file() {
    // The break touches only its own (image, file) key: flags recorded
    // for another file of the same image and for another image leave
    // this key's global-only continuity alone, and each flagged key
    // mints on its own global-only move.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    r.observe_legacy(observation_at(COOKIE, FILE + 1, 2, 0, load(BASE_A)));
    r.observe_legacy(observation_for(COOKIE + 1, 2, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_proven_absence(image(COOKIE, 0), FILE + 1);
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(
        r.observe_legacy(observation_at(COOKIE, FILE + 1, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the other file's flag breaks only its own key"
    );
    assert_eq!(
        r.observe_legacy(observation_for_epochs(COOKIE + 1, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the other image's flag breaks only its own key"
    );
    assert_eq!(r.instances_minted(), 5);
}

#[test]
fn mapped_scan_at_unchanged_epochs_closes_the_absence_window() {
    // An absence window closes at the next successful scan: a mapped
    // scan at unchanged epochs continues (at identical stamps a mint
    // could not route calls apart), consuming the flag.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued,
        "the window closed: no pending break mints the later move"
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 1);
}

#[test]
fn absence_table_full_of_observed_keys_never_overflows() {
    // Flags record only for keys with a retained observation, so the
    // flagged keys stay a subset of the observed keys under the same
    // cap: a full table holds every observed key's flag, an absence for
    // a never-observed key records nothing, and each flagged key mints
    // through its own flag with the overflow counter at 0. Late calls
    // stamped at the old epochs still join the old ID.
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 2,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation_for(COOKIE + 1, 2, load(BASE_A)))
            .0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    r.note_proven_absence(image(COOKIE + 2, 0), FILE);
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "the unobserved absence latches nothing: the table cannot overflow"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New,
        "the reload after a recorded break mints through its flag"
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(
        r.observe_legacy(observation_for_epochs(COOKIE + 1, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the second flagged key mints through its own flag too"
    );
    assert_eq!(r.counters().absence_overflows, 0);
    assert_eq!(
        r.observe_legacy(observation(2, 2, 0, load(BASE_A))).0,
        ObserveOutcome::Continued,
        "the consumed flags leave no latch behind: no churn"
    );
    assert_eq!(joined(r.route(call(4, stamp(2, 2, 0), ip_in(BASE_A)))), new);
}

#[test]
fn a_flagged_key_mints_with_other_flags_recorded() {
    // Several recorded flags coexist: the flagged key mints through
    // its own flag (no latch, the counter stays zero), the mint count
    // is exact, and a further advance continues.
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 3,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation_for(COOKIE + 1, 2, load(BASE_A)))
            .0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.observe_legacy(observation_for(COOKIE + 2, 2, load(BASE_A)))
            .0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    r.note_proven_absence(image(COOKIE + 2, 0), FILE);
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "a recorded break overflows nothing"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 4);
    assert_eq!(
        r.observe_legacy(observation(2, 2, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(4, stamp(2, 2, 0), ip_in(BASE_A)))), new);
}

#[test]
fn same_epoch_scan_consumes_only_its_own_flag() {
    // Identical stamps cannot route calls apart, so a mapped scan at
    // unchanged epochs continues even with the flag table full — and it
    // consumes that key's flag, so the next global-only advance still
    // continues while the other flagged key mints through its own flag.
    // The counter stays zero throughout: nothing overflows.
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 2,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation_for(COOKIE + 1, 2, load(BASE_A)))
            .0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    assert_eq!(r.counters().absence_overflows, 0);
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::Continued,
        "a same-epoch scan continues: a mint could not split identical stamps"
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued,
        "the same-epoch scan closed the window: no pending break mints"
    );
    assert_eq!(
        r.observe_legacy(observation_for_epochs(COOKIE + 1, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the other key's flag survived: its reload still mints"
    );
    assert_eq!(r.counters().absence_overflows, 0, "no new drop happened");
}

#[test]
fn absence_flags_clear_on_fault_era_advance_without_overflow() {
    // A fault-era advance clears observations and flags alike, and
    // post-era calls can never join pre-era lifetimes (the fault
    // reading refuses), so post-era observations mint fresh and then
    // continue with no spurious split. The counter stays zero: flags
    // for observed keys can never overflow the table.
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 2,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.observe_legacy(observation_for(COOKIE + 1, 2, load(BASE_A)))
            .0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    assert_eq!(r.counters().absence_overflows, 0);
    assert!(r.audit(1, 0, 0).is_empty());
    let rendered = format!("{r:?}");
    assert!(
        rendered.contains("absent_keys: 0"),
        "the era cleared the flags: {rendered}"
    );
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(2, 0, 1, load(BASE_A))))
            .0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(2, 1, 1, load(BASE_A))))
            .0,
        ObserveOutcome::Continued,
        "the era cleared the flags: no spurious split"
    );
    assert_eq!(r.counters().absence_overflows, 0);
}

#[test]
fn absence_for_unobserved_key_leaves_no_flag() {
    // A proven absence for a key with no retained observation records
    // nothing: there is no continuity to break, so even past a small
    // table's capacity the overflow counter stays zero. A real break of
    // an observed key still mints, with the counter at 0.
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 2,
            ..RouterLimits::default()
        },
    );
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    r.note_proven_absence(image(COOKIE + 2, 0), FILE);
    r.note_proven_absence(image(COOKIE + 3, 0), FILE);
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "unobserved absences latch nothing"
    );
    let rendered = format!("{r:?}");
    assert!(
        rendered.contains("absent_keys: 0"),
        "no flag was recorded: {rendered}"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New,
        "a real break of an observed key still mints"
    );
    assert_ne!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.counters().absence_overflows, 0);
}

#[test]
fn unobserved_absence_flood_never_blocks_a_real_break() {
    // 4,096 processes each prove an absence without ever observing
    // (called, unloaded before their first scan, exited unbound). None
    // of it may fill the flag table: bound app X, whose unload is
    // proven, still mints on its same-address global-only reload —
    // never continues — even after another key's advance, with the
    // overflow counter at 0.
    const Y: u64 = 0x61;
    let mut r = router();
    for n in 0..4_096 {
        r.note_proven_absence(image(0x1000 + n, 0), FILE);
    }
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "the flood latches nothing"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation_for(Y, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation_for_epochs(Y, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::Continued,
        "an innocent key's advance consumes no break"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New,
        "X mints, never continues"
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.counters().absence_overflows, 0);
}

#[test]
fn coverage_fault_clears_the_absence_flag() {
    // The coverage-fault arm drops the key's observation; its absence
    // flag drops with it, keeping flagged keys a subset of the observed
    // keys. A stale flag would strand table capacity — and a later
    // break — behind a dead key.
    const B: u64 = 0xB1;
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 1,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    let mut grown = load(BASE_A);
    grown.extend(load(BASE_B));
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, grown)).0,
        ObserveOutcome::CoverageFault
    );
    assert_eq!(
        r.observe_legacy(observation_for(B, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(B, 0), FILE);
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "the dead key holds no flag"
    );
    assert_eq!(
        r.observe_legacy(observation_for_epochs(B, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the live key's break still mints"
    );
}

#[test]
fn eviction_drops_the_evicted_keys_absence_flag() {
    // Capacity eviction drops the evicted key's observation; its
    // absence flag drops with it, keeping flagged keys a subset of
    // the observed keys. A stale flag would strand table capacity —
    // and a later break — behind a dead key.
    const B: u64 = 0xB2;
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 1,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation_for(B, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let rendered = format!("{r:?}");
    assert!(
        rendered.contains("absent_keys: 0"),
        "the evicted key holds no flag: {rendered}"
    );
    r.note_proven_absence(image(B, 0), FILE);
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "the dead key holds no flag"
    );
    assert_eq!(
        r.observe_legacy(observation_for_epochs(B, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the live key's break still mints"
    );
}

#[test]
fn retirement_drops_the_retired_keys_absence_flags() {
    // Retirement drops the retired keys' observations; their absence
    // flags drop with them, keeping flagged keys a subset of the
    // observed keys. A stale flag would strand table capacity — and a
    // later break — behind a dead key. Both pairings are pinned: the
    // image-level sweep via `retire_image`, and the task-level sweep
    // past it via `retire_process` over a second exec line.
    const B: u64 = 0xB4;
    let mut r = router();
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let proof = crate::attach::image_query::acquire_test_scan(
        domain(),
        image(B, 10),
        FILE,
        crate::attach::image_query::CompleteEpochs {
            local: 2,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        load(BASE_A),
        0,
    )
    .expect("nonempty stable acquisition");
    assert_eq!(r.observe(proof).0, ObserveOutcome::New);
    r.note_proven_absence(image(COOKIE, 0), FILE);
    r.note_proven_absence(image(B, 10), FILE);
    r.retire_image(image(COOKIE, 0));
    r.retire_process(B);
    let rendered = format!("{r:?}");
    assert!(
        rendered.contains("absent_keys: 0"),
        "retired keys hold no flags: {rendered}"
    );
}

#[test]
fn storage_null_move_breaks_global_only_continuity() {
    // Q1(b): a global-only advance observed after INSTANCE_COUNT.storage_null
    // moved mints instead of continuing: the counter proves a hook event the
    // witness could not attribute, so unchanged epochs may hide a real
    // mapping change of this process. Fail closed. Late calls stamped at
    // the old epochs still join the old ID: the mint moves forward, it
    // does not rewrite history.
    let mut r = router();
    r.note_storage_null(Some(7));
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.storage_seen_for(image(COOKIE, 0), FILE),
        Some(7),
        "the first observation records its pass snapshot"
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_storage_null(Some(9));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn storage_null_unchanged_keeps_global_only_continuity() {
    // The Q1(b) control: the same global-only advance with an unchanged
    // storage_null snapshot continues the one instance.
    let mut r = router();
    r.note_storage_null(Some(7));
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_storage_null(Some(7));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 1);
}

#[test]
fn storage_null_unknown_keeps_legacy_continuity() {
    // Backends that cannot read the counter (and keys first observed
    // before any snapshot) keep the legacy rule: unknown never mints.
    let mut r = router();
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    // A snapshot that arrives later cannot incriminate the pre-snapshot
    // observation either: no recorded value means no proven move.
    r.note_storage_null(Some(9));
    assert_eq!(
        r.observe_legacy(observation(2, 2, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(3, stamp(2, 2, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 1);
}

#[test]
fn same_epoch_scan_refreshes_the_storage_reference() {
    // A mapped scan at unchanged epochs is an observation too: it moves
    // the key's storage reference forward, so only a LATER counter move
    // breaks continuity.
    let mut r = router();
    r.note_storage_null(Some(7));
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_storage_null(Some(9));
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(
        r.storage_seen_for(image(COOKIE, 0), FILE),
        Some(9),
        "the same-epoch scan refreshes the key's reference"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 1);
}

#[test]
fn global_then_local_move_mints() {
    // Continuity compares against the newest observation: a global-only
    // move continues, then a local move over the identical ranges mints.
    let mut r = router();
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(
        r.observe_legacy(observation(3, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(3, stamp(3, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(4, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(
        joined(r.route(call(5, stamp(2, 1, 0), ip_in(BASE_A)))),
        old,
        "the continued observation keeps the old partitions"
    );
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn global_only_move_with_removed_range_mints() {
    // A global-only advance with a changed mapping mints: a range that
    // disappeared is an unmap, not unattributable churn.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    let mut unmapped = load(BASE_A);
    unmapped.pop();
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, unmapped)).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn global_only_move_with_exec_bit_flip_mints() {
    // A global-only advance with a changed mapping mints: an execute
    // permission flip is a repermission, not unattributable churn. The
    // flipped text range admits no join, so the mint is pinned by the
    // outcome and the minted count; the old incarnation keeps joining.
    // (A write-bit-only protection change carries no executable bit and
    // continues by design: MapRange compares the executable flag only.)
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    let mut repermissioned = load(BASE_A);
    repermissioned[1] = MapRange::new(BASE_A + 0x1000, BASE_A + 0x3000, 0x1000, false);
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, repermissioned)).0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::NotExecutable)
    );
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn dlmopen_siblings_route_to_separate_instances() {
    let mut r = router();
    let mut both = load(BASE_A);
    both.extend(load(BASE_B));
    r.observe_legacy(observation(4, 0, 0, both));
    let a = joined(r.route(call(1, stamp(4, 0, 0), ip_in(BASE_A))));
    let b = joined(r.route(call(2, stamp(4, 0, 0), ip_in(BASE_B))));
    assert_ne!(a, b);
    assert_eq!(joined(r.route(call(3, stamp(4, 0, 0), ip_in(BASE_A)))), a);
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn every_refusal_flag_and_straddle_is_unknown() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let cases = [
        (STAMP_SHARED_MM, UnknownReason::SharedMm),
        (STAMP_OVERFLOW, UnknownReason::Overflow),
        (STAMP_LOCAL_FAULT, UnknownReason::LocalFault),
        (STAMP_NO_FILE, UnknownReason::NoFile),
        (STAMP_NO_TASK, UnknownReason::Unstamped),
    ];
    for (flag, reason) in cases {
        let mut flagged = stamp(2, 0, 0);
        flagged.flags |= flag;
        assert_eq!(
            r.route(call(1, flagged, ip_in(BASE_A))),
            Route::Unknown(reason)
        );
    }
    let unstamped = InstanceStamp::default();
    assert_eq!(
        r.route(call(2, unstamped, ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Unstamped)
    );
    let mut straddle = call(3, stamp(2, 0, 0), ip_in(BASE_A));
    straddle.ret = stamp(3, 0, 0);
    assert_eq!(r.route(straddle), Route::Unknown(UnknownReason::Straddle));
}

#[test]
fn unknown_reasons_follow_documented_precedence() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    // A refusal flag on the return stamp only surfaces as Straddle: entry
    // flags gate the flag reasons, and the halves differ.
    let mut ret_only = call(1, stamp(2, 0, 0), ip_in(BASE_A));
    ret_only.ret.flags |= STAMP_SHARED_MM;
    assert_eq!(r.route(ret_only), Route::Unknown(UnknownReason::Straddle));
    // Per-call facts beat the ambient era: a flagged call from a stale era
    // reports its flag.
    let mut flagged = stamp(2, 0, 9);
    flagged.flags |= STAMP_OVERFLOW;
    assert_eq!(
        r.route(call(2, flagged, ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Overflow)
    );
    // The ambient era beats process state: a stale-era call from a retired
    // process reports FaultEra.
    r.retire_process(COOKIE);
    assert_eq!(
        r.route(call(3, stamp(2, 0, 9), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::FaultEra)
    );
}

#[test]
fn representable_epochs_compare_without_a_wrapping_window() {
    let mut r = router();
    r.observe_legacy(observation(0x8000_0001, 0, 0, load(BASE_A)));
    // More than 2^31 behind is still older: complete representable epochs
    // compare directly, without truncation or a wrapping-window ambiguity.
    assert_eq!(
        r.route(call(1, stamp(0, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Unobserved)
    );
    assert_eq!(r.pending_len(), 0);
    // Just behind the newest observation: older, unobservable, unknown.
    assert_eq!(
        r.route(call(2, stamp(0x8000_0000, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Unobserved)
    );
}

#[test]
fn offset_arithmetic_overflow_cannot_join() {
    let mut r = router();
    let mut ranges = load(BASE_A);
    ranges.push(MapRange::new(u64::MAX - 0xfff, u64::MAX, u64::MAX, true));
    r.observe_legacy(observation(2, 0, 0, ranges));
    // `ip - start + file_offset` wraps; the wrapped value must refuse.
    let ip = u64::MAX - 0x100;
    let wrapped = ip.wrapping_sub(u64::MAX - 0xfff).wrapping_add(u64::MAX);
    let mut facts = call(1, stamp(2, 0, 0), ip);
    facts.attached_offset = Some(wrapped);
    assert_eq!(
        r.route(facts),
        Route::Unknown(UnknownReason::OffsetMismatch)
    );
}

#[test]
fn capacity_refusals_leave_no_zero_counts() {
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            ranges: 6,
            ..RouterLimits::default()
        },
    );
    let mut both = load(BASE_A);
    both.extend(load(BASE_B));
    r.observe_legacy(observation(2, 0, 0, both));
    assert_eq!(
        r.observe_legacy(observation(3, 0, 0, load(BASE_A))).0,
        ObserveOutcome::RangeCapacity
    );
    assert!(
        !r.unknown_counts()
            .contains_key(&UnknownReason::RangeCapacity),
        "a refusal with no failed calls must not mint a zero count"
    );
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            instances: 1,
            ..RouterLimits::default()
        },
    );
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    r.observe_legacy(observation(3, 0, 0, load(BASE_A)));
    assert!(
        !r.unknown_counts()
            .contains_key(&UnknownReason::InstanceCapacity),
        "a failed mint must not mint a zero count before the call routes"
    );
}
