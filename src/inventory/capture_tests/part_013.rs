/// Which kind of missing calls the row of the joiner names at the end of the
/// third pass: (not counted, may be missing). One of the library's two probes
/// is set only after the first pass: while the second one collects, or before
/// it begins. The joiner is seen from the second pass on.
fn told_of_a_probe_set_between_passes(start_tick: u64, while_collecting: bool) -> (bool, bool) {
    const JOINER: u32 = 8;
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.source.spawn(JOINER, start_tick);
    scene.joiner = Some((JOINER, start_tick, 2));
    let mut lane = ScriptedLane::new(&log);
    lane.defer_next = 1;
    lane.cookies.insert((JOINER, start_tick), TICKET + 1);
    let (serviced, gate) = mpsc::channel();
    lane.serviced = Some(serviced);
    let mut gate = while_collecting.then_some(gate);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop_log = Rc::clone(&log);
    let stop = move || {
        let passes = |entry: &&String| *entry == "publish:pass";
        stop_log.borrow().iter().filter(passes).count() >= 3
    };
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: if while_collecting {
            Duration::ZERO
        } else {
            Duration::from_millis(300)
        },
        tick: Duration::from_millis(1),
        collection_tick: Duration::from_millis(1),
    };
    let mut coverage = serde_json::Value::Null;
    run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            if matches!(point, Publish::Pass { .. }) {
                scene.note("publish:pass");
                if let Some(gate) = gate.take() {
                    // The next collection lasts for three ticks.
                    while gate.try_recv().is_ok() {}
                    scene.collect_gate = Some((gate, 3));
                }
                let told = crate::inventory::render_json(&scene.coordinator, "test", 0, 1, 1);
                let callers = told["callers"].as_array().unwrap();
                if let Some(joiner) = callers.iter().find(|caller| caller["pid"] == JOINER) {
                    let edges = told["edges"].as_array().unwrap();
                    let row = edges.iter().find(|edge| edge["caller"] == joiner["id"]);
                    coverage = row.unwrap()["entries"]["coverage"].clone();
                }
            }
            Ok(())
        },
    )
    .unwrap();
    let log = entries(&log);
    let place = |wanted: &str, nth: usize| {
        let mut places = (0..log.len()).filter(|at| log[*at].starts_with(wanted));
        places
            .nth(nth)
            .unwrap_or_else(|| panic!("no {wanted}: {log:?}"))
    };
    let (late_probe, second_pass) = (place("extend[", 2), place("collect", 1));
    assert_eq!(late_probe > second_pass, while_collecting, "{log:?}");
    assert!(late_probe < place("scan", 1), "{log:?}");
    assert_eq!(coverage["state"], "watched_no_use", "{coverage}");
    (
        coverage["uncounted_before_ns"].is_u64(),
        coverage["maybe_uncounted_before_ns"].is_u64(),
    )
}

/// A probe that is set between two passes, or while one collects, was set
/// before that pass reads the programs. A program first seen by it may have
/// called before the probe, if it ran by then; that it did is not known.
#[test]
fn a_probe_set_between_passes_is_known_when_the_next_scan_is_applied() {
    const HALF_A_SECOND_AFTER_BOOT: u64 = 50;
    const LONG_AFTER_NOW: u64 = 1 << 40;
    let cases = [
        (true, HALF_A_SECOND_AFTER_BOOT, true),
        (true, LONG_AFTER_NOW, false),
        (false, HALF_A_SECOND_AFTER_BOOT, true),
        (false, LONG_AFTER_NOW, false),
    ];
    let told = cases.map(|(while_collecting, start_tick, _)| {
        told_of_a_probe_set_between_passes(start_tick, while_collecting)
    });
    assert_eq!(
        told,
        cases.map(|(_, _, may_be_missing)| (false, may_be_missing)),
        "{cases:?}"
    );
}
