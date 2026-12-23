
/// The records behind the last reading decide whose the last calls of a
/// process are that has just ended: both stops read them once more before the
/// counting ends, and only when such calls wait.
#[test]
fn both_stops_read_the_records_behind_the_last_reading_when_last_calls_wait() {
    for (phased, waiting) in [(false, true), (true, true), (false, false), (true, false)] {
        let log = Log::default();
        let mut host = ContinuationHost::new(&log, Vec::new());
        host.last_calls = waiting;
        let mut started =
            NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
                .map_err(|(_, reason)| reason)
                .unwrap();
        started.after_pass(&mut host);
        if phased {
            let mut stop = started
                .into_finite_stop(NativeStopDisposition::Completed, None)
                .ok()
                .expect("a completed pass admits the phased stop");
            let clock = LoopClock {
                deadline: None,
                stop: &|| false,
                now: &Instant::now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: Duration::ZERO,
            };
            loop {
                let now = Instant::now();
                match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
                    NativeStopProgress::Pending(next) => stop = next,
                    NativeStopProgress::Stopped(_) => break,
                }
            }
        } else {
            let _ = started.stop(&mut host);
        }
        let log = entries(&log);
        let end = log.iter().position(|entry| entry == "end-coverage").unwrap();
        let last = log[..end]
            .iter()
            .rev()
            .find(|entry| entry.starts_with("stage:"))
            .unwrap();
        let expected = if waiting { "stage:lifecycle" } else { "stage:witness" };
        assert_eq!(last, expected, "phased {phased}, waiting {waiting}: {log:?}");
    }
}
