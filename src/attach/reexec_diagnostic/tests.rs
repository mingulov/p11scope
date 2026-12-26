//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/reexec_diagnostic.rs

#[cfg(not(feature = "h6-reexec-diagnostic"))]
#[test]
fn reexec_diagnostic_off_terminal_and_evaluation_skip_metadata() {
    let touched = std::cell::Cell::new(0);
    let calls = std::cell::Cell::new(0);
    super::terminal!(
        {
            touched.set(1);
            panic!("terminal receiver evaluated")
        },
        |diag| {
            touched.set(2);
            let _clock = crate::attach::monotonic_ns();
            panic!("terminal metadata evaluated");
        }
    );
    let result = super::evaluate!(
        {
            touched.set(3);
            panic!("evaluation receiver evaluated")
        },
        panic!("phase evaluated"),
        panic!("counts evaluated"),
        || {
            calls.set(calls.get() + 1);
            17
        },
        |_| panic!("classifier evaluated")
    );
    assert_eq!(result, 17);
    assert_eq!(calls.get(), 1);
    assert_eq!(touched.get(), 0);
}

#[cfg(feature = "h6-reexec-diagnostic")]
mod on {
    use super::super::*;
    use crate::sink::SinkDrops;

    fn event(time_ms: Option<u64>) -> Record {
        Record {
            phase: Phase::Refresh,
            outcome: Outcome::Ok,
            serial: Some(4),
            time_ms,
            counts: [Some(1), Some(2), Some(3), Some(4)],
        }
    }
    #[test]
    fn reexec_diagnostic_requires_explicit_pid_singles_and_matched_exec() {
        for (pid, singles) in [(false, false), (false, true), (true, false)] {
            assert!(Diagnostic::selected(pid, singles).is_none());
        }
        let diag = Diagnostic::selected(true, true).unwrap();
        let mut lines = Vec::new();
        diag.record_with(event(Some(1)), false, |line| {
            lines.push(line.to_owned());
            Ok(SinkDrops::default())
        });
        assert!(lines.is_empty());
        diag.matched_exec();
        diag.record_with(event(Some(1)), false, |line| {
            lines.push(line.to_owned());
            Ok(SinkDrops::default())
        });
        assert_eq!(lines.len(), 1);
        let other = Diagnostic::selected(true, true).unwrap();
        assert!(!other.active(), "one capture must not activate another");
        diag.matched_exec();
        assert!(
            !diag.active(),
            "a second exec must end the first-exec window"
        );
    }
    #[test]
    fn reexec_diagnostic_failed_writes_consume_cap_and_reserve_terminal() {
        let diag = Diagnostic::selected(true, true).unwrap();
        diag.matched_exec();
        let mut attempted = 0;
        for _ in 0..2000 {
            diag.record_with(event(Some(1)), false, |_| {
                attempted += 1;
                Err(std::io::ErrorKind::BrokenPipe.into())
            });
        }
        assert_eq!(attempted, 1013);
        for _ in 0..12 {
            diag.record_with(event(Some(2)), true, |_| {
                attempted += 1;
                Err(std::io::ErrorKind::BrokenPipe.into())
            });
        }
        assert_eq!(attempted, 1024);
        let s = diag.summary();
        assert_eq!(s.attempts, 1024);
        assert_eq!(s.failures, 1024);
        assert!(s.clipped >= 986);
    }
    #[test]
    fn reexec_diagnostic_drops_are_counted_and_time_failure_is_unknown() {
        let diag = Diagnostic::selected(true, true).unwrap();
        diag.matched_exec();
        let mut line = String::new();
        diag.record_with(event(None), false, |text| {
            line = text.to_owned();
            Ok(SinkDrops {
                timeouts: 1,
                dropped_bytes: 23,
                stall_ms: 0,
                cancelled_sheds: 0,
            })
        });
        assert!(
            line.contains(" t=? "),
            "failed time must not become zero: {line}"
        );
        assert_eq!(diag.summary().attempts, 1);
        assert_eq!(diag.summary().dropped_bytes, 23);
        assert_eq!(diag.summary().failures, 1);
    }
    #[test]
    fn reexec_diagnostic_maximum_numbers_fit_including_newline() {
        let diag = Diagnostic::selected(true, true).unwrap();
        diag.matched_exec();
        let record = Record {
            phase: Phase::CanaryCompleted,
            outcome: Outcome::PriorErrorSkip,
            serial: Some(u64::MAX),
            time_ms: Some(u64::MAX),
            counts: [Some(u64::MAX); 4],
        };
        diag.record_with(record, true, |line| {
            assert!(line.len() < 192);
            Ok(SinkDrops::default())
        });
        assert_eq!(diag.summary().format_failures, 0);
    }
    fn report(names: &[&str], completed: u64, in_flight: u64) -> crate::metrics::SlotReport {
        crate::metrics::SlotReport {
            names: names.iter().map(|n| (*n).to_owned()).collect(),
            aliased: names.len() > 1,
            semantic_authorized: false,
            argument_reads: crate::metrics::ArgumentReads::Never,
            module: None,
            module_ambiguous: false,
            module_unresolved: true,
            mode: p11scope_ebpf_common::CounterMode::Latency,
            calls: completed,
            errors: 0,
            in_flight,
            total_ns: 0,
            max_ns: 0,
            buckets: [0; p11scope_ebpf_common::LATENCY_BUCKETS],
            rv_counts: Default::default(),
            file_offset: 0,
            target_object: None,
            ordinals: vec![],
            unnamed_reasons: vec![],
            internal_calls: 0,
        }
    }
    #[test]
    fn reexec_diagnostic_canary_counts_each_retained_current_alias_slot_once() {
        let counts = canary_counts(&[
            report(&["C_GetInfo", "C_GetInfo", "alias"], 20, 5),
            report(&["C_GetInfo"], 30, 2),
            report(&["C_Sign"], 999, 1),
        ]);
        assert_eq!(
            counts,
            CanaryCounts {
                completed: Some(50),
                in_flight: Some(7),
                derived_entered: Some(57),
                slots: 2
            }
        );
    }
    #[test]
    fn reexec_diagnostic_canary_overflow_and_clock_reversal_stay_unknown() {
        let counts = canary_counts(&[report(&["C_GetInfo"], u64::MAX, 1)]);
        assert_eq!(counts.completed, Some(u64::MAX));
        assert_eq!(counts.in_flight, Some(1));
        assert_eq!(counts.derived_entered, None);
        let counts = canary_counts(&[
            report(&["C_GetInfo"], u64::MAX, 0),
            report(&["C_GetInfo"], 1, 0),
        ]);
        assert_eq!(counts.completed, None);
        assert_eq!(counts.in_flight, Some(0));
        assert_eq!(counts.derived_entered, None);
        assert_eq!(elapsed_ms(None, Some(10)), None);
        assert_eq!(elapsed_ms(Some(10), Some(9)), None);
        assert_eq!(elapsed_ms(Some(10), Some(10)), Some(0));
    }
    #[test]
    fn reexec_diagnostic_inactive_hook_does_not_evaluate_metadata_or_clock() {
        struct Receiver(Diagnostic);
        impl Receiver {
            fn reexec_diagnostic(&self) -> Option<Diagnostic> {
                Some(self.0.clone())
            }
        }
        let receiver = Receiver(Diagnostic::selected(true, true).unwrap());
        let count = std::cell::Cell::new(0);
        super::super::observe!(receiver, |diag| {
            count.set(count.get() + 1);
            diag.note(Phase::Refresh, Outcome::Ok, [None; 4]);
        });
        assert_eq!(count.get(), 0);
        receiver.0.matched_exec();
        super::super::observe!(receiver, |diag| {
            count.set(count.get() + 1);
            let _ = diag.summary();
        });
        assert_eq!(count.get(), 1);
    }

    struct Receiver(Option<Diagnostic>);
    impl Receiver {
        fn reexec_diagnostic(&self) -> Option<Diagnostic> {
            self.0.clone()
        }
    }

    #[test]
    fn reexec_diagnostic_production_terminal_after_overtaking_is_once_and_closed() {
        let diag = Diagnostic::selected(true, true).unwrap();
        let receiver = Receiver(Some(diag.clone()));
        let metadata = std::cell::Cell::new(0);
        let reports = [report(&["C_GetInfo", "alias"], 20, 3)];
        super::super::terminal!(receiver, |d| {
            metadata.set(metadata.get() + 1);
            d.finish(canary_counts(&reports), 29, [0, 0, 0, 1], [Some(0); 4]);
        });
        assert_eq!(metadata.get(), 0, "no EXEC means no terminal metadata");
        diag.matched_exec();
        diag.matched_exec();
        assert!(!diag.active(), "the first observation window stays closed");
        super::super::observe!(receiver, |d| {
            let _ = d.summary();
            panic!("ordinary observation resumed after overtaking");
        });
        let before = diag.summary().attempts;
        super::super::terminal!(receiver, |d| {
            metadata.set(metadata.get() + 1);
            d.finish(canary_counts(&reports), 29, [0, 0, 0, 1], [Some(0); 4]);
        });
        assert_eq!(
            metadata.get(),
            1,
            "production terminal must run after two EXECs"
        );
        assert_eq!(diag.summary().attempts, before + 9);
        let last = diag.last_record().unwrap();
        assert_eq!((last.phase, last.outcome), (Phase::Terminal, Outcome::Ok));
        super::super::terminal!(receiver, |d| {
            metadata.set(metadata.get() + 1);
            d.finish(canary_counts(&reports), 29, [0, 0, 0, 1], [Some(0); 4]);
        });
        assert_eq!(
            metadata.get(),
            1,
            "finished terminal must not repeat metadata"
        );
        assert_eq!(diag.summary().attempts, before + 9);
        assert!(!diag.active());
    }

    #[test]
    fn reexec_diagnostic_production_terminal_overtaking_keeps_clipped_summary() {
        let diag = Diagnostic::selected(true, true).unwrap();
        let receiver = Receiver(Some(diag.clone()));
        diag.matched_exec();
        for _ in 0..2000 {
            diag.record_with(event(Some(1)), false, |_| {
                Err(std::io::ErrorKind::BrokenPipe.into())
            });
        }
        // Exercise the real cap notification before the closing EXEC.
        diag.note(Phase::Refresh, Outcome::Ok, [None; 4]);
        diag.matched_exec();
        diag.matched_exec(); // Further EXECs must not spend the terminal reserve.
        let metadata = std::cell::Cell::new(0);
        super::super::terminal!(receiver, |d| {
            metadata.set(metadata.get() + 1);
            d.finish(
                canary_counts(&[report(&["C_GetInfo"], 20, 3)]),
                29,
                [0, 0, 0, 1],
                [Some(0); 4],
            );
        });
        assert_eq!(
            metadata.get(),
            1,
            "clipping cannot suppress production terminal"
        );
        let summary = diag.summary();
        assert_eq!(summary.attempts, RECORD_CAP);
        assert!(summary.failures > 0 && summary.clipped > 0);
        let last = diag.last_record().unwrap();
        assert_eq!(
            (last.phase, last.outcome),
            (Phase::Terminal, Outcome::Incomplete),
            "the reserved final summary must be attempted after cap and overtaking"
        );
        assert_eq!(last.counts[0], Some(RECORD_CAP));
        let before = summary.attempts;
        super::super::terminal!(receiver, |d| {
            metadata.set(metadata.get() + 1);
            d.finish(canary_counts(&[]), 0, [0; 4], [None; 4]);
        });
        assert_eq!(metadata.get(), 1);
        assert_eq!(diag.summary().attempts, before);
    }

    #[test]
    fn reexec_diagnostic_inactive_evaluation_preserves_operation_without_metadata() {
        for recorder in [None, Diagnostic::selected(true, true)] {
            let receiver = Receiver(recorder);
            let calls = std::cell::Cell::new(0);
            let phase = || -> Phase { panic!("inactive phase evaluated") };
            let counts = || -> [Option<u64>; 4] { panic!("inactive counts evaluated") };
            let classify = |_: &i32| -> Outcome { panic!("inactive classifier evaluated") };
            let result = super::super::evaluate!(
                receiver,
                phase(),
                counts(),
                || {
                    calls.set(calls.get() + 1);
                    23
                },
                classify
            );
            assert_eq!(result, 23);
            assert_eq!(calls.get(), 1);
        }
    }
}
