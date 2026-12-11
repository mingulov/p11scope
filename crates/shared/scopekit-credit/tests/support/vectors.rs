//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Corpus driver for the differential tests: record once, replay always.
//!
//! Each case builds encoded input lines and two runners (the
//! transcription in `harness.rs`, the ported crate). With
//! `SCOPEKIT_RECORD=1` the corpus file is (re)written from the
//! transcription; otherwise every line is replayed against both sides:
//! transcribed-vs-recorded guards transcription drift, ported-vs-recorded
//! proves parity. Corpus files carry SPDX `#` headers, which the reader
//! skips like any `#` comment or blank line.

use std::path::PathBuf;

use scopekit_credit::Clock as _;

/// Deterministic xorshift64* generator (fixed seeds in the cases keep
/// every stream reproducible without a dependency).
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            return 0;
        }
        self.next() % bound
    }

    /// A smallish value with dense edges: 0, 1, 2, 63, 64, 65 and up to
    /// `bound`, biased to the edges callers actually hit.
    pub fn amount(&mut self, bound: u64) -> u64 {
        const EDGES: [u64; 9] = [0, 1, 2, 3, 55, 63, 64, 65, 128];
        match self.below(4) {
            0 => EDGES[self.below(EDGES.len() as u64) as usize].min(bound),
            _ => self.below(bound + 1),
        }
    }
}

pub fn corpus_path(case: &str) -> PathBuf {
    // Runtime (not compile-time) manifest dir: remote-built test
    // binaries run here with `CARGO_MANIFEST_DIR` set to this package.
    PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("tests")
        .join("corpus")
        .join(format!("{case}.txt"))
}

const HEADER: &str = "# SPDX-License-Identifier: GPL-3.0-or-later\n\
     # SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\n";

/// Replay (or record) one differential case.
///
/// `inputs` are encoded input lines; the runners map one input line to
/// its encoded outcome. See the module docs for the two modes.
pub fn check(
    case: &str,
    inputs: &[String],
    run_transcribed: &dyn Fn(&str) -> String,
    run_ported: &dyn Fn(&str) -> String,
) {
    let path = corpus_path(case);
    if recording() {
        let rows: Vec<(String, String)> = inputs
            .iter()
            .map(|input| (input.clone(), run_transcribed(input)))
            .collect();
        store(case, &rows);
        return;
    }
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("missing corpus file: {}", path.display()));
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .collect();
    assert_eq!(
        lines.len(),
        inputs.len(),
        "{case}: corpus has {} vectors, the case builds {} (re-record with SCOPEKIT_RECORD=1)",
        lines.len(),
        inputs.len()
    );
    for (index, line) in lines.iter().enumerate() {
        let (input, recorded) = line
            .split_once(" => ")
            .unwrap_or_else(|| panic!("{case}: malformed corpus line {index}: {line}"));
        assert_eq!(
            input, inputs[index],
            "{case}: corpus input {index} drifted (re-record with SCOPEKIT_RECORD=1)"
        );
        let live = run_transcribed(input);
        assert_eq!(
            live, recorded,
            "{case}: transcription drift on vector {index} ({input}): recorded {recorded}, live {live}"
        );
        let ported = run_ported(input);
        assert_eq!(
            ported, recorded,
            "{case}: PARITY FAILURE on vector {index} ({input}): recorded {recorded}, ported {ported}"
        );
    }
}

/// Live differential on generated inputs: transcribed-vs-ported with no
/// recorded file (a second stream beside the recorded corpus).
pub fn check_live(
    case: &str,
    inputs: &[String],
    run_transcribed: &dyn Fn(&str) -> String,
    run_ported: &dyn Fn(&str) -> String,
) {
    for (index, input) in inputs.iter().enumerate() {
        let expected = run_transcribed(input);
        let ported = run_ported(input);
        assert_eq!(
            ported, expected,
            "{case}: live PARITY FAILURE on generated input {index} ({input}): transcribed {expected}, ported {ported}"
        );
    }
}

/// Encode a verdict bit string (`true` = `1`).
pub fn bits(verdicts: &[bool]) -> String {
    verdicts
        .iter()
        .map(|v| if *v { '1' } else { '0' })
        .collect()
}

/// Map relative milliseconds onto a clock: negative deadlines clamp to
/// the base (a deadline at or before time zero is already past, on both
/// sides). Only for scripts whose clock never reads negative; scripts
/// with negative `T` reads use [`time_floor`] + [`shifted`] instead.
pub fn clock_at(base: std::time::Instant, ms: i64) -> std::time::Instant {
    base + std::time::Duration::from_millis(ms.max(0) as u64)
}

/// The floor of a relative-millisecond script: time zero, the
/// deadline, and every `T` read, whichever is least.
pub fn time_floor(deadline: i64, ops: &str) -> i64 {
    let mut floor = 0i64.min(deadline);
    for op in ops.split(',') {
        if let Some(t) = op.strip_prefix('T') {
            floor = floor.min(t.parse().unwrap_or(0));
        }
    }
    floor
}

/// Map relative milliseconds onto a clock through an order-preserving
/// shift: every comparison the gates make (`<`, `>=`) reads the same
/// on both sides, including negative and backward reads.
pub fn shifted(base: std::time::Instant, floor: i64, ms: i64) -> std::time::Instant {
    base + std::time::Duration::from_millis((ms - floor) as u64)
}

/// Load a recorded corpus as (input, outcome) pairs, skipping `#`
/// comments and blank lines.
pub fn load(case: &str) -> Vec<(String, String)> {
    let path = corpus_path(case);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("missing corpus file: {}", path.display()));
    text.lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .enumerate()
        .map(|(index, line)| {
            let (input, outcome) = line
                .split_once(" => ")
                .unwrap_or_else(|| panic!("{case}: malformed corpus line {index}: {line}"));
            (input.to_string(), outcome.to_string())
        })
        .collect()
}

/// Write a recorded corpus from (input, outcome) pairs.
pub fn store(case: &str, rows: &[(String, String)]) {
    use std::fmt::Write as _;
    let path = corpus_path(case);
    let mut out = String::from(HEADER);
    writeln!(out, "# case: {case}").unwrap();
    out.push_str("# input => recorded outcome (from the transcription)\n");
    for (input, outcome) in rows {
        writeln!(out, "{input} => {outcome}").unwrap();
    }
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, out).unwrap();
}

/// True when the corpus should be (re)recorded instead of replayed.
pub fn recording() -> bool {
    std::env::var("SCOPEKIT_RECORD").as_deref() == Ok("1")
}

/// A scripted clock that counts its samples, for pinning the
/// canonical units-first sample order against the in-tree orders.
pub struct CountingClock {
    clock: scopekit_credit::ManualClock,
    reads: std::cell::Cell<u64>,
}

impl CountingClock {
    pub fn new(at: std::time::Instant) -> Self {
        Self {
            clock: scopekit_credit::ManualClock::new(at),
            reads: std::cell::Cell::new(0),
        }
    }

    pub fn set(&self, at: std::time::Instant) {
        self.clock.set(at);
    }

    pub fn advance(&self, delta: std::time::Duration) {
        self.clock.advance(delta);
    }

    pub fn samples(&self) -> u64 {
        self.reads.get()
    }
}

/// A shared handle to a counting clock: the credit owns one clone,
/// the runner holds the other to script and read it. A newtype because
/// only local types may implement the foreign [`scopekit_credit::Clock`].
#[derive(Clone)]
pub struct SharedClock(std::rc::Rc<CountingClock>);

impl SharedClock {
    pub fn new(at: std::time::Instant) -> Self {
        Self(std::rc::Rc::new(CountingClock::new(at)))
    }
}

impl std::ops::Deref for SharedClock {
    type Target = CountingClock;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl scopekit_credit::Clock for SharedClock {
    fn now(&self) -> std::time::Instant {
        self.0.now()
    }
}

impl Clone for CountingClock {
    fn clone(&self) -> Self {
        Self::new(self.clock.now())
    }
}

impl scopekit_credit::Clock for CountingClock {
    fn now(&self) -> std::time::Instant {
        self.reads.set(self.reads.get() + 1);
        self.clock.now()
    }
}
