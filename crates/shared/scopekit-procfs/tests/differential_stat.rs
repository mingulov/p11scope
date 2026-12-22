//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential tests: `scopekit_procfs::stat` against frozen copies of
//! the in-tree logic at base `656260c35`.
//!
//! Each `oracle::` function is a verbatim copy of the in-tree source
//! (only the path is noted); the tests run the oracle and the crate on
//! the same inputs — transcribed in-tree unit-test vectors, live
//! `/proc` reads, and generated adversarial lines — and assert
//! identical results. The one known divergence (D1: non-UTF-8 comm) is
//! pinned explicitly where it applies.

use scopekit_procfs::stat as procfs;
use std::io;

// ---------------------------------------------------------------------------
// Frozen oracles (verbatim in-tree logic at 656260c35).
// ---------------------------------------------------------------------------

mod oracle {
    use std::io;

    // oracle-pin: file=src/process.rs item=read_stat_bytes hash=1933f72158e6c6c0d095a66b6d7751037755673c872dcd49aaa649ba8c8d3115
    pub fn read_stat_bytes<R: io::Read>(mut file: R) -> io::Result<String> {
        const STAT_BUF_BYTES: usize = 4096;
        let mut buf = [0u8; STAT_BUF_BYTES];
        let mut len = 0;
        loop {
            let n = match file.read(&mut buf[len..]) {
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if n == 0 {
                break;
            }
            len += n;
            if len == buf.len() {
                let mut all = buf.to_vec();
                file.read_to_end(&mut all)?;
                return String::from_utf8(all)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "stat utf8"));
            }
        }
        String::from_utf8(buf[..len].to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "stat utf8"))
    }

    // oracle-pin: file=src/process.rs item=stat_state_is_dead hash=bf84e3fdfa2c50cf011e9400cd774bb330b99e8df12ec46a2b320e32f568e418
    pub fn stat_state_is_dead(state: &str) -> bool {
        state == "Z" || state == "X" || state == "x"
    }

    // oracle-pin: file=src/process.rs item=stat_state_live_word hash=e5108ee4d977026f211e308205cccf575b3c43e3cfcc524e2b5a73ba0f4d3d5f
    pub fn stat_state_live_word(stat: &str) -> bool {
        let Some(end) = stat.rfind(')') else {
            return false;
        };
        let Some(state) = stat[end + 1..].split_whitespace().next() else {
            return false;
        };
        state.len() == 1
            && state.bytes().all(|byte| byte.is_ascii_alphabetic())
            && !stat_state_is_dead(state)
    }

    // oracle-pin: file=src/process.rs item=stat_pair_from_stat hash=aa3e98194f9f5e4028d1c8d9ff581dbb70479c6e1516682e3cff0679e9092a9b
    pub fn stat_pair_from_stat(stat: &str) -> (Option<u64>, Option<u32>) {
        let Some(end) = stat.rfind(')') else {
            return (None, None);
        };
        let mut ppid = None;
        let mut start_time = None;
        for (index, field) in stat[end + 1..].split_whitespace().enumerate() {
            if index == 1 {
                ppid = field.parse::<u32>().ok();
            } else if index == 19 {
                start_time = field.parse::<u64>().ok();
                break;
            }
        }
        (start_time, ppid)
    }

    // oracle-pin: file=src/process.rs item=start_time_from_stat hash=3564f6c9e59544f2506ac71d12fe4216e9c43c56194ac95359a7a168b2c6ca81
    pub fn start_time_from_stat(stat: &str) -> io::Result<u64> {
        stat_pair_from_stat(stat)
            .0
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stat starttime"))
    }

    // oracle-pin: file=src/process.rs item=stat_flags_from_stat_text hash=0c08b0f92946c6f06f98533458841bae4cbcfd6e642f3e36a39ce7ac10c1f278
    pub fn stat_flags_from_stat_text(stat: &str) -> Option<u32> {
        let end = stat.rfind(')')?;
        stat[end + 1..]
            .split_whitespace()
            .nth(6)?
            .parse::<u32>()
            .ok()
    }

    // oracle-pin: file=src/discovery/pause.rs item=parse_task_state hash=e5973c756ebd25c3d94c39a2b1f5692b947103ba9206e841b94b8992e5b74e28
    pub fn parse_task_state(stat: &[u8]) -> Option<u8> {
        let close = stat.iter().rposition(|byte| *byte == b')')?;
        (stat.get(close + 1) == Some(&b' '))
            .then(|| stat.get(close + 2).copied())
            .flatten()
    }

    // oracle-pin: file=src/discovery/pause.rs item=parse_task_start hash=c730d306c5b8ac7128ebc9e5cb28ef6e5dfc9a6dd7017ca865cc48f6e9d8ae1e
    pub fn parse_task_start(stat: &[u8]) -> Option<u64> {
        let close = stat.iter().rposition(|byte| *byte == b')')?;
        let tail = stat.get(close + 1..)?;
        let field = tail
            .split(|byte| *byte == b' ')
            .filter(|token| !token.is_empty())
            .nth(19)?;
        std::str::from_utf8(field).ok()?.parse().ok()
    }

    // oracle-pin: file=src/timing.rs item=parse_stat_cpu_ms hash=d5c9d593848802ec6a5067f9395ec4862153b13948890a3263fda3e6416701fb
    pub fn parse_stat_cpu_ms(stat: &str, ticks_per_sec: u64) -> Option<(u64, u64)> {
        if ticks_per_sec == 0 {
            return None;
        }
        let after_comm = stat.rsplit_once(')')?.1;
        let mut fields = after_comm.split_ascii_whitespace();
        let utime: u64 = fields.nth(11)?.parse().ok()?;
        let stime: u64 = fields.next()?.parse().ok()?;
        let to_ms = |ticks: u64| ticks.saturating_mul(1000).checked_div(ticks_per_sec);
        Some((to_ms(utime)?, to_ms(stime)?))
    }

    // oracle-pin: file=src/timing.rs item=parse_statm_rss_kb hash=2cf62bd1344b7557f6ce7528b0fa6706e2f35935bf486a6b19391b250f18b4b2
    pub fn parse_statm_rss_kb(statm: &str, page_kb: u64) -> Option<u64> {
        let resident_pages: u64 = statm.split_ascii_whitespace().nth(1)?.parse().ok()?;
        resident_pages.checked_mul(page_kb)
    }

    // oracle-pin: file=src/discovery/engine.rs item=newcomer_arrival_possible hash=e0d10d6c5cf6fb62864fc1dab94bc063c94ede471033083732506ce97464408e shape=8:5687370d8b878675e6d22f978ce179361ee90dce4cb07b3848b9fb141df68f5e
    // shape (dead word + field-20 threads).
    pub fn engine_dead_and_threads(stat: &str) -> (bool, Option<u64>) {
        let Some(end) = stat.rfind(')') else {
            return (false, None);
        };
        let mut fields = stat[end + 1..].split_whitespace();
        let dead = fields.next().is_some_and(stat_state_is_dead);
        let threads = fields.nth(16).and_then(|field| field.parse::<u64>().ok());
        (dead, threads)
    }

    // oracle-pin: file=src/discovery/retained_member.rs item=parse_stat hash=3a15eb8970012d27d97ee2ff7ec7aa3069d56971e24677c7f80dd5f6325030bd shape=1:ecf3a79db65b56bbf123fb16af399712b578febbdad37ff1e4874fcaaeff4add
    // shape (birth + state char).
    pub fn retained_pair(stat: &str) -> Option<(u64, char)> {
        let end = stat.rfind(')')?;
        let mut fields = stat[end + 1..].split_whitespace();
        let state = fields.next()?.chars().next()?;
        let birth = fields.nth(18)?.parse::<u64>().ok()?;
        Some((birth, state))
    }

    // oracle-pin: file=src/attach/inventory/capture.rs item=read_leader_stat hash=4096b84fdc28ea2d3dae737da6d4ee3d31f931d5789e92de3df2c18e333712d6
    // field logic (error shape kept).
    pub fn leader_fields(stat: &str) -> io::Result<(char, u64, u64)> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "stat fields");
        let end = stat.rfind(')').ok_or_else(invalid)?;
        let mut fields = stat[end + 1..].split_whitespace();
        let state = fields
            .next()
            .and_then(|state| state.chars().next())
            .ok_or_else(invalid)?;
        let flags = fields
            .nth(5)
            .and_then(|value| value.parse().ok())
            .ok_or_else(invalid)?;
        let start_time = fields
            .nth(12)
            .and_then(|value| value.parse().ok())
            .ok_or_else(invalid)?;
        Ok((state, flags, start_time))
    }

    // oracle-pin: file=src/process/leader_exit.rs item=stat_at hash=d927645c6e8ad9ef24f3b84367c9badcc2dd6e02f8f160415075715ecc2dfc89, file=src/process/view_filesystem.rs item=task_from_stat hash=0cf0f2bb029f3b1b45c14bd0a77facc97d76b43e206965fe4a6f340517dd987d
    pub fn task_triple(stat: &str) -> Option<(u64, u8, u32)> {
        let end = stat.rfind(')')?;
        Some((
            start_time_from_stat(stat).ok()?,
            stat[end + 1..]
                .split_whitespace()
                .next()
                .and_then(|word| word.as_bytes().first())
                .copied()?,
            stat_flags_from_stat_text(stat)?,
        ))
    }
}

// ---------------------------------------------------------------------------
// Deterministic generator.
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64star.
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'a>(&mut self, options: &'a [&'a str]) -> &'a str {
        options[self.below(options.len())]
    }
}

fn gen_stat_line(rng: &mut Rng) -> Vec<u8> {
    // A stat-shaped line with adversarial comms, states and fields.
    let comm = match rng.below(10) {
        0 => "p11scope".to_string(),
        1 => "a) Z 1 (b".to_string(),
        2 => "(x)".to_string(),
        3 => String::new(),
        4 => "a b  c".to_string(),
        5 => "\u{00e9}\u{2603}".to_string(),
        6 => ")".repeat(rng.below(4) + 1),
        7 => "(".repeat(rng.below(4)),
        8 => "x".repeat(rng.below(40)),
        _ => format!("w{}", rng.next() % 1000),
    };
    let state = rng.pick(&[
        "R", "S", "D", "Z", "X", "x", "T", "t", "I", "", "RS", "4", "?", "z",
    ]);
    let mut fields = vec![state.to_string()];
    let count = rng.below(24);
    for i in 0..count {
        fields.push(match rng.below(12) {
            0 => (rng.next() % 1_000_000).to_string(),
            1 => "0".to_string(),
            2 => "-1".to_string(),
            3 => "xx".to_string(),
            4 => "".to_string(),
            5 => u64::MAX.to_string(),
            6 => (u32::MAX as u64 + 1 + i as u64).to_string(),
            7 => format!("+{}", rng.next() % 100),
            _ => (rng.next() % 10000).to_string(),
        });
    }
    let sep = match rng.below(6) {
        0 => " ",
        1 => "  ",
        2 => "\t",
        _ => " ",
    };
    let mut line = format!("{} ({})", rng.next() % 50000, comm);
    if rng.below(8) == 0 {
        // No framing at all.
        return line.as_bytes().to_vec();
    }
    for field in &fields {
        line.push_str(sep);
        line.push_str(field);
    }
    let mut bytes = line.into_bytes();
    match rng.below(12) {
        // Non-UTF-8 comm (D1 divergence input).
        0 => {
            if let Some(at) = bytes.iter().position(|b| *b == b'(') {
                bytes.insert(at + 1, 0xff);
            }
        }
        // Trailing newline, as the kernel emits.
        1 => bytes.push(b'\n'),
        _ => {}
    }
    bytes
}

fn io_outcome(result: &io::Result<String>) -> (bool, String, String) {
    match result {
        Ok(text) => (true, text.clone(), String::new()),
        Err(error) => (
            false,
            String::new(),
            format!("{:?}:{}", error.kind(), error),
        ),
    }
}

// ---------------------------------------------------------------------------
// Corpus: transcribed in-tree vectors + live reads.
// ---------------------------------------------------------------------------

fn corpus_lines() -> Vec<Vec<u8>> {
    let mut lines = vec![
        b"123 (a) b (c) S 1 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 300 0".to_vec(),
        b"123 (a) b (c) S xx 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 300 0".to_vec(),
        b"123 (a) b (c) S 1 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 xx 0".to_vec(),
        b"".to_vec(),
        b"123 no-paren-here".to_vec(),
        b"123 (x) S 1".to_vec(),
        b"42 (p11scope) R 1 42 42 0 -1 4194304 100 0 0 0 12 34 0 0 20 0 5 0 99999 100 0".to_vec(),
        b"7 (a)b (c) S 3 7 7 0 -1 4210944 1 2 3 4 5 6 7 8 9 0 1 0 22 33 0".to_vec(),
        b"1 (x) R 0 0".to_vec(),
        b"42 (a) Z 1 (b) S 1 42 42 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 777 0".to_vec(),
        // scopebase edge shapes the design imports: parens and newline in comm.
        b"99 (a)b (c) R 1 2 3 4 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 55 0".to_vec(),
        b"99 (a\nb) S 1 2 3 4 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 66 0\n".to_vec(),
    ];
    // Live truth: this process and pid 1.
    for pid in [std::process::id(), 1] {
        if let Ok(bytes) = std::fs::read(format!("/proc/{pid}/stat")) {
            lines.push(bytes);
        }
    }
    lines
}

#[test]
fn str_parsers_match_the_oracle_on_corpus_and_generated() {
    let mut inputs = corpus_lines();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..4000 {
        inputs.push(gen_stat_line(&mut rng));
    }
    for bytes in &inputs {
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue; // D1 inputs are covered below.
        };
        assert_eq!(
            procfs::stat_pair_from_stat(text),
            oracle::stat_pair_from_stat(text),
            "pair {text:?}"
        );
        assert_eq!(
            procfs::start_time_from_stat(text).map_err(|e| e.to_string()),
            oracle::start_time_from_stat(text).map_err(|e| e.to_string()),
            "start {text:?}"
        );
        assert_eq!(
            procfs::stat_flags_from_stat_text(text),
            oracle::stat_flags_from_stat_text(text),
            "flags {text:?}"
        );
        assert_eq!(
            procfs::stat_state_live_word(text),
            oracle::stat_state_live_word(text),
            "live {text:?}"
        );
        assert_eq!(
            procfs::parse_stat_cpu_ms(text, 100),
            oracle::parse_stat_cpu_ms(text, 100),
            "cpu {text:?}"
        );
        // The byte parser agrees field-for-field on UTF-8 input.
        match procfs::parse_stat(bytes) {
            Ok(fields) => {
                let (start, ppid) = oracle::stat_pair_from_stat(text);
                assert_eq!(fields.start_time, start, "byte start {text:?}");
                assert_eq!(fields.ppid, ppid, "byte ppid {text:?}");
                assert_eq!(
                    fields.flags_u32(),
                    oracle::stat_flags_from_stat_text(text),
                    "byte flags {text:?}"
                );
                assert_eq!(
                    fields.state_is_live_word(),
                    oracle::stat_state_live_word(text),
                    "byte live {text:?}"
                );
                // read_leader_stat equivalence: all-or-nothing over the same fields.
                let leader_oracle = oracle::leader_fields(text).map_err(|e| e.kind());
                let leader_port = (|| {
                    let state = fields.state_str()?.chars().next()?;
                    Some((state, fields.flags?, fields.start_time?))
                })()
                .ok_or(io::ErrorKind::InvalidData);
                assert_eq!(leader_oracle, leader_port, "leader {text:?}");
                let task_oracle = oracle::task_triple(text);
                let task_port =
                    (|| Some((fields.start_time?, fields.state_byte(), fields.flags_u32()?)))();
                assert_eq!(task_oracle, task_port, "task {text:?}");
                // Engine dead-word + thread-count mapping.
                let (dead_oracle, threads_oracle) = oracle::engine_dead_and_threads(text);
                assert_eq!(fields.state_is_dead(), dead_oracle, "engine dead {text:?}");
                assert_eq!(
                    fields.num_threads, threads_oracle,
                    "engine threads {text:?}"
                );
                // Retained (birth, state char) mapping.
                let retained_oracle = oracle::retained_pair(text);
                let retained_port =
                    (|| Some((fields.start_time?, fields.state_str()?.chars().next()?)))();
                assert_eq!(retained_oracle, retained_port, "retained {text:?}");
            }
            Err(_) => {
                // The byte parser refuses only when the framing is gone
                // (or the state word is missing); every &str oracle then
                // degrades to empty too.
                assert_eq!(oracle::stat_pair_from_stat(text), (None, None));
                assert!(!oracle::stat_state_live_word(text));
                assert_eq!(oracle::task_triple(text), None);
                assert!(oracle::leader_fields(text).is_err());
                assert_eq!(oracle::engine_dead_and_threads(text), (false, None));
                assert_eq!(oracle::retained_pair(text), None);
            }
        }
    }
    // Dead-word table, exhaustively over short words.
    for word in ["Z", "X", "x", "R", "S", "", "z", "ZZ", " X", "Z "] {
        assert_eq!(
            procfs::stat_state_is_dead(word),
            oracle::stat_state_is_dead(word)
        );
    }
}

#[test]
fn byte_framers_match_the_oracle_including_non_utf8() {
    let mut inputs = corpus_lines();
    let mut rng = Rng(0x1234_5678_9abc_def0);
    for _ in 0..4000 {
        inputs.push(gen_stat_line(&mut rng));
    }
    // Include raw non-UTF-8 comms directly.
    inputs.push(b"9 (\xff\xfe) S 1 9 9 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 777 0 0".to_vec());
    inputs.push(b"9 (\xff) Z 1 2 3 4 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 5 0".to_vec());
    for bytes in &inputs {
        assert_eq!(
            procfs::parse_task_state(bytes),
            oracle::parse_task_state(bytes),
            "task state {bytes:?}"
        );
        assert_eq!(
            procfs::parse_task_start(bytes),
            oracle::parse_task_start(bytes),
            "task start {bytes:?}"
        );
    }
}

#[test]
fn non_utf8_comm_is_the_only_divergence() {
    // D1, pinned: the in-tree whole-line conversion refuses; the byte
    // parser reads every field past the framing.
    let hostile = b"9 (\xff\xfe) S 1 9 9 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 777 0 0";
    assert!(String::from_utf8(hostile.to_vec()).is_err());
    let fields = procfs::parse_stat(hostile).expect("byte framing survives");
    assert_eq!(fields.state, b"S");
    assert_eq!(fields.start_time, Some(777));
    assert_eq!(oracle::parse_task_start(hostile), Some(777));
}

#[test]
fn stat_read_loop_matches_the_oracle() {
    struct InterruptThen<F: FnMut(&mut [u8], usize) -> io::Result<usize>> {
        calls: usize,
        run: F,
    }
    impl<F: FnMut(&mut [u8], usize) -> io::Result<usize>> io::Read for InterruptThen<F> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let call = self.calls;
            self.calls += 1;
            (self.run)(out, call)
        }
    }
    // Scripted readers: interrupts, short reads, errors, overflow, bad UTF-8.
    type Script<'a> = (&'a str, Vec<u8>, Vec<Result<usize, io::ErrorKind>>);
    let scripts: Vec<Script<'_>> = vec![
        ("empty", vec![], vec![Ok(0)]),
        ("hello", b"1 (x) R 0 0".to_vec(), vec![Ok(9), Ok(0)]),
        (
            "interrupts",
            b"1 (x) R 0 0".to_vec(),
            vec![
                Err(io::ErrorKind::Interrupted),
                Err(io::ErrorKind::Interrupted),
                Ok(11),
                Ok(0),
            ],
        ),
        ("denied", vec![], vec![Err(io::ErrorKind::PermissionDenied)]),
        (
            "eof-after-partial",
            b"ab".to_vec(),
            vec![Ok(1), Ok(1), Ok(0)],
        ),
        ("bad-utf8", vec![0xff, 0xfe], vec![Ok(2), Ok(0)]),
        ("exactly-4096", vec![b'a'; 4096], vec![Ok(4096), Ok(0)]),
        (
            "over-4096",
            vec![b'b'; 5000],
            vec![Ok(4096), Ok(904), Ok(0)],
        ),
    ];
    for (name, data, script) in scripts {
        let outcome = |oracle_side: bool| {
            let data = data.clone();
            let script = script.clone();
            let mut at = 0usize;
            let mut reader = InterruptThen {
                calls: 0,
                run: move |out: &mut [u8], call: usize| match script.get(call) {
                    Some(Ok(0)) | None => Ok(0),
                    Some(Ok(n)) => {
                        let n = (*n).min(out.len()).min(data.len().saturating_sub(at));
                        out[..n].copy_from_slice(&data[at..at + n]);
                        at += n;
                        Ok(n)
                    }
                    Some(Err(kind)) => Err(io::Error::new(*kind, "t")),
                },
            };
            if oracle_side {
                io_outcome(&oracle::read_stat_bytes(&mut reader))
            } else {
                io_outcome(&procfs::read_stat_bytes(&mut reader))
            }
        };
        // The one deliberate difference: a process name that is not
        // UTF-8 reads with replacement characters instead of failing
        // the whole record.
        if name == "bad-utf8" {
            assert_eq!(outcome(true).2, "InvalidData:stat utf8");
            assert_eq!(
                outcome(false),
                (true, "\u{fffd}\u{fffd}".to_string(), String::new())
            );
            continue;
        }
        assert_eq!(outcome(false), outcome(true), "script {name}");
    }
    // Live read equivalence (stable fields only: comm + starttime).
    let me = std::process::id();
    let via_port =
        procfs::read_stat_bytes(std::fs::File::open(format!("/proc/{me}/stat")).unwrap());
    let via_std = std::fs::read_to_string(format!("/proc/{me}/stat")).unwrap();
    let stable = |stat: &str| {
        let end = stat.rfind(')').unwrap();
        let mut tail = stat[end + 1..].split_whitespace();
        let _ = tail.next().unwrap();
        (stat[..=end].to_string(), tail.nth(18).unwrap().to_string())
    };
    assert_eq!(stable(&via_port.unwrap()), stable(&via_std));
}

#[test]
fn statm_matches_the_oracle() {
    let vectors = [
        ("100 200 0", 4u64),
        ("100", 4),
        ("", 4),
        ("a b", 4),
        ("100 xx", 4),
        ("18446744073709551615 18446744073709551615", 4096),
        ("100 200", 0),
    ];
    for (statm, page) in vectors {
        assert_eq!(
            procfs::parse_statm_rss_kb(statm, page),
            oracle::parse_statm_rss_kb(statm, page),
            "{statm:?} x {page}"
        );
    }
    let mut rng = Rng(0x55aa_55aa_55aa_55aa);
    for _ in 0..2000 {
        let fields: Vec<String> = (0..rng.below(5))
            .map(|_| match rng.below(5) {
                0 => (rng.next() % 100000).to_string(),
                1 => "xx".to_string(),
                2 => u64::MAX.to_string(),
                _ => "0".to_string(),
            })
            .collect();
        let statm = fields.join(" ");
        let page = rng.next() % 8192;
        assert_eq!(
            procfs::parse_statm_rss_kb(&statm, page),
            oracle::parse_statm_rss_kb(&statm, page),
            "{statm:?}"
        );
    }
}
