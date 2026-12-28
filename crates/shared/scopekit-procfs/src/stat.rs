//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! `/proc/<pid>/stat` readers and field parsers.
//!
//! Ports the stat readers of `src/process.rs` (`read_stat_bytes`,
//! `stat_pair_from_stat`, `start_time_from_stat`,
//! `stat_flags_from_stat_text`, `stat_state_is_dead`,
//! `stat_state_live_word`), the byte framers of
//! `src/discovery/pause.rs` (`parse_task_state`, `parse_task_start`)
//! and the resource parsers of `src/timing.rs` (`parse_stat_cpu_ms`,
//! `parse_statm_rss_kb`), plus one byte parser ([`parse_stat`]) that
//! serves every other stat-field caller (`task_from_stat`,
//! `read_leader_stat`, `stat_at`) in a single shape. Liveness and exit
//! verdicts stay with the callers.

use crate::error::ParseError;
use std::io;

/// The unanimous in-tree bound for one stat record: 4096 bytes
/// (`STAT_LIMIT` in `view_filesystem.rs`, `STAT_BYTES` in
/// `leader_exit.rs`, `MAX_STAT_BYTES` in `process.rs`).
pub const STAT_LIMIT: u64 = 4096;

/// `PF_KTHREAD` (`include/linux/sched.h`): set in `/proc/<pid>/stat`
/// field 9 (flags) only for kernel threads, which have no user address
/// space.
pub const PF_KTHREAD: u32 = 0x0020_0000;

/// `PF_EXITING`: set in the flags word while the task is inside its exit
/// path (`src/process/leader_exit.rs`, `src/process/view_filesystem.rs`,
/// `src/attach/inventory/capture.rs` all spell `0x4`).
pub const PF_EXITING: u32 = 0x0000_0004;

/// The whole `/proc/<pid>/stat` in (almost always) one `read`: the
/// `read_stat_bytes` loop of `src/process.rs`, over any reader so the
/// interrupted-read retry stays unit-testable without `/proc`. The comm
/// field is whatever bytes the process chose: a name that is not UTF-8
/// reads with replacement characters, never as a failed read (no field
/// after comm is affected, and comm itself is never used).
pub fn read_stat_bytes<R: io::Read>(mut file: R) -> io::Result<String> {
    const STAT_BUF_BYTES: usize = 4096;
    let mut buf = [0u8; STAT_BUF_BYTES];
    let mut len = 0;
    loop {
        // `read_to_string` retries an interrupted read; so does this.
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
            // Absurdly large (never observed; comm caps the size):
            // finish with `read_to_string` semantics.
            let mut all = buf.to_vec();
            file.read_to_end(&mut all)?;
            return Ok(lossy(all));
        }
    }
    Ok(lossy(buf[..len].to_vec()))
}

/// The record as text; invalid sequences become U+FFFD, which holds no
/// `)` and no whitespace, so every field keeps its place.
pub(crate) fn lossy(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

/// The stat record at `path`, read by [`read_stat_bytes`].
pub fn read_stat_path(path: impl AsRef<std::path::Path>) -> io::Result<String> {
    read_stat_bytes(std::fs::File::open(path)?)
}

/// True when a `/proc/<pid>/stat` state word proves the generation dead:
/// zombie (`Z`) or dead (`X`, `x`).
pub fn stat_state_is_dead(state: &str) -> bool {
    state == "Z" || state == "X" || state == "x"
}

/// Whether a stat line's state word shows a live task: framed past the
/// LAST `)` with a single ASCII-letter state that is not dead. A garbage
/// word (multi-letter, digits, symbols) is unknown, never live; an
/// unfamiliar single letter reads live (a scheduled entity), while the
/// dead words stay refused.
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

/// `(start_time, ppid)` from one `/proc/<pid>/stat` line in a single
/// pass: one `rfind(')')` past comm, one field walk keeping ppid (field
/// 4) on the way to starttime (field 22). Each field parses
/// independently — a malformed ppid keeps the good start_time (and vice
/// versa) instead of collapsing the pair. The comm field is skipped,
/// never retained.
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

pub fn start_time_from_stat(stat: &str) -> io::Result<u64> {
    stat_pair_from_stat(stat)
        .0
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stat starttime"))
}

/// Flags word (field 9) of a `/proc/<pid>/stat` line, parsed after the
/// LAST `)` of the comm field (comm may contain spaces and `)`). `None`
/// on any malformed input — callers fail closed.
pub fn stat_flags_from_stat_text(stat: &str) -> Option<u32> {
    let end = stat.rfind(')')?;
    stat[end + 1..]
        .split_whitespace()
        .nth(6)?
        .parse::<u32>()
        .ok()
}

/// The state letter of a raw stat record (the `parse_task_state` shape of
/// `src/discovery/pause.rs`): the byte after the last `)` must be a
/// space, and the state is the byte after that. Strict on purpose —
/// callers that split whitespace use [`parse_stat`] instead.
pub fn parse_task_state(stat: &[u8]) -> Option<u8> {
    let close = stat.iter().rposition(|byte| *byte == b')')?;
    (stat.get(close + 1) == Some(&b' '))
        .then(|| stat.get(close + 2).copied())
        .flatten()
}

/// The start-time field (22) of a raw stat record (the
/// `parse_task_start` shape of `src/discovery/pause.rs`): framed past
/// the last `)` on bytes, so a non-UTF-8 comm still yields a time.
pub fn parse_task_start(stat: &[u8]) -> Option<u64> {
    let close = stat.iter().rposition(|byte| *byte == b')')?;
    let tail = stat.get(close + 1..)?;
    let field = tail
        .split(|byte| *byte == b' ')
        .filter(|token| !token.is_empty())
        .nth(19)?;
    std::str::from_utf8(field).ok()?.parse().ok()
}

/// Parses utime/stime (fields 14/15, in clock ticks) from `/proc/self/stat`
/// into whole milliseconds. The comm field (field 2) may contain spaces and
/// parentheses, so fields are counted from the *last* `)`.
pub fn parse_stat_cpu_ms(stat: &str, ticks_per_sec: u64) -> Option<(u64, u64)> {
    if ticks_per_sec == 0 {
        return None;
    }
    let after_comm = stat.rsplit_once(')')?.1;
    let mut fields = after_comm.split_ascii_whitespace();
    // Fields 3..=13 precede utime.
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    let to_ms = |ticks: u64| ticks.saturating_mul(1000).checked_div(ticks_per_sec);
    Some((to_ms(utime)?, to_ms(stime)?))
}

/// Parses the resident set (field 2, in pages) of a `/proc/self/statm`
/// line into kB. `None` on any malformed input, never zero.
pub fn parse_statm_rss_kb(statm: &str, page_kb: u64) -> Option<u64> {
    let resident_pages: u64 = statm.split_ascii_whitespace().nth(1)?.parse().ok()?;
    resident_pages.checked_mul(page_kb)
}

/// The stat fields the in-tree callers read, borrowed from the parsed
/// line: the state word plus ppid (field 4), flags (field 9), utime and
/// stime (fields 14/15), thread count (field 20), start time (field 22)
/// and the places of the program. Each numeric field is `None`
/// independently when it is missing or malformed (the
/// `stat_pair_from_stat` fieldwise rule); only the `)` framing is
/// all-or-nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatFields<'a> {
    /// The state word (field 3), non-empty.
    pub state: &'a [u8],
    pub ppid: Option<u32>,
    /// Flags word (field 9) as `u64` (the `read_leader_stat` shape);
    /// [`StatFields::flags_u32`] is the `stat_flags_from_stat_text` shape.
    pub flags: Option<u64>,
    pub utime: Option<u64>,
    pub stime: Option<u64>,
    /// Thread count (field 20, `num_threads`).
    pub num_threads: Option<u64>,
    pub start_time: Option<u64>,
    /// `None` unless all five fields parse.
    pub program_places: Option<ProgramPlaces>,
}

/// Where the program of a task is in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramPlaces {
    /// Start and end of the code (fields 26 and 27), start of the stack (28),
    /// start of the arguments (48) and end of the environment (51).
    At([u64; 5]),
    /// The kernel does not tell them to this reader: it writes ones.
    Hidden,
    /// Zeros, and the task goes on: an exec has not filled the new memory in
    /// yet. A kernel thread always looks like this.
    Empty,
    /// Zeros because the task has ended or is about to. When it is a main
    /// thread, the others can go on with the same program.
    Gone,
}

impl ProgramPlaces {
    fn read(places: [u64; 5], state: &[u8], flags: Option<u64>) -> Self {
        let ends = matches!(state, b"Z" | b"X" | b"x")
            || flags.is_some_and(|flags| flags & u64::from(PF_EXITING) != 0);
        match places {
            [1, 1, ..] => Self::Hidden,
            places if !places.contains(&0) => Self::At(places),
            _ if ends => Self::Gone,
            _ => Self::Empty,
        }
    }
}

impl StatFields<'_> {
    /// The flags word as `u32`, exactly when `parse::<u32>` of the same
    /// token would succeed.
    pub fn flags_u32(&self) -> Option<u32> {
        self.flags.and_then(|flags| u32::try_from(flags).ok())
    }

    /// The state word as `&str`, when it is UTF-8.
    pub fn state_str(&self) -> Option<&str> {
        std::str::from_utf8(self.state).ok()
    }

    /// True when the state word proves the generation dead (`Z`, `X`, `x`).
    pub fn state_is_dead(&self) -> bool {
        matches!(self.state, b"Z" | b"X" | b"x")
    }

    /// The `stat_state_live_word` verdict for this state word: a single
    /// ASCII letter that is not dead.
    pub fn state_is_live_word(&self) -> bool {
        self.state.len() == 1 && self.state[0].is_ascii_alphabetic() && !self.state_is_dead()
    }

    /// The first byte of the state word (the `Task`/`TaskStat` shape).
    pub fn state_byte(&self) -> u8 {
        self.state[0]
    }
}

/// Parse one stat record on bytes: frame past the LAST `)` (comm may hold
/// spaces, parentheses and non-UTF-8 bytes), then split the tail on
/// whitespace exactly like `str::split_whitespace` over a UTF-8 tail. A
/// non-UTF-8 comm still yields every field past it; only a missing `)`
/// or a missing state word refuses the record.
///
/// This is the one deliberate behaviour delta of the stat lane (D1): the
/// in-tree `read_stat_bytes` converts the whole line with
/// `String::from_utf8`, so a non-UTF-8 comm fails the entire read,
/// while this parser frames on bytes and reads the fields past it
/// (the `parse_task_start` precedent). On UTF-8 input every field is
/// identical to the `&str` functions above; the differential tests pin
/// both the agreement and the divergence.
pub fn parse_stat(line: &[u8]) -> Result<StatFields<'_>, ParseError> {
    let close = line
        .iter()
        .rposition(|byte| *byte == b')')
        .ok_or_else(|| ParseError::missing("stat comm close"))?;
    let tail = &line[close.saturating_add(1)..];
    // The tail of a kernel stat line is ASCII; decode it so the field
    // split is `split_whitespace`-exact (the `stat_pair_from_stat`
    // rule). A non-UTF-8 tail falls back to an ASCII split: the comm
    // is already skipped, so numeric fields still parse.
    let fields: Vec<&[u8]> = match std::str::from_utf8(tail) {
        Ok(text) => text.split_whitespace().map(str::as_bytes).collect(),
        Err(_) => tail
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|token| !token.is_empty())
            .collect(),
    };
    let state = fields
        .first()
        .copied()
        .filter(|word| !word.is_empty())
        .ok_or_else(|| ParseError::missing("stat state"))?;
    let number = |index: usize| -> Option<&str> {
        fields
            .get(index)
            .and_then(|token| std::str::from_utf8(token).ok())
    };
    // Field 3 of proc_pid_stat(5) is the state, the first one here.
    let place = |field: usize| number(field - 3).and_then(|token| token.parse::<u64>().ok());
    let flags = number(6).and_then(|token| token.parse().ok());
    let program_places = match [26, 27, 28, 48, 51].map(place) {
        [Some(a), Some(b), Some(c), Some(d), Some(e)] => {
            Some(ProgramPlaces::read([a, b, c, d, e], state, flags))
        }
        _ => None,
    };
    Ok(StatFields {
        state,
        ppid: number(1).and_then(|token| token.parse().ok()),
        flags,
        utime: number(11).and_then(|token| token.parse().ok()),
        stime: number(12).and_then(|token| token.parse().ok()),
        num_threads: number(17).and_then(|token| token.parse().ok()),
        start_time: number(19).and_then(|token| token.parse().ok()),
        program_places,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str =
        "42 (p11scope) R 1 42 42 0 -1 4194304 100 0 0 0 12 34 0 0 20 0 5 0 99999 100 0";
    const STAT_BYTES_LINE: &[u8] =
        b"42 (p11scope) R 1 42 42 0 -1 4194304 100 0 0 0 12 34 0 0 20 0 5 0 99999 100 0";

    #[test]
    fn pair_parses_once_and_degrades_fieldwise() {
        assert_eq!(stat_pair_from_stat(STAT), (Some(99999), Some(1)));
        assert_eq!(stat_pair_from_stat("no framing"), (None, None));
        // Malformed ppid keeps the good start time.
        let bad_ppid = STAT.replacen(" R 1 ", " R xx ", 1);
        assert_eq!(stat_pair_from_stat(&bad_ppid), (Some(99999), None));
    }

    #[test]
    fn flags_survive_a_comm_with_parens() {
        let tricky = "7 (a)b (c) S 3 7 7 0 -1 4210944 1 2 3 4 5 6 7 8 9 0 1 0 22 33 0";
        assert_eq!(stat_flags_from_stat_text(tricky), Some(4210944));
        // A flags word past u32 refuses the u32 view but keeps the u64 one.
        let big = tricky.replacen("4210944", "4294967297", 1);
        assert_eq!(stat_flags_from_stat_text(&big), None);
        assert_eq!(parse_stat(big.as_bytes()).unwrap().flags, Some(4294967297));
        assert_eq!(parse_stat(big.as_bytes()).unwrap().flags_u32(), None);
        assert_eq!(stat_pair_from_stat(tricky), (Some(22), Some(3)));
        assert_eq!(
            start_time_from_stat("garbage").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn live_word_accepts_only_a_framed_live_letter() {
        assert!(stat_state_live_word(STAT));
        assert!(!stat_state_live_word(&STAT.replace(" R ", " Z ")));
        assert!(!stat_state_live_word(&STAT.replace(" R ", " RS ")));
        assert!(!stat_state_live_word(&STAT.replace(" R ", " 4 ")));
        assert!(!stat_state_live_word("unframed R"));
        assert!(stat_state_is_dead("Z") && stat_state_is_dead("x"));
        assert!(!stat_state_is_dead("R"));
    }

    #[test]
    fn a_name_that_is_not_utf8_still_reads() {
        let line = b"9 (\xff) x) S 1 9 9 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 777 0 0";
        let text = read_stat_bytes(&line[..]).unwrap();
        assert_eq!(start_time_from_stat(&text).unwrap(), 777);
        assert!(stat_state_live_word(&text));
    }

    #[test]
    fn byte_parser_agrees_on_utf8_and_survives_non_utf8_comm() {
        let fields = parse_stat(STAT_BYTES_LINE).unwrap();
        assert_eq!(fields.state, b"R");
        assert_eq!(fields.ppid, Some(1));
        assert_eq!(fields.flags, Some(4194304));
        assert_eq!(fields.flags_u32(), Some(4194304));
        assert_eq!((fields.utime, fields.stime), (Some(12), Some(34)));
        assert_eq!(fields.num_threads, Some(5));
        assert_eq!(fields.start_time, Some(99999));
        assert!(fields.state_is_live_word());
        // A non-UTF-8 comm: the &str readers refuse the whole line,
        // the byte parser still reads every field past it (D1).
        let mut hostile = b"9 (\xff\xfe) S 1 9 9 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 777 0 0".to_vec();
        assert!(String::from_utf8(hostile.clone()).is_err());
        let hostile_fields = parse_stat(&hostile).unwrap();
        assert_eq!(hostile_fields.state, b"S");
        assert_eq!(hostile_fields.start_time, Some(777));
        hostile.truncate(hostile.iter().rposition(|b| *b == b')').unwrap());
        assert!(parse_stat(&hostile).is_err());
        // A non-UTF-8 tail (not just comm) still yields ASCII fields.
        let tail_bad = b"9 (ok) S 1\xff 9 9 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 777 0 0".to_vec();
        let fields = parse_stat(&tail_bad).unwrap();
        assert_eq!(fields.state, b"S");
        assert_eq!(fields.start_time, Some(777));
        assert_eq!(fields.ppid, None);
    }

    #[test]
    fn program_places_are_the_five_named_fields_or_nothing() {
        // Every field past the state holds its own number.
        let numbers: Vec<String> = (4..=52).map(|field| field.to_string()).collect();
        let line = format!("7 (a) b) S {}", numbers.join(" "));
        let places = |line: &str| parse_stat(line.as_bytes()).unwrap().program_places;
        let named = ProgramPlaces::At([26, 27, 28, 48, 51]);
        assert_eq!(places(&line), Some(named));
        for field in [26, 27, 28, 48, 51] {
            let broken = line.replacen(&format!(" {field} "), " x ", 1);
            assert_eq!(places(&broken), None, "field {field}");
        }
        assert_eq!(places(STAT), None);
    }

    #[test]
    fn program_places_that_are_not_there_say_why() {
        let read = ProgramPlaces::read;
        for state in [b"S", b"Z"] {
            assert_eq!(read([1, 1, 0, 0, 0], state, None), ProgramPlaces::Hidden);
        }
        for missing in 0..5 {
            let mut places = [10, 20, 30, 40, 50];
            places[missing] = 0;
            let exiting = Some(u64::from(PF_EXITING) | 0x40_0000);
            assert_eq!(read(places, b"R", Some(0x40_0000)), ProgramPlaces::Empty);
            assert_eq!(read(places, b"R", None), ProgramPlaces::Empty);
            assert_eq!(read(places, b"R", exiting), ProgramPlaces::Gone);
            assert_eq!(read(places, b"Z", None), ProgramPlaces::Gone);
        }
    }

    #[test]
    fn flag_constants_match_sched_h() {
        assert_eq!(PF_KTHREAD, 0x0020_0000);
        assert_eq!(PF_EXITING, 0x0000_0004);
    }

    #[test]
    fn task_byte_framers_keep_their_shapes() {
        assert_eq!(parse_task_state(STAT_BYTES_LINE), Some(b'R'));
        assert_eq!(parse_task_start(STAT_BYTES_LINE), Some(99999));
        // The strict pause shape: exactly one space after ')'.
        assert_eq!(parse_task_state(b"1 (x)  R 0"), Some(b' '));
        assert_eq!(parse_task_state(b"1 (x)"), None);
        assert_eq!(parse_task_start(b"1 (x) R"), None);
    }

    #[test]
    fn cpu_and_statm_parse() {
        assert_eq!(parse_stat_cpu_ms(STAT, 100), Some((120, 340)));
        assert_eq!(parse_stat_cpu_ms(STAT, 0), None);
        assert_eq!(parse_stat_cpu_ms("garbage", 100), None);
        assert_eq!(parse_statm_rss_kb("100 200 0", 4), Some(800));
        assert_eq!(parse_statm_rss_kb("100", 4), None);
    }
}
