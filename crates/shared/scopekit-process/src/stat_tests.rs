//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The `stat` readers and the exit questions asked with a number.

use crate::pidfd::*;
use crate::pin::*;
use crate::stat_readers::*;
use crate::test_support::{DieWithParent as _, compiled_sleeper};
use scopekit_procfs::stat::{
    read_stat_bytes, start_time_from_stat, stat_pair_from_stat, stat_state_is_dead,
    stat_state_live_word,
};
use std::io;
use std::process::Command;
use std::time::{Duration, Instant};

/// fix5 review, finding 4. Exit proof has to *be* proof: a `/proc` entry
/// that is refused (hidepid, a foreign user) or unparsable says nothing
/// about whether the process is still there, and every other suppression
/// in this family degrades to "still a loss" on error. Only NotFound —
/// the pid names no process — is the proof.
#[test]
fn only_a_missing_process_is_proof_of_exit() {
    assert!(gone_from(Err(io::Error::from(io::ErrorKind::NotFound))));
    assert!(!gone_from(Ok(12345)));
    assert!(
        !gone_from(Err(io::Error::from_raw_os_error(libc::EACCES))),
        "a refused /proc entry is not an exit"
    );
    assert!(
        !gone_from(Err(io::Error::new(io::ErrorKind::InvalidData, "stat comm"))),
        "an unparsable stat line is not an exit"
    );
    assert!(
        !generation_gone(std::process::id()),
        "this process is alive"
    );
}

/// One parse of one stat line yields both the generation and its
/// parent; a malformed ppid keeps the good start_time instead of
/// collapsing the pair, and comm soup never leaks into the fields.
#[test]
fn stat_pair_parses_once_and_degrades_fieldwise() {
    let stat = "123 (a) b (c) S 1 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 300 0";
    assert_eq!(stat_pair_from_stat(stat), (Some(300), Some(1)));
    assert_eq!(start_time_from_stat(stat).unwrap(), 300);
    let bad_ppid = "123 (a) b (c) S xx 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 300 0";
    assert_eq!(
        stat_pair_from_stat(bad_ppid),
        (Some(300), None),
        "a malformed ppid keeps the good start_time"
    );
    let bad_start = "123 (a) b (c) S 1 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 xx 0";
    assert_eq!(stat_pair_from_stat(bad_start), (None, Some(1)));
    assert_eq!(stat_pair_from_stat(""), (None, None));
    assert_eq!(stat_pair_from_stat("123 no-paren-here"), (None, None));
    assert_eq!(
        stat_pair_from_stat("123 (x) S 1"),
        (None, Some(1)),
        "a present ppid parses even when starttime is missing"
    );
}

/// The single-read stat helper returns the same content
/// `read_to_string` would: same comm, same starttime (compared
/// field-wise — the scheduler state and the fault/rss counters
/// move between any two live reads, so they are not compared; CI
/// observed `R` vs `S` across the two reads). A missing pid stays
/// `NotFound` so exit detection keeps working.
#[test]
fn single_read_stat_matches_read_to_string() {
    fn stable(stat: &str) -> (String, String) {
        let comm_end = stat.rfind(')').unwrap();
        let mut tail = stat[comm_end + 1..].split_whitespace();
        // The live scheduler word is read (so the starttime index
        // below stays put) but never compared.
        let _state = tail.next().unwrap();
        (
            stat[..=comm_end].to_string(),
            tail.nth(18).unwrap().to_string(),
        )
    }
    let me = std::process::id();
    let via_helper = read_proc_stat(me).unwrap();
    let via_std = std::fs::read_to_string(format!("/proc/{me}/stat")).unwrap();
    assert_eq!(stable(&via_helper), stable(&via_std));
    assert!(!process_is_zombie(me));
    assert!(process_start_time(me).is_ok());
    let missing = read_proc_stat(u32::MAX).unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound);
}

/// Like `read_to_string`, the stat read loop retries an interrupted
/// read instead of failing the stat (which `process_start_time`
/// would report as "not gone"). Any other error still surfaces.
#[test]
fn stat_read_retries_interrupted_reads() {
    struct InterruptThenData {
        interrupts_left: usize,
        data: &'static [u8],
    }
    impl io::Read for InterruptThenData {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.interrupts_left > 0 {
                self.interrupts_left -= 1;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "test intr"));
            }
            if self.data.is_empty() {
                return Ok(0);
            }
            let n = self.data.len().min(out.len());
            out[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }
    let stat = read_stat_bytes(InterruptThenData {
        interrupts_left: 2,
        data: b"1 (x) R 0 0",
    })
    .unwrap();
    assert_eq!(stat, "1 (x) R 0 0");

    struct FailAfterInterrupt;
    impl io::Read for FailAfterInterrupt {
        fn read(&mut self, _out: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "test deny"))
        }
    }
    let denied = read_stat_bytes(FailAfterInterrupt).unwrap_err();
    assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
}

/// Short reads (one byte at a time, an interrupt between every two)
/// accumulate to the whole stat, a stat that fills the stack buffer
/// exactly falls back to `read_to_end` and loses nothing, and a
/// non-UTF-8 stat is `InvalidData` either way.
#[test]
fn stat_read_accumulates_short_reads_and_the_buffer_overflow() {
    struct Trickle {
        data: Vec<u8>,
        at: usize,
        interrupt_next: bool,
    }
    impl io::Read for Trickle {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.interrupt_next = !self.interrupt_next;
            if !self.interrupt_next {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "test intr"));
            }
            if self.at == self.data.len() || out.is_empty() {
                return Ok(0);
            }
            out[0] = self.data[self.at];
            self.at += 1;
            Ok(1)
        }
    }
    let trickle = |data: Vec<u8>| Trickle {
        data,
        at: 0,
        interrupt_next: false,
    };
    let stat = "42 (a) Z 1 (b) S 1 42 42 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 777 0";
    assert_eq!(
        read_stat_bytes(trickle(stat.as_bytes().to_vec())).unwrap(),
        stat
    );
    for len in [4095, 4096, 4097, 9000] {
        let big: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
        let read = read_stat_bytes(io::Cursor::new(big.clone())).unwrap();
        assert_eq!(read.as_bytes(), big.as_slice(), "{len} bytes");
    }
    for len in [10, 5000] {
        let mut bad = vec![b'x'; len];
        bad[len - 1] = 0xff;
        let read = read_stat_bytes(io::Cursor::new(bad)).unwrap();
        assert!(read.ends_with('\u{fffd}'), "{len} bytes");
    }
}

/// A comm holding `)`, spaces and a fake `Z` state field: the state
/// and starttime come from after the LAST `)`, so a live process with
/// that comm is not a zombie and its start time is its own; killed
/// but unreaped it is a zombie with the same start time; reaped it is
/// gone.
#[test]
fn stat_fields_survive_a_comm_with_parens_spaces_and_a_fake_state() {
    let dir = tempfile::tempdir().unwrap();
    let sleeper = compiled_sleeper(dir.path());
    let link = dir.path().join("a) Z 1 (b");
    std::os::unix::fs::symlink(&sleeper, &link).unwrap();
    let mut child = Command::new(&link).die_with_parent().spawn().unwrap();
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    let stat = loop {
        let stat = read_proc_stat(pid).unwrap();
        if stat.contains("(a) Z 1 (b)") || Instant::now() > deadline {
            break stat;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(stat.contains("(a) Z 1 (b) "), "comm not applied: {stat}");
    let own_start = process_start_time(std::process::id()).unwrap();
    let start = process_start_time(pid).unwrap();
    assert!(start >= own_start, "{start} < {own_start}: {stat}");
    assert!(!process_is_zombie(pid), "a live process read as a zombie");
    assert!(!generation_gone(pid));

    child.kill().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !process_is_zombie(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(process_is_zombie(pid), "the killed child is unreaped");
    assert_eq!(process_start_time(pid).unwrap(), start);
    assert!(!generation_gone(pid));

    child.wait().unwrap();
    assert!(generation_gone(pid));
}

#[test]
fn a_stat_file_opened_before_the_reap_proves_the_exit() {
    use std::io::Read;
    let mut child = Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let mut stat = std::fs::File::open(format!("/proc/{}/stat", child.id())).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let error = stat.read_to_string(&mut String::new()).unwrap_err();
    assert!(stat_error_means_reaped(&error), "{error:?}");
    assert!(!stat_error_means_reaped(&io::Error::from(
        io::ErrorKind::PermissionDenied
    )));
}

#[test]
fn generation_dead_covers_reaped_and_zombie_but_not_live() {
    assert!(!generation_dead(std::process::id()));
    assert!(generation_dead(u32::MAX));
    let mut child = Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    assert!(!generation_dead(pid), "a live child reads dead");
    child.kill().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !process_is_zombie(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(process_is_zombie(pid), "the killed child is unreaped");
    assert!(generation_dead(pid), "a zombie reads live");
    child.wait().unwrap();
    assert!(generation_dead(pid), "a reaped child reads live");
}

#[test]
fn leader_stat_live_reports_live_but_not_zombie_reaped_or_absent_pids() {
    assert!(leader_stat_live(std::process::id()));
    assert!(!leader_stat_live(u32::MAX));
    assert!(!leader_stat_live(0));
    let mut child = Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    assert!(leader_stat_live(pid), "a live child reads not-live");
    child.kill().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !process_is_zombie(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(process_is_zombie(pid), "the killed child is unreaped");
    assert!(!leader_stat_live(pid), "a zombie reads live");
    child.wait().unwrap();
    assert!(!leader_stat_live(pid), "a reaped child reads live");
}

#[test]
fn leader_stat_live_word_accepts_only_a_framed_live_letter() {
    for live in ["R", "S", "D", "T", "t", "K", "W", "P", "Q"] {
        let stat = format!("7 (worker) {live} 1 0 0 0");
        assert!(stat_state_live_word(&stat), "{live} reads not-live");
    }
    for dead in ["Z", "X", "x"] {
        let stat = format!("7 (worker) {dead} 1 0 0 0");
        assert!(!stat_state_live_word(&stat), "{dead} reads live");
    }
    for malformed in [
        "",
        "garbage without a comm close",
        "7 (worker)",
        "7 (worker) ",
        "7 (worker) ?? 1",
        "7 (worker) RS 1",
        "7 (worker) 3 1",
        "7 (worker) ! 1",
    ] {
        assert!(!stat_state_live_word(malformed), "{malformed:?} reads live");
    }
    assert!(
        stat_state_live_word("7 (we)ird) S 1 0 0 0"),
        "a paren in comm still frames the live word"
    );
}

#[test]
fn dead_states_cover_zombie_and_dead_only() {
    for dead in ["Z", "X", "x"] {
        assert!(stat_state_is_dead(dead), "{dead} reads live");
    }
    for live in ["R", "S", "D", "T", "t", "K", "W", "P", "I", ""] {
        assert!(!stat_state_is_dead(live), "{live} reads dead");
    }
}

#[test]
fn proven_exited_proves_reaped_and_never_lived_pids() {
    // A reaped child and a pid that never lived both answer
    // `ESRCH` (`i32::MAX` is far above the kernel's pid ceiling).
    let mut child = Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(process_proven_exited(pid), "a reaped child proves live");
    assert!(
        process_proven_exited(i32::MAX as u32),
        "a pid that never lived proves live"
    );
}

#[test]
fn proven_exited_fails_closed_on_live_and_unrepresentable_pids() {
    assert!(!process_proven_exited(std::process::id()));
    assert!(!process_proven_exited(0));
    assert!(!process_proven_exited(u32::MAX));
}

/// One read showing the only thread in `do_exit` proves nothing: the
/// thread count is printed before the flags.
#[test]
fn an_exiting_process_needs_two_matching_reads() {
    let stat = |flags: u32, threads: u32, birth: u64| {
        format!("7 (a b) R 1 7 7 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 {threads} 0 {birth} 0 0 0")
    };
    let exiting = scopekit_procfs::stat::PF_EXITING;
    let sole = stat(exiting, 1, 50);
    assert!(sole_task_exiting(&sole, &sole));
    assert!(
        sole_task_exiting(&sole, &stat(exiting, 0, 50)),
        "released between the reads"
    );
    for other in [
        stat(0, 1, 50),
        stat(exiting, 2, 50),
        stat(exiting, 1, 51),
        "garbage".to_string(),
    ] {
        assert!(!sole_task_exiting(&sole, &other), "{other}");
        assert!(!sole_task_exiting(&other, &sole), "{other}");
    }
}

#[test]
fn scan_failure_gone_covers_fallback_pinned_zombie() {
    assert!(
        !scan_failure_gone(false, std::process::id()),
        "a live pid reads gone at a scan-failure skip site"
    );
    assert!(
        scan_failure_gone(false, u32::MAX),
        "a reaped pid reads live at a scan-failure skip site"
    );
    let mut child = Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    child.kill().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !process_is_zombie(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(process_is_zombie(pid), "the killed child is unreaped");
    // A faithful FD-pressure fallback pin: no pidfd, real start time.
    let pin = PidPin {
        pid,
        pidfd: None,
        start_time: process_start_time(pid).ok(),
        shared_charge: None,
    };
    let original_exited = pin.original_exited() == Ok(true);
    assert!(
        !original_exited,
        "the fallback pin must see the zombie as its generation (test setup)"
    );
    assert!(
        scan_failure_gone(original_exited, pid),
        "a zombie reads live at a scan-failure skip site without pidfd"
    );
    child.wait().unwrap();
}
