//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Least-privilege capability mechanism: the `linux/capability.h` bit
//! numbers the observer reasons about, reads of this thread's sets via
//! `capget` and of the effective set via `/proc/self/status`, and the
//! keep-set drop.
//!
//! Ported from the mechanism parts of `src/caps.rs` at base `85a4fb307`
//! (`parse_cap_eff` is public here: it also serves the duplicate parser
//! in `uretprobe_hazard.rs` and the parse core of `doctor::read_cap_eff`).
//! Keep profiles, the minimal live set, the `setcap` recipe and every
//! refusal line stay in the application; see `CALLERS.md`.

use std::io;

/// `CAP_CHOWN` (`linux/capability.h`): hand `-o` outputs to the invoking
/// user (root runs). Never in the file set.
pub const CAP_CHOWN_BIT: u32 = 0;
/// `CAP_DAC_OVERRIDE` (`linux/capability.h`): write `-o` outputs where
/// only privilege allows (root runs). Never in the file set.
pub const CAP_DAC_OVERRIDE_BIT: u32 = 1;
/// `CAP_DAC_READ_SEARCH` (`linux/capability.h`): open provider files and
/// traverse target paths the observer could not otherwise read.
pub const CAP_DAC_READ_SEARCH_BIT: u32 = 2;
/// `CAP_FOWNER` (`linux/capability.h`): chmod a handed-over `-o` stream
/// private after the sudo handover (root runs). Never in the file set.
pub const CAP_FOWNER_BIT: u32 = 3;
/// `CAP_KILL` (`linux/capability.h`): signal the re-owned `run` child
/// across uids (root runs). Never in the file set.
pub const CAP_KILL_BIT: u32 = 5;
/// `CAP_SETGID` / `CAP_SETUID` (`linux/capability.h`): the `run` identity
/// change — the sudo drop as well as `--user` (root runs). Never in the
/// file set.
pub const CAP_SETGID_BIT: u32 = 6;
pub const CAP_SETUID_BIT: u32 = 7;
/// `CAP_SYS_PTRACE` (`linux/capability.h`): read a target's memory under
/// ptrace/Yama and cross-UID checks.
pub const CAP_SYS_PTRACE_BIT: u32 = 19;
/// `CAP_SYS_ADMIN` (`linux/capability.h`): only the per-probe singles
/// fallback still needs it (paranoid 3+). Never in the file set.
pub const CAP_SYS_ADMIN_BIT: u32 = 21;
/// `CAP_PERFMON` (`linux/capability.h`): the BPF/perf half of program load.
pub const CAP_PERFMON_BIT: u32 = 38;
/// `CAP_BPF` (`linux/capability.h`): load BPF programs and attach links.
pub const CAP_BPF_BIT: u32 = 39;
/// `CAP_CHECKPOINT_RESTORE` (`linux/capability.h`): follow target
/// `map_files` for the executable-identity proof.
pub const CAP_CHECKPOINT_RESTORE_BIT: u32 = 40;

/// This thread's effective, permitted and inheritable sets from one
/// `capget` read (the low 64 bits cover every Linux capability).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapSets {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
}

/// This thread's capability sets via `capget` (no `/proc` read, so a
/// broken `/proc` cannot zero the sets a shed computes from). Fails
/// closed on syscall error; callers propagate instead of guessing.
pub fn read_sets_via_capget() -> io::Result<CapSets> {
    let mut header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: version-3 header with pid 0 addresses this thread; the two
    // data words are caller-owned stack with the kernel's layout.
    if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(CapSets {
        effective: join_cap_words(data[0].effective, data[1].effective),
        permitted: join_cap_words(data[0].permitted, data[1].permitted),
        inheritable: join_cap_words(data[0].inheritable, data[1].inheritable),
    })
}

/// Join one set's low/high `capget` words: word 0 covers capabilities
/// 0-31, word 1 covers 32-63.
fn join_cap_words(low: u32, high: u32) -> u64 {
    (low as u64) | ((high as u64) << 32)
}

/// The `CapEff` mask from `/proc/self/status` text: the first `CapEff:`
/// line's hex value. `None` when the line is missing or unparsable.
pub fn parse_cap_eff(status: &str) -> Option<u64> {
    let hex = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))?;
    u64::from_str_radix(hex.trim(), 16).ok()
}

/// This process's effective capabilities, from `/proc/self/status`
/// `CapEff`; `None` when unreadable or unparsable.
pub fn read_effective() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_cap_eff(&status)
}

/// `capget`/`capset` header (`linux/capability.h`, version 3).
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

/// One `capget`/`capset` data word pair (`linux/capability.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Intersect one word's sets with the kept half at `shift` (0 or 32),
/// keeping effective inside permitted. Only ever removes.
fn mask_cap_half(word: CapData, keep: u64, shift: u32) -> CapData {
    let keep_half = (keep >> shift) as u32;
    let permitted = word.permitted & keep_half;
    CapData {
        effective: word.effective & permitted,
        permitted,
        inheritable: word.inheritable & keep_half,
    }
}

/// Drop every capability outside `keep` from this process (effective,
/// permitted, inheritable, ambient). Only ever removes: each set is
/// intersected with its current value, so bits outside the current sets
/// are ignored, never added, and the call needs no privilege of its own.
/// Detaching BPF links, draining rings and reaping children need no
/// capabilities, so a correct keep set never breaks cleanup.
pub fn drop_to_keep(keep: u64) -> io::Result<()> {
    let mut header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut current = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: version-3 header with pid 0 addresses this thread; the two
    // data words are caller-owned stack with the kernel's layout.
    if unsafe { libc::syscall(libc::SYS_capget, &mut header, current.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // The two words cover capabilities 0-31 and 32-63; intersect each
    // set with the kept half, keeping effective inside permitted.
    let masked = [
        mask_cap_half(current[0], keep, 0),
        mask_cap_half(current[1], keep, 32),
    ];
    // SAFETY: same header and caller-owned words as the `capget` above.
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, masked.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `PR_CAP_AMBIENT_CLEAR_ALL` takes no pointer arguments.
    if unsafe {
        libc::syscall(
            libc::SYS_prctl,
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_numbers_match_linux_capability_h() {
        assert_eq!(CAP_CHOWN_BIT, 0);
        assert_eq!(CAP_DAC_OVERRIDE_BIT, 1);
        assert_eq!(CAP_DAC_READ_SEARCH_BIT, 2);
        assert_eq!(CAP_FOWNER_BIT, 3);
        assert_eq!(CAP_KILL_BIT, 5);
        assert_eq!(CAP_SETGID_BIT, 6);
        assert_eq!(CAP_SETUID_BIT, 7);
        assert_eq!(CAP_SYS_PTRACE_BIT, 19);
        assert_eq!(CAP_SYS_ADMIN_BIT, 21);
        assert_eq!(CAP_PERFMON_BIT, 38);
        assert_eq!(CAP_BPF_BIT, 39);
        assert_eq!(CAP_CHECKPOINT_RESTORE_BIT, 40);
    }

    #[test]
    fn parse_reads_the_first_cap_eff_line() {
        let status = "Name:\tx\nCapEff:\t0000000000200000\nCapEff:\tffffffffffffffff\n";
        assert_eq!(parse_cap_eff(status), Some(0x0020_0000));
        assert_eq!(parse_cap_eff("CapEff: 0\n"), Some(0));
        assert_eq!(parse_cap_eff("CapEff:\tffffffffffffffff\n"), Some(u64::MAX));
        // Uppercase hex and surrounding whitespace parse too.
        assert_eq!(
            parse_cap_eff("CapEff:  00000000A0000000  \n"),
            Some(0xA000_0000)
        );
    }

    #[test]
    fn parse_rejects_missing_and_malformed_lines() {
        assert_eq!(parse_cap_eff(""), None);
        assert_eq!(parse_cap_eff("Name:\tx\n"), None);
        assert_eq!(parse_cap_eff("CapEff:\tzz\n"), None);
        assert_eq!(parse_cap_eff("CapEff:\n"), None);
        // A prefix match on a longer label must not read.
        assert_eq!(parse_cap_eff("CapEffective:\t1\n"), None);
        // Overflow past u64 fails closed.
        assert_eq!(parse_cap_eff("CapEff:\t1ffffffffffffffff\n"), None);
    }

    #[test]
    fn read_effective_matches_proc_self_status() {
        let status = std::fs::read_to_string("/proc/self/status").expect("status reads");
        let expected = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok());
        assert_eq!(read_effective(), expected);
    }

    #[test]
    fn join_places_low_and_high_words() {
        assert_eq!(join_cap_words(0, 0), 0);
        assert_eq!(join_cap_words(u32::MAX, 0), u64::from(u32::MAX));
        assert_eq!(join_cap_words(0, 1), 1u64 << 32);
        assert_eq!(
            join_cap_words(0x1122_3344, 0x5566_7788),
            0x5566_7788_1122_3344
        );
        assert_eq!(join_cap_words(u32::MAX, u32::MAX), u64::MAX);
        // The words are not interchangeable: bit 39 (CAP_BPF) lives in
        // the high word, bit 21 (CAP_SYS_ADMIN) in the low word.
        assert_eq!(join_cap_words(1u32 << 21, 0), 1u64 << 21);
        assert_eq!(join_cap_words(0, 1u32 << (39 - 32)), 1u64 << 39);
    }

    #[test]
    fn mask_half_intersects_every_set_with_the_keep() {
        let word = CapData {
            effective: 0b1111,
            permitted: 0b1111,
            inheritable: 0b1111,
        };
        // Keep the low two bits of the low half.
        assert_eq!(
            mask_cap_half(word, 0b0011, 0),
            CapData {
                effective: 0b0011,
                permitted: 0b0011,
                inheritable: 0b0011,
            }
        );
        // The high half reads bits 32-63 of the keep.
        assert_eq!(
            mask_cap_half(word, 0b0011 << 32, 32),
            CapData {
                effective: 0b0011,
                permitted: 0b0011,
                inheritable: 0b0011,
            }
        );
        // The halves do not leak into each other.
        assert_eq!(
            mask_cap_half(word, 0b0011, 32),
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            }
        );
        // Effective stays inside permitted even when the current
        // effective is not.
        let outside = CapData {
            effective: 0b1111,
            permitted: 0b0011,
            inheritable: 0b1111,
        };
        assert_eq!(
            mask_cap_half(outside, u64::MAX, 0),
            CapData {
                effective: 0b0011,
                permitted: 0b0011,
                inheritable: 0b1111,
            }
        );
        // Bits outside the current sets are ignored, never added.
        let empty = CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        };
        assert_eq!(
            mask_cap_half(empty, u64::MAX, 0),
            empty,
            "a drop never grants"
        );
    }

    #[test]
    fn capget_agrees_with_proc_on_the_effective_set() {
        assert_eq!(
            read_sets_via_capget().map(|sets| sets.effective).ok(),
            read_effective(),
            "capget and /proc must report the same effective set"
        );
    }

    /// Runs `action` (syscalls only, no allocation) in a fork child and
    /// polls the child's own `/proc/<pid>/status` until its
    /// (`CapEff`, `CapPrm`, `CapInh`, `CapAmb`) reaches `expect`, or a
    /// one-second deadline. Returns the last observed quadruple. The child
    /// is killed and reaped, so the parent's sets are untouched and this
    /// is safe in every lane.
    fn child_cap_sets_after(
        expect: (u64, u64, u64, u64),
        action: impl FnOnce() -> std::io::Result<()>,
    ) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
        // SAFETY: the child runs only the syscall-only action, then spins
        // on `usleep` until killed; it `_exit`s on every path, so no
        // destructors run post-fork.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            let outcome = action();
            unsafe {
                if outcome.is_err() {
                    libc::_exit(41);
                }
                for _ in 0..200 {
                    libc::usleep(100_000);
                }
                libc::_exit(42);
            }
        }
        let child = child as u32;
        let status_path = format!("/proc/{child}/status");
        let mut observed = (None, None, None, None);
        for _ in 0..200 {
            std::thread::sleep(std::time::Duration::from_millis(5));
            let Ok(status) = std::fs::read_to_string(&status_path) else {
                break;
            };
            let at = |label: &str| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(label))
                    .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
            };
            observed = (at("CapEff:"), at("CapPrm:"), at("CapInh:"), at("CapAmb:"));
            if observed
                == (
                    Some(expect.0),
                    Some(expect.1),
                    Some(expect.2),
                    Some(expect.3),
                )
            {
                break;
            }
        }
        unsafe {
            libc::kill(child as i32, libc::SIGKILL);
        }
        let mut status = 0;
        unsafe {
            libc::waitpid(child as i32, &mut status, 0);
        }
        observed
    }

    /// The drop runs in a fork child and the parent reads the child's own
    /// sets: dropping to zero must zero effective, permitted and
    /// inheritable (non-vacuous as root, where the child starts with
    /// capabilities), and ambient must clear too. The parent's sets are
    /// untouched, so this is safe in every lane.
    #[test]
    fn drop_to_keep_zeroes_a_child_without_touching_the_parent() {
        let parent_before = read_effective();
        let observed = child_cap_sets_after((0, 0, 0, 0), || drop_to_keep(0));
        assert_eq!(
            observed,
            (Some(0), Some(0), Some(0), Some(0)),
            "the child must reach zero capabilities in every set"
        );
        assert_eq!(read_effective(), parent_before, "the parent keeps its sets");
    }

    /// Dropping to the full mask keeps the child's sets: the drop only
    /// ever removes, so `u64::MAX` is a no-op on every set.
    #[test]
    fn drop_to_keep_full_mask_keeps_a_child_whole() {
        let parent_before = read_effective();
        let child = read_sets_via_capget().expect("capget succeeds");
        let observed = child_cap_sets_after(
            (child.effective, child.permitted, child.inheritable, 0),
            || drop_to_keep(u64::MAX),
        );
        assert_eq!(
            observed,
            (
                Some(child.effective),
                Some(child.permitted),
                Some(child.inheritable),
                Some(0)
            ),
            "keeping everything must not change the child"
        );
        assert_eq!(read_effective(), parent_before, "the parent keeps its sets");
    }
}
