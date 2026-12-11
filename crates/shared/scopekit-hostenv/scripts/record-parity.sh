#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Record parity corpora for scopekit-hostenv from the CURRENT in-tree code.
#
# The in-tree functions under test are `pub(crate)`, so the crate's own
# tests cannot call them. This script therefore generates a TRANSIENT
# `#[cfg(test)]` recording module inside `src/`, runs it once through
# the product crate's own test harness, and reverts `src/` fully. Only
# the recorded data files (committed under `tests/data/`) persist.
#
# Usage (from the repo root, wrapped for a build slot):
#   /home/user/src/m/p11scope-ws/muse/bin/p11-lock mise exec -- \
#       ./scripts/cargo.sh +1.99.1 test -p p11scope --lib hostenv_parity_record
# is what this script runs internally; invoke this script itself via:
#   sh crates/shared/scopekit-hostenv/scripts/record-parity.sh [--lane-base] [--twice]
# (run that through p11-lock; the script refuses a dirty tree).
# `record-parity.sh --check-sources` runs only the source guards,
# then exits 0: the positive twin for the tamper controls (see
# tests/recorder_guard.rs). The exact-base-blob pins below run only
# with --lane-base (the lane era, when the recorded code had to be
# the base blobs); default mode records from the current tree after
# the cleanliness gate, so integrated trees stay recordable.
#
# Determinism: fixed-seed xorshift corpora; re-recording on the same
# host must produce byte-identical files (the script re-records twice
# and diffs when given --twice).
set -eu

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
LANE=crates/shared/scopekit-hostenv
DATA=$LANE/tests/data
HARNESS=src/hostenv_parity_record.rs
BASE=34b649a47
LANE_BASE=0
CHECK_SOURCES=0
TWICE=0
for arg in "$@"; do
    case "$arg" in
        --lane-base) LANE_BASE=1 ;;
        --check-sources) CHECK_SOURCES=1 ;;
        --twice) TWICE=1 ;;
        *) echo "FATAL: unknown argument $arg" >&2; exit 2 ;;
    esac
done

# --- preconditions -------------------------------------------------------
if ! git merge-base --is-ancestor "$BASE" HEAD >/dev/null 2>&1; then
    echo "FATAL: HEAD does not contain base $BASE" >&2
    exit 2
fi
# Product CODE outside the lane must be pristine base (the manifests may
# carry the lane's own committed-or-pending dev-dep delta; that does not
# change the code being recorded).
if [ -n "$(git status --porcelain -- src crates tests | grep -v " $LANE/" || true)" ]; then
    echo "FATAL: product code outside $LANE is not clean; recording needs pristine base code" >&2
    git status --porcelain -- src crates tests | grep -v " $LANE/" | head -n 10 >&2
    exit 2
fi
# Lane mode only: the recorded-from sources must be the exact base
# blobs. A drifted source fails loudly instead of silently recording
# the wrong implementation. Default mode skips this: integrated
# trees legitimately differ from the lane base, and the recorder
# records their current code (after the cleanliness gate above).
# render.rs split in M1.12, so the pin covers the root plus every
# production child (verdict holds the harness-called
# escape_controls); recorder_guard.rs tampers each.
if [ "$LANE_BASE" = 1 ]; then
for spec in \
    "ea01958c4fef89acc432a6fa6cedb9f965af2e5b src/fd_budget.rs" \
    "ef96710ff6a17d14ec20dd6986e48adcba7fffa7 src/caps.rs" \
    "2ec0d4c08c18640c75a318bbbf5b59f61142bbe6 src/process_access.rs" \
    "8532679cbc287617cdb77eea2d3e6aaebdd2d59d src/discovery/sweep_attribution.rs" \
    "4aee9d85c456266dd096f1d1b5bedbcd89fd0f8a src/userns.rs" \
    "0ae2b8bb03a1de2e8fce49d705c292f32eae18e0 src/render.rs" \
    "efad5d89e07457764fe1b085375197afed781b01 src/render/causes.rs" \
    "a6fc3bdccdce73a5fed63cf030ea15a84b656abc src/render/discovery.rs" \
    "bc36882c1ac624e6a06b9d3fc6c4beb68ffee0be src/render/json.rs" \
    "50f593ffb83f2f69f62ced3091308795f49915f0 src/render/live.rs" \
    "3e118aad1ad3ed4c33ee5d8d1887cbe82c06f20c src/render/verdict.rs" \
; do
    want=${spec%% *}
    file=${spec#* }
    got=$(git hash-object "$file")
    if [ "$got" != "$want" ]; then
        echo "FATAL: $file is $got, want base blob $want" >&2
        exit 2
    fi
done
fi
# Bounded provenance probe: exit right after the source guards,
# before any harness or cargo. The positive twin
# (tests/recorder_guard.rs) asserts this succeeds on a pristine tree,
# so a wrong pinned hash fails loudly instead of passing the
# tamper-only controls.
if [ "$CHECK_SOURCES" = 1 ]; then
    if [ "$LANE_BASE" = 1 ]; then
        echo "sources: base blobs verified"
    else
        echo "sources: current tree clean"
    fi
    exit 0
fi
if [ -e "$HARNESS" ]; then
    echo "FATAL: leftover $HARNESS exists" >&2
    exit 2
fi
SCRIPT="$ROOT/$LANE/scripts/record-parity.sh"

# --- transient harness ----------------------------------------------------
# Always reverted, even on failure.
revert() {
    git checkout -- src/lib.rs 2>/dev/null || true
    rm -f "$HARNESS"
}
trap revert EXIT

cat > "$HARNESS" <<'HARNESS_EOF'
//! TRANSIENT parity recorder for scopekit-hostenv. Generated by
//! `crates/shared/scopekit-hostenv/scripts/record-parity.sh`, never
//! committed. Runs the in-tree `pub(crate)` functions over fixed +
//! generated corpora and writes input→output pairs to `tests/data/`.
//! The xorshift generator below is lane test-input logic (fixed seed),
//! not in-tree behavior; every OUTPUT on disk is in-tree computed.
use std::cell::Cell;
use std::io::Write;
use std::sync::atomic::AtomicBool;

fn out_dir() -> std::path::PathBuf {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    root.join("crates/shared/scopekit-hostenv/tests/data")
}

fn bytes_debug(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Deterministic xorshift64 (lane test-input generator, fixed seeds).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn edge_u64(&mut self) -> u64 {
        match self.below(10) {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            3 => u64::MAX - self.below(3),
            4 => 128 + self.below(3),
            5 => 128u64.saturating_sub(self.below(3)),
            6 => self.below(300),
            7 => 1024 + self.below(257),
            8 => 512 + self.below(257),
            _ => self.next(),
        }
    }
}

fn header(out: &mut impl Write, fields: &str) {
    writeln!(
        out,
        "# recorded from base 85a4fb307 in-tree code by scripts/record-parity.sh"
    )
    .unwrap();
    writeln!(out, "# fields: {fields}").unwrap();
}

#[test]
fn record_hostenv_parity() {
    let dir = out_dir();
    std::fs::create_dir_all(&dir).unwrap();

    // -- fd pure predicates ------------------------------------------------
    {
        let mut out = std::fs::File::create(dir.join("fd-pure.txt")).unwrap();
        header(&mut out, "WIDTH | HEXHAUST errno => bool | TARGET soft hard => u64 | HANDLE held cap => bool | HANDLENEXT held new cap => bool | BREACH open soft reserve => bool | COUNT case => count|none | CLAIM init => bits");
        writeln!(out, "WIDTH {}", std::mem::size_of::<usize>() * 8).unwrap();

        // is_handle_exhaustion_errno: small sweep + consts + extremes + draws.
        let mut errnos: Vec<i32> = (-5..70).collect();
        errnos.extend([libc::EMFILE, libc::ENFILE, 100, 1000, i32::MAX, i32::MIN, -1]);
        let mut rng = Rng(0x5eed_5eed_0007);
        for _ in 0..2000 {
            errnos.push(rng.next() as i32);
        }
        for errno in errnos {
            let out_bool = crate::fd_budget::is_handle_exhaustion_errno(errno);
            writeln!(out, "HEXHAUST {errno} => {}", out_bool as u8).unwrap();
        }

        // nofile_soft_target: fixed + generated.
        for (soft, hard) in [(1024, 524288), (524288, 524288), (1024, libc::RLIM_INFINITY)] {
            let out_t = crate::fd_budget::nofile_soft_target(soft, hard);
            writeln!(out, "TARGET {soft} {hard} => {out_t}").unwrap();
        }
        let mut rng = Rng(0x5eed_5eed_0001);
        for _ in 0..2000 {
            let (soft, hard) = (rng.edge_u64(), rng.edge_u64());
            let out_t = crate::fd_budget::nofile_soft_target(soft, hard);
            writeln!(out, "TARGET {soft} {hard} => {out_t}").unwrap();
        }

        // library-handle predicates: fixed + generated (usize space).
        for (held, cap) in [(999usize, 1000usize), (1000, 1000), (1001, 1000), (0, 2), (1, 2), (2, 2), (3, 2)] {
            let out_b = crate::fd_budget::library_handle_budget_exhausted(held, cap);
            writeln!(out, "HANDLE {held} {cap} => {}", out_b as u8).unwrap();
        }
        for (held, new, cap) in [
            (0usize, 0usize, 1000usize), (999, 0, 1000), (999, 1, 1000), (1000, 0, 1000),
            (0, 0, 2), (1, 0, 2), (0, 1, 2), (1, 1, 2), (0, 2, 2), (0, 0, 0),
            (usize::MAX, 0, 1000), (0, usize::MAX, 1000), (usize::MAX, usize::MAX, usize::MAX),
        ] {
            let out_b = crate::fd_budget::library_handle_budget_defers_next_new(held, new, cap);
            writeln!(out, "HANDLENEXT {held} {new} {cap} => {}", out_b as u8).unwrap();
        }
        let mut rng = Rng(0x5eed_5eed_0006);
        for _ in 0..5000 {
            let held = rng.edge_u64() as usize;
            let new = rng.edge_u64() as usize;
            let cap = rng.edge_u64() as usize;
            let out_b = crate::fd_budget::library_handle_budget_exhausted(held, cap);
            writeln!(out, "HANDLE {held} {cap} => {}", out_b as u8).unwrap();
            let out_b = crate::fd_budget::library_handle_budget_defers_next_new(held, new, cap);
            writeln!(out, "HANDLENEXT {held} {new} {cap} => {}", out_b as u8).unwrap();
        }

        // fd_reserve_breached: fixed + generated.
        for (open, soft, reserve) in [
            (500u64, 524288u64, 128u64),
            (0, 1024, 128),
            (1024, 1024, 128),
            (1024 - 128 + 1, 1024, 128),
            (1024 - 128, 1024, 128),
        ] {
            let out_b = crate::fd_budget::fd_reserve_breached(open, soft, reserve);
            writeln!(out, "BREACH {open} {soft} {reserve} => {}", out_b as u8).unwrap();
        }
        let mut rng = Rng(0x5eed_5eed_0003);
        for _ in 0..5000 {
            let (open, soft, reserve) = (rng.edge_u64(), rng.edge_u64(), rng.edge_u64());
            let out_b = crate::fd_budget::fd_reserve_breached(open, soft, reserve);
            writeln!(out, "BREACH {open} {soft} {reserve} => {}", out_b as u8).unwrap();
        }

        // open_fd_count_in over fixture dirs (names recorded; the test
        // recreates equivalent fixtures).
        let scratch_root = std::env::temp_dir().join(format!(
            "hostenv-record-count-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&scratch_root);
        std::fs::create_dir_all(&scratch_root).unwrap();
        for (tag, files) in [
            ("empty", vec![]),
            ("one", vec!["0"]),
            ("three", vec!["0", "1", "2"]),
            ("mixed", vec!["a", "bb", "007", "zz-top"]),
        ] {
            let dir = scratch_root.join(tag);
            std::fs::create_dir_all(&dir).unwrap();
            for name in &files {
                std::fs::write(dir.join(name), []).unwrap();
            }
            let count = crate::fd_budget::open_fd_count_in(&dir);
            writeln!(
                out,
                "COUNT files={} => {}",
                files.join("+"),
                count.map(|c| c.to_string()).unwrap_or_else(|| "none".to_string())
            )
            .unwrap();
        }
        let missing = scratch_root.join("absent-dir");
        let count = crate::fd_budget::open_fd_count_in(&missing);
        assert_eq!(count, None);
        writeln!(out, "COUNT case=missing => none").unwrap();
        let file = scratch_root.join("three").join("0");
        let count = crate::fd_budget::open_fd_count_in(&file);
        assert_eq!(count, None);
        writeln!(out, "COUNT case=notdir => none").unwrap();
        let _ = std::fs::remove_dir_all(&scratch_root);

        // claim_unreadable_report: consecutive claims from both states.
        for taken in [false, true] {
            let slot = AtomicBool::new(taken);
            let mut bits = String::new();
            for _ in 0..4 {
                bits.push(if crate::fd_budget::claim_unreadable_report(&slot) {
                    '1'
                } else {
                    '0'
                });
            }
            writeln!(out, "CLAIM init={} => {bits}", taken as u8).unwrap();
        }
        out.flush().unwrap();
    }

    // -- raise (injected syscalls) ------------------------------------------
    {
        let mut out = std::fs::File::create(dir.join("fd-raise.txt")).unwrap();
        header(&mut out, "RAISE get=<ok,S,H|errno,E> set=<ok|refused> => raised prev eff hard err=<none|bytes> geterr=<E|-> target=<T|->");
        // Fixed scenarios: (get-spec, set_ok). Get-errors carry the
        // errno production would have rendered, so the port side can
        // rebuild the identical `io::Error`.
        enum Get {
            Ok(u64, u64),
            Errno(i32),
        }
        let mut scenarios: Vec<(Get, bool)> = vec![
            (Get::Ok(1024, 524288), true),
            (Get::Ok(1024, 524288), false),
            (Get::Ok(524288, 524288), true),
            (Get::Ok(1024, libc::RLIM_INFINITY), true),
            (Get::Ok(0, 0), true),
            (Get::Ok(0, 1024), true),
            (Get::Ok(524288, 1024), true),
            (Get::Errno(libc::EPERM), true),
        ];
        let mut rng = Rng(0x5eed_5eed_0002);
        for round in 0..2000 {
            scenarios.push((Get::Ok(rng.edge_u64(), rng.edge_u64()), round % 2 == 0));
        }
        for (get, set_ok) in scenarios.iter() {
            let get_result: Result<(u64, u64), String> = match get {
                Get::Ok(s, h) => Ok((*s, *h)),
                Get::Errno(e) => Err(std::io::Error::from_raw_os_error(*e).to_string()),
            };
            let target = Cell::new(None);
            let outcome = crate::fd_budget::raise_nofile_soft_with(
                || get_result.clone(),
                |t| {
                    target.set(Some(t));
                    if *set_ok {
                        Ok(())
                    } else {
                        Err("injected set refusal".to_string())
                    }
                },
            );
            let (getspec, geterr) = match get {
                Get::Ok(s, h) => (format!("ok,{s},{h}"), "-".to_string()),
                Get::Errno(e) => (format!("errno,{e}"), e.to_string()),
            };
            let err = outcome
                .error
                .as_ref()
                .map(|e| bytes_debug(e.as_bytes()))
                .unwrap_or_else(|| "none".to_string());
            writeln!(
                out,
                "RAISE get={getspec} set={} => raised={} prev={} eff={} hard={} err={err} geterr={geterr} target={}",
                if *set_ok { "ok" } else { "refused" },
                outcome.raised as u8,
                outcome.previous_soft,
                outcome.effective_soft,
                outcome.hard,
                target.get().map(|t| t.to_string()).unwrap_or_else(|| "-".to_string()),
            )
            .unwrap();
        }
        out.flush().unwrap();
    }

    // -- tick programs -------------------------------------------------------
    {
        let mut out = std::fs::File::create(dir.join("fd-tick.txt")).unwrap();
        header(&mut out, "TICK open soft ops=<o|n<N>|p<bf><af> x4> scans=<s x4> => <opened,breached,defers,next x4 ;...>  (judgments at reserve 128)");
        // Fixed boundary program over (350, 512) with scans 0/33/34/100.
        {
            let tick = crate::fd_budget::FdReserveTick::from_counts(350, 512);
            let mut states = Vec::new();
            for scan in [0u64, 33, 34, 100] {
                states.push(format!(
                    "{},{},{},{}",
                    0,
                    tick.breached() as u8,
                    crate::fd_budget::reserve_defers(Some(&tick)) as u8,
                    crate::fd_budget::reserve_defers_next_open(Some(&tick), scan) as u8,
                ));
            }
            writeln!(out, "TICK open=350 soft=512 ops=-,-,-,- scans=0,33,34,100 => {}", states.join(";")).unwrap();
        }
        let mut rng = Rng(0x5eed_5eed_0004);
        for _ in 0..2000 {
            let (open, soft) = (rng.edge_u64(), rng.edge_u64());
            let mut tick = crate::fd_budget::FdReserveTick::from_counts(open, soft);
            let mut ops = Vec::new();
            let mut scans = Vec::new();
            let mut states = Vec::new();
            for _ in 0..4 {
                let op = match rng.below(4) {
                    0 => {
                        tick.note_opened();
                        "o".to_string()
                    }
                    1 => {
                        let count = rng.edge_u64();
                        tick.note_opened_n(count);
                        format!("n{count}")
                    }
                    2 => {
                        let (before, after) = (rng.below(2) == 0, rng.below(2) == 0);
                        tick.note_mount_table_park(before, after);
                        format!("p{}{}", before as u8, after as u8)
                    }
                    _ => "-".to_string(),
                };
                // opened is private: read it back through Debug.
                let opened: u64 = format!("{tick:?}")
                    .split("opened: ")
                    .nth(1)
                    .unwrap()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse()
                    .unwrap();
                let scan = rng.edge_u64();
                states.push(format!(
                    "{opened},{},{},{}",
                    tick.breached() as u8,
                    crate::fd_budget::reserve_defers(Some(&tick)) as u8,
                    crate::fd_budget::reserve_defers_next_open(Some(&tick), scan) as u8,
                ));
                ops.push(op);
                scans.push(scan.to_string());
            }
            writeln!(
                out,
                "TICK open={open} soft={soft} ops={} scans={} => {}",
                ops.join(","),
                scans.join(","),
                states.join(";")
            )
            .unwrap();
        }
        out.flush().unwrap();
    }

    // -- caps bits ------------------------------------------------------------
    {
        let mut out = std::fs::File::create(dir.join("caps-bits.txt")).unwrap();
        header(&mut out, "BIT name => u32");
        for (name, bit) in [
            ("CAP_CHOWN_BIT", crate::caps::CAP_CHOWN_BIT),
            ("CAP_DAC_OVERRIDE_BIT", crate::caps::CAP_DAC_OVERRIDE_BIT),
            ("CAP_DAC_READ_SEARCH_BIT", crate::caps::CAP_DAC_READ_SEARCH_BIT),
            ("CAP_FOWNER_BIT", crate::caps::CAP_FOWNER_BIT),
            ("CAP_KILL_BIT", crate::caps::CAP_KILL_BIT),
            ("CAP_SETGID_BIT", crate::caps::CAP_SETGID_BIT),
            ("CAP_SETUID_BIT", crate::caps::CAP_SETUID_BIT),
            ("CAP_SYS_PTRACE_BIT", crate::caps::CAP_SYS_PTRACE_BIT),
            ("CAP_SYS_ADMIN_BIT", crate::caps::CAP_SYS_ADMIN_BIT),
            ("CAP_PERFMON_BIT", crate::caps::CAP_PERFMON_BIT),
            ("CAP_BPF_BIT", crate::caps::CAP_BPF_BIT),
            ("CAP_CHECKPOINT_RESTORE_BIT", crate::caps::CAP_CHECKPOINT_RESTORE_BIT),
        ] {
            writeln!(out, "BIT {name} => {bit}").unwrap();
        }
        out.flush().unwrap();
    }

    // -- label ------------------------------------------------------------------
    {
        let mut out = std::fs::File::create(dir.join("label.txt")).unwrap();
        header(&mut out, "LABEL text=<bytes> => <none|bytes> | UNCONF label=<bytes> => 0|1");
        let corpus = [
            "docker-default (enforce)\n",
            "p11scope-observer (enforce)",
            "unconfined\n",
            "",
            "   \n",
            "unconfined_u:unconfined_r:unconfined_t:s0",
            "unconfined",
            "  docker-default\t(enforce)",
            "\t\n ",
            "docker-default:foo (enforce)",
            ":foo",
            ":",
            "a:b:c",
            "docker-default note:with:colons",
            "profile (complain)",
            "//null-1 (enforce)",
            "(enforce)",
            "a",
            "é-profile (enforce)",
            "a\u{0}b c",
        ];
        for text in corpus {
            let out_label = crate::process_access::parse_label(text);
            writeln!(
                out,
                "LABEL {} => {}",
                bytes_debug(text.as_bytes()),
                out_label
                    .as_ref()
                    .map(|s| bytes_debug(s.as_bytes()))
                    .unwrap_or_else(|| "none".to_string())
            )
            .unwrap();
        }
        let mut rng = Rng(0x1abe_1001);
        const PIECES: &[&str] = &[
            "docker-default", "unconfined", "p11scope-observer", "profile", "unconfined_u",
            "s0", ":", "::", "(", ")", "(enforce)", " ", "  ", "\t", "\n", "\u{a0}", "-", "_",
            "/", "é", "\u{0}",
        ];
        for _ in 0..6000 {
            let mut text = String::new();
            for _ in 0..rng.below(6) {
                text.push_str(PIECES[rng.below(PIECES.len() as u64) as usize]);
            }
            let out_label = crate::process_access::parse_label(&text);
            writeln!(
                out,
                "LABEL {} => {}",
                bytes_debug(text.as_bytes()),
                out_label
                    .as_ref()
                    .map(|s| bytes_debug(s.as_bytes()))
                    .unwrap_or_else(|| "none".to_string())
            )
            .unwrap();
        }
        for label in [
            "unconfined", "docker-default", "unconfined-docker", "Unconfined", "UNCONFINED",
            "", " ", "unconfined\n", "unconfined ", " unconfined", "unconfine", "unconfinedd",
        ] {
            let out_b = crate::process_access::is_unconfined(label);
            writeln!(out, "UNCONF {} => {}", bytes_debug(label.as_bytes()), out_b as u8).unwrap();
        }
        let mut rng = Rng(0x1abe_1002);
        const PIECES2: &[&str] = &["unconfined", "un", "confined", "-", "_", " ", "U", "\n", "x"];
        for _ in 0..2000 {
            let mut label = String::new();
            for _ in 0..(1 + rng.below(4)) {
                label.push_str(PIECES2[rng.below(PIECES2.len() as u64) as usize]);
            }
            let out_b = crate::process_access::is_unconfined(&label);
            writeln!(out, "UNCONF {} => {}", bytes_debug(label.as_bytes()), out_b as u8).unwrap();
        }
        out.flush().unwrap();
    }

    // -- lease programs -----------------------------------------------------
    {
        use crate::discovery::sweep_attribution::{
            FdLease, IoResources, ReservationOwner, SegmentPolicy,
        };
        let mut out = std::fs::File::create(dir.join("lease.txt")).unwrap();
        header(&mut out, "ENVELOPE flip=<N> | LEASE ops=<op;...> => <step;...> (step=result|snap14; snap=u0,u1,u2,u3,p0,p1,p2,p3,pt,pa,e,pe,el,cc). No POISON lines: the ledger mutex is module-private, so poisoning is pinned by unit tests + the byte-diff instead.");

        // Error mapping: NoHeadroom is the live FD_RESOURCE_REASON const;
        // the boundary message is the one other refusal text (tripwired).
        fn err_kind(error: &str) -> &'static str {
            if error == crate::discovery::sweep_attribution::FD_RESOURCE_REASON {
                "N"
            } else {
                assert_eq!(
                    error, "identity FD census requires a quiescent collection boundary",
                    "unexpected refusal text"
                );
                "B"
            }
        }

        // Derive the immediate-envelope floor from behavior: the smallest
        // headroom at which an immediate pin succeeds (not transcribed).
        let mut flip = usize::MAX;
        for headroom in 0..16usize {
            let policy = SegmentPolicy {
                headroom,
                workers: 0,
                retained: 0,
                max_ranges: 0,
            };
            let owner = ReservationOwner::new(policy);
            if owner.immediate().pin().is_ok() {
                flip = headroom;
                break;
            }
        }
        writeln!(out, "ENVELOPE flip={flip}").unwrap();

        // Snapshot a live owner through its test readers.
        fn snap(owner: &ReservationOwner, limit: usize, complete: bool) -> String {
            let (used, peak, total, allowance) = owner.state_for_test();
            let (examined, peak_examined) = owner.examined_for_test();
            format!(
                "{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                used[0],
                used[1],
                used[2],
                used[3],
                peak[0],
                peak[1],
                peak[2],
                peak[3],
                total,
                allowance,
                examined,
                peak_examined,
                limit,
                complete as u8,
            )
        }

        // Scripted op programs. Each step records its result plus the
        // full snapshot; drops reference lease ids minted by ok steps.
        // NOTE: the immediate-io flag is module-private and unreadable
        // from here, so ok-steps record no flag bit; `is_immediate_io`
        // is pinned by construction-matrix unit tests plus the byte-diff.
        #[derive(Clone, Debug)]
        enum Op {
            New { h: usize, w: usize, r: usize },
            Forx { h: usize, w: usize, r: usize, cap: usize },
            Ex,
            Pin(bool),
            Tr(bool),
            Drop(usize),
            Rec { h: usize, w: usize, r: usize },
            Cap,
            Same(u8, u8),
        }

        impl Op {
            fn render(&self) -> String {
                match *self {
                    Op::New { h, w, r } => format!("new:{h},{w},{r}"),
                    Op::Forx { h, w, r, cap } => format!("forx:{h},{w},{r},{cap}"),
                    Op::Ex => "ex".to_string(),
                    Op::Pin(i) => format!("pin:{}", i as u8),
                    Op::Tr(i) => format!("tr:{}", i as u8),
                    Op::Drop(id) => format!("drop:{id}"),
                    Op::Rec { h, w, r } => format!("rec:{h},{w},{r}"),
                    Op::Cap => "cap".to_string(),
                    Op::Same(a, b) => format!("same:{a},{b}"),
                }
            }
        }

        struct Prog {
            owner: ReservationOwner,
            other: ReservationOwner,
            leases: Vec<Option<FdLease>>,
            limit: usize,
            complete: bool,
        }

        impl Prog {
            fn fresh() -> Self {
                let blank = SegmentPolicy {
                    headroom: 64,
                    workers: 1,
                    retained: 1,
                    max_ranges: 0,
                };
                Self {
                    owner: ReservationOwner::new(blank),
                    other: ReservationOwner::new(blank),
                    leases: Vec::new(),
                    limit: 0,
                    complete: false,
                }
            }

            fn policy(h: usize, w: usize, r: usize) -> SegmentPolicy {
                SegmentPolicy {
                    headroom: h,
                    workers: w,
                    retained: r,
                    max_ranges: 0,
                }
            }

            fn resource(&self, which: u8) -> IoResources {
                match which {
                    0 => self.owner.batch(),
                    1 => self.owner.immediate(),
                    2 => self.other.batch(),
                    _ => self.other.immediate(),
                }
            }

            // Runs one op, returning its recorded result. Panics on
            // generator bugs (unknown lease id), never on in-tree
            // refusals (those are the recorded outcomes).
            fn step(&mut self, op: &Op) -> String {
                match *op {
                    Op::New { h, w, r } => {
                        self.owner = ReservationOwner::new(Self::policy(h, w, r));
                        self.leases.clear();
                        self.limit = 0;
                        self.complete = false;
                        "ok".to_string()
                    }
                    Op::Forx { h, w, r, cap } => {
                        self.owner =
                            ReservationOwner::for_examined(Self::policy(h, w, r), cap);
                        self.leases.clear();
                        self.limit = self.owner.examined_capacity();
                        self.complete = false;
                        "ok".to_string()
                    }
                    Op::Ex => match self.owner.examined() {
                        Ok(lease) => {
                            let id = self.leases.len();
                            self.leases.push(Some(lease));
                            format!("ok:{id}")
                        }
                        Err(error) => format!("err:{}", err_kind(&error)),
                    },
                    Op::Pin(i) => {
                        let res = if i {
                            self.owner.immediate()
                        } else {
                            self.owner.batch()
                        };
                        match res.pin() {
                            Ok(lease) => {
                                let id = self.leases.len();
                                self.leases.push(Some(lease));
                                format!("ok:{id}")
                            }
                            Err(error) => format!("err:{}", err_kind(&error)),
                        }
                    }
                    Op::Tr(i) => {
                        let res = if i {
                            self.owner.immediate()
                        } else {
                            self.owner.batch()
                        };
                        match res.transient() {
                            Ok(lease) => {
                                let id = self.leases.len();
                                self.leases.push(Some(lease));
                                format!("ok:{id}")
                            }
                            Err(error) => format!("err:{}", err_kind(&error)),
                        }
                    }
                    Op::Drop(id) => {
                        let slot = self.leases.get_mut(id).expect("live lease id");
                        assert!(slot.is_some(), "lease id is live");
                        drop(slot.take());
                        "ok".to_string()
                    }
                    Op::Rec { h, w, r } => match self.owner.reconcile(Self::policy(h, w, r)) {
                        Ok(()) => {
                            self.complete = true;
                            "ok".to_string()
                        }
                        Err(error) => format!("err:{}", err_kind(&error)),
                    },
                    Op::Cap => format!("val:{}", self.owner.examined_capacity()),
                    Op::Same(a, b) => {
                        let left = self.resource(a);
                        let owner = if b < 2 { &self.owner } else { &self.other };
                        format!("val:{}", left.same_owner(owner) as u8)
                    }
                }
            }

            fn snap(&self) -> String {
                snap(&self.owner, self.limit, self.complete)
            }
        }

        fn run_program(out: &mut std::fs::File, ops: Vec<Op>) {
            let mut prog = Prog::fresh();
            let mut steps = Vec::new();
            for op in &ops {
                let result = prog.step(op);
                steps.push(format!("{}|{}", result, prog.snap()));
            }
            let rendered: Vec<String> = ops.iter().map(Op::render).collect();
            writeln!(out, "LEASE ops={} => {}", rendered.join(";"), steps.join(";")).unwrap();
        }

        // Fixed programs transcribed from the in-tree d3a/d3b ledger tests.
        for (h, w, r) in [
            (0usize, 0usize, 0usize),
            (3, 0, 0),
            (4, 0, 0),
            (5, 0, 0),
            (6, 1, 1),
            (9, 2, 2),
            (12, 3, 3),
            (64, 4, 53),
        ] {
            let mut ops = vec![Op::New { h, w, r }];
            for _ in 0..r {
                ops.push(Op::Pin(false));
            }
            ops.push(Op::Pin(false));
            for _ in 0..w {
                ops.push(Op::Tr(false));
            }
            ops.push(Op::Tr(false));
            ops.push(Op::Pin(true));
            ops.push(Op::Tr(true));
            ops.push(Op::Pin(true));
            ops.push(Op::Tr(true));
            run_program(&mut out, ops);
        }
        // MAX headroom allowance is exactly 9 (d3a tail).
        run_program(&mut out, vec![Op::New {
            h: usize::MAX,
            w: 2,
            r: 2,
        }]);
        // d3b lifecycle: examine, immediate pin, refused reconcile, drop,
        // immediate transient, refused reconcile, drop, reconcile, closed
        // examined budget, full class recharge, drain to zero.
        run_program(
            &mut out,
            vec![
                Op::Forx { h: 10, w: 0, r: 0, cap: 2 },
                Op::Ex,
                Op::Pin(true),
                Op::Rec { h: 6, w: 1, r: 1 },
                Op::Drop(1),
                Op::Tr(true),
                Op::Rec { h: 6, w: 1, r: 1 },
                Op::Drop(2),
                Op::Rec { h: 6, w: 1, r: 1 },
                Op::Ex,
                Op::Cap,
                Op::Pin(false),
                Op::Tr(false),
                Op::Pin(true),
                Op::Tr(true),
                Op::Drop(3),
                Op::Drop(4),
                Op::Drop(5),
                Op::Drop(6),
                Op::Drop(0),
            ],
        );
        // Reconcile overflow refuses without panic: reserved is MAX-safe,
        // reserved+examined is not.
        run_program(
            &mut out,
            vec![
                Op::Forx { h: 64, w: 0, r: 0, cap: 4 },
                Op::Ex,
                Op::Rec {
                    h: usize::MAX,
                    w: 0,
                    r: usize::MAX - 3,
                },
            ],
        );
        // Generated programs over sane ranges (overflow shapes stay in
        // unit tests: the in-tree arithmetic would panic there too).
        // Generation and execution interleave so drops always reference
        // leases that actually minted (refusals mint nothing); the first
        // op retries until it satisfies the constructor assertion.
        let mut rng = Rng(0x1ea5e_0001);
        for _ in 0..1200 {
            let h = [0, 1, 2, 3, 4, 5, 8, 12, 32, 64, 1024][rng.below(11) as usize];
            let w = rng.below(7) as usize;
            let r = rng.below(13) as usize;
            let mut first = if rng.below(2) == 0 {
                Op::New { h, w, r }
            } else {
                Op::Forx {
                    h,
                    w: 0,
                    r: 0,
                    cap: rng.below(9) as usize,
                }
            };
            // The ctor assertions (`reserved <= headroom`, `for_examined`
            // zeros) reject some draws: retry with a safe headroom until
            // the op runs. The safe fallback (h=64) always satisfies the
            // assertion for these small w/r, so this terminates.
            let (mut prog, first_result) = loop {
                let mut prog = Prog::fresh();
                let probe = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    prog.step(&first)
                }));
                match probe {
                    Ok(result) => break (prog, result),
                    Err(_) => {
                        first = Op::New {
                            h: 64,
                            w: rng.below(7) as usize,
                            r: rng.below(13) as usize,
                        };
                    }
                }
            };
            let mut rendered = vec![first.render()];
            let mut steps = vec![format!("{}|{}", first_result, prog.snap())];
            let mut live: Vec<usize> = Vec::new();
            let count = 3 + rng.below(6) as usize;
            for _ in 0..count {
                let op = loop {
                    let candidate = match rng.below(12) {
                        0 | 1 => Op::Pin(rng.below(2) == 1),
                        2 | 3 => Op::Tr(rng.below(2) == 1),
                        4 => Op::Ex,
                        5 | 6 if !live.is_empty() => {
                            let at = rng.below(live.len() as u64) as usize;
                            Op::Drop(live[at])
                        }
                        7 => Op::Rec {
                            h: [0, 3, 8, 32, 64][rng.below(5) as usize],
                            w: rng.below(4) as usize,
                            r: rng.below(6) as usize,
                        },
                        8 => Op::Cap,
                        9 => Op::Same(rng.below(4) as u8, rng.below(4) as u8),
                        _ => continue,
                    };
                    break candidate;
                };
                // Lease ids are `leases.len()` at mint time (dead slots
                // keep their ids); mirror that exactly for later drops.
                let id_before = prog.leases.len();
                let result = prog.step(&op);
                if prog.leases.len() > id_before {
                    live.push(id_before);
                }
                if let Op::Drop(id) = op {
                    live.retain(|live_id| *live_id != id);
                }
                rendered.push(op.render());
                steps.push(format!("{}|{}", result, prog.snap()));
            }
            writeln!(out, "LEASE ops={} => {}", rendered.join(";"), steps.join(";")).unwrap();
        }
        out.flush().unwrap();
        // NOTE: mutex-poison behavior is pinned by port unit tests plus
        // the byte-identical lock expressions, not by recording: the
        // harness cannot reach the module-private mutex for a
        // deterministic barrier poisoning, and no public API holds the
        // lock across user code.
    }

    // -- capability drop/read --------------------------------------------
    {
        let mut out = std::fs::File::create(dir.join("caps-live.txt")).unwrap();
        header(&mut out, "DROP keep=<u64> start=<e,p,i,a> => end=<e,p,i,a> degraded=<0|1> | READ => eff=<e> prm=<p> inh=<i> proc=<pe>");

        fn read_sets(pid: u32) -> Option<(u64, u64, u64, u64)> {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
            let at = |label: &str| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(label))
                    .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
            };
            Some((
                at("CapEff:")?,
                at("CapPrm:")?,
                at("CapInh:")?,
                at("CapAmb:")?,
            ))
        }

        fn own_sets() -> (u64, u64, u64, u64) {
            read_sets(std::process::id()).expect("own status parses")
        }

        // Keep masks: zero, ones, each ported bit, pairs, extremes.
        let mut keeps: Vec<u64> = vec![0, 1, 2, 3, 0xff, 0xffff];
        for bit in [
            crate::caps::CAP_CHOWN_BIT,
            crate::caps::CAP_DAC_OVERRIDE_BIT,
            crate::caps::CAP_DAC_READ_SEARCH_BIT,
            crate::caps::CAP_FOWNER_BIT,
            crate::caps::CAP_KILL_BIT,
            crate::caps::CAP_SETGID_BIT,
            crate::caps::CAP_SETUID_BIT,
            crate::caps::CAP_SYS_PTRACE_BIT,
            crate::caps::CAP_SYS_ADMIN_BIT,
            crate::caps::CAP_PERFMON_BIT,
            crate::caps::CAP_BPF_BIT,
            crate::caps::CAP_CHECKPOINT_RESTORE_BIT,
        ] {
            keeps.push(1u64 << bit);
        }
        keeps.extend([
            0x1f,
            (1u64 << 38) | (1u64 << 39) | (1u64 << 40),
            (1u64 << 19) | (1u64 << 21),
            u64::MAX,
            0x1234_5678_9abc_def0,
            0x8000_0000_0000_0001,
            0x0000_0000_ffff_ffff,
        ]);
        for keep in keeps {
            let start = own_sets();
            // SAFETY: the child runs only syscalls, signals completion
            // through the pipe, then sleeps until killed.
            let mut pipe = [0; 2];
            assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
            let child = unsafe { libc::fork() };
            assert!(child >= 0, "fork failed");
            if child == 0 {
                unsafe {
                    libc::close(pipe[0]);
                    if crate::caps::drop_to_keep(keep).is_err() {
                        libc::_exit(41);
                    }
                    let byte = [1u8];
                    assert_eq!(libc::write(pipe[1], byte.as_ptr().cast(), 1), 1);
                    loop {
                        libc::pause();
                    }
                }
            }
            unsafe { libc::close(pipe[1]) };
            // Bounded wait for the child's completion byte (5s): a missing
            // byte is a loud environment failure, never silent data.
            let mut pfd = libc::pollfd {
                fd: pipe[0],
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pfd, 1, 5000) };
            assert!(ready > 0, "drop child signals completion");
            let mut byte = [0u8; 1];
            let done = unsafe { libc::read(pipe[0], byte.as_mut_ptr().cast(), 1) };
            unsafe { libc::close(pipe[0]) };
            assert_eq!(done, 1, "drop child did not error (no EOF)");
            let end = read_sets(child as u32).expect("child status reads after drop");
            unsafe {
                libc::kill(child, libc::SIGKILL);
            }
            let mut status = 0;
            unsafe {
                libc::waitpid(child, &mut status, 0);
            }
            let degraded =
                ((start.0 | start.1 | start.2 | start.3) == 0) as u8;
            writeln!(
                out,
                "DROP keep={keep} start={},{},{},{} => end={},{},{},{} degraded={degraded}",
                start.0, start.1, start.2, start.3, end.0, end.1, end.2, end.3,
            )
            .unwrap();
        }

        // In-tree capget reads against the kernel file at the same instant.
        for _ in 0..5 {
            let sets = crate::caps::read_sets_via_capget().expect("capget succeeds");
            let proc = read_sets(std::process::id())
                .expect("own status parses")
                .0;
            writeln!(
                out,
                "READ => eff={} prm={} inh={} proc={}",
                sets.effective, sets.permitted, sets.inheritable, proc,
            )
            .unwrap();
        }
        out.flush().unwrap();
    }

    // -- user namespace verdicts -----------------------------------------
    {
        let mut out = std::fs::File::create(dir.join("userns.txt")).unwrap();
        header(&mut out, "USERNS link=<bytes> parsed=<u64|none> escaped=<bytes> => verdict=<bytes> bool=<true|false|none> | UNREADABLE errno=<i32> => verdict=<bytes> | OBSERVER link=<bytes> parsed=<u64|none> escaped=<bytes> => obs1=<bytes> obs2=<bytes> sameptr=<0|1> ininit=<true|false|none>");

        fn opt_bool(value: Option<bool>) -> &'static str {
            match value {
                Some(true) => "true",
                Some(false) => "false",
                None => "none",
            }
        }

        fn opt_u64(value: Option<u64>) -> String {
            value.map(|v| v.to_string()).unwrap_or_else(|| "none".to_string())
        }

        // Fixed battery: in-tree unit vectors, grammar edges, hostile
        // controls (escape non-identity), unicode digits.
        for link in [
            "user:[4026531837]",
            "user:[4026532001]",
            "pid:[4026531837]",
            "",
            "user:",
            "user:[]",
            "user:[x]",
            "user:[+1]",
            "user:[ 1]",
            "user:[1] ",
            " user:[1]",
            "USER:[4026531837]",
            "user:[4026531837]extra",
            "user:[18446744073709551615]",
            "user:[18446744073709551616]",
            "user:[0001]",
            "user:[4026531837]\n",
            "ipc:[4026531837]",
            "a\u{0}b",
            "a\nb",
            "a\tb",
            "a\x7fb",
            "a\u{9b}b",
            "a\u{85}b",
            "a\u{1b}[2Jb",
            "user:[1\u{0}]",
            "\"quoted\"",
            "back\\slash",
            "user:[\u{1}]",
            "user:[١٢٣]",
        ] {
            let parsed = crate::userns::parse_user_ns_link(link);
            let escaped = crate::render::escape_controls(link);
            let verdict = crate::userns::classify(Ok(link.to_string()));
            writeln!(
                out,
                "USERNS link={} parsed={} escaped={} => verdict={} bool={}",
                bytes_debug(link.as_bytes()),
                opt_u64(parsed),
                bytes_debug(escaped.as_bytes()),
                bytes_debug(format!("{verdict:?}").as_bytes()),
                opt_bool(verdict.as_bool()),
            )
            .unwrap();
        }
        for errno in [libc::EACCES, libc::ENOENT, libc::EPERM, libc::ELOOP] {
            let verdict =
                crate::userns::classify(Err(std::io::Error::from_raw_os_error(errno)));
            writeln!(
                out,
                "UNREADABLE errno={errno} => verdict={}",
                bytes_debug(format!("{verdict:?}").as_bytes()),
            )
            .unwrap();
        }
        // The live singleton: stability across two reads plus the query.
        // (The link read below is stdlib, like the caps `/proc` reads:
        // the in-tree read is private, and the link is kernel data, not
        // in-tree logic. The verdicts compared are in-tree values.)
        {
            let link = std::fs::read_link("/proc/self/ns/user")
                .map(|link| link.to_string_lossy().into_owned())
                .expect("own link reads");
            let parsed = crate::userns::parse_user_ns_link(&link);
            let escaped = crate::render::escape_controls(&link);
            let obs1 = crate::userns::observer();
            let obs2 = crate::userns::observer();
            let same = std::ptr::eq(obs1, obs2) as u8;
            let init = crate::userns::in_init_user_ns();
            writeln!(
                out,
                "OBSERVER link={} parsed={} escaped={} => obs1={} obs2={} sameptr={same} ininit={}",
                bytes_debug(link.as_bytes()),
                opt_u64(parsed),
                bytes_debug(escaped.as_bytes()),
                bytes_debug(format!("{obs1:?}").as_bytes()),
                bytes_debug(format!("{obs2:?}").as_bytes()),
                opt_bool(init),
            )
            .unwrap();
        }
        out.flush().unwrap();
    }
}
HARNESS_EOF

# insert the module (indented exactly like its neighbours)
grep -q "mod hostenv_parity_record" src/lib.rs && {
    echo "FATAL: $HARNESS already wired" >&2
    exit 2
}
# shellcheck disable=SC2016
python3 -I - "$HARNESS" <<'PYEOF'
import sys
path = "src/lib.rs"
src = open(path).read()
anchor = "pub(crate) mod process_access;\n"
assert src.count(anchor) == 1, "lib.rs anchor for recorder wiring not found"
src = src.replace(
    anchor,
    anchor + "#[cfg(test)]\nmod hostenv_parity_record;\n",
    1,
)
open(path, "w").write(src)
PYEOF

# --- run ----------------------------------------------------------------------
# (The caller wraps this script for a build slot; the command below is the
# documented recording command.)
mise exec -- ./scripts/cargo.sh +1.99.1 test -p p11scope --lib hostenv_parity_record -- --nocapture --test-threads=1

# --- revert + verify ------------------------------------------------------------
revert
trap - EXIT
if [ -n "$(git status --porcelain -- src crates tests | grep -v " $LANE/" || true)" ]; then
    echo "FATAL: src/ revert incomplete" >&2
    git status --porcelain -- src crates tests | grep -v " $LANE/" | head -n 10 >&2
    exit 2
fi
if [ -e "$HARNESS" ]; then
    echo "FATAL: harness file left behind" >&2
    exit 2
fi
echo "recorded:"
sha256sum "$DATA"/fd-pure.txt "$DATA"/fd-raise.txt "$DATA"/fd-tick.txt "$DATA"/caps-bits.txt "$DATA"/label.txt "$DATA"/lease.txt "$DATA"/caps-live.txt "$DATA"/userns.txt
wc -l "$DATA"/fd-pure.txt "$DATA"/fd-raise.txt "$DATA"/fd-tick.txt "$DATA"/caps-bits.txt "$DATA"/label.txt "$DATA"/lease.txt "$DATA"/caps-live.txt "$DATA"/userns.txt | tail -n 1

if [ "$TWICE" = 1 ]; then
    echo "re-recording for determinism check..."
    tmpdir=$(mktemp -d)
    cp "$DATA"/*.txt "$tmpdir"/
    # second pass (re-exec without --twice, same lane mode)
    if [ "$LANE_BASE" = 1 ]; then
        sh "$SCRIPT" --lane-base
    else
        sh "$SCRIPT"
    fi
    for f in fd-pure.txt fd-raise.txt fd-tick.txt caps-bits.txt label.txt lease.txt caps-live.txt userns.txt; do
        cmp -s "$tmpdir/$f" "$DATA/$f" || { echo "FATAL: non-deterministic $f" >&2; exit 2; }
    done
    rm -rf "$tmpdir"
    echo "determinism: byte-identical re-recording"
fi
