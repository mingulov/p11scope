//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-procfs/src/mountinfo.rs
use super::*;

const ROW: &str = "23 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
const OVERLAY: &str = "42 23 0:38 / /mnt/ovl rw,relatime - overlay overlay rw,relatime,lowerdir=/lo/a:/lo/b,upperdir=/up/upper,workdir=/wk/work\n";

#[test]
fn unescape_shapes_agree_on_kernel_escapes() {
    for (escaped, plain) in [
        ("a\\040b", "a b"),
        ("a\\011b", "a\tb"),
        ("a\\012b", "a\nb"),
        ("a\\134b", "a\\b"),
        ("/plain/path", "/plain/path"),
    ] {
        assert_eq!(unescape_field(escaped), plain);
        assert_eq!(unescape_octal(escaped), PathBuf::from(plain));
    }
    // Only the octal shape decodes triplets the kernel never emits.
    assert_eq!(unescape_field("\\055"), "\\055");
    assert_eq!(unescape_octal("\\055"), PathBuf::from("-"));
    // A backslash without three trailing digits stays literal in both.
    assert_eq!(unescape_field("a\\1b"), "a\\1b");
    assert_eq!(unescape_octal("a\\1b"), PathBuf::from("a\\1b"));
}

#[test]
fn super_options_needs_the_exact_post_separator_shape() {
    let table = "20 1 8:1 / / rw - ext4 /dev/sda rw\n21 1 8:2 / /data rw - ext4 /dev/sdb ro\n";
    assert_eq!(mount_super_options(table, 21), Some("ro"));
    assert_eq!(mount_super_options(table, 99), None);
    // Finding F1 (in-tree latent panic, kept for parity): the
    // `(len == 3).then_some(after[2])` shape indexes eagerly, so a
    // mount-id-matching row with fewer than 3 post-separator fields
    // panics instead of failing the row closed. Kernel tables always
    // carry 3; the switch-over lane rules on `then` vs `then_some`.
    let short = std::panic::catch_unwind(|| {
        mount_super_options("21 1 8:2 / /data rw - ext4 /dev/sdb\n", 21)
    });
    assert!(short.is_err());
    // A row with MORE than 3 post-separator fields fails closed
    // (no panic: the index exists, the shape refuses).
    assert_eq!(
        mount_super_options("21 1 8:2 / /data rw - ext4 /dev/sdb ro,nosuid extra\n", 21),
        None
    );
    assert_eq!(
        mount_super_options_for_tmpfs_device(
            "30 1 0:26 / /run rw - tmpfs tmpfs rw,nosuid\n",
            0,
            26
        ),
        Some("rw,nosuid")
    );
    assert_eq!(
        mount_super_options_for_tmpfs_device("30 1 0:26 / /run rw - ext4 /dev/x rw\n", 0, 26),
        None
    );
}

#[test]
fn identity_pair_parses_mount_id_and_device() {
    assert_eq!(
        mount_identity_pair("23", "8:1"),
        Some(MountIdDev {
            mount_id: 23,
            dev_major: 8,
            dev_minor: 1,
        })
    );
    assert_eq!(mount_identity_pair("xx", "8:1"), None);
    assert_eq!(mount_identity_pair("23", "8"), None);
    assert_eq!(mount_identity_pair("23", "x:1"), None);
}

#[test]
fn overlay_candidates_resolve_both_layers() {
    let merged = Path::new("/mnt/ovl/sub/file");
    let lowers = lower_candidates_from_mountinfo(OVERLAY, merged);
    assert_eq!(
        lowers,
        vec![
            PathBuf::from("/lo/a/sub/file"),
            PathBuf::from("/lo/b/sub/file"),
        ]
    );
    assert_eq!(
        upper_candidate_from_mountinfo(OVERLAY, merged),
        Some(PathBuf::from("/up/upper/sub/file"))
    );
    // A datadir layer refuses the whole stack.
    let datadir = OVERLAY.replace("lowerdir=", "datadir=/d,lowerdir=");
    assert!(lower_candidates_from_mountinfo(&datadir, merged).is_empty());
    // An escaping remainder refuses.
    assert!(lower_candidates_from_mountinfo(OVERLAY, Path::new("/mnt/ovl/../x")).is_empty());
    assert!(lower_candidates_from_mountinfo(ROW, merged).is_empty());
    // A repeated layer joins once (dedup, not two candidates).
    // Kill check: pushing without the known-check duplicates it.
    let dup = OVERLAY.replace("/lo/a:/lo/b", "/lo/a:/lo/a");
    assert_eq!(
        lower_candidates_from_mountinfo(&dup, merged),
        vec![PathBuf::from("/lo/a/sub/file")]
    );
    // An over-mount at the same mountpoint resolves to the later row.
    // Kill check: keeping the first row on ties answers the old stack.
    let over = format!("{OVERLAY}{OVERLAY}");
    assert_eq!(
        lower_candidates_from_mountinfo(&over, merged),
        lower_candidates_from_mountinfo(OVERLAY, merged)
    );
    let other = "42 23 0:38 / /mnt/ovl rw - overlay overlay rw,lowerdir=/zz,upperdir=/uu\n";
    assert_eq!(
        lower_candidates_from_mountinfo(&format!("{OVERLAY}{other}"), merged),
        vec![PathBuf::from("/zz/sub/file")]
    );
}

#[test]
fn one_shot_read_completes_a_small_table() {
    let mut budget = UnboundedMountTableBudget::default();
    let text = read_mountinfo(ROW.as_bytes(), &mut budget).unwrap();
    assert_eq!(text, ROW);
    assert!(
        read_mountinfo_with(
            ROW.as_bytes(),
            &mut budget,
            8,
            |_: &mut UnboundedMountTableBudget| None,
        )
        .is_ok()
    );
}

#[test]
fn resumable_read_parks_at_the_leg_and_completes_next_pass() {
    struct Leg {
        leg: u64,
    }
    impl MountTableBudget for Leg {
        fn spend(&mut self, _units: u64) -> Result<(), &'static str> {
            Ok(())
        }
        fn stopped_reason(&self) -> Option<&'static str> {
            None
        }
        fn record_io(&mut self, _bytes: usize) {}
        fn remaining_window_io(&self) -> u64 {
            u64::MAX
        }
        fn per_object_bytes(&self) -> u64 {
            self.leg
        }
        fn note_io_stop(&mut self) {}
    }
    // Two passes over one reader: the first parks at a 4-byte leg,
    // the second (with a full leg) completes the same table.
    let table = ROW.repeat(4);
    let mut first = Leg { leg: 4 };
    let mut progress = MountinfoProgress::default();
    let mut reader = table.as_bytes();
    let step = read_mountinfo_resumable_with(&mut reader, &mut first, 64, |_| None, &mut progress)
        .unwrap();
    assert_eq!(step, MountinfoStep::LegReached);
    assert!(progress.bytes_read() > 0);
    let mut second = Leg { leg: u64::MAX };
    let step = read_mountinfo_resumable_with(&mut reader, &mut second, 64, |_| None, &mut progress)
        .unwrap();
    assert_eq!(step, MountinfoStep::Complete(table));
}

#[test]
fn invalid_bytes_refuse_at_their_position() {
    let mut budget = UnboundedMountTableBudget::default();
    let mut table = ROW.as_bytes().to_vec();
    table[5] = 0xFF;
    let error = read_mountinfo(&table[..], &mut budget).unwrap_err();
    assert!(matches!(error, MountReadError::InvalidUtf8 { byte: 5 }));
    assert!(error.to_string().contains("byte 5"));
    let incomplete = &[0xE2, 0x82][..];
    assert!(matches!(
        read_mountinfo(incomplete, &mut budget).unwrap_err(),
        MountReadError::IncompleteUtf8
    ));
}

#[test]
fn byte_ceiling_fires_past_64mib() {
    // Just under the entry ceiling (1M rows) but past the byte cap:
    // ~70 MiB of valid rows refuse with ByteCeiling, not EntryCeiling.
    let row = format!("{:>68}\n", "23 1 8:1 / /m rw - ext4 /d rw");
    assert!(row.len() > 64);
    let table = row.repeat(1_000_000);
    assert!(table.len() as u64 > MAX_MOUNTINFO_BYTES);
    let mut budget = UnboundedMountTableBudget::default();
    let error = read_mountinfo_with(table.as_bytes(), &mut budget, 1 << 20, |_| None).unwrap_err();
    assert!(matches!(error, MountReadError::ByteCeiling), "{error}");
}

#[test]
fn entry_ceiling_fires_past_1m_rows() {
    let table = "1 0 8:1 / / rw - ext4 /d rw\n".repeat(MAX_MOUNTINFO_ENTRIES + 64);
    let mut budget = UnboundedMountTableBudget::default();
    let error = read_mountinfo_with(table.as_bytes(), &mut budget, 1 << 20, |_| None).unwrap_err();
    assert!(matches!(error, MountReadError::EntryCeiling), "{error}");
}

#[test]
fn resume_across_a_split_multibyte_sequence() {
    // A 2-byte char whose lead lands exactly on the 8 KiB byte-stride
    // edge, with a budget that pays the chunk read but refuses the
    // boundary byte-stride spend: the pass parks with the cursor
    // before the continuation byte and the validator committed
    // through the lead only (probe-before-commit). The resume then
    // re-validates the continuation from the right state and the
    // table completes. Kill check: committing the probe before the
    // stride checks parks the validator ahead of the cursor, and the
    // resume refuses the continuation as a bad lead.
    let mut table = vec![b'x'; MOUNTINFO_BYTE_STRIDE - 1];
    table.extend_from_slice("é\ntail\n".as_bytes());
    struct Exact {
        units: u64,
    }
    impl MountTableBudget for Exact {
        fn spend(&mut self, units: u64) -> Result<(), &'static str> {
            if units > self.units {
                return Err(MOUNTINFO_WORK_STOP);
            }
            self.units -= units;
            Ok(())
        }
        fn stopped_reason(&self) -> Option<&'static str> {
            None
        }
        fn record_io(&mut self, _bytes: usize) {}
        fn remaining_window_io(&self) -> u64 {
            u64::MAX
        }
        fn per_object_bytes(&self) -> u64 {
            u64::MAX
        }
        fn note_io_stop(&mut self) {}
    }
    let mut progress = MountinfoProgress::default();
    let mut reader = table.as_slice();
    let mut first = Exact { units: 1 };
    let step = read_mountinfo_resumable_with(
        &mut reader,
        &mut first,
        table.len(),
        |_: &mut Exact| None,
        &mut progress,
    )
    .unwrap();
    assert!(
        matches!(step, MountinfoStep::Stopped(_)),
        "expected a parked mid-sequence stop, got {step:?}"
    );
    let mut second = Exact { units: u64::MAX };
    let step = read_mountinfo_resumable_with(
        &mut reader,
        &mut second,
        table.len(),
        |_: &mut Exact| None,
        &mut progress,
    )
    .unwrap();
    assert_eq!(
        step,
        MountinfoStep::Complete(String::from_utf8(table).unwrap())
    );
}

#[test]
fn byte_stride_spends_land_on_exact_edges() {
    // A counting budget pins the exact spend sequence: one spend per
    // chunk read (including the EOF probe), one byte-stride spend
    // per 8 KiB boundary crossed, one trailing-partial spend, plus
    // the segment-edge boundary spend when a segment ends exactly on
    // the edge. Kill checks: skipping the edge spend, or dropping
    // the drain boundary spend.
    struct Counting {
        spends: Vec<u64>,
    }
    impl MountTableBudget for Counting {
        fn spend(&mut self, units: u64) -> Result<(), &'static str> {
            self.spends.push(units);
            Ok(())
        }
        fn stopped_reason(&self) -> Option<&'static str> {
            None
        }
        fn record_io(&mut self, _bytes: usize) {}
        fn remaining_window_io(&self) -> u64 {
            u64::MAX
        }
        fn per_object_bytes(&self) -> u64 {
            u64::MAX
        }
        fn note_io_stop(&mut self) {}
    }
    // 8193 content bytes, no newline until the end: the scan crosses
    // exactly one byte-stride boundary (at committed byte 8192).
    let table = vec![b'y'; MOUNTINFO_BYTE_STRIDE + 1];
    let mut budget = Counting { spends: Vec::new() };
    let mut progress = MountinfoProgress::default();
    let step = read_mountinfo_resumable_with(
        &table[..],
        &mut budget,
        table.len(),
        |_: &mut Counting| None,
        &mut progress,
    )
    .unwrap();
    assert!(matches!(step, MountinfoStep::Complete(_)));
    assert_eq!(
        budget.spends,
        vec![1, 1, 1, 1],
        "read + stride + trailing + eof probe"
    );
    // Exactly one stride, ending on the edge: the drain still pays
    // the boundary byte stride on top of the trailing line.
    let table = vec![b'z'; MOUNTINFO_BYTE_STRIDE];
    let mut budget = Counting { spends: Vec::new() };
    let mut progress = MountinfoProgress::default();
    let step = read_mountinfo_resumable_with(
        &table[..],
        &mut budget,
        table.len(),
        |_: &mut Counting| None,
        &mut progress,
    )
    .unwrap();
    assert!(matches!(step, MountinfoStep::Complete(_)));
    assert_eq!(
        budget.spends,
        vec![1, 1, 1, 1],
        "read + trailing + edge boundary + eof probe"
    );
}

#[test]
fn only_healable_stops_park() {
    assert!(mountinfo_stop_parks(MOUNTINFO_DEADLINE_STOP));
    assert!(mountinfo_stop_parks(MOUNTINFO_IO_STOP));
    assert!(mountinfo_stop_parks(MOUNTINFO_WORK_STOP));
    assert!(!mountinfo_stop_parks(
        "cgroup collection stopped or shared work allowance exhausted"
    ));
    assert!(!mountinfo_stop_parks(""));
}

#[test]
fn utf8_validator_matches_str() {
    // Every overlong, surrogate and out-of-range lead refuses like str.
    for bytes in [
        &b"\xc0\x80"[..],
        b"\xed\xa0\x80",
        b"\xf4\x90\x80\x80",
        b"\xff",
    ] {
        let mut validator = MountinfoUtf8::default();
        let mut ok = true;
        for byte in bytes {
            ok &= validator.next(*byte);
        }
        assert!(!ok || !validator.complete(), "{bytes:?}");
        assert!(std::str::from_utf8(bytes).is_err());
    }
    for bytes in ["plain", "caf\u{e9}", "\u{1f600}"] {
        let mut validator = MountinfoUtf8::default();
        assert!(bytes.bytes().all(|byte| validator.next(byte)));
        assert!(validator.complete());
    }
}

/// A drain stopped inside its remainder strides folds the paid
/// charges and every scanned newline, parks the uncharged remainder
/// and the byte meter untouched, and reports the stop: seventy
/// counted lines under a 64 ceiling pay one stride and owe six.
#[test]
fn drain_folds_paid_charges_when_its_strides_stop() {
    struct Ceiling(u64);
    impl MountTableBudget for Ceiling {
        fn spend(&mut self, units: u64) -> Result<(), &'static str> {
            self.0 = self.0.checked_sub(units).ok_or(MOUNTINFO_WORK_STOP)?;
            Ok(())
        }
        fn stopped_reason(&self) -> Option<&'static str> {
            None
        }
        fn record_io(&mut self, _bytes: usize) {}
        fn remaining_window_io(&self) -> u64 {
            u64::MAX
        }
        fn per_object_bytes(&self) -> u64 {
            u64::MAX
        }
        fn note_io_stop(&mut self) {}
    }

    let mut progress = MountinfoProgress {
        table: b"a\n".to_vec(),
        scanned: 2,
        pending_lines: 70,
        byte_stride_used: 8000,
        chunk_newlines: 70,
        ..MountinfoProgress::default()
    };
    let outcome = super::pass::drain_mountinfo_segment(
        &mut progress,
        &mut Ceiling(64),
        &|reason: &'static str| Ok(MountinfoStep::Stopped(MountStopReason(reason))),
        MountinfoBound::Resumable,
        u64::MAX,
        0,
        MAX_MOUNTINFO_BYTES,
    );
    let std::ops::ControlFlow::Break(Ok(step)) = outcome else {
        panic!("the spent ceiling parks the drain");
    };
    assert_eq!(
        step,
        MountinfoStep::Stopped(MountStopReason(MOUNTINFO_WORK_STOP))
    );
    assert_eq!(progress.line_meters(), (70, 64, 6, 0, 0));
    assert_eq!(progress.scan_position(), (2, 2, 8000));
}

#[test]
fn one_call_read_polls_the_budget_deadline() {
    struct Expired(UnboundedMountTableBudget);
    impl MountTableBudget for Expired {
        fn spend(&mut self, units: u64) -> Result<(), &'static str> {
            self.0.spend(units)
        }
        fn stopped_reason(&self) -> Option<&'static str> {
            None
        }
        fn record_io(&mut self, bytes: usize) {
            self.0.record_io(bytes);
        }
        fn remaining_window_io(&self) -> u64 {
            u64::MAX
        }
        fn per_object_bytes(&self) -> u64 {
            MAX_MOUNTINFO_BYTES
        }
        fn note_io_stop(&mut self) {}
        fn check_deadline(&mut self) -> Option<&'static str> {
            Some(MOUNTINFO_DEADLINE_STOP)
        }
    }

    let mut budget = Expired(UnboundedMountTableBudget::default());
    let error = read_mountinfo(&b"1 0 8:1 / / rw\n"[..], &mut budget).unwrap_err();
    assert!(
        matches!(
            error,
            MountReadError::Stopped(MountStopReason(MOUNTINFO_DEADLINE_STOP))
        ),
        "{error}"
    );
}

#[test]
fn rows_keep_raw_bytes_and_skip_short_lines() {
    let table = b"30 22 0:5 / /m\xff rw shared:5 - proc proc rw,hidepid=2\n\
                  31 22 8:1 / /d rw - ext4\n\
                  32 22 8:1 - ext4 dev rw\n\
                  33 22 8:1 / /x rw\n";
    let rows: Vec<_> = rows(table).collect();
    assert_eq!(
        rows,
        [
            MountRow {
                mount_id: b"30",
                device: b"0:5",
                mount_point: b"/m\xff",
                fstype: b"proc",
                super_options: Some(b"rw,hidepid=2"),
            },
            MountRow {
                mount_id: b"31",
                device: b"8:1",
                mount_point: b"/d",
                fstype: b"ext4",
                super_options: None,
            },
        ]
    );
}
