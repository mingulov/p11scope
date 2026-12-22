//! SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Imported `/proc` fixtures: scopebase maps snapshots drive the
//! self-mapping probe's maps reader, asserting scopebase's expected
//! keys and refusals.
//!
//! Provenance: `github.com/mingulov/scopebase` commit
//! `06989968b3574186718eadccee51fb2f970e8033` (Apache-2.0),
//! `crates/scopebase-linux/tests/fixtures/procfs/` (`maps_valid.bin`,
//! `maps_invalid.bin`, `maps_a3_valid.bin`, `maps_a3_invalid.bin`,
//! `expected.json`). The bytes below are embedded verbatim (see
//! `fixtures/scopebase/PROVENANCE.md` for upstream hashes); the
//! expected keys are transcribed from `expected.json`. The
//! `mountinfo` fixtures belong to lane X3 (mount) and are not
//! imported here. The reader is an address query, not a snapshot
//! parser, so scopebase's snapshot-level refusals arrive as
//! query-level `None` — same fail-closed direction, adapted
//! granularity. Path bytes are never decoded (the design's
//! octal-decode idea stays unported: the ported behavior keys on
//! `(dev, ino)` only).

use scopekit_heldfile::UnboundedProbeBudget;
use scopekit_identity::file::keys::MapsFileKey;
use scopekit_identity::file::probe::read_self_maps_key_for_reader;

/// `maps_valid.bin` (207 bytes): six rows, mixed devices, an
/// anonymous row, a `[stack]` row, and a row whose path carries a
/// `0xff` byte, a literal backslash octal-looking run, and the
/// ` (deleted)` marker.
const MAPS_VALID: &[u8] = b"1000-1800 r-xp 20 0b:02 91 /alpha\n1800-2400 rw-p 40 0b:02 91 /alpha\n2400-2800 r--s 60 0b:02 91 /alpha\n3000-3100 r-xp 0 00:00 0\n4000-4100 r-xp 0 00:00 0 [stack]\n5000-5100 r-xp 0 0a:ff 42 /raw-\xff\x5c012 (deleted)\n";

/// `maps_invalid.bin` (161 bytes): three valid rows, then a
/// `broken-tail` line that refuses the snapshot.
const MAPS_INVALID: &[u8] = b"1200-1600 r-xp 0010 0b:02 91 /fixtures/alpha/one\n1600-1a00 rw-p 0050 0b:03 92 /fixtures/alpha/two\n2100-2500 r--s 0090 0b:04 93 /fixtures/alpha/three\nbroken-tail\n";

/// `maps_a3_valid.bin` (135 bytes): three rows sharing one
/// `(dev, ino)` at increasing offsets.
const MAPS_A3_VALID: &[u8] = b"1000-1800 r--p 0000 0b:02 91 /fixtures/alpha\n1800-2400 r-xp 0800 0b:02 91 /fixtures/alpha\n2400-2800 rw-p 1400 0b:02 91 /fixtures/alpha\n";

/// `maps_a3_invalid.bin` (142 bytes): the a3 rows plus a `broken` line.
const MAPS_A3_INVALID: &[u8] = b"1000-1800 r--p 0000 0b:02 91 /fixtures/alpha\n1800-2400 r-xp 0800 0b:02 91 /fixtures/alpha\n2400-2800 rw-p 1400 0b:02 91 /fixtures/alpha\nbroken\n";

fn query(bytes: &[u8], addr: u64) -> Option<MapsFileKey> {
    let mut budget = UnboundedProbeBudget;
    let mut reader = bytes;
    read_self_maps_key_for_reader(addr, &mut budget, &mut reader)
}

fn triple(key: &MapsFileKey) -> (u64, u64, u64) {
    (key.dev.major, key.dev.minor, key.ino)
}

#[test]
fn scopebase_maps_valid_rows_parse_to_expected_keys() {
    // (probe address, expected (major, minor, ino)); majors are the
    // hex device bytes scopebase records (`0b` = 11, `0a` = 10).
    for (addr, expected) in [
        (0x1000, (11, 2, 91)),
        (0x1800, (11, 2, 91)),
        (0x2400, (11, 2, 91)),
        (0x3000, (0, 0, 0)),
        (0x4000, (0, 0, 0)),
        (0x5000, (10, 255, 42)),
    ] {
        let key = query(MAPS_VALID, addr).unwrap_or_else(|| panic!("addr {addr:#x} must resolve"));
        assert_eq!(triple(&key), expected, "addr {addr:#x}");
    }
    // Between the rows, with no malformed line in the way: unknown.
    assert_eq!(query(MAPS_VALID, 0x9999), None);
}

#[test]
fn scopebase_maps_invalid_rows_parse_until_the_refusal() {
    for (addr, expected) in [
        (0x1200, (11, 2, 91)),
        (0x1600, (11, 3, 92)),
        (0x2100, (11, 4, 93)),
    ] {
        let key =
            query(MAPS_INVALID, addr).unwrap_or_else(|| panic!("addr {addr:#x} must resolve"));
        assert_eq!(triple(&key), expected, "addr {addr:#x}");
    }
    // Past the valid rows the reader meets `broken-tail` and refuses
    // the query instead of skipping it.
    assert_eq!(query(MAPS_INVALID, 0x9999), None);
}

#[test]
fn scopebase_maps_a3_rows_share_one_key() {
    for addr in [0x1000, 0x1800, 0x2400] {
        let key =
            query(MAPS_A3_VALID, addr).unwrap_or_else(|| panic!("addr {addr:#x} must resolve"));
        assert_eq!(triple(&key), (11, 2, 91), "addr {addr:#x}");
    }
    assert_eq!(query(MAPS_A3_VALID, 0x9999), None);
}

#[test]
fn scopebase_maps_a3_invalid_refuses_past_the_valid_rows() {
    let key = query(MAPS_A3_INVALID, 0x1000).expect("first row resolves");
    assert_eq!(triple(&key), (11, 2, 91));
    assert_eq!(query(MAPS_A3_INVALID, 0x9999), None);
}

#[test]
fn scopebase_garbage_path_does_not_break_key_extraction() {
    // Row six of `maps_valid.bin` carries a `0xff` path byte, a
    // literal backslash run and ` (deleted)`; the key still extracts
    // exactly, because paths are never decoded.
    let key = query(MAPS_VALID, 0x5000).expect("garbage-path row resolves");
    assert_eq!(triple(&key), (10, 255, 42));
}
