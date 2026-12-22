//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: the new `dev` module against the in-tree logic on
//! the same inputs. Three oracles agree on every input:
//!
//! - the frozen copies in `mod oracle` below (verbatim copies of the
//!   in-tree items at base `810cadbdb`, pinned by `MIRRORS.toml`: any
//!   later fix to the old item turns the mirror check red until the copy
//!   and the crate follow);
//! - the live in-tree functions where reachable (`p11scope_manifest`
//!   for the kernel conversions, `libc` directly for the exact
//!   operations the private `stat_dev_pair` performs);
//! - recorded constants reproducing the in-tree unit tests' pinned
//!   values (the twin table, the `(1, 44)` trap, the `(0, 35)`
//!   coincidence).
//!
//! The one in-tree spelling that is NOT ported,
//! `elf_needed.rs:706`'s masked-minor encode, is pinned exactly
//! (agree/diverge by the high-bit escape rule), pinning its SHAPE row
//! in CALLERS.md.
//!
//! The `makedev` direction has no named in-tree item, so it is pinned
//! by a fragment row (`MIRRORS.fragments.toml`): the frozen text of
//! the `key_is_identity` narrowing-plus-`makedev` arms. The checker
//! proves the frozen text equals the old lines; the test below proves
//! the frozen text is still the reviewed arms (narrow major, narrow
//! minor, `makedev(major, minor)` in that order). An in-tree edit
//! reds the checker until the fragment is refreshed, and the refresh
//! reds the test until a human reviews the new arms against the crate.

use scopekit_identity::DevError;
use scopekit_identity::dev::{KernelDev, MapsDev, StatDev};

/// Frozen copies of the four ported in-tree items (see `MIRRORS.toml`).
/// Verbatim: token-identical to the old items ignoring visibility,
/// comments and whitespace. Do not "improve" these; a red mirror check
/// refreshes them from the old file, which then reds the tests below
/// until the crate follows.
mod oracle {
    /// Copy of `Device` (`crates/shared/scopekit-procfs/src/maps.rs`): the shape
    /// the frozen conversions below construct. Not itself a mirror row
    /// (the crate's `MapsDev` is the new shape, not a port).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Device {
        pub major: u64,
        pub minor: u64,
    }

    impl Device {
        /// Copy of `Device::from_kdev` (`crates/shared/scopekit-procfs/src/maps.rs`).
        pub fn from_kdev(dev: u64) -> Self {
            Self {
                major: (dev >> 20) & 0xfff,
                minor: dev & 0xfffff,
            }
        }

        /// Copy of `Device::to_kdev` (`crates/shared/scopekit-procfs/src/maps.rs`).
        pub fn to_kdev(self) -> u64 {
            (self.major << 20) | self.minor
        }
    }

    /// Copy of `stat_dev_pair` (`src/discovery/identity/file_proofs_identity.rs:91`).
    pub fn stat_dev_pair(st_dev: u64) -> Device {
        Device {
            major: u64::from(libc::major(st_dev)),
            minor: u64::from(libc::minor(st_dev)),
        }
    }

    /// Copy of `kernel_dev` (`src/discovery/member_stop.rs:407`).
    pub fn kernel_dev(major: u64, minor: u64) -> u64 {
        (major << 20) | minor
    }
}

/// The `makedev` direction exactly as `key_is_identity`
/// (`src/discovery/identity/file_proofs_keys.rs:168-174`) computes it:
/// fallible `u32` narrowing, then `libc::makedev`. The live `libc`
/// operations are the behavioral oracle; the frozen text of the arms
/// (see the fragment test below) pins their exact in-tree shape.
fn key_bridge_encode(major: u64, minor: u64) -> Option<u64> {
    let (Ok(major), Ok(minor)) = (u32::try_from(major), u32::try_from(minor)) else {
        return None;
    };
    Some(libc::makedev(major, minor))
}

/// Deterministic 64-bit generator (fixed seed; no dependency).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }
}

/// Structured edge words: zero, the layout coincidence, the kernel
/// field edges (major 4095/4096, minor 2^20-1/2^20), bit 32 (above
/// the kernel word), the `st_dev` minor-255/256 edge, and all-ones.
fn edge_words() -> Vec<u64> {
    let mut words = vec![
        0,
        1,
        35,
        255,
        256,
        300,
        (8 << 20) | 1,
        (0xfff << 20) | 0xfffff,
        (0x1000 << 20) | 0xfffff,
        (0xfff << 20) | 0x10_0000,
        0x1_0000_0000,
        0x1_0000_0001,
        u64::from(u32::MAX),
        u64::MAX,
    ];
    for (major, minor) in [(0u32, 66u32), (0, 300), (259, 7), (300, 5)] {
        words.push(libc::makedev(major, minor));
    }
    words.sort();
    words.dedup();
    words
}

/// Structured edge pairs: the twin table, the trap values, field
/// edges on both layouts, and the `u32` boundary for `to_stat`.
fn edge_pairs() -> Vec<(u64, u64)> {
    let mut pairs = vec![
        (8, 1),
        (253, 1),
        (259, 3),
        (7, 0),
        (0, 0x14d),
        (0, 0),
        (0, 35),
        (0, 37),
        (0, 47),
        (0, 255),
        (0, 256),
        (0, 300),
        (1, 44),
        (259, 7),
        (300, 5),
        (0xfff, 0xfffff),
        (0x1000, 0xfffff),
        (0xfff, 0x10_0000),
        (0x1fff, 0x1f_ffff),
        (u64::from(u32::MAX), u64::from(u32::MAX)),
        (u64::from(u32::MAX) + 1, 1),
        (8, u64::MAX),
        (u64::MAX, u64::MAX),
    ];
    pairs.sort();
    pairs.dedup();
    pairs
}

#[test]
fn kernel_decode_matches_frozen_live_and_recorded() {
    // Recorded: the in-tree twin table plus the (1, 44) trap value.
    for (major, minor, raw) in [
        (8u64, 1u64, (8u64 << 20) | 1),
        (253, 1, (253 << 20) | 1),
        (259, 3, (259 << 20) | 3),
        (7, 0, 7 << 20),
        (0, 0x14d, 0x14d),
        (0, 0, 0),
        (1, 44, libc::makedev(0, 300)),
    ] {
        let got = KernelDev::from_word(raw).decode();
        assert_eq!(
            (got.major, got.minor),
            (major, minor),
            "recorded kernel decode of {raw:#x}"
        );
    }
    let live = scopekit_procfs::maps::Device::from_kdev;
    let mut generated: Vec<u64> = edge_words();
    let mut rng = Lcg(0x1234_5678_9abc_def0);
    for _ in 0..50_000 {
        generated.push(rng.next());
    }
    for word in generated {
        let frozen = oracle::Device::from_kdev(word);
        let reference = live(word);
        let got = KernelDev::from_word(word).decode();
        assert_eq!(
            (frozen.major, frozen.minor),
            (reference.major, reference.minor),
            "frozen copy drifted from live in-tree code at {word:#x}"
        );
        assert_eq!(
            (got.major, got.minor),
            (reference.major, reference.minor),
            "crate drifted from in-tree from_kdev at {word:#x}"
        );
    }
}

#[test]
fn kernel_encode_matches_frozen_live_and_kernel_dev() {
    let live = scopekit_procfs::maps::Device::to_kdev;
    let mut generated: Vec<(u64, u64)> = edge_pairs();
    let mut rng = Lcg(0x0fed_cba9_8765_4321);
    for _ in 0..50_000 {
        generated.push((rng.next(), rng.next()));
    }
    for (major, minor) in generated {
        let frozen = oracle::Device { major, minor }.to_kdev();
        let reference = live(scopekit_procfs::maps::Device { major, minor });
        let spelled = oracle::kernel_dev(major, minor);
        let got = MapsDev { major, minor }.to_kernel().word();
        assert_eq!(
            frozen, reference,
            "frozen copy drifted from live in-tree code at {major}:{minor}"
        );
        assert_eq!(
            spelled, reference,
            "in-tree kernel_dev disagrees with to_kdev at {major}:{minor}"
        );
        assert_eq!(
            got, reference,
            "crate drifted from in-tree to_kdev at {major}:{minor}"
        );
    }
}

#[test]
fn stat_decode_matches_frozen_and_libc() {
    let mut generated: Vec<u64> = edge_words();
    let mut rng = Lcg(0x5eed_5eed_5eed_5eed);
    for _ in 0..50_000 {
        generated.push(rng.next());
    }
    for word in generated {
        let frozen = oracle::stat_dev_pair(word);
        let (major, minor) = (libc::major(word), libc::minor(word));
        let got = StatDev::from_word(word).decode();
        assert_eq!(
            (frozen.major, frozen.minor),
            (u64::from(major), u64::from(minor)),
            "frozen copy drifted from the in-tree operations at {word:#x}"
        );
        assert_eq!(
            (got.major, got.minor),
            (u64::from(major), u64::from(minor)),
            "crate drifted from in-tree stat_dev_pair at {word:#x}"
        );
    }
}

#[test]
fn stat_encode_matches_the_bridge_operations() {
    // Recorded: the coincidence the guards pin.
    assert_eq!(libc::makedev(0, 35), 35);
    let mut generated: Vec<(u64, u64)> = edge_pairs();
    let mut rng = Lcg(0xabad_1dea_abad_1dea);
    for _ in 0..50_000 {
        generated.push((rng.next(), rng.next()));
    }
    for (major, minor) in generated {
        let expected = key_bridge_encode(major, minor);
        match (MapsDev { major, minor }).to_stat() {
            Ok(word) => assert_eq!(
                Some(word.word()),
                expected,
                "crate encodes what the bridge refuses at {major}:{minor}"
            ),
            Err(error) => {
                assert_eq!(
                    expected, None,
                    "crate refuses what the bridge encodes at {major}:{minor}: {error}"
                );
                assert_eq!(
                    error,
                    if u32::try_from(major).is_err() {
                        DevError::MajorOutOfRange { value: major }
                    } else {
                        DevError::MinorOutOfRange { value: minor }
                    },
                    "refusal names the wrong component at {major}:{minor}"
                );
            }
        }
    }
}

/// The one spelling the crate does NOT match, pinned exactly:
/// `elf_needed.rs:706` masks the minor to 20 bits, while `to_kdev`
/// (and the crate) carries it. Inside the kernel range both always
/// agree; past it they differ exactly when the minor's above-20 bits
/// land outside the major's shifted bits (at e.g. `4095:0x100000`
/// the major already covers bit 20, so masking is a no-op there).
/// Both past-range classes must occur, or the pin is vacuous.
#[test]
fn masked_minor_spelling_diverges_only_past_20_bits() {
    fn masked(major: u64, minor: u64) -> u64 {
        (major << 20) | (minor & 0xfffff)
    }
    let mut agreed_past_range = 0u32;
    let mut diverged_past_range = 0u32;
    for (major, minor) in edge_pairs() {
        let got = MapsDev { major, minor }.to_kernel().word();
        let want = masked(major, minor);
        let escapes = (minor & !0xfffff) & !(major << 20) != 0;
        if escapes {
            diverged_past_range += 1;
            assert_ne!(
                got, want,
                "spelling must diverge when high minor bits escape at {major}:{minor}"
            );
        } else {
            agreed_past_range += u32::from(minor >= 0x10_0000);
            assert_eq!(
                got, want,
                "spelling must agree when high minor bits are covered at {major}:{minor}"
            );
        }
    }
    assert!(
        agreed_past_range > 0 && diverged_past_range > 0,
        "both past-range classes must occur (agreed {agreed_past_range}, diverged {diverged_past_range})"
    );
}

/// The frozen bridge fragment is still the reviewed arms: narrow the
/// major, narrow the minor, `makedev(major, minor)` in that order,
/// refusing on either failure. The checker (`check_fragments`) proves
/// this frozen text equals the in-tree lines; this test proves the
/// frozen text is what `key_bridge_encode` above replicates. A
/// swapped-argument (or reordered, or reworded) refresh fails here
/// until a human reviews the new arms against the crate.
#[test]
fn frozen_bridge_fragment_matches_reviewed_arms() {
    const EXPECTED: &str = "        let (Ok(major), Ok(minor)) = (\n            u32::try_from(key.device.major),\n            u32::try_from(key.device.minor),\n        ) else {\n            return false;\n        };\n        let device = libc::makedev(major, minor);\n";
    assert_eq!(
        include_str!("fragments/key_is_identity_makedev.txt"),
        EXPECTED,
        "the frozen bridge fragment changed; review the new arms against key_bridge_encode"
    );
}
