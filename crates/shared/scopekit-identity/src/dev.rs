//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Device domains: the two number layouts of a file's device, as two
//! types with no equality across them, plus the named conversions from
//! and to the rendered pair ([`Device`], owned by the maps parser).
//!
//! - [`KernelDev`]: the raw kernel `dev_t` word (`s_dev` as the kernel
//!   stores it: 12-bit major at bits 20-31, 20-bit minor). From BPF
//!   records and kernel-side identity. The one decode and encode of
//!   that layout.
//! - [`StatDev`]: the userspace `st_dev` word (fstat; the glibc layout,
//!   the exact inverse of `libc::makedev`). Also the `makedev`
//!   direction of the `key_is_identity` bridge.
//!
//! The two word layouts agree numerically only for major 0 with minor
//! below 256, which is why a `makedev` comparison silently passed on
//! btrfs-shaped devices and failed everywhere else. A conversion in the
//! wrong direction is a device-domain bridge (the btrfs trap); the unit
//! tests pin every trap the in-tree guards pin. On btrfs and overlayfs
//! the domains also name different things (subvolume anonymous device
//! vs filesystem device), so a decoded pair is never an identity proof
//! by itself: that rule lives in the `file` module.

use crate::error::DevError;
use scopekit_procfs::maps::Device;

/// A raw kernel device word: `s_dev` as the kernel stores it
/// (`dev_t`: 12-bit major at bits 20-31, 20-bit minor).
///
/// From BPF records and kernel-side identity (`InstanceFileKey.dev`,
/// `ExeIdentity.dev`, `MemberFileKey.dev`). Opaque: no arithmetic
/// outside this module; decode with [`KernelDev::decode`]. Never pass
/// this to `libc::major`/`libc::minor` (they read the userspace
/// layout); never build it with `libc::makedev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelDev(u64);

/// A userspace `st_dev` word: fstat identity in the glibc layout.
///
/// From `fstat`/`statx` (`metadata.dev()`). Opaque: decode with
/// [`StatDev::decode`]. Never pass this to [`KernelDev::from_word`];
/// never decode it with [`KernelDev::decode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatDev(u64);

impl KernelDev {
    /// Wrap a kernel-recorded device word (BPF records, `s_dev`).
    ///
    /// Infallible: every `u64` is a storable word. Values above the
    /// 32-bit `dev_t` are carried, not refused, like the in-tree
    /// `(u64, u64)` pairs; [`KernelDev::decode`] masks to the
    /// kernel's 12+20 bits.
    pub fn from_word(word: u64) -> Self {
        Self(word)
    }

    /// Encode a rendered pair into the kernel word.
    ///
    /// The one encode: `(major << 20) | minor` with no masks, the exact
    /// inverse of [`KernelDev::decode`] for every pair the kernel's
    /// `new_encode_dev` can hold (major < 4096, minor < 2^20).
    /// Wider pairs are carried through the shift; they do not round-trip.
    pub const fn of_pair(pair: Device) -> Self {
        Self((pair.major << 20) | pair.minor)
    }

    /// The wrapped kernel word, for carriers and record comparisons.
    pub fn word(self) -> u64 {
        self.0
    }

    /// Decode the kernel word into the rendered pair.
    ///
    /// The one decode: 12-bit major at bits 20-31, 20-bit minor, high
    /// bits masked away, giving the pair `/proc/<pid>/maps` renders. The
    /// kernel layout only:
    /// a userspace `st_dev` word must go through [`StatDev::decode`]
    /// instead (past minor 255 the two decoders disagree).
    pub fn decode(self) -> Device {
        Device {
            major: (self.0 >> 20) & 0xfff,
            minor: self.0 & 0xfffff,
        }
    }
}

impl StatDev {
    /// Wrap an fstat device word (the glibc `st_dev` layout).
    pub const fn from_word(word: u64) -> Self {
        Self(word)
    }

    /// Encode a rendered pair into the userspace `st_dev` word.
    ///
    /// Both components must fit `u32` (major checked first), then
    /// `libc::makedev`. This builds a word for same-domain
    /// comparison only; comparing it across domains, or treating the
    /// comparison as an identity proof without the filesystem gate,
    /// is the `file` module's decision, never this function's.
    pub fn of_pair(pair: Device) -> Result<Self, DevError> {
        let major = u32::try_from(pair.major)
            .map_err(|_| DevError::MajorOutOfRange { value: pair.major })?;
        let minor = u32::try_from(pair.minor)
            .map_err(|_| DevError::MinorOutOfRange { value: pair.minor })?;
        Ok(Self(libc::makedev(major, minor)))
    }

    /// The wrapped `st_dev` word, for carriers and record comparisons.
    pub fn word(self) -> u64 {
        self.0
    }

    /// Decode the userspace word into the rendered pair.
    ///
    /// The glibc layout via
    /// `libc::major`/`libc::minor`, the exact inverse of
    /// `libc::makedev`. NEVER [`KernelDev::decode`] here: the
    /// layouts agree only for major 0 with minor below 256.
    pub fn decode(self) -> Device {
        Device {
            major: u64::from(libc::major(self.0)),
            minor: u64::from(libc::minor(self.0)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `stat_dev_pair` unit vectors (`identity.rs`, ported with the
    /// bridge): `makedev` round-trips, including past the raw-layout
    /// coincidence (major 0 minor 256) and past major 255.
    #[test]
    fn stat_words_round_trip_past_both_boundaries() {
        for (major, minor) in [
            (0u32, 66u32),
            (0, 255),
            (0, 256),
            (0, 300),
            (8, 1),
            (259, 7),
            (300, 5),
        ] {
            let word = libc::makedev(major, minor);
            let decoded = StatDev::from_word(word).decode();
            assert_eq!(
                (decoded.major, decoded.minor),
                (u64::from(major), u64::from(minor)),
                "makedev({major}, {minor}) must round-trip, got {decoded:?} from {word:#x}",
            );
            assert_eq!(
                StatDev::of_pair(decoded)
                    .expect("in-range pair encodes")
                    .word(),
                word,
                "the pair must encode back to the same st_dev word",
            );
        }
    }

    /// The trap the `st_dev` bridge exists to close (ported from
    /// `stat_dev_pair_rejects_the_raw_word_decode`): the kernel
    /// decoder misreads a userspace tmpfs word once the minor passes
    /// 255, so the two decoders must never be swapped.
    #[test]
    fn kernel_decode_misreads_userspace_words_past_minor_255() {
        let word = libc::makedev(0, 300);
        let raw = KernelDev::from_word(word).decode();
        assert_eq!(
            (raw.major, raw.minor),
            (1, 44),
            "the kernel decoder misreads makedev(0, 300); the stat bridge must not use it"
        );
        let bridged = StatDev::from_word(word).decode();
        assert_eq!(
            (bridged.major, bridged.minor),
            (0, 300),
            "the stat decoder answers the rendered pair"
        );
    }

    /// The kernel word round-trips on every device family the
    /// observer meets: spinning disk, device-mapper, NVMe, loop, and
    /// a big overlay minor. Each row pins the exact raw word.
    #[test]
    fn kernel_words_round_trip_on_every_device_family() {
        for (major, minor, raw) in [
            (8u64, 1u64, (8u64 << 20) | 1),
            (253u64, 1u64, (253u64 << 20) | 1),
            (259u64, 3u64, (259u64 << 20) | 3),
            (7u64, 0u64, 7u64 << 20),
            (0u64, 0x14du64, 0x14d),
        ] {
            let decoded = KernelDev::from_word(raw).decode();
            assert_eq!((decoded.major, decoded.minor), (major, minor));
            assert_eq!(KernelDev::of_pair(decoded).word(), raw);
            assert_eq!(
                KernelDev::of_pair(Device { major, minor }).word(),
                raw,
                "maps {major:x}:{minor:x} encodes the kernel word"
            );
        }
        assert_eq!(
            KernelDev::from_word(0).decode(),
            Device { major: 0, minor: 0 }
        );
    }

    /// Recorded btrfs pairs (ported from
    /// `device_domains_recorded_btrfs_pairs_differ`): maps and fstat
    /// render different pairs, so the kernel word and the fstat word
    /// differ too, and a domain-mixing comparison fails here.
    #[test]
    fn recorded_btrfs_pairs_differ_across_domains() {
        for (maps_major, maps_minor, fstat_major, fstat_minor) in
            [(0u64, 35u64, 0u32, 37u32), (0, 35, 0, 47)]
        {
            let st_dev = StatDev::from_word(libc::makedev(fstat_major, fstat_minor));
            let decoded = st_dev.decode();
            assert_eq!(
                (decoded.major, decoded.minor),
                (u64::from(fstat_major), u64::from(fstat_minor)),
                "the recorded userspace decode is faithful",
            );
            let maps = Device {
                major: maps_major,
                minor: maps_minor,
            };
            assert_ne!(
                (maps.major, maps.minor),
                (u64::from(fstat_major), u64::from(fstat_minor)),
                "maps and fstat render different pairs on btrfs",
            );
            assert_ne!(
                KernelDev::of_pair(maps).word(),
                st_dev.word(),
                "the kernel word and the fstat word differ across domains",
            );
        }
    }

    /// Why the btrfs trap is silent (ported from
    /// `device_domains_major_zero_layout_coincidence_is_pinned`): on
    /// major-0/minor<256 devices the two layouts agree numerically.
    #[test]
    fn major_zero_layout_coincidence_is_pinned() {
        assert_eq!(
            KernelDev::of_pair(Device {
                major: 0,
                minor: 35
            })
            .word(),
            35
        );
        assert_eq!(
            StatDev::of_pair(Device {
                major: 0,
                minor: 35
            })
            .expect("in-range pair encodes")
            .word(),
            35
        );
        assert_eq!(libc::makedev(0, 35), 35);
    }

    /// Same-shape control on an identity-filesystem device (ported
    /// from `device_domains_ext4_control_agrees_pairs_only`): the
    /// rendered pairs agree, but the raw words still differ, so a
    /// raw-word comparison is wrong even where pairs agree.
    #[test]
    fn ext4_control_agrees_pairs_only() {
        let st_dev = StatDev::from_word(libc::makedev(8, 1));
        let decoded = st_dev.decode();
        assert_eq!((decoded.major, decoded.minor), (8, 1));
        assert_eq!(
            KernelDev::of_pair(Device { major: 8, minor: 1 }).word(),
            (8 << 20) | 1
        );
        assert_ne!(
            KernelDev::of_pair(Device { major: 8, minor: 1 }).word(),
            st_dev.word(),
            "raw words differ even where the pairs agree",
        );
    }

    /// `to_stat` refuses out-of-range components (ported from the
    /// `u32::try_from` arms of `key_is_identity`): major first, then
    /// minor, each naming its value.
    #[test]
    fn stat_encode_refuses_out_of_range_components() {
        assert_eq!(
            StatDev::of_pair(Device {
                major: u64::from(u32::MAX) + 1,
                minor: 1,
            }),
            Err(DevError::MajorOutOfRange {
                value: u64::from(u32::MAX) + 1
            })
        );
        assert_eq!(
            StatDev::of_pair(Device {
                major: 8,
                minor: u64::MAX,
            }),
            Err(DevError::MinorOutOfRange { value: u64::MAX })
        );
        assert_eq!(
            StatDev::of_pair(Device {
                major: u64::MAX,
                minor: u64::MAX,
            }),
            Err(DevError::MajorOutOfRange { value: u64::MAX }),
            "major is checked before minor"
        );
        assert!(
            StatDev::of_pair(Device {
                major: u64::from(u32::MAX),
                minor: u64::from(u32::MAX),
            })
            .is_ok(),
            "the u32 boundary itself encodes"
        );
    }

    /// Wrapping is transparent: `from_word`/`word` carry every `u64`
    /// unchanged, including above the 32-bit `dev_t`.
    #[test]
    fn words_carry_every_u64() {
        for word in [0u64, 1, 35, (8 << 20) | 1, u32::MAX as u64, u64::MAX] {
            assert_eq!(KernelDev::from_word(word).word(), word);
            assert_eq!(StatDev::from_word(word).word(), word);
        }
    }

    /// Kernel decode masks to the kernel's 12+20 bits (ported
    /// the kernel decode's arithmetic): high bits are dropped, never refused.
    #[test]
    fn kernel_decode_masks_to_12_plus_20_bits() {
        assert_eq!(
            KernelDev::from_word(u64::MAX).decode(),
            Device {
                major: 0xfff,
                minor: 0xfffff
            }
        );
        assert_eq!(
            KernelDev::from_word(0x1_0000_0000).decode(),
            Device { major: 0, minor: 0 },
            "bit 32 is above the kernel word and decodes to zero"
        );
    }

    /// Kernel encode carries wide pairs through the shift without
    /// masking (the kernel encode's arithmetic); they do not round-trip.
    #[test]
    fn kernel_encode_carries_wide_pairs_without_round_trip() {
        let wide = Device {
            major: 0x1fff,
            minor: 0x1f_ffff,
        };
        let word = KernelDev::of_pair(wide).word();
        assert_eq!(word, (0x1fff << 20) | 0x1f_ffff);
        assert_ne!(
            KernelDev::from_word(word).decode(),
            wide,
            "a wide pair does not survive the masked decode"
        );
    }
}
