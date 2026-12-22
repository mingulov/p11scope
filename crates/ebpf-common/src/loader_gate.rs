//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The loader gate's row word, one encoding for BPF and userspace.

/// V2 single-word row codes, shared with native `loader_gate.h`. The row
/// is `(generation << 32) | code`; every transition strictly increases
/// the word, so no value recurs and a stale compare-and-swap fails.
pub const LOADER_GATE_CODE_VIRGIN: u32 = 0;
/// Live generation.
pub const LOADER_GATE_CODE_ARMED: u32 = 1;
/// Retired with the owned producer end report.
pub const LOADER_GATE_CODE_RETIRED_END: u32 = 2;
/// Retired without a producer end (entry collision).
pub const LOADER_GATE_CODE_RETIRED_NO_END: u32 = 3;
/// Retired by abandonment (exec/exit sweep).
pub const LOADER_GATE_CODE_RETIRED_ABANDON: u32 = 4;
/// Empty; the generation is the floor (last reclaimed generation).
pub const LOADER_GATE_CODE_BURNED: u32 = 5;

/// V2 row-format version, published in `LoaderGateControl.format` by
/// the loader and checked together with `limit`. A v1 object or loader
/// cannot pair with a v2 peer: the map value sizes differ too.
pub const LOADER_GATE_ROW_FORMAT: u64 = 2;

/// One decoded v2 row code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoaderGateCode {
    Virgin,
    Armed,
    RetiredEnd,
    RetiredNoEnd,
    RetiredAbandon,
    Burned,
}

impl LoaderGateCode {
    /// The stored 32-bit code.
    pub const fn raw(self) -> u32 {
        match self {
            Self::Virgin => LOADER_GATE_CODE_VIRGIN,
            Self::Armed => LOADER_GATE_CODE_ARMED,
            Self::RetiredEnd => LOADER_GATE_CODE_RETIRED_END,
            Self::RetiredNoEnd => LOADER_GATE_CODE_RETIRED_NO_END,
            Self::RetiredAbandon => LOADER_GATE_CODE_RETIRED_ABANDON,
            Self::Burned => LOADER_GATE_CODE_BURNED,
        }
    }

    /// Decode a stored code, or `None` outside `0..=5`.
    pub const fn from_raw(code: u32) -> Option<Self> {
        match code {
            LOADER_GATE_CODE_VIRGIN => Some(Self::Virgin),
            LOADER_GATE_CODE_ARMED => Some(Self::Armed),
            LOADER_GATE_CODE_RETIRED_END => Some(Self::RetiredEnd),
            LOADER_GATE_CODE_RETIRED_NO_END => Some(Self::RetiredNoEnd),
            LOADER_GATE_CODE_RETIRED_ABANDON => Some(Self::RetiredAbandon),
            LOADER_GATE_CODE_BURNED => Some(Self::Burned),
            _ => None,
        }
    }

    /// True for the retired codes 2..=4.
    pub const fn is_retired(self) -> bool {
        matches!(
            self,
            Self::RetiredEnd | Self::RetiredNoEnd | Self::RetiredAbandon
        )
    }

    /// True for the empty codes (virgin or burned).
    pub const fn is_empty(self) -> bool {
        matches!(self, Self::Virgin | Self::Burned)
    }
}

/// A row word outside the v2 encoding, carrying the offending word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorruptGateRow(pub u64);

/// Encode one v2 row word.
pub const fn loader_gate_encode(generation: u32, code: LoaderGateCode) -> u64 {
    ((generation as u64) << 32) | (code.raw() as u64)
}

/// Decode one v2 row word. `VIRGIN` is valid only with generation 0
/// and every other code only with a nonzero generation; anything else
/// (code above 5, either mixed shape) is corruption, never a verdict.
pub const fn loader_gate_decode(word: u64) -> Result<(u32, LoaderGateCode), CorruptGateRow> {
    let generation = (word >> 32) as u32;
    let code = word as u32;
    let decoded = match LoaderGateCode::from_raw(code) {
        Some(decoded) => decoded,
        None => return Err(CorruptGateRow(word)),
    };
    let virgin = matches!(decoded, LoaderGateCode::Virgin);
    if (generation == 0) != virgin {
        return Err(CorruptGateRow(word));
    }
    Ok((generation, decoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loader_gate_v2_codec_round_trips_and_refuses_mixed_shapes() {
        use LoaderGateCode::*;
        assert_eq!(LOADER_GATE_ROW_FORMAT, 2);
        let codes = [
            (Virgin, 0),
            (Armed, 1),
            (RetiredEnd, 2),
            (RetiredNoEnd, 3),
            (RetiredAbandon, 4),
            (Burned, 5),
        ];
        for (code, raw) in codes {
            assert_eq!(code.raw(), raw);
            assert_eq!(LoaderGateCode::from_raw(raw), Some(code));
            assert_eq!(code.is_retired(), (2..=4).contains(&raw));
            assert_eq!(code.is_empty(), raw == 0 || raw == 5);
        }
        for raw in [6, 7, 0xff, 0x8000_0000, u32::MAX] {
            assert_eq!(LoaderGateCode::from_raw(raw), None);
        }
        // Every valid word decodes to its generation and code.
        for (code, raw) in codes {
            for generation in [if raw == 0 { 0 } else { 1 }, u32::MAX] {
                if raw == 0 && generation != 0 {
                    continue;
                }
                let word = loader_gate_encode(generation, code);
                assert_eq!(word, (u64::from(generation) << 32) | u64::from(raw));
                assert_eq!(loader_gate_decode(word), Ok((generation, code)));
            }
        }
        assert_eq!(loader_gate_encode(0, Virgin), 0);
        assert_eq!(loader_gate_decode(0), Ok((0, Virgin)));
        // Corrupt words carry the offending word: codes above 5, bits
        // 8..31 set, generation 0 with a live code, nonzero
        // generation with VIRGIN.
        for word in [
            6,
            0xff,
            0x1_0000_0006,
            (1u64 << 32) | 6,
            u64::MAX,
            1,
            2,
            3,
            4,
            5,
            1u64 << 32,
            7u64 << 32,
        ] {
            assert_eq!(loader_gate_decode(word), Err(CorruptGateRow(word)));
        }
    }
}
