//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Hash-table symbol counts: validated SysV and GNU extents behind
//! the chain-symbol cap. [`crate::elf_agreement`] consumes them for
//! the section/dynamic agreement proof.
use crate::elf::MAX_HASH_CHAIN_SYMBOLS;

/// Symbol count from a SysV hash table: the loader resolves through
/// buckets and chains, so bare `nchain` is not a bound — a file can
/// lower it while its chains still resolve higher symbols. The count
/// covers the highest reachable index instead, and only over a proven
/// structure: the span covers both arrays, every nonzero bucket and
/// every chain link sits inside `nchain`, and every bucket's walk
/// ends. Anything invalid, degenerate, truncated or unproven doubts.
/// Reads stay inside the hash section's end; past
/// [`MAX_HASH_CHAIN_SYMBOLS`] buckets, links or walk steps the table
/// is unreadable.
pub(crate) fn sysv_hash_symbol_count(
    hash_off: u64,
    hash_end: u64,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<u64> {
    if hash_off.checked_add(8)? > hash_end {
        return None;
    }
    let header = read_at(hash_off, 8)?;
    if header.len() < 8 {
        return None;
    }
    let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
    let (nbucket, nchain) = (word(0), word(4));
    // Degenerate tables doubt: with no buckets there is no lookup
    // (`hash % 0` would fault the loader), with no chain nothing
    // resolves through.
    if nbucket == 0 || nchain == 0 {
        return None;
    }
    if nbucket as u64 > MAX_HASH_CHAIN_SYMBOLS as u64
        || nchain as u64 > MAX_HASH_CHAIN_SYMBOLS as u64
    {
        return None;
    }
    let arrays_len = (nbucket as u64)
        .checked_add(nchain as u64)?
        .checked_mul(4)?;
    let arrays_off = hash_off.checked_add(8)?;
    if arrays_off.checked_add(arrays_len)? > hash_end {
        return None;
    }
    let arrays = read_at(arrays_off, arrays_len as usize)?;
    if arrays.len() < arrays_len as usize {
        return None;
    }
    let (buckets, chains) = arrays.split_at(nbucket as usize * 4);
    let at =
        |bytes: &[u8], i: usize| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
    // Every link sits inside the chain array: 0 ends a walk, any
    // other value must index a link. A lowered `nchain` over live
    // higher chains fails here.
    for i in 0..nchain as usize {
        if at(chains, i) >= nchain {
            return None;
        }
    }
    // Every bucket's walk ends within the step budget and only
    // visits links; the count covers the highest reachable index.
    // (A valid table's walks partition the links, so shared or
    // cyclic walks that outrun the budget are malformed.)
    let mut reached: u64 = 0;
    let mut steps: u64 = 0;
    let mut visited_any = false;
    for b in 0..nbucket as usize {
        let mut index = at(buckets, b);
        if index >= nchain {
            return None;
        }
        while index != 0 {
            visited_any = true;
            reached = reached.max(index as u64);
            steps = steps.checked_add(1)?;
            if steps > MAX_HASH_CHAIN_SYMBOLS as u64 {
                return None;
            }
            index = at(chains, index as usize);
        }
    }
    Some(if visited_any { reached + 1 } else { 0 })
}

/// Symbol count from a GNU hash table: each bucket starts one
/// chain run, so the table ends where the run starting at the
/// highest bucket value ends — walking from `symoffset` would stop
/// at the first run's low bit and undercount every multi-bucket
/// table (a too-small runtime extent agrees against a truncated
/// section table, clearing a miss the loader would resolve). Like
/// the `object` crate's `GnuHashTable::symbol_table_length`, the
/// walk starts at the maximum bucket value, floored at `symoffset`
/// (empty-bucket zeros sit below the chain base; the floor keeps the
/// single-bucket behavior, including the empty-region count, exact).
/// The walk stays inside the hash section's end and reads 4 bytes
/// per entry; past [`MAX_HASH_CHAIN_SYMBOLS`] words read the extent
/// is unproven, and past that many buckets the table is unreadable.
/// An empty chain region (the section ends where the chain would
/// start) counts exactly `symoffset`, but only when every bucket is
/// zero: a headed chain has no word inside the section, and the
/// loader reads that word past the section end, so a nonzero bucket
/// whose chain word is missing is truncated, never empty. A nonzero
/// bucket below `symoffset` is malformed on its face (no chain word
/// exists for it) and doubts too. A chain that runs past the
/// section end is truncated, never a count.
pub(crate) fn gnu_hash_symbol_count(
    hash_off: u64,
    hash_end: u64,
    class64: bool,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<u64> {
    if hash_off.checked_add(16)? > hash_end {
        return None;
    }
    let header = read_at(hash_off, 16)?;
    if header.len() < 16 {
        return None;
    }
    let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
    let (nbuckets, symoffset, bloom_size) = (word(0), word(4), word(8));
    let bloom_word = if class64 { 8u64 } else { 4u64 };
    let buckets_off = hash_off
        .checked_add(16)?
        .checked_add((bloom_size as u64).checked_mul(bloom_word)?)?;
    // Buckets are one word each: past the chain-symbol cap the walk
    // budget cannot prove the table anyway, and the read stays small.
    if (nbuckets as u64) > MAX_HASH_CHAIN_SYMBOLS as u64 {
        return None;
    }
    let chain_off = buckets_off.checked_add((nbuckets as u64).checked_mul(4)?)?;
    if chain_off > hash_end {
        return None;
    }
    let mut start = symoffset as u64;
    let mut any_nonzero = false;
    if nbuckets > 0 {
        let bytes = read_at(buckets_off, nbuckets as usize * 4)?;
        if bytes.len() < nbuckets as usize * 4 {
            return None;
        }
        for slot in bytes.as_chunks::<4>().0 {
            let bucket = u32::from_le_bytes(*slot);
            if bucket != 0 {
                // Chain indices start at `symoffset`: a headed
                // bucket below it has no chain word anywhere.
                if (bucket as u64) < symoffset as u64 {
                    return None;
                }
                any_nonzero = true;
            }
            start = start.max(bucket as u64);
        }
    }
    let mut index = start;
    loop {
        let read_words = index.checked_sub(start)?;
        if read_words >= MAX_HASH_CHAIN_SYMBOLS as u64 {
            return None;
        }
        let from_base = index.checked_sub(symoffset as u64)?;
        let at = chain_off.checked_add(from_base.checked_mul(4)?)?;
        if at.checked_add(4)? > hash_end {
            // The section ends here: an untouched chain region is
            // empty only when no bucket heads a chain (nothing past
            // the head); a headed chain whose word is missing reads
            // past the section end in the loader, so it is cut —
            // and a highest bucket past the head with no chain word
            // is a truncation, never an empty table.
            return if index == symoffset as u64 && !any_nonzero {
                Some(index)
            } else {
                None
            };
        }
        let entry = read_at(at, 4)?;
        if entry.len() < 4 {
            return None;
        }
        index += 1;
        if u32::from_le_bytes(entry[0..4].try_into().unwrap()) & 1 == 1 {
            return Some(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysv_hash_count_validates_buckets_and_chains() {
        // nbucket=2, nchain=4, buckets [1, 3], chains all ends: both
        // walks end, highest reachable index 3, count 4.
        let table = [
            2u32.to_le_bytes(),
            4u32.to_le_bytes(),
            1u32.to_le_bytes(),
            3u32.to_le_bytes(),
            0u32.to_le_bytes(),
            0u32.to_le_bytes(),
            0u32.to_le_bytes(),
            0u32.to_le_bytes(),
        ]
        .concat();
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), Some(4));
        // Short headers and truncated arrays are not counts.
        assert_eq!(sysv_hash_symbol_count(4, 36, &read_at), None);
        assert_eq!(sysv_hash_symbol_count(0, 4, &read_at), None);
        assert_eq!(sysv_hash_symbol_count(0, 31, &read_at), None);
        // The lowered-nchain decoy: nchain patched 4 -> 2 while the
        // chains still resolve higher symbols. Bare nchain would
        // bound the runtime at 2; validation refuses the live links.
        let mut decoy = table.clone();
        decoy[4..8].copy_from_slice(&2u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            decoy
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), None);
        // An out-of-range chain link doubts even when no bucket
        // reaches it: every link must sit inside the chain array.
        let mut wild = table.clone();
        wild[8 + 8 + 8..8 + 8 + 12].copy_from_slice(&9u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            wild.get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), None);
        // A cyclic chain never ends: the walk outruns its budget.
        let mut cyclic = table.clone();
        cyclic[8 + 8 + 4..8 + 8 + 8].copy_from_slice(&3u32.to_le_bytes());
        cyclic[8 + 8 + 12..8 + 8 + 16].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            cyclic
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), None);
        // Degenerate tables doubt: no buckets, no chain.
        let mut no_buckets = table.clone();
        no_buckets[0..4].copy_from_slice(&0u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            no_buckets
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), None);
        let mut no_chain = table.clone();
        no_chain[4..8].copy_from_slice(&0u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            no_chain
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), None);
    }

    #[test]
    fn gnu_hash_count_runs_the_chain_to_its_low_bit() {
        // nbuckets=1, symoffset=1, bloom_size=1: 16 header + 8 bloom
        // + 4 bucket, then chain words 0x0 (continue) and 0x1 (stop)
        // covering symbols [0, 3).
        let mut table = [0u8; 16 + 8 + 4 + 8];
        table[0..4].copy_from_slice(&1u32.to_le_bytes());
        table[4..8].copy_from_slice(&1u32.to_le_bytes());
        table[8..12].copy_from_slice(&1u32.to_le_bytes());
        table[28..32].copy_from_slice(&0u32.to_le_bytes());
        table[32..36].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(gnu_hash_symbol_count(0, 36, true, &read_at), Some(3));
        // A chain cut mid-walk by the section end is not a count.
        assert_eq!(gnu_hash_symbol_count(0, 32, true, &read_at), None);
        // An endless zero chain stops at the cap instead of walking
        // forever; a short table stops at its end.
        let zeros = |_: u64, len: usize| Some(vec![0u8; len]);
        assert_eq!(gnu_hash_symbol_count(0, u64::MAX, true, &zeros), None);
        let short = |_: u64, _: usize| Some(vec![0u8; 2]);
        assert_eq!(gnu_hash_symbol_count(0, 36, true, &short), None);
        // An empty chain region (the section ends where the chain
        // would start) counts exactly the head: nothing past it.
        let mut empty = [0u8; 16 + 8 + 4];
        empty[0..4].copy_from_slice(&1u32.to_le_bytes());
        empty[4..8].copy_from_slice(&5u32.to_le_bytes());
        empty[8..12].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            empty
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(gnu_hash_symbol_count(0, 28, true, &read_at), Some(5));
    }

    #[test]
    fn gnu_hash_count_walks_from_the_highest_bucket() {
        // nbuckets=2, symoffset=1, bloom_size=1: bucket 0 starts the
        // short run [1, 4) while bucket 1 starts the run [4, 6), so a
        // symbol in the later bucket ends the table. A walk from
        // symoffset stops at the first run's low bit (4) and
        // undercounts; the highest bucket ends the table (6).
        let mut table = [0u8; 16 + 8 + 8 + 20];
        table[0..4].copy_from_slice(&2u32.to_le_bytes());
        table[4..8].copy_from_slice(&1u32.to_le_bytes());
        table[8..12].copy_from_slice(&1u32.to_le_bytes());
        table[24..28].copy_from_slice(&1u32.to_le_bytes());
        table[28..32].copy_from_slice(&4u32.to_le_bytes());
        table[32..36].copy_from_slice(&0u32.to_le_bytes());
        table[36..40].copy_from_slice(&0u32.to_le_bytes());
        table[40..44].copy_from_slice(&1u32.to_le_bytes());
        table[44..48].copy_from_slice(&0u32.to_le_bytes());
        table[48..52].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(gnu_hash_symbol_count(0, 52, true, &read_at), Some(6));
        // The section covering only the first run truncates the
        // highest bucket's chain word: not a count.
        assert_eq!(gnu_hash_symbol_count(0, 44, true, &read_at), None);
    }

    #[test]
    fn gnu_hash_count_doubts_a_headed_but_truncated_chain() {
        // nbuckets=2, symoffset=5, bloom_size=1, both buckets headed
        // at 5, the section ending at the chain start: the loader
        // reads the chain word past the section end, so a headed
        // chain with no word inside the section is truncated, never
        // the empty-region count.
        let mut table = [0u8; 16 + 8 + 8];
        table[0..4].copy_from_slice(&2u32.to_le_bytes());
        table[4..8].copy_from_slice(&5u32.to_le_bytes());
        table[8..12].copy_from_slice(&1u32.to_le_bytes());
        table[24..28].copy_from_slice(&5u32.to_le_bytes());
        table[28..32].copy_from_slice(&5u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(gnu_hash_symbol_count(0, 32, true, &read_at), None);
        // A nonzero bucket below symoffset is malformed on its face:
        // no chain word exists for it, so the table doubts even with
        // the later chain present.
        let mut table = [0u8; 16 + 8 + 8 + 8];
        table[0..4].copy_from_slice(&2u32.to_le_bytes());
        table[4..8].copy_from_slice(&5u32.to_le_bytes());
        table[8..12].copy_from_slice(&1u32.to_le_bytes());
        table[24..28].copy_from_slice(&1u32.to_le_bytes());
        table[28..32].copy_from_slice(&5u32.to_le_bytes());
        table[32..36].copy_from_slice(&0u32.to_le_bytes());
        table[36..40].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(gnu_hash_symbol_count(0, 40, true, &read_at), None);
    }
}
