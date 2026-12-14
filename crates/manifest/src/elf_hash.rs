//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Hash-table symbol counts: validated SysV and GNU extents behind
//! the chain-symbol cap. [`crate::elf_agreement`] consumes them for
//! the section/dynamic agreement proof, plus the bounded name
//! lookups that prove a found export loader-resolvable.
use crate::elf::MAX_HASH_CHAIN_SYMBOLS;
use crate::ranged_walk::{parse_symbol, ranged_is_definition};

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

/// The SysV symbol-name hash (the loader's `_dl_elf_hash`): the
/// classic `h << 4` accumulation with the high-nibble fold, over
/// the name bytes.
fn sysv_name_hash(name: &[u8]) -> u32 {
    let mut hash: u32 = 0;
    for byte in name {
        hash = (hash << 4).wrapping_add(u32::from(*byte));
        let high = hash & 0xf000_0000;
        if high != 0 {
            hash ^= high >> 24;
        }
        hash &= !high;
    }
    hash
}

/// The GNU symbol-name hash (the loader's `_dl_new_hash`): the 5381
/// seed with `h = h * 33 + c` over the name bytes, wrapping. Only
/// the GNU tables use it; the SysV tables use [`sysv_name_hash`].
fn gnu_name_hash(name: &[u8]) -> u32 {
    let mut hash: u32 = 5381;
    for byte in name {
        hash = hash.wrapping_mul(33).wrapping_add(u32::from(*byte));
    }
    hash
}

/// One 4-byte word by file offset: `None` unless the word sits
/// whole inside the proven hash span and reads whole.
fn hash_word_at(
    hash_off: u64,
    hash_end: u64,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    offset: u64,
) -> Option<u32> {
    if offset < hash_off || offset.checked_add(4)? > hash_end {
        return None;
    }
    let bytes = read_at(offset, 4)?;
    if bytes.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes(bytes[0..4].try_into().unwrap()))
}

/// Whether dynamic-symbol `index` names `name` and is a definition
/// the section walks would return: the entry sits whole inside the
/// proven `dynsym` bytes, its name matches byte for byte
/// (NUL-terminated, like the loader's `strcmp`), and it passes the
/// walks' shared definition predicate. Anything else fails closed.
fn hash_reached_symbol_named(
    dynsym: &[u8],
    dynstr: &[u8],
    class64: bool,
    index: u64,
    name: &[u8],
) -> bool {
    let stride = if class64 { 24u64 } else { 16u64 };
    let Some(at) = index.checked_mul(stride) else {
        return false;
    };
    let Ok(at) = usize::try_from(at) else {
        return false;
    };
    let stride = stride as usize;
    let Some(end) = at.checked_add(stride) else {
        return false;
    };
    let Some(entry) = dynsym.get(at..end) else {
        return false;
    };
    let Some(symbol) = parse_symbol(entry, class64) else {
        return false;
    };
    let name_at = symbol.name_off as usize;
    let Some(name_end) = name_at.checked_add(name.len()) else {
        return false;
    };
    if dynstr.get(name_at..name_end) != Some(name) {
        return false;
    }
    if dynstr.get(name_end) != Some(&0) {
        return false;
    }
    ranged_is_definition(&symbol, dynstr)
}

/// Whether `name` resolves through the SysV table over
/// `[hash_off, hash_end)`: bucket selection, then the chain walk
/// with a name-and-definition compare at every step, exactly the
/// loader's acceptance. Every word read sits inside the proven span;
/// every index stays inside its array and the proven `dynsym` bytes;
/// the walk takes at most `nchain` steps, so cyclic tables fail
/// instead of spinning. Anything malformed, truncated or unproven
/// fails closed. The extent counters validate the table's structure
/// separately (agreement gates on both); this proves reachability.
pub(crate) fn sysv_hash_resolves(
    hash_off: u64,
    hash_end: u64,
    hash_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    dynsym: &[u8],
    dynstr: &[u8],
    class64: bool,
    name: &str,
) -> bool {
    if hash_off.checked_add(8).is_none_or(|end| end > hash_end) {
        return false;
    }
    let header = match hash_at(hash_off, 8) {
        Some(header) if header.len() >= 8 => header,
        _ => return false,
    };
    let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
    let (nbucket, nchain) = (word(0), word(4));
    if nbucket == 0 || nchain == 0 {
        return false;
    }
    if nbucket as u64 > MAX_HASH_CHAIN_SYMBOLS as u64
        || nchain as u64 > MAX_HASH_CHAIN_SYMBOLS as u64
    {
        return false;
    }
    let arrays_off = match hash_off.checked_add(8) {
        Some(off) => off,
        None => return false,
    };
    let chains_off = match (nbucket as u64)
        .checked_mul(4)
        .and_then(|len| arrays_off.checked_add(len))
    {
        Some(off) => off,
        None => return false,
    };
    let hash = sysv_name_hash(name.as_bytes());
    let bucket_at = match ((hash % nbucket) as u64)
        .checked_mul(4)
        .and_then(|rel| arrays_off.checked_add(rel))
    {
        Some(at) => at,
        None => return false,
    };
    let mut index = match hash_word_at(hash_off, hash_end, hash_at, bucket_at) {
        Some(index) => index,
        None => return false,
    };
    let mut steps: u64 = 0;
    while index != 0 {
        if steps >= nchain as u64 {
            return false;
        }
        steps += 1;
        if index >= nchain {
            return false;
        }
        if hash_reached_symbol_named(dynsym, dynstr, class64, index as u64, name.as_bytes()) {
            return true;
        }
        let link_at = match (index as u64)
            .checked_mul(4)
            .and_then(|rel| chains_off.checked_add(rel))
        {
            Some(at) => at,
            None => return false,
        };
        index = match hash_word_at(hash_off, hash_end, hash_at, link_at) {
            Some(index) => index,
            None => return false,
        };
    }
    false
}

/// Whether `name` resolves through the GNU table over
/// `[hash_off, hash_end)`: bucket selection, bloom rejection, then
/// the chain run with a hash-and-name compare at every step, exactly
/// the loader's acceptance. The bloom bit test masks the bit number
/// to the word width, matching the observed x86-64 loader (a `shl`
/// masks its count); a zero bloom size or a wild shift fails closed,
/// since the loader crashes there instead of resolving. Chain words
/// and reached symbols must sit inside the proven spans; the run
/// takes at most [`MAX_HASH_CHAIN_SYMBOLS`] steps. Anything
/// malformed, truncated or unproven fails closed.
pub(crate) fn gnu_hash_resolves(
    hash_off: u64,
    hash_end: u64,
    hash_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    dynsym: &[u8],
    dynstr: &[u8],
    class64: bool,
    name: &str,
) -> bool {
    if hash_off.checked_add(16).is_none_or(|end| end > hash_end) {
        return false;
    }
    let header = match hash_at(hash_off, 16) {
        Some(header) if header.len() >= 16 => header,
        _ => return false,
    };
    let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
    let (nbuckets, symoffset, bloom_size, shift) = (word(0), word(4), word(8), word(12));
    if nbuckets == 0 || nbuckets as u64 > MAX_HASH_CHAIN_SYMBOLS as u64 {
        return false;
    }
    if bloom_size == 0 || shift >= 32 {
        return false;
    }
    let bloom_word = if class64 { 8u64 } else { 4u64 };
    let buckets_off = match hash_off.checked_add(16).and_then(|off| {
        (bloom_size as u64)
            .checked_mul(bloom_word)
            .and_then(|len| off.checked_add(len))
    }) {
        Some(off) => off,
        None => return false,
    };
    let chain_off = match (nbuckets as u64)
        .checked_mul(4)
        .and_then(|len| buckets_off.checked_add(len))
    {
        Some(off) => off,
        None => return false,
    };
    let hash = gnu_name_hash(name.as_bytes());
    let bucket_at = match ((hash % nbuckets) as u64)
        .checked_mul(4)
        .and_then(|rel| buckets_off.checked_add(rel))
    {
        Some(at) => at,
        None => return false,
    };
    let bucket = match hash_word_at(hash_off, hash_end, hash_at, bucket_at) {
        Some(bucket) => bucket,
        None => return false,
    };
    if bucket == 0 {
        return false;
    }
    // The bloom filter: the loader skips the chain walk when either
    // hashed bit is unset, so a set bit is required for resolution.
    let bits = if class64 { 64u64 } else { 32u64 };
    let mask_bits = (bloom_size as u64).saturating_mul(bits);
    let h1 = (hash as u64) & (mask_bits - 1);
    let h2 = ((hash >> shift) as u64) & (mask_bits - 1);
    let bloom_at = match ((hash as u64 / bits) % bloom_size as u64)
        .checked_mul(bloom_word)
        .and_then(|rel| {
            hash_off
                .checked_add(16)
                .and_then(|base| base.checked_add(rel))
        }) {
        Some(at) => at,
        None => return false,
    };
    if bloom_at < hash_off
        || bloom_at
            .checked_add(bloom_word)
            .is_none_or(|end| end > hash_end)
    {
        return false;
    }
    let bloom = match hash_at(bloom_at, bloom_word as usize) {
        Some(bloom) if bloom.len() >= bloom_word as usize => bloom,
        _ => return false,
    };
    let bloom_word_value: u64 = if class64 {
        u64::from_le_bytes(bloom[0..8].try_into().unwrap())
    } else {
        u64::from(u32::from_le_bytes(bloom[0..4].try_into().unwrap()))
    };
    let bit = |h: u64| (bloom_word_value >> (h & (bits - 1))) & 1;
    if bit(h1) == 0 || bit(h2) == 0 {
        return false;
    }
    let mut index = bucket as u64;
    let mut steps: u64 = 0;
    loop {
        if steps >= MAX_HASH_CHAIN_SYMBOLS as u64 {
            return false;
        }
        steps += 1;
        let from_base = match index.checked_sub(symoffset as u64) {
            Some(from) => from,
            None => return false,
        };
        let word_at = match from_base
            .checked_mul(4)
            .and_then(|rel| chain_off.checked_add(rel))
        {
            Some(at) => at,
            None => return false,
        };
        let entry = match hash_word_at(hash_off, hash_end, hash_at, word_at) {
            Some(entry) => entry,
            None => return false,
        };
        if entry | 1 == hash | 1
            && hash_reached_symbol_named(dynsym, dynstr, class64, index, name.as_bytes())
        {
            return true;
        }
        if entry & 1 == 1 {
            return false;
        }
        index = match index.checked_add(1) {
            Some(next) => next,
            None => return false,
        };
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

    #[test]
    fn name_hashes_match_the_loader_bucket_functions() {
        // Linker-checked values: both bucket functions must hash
        // exactly like the loader (the SysV `h << 4` fold and the
        // GNU 5381 seed are different functions).
        assert_eq!(sysv_name_hash(b"C_GetFunctionList"), 0x08d2_67c4);
        assert_eq!(sysv_name_hash(b"aa"), 0x671);
        assert_eq!(sysv_name_hash(b""), 0);
        assert_eq!(gnu_name_hash(b"C_GetFunctionList"), 0xd81b_7fc9);
        assert_eq!(gnu_name_hash(b"aa"), 0x0059_7727);
        assert_eq!(gnu_name_hash(b""), 0x1505);
    }

    /// Three defined 64-bit dynamic symbols plus the NULL entry:
    /// index 1 `aa`, 2 `bb`, 3 `cc`; returns `(dynsym, dynstr)`.
    fn three_named_symbols() -> (Vec<u8>, Vec<u8>) {
        let mut dynsym = vec![0u8; 24];
        let mut dynstr = b"\0".to_vec();
        for name in ["aa", "bb", "cc"] {
            let mut entry = vec![0u8; 24];
            entry[0..4].copy_from_slice(&(dynstr.len() as u32).to_le_bytes());
            entry[4] = 0x12; // FUNC | GLOBAL
            entry[6..8].copy_from_slice(&1u16.to_le_bytes());
            entry[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
            dynsym.extend_from_slice(&entry);
            dynstr.extend_from_slice(name.as_bytes());
            dynstr.push(0);
        }
        (dynsym, dynstr)
    }

    #[test]
    fn sysv_lookup_resolves_names_end_to_end() {
        // nbucket=2, nchain=4; chains built from the bucket function
        // so every name resolves, then broken shape by shape.
        let (dynsym, dynstr) = three_named_symbols();
        let mut buckets = [0u32; 2];
        let mut chains = [0u32; 4];
        for (index, name) in [(1u32, "aa"), (2, "bb"), (3, "cc")] {
            let bucket = (sysv_name_hash(name.as_bytes()) % 2) as usize;
            chains[index as usize] = buckets[bucket];
            buckets[bucket] = index;
        }
        let mut table = Vec::new();
        table.extend_from_slice(&2u32.to_le_bytes());
        table.extend_from_slice(&4u32.to_le_bytes());
        for bucket in buckets {
            table.extend_from_slice(&bucket.to_le_bytes());
        }
        for link in chains {
            table.extend_from_slice(&link.to_le_bytes());
        }
        let end = table.len() as u64;
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        for name in ["aa", "bb", "cc"] {
            assert!(
                sysv_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, name),
                "{name} resolves through the SysV table"
            );
        }
        assert!(
            !sysv_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, "zz"),
            "an absent name misses"
        );
        // A truncated chain word doubts instead of resolving past
        // it (`aa` needs a link read; `bb`/`cc` match at their heads
        // and need none, so they still resolve — exactly like the
        // loader).
        assert!(
            !sysv_hash_resolves(0, end - 4, &read_at, &dynsym, &dynstr, true, "aa"),
            "chains cut by the section end doubt for aa"
        );
        for name in ["bb", "cc"] {
            assert!(
                sysv_hash_resolves(0, end - 4, &read_at, &dynsym, &dynstr, true, name),
                "a head match needs no link read"
            );
        }
        // Blind buckets resolve nothing.
        let mut blind = table.clone();
        blind[8..16].copy_from_slice(&[0u8; 8]);
        let read_at = |off: u64, len: usize| {
            blind
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert!(
            !sysv_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, "aa"),
            "zeroed buckets are blind"
        );
        // A cyclic chain terminates in doubt, never a spin.
        let mut cyclic = table.clone();
        cyclic[16 + 4..16 + 8].copy_from_slice(&2u32.to_le_bytes());
        cyclic[16 + 8..16 + 12].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            cyclic
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert!(
            !sysv_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, "zz"),
            "a cycle the name never matches still terminates"
        );
        // A chain link past the array doubts even when the bytes
        // past it would match: nbucket=1, nchain=2, the chain heads
        // at 1 (`bb`) and links to 5, where a second `aa`
        // definition sits inside a longer dynsym.
        let mut dynsym5 = vec![0u8; 24];
        let mut dynstr5 = b"\0".to_vec();
        for name in ["bb", "x", "x", "x", "aa"] {
            let mut entry = vec![0u8; 24];
            entry[0..4].copy_from_slice(&(dynstr5.len() as u32).to_le_bytes());
            entry[4] = 0x12;
            entry[6..8].copy_from_slice(&1u16.to_le_bytes());
            entry[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
            dynsym5.extend_from_slice(&entry);
            dynstr5.extend_from_slice(name.as_bytes());
            dynstr5.push(0);
        }
        let table = [
            1u32.to_le_bytes(),
            2u32.to_le_bytes(),
            1u32.to_le_bytes(),
            0u32.to_le_bytes(),
            5u32.to_le_bytes(),
        ]
        .concat();
        let end = table.len() as u64;
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert!(
            !sysv_hash_resolves(0, end, &read_at, &dynsym5, &dynstr5, true, "aa"),
            "an out-of-range link doubts past a matching twin"
        );
    }

    #[test]
    fn sysv_lookup_skips_undefined_twins() {
        // Index 1 undefined `aa`, index 2 defined `aa`: the lookup
        // walks past the undefined twin to the definition, like the
        // loader — and resolves nothing when only the twin matches.
        let mut dynsym = vec![0u8; 24];
        let dynstr = b"\0aa\0".to_vec();
        for shndx in [0u16, 1u16] {
            let mut entry = vec![0u8; 24];
            entry[0..4].copy_from_slice(&1u32.to_le_bytes());
            entry[4] = 0x12;
            entry[6..8].copy_from_slice(&shndx.to_le_bytes());
            entry[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
            dynsym.extend_from_slice(&entry);
        }
        // nbucket=1, nchain=3, chain 1 -> 2 -> 0.
        let table = [
            1u32.to_le_bytes(),
            3u32.to_le_bytes(),
            1u32.to_le_bytes(),
            0u32.to_le_bytes(),
            2u32.to_le_bytes(),
            0u32.to_le_bytes(),
        ]
        .concat();
        let end = table.len() as u64;
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert!(
            sysv_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, "aa"),
            "the lookup reaches past the undefined twin"
        );
        // With the definition removed the twin alone never resolves.
        let mut dynsym_undef = vec![0u8; 24];
        let mut entry = vec![0u8; 24];
        entry[0..4].copy_from_slice(&1u32.to_le_bytes());
        entry[4] = 0x12;
        dynsym_undef.extend_from_slice(&entry);
        assert!(
            !sysv_hash_resolves(0, end, &read_at, &dynsym_undef, &dynstr, true, "aa"),
            "an undefined twin alone is not a resolution"
        );
    }

    #[test]
    fn gnu_lookup_resolves_names_end_to_end() {
        // nbuckets=2, symoffset=1, bloom_size=1, shift=5: buckets,
        // chain runs and bloom bits built from the bucket function.
        let (dynsym, dynstr) = three_named_symbols();
        let names = ["aa", "bb", "cc"];
        let hashes: Vec<u32> = names.map(|n| gnu_name_hash(n.as_bytes())).to_vec();
        let buckets_of: Vec<usize> = hashes.iter().map(|h| (h % 2) as usize).collect();
        let mut buckets = [0u32; 2];
        for (slot, index) in buckets_of.iter().zip([1u32, 2, 3]) {
            if buckets[*slot] == 0 {
                buckets[*slot] = index;
            }
        }
        // Chain word per index: its hash, low bit set on each
        // bucket run's last member.
        let mut chain = [0u32; 4];
        for (i, index) in [1usize, 2, 3].iter().enumerate() {
            let last = (i + 1..3).all(|j| buckets_of[j] != buckets_of[i]);
            chain[*index] = (hashes[i] & !1) | u32::from(last);
        }
        let mut bloom = 0u64;
        for hash in &hashes {
            let h1 = u64::from(*hash) & 63;
            let h2 = u64::from(hash >> 5) & 63;
            bloom |= 1u64 << h1;
            bloom |= 1u64 << h2;
        }
        let mut table = Vec::new();
        table.extend_from_slice(&2u32.to_le_bytes());
        table.extend_from_slice(&1u32.to_le_bytes());
        table.extend_from_slice(&1u32.to_le_bytes());
        table.extend_from_slice(&5u32.to_le_bytes());
        table.extend_from_slice(&bloom.to_le_bytes());
        for bucket in buckets {
            table.extend_from_slice(&bucket.to_le_bytes());
        }
        for word in chain.into_iter().skip(1) {
            table.extend_from_slice(&word.to_le_bytes());
        }
        let end = table.len() as u64;
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        for name in names {
            assert!(
                gnu_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, name),
                "{name} resolves through the GNU table"
            );
        }
        assert!(
            !gnu_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, "zz"),
            "an absent name misses"
        );
        // Blind buckets resolve nothing.
        let mut blind = table.clone();
        blind[24..32].copy_from_slice(&[0u8; 8]);
        let read_at = |off: u64, len: usize| {
            blind
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert!(
            !gnu_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, "aa"),
            "zeroed GNU buckets are blind"
        );
        // Clearing one bloom bit for a resolving name rejects it even
        // though its chain and bytes still match: the loader skips
        // the walk, so the proof must too.
        let hash = gnu_name_hash(b"aa");
        let h1 = (u64::from(hash) & 63) as u32;
        let mut rejected = table.clone();
        let mut bloom_word = u64::from_le_bytes(rejected[16..24].try_into().unwrap());
        assert_ne!(bloom_word & (1u64 << h1), 0, "the bit starts set");
        bloom_word &= !(1u64 << h1);
        rejected[16..24].copy_from_slice(&bloom_word.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            rejected
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert!(
            !gnu_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, "aa"),
            "a bloom rejection is not a resolution"
        );
        // A chain word past the section end doubts.
        assert!(
            !gnu_hash_resolves(0, end - 4, &read_at, &dynsym, &dynstr, true, "cc"),
            "a truncated GNU chain doubts"
        );
    }

    #[test]
    fn gnu_lookup_stops_at_the_end_of_the_bucket_run() {
        // One bucket heads index 1; index 1 stops its run; index 2 —
        // past the stop, another run — matches the wanted hash and
        // name with its bloom bits set: the loader stops at the low
        // bit, so the proof must miss, never walk into the next run.
        let mut dynsym = vec![0u8; 24];
        let dynstr = b"\0other\0wanted\0".to_vec();
        for name_off in [1u32, 7u32] {
            let mut entry = vec![0u8; 24];
            entry[0..4].copy_from_slice(&name_off.to_le_bytes());
            entry[4] = 0x12;
            entry[6..8].copy_from_slice(&1u16.to_le_bytes());
            entry[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
            dynsym.extend_from_slice(&entry);
        }
        let hash_other = gnu_name_hash(b"other");
        let hash_wanted = gnu_name_hash(b"wanted");
        let mut bloom = 0u64;
        for hash in [hash_other, hash_wanted] {
            bloom |= 1u64 << (u64::from(hash) & 63);
            bloom |= 1u64 << (u64::from(hash >> 5) & 63);
        }
        let mut table = Vec::new();
        table.extend_from_slice(&1u32.to_le_bytes());
        table.extend_from_slice(&1u32.to_le_bytes());
        table.extend_from_slice(&1u32.to_le_bytes());
        table.extend_from_slice(&5u32.to_le_bytes());
        table.extend_from_slice(&bloom.to_le_bytes());
        table.extend_from_slice(&1u32.to_le_bytes());
        table.extend_from_slice(&((hash_other & !1) | 1).to_le_bytes());
        table.extend_from_slice(&((hash_wanted & !1) | 1).to_le_bytes());
        let end = table.len() as u64;
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert!(
            gnu_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, "other"),
            "the run head resolves"
        );
        assert!(
            !gnu_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, "wanted"),
            "the walk stops at the run's low bit"
        );
    }
}
