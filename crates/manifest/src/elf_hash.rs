//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Hash-table symbol counts: validated SysV and GNU extents behind
//! the chain-symbol cap. [`crate::elf_agreement`] consumes them for
//! the section/dynamic agreement proof, plus the bounded name
//! lookups that prove a found export loader-resolvable.
use crate::elf::MAX_HASH_CHAIN_SYMBOLS;
use crate::ranged_walk::{WhitelistClass, classify_dynsym, parse_symbol};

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
    // The loader masks the bloom index, so only a nonzero
    // power-of-two size reads the words the loader reads; any other
    // size is outside the whitelist.
    if bloom_size == 0 || !bloom_size.is_power_of_two() {
        return None;
    }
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
    classify_dynsym(symbol.info, symbol.other, symbol.shndx, symbol.value) == WhitelistClass::Count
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
    if bloom_size == 0 || !bloom_size.is_power_of_two() || shift >= 32 {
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
    // The word index mods by the size, which equals the loader's
    // mask exactly on the whitelisted power-of-two sizes (any other
    // size doubted above).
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
#[path = "elf_hash_tests.rs"]
mod hash_tests;
