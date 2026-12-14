//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Hash-table symbol counts: validated SysV and GNU extents behind
//! the chain-symbol cap. [`crate::elf_agreement`] consumes them for
//! the section/dynamic agreement proof, plus the bounded name
//! lookups that prove a found export loader-resolvable. Every table
//! parses once per proof and every chain walk spends from the one
//! per-open [`HashWorkBudget`], so duplicate names and hostile
//! chains multiply nothing.
use crate::elf::MAX_HASH_CHAIN_SYMBOLS;
use crate::ranged_walk::{WhitelistClass, classify_dynsym, parse_symbol};
use std::collections::BTreeMap;

/// One GNU chain-extent fetch: chain words arrive in 4 KiB chunks
/// (like the maps probe's chunk), each read once and shared by the
/// extent count and every resolved name. A hostile chain costs at
/// most one chunk read per 1024 steps, never one read per word.
pub(crate) const HASH_CHAIN_CHUNK_BYTES: usize = 4096;

/// One proof's hash-work account (fix4 ruling B): every chain-walk
/// step the extent count and the name resolutions take spends from
/// the same per-open allowance of [`MAX_HASH_CHAIN_SYMBOLS`] steps,
/// and every probe read records its moved bytes. The caller creates
/// one per proof and shares it across the agreement and resolution
/// halves; exhaustion doubts that file (the walks fail closed) while
/// the drain continues. The byte/step tallies feed the caller's
/// pass-budget charge.
#[derive(Debug, Clone)]
pub(crate) struct HashWorkBudget {
    steps_left: u64,
    bytes: u64,
    exhausted: bool,
}

impl HashWorkBudget {
    /// A fresh per-open account: the full step allowance, no reads.
    pub(crate) fn per_open() -> Self {
        Self {
            steps_left: MAX_HASH_CHAIN_SYMBOLS as u64,
            bytes: 0,
            exhausted: false,
        }
    }

    /// An account resumed at a prior spend (a fallback proof shares
    /// the per-open allowance with the proof that declined before
    /// it, never a second full one).
    pub(crate) fn resumed(steps_spent: u64, bytes: u64) -> Self {
        let steps_left = (MAX_HASH_CHAIN_SYMBOLS as u64).saturating_sub(steps_spent);
        Self {
            exhausted: steps_left == 0 && steps_spent > 0,
            steps_left,
            bytes,
        }
    }

    /// A nearly-spent account for exhaustion tests.
    #[cfg(test)]
    pub(crate) fn with_steps(steps: u64) -> Self {
        Self {
            steps_left: steps,
            bytes: 0,
            exhausted: false,
        }
    }

    /// Spend one chain-walk step; false exhausts the proof into doubt.
    fn spend_step(&mut self) -> bool {
        if self.steps_left == 0 {
            self.exhausted = true;
            return false;
        }
        self.steps_left -= 1;
        true
    }

    /// A step spend was refused: the proof doubted on the exhausted
    /// account, which the gap reasons name as their own cause.
    pub(crate) fn exhausted(&self) -> bool {
        self.exhausted
    }

    /// Steps spent so far, for the caller's work charge.
    pub(crate) fn steps_spent(&self) -> u64 {
        (MAX_HASH_CHAIN_SYMBOLS as u64).saturating_sub(self.steps_left)
    }

    /// Bytes moved so far, for the caller's byte charge.
    pub(crate) fn bytes_moved(&self) -> u64 {
        self.bytes
    }
}

/// One hash-table probe read through the caller's reader, charging
/// its moved bytes to the proof's account.
fn probe_read(
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    budget: &mut HashWorkBudget,
    offset: u64,
    len: usize,
) -> Option<Vec<u8>> {
    let bytes = read_at(offset, len)?;
    budget.bytes = budget.bytes.saturating_add(bytes.len() as u64);
    Some(bytes)
}

/// A SysV hash table parsed once: the bucket and chain arrays
/// fetched in one read, shared by the extent count and every
/// resolved name. Words are read through [`sysv_word`], which fails
/// closed past the arrays instead of panicking.
pub(crate) struct ParsedSysv {
    nbucket: u32,
    nchain: u32,
    buckets: Vec<u8>,
    chains: Vec<u8>,
}

/// One word of a parsed SysV array: `None` past the array end.
fn sysv_word(bytes: &[u8], i: usize) -> Option<u32> {
    let at = i.checked_mul(4)?;
    let end = at.checked_add(4)?;
    bytes
        .get(at..end)
        .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
}

/// Parse a SysV hash table once: the header plus both arrays in
/// two reads, clipped to the proven span. A word the span cuts is
/// simply absent from the parse, and only the walks that need it
/// fail — exactly the old per-word span checks. Degenerate or
/// over-cap headers doubt; the reads charge to the proof's account.
pub(crate) fn parse_sysv_table(
    hash_off: u64,
    hash_end: u64,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    budget: &mut HashWorkBudget,
) -> Option<ParsedSysv> {
    if hash_off.checked_add(8)? > hash_end {
        return None;
    }
    let header = probe_read(read_at, budget, hash_off, 8)?;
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
    let arrays_end = arrays_off.checked_add(arrays_len)?;
    let fetch_len = arrays_end.min(hash_end).saturating_sub(arrays_off);
    let arrays = if fetch_len == 0 {
        Vec::new()
    } else {
        probe_read(read_at, budget, arrays_off, fetch_len as usize).unwrap_or_default()
    };
    let mut arrays = arrays;
    let split = (nbucket as usize * 4).min(arrays.len());
    let chains = arrays.split_off(split);
    Some(ParsedSysv {
        nbucket,
        nchain,
        buckets: arrays,
        chains,
    })
}

/// Symbol count from a parsed SysV table: the loader resolves through
/// buckets and chains, so bare `nchain` is not a bound — a file can
/// lower it while its chains still resolve higher symbols. The count
/// covers the highest reachable index instead, and only over a proven
/// structure: every nonzero bucket and every chain link sits inside
/// `nchain`, and every bucket's walk ends. Anything invalid,
/// degenerate, truncated or unproven doubts. The walks run in memory
/// over the parsed arrays and spend from the proof's shared step
/// account; the linear link scan is bounded by the fetched arrays.
pub(crate) fn sysv_count_from_parsed(
    parsed: &ParsedSysv,
    budget: &mut HashWorkBudget,
) -> Option<u64> {
    let (nbucket, nchain) = (parsed.nbucket, parsed.nchain);
    // The count needs the whole arrays inside the span; a clipped
    // parse doubts (resolution tolerates the cut word by word).
    if parsed.buckets.len() < nbucket as usize * 4 || parsed.chains.len() < nchain as usize * 4 {
        return None;
    }
    // Every link sits inside the chain array: 0 ends a walk, any
    // other value must index a link. A lowered `nchain` over live
    // higher chains fails here.
    for i in 0..nchain as usize {
        if sysv_word(&parsed.chains, i)? >= nchain {
            return None;
        }
    }
    // Every bucket's walk ends within the shared step account and
    // only visits links; the count covers the highest reachable
    // index. (A valid table's walks partition the links, so shared
    // or cyclic walks that outrun the account are malformed.)
    let mut reached: u64 = 0;
    let mut visited_any = false;
    for b in 0..nbucket as usize {
        let mut index = sysv_word(&parsed.buckets, b)?;
        if index >= nchain {
            return None;
        }
        while index != 0 {
            visited_any = true;
            reached = reached.max(index as u64);
            if !budget.spend_step() {
                return None;
            }
            index = sysv_word(&parsed.chains, index as usize)?;
        }
    }
    Some(if visited_any { reached + 1 } else { 0 })
}

/// Whether `name` resolves through a parsed SysV table: bucket
/// selection, then the chain walk with a name-and-definition compare
/// at every step, exactly the loader's acceptance. Every index stays
/// inside its array and the proven `dynsym` bytes; the walk takes at
/// most `nchain` steps, so cyclic tables fail instead of spinning,
/// and spends from the proof's shared step account. Anything
/// malformed, truncated or unproven fails closed. The extent
/// counters validate the table's structure separately (agreement
/// gates on both); this proves reachability.
pub(crate) fn sysv_resolve_from_parsed(
    parsed: &ParsedSysv,
    dynsym: &[u8],
    dynstr: &[u8],
    class64: bool,
    name: &str,
    budget: &mut HashWorkBudget,
) -> bool {
    let (nbucket, nchain) = (parsed.nbucket, parsed.nchain);
    let hash = sysv_name_hash(name.as_bytes());
    let mut index = match sysv_word(&parsed.buckets, (hash % nbucket) as usize) {
        Some(index) => index,
        None => return false,
    };
    let mut steps: u64 = 0;
    while index != 0 {
        if steps >= nchain as u64 {
            return false;
        }
        steps += 1;
        if !budget.spend_step() {
            return false;
        }
        if index >= nchain {
            return false;
        }
        if hash_reached_symbol_named(dynsym, dynstr, class64, index as u64, name.as_bytes()) {
            return true;
        }
        index = match sysv_word(&parsed.chains, index as usize) {
            Some(index) => index,
            None => return false,
        };
    }
    false
}

/// A GNU hash table parsed once: the header fields and buckets
/// fetched up front, chain words paged in through a chunk cache
/// shared by the extent count and every resolved name.
pub(crate) struct ParsedGnu {
    nbuckets: u32,
    symoffset: u32,
    bloom_size: u32,
    shift: u32,
    class64: bool,
    hash_off: u64,
    hash_end: u64,
    buckets: Vec<u8>,
    chain_off: u64,
    chunks: BTreeMap<u64, Vec<u8>>,
}

impl ParsedGnu {
    /// One chain word by its index from the chain base: the covering
    /// [`HASH_CHAIN_CHUNK_BYTES`] chunk is fetched once (charged to
    /// the proof's account) and shared by every later word in it.
    /// `None` past the proven span or on any short read.
    fn chain_word(
        &mut self,
        from_base: u64,
        read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
        budget: &mut HashWorkBudget,
    ) -> Option<u32> {
        let rel = from_base.checked_mul(4)?;
        let at = self.chain_off.checked_add(rel)?;
        if at.checked_add(4)? > self.hash_end {
            return None;
        }
        let chunk_base = self
            .chain_off
            .checked_add(rel / HASH_CHAIN_CHUNK_BYTES as u64 * HASH_CHAIN_CHUNK_BYTES as u64)?;
        if !self.chunks.contains_key(&chunk_base) {
            let len = (HASH_CHAIN_CHUNK_BYTES as u64).min(self.hash_end.checked_sub(chunk_base)?)
                as usize;
            let bytes = probe_read(read_at, budget, chunk_base, len)?;
            if bytes.len() < len {
                return None;
            }
            self.chunks.insert(chunk_base, bytes);
        }
        let chunk = self.chunks.get(&chunk_base)?;
        let off = usize::try_from(at.checked_sub(chunk_base)?).ok()?;
        let end = off.checked_add(4)?;
        chunk
            .get(off..end)
            .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
    }
}

/// Parse a GNU hash table once: the header plus the buckets in two
/// reads, clipped to the proven span. The chain extent stays paged:
/// its length is unknown until the terminating low bit, so words
/// fault in through the parse's chunk cache as the walks need them.
/// Degenerate, over-cap or non-whitelisted headers doubt; the reads
/// charge to the proof's account.
pub(crate) fn parse_gnu_table(
    hash_off: u64,
    hash_end: u64,
    class64: bool,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    budget: &mut HashWorkBudget,
) -> Option<ParsedGnu> {
    if hash_off.checked_add(16)? > hash_end {
        return None;
    }
    let header = probe_read(read_at, budget, hash_off, 16)?;
    if header.len() < 16 {
        return None;
    }
    let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
    let (nbuckets, symoffset, bloom_size, shift) = (word(0), word(4), word(8), word(12));
    // Buckets are one word each: past the chain-symbol cap the walk
    // account cannot prove the table anyway, and the read stays
    // small. Zero buckets parse (the count walks from `symoffset`
    // exactly as before); resolution rejects them, since the loader
    // divides by the bucket count.
    if (nbuckets as u64) > MAX_HASH_CHAIN_SYMBOLS as u64 {
        return None;
    }
    // The loader masks the bloom index, so only a nonzero
    // power-of-two size reads the words the loader reads; any other
    // size is outside the whitelist. The shift rides along for
    // resolution, which fails a wild one closed (the loader crashes
    // there instead of resolving); the count never reads it.
    if bloom_size == 0 || !bloom_size.is_power_of_two() {
        return None;
    }
    let bloom_word = if class64 { 8u64 } else { 4u64 };
    let buckets_off = hash_off
        .checked_add(16)?
        .checked_add((bloom_size as u64).checked_mul(bloom_word)?)?;
    let chain_off = buckets_off.checked_add((nbuckets as u64).checked_mul(4)?)?;
    if chain_off > hash_end {
        return None;
    }
    // Buckets arrive clipped to the proven span: a word the span
    // cuts is absent, and only the walks that need it fail — exactly
    // the old per-word span checks. The count below still requires
    // the whole array.
    let buckets_end = buckets_off.checked_add((nbuckets as u64).checked_mul(4)?)?;
    let buckets_len = buckets_end.min(hash_end).saturating_sub(buckets_off);
    let buckets = if buckets_len == 0 {
        Vec::new()
    } else {
        probe_read(read_at, budget, buckets_off, buckets_len as usize).unwrap_or_default()
    };
    Some(ParsedGnu {
        nbuckets,
        symoffset,
        bloom_size,
        shift,
        class64,
        hash_off,
        hash_end,
        buckets,
        chain_off,
        chunks: BTreeMap::new(),
    })
}

/// One bucket of a parsed GNU table: `None` past the buckets.
fn gnu_bucket(parsed: &ParsedGnu, i: usize) -> Option<u32> {
    let at = i.checked_mul(4)?;
    let end = at.checked_add(4)?;
    parsed
        .buckets
        .get(at..end)
        .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
}

/// Symbol count from a parsed GNU table: each bucket starts one
/// chain run, so the table ends where the run starting at the
/// highest bucket value ends — walking from `symoffset` would stop
/// at the first run's low bit and undercount every multi-bucket
/// table (a too-small runtime extent agrees against a truncated
/// section table, clearing a miss the loader would resolve). Like
/// the `object` crate's `GnuHashTable::symbol_table_length`, the
/// walk starts at the maximum bucket value, floored at `symoffset`
/// (empty-bucket zeros sit below the chain base; the floor keeps the
/// single-bucket behavior, including the empty-region count, exact).
/// Chain words page through the parse's chunk cache and every step
/// spends from the proof's shared account. An empty chain region
/// (the section ends where the chain would start) counts exactly
/// `symoffset`, but only when every bucket is zero: a headed chain
/// has no word inside the section, and the loader reads that word
/// past the section end, so a nonzero bucket whose chain word is
/// missing is truncated, never empty. A nonzero bucket below
/// `symoffset` is malformed on its face (no chain word exists for
/// it) and doubts too. A chain that runs past the section end is
/// truncated, never a count.
pub(crate) fn gnu_count_from_parsed(
    parsed: &mut ParsedGnu,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    budget: &mut HashWorkBudget,
) -> Option<u64> {
    // The count needs the whole bucket array inside the span; a
    // clipped parse doubts (resolution tolerates the cut word by
    // word).
    if parsed.buckets.len() < parsed.nbuckets as usize * 4 {
        return None;
    }
    let mut start = parsed.symoffset as u64;
    let mut any_nonzero = false;
    for slot in parsed.buckets.as_chunks::<4>().0 {
        let bucket = u32::from_le_bytes(*slot);
        if bucket != 0 {
            // Chain indices start at `symoffset`: a headed
            // bucket below it has no chain word anywhere.
            if (bucket as u64) < parsed.symoffset as u64 {
                return None;
            }
            any_nonzero = true;
        }
        start = start.max(bucket as u64);
    }
    let mut index = start;
    loop {
        if !budget.spend_step() {
            return None;
        }
        let from_base = index.checked_sub(parsed.symoffset as u64)?;
        let Some(entry) = parsed.chain_word(from_base, read_at, budget) else {
            // The section ends here: an untouched chain region is
            // empty only when no bucket heads a chain (nothing past
            // the head); a headed chain whose word is missing reads
            // past the section end in the loader, so it is cut —
            // and a highest bucket past the head with no chain word
            // is a truncation, never an empty table.
            return if index == parsed.symoffset as u64 && !any_nonzero {
                Some(index)
            } else {
                None
            };
        };
        index += 1;
        if entry & 1 == 1 {
            return Some(index);
        }
    }
}

/// Whether `name` resolves through a parsed GNU table: bucket
/// selection, bloom rejection, then the chain run with a
/// hash-and-name compare at every step, exactly the loader's
/// acceptance. Buckets come from the parse; the bloom word is one
/// span-checked read (the bloom's size is unbounded, so it stays
/// unpaged); chain words page through the parse's chunk cache and
/// every run step spends from the proof's shared account. The bloom
/// bit test masks the bit number to the word width, matching the
/// observed x86-64 loader (a `shl` masks its count). Chain words and
/// reached symbols must sit inside the proven spans. Anything
/// malformed, truncated or unproven fails closed.
pub(crate) fn gnu_resolve_from_parsed(
    parsed: &mut ParsedGnu,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    dynsym: &[u8],
    dynstr: &[u8],
    name: &str,
    budget: &mut HashWorkBudget,
) -> bool {
    let (nbuckets, symoffset, bloom_size, shift) = (
        parsed.nbuckets,
        parsed.symoffset,
        parsed.bloom_size,
        parsed.shift,
    );
    // The loader divides by the bucket count and shifts by `shift`:
    // zero buckets or a wild shift crash it instead of resolving.
    if nbuckets == 0 || shift >= 32 {
        return false;
    }
    let class64 = parsed.class64;
    let (hash_off, hash_end) = (parsed.hash_off, parsed.hash_end);
    let hash = gnu_name_hash(name.as_bytes());
    let bucket = match gnu_bucket(parsed, (hash % nbuckets) as usize) {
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
    // size doubted at parse).
    let bits = if class64 { 64u64 } else { 32u64 };
    let bloom_word = if class64 { 8u64 } else { 4u64 };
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
    let bloom = match probe_read(read_at, budget, bloom_at, bloom_word as usize) {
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
    loop {
        if !budget.spend_step() {
            return false;
        }
        let from_base = match index.checked_sub(symoffset as u64) {
            Some(from) => from,
            None => return false,
        };
        let entry = match parsed.chain_word(from_base, read_at, budget) {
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

/// Single-call SysV extent count for unit tests: one parse plus
/// the count walk on a fresh account. Production parses once per
/// proof and shares the account; see [`parse_sysv_table`] and
/// [`sysv_count_from_parsed`].
#[cfg(test)]
pub(crate) fn sysv_hash_symbol_count(
    hash_off: u64,
    hash_end: u64,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<u64> {
    let mut budget = HashWorkBudget::per_open();
    let parsed = parse_sysv_table(hash_off, hash_end, read_at, &mut budget)?;
    sysv_count_from_parsed(&parsed, &mut budget)
}

/// Single-call GNU extent count for unit tests: one parse plus the
/// count walk on a fresh account. Production parses once per proof
/// and shares the account; see [`parse_gnu_table`] and
/// [`gnu_count_from_parsed`].
#[cfg(test)]
pub(crate) fn gnu_hash_symbol_count(
    hash_off: u64,
    hash_end: u64,
    class64: bool,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<u64> {
    let mut budget = HashWorkBudget::per_open();
    let mut parsed = parse_gnu_table(hash_off, hash_end, class64, read_at, &mut budget)?;
    gnu_count_from_parsed(&mut parsed, read_at, &mut budget)
}

/// Single-name SysV lookup for unit tests: one parse plus one walk
/// on a fresh account. Production parses once per proof, dedups the
/// names and shares the account; see [`parse_sysv_table`] and
/// [`sysv_resolve_from_parsed`].
#[cfg(test)]
pub(crate) fn sysv_hash_resolves(
    hash_off: u64,
    hash_end: u64,
    hash_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    dynsym: &[u8],
    dynstr: &[u8],
    class64: bool,
    name: &str,
) -> bool {
    let mut budget = HashWorkBudget::per_open();
    let parsed = match parse_sysv_table(hash_off, hash_end, hash_at, &mut budget) {
        Some(parsed) => parsed,
        None => return false,
    };
    sysv_resolve_from_parsed(&parsed, dynsym, dynstr, class64, name, &mut budget)
}

/// Single-name GNU lookup for unit tests: one parse plus one walk on
/// a fresh account. Production parses once per proof, dedups the
/// names and shares the account; see [`parse_gnu_table`] and
/// [`gnu_resolve_from_parsed`].
#[cfg(test)]
pub(crate) fn gnu_hash_resolves(
    hash_off: u64,
    hash_end: u64,
    hash_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    dynsym: &[u8],
    dynstr: &[u8],
    class64: bool,
    name: &str,
) -> bool {
    let mut budget = HashWorkBudget::per_open();
    let mut parsed = match parse_gnu_table(hash_off, hash_end, class64, hash_at, &mut budget) {
        Some(parsed) => parsed,
        None => return false,
    };
    gnu_resolve_from_parsed(&mut parsed, hash_at, dynsym, dynstr, name, &mut budget)
}

#[cfg(test)]
#[path = "elf_hash_tests.rs"]
mod hash_tests;
