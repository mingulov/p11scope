//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Hash-table count and lookup tests: validated SysV and GNU
//! extents, bounded name resolution, and loader-shaped fixtures.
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
fn gnu_hash_count_doubts_a_chain_region_past_the_section_end() {
    // Zero buckets with the chain region starting past the section
    // end: the table is truncated garbage, not an empty table — the
    // empty-region count only covers a chain region that starts
    // inside the span. (The per-word span checks would otherwise
    // misread the missing first word as an untouched empty region.)
    let mut table = [0u8; 16];
    table[0..4].copy_from_slice(&0u32.to_le_bytes());
    table[4..8].copy_from_slice(&1u32.to_le_bytes());
    table[8..12].copy_from_slice(&1u32.to_le_bytes());
    let read_at = |off: u64, len: usize| {
        table
            .get(off as usize..off as usize + len)
            .map(<[u8]>::to_vec)
    };
    assert_eq!(gnu_hash_symbol_count(0, 16, true, &read_at), None);
    // Control: the same header with the chain region starting
    // inside the span counts the empty region exactly.
    let mut table = [0u8; 16 + 8];
    table[0..4].copy_from_slice(&0u32.to_le_bytes());
    table[4..8].copy_from_slice(&1u32.to_le_bytes());
    table[8..12].copy_from_slice(&1u32.to_le_bytes());
    let read_at = |off: u64, len: usize| {
        table
            .get(off as usize..off as usize + len)
            .map(<[u8]>::to_vec)
    };
    assert_eq!(gnu_hash_symbol_count(0, 24, true, &read_at), Some(1));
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

#[test]
fn gnu_non_power_of_two_bloom_doubts() {
    // Devin 4 (fix4 ruling A): bloom_size 3 is not a power of two,
    // so glibc's mask and the crate's modulo disagree. gnu("aa")/64
    // is 91592: modulo picks word 2, the mask picks word 0. The
    // fixture sets the bits only in word 2 with an intact
    // bucket and chain: modulo-alone would resolve, but the shape
    // is outside the whitelist, so both the lookup and the count
    // doubt.
    let (dynsym, dynstr) = three_named_symbols();
    let hash = gnu_name_hash(b"aa");
    assert_ne!(
        (u64::from(hash) / 64) as usize % 3,
        (u64::from(hash) / 64) as usize & 2,
        "the fixture needs modulo and mask to disagree"
    );
    let mut table = Vec::new();
    table.extend_from_slice(&1u32.to_le_bytes());
    table.extend_from_slice(&1u32.to_le_bytes());
    table.extend_from_slice(&3u32.to_le_bytes());
    table.extend_from_slice(&5u32.to_le_bytes());
    let mut bloom = [0u64; 3];
    bloom[(u64::from(hash) / 64) as usize % 3] =
        (1u64 << (u64::from(hash) & 63)) | (1u64 << (u64::from(hash >> 5) & 63));
    for word in bloom {
        table.extend_from_slice(&word.to_le_bytes());
    }
    table.extend_from_slice(&1u32.to_le_bytes());
    table.extend_from_slice(&((hash & !1) | 1).to_le_bytes());
    let end = table.len() as u64;
    let read_at = |off: u64, len: usize| {
        table
            .get(off as usize..off as usize + len)
            .map(<[u8]>::to_vec)
    };
    assert!(
        !gnu_hash_resolves(0, end, &read_at, &dynsym, &dynstr, true, "aa"),
        "a non-power-of-two bloom doubts the lookup"
    );
    assert_eq!(
        gnu_hash_symbol_count(0, end, true, &read_at),
        None,
        "a non-power-of-two bloom doubts the count"
    );
}

#[test]
fn chain_walks_share_one_step_account() {
    // Ruling B: the extent count and the resolutions spend chain
    // steps from one per-open account — a starved account doubts,
    // and spend carries across walks.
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
    // One step cannot walk the two-word chain: doubt.
    let mut starved = ProofMeter::with_steps(1);
    let mut src = HashReads::probed(&read_at, &mut starved);
    let mut parsed = parse_gnu_table(0, 36, true, &mut src).unwrap();
    assert_eq!(gnu_count_from_parsed(&mut parsed, &mut src), None);
    // Ten steps fund the same walk: count.
    let mut funded = ProofMeter::with_steps(10);
    let mut src = HashReads::probed(&read_at, &mut funded);
    let mut parsed = parse_gnu_table(0, 36, true, &mut src).unwrap();
    assert_eq!(gnu_count_from_parsed(&mut parsed, &mut src), Some(3));
    assert!(
        funded.spend().bytes > 0,
        "the parse records its moved bytes on the meter"
    );
    // Three steps fund one walk but not two: the first count spends
    // two, the second finds one left and doubts.
    let mut shared = ProofMeter::with_steps(3);
    let mut src = HashReads::probed(&read_at, &mut shared);
    let mut parsed = parse_gnu_table(0, 36, true, &mut src).unwrap();
    assert_eq!(gnu_count_from_parsed(&mut parsed, &mut src), Some(3));
    let mut parsed = parse_gnu_table(0, 36, true, &mut src).unwrap();
    assert_eq!(gnu_count_from_parsed(&mut parsed, &mut src), None);
    assert!(shared.exhausted(), "the refused step names exhaustion");
}

#[test]
fn the_meter_charges_its_owner_once_on_every_outcome() {
    // The one meter per open: `run` charges the owner the whole
    // spend after the proof, whatever it returned — an `Err` arm
    // keeps its work, and the owner's refusal rides beside the
    // proof's own result instead of replacing it.
    struct Refusing(Vec<ProofSpend>);
    impl ProofCharge for Refusing {
        fn charge_proof(&mut self, spend: ProofSpend) -> Result<(), String> {
            self.0.push(spend);
            Err("owner spent".to_string())
        }
    }
    let table = [1u8; 64];
    let read_at = |off: u64, len: usize| {
        table
            .get(off as usize..off as usize + len)
            .map(<[u8]>::to_vec)
    };
    let mut owner = Refusing(Vec::new());
    let (result, charged) = ProofMeter::run(&mut owner, |meter| -> Result<(), String> {
        let mut src = HashReads::probed(&read_at, meter);
        assert!(src.read(0, 16).is_some());
        assert!(src.step());
        Err("proof refused".to_string())
    });
    assert_eq!(result, Err("proof refused".to_string()));
    assert_eq!(charged, Err("owner spent".to_string()));
    assert_eq!(
        owner.0,
        vec![ProofSpend {
            bytes: 16,
            steps: 1,
            exhausted: false
        }]
    );
    // A spent meter refuses the next step and names exhaustion; the
    // tally records it.
    let ((), spend) = ProofMeter::tallied(|meter| {
        let mut src = HashReads::over_bytes(&table, meter);
        // Bounded: a meter that never refused would fail here, not hang.
        let walked = (0..=MAX_HASH_CHAIN_SYMBOLS)
            .take_while(|_| src.step())
            .count();
        assert_eq!(walked, MAX_HASH_CHAIN_SYMBOLS);
        assert!(
            src.read(0, 65).is_none(),
            "a read past the bytes moves nothing"
        );
    });
    assert_eq!(
        spend,
        ProofSpend {
            bytes: 0,
            steps: MAX_HASH_CHAIN_SYMBOLS as u64,
            exhausted: true
        }
    );
}

/// Meters for the tests: a fresh one, and a nearly spent one for the
/// exhaustion cases.
impl ProofMeter {
    pub(crate) fn for_test() -> Self {
        Self::fresh()
    }

    pub(crate) fn with_steps(steps: u64) -> Self {
        Self {
            steps_left: steps,
            bytes: 0,
            exhausted: false,
        }
    }
}

/// Single-call SysV extent count for unit tests: one parse plus
/// the count walk on a fresh meter. Production parses once per
/// proof and shares the open's meter; see [`parse_sysv_table`] and
/// [`sysv_count_from_parsed`].
pub(crate) fn sysv_hash_symbol_count(
    hash_off: u64,
    hash_end: u64,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<u64> {
    let mut meter = ProofMeter::for_test();
    let mut src = HashReads::probed(read_at, &mut meter);
    let parsed = parse_sysv_table(hash_off, hash_end, &mut src)?;
    sysv_count_from_parsed(&parsed, &mut src)
}

/// Single-call GNU extent count for unit tests: one parse plus the
/// count walk on a fresh meter. Production parses once per proof
/// and shares the open's meter; see [`parse_gnu_table`] and
/// [`gnu_count_from_parsed`].
pub(crate) fn gnu_hash_symbol_count(
    hash_off: u64,
    hash_end: u64,
    class64: bool,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<u64> {
    let mut meter = ProofMeter::for_test();
    let mut src = HashReads::probed(read_at, &mut meter);
    let mut parsed = parse_gnu_table(hash_off, hash_end, class64, &mut src)?;
    gnu_count_from_parsed(&mut parsed, &mut src)
}

/// Single-name SysV lookup for unit tests: one parse plus one walk
/// on a fresh meter. Production parses once per proof, dedups the
/// names and shares the open's meter; see [`parse_sysv_table`] and
/// [`sysv_resolve_from_parsed`].
pub(crate) fn sysv_hash_resolves(
    hash_off: u64,
    hash_end: u64,
    hash_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    dynsym: &[u8],
    dynstr: &[u8],
    class64: bool,
    name: &str,
) -> bool {
    let mut meter = ProofMeter::for_test();
    let mut src = HashReads::probed(hash_at, &mut meter);
    let parsed = match parse_sysv_table(hash_off, hash_end, &mut src) {
        Some(parsed) => parsed,
        None => return false,
    };
    sysv_resolve_from_parsed(&parsed, dynsym, dynstr, class64, name, &mut src)
}

/// Single-name GNU lookup for unit tests: one parse plus one walk on
/// a fresh meter. Production parses once per proof, dedups the
/// names and shares the open's meter; see [`parse_gnu_table`] and
/// [`gnu_resolve_from_parsed`].
pub(crate) fn gnu_hash_resolves(
    hash_off: u64,
    hash_end: u64,
    hash_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    dynsym: &[u8],
    dynstr: &[u8],
    class64: bool,
    name: &str,
) -> bool {
    let mut meter = ProofMeter::for_test();
    let mut src = HashReads::probed(hash_at, &mut meter);
    let mut parsed = match parse_gnu_table(hash_off, hash_end, class64, &mut src) {
        Some(parsed) => parsed,
        None => return false,
    };
    gnu_resolve_from_parsed(&mut parsed, dynsym, dynstr, name, &mut src)
}
