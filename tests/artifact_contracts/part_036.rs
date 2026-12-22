
/// Keymeta Task 2 off-mode identity + routing contract (spec §8.5,
/// §8.6, §12.1): the FULL journal object carries the base pair plus
/// the length pair with the `EVIDENCE_START` stash (P0 carries the
/// base pair only); the base roots reference no length code, so
/// their linked instruction streams cannot move through
/// shared-helper growth; the length wrappers carry the insert-failure
/// bump and the stash delete; the P0 flavor omits the length
/// programs by feature gate. Builds that omit the journal object
/// carry no length surface; the positive runs in journal builds.
#[test]
fn keymeta_task2_length_capture_off_mode_identity_and_routing() {
    if p11scope::EBPF_JOURNAL_OBJECT.is_empty() {
        assert_ne!(
            env!("P11SCOPE_JOURNAL_ENABLED"),
            "1",
            "a journal-enabled build must embed the journal object"
        );
        return;
    }
    let p0 = cfg!(feature = "stub-object-attributes");
    let object =
        aya_obj::Object::parse(p11scope::EBPF_JOURNAL_OBJECT).expect("journal bytes parse");
    let programs: BTreeSet<&str> = object.programs.keys().map(String::as_str).collect();
    for root in ["p11_entry_journal", "p11_return_journal"] {
        assert!(
            programs.contains(root),
            "the journal object carries the base pair ({root} missing)"
        );
    }
    for root in ["p11_entry", "p11_return"] {
        assert!(
            !programs.contains(root),
            "no ordinary root leaks into the journal object ({root} present)"
        );
    }
    let length = ["p11_entry_journal_length", "p11_return_journal_length"];
    if p0 {
        for root in length {
            assert!(
                !programs.contains(root),
                "the P0 journal flavor omits the length programs ({root} present)"
            );
        }
    } else {
        for root in length {
            assert!(
                programs.contains(root),
                "the FULL journal object carries the length pair ({root} missing)"
            );
        }
    }
    let stash = object
        .maps
        .get("EVIDENCE_START")
        .expect("the journal object carries the EVIDENCE_START stash");
    assert_eq!(
        (
            stash.map_type(),
            stash.key_size(),
            stash.value_size(),
            stash.max_entries(),
            stash.map_flags()
        ),
        (1, 16, 32, 16_384, 0),
        "EVIDENCE_START shape is exact (Hash, 16, 32, 16384, 0)"
    );
    // The length evidence counters ride the shared EVIDENCE cells
    // (spec §8.2: new cells beside the existing accounting): 9 base
    // + 2 length + 2 v081 nesting cells.
    let evidence = object
        .maps
        .get("EVIDENCE")
        .expect("the journal object carries EVIDENCE");
    assert_eq!(
        evidence.max_entries(),
        13,
        "EVIDENCE carries the two length cells"
    );
    // Base-region purity: no length reference (adapter or stash) may
    // appear before the length-programs marker, so base-program
    // instruction streams cannot gain length code through shared
    // growth. The length region carries the full discipline: both
    // adapters, the stash insert/remove, and both evidence bumps.
    let roots = read("crates/ebpf/src/journal_roots.rs");
    assert!(
        roots.contains("#[cfg(not(feature = \"stub-object-attributes\"))]"),
        "the length programs sit behind the P0 feature gate"
    );
    let marker = "// Length programs (v0.8.0 keymeta Task 2";
    let at = roots
        .find(marker)
        .unwrap_or_else(|| panic!("journal_roots.rs carries the length-programs marker"));
    let (base_region, length_region) = roots.split_at(at);
    for banned in ["adapter_length_", "EVIDENCE_START"] {
        assert!(
            !base_region.contains(banned),
            "the base region references no length code ({banned} leaked)"
        );
    }
    for required in [
        "p11_entry_journal_length",
        "p11_return_journal_length",
        "adapter_length_entry",
        "adapter_length_return",
        "EVIDENCE_START",
        "EVIDENCE_LENGTH_INSERT_FAILURES",
        "EVIDENCE_LENGTH_STASH_MISMATCHES",
    ] {
        assert!(
            length_region.contains(required),
            "the length region carries {required}"
        );
    }
    // The stash map is journal-gated in the loader object.
    let main = read("crates/ebpf/src/main.rs");
    let stash_line = main
        .lines()
        .position(|line| line.contains("static EVIDENCE_START"))
        .expect("main.rs defines the EVIDENCE_START map");
    assert!(
        main.lines()
            .skip(stash_line.saturating_sub(3))
            .take(3)
            .any(|line| line.contains("p11scope_journal_roots")),
        "EVIDENCE_START is journal-gated"
    );
    // The shared evidence vocabulary pins the grown cell count.
    assert!(
        split_sources::read("crates/ebpf-common/src/lib.rs")
            .contains("pub const EVIDENCE_CELLS: u32 = 13;"),
        "EVIDENCE_CELLS pins the two length cells plus the two v081 nesting cells"
    );
}

/// The sole text subprogram whose name ends with `symbol`, as
/// (section, address, size): the relay chain is read from the
/// embedded object, never from source text.
fn journal_text_symbol(file: &object::File<'_>, symbol: &str) -> (object::SectionIndex, u64, u64) {
    use object::{Object as _, ObjectSymbol as _};
    let mut matches = file.symbols().filter_map(|sym| {
        let name = sym.name().ok()?;
        if !name.ends_with(symbol) || sym.kind() != object::SymbolKind::Text {
            return None;
        }
        let object::SymbolSection::Section(section) = sym.section() else {
            return None;
        };
        Some((section, sym.address(), sym.size()))
    });
    let first = matches
        .next()
        .unwrap_or_else(|| panic!("the journal object carries the {symbol} subprogram"));
    assert!(
        matches.next().is_none(),
        "the journal object carries exactly one {symbol} subprogram"
    );
    assert!(first.2 > 0, "{symbol} carries instructions");
    first
}

/// Resolve every BPF call in `start..start + size` of one section to the
/// identity it targets, applying the loader's own relocation rule
/// (`aya-obj`, `relocation.rs`): a callee is looked up by its
/// `(section, address)` pair, never a bare address, because `.text`,
/// `uprobe` and `uretprobe` all start at address zero in a relocatable
/// object. An `R_BPF_64_32` against a section symbol targets
/// `(symbol section, symbol + (imm + 1) * 8)` (the instruction immediate
/// is the addend), against a named text symbol
/// `(symbol section, symbol)`; an unrelocated call is pc-relative in the
/// caller's own section (`(caller section, pc + 8 + imm * 8)`).
fn journal_call_targets(
    file: &object::File<'_>,
    section_index: object::SectionIndex,
    start: u64,
    size: u64,
) -> Vec<(object::SectionIndex, u64)> {
    use object::{Object as _, ObjectSection as _, ObjectSymbol as _};
    let section = file
        .section_by_index(section_index)
        .expect("caller section");
    let bytes = section.data().expect("caller section bytes");
    let relocations: BTreeMap<u64, object::Relocation> = section.relocations().collect();
    let mut targets = Vec::new();
    for offset in (start..start + size).step_by(8) {
        // The section-relative instruction offset: both the byte read and
        // the ELF `r_offset` relocation key live in this space (correct
        // for a nonzero `sh_addr` too).
        let at = offset - section.address();
        let insn = &bytes[at as usize..at as usize + 8];
        if insn[0] != 0x85 {
            continue;
        }
        let imm = i32::from_le_bytes([insn[4], insn[5], insn[6], insn[7]]);
        let target = match relocations.get(&at) {
            Some(relocation) => {
                let object::RelocationTarget::Symbol(index) = relocation.target() else {
                    panic!("a BPF call relocation targets a symbol");
                };
                let symbol = file.symbol_by_index(index).expect("call relocation symbol");
                let object::SymbolSection::Section(target_section) = symbol.section() else {
                    panic!("a BPF call relocation symbol belongs to a section");
                };
                let address = if symbol.kind() == object::SymbolKind::Section {
                    assert_eq!(
                        relocation.size(),
                        32,
                        "a BPF call relocation against a section symbol is R_BPF_64_32"
                    );
                    symbol.address() + (i64::from(imm) + 1) as u64 * 8
                } else {
                    symbol.address()
                };
                (target_section, address)
            }
            None => (
                section_index,
                at.wrapping_add_signed(8 + i64::from(imm) * 8),
            ),
        };
        targets.push(target);
    }
    targets
}

/// Length relay chain (fix16): the three relay shells commit the
/// suppressed inner's approved snapshot to the outer's pending row:
/// `relay_token` stamps the token (`completed == 2` keeps it out of
/// the ordinary path), `relay_length_entry` fetches under the
/// descriptor-derived mask and writes the row back, and
/// `relay_return_relayed` sends a filled row down the length path
/// (`return true`); the length roots route the completed-2 token to
/// the fill entry and resolve the trailer kind through
/// `length_endpoint_kind`.
///
/// What is pinned, and why: the same commit compiles to two BPF code
/// layouts (one extra instruction in `relay_length_entry` and
/// `stash_length_entry`), so their instruction bytes - and those of
/// the `p11_entry_journal_length` / `p11_return_journal_length` roots
/// that inline the shared journal body - are not reproducible across
/// builds and are checked structurally instead. `relay_token` (per
/// flavor) and `relay_return_relayed` are byte-identical in both
/// observed layouts, so they stay byte pins. Every relay subprogram
/// must exist; each root must contain a BPF call whose target
/// resolves to its relay subprogram's exact `(section, address)`
/// identity (relocation-aware, exactly as the loader looks a callee up
/// for the cross-section `R_BPF_64_32`); and
/// `relay_length_entry` must write the `EvidenceStart` row at its
/// `#[repr(C)]` offsets: after a `rS = 2` move, an
/// `*(u16 *)(rR + 0x12) = rS` store from the same source register
/// inside the following eight instructions names the row base `rR`,
/// and that base must take `*(u8 *)(rR + 0x10) = rS` (`ev_kind =
/// LENGTH_KIND_VSCALAR`), `*(u64 *)(rR + 0x8)` (the stamp) and
/// `*(u64 *)(rR + 0x0)` (the relayed length), in any order inside the
/// window, exactly once (`ev_flags = EV_FLAG_RELAYED` is the `rS = 2`
/// value itself). The length store's source is also validated, not just
/// its shape: it must differ from the constant seed and from the stamp
/// source, and its nearest preceding definition must be an `ldxdw` whose
/// base register derives from `r10` through moves and address adds (the
/// fetched-argument snapshot word), at offset zero of a base that adds a
/// constant displacement and an index register (a lane of an indexed
/// stack word array), so a store of the seed, the stamp or another
/// constant is not a filled row. The stamp store's source must itself be
/// an `r10`-derived stack load, not a constant. The check binds opcodes,
/// widths, struct offsets and the window's base/source roles: it does
/// not check `ev_layout` at 0x11 or anything outside the window, it does
/// not prove which stack slot holds the stamp, which lane the length
/// comes from (a neighboring lane at another displacement is not
/// excluded; the displacement itself is not pinned because the two code
/// layouts differ), or that the lane base is the fetched words rather
/// than another stack array, and the window is positional relative to
/// the move.
/// The offsets are struct constants (asserted in object_flow.rs), not
/// probe geometry, so what the check reads is layout-independent by
/// construction; the fill block is instruction-identical in both
/// observed layouts, and a layout that moved a store past the window
/// would fail loudly with a zero match count, never pass vacuously. The
/// positive runs in journal builds with the length pair (P0 omits it).
#[test]
fn length_relay_chain_pins_compiled_subprogram_bytes() {
    use object::{Object as _, ObjectSection as _, ObjectSymbol as _};
    use sha2::{Digest as _, Sha256};
    if p11scope::EBPF_JOURNAL_OBJECT.is_empty() {
        assert_ne!(
            env!("P11SCOPE_JOURNAL_ENABLED"),
            "1",
            "a journal-enabled build must embed the journal object"
        );
        return;
    }
    if cfg!(feature = "stub-object-attributes") {
        return;
    }
    let file = object::File::parse(p11scope::EBPF_JOURNAL_OBJECT).expect("journal bytes parse");
    // Only byte pins identical in both observed code layouts stay: the
    // entry token is the one geometry-dependent symbol (per flavor),
    // the return dispatch is geometry-free.
    let wide = cfg!(feature = "wide-detailed-2112");
    for (section_name, symbol, pin) in [
        (
            ".text",
            "relay_token",
            if wide {
                "cd55758665f16e11e1e5927fa33296511b51e407236adeb6d3fe606a5850fc42"
            } else {
                "05e2c912cb19fff71261b547c940ddd455e3391612285c95c0ffe8c1252a984c"
            },
        ),
        (
            ".text",
            "relay_return_relayed",
            "cf6f5ea2932358850bb6db881e8808f080fa70d7fc747d964a874c677c46d20f",
        ),
    ] {
        let section = file
            .section_by_name(section_name)
            .expect("the journal object carries the pinned section");
        let section_bytes = section.data().expect("pinned section bytes read");
        let matches: Vec<(u64, u64)> = file
            .symbols()
            .filter_map(|sym| {
                let name = sym.name().ok()?;
                if !name.ends_with(symbol)
                    || sym.kind() != object::SymbolKind::Text
                    || sym.section() != object::SymbolSection::Section(section.index())
                {
                    return None;
                }
                Some((sym.address(), sym.size()))
            })
            .collect();
        assert_eq!(
            matches.len(),
            1,
            "the journal object carries exactly one {symbol} text symbol in {section_name}"
        );
        let (address, size) = matches[0];
        assert!(size > 0, "{symbol} carries instructions");
        let start = (address - section.address()) as usize;
        let end = start + size as usize;
        let mut hasher = Sha256::new();
        hasher.update(&section_bytes[start..end]);
        let hex: String = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            hex, pin,
            "{symbol} compiled bytes changed: re-measure from the CI-built object"
        );
    }
    // The relay subprograms must exist, and each root must really call
    // its relay: the call is read from the object, resolving the
    // cross-section relocation (the root lives in its program section,
    // the relay in .text), so a dropped call cannot hide behind an
    // unchanged symbol.
    let (entry_section, entry_start, entry_size) =
        journal_text_symbol(&file, "p11_entry_journal_length");
    let (return_section, return_start, return_size) =
        journal_text_symbol(&file, "p11_return_journal_length");
    let (relay_section, relay_start, relay_size) = journal_text_symbol(&file, "relay_length_entry");
    let (relay_return_section, relay_return_start, _) =
        journal_text_symbol(&file, "relay_return_relayed");
    journal_text_symbol(&file, "relay_token");
    let entry_targets = journal_call_targets(&file, entry_section, entry_start, entry_size);
    assert!(
        entry_targets.contains(&(relay_section, relay_start)),
        "p11_entry_journal_length must call relay_length_entry at \
         section {} {relay_start:#x}: {entry_targets:?}",
        relay_section.0
    );
    let return_targets = journal_call_targets(&file, return_section, return_start, return_size);
    assert!(
        return_targets.contains(&(relay_return_section, relay_return_start)),
        "p11_return_journal_length must call relay_return_relayed at \
         section {} {relay_return_start:#x}: {return_targets:?}",
        relay_return_section.0
    );
    // The relay's fill writes the EvidenceStart row: `rS = 2` (the
    // EV_FLAG_RELAYED and LENGTH_KIND_VSCALAR value) followed by the
    // kind, flags, stamp and length stores at their struct offsets.
    let section = file.section_by_index(relay_section).expect("relay section");
    let bytes = section.data().expect("relay bytes");
    let insns: Vec<(u8, u8, u8, i16, i32)> = (relay_start..relay_start + relay_size)
        .step_by(8)
        .map(|offset| {
            let at = (offset - section.address()) as usize;
            let insn = &bytes[at..at + 8];
            (
                insn[0],
                insn[1] & 0xf,
                insn[1] >> 4,
                i16::from_le_bytes([insn[2], insn[3]]),
                i32::from_le_bytes([insn[4], insn[5], insn[6], insn[7]]),
            )
        })
        .collect();
    let mut filled_rows = 0;
    for (index, &(opcode, seed, _, _, imm)) in insns.iter().enumerate() {
        if opcode != 0xb7 || imm != 2 {
            continue;
        }
        let window = &insns[index + 1..insns.len().min(index + 9)];
        let Some(row) = window.iter().find_map(|&(op, dst, src, offset, _)| {
            (op == 0x6b && src == seed && offset == 0x12).then_some(dst)
        }) else {
            continue;
        };
        let kind = window.iter().any(|&(op, dst, src, offset, _)| {
            op == 0x73 && dst == row && src == seed && offset == 0x10
        });
        let Some((stamp_index, stamp_source)) =
            window
                .iter()
                .enumerate()
                .find_map(|(at, &(op, dst, src, offset, _))| {
                    (op == 0x7b && dst == row && offset == 0x8).then_some((index + 1 + at, src))
                })
        else {
            continue;
        };
        let Some(length_at) = window
            .iter()
            .position(|&(op, dst, _, offset, _)| op == 0x7b && dst == row && offset == 0x0)
        else {
            continue;
        };
        let length_index = index + 1 + length_at;
        let length_source = insns[length_index].2;
        // The length store must carry the relayed length: not the
        // constant seed, not the stamp, and its reaching definition must
        // be a lane (offset zero) of an indexed r10-based stack word
        // array (not proven to be the fetched words). The stamp store's
        // source must be a stack snapshot word too, not a constant or
        // the row.
        if kind
            && length_source != seed
            && length_source != stamp_source
            && journal_snapshot_source(&insns, length_index, length_source)
            && journal_lane_snapshot_source(&insns, length_index, length_source)
            && journal_snapshot_source(&insns, stamp_index, stamp_source)
        {
            filled_rows += 1;
        }
    }
    assert_eq!(
        filled_rows, 1,
        "relay_length_entry must write the filled row once: kind, flags, stamp and length at \
         their struct offsets, the length from the stack snapshot"
    );
}

/// The nearest preceding instruction in a BPF stream that defines
/// `register`, as `(index, opcode, source register, offset, immediate)`.
/// Stores use their `dst` as an address and define nothing; a call
/// clobbers r0-r5, so a later read of one of those has no statically
/// known definition; branches and the high half of `ld_imm64` define
/// nothing.
fn journal_reaching_definition(
    insns: &[(u8, u8, u8, i16, i32)],
    before: usize,
    register: u8,
) -> Option<(usize, u8, u8, i16, i32)> {
    for (index, &(op, dst, src, offset, imm)) in insns[..before].iter().enumerate().rev() {
        match op {
            0x00 => {}
            0x18 if dst == register || dst.wrapping_add(1) == register => {
                return Some((index, op, src, offset, imm));
            }
            _ if op & 0x07 == 0x03 => {}
            _ if op & 0x07 == 0x05 => {
                if op == 0x85 && register <= 5 {
                    return None;
                }
            }
            _ if dst == register => return Some((index, op, src, offset, imm)),
            _ => {}
        }
    }
    None
}

/// Whether `register` at instruction `before` is a lane of an indexed
/// stack word array: an `ldxdw` at offset zero whose base is `r10` plus
/// a constant displacement plus an index register. Pins the
/// indexed-array access shape without pinning any stack displacement,
/// so it is layout-stable. Residual: it does not prove the array is the
/// fetched words rather than another stack array, nor which lane (any
/// displacement keeps the shape).
fn journal_lane_snapshot_source(
    insns: &[(u8, u8, u8, i16, i32)],
    before: usize,
    register: u8,
) -> bool {
    let Some((load, 0x79, mut base, 0, _)) = journal_reaching_definition(insns, before, register)
    else {
        return false;
    };
    let (mut constant, mut indexed) = (false, false);
    for &(op, dst, src, _, imm) in insns[..load].iter().rev() {
        if op & 0x07 == 0x05 {
            if op == 0x85 && base <= 5 {
                return false;
            }
            continue;
        }
        if op & 0x07 == 0x03 || dst != base {
            continue;
        }
        match op {
            0xbf if imm == 0 => base = src,
            // `rB += imm` and `rB += rI` keep `rB` as the array base.
            0x07 => constant = true,
            0x0f => indexed = true,
            _ => return false,
        }
        if base == 10 {
            return constant && indexed;
        }
    }
    false
}

/// Whether `register` at instruction `before` holds a word of the fetched
/// argument snapshot: its nearest preceding definition is an `ldxdw`
/// whose base register derives from `r10` through moves and address adds
/// only (`rB = r10; rB += -0x40; rB += rI`). A constant (`rX = 2`) or the
/// START stamp (`rX = *(u64 *)(row + 0x8)`, based on the map row) fails.
/// Residual: it proves a stack load, not which stack slot.
fn journal_snapshot_source(insns: &[(u8, u8, u8, i16, i32)], before: usize, register: u8) -> bool {
    let Some((load, 0x79, mut base, _, _)) = journal_reaching_definition(insns, before, register)
    else {
        return false;
    };
    if base == 10 {
        return true;
    }
    // Trace the base as of the load itself: later instructions may
    // redefine it before the store.
    for &(op, dst, src, _, imm) in insns[..load].iter().rev() {
        if op & 0x07 == 0x05 {
            if op == 0x85 && base <= 5 {
                return false;
            }
            continue;
        }
        if op & 0x07 == 0x03 || dst != base {
            continue;
        }
        match op {
            0xbf if imm == 0 => base = src,
            // `rB += imm` and `rB += rI` keep `rB` as the base.
            0x07 | 0x0f => {}
            _ => return false,
        }
        if base == 10 {
            return true;
        }
    }
    base == 10
}

/// Task 7 dual-ABI read-list pin (spec §17.1 layer 3): the exact
/// per-(kind, layout) spans, payload lengths, struct ranges and
/// argument positions the BPF return reader and the userspace
/// decoder share. Expected values are transcribed from the spec,
/// not from the implementation consts; the shared adapter twins and
/// the LP64 bindgen oracle stay independent checks. The
/// compiled-path control drives the shared return adapter (the exact
/// body the BPF return calls) and asserts its observed reads equal
/// the pin — while a widened variant matches none of them, so the
/// pin catches a widened read.
#[test]
#[allow(clippy::type_complexity)]
fn task7_info_read_lists_pin_both_abis() {
    use p11scope_ebpf_common::LinuxLayout::{Ilp32, Lp64};
    use p11scope_ebpf_common::inventory_info::{
        INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN, INFO_LAYOUT_ILP32,
        INFO_LAYOUT_LP64, INFO_PAYLOAD_MAX, info_mechanism_arg, info_payload_len, info_pointer_arg,
        info_read_ranges, info_slot_arg, info_span_size,
    };
    use p11scope_ebpf_common::object_flow::{InfoReturnVerdict, InfoStart, adapter_info_return};
    use p11scope_ebpf_common::{FnByteReader, LinuxLayout};
    // (kind, layout, span, payload_len, ranges in struct order,
    // pointer arg, slot arg, mechanism arg)
    let cases: [(
        u8,
        LinuxLayout,
        u8,
        u16,
        u8,
        &[(u16, u16)],
        u8,
        Option<u8>,
        Option<u8>,
    ); 6] = [
        (
            INFO_KIND_PROVIDER,
            Lp64,
            INFO_LAYOUT_LP64,
            88,
            76,
            &[(0, 34), (40, 42)],
            0,
            None,
            None,
        ),
        (
            INFO_KIND_PROVIDER,
            Ilp32,
            INFO_LAYOUT_ILP32,
            76,
            72,
            &[(0, 34), (36, 38)],
            0,
            None,
            None,
        ),
        (
            INFO_KIND_TOKEN,
            Lp64,
            INFO_LAYOUT_LP64,
            208,
            76,
            &[(32, 48), (96, 8), (136, 16), (184, 4)],
            1,
            Some(0),
            None,
        ),
        (
            INFO_KIND_TOKEN,
            Ilp32,
            INFO_LAYOUT_ILP32,
            160,
            64,
            &[(32, 48), (96, 4), (116, 8), (140, 4)],
            1,
            Some(0),
            None,
        ),
        (
            INFO_KIND_MECHANISM,
            Lp64,
            INFO_LAYOUT_LP64,
            24,
            24,
            &[(0, 24)],
            2,
            Some(0),
            Some(1),
        ),
        (
            INFO_KIND_MECHANISM,
            Ilp32,
            INFO_LAYOUT_ILP32,
            12,
            12,
            &[(0, 12)],
            2,
            Some(0),
            Some(1),
        ),
    ];
    for (kind, layout, layout_code, span, payload_len, ranges, pointer, slot, mechanism) in cases {
        let label = format!("kind {kind} layout {layout_code}");
        assert_eq!(info_span_size(kind, layout), Some(span), "{label}: span");
        assert_eq!(
            info_payload_len(kind, layout),
            Some(payload_len),
            "{label}: payload len"
        );
        let list = info_read_ranges(kind, layout).expect("{label}: ranges exist");
        assert_eq!(list.count as usize, ranges.len(), "{label}: range count");
        assert_eq!(&list.ranges[..ranges.len()], ranges, "{label}: ranges");
        assert_eq!(
            info_pointer_arg(kind),
            Some(pointer),
            "{label}: pointer arg"
        );
        assert_eq!(info_slot_arg(kind), slot, "{label}: slot arg");
        assert_eq!(
            info_mechanism_arg(kind),
            mechanism,
            "{label}: mechanism arg"
        );
        // Compiled path: the shared return adapter reads exactly the
        // pinned ranges on CKR_OK.
        let base = 0x1000u64;
        let stash = InfoStart {
            info_ptr: base,
            slot: 3,
            mechanism: 5,
            kind,
            layout: layout_code,
            reserved: [0; 6],
        };
        let mut observed = Vec::new();
        let mut payload = [0u8; INFO_PAYLOAD_MAX];
        let verdict = {
            let observed = &mut observed;
            let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                observed.push((address - base, out.len()));
                out.fill(0xAA);
                Ok(())
            });
            adapter_info_return(&stash, 0, layout, &mut payload, &mut reader)
        };
        assert_eq!(
            verdict,
            InfoReturnVerdict::Emit(payload_len),
            "{label}: emits"
        );
        let observed: Vec<(u64, usize)> = observed;
        let expected: Vec<(u64, usize)> = ranges
            .iter()
            .map(|(off, len)| (u64::from(*off), usize::from(*len)))
            .collect();
        assert_eq!(observed, expected, "{label}: adapter reads the pin");
        // Negative control: a widened variant (one byte past the end
        // of every range) matches none of the observed reads.
        for (off, len) in ranges {
            let widened = (u64::from(*off), usize::from(*len) + 1);
            assert!(
                !observed.contains(&widened),
                "{label}: widened read {widened:?} is not observed"
            );
        }
    }
    // Unknown kinds refuse on both ABIs.
    for kind in [0u8, 4, 9, 255] {
        for layout in [Lp64, Ilp32] {
            assert_eq!(info_span_size(kind, layout), None, "kind {kind}: no span");
            assert_eq!(
                info_payload_len(kind, layout),
                None,
                "kind {kind}: no payload"
            );
            assert_eq!(
                info_read_ranges(kind, layout),
                None,
                "kind {kind}: no ranges"
            );
        }
        assert_eq!(info_pointer_arg(kind), None, "kind {kind}: no pointer arg");
        assert_eq!(info_slot_arg(kind), None, "kind {kind}: no slot arg");
        assert_eq!(
            info_mechanism_arg(kind),
            None,
            "kind {kind}: no mechanism arg"
        );
    }
}
