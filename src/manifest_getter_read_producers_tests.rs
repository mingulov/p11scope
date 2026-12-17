//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The compiled map test checks the transport. This inventory pins the
//! attribution at each producer, including failures without a ring row.
//! Parse the probe syntax without compiling kernel code into the host.

use std::collections::BTreeMap;
use syn::visit::{self, Visit};

#[derive(Debug, Default, PartialEq, Eq)]
struct Producer {
    public_increments: usize,
    // Branches that select just one diagnostic, without changing the
    // existing failure disposition (e.g. which of four arguments failed).
    selectors: Vec<syn::Expr>,
    // Getter source, read site and (for table words) slot expression.
    markers: Vec<syn::ExprTuple>,
}

impl<'ast> Visit<'ast> for Producer {
    fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
        if let [syn::Stmt::Macro(stmt)] = &branch.then_branch.stmts[..]
            && stmt.mac.path.is_ident("failed_read")
        {
            self.selectors.push(*branch.cond.clone());
        }
        visit::visit_expr_if(self, branch);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(), syn::Expr::Path(f) if f.path.is_ident("bump_discovery_counter"))
            && matches!(call.args.first(), Some(syn::Expr::Path(key))
                if key.path.is_ident("DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES"))
        {
            self.public_increments += 1;
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if mac.path.is_ident("failed_read") {
            let args = &mac.tokens;
            self.markers.push(syn::parse_quote!((#args)));
        }
    }
}

fn inventory(source: &str) -> BTreeMap<String, Producer> {
    let mut found = BTreeMap::new();
    for item in syn::parse_file(source).unwrap().items {
        if let syn::Item::Fn(function) = item {
            let mut producer = Producer::default();
            producer.visit_block(&function.block);
            if producer != Producer::default() {
                assert!(
                    found
                        .insert(function.sig.ident.to_string(), producer)
                        .is_none()
                );
            }
        }
    }
    found
}

#[test]
fn each_bounded_read_failure_has_its_own_getter_and_site() {
    let mut expected = BTreeMap::new();
    macro_rules! producer {
        ($function:ident, $count:literal, $conditions:tt, $($marker:tt),+ $(,)?) => {{
            let selectors: syn::ExprArray = syn::parse_quote!($conditions);
            let row = Producer {
                public_increments: $count,
                selectors: selectors.elems.into_iter().collect(),
                markers: vec![$(syn::parse_quote!($marker)),+],
            };
            expected.insert(stringify!($function).to_owned(), row);
        }};
    }
    producer!(
        function_list_entry_impl,
        1,
        [],
        (DISCOVERY_KIND_FUNCTION_LIST_RETURN, Argument0)
    );
    producer!(
        classify_export,
        0,
        [_failed.is_err()],
        (args.kind, OutputWord),
        (args.kind, NullOutput)
    );
    producer!(
        interface_entry_impl,
        1,
        [
            args.0.is_err(),
            args.1.is_err(),
            args.2.is_err(),
            args.3.is_err()
        ],
        (DISCOVERY_KIND_INTERFACE_RETURN, Argument0),
        (DISCOVERY_KIND_INTERFACE_RETURN, Argument1),
        (DISCOVERY_KIND_INTERFACE_RETURN, Argument2),
        (DISCOVERY_KIND_INTERFACE_RETURN, Argument3)
    );
    producer!(
        classify_selection_name,
        1,
        [],
        (DISCOVERY_KIND_INTERFACE_RETURN, RequestName)
    );
    producer!(
        classify_selection_version,
        1,
        [],
        (DISCOVERY_KIND_INTERFACE_RETURN, RequestVersion)
    );
    producer!(
        interface_list_entry_impl,
        1,
        [args.0.is_err(), args.1.is_err()],
        (DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, Argument0),
        (DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, Argument1)
    );
    producer!(
        interface_list_return_impl,
        2,
        [],
        (DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, ListCount),
        (DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, ListExtent)
    );
    producer!(
        classify_indirect_interface,
        1,
        [pointer == 0],
        (record_meta as u8, IndirectLayout),
        (record_meta as u8, NullOutput),
        (record_meta as u8, NullOutput),
        (record_meta as u8, OutputWord)
    );
    producer!(
        classify_direct_interface,
        1,
        [],
        (record_meta as u8, DirectLayout),
        (record_meta as u8, ReturnedName),
        (record_meta as u8, Interface)
    );
    producer!(
        emit_export,
        2,
        [],
        (payload.record_meta as u8, ExportLayout),
        (kind, NullTable),
        (kind, TableHeader),
        (kind, SlotAddress),
        (kind, SlotBounds),
        (kind, TableSlot, slot_index)
    );

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = std::fs::read_to_string(root.join("crates/ebpf/src/main.rs")).unwrap();
    assert_eq!(inventory(&source), expected);
}

// Unlike the syntax inventory, this goes through Aya's actual relocation
// of the embedded probe. No map is created or kernel program loaded.
#[cfg(feature = "getter-read-sites")]
#[test]
fn detailed_getter_producers_reference_the_private_map() {
    each_getter_lookup(|_, _| {});
}

#[cfg(feature = "getter-read-sites")]
fn each_getter_lookup(mut visit: impl FnMut(&aya_obj::Function, usize)) {
    let mut object = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let maps = std::mem::take(&mut object.maps);
    let sections = object.functions.keys().map(|(index, _)| *index).collect();
    let descriptors = maps.iter().enumerate().map(|(index, (name, map))| {
        let fd = if name == "GETTER_READS" {
            900
        } else {
            1000 + index as i32
        };
        (name.as_str(), fd, map)
    });
    object.relocate_maps(descriptors, &sections).unwrap();
    let mut expected = BTreeMap::from([
        ("function_list_entry", 1),
        ("function_list_return", 2),
        ("interface_entry", 6),
        ("interface_list_entry", 2),
        ("interface_list_return", 2),
        ("classify_indirect_interface", 4),
        ("classify_direct_interface", 3),
        ("emit_export", 6),
    ]);
    for function in object.functions.values() {
        let mut refs = 0;
        for (pc, insn) in function.instructions.iter().enumerate() {
            if insn.code == 0x18 && insn.src_reg() == 1 && insn.imm == 900 {
                visit(function, pc);
                refs += 1;
            }
        }
        if refs > 0 {
            // Non-inlined Rust functions have mangled symbol prefixes.
            let name = expected
                .keys()
                .copied()
                .find(|&name| function.name.ends_with(name))
                .unwrap_or_else(|| panic!("unexpected getter map reference in {}", function.name));
            assert_eq!(expected.remove(name), Some(refs), "{name}");
        }
    }
    assert!(
        expected.is_empty(),
        "missing getter producers: {expected:?}"
    );
}

// Inspect just the lifetime of the relocated map and the value returned
// by lookup. Other values have no authority to name the counter. Track
// copies, both lookup outcomes and jumps to shared update blocks.
#[cfg(feature = "getter-read-sites")]
mod lookup {
    use aya_obj::generated::bpf_insn as Insn;
    use std::collections::BTreeSet;

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Word {
        Other,
        One(usize),
        Map,
        Cell,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub(super) struct Update {
        pub(super) lookup: usize,
        pub(super) guard: usize,
        pub(super) delta: usize,
        pub(super) add: usize,
    }

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    struct Path {
        pc: usize,
        regs: [Word; 11],
        lookup: Option<usize>,
        guard: Option<usize>,
        write: Option<Update>,
    }

    pub(super) fn trace(
        code: &[Insn],
        start: usize,
        present: bool,
    ) -> Result<Option<Update>, usize> {
        use Word::{Cell, Map, One, Other};
        let mut regs = [Other; 11];
        regs[code[start].dst_reg() as usize] = Map;
        let mut work = vec![Path {
            pc: start + 2,
            regs,
            lookup: None,
            guard: None,
            write: None,
        }];
        let mut visited = BTreeSet::new();
        let mut ends = BTreeSet::new();
        while let Some(mut path) = work.pop() {
            let at = path.pc;
            if !visited.insert(path) {
                continue;
            }
            let insn = code.get(at).ok_or(at)?;
            let dst = insn.dst_reg() as usize;
            let src = insn.src_reg() as usize;
            let regs = &mut path.regs;
            path.pc += 1;
            let target = || (at + 1).checked_add_signed(insn.off as isize).ok_or(at);
            match insn.code {
                // BPF_FUNC_map_lookup_elem. Helpers overwrite R0..R5.
                0x85 if path.lookup.is_none() => {
                    if (insn.src_reg(), insn.imm, regs[1] == Map) != (0, 1, true) {
                        return Err(at);
                    }
                    path.lookup = Some(at);
                    regs.fill(Other);
                    regs[0] = Cell;
                }
                0x85 => {
                    if regs[1..].contains(&Cell) {
                        return Err(at);
                    }
                    regs[0] = Other;
                }
                0x95 => regs.fill(Other),
                0x05 => path.pc = target()?,
                0x15 | 0x55 if regs[dst] == Cell && insn.imm == 0 => {
                    path.guard = Some(at);
                    if (insn.code == 0x55) == present {
                        path.pc = target()?;
                    }
                }
                // Independent branch. Both successors owe the same update.
                op if matches!(op & 7, 5 | 6) => {
                    if regs[dst] == Cell || (op & 8 != 0 && regs[src] == Cell) {
                        return Err(at);
                    }
                    work.push(Path {
                        pc: target()?,
                        ..path
                    });
                }
                0xbf => regs[dst] = regs[src],
                0xb7 | 0xb4 => regs[dst] = if insn.imm == 1 { One(at) } else { Other },
                0x18 => {
                    regs[dst] = Other;
                    path.pc += 1;
                }
                // Only a guarded, non-fetching atomic ADD64 at offset zero
                // can consume this cell. Reject spills and extra stores.
                0xdb if regs[dst] == Cell => {
                    let One(delta) = regs[src] else {
                        return Err(at);
                    };
                    if !present || path.write.is_some() || (insn.off, insn.imm) != (0, 0) {
                        return Err(at);
                    }
                    path.write = Some(Update {
                        lookup: path.lookup.ok_or(at)?,
                        guard: path.guard.ok_or(at)?,
                        delta,
                        add: at,
                    });
                }
                // Only register stores consume a source register.
                op if matches!(op & 7, 2 | 3) => {
                    if regs[dst] == Cell || (op & 7 == 3 && regs[src] == Cell) {
                        return Err(at);
                    }
                }
                op if op & 7 == 1 => {
                    if regs[src] == Cell {
                        return Err(at);
                    }
                    regs[dst] = Other;
                }
                // An immediate ALU instruction's unused source nibble
                // is zero even when R0 holds the returned pointer.
                op if matches!(op & 7, 4 | 7) => {
                    if regs[dst] == Cell || (op & 8 != 0 && regs[src] == Cell) {
                        return Err(at);
                    }
                    regs[dst] = Other;
                }
                _ => return Err(at),
            }
            if path.regs.contains(&Cell) || path.regs.contains(&Map) {
                work.push(path);
            } else if path.guard.is_some() && path.write.is_some() == present {
                ends.insert(path.write);
            } else {
                return Err(at);
            }
        }
        if ends.len() != 1 {
            return Err(start);
        }
        Ok(ends.pop_first().unwrap())
    }
}

#[cfg(feature = "getter-read-sites")]
#[test]
fn getter_lookup_increments_its_own_cell() {
    use lookup::trace;
    each_getter_lookup(|function, pc| {
        let code = &function.instructions;
        let step = trace(code, pc, true)
            .unwrap_or_else(|at| panic!("{} lookup at {pc} failed at {at}", function.name))
            .unwrap();
        assert_eq!(trace(code, pc, false), Ok(None), "{}:{pc}", function.name);
        // Mutate the relocated instructions for every producer, including
        // sites with a common tail. A descriptor by itself proves no add.
        let mut changed = code.clone();
        let mut refuse = |at: usize, edit: fn(&mut aya_obj::generated::bpf_insn)| {
            edit(&mut changed[at]);
            assert!(
                trace(&changed, pc, true).is_err(),
                "{}:{pc} edit {at}",
                function.name
            );
            changed[at] = code[at];
        };
        refuse(pc, |i| i.set_dst_reg(10));
        refuse(step.lookup, |i| i.imm = 2);
        refuse(step.lookup, |i| i.set_src_reg(1));
        refuse(step.guard, |i| i.imm = 1);
        refuse(step.guard, |i| i.code ^= 0x40);
        refuse(step.add, |i| i.code = 0xb7); // no add
        refuse(step.add, |i| i.code = 0x7b); // plain store
        refuse(step.add, |i| i.set_dst_reg(10));
        refuse(step.add, |i| i.off = 8);
        refuse(step.add, |i| i.imm = 0x50);
        refuse(step.delta, |i| i.imm = 2);
        refuse(step.add, |i| i.set_src_reg(10));
        changed[step.add + 1] = code[step.add];
        assert_eq!(trace(&changed, pc, true), Err(step.add + 1));
        changed[step.add + 1] = code[step.add + 1];
        changed[step.guard].code ^= 0x40;
        assert!(trace(&changed, pc, false).is_err());
    });
}

// Require these decisions on the path into the classifier. A return in
// a nested or dead branch is not a guard for the top-level call.
#[test]
fn list_direct_address_requires_nonzero_checked_base() {
    use p11scope_ebpf_common::{
        LinuxLayout, interface_continuation_pack, interface_continuation_unpack, target_word_end,
    };
    use syn::{Block, Expr, Stmt, parse_quote};

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let file = std::fs::read_to_string(root.join("crates/ebpf/src/main.rs")).unwrap();
    let ast = syn::parse_file(&file).unwrap();
    // Check the caller-visible key too. The statement pin starts at
    // getter_read_failed's parameter and cannot see this calculation.
    let marker: syn::ItemMacro = syn::parse_str(
        r#"
        macro_rules! failed_read {
            ($kind:expr, $site:ident $(, $ordinal:expr)?) => {{
                #[cfg(feature = "getter-read-sites")]
                {
                    use p11scope_ebpf_common::getter_reads::{cell, Site};
                    let key = cell($kind, Site::$site) $(+ $ordinal as u32)?;
                    getter_read_failed(key);
                }
            }};
        }
    "#,
    )
    .unwrap();
    let markers: Vec<_> = ast
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Macro(m) if m.ident == marker.ident => Some(m),
            _ => None,
        })
        .collect();
    assert_eq!(markers, [&marker]);

    #[derive(Default)]
    struct Calls(usize);
    impl<'ast> Visit<'ast> for Calls {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(call.func.as_ref(), Expr::Path(f)
                if f.path.segments.last().is_some_and(|s| s.ident == "classify_direct_interface"))
            {
                self.0 += 1;
            }
            visit::visit_expr_call(self, call);
        }
    }
    let mut calls = Calls::default();
    calls.visit_file(&ast);
    assert_eq!(calls.0, 2);
    let functions: BTreeMap<_, _> = ast
        .items
        .into_iter()
        .filter_map(|item| match item {
            syn::Item::Fn(f) => Some((f.sig.ident.to_string(), f.block)),
            _ => None,
        })
        .collect();

    fn require(block: &Block, steps: Block) -> usize {
        let positions: Vec<_> = block
            .stmts
            .windows(steps.stmts.len())
            .enumerate()
            .filter_map(|(i, part)| (part == steps.stmts).then_some(i))
            .collect();
        let [at] = positions.as_slice() else {
            panic!("expected one path through {steps:?}");
        };
        *at
    }
    let returning = &functions["interface_list_return_impl"];
    let return_null = require(
        returning,
        parse_quote!({
            let active_count = count.min(u64::from(DISCOVERY_INTERFACES));
            if active_count == 0 {
                return 0;
            }
            if state.arg0 == 0 {
                return 0;
            }
        }),
    );
    let saved = require(
        returning,
        parse_quote!({
            let continuation = StartState {
                arg0: state.arg0,
                arg1: packed,
                arg2: 0,
            };
            if owned_discovery_insert(&key, &continuation, aya_ebpf::bindings::BPF_NOEXIST as u64)
                .is_err()
            {
                bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
                return 0;
            }
            unsafe { TAIL_CALLS.tail_call(&ctx, TAIL_CALLS_INTERFACE_WORKER_SLOT) };
        }),
    );
    // Pin the unbroken route into the continuation. A premature return
    // ahead of a still-present tail call must not satisfy this check.
    let packed = require(
        returning,
        parse_quote!({
            let Some(symbol_id) = export_symbol_id(entry_key.attach_cookie) else {
                bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
                return 0;
            };
            let Some(packed) = interface_continuation_pack(count, 0, symbol_id) else {
                bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
                return 0;
            };
            let key = StateKey {
                pid_tgid: entry_key.pid_tgid,
                attach_cookie: 0,
                domain: STATE_DOMAIN_EXPORT,
            };
        }),
    );
    assert_eq!((packed, saved), (return_null + 4, return_null + 7));
    let worker = &functions["interface_list_worker_impl"];
    let base = require(
        worker,
        parse_quote!({
            if state.arg0 == 0 {
                fail_export_state(&key);
                return 0;
            }
            let Some((announced_count, interface_index, symbol_id)) =
                interface_continuation_unpack(state.arg1)
            else {
                fail_export_state(&key);
                return 0;
            };
        }),
    );
    let extent = require(
        worker,
        parse_quote!({
            let active_count = u64::from(if announced_count < DISCOVERY_INTERFACES as u32 {
                announced_count
            } else {
                DISCOVERY_INTERFACES as u32
            });
            if active_count == 0 {
                fail_export_state(&key);
                return 0;
            }
            let Some(last_offset) = active_count
                .checked_sub(1)
                .and_then(|index| index.checked_mul(layout.interface().stride as u64))
            else {
                fail_export_state(&key);
                return 0;
            };
        }),
    );
    let direct = require(
        worker,
        parse_quote!({
            let Some(interface_offset) =
                u64::from(interface_index).checked_mul(layout.interface().stride as u64)
            else {
                fail_export_state(&key);
                return 0;
            };
            let Some(address) = state.arg0.checked_add(interface_offset) else {
                fail_export_state(&key);
                return 0;
            };
            classify_direct_interface(
                DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN as u64
                    | (u64::from(interface_index) << 8)
                    | (u64::from(symbol_id) << 32),
                announced_count,
                address,
                &scope,
                &no_selection(layout),
            );
        }),
    );
    assert_eq!((extent, direct), (base + 2, base + 6));
    // Evaluate the same extent expression checked in each producer
    // against the final legal triple and the first overflowing triple.
    macro_rules! boundary {
        ($block:expr, $index:expr, |$state:ident, $layout:ident, $count:ident, $last:ident| $condition:expr) => {{
            let Stmt::Expr(Expr::If(stop), _) = &$block.stmts[$index] else { panic!("missing extent check"); };
            let condition: Expr = parse_quote!($condition);
            assert_eq!(stop.cond.as_ref(), &condition);
            let exit: Stmt = parse_quote!(return 0;);
            assert_eq!(stop.then_branch.stmts.last(), Some(&exit));
            assert!(stop.else_branch.is_none());
            struct State { arg0: u64 }
            for ($layout, limit, stride) in [
                (LinuxLayout::Lp64, u64::MAX, 24),
                (LinuxLayout::Ilp32, u64::from(u32::MAX), 12),
            ] {
                let ($count, index, _) =
                    interface_continuation_unpack(interface_continuation_pack(2, 1, 1).unwrap()).unwrap();
                let $count = u64::from($count);
                let $last = u64::from(index) * stride;
                assert_eq!(($count, $last), (2, stride));
                let first = limit - 2 * stride + 1;
                assert_eq!(first.checked_add(u64::from(index) * stride), Some(limit - stride + 1));
                for (arg0, refused) in [(first, false), (first + 1, true), (limit, true)] {
                    let $state = State { arg0 };
                    assert_eq!($condition, refused);
                }
            }
        }};
    }
    boundary!(
        returning,
        return_null + 3,
        |state, layout, active_count, last_offset| state
            .arg0
            .checked_add((active_count - 1) * layout.interface().stride as u64)
            .and_then(|address| {
                address.checked_add(layout.interface().stride as u64 - layout.word_bytes() as u64)
            })
            .and_then(|address| target_word_end(address, layout))
            .is_none()
    );
    boundary!(
        worker,
        extent + 3,
        |state, layout, active_count, last_offset| state
            .arg0
            .checked_add(last_offset)
            .and_then(|address| {
                address.checked_add(layout.interface().stride as u64 - layout.word_bytes() as u64)
            })
            .and_then(|address| target_word_end(address, layout))
            .is_none()
    );

    // Only the indirect caller can pass zero. Both real null outcomes
    // have already been counted by that caller, separately from a fault.
    require(
        &functions["classify_indirect_interface"],
        parse_quote!({
            let interface_address = if pp_interface == 0 {
                failed_read!(record_meta as u8, NullOutput);
                0
            } else {
                let address = pp_interface;
                match read_word(address, layout) {
                    Ok(pointer) => {
                        #[cfg(feature = "getter-read-sites")]
                        if pointer == 0 {
                            failed_read!(record_meta as u8, NullOutput);
                        }
                        pointer
                    }
                    Err(_) => {
                        failed_read!(record_meta as u8, OutputWord);
                        0
                    }
                }
            };
            classify_direct_interface(
                record_meta,
                announced_count,
                interface_address,
                scope,
                selection,
            );
        }),
    );
    let zero: Expr = parse_quote!(address == 0);
    let arms: Vec<_> = functions["classify_direct_interface"]
        .stmts
        .iter()
        .filter_map(|stmt| {
            if let Stmt::Expr(Expr::If(branch), _) = stmt
                && *branch.cond == zero
            {
                Some(&branch.then_branch)
            } else {
                None
            }
        })
        .collect();
    let disposition: Block = parse_quote!({
        name_class = DISCOVERY_NAME_UNREADABLE;
        read_failed = true;
        interface_unreadable = true;
    });
    assert_eq!(arms, [&disposition]);
}
