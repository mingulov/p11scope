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
        [record_meta as u8 == DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN],
        (record_meta as u8, DirectLayout),
        (record_meta as u8, NullOutput),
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
        ("classify_direct_interface", 4),
        ("emit_export", 6),
    ]);
    for function in object.functions.values() {
        let refs = function
            .instructions
            .iter()
            .filter(|insn| insn.code == 0x18 && insn.src_reg() == 1 && insn.imm == 900)
            .count();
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
