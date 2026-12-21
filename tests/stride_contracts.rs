//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use syn::{Expr, Item, Lit, Type};

// Coordinator/graph step only; allowances and procfs-mirrored pairs stay owned at their sites.
const STEP: &[&str] = &["scopekit_credit", "STRIDE"];
const GRAPH: &[&str] = &["crate", "discovery", "engine", "GRAPH_STRIDE"];

macro_rules! alias {
    ($path:literal, $name:literal, $ty:literal) => {
        (include_str!(concat!("../", $path)), $name, $ty, STEP)
    };
}

const ALIASES: &[(&str, &str, &str, &[&str])] = &[
    alias!("src/discovery/engine.rs", "GRAPH_STRIDE", "usize"),
    alias!(
        "src/discovery/inventory_coordinator.rs",
        "FOLD_PLAN_STRIDE",
        "u64"
    ),
    (
        include_str!("../src/semantic_capture.rs"),
        "REFRESH_STRIDE",
        "usize",
        GRAPH,
    ),
];

fn owner_const(source: &str, name: &str) -> Option<syn::ItemConst> {
    let mut matched = syn::parse_file(source)
        .expect("valid Rust source")
        .items
        .into_iter()
        .filter_map(|item| match item {
            Item::Const(item) if item.ident == name => Some(item),
            _ => None,
        });
    let item = matched.next()?;
    matched.next().is_none().then_some(item)
}

fn path_is(path: &syn::Path, segments: &[&str]) -> bool {
    path.leading_colon.is_none()
        && path.segments.len() == segments.len()
        && path.segments.iter().zip(segments).all(|(got, name)| {
            got.ident == *name && matches!(got.arguments, syn::PathArguments::None)
        })
}

fn type_is(ty: &Type, name: &str) -> bool {
    matches!(ty, Type::Path(p) if p.qself.is_none() && path_is(&p.path, &[name]))
}

fn bare_path_is(expr: &Expr, segments: &[&str]) -> bool {
    matches!(expr, Expr::Path(p) if p.qself.is_none() && path_is(&p.path, segments))
}

fn alias_matches(source: &str, name: &str, ty: &str, path: &[&str]) -> bool {
    owner_const(source, name).is_some_and(|item| {
        type_is(&item.ty, ty)
            && if path == GRAPH {
                bare_path_is(&item.expr, path)
            } else {
                matches!(item.expr.as_ref(), Expr::Cast(c) if type_is(&c.ty, ty) && bare_path_is(&c.expr, path))
            }
    })
}

#[test]
fn coordinator_stride_units_have_one_owner() {
    let owner = owner_const(
        include_str!("../crates/shared/scopekit-credit/src/stride.rs"),
        "STRIDE",
    )
    .expect("one canonical stride definition");
    assert!(type_is(&owner.ty, "u32"));
    assert!(
        matches!(owner.expr.as_ref(), Expr::Lit(e) if matches!(&e.lit, Lit::Int(n) if matches!(n.base10_parse::<u32>(), Ok(64))))
    );
    let drift: Vec<_> = ALIASES
        .iter()
        .filter_map(|&(source, name, ty, path)| {
            (!alias_matches(source, name, ty, path)).then_some(name)
        })
        .collect();
    assert!(drift.is_empty(), "wrong stride owners or units: {drift:?}");
}

#[test]
fn refuses_literal_wrong_owner_and_duplicate() {
    assert!(alias_matches(
        "const GRAPH_STRIDE: usize = scopekit_credit::STRIDE as usize;",
        "GRAPH_STRIDE",
        "usize",
        STEP
    ));
    for rejected in [
        "const GRAPH_STRIDE: usize = 64;",
        "const GRAPH_STRIDE: usize = local::STRIDE as usize;",
        "const GRAPH_STRIDE: u64 = scopekit_credit::STRIDE as u64;",
        "const GRAPH_STRIDE: usize = scopekit_credit::STRIDE as usize; const GRAPH_STRIDE: usize = 64;",
    ] {
        assert!(!alias_matches(rejected, "GRAPH_STRIDE", "usize", STEP));
    }
}
