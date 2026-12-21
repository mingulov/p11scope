//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shape analysis shared by `plan`, `apply` and `verify`: the struct's
//! fields in order, the constructor's entries in order, the plain-data and
//! plain-initialiser classifications, and drop/initialiser order flips.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use quote::ToTokens as _;
use syn::spanned::Spanned as _;

use crate::RegroupError;
use crate::files::{item_first_line, node_lines};

/// One struct field, located.
#[derive(Debug, Clone)]
pub struct FieldShape {
    /// Field name.
    pub name: String,
    /// Normalised type tokens (`TokenStream::to_string`).
    pub ty: String,
    /// Whether the type is in the plain-data list.
    pub plain_type: bool,
    /// Visibility placement for the `pub(super)` rewrite.
    pub vis: FieldVis,
    /// First line of the declaration including attached attrs/docs.
    pub first_line: usize,
    /// Last line of the declaration.
    pub last_line: usize,
    /// The declaration lines, exactly as written (terminators included).
    pub text: Vec<String>,
    /// The type or attributes name `Self`: moving the declaration to
    /// another type rebinds it. Never movable, in any owner file.
    pub names_self_ty: bool,
    /// The type or attributes name a `self::`/`super::` root: moving
    /// the declaration to another module rebinds it. Movable only
    /// within the same file.
    pub names_relative_mod: bool,
}

/// Where a field's visibility sits (1-based lines, 0-based byte columns).
#[derive(Debug, Clone, Copy)]
pub enum FieldVis {
    /// No explicit visibility: insert before the ident.
    Inherited {
        /// Line of the field ident.
        ident_line: usize,
        /// Byte column of the field ident.
        ident_col: usize,
    },
    /// Explicit visibility: replace the span.
    Explicit {
        /// Start line of the visibility.
        start_line: usize,
        /// Start byte column of the visibility.
        start_col: usize,
        /// End line of the visibility.
        end_line: usize,
        /// End byte column of the visibility.
        end_col: usize,
    },
}

/// One constructor entry, located.
#[derive(Debug, Clone)]
pub struct EntryShape {
    /// Entry field name.
    pub name: String,
    /// Normalised value-expression tokens.
    pub expr: String,
    /// Whether the initialiser is in the plain list.
    pub plain_init: bool,
    /// When the value is itself a struct literal (an already-regrouped
    /// component), its path without whitespace.
    pub nested: Option<String>,
    /// First line of the entry including attached attrs.
    pub first_line: usize,
    /// Last line of the entry.
    pub last_line: usize,
    /// The entry lines, exactly as written (terminators included).
    pub text: Vec<String>,
}

/// The struct and its constructor, located in one file.
#[derive(Debug)]
pub struct StructShape {
    /// Struct fields in declaration order.
    pub fields: Vec<FieldShape>,
    /// Constructor entries in evaluation order.
    pub entries: Vec<EntryShape>,
    /// 1-based line span of the whole struct item (without leading attrs).
    pub struct_lines: (usize, usize),
    /// First line of the struct item including attached attrs/docs.
    pub struct_first_line: usize,
    /// 1-based line span of the constructor function.
    pub ctor_lines: (usize, usize),
    /// 1-based line span of the constructor's struct literal.
    pub literal_lines: (usize, usize),
    /// Indent (spaces) of the constructor entries.
    pub entry_indent: String,
    /// Indent (spaces) of the struct fields.
    pub field_indent: String,
}

/// Why a shape lookup failed (callers turn these into typed records).
#[derive(Debug, Clone)]
pub enum ShapeRefusal {
    /// No `struct <name>` with named fields in the file.
    StructNotFound,
    /// Two `struct <name>` items.
    StructAmbiguous,
    /// No inherent method `<ctor>` with a suitable body.
    CtorNotFound,
    /// Two such methods.
    CtorAmbiguous,
    /// The constructor body is not exactly one struct literal.
    CtorShape {
        /// 1-based line of the constructor.
        line: usize,
    },
    /// A spec field is not a struct field.
    FieldMissing(
        /// Field name.
        String,
    ),
    /// The constructor literal is not a flat named-entry literal
    /// (today: tuple-struct entries). Field/entry SET matching is
    /// owned by `plan` (`field_missing`/`ctor_entry_missing`), not by
    /// this loader, which must also read nested (regrouped) and
    /// inverse shapes leniently.
    CtorMismatch(
        /// Detail.
        String,
    ),
}

/// Load the shape of `struct_name` and its `ctor_name` constructor from
/// `path` (already joined with the tree root).
pub fn load_shape(
    path: &Path,
    struct_name: &str,
    ctor_name: &str,
    declared: &BTreeSet<&str>,
) -> Result<Result<StructShape, ShapeRefusal>, RegroupError> {
    load_shape_split(path, path, struct_name, ctor_name, declared)
}

/// [`load_shape`] when the constructor lives in its own file: field spans
/// refer to `struct_path`, entry and literal spans to `ctor_path`.
pub fn load_shape_split(
    struct_path: &Path,
    ctor_path: &Path,
    struct_name: &str,
    ctor_name: &str,
    declared: &BTreeSet<&str>,
) -> Result<Result<StructShape, ShapeRefusal>, RegroupError> {
    let text = crate::read_text(struct_path)?;
    let ctor_text = crate::read_text(ctor_path)?;
    load_shape_texts(
        (&text, &struct_path.display().to_string()),
        (&ctor_text, &ctor_path.display().to_string()),
        struct_name,
        ctor_name,
        declared,
    )
}

/// [`load_shape`] over in-memory text (`display` names it in errors).
pub fn load_shape_text(
    text: &str,
    display: &str,
    struct_name: &str,
    ctor_name: &str,
    declared: &BTreeSet<&str>,
) -> Result<Result<StructShape, ShapeRefusal>, RegroupError> {
    load_shape_texts(
        (text, display),
        (text, display),
        struct_name,
        ctor_name,
        declared,
    )
}

/// [`load_shape_text`] over separate struct and constructor sources, each
/// given as `(text, display name)`.
fn load_shape_texts(
    (text, display): (&str, &str),
    (ctor_text, ctor_display): (&str, &str),
    struct_name: &str,
    ctor_name: &str,
    declared: &BTreeSet<&str>,
) -> Result<Result<StructShape, ShapeRefusal>, RegroupError> {
    let parse = |text: &str, display: &str| {
        syn::parse_file(text).map_err(|error| RegroupError::Parse {
            file: display.to_string(),
            message: error.to_string(),
        })
    };
    let file = parse(text, display)?;
    let ctor_parsed = parse(ctor_text, ctor_display)?;
    // Terminator-inclusive lines: shapes carry exact bytes for
    // byte-exact recompute (indices match `lines()` numbering).
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let ctor_source: Vec<&str> = ctor_text.split_inclusive('\n').collect();
    let tuple_key = struct_name.to_string();

    let mut structs = Vec::new();
    for item in &file.items {
        if let syn::Item::Struct(item) = item
            && item.ident == tuple_key.as_str()
            && matches!(item.fields, syn::Fields::Named(_))
        {
            structs.push(item);
        }
    }
    if structs.is_empty() {
        return Ok(Err(ShapeRefusal::StructNotFound));
    }
    if structs.len() > 1 {
        return Ok(Err(ShapeRefusal::StructAmbiguous));
    }
    let strukt = structs[0];
    let syn::Fields::Named(named) = &strukt.fields else {
        return Ok(Err(ShapeRefusal::StructNotFound));
    };

    let mut fields = Vec::new();
    for field in &named.named {
        let Some(ident) = field.ident.as_ref() else {
            continue;
        };
        let (_, last) = node_lines(field);
        let first = item_first_line(&lines, &field.attrs, node_lines(field).0.min(last));
        let ty = field.ty.to_token_stream().to_string();
        let ident_start = ident.span().start();
        let vis = match &field.vis {
            syn::Visibility::Inherited => FieldVis::Inherited {
                ident_line: ident_start.line,
                ident_col: ident_start.column,
            },
            other => {
                let start = other.span().start();
                let end = other.span().end();
                FieldVis::Explicit {
                    start_line: start.line,
                    start_col: start.column,
                    end_line: end.line,
                    end_col: end.column,
                }
            }
        };
        let (names_self_ty, names_relative_mod) = relative_path_flags(&field.ty, &field.attrs);
        fields.push(FieldShape {
            name: ident.to_string(),
            plain_type: is_plain_type(&field.ty, declared),
            ty,
            vis,
            first_line: first,
            last_line: last,
            text: lines[first - 1..last.min(lines.len())]
                .iter()
                .map(ToString::to_string)
                .collect(),
            names_self_ty,
            names_relative_mod,
        });
    }

    let mut ctors = Vec::new();
    for item in &ctor_parsed.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(&tuple_key)
        {
            for inner in &block.items {
                if let syn::ImplItem::Fn(method) = inner
                    && method.sig.ident == ctor_name
                {
                    ctors.push(method);
                }
            }
        }
    }
    if ctors.is_empty() {
        return Ok(Err(ShapeRefusal::CtorNotFound));
    }
    if ctors.len() > 1 {
        return Ok(Err(ShapeRefusal::CtorAmbiguous));
    }
    let ctor = ctors[0];
    let ctor_lines = node_lines(ctor);
    let Some(lit) = single_self_literal(ctor, struct_name) else {
        return Ok(Err(ShapeRefusal::CtorShape { line: ctor_lines.0 }));
    };
    let literal_lines = node_lines(lit);

    let mut entries = Vec::new();
    for pair in lit.fields.pairs() {
        let member = pair.value();
        let syn::Member::Named(ident) = &member.member else {
            return Ok(Err(ShapeRefusal::CtorMismatch(
                "tuple-struct literal in the constructor".to_string(),
            )));
        };
        let span_lines = node_lines(member);
        let first = item_first_line(&ctor_source, &member.attrs, span_lines.0.min(span_lines.1));
        let nested = match &member.expr {
            syn::Expr::Struct(inner) => {
                Some(inner.path.to_token_stream().to_string().replace(' ', ""))
            }
            _ => None,
        };
        entries.push(EntryShape {
            name: ident.to_string(),
            expr: member.expr.to_token_stream().to_string(),
            plain_init: nested.is_none() && is_plain_init(&member.expr),
            nested,
            first_line: first,
            last_line: span_lines.1,
            text: ctor_source[first - 1..span_lines.1.min(ctor_source.len())]
                .iter()
                .map(ToString::to_string)
                .collect(),
        });
    }

    let field_indent = fields
        .first()
        .map(|field| indent_of(field.text.last().map_or("", String::as_str)))
        .unwrap_or_default();
    let entry_indent = entries
        .first()
        .map(|entry| indent_of(entry.text.last().map_or("", String::as_str)))
        .unwrap_or_default();

    let struct_span = node_lines(strukt);
    let shape = StructShape {
        fields,
        entries,
        struct_lines: struct_span,
        struct_first_line: item_first_line(&lines, &strukt.attrs, struct_span.0.min(struct_span.1)),
        ctor_lines,
        literal_lines,
        entry_indent,
        field_indent,
    };
    Ok(Ok(shape))
}

/// The constructor body must be exactly one `Self { ... }` (or
/// `StructName { ... }`) struct literal: a single tail expression, no
/// statements, no trailing semicolon.
fn single_self_literal<'a>(
    method: &'a syn::ImplItemFn,
    struct_name: &str,
) -> Option<&'a syn::ExprStruct> {
    let [syn::Stmt::Expr(expr, None)] = method.block.stmts.as_slice() else {
        return None;
    };
    let syn::Expr::Struct(lit) = expr else {
        return None;
    };
    if lit.path.is_ident("Self") || lit.path.is_ident(struct_name) {
        Some(lit)
    } else {
        None
    }
}

/// Leading whitespace of a line.
fn indent_of(line: &str) -> String {
    line.chars().take_while(|char| *char == ' ').collect()
}

impl StructShape {
    /// Index of each field name.
    pub fn field_index(&self) -> BTreeMap<&str, usize> {
        self.fields
            .iter()
            .enumerate()
            .map(|(index, field)| (field.name.as_str(), index))
            .collect()
    }

    /// Index of each constructor entry name.
    pub fn entry_index(&self) -> BTreeMap<&str, usize> {
        self.entries
            .iter()
            .enumerate()
            .map(|(index, entry)| (entry.name.as_str(), index))
            .collect()
    }
}

/// True when dropping a value of this type runs no user code (so
/// reordering its destruction against a drop-trivial neighbour is
/// unobservable). Structural cases are language facts: scalars;
/// references, raw pointers and fn pointers (never drop glue); tuples
/// and arrays of plain types; `Option`/`Vec`/`VecDeque`/`BTreeMap`/
/// `BTreeSet`/`HashMap`/`HashSet`/`Cell`/`RefCell`/`UnsafeCell`/
/// `Result` of plain types. Custom types are plain only when
/// `declared` (the spec's `[[plain_type]]` names, matched on the last
/// path segment) names them. Everything else fails closed.
pub fn is_plain_type(ty: &syn::Type, declared: &BTreeSet<&str>) -> bool {
    match ty {
        syn::Type::Reference(_)
        | syn::Type::Ptr(_)
        | syn::Type::BareFn(_)
        | syn::Type::Never(_)
        | syn::Type::Infer(_) => true,
        syn::Type::Tuple(tuple) => tuple.elems.iter().all(|elem| is_plain_type(elem, declared)),
        syn::Type::Array(array) => is_plain_type(&array.elem, declared),
        syn::Type::Slice(slice) => is_plain_type(&slice.elem, declared),
        syn::Type::Paren(paren) => is_plain_type(&paren.elem, declared),
        syn::Type::Group(group) => is_plain_type(&group.elem, declared),
        syn::Type::Path(path) => is_plain_path(path, declared),
        _ => false,
    }
}

/// Plain-data check for path types.
fn is_plain_path(path: &syn::TypePath, declared: &BTreeSet<&str>) -> bool {
    if path.qself.is_some() {
        return false;
    }
    let Some(last) = path.path.segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    const SCALARS: &[&str] = &[
        "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
        "f32", "f64", "bool", "char",
    ];
    if SCALARS.contains(&name.as_str()) {
        return matches!(last.arguments, syn::PathArguments::None);
    }
    if declared.contains(name.as_str()) && matches!(last.arguments, syn::PathArguments::None) {
        return true;
    }
    const WRAPPERS: &[&str] = &[
        "Option",
        "Vec",
        "VecDeque",
        "BTreeMap",
        "BTreeSet",
        "HashMap",
        "HashSet",
        "Cell",
        "RefCell",
        "UnsafeCell",
        "Result",
    ];
    if !WRAPPERS.contains(&name.as_str()) {
        return false;
    }
    let syn::PathArguments::AngleBracketed(args) = &last.arguments else {
        return false;
    };
    if args.args.is_empty() {
        return false;
    }
    args.args.iter().all(|arg| match arg {
        syn::GenericArgument::Type(inner) => is_plain_type(inner, declared),
        // Lifetimes and const arguments carry no destructors.
        syn::GenericArgument::Lifetime(_) | syn::GenericArgument::Const(_) => true,
        _ => false,
    })
}

/// Relative-path flags for a field declaration: `(names_self_ty,
/// names_relative_mod)`. `Self` (anywhere in the type or attribute
/// tokens) rebinds on a move to another type; `self`/`super`
/// rebind on a move to another module. Only ident tokens flag, so
/// doc text and string contents (literals, even behind `concat!` or
/// `include!`) never do; macro expansions resolve at their
/// definition site, so only the idents the tokens name can rebind.
pub(crate) fn relative_path_flags(ty: &syn::Type, attrs: &[syn::Attribute]) -> (bool, bool) {
    use quote::ToTokens as _;
    fn sweep(tokens: proc_macro2::TokenStream, hits: &mut (bool, bool)) {
        for token in tokens {
            match token {
                proc_macro2::TokenTree::Ident(ident) => {
                    let name = ident.to_string();
                    if name == "Self" {
                        hits.0 = true;
                    } else if name == "self" || name == "super" {
                        hits.1 = true;
                    }
                }
                proc_macro2::TokenTree::Group(group) => sweep(group.stream(), hits),
                _ => {}
            }
        }
    }
    let mut hits = (false, false);
    sweep(ty.to_token_stream(), &mut hits);
    for attr in attrs {
        if attr.path().is_ident("doc") {
            continue;
        }
        sweep(attr.to_token_stream(), &mut hits);
    }
    hits
}

/// True for a constant or a constructor call (plan section 1.7): literals,
/// paths, calls and method calls of plain parts, unary/binary operators
/// of plain parts, references to plain parts, and plain tuples, arrays
/// and struct literals. Macros, blocks, control flow and closures are
/// outside the list.
pub fn is_plain_init(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Lit(_) | syn::Expr::Path(_) => true,
        syn::Expr::Call(call) => is_plain_init(&call.func) && call.args.iter().all(is_plain_init),
        syn::Expr::MethodCall(call) => {
            is_plain_init(&call.receiver) && call.args.iter().all(is_plain_init)
        }
        syn::Expr::Unary(unary) => is_plain_init(&unary.expr),
        syn::Expr::Binary(binary) => is_plain_init(&binary.left) && is_plain_init(&binary.right),
        syn::Expr::Reference(reference) => is_plain_init(&reference.expr),
        syn::Expr::Paren(paren) => is_plain_init(&paren.expr),
        syn::Expr::Tuple(tuple) => tuple.elems.iter().all(is_plain_init),
        syn::Expr::Array(array) => array.elems.iter().all(is_plain_init),
        syn::Expr::Struct(strukt) => strukt.fields.iter().all(|field| {
            matches!(field.member, syn::Member::Named(_)) && is_plain_init(&field.expr)
        }),
        _ => false,
    }
}

/// One order flip: `before < after` in the base order, reversed in the
/// new order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flip {
    /// The field that sorted first before.
    pub before: String,
    /// The field that sorted first after.
    pub after: String,
}

/// All pairwise flips between `base` and `new` orders (each a permutation
/// of the same names; names missing on either side are ignored).
pub fn flips(base: &[String], new: &[String]) -> Vec<Flip> {
    let rank: BTreeMap<&str, usize> = new
        .iter()
        .enumerate()
        .map(|(index, name)| (name.as_str(), index))
        .collect();
    let mut out = Vec::new();
    for (i, a) in base.iter().enumerate() {
        let Some(ra) = rank.get(a.as_str()) else {
            continue;
        };
        for b in base.iter().skip(i + 1) {
            let Some(rb) = rank.get(b.as_str()) else {
                continue;
            };
            if ra > rb {
                out.push(Flip {
                    before: a.clone(),
                    after: b.clone(),
                });
            }
        }
    }
    out
}

/// Drop order after moving `moved` (field -> component field) with each
/// component's fields in `comp_order` (component -> fields): walk the base
/// order, emit each component field at its first moved field, expand to
/// the component's fields in component order.
pub fn regrouped_order(
    base: &[String],
    moved: &BTreeMap<&str, &str>,
    comp_order: &BTreeMap<&str, Vec<String>>,
) -> Vec<String> {
    let mut emitted = BTreeMap::new();
    let mut out = Vec::new();
    for name in base {
        match moved.get(name.as_str()) {
            None => out.push(name.clone()),
            Some(comp) => {
                if emitted.insert(*comp, ()).is_none()
                    && let Some(fields) = comp_order.get(*comp)
                {
                    out.extend(fields.iter().cloned());
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_types() {
        let declared: BTreeSet<&str> = ["SeedId"].into_iter().collect();
        let yes = [
            "u32",
            "bool",
            "Option<u64>",
            "Option<BTreeSet<usize>>",
            "&str",
            "&mut Engine",
            "fn(u32)",
            "*const u8",
            "[u8; 4]",
            "(u32, bool)",
            "BTreeMap<SeedId, u32>",
            "Result<u32, SeedId>",
            "RefCell<Vec<u8>>",
        ];
        for ty in yes {
            let parsed: syn::Type = syn::parse_str(ty).unwrap();
            assert!(is_plain_type(&parsed, &declared), "{ty}");
        }
        let no = [
            "String",
            "Result<u32, String>",
            "Box<Engine>",
            "TracePhase",
            "Vec<TracePhase>",
        ];
        for ty in no {
            let parsed: syn::Type = syn::parse_str(ty).unwrap();
            assert!(!is_plain_type(&parsed, &declared), "{ty}");
        }
    }

    #[test]
    fn relative_paths() {
        let flags = |ty: &str| {
            let parsed: syn::Type = syn::parse_str(ty).unwrap();
            relative_path_flags(&parsed, &[])
        };
        // Absolute paths and plain names never flag.
        for ty in [
            "u32",
            "BTreeMap<SeedId, u32>",
            "Option<Box<Engine>>",
            "crate::keys::SeedId",
            "std::collections::BTreeMap<K, V>",
            "&'a str",
        ] {
            assert_eq!(flags(ty), (false, false), "{ty}");
        }
        // `Self` anywhere flags self_ty.
        for ty in ["Self", "Option<Self>", "Box<Self>", "Self::Assoc"] {
            assert!(flags(ty).0, "{ty}");
        }
        // `self::`/`super::` roots flag relative_mod.
        for ty in ["super::SeedId", "self::keys::SeedId", "Vec<super::X>"] {
            assert_eq!(flags(ty), (false, true), "{ty}");
        }
        // Macros sweep their call tokens (the expansion resolves
        // at the definition site): clean calls pass, `Self` flags.
        assert_eq!(flags("foo!()"), (false, false));
        assert_eq!(flags("foo!(Self)"), (true, false));
        // Doc-string mentions never flag: only real paths do.
        let item: syn::ItemStruct =
            syn::parse_str("struct S { /// the [`Self::X`] owner\nta: u32 }").unwrap();
        let field = item.fields.iter().next().unwrap();
        assert_eq!(relative_path_flags(&field.ty, &field.attrs), (false, false));
        // Real attribute paths do flag.
        let item: syn::ItemStruct =
            syn::parse_str("struct S { #[derive(super::MyDerive)]\nta: u32 }").unwrap();
        let field = item.fields.iter().next().unwrap();
        assert_eq!(relative_path_flags(&field.ty, &field.attrs), (false, true));
    }

    #[test]
    fn flip_pairs() {
        let base = ["a", "b", "c"].map(str::to_string);
        let new = ["a", "c", "b"].map(str::to_string);
        assert_eq!(
            flips(&base, &new),
            vec![Flip {
                before: "b".to_string(),
                after: "c".to_string()
            }]
        );
    }
}
