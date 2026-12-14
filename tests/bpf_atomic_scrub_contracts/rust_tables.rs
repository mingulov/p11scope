//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Rust scanner tables: taint sources, sinks, AST probes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use syn::visit::Visit;
use syn::{Block, Expr, ExprMethodCall, Pat, Type};

use super::allow::Allowlist;
use super::{Site, Violation};

/// Map lookup methods that produce a map-value pointer: taint
/// sources. `get_ptr` yields a read-only pointer: tainted like the
/// rest, with the copy-out combinators (the shared
/// [`crate::mention::check_chain_call`]) as its only transparent
/// forms. `get_mut` never appears on the BPF map types (pinned at
/// zero by the census) but stays listed so a future alias cannot
/// dodge the source rule by renaming.
pub(crate) const TAINT_SOURCES: &[&str] = &["get_ptr_mut", "get_ptr", "get_mut"];
/// Shared atomic counter path: local sinks (still edge-analyzed).
pub(crate) const LOCAL_SINKS: &[&str] = &["counter_add", "counter_max"];
/// Shared atomic path used directly: allowed intrinsics by final segment.
pub(crate) const ATOMIC_INTRINSICS: &[&str] = &["atomic_xadd", "atomic_cxchg"];
/// Read-only methods on a tainted receiver: no mutation, untainted result.
/// Curated to production uses (`cell.read_volatile()`, `(*stats).buckets.len()`);
/// anything else on a tainted receiver refuses.
pub(crate) const READ_METHODS: &[&str] = &["read_volatile", "len"];
/// Pointer-preserving methods on a tainted receiver: none. Production
/// performs no pointer arithmetic on map-value pointers, so every
/// such method refuses. Entries need a RED control plus a review.
pub(crate) const PTR_METHODS: &[&str] = &[];
/// Option/Result combinators on a taint source: none. Production
/// unwraps sources syntactically (`if let`, `let else`, `?`,
/// `match`), so a method unwrap refuses. Entries need a RED
/// control plus a review.
pub(crate) const PROPAGATE_METHODS: &[&str] = &[];
/// Pointer write methods: a store through the receiver. Curated to
/// the single production form (`value.write_volatile(1)` in the
/// shared sinks); anything else refuses outright.
pub(crate) const WRITE_METHODS: &[&str] = &["write_volatile"];
/// Value constructors: taint flows through, no hand-off. Curated to
/// the single production form (`Some((row, copy))` out of the
/// caller lookup).
pub(crate) const FLOW_CTORS: &[&str] = &["Some"];
/// Benign macros: may mention tainted idents without mutating.
pub(crate) const BENIGN_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "panic",
    "unreachable",
    "unimplemented",
    "todo",
    "format",
    "matches",
];
/// `core::ptr` read paths allowed on tainted pointers. Curated to
/// the single production form (the volatile read inside the usage
/// compare-and-swap closures).
pub(crate) const READ_PATHS: &[&str] = &["core::ptr::read_volatile"];
/// `core::ptr` write paths: none. Production stores through
/// tainted pointers only via the pinned `write_volatile` method
/// (allowlisted at the sinks) and direct dereference stores, so a
/// write path with a tainted first argument refuses outright.
/// Entries need a RED control plus an allow row.
pub(crate) const WRITE_PATHS: &[&str] = &[];
/// Reinterpretation paths: none. Production never reinterprets a
/// tainted pointer, so these refuse outright. Entries need a RED
/// control plus a review.
pub(crate) const FLOW_PATHS: &[&str] = &[];

/// Pinned census of map-mutable-accessor call sites, by method. A new
/// lookup site changes the count and forces a review of the new flow.
pub(crate) const ACCESSOR_CENSUS: &[(&str, usize)] =
    &[("get_ptr_mut", 17), ("get_ptr", 6), ("get_mut", 0)];

/// Pinned in-body macro definitions as
/// `(file, function, name, tokens)`: a macro template is code the
/// walker cannot expand, so only these reviewed templates pass —
/// their expansions write through untainted captures with literal
/// arguments, and any tainted ident passed at an invocation still
/// refuses at the invocation site. A new or edited macro
/// definition refuses until it is reviewed onto this table. The
/// comment above each row is the reviewed safety reason.
pub(crate) const MACRO_DEF_ALLOWLIST: &[(&str, &str, &str, &str)] = &[
    // Stores literal zero through `tail`, an exclusively owned
    // reservation pointer; the single call site passes integer
    // literals, which are offset operands only, never a store target.
    (
        "journal_roots.rs",
        "initialize_end",
        "zero",
        "($ ($ word : expr) ,+ $ (,) ?) => { $ (tail . add ($ word) . write_volatile (0) ;) + } ;",
    ),
    // Literal-offset byte copier: reads a stack snapshot, writes an
    // owned stack key; no map value appears in the captured set.
    (
        "main.rs",
        "capture_async_target",
        "copy_name_byte",
        "($ offset : literal) => { if $ offset < len { let byte = unsafe { core :: ptr :: read_volatile (name . add ($ offset)) } ; unsafe { core :: ptr :: write_volatile (key . bytes . as_mut_ptr () . add ($ offset) , byte) ; } } } ;",
    ),
];

/// Check an in-body macro definition against the pin. Returns the
/// refusal detail (which quotes the observed definition for the
/// reviewer) or `None` when pinned.
pub(crate) fn check_macro_def(file: &str, func: &str, item: &syn::ItemMacro) -> Option<String> {
    let name = item
        .ident
        .as_ref()
        .map(|ident| ident.to_string())
        .unwrap_or_default();
    let tokens = item.mac.tokens.to_string();
    let pinned = MACRO_DEF_ALLOWLIST
        .iter()
        .any(|(row_file, row_func, row_name, row_tokens)| {
            *row_file == file && *row_func == func && *row_name == name && *row_tokens == tokens
        });
    (!pinned).then(|| {
        format!(
            "in-body macro def not on the allowlist: observed ({file}, {func}, {name}, {tokens:?})"
        )
    })
}

/// Pinned census of shared-sink call sites, by (file, function,
/// callee). Site rows are set-based, so deleting one of several
/// sink calls in a function would not drift the table; this census
/// counts occurrences, so every added or removed sink call forces
/// a review. Callee matches the gate's sink rule exactly: a bare
/// `counter_add`/`counter_max` call, or a call whose final segment
/// is an atomic intrinsic.
pub(crate) const SINK_CALL_CENSUS: &[(&str, &str, &str, usize)] = &[
    ("inventory.rs", "bump_usage_evidence", "counter_add", 1),
    (
        "inventory.rs",
        "mark_usage",
        "core::intrinsics::atomic_cxchg",
        1,
    ),
    (
        "inventory_callers.rs",
        "BpfCallerEntryIo::count_entry",
        "core::intrinsics::atomic_xadd",
        1,
    ),
    ("inventory_callers.rs", "bump_evidence", "counter_add", 1),
    ("inventory_info.rs", "bump_info_evidence", "counter_add", 1),
    ("main.rs", "account_return", "counter_add", 4),
    ("main.rs", "account_return", "counter_max", 1),
    ("main.rs", "bump_discovery_counter", "counter_add", 1),
    ("main.rs", "bump_evidence", "counter_add", 1),
    ("main.rs", "bump_produced", "counter_add", 1),
    (
        "main.rs",
        "counter_add",
        "core::intrinsics::atomic_cxchg",
        1,
    ),
    ("main.rs", "counter_add", "core::intrinsics::atomic_xadd", 1),
    (
        "main.rs",
        "counter_max",
        "core::intrinsics::atomic_cxchg",
        1,
    ),
    (
        "main.rs",
        "finish_discovery_record",
        "core::intrinsics::atomic_cxchg",
        1,
    ),
    ("main.rs", "p11_entry_impl", "counter_add", 1),
    ("main.rs", "rv_count_add", "counter_add", 2),
];

pub struct RustScan {
    pub sites: BTreeSet<Site>,
    pub violations: Vec<Violation>,
    pub accessor_counts: BTreeMap<String, usize>,
    pub static_muts: Vec<String>,
    pub sink_counts: BTreeMap<(String, String), usize>,
}

pub(crate) struct FnInfo<'a> {
    pub(crate) name: String,
    pub(crate) params: Vec<String>,
    pub(crate) body: &'a Block,
}

pub(crate) struct Ctx<'a> {
    pub(crate) file: &'a str,
    pub(crate) allow: &'a mut Allowlist,
    pub(crate) fns: HashMap<String, FnInfo<'a>>,
    pub(crate) closures: HashMap<String, (Vec<String>, &'a Expr)>,
    pub(crate) return_tainted: HashMap<String, bool>,
    pub(crate) closures_return: HashMap<String, bool>,
    pub(crate) analyzing: HashSet<String>,
    pub(crate) record: bool,
    pub(crate) sites: BTreeSet<Site>,
    pub(crate) violations: Vec<Violation>,
}

pub(crate) fn path_text(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

pub(crate) fn last_segment(path: &syn::Path) -> String {
    path.segments
        .last()
        .map(|segment| segment.ident.to_string())
        .unwrap_or_default()
}

pub(crate) fn strip_type_parens(mut ty: &Type) -> &Type {
    while let Type::Paren(paren) = ty {
        ty = &paren.elem;
    }
    ty
}

/// All identifier names bound by a pattern.
#[derive(Default)]
pub(crate) struct PatIdents {
    pub(crate) names: Vec<String>,
}

impl<'ast> Visit<'ast> for PatIdents {
    fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
        self.names.push(node.ident.to_string());
    }
}

pub(crate) fn pattern_idents(pat: &Pat) -> Vec<String> {
    let mut visitor = PatIdents::default();
    visitor.visit_pat(pat);
    visitor.names
}

/// Identifier names MENTIONED by a node, excluding member names
/// (`foo.value` mentions `foo`, not `value`) so field traffic cannot
/// taint or be tainted by coincidence.
#[derive(Default)]
pub(crate) struct Mentioned {
    pub(crate) names: HashSet<String>,
}

impl<'ast> Visit<'ast> for Mentioned {
    fn visit_ident(&mut self, node: &'ast proc_macro2::Ident) {
        self.names.insert(node.to_string());
    }
    fn visit_member(&mut self, _node: &'ast syn::Member) {}
}

pub(crate) fn mentions_tainted(node: &Expr, tainted: &HashSet<String>) -> bool {
    let mut visitor = Mentioned::default();
    visitor.visit_expr(node);
    visitor.names.iter().any(|name| tainted.contains(name))
}

/// Same question for unparsed macro token streams (which syn's visitor
/// cannot enter): recurse over token trees collecting idents.
pub(crate) fn tokens_mention_tainted(
    tokens: &proc_macro2::TokenStream,
    tainted: &HashSet<String>,
) -> bool {
    use proc_macro2::TokenTree;
    for tree in tokens.clone() {
        match tree {
            TokenTree::Ident(ident) => {
                if tainted.contains(&ident.to_string()) {
                    return true;
                }
            }
            TokenTree::Group(group) => {
                if tokens_mention_tainted(&group.stream(), tainted) {
                    return true;
                }
            }
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
    false
}

/// True when the node contains a map-mutable-accessor call.
#[derive(Default)]
pub(crate) struct SourceProbe {
    pub(crate) found: bool,
}

impl<'ast> Visit<'ast> for SourceProbe {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if TAINT_SOURCES.contains(&node.method.to_string().as_str()) {
            self.found = true;
        }
        syn::visit::visit_expr_method_call(self, node);
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        // UFCS spelling (`HashMap::get_ptr_mut(..)`): the last
        // segment decides, whatever path leads to it.
        if let Expr::Path(path) = super::counted_tables::bare(&node.func)
            && let Some(last) = path.path.segments.last()
            && TAINT_SOURCES.contains(&last.ident.to_string().as_str())
        {
            self.found = true;
        }
        syn::visit::visit_expr_call(self, node);
    }
}

pub(crate) fn contains_source(node: &Expr) -> bool {
    let mut probe = SourceProbe::default();
    probe.visit_expr(node);
    probe.found
}

pub(crate) fn strip_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(paren) => expr = &paren.expr,
            Expr::Group(group) => expr = &group.expr,
            _ => return expr,
        }
    }
}

/// Describe an assignment left-hand side over tainted base, if any.
/// Returns (shape, member).
pub(crate) fn lhs_shape(expr: &Expr, tainted: &HashSet<String>) -> Option<(String, String)> {
    let bare = strip_parens(expr);
    match bare {
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            if mentions_tainted(&unary.expr, tainted)
                || contains_tainted_macro(&unary.expr, tainted)
            {
                return Some(("deref_store".to_string(), String::new()));
            }
            None
        }
        Expr::Field(field) => {
            let member = match &field.member {
                syn::Member::Named(name) => name.to_string(),
                syn::Member::Unnamed(index) => index.index.to_string(),
            };
            let base = strip_parens(&field.base);
            if let Expr::Unary(unary) = base
                && matches!(unary.op, syn::UnOp::Deref(_))
                && (mentions_tainted(&unary.expr, tainted)
                    || contains_tainted_macro(&unary.expr, tainted))
            {
                return Some(("deref_member_store".to_string(), member));
            }
            if mentions_tainted(&field.base, tainted)
                || contains_tainted_macro(&field.base, tainted)
            {
                return Some(("member_store".to_string(), member));
            }
            None
        }
        Expr::Index(index) => {
            if mentions_tainted(&index.expr, tainted)
                || contains_tainted_macro(&index.expr, tainted)
            {
                return Some(("index_store".to_string(), String::new()));
            }
            None
        }
        Expr::Reference(_) | Expr::Path(_) | Expr::Macro(_) => None,
        _ => {
            if mentions_tainted(bare, tainted) || contains_tainted_macro(bare, tainted) {
                return Some(("complex_store".to_string(), String::new()));
            }
            None
        }
    }
}

/// Right-hand-side descriptor for allowlist matching. Deliberately
/// CONTEXT-FREE (source shape only, never taint): the same store is
/// analyzed under direct and edge contexts, and a taint-sensitive
/// descriptor would split one line into disagreeing entries.
pub(crate) fn rhs_descriptor(expr: &Expr, _tainted: &HashSet<String>) -> String {
    let bare = strip_parens(expr);
    match bare {
        Expr::Path(path) if path.path.segments.len() == 1 => {
            format!("ident:{}", path.path.segments[0].ident)
        }
        Expr::Path(path) => format!("path:{}", path_text(&path.path)),
        Expr::Lit(lit) => {
            if let syn::Lit::Int(int) = &lit.lit {
                format!("lit:{}", int.base10_digits())
            } else {
                "lit:other".to_string()
            }
        }
        Expr::Call(call) => match strip_parens(&call.func) {
            Expr::Path(path) => format!("call:{}", path_text(&path.path)),
            _ => "call:indirect".to_string(),
        },
        Expr::MethodCall(call) => format!("method:{}", call.method),
        Expr::Field(field) => {
            let member = match &field.member {
                syn::Member::Named(name) => name.to_string(),
                syn::Member::Unnamed(index) => index.index.to_string(),
            };
            format!("member:{}.{}", shape_base(&field.base), member)
        }
        Expr::Index(index) => format!("index:{}", shape_base(&index.expr)),
        Expr::Reference(_) => "ref".to_string(),
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => "deref".to_string(),
        Expr::Unary(_) => "unary".to_string(),
        Expr::Binary(binary) => format!("binop:{}", binop_word(&binary.op)),
        Expr::Cast(cast) => format!("cast:{}", rhs_descriptor(&cast.expr, _tainted)),
        Expr::Try(_) => "try".to_string(),
        Expr::Struct(_) => "struct".to_string(),
        Expr::Macro(mac) => format!("macro:{}", last_segment(&mac.mac.path)),
        _ => "complex".to_string(),
    }
}

pub(crate) fn binop_word(op: &syn::BinOp) -> &'static str {
    match op {
        syn::BinOp::Add(_) => "+",
        syn::BinOp::Sub(_) => "-",
        syn::BinOp::Mul(_) => "*",
        syn::BinOp::Div(_) => "/",
        syn::BinOp::Rem(_) => "%",
        syn::BinOp::And(_) => "&&",
        syn::BinOp::Or(_) => "||",
        syn::BinOp::BitXor(_) => "^",
        syn::BinOp::BitAnd(_) => "&",
        syn::BinOp::BitOr(_) => "|",
        syn::BinOp::Shl(_) => "<<",
        syn::BinOp::Shr(_) => ">>",
        syn::BinOp::Eq(_) => "==",
        syn::BinOp::Lt(_) => "<",
        syn::BinOp::Le(_) => "<=",
        syn::BinOp::Ne(_) => "!=",
        syn::BinOp::Ge(_) => ">=",
        syn::BinOp::Gt(_) => ">",
        _ => "assign",
    }
}

/// True when any macro invocation inside the node mentions a
/// tainted ident in its tokens. `syn`'s visitor cannot enter token
/// streams, so macro-wrapped taint (notably `addr_of_mut!` sink
/// addresses) needs this explicit deep probe.
pub(crate) fn contains_tainted_macro(node: &Expr, tainted: &HashSet<String>) -> bool {
    struct Probe<'t> {
        tainted: &'t HashSet<String>,
        found: bool,
    }
    impl<'ast> Visit<'ast> for Probe<'_> {
        fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
            if tokens_mention_tainted(&node.mac.tokens, self.tainted) {
                self.found = true;
            }
        }
        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            if tokens_mention_tainted(&node.tokens, self.tainted) {
                self.found = true;
            }
        }
    }
    let mut probe = Probe {
        tainted,
        found: false,
    };
    probe.visit_expr(node);
    probe.found
}

/// The accepted `Option`-unwrap binding pattern: `Some(x)` with a
/// single plain ident. The compiler enforces same-value; anything
/// else over a tainted option refuses.
pub(crate) fn is_unwrap_pattern(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(tuple) => {
            last_segment(&tuple.path) == "Some"
                && tuple.elems.len() == 1
                && matches!(&tuple.elems[0], Pat::Ident(binding)
                    if binding.by_ref.is_none() && binding.subpat.is_none())
        }
        _ => false,
    }
}

/// The accepted taint-source binding patterns: an unwrap, a plain
/// ident (including `mut`, as in `let Some(mut set)`-style
/// positions; `ref`/subpatterns refuse), or a wildcard.
pub(crate) fn is_source_pattern(pat: &Pat) -> bool {
    if is_unwrap_pattern(pat) {
        return true;
    }
    match pat {
        Pat::Ident(binding) => binding.by_ref.is_none() && binding.subpat.is_none(),
        Pat::Wild(_) => true,
        _ => false,
    }
}

/// The accepted `match` arm patterns over a tainted (non-source)
/// scrutinee: an unwrap arm, a `None` arm, or an arm binding
/// nothing. Anything else refuses the whole match.
pub(crate) fn is_match_unwrap_pat(pat: &Pat) -> bool {
    if pattern_idents(pat).is_empty() {
        return true;
    }
    if is_unwrap_pattern(pat) {
        return true;
    }
    // Bare `None`/`Ok`/`Err` parse as ident patterns (syn has no
    // name resolution); in scope they are the constant variants.
    if let Pat::Ident(binding) = pat
        && ["None", "Ok", "Err", "Some"].contains(&binding.ident.to_string().as_str())
    {
        return true;
    }
    matches!(pat, Pat::Path(path) if last_segment(&path.path) == "None")
}

/// A binding initializer that only READS through tainted
/// pointers: a dereference, or a single-expression block of the
/// same. The bound value is data, which is clean; turning data
/// back into a pointer still refuses at the cast. Field
/// projections never count: a field of a map row can itself be a
/// pointer (or become one), so `(*row).field` bindings stay
/// tainted. References (`&*cell`) form aliases and never count as
/// reads.
pub(crate) fn is_pure_read_init(init: &Expr) -> bool {
    match strip_parens(init) {
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => true,
        Expr::Unsafe(block) => is_single_read_tail(&block.block),
        Expr::Block(block) => is_single_read_tail(&block.block),
        // Data-returning paths (fixed tables, not inference): the
        // atomic intrinsics return scalars/tuples of scalars and
        // the read paths return scalars.
        Expr::Call(call) => match strip_parens(&call.func) {
            Expr::Path(path) => {
                ATOMIC_INTRINSICS.contains(&last_segment(&path.path).as_str())
                    || READ_PATHS.contains(&path_text(&path.path).as_str())
            }
            _ => false,
        },
        _ => false,
    }
}

/// The value-level subexpressions of a compound
/// (`if`/`match`/block/`loop`) initializer: branch tails only.
/// Inner statements are someone else's problem (walked
/// separately); conditions and scrutinees select but never flow
/// into the bound value. An `if` without `else` yields unit and
/// contributes no tail; a loop's value flows from its `break`s.
pub(crate) fn collect_value_tails<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    match strip_parens(expr) {
        Expr::If(branch) => {
            if branch.else_branch.is_some() {
                collect_block_tail(&branch.then_branch, out);
                if let Some((_, otherwise)) = &branch.else_branch {
                    collect_value_tails(otherwise, out);
                }
            }
        }
        Expr::Match(scrutinee) => {
            for arm in &scrutinee.arms {
                collect_value_tails(&arm.body, out);
            }
        }
        Expr::Block(block) => collect_block_tail(&block.block, out),
        Expr::Unsafe(block) => collect_block_tail(&block.block, out),
        Expr::Const(block) => collect_block_tail(&block.block, out),
        Expr::Loop(looped) => collect_break_values(&looped.body, out),
        _ => out.push(expr),
    }
}

/// Every `break <value>` inside a loop body. Labels are ignored:
/// an inner loop's break over-taints the outer bind, which is the
/// safe direction. A bare `break` yields unit and contributes no
/// tail.
fn collect_break_values<'a>(block: &'a Block, out: &mut Vec<&'a Expr>) {
    struct Finder<'o, 'e> {
        out: &'o mut Vec<&'e Expr>,
    }
    impl<'o, 'e> syn::visit::Visit<'e> for Finder<'o, 'e> {
        fn visit_expr_break(&mut self, node: &'e syn::ExprBreak) {
            if let Some(value) = &node.expr {
                self.out.push(value);
            }
            syn::visit::visit_expr_break(self, node);
        }
    }
    Finder { out }.visit_block(block);
}

fn collect_block_tail<'a>(block: &'a Block, out: &mut Vec<&'a Expr>) {
    if let Some(syn::Stmt::Expr(tail, None)) = block.stmts.last() {
        collect_value_tails(tail, out);
    }
}

fn is_single_read_tail(block: &Block) -> bool {
    block.stmts.len() == 1
        && matches!(&block.stmts[0], syn::Stmt::Expr(tail, None) if is_pure_read_init(tail))
}

/// Base ident rendering for member shapes: `stats.max_ns`.
pub(crate) fn shape_base(expr: &Expr) -> String {
    let bare = strip_parens(expr);
    match bare {
        Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => shape_base(&unary.expr),
        Expr::Path(path) if path.path.segments.len() == 1 => {
            path.path.segments[0].ident.to_string()
        }
        _ => "?".to_string(),
    }
}
