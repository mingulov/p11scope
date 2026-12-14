//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Exact body pins for the counted helpers: bespoke structural
//! verifiers (see [`super::counted`] for the construction). Each
//! verifier pins every statement of one helper: counter ids and
//! failure arms are string literals here, so a dropped bump, a
//! swapped counter or a reshaped arm fails with the statement
//! number. Signature mutants that keep the statements but alter
//! codegen fall through to the BPF object hashes.

use syn::{Block, Expr, Stmt};

use super::counted_tables::{bare, call_name, path_text};

// ---------------------------------------------------------------------------
// Exact body pins: bespoke structural verifiers.
// ---------------------------------------------------------------------------

/// Violation collector for one body pin.
struct Pin {
    func: &'static str,
    bad: Vec<String>,
}

impl Pin {
    fn fail(&mut self, what: &str) {
        self.bad.push(format!("{}: {what}", self.func));
    }

    fn stmt<'b>(&mut self, block: &'b Block, index: usize, what: &str) -> Option<&'b Stmt> {
        if block.stmts.len() <= index {
            self.fail(&format!("missing statement {index} ({what})"));
            return None;
        }
        Some(&block.stmts[index])
    }

    fn exact_count(&mut self, block: &Block, want: usize) {
        if block.stmts.len() != want {
            self.fail(&format!(
                "want exactly {want} statements, have {}",
                block.stmts.len()
            ));
        }
    }

    fn inline_attr(&mut self, func: &syn::ItemFn, want: &str) {
        let mut seen = false;
        for attr in &func.attrs {
            if attr.path().is_ident("inline") {
                seen = true;
                let arg: Option<syn::Ident> = attr.parse_args().ok();
                if arg.as_ref().map(ToString::to_string).as_deref() != Some(want) {
                    self.fail("inline attribute is not the pinned form");
                }
            }
        }
        if !seen {
            self.fail("missing pinned inline attribute");
        }
    }

    fn no_inline_attr(&mut self, func: &syn::ItemFn) {
        for attr in &func.attrs {
            if attr.path().is_ident("inline") {
                self.fail("unexpected inline attribute");
            }
        }
    }

    fn sig(&mut self, func: &syn::ItemFn, args: &[(&str, &str)], returns: bool) {
        let inputs: Vec<_> = func.sig.inputs.iter().collect();
        if inputs.len() != args.len() {
            self.fail(&format!("want {} args, have {}", args.len(), inputs.len()));
            return;
        }
        for (input, (name, ty)) in inputs.iter().zip(args.iter()) {
            let syn::FnArg::Typed(typed) = input else {
                self.fail("unexpected receiver arg");
                continue;
            };
            let name_ok = matches!(&*typed.pat, syn::Pat::Ident(id) if id.ident == name);
            let ty_ok = matches!(&*typed.ty, syn::Type::Path(path)
                if path.qself.is_none() && path_text(&path.path).as_deref() == Some(*ty));
            if !name_ok || !ty_ok {
                self.fail(&format!("arg is not `{name}: {ty}`"));
            }
        }
        if returns == matches!(func.sig.output, syn::ReturnType::Default) {
            self.fail("return type presence changed");
        }
    }
}

/// `let` shape of a statement: (pattern, initializer, else-branch).
type LetShape<'a> = (
    &'a syn::Pat,
    &'a Expr,
    &'a Option<(syn::token::Else, Box<Expr>)>,
);

fn as_let(stmt: &Stmt) -> Option<LetShape<'_>> {
    match stmt {
        Stmt::Local(local) => {
            let init = local.init.as_ref()?;
            Some((&local.pat, &init.expr, &init.diverge))
        }
        _ => None,
    }
}

/// `if` shape of a statement: (condition, then-block, else-branch).
type IfShape<'a> = (
    &'a Expr,
    &'a Block,
    &'a Option<(syn::token::Else, Box<Expr>)>,
);

fn as_if(stmt: &Stmt) -> Option<IfShape<'_>> {
    match stmt {
        Stmt::Expr(Expr::If(branch), _) => {
            Some((&branch.cond, &branch.then_branch, &branch.else_branch))
        }
        _ => None,
    }
}

/// A method call of the pinned name: (receiver, args, turbofish).
fn as_method<'e>(
    expr: &'e Expr,
    name: &'e str,
) -> Option<(
    &'e Expr,
    &'e syn::punctuated::Punctuated<Expr, syn::token::Comma>,
    &'e Option<syn::AngleBracketedGenericArguments>,
)> {
    match bare(expr) {
        Expr::MethodCall(call) if call.method == name => {
            Some((&call.receiver, &call.args, &call.turbofish))
        }
        _ => None,
    }
}

/// A free call of the pinned last-segment name: (full path text, args).
fn as_call<'e>(
    expr: &'e Expr,
    name: &'e str,
) -> Option<(
    String,
    &'e syn::punctuated::Punctuated<Expr, syn::token::Comma>,
)> {
    match bare(expr) {
        Expr::Call(call) => {
            let full = call_name(&call.func)?;
            if full != name {
                return None;
            }
            match bare(&call.func) {
                Expr::Path(path) => Some((path_text(&path.path)?, &call.args)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// A plain path expression pinned by text.
fn is_path(expr: &Expr, want: &str) -> bool {
    matches!(bare(expr), Expr::Path(path) if path_text(&path.path).as_deref() == Some(want))
}

/// A member access `base.member`.
fn is_field(expr: &Expr, base: &str, member: &str) -> bool {
    match bare(expr) {
        Expr::Field(field) => {
            matches!(&field.member, syn::Member::Named(id) if id == member)
                && is_path(&field.base, base)
        }
        _ => false,
    }
}

/// An integer literal: (digits, suffix).
fn as_int(expr: &Expr) -> Option<(String, String)> {
    match bare(expr) {
        Expr::Lit(lit) => match &lit.lit {
            syn::Lit::Int(int) => Some((int.base10_digits().to_string(), int.suffix().to_string())),
            _ => None,
        },
        _ => None,
    }
}

/// A shared reference of the pinned ident.
fn is_ref(expr: &Expr, name: &str) -> bool {
    matches!(bare(expr), Expr::Reference(reference)
        if reference.mutability.is_none() && is_path(&reference.expr, name))
}

/// A dereference of the pinned ident.
fn is_deref(expr: &Expr, name: &str) -> bool {
    matches!(bare(expr), Expr::Unary(unary)
        if matches!(unary.op, syn::UnOp::Deref(_)) && is_path(&unary.expr, name))
}

/// A `return` with the pinned payload presence.
fn is_return(expr: &Expr, payload: bool) -> bool {
    matches!(bare(expr), Expr::Return(ret) if ret.expr.is_some() == payload)
}

/// The pinned evidence-bump call: `bump_info_evidence(CELL);`.
fn is_bump(stmt: &Stmt, cell: &str) -> bool {
    match stmt {
        Stmt::Expr(expr, Some(_)) => match as_call(expr, "bump_info_evidence") {
            Some((_, args)) => {
                args.len() == 1 && matches!(args.first(), Some(arg) if is_path(arg, cell))
            }
            None => false,
        },
        _ => false,
    }
}

/// The copy-out closure `|row| unsafe { *row }`.
fn is_copy_closure(expr: &Expr) -> bool {
    let Expr::Closure(closure) = bare(expr) else {
        return false;
    };
    if closure.inputs.len() != 1 {
        return false;
    }
    let syn::Pat::Ident(param) = &closure.inputs[0] else {
        return false;
    };
    if param.ident != "row" || param.mutability.is_some() || param.subpat.is_some() {
        return false;
    }
    let Expr::Unsafe(block) = closure.body.as_ref() else {
        return false;
    };
    block.block.stmts.len() == 1
        && matches!(&block.block.stmts[0], Stmt::Expr(expr, None) if is_deref(expr, "row"))
}

/// The live-set copy-out chain `INFO_LIVE.get_ptr(&key).map(copy)`
/// with an optional `.unwrap_or_default()` tail.
fn is_copy_chain(expr: &Expr, key: &str, default_tail: bool) -> bool {
    let mut current = bare(expr);
    if default_tail {
        let Some((receiver, args, _)) = as_method(current, "unwrap_or_default") else {
            return false;
        };
        if !args.is_empty() {
            return false;
        }
        current = bare(receiver);
    }
    let Some((receiver, args, _)) = as_method(current, "map") else {
        return false;
    };
    if args.len() != 1 || !matches!(args.first(), Some(arg) if is_copy_closure(arg)) {
        return false;
    }
    let Some((receiver, args, _)) = as_method(receiver, "get_ptr") else {
        return false;
    };
    args.len() == 1
        && matches!(args.first(), Some(arg) if is_ref(arg, key))
        && is_path(receiver, "INFO_LIVE")
}

/// A single generic type argument pinned by text.
fn turbofish_is_single_path(
    turbofish: &Option<syn::AngleBracketedGenericArguments>,
    want: &str,
) -> bool {
    let Some(args) = turbofish else {
        return false;
    };
    if args.args.len() != 1 {
        return false;
    }
    matches!(&args.args[0], syn::GenericArgument::Type(ty)
        if matches!(ty, syn::Type::Path(path)
            if path.qself.is_none() && path_text(&path.path).as_deref() == Some(want)))
}

/// `Option<RingBufEntry<INNER>>` pinned by inner text.
fn return_is_option_entry(output: &syn::ReturnType, inner: &str) -> bool {
    let syn::ReturnType::Type(_, ty) = output else {
        return false;
    };
    let syn::Type::Path(outer) = ty.as_ref() else {
        return false;
    };
    let Some(seg) = outer.path.segments.last() else {
        return false;
    };
    if outer.qself.is_some() || seg.ident != "Option" {
        return false;
    }
    let syn::PathArguments::AngleBracketed(args) = &seg.arguments else {
        return false;
    };
    if args.args.len() != 1 {
        return false;
    }
    let syn::GenericArgument::Type(syn::Type::Path(entry)) = &args.args[0] else {
        return false;
    };
    let Some(seg) = entry.path.segments.last() else {
        return false;
    };
    if entry.qself.is_some() || seg.ident != "RingBufEntry" {
        return false;
    }
    let syn::PathArguments::AngleBracketed(args) = &seg.arguments else {
        return false;
    };
    if args.args.len() != 1 {
        return false;
    }
    let syn::GenericArgument::Type(ty) = &args.args[0] else {
        return false;
    };
    match ty {
        syn::Type::Path(path) => {
            path.qself.is_none() && path_text(&path.path).as_deref() == Some(inner)
        }
        syn::Type::Array(array) => {
            let elem_ok = matches!(array.elem.as_ref(), syn::Type::Path(path)
                if path.qself.is_none() && path_text(&path.path).as_deref() == Some("u8"));
            elem_ok && is_path(&array.len, inner)
        }
        _ => false,
    }
}

/// The pinned counted stash.
pub(crate) fn verify_stash_info_counted(func: &syn::ItemFn) -> Vec<String> {
    let mut pin = Pin {
        func: "stash_info_counted",
        bad: Vec::new(),
    };
    pin.inline_attr(func, "always");
    pin.sig(func, &[("key", "StartKey"), ("row", "InfoStart")], false);
    let block = &func.block;
    pin.exact_count(block, 6);
    if let Some(stmt) = pin.stmt(block, 0, "live key") {
        let ok = as_let(stmt).is_some_and(|(pat, init, diverge)| {
            matches!(pat, syn::Pat::Ident(id) if id.ident == "live" && id.mutability.is_none())
                && diverge.is_none()
                && as_call(init, "live_key").is_some_and(|(_, args)| {
                    args.len() == 1
                        && matches!(args.first(), Some(arg) if is_field(arg, "key", "pid_tgid"))
                })
        });
        if !ok {
            pin.fail("statement 0 is not `let live = live_key(key.pid_tgid);`");
        }
    }
    if let Some(stmt) = pin.stmt(block, 1, "set copy-out") {
        let ok = as_let(stmt).is_some_and(|(pat, init, diverge)| {
            matches!(pat, syn::Pat::Ident(id) if id.ident == "set" && id.mutability.is_some())
                && diverge.is_none()
                && is_copy_chain(init, "live", true)
        });
        if !ok {
            pin.fail("statement 1 is not the pinned set copy-out");
        }
    }
    if let Some(stmt) = pin.stmt(block, 2, "push arm") {
        let ok = as_if(stmt).is_some_and(|(cond, then, els)| {
            els.is_none()
                && matches!(bare(cond), Expr::Unary(unary)
                if matches!(unary.op, syn::UnOp::Not(_))
                    && as_method(&unary.expr, "push_slot").is_some_and(|(recv, args, _)| {
                        is_path(recv, "set")
                            && args.len() == 1
                            && matches!(args.first(), Some(arg) if is_field(arg, "key", "slot"))
                    }))
                && then.stmts.len() == 2
                && is_bump(&then.stmts[0], "INFO_EVIDENCE_INSERT_FAILURES")
                && matches!(&then.stmts[1], Stmt::Expr(expr, _) if is_return(expr, false))
        });
        if !ok {
            pin.fail("statement 2 is not the pinned push arm");
        }
    }
    if let Some(stmt) = pin.stmt(block, 3, "set-row arm") {
        let ok = as_if(stmt).is_some_and(|(cond, then, els)| {
            els.is_none()
                && as_method(cond, "is_err").is_some_and(|(recv, args, _)| {
                    args.is_empty()
                        && as_method(recv, "insert").is_some_and(|(recv, args, _)| {
                            is_path(recv, "INFO_LIVE")
                                && args.len() == 3
                                && is_ref(&args[0], "live")
                                && is_ref(&args[1], "set")
                                && as_int(&args[2]) == Some(("0".to_string(), String::new()))
                        })
                })
                && then.stmts.len() == 2
                && is_bump(&then.stmts[0], "INFO_EVIDENCE_INSERT_FAILURES")
                && matches!(&then.stmts[1], Stmt::Expr(expr, _) if is_return(expr, false))
        });
        if !ok {
            pin.fail("statement 3 is not the pinned set-row arm");
        }
    }
    if let Some(stmt) = pin.stmt(block, 4, "nested arm") {
        let ok = as_if(stmt).is_some_and(|(cond, then, els)| {
            els.is_none()
                && as_method(cond, "is_some").is_some_and(|(recv, args, _)| {
                    args.is_empty()
                        && as_method(recv, "get_ptr").is_some_and(|(recv, args, _)| {
                            is_path(recv, "INFO_START")
                                && args.len() == 1
                                && is_ref(&args[0], "key")
                        })
                })
                && then.stmts.len() == 1
                && is_bump(&then.stmts[0], "INFO_EVIDENCE_NESTED_OVERWRITES")
        });
        if !ok {
            pin.fail("statement 4 is not the pinned nested arm");
        }
    }
    if let Some(stmt) = pin.stmt(block, 5, "row arm") {
        let ok = as_if(stmt).is_some_and(|(cond, then, els)| {
            els.is_none()
                && as_method(cond, "is_err").is_some_and(|(recv, args, _)| {
                    args.is_empty()
                        && as_method(recv, "insert").is_some_and(|(recv, args, _)| {
                            is_path(recv, "INFO_START")
                                && args.len() == 3
                                && is_ref(&args[0], "key")
                                && is_ref(&args[1], "row")
                                && as_int(&args[2]) == Some(("0".to_string(), String::new()))
                        })
                })
                && then.stmts.len() == 2
                && matches!(&then.stmts[0], Stmt::Expr(expr, Some(_))
                if as_call(expr, "live_pop").is_some_and(|(_, args)| {
                    args.len() == 2
                        && is_field(&args[0], "key", "pid_tgid")
                        && is_field(&args[1], "key", "slot")
                }))
                && is_bump(&then.stmts[1], "INFO_EVIDENCE_INSERT_FAILURES")
        });
        if !ok {
            pin.fail("statement 5 is not the pinned row arm");
        }
    }
    pin.bad
}

/// A named evidence-bump call: `FUNC(CELL);`.
fn is_named_bump(stmt: &Stmt, func: &str, cell: &str) -> bool {
    match stmt {
        Stmt::Expr(expr, Some(_)) => match as_call(expr, func) {
            Some((_, args)) => {
                args.len() == 1 && matches!(args.first(), Some(arg) if is_path(arg, cell))
            }
            None => false,
        },
        _ => false,
    }
}

/// A discarded-result raw op: `let _ = MAP.METHOD(args);`.
fn is_wild_op(
    stmt: &Stmt,
    map: &str,
    method: &str,
    args_ok: &dyn Fn(&syn::punctuated::Punctuated<Expr, syn::token::Comma>) -> bool,
) -> bool {
    let Some((pat, init, diverge)) = as_let(stmt) else {
        return false;
    };
    if !matches!(pat, syn::Pat::Wild(_)) || diverge.is_some() {
        return false;
    }
    as_method(init, method).is_some_and(|(recv, args, _)| is_path(recv, map) && args_ok(args))
}

/// The pinned counted exit retire.
pub(crate) fn verify_exit_retire_counted(func: &syn::ItemFn) -> Vec<String> {
    let mut pin = Pin {
        func: "exit_retire_counted",
        bad: Vec::new(),
    };
    pin.inline_attr(func, "always");
    pin.sig(func, &[("pid_tgid", "u64"), ("slot", "u32")], false);
    let block = &func.block;
    pin.exact_count(block, 2);
    if let Some(stmt) = pin.stmt(block, 0, "slot key") {
        let ok = as_let(stmt).is_some_and(|(pat, init, diverge)| {
            matches!(pat, syn::Pat::Ident(id) if id.ident == "slot_key" && id.mutability.is_none())
                && diverge.is_none()
                && match bare(init) {
                    Expr::Struct(record) => {
                        path_text(&record.path).as_deref() == Some("StartKey")
                            && record.fields.len() == 3
                            && matches!(&record.fields[0], syn::FieldValue {
                                member: syn::Member::Named(id),
                                colon_token: None,
                                expr,
                                ..
                            } if id == "pid_tgid" && is_path(expr, "pid_tgid"))
                            && matches!(&record.fields[1], syn::FieldValue {
                                member: syn::Member::Named(id),
                                colon_token: None,
                                expr,
                                ..
                            } if id == "slot" && is_path(expr, "slot"))
                            && matches!(&record.fields[2], syn::FieldValue {
                                member: syn::Member::Named(id),
                                colon_token: Some(_),
                                expr,
                                ..
                            } if id == "_pad"
                                && as_int(expr) == Some(("0".to_string(), String::new())))
                    }
                    _ => false,
                }
        });
        if !ok {
            pin.fail("statement 0 is not the pinned slot key");
        }
    }
    if let Some(stmt) = pin.stmt(block, 1, "retire arm") {
        let ok = as_if(stmt).is_some_and(|(cond, then, els)| {
            els.is_none()
                && as_method(cond, "is_ok").is_some_and(|(recv, args, _)| {
                    args.is_empty()
                        && as_method(recv, "remove").is_some_and(|(recv, args, _)| {
                            is_path(recv, "INFO_START")
                                && args.len() == 1
                                && is_ref(&args[0], "slot_key")
                        })
                })
                && then.stmts.len() == 1
                && is_bump(&then.stmts[0], "INFO_EVIDENCE_ABANDONED_CALLS")
        });
        if !ok {
            pin.fail("statement 1 is not the pinned retire arm");
        }
    }
    pin.bad
}

/// The pinned counted INFO reservation.
pub(crate) fn verify_info_reserve_counted(func: &syn::ItemFn) -> Vec<String> {
    let mut pin = Pin {
        func: "info_reserve_counted",
        bad: Vec::new(),
    };
    pin.inline_attr(func, "always");
    pin.sig(func, &[], true);
    if !return_is_option_entry(&func.sig.output, "INFO_RECORD_LEN") {
        pin.fail("return type is not `Option<RingBufEntry<[u8; INFO_RECORD_LEN]>>`");
    }
    let block = &func.block;
    pin.exact_count(block, 2);
    if let Some(stmt) = pin.stmt(block, 0, "reserve arm") {
        let ok = as_let(stmt).is_some_and(|(pat, init, diverge)| {
            matches!(pat, syn::Pat::TupleStruct(tuple)
                if path_text(&tuple.path).as_deref() == Some("Some")
                    && tuple.elems.len() == 1
                    && matches!(&tuple.elems[0], syn::Pat::Ident(id)
                        if id.ident == "entry" && id.mutability.is_none() && id.subpat.is_none()))
                && as_method(init, "reserve").is_some_and(|(recv, args, turbofish)| {
                    is_path(recv, "INFO")
                        && args.len() == 1
                        && as_int(&args[0]) == Some(("0".to_string(), String::new()))
                        && turbofish.as_ref().is_some_and(|generics| {
                            generics.args.len() == 1
                                && matches!(&generics.args[0], syn::GenericArgument::Type(syn::Type::Array(array))
                                    if matches!(array.elem.as_ref(), syn::Type::Path(path)
                                        if path.qself.is_none()
                                            && path_text(&path.path).as_deref() == Some("u8"))
                                        && is_path(&array.len, "INFO_RECORD_LEN"))
                        })
                })
                && diverge.as_ref().is_some_and(|(_, els)| match els.as_ref() {
                    Expr::Block(block) => {
                        block.block.stmts.len() == 2
                            && is_bump(&block.block.stmts[0], "INFO_EVIDENCE_RING_LOSS")
                            && matches!(&block.block.stmts[1], Stmt::Expr(expr, _)
                                if matches!(bare(expr), Expr::Return(ret)
                                    if matches!(ret.expr.as_deref(), Some(payload) if is_path(payload, "None"))))
                    }
                    _ => false,
                })
        });
        if !ok {
            pin.fail("statement 0 is not the pinned reserve arm");
        }
    }
    if let Some(stmt) = pin.stmt(block, 1, "tail") {
        let ok = match stmt {
            Stmt::Expr(expr, None) => as_call(expr, "Some").is_some_and(|(full, args)| {
                full == "Some" && args.len() == 1 && is_path(&args[0], "entry")
            }),
            _ => false,
        };
        if !ok {
            pin.fail("statement 1 is not the pinned `Some(entry)` tail");
        }
    }
    pin.bad
}

/// The pinned outlined slot pop. The outlining (`never`) is
/// deliberate: one verification for the three return sites.
pub(crate) fn verify_live_pop(func: &syn::ItemFn) -> Vec<String> {
    let mut pin = Pin {
        func: "live_pop",
        bad: Vec::new(),
    };
    pin.inline_attr(func, "never");
    pin.sig(func, &[("pid_tgid", "u64"), ("endpoint", "u32")], false);
    let block = &func.block;
    pin.exact_count(block, 4);
    if let Some(stmt) = pin.stmt(block, 0, "live key") {
        let ok = as_let(stmt).is_some_and(|(pat, init, diverge)| {
            matches!(pat, syn::Pat::Ident(id) if id.ident == "key" && id.mutability.is_none())
                && diverge.is_none()
                && as_call(init, "live_key")
                    .is_some_and(|(_, args)| args.len() == 1 && is_path(&args[0], "pid_tgid"))
        });
        if !ok {
            pin.fail("statement 0 is not `let key = live_key(pid_tgid);`");
        }
    }
    if let Some(stmt) = pin.stmt(block, 1, "set copy-out") {
        let ok = as_let(stmt).is_some_and(|(pat, init, diverge)| {
            matches!(pat, syn::Pat::TupleStruct(tuple)
                if path_text(&tuple.path).as_deref() == Some("Some")
                    && tuple.elems.len() == 1
                    && matches!(&tuple.elems[0], syn::Pat::Ident(id)
                        if id.ident == "set" && id.mutability.is_some() && id.subpat.is_none()))
                && is_copy_chain(init, "key", false)
                && diverge.as_ref().is_some_and(|(_, els)| match els.as_ref() {
                    Expr::Block(block) => {
                        block.block.stmts.len() == 1
                            && matches!(&block.block.stmts[0], Stmt::Expr(expr, _)
                                if is_return(expr, false))
                    }
                    _ => false,
                })
        });
        if !ok {
            pin.fail("statement 1 is not the pinned mutable copy-out");
        }
    }
    if let Some(stmt) = pin.stmt(block, 2, "pop") {
        let ok = match stmt {
            Stmt::Expr(expr, Some(_)) => {
                as_method(expr, "pop_top_if").is_some_and(|(recv, args, _)| {
                    is_path(recv, "set") && args.len() == 1 && is_path(&args[0], "endpoint")
                })
            }
            _ => false,
        };
        if !ok {
            pin.fail("statement 2 is not `set.pop_top_if(endpoint);`");
        }
    }
    if let Some(stmt) = pin.stmt(block, 3, "retire arm") {
        let ok = as_if(stmt).is_some_and(|(cond, then, els)| {
            as_method(cond, "is_empty")
                .is_some_and(|(recv, args, _)| is_path(recv, "set") && args.is_empty())
                && then.stmts.len() == 1
                && is_wild_op(&then.stmts[0], "INFO_LIVE", "remove", &|args| {
                    args.len() == 1 && is_ref(&args[0], "key")
                })
                && els.as_ref().is_some_and(|(_, els)| match els.as_ref() {
                    Expr::Block(block) => {
                        block.block.stmts.len() == 1
                            && is_wild_op(&block.block.stmts[0], "INFO_LIVE", "insert", &|args| {
                                args.len() == 3
                                    && is_ref(&args[0], "key")
                                    && is_ref(&args[1], "set")
                                    && as_int(&args[2]) == Some(("0".to_string(), String::new()))
                            })
                    }
                    _ => false,
                })
        });
        if !ok {
            pin.fail("statement 3 is not the pinned retire arm");
        }
    }
    pin.bad
}

/// The pinned exit/exec scrub.
pub(crate) fn verify_scrub_info_exit(func: &syn::ItemFn) -> Vec<String> {
    let mut pin = Pin {
        func: "scrub_info_exit",
        bad: Vec::new(),
    };
    pin.no_inline_attr(func);
    if !matches!(&func.vis, syn::Visibility::Restricted(view)
        if view.path.is_ident("super") && view.in_token.is_none())
    {
        pin.fail("visibility is not `pub(super)`");
    }
    pin.sig(func, &[("pid_tgid", "u64")], false);
    let block = &func.block;
    pin.exact_count(block, 4);
    if let Some(stmt) = pin.stmt(block, 0, "live key") {
        let ok = as_let(stmt).is_some_and(|(pat, init, diverge)| {
            matches!(pat, syn::Pat::Ident(id) if id.ident == "key" && id.mutability.is_none())
                && diverge.is_none()
                && as_call(init, "live_key")
                    .is_some_and(|(_, args)| args.len() == 1 && is_path(&args[0], "pid_tgid"))
        });
        if !ok {
            pin.fail("statement 0 is not `let key = live_key(pid_tgid);`");
        }
    }
    if let Some(stmt) = pin.stmt(block, 1, "set copy-out") {
        let ok = as_let(stmt).is_some_and(|(pat, init, diverge)| {
            matches!(pat, syn::Pat::TupleStruct(tuple)
                if path_text(&tuple.path).as_deref() == Some("Some")
                    && tuple.elems.len() == 1
                    && matches!(&tuple.elems[0], syn::Pat::Ident(id)
                        if id.ident == "set" && id.mutability.is_none() && id.subpat.is_none()))
                && is_copy_chain(init, "key", false)
                && diverge.as_ref().is_some_and(|(_, els)| match els.as_ref() {
                    Expr::Block(block) => {
                        block.block.stmts.len() == 1
                            && matches!(&block.block.stmts[0], Stmt::Expr(expr, _)
                                if is_return(expr, false))
                    }
                    _ => false,
                })
        });
        if !ok {
            pin.fail("statement 1 is not the pinned immutable copy-out");
        }
    }
    if let Some(stmt) = pin.stmt(block, 2, "replay loop") {
        let ok = match stmt {
            Stmt::Expr(Expr::ForLoop(loop_), _) => {
                matches!(&*loop_.pat, syn::Pat::Tuple(tuple)
                    if tuple.elems.len() == 2
                        && matches!(&tuple.elems[0], syn::Pat::Ident(id) if id.ident == "index")
                        && matches!(&tuple.elems[1], syn::Pat::Ident(id) if id.ident == "slot"))
                    && as_method(&loop_.expr, "enumerate").is_some_and(|(recv, args, turbofish)| {
                        args.is_empty()
                            && turbofish.is_none()
                            && as_method(recv, "iter").is_some_and(|(recv, args, turbofish)| {
                                args.is_empty()
                                    && turbofish.is_none()
                                    && is_field(recv, "set", "slots")
                            })
                    })
                    && loop_.body.stmts.len() == 1
                    && as_if(&loop_.body.stmts[0]).is_some_and(|(cond, then, els)| {
                        els.is_none()
                            && matches!(bare(cond), Expr::Binary(binary)
                                if matches!(binary.op, syn::BinOp::Lt(_))
                                    && matches!(bare(binary.left.as_ref()), Expr::Cast(cast)
                                        if is_path(&cast.expr, "index")
                                            && matches!(cast.ty.as_ref(), syn::Type::Path(path)
                                                if path.qself.is_none()
                                                    && path_text(&path.path).as_deref() == Some("u32")))
                                    && is_field(&binary.right, "set", "len"))
                            && then.stmts.len() == 1
                            && matches!(&then.stmts[0], Stmt::Expr(expr, Some(_))
                                if as_call(expr, "exit_retire_counted").is_some_and(|(_, args)| {
                                    args.len() == 2
                                        && is_path(&args[0], "pid_tgid")
                                        && is_deref(&args[1], "slot")
                                }))
                    })
            }
            _ => false,
        };
        if !ok {
            pin.fail("statement 2 is not the pinned replay loop");
        }
    }
    if let Some(stmt) = pin.stmt(block, 3, "set retire")
        && !is_wild_op(stmt, "INFO_LIVE", "remove", &|args| {
            args.len() == 1 && is_ref(&args[0], "key")
        })
    {
        pin.fail("statement 3 is not `let _ = INFO_LIVE.remove(&key);`");
    }
    pin.bad
}

/// The pinned counted discovery reservation. The 115 zero stores are
/// pinned generatively: store `i` must write word `i`, so a
/// deletion, reorder or off-by-one fails without listing 115 rows.
pub(crate) fn verify_reserve_discovery(func: &syn::ItemFn) -> Vec<String> {
    let mut pin = Pin {
        func: "reserve_discovery",
        bad: Vec::new(),
    };
    pin.inline_attr(func, "always");
    pin.sig(func, &[], true);
    if !return_is_option_entry(&func.sig.output, "DiscoveryRecord") {
        pin.fail("return type is not `Option<RingBufEntry<DiscoveryRecord>>`");
    }
    let block = &func.block;
    pin.exact_count(block, 5);
    if let Some(stmt) = pin.stmt(block, 0, "reserve arm") {
        let ok = as_let(stmt).is_some_and(|(pat, init, diverge)| {
            matches!(pat, syn::Pat::TupleStruct(tuple)
                if path_text(&tuple.path).as_deref() == Some("Some")
                    && tuple.elems.len() == 1
                    && matches!(&tuple.elems[0], syn::Pat::Ident(id)
                        if id.ident == "entry" && id.mutability.is_some() && id.subpat.is_none()))
                && as_method(init, "reserve").is_some_and(|(recv, args, turbofish)| {
                    is_path(recv, "DISCOVERY")
                        && args.len() == 1
                        && as_int(&args[0]) == Some(("0".to_string(), String::new()))
                        && turbofish_is_single_path(turbofish, "DiscoveryRecord")
                })
                && diverge.as_ref().is_some_and(|(_, els)| match els.as_ref() {
                    Expr::Block(block) => {
                        block.block.stmts.len() == 2
                            && is_named_bump(
                                &block.block.stmts[0],
                                "bump_discovery_counter",
                                "DISCOVERY_COUNTER_RING_LOSS",
                            )
                            && matches!(&block.block.stmts[1], Stmt::Expr(expr, _)
                                if matches!(bare(expr), Expr::Return(ret)
                                    if matches!(ret.expr.as_deref(), Some(payload) if is_path(payload, "None"))))
                    }
                    _ => false,
                })
        });
        if !ok {
            pin.fail("statement 0 is not the pinned reserve arm");
        }
    }
    if let Some(stmt) = pin.stmt(block, 1, "raw pointer") {
        let ok = as_let(stmt).is_some_and(|(pat, init, diverge)| {
            matches!(pat, syn::Pat::Ident(id) if id.ident == "raw" && id.mutability.is_none())
                && diverge.is_none()
                && as_method(init, "as_mut_ptr")
                    .is_some_and(|(recv, args, _)| is_path(recv, "entry") && args.is_empty())
        });
        if !ok {
            pin.fail("statement 1 is not `let raw = entry.as_mut_ptr();`");
        }
    }
    if let Some(stmt) = pin.stmt(block, 2, "word pointer") {
        let ok = as_let(stmt).is_some_and(|(pat, init, diverge)| {
            matches!(pat, syn::Pat::Ident(id) if id.ident == "words" && id.mutability.is_none())
                && diverge.is_none()
                && as_method(init, "cast").is_some_and(|(recv, args, turbofish)| {
                    is_path(recv, "raw")
                        && args.is_empty()
                        && turbofish_is_single_path(turbofish, "u64")
                })
        });
        if !ok {
            pin.fail("statement 2 is not `let words = raw.cast::<u64>();`");
        }
    }
    if let Some(stmt) = pin.stmt(block, 3, "zero stores") {
        // No trailing semi in the source: the unsafe block is a
        // block expression, so the statement needs none.
        let mut ok = matches!(stmt, Stmt::Expr(Expr::Unsafe(_), None));
        if let Stmt::Expr(Expr::Unsafe(block), _) = stmt {
            if block.block.stmts.len() != 115 {
                ok = false;
            }
            for (index, store) in block.block.stmts.iter().enumerate() {
                let want = index.to_string();
                let store_ok = matches!(store, Stmt::Expr(expr, Some(_))
                if as_call(expr, "write_volatile").is_some_and(|(full, args)| {
                    full == "core :: ptr :: write_volatile"
                        && args.len() == 2
                        && as_method(&args[0], "add").is_some_and(|(recv, args, _)| {
                            is_path(recv, "words")
                                && args.len() == 1
                                && as_int(&args[0]) == Some((want, String::new()))
                        })
                        && as_int(&args[1]) == Some(("0".to_string(), "u64".to_string()))
                }));
                if !store_ok {
                    ok = false;
                    pin.fail(&format!("zero store {index} is not the pinned form"));
                    break;
                }
            }
        }
        if !ok {
            pin.fail("statement 3 is not the pinned 115 zero stores");
        }
    }
    if let Some(stmt) = pin.stmt(block, 4, "tail") {
        let ok = match stmt {
            Stmt::Expr(expr, None) => as_call(expr, "Some").is_some_and(|(full, args)| {
                full == "Some" && args.len() == 1 && is_path(&args[0], "entry")
            }),
            _ => false,
        };
        if !ok {
            pin.fail("statement 4 is not the pinned `Some(entry)` tail");
        }
    }
    pin.bad
}
