//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Caller-count seam pin: `BpfCallerEntryIo::count_entry` takes its
//! map row as a parameter (`row: Self::Row`), so the taint walker's
//! empty entry environment cannot see a store through it — and the
//! row flows in from another crate (`ebpf-common` drives
//! lookup-then-count), so no same-file edge seeds it either. The
//! fix is construction, not inference: the method body is pinned
//! exactly (one ignored `atomic_xadd` over `addr_of_mut!
//! ((*row).entry_count)` with step 1), any additional store, call
//! or method call refuses, and the signature is pinned. The
//! sibling `lookup` needs no pin: its body holds a local source,
//! so the taint walker already refuses any store inside it, and
//! its tail return propagates through the fixpoint.

use syn::visit::Visit;

use super::repo_root;

/// Verify the `count_entry` seam in one file's text. Returns the
/// problems found (empty means pinned).
pub(crate) fn verify_count_entry(text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let parsed: syn::File = match syn::parse_str(text) {
        Ok(file) => file,
        Err(err) => return vec![format!("parse error: {err}")],
    };
    let mut found = Vec::new();
    for item in &parsed.items {
        let syn::Item::Impl(block) = item else {
            continue;
        };
        let self_ty = match &*block.self_ty {
            syn::Type::Path(path) => path
                .path
                .segments
                .last()
                .map(|segment| segment.ident.to_string())
                .unwrap_or_default(),
            _ => String::new(),
        };
        if self_ty != "BpfCallerEntryIo" {
            continue;
        }
        for inner in &block.items {
            if let syn::ImplItem::Fn(method) = inner
                && method.sig.ident == "count_entry"
            {
                found.push(method);
            }
        }
    }
    if found.len() != 1 {
        return vec![format!(
            "expected exactly one BpfCallerEntryIo::count_entry, found {}",
            found.len()
        )];
    }
    let method = found[0];
    // Signature: `(&mut self, row: Self::Row)` returning unit, no
    // generics. The row type stays spelled `Self::Row`: resolving
    // it to the concrete pointer would reword the seam.
    if !method.sig.generics.params.is_empty() {
        problems.push("count_entry takes no generics".to_string());
    }
    if !matches!(method.sig.output, syn::ReturnType::Default) {
        problems.push("count_entry returns unit".to_string());
    }
    let mut inputs = method.sig.inputs.iter();
    match (inputs.next(), inputs.next(), inputs.next()) {
        (Some(syn::FnArg::Receiver(recv)), Some(syn::FnArg::Typed(row)), None) => {
            if recv.mutability.is_none() {
                problems.push("count_entry takes &mut self".to_string());
            }
            let name_ok = matches!(&*row.pat, syn::Pat::Ident(binding) if binding.ident == "row");
            let ty_ok = match &*row.ty {
                syn::Type::Path(path) => {
                    path.qself.is_none()
                        && path.path.segments.len() == 2
                        && path.path.segments[0].ident == "Self"
                        && path.path.segments[1].ident == "Row"
                }
                _ => false,
            };
            if !name_ok || !ty_ok {
                problems.push("count_entry takes row: Self::Row".to_string());
            }
        }
        _ => problems.push("count_entry takes (&mut self, row: Self::Row)".to_string()),
    }
    // Body: exactly `let _ = unsafe { atomic_xadd(..) };`.
    if method.block.stmts.len() != 1 {
        problems.push(format!(
            "count_entry holds one statement, found {}",
            method.block.stmts.len()
        ));
        return problems;
    }
    let Some(syn::Stmt::Local(binding)) = method.block.stmts.first() else {
        problems.push("count_entry holds let _ = ..".to_string());
        return problems;
    };
    if !matches!(binding.pat, syn::Pat::Wild(_)) {
        problems.push("count_entry binds nothing (let _)".to_string());
    }
    let Some(init) = binding.init.as_ref().map(|init| &*init.expr) else {
        problems.push("count_entry holds let _ = ..".to_string());
        return problems;
    };
    let mut init = init;
    while let syn::Expr::Paren(paren) = init {
        init = &paren.expr;
    }
    let syn::Expr::Unsafe(entered) = init else {
        problems.push("count_entry wraps the xadd in unsafe".to_string());
        return problems;
    };
    if entered.block.stmts.len() != 1 {
        problems.push("count_entry unsafe holds one call".to_string());
        return problems;
    }
    let Some(syn::Stmt::Expr(tail, None)) = entered.block.stmts.first() else {
        problems.push("count_entry unsafe tails the xadd call".to_string());
        return problems;
    };
    let mut tail = tail;
    while let syn::Expr::Paren(paren) = tail {
        tail = &paren.expr;
    }
    let syn::Expr::Call(call) = tail else {
        problems.push("count_entry tails a call".to_string());
        return problems;
    };
    let callee = match super::counted_tables::bare(&call.func) {
        syn::Expr::Path(path) => path
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>()
            .join("::"),
        _ => String::new(),
    };
    if callee != "core::intrinsics::atomic_xadd" {
        problems.push(format!("count_entry calls atomic_xadd, found {callee}"));
    }
    if call.args.len() != 2 {
        problems.push("atomic_xadd takes two arguments".to_string());
    } else {
        let mut args = call.args.iter();
        let addr = args.next().unwrap();
        let step = args.next().unwrap();
        let addr_ok = match super::counted_tables::bare(addr) {
            syn::Expr::Macro(mac) => {
                mac.mac
                    .path
                    .segments
                    .last()
                    .is_some_and(|segment| segment.ident == "addr_of_mut")
                    && {
                        let tokens = mac.mac.tokens.to_string();
                        tokens.contains("row") && tokens.contains("entry_count")
                    }
            }
            _ => false,
        };
        if !addr_ok {
            problems.push("atomic_xadd targets addr_of_mut!((*row).entry_count)".to_string());
        }
        let step_ok = match super::counted_tables::bare(step) {
            syn::Expr::Lit(lit) => {
                matches!(&lit.lit, syn::Lit::Int(int) if int.base10_digits() == "1")
            }
            _ => false,
        };
        if !step_ok {
            problems.push("atomic_xadd steps by 1".to_string());
        }
    }
    // No additional store, call or method call anywhere in the
    // body: the seam is exactly the xadd, nothing else.
    struct ShapeProbe {
        assigns: usize,
        calls: usize,
        methods: usize,
    }
    impl<'ast> syn::visit::Visit<'ast> for ShapeProbe {
        fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
            self.assigns += 1;
            syn::visit::visit_expr_assign(self, node);
        }
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            use syn::BinOp::*;
            if matches!(
                node.op,
                AddAssign(_)
                    | SubAssign(_)
                    | MulAssign(_)
                    | DivAssign(_)
                    | RemAssign(_)
                    | BitXorAssign(_)
                    | BitAndAssign(_)
                    | BitOrAssign(_)
                    | ShlAssign(_)
                    | ShrAssign(_)
            ) {
                self.assigns += 1;
            }
            syn::visit::visit_expr_binary(self, node);
        }
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            self.calls += 1;
            syn::visit::visit_expr_call(self, node);
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            self.methods += 1;
            syn::visit::visit_expr_method_call(self, node);
        }
    }
    let mut probe = ShapeProbe {
        assigns: 0,
        calls: 0,
        methods: 0,
    };
    probe.visit_block(&method.block);
    if probe.assigns != 0 {
        problems.push("count_entry holds no store".to_string());
    }
    if probe.calls != 1 {
        problems.push(format!("count_entry holds one call, found {}", probe.calls));
    }
    if probe.methods != 0 {
        problems.push("count_entry holds no method call".to_string());
    }
    problems
}

/// The caller-count seam is pinned exactly on today's tree.
#[test]
fn rust_caller_seam_pinned() {
    let root = repo_root();
    let files = super::scope::expanded_bpf_sources(&root);
    let rel = "crates/ebpf/src/inventory_callers.rs";
    let text: &str = files
        .get(rel)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("scope missing {rel}"));
    let problems = verify_count_entry(text);
    assert!(problems.is_empty(), "seam drift: {problems:#?}");
}
