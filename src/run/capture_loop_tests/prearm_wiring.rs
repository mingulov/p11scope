//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Check the production inputs of the terminal transitions in prearm_tests.
//! The live capture loops require an attached Session.

use syn::{Expr, parse_quote, visit::Visit};

#[derive(Debug, PartialEq, Eq)]
enum Input {
    Snapshot(Expr),
    Handoff(Expr),
    Reports(Expr),
    Kernel(Expr),
    Close(Expr),
}

use Input::*;

struct Inputs(Vec<Input>);

impl<'ast> Visit<'ast> for Inputs {
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let syn::Pat::Ident(name) = &local.pat
            && let Some(init) = &local.init
        {
            if name.ident == "read" {
                self.0.push(Handoff(*init.expr.clone()));
            }
            if name.ident == "reports"
                && let Expr::MethodCall(call) = &*init.expr
                && call.method == "inspect_err"
            {
                self.0.push(Reports(*call.receiver.clone()));
            }
        }
        syn::visit::visit_local(self, local);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = &*call.func {
            if path.path.is_ident("seal_terminal_snapshot") {
                self.0.push(Snapshot(Expr::Call(call.clone())));
            } else if path.path.is_ident("seal_trace_kernel") {
                self.0.push(Kernel(call.args[0].clone()));
            } else if path.path.is_ident("finish_prearm_terminal") {
                self.0.push(Close(call.args[4].clone()));
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
}

/// The seal inputs of the named functions, in the order given.
fn inputs(items: &[&str]) -> Vec<Input> {
    let mut inputs = Inputs(Vec::new());
    for item in items {
        let source = crate::test_support::split_sources::item_body("src/run.rs", item);
        inputs.visit_item_fn(&syn::parse_str(source).unwrap());
    }
    inputs.0
}

#[test]
fn prearm_profile_uses_the_sealed_snapshot() {
    assert_eq!(
        inputs(&["fn capture_profile", "fn run_terminal"]),
        [
            Snapshot(parse_quote!(seal_terminal_snapshot(last_good, acquired))),
            Close(parse_quote!(metrics::PrearmRead::from_snapshot(Some(
                &snapshot
            )))),
        ]
    );
}

#[test]
fn prearm_owned_profile_keeps_the_optional_read() {
    assert_eq!(
        inputs(&["fn seal_owned_handoff_profile"]),
        [
            Handoff(parse_quote!(metrics::PrearmRead::from_snapshot(
                snapshot_opt.as_ref()
            ))),
            Close(parse_quote!(read)),
        ]
    );
}

#[test]
fn prearm_trace_keeps_strict_counts_and_distinct_health_samples() {
    assert_eq!(
        inputs(&["fn capture_trace", "fn seal_trace_terminal"]),
        [
            Reports(parse_quote!(metrics::read(context.1, context.0.plan()))),
            Kernel(parse_quote!(prearm_terminal_kernel(context.1))),
            Close(parse_quote!(metrics::PrearmRead::trace(
                &reports,
                watch_kernel
            ))),
            Kernel(parse_quote!(metrics::kernel_evidence(context.1))),
        ]
    );
}

#[test]
fn prearm_owned_trace_keeps_both_strict_reads() {
    assert_eq!(
        inputs(&["fn seal_owned_handoff_trace"]),
        [
            Reports(parse_quote!(metrics::read(
                context.session,
                context.engine.plan()
            ))),
            Kernel(parse_quote!(metrics::kernel_evidence(context.session))),
            Close(parse_quote!(metrics::PrearmRead::trace(
                &reports,
                kernel_evidence
            ))),
        ]
    );
}
