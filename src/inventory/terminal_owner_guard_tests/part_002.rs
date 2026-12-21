
/// The census verdict for `functions` against the tables: every
/// violation, named.
fn census(
    functions: &[Function],
    commit_rows: &[(&str, Row, &str)],
    primitive_rows: &[(&str, &str)],
) -> Vec<String> {
    let mut bad = Vec::new();
    let wrappers: Vec<&str> = commit_rows
        .iter()
        .filter_map(|(_, row, _)| match row {
            Row::Wrapper { name, .. } => Some(*name),
            Row::Live { .. }
            | Row::Owned { .. }
            | Row::Dominated { .. }
            | Row::AfterAbandon { .. } => None,
        })
        .collect();
    let by_key: BTreeMap<&str, &Function> = functions
        .iter()
        .map(|function| (function.key.as_str(), function))
        .collect();
    let rows: BTreeMap<&str, (Row, &str)> = commit_rows
        .iter()
        .map(|(key, row, reason)| (*key, (*row, *reason)))
        .collect();
    for (key, _, reason) in commit_rows {
        if reason.trim().is_empty() {
            bad.push(format!("row {key} has no reason"));
        }
        if !by_key.contains_key(key) {
            bad.push(format!("stale row {key}: no such production function"));
        }
    }
    for function in functions {
        let commits = commit_calls(function, &wrappers);
        let Some((row, _)) = rows.get(function.key.as_str()) else {
            if !commits.is_empty() {
                let at: Vec<_> = commits.iter().map(|call| call.at.0).collect();
                bad.push(format!(
                    "unlisted commit caller {} ({} calls, lines {at:?})",
                    function.key,
                    commits.len()
                ));
            }
            continue;
        };
        let count = |expected: usize| {
            (commits.len() != expected).then(|| {
                format!(
                    "{}: {} commit calls, the row says {expected}",
                    function.key,
                    commits.len()
                )
            })
        };
        match row {
            Row::Live { calls } | Row::Wrapper { calls, .. } => bad.extend(count(*calls)),
            Row::Owned { before, after } => {
                bad.extend(count(before + after));
                match first_owner(function) {
                    None => bad.push(format!("{}: no owner call", function.key)),
                    Some(owner) => {
                        let early = commits.iter().filter(|call| call.at < owner).count();
                        if early != *before {
                            bad.push(format!(
                                "{}: {early} commits precede the owner, the row says {before}",
                                function.key
                            ));
                        }
                    }
                }
            }
            Row::Dominated { calls, by } => {
                bad.extend(count(*calls));
                let name = fn_name(&function.key);
                let sites = call_sites(functions, name);
                if sites.is_empty() {
                    bad.push(format!("{}: dominated row with no caller", function.key));
                }
                for (caller, at) in sites {
                    if !dominated_site(functions, caller, at, by, 4) {
                        bad.push(format!(
                            "{name} called from {} at line {} without a preceding owner call in {by:?}",
                            caller.key, at.0
                        ));
                    }
                }
            }
            Row::AfterAbandon { calls } => {
                bad.extend(count(*calls));
                let abandon = function
                    .calls
                    .iter()
                    .find(|call| PRIMITIVES.contains(&call.name.as_str()))
                    .map(|call| call.at);
                match abandon {
                    Some(abandon) if commits.iter().all(|call| call.at > abandon) => {}
                    _ => bad.push(format!(
                        "{}: a commit runs before its hold/abandon",
                        function.key
                    )),
                }
            }
        }
    }
    // The primitive census.
    let listed: BTreeMap<&str, &str> = primitive_rows.iter().copied().collect();
    let mut seen = BTreeSet::new();
    for function in functions {
        let calls = function
            .calls
            .iter()
            .filter(|call| PRIMITIVES.contains(&call.name.as_str()))
            .count();
        if calls == 0 {
            continue;
        }
        seen.insert(function.key.as_str());
        if !listed.contains_key(function.key.as_str()) {
            bad.push(format!(
                "unlisted hold/abandon caller {} ({calls} calls)",
                function.key
            ));
        }
    }
    for (key, reason) in primitive_rows {
        if reason.trim().is_empty() {
            bad.push(format!("primitive row {key} has no reason"));
        }
        if !seen.contains(key) {
            bad.push(format!("stale primitive row {key}"));
        }
    }
    bad
}

/// The function `key` of a planted source: a free function or method
/// text parsed with the same visitor (comments and strings never
/// count).
fn planted(file: &str, key: &str, source: &str) -> Function {
    let parsed: syn::ItemFn =
        syn::parse_str(source).unwrap_or_else(|error| panic!("planted source parses: {error}"));
    let mut calls = Calls(Vec::new());
    calls.visit_block(&parsed.block);
    calls.0.sort_by_key(|call| call.at);
    Function {
        file: file.to_string(),
        key: key.to_string(),
        calls: calls.0,
    }
}

/// The census over the real tree: every commit caller and every
/// hold/abandon caller is a listed row with exact counts, owned rows
/// commit only after their owner call, and dominated rows are called
/// only after their dominator's owner call.
#[test]
fn terminal_commits_and_holds_follow_the_one_owner() {
    let functions = production_functions();
    let bad = census(&functions, COMMIT_ROWS, PRIMITIVE_ROWS);
    assert!(bad.is_empty(), "terminal owner census:\n{}", bad.join("\n"));
}

/// Planted controls (must be RED): a new driver function that commits
/// without the owner, the retained entry with its owner call moved
/// below its first poll (a comment naming the owner left above), the
/// same shape in the final dispatcher, and a new primitive caller in
/// another file.
#[test]
fn terminal_owner_census_refuses_planted_bypasses() {
    let functions = production_functions();
    let with = |key: &str, plant: Function| -> Vec<String> {
        let mut planted_set: Vec<Function> = functions
            .iter()
            .filter(|function| function.key != key)
            .map(|function| Function {
                file: function.file.clone(),
                key: function.key.clone(),
                calls: function.calls.clone(),
            })
            .collect();
        planted_set.push(plant);
        census(&planted_set, COMMIT_ROWS, PRIMITIVE_ROWS)
    };
    // mB2: a bypassing commit in a new driver function.
    let bypass = with(
        "src/inventory/driver.rs ClassicDriver::bypass_commit_for_review",
        planted(
            "src/inventory/driver.rs",
            "src/inventory/driver.rs ClassicDriver::bypass_commit_for_review",
            "fn bypass_commit_for_review(&mut self) { let _ = self.coordinator.commit_batch(false); }",
        ),
    );
    assert_eq!(
        bypass,
        vec![
            "unlisted commit caller src/inventory/driver.rs ClassicDriver::bypass_commit_for_review (1 calls, lines [1])"
                .to_string()
        ]
    );
    // mE: the owner call below the first retained poll, a comment
    // naming it above.
    let entry = "src/inventory/terminal.rs ClassicDriver::consume_retained_run_with_bound";
    let moved = with(
        entry,
        planted(
            "src/inventory/terminal.rs",
            entry,
            "fn consume_retained_run_with_bound(&mut self) {\n    // own_terminal_joint_publications(TerminalPath::RetainedEntry)\n    let note = \"own_terminal_joint_publications(TerminalPath::RetainedEntry)\";\n    outcome = poll_retained_classic(self, run, error, clock, &mut budget, publish);\n    self.own_terminal_joint_publications(TerminalPath::RetainedEntry);\n}",
        ),
    );
    assert_eq!(
        moved,
        vec![format!(
            "poll_retained_classic called from {entry} at line 4 without a preceding owner call in [\"{entry}\"]"
        )]
    );
    // The same shape in the final dispatcher.
    let dispatcher = "src/inventory/driver.rs ClassicDriver::commit_terminal_disclosures_for_final";
    let late = with(
        dispatcher,
        planted(
            "src/inventory/driver.rs",
            dispatcher,
            "fn commit_terminal_disclosures_for_final(&mut self) {\n    self.commit_tail_disclosure(\"x\");\n    self.own_terminal_joint_publications(TerminalPath::FinalDispatch);\n}",
        ),
    );
    assert!(
        late.iter()
            .any(|line| line.starts_with("commit_tail_disclosure called from")),
        "{late:?}"
    );
    // A primitive call in another file.
    let stray = with(
        "src/discovery/inventory_coordinator.rs InventoryCoordinator::stray_abandon",
        planted(
            "src/discovery/inventory_coordinator.rs",
            "src/discovery/inventory_coordinator.rs InventoryCoordinator::stray_abandon",
            "fn stray_abandon(&mut self) { self.abandon_ownerless_joint_publication(String::new()); }",
        ),
    );
    assert_eq!(
        stray,
        vec![
            "unlisted hold/abandon caller src/discovery/inventory_coordinator.rs InventoryCoordinator::stray_abandon (1 calls)"
                .to_string()
        ]
    );
    // An owned function whose owner call moved below its terminal
    // commits.
    let finalizing = "src/inventory/capture.rs run_classic_finalizing";
    let reordered = with(
        finalizing,
        planted(
            "src/inventory/capture.rs",
            finalizing,
            "fn run_classic_finalizing() {\n    driver.commit(false);\n    driver.commit(false);\n    driver.commit(false);\n    driver.settle_joint_finish();\n}",
        ),
    );
    assert_eq!(
        reordered,
        vec![format!(
            "{finalizing}: 3 commits precede the owner, the row says 1"
        )]
    );
    // A hold whose commit runs before its abandon.
    let hold = "src/inventory/driver.rs ClassicDriver::hold_joint_lane_for_exit";
    let early = with(
        hold,
        planted(
            "src/inventory/driver.rs",
            hold,
            "fn hold_joint_lane_for_exit() {\n    commit_semantic_finish(coordinator, &mut lane);\n    coordinator.abandon_unfinished_joint_publication(&mut lane, frame, reason);\n    commit_semantic_finish(coordinator, &mut lane);\n}",
        ),
    );
    assert_eq!(
        early,
        vec![format!("{hold}: a commit runs before its hold/abandon")]
    );
    // A commit inside a macro argument counts.
    let in_macro = with(
        "src/inventory/driver.rs ClassicDriver::asserted_commit",
        planted(
            "src/inventory/driver.rs",
            "src/inventory/driver.rs ClassicDriver::asserted_commit",
            "fn asserted_commit(&mut self) { debug_assert!(self.coordinator.commit_batch(false).is_ok()); }",
        ),
    );
    assert_eq!(
        in_macro,
        vec![
            "unlisted commit caller src/inventory/driver.rs ClassicDriver::asserted_commit (1 calls, lines [1])"
                .to_string()
        ]
    );
    // A listed function that no longer exists is a stale row.
    let live = "src/inventory/driver.rs ClassicDriver::poll_joint_commit_path";
    let without: Vec<Function> = functions
        .iter()
        .filter(|function| function.key != live)
        .map(|function| Function {
            file: function.file.clone(),
            key: function.key.clone(),
            calls: function.calls.clone(),
        })
        .collect();
    assert_eq!(
        census(&without, COMMIT_ROWS, PRIMITIVE_ROWS),
        vec![format!("stale row {live}: no such production function")]
    );
    // A test-gated statement is not production; a cfg(not(test)) one is.
    let gated = planted(
        "src/inventory/mod.rs",
        "k",
        "fn k() { #[cfg(test)] { commit_batch(false); } #[cfg(not(test))] { commit_batch(true); } }",
    );
    assert_eq!(gated.calls.len(), 1, "{gated:?}");
}

/// One owner call per terminal path, from its named function, and the
/// owner first in the drop.
#[test]
fn every_terminal_path_variant_reaches_the_owner_once() {
    let functions = production_functions();
    let walker = walk();
    let enums: Vec<Vec<String>> = walker
        .parsed
        .values()
        .flat_map(|file| file.items.iter())
        .filter_map(|item| match item {
            syn::Item::Enum(item) if item.ident == "TerminalPath" => Some(
                item.variants
                    .iter()
                    .map(|variant| variant.ident.to_string())
                    .collect(),
            ),
            _ => None,
        })
        .collect();
    assert_eq!(enums.len(), 1, "one TerminalPath enum in production");
    let mut variants = enums[0].clone();
    variants.sort();
    let expected: BTreeMap<&str, &str> = [
        (
            "DirectStop",
            "src/inventory/pass.rs ClassicDriver::settle_joint_finish",
        ),
        ("Drop", "src/inventory/driver.rs ClassicDriver::drop"),
        (
            "FinalDispatch",
            "src/inventory/driver.rs ClassicDriver::commit_terminal_disclosures_for_final",
        ),
        (
            "RetainedDispose",
            "src/inventory/pass.rs ClassicDriver::dispose_retained",
        ),
        (
            "RetainedEntry",
            "src/inventory/terminal.rs ClassicDriver::consume_retained_run_with_bound",
        ),
        (
            "RetainedStuck",
            "src/inventory/terminal.rs ClassicDriver::hold_stuck_retained_joint_publication",
        ),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        variants,
        expected
            .keys()
            .map(|key| key.to_string())
            .collect::<Vec<_>>(),
        "every path variant, and only those, has an owner call site"
    );
    // The owner's argument per call site, read syntactically.
    #[derive(Default)]
    struct OwnerArgs(Vec<(String, String)>, Vec<String>);
    impl<'ast> Visit<'ast> for OwnerArgs {
        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            if test_only(&item.attrs) {
                return;
            }
            self.1.push(item.sig.ident.to_string());
            syn::visit::visit_impl_item_fn(self, item);
            self.1.pop();
        }
        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            if test_only(&item.attrs) {
                return;
            }
            self.1.push(item.sig.ident.to_string());
            syn::visit::visit_item_fn(self, item);
            self.1.pop();
        }
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            if !test_only(&item.attrs) {
                syn::visit::visit_item_mod(self, item);
            }
        }
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if call.method == "own_terminal_joint_publications" {
                let arg = match call.args.first() {
                    Some(syn::Expr::Path(path)) if path.path.segments.len() == 2 => {
                        path.path.segments[1].ident.to_string()
                    }
                    _ => "<not a TerminalPath constant>".to_string(),
                };
                let here = self.1.last().cloned().unwrap_or_default();
                self.0.push((arg, here));
            }
            syn::visit::visit_expr_method_call(self, call);
        }
    }
    let mut calls: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (path, file) in &walker.parsed {
        let mut owners = OwnerArgs::default();
        owners.visit_file(file);
        for (variant, function) in owners.0 {
            calls
                .entry(variant)
                .or_default()
                .push(format!("{} ClassicDriver::{function}", row_file(path)));
        }
    }
    for (variant, function) in &expected {
        assert_eq!(
            calls.get(*variant).cloned().unwrap_or_default(),
            vec![function.to_string()],
            "{variant} goes to the owner exactly once, from {function}"
        );
    }
    assert_eq!(
        calls.len(),
        expected.len(),
        "every owner call names a path variant: {calls:?}"
    );
    // The owner is the drop's first call, and the dispatcher's.
    for key in [
        "src/inventory/driver.rs ClassicDriver::drop",
        "src/inventory/driver.rs ClassicDriver::commit_terminal_disclosures_for_final",
    ] {
        let function = functions
            .iter()
            .find(|function| function.key == key)
            .unwrap_or_else(|| panic!("{key} exists"));
        assert_eq!(
            function.calls.first().map(|call| call.name.as_str()),
            Some("own_terminal_joint_publications"),
            "{key} calls the owner first"
        );
    }
}

/// A match arm that covers a whole dimension without naming it: `_`,
/// `..`, or a lowercase binding (`x =>`, `_x =>`) as the arm, a tuple
/// slot or an or-branch. A `_` inside a variant's payload names the
/// variant and is allowed.
fn dimension_wild(pat: &syn::Pat) -> bool {
    match pat {
        syn::Pat::Wild(_) | syn::Pat::Rest(_) => true,
        syn::Pat::Ident(ident) => {
            ident.subpat.is_none()
                && ident
                    .ident
                    .to_string()
                    .starts_with(|first: char| first == '_' || first.is_lowercase())
        }
        syn::Pat::Tuple(tuple) => tuple.elems.iter().any(dimension_wild),
        syn::Pat::Or(or) => or.cases.iter().any(dimension_wild),
        syn::Pat::Paren(paren) => dimension_wild(&paren.pat),
        _ => false,
    }
}

/// A short label of a pattern's dimension shape: wildcards and bindings
/// by name, anything else as `#`.
fn pat_label(pat: &syn::Pat) -> String {
    match pat {
        syn::Pat::Wild(_) => "_".to_string(),
        syn::Pat::Rest(_) => "..".to_string(),
        syn::Pat::Ident(ident) => ident.ident.to_string(),
        syn::Pat::Tuple(tuple) => format!(
            "({})",
            tuple
                .elems
                .iter()
                .map(pat_label)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        syn::Pat::Or(or) => or
            .cases
            .iter()
            .map(pat_label)
            .collect::<Vec<_>>()
            .join(" | "),
        syn::Pat::Paren(paren) => pat_label(&paren.pat),
        _ => "#".to_string(),
    }
}

/// The wildcard arms of one function body.
fn wildcard_arms(body: &str) -> Vec<String> {
    #[derive(Default)]
    struct Wild(Vec<String>);
    impl<'ast> Visit<'ast> for Wild {
        fn visit_arm(&mut self, arm: &'ast syn::Arm) {
            if dimension_wild(&arm.pat) {
                self.0.push(pat_label(&arm.pat));
            }
            syn::visit::visit_arm(self, arm);
        }
    }
    let parsed: syn::ImplItemFn =
        syn::parse_str(body).unwrap_or_else(|error| panic!("the body parses: {error}"));
    let mut wild = Wild::default();
    wild.visit_impl_item_fn(&parsed);
    wild.0
}

/// No wildcard where totality is the point: a new path, owner, phase
/// or frame case fails to compile until it has its own arm.
#[test]
fn terminal_owner_and_abandon_match_without_wildcards() {
    for (path, item) in [
        (
            "src/inventory/mod.rs",
            "ClassicDriver::own_terminal_joint_publications",
        ),
        ("src/inventory/mod.rs", "TerminalPath::cause"),
        (
            "src/inventory/mod.rs",
            "ClassicDriver::abandon_owned_publication_at_drop",
        ),
        (
            "src/discovery/inventory_coordinator.rs",
            "InventoryCoordinator::abandon_joint_publication_inner",
        ),
        (
            "src/discovery/inventory_coordinator.rs",
            "JointFrameSource::evidence",
        ),
        (
            "src/discovery/caller_registry.rs",
            "CallerRegistry::joint_phase",
        ),
    ] {
        let body = crate::test_support::split_sources::item_body(path, item);
        assert_eq!(
            wildcard_arms(body),
            Vec::<String>::new(),
            "{item} has a wildcard arm"
        );
    }
    // Planted controls: each wildcard spelling is refused.
    for (planted, arm) in [
        ("fn f(x: E) { match x { E::A => {}, _ => {} } }", "_"),
        (
            "fn f(x: E) { match x { E::A => {}, other => drop(other) } }",
            "other",
        ),
        (
            "fn f(x: (bool, E)) { match x { (_context, E::A) => {}, (true, E::B) => {} } }",
            "(_context, #)",
        ),
        (
            "fn f(x: (bool, E)) { match x { (flag, E::A) => {}, (true, E::B) => {} } }",
            "(flag, #)",
        ),
        ("fn f(x: E) { match x { E::A | _ => {} } }", "# | _"),
    ] {
        assert_eq!(wildcard_arms(planted), vec![arm.to_string()], "{planted}");
    }
    // Allowed: named variants with payload wildcards, bools, `None`.
    assert_eq!(
        wildcard_arms(
            "fn f(x: (bool, Option<E>)) { match x { (true, Some(_)) => {}, (false, None) => {}, (true, None) | (false, Some(E::A)) => {} } }"
        ),
        Vec::<String>::new()
    );
}
