# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mutant definitions for the archcheck RA-mapping sweep.

Each mutant names one live branch: ``file`` (relative to the tool
crate), ``find`` (an exact substring occurring exactly once),
``replace``, and the affected test ``target``:``selector`` run with
``--exact``. Families: T = ra_tree resolution, G = ra_cfg inclusion,
A = api listing, B = api glob/visibility, P = api positioning,
D = api identity, Q = api refusal remap, X = excerpt staging,
Y = layers attribution, Z = refusals, V = moves collection.

Shared-helper policy: one mutant per decision site; repeated arms
are refactored into one helper (mutated once) and every call site of
the guarded classes carries its own mutant. Dead, equivalent and
out-of-class branches live in notes.md.
"""

MUTANTS = [
    # ---- T: ra_tree resolution ----
    dict(id="T1", file="src/ra_tree.rs", target="stage",
         selector="stage_flat_declaration_links",
         find="for child in children.into_iter().rev() {",
         replace="for child in children.into_iter().take(0) {",
         note="recurse into child modules (whole tree vs root only)"),
    dict(id="T2", file="src/ra_tree.rs", target="stage",
         selector="stage_inline_module_does_not_capture_file",
         find="            if info.is_file_module",
         replace="            if !info.is_file_module",
         note="only file modules home their own file"),
    dict(id="T3", file="src/ra_tree.rs", target="stage",
         selector="stage_flat_declaration_links",
         find="if matches!(def, ModuleDef::Module(_)) {",
         replace="if false {",
         note="child modules never home via parent declarations"),
    dict(id="T4", file="src/ra_tree.rs", target="stage",
         selector="stage_inline_module_does_not_capture_file",
         find="if Some(&home) != info.file.as_ref() {",
         replace="if Some(&home) == info.file.as_ref() {",
         note="declaration pass adds homes for other files only"),
    dict(id="T5", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_import_only_fragment_lists",
         find="if !call_id.loc(&self.db).def.is_include() {",
         replace="if call_id.loc(&self.db).def.is_include() {",
         note="only real include! expansions home fragments"),
    dict(id="T6", file="src/ra_tree.rs", target="stage",
         selector="stage_unlisted_include_stays_lenient",
         find="""                    let Some(target) = self.reverse.get(&joined) else {
                        continue;
                    };""",
         replace="                    let target = self.reverse.get(&joined).unwrap();",
         note="includes of unloaded files are skipped, never fatal"),
    dict(id="T7", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_include_api_lists_fragment_positions",
         find="if include_aware && let Some(fragment) = self.include_fragment(call) {",
         replace="if !include_aware && let Some(fragment) = self.include_fragment(call) {",
         note="origin_of maps into fragments, call-site variant does not"),
    dict(id="T8", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_include_api_lists_fragment_positions",
         find="if !loc.def.is_include() {",
         replace="if loc.def.is_include() {",
         note="only include! expansions resolve to a fragment file"),
    dict(id="T9", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_qualified_include_refuses",
         find="if call.is_bang",
         replace="if !call.is_bang",
         note="unresolved bang include-family calls refuse"),
    dict(id="T10", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_qualified_include_refuses",
         find="kind: crate::RefusalKind::UnresolvedIncludePath,",
         replace="kind: crate::RefusalKind::UnexpandedInclude,",
         note="unresolved-path refusal carries its exact kind"),
    dict(id="T11", file="src/ra_tree.rs", target="stage",
         selector="stage_unlisted_include_stays_lenient",
         find="""                        if self.include_lenient(
                            error.range.file_id,
                            error.range.value.start(),
                            disk_base,
                        ) {
                            continue;
                        }""",
         replace="",
         note="narrow-list leniency on the expansion-failure arm"),
    dict(id="T12", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_missing_include_refuses",
         find="if self.is_include_error(",
         replace="if !self.is_include_error(",
         note="only errors on include! calls refuse"),
    dict(id="T13", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_missing_include_refuses",
         find="kind: crate::RefusalKind::UnexpandedInclude,",
         replace="kind: crate::RefusalKind::UnresolvedIncludePath,",
         note="failed-expansion refusal carries its exact kind"),
    dict(id="T14", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_missing_include_refuses",
         find='let text = unescape_raw(&text);\n                        text == "include" || aliases.contains(text)',
         replace='let text = unescape_raw(&text);\n                        text == "include" && aliases.contains(text)',
         note="direct or file-local-alias spelling counts as include"),
    dict(id="T15", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_aliased_include_refuses",
         find='name.as_str();\n        text == "include" || aliases.contains(text)',
         replace='name.as_str();\n        text == "include"',
         note="unresolved-call spelling check includes aliases"),
    dict(id="T16", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_env_include_refuses",
         find="""let Some(literal) = include_literal(call.syntax()) else {
            return false;
        };""",
         replace="""let Some(literal) = include_literal(call.syntax()) else {
            return true;
        };""",
         note="computed paths (no literal) are never lenient"),
    dict(id="T17", file="src/ra_tree.rs", target="stage",
         selector="stage_qualified_include_refuses",
         find="""if self.reverse.contains_key(&joined) {
            return false;
        }""",
         replace="",
         note="listed files are never lenient"),
    dict(id="T18", file="src/ra_tree.rs", target="stage",
         selector="stage_unlisted_include_stays_lenient",
         find="disk_base.is_some_and(|base| base.join(&joined).is_file())",
         replace="false",
         note="lenient iff the joined path exists under disk_base"),
    dict(id="T19", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_fragment_kinddups_keep_own_lines",
         find="""ra_ap_hir::ModuleSource::SourceFile(_) => 0,
            _ => first_content_offset(&source.value.node()).unwrap_or(0),""",
         replace="""ra_ap_hir::ModuleSource::SourceFile(_) => {
                first_content_offset(&source.value.node()).unwrap_or(0)
            }
            _ => 0,""",
         note="whole files anchor at top, others at first token"),
    dict(id="T20", file="src/ra_tree.rs", target="stage",
         selector="stage_empty_file_homes",
         find="""matches!(
            module.definition_source(db).value,
            ra_ap_hir::ModuleSource::SourceFile(_)""",
         replace="""!matches!(
            module.definition_source(db).value,
            ra_ap_hir::ModuleSource::SourceFile(_)""",
         note="file-module classification (out-of-line/root vs inline)"),
    dict(id="T21", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_three_fragments_and_inline_macro_use_list",
         find="is_block: module.nearest_non_block_module(db) != module,",
         replace="is_block: module.nearest_non_block_module(db) == module,",
         note="block-module attribution"),
    dict(id="T22", file="src/ra_tree.rs", target="api",
         selector="api_resolves_nested_path_modules",
         find="if current.visibility(db) != ra_ap_hir::Visibility::Public {",
         replace="if current.visibility(db) == ra_ap_hir::Visibility::Public {",
         note="public chain breaks at the first non-pub module"),
    dict(id="T23", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_import_only_fragment_lists",
         find="if !listed {",
         replace="if listed {",
         note="only item-position includes home fragments"),
    dict(id="T24", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_raw_string_include_lists",
         find="text.value().ok().map(|value| value.into_owned())",
         replace="Some(text.syntax().text().to_string().trim_matches('\"').to_owned())",
         note="literal unescaped exactly as rust-analyzer reads it"),
    dict(id="T25", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_aliased_include_refuses",
         find='if unescape_raw(&rename.ident.to_string()) == "include" {',
         replace='if unescape_raw(&rename.ident.to_string()) == "include_str" {',
         note="use ..::include as alias records the alias"),
    dict(id="T26", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_aliased_include_refuses",
         find="""            syn::UseTree::Group(group) => {
                for tree in &group.items {
                    collect_aliases(tree, out);
                }
            }""",
         replace="            syn::UseTree::Group(_) => {}",
         note="grouped renames recurse into every branch"),
    dict(id="T28", file="src/ra_tree.rs", target="stage",
         selector="stage_empty_file_homes",
         find="if !paths.iter().any(|known| known == path) {",
         replace="if paths.iter().any(|known| known == path) {",
         note="one entry per distinct module path"),
    dict(id="T29", file="src/ra_tree.rs", target="stage",
         selector="stage_nested_declaration_links",
         find="            Some(display_path) => display.insert(id, display_path.clone()),",
         replace="            Some(display_path) => display.insert(id, PathBuf::from(&file.path)),",
         note="staged aliases display as the file they stand in for"),
    dict(id="T30", file="src/ra_tree.rs", target="ra_cargo",
         selector="ra_cargo_self_host_lists_lib_items",
         find='} else if kind.is_file() && path.extension().is_some_and(|ext| ext == "rs") {',
         replace='} else if kind.is_file() && path.extension().is_some_and(|ext| ext == "xr") {',
         note="only *.rs files join the crate graph"),
    dict(id="T31", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_symlink_escape_lists",
         find="for _ in 0..16 {",
         replace="for _ in 0..0 {",
         note="escape fixpoint loads out-of-walk path/include targets"),
    dict(id="T32", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_bin_prefers_lib_root",
         find=".find(|candidate| rels.contains(candidate))",
         replace=".filter(|candidate| rels.contains(candidate)).last()",
         note="first root candidate in probe order wins"),
    dict(id="T33", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_cfg_gated_items_apply",
         find="features.extend(crate::ra_cfg::features_in_source(&text));",
         replace="",
         note="feature union across all files feeds memory_cfg"),
    dict(id="T34", file="src/ra_tree.rs", target="lib",
         selector="ra_tree::tests::display_key_keeps_parent_segments",
         find='std::path::Component::ParentDir => Some("..".to_owned()),',
         replace="std::path::Component::ParentDir => None,",
         note=".. segments kept, display keys stay injective"),
    dict(id="T35", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_symlink_escape_lists",
         find='if attr.path().is_ident("path")',
         replace='if attr.path().is_ident("path_x")',
         note="#[path] values are escape targets"),
    dict(id="T36", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_symlink_escape_lists",
         find='if attr.path().is_ident("cfg_attr") {',
         replace='if attr.path().is_ident("cfg_attr_x") {',
         note="conditional #[path] inside cfg_attr is an escape target"),
    dict(id="T37", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_symlink_escape_lists",
         find="""                for item in &items {
                    out.extend(attr_strings(item));
                }""",
         replace="",
         note="recurse into cfg_attr payloads to find path strings"),

    # ---- G: ra_cfg inclusion ----
    dict(id="G1", file="src/ra_cfg.rs", target="ra_cfg",
         selector="ra_parse_print_cfg_atom_covers_forms",
         find="""    if line.is_empty() {
        return None;
    }""",
         replace="",
         note="blank lines are not cfg atoms"),
    dict(id="G2", file="src/ra_cfg.rs", target="ra_cfg",
         selector="ra_parse_print_cfg_atom_covers_forms",
         find="None => Some(CfgAtom::Flag(Symbol::intern(line))),",
         replace="None => None,",
         note="bare names become flag atoms"),
    dict(id="G3", file="src/ra_cfg.rs", target="lib",
         selector="ra_cfg::tests::print_cfg_values_unquote_exactly",
         find="let value = quoted.trim().trim_matches('\"');",
         replace="let value = quoted.trim();",
         note="value quotes never leak into the atom"),
    dict(id="G4", file="src/ra_cfg.rs", target="ra_cfg",
         selector="ra_pinned_target_matches_release_compiler",
         find="CfgAtom::Flag(key) => cfg.insert_atom(key),",
         replace="CfgAtom::Flag(_) => {}",
         note="flag atoms enter the pinned target set"),
    dict(id="G5", file="src/ra_cfg.rs", target="ra_cfg",
         selector="ra_memory_cfg_unions_features_and_test",
         find="""    if with_test {
        cfg.insert_atom(Symbol::intern("test"));
    }""",
         replace="",
         note="cfg(test) iff the test world is requested"),
    dict(id="G6", file="src/ra_cfg.rs", target="ra_cfg",
         selector="ra_memory_cfg_unions_features_and_test",
         find='cfg.insert_key_value(Symbol::intern("feature"), Symbol::intern(name));',
         replace='cfg.insert_atom(Symbol::intern(name));',
         note="unioned names become feature = name, not bare flags"),
    dict(id="G7", file="src/ra_cfg.rs", target="ra_cfg",
         selector="ra_build_script_diff_is_the_default_build",
         find='CfgAtom::Flag(Symbol::intern("p11scope_journal")),',
         replace="",
         note="journal enabled in the default FULL build"),
    dict(id="G8", file="src/ra_cfg.rs", target="ra_cfg",
         selector="ra_features_in_source_covers_cfg_shapes",
         find='if node.path().is_ident("cfg") || node.path().is_ident("cfg_attr") {',
         replace='if node.path().is_ident("cfg") {',
         note="both cfg and cfg_attr contribute feature names"),
    dict(id="G9", file="src/ra_cfg.rs", target="ra_cfg",
         selector="ra_features_in_source_covers_cfg_shapes",
         find="""    if let Ok(parsed) = syn::parse_file(text) {
        visitor.visit_file(&parsed);
    }""",
         replace="""    let parsed = syn::parse_file(text).unwrap();
    visitor.visit_file(&parsed);""",
         note="unparseable text yields no names, never panics"),
    dict(id="G10", file="src/ra_cfg.rs", target="ra_cfg",
         selector="ra_features_in_source_covers_cfg_shapes",
         find="""for item in &items {
                collect_feature_names(item, out);
            }""",
         replace="",
         note="recurse through any/all/not and cfg_attr payloads"),
    dict(id="G11", file="src/ra_cfg.rs", target="ra_cfg",
         selector="ra_features_in_source_covers_cfg_shapes",
         find='if named.path.is_ident("feature")',
         replace='if named.path.is_ident("features")',
         note="only feature = .. pairs join the union"),
    dict(id="G12", file="src/ra_cfg.rs", target="ra_cfg",
         selector="ra_cfg_with_flags_sets_each_flag",
         find="cfg.insert_atom(Symbol::intern(flag));",
         replace="",
         note="the seam inserts exactly the requested atoms"),
    dict(id="G13", file="src/ra_cfg.rs", target="ra_cases",
         selector="ra_cfg_gated_uses_and_items_list_active_only",
         find="Some(active) => Ok(active),",
         replace="Some(active) => Ok(!active),",
         note="the shared cfg gate reports evaluated activity as-is"),
    dict(id="G14", file="src/ra_cfg.rs", target="ra_cases",
         selector="ra_cfg_malformed_use_refuses",
         find="None => Err(crate::cfg_pred_line(attrs, fallback)),",
         replace="None => Ok(true),",
         note="unprovable cfg refuses instead of listing"),
    dict(id="G15", file="src/lib.rs", target="ra_cases",
         selector="ra_cfg_malformed_use_refuses",
         find=".map_or(fallback, |attr| attr.span().start().line)",
         replace=".map_or(fallback, |_| fallback)",
         note="cfg refusals anchor at the predicate line"),
    # ---- A: api listing / attribution ----
    dict(id="A1", file="src/api.rs", target="ra_cases",
         selector="ra_qualified_include_refuses",
         find="return Err(map_unsupported_display(&loaded, error));",
         replace="return Ok(Vec::new());",
         note="unresolved includes refuse the whole listing"),
    dict(id="A2", file="src/api.rs", target="api",
         selector="api_single_file_unions_mentioned_features",
         find="""if let Some(single) = &self.single {
            return single.clone();
        }""",
         replace="""if let Some(single) = &self.single {
            return PathBuf::new();
        }""",
         note="single-file loads display the passed path"),
    dict(id="A3", file="src/api.rs", target="api",
         selector="api_renders_qualifiers_comments_and_side_pass_items",
         find="None => self.base.join(display),",
         replace="None => display.to_path_buf(),",
         note="memory loads join displays onto base"),
    dict(id="A4", file="src/api.rs", target="api",
         selector="api_single_file_unions_mentioned_features",
         find="if crate_root.is_file() {",
         replace="if !crate_root.is_file() {",
         note="file paths load as lone-file fixture crates"),
    dict(id="A5", file="src/api.rs", target="api",
         selector="api_lists_public_items_with_signatures",
         find='if crate_root.join("Cargo.toml").is_file() {',
         replace='if !crate_root.join("Cargo.toml").is_file() {',
         note="manifested directories load via cargo metadata"),
    dict(id="A6", file="src/api.rs", target="ra_cases",
         selector="ra_cargo_bin_prefers_lib_root",
         find='for candidate in ["src/lib.rs", "src/main.rs"] {',
         replace='for candidate in ["src/main.rs", "src/lib.rs"] {',
         note="with both roots present the library wins"),
    dict(id="A7", file="src/api.rs", target="ra_cases",
         selector="ra_cargo_bin_prefers_lib_root",
         find="if same_file(&found_root_display(&inventory, found), &joined) {",
         replace="if !same_file(&found_root_display(&inventory, found), &joined) {",
         note="the cargo crate whose root matches is selected"),
    dict(id="A8", file="src/api.rs", target="ra_cases",
         selector="ra_cargo_bin_prefers_lib_root",
         find="""if selected.is_some() {
                break;
            }""",
         replace="""if selected.is_none() {
                break;
            }""",
         note="first candidate hit wins, later ignored"),
    dict(id="A9", file="src/api.rs", target="ra_cases",
         selector="ra_cargo_bin_prefers_lib_root",
         find="let Some(krate) = selected else {",
         replace="let Some(krate) = None else {",
         note="no lib/main among cargo crates is a Usage refusal"),
    dict(id="A10", file="src/api.rs", target="api",
         selector="api_lists_public_items_with_signatures",
         find='&["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"],',
         replace='&["no-such-root.rs"],',
         note="root candidates for manifest-less directory loads"),
    dict(id="A11", file="src/api.rs", target="ra_cases",
         selector="ra_raw_ident_resolves",
         find="""            if info.path.is_empty()
                && let Some(file) = &info.file""",
         replace="""            if !info.path.is_empty()
                && let Some(file) = &info.file""",
         note="crate-root display file anchors decl-site search"),
    dict(id="A12", file="src/api.rs", target="api",
         selector="api_respects_privacy_and_path_attr",
         find="if info.public_chain {",
         replace="if !info.public_chain {",
         note="only unrestricted-pub-chained modules list"),
    dict(id="A13", file="src/api.rs", target="api",
         selector="api_lists_public_items_with_signatures",
         find="public_paths.insert(Vec::new());",
         replace="public_paths.clear();",
         note="the crate root is unconditionally public"),
    dict(id="A14", file="src/api.rs", target="api",
         selector="api_hides_private_inline_subtree",
         find="if !self.public_paths.contains(&info.path) {",
         replace="if self.public_paths.contains(&info.path) {",
         note="private module subtrees contribute nothing"),
    dict(id="A15", file="src/api.rs", target="api",
         selector="api_resolves_nested_path_modules",
         find="if !info.path.is_empty() {",
         replace="if info.path.is_empty() {",
         note="every public module except root gets a mod row"),
    dict(id="A16", file="src/api.rs", target="api",
         selector="api_lists_public_items_with_signatures",
         find="let Some((kind, name)) = self.def_kind_name(def) else {",
         replace="let Some((kind, name)): Option<(&'static str, String)> = None else {",
         note="modules/variants/macros skipped, walk owns them"),
    dict(id="A17", file="src/api.rs", target="api",
         selector="api_lists_public_items_with_signatures",
         find="if def.visibility(db) != Visibility::Public {",
         replace="if def.visibility(db) == Visibility::Public {",
         note="only unrestricted-pub declarations list"),
    dict(id="A18", file="src/api.rs", target="api",
         selector="api_renders_qualifiers_comments_and_side_pass_items",
         find="source.value.assoc_item_list().is_none()",
         replace="source.value.assoc_item_list().is_some()",
         note="trait aliases skipped here, side pass owns them"),
    dict(id="A19", file="src/api.rs", target="api",
         selector="api_lists_public_items_with_signatures",
         find="self.item_text(module, def, kind, &name, None)? else {",
         replace="None::<(String, String, usize)> else {",
         note="definitions without text skipped, not pseudo-listed"),
    dict(id="A20", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="if let ModuleDef::Trait(trait_) = def {",
         replace="if let ModuleDef::Trait(trait_) = def && false {",
         note="traits additionally emit their methods"),
    dict(id="A21", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="let AssocItem::Function(function) = item else {",
         replace="continue; let AssocItem::Function(function) = item else {",
         note="only fn items of traits list"),
    dict(id="A22", file="src/api.rs", target="api",
         selector="api_lists_public_items_with_signatures",
         find="if function.visibility(db) != Visibility::Public {",
         replace="if function.visibility(db) == Visibility::Public {",
         note="only pub methods list"),
    dict(id="A23", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_positions_cover_every_item_kind",
         find="if item.visibility(db) != Visibility::Public {",
         replace="if item.visibility(db) == Visibility::Public {",
         note="only pub associated consts list"),
    dict(id="A25", file="src/api.rs", target="ra_cases",
         selector="ra_raw_ident_resolves",
         find="if info.is_file_module",
         replace="if !info.is_file_module",
         note="file modules point at the mod-declaration site"),
    dict(id="A26", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_positions_cover_every_item_kind",
         find="if info.line != 0 {",
         replace="if info.line == 0 {",
         note="RA-mapped lines kept, line-0 searches fragments"),
    dict(id="A28", file="src/api.rs", target="api",
         selector="api_resolves_nested_path_modules",
         find="""            if let Some(info) = self.modules.get(prefix)
                && info.is_file_module
                && let Some(file) = &info.file
            {
                parent_file = file.clone();
                stack_start = end;
            }""",
         replace="""            if let Some(info) = self.modules.get(prefix)
                && info.is_file_module
                && let Some(file) = &info.file
            {
                stack_start = end;
            }""",
         note="decl search starts at the deepest file-module prefix"),
    dict(id="A30", file="src/api.rs", target="api",
         selector="api_lists_public_items_with_signatures",
         find="""    if module.is_empty() {
        name.to_owned()
    } else {""",
         replace="""    if !module.is_empty() {
        name.to_owned()
    } else {""",
         note="root items are bare names, nested are mod::name"),
    dict(id="A31", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_positions_cover_every_item_kind",
         find=".map(|name| node_text(name.syntax()))",
         replace=".map(|name| node_text(ty.syntax()))",
         note="impl owner is the self-type last segment"),
    dict(id="A32", file="src/api.rs", target="ra_cases",
         selector="ra_glob_in_second_fragment_reports_own_file",
         find="pass.file = self.loaded.display(file).display().to_string();",
         replace="pass.file = String::new();",
         note="each visited file rows carry their own display file"),
    # ---- D: api signature identity ----
    dict(id="D1", file="src/api.rs", target="api",
         selector="api_renders_qualifiers_comments_and_side_pass_items",
         find='.unwrap_or_else(|| "_".to_owned()),',
         replace='.unwrap_or_else(|| "blank".to_owned()),',
         note="anonymous pub const _ lists under path _"),
    dict(id="D2", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find='kind: "use".to_owned(),\n                    signature: leaf.signature.clone(),',
         replace='kind: "glob".to_owned(),\n                    signature: leaf.signature.clone(),',
         note="expanded glob names are use records"),
    # ---- Q: api refusal remap ----
    dict(id="Q1", file="src/api.rs", target="ra_cases",
         selector="ra_qualified_include_refuses",
         find="file: loaded.display(Path::new(&file)).display().to_string(),",
         replace="file: file,",
         note="include-refusal files remap to reported disk paths"),
    # ---- B: api glob / import visibility ----
    dict(id="B2", file="src/api.rs", target="ra_cases",
         selector="ra_unresolved_glob_refuses",
         find="""return Err(ArchError::Unsupported {
                file: leaf.file.clone(),
                line: leaf.line,
                kind: crate::RefusalKind::UnresolvedGlobReexport,
            });""",
         replace="return Ok(());",
         note="public glob with no target is a typed refusal"),
    dict(id="B3", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="""if !leaf.public {
                return Ok(());
            }""",
         replace="""if leaf.public {
                return Ok(());
            }""",
         note="private broken globs skip, public ones refuse"),
    dict(id="B4", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="if self.covered.contains(&joined) || self.hidden.contains(&joined) {",
         replace="if self.covered.contains(&joined) && self.hidden.contains(&joined) {",
         note="named leaves and privates shadow glob names"),
    dict(id="B5", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find=".is_some_and(|defs| defs.iter().any(|def| declared.contains(def)))",
         replace=".is_some()",
         note="same-name declarations shadow the glob name"),
    dict(id="B6", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="""            if leaf.public {
                self.covered.insert(joined.clone());
                self.items.push(ApiItem {""",
         replace="""            if !leaf.public {
                self.covered.insert(joined.clone());
                self.items.push(ApiItem {""",
         note="public globs emit rows, private only hide"),
    dict(id="B7", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="""            .filter(|(_, def)| self.glob_public(*def))""",
         replace="""            .filter(|_| true)""",
         note="globs re-export only names staying public"),
    dict(id="B8", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="def => def.visibility(db) == Visibility::Public,",
         replace="def => def.visibility(db) != Visibility::Public,",
         note="glob-imported definitions must be pub (shared helper)"),
    dict(id="B9", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="variant.parent_enum(db).visibility(db) == Visibility::Public",
         replace="variant.parent_enum(db).visibility(db) != Visibility::Public",
         note="enum-glob variants list iff the enum is pub"),
    dict(id="B11", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find='Some("crate") => (module.crate_root(db), &segments[1..]),',
         replace='Some("crate") => (module, &segments[1..]),',
         note="leading crate selects the crate root as glob base"),
    dict(id="B12", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find='while rest.first().is_some_and(|first| first == "super") {',
         replace='while rest.first().is_some_and(|first| first != "super") {',
         note="leading super run climbs one module each"),
    dict(id="B13", file="src/api.rs", target="ra_cases",
         selector="ra_unresolved_glob_refuses",
         find="_ => (module, segments),",
         replace="_ => (module, &segments[..0]),",
         note="plain paths resolve from the importing module"),
    dict(id="B14", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="""        if rest.is_empty() {
            // `use crate::*`, `use self::*`, `use super::*`: the base
            // module itself.
            return Some(GlobTarget::Module(base));
        }""",
         replace="""        if rest.is_empty() {
            // `use crate::*`, `use self::*`, `use super::*`: the base
            // module itself.
            return None;
        }""",
         note="bare base globs target the base module itself"),
    dict(id="B15", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="for segment in &rest[..rest.len() - 1] {",
         replace="for segment in &rest[..rest.len()] {",
         note="all but the last segment descend through modules"),
    dict(id="B16", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="if name.as_str() != last {",
         replace="if name.as_str() == last {",
         note="final glob segment must name the target exactly"),
    dict(id="B17", file="src/api.rs", target="ra_cases",
         selector="ra_trait_glob_refuses",
         find="""                ra_ap_hir::ScopeDef::ModuleDef(ModuleDef::Adt(Adt::Enum(enumeration))) => {
                    Some(GlobTarget::Enum(enumeration))
                }
                _ => None,""",
         replace="""                ra_ap_hir::ScopeDef::ModuleDef(ModuleDef::Adt(Adt::Enum(enumeration))) => {
                    Some(GlobTarget::Enum(enumeration))
                }
                _ => Some(GlobTarget::Module(current)),""",
         note="trait and other finals resolve nowhere, refuse"),
    dict(id="B18", file="src/api.rs", target="ra_cases",
         selector="ra_three_fragments_and_inline_macro_use_list",
         find="&& !info.is_file_module",
         replace="&& info.is_file_module",
         note="supplements cover home plus inline descendants"),
    dict(id="B19", file="src/api.rs", target="ra_cases",
         selector="ra_three_fragments_and_inline_macro_use_list",
         find="if !self.lister.public_paths.contains(scope) {",
         replace="if self.lister.public_paths.contains(scope) {",
         note="only public scopes supplement macro imports"),
    dict(id="B20", file="src/api.rs", target="ra_cases",
         selector="ra_macro_generated_use_lists",
         find="if matches!(target, ModuleDef::Module(_)) {",
         replace="if !matches!(target, ModuleDef::Module(_)) {",
         note="module re-exports never supplement"),
    dict(id="B21", file="src/api.rs", target="ra_cases",
         selector="ra_two_fragments_share_import_state",
         find="if self.covered.contains(&path) || self.hidden.contains(&path) {",
         replace="if self.covered.contains(&path) && self.hidden.contains(&path) {",
         note="supplements never duplicate rows or leak privates"),
    dict(id="B22", file="src/api.rs", target="ra_cases",
         selector="ra_macro_generated_same_name_use_lists",
         find="let declared_here = target.module(db) == Some(module)",
         replace="let declared_here = target.module(db) != Some(module)",
         note="same-name items declared here are not imports"),
    dict(id="B23", file="src/api.rs", target="ra_cases",
         selector="ra_macro_generated_use_lists",
         find="self.lister.target_text(target)? else {",
         replace="None::<(String, String, usize)> else {",
         note="supplement rows alias their target position"),
    dict(id="B24", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="if name.as_str() != segment {",
         replace="if name.as_str() == segment {",
         note="intermediate glob segments descend by name"),
    dict(id="B25", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="if !self.lister.public_paths.contains(&self.stack_path()) {",
         replace="if self.lister.public_paths.contains(&self.stack_path()) {",
         note="uses under private modules emit nothing"),
    dict(id="B26", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="if glob {",
         replace="if !glob {",
         note="glob leaves defer, named leaves emit immediately"),
    dict(id="B27", file="src/api.rs", target="ra_cases",
         selector="ra_import_only_fragment_lists",
         find="""            if public {
                self.covered.insert(joined.clone());""",
         replace="""            if !public {
                self.covered.insert(joined.clone());""",
         note="pub use covers and emits, private only hides"),
    dict(id="B28", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="self.stack.push(node.ident.to_string());",
         replace="let _ = node.ident.to_string();",
         note="inline modules extend the attribution stack"),
    dict(id="B29", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="fn visit_block(&mut self, _node: &'ast syn::Block) {",
         replace="fn visit_block(&mut self, node: &'ast syn::Block) {\n            syn::visit::visit_block(self, node);",
         note="function-body imports are not module scope"),
    dict(id="B30", file="src/api.rs", target="api",
         selector="api_renders_qualifiers_comments_and_side_pass_items",
         find="""if is_public(&node.vis) && self.lister.public_paths.contains(&self.stack_path()) {
            let signature = normalize_ws(&node.to_token_stream().to_string());
            let line = node.span().start().line;
            let mut path = self.stack_path();
            path.push(node.ident.to_string());""",
         replace="""if is_public(&node.vis) || self.lister.public_paths.contains(&self.stack_path()) {
            let signature = normalize_ws(&node.to_token_stream().to_string());
            let line = node.span().start().line;
            let mut path = self.stack_path();
            path.push(node.ident.to_string());""",
         note="only public aliases in public modules list"),
    dict(id="B31", file="src/api.rs", target="api",
         selector="api_respects_privacy_and_path_attr",
         find='.any(|attr| attr.path().is_ident("macro_export"));',
         replace='.any(|attr| attr.path().is_ident("macro_export_nope"));',
         note="only macro_export macros escape to the root"),
    dict(id="B32", file="src/api.rs", target="api",
         selector="api_renders_qualifiers_comments_and_side_pass_items",
         find="""if is_public(&node.vis) && self.lister.public_paths.contains(&self.stack_path()) {
            let name = node""",
         replace="""if is_public(&node.vis) || self.lister.public_paths.contains(&self.stack_path()) {
            let name = node""",
         note="only public extern crate in public modules lists"),
    dict(id="B33", file="src/api.rs", target="api",
         selector="api_renders_qualifiers_comments_and_side_pass_items",
         find=".map(|(_, renamed)| renamed.to_string())",
         replace=".map(|(_, _renamed)| node.ident.to_string())",
         note="renamed crates list under the new name only"),
    dict(id="B34", file="src/api.rs", target="ra_cases",
         selector="ra_import_only_fragment_lists",
         find="matches!(vis, syn::Visibility::Public(_))",
         replace="!matches!(vis, syn::Visibility::Public(_))",
         note="only bare pub counts for side-pass publicity"),
    dict(id="B35", file="src/lib.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find='name.strip_prefix("r#").unwrap_or(name)',
         replace='name',
         note="resolver lookups use unescaped names (shared helper)"),
    dict(id="B36", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="syn::UseTree::Rename(rename) => out.push((rename.rename.to_string(), false, Vec::new())),",
         replace="syn::UseTree::Rename(rename) => out.push((rename.ident.to_string(), false, Vec::new())),",
         note="renames list under the new name only"),
    dict(id="B37", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="syn::UseTree::Glob(_) => out.push((String::new(), true, prefix.clone())),",
         replace="syn::UseTree::Glob(_) => out.push((String::new(), false, prefix.clone())),",
         note="star leaves are globs carrying the target prefix"),
    dict(id="B38", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="current = child_module(db, current, unescape_raw(segment))?;",
         replace="current = child_module(db, current, segment)?;",
         note="glob target segments resolve unescaped"),
    dict(id="B39", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="for tree in &group.items {",
         replace="for tree in group.items.iter().take(1) {",
         note="each group branch resolves from the shared prefix"),
    dict(id="B40", file="src/api.rs", target="ra_cases",
         selector="ra_glob_reexports_expand",
         find="""        for (home, globs) in &collected {
            let mut pass = SidePass {
                lister: self,
                home: home.as_slice(),
                file: String::new(),
                items: &mut *items,
                covered: &mut covered,
                hidden: &mut hidden,
                globs: globs.clone(),
                stack: Vec::new(),
                refused: None,
            };
            pass.expand_globs()?;
        }
        for home in collected.keys() {
            let files: Vec<&PathBuf> = self
                .homes
                .iter()
                .filter(|(_, homes)| homes.contains(home))
                .map(|(file, _)| file)
                .collect();
            let display = |path: &Path| self.loaded.display(path);
            let input = ExpansionInput {
                inventory: &self.loaded.inventory,
                krate: self.loaded.krate,
                edition: self.edition,
                display: &display,
            };
            let expansions = collect_expansion_uses(&input, home, &files)?;
            let mut pass = SidePass {
                lister: self,
                home: home.as_slice(),
                file: String::new(),
                items: &mut *items,
                covered: &mut covered,
                hidden: &mut hidden,
                globs: Vec::new(),
                stack: Vec::new(),
                refused: None,
            };
            pass.emit_supplements(&expansions)?;
        }""",
         replace="""        for home in collected.keys() {
            let files: Vec<&PathBuf> = self
                .homes
                .iter()
                .filter(|(_, homes)| homes.contains(home))
                .map(|(file, _)| file)
                .collect();
            let display = |path: &Path| self.loaded.display(path);
            let input = ExpansionInput {
                inventory: &self.loaded.inventory,
                krate: self.loaded.krate,
                edition: self.edition,
                display: &display,
            };
            let expansions = collect_expansion_uses(&input, home, &files)?;
            let mut pass = SidePass {
                lister: self,
                home: home.as_slice(),
                file: String::new(),
                items: &mut *items,
                covered: &mut covered,
                hidden: &mut hidden,
                globs: Vec::new(),
                stack: Vec::new(),
                refused: None,
            };
            pass.emit_supplements(&expansions)?;
        }
        for (home, globs) in &collected {
            let mut pass = SidePass {
                lister: self,
                home: home.as_slice(),
                file: String::new(),
                items: &mut *items,
                covered: &mut covered,
                hidden: &mut hidden,
                globs: globs.clone(),
                stack: Vec::new(),
                refused: None,
            };
            pass.expand_globs()?;
        }""",
         note="supplements run after glob expansion, never before"),
    # ---- P: api fragment positioning ----
    dict(id="P1", file="src/api.rs", target="ra_cases",
         selector="ra_include_api_lists_fragment_positions",
         find="""if line != 0 {
            return Ok(Some((file, line)));
        }""",
         replace="""if line == 0 {
            return Ok(Some((file, line)));
        }""",
         note="RA-mapped lines used directly, line-0 searches"),
    dict(id="P2", file="src/api.rs", target="ra_cases",
         selector="ra_include_api_lists_fragment_positions",
         find="""if let Some(found) = self.fragment_line(&file, module, kind, name, owner)? {
            return Ok(Some((file, found)));
        }""",
         replace="""if let Some(found) = self.fragment_line(&file, module, kind, name, owner)? {
            return Ok(self.loaded.inventory.origin_of_call_site(file_id, start));
        }""",
         note="found fragment lines win over the call site"),
    dict(id="P3", file="src/api.rs", target="ra_cases",
         selector="ra_include_api_lists_fragment_positions",
         find="""let Some(homes) = self.homes.get(display) else {
            return Ok(None);
        };""",
         replace="""let Some(homes) = self.homes.get(display).filter(|_| false) else {
            return Ok(None);
        };""",
         note="fragments without a home fall back to call site"),
    dict(id="P4", file="src/api.rs", target="ra_cases",
         selector="ra_include_api_lists_fragment_positions",
         find="let Some(stack) = module.strip_prefix(home.as_slice()) else {",
         replace="let Some(stack) = None else {",
         note="module path below each home selects the stack"),
    dict(id="P5", file="src/api.rs", target="ra_cases",
         selector="ra_include_api_lists_fragment_positions",
         find="""            match find_item_line(&parsed.items, kind, name, owner, stack, cfg) {
                Ok(Some(line)) => return Ok(Some(line)),""",
         replace="""            match find_item_line(&parsed.items, kind, name, owner, stack, cfg) {
                Ok(Some(line)) => {
                    let _ = line;
                    continue;
                }""",
         note="first matching home supplies the line"),
    dict(id="P6", file="src/api.rs", target="ra_cases",
         selector="ra_raw_ident_resolves",
         find="&& candidate.content.is_none()",
         replace="&& candidate.content.is_some()",
         note="mod leaf; declarations match, inline does not"),
    dict(id="P7", file="src/api.rs", target="ra_cases",
         selector="ra_raw_ident_resolves",
         find="""            && candidate.content.is_none()
            && candidate.ident == leaf""",
         replace="""            && candidate.content.is_none()
            && candidate.ident != leaf""",
         note="declaration must name the sought module"),
    dict(id="P8", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_positions_cover_every_item_kind",
         find="&& candidate.content.is_some()",
         replace="&& candidate.content.is_none()",
         note="inline mod leaf {} matches, declarations do not"),
    dict(id="P9", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_dup_names_follow_module_suffix",
         find="""            if let syn::Item::Mod(candidate) = item
                && candidate.ident == frame.as_str()""",
         replace="""            if let syn::Item::Mod(candidate) = item
                && candidate.ident != frame.as_str()""",
         note="inline stack descended by exact module name"),
    dict(id="P10", file="src/api.rs", target="ra_cases",
         selector="ra_include_api_lists_fragment_positions",
         find="""            if item_kind == kind && item_name == name""",
         replace="""            if item_kind == kind && item_name != name""",
         note="fragment items match by exact name"),
    dict(id="P11", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_positions_cover_every_item_kind",
         find='if matches!(kind, "method" | "assoc-const" | "assoc-type")',
         replace='if matches!(kind, "method" | "assoc-const")',
         note="impl bodies searched only for associated kinds"),
    dict(id="P12", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_positions_cover_every_item_kind",
         find="&& owner.is_some_and(|want| syn_simple_name(&candidate.self_ty) == want)",
         replace="&& owner.is_some_and(|want| syn_simple_name(&candidate.self_ty) != want)",
         note="impl blocks match by self-type name"),
    dict(id="P13", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_positions_cover_every_item_kind",
         find='if kind == "trait-method"',
         replace='if kind != "trait-method"',
         note="trait bodies searched only for trait methods"),
    dict(id="P14", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_positions_cover_every_item_kind",
         find="""        syn::ImplItem::Const(candidate) => (
            "assoc-const",""",
         replace="""        syn::ImplItem::Const(candidate) => (
            "assoc-type",""",
         note="same-named assoc items disambiguated by kind"),
    dict(id="P15", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_positions_cover_every_item_kind",
         find="""if let syn::TraitItem::Fn(candidate) = item
            && candidate.sig.ident == name""",
         replace="""if let syn::TraitItem::Fn(candidate) = item
            && candidate.sig.ident != name""",
         note="trait methods matched by exact name"),
    dict(id="P16", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_positions_cover_every_item_kind",
         find="""            .segments
            .last()""",
         replace="""            .segments
            .first()""",
         note="self-type owner is the last path segment"),
    # ---- X: excerpt staging ----
    dict(id="X1", file="src/excerpt.rs", target="stage",
         selector="stage_strict_beats_basename",
         find="ordered.sort();",
         replace="",
         note="deterministic file/root/alias order"),
    dict(id="X2", file="src/excerpt.rs", target="stage",
         selector="stage_flat_declaration_links",
         find=".filter(|file| !targeted.contains(*file))",
         replace=".filter(|file| targeted.contains(*file))",
         note="roots exclude edge targets and fragments"),
    dict(id="X3", file="src/excerpt.rs", target="stage",
         selector="stage_feature_gated_declaration_links",
         find="features.extend(features_in_source(text));",
         replace="",
         note="per-side feature union keeps gated decls compiled"),
    dict(id="X4", file="src/excerpt.rs", target="stage",
         selector="stage_test_gated_declaration_links",
         find="let cfg = memory_cfg(true, &features);",
         replace="let cfg = memory_cfg(false, &features);",
         note="staged excerpts compile cfg(test) decls"),
    dict(id="X5", file="src/excerpt.rs", target="stage",
         selector="stage_windows_gated_include_is_absent",
         find="""        if let Some(paths) = homes.get(&PathBuf::from(&key)) {
            tree.homes.insert(file.clone(), paths.clone());
        }""",
         replace="""        let paths = homes.get(&PathBuf::from(&key)).cloned().unwrap_or_default();
        tree.homes.insert(file.clone(), paths);""",
         note="files unreachable after cfg are absent, not empty"),
    dict(id="X6", file="src/excerpt.rs", target="lib",
         selector="excerpt::tests::invert_homes_first_sorted_file_wins",
         find="file_at.entry(path.clone()).or_insert_with(|| file.clone());",
         replace="file_at.insert(path.clone(), file.clone());",
         note="first sorted file wins module-path collisions"),
    dict(id="X10", file="src/excerpt.rs", target="stage",
         selector="stage_inline_module_does_not_capture_file",
         find="""        if let Some((_, content)) = &decl.content {
            stack.push(name);
            collect_decls(content, rel, lines, stack, texts, edges);
            stack.pop();
            continue;
        }
        let path_attr = direct_path_value(decl);""",
         replace="""        if let Some((_, content)) = &decl.content {
            stack.push(name.clone());
            collect_decls(content, rel, lines, stack, texts, edges);
            stack.pop();
        }
        let path_attr = direct_path_value(decl);""",
         note="inline modules recurse and never link files"),
    dict(id="X11", file="src/excerpt.rs", target="stage",
         selector="stage_missing_path_stays_unlinked",
         find="if let Some(target) = resolve_decl_target(rel, &name, path_attr.as_deref(), texts) {",
         replace="let target = resolve_decl_target(rel, &name, path_attr.as_deref(), texts).unwrap(); if true {",
         note="lone declarations stay unlinked, never fatal"),
    dict(id="X12", file="src/excerpt.rs", target="stage",
         selector="stage_direct_path_basename_links",
         find="if let Some(mapped) = path_attr {",
         replace="if let Some(mapped) = None::<&str> {",
         note="#[path]-valued vs plain-name resolution"),
    dict(id="X13", file="src/excerpt.rs", target="stage",
         selector="stage_dots_path_prefers_strict",
         find="""        if texts.contains_key(&joined) {
            return Some(joined);
        }
        if let Some(hit) = basename_hit(texts, mapped) {""",
         replace="""        if !texts.contains_key(&joined) {
            return Some(joined);
        }
        if let Some(hit) = basename_hit(texts, mapped) {""",
         note="strict #[path] join wins over basename"),
    dict(id="X14", file="src/excerpt.rs", target="stage",
         selector="stage_direct_path_basename_links",
         find="""        if let Some(hit) = basename_hit(texts, mapped) {
            return Some(hit);
        }""",
         replace="",
         note="path-branch miss still links by basename"),
    dict(id="X15", file="src/excerpt.rs", target="stage",
         selector="stage_missing_path_stays_unlinked",
         find="""        return None;
    }
    let plain = format!("{name}.rs");""",
         replace="""        return basename_hit(texts, &format!("{name}.rs"));
    }
    let plain = format!("{name}.rs");""",
         note="total #[path] miss never falls to plain name"),
    dict(id="X16", file="src/excerpt.rs", target="stage",
         selector="stage_strict_beats_basename",
         find="""    if texts.contains_key(&joined) {
        return Some(joined);
    }
    basename_hit(texts, &plain)""",
         replace="""    if !texts.contains_key(&joined) {
        return Some(joined);
    }
    basename_hit(texts, &plain)""",
         note="strict plain join beats basename"),
    dict(id="X17", file="src/excerpt.rs", target="stage",
         selector="stage_plain_basename_links",
         find="basename_hit(texts, &plain)",
         replace="None",
         note="bare declarations link by basename"),
    dict(id="X18", file="src/excerpt.rs", target="lib",
         selector="excerpt::tests::resolve_decl_target_prefers_strict_then_basename",
         find="let wanted = Path::new(value).file_name()?;",
         replace="let wanted = Path::new(value).as_os_str();",
         note="basename match uses the file name only"),
    dict(id="X19", file="src/lib.rs", target="stage",
         selector="stage_raw_ident_declaration_links",
         find='name.strip_prefix("r#").unwrap_or(name)',
         replace='name',
         note="raw idents resolve by unescaped name (shared helper)"),
    dict(id="X20", file="src/excerpt.rs", target="stage",
         selector="stage_direct_path_basename_links",
         find="""if !attr.path().is_ident("path") {
            continue;
        }
        let syn::Meta::NameValue(named) = &attr.meta else {
            continue;
        };
        let syn::Expr::Lit(literal) = &named.value else {
            continue;
        };
        let syn::Lit::Str(text) = &literal.lit else {""",
         replace="""if attr.path().is_ident("path") {
            continue;
        }
        let syn::Meta::NameValue(named) = &attr.meta else {
            continue;
        };
        let syn::Expr::Lit(literal) = &named.value else {
            continue;
        };
        let syn::Lit::Str(text) = &literal.lit else {""",
         note="only #[path] attrs count for decl targets"),
    dict(id="X21", file="src/excerpt.rs", target="lib",
         selector="excerpt::tests::direct_path_value_needs_exactly_one_string",
         find="""        if found.is_some() {
            return None;
        }""",
         replace="",
         note="duplicate #[path] is not a path value"),
    dict(id="X22", file="src/excerpt.rs", target="stage",
         selector="stage_direct_path_basename_links",
         find="""if !attr.path().is_ident("path") {
            continue;
        }
        let syn::Meta::NameValue(named) = &attr.meta else {
            continue;
        };
        let syn::Expr::Lit(literal) = &named.value else {
            continue;
        };
        let syn::Lit::Str(_) = &literal.lit else {""",
         replace="""if attr.path().is_ident("path") {
            continue;
        }
        let syn::Meta::NameValue(named) = &attr.meta else {
            continue;
        };
        let syn::Expr::Lit(literal) = &named.value else {
            continue;
        };
        let syn::Lit::Str(_) = &literal.lit else {""",
         note="literal range comes from #[path]"),
    dict(id="X23", file="src/excerpt.rs", target="stage",
         selector="stage_direct_path_basename_links",
         find="""return Some((
            span_offset(lines, start.line, start.column),
            span_offset(lines, end.line, end.column),
        ));""",
         replace="return None;",
         note="literal replacement covers the quoted string"),
    dict(id="X24", file="src/excerpt.rs", target="stage",
         selector="stage_include_fragments_home_to_including_module",
         find='            if node.path.is_ident("include")',
         replace='            if node.path.is_ident("include_str")',
         note="fragments are bare include! with a literal"),
    dict(id="X25", file="src/excerpt.rs", target="stage",
         selector="stage_include_fragments_home_to_including_module",
         find="""if self.texts.contains_key(&joined) {
                    self.found.insert(joined);
                }""",
         replace="""if !self.texts.contains_key(&joined) {
                    self.found.insert(joined);
                }""",
         note="fragment marking is strict-join only"),
    dict(id="X28", file="src/excerpt.rs", target="stage",
         selector="stage_nested_declaration_links",
         find="if !needs_backout(&value) {",
         replace="if needs_backout(&value) {",
         note="only backout edges need a probe-path alias"),
    dict(id="X29", file="src/excerpt.rs", target="stage",
         selector="stage_occupied_alias_stays_unlinked",
         find="if occupied.insert(alias.clone()) {",
         replace="if true {",
         note="occupied probe paths keep the unresolvable value"),
    dict(id="X30", file="src/excerpt.rs", target="stage",
         selector="stage_two_top_level_fixups_apply_back_to_front",
         find="file_edges.sort_by_key(|(_, edge)| std::cmp::Reverse(edge.offset));",
         replace="file_edges.sort_by_key(|(_, edge)| edge.offset);",
         note="fixups apply back-to-front, offsets stay valid"),
    dict(id="X32", file="src/excerpt.rs", target="stage",
         selector="stage_nested_declaration_links",
         find="Some(_) => file_name_of(&keys[&edge.target]).to_owned(),",
         replace="Some(_) => relative_key(&probe_base(edge, &keys, &path_loaded), &keys[&edge.target]),",
         note="alias edges name just the file"),
    dict(id="X33", file="src/excerpt.rs", target="stage",
         selector="stage_direct_path_basename_links",
         find="if let Some((start, end)) = edge.path_literal {",
         replace="if let Some((start, end)) = None::<(usize, usize)> {",
         note="rewrite the existing literal vs insert anew"),
    dict(id="X34", file="src/excerpt.rs", target="stage",
         selector="stage_nested_declaration_links",
         find="display: Some(target.clone()),",
         replace="display: None,",
         note="alias files display as the target path"),
    dict(id="X35", file="src/excerpt.rs", target="stage",
         selector="stage_same_stem_roots_stay_distinct",
         find="""        root_text.push_str(&format!(
            "#[path = \\"{}\\"]\\nmod {}_{};\\n",
            display_key(rel),
            sanitize_module_stem(rel),
            index,
        ));""",
         replace="""        root_text.push_str(&format!(
            "#[path = \\"{}\\"]\\nmod {};\\n",
            display_key(rel),
            sanitize_module_stem(rel),
        ));""",
         note="numeric suffix per root keeps stems distinct"),
    dict(id="X37", file="src/excerpt.rs", target="stage",
         selector="stage_nested_declaration_links",
         find='value.split(\'/\').any(|segment| segment == "..")',
         replace='value.split(\'/\').all(|segment| segment == "..")',
         note="backout detection is whole-segment .. only"),
    dict(id="X39", file="src/excerpt.rs", target="stage",
         selector="stage_nested_declaration_links",
         find='if path_loaded || matches!(stem_of(key), "mod" | "lib" | "main") {',
         replace='if matches!(stem_of(key), "mod" | "lib" | "main") {',
         note="path-loaded files own children from their dir"),
    dict(id="X40", file="src/excerpt.rs", target="lib",
         selector="excerpt::tests::ownership_base_follows_path_loaded_then_stem",
         find='if path_loaded || matches!(stem_of(key), "mod" | "lib" | "main") {',
         replace='if path_loaded || false {',
         note="mod-like stems own their directory"),
    dict(id="X41", file="src/excerpt.rs", target="stage",
         selector="stage_flat_declaration_links",
         find="""    let from: Vec<&str> = if from_dir.is_empty() {
        Vec::new()
    } else {
        from_dir.split('/').collect()
    };""",
         replace="    let from: Vec<&str> = from_dir.split('/').collect();",
         note="top-level probes emit direct paths"),

    dict(id="X43", file="src/excerpt.rs", target="lib",
         selector="excerpt::tests::sanitize_module_stem_guards_keywords_digits_and_separators",
         find='.unwrap_or_else(|| "root".to_owned());',
         replace='.unwrap_or_else(|| "stem".to_owned());',
         note="stemless paths declare root"),
    dict(id="X44", file="src/excerpt.rs", target="stage",
         selector="stage_sanitized_stem_roots",
         find="if cell.is_ascii_alphanumeric() || cell == '_'",
         replace="if cell.is_ascii_alphanumeric() && cell == '_'",
         note="identifier cells kept, rest blanked"),
    dict(id="X45", file="src/excerpt.rs", target="stage",
         selector="stage_sanitized_stem_roots",
         find="if out.is_empty() || out.chars().next().is_some_and(|cell| cell.is_ascii_digit())",
         replace="if out.is_empty()",
         note="leading digits guarded in module idents"),
    dict(id="X46", file="src/excerpt.rs", target="stage",
         selector="stage_multiline_top_level_fixup_positions",
         find="if byte == b'\\n' {",
         replace="if byte == b'\\r' {",
         note="line starts counted at newlines"),
    dict(id="X47", file="src/excerpt.rs", target="lib",
         selector="excerpt::tests::span_offset_counts_bytes",
         find="lines.get(line.saturating_sub(1)).copied().unwrap_or(0) + column",
         replace="lines.get(line.saturating_sub(1)).copied().unwrap_or(usize::MAX) + column",
         note="1-based lines to byte offsets, byte columns"),
    # ---- Y: layers attribution ----
    dict(id="Y1", file="src/layers.rs", target="layers",
         selector="layers_resolves_path_attr_modules",
         find="match attribution.as_ref().and_then(|tree| tree.attribute(file)) {",
         replace="match None::<Vec<String>> {",
         note="RA attribution preferred over file-layout fallback"),
    dict(id="Y3", file="src/layers.rs", target="layers",
         selector="layers_root_file_has_no_layer_to_climb",
         find='let Some(from_top) = module.split("::").next().filter(|top| !top.is_empty()) else {',
         replace='let Some(from_top) = module.split("::").next() else {',
         note="the crate root has no layer to climb from"),
    dict(id="Y4", file="src/layers.rs", target="layers",
         selector="layers_source_only_unknown_refuses",
         find="""None => {
                unknown.insert(from_top.to_owned());
                continue;
            }""",
         replace="None => continue,",
         note="unknown source modules fail closed"),
    dict(id="Y5", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find="let Some(target) = target_module(&segments, modules, table) else {",
         replace="let Some(target) = None::<String> else {",
         note="unresolvable targets skip"),
    dict(id="Y7", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find="if to_top == from_top {",
         replace="if to_top != from_top {",
         note="same-top references are not edges"),
    dict(id="Y9", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find="if to_rank <= from_rank {",
         replace="if to_rank >= from_rank {",
         note="only strictly-upward pairs are edges"),
    dict(id="Y10", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find="accum.count += 1",
         replace="accum.count += 2",
         note="per-pair occurrence counting"),
    dict(id="Y11", file="src/layers.rs", target="layers",
         selector="layers_resolves_path_attr_modules",
         find="""match &self.base {
            Some(base) => display_key(file.strip_prefix(base).unwrap_or(file)),
            None => absolutize(file).display().to_string(),
        }""",
         replace="absolutize(file).display().to_string()",
         note="fixture-relative vs cargo-absolute display keys"),
    dict(id="Y12", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find="if manifest.is_file() {",
         replace="if !manifest.is_file() {",
         note="manifested trees use cargo attribution"),
    dict(id="Y13", file="src/layers.rs", target="layers",
         selector="layers_falls_back_without_crate_root",
         find="""let Some(prod) = load_source_dir(src, &["lib.rs", "main.rs"])? else {
            return Ok(None);
        };""",
         replace="""let Some(prod) = load_source_dir(src, &["lib.rs", "main.rs"])? else {
            return Err(ArchError::Usage("no root".to_owned()));
        };""",
         note="rootless trees fall back to layout, never error"),
    dict(id="Y16", file="src/layers.rs", target="layers",
         selector="layers_attributes_test_world_path_modules",
         find="merged.modules.extend(test_tree.modules);",
         replace="",
         note="known-module set unions the test world"),
    dict(id="Y20", file="src/layers.rs", target="layers",
         selector="layers_attributes_test_world_through_cargo",
         find="merged.modules.extend(test.modules);",
         replace="",
         note="cargo known-module set unions the test world"),
    dict(id="Y22", file="src/layers.rs", target="layers",
         selector="layers_attributes_test_world_through_cargo",
         find="""fn select_cargo_tree(inventory: &RaInventory, abs_src: &Path) -> Option<LayersTree> {
    for candidate in ["lib.rs", "main.rs"] {""",
         replace="""fn select_cargo_tree(inventory: &RaInventory, abs_src: &Path) -> Option<LayersTree> {
    for candidate in ["main.rs", "lib.rs"] {""",
         note="attribution root prefers lib over main"),
    dict(id="Y24", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find="Some((parent, _)) => path = parent,",
         replace="Some((parent, _)) => return None,",
         note="children inherit the parent layer"),
    dict(id="Y26", file="src/layers.rs", target="layers",
         selector="layers_resolves_terminal_modules",
         find="if modules.is_some_and(|known| known.contains(segments)) {",
         replace="if modules.is_some_and(|known| !known.contains(segments)) {",
         note="terminal module references resolve whole"),
    dict(id="Y27", file="src/layers.rs", target="layers",
         selector="layers_falls_back_without_crate_root",
         find="""    if segments.len() == 1 {
        return if table.modules.contains_key(&segments[0]) {
            Some(segments[0].clone())
        } else {
            None
        };
    }""",
         replace="""    if segments.len() == 1 {
        return if table.modules.contains_key(&segments[0]) {
            None
        } else {
            Some(segments[0].clone())
        };
    }""",
         note="single-segment refs resolve iff a known top"),
    dict(id="Y29", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find='Some("crate") => (Vec::new(), 1),',
         replace='Some("crate") => (stack.to_vec(), 1),',
         note="crate:: resolves from the crate root"),
    dict(id="Y34", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find='if first != "crate" && first != "self" && first != "super" {',
         replace='if first != "crate" || first != "self" || first != "super" {',
         note="only keyword-rooted imports are intra-crate edges"),
    dict(id="Y36", file="src/layers.rs", target="layers",
         selector="layers_resolves_super_and_self_edges",
         find="if node.content.is_some() {",
         replace="if node.content.is_none() {",
         note="inline modules extend the self/super stack"),
    dict(id="Y39", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find='if keyword == "crate" || keyword == "super" || keyword == "self" =>',
         replace='if keyword == "crate" && keyword == "super" && keyword == "self" =>',
         note="macro token runs counted as paths"),
    dict(id="Y42", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find=") if first.as_char() == ':' && second.as_char() == ':'",
         replace=") if first.as_char() == ';' && second.as_char() == ';'",
         note="double-colon run extension in macros"),
    dict(id="Y43", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find="""        syn::UseTree::Name(name) => {
            prefix.push(name.ident.to_string());
            out.push(prefix.clone());
            prefix.pop();
        }""",
         replace="""        syn::UseTree::Name(name) => {
            prefix.push(name.ident.to_string());
            prefix.pop();
        }""",
         note="plain leaf imports recorded as edges"),
    # ---- Z: typed refusals ----
    dict(id="Z1", file="src/excerpt.rs", target="stage",
         selector="stage_reserved_name_refuses",
         find="if file == Path::new(STAGED_ROOT) || file == Path::new(STUB_CORE_DISPLAY) {",
         replace="if file == Path::new(STAGED_ROOT) && file == Path::new(STUB_CORE_DISPLAY) {",
         note="reserved staged names refuse, never alias"),
    dict(id="Z2", file="src/excerpt.rs", target="stage",
         selector="stage_syntax_error_is_typed",
         find="""        syn::parse_file(&text)
            .map_err(|error| ArchError::parse(disk.display().to_string(), error))?;""",
         replace="        let _ = syn::parse_file(&text);",
         note="excerpt files pre-validate with typed Parse"),
    dict(id="Z3", file="src/excerpt.rs", target="stage",
         selector="stage_unresolvable_include_refuses",
         find="inventory.refuse_unresolved_includes(krate, Some(root))?;",
         replace="",
         note="unresolved includes refuse, never root-fallback"),
    dict(id="Z5", file="src/layers.rs", target="layers",
         selector="layers_unknown_module_is_an_error",
         find="""match path.rsplit_once("::") {
            Some((parent, _)) => path = parent,
            None => return None,
        }""",
         replace="""match path.rsplit_once("::") {
            Some((parent, _)) => path = parent,
            None => return Some(String::new()),
        }""",
         note="total table miss is unknown, not a default layer"),
    dict(id="Z6", file="src/layers.rs", target="layers",
         selector="layers_unknown_module_is_an_error",
         find="if !unknown.is_empty() {",
         replace="if unknown.is_empty() {",
         note="refuse-vs-answer for the whole layers check"),
    # ---- V: moves collection / normalization ----
    dict(id="VC1", file="src/moves.rs", target="moves",
         selector="moves_empty_file_list_is_a_usage_error",
         find="if files.is_empty() {",
         replace="if false {",
         note="empty --files is Usage, never vacuous move-only"),
    dict(id="VC2", file="src/moves.rs", target="moves",
         selector="moves_accepts_spellings_with_missing_intermediate_dirs",
         find="let cleaned: Vec<PathBuf> = files.iter().map(|file| crate::clean_path(file)).collect();",
         replace="let cleaned: Vec<PathBuf> = files.iter().map(|file| file.clone()).collect();",
         note="staging keys use cleaned paths, raw kept for display"),
    dict(id="VC3", file="src/moves.rs", target="moves",
         selector="moves_accepts_impl_split_across_child_modules",
         find="if !base_exists && !head_exists {",
         replace="if !base_exists || !head_exists {",
         note="neither-side files are Usage typos, one-sided ok"),
    dict(id="VC4", file="src/moves.rs", target="moves",
         selector="moves_accepts_impl_split_across_child_modules",
         find="""        if base_exists {
            base_rels.push(file.clone());
        }""",
         replace="""        if true {
            base_rels.push(file.clone());
        }""",
         note="one-sided files stage only on their side (base)"),
    dict(id="VC5", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="""        if head_exists {
            head_rels.push(file.clone());
        }""",
         replace="""        if true {
            head_rels.push(file.clone());
        }""",
         note="one-sided files stage only on their side (head)"),
    dict(id="VC6", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find=".filter(|file| !base_set.contains(file))",
         replace=".filter(|file| true)",
         note="head_only means new on head, feeds the allowlist"),
    dict(id="VC7a", file="src/moves.rs", target="moves",
         selector="moves_accepts_impl_split_across_child_modules",
         find="""        if in_base {
            collect_file(
                &join(base, file),
                file,
                &rel,
                &base_tree,
                None,""",
         replace="""        if true {
            collect_file(
                &join(base, file),
                file,
                &rel,
                &base_tree,
                None,""",
         note="base side collects only its own files"),
    dict(id="VC8", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="Some(&head_only),",
         replace="None,",
         note="head side collects with the recipe allowlist armed"),
    dict(id="VC10", file="src/moves.rs", target="moves",
         selector="moves_skips_files_unreachable_after_cfg",
         find="""    let Some(homes) = tree.homes.get(rel) else {
        return Ok(());
    };""",
         replace="""    let Some(homes) = tree.homes.get(rel) else {
        return Err(ArchError::Usage("moves: no home".to_owned()));
    };""",
         note="cfg-unreachable files contribute zero items"),
    dict(id="VC11", file="src/moves.rs", target="moves",
         selector="moves_collects_multi_homed_files_under_every_home",
         find="for file_path in homes.clone() {",
         replace="for file_path in homes[..1].to_vec() {",
         note="multi-homed files collected under every home"),
    dict(id="VC13", file="src/moves.rs", target="moves",
         selector="moves_collects_multi_homed_files_under_every_home",
         find="if kept.is_empty() && !other_side {",
         replace="if kept.is_empty() && other_side {",
         note="one-sided empty inner entries skipped, both kept"),
    dict(id="VC15", file="src/moves.rs", target="moves",
         selector="moves_compares_existing_module_declarations",
         find="&& new.contains(target)",
         replace="&& true",
         note="recipe creations resolve to head-new compared files"),
    dict(id="VC16", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="""if let Some((_, content)) = &item.content {
            self.mod_path.push(name);
            self.items(content)?;
            self.mod_path.pop();
        }""",
         replace="",
         note="inline mod bodies contribute under the extended path"),
    dict(id="VC17", file="src/moves.rs", target="moves",
         selector="moves_accepts_impl_split_across_child_modules",
         find="if is_pub_crate_use(item_use) {",
         replace="if true {",
         note="only pub(crate) use counts toward reexports_added"),
    dict(id="VC18", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="""        if item.items.is_empty() {
            self.push(
                "impl",""",
         replace="""        if false {
            self.push(
                "impl",""",
         note="empty impls are one impl entry"),
    dict(id="VC19", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="""        if item.items.is_empty() {
            self.push(
                "extern",""",
         replace="""        if false {
            self.push(
                "extern",""",
         note="empty extern blocks are one extern entry"),
    dict(id="VN1", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="&& restricted.path.segments[0].ident == kind",
         replace="&& restricted.path.segments[0].ident != kind",
         note="pub(kind) recognized by exact single segment"),
    dict(id="VN3", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find='} else if is_pub_kind(restricted, "super") {',
         replace='} else if is_pub_kind(restricted, "crate") {',
         note="exactly pub(super) is the accepted widen target"),
    dict(id="VN4", file="src/moves.rs", target="moves",
         selector="moves_rejects_visibility_widened_to_pub",
         find="syn::Visibility::Public(_) => Vis::Other,",
         replace="syn::Visibility::Public(_) => Vis::Super,",
         note="full pub is never an accepted widen target"),
    dict(id="VN5", file="src/moves.rs", target="lib",
         selector="moves::tests::strip_vis_matches_syn_strip_on_every_shape",
         find="""fn strip_vis(canon: &str) -> String {
    stripped_vis(canon).unwrap_or_else(|| canon.to_owned())
}""",
         replace="""fn strip_vis(canon: &str) -> String {
    canon.to_owned()
}""",
         note="bare normalization strips visibility (shared helper)"),
    dict(id="VN6", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find='.unwrap_or_else(|| format!("{}!", path_text(&item.mac.path)))',
         replace='.unwrap_or_else(|| String::from("macro"))',
         note="macro calls named path!, rules by ident"),
    dict(id="VN8", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="""                        "method",
                        name,
                        format!("{header} {norm}"),
                        format!("{header} {}", strip_vis(&norm)),""",
         replace="""                        "method",
                        name,
                        norm.clone(),
                        strip_vis(&norm),""",
         note="assoc entries carry the full impl header"),
    dict(id="VN10", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="""                    "extern-fn",
                    foreign.sig.ident.to_string(),
                    format!("{header} {norm}"),
                    format!("{header} {}", strip_vis(&norm)),""",
         replace="""                    "extern-fn",
                    foreign.sig.ident.to_string(),
                    norm.clone(),
                    strip_vis(&norm),""",
         note="extern entries carry the extern header"),
    dict(id="VN11", file="src/moves.rs", target="moves",
         selector="moves_keeps_cfg_test_items_and_attribute_stacks",
         find="""item.vis.to_tokens(&mut tokens);
        item.mod_token.to_tokens(&mut tokens);
        item.ident.to_tokens(&mut tokens);""",
         replace="""item.vis.to_tokens(&mut tokens);
        item.mod_token.to_tokens(&mut tokens);
        item.ident.to_tokens(&mut tokens);
        if let Some((_, body)) = &item.content {
            for body_item in body {
                body_item.to_tokens(&mut tokens);
            }
        }""",
         note="envelopes exclude inline bodies by construction"),
    dict(id="VN15", file="src/moves.rs", target="moves",
         selector="moves_accepts_visibility_widened_to_split_root",
         find='&& restricted.path.segments[0].ident == "crate"',
         replace='&& restricted.path.segments[0].ident == "super"',
         note="only exactly-pub(crate) use counts as re-export"),
    dict(id="VN16", file="src/moves.rs", target="moves",
         selector="moves_cfg_dead_items_do_not_count",
         find="""        crate::ra_cfg::cfg_live(attrs, item.span().start().line, &self.tree.cfg)
            .map_err(|predicate| self.unsupported(crate::RefusalKind::InvalidCfg, predicate))""",
         replace="""        crate::ra_cfg::cfg_live(attrs, item.span().start().line, &self.tree.cfg)
            .map(|live| !live)
            .map_err(|predicate| self.unsupported(crate::RefusalKind::InvalidCfg, predicate))""",
         note="the move collector compares live items only"),
    dict(id="VN17", file="src/moves.rs", target="moves",
         selector="moves_cfg_dead_items_do_not_count",
         find="""        let Some(attrs) = assoc_attrs(item) else {
            return Ok(true);
        };
        crate::ra_cfg::cfg_live(attrs, block_line, &self.tree.cfg)""",
         replace="""        let Some(attrs) = assoc_attrs(item) else {
            return Ok(true);
        };
        crate::ra_cfg::cfg_live(attrs, block_line, &self.tree.cfg)
            .map(|live| !live)""",
         note="the move collector compares live assoc items only"),
    dict(id="VN18", file="src/moves.rs", target="moves",
         selector="moves_cfg_dead_items_do_not_count",
         find="""        let Some(attrs) = foreign_attrs(item) else {
            return Ok(true);
        };
        crate::ra_cfg::cfg_live(attrs, block_line, &self.tree.cfg)""",
         replace="""        let Some(attrs) = foreign_attrs(item) else {
            return Ok(true);
        };
        crate::ra_cfg::cfg_live(attrs, block_line, &self.tree.cfg)
            .map(|live| !live)""",
         note="the move collector compares live foreign items only"),
    dict(id="VR1", file="src/moves.rs", target="moves",
         selector="moves_empty_file_list_is_a_usage_error",
         find='"moves: no files listed".to_owned()',
         replace='"moves: no files".to_owned()',
         note="empty-list Usage message is exact"),
    dict(id="VR2", file="src/moves.rs", target="moves",
         selector="moves_missing_file_on_both_sides_is_a_usage_error",
         find='"moves: {} exists on neither side (base {}, head {})",',
         replace='"moves: {} missing (base {}, head {})",',
         note="neither-side Usage message names raw and roots"),
    dict(id="VR8", file="src/moves.rs", target="lib",
         selector="moves::tests::verbatim_arms_compare_token_streams",
         find="""syn::Item::Verbatim(tokens) => {
                    let norm = canon_tokens(tokens);""",
         replace="""syn::Item::Verbatim(tokens) => {
                    let norm = String::new();""",
         note="verbatim items compare token streams"),
    # ---- triage round 2 ----
    dict(id="T40", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_symlink_escape_lists",
         find="                            .join(value.value()),",
         replace="                            .join(\"\"),",
         note="escape targets use the parsed path value"),
    dict(id="T41", file="src/ra_tree.rs", target="stage",
         selector="stage_qualified_unlisted_include_stays_lenient",
         find="""                        if self.include_lenient(
                            call.range.file_id,
                            call.range.value.start(),
                            disk_base,
                        ) {
                            continue;
                        }""",
         replace="",
         note="narrow-list leniency on the unresolved-call arm"),
    dict(id="T42", file="src/ra_tree.rs", target="lib",
         selector="ra_tree::tests::display_key_keeps_parent_segments",
         find="""            std::path::Component::CurDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => None,""",
         replace="""            std::path::Component::CurDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => Some("anchor".to_owned()),""",
         note="anchors drop out of display keys"),
    dict(id="T43", file="src/ra_tree.rs", target="ra_cases",
         selector="ra_symlink_escape_lists",
         find="            if node.path.is_ident(\"include\")",
         replace="            if node.path.is_ident(\"include_str\")",
         note="include! targets are escape fixpoint roots"),
    dict(id="A29", file="src/api.rs", target="ra_cases",
         selector="ra_nested_file_module_decl_site",
         find="""            if let Some(info) = self.modules.get(prefix)
                && info.is_file_module
                && let Some(file) = &info.file""",
         replace="""            if let Some(info) = self.modules.get(prefix)
                && !info.is_file_module
                && let Some(file) = &info.file""",
         note="declaring file is the deepest file-module prefix"),
    dict(id="A34", file="src/api.rs", target="ra_cases",
         selector="ra_impl_for_reference_names_inner",
         find="            Some(inner) => simple_type_name(&inner),",
         replace="            Some(inner) => node_text(ty.syntax()),",
         note="reference self types name the inner type"),
    dict(id="A35", file="src/expansion.rs", target="ra_cases",
         selector="ra_macro_generated_glob_visibility_exact",
         find="""        if dollar {
            segments[0] = "crate".to_owned();""",
         replace="""        if !dollar {
            segments[0] = "crate".to_owned();""",
         note="local $crate maps to the analyzed crate root"),
    dict(id="A36", file="src/expansion.rs", target="lib",
         selector="expansion::tests::use_bindings_cover_shapes",
         find="""        if rename.underscore_token().is_none()
            && let Some(name) = rename.name()""",
         replace="""        if rename.underscore_token().is_some()
            && let Some(name) = rename.name()""",
         note="renamed leaves bind, as-underscore binds nothing"),
    dict(id="A37", file="src/expansion.rs", target="lib",
         selector="expansion::tests::use_bindings_cover_shapes",
         find="""        Some("self") => {
            if let Some(bound) = segments.iter().rev().nth(1) {""",
         replace="""        Some("self") => {
            if let Some(bound) = segments.iter().rev().nth(0) {""",
         note="self leaves bind the prefix name"),
    dict(id="A38", file="src/expansion.rs", target="lib",
         selector="expansion::tests::use_bindings_cover_shapes",
         find="""    if tree.star_token().is_some() {
        globs.push(segments);
        return;
    }""",
         replace="""    if false {
        globs.push(segments);
        return;
    }""",
         note="star trees record glob paths"),
    dict(id="A39", file="src/expansion.rs", target="lib",
         selector="expansion::tests::use_bindings_cover_shapes",
         find="""    if let Some(list) = tree.use_tree_list() {
        for subtree in list.use_trees() {""",
         replace="""    if let Some(list) = tree.use_tree_list() {
        for subtree in list.use_trees().take(0) {""",
         note="nested use groups recurse with the prefix"),
    dict(id="A40", file="src/expansion.rs", target="lib",
         selector="expansion::tests::use_bindings_cover_shapes",
         find="""        Some("super" | "crate" | "$crate") | None => {}""",
         replace="""        Some("super" | "crate" | "$crate") | None => leaves.push("dropped".to_owned()),""",
         note="bare scope keywords bind nothing"),
    dict(id="A41", file="src/expansion.rs", target="ra_cases",
         selector="ra_macro_generated_private_use_at_root_stays_out",
         find="root.children().filter_map(ast::Use::cast).collect()",
         replace="root.descendants().filter_map(ast::Use::cast).collect()",
         note="only top-level expansion uses attribute to the call"),
    dict(id="B10", file="src/api.rs", target="ra_cases",
         selector="ra_glob_macro_lists_lenient",
         find="ModuleDef::Macro(_) | ModuleDef::BuiltinType(_) => true,",
         replace="ModuleDef::Macro(_) | ModuleDef::BuiltinType(_) => false,",
         note="macros and builtins stay glob-lenient"),
    dict(id="B41", file="src/api.rs", target="ra_cases",
         selector="ra_self_glob_expands_importing_module",
         find="            Some(\"self\") => (module, &segments[1..]),",
         replace="            Some(\"self\") => (module.crate_root(db), &segments[1..]),",
         note="self globs resolve from the importing module"),
    dict(id="B42", file="src/api.rs", target="ra_cases",
         selector="ra_super_above_root_refuses",
         find="                    current = current.parent(db)?;",
         replace="                    current = current.parent(db).unwrap_or(current);",
         note="super escaping the root resolves nowhere"),
    dict(id="B43", file="src/api.rs", target="ra_cases",
         selector="ra_nonmodule_intermediate_glob_refuses",
         find="""        match def {
            ra_ap_hir::ScopeDef::ModuleDef(ModuleDef::Module(child)) => Some(child),
            _ => None,
        }""",
         replace="""        match def {
            ra_ap_hir::ScopeDef::ModuleDef(ModuleDef::Module(child)) => Some(child),
            _ => Some(module),
        }""",
         note="intermediate glob segments must be modules"),
    dict(id="B44", file="src/api.rs", target="ra_cases",
         selector="ra_bare_star_refuses",
         find="""        if segments.is_empty() {
            return None;
        }""",
         replace="",
         note="empty glob paths resolve nowhere"),
    dict(id="B45", file="src/api.rs", target="ra_cases",
         selector="ra_raw_use_name_keeps_marker",
         find="syn::UseTree::Name(name) => out.push((name.ident.to_string(), false, Vec::new())),",
         replace="syn::UseTree::Name(name) => out.push((unescape_raw(&name.ident.to_string()).to_owned(), false, Vec::new())),",
         note="named leaves keep the emitted spelling"),
    dict(id="B46", file="src/api.rs", target="ra_cases",
         selector="ra_cfg_gated_uses_and_items_list_active_only",
         find="""        match crate::ra_cfg::cfg_live(attrs, line, self.lister.loaded.inventory.cfg_options()) {
            Ok(active) => active,""",
         replace="""        match crate::ra_cfg::cfg_live(attrs, line, self.lister.loaded.inventory.cfg_options()) {
            Ok(active) => !active,""",
         note="the textual side pass inventories live uses only"),
    dict(id="B47", file="src/expansion.rs", target="ra_cases",
         selector="ra_macro_generated_inline_use_visibility_exact",
         find="""        match item_cfg_active(&attrs, self.cfg) {
            Some(true) => {}
            Some(false) => return Ok(()),""",
         replace="""        match item_cfg_active(&attrs, self.cfg) {
            Some(true) => {}
            Some(false) => {}""",
         note="cfg-dead macro calls contribute no bindings"),
    dict(id="B48", file="src/expansion.rs", target="ra_cases",
         selector="ra_macro_generated_malformed_call_cfg_refuses",
         find="""            None => {
                return Err(ArchError::Unsupported {
                    file: self.display_file.clone(),
                    line,
                    kind: RefusalKind::InvalidCfg,
                });
            }""",
         replace="""            None => {}""",
         note="unprovable call cfg refuses instead of binding"),
    dict(id="B49", file="src/api.rs", target="ra_cases",
         selector="ra_macro_generated_glob_visibility_exact",
         find="""        if !explicit.is_empty() {
            return Self::unanimous(&explicit);
        }""",
         replace="""        if false {
            return Self::unanimous(&explicit);
        }""",
         note="explicit bindings shadow glob bindings"),
    dict(id="B50", file="src/api.rs", target="ra_cases",
         selector="ra_macro_generated_glob_visibility_exact",
         find="bindings.push((use_item.public && self.glob_public(def), use_item));",
         replace="bindings.push((use_item.public, use_item));",
         note="a pub glob over a private target stays private"),
    dict(id="B51", file="src/api.rs", target="ra_cases",
         selector="ra_macro_generated_private_use_at_root_stays_out",
         find="""        if bindings.is_empty() {
            // No macro-generated binding: a textual or foreign
            // import the side passes did not model stays private
            // unless proven public.
            return Ok(false);
        }""",
         replace="""        if bindings.is_empty() {
            // No macro-generated binding: a textual or foreign
            // import the side passes did not model stays private
            // unless proven public.
            return Ok(true);
        }""",
         note="imports without a binding stay private by default"),
    dict(id="B52", file="src/api.rs", target="ra_cases",
         selector="ra_macro_generated_contradicted_bindings_refuse",
         find="""        let first = bindings[0].0;
        for (public, use_item) in &bindings[1..] {
            if *public != first {""",
         replace="""        let first = bindings[0].0;
        for (public, use_item) in &bindings[1..] {
            if false {""",
         note="contradicted bindings refuse instead of picking"),
    dict(id="B53", file="src/expansion.rs", target="ra_cases",
         selector="ra_macro_generated_inline_use_visibility_exact",
         find="""            let public = item
                .visibility()
                .is_some_and(|visible| visible.visibility_inner().is_none());""",
         replace="""            let public = item
                .visibility()
                .is_some_and(|visible| visible.visibility_inner().is_some());""",
         note="only plain pub generated imports list"),
    dict(id="B54", file="src/api.rs", target="ra_cases",
         selector="ra_self_import_binds_prefix_name",
         find="""        syn::UseTree::Name(name) if name.ident == "self" => {
            if let Some(bound) = prefix.last() {
                out.push((bound.clone(), false, Vec::new()));
            }
        }""",
         replace="""        syn::UseTree::Name(name) if name.ident == "self" => {}""",
         note="self leaves bind the prefix name"),
    dict(id="P17", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_kinddups_keep_own_lines",
         find="""            if item_kind == kind && item_name == name && crate::ra_cfg::cfg_live(attrs, line, cfg)?""",
         replace="""            if item_name == name && crate::ra_cfg::cfg_live(attrs, line, cfg)?""",
         note="fragment search gates on the item kind"),
    dict(id="P18", file="src/api.rs", target="ra_cases",
         selector="ra_impl_for_reference_names_inner",
         find="syn::Type::Reference(reference) => syn_simple_name(&reference.elem),",
         replace="syn::Type::Reference(reference) => normalize_ws(&ty.to_token_stream().to_string()),",
         note="fragment owner search sees through references"),
    dict(id="P19", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_cfg_twinned_modules_descend_active",
         find="""                && let Some((_, content)) = &candidate.content
                && crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?""",
         replace="""                && let Some((_, content)) = &candidate.content
                && !crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?""",
         note="the stack walk descends live inline twins only"),
    dict(id="P20", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_cfg_twinned_modules_descend_active",
         find="""            && candidate.content.is_none()
            && candidate.ident == leaf
            && crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?""",
         replace="""            && candidate.content.is_none()
            && candidate.ident == leaf
            && !crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?""",
         note="module declarations resolve on their live twin"),
    dict(id="P21", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_cfg_twinned_modules_descend_active",
         find="""            && candidate.content.is_some()
            && candidate.ident == leaf
            && crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?""",
         replace="""            && candidate.content.is_some()
            && candidate.ident == leaf
            && !crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?""",
         note="inline module lines resolve on their live twin"),
    dict(id="P22", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_cfg_siblings_resolve_active_lines",
         find="""            if item_kind == kind && item_name == name && crate::ra_cfg::cfg_live(attrs, line, cfg)?""",
         replace="""            if item_kind == kind && item_name == name && !crate::ra_cfg::cfg_live(attrs, line, cfg)?""",
         note="fragment items resolve on their live twin"),
    dict(id="P23", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_cfg_siblings_resolve_active_lines",
         find="""                if matches!(kind, "method" | "assoc-const" | "assoc-type")
                    && owner.is_some_and(|want| syn_simple_name(&candidate.self_ty) == want)
                    && crate::ra_cfg::cfg_live(""",
         replace="""                if matches!(kind, "method" | "assoc-const" | "assoc-type")
                    && owner.is_some_and(|want| syn_simple_name(&candidate.self_ty) == want)
                    && !crate::ra_cfg::cfg_live(""",
         note="fragment impl blocks resolve on their live twin"),
    dict(id="P24", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_cfg_siblings_resolve_active_lines",
         find="""                if kind == "trait-method"
                    && owner.is_some_and(|want| candidate.ident == want)
                    && crate::ra_cfg::cfg_live(""",
         replace="""                if kind == "trait-method"
                    && owner.is_some_and(|want| candidate.ident == want)
                    && !crate::ra_cfg::cfg_live(""",
         note="fragment traits resolve on their live twin"),
    dict(id="P25", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_cfg_siblings_resolve_active_lines",
         find="""        if crate::ra_cfg::cfg_live(attrs, line, cfg)? {
            return Ok(Some(line));
        }""",
         replace="""        if !crate::ra_cfg::cfg_live(attrs, line, cfg)? {
            return Ok(Some(line));
        }""",
         note="fragment assoc items resolve on their live twin"),
    dict(id="P26", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_cfg_siblings_resolve_active_lines",
         find="""        if let syn::TraitItem::Fn(candidate) = item
            && candidate.sig.ident == name
            && crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?""",
         replace="""        if let syn::TraitItem::Fn(candidate) = item
            && candidate.sig.ident == name
            && !crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?""",
         note="fragment trait methods resolve on their live twin"),
    dict(id="P27", file="src/api.rs", target="ra_cases",
         selector="ra_fragment_cfg_siblings_resolve_active_lines",
         find="            if !matches!(item, syn::Item::Trait(_)) {",
         replace="            if matches!(item, syn::Item::Trait(_)) {",
         note="trait items fall through to the method search"),
    dict(id="X27", file="src/excerpt.rs", target="stage",
         selector="stage_nested_declaration_in_edge_target_links",
         find="""    for edge in edges {
        path_loaded.insert(display_key(&edge.target));
    }""",
         replace="",
         note="edge targets own children from their directory"),
    dict(id="Y06", file="src/layers.rs", target="layers",
         selector="layers_target_only_unknown_refuses",
         find="""            let (Some(to_top), Some(to_layer)) = (to_top, resolve(&target, table)) else {
                unknown.insert(segments[0].clone());
                continue;
            };""",
         replace="""            let (Some(to_top), Some(to_layer)) = (to_top, resolve(&target, table)) else {
                continue;
            };""",
         note="unknown targets fail closed"),
    dict(id="Y30", file="src/layers.rs", target="layers",
         selector="layers_path_guards_skip_invalid",
         find="Some(\"self\") => (stack.to_vec(), 1),",
         replace="Some(\"self\") => (Vec::new(), 1),",
         note="self paths resolve from the current module"),
    dict(id="Y31", file="src/layers.rs", target="layers",
         selector="layers_path_guards_skip_invalid",
         find="                base.pop()?;",
         replace="                base.pop();",
         note="super escaping the root resolves nowhere"),
    dict(id="Y33", file="src/layers.rs", target="layers",
         selector="layers_path_guards_skip_invalid",
         find="""    for (position, segment) in rest.iter().enumerate() {
        let last = position + 1 == rest.len();
        if segment == \"super\" || segment == \"crate\" || (segment == \"self\" && !last) {
            return None;
        }
    }""",
         replace="",
         note="nested keywords past the leading run reject"),
    dict(id="Y35", file="src/layers.rs", target="layers",
         selector="layers_path_guards_skip_invalid",
         find="""            let Some(absolute) = resolve_absolute(&self.stack, &leaf) else {
                continue;
            };""",
         replace="            let absolute = resolve_absolute(&self.stack, &leaf).unwrap();",
         note="unresolvable imports skip, never panic"),
    dict(id="Y37", file="src/layers.rs", target="layers",
         selector="layers_path_guards_skip_invalid",
         find="""        if path.leading_colon.is_none()
            && let Some(first) = path.segments.first()""",
         replace="""        if let Some(first) = path.segments.first()""",
         note="leading-colon paths are not intra-crate edges"),
    dict(id="Y38", file="src/layers.rs", target="layers",
         selector="layers_path_guards_skip_invalid",
         find="""            if let Some(absolute) = resolve_absolute(&self.stack, &segments)
                && !absolute.is_empty()
            {""",
         replace="""            let absolute = resolve_absolute(&self.stack, &segments).unwrap();
            if !absolute.is_empty()
            {""",
         note="unresolvable paths skip, never panic"),
    dict(id="Y43b", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find="""        syn::UseTree::Glob(_) => {
            out.push(prefix.clone());
        }""",
         replace="""        syn::UseTree::Glob(_) => {
        }""",
         note="glob imports record their target"),
    dict(id="Y43c", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find="""        syn::UseTree::Rename(rename) => {
            prefix.push(rename.ident.to_string());
            out.push(prefix.clone());
            prefix.pop();
        }""",
         replace="""        syn::UseTree::Rename(rename) => {
            prefix.push(rename.ident.to_string());
            prefix.pop();
        }""",
         note="renamed imports record under the source name"),
    dict(id="Y43d", file="src/layers.rs", target="layers",
         selector="layers_counts_upward_edges_per_module_pair",
         find="""        syn::UseTree::Group(group) => {
            for tree in &group.items {
                collect_leaves(tree, prefix, out);
            }
        }""",
         replace="""        syn::UseTree::Group(group) => {
            for tree in group.items.iter().take(1) {
                collect_leaves(tree, prefix, out);
            }
        }""",
         note="every group branch records its leaves"),
    dict(id="Z4", file="src/layers.rs", target="layers",
         selector="layers_syntax_error_is_typed",
         find="""        let parsed = syn::parse_file(&text)
            .map_err(|error| ArchError::parse(file.display().to_string(), error))?;""",
         replace="""        let parsed = match syn::parse_file(&text) {
            Ok(parsed) => parsed,
            Err(_) => continue,
        };""",
         note="unparseable walked files refuse, never skip"),
    dict(id="Z7a", file="src/layers.rs", target="layers",
         selector="layers_prod_only_unexpanded_include_refuses",
         find="""        prod.inventory
            .refuse_unresolved_includes(prod.krate, Some(&prod.base))?;""",
         replace="",
         note="fixture production world refuses bad includes"),
    dict(id="Z7b", file="src/layers.rs", target="layers",
         selector="layers_test_only_unexpanded_include_refuses",
         find="""        test.inventory
            .refuse_unresolved_includes(test.krate, Some(&test.base))?;""",
         replace="",
         note="fixture test world refuses bad includes"),
    dict(id="Z7c", file="src/layers.rs", target="layers",
         selector="layers_cargo_unexpanded_include_refuses",
         find="            return inventory.refuse_unresolved_includes(found.krate, None);",
         replace="            return Ok(());",
         note="cargo attribution refuses bad includes"),
    dict(id="VC12", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="            if other_side || !attr.path().is_ident(\"doc\") {",
         replace="            if other_side || attr.path().is_ident(\"doc\") {",
         note="one-sided files keep only non-doc inner attrs"),
    dict(id="VC14", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="        let bare_decl = item.content.is_none()\n            && item.attrs.is_empty()",
         replace="        let bare_decl = item.content.is_none()\n            && true",
         note="recipe creations are attribute-free declarations"),
    dict(id="VC30", file="src/moves.rs", target="moves",
         selector="moves_accepts_visibility_widened_to_split_root",
         find="        reexports_added += head_count.saturating_sub(base_count);",
         replace="        reexports_added += head_count;",
         note="only head-added re-exports count"),
    dict(id="VN2", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="""            if is_pub_kind(restricted, \"self\") {
                Vis::Private""",
         replace="""            if is_pub_kind(restricted, \"self\") {
                Vis::Other""",
         note="pub(self) classifies as private"),
    dict(id="VN7", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="""                    let name = item
                        .rename
                        .as_ref()
                        .map(|(_, renamed)| renamed.to_string())
                        .unwrap_or_else(|| item.ident.to_string());""",
         replace="""                    let name = item.ident.to_string();""",
         note="extern crates name by their rename"),
    dict(id="VN12", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="""            .segments
            .last()""",
         replace="""            .segments
            .first()""",
         note="assoc owners use the last path segment"),
    dict(id="VN13", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="        Some(abi) => format!(\"extern {}\", abi.value()),",
         replace="        Some(_) => \"extern\".to_owned(),",
         note="empty externs name by ABI"),
    dict(id="VN14", file="src/moves.rs", target="corpus",
         selector="corpus_verdicts_match",
         find="            let negative = if polarity.is_some() { \"!\" } else { \"\" };",
         replace="            let negative = if false { \"!\" } else { \"\" };",
         note="negative impls mark their polarity"),
    dict(id="VR9a", file="src/moves.rs", target="lib",
         selector="moves::tests::verbatim_arms_compare_token_streams",
         find="""                syn::ImplItem::Verbatim(tokens) => {
                    let norm = format!(\"{header} {}\", canon_tokens(tokens));""",
         replace="""                syn::ImplItem::Verbatim(tokens) => {
                    let norm = format!(\"{header} {}\", String::new());""",
         note="assoc verbatims compare token streams"),
    dict(id="VR9b", file="src/moves.rs", target="lib",
         selector="moves::tests::verbatim_arms_compare_token_streams",
         find="""            syn::ForeignItem::Verbatim(tokens) => {
                let norm = format!(\"{header} {}\", canon_tokens(tokens));""",
         replace="""            syn::ForeignItem::Verbatim(tokens) => {
                let norm = format!(\"{header} {}\", String::new());""",
         note="extern verbatims compare token streams"),
]
