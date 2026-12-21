//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/test_support/split_sources.rs

use super::*;

/// A split child graph that does not resolve, typed by kind so tests
/// decide on the variant instead of matching message text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChildGraphError {
    /// `file` itself is missing (tool protocol; direct callers fail
    /// on the missing file first with the legacy message).
    MissingFile { file: String },
    /// A plain `mod name;` in `parent` resolves to no file.
    MissingDeclaredChild { parent: String, name: String },
    /// `child` claims `parent` in its header but `parent` declares
    /// no module resolving to it.
    UndeclaredHeaderChild { parent: String, child: String },
    /// A `#[path]` on `mod name;` in `parent` is non-literal,
    /// doubled, unjoinable, or names a missing file.
    UnresolvablePath {
        parent: String,
        name: String,
        target: String,
    },
}

impl ChildGraphError {
    /// Stable kind token shared with the Python mirror.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            ChildGraphError::MissingFile { .. } => "missing_file",
            ChildGraphError::MissingDeclaredChild { .. } => "missing_child",
            ChildGraphError::UndeclaredHeaderChild { .. } => "undeclared_child",
            ChildGraphError::UnresolvablePath { .. } => "unresolvable_path",
        }
    }

    /// Human detail after the kind token.
    pub(crate) fn detail(&self) -> String {
        match self {
            ChildGraphError::MissingFile { file } => file.clone(),
            ChildGraphError::MissingDeclaredChild { parent, name } => {
                format!("mod {name} in {parent} resolves to no file")
            }
            ChildGraphError::UndeclaredHeaderChild { parent, child } => {
                format!("header child {child} has no module declaration in {parent}")
            }
            ChildGraphError::UnresolvablePath {
                parent,
                name,
                target,
            } => format!("#[path] on mod {name} in {parent} names no file: {target}"),
        }
    }
}

impl std::fmt::Display for ChildGraphError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.detail())
    }
}

/// The validated files of `path` under an explicit `root`: the root
/// plus every file whose header chain leads to it, root first and
/// the rest in path order. Fails closed in both directions: every
/// header-claimed child must be declared by its direct parent, and
/// every file-backed declaration in the chain must resolve to an
/// existing file. Configurations are ignored (existence does not
/// depend on them); inline modules are not children.
pub(crate) fn validate_child_graph_at(
    root: &std::path::Path,
    path: &str,
) -> Result<Vec<String>, ChildGraphError> {
    let root_text =
        std::fs::read_to_string(root.join(path)).map_err(|_| ChildGraphError::MissingFile {
            file: path.to_string(),
        })?;
    let pairs = scan::scan_dir_at(root, scan::scan_dir_of(path));
    let (files, parent_of) = scan::descendants_of(path, &pairs);
    let mut children_of: HashMap<String, Vec<String>> = HashMap::new();
    for (file, parent) in &parent_of {
        children_of
            .entry(parent.clone())
            .or_default()
            .push(file.clone());
    }
    let mut order = vec![path.to_string()];
    let mut queue = vec![path.to_string()];
    while let Some(current) = queue.pop() {
        if let Some(children) = children_of.get(&current) {
            for child in children {
                order.push(child.clone());
                queue.push(child.clone());
            }
        }
    }
    let mut texts: HashMap<String, String> = HashMap::new();
    texts.insert(path.to_string(), root_text);
    let mut decls_of: HashMap<String, Vec<modmap::Decl>> = HashMap::new();
    for file in order.iter().skip(1) {
        let parent = parent_of
            .get(file)
            .expect("split_sources: broken split-from chain");
        let parent_text = texts
            .get(parent)
            .expect("split_sources: parent validated before child");
        if !decls_of.contains_key(parent) {
            let decls = modmap::declared_children_in(parent, parent_text)?;
            decls_of.insert(parent.clone(), decls);
        }
        let covering = decls_of[parent]
            .iter()
            .find(|decl| decl.targets.iter().any(|target| target == file));
        let Some(cover) = covering else {
            return Err(ChildGraphError::UndeclaredHeaderChild {
                parent: parent.clone(),
                child: file.clone(),
            });
        };
        if !root.join(file).is_file() {
            return Err(ChildGraphError::MissingDeclaredChild {
                parent: parent.clone(),
                name: cover.name.clone(),
            });
        }
        let text = std::fs::read_to_string(root.join(file)).map_err(|_| {
            ChildGraphError::MissingDeclaredChild {
                parent: parent.clone(),
                name: cover.name.clone(),
            }
        })?;
        texts.insert(file.clone(), text);
    }
    for file in &files {
        if !decls_of.contains_key(file) {
            let text = texts.get(file).expect("split_sources: validated file text");
            let decls = modmap::declared_children_in(file, text)?;
            decls_of.insert(file.clone(), decls);
        }
        for decl in &decls_of[file] {
            if decl
                .targets
                .iter()
                .any(|target| root.join(target).is_file())
            {
                continue;
            }
            if decl.pathed {
                return Err(ChildGraphError::UnresolvablePath {
                    parent: file.clone(),
                    name: decl.name.clone(),
                    target: decl.targets.join(", "),
                });
            }
            return Err(ChildGraphError::MissingDeclaredChild {
                parent: file.clone(),
                name: decl.name.clone(),
            });
        }
    }
    Ok(files)
}

/// `validate_child_graph_at` against the ambient source root.
pub(crate) fn validate_child_graph(path: &str) -> Result<Vec<String>, ChildGraphError> {
    validate_child_graph_at(&source_root(), path)
}
