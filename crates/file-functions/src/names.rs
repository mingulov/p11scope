//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The names of PKCS#11 functions in a file's symbols.

use std::collections::HashMap;
use std::sync::LazyLock;

/// The prefixes of a function's symbol: the standard one and those of the two
/// modes of NSS, which has a set of functions for each.
pub const PREFIXES: [&str; 3] = ["C_", "NSC_", "FC_"];

/// The endings of a symbol: some libraries have a second form of a function,
/// and a table holds that one.
pub const FORMS: [&str; 2] = ["", "V2"];

/// Every way a library spells a function in its symbols, with the standard
/// name it stands for.
pub fn spellings() -> impl Iterator<Item = (String, &'static str)> {
    function_names().iter().flat_map(|name| {
        PREFIXES.iter().flat_map(move |prefix| {
            (FORMS.iter()).map(move |form| (format!("{prefix}{}{form}", &name[2..]), *name))
        })
    })
}

/// Every spelling an export lookup asks a library file for: the standard
/// names and the other prefixes and forms under which a table can hold
/// them. The ordinal list [`function_names`] stays C-only.
pub fn export_spellings() -> &'static [&'static str] {
    static SPELLINGS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
        spellings()
            .map(|(spelling, _)| -> &'static str { Box::leak(spelling.into_boxed_str()) })
            .collect()
    });
    &SPELLINGS
}

/// The standard name a symbol spelling stands for, with or without a
/// version after an `@`. `None` for anything else.
pub fn standard_name_of(symbol: &str) -> Option<&'static str> {
    static INDEX: LazyLock<HashMap<String, &'static str>> = LazyLock::new(|| spellings().collect());
    let plain = symbol.split('@').next()?;
    INDEX.get(plain).copied()
}

/// How a function hands out a table, and with which arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetterKind {
    /// `CK_RV f(CK_FUNCTION_LIST_PTR_PTR)`: the table is written to `*arg0`.
    FunctionList,
    /// `CK_RV f(CK_INTERFACE_PTR, CK_ULONG_PTR)`.
    InterfaceList,
    /// `CK_RV f(name, version, CK_INTERFACE_PTR_PTR, flags)`.
    Interface,
}

impl GetterKind {
    /// The function of the standard that works like this. A table calls it so
    /// whatever the library calls its export.
    pub const fn standard_name(self) -> &'static str {
        match self {
            Self::FunctionList => "C_GetFunctionList",
            Self::InterfaceList => "C_GetInterfaceList",
            Self::Interface => "C_GetInterface",
        }
    }
}

/// The getters of the standard. They are the only ones that are functions of a
/// table themselves.
pub const STANDARD_GETTER_NAMES: [&str; 3] =
    ["C_GetFunctionList", "C_GetInterfaceList", "C_GetInterface"];

/// Every getter that is known by its name: the standard ones and those of NSS,
/// which has a set of its own for each of its two modes. Other prefixes are not
/// guessed: a function of such a name can have other arguments.
pub const GETTERS: [(&str, GetterKind); 9] = [
    ("C_GetFunctionList", GetterKind::FunctionList),
    ("C_GetInterfaceList", GetterKind::InterfaceList),
    ("C_GetInterface", GetterKind::Interface),
    ("NSC_GetFunctionList", GetterKind::FunctionList),
    ("FC_GetFunctionList", GetterKind::FunctionList),
    ("NSC_GetInterfaceList", GetterKind::InterfaceList),
    ("NSC_GetInterface", GetterKind::Interface),
    ("FC_GetInterfaceList", GetterKind::InterfaceList),
    ("FC_GetInterface", GetterKind::Interface),
];

/// The getters of PKCS#11 3.x among [`GETTERS`]. A library with one of them
/// can have more tables than its old getter hands out.
pub const INTERFACE_GETTER_NAMES: [&str; 6] = [
    "C_GetInterfaceList",
    "C_GetInterface",
    "NSC_GetInterfaceList",
    "NSC_GetInterface",
    "FC_GetInterfaceList",
    "FC_GetInterface",
];

/// The kind of the getter that a symbol names, with or without a version after
/// an `@`. `None` for every other symbol.
pub fn getter_kind(symbol: &str) -> Option<GetterKind> {
    let name = symbol.split('@').next()?;
    let mut getters = GETTERS.iter();
    getters.find(|(it, _)| *it == name).map(|(_, kind)| *kind)
}

/// The standard functions in the order of the longest table. The place in it is
/// the function's number.
pub fn function_names() -> &'static [&'static str] {
    pkcs11_module::FUNCTION_NAMES
}

/// The number of a standard function. Asked for every entry of every mapped
/// library, so this is an index and not a walk.
pub fn function_id(name: &str) -> Option<u32> {
    static INDEX: LazyLock<HashMap<&'static str, u32>> =
        LazyLock::new(|| function_names().iter().copied().zip(0..).collect());
    INDEX.get(name).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_getters_are_three_functions_under_three_prefixes() {
        let mut expected: Vec<_> = ["C_", "NSC_", "FC_"]
            .iter()
            .flat_map(|prefix| {
                [
                    ("GetFunctionList", GetterKind::FunctionList),
                    ("GetInterfaceList", GetterKind::InterfaceList),
                    ("GetInterface", GetterKind::Interface),
                ]
                .map(|(name, kind)| (format!("{prefix}{name}"), kind))
            })
            .collect();
        let mut known = GETTERS
            .map(|(name, kind)| (name.to_string(), kind))
            .to_vec();
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        known.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(known, expected);
        let interfaces: Vec<_> = (GETTERS.iter())
            .filter(|(_, kind)| *kind != GetterKind::FunctionList)
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(interfaces, INTERFACE_GETTER_NAMES);
        assert_eq!(GETTERS.map(|(name, _)| name)[..3], STANDARD_GETTER_NAMES);
        for (name, kind) in GETTERS {
            assert!(name.ends_with(&kind.standard_name()[2..]), "{name}");
        }
    }

    #[test]
    fn a_version_after_the_name_is_cut_off() {
        let list = Some(GetterKind::FunctionList);
        assert_eq!(getter_kind("C_GetFunctionList"), list);
        assert_eq!(getter_kind("NSC_GetFunctionList@@NSS_3.4"), list);
        assert_eq!(getter_kind("FC_GetFunctionList@NSS_3.4"), list);
        for other in [
            "log_C_GetFunctionList",
            "C_GetFunctionLists",
            "C_Sign",
            "",
            "@",
        ] {
            assert_eq!(getter_kind(other), None, "{other:?}");
        }
    }

    #[test]
    fn functions_have_the_number_of_their_place_in_the_longest_table() {
        assert_eq!(function_names().len(), 104);
        for (number, name) in function_names().iter().enumerate() {
            assert_eq!(function_id(name), Some(number as u32));
        }
        assert_eq!(function_id("C_GetFunctionList"), Some(3));
        assert_eq!(function_id("NSC_Sign"), None);
    }
}
