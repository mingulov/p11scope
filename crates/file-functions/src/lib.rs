//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one place that knows what PKCS#11 looks like in a library: the names
//! of its functions and of the functions that hand out a table. It knows no
//! process, no plan and no report, opens nothing by a path, and never loads or
//! runs a library.

mod names;

pub use names::{
    GETTERS, GetterKind, INTERFACE_GETTER_NAMES, STANDARD_GETTER_NAMES, function_id,
    function_names, getter_kind,
};
