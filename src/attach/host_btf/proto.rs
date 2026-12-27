//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one check of a kernel function's BTF prototype before a hook is
//! attached to it: a function name alone does not say what its arguments are.

use super::decode::{BTF_KIND_FUNC_PROTO, BTF_KIND_INT, BTF_KIND_PTR, Types, kind, word};

/// An integer as BTF spells it: its size, and the `INT` word that holds the
/// encoding (signed, bool), bit offset and bit count.
#[derive(Clone, Copy, Debug)]
pub(in crate::attach) struct IntShape {
    pub(in crate::attach) bytes: u32,
    pub(in crate::attach) data: u32,
}

/// What a hook expects of one return value or argument. Typedefs and
/// qualifiers are skipped everywhere.
#[derive(Clone, Copy, Debug)]
pub(in crate::attach) enum Value {
    /// No value; only for a return.
    Void,
    /// Some integer that no hook reads, so its width does not matter.
    AnyInt,
    /// An integer a hook reads, so it must have exactly this shape.
    Int(IntShape),
    IntPointer(IntShape),
    StructPointer(&'static str),
    StructDoublePointer(&'static str),
}

/// Whether there is exactly one function `func` and it returns `ret` and takes
/// exactly `args`. Anything unreadable is a no.
pub(in crate::attach) fn proto_is_exact(
    raw: &[u8],
    func: &[u8],
    ret: Value,
    args: &[Value],
) -> bool {
    let checked = || -> Option<bool> {
        let types = Types::parse(raw)?;
        let proto = types.function_proto(func)?;
        Some(proto_matches(&types, proto, ret, args))
    };
    checked().unwrap_or(false)
}

/// The same for a prototype record already looked up.
pub(in crate::attach) fn proto_matches(
    types: &Types<'_>,
    proto: &[u8],
    ret: Value,
    args: &[Value],
) -> bool {
    let checked = || -> Option<bool> {
        // The whole info word: the kind, the argument count and no flag.
        let count = u32::try_from(args.len()).ok()?;
        if word(proto, 4)? != (BTF_KIND_FUNC_PROTO << 24 | count) {
            return Some(false);
        }
        if !value_matches(types, word(proto, 8)?, ret)? {
            return Some(false);
        }
        for (index, want) in args.iter().enumerate() {
            let id = word(proto, 16 + index.checked_mul(8)?)?;
            if !value_matches(types, id, *want)? {
                return Some(false);
            }
        }
        Some(true)
    };
    checked().unwrap_or(false)
}

fn value_matches(types: &Types<'_>, id: u32, want: Value) -> Option<bool> {
    Some(match want {
        Value::Void => id == 0,
        Value::AnyInt => kind(types.resolve(id)?)? == BTF_KIND_INT,
        Value::Int(shape) => int_matches(types.resolve(id)?, shape)?,
        Value::IntPointer(shape) => int_matches(types.pointee(id)?, shape)?,
        Value::StructPointer(name) => types.is_struct_pointer(id, name.as_bytes()),
        Value::StructDoublePointer(name) => {
            let outer = types.resolve(id)?;
            kind(outer)? == BTF_KIND_PTR
                && types.is_struct_pointer(word(outer, 8)?, name.as_bytes())
        }
    })
}

fn int_matches(node: &[u8], shape: IntShape) -> Option<bool> {
    Some(
        kind(node)? == BTF_KIND_INT
            && word(node, 8)? == shape.bytes
            && word(node, 12)? == shape.data,
    )
}
