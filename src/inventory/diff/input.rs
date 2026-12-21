//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded, exact-v1 input. Local references are resolved inside each snapshot.

use anyhow::{Context, Result, ensure};
use serde::{
    Serialize, Serializer,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Number, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

#[path = "input/wire.rs"]
mod wire;
pub(in crate::inventory_diff) use wire::*;
#[path = "input/bounded_read.rs"]
mod bounded_read;
pub(crate) use bounded_read::*;
#[path = "input/convert.rs"]
mod convert;
use convert::*;
#[path = "input/parse.rs"]
mod parse;
use parse::*;
