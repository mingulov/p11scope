//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The loaded BPF object and the two views of its maps. The object is
//! private to this file: a map comes out of it only for a [`Key`], and
//! `keys` makes a key only in the map's home. Everybody else gets a
//! [`Shape`] by name, or the [`ReadMap`] an owner hands out.

use std::os::fd::{AsFd as _, AsRawFd as _};

use anyhow::Result;
use aya::maps::{Array, HashMap, Map, MapData, MapError, PerCpuArray, PerCpuHashMap};
use aya::programs::Program;
use aya::{EbpfError, EbpfLoader, Pod};

use super::keys::Key;

/// One loaded BPF object. Its programs are open to all, its maps are not.
pub struct Ebpf {
    object: aya::Ebpf,
}

impl Ebpf {
    pub(crate) fn load(loader: &mut EbpfLoader<'_>, bytes: &[u8]) -> Result<Self, EbpfError> {
        loader.load(bytes).map(|object| Self { object })
    }

    pub fn program(&self, name: &str) -> Option<&Program> {
        self.object.program(name)
    }

    pub fn program_mut(&mut self, name: &str) -> Option<&mut Program> {
        self.object.program_mut(name)
    }

    pub(crate) fn programs(&self) -> impl Iterator<Item = (&str, &Program)> {
        self.object.programs()
    }

    pub(crate) fn map(&self, key: Key) -> Option<&Map> {
        self.object.map(key.name())
    }

    pub(crate) fn map_mut(&mut self, key: Key) -> Option<&mut Map> {
        self.object.map_mut(key.name())
    }

    pub(crate) fn take_map(&mut self, key: Key) -> Option<Map> {
        self.object.take_map(key.name())
    }

    /// What any map looks like, for the steps that work from tables of names.
    pub(crate) fn shape(&self, name: &str) -> Option<Shape<'_>> {
        self.object.map(name).map(Shape)
    }

    pub(crate) fn shapes(&self) -> impl Iterator<Item = (&str, Shape<'_>)> {
        self.object.maps().map(|(name, map)| (name, Shape(map)))
    }

    #[cfg(test)]
    pub(crate) fn map_for_test(&self, name: &str) -> Option<&Map> {
        self.object.map(name)
    }

    #[cfg(test)]
    pub(crate) fn map_mut_for_test(&mut self, name: &str) -> Option<&mut Map> {
        self.object.map_mut(name)
    }

    #[cfg(test)]
    pub(crate) fn maps_for_test(&self) -> impl Iterator<Item = (&str, &Map)> {
        self.object.maps()
    }
}

/// Prepares the identity maps of an object that a qualification example
/// loaded and writes itself, and gives it back.
pub(crate) fn prepare_example_identity(
    object: aya::Ebpf,
    pid: std::num::NonZeroU32,
) -> Result<aya::Ebpf> {
    let mut ebpf = Ebpf { object };
    crate::attach::prepare_unowned_identity(&mut ebpf, pid)?;
    Ok(ebpf.object)
}

/// The kinds of map this program checks for by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Variant {
    Array,
    CgroupArray,
    HashMap,
    HashOfMaps,
    LruHashMap,
    PerCpuArray,
    PerCpuHashMap,
    ProgramArray,
    RingBuf,
    Unsupported,
    Other,
}

/// What a map looks like: its kind, sizes and number. It can be frozen, but
/// not read or written.
#[derive(Clone, Copy)]
pub(crate) struct Shape<'a>(&'a Map);

impl<'a> From<&'a Map> for Shape<'a> {
    fn from(map: &'a Map) -> Self {
        Self(map)
    }
}

/// As the map itself prints, for the messages that refuse one.
impl std::fmt::Debug for Shape<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(out)
    }
}

impl<'a> Shape<'a> {
    fn known(self) -> (Variant, Option<&'a MapData>) {
        match self.0 {
            Map::Array(data) => (Variant::Array, Some(data)),
            Map::CgroupArray(data) => (Variant::CgroupArray, Some(data)),
            Map::HashMap(data) => (Variant::HashMap, Some(data)),
            Map::HashOfMaps(data) => (Variant::HashOfMaps, Some(data)),
            Map::LruHashMap(data) => (Variant::LruHashMap, Some(data)),
            Map::PerCpuArray(data) => (Variant::PerCpuArray, Some(data)),
            Map::PerCpuHashMap(data) => (Variant::PerCpuHashMap, Some(data)),
            Map::ProgramArray(data) => (Variant::ProgramArray, Some(data)),
            Map::RingBuf(data) => (Variant::RingBuf, Some(data)),
            Map::Unsupported(data) => (Variant::Unsupported, Some(data)),
            _ => (Variant::Other, None),
        }
    }

    pub(crate) fn variant(self) -> Variant {
        self.known().0
    }

    fn data(self, name: &str) -> Result<&'a MapData> {
        self.known()
            .1
            .ok_or_else(|| anyhow::anyhow!("unexpected {name} map variant {self:?}"))
    }

    pub(crate) fn metadata(self, name: &str) -> Result<crate::attach::ExactMapMetadata> {
        crate::attach::read_map_metadata(name, self.data(name)?)
    }

    #[cfg(test)]
    pub(crate) fn data_for_test(self) -> &'a MapData {
        self.data("tested").unwrap()
    }

    /// Whether the loader's descriptor may read, write or both, as `O_ACCMODE`.
    pub(crate) fn access_mode(self) -> std::io::Result<libc::c_int> {
        let data = self.known().1.ok_or(std::io::ErrorKind::Unsupported)?;
        crate::attach::image_query::read_fd_access_mode(data.fd().as_fd().as_raw_fd())
    }

    #[cfg(test)]
    pub(crate) fn id(self) -> Result<u32> {
        Ok(self.data("BPF")?.info()?.id())
    }

    pub(crate) fn freeze(self, name: &str) -> Result<()> {
        crate::attach::freeze_map_data(name, self.data(name)?)
    }
}

/// An owned map that its owner lets others read. The typed views it turns
/// into cannot write, and it gives no file descriptor.
#[derive(Clone, Copy)]
pub(crate) struct ReadMap<'a>(&'a Map);

impl<'a> From<&'a Map> for ReadMap<'a> {
    fn from(map: &'a Map) -> Self {
        Self(map)
    }
}

impl<'a> From<ReadMap<'a>> for Shape<'a> {
    fn from(map: ReadMap<'a>) -> Self {
        Self(map.0)
    }
}

macro_rules! readable_as {
    ($($view:ident<$($parameter:ident),+>)*) => {$(
        impl<'a, $($parameter: Pod),+> TryFrom<ReadMap<'a>> for $view<&'a MapData, $($parameter),+> {
            type Error = MapError;

            fn try_from(map: ReadMap<'a>) -> Result<Self, MapError> {
                map.0.try_into()
            }
        }
    )*};
}

readable_as! { Array<V> HashMap<K, V> PerCpuArray<V> PerCpuHashMap<K, V> }
