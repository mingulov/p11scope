//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Probe-manifest schema v5. Offsets are ELF object-file byte offsets —
//! aya 0.14 `UProbeAttachLocation::AbsoluteOffset` semantics, pinned in
//! docs/notes/aya-offset-semantics.md. Evidence (NULL entries, vendor
//! interfaces, non-file-backed pointers, acquisition failures) is recorded,
//! never dropped.

use crate::identity::ObjectIdentity;
use serde::{Deserialize, Serialize};

pub const SCHEMA: &str = "p11scope-manifest/6";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    /// The dlopen target as given on the command line.
    pub module_path: String,
    /// Every distinct object file some pointer resolved into. Identity is
    /// per object: a table entry may legally live outside the module .so.
    pub objects: Vec<ObjectRecord>,
    /// Complete file-backed executable mapping closure after acquisition.
    /// Device/inode are pass-local stabilization facts; whole-file identity
    /// is the path-independent evidence used by later provenance comparison.
    pub provenance_objects: Vec<ProvenanceObject>,
    /// Outcome of the C_GetInterfaceList enumeration as a whole (the
    /// legacy surface records its own acquisition inside its record).
    pub interface_list: Acquisition,
    pub surfaces: Vec<SurfaceRecord>,
    /// Present-but-undecoded evidence; never walked.
    pub vendor_interfaces: Vec<VendorInterface>,
    /// ≥2 distinct logical names resolving to one {object, file_offset}.
    pub alias_groups: Vec<AliasGroup>,
    /// Bounded, caller-dependent C_GetInterface selection evidence. This is
    /// deliberately separate from the caller-independent inventory above.
    pub selection_evidence: SelectionEvidence,
    /// Table getters named by location only (additive in schema 5): the
    /// observer hooks each getter's return and reads the table it hands
    /// out at run time, instead of trusting a walked table here. A
    /// manifest may carry getters alone (no surfaces) for a provider no
    /// helper can load, such as one statically linked into a program
    /// without dynamic exports. Absent in manifests that name none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub getters: Vec<GetterRecord>,
}

/// One table getter the manifest locates: a standard getter name
/// (`C_GetFunctionList`, `C_GetInterfaceList` or `C_GetInterface`) and
/// where its code lives, resolved inside the `module_path` object (the
/// observer refuses a getter located in any other listed object).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetterRecord {
    pub name: String,
    pub resolution: Resolution,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionEvidence {
    pub acquisition: SelectionAcquisition,
    pub queries: Vec<SelectionQuery>,
    pub tables: Vec<SelectionTable>,
    pub selection_truncated: bool,
}

impl Default for SelectionEvidence {
    fn default() -> Self {
        Self {
            acquisition: SelectionAcquisition::ExportAbsent,
            queries: Vec::new(),
            tables: Vec::new(),
            selection_truncated: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionAcquisition {
    ExportAbsent,
    ExportOutsideModule,
    Queried,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionNameClass {
    Null,
    ExactStandard,
    Other,
    Unreadable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionVersionClass {
    Null,
    Unreadable,
    V2_40,
    V3_0,
    V3_1,
    V3_2,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionAuthority {
    Inventory,
    SelectionCountOnly,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionFailure {
    NullOutput,
    UnreadableInterface,
    UnreadableName,
    UnreadableVersion,
    UnreadableTable,
    OutsideProvider,
    UnresolvedFunction,
    ProviderChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionRequest {
    pub name: SelectionNameClass,
    pub version: SelectionVersionClass,
    pub flags: u64,
}

pub type SelectionResult = SelectionRequest;

// What one selection query asks and what counts as agreement with the
// inventory: the discovery helper writes it, the manifest check and the
// capture read it.

impl SelectionNameClass {
    /// Whether a name was there to compare.
    pub fn is_readable(self) -> bool {
        !matches!(self, Self::Null | Self::Unreadable)
    }

    /// The class of an inventory surface's name.
    pub fn of_source(source: &SurfaceSource) -> Self {
        let SurfaceSource::Interface {
            raw_name_hex,
            name_error,
            ..
        } = source
        else {
            return Self::Null;
        };
        if name_error.is_some() {
            Self::Unreadable
        } else if raw_name_hex.as_deref() == Some("504b4353203131") {
            Self::ExactStandard
        } else if raw_name_hex.is_some() {
            Self::Other
        } else {
            Self::Null
        }
    }
}

impl SelectionVersionClass {
    /// The class of a version that was read.
    pub fn of(major: u8, minor: u8) -> Self {
        match (major, minor) {
            (2, 40) => Self::V2_40,
            (3, 0) => Self::V3_0,
            (3, 1) => Self::V3_1,
            (3, 2) => Self::V3_2,
            _ => Self::Other,
        }
    }

    /// Whether a version was there to compare.
    pub fn is_readable(self) -> bool {
        !matches!(self, Self::Null | Self::Unreadable)
    }

    /// The class of an inventory surface's version.
    pub fn of_surface(surface: &SurfaceRecord) -> Self {
        match surface.version {
            Some(version) => Self::of(version.major, version.minor),
            None if matches!(surface.walk, WalkOutcome::Unreadable { .. }) => Self::Unreadable,
            None => Self::Null,
        }
    }
}

impl SelectionRequest {
    /// The request of one of the fixed queries, `None` for no such selector.
    pub fn fixed(selector: u8, flags: u64) -> Option<Self> {
        let (name, version) = match selector {
            0 => (SelectionNameClass::Null, SelectionVersionClass::Null),
            1 => (
                SelectionNameClass::ExactStandard,
                SelectionVersionClass::Null,
            ),
            2 => (
                SelectionNameClass::ExactStandard,
                SelectionVersionClass::V3_0,
            ),
            3 => (
                SelectionNameClass::ExactStandard,
                SelectionVersionClass::V3_1,
            ),
            4 => (
                SelectionNameClass::ExactStandard,
                SelectionVersionClass::V3_2,
            ),
            _ => return None,
        };
        Some(Self {
            name,
            version,
            flags,
        })
    }

    /// Whether a returned interface has both a name and a version.
    pub fn is_readable(&self) -> bool {
        self.name.is_readable() && self.version.is_readable()
    }

    pub fn name_agrees(&self, surface: &SurfaceRecord) -> bool {
        matches!(surface.source, SurfaceSource::Interface { .. })
            && self.name.is_readable()
            && self.name == SelectionNameClass::of_source(&surface.source)
    }

    pub fn version_agrees(&self, surface: &SurfaceRecord) -> bool {
        self.version.is_readable() && self.version == SelectionVersionClass::of_surface(surface)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionQuery {
    pub selector: u8,
    pub request: SelectionRequest,
    pub rv: u64,
    pub result: Option<SelectionResult>,
    pub inventory_matches: Vec<SelectionInventoryMatch>,
    pub selection_table: Option<u8>,
    pub authority: SelectionAuthority,
    pub helper_failure: Option<SelectionFailure>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionInventoryMatch {
    pub surface: usize,
    pub name_agrees: bool,
    pub version_agrees: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionTable {
    pub id: u8,
    pub version: Version,
    pub walk: WalkOutcome,
    pub functions: Vec<FunctionRecord>,
    pub semantic_authorized: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObjectRecord {
    pub id: u32,
    pub path: String,
    pub identity: ObjectIdentity,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceObject {
    pub path: String,
    pub device_major: u64,
    pub device_minor: u64,
    pub inode: u64,
    pub identity: ObjectIdentity,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurfaceRecord {
    pub source: SurfaceSource,
    pub acquisition: Acquisition,
    /// Reported CK_VERSION of this surface's function list, if any.
    pub version: Option<Version>,
    pub walk: WalkOutcome,
    pub functions: Vec<FunctionRecord>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SurfaceSource {
    /// The legacy table from C_GetFunctionList.
    LegacyFunctionList,
    /// Places that the symbols of a file give, not a table that the library
    /// hands out: standard names in any order, a name once for each of its
    /// places (the exported function and the one in a table can differ, and a
    /// program can call either).
    Symbols,
    /// One standard or independently corroborated C_GetInterfaceList entry.
    Interface {
        index: usize,
        raw_name_hex: Option<String>,
        name_lossy: Option<String>,
        name_error: Option<String>,
        flags: u64,
        classification: InterfaceClassification,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceClassification {
    ExactStandard,
    CorroboratedStandardPrefix,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Acquisition {
    Ok,
    /// Symbol not exported — the only proven fact; no generation inference.
    Absent,
    /// Export present, zero interfaces reported.
    Empty,
    Error {
        detail: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub major: u8,
    pub minor: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WalkOutcome {
    /// Every field table for the reported version was walked.
    Full,
    /// 3.x minor > 2: walked tables are a safe prefix; excess exists.
    KnownPrefix,
    /// tables_for refused the layout; nothing walked.
    Refused,
    /// Surface present but unwalkable (NULL function list, failed acquisition).
    NotWalked,
    /// The selected table or its version could not be read safely.
    Unreadable { detail: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FunctionRecord {
    pub name: String,
    pub resolution: Resolution,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Resolution {
    Resolved {
        object: u32,
        file_offset: u64,
    },
    NullPointer,
    /// Pointer lands in an anonymous mapping — evidence gap, not an entry.
    NonFileBacked,
    /// Pointer inside no mapping at all — evidence gap.
    Unmapped,
    /// Pointer is file-backed but its mapping cannot become a safe attach target.
    UnusableFile {
        reason: String,
        path_hex: String,
    },
    /// The manifest knows no place for this name (surface from symbols only):
    /// no gap when the function is hooked through something else.
    NoSymbol,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VendorInterface {
    pub index: usize,
    /// Lossless raw bytes of pInterfaceName; None when the pointer was NULL.
    pub raw_name_hex: Option<String>,
    pub name_lossy: Option<String>,
    /// NULL, unreadable, or overlong name evidence.
    pub name_error: Option<String>,
    pub version: Option<Version>,
    /// Why the leading version was unavailable despite a non-NULL list.
    pub version_error: Option<String>,
    pub flags: u64,
    pub func_list_null: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AliasGroup {
    pub object: u32,
    pub file_offset: u64,
    /// Every (surface, name) resolving here — includes same-name
    /// corroborations once the group qualifies (≥2 distinct names).
    pub entries: Vec<AliasEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AliasEntry {
    pub surface: usize,
    pub name: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{IdentityKind, ObjectIdentity};

    #[test]
    fn round_trips_through_json() {
        let m = Manifest {
            schema: SCHEMA.to_string(),
            module_path: "/opt/p11.so".into(),
            objects: vec![ObjectRecord {
                id: 0,
                path: "/opt/p11.so".into(),
                identity: ObjectIdentity {
                    kind: IdentityKind::GnuBuildId,
                    value: Some("aa".into()),
                    sha256: Some("11".repeat(32)),
                    reusable: true,
                    note: None,
                },
            }],
            provenance_objects: vec![ProvenanceObject {
                path: "/opt/p11.so".into(),
                device_major: 8,
                device_minor: 1,
                inode: 42,
                identity: ObjectIdentity {
                    kind: IdentityKind::GnuBuildId,
                    value: Some("aa".into()),
                    sha256: Some("11".repeat(32)),
                    reusable: true,
                    note: None,
                },
            }],
            interface_list: Acquisition::Error {
                detail: "boom".into(),
            },
            surfaces: vec![
                SurfaceRecord {
                    source: SurfaceSource::LegacyFunctionList,
                    acquisition: Acquisition::Ok,
                    version: Some(Version {
                        major: 2,
                        minor: 40,
                    }),
                    walk: WalkOutcome::Full,
                    functions: vec![
                        FunctionRecord {
                            name: "C_Initialize".into(),
                            resolution: Resolution::Resolved {
                                object: 0,
                                file_offset: 0x1000,
                            },
                        },
                        FunctionRecord {
                            name: "C_GetFunctionStatus".into(),
                            resolution: Resolution::NullPointer,
                        },
                    ],
                },
                SurfaceRecord {
                    source: SurfaceSource::Interface {
                        index: 0,
                        raw_name_hex: Some("504b4353203131".into()),
                        name_lossy: Some("PKCS 11".into()),
                        name_error: None,
                        flags: 0,
                        classification: InterfaceClassification::ExactStandard,
                    },
                    acquisition: Acquisition::Ok,
                    version: Some(Version { major: 3, minor: 2 }),
                    walk: WalkOutcome::Full,
                    functions: vec![],
                },
            ],
            vendor_interfaces: vec![VendorInterface {
                index: 1,
                raw_name_hex: Some("41".into()),
                name_lossy: Some("A".into()),
                name_error: None,
                version: None,
                version_error: Some("unreadable version".into()),
                flags: 0,
                func_list_null: false,
            }],
            alias_groups: vec![],
            selection_evidence: SelectionEvidence::default(),
            getters: Vec::new(),
        };
        let json = serde_json::to_string_pretty(&m).unwrap();
        assert!(json.contains("\"schema\": \"p11scope-manifest/6\""));
        assert!(json.contains("\"sha256\": \"1111"));
        assert!(json.contains("\"status\": \"null_pointer\""));
        assert!(json.contains("\"classification\": \"exact_standard\""));
        let back: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn v4_serializes_unreadable_walks_and_unusable_files() {
        let walk = serde_json::to_value(WalkOutcome::Unreadable {
            detail: "short /proc/self/mem read".into(),
        })
        .unwrap();
        assert_eq!(walk["status"], "unreadable");
        assert_eq!(walk["detail"], "short /proc/self/mem read");

        let resolution = serde_json::to_value(Resolution::UnusableFile {
            reason: "deleted mapping".into(),
            path_hex: "2f746d702f78202864656c6574656429".into(),
        })
        .unwrap();
        assert_eq!(resolution["status"], "unusable_file");
        assert_eq!(resolution["reason"], "deleted mapping");
    }
}
