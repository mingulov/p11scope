// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared ELF target-admission table: one decision for the three strict
//! x86-only gates (snapshot classification, ranged fetch, discovery
//! loader). Each gate renders its own legacy refusal string from the
//! returned kind, so x86 behaviour is byte-identical; the DECISION is
//! shared. The launch sniff stays a deliberately loose plausibility
//! check and is pinned, not wired (see its matrix). AArch64 images
//! are recognised by name but refused until the register port (plan
//! 8.3) lands; 32-bit ARM is refused permanently.

use super::elf::ElfAbi;

/// Build host the observer runs on. Only hosts the workspace builds for
/// exist here; anything else fails closed at compile time in its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostArch {
    X86_64,
    Aarch64,
}

impl HostArch {
    /// The architecture this observer binary was built for.
    pub fn native() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self::X86_64
        }
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        compile_error!("target_abi: unsupported build architecture");
    }
}

/// Parsed image facts the admission decision reads. No words beyond the
/// ELF identification bytes and the machine field are consulted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageFacts {
    /// `EI_CLASS` byte: 1 is 32-bit, 2 is 64-bit.
    pub class: u8,
    /// `e_machine` field, little-endian: 3 is i386, 62 is x86-64,
    /// 40 is 32-bit ARM, 183 is AArch64.
    pub machine: u16,
    /// `EI_DATA == 1`.
    pub little_endian: bool,
}

/// Named admission refusal. Gates render their own legacy strings from
/// the kind; tests pin both the kind and each gate's string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiRefusal {
    /// `EI_CLASS` is neither 1 nor 2.
    WrongClass,
    /// Big-endian image.
    BigEndian,
    /// Recognised class but a machine no gate admits (unknown values,
    /// class/machine mismatches such as 64-bit i386).
    ForeignMachine,
    /// 32-bit ARM image: recognised, never admitted.
    Arm32Image,
    /// AArch64 image: recognised, refused until the 8.3 register port.
    Aarch64Image,
    /// x86 image on an AArch64 build host: cross-observation is refused.
    CrossX86OnArm,
    /// Page size outside 4 KiB / 16 KiB / 64 KiB.
    BadPageSize,
}

/// Admit an ELF image for observation on this host. Image facts are
/// judged first, the page size last; a doubly bad input reports the
/// image kind, never the page kind.
pub fn admit_target(host: HostArch, image: ImageFacts, page: u64) -> Result<ElfAbi, AbiRefusal> {
    if image.class != 1 && image.class != 2 {
        return Err(AbiRefusal::WrongClass);
    }
    if !image.little_endian {
        return Err(AbiRefusal::BigEndian);
    }
    let class64 = image.class == 2;
    // AArch64 and 32-bit ARM are recognised on every host; neither is
    // admitted yet (AArch64 waits for the 8.3 register port).
    if image.machine == 183 && class64 {
        return Err(AbiRefusal::Aarch64Image);
    }
    if image.machine == 40 && !class64 {
        return Err(AbiRefusal::Arm32Image);
    }
    match host {
        HostArch::X86_64 => match (class64, image.machine) {
            (true, 62) => {}
            (false, 3) => {}
            _ => return Err(AbiRefusal::ForeignMachine),
        },
        HostArch::Aarch64 => match (class64, image.machine) {
            (true, 62) | (false, 3) => return Err(AbiRefusal::CrossX86OnArm),
            _ => return Err(AbiRefusal::ForeignMachine),
        },
    }
    admit_page_size(page)?;
    Ok(if class64 { ElfAbi::Lp64 } else { ElfAbi::Ilp32 })
}

/// The running host's page size, via the tree's `sysconf` idiom: the
/// geometry context gates pass when they classify host files.
pub fn host_page_size() -> u64 {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(page).expect("host page size fits u64")
}

/// Admit a page size independently of any image facts: 4 KiB, 16 KiB
/// and 64 KiB pass, everything else is refused.
pub fn admit_page_size(page: u64) -> Result<u64, AbiRefusal> {
    match page {
        4096 | 16384 | 65536 => Ok(page),
        _ => Err(AbiRefusal::BadPageSize),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(class: u8, machine: u16) -> ImageFacts {
        ImageFacts {
            class,
            machine,
            little_endian: true,
        }
    }

    #[test]
    fn native_x86_images_admit() {
        assert_eq!(
            admit_target(HostArch::X86_64, facts(2, 62), 4096),
            Ok(ElfAbi::Lp64)
        );
        assert_eq!(
            admit_target(HostArch::X86_64, facts(1, 3), 4096),
            Ok(ElfAbi::Ilp32)
        );
    }

    #[test]
    fn wrong_class_refuses_on_every_host() {
        for host in [HostArch::X86_64, HostArch::Aarch64] {
            for class in [0, 3, 255] {
                assert_eq!(
                    admit_target(host, facts(class, 62), 4096),
                    Err(AbiRefusal::WrongClass),
                    "host {host:?} class {class}"
                );
            }
        }
    }

    #[test]
    fn big_endian_refuses_before_machine() {
        let image = ImageFacts {
            class: 2,
            machine: 62,
            little_endian: false,
        };
        assert_eq!(
            admit_target(HostArch::X86_64, image, 4096),
            Err(AbiRefusal::BigEndian)
        );
        // A doubly bad image still reports the class kind first.
        let doubly_bad = ImageFacts {
            class: 0,
            machine: 999,
            little_endian: false,
        };
        assert_eq!(
            admit_target(HostArch::X86_64, doubly_bad, 4096),
            Err(AbiRefusal::WrongClass)
        );
    }

    #[test]
    fn foreign_machines_refuse() {
        // Class/machine mismatches and unknown machines share one kind.
        for (class, machine) in [(2, 3), (1, 62), (2, 7), (1, 62), (2, 0), (2, 255), (1, 183)] {
            assert_eq!(
                admit_target(HostArch::X86_64, facts(class, machine), 4096),
                Err(AbiRefusal::ForeignMachine),
                "class {class} machine {machine}"
            );
        }
    }

    #[test]
    fn arm_images_are_recognised_not_admitted() {
        // 64-bit ARM on either host: named refusal until 8.3 flips the
        // AArch64-host cell to admission.
        for host in [HostArch::X86_64, HostArch::Aarch64] {
            assert_eq!(
                admit_target(host, facts(2, 183), 4096),
                Err(AbiRefusal::Aarch64Image),
                "host {host:?}"
            );
            assert_eq!(
                admit_target(host, facts(1, 40), 4096),
                Err(AbiRefusal::Arm32Image),
                "host {host:?}"
            );
        }
    }

    #[test]
    fn x86_images_refuse_on_aarch64_host() {
        assert_eq!(
            admit_target(HostArch::Aarch64, facts(2, 62), 4096),
            Err(AbiRefusal::CrossX86OnArm)
        );
        assert_eq!(
            admit_target(HostArch::Aarch64, facts(1, 3), 4096),
            Err(AbiRefusal::CrossX86OnArm)
        );
    }

    #[test]
    fn page_is_independent_of_word_size() {
        // Every legal page admits under both classes on the x86 host.
        for class in [1, 2] {
            let machine = if class == 2 { 62 } else { 3 };
            for page in [4096, 16384, 65536] {
                assert!(admit_target(HostArch::X86_64, facts(class, machine), page).is_ok());
            }
            // Every illegal page refuses identically under both classes.
            for page in [0, 1, 2048, 8192, 1 << 20] {
                assert_eq!(
                    admit_target(HostArch::X86_64, facts(class, machine), page),
                    Err(AbiRefusal::BadPageSize),
                    "class {class} page {page}"
                );
            }
        }
        // Image facts are judged before the page: a doubly bad input
        // reports the image kind.
        assert_eq!(
            admit_target(HostArch::X86_64, facts(0, 62), 0),
            Err(AbiRefusal::WrongClass)
        );
        assert_eq!(
            admit_target(HostArch::X86_64, facts(2, 999), 0),
            Err(AbiRefusal::ForeignMachine)
        );
    }

    #[test]
    fn native_host_matches_build() {
        #[cfg(target_arch = "x86_64")]
        assert_eq!(HostArch::native(), HostArch::X86_64);
        #[cfg(target_arch = "aarch64")]
        assert_eq!(HostArch::native(), HostArch::Aarch64);
    }

    // Agreement matrix: the shared table plus gates 1 (snapshot
    // classification) and 2 (ranged fetch) over the same seven
    // synthetic inputs. Gates 3 (discovery loader) and 4 (launch
    // sniff) mirror this table in their own crates; see the
    // cross-comments there. Gate 4 is a plausibility sniff with one
    // known-loose cell, documented at its own matrix.

    fn matrix_header(class: u8, machine: u16, little_endian: bool) -> Vec<u8> {
        let wide = class == 2;
        let (ehdr, phentsize) = if wide { (64, 56) } else { (52, 32) };
        let mut bytes = vec![0u8; ehdr + phentsize];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = class;
        bytes[5] = u8::from(!little_endian) + 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        if wide {
            bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
            bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
            bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
            bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        } else {
            bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
            bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
            bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
            bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
        }
        bytes
    }

    fn matrix_fetch(bytes: &[u8]) -> Result<bool, String> {
        use std::os::unix::fs::FileExt as _;
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("p11scope-admit-matrix-{}-{id}", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let out = crate::ranged::fetch_ranged_elf(&file, |f, buf, off| f.read_at(buf, off))
            .map(|ranged| ranged.class64);
        std::fs::remove_file(&path).ok();
        out
    }

    #[test]
    fn agreement_matrix_table_and_gates_one_and_two() {
        struct Row {
            name: &'static str,
            class: u8,
            machine: u16,
            little_endian: bool,
            // Expected table verdict on the x86-64 host.
            table: Result<ElfAbi, AbiRefusal>,
            // Gate 1 either admits with this ABI or refuses with a
            // message that starts with this prefix.
            gate1: Result<ElfAbi, &'static str>,
            // Gate 2 admits (with this class64) or refuses with this
            // exact message.
            gate2: Result<bool, &'static str>,
        }
        let rows = [
            Row {
                name: "x86-64",
                class: 2,
                machine: 62,
                little_endian: true,
                table: Ok(ElfAbi::Lp64),
                gate1: Ok(ElfAbi::Lp64),
                gate2: Ok(true),
            },
            Row {
                name: "i386",
                class: 1,
                machine: 3,
                little_endian: true,
                table: Ok(ElfAbi::Ilp32),
                gate1: Ok(ElfAbi::Ilp32),
                gate2: Ok(false),
            },
            Row {
                name: "aarch64",
                class: 2,
                machine: 183,
                little_endian: true,
                table: Err(AbiRefusal::Aarch64Image),
                gate1: Err(
                    "not a conventional x86 Linux ELF object (class 64, architecture Aarch64)",
                ),
                gate2: Err("not a conventional x86 Linux ELF object (class 64, machine 183)"),
            },
            Row {
                name: "arm32",
                class: 1,
                machine: 40,
                little_endian: true,
                table: Err(AbiRefusal::Arm32Image),
                gate1: Err("not a conventional x86 Linux ELF object (class 32, architecture Arm)"),
                gate2: Err("not a conventional x86 Linux ELF object (class 32, machine 40)"),
            },
            Row {
                name: "big-endian",
                class: 2,
                machine: 62,
                little_endian: false,
                table: Err(AbiRefusal::BigEndian),
                gate1: Err("not a little-endian ELF object"),
                gate2: Err("not a little-endian ELF object"),
            },
            Row {
                name: "bad class",
                class: 3,
                machine: 62,
                little_endian: true,
                table: Err(AbiRefusal::WrongClass),
                gate1: Err("not parseable as an ELF object"),
                gate2: Err("not a 32- or 64-bit ELF object"),
            },
            Row {
                name: "class/machine mismatch",
                class: 2,
                machine: 3,
                little_endian: true,
                table: Err(AbiRefusal::ForeignMachine),
                gate1: Err("not a conventional x86 Linux ELF object (class 64, architecture I386)"),
                gate2: Err("not a conventional x86 Linux ELF object (class 64, machine 3)"),
            },
        ];
        // The table verdicts above use an explicit x86-64 host, so they
        // hold everywhere. The gates use the native host: on AArch64
        // the two x86 rows refuse as cross-observation while every
        // other row is identical on both hosts.
        let aarch64_host = cfg!(target_arch = "aarch64");
        for row in rows {
            let bytes = matrix_header(row.class, row.machine, row.little_endian);
            let image = ImageFacts {
                class: row.class,
                machine: row.machine,
                little_endian: row.little_endian,
            };
            assert_eq!(
                admit_target(HostArch::X86_64, image, 4096),
                row.table,
                "table row {}",
                row.name
            );
            let gate1 = match (aarch64_host, row.name) {
                (true, "x86-64") => {
                    Err("not a conventional x86 Linux ELF object (class 64, architecture X86_64)")
                }
                (true, "i386") => {
                    Err("not a conventional x86 Linux ELF object (class 32, architecture I386)")
                }
                _ => row.gate1,
            };
            let gate2 = match (aarch64_host, row.name) {
                (true, "x86-64") => {
                    Err("not a conventional x86 Linux ELF object (class 64, machine 62)")
                }
                (true, "i386") => {
                    Err("not a conventional x86 Linux ELF object (class 32, machine 3)")
                }
                _ => row.gate2,
            };
            match (crate::elf_snapshot::classified_object(&bytes), gate1) {
                (Ok((_, abi)), Ok(want)) => assert_eq!(abi, want, "gate1 row {}", row.name),
                (Err(have), Err(prefix)) => assert!(
                    have.starts_with(prefix),
                    "gate1 row {}: {have:?} lacks prefix {prefix:?}",
                    row.name
                ),
                (have, want) => panic!(
                    "gate1 row {}: verdict {have:?} disagrees with {want:?}",
                    row.name
                ),
            }
            match (matrix_fetch(&bytes), gate2) {
                (Ok(have), Ok(want)) => assert_eq!(have, want, "gate2 row {}", row.name),
                (Err(have), Err(want)) => assert_eq!(have, want, "gate2 row {}", row.name),
                (have, want) => panic!(
                    "gate2 row {}: verdict {have:?} disagrees with {want:?}",
                    row.name
                ),
            }
        }
    }
}
