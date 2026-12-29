//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The retained executable's bounded interpreter read: a conventional
//! x86 ELF check plus one absolute `PT_INTERP` path, all through
//! bounded positional reads against the caller-known file size.

use crate::processor::admitted_abi;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::FileExt as _;
use std::path::PathBuf;

use crate::ElfAbi;
use object::elf;

const MAX_PROGRAM_HEADER_TABLE_BYTES: usize = 64 * 1024;
use crate::MAX_INTERPRETER_BYTES;

/// The path in the bytes of one `PT_INTERP` segment.
pub(crate) fn interpreter_path(bytes: &[u8]) -> Result<&[u8], String> {
    let Some(path) = bytes.strip_suffix(&[0]) else {
        return Err("PT_INTERP is not terminated by one trailing NUL".to_string());
    };
    if path.is_empty() || path.contains(&0) {
        return Err("PT_INTERP contains an empty path or embedded NUL".to_string());
    }
    Ok(path)
}

fn read_exact_at(file: &std::fs::File, bytes: &mut [u8], offset: u64) -> Result<(), String> {
    let mut done = 0usize;
    while done < bytes.len() {
        let at = offset
            .checked_add(done as u64)
            .ok_or_else(|| "bounded ELF read offset overflowed".to_string())?;
        let read = file
            .read_at(&mut bytes[done..], at)
            .map_err(|error| format!("bounded ELF pread failed: {error}"))?;
        if read == 0 {
            return Err("bounded ELF pread ended before the requested bytes".to_string());
        }
        done += read;
    }
    Ok(())
}

/// The retained executable's interpreter: `(path, abi)` for a direct
/// conventional x86 ELF with one same-ABI absolute `PT_INTERP`, `(None,
/// abi)` for a statically linked one. `size` is the caller-known file
/// size every span is bounded against; every read is positional and
/// bounded, so a hostile or truncated file refuses with a named error
/// instead of over-reading.
pub fn read_bounded_interpreter(
    file: &std::fs::File,
    size: u64,
) -> Result<(Option<PathBuf>, ElfAbi), String> {
    let (interpreter, abi) = read_named_interpreter(file, size)?;
    if interpreter.as_ref().is_some_and(|path| path.is_relative()) {
        return Err("PT_INTERP is not one nonempty absolute path".to_string());
    }
    Ok((interpreter, abi))
}

/// The path as the file names it, also a relative one.
fn read_named_interpreter(
    file: &std::fs::File,
    size: u64,
) -> Result<(Option<PathBuf>, ElfAbi), String> {
    let mut ident = [0u8; 16];
    read_exact_at(file, &mut ident, 0)?;
    let (abi, header_bytes, program_bytes) = match ident[4] {
        1 => (ElfAbi::Ilp32, 52, 32),
        2 => (ElfAbi::Lp64, 64, 56),
        _ => return Err("retained executable has an unsupported ELF class".to_string()),
    };
    let mut header = vec![0u8; header_bytes];
    read_exact_at(file, &mut header, 0)?;
    if &header[..4] != b"\x7fELF"
        || header[5] != 1
        || header[6] != 1
        || !matches!(le_u16(&header[16..18]), 2 | 3)
        || admitted_abi(abi == ElfAbi::Lp64, le_u16(&header[18..20])) != Some(abi)
        || le_u32(&header[20..24]) != 1
    {
        return Err("retained executable is not a supported conventional x86 ELF".to_string());
    }
    let (table_offset, ehsize_at, phentsize_at, phnum_at) = match abi {
        ElfAbi::Lp64 => (le_u64(&header[32..40]), 52, 54, 56),
        ElfAbi::Ilp32 => (u64::from(le_u32(&header[28..32])), 40, 42, 44),
    };
    if le_u16(&header[ehsize_at..ehsize_at + 2]) as usize != header_bytes
        || le_u16(&header[phentsize_at..phentsize_at + 2]) as usize != program_bytes
    {
        return Err("retained executable has a noncanonical program-header layout".to_string());
    }
    let count = le_u16(&header[phnum_at..phnum_at + 2]);
    if count == 0 || count == 0xffff {
        return Err("retained executable has no bounded ordinary program-header table".to_string());
    }
    let table_len = usize::from(count)
        .checked_mul(program_bytes)
        .filter(|length| *length <= MAX_PROGRAM_HEADER_TABLE_BYTES)
        .ok_or_else(|| "retained executable program-header table is too large".to_string())?;
    table_offset
        .checked_add(table_len as u64)
        .filter(|end| *end <= size)
        .ok_or_else(|| "retained executable program-header table is out of bounds".to_string())?;
    let mut table = vec![0u8; table_len];
    read_exact_at(file, &mut table, table_offset)?;

    let mut interpreter = None;
    for program in table.chunks_exact(program_bytes) {
        if le_u32(&program[..4]) != 3 {
            continue;
        }
        if interpreter.is_some() {
            return Err("retained executable has more than one PT_INTERP".to_string());
        }
        let (offset, length) = match abi {
            ElfAbi::Lp64 => (
                le_u64(&program[8..16]),
                le_u64(&program[32..40])
                    .try_into()
                    .map_err(|_| "PT_INTERP length does not fit usize".to_string())?,
            ),
            ElfAbi::Ilp32 => (
                u64::from(le_u32(&program[4..8])),
                le_u32(&program[16..20]) as usize,
            ),
        };
        if !(2..=MAX_INTERPRETER_BYTES).contains(&length) {
            return Err("PT_INTERP length is outside the bounded range".to_string());
        }
        offset
            .checked_add(length as u64)
            .filter(|end| *end <= size)
            .ok_or_else(|| "PT_INTERP range is out of bounds".to_string())?;
        let mut bytes = vec![0u8; length];
        read_exact_at(file, &mut bytes, offset)?;
        let path = interpreter_path(&bytes)?;
        interpreter = Some(PathBuf::from(std::ffi::OsStr::from_bytes(path)));
    }
    Ok((interpreter, abi))
}

/// Whether the file is a program: linked for one fixed address, or a
/// position-independent file that names its own loader. Some libraries name a
/// loader too, because they can be started to print a text (glibc's
/// `libc.so.6`, `libcap.so.2`): they have a library name and lack the linker's
/// mark for programs. A file whose dynamic array cannot be read stays a
/// program, the answer that lets less through.
pub fn is_program_file(file: &std::fs::File) -> Result<bool, String> {
    let size = file.metadata().map_err(|error| error.to_string())?.len();
    let mut kind = [0u8; 2];
    read_exact_at(file, &mut kind, 16)?;
    if le_u16(&kind) == 2 {
        return Ok(true);
    }
    if read_named_interpreter(file, size)?.0.is_none() {
        return Ok(false);
    }
    let Ok(tags) = crate::loader_filled::dynamic_tags(file) else {
        return Ok(true);
    };
    let marked = tags
        .get(&(elf::DT_FLAGS_1 as u64))
        .is_some_and(|flags| flags & u64::from(elf::DF_1_PIE) != 0);
    Ok(marked || !tags.contains_key(&(elf::DT_SONAME as u64)))
}

/// Whether words of the file's code segment can be addresses: the file is
/// linked for one fixed address, or its loader writes into code (text
/// relocations). A linker that puts constants beside the code (older ones,
/// `-z noseparate-code`, the default on aarch64) leaves tables of such files
/// there. In any other file a word with an address is relocated, so it lies in
/// writable data.
pub fn code_may_hold_addresses(file: &std::fs::File) -> bool {
    let mut kind = [0u8; 2];
    if read_exact_at(file, &mut kind, 16).is_ok() && le_u16(&kind) == elf::ET_EXEC {
        return true;
    }
    crate::loader_filled::dynamic_tags(file).is_ok_and(|tags| {
        let flags = tags.get(&(elf::DT_FLAGS as u64)).copied().unwrap_or(0);
        tags.contains_key(&(elf::DT_TEXTREL as u64)) || flags & u64::from(elf::DF_TEXTREL) != 0
    })
}

/// Little-endian fields of exactly-sized slices.
fn le_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes(bytes.try_into().expect("a two-byte ELF field"))
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("a four-byte ELF field"))
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("an eight-byte ELF field"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture;

    fn read(bytes: &[u8], size: Option<u64>) -> Result<(Option<PathBuf>, ElfAbi), String> {
        let dir = fixture::unique_dir("interp");
        let path = fixture::write_file(&dir, "case", bytes);
        let file = std::fs::File::open(&path).unwrap();
        let outcome = read_bounded_interpreter(&file, size.unwrap_or(bytes.len() as u64));
        let _ = std::fs::remove_dir_all(&dir);
        outcome
    }

    #[test]
    fn reads_the_absolute_interp_path_and_abi() {
        let file = fixture::interp_fixture(b"/lib64/ld-linux-x86-64.so.2\0");
        let (interp, abi) = read(&file, None).unwrap();
        assert_eq!(interp, Some(PathBuf::from("/lib64/ld-linux-x86-64.so.2")));
        assert_eq!(abi, ElfAbi::Lp64);
        let file = fixture::interp32_fixture(b"/lib/ld-linux.so.2\0");
        let (interp, abi) = read(&file, None).unwrap();
        assert_eq!(interp, Some(PathBuf::from("/lib/ld-linux.so.2")));
        assert_eq!(abi, ElfAbi::Ilp32);
        // Statically linked: no INTERP is None, not an error.
        let mut file = fixture::interp_fixture(b"/lib64/ld-linux-x86-64.so.2\0");
        fixture::put_u32(&mut file, 120, 1); // retag INTERP as LOAD
        let (interp, abi) = read(&file, None).unwrap();
        assert_eq!(interp, None);
        assert_eq!(abi, ElfAbi::Lp64);
    }

    #[test]
    fn a_library_that_names_a_loader_is_no_program() {
        const SONAME: (u64, u64) = (elf::DT_SONAME as u64, 1);
        const NOW: (u64, u64) = (elf::DT_FLAGS_1 as u64, elf::DF_1_NOW as u64);
        const PIE: (u64, u64) = (
            elf::DT_FLAGS_1 as u64,
            (elf::DF_1_NOW | elf::DF_1_PIE) as u64,
        );
        let is_program = |kind: u16, dynamic: Option<&[(u64, u64)]>| {
            let mut bytes = fixture::interp_fixture(b"/lib64/ld-linux-x86-64.so.2\0");
            fixture::put_u16(&mut bytes, 16, kind);
            if let Some(entries) = dynamic {
                fixture::put_u16(&mut bytes, 56, 3);
                fixture::put_u32(&mut bytes, 176, elf::PT_DYNAMIC);
                fixture::put_u64(&mut bytes, 184, 0x300);
                fixture::put_u64(&mut bytes, 208, entries.len() as u64 * 16);
                for (index, (tag, value)) in entries.iter().take(16).enumerate() {
                    fixture::put_u64(&mut bytes, 0x300 + index * 16, *tag);
                    fixture::put_u64(&mut bytes, 0x308 + index * 16, *value);
                }
            }
            let dir = fixture::unique_dir("program");
            let path = fixture::write_file(&dir, "case", &bytes);
            let answer = is_program_file(&std::fs::File::open(&path).unwrap());
            let _ = std::fs::remove_dir_all(&dir);
            answer.unwrap()
        };
        // libc.so.6 and libcap.so.2 look like this.
        assert!(!is_program(3, Some(&[SONAME, NOW])));
        assert!(!is_program(3, Some(&[SONAME])));
        // The linker's mark for a program decides, also beside a library name.
        assert!(is_program(3, Some(&[PIE])));
        assert!(is_program(3, Some(&[SONAME, PIE])));
        // Older linkers set no mark: then only a library name tells.
        assert!(is_program(3, Some(&[NOW])));
        assert!(is_program(3, None));
        // More entries than the file has bytes for cannot be read.
        assert!(is_program(3, Some(&[SONAME; 17])));
        // A file for one fixed address is a program whatever it is called.
        assert!(is_program(2, Some(&[SONAME])));
    }

    #[test]
    fn structural_gates_refuse_with_named_errors() {
        let good = fixture::interp_fixture(b"/lib64/ld-linux-x86-64.so.2\0");
        let mut bad_class = good.clone();
        bad_class[4] = 3;
        let mut bad_magic = good.clone();
        bad_magic[0] = 0;
        let mut big_endian = good.clone();
        big_endian[5] = 2;
        let mut bad_version = good.clone();
        bad_version[6] = 2;
        let mut bad_type = good.clone();
        fixture::put_u16(&mut bad_type, 16, 1); // ET_REL
        let mut bad_machine = good.clone();
        fixture::put_u16(&mut bad_machine, 18, 3); // EM_386 on a 64-bit header
        let mut bad_ehsize = good.clone();
        fixture::put_u16(&mut bad_ehsize, 52, 65);
        let mut bad_phentsize = good.clone();
        fixture::put_u16(&mut bad_phentsize, 54, 57);
        let mut no_table = good.clone();
        fixture::put_u16(&mut no_table, 56, 0);
        let mut xnum = good.clone();
        fixture::put_u16(&mut xnum, 56, 0xffff);
        let mut too_big = good.clone();
        fixture::put_u16(&mut too_big, 56, 2000); // 2000 * 56 > 64 KiB
        let cases: Vec<(&str, Vec<u8>, String)> = vec![
            (
                "bad-class",
                bad_class,
                "retained executable has an unsupported ELF class".to_string(),
            ),
            (
                "bad-magic",
                bad_magic,
                "retained executable is not a supported conventional x86 ELF".to_string(),
            ),
            (
                "big-endian",
                big_endian,
                "retained executable is not a supported conventional x86 ELF".to_string(),
            ),
            (
                "bad-version",
                bad_version,
                "retained executable is not a supported conventional x86 ELF".to_string(),
            ),
            (
                "bad-type",
                bad_type,
                "retained executable is not a supported conventional x86 ELF".to_string(),
            ),
            (
                "bad-machine",
                bad_machine,
                "retained executable is not a supported conventional x86 ELF".to_string(),
            ),
            (
                "bad-ehsize",
                bad_ehsize,
                "retained executable has a noncanonical program-header layout".to_string(),
            ),
            (
                "bad-phentsize",
                bad_phentsize,
                "retained executable has a noncanonical program-header layout".to_string(),
            ),
            (
                "no-table",
                no_table,
                "retained executable has no bounded ordinary program-header table".to_string(),
            ),
            (
                "xnum",
                xnum,
                "retained executable has no bounded ordinary program-header table".to_string(),
            ),
            (
                "too-big",
                too_big,
                "retained executable program-header table is too large".to_string(),
            ),
        ];
        for (case, bytes, expected) in cases {
            assert_eq!(read(&bytes, None).unwrap_err(), expected, "{case}");
        }
        // ET_DYN is accepted like ET_EXEC.
        let mut dynfile = good.clone();
        fixture::put_u16(&mut dynfile, 16, 3);
        assert!(read(&dynfile, None).is_ok());
    }

    #[test]
    fn interp_length_window_is_2_to_4096() {
        // Length 1 (bare NUL) is outside the window.
        let file = fixture::interp_fixture(b"\0");
        assert_eq!(
            read(&file, None).unwrap_err(),
            "PT_INTERP length is outside the bounded range".to_string()
        );
        // Length 2 ("/" + NUL) is the smallest accepted path.
        let file = fixture::interp_fixture(b"/\0");
        assert_eq!(read(&file, None).unwrap().0, Some(PathBuf::from("/")));
        // Length 4096 accepted, 4097 refused.
        let mut path4096 = vec![b'/'; 4095];
        path4096[0] = b'/';
        path4096.push(0);
        assert_eq!(path4096.len(), 4096);
        let file = fixture::interp_fixture(&path4096);
        assert!(read(&file, None).is_ok());
        let mut path4097 = vec![b'a'; 4096];
        path4097[0] = b'/';
        path4097.push(0);
        let file = fixture::interp_fixture(&path4097);
        assert_eq!(
            read(&file, None).unwrap_err(),
            "PT_INTERP length is outside the bounded range".to_string()
        );
    }

    #[test]
    fn interp_path_must_be_absolute_terminated_and_flat() {
        let good = b"/lib64/ld-linux-x86-64.so.2\0".to_vec();
        let unterminated = b"/lib64/ld-linux-x86-64.so.2".to_vec();
        let empty = b"\0".to_vec();
        let relative = b"lib/ld.so\0".to_vec();
        let mut embedded = b"/lib\0/ld.so\0".to_vec();
        assert_eq!(
            read(&fixture::interp_fixture(&unterminated), None).unwrap_err(),
            "PT_INTERP is not terminated by one trailing NUL".to_string()
        );
        // A relative path and a NUL inside the path are refused by name.
        assert_eq!(
            read(&fixture::interp_fixture(&empty), None).unwrap_err(),
            "PT_INTERP length is outside the bounded range".to_string(),
            "length 1 never reaches the path check"
        );
        assert_eq!(
            read(&fixture::interp_fixture(&relative), None).unwrap_err(),
            "PT_INTERP is not one nonempty absolute path".to_string()
        );
        assert_eq!(
            read(&fixture::interp_fixture(&embedded), None).unwrap_err(),
            "PT_INTERP contains an empty path or embedded NUL".to_string()
        );
        assert!(read(&fixture::interp_fixture(&good), None).is_ok());
        embedded[0] = b'x';
        assert_eq!(
            read(&fixture::interp_fixture(&embedded), None).unwrap_err(),
            "PT_INTERP contains an empty path or embedded NUL".to_string()
        );
    }

    #[test]
    fn program_table_cap_is_64kib() {
        // 1,170 entries (65,520 bytes) admit; the table read needs the
        // bytes present.
        let mut file = vec![0u8; 64 + 1170 * 56];
        file[0..4].copy_from_slice(b"\x7fELF");
        file[4] = 2;
        file[5] = 1;
        file[6] = 1;
        fixture::put_u16(&mut file, 16, 2);
        fixture::put_u16(&mut file, 18, 62);
        fixture::put_u32(&mut file, 20, 1);
        fixture::put_u64(&mut file, 32, 64);
        fixture::put_u16(&mut file, 52, 64);
        fixture::put_u16(&mut file, 54, 56);
        fixture::put_u16(&mut file, 56, 1170);
        let (interp, abi) = read(&file, None).unwrap();
        assert_eq!(interp, None, "null table names no interpreter");
        assert_eq!(abi, ElfAbi::Lp64);
    }

    #[test]
    fn table_end_at_size_admits() {
        // A table ending exactly at the known size is in bounds.
        let mut file = vec![0u8; 64 + 2 * 56];
        file[0..4].copy_from_slice(b"\x7fELF");
        file[4] = 2;
        file[5] = 1;
        file[6] = 1;
        fixture::put_u16(&mut file, 16, 2);
        fixture::put_u16(&mut file, 18, 62);
        fixture::put_u32(&mut file, 20, 1);
        fixture::put_u64(&mut file, 32, 64);
        fixture::put_u16(&mut file, 52, 64);
        fixture::put_u16(&mut file, 54, 56);
        fixture::put_u16(&mut file, 56, 2);
        let (interp, _) = read(&file, Some(64 + 2 * 56)).unwrap();
        assert_eq!(interp, None);
    }

    #[test]
    fn interp_end_at_size_admits() {
        // An interpreter ending exactly at the known size is in bounds.
        let bytes = fixture::interp_fixture(b"/lib64/ld-linux-x86-64.so.2\0");
        let (interp, _) = read(&bytes, Some(0x200 + 28)).unwrap();
        assert_eq!(interp, Some(PathBuf::from("/lib64/ld-linux-x86-64.so.2")));
    }

    #[test]
    fn two_interps_and_out_of_bounds_spans_refuse() {
        // A second INTERP program header.
        let mut file = fixture::interp_fixture(b"/lib64/ld-linux-x86-64.so.2\0");
        fixture::put_u16(&mut file, 56, 3);
        let interp = file[120..176].to_vec();
        file[176..232].copy_from_slice(&interp);
        assert_eq!(
            read(&file, None).unwrap_err(),
            "retained executable has more than one PT_INTERP".to_string()
        );
        // Table past the known size.
        let file = fixture::interp_fixture(b"/lib64/ld-linux-x86-64.so.2\0");
        assert_eq!(
            read(&file, Some(100)).unwrap_err(),
            "retained executable program-header table is out of bounds".to_string()
        );
        // INTERP past the known size.
        assert_eq!(
            read(&file, Some(0x200)).unwrap_err(),
            "PT_INTERP range is out of bounds".to_string()
        );
        // Truncated file under an admitting size: the positional read
        // ends early. (With the truncated size the span gate refuses
        // first — see the case above.)
        assert_eq!(
            read(&file[..100], Some(0x400)).unwrap_err(),
            "bounded ELF pread ended before the requested bytes".to_string()
        );
    }

    /// A relative loader path is refused by both readers, and still says that
    /// the file starts as a program does.
    #[test]
    fn a_relative_loader_path_is_taken_by_no_reader() {
        let dir = fixture::unique_dir("relative");
        let open = |name: &str, bytes: &[u8]| {
            std::fs::File::open(fixture::write_file(&dir, name, bytes)).unwrap()
        };
        // Whole files: the snapshot reads the loaded segment too.
        let program = |loader: &[u8]| {
            let mut bytes = fixture::interp_fixture(loader);
            bytes.resize(0x1000, 0);
            // Position independent: only the loader path makes it a program.
            fixture::put_u16(&mut bytes, 16, 3);
            bytes
        };
        let relative = program(b"lib/ld.so\0");
        let file = open("relative", &relative);
        assert!(read_bounded_interpreter(&file, relative.len() as u64).is_err());
        assert_eq!(crate::ElfSnapshot::read(&file).unwrap().interpreter(), None);
        assert_eq!(is_program_file(&file), Ok(true));

        let absolute = open("absolute", &program(b"/lib/ld.so\0"));
        let snapshot = crate::ElfSnapshot::read(&absolute).unwrap();
        assert_eq!(snapshot.interpreter(), Some(&b"/lib/ld.so"[..]));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
