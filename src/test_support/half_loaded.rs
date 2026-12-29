//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A process caught while the program loader works on a provider. It maps a
//! real provider file the way the loader does and fills it in only when
//! told. Other code sits where the provider's link-time numbers point, as a
//! program at a low fixed address does.
use std::io::{BufRead as _, Write as _};
use std::path::{Path, PathBuf};

const PROVIDER: &str = r#"
#ifdef CONSTANT
__asm__(".text\n.skip 8192, 0xc3\n");
#endif
#define F(n) static unsigned long f##n(void) { return n; }
#define TEN(M, n) M(n##0) M(n##1) M(n##2) M(n##3) M(n##4) M(n##5) M(n##6) M(n##7) M(n##8) M(n##9)
TEN(F, 1) TEN(F, 2) TEN(F, 3) TEN(F, 4) TEN(F, 5) TEN(F, 6) F(70) F(71) F(72) F(73) F(74) F(75) F(76)
#ifdef WORDS_BEHIND
extern unsigned long C_Sign(void);
extern unsigned long their_data[2];
#define VERSION 0x0203
#define SLOTS 70
#define BEHIND (void *)C_Sign, their_data
#elif defined ONE_WORD_BEHIND
extern unsigned long C_Sign(void);
#define VERSION 0x0203
#define SLOTS 69
#define BEHIND (void *)C_Sign
#else
#define VERSION 0x2802
#define SLOTS 68
#define BEHIND
#endif
struct list { unsigned long version; void *slots[SLOTS]; };
#ifdef CONSTANT
#define KIND const
#else
#define KIND
#endif
extern KIND struct list table;
#ifdef THEIR_SIGN
extern unsigned long C_Sign(void);
#define f45 C_Sign
#endif
#ifdef INTERFACE
extern KIND struct list table;
struct interface { const char *name; const void *list; unsigned long flags; };
#ifdef ONE_WORD_BEHIND
/* The list is the last of the data. */
__attribute__((section(".data.rel.ro")))
#endif
struct interface interfaces[1] __attribute__((visibility("hidden"))) = { { "PKCS 11", &table, 0 } };
unsigned long C_GetInterfaceList(struct interface *out, unsigned long *count) {
  if (out) *out = interfaces[0];
  *count = 1; return 0;
}
#endif
#ifdef THEIR_GETTER
extern unsigned long C_GetFunctionList(struct list **out);
#elif defined COPY
static unsigned long fast(void) { return 77; }
extern void *malloc(unsigned long);
unsigned long C_GetFunctionList(struct list **out) {
  struct list *copy = malloc(sizeof *copy);
  *copy = table; copy->slots[42] = (void *)fast; *out = copy; return 0;
}
#else
unsigned long C_GetFunctionList(struct list **out) { *out = (struct list *)&table; return 0; }
#endif
#define P(n) (void *)f##n,
#define LIST(getter) { VERSION, { \
  (void *)f70, (void *)f71, (void *)f72, getter, (void *)f73, (void *)f74, (void *)f75, (void *)f76, \
  TEN(P, 1) TEN(P, 2) TEN(P, 3) TEN(P, 4) TEN(P, 5) TEN(P, 6) BEHIND } }
#ifdef TWO
static unsigned long own(struct list **out) { return C_GetFunctionList(out); }
struct list second = LIST((void *)C_GetFunctionList);
#define C_GetFunctionList own
#endif
#ifdef FOREIGN
extern unsigned long foreign(void);
#define X(n) (void *)foreign,
struct list elsewhere = { 0x2802, { TEN(X, 1) TEN(X, 2) TEN(X, 3) TEN(X, 4) TEN(X, 5) TEN(X, 6) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) } };
#endif
#ifdef THEIR_DATA
extern unsigned long their_data[2];
#define D(n) their_data,
#define LOOK { 3, { (void *)f10, (void *)f11, (void *)f12, (void *)f13, TEN(D, 1) TEN(D, 2) TEN(D, 3) TEN(D, 4) TEN(D, 5) TEN(D, 6) } }
struct list look_alikes[5] = { LOOK, LOOK, LOOK, LOOK, LOOK };
#endif
#ifdef NUMBERS
unsigned long numbers[69] = { 0x2802, [1 ... 68] = NUMBERS };
#endif
#ifdef MANY_POINTERS
void *pointers[40000] = { [0 ... 39999] = (void *)f10 };
#endif
#ifdef MANY_LISTS
struct list many[MANY_LISTS] = { [0 ... MANY_LISTS - 1] = LIST((void *)C_GetFunctionList) };
#endif
KIND struct list table __attribute__((visibility("hidden"))) = LIST((void *)C_GetFunctionList);
#ifdef WITH_A_HOLE
#undef f45
struct list behind __attribute__((section(".data1"))) = LIST(0);
#endif
#ifdef MANY_MORE
#define HUNDRED TEN(P, 1) TEN(P, 2) TEN(P, 3) TEN(P, 4) TEN(P, 5) TEN(P, 6) TEN(P, 1) TEN(P, 2) TEN(P, 3) TEN(P, 4)
void *more[] __attribute__((section(".data1"), visibility("hidden"))) = { HUNDRED HUNDRED HUNDRED HUNDRED HUNDRED };
#endif
"#;

/// Another library that the provider is linked with.
const THEIRS: &str = r#"
unsigned long their_data[2] = { 1, 2 };
unsigned long C_Sign(void) { return 6; }
unsigned long C_GetFunctionList(void **out) { *out = their_data; return 0; }
"#;

/// Maps argv[1] unfilled and argv[2]'s code at its link-time numbers; each
/// input line fills in the next half of the relocations. With a third
/// argument the last half comes first.
const LOADER: &str = r#"
#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#define UP(x) (((x) + 4095) & ~4095ul)
int main(int argc, char **argv) {
  int fd = open(argv[1], O_RDONLY), other = open(argv[2], O_RDONLY);
  Elf64_Ehdr eh; Elf64_Phdr ph[32]; struct stat st;
  if (fd < 0 || other < 0 || pread(fd, &eh, sizeof eh, 0) != sizeof eh || eh.e_phnum > 32) return 2;
  if (pread(fd, ph, eh.e_phnum * sizeof *ph, eh.e_phoff) < 0 || fstat(other, &st)) return 2;
  unsigned long low = ~0ul, high = 0; Elf64_Dyn *dyn = 0;
  for (int i = 0; i < eh.e_phnum; i++) if (ph[i].p_type == PT_LOAD) {
    if (ph[i].p_vaddr < low) low = ph[i].p_vaddr;
    if (ph[i].p_vaddr + ph[i].p_memsz > high) high = ph[i].p_vaddr + ph[i].p_memsz;
  }
  low &= ~4095ul;
  char *base = mmap(0, UP(high - low), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  long bias = (long)base - (long)low;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type == PT_DYNAMIC) dyn = (void *)(bias + ph[i].p_vaddr);
    if (ph[i].p_type != PT_LOAD || !ph[i].p_filesz) continue;
    int prot = (ph[i].p_flags & PF_R ? PROT_READ : 0) | (ph[i].p_flags & PF_W ? PROT_WRITE : 0)
             | (ph[i].p_flags & PF_X ? PROT_EXEC : 0);
    unsigned long at = ph[i].p_vaddr & ~4095ul, skew = ph[i].p_vaddr - at;
    if (mmap((void *)(bias + at), ph[i].p_filesz + skew, prot, MAP_PRIVATE | MAP_FIXED, fd,
             ph[i].p_offset - skew) == MAP_FAILED) return 3;
  }
  if (mmap((void *)low, st.st_size, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED_NOREPLACE, other, 0) == MAP_FAILED) return 4;
  Elf64_Rela *rela = 0; Elf64_Sym *sym = 0; unsigned long count = 0;
  for (; dyn->d_tag; dyn++) {
    if (dyn->d_tag == DT_RELA) rela = (void *)(bias + dyn->d_un.d_ptr);
    if (dyn->d_tag == DT_SYMTAB) sym = (void *)(bias + dyn->d_un.d_ptr);
    if (dyn->d_tag == DT_RELASZ) count = dyn->d_un.d_val / sizeof *rela;
  }
  puts("mapped"); fflush(stdout);
  char line[16];
  for (int step = 0; step < 2 && fgets(line, sizeof line, stdin); step++) {
    int half = argc > 3 ? !step : step;
    for (unsigned long i = half ? count / 2 : 0; i < (half ? count : count / 2); i++) {
      unsigned long type = ELF64_R_TYPE(rela[i].r_info), at = 0;
      if (type == R_X86_64_64) at = sym[ELF64_R_SYM(rela[i].r_info)].st_value;
      if (type == R_X86_64_RELATIVE || at)
        *(unsigned long *)(bias + rela[i].r_offset) = bias + at + rela[i].r_addend;
    }
    puts("filled"); fflush(stdout);
  }
  while (fgets(line, sizeof line, stdin)) {
    if (mmap(0, st.st_size, PROT_READ | PROT_EXEC, MAP_PRIVATE, other, 0) == MAP_FAILED) return 5;
    puts("again"); fflush(stdout);
  }
  return 0;
}
"#;

fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let input = dir.join(format!("{name}.c"));
    std::fs::write(&input, source).unwrap();
    let output = dir.join(name);
    let built = std::process::Command::new("cc")
        .args(["-O1", "-o"])
        .arg(&output)
        .arg(&input)
        .args(flags)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    output
}

/// What the loader has to look up for the provider's lists.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Symbols {
    /// Nothing: the file and the load address tell every word.
    None,
    /// One function of the only list.
    InTheList,
    /// One function of a second list; the first needs nothing.
    InASecondList,
}

/// The provider file, the other code's file and the program that maps them.
pub(crate) struct HalfLoadable {
    _dir: tempfile::TempDir,
    _theirs: Option<tempfile::TempDir>,
    pub(crate) provider: PathBuf,
    other: PathBuf,
    loader: PathBuf,
    /// The loader begins with the last relocations.
    last_first: bool,
}

impl HalfLoadable {
    pub(crate) fn new(symbols: Symbols) -> Self {
        Self::built(symbols, &[])
    }

    /// The provider has many more words than the list, and the loader begins
    /// with those.
    pub(crate) fn with_the_list_last(symbols: Symbols) -> Self {
        Self {
            last_first: true,
            ..Self::built(symbols, &["-DMANY_MORE"])
        }
    }

    /// The file claims a relocation table larger than any real one. The process
    /// must stay unfilled.
    pub(crate) fn with_a_huge_relocation_table() -> Self {
        let files = Self::built(Symbols::None, &[]);
        let mut bytes = std::fs::read(&files.provider).unwrap();
        let word = |bytes: &[u8], at: usize| {
            u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize
        };
        let dynamic = (word(&bytes, 32)..)
            .step_by(56)
            .find(|at| bytes[*at] == 2)
            .map(|at| word(&bytes, at + 8))
            .unwrap();
        let size = (dynamic..)
            .step_by(16)
            .find(|at| word(&bytes, *at) == 8)
            .unwrap();
        bytes[size + 8..size + 16].copy_from_slice(&(1u64 << 30).to_le_bytes());
        std::fs::write(&files.provider, bytes).unwrap();
        files
    }

    /// The data goes on for `length` bytes, of which the file holds almost
    /// none.
    pub(crate) fn with_a_hole(length: u64) -> Self {
        Self::built(Symbols::None, &[]).stretched(length)
    }

    /// The loader has much to fill in.
    pub(crate) fn with_many_pointers() -> Self {
        Self::built(Symbols::None, &["-DMANY_POINTERS"])
    }

    pub(crate) fn stretched(self, length: u64) -> Self {
        let files = self;
        let mut bytes = std::fs::read(&files.provider).unwrap();
        let word = |bytes: &[u8], at: usize| {
            u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize
        };
        let count = usize::from(bytes[56]);
        let last = (word(&bytes, 32)..)
            .step_by(56)
            .take(count)
            .filter(|at| bytes[*at] == 1)
            .last()
            .unwrap();
        for at in [last + 32, last + 40] {
            bytes[at..at + 8].copy_from_slice(&length.to_le_bytes());
        }
        let end = word(&bytes, last + 8) as u64 + length;
        std::fs::write(&files.provider, bytes).unwrap();
        let file = std::fs::File::options().write(true).open(&files.provider);
        file.unwrap().set_len(end).unwrap();
        files
    }

    /// A second list has only functions of another library.
    pub(crate) fn with_a_foreign_list() -> Self {
        Self::built(Symbols::None, &["-DFOREIGN"])
    }

    /// The provider is linked with another library, which any loader finds, and
    /// `more` says what it takes from there.
    pub(crate) fn linked_with_another(more: &[&str]) -> Self {
        let theirs = tempfile::tempdir().unwrap();
        let library = compile(theirs.path(), "libtheirs.so", THEIRS, &["-shared", "-fPIC"]);
        let search = format!("-Wl,-rpath,{}", theirs.path().display());
        let mut flags = vec!["-Wl,--no-as-needed", library.to_str().unwrap(), &search];
        flags.extend(more);
        Self {
            _theirs: Some(theirs),
            ..Self::built(Symbols::None, &flags)
        }
    }

    /// The other library of [`Self::linked_with_another`].
    pub(crate) fn theirs(&self) -> PathBuf {
        let theirs = self._theirs.as_ref().expect("linked with another library");
        theirs.path().join("libtheirs.so")
    }

    /// A link-time address in the library's code: its text starts there.
    pub(crate) const NUMBER_IN_THE_CODE: u64 = 0x1000_1000;

    /// A second list holds that number, which the loader does not change.
    pub(crate) fn with_numbers_like_functions() -> Self {
        let number = format!("-DNUMBERS={:#x}", Self::NUMBER_IN_THE_CODE);
        Self::built(Symbols::None, &[&number])
    }

    /// The getter hands out a changed copy of the list in the file, on the
    /// heap, where no scan finds it.
    pub(crate) fn with_a_changed_copy() -> Self {
        Self::built(Symbols::None, &["-DCOPY"])
    }

    /// Many more lists than any provider has.
    pub(crate) fn with_many_lists() -> Self {
        Self::built(Symbols::None, &["-DMANY_LISTS=100"])
    }

    /// A library for 32-bit programs. No process of these tests can load it.
    pub(crate) fn for_32_bits() -> Self {
        Self::built(Symbols::InTheList, &["-m32"])
    }

    /// The relocations are in the compact form.
    pub(crate) fn with_compact_relocations() -> Self {
        Self::built(Symbols::None, &["-Wl,-z,pack-relative-relocs"])
    }

    /// The list is constant: it starts the writable segment, in a file page
    /// that also ends the read-only one, so both mappings show it.
    pub(crate) fn with_a_shared_page(symbols: Symbols) -> Self {
        Self::built(symbols, &["-DCONSTANT"])
    }

    fn built(symbols: Symbols, more: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut flags = vec![
            "-shared",
            "-fPIC",
            "-Wl,-Ttext-segment=0x10000000,-z,nopack-relative-relocs",
        ];
        flags.extend(more);
        match symbols {
            Symbols::None => flags.push("-Wl,-Bsymbolic"),
            Symbols::InTheList => {}
            Symbols::InASecondList => flags.push("-DTWO"),
        }
        let provider = compile(dir.path(), "libprov.so", PROVIDER, &flags);
        let other = dir.path().join("libother.so");
        std::fs::copy(&provider, &other).unwrap();
        let loader = compile(dir.path(), "loader", LOADER, &[]);
        Self {
            _dir: dir,
            _theirs: None,
            provider,
            other,
            loader,
            last_first: false,
        }
    }

    /// A process that has mapped the provider and filled in nothing.
    pub(crate) fn start(&self) -> HalfLoaded {
        let mut child = std::process::Command::new(&self.loader)
            .args([&self.provider, &self.other])
            .args(self.last_first.then_some("last-first"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let output = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut loaded = HalfLoaded {
            child,
            input,
            output,
        };
        loaded.wait_for("mapped");
        loaded
    }
}

pub(crate) struct HalfLoaded {
    child: std::process::Child,
    input: Option<std::process::ChildStdin>,
    output: std::io::BufReader<std::process::ChildStdout>,
}

impl HalfLoaded {
    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Fills in the next half: twice, and the provider is loaded.
    pub(crate) fn fill_half(&mut self) {
        self.input.as_mut().unwrap().write_all(b"\n").unwrap();
        self.wait_for("filled");
    }

    /// Maps code once more, when both halves are filled.
    pub(crate) fn map_again(&mut self) {
        self.input.as_mut().unwrap().write_all(b"\n").unwrap();
        self.wait_for("again");
    }

    fn wait_for(&mut self, wanted: &str) {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), wanted);
    }
}

impl Drop for HalfLoaded {
    fn drop(&mut self) {
        // A failed test can leave it stopped: it would never end by itself.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
