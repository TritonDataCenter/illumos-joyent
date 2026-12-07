//! Records for the functions of one module.

use crate::c_bytes;
use crate::elf::{Error, Object, Symbol};
use object::elf;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

/// Values of hpr_type for loader transformations; relocations use R_AMD64_*.
const HOTPATCH_X_SDT: u32 = 0x100;
const HOTPATCH_X_SMAP_ENABLE: u32 = 0x101;
const HOTPATCH_X_SMAP_DISABLE: u32 = 0x102;

/// hpr_flags: the symbol is defined in another module. The kernel recovers
/// the address krtld bound it to from the live field and checks the name.
const HOTPATCH_RF_EXTERN: u32 = 0x1;

const SDT_PREFIX: &str = "__dtrace_probe_";

#[derive(Clone, Copy, PartialEq, Debug)]
enum Seg {
    Text,
    Data,
}

/// An entry of the record: where the kernel recomputes what krtld wrote.
#[derive(Debug, PartialEq)]
struct Entry {
    off: u64,
    kind: u32,
    flags: u32,
    sym: String,
    sympos: u32,
    delta: i64,
    addend: i64,
}

impl Entry {
    fn new(off: u64, kind: u32, sym: &str, sympos: u32, delta: i64, addend: i64) -> Self {
        Entry {
            off,
            kind,
            flags: 0,
            sym: sym.to_string(),
            sympos,
            delta,
            addend,
        }
    }
}

pub struct Generator<'a> {
    obj: Object<'a>,
    module: String,
    prefix: String,
    /// Where krtld places each allocated section, from its segment's base.
    layout: Vec<Option<(Seg, u64)>>,
}

fn align_up(v: u64, a: u64) -> u64 {
    let a = a.max(1);
    v.div_ceil(a) * a
}

/// Replays the placement loop of krtld's get_progbits(): allocated sections
/// in section order, read-only ones in the text segment and writable ones in
/// the data segment, each aligned to its own alignment from a base aligned to
/// the largest. Offsets from the base are therefore the same on every load.
fn layout(obj: &Object) -> Vec<Option<(Seg, u64)>> {
    let mut text = 0u64;
    let mut data = 0u64;
    let mut out = vec![None; obj.sections.len()];
    for (i, s) in obj.sections.iter().enumerate().skip(1) {
        if s.flags & u64::from(elf::SHF_ALLOC) == 0 {
            continue;
        }
        let (seg, ptr) = if s.flags & u64::from(elf::SHF_WRITE) != 0 {
            (Seg::Data, &mut data)
        } else {
            (Seg::Text, &mut text)
        };
        *ptr = align_up(*ptr, s.align);
        out[i] = Some((seg, *ptr));
        *ptr += s.size;
    }
    out
}

/// Whether krtld keeps the symbol in the table it exports for the loaded
/// module (kobj_export_ksyms), which keeps file order. Some(true) only for a
/// named symbol in a non-empty allocated section: it is placed at a kernel
/// address, so it is defined and nonzero after loading. Some(false) for
/// unnamed and undefined symbols, which are never exported. None for anything
/// else (absolute, common, extended or other special indexes, sections krtld
/// doesn't place): whether those survive depends on loader details, so a name
/// they share is refused rather than given an ordinal.
fn exported(obj: &Object, s: &Symbol) -> Option<bool> {
    if s.odd {
        return None;
    }
    if s.name.is_empty() || s.shndx == elf::SHN_UNDEF {
        return Some(false);
    }
    if s.shndx >= elf::SHN_LORESERVE {
        return None;
    }
    let sec = obj.sections.get(s.shndx as usize)?;
    if sec.flags & u64::from(elf::SHF_ALLOC) != 0 && sec.size != 0 && s.value <= sec.size {
        Some(true)
    } else {
        None
    }
}

/// Symbols that can stand for a place in the module.
fn anchorable(obj: &Object, s: &Symbol) -> bool {
    exported(obj, s) == Some(true)
        && matches!(s.kind, elf::STT_FUNC | elf::STT_OBJECT | elf::STT_NOTYPE)
}

fn is_xform(kind: u32) -> bool {
    matches!(
        kind,
        HOTPATCH_X_SDT | HOTPATCH_X_SMAP_ENABLE | HOTPATCH_X_SMAP_DISABLE
    )
}

/// The bytes an entry covers, from the function's start: a relocated field,
/// or the five bytes of the call krtld rewrites.
fn span(kind: u32, off: u64) -> (u64, u64) {
    if is_xform(kind) {
        (off - 1, off + 4)
    } else if kind == elf::R_X86_64_64 {
        (off, off + 8)
    } else {
        (off, off + 4)
    }
}

fn field_len(kind: u32) -> Option<u64> {
    match kind {
        elf::R_X86_64_64 => Some(8),
        elf::R_X86_64_PC32 | elf::R_X86_64_PLT32 | elf::R_X86_64_32 | elf::R_X86_64_32S => Some(4),
        _ => None,
    }
}

impl<'a> Generator<'a> {
    pub fn new(data: &'a [u8], module: &str, prefix: &str) -> Result<Self, Error> {
        let ok = |s: &str, extra: &[u8]| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || extra.contains(&c))
        };
        let c_ident = |s: &str| ok(s, b"") && !s.as_bytes()[0].is_ascii_digit();
        if !ok(module, b"/._-") || !c_ident(prefix) {
            return Err("module must be a plain name and prefix a C identifier".into());
        }
        let obj = Object::parse(data)?;
        let layout = layout(&obj);
        Ok(Generator {
            obj,
            module: module.to_string(),
            prefix: prefix.to_string(),
            layout,
        })
    }

    /// The nth (from 1, or the only one for 0) exported function named name,
    /// counted the way hotpatch counts function symbols.
    fn find_func(&self, name: &str, sympos: u32) -> Result<usize, Error> {
        let found = self.same_name(name, |s| s.kind == elf::STT_FUNC)?;
        match (sympos, found.len()) {
            (_, 0) => Err(format!("no function {name}")),
            (0, 1) => Ok(found[0]),
            (0, n) => Err(format!("{n} functions named {name}; give a sympos")),
            (p, n) if (p as usize) <= n => Ok(found[p as usize - 1]),
            (p, _) => Err(format!("no function {name}:{p}")),
        }
    }

    /// The position the kernel will use to find symbol i by name among the
    /// exported symbols of any type: 0 if the name is unique, else from 1.
    fn anchor_pos(&self, i: usize) -> Result<u32, Error> {
        let name = &self.obj.symbols[i].name;
        let same = self.same_name(name, |_| true)?;
        if same.len() <= 1 {
            Ok(0)
        } else {
            Ok(same.iter().position(|&j| j == i).unwrap() as u32 + 1)
        }
    }

    /// The exported symbols named name that pass keep, in table order. Fails
    /// if any symbol of that name might or might not be exported, since its
    /// position would then be unknown.
    fn same_name(&self, name: &str, keep: impl Fn(&Symbol) -> bool) -> Result<Vec<usize>, Error> {
        let mut out = Vec::new();
        for j in 1..self.obj.symbols.len() {
            let s = &self.obj.symbols[j];
            if s.name != name {
                continue;
            }
            match exported(&self.obj, s) {
                None => return Err(format!("can't tell whether krtld exports {name}")),
                Some(true) if keep(s) => out.push(j),
                _ => {}
            }
        }
        Ok(out)
    }

    /// The layout address of a symbol defined in an allocated section.
    fn sym_addr(&self, i: usize) -> Result<(Seg, u64), Error> {
        let s = &self.obj.symbols[i];
        let (seg, base) = self
            .layout
            .get(s.shndx as usize)
            .copied()
            .flatten()
            .ok_or_else(|| format!("symbol {} is not in an allocated section", s.name))?;
        Ok((seg, base + s.value))
    }

    /// A named symbol in seg to measure section-relative targets from: the
    /// function itself for text, the first named object for data.
    fn anchor_in(&self, seg: Seg, func: usize) -> Result<usize, Error> {
        if seg == Seg::Text {
            return Ok(func);
        }
        (1..self.obj.symbols.len())
            .find(|&i| {
                let s = &self.obj.symbols[i];
                s.kind == elf::STT_OBJECT
                    && anchorable(&self.obj, s)
                    && matches!(
                        self.layout.get(s.shndx as usize),
                        Some(Some((Seg::Data, _)))
                    )
            })
            .ok_or_else(|| "no named data symbol to anchor a data reference to".to_string())
    }

    fn entry(&self, func: usize, off: u64, r: &crate::elf::Reloc) -> Result<Entry, Error> {
        let f = &self.obj.symbols[func];
        let pc = matches!(r.kind, elf::R_X86_64_PC32 | elf::R_X86_64_PLT32);
        let s = self
            .obj
            .symbols
            .get(r.sym)
            .ok_or_else(|| format!("{}+{off:#x}: bad symbol index", f.name))?;

        if s.shndx == elf::SHN_UNDEF {
            if s.bind == elf::STB_WEAK {
                return Err(format!(
                    "{}+{off:#x}: weak undefined symbol {}",
                    f.name, s.name
                ));
            }
            let xform = if s.name.starts_with(SDT_PREFIX) {
                Some(HOTPATCH_X_SDT)
            } else if s.name == "smap_enable" {
                Some(HOTPATCH_X_SMAP_ENABLE)
            } else if s.name == "smap_disable" {
                Some(HOTPATCH_X_SMAP_DISABLE)
            } else {
                None
            };
            if let Some(kind) = xform {
                let code = self.obj.section_data(f.shndx as usize)?;
                let op = if off >= 1 {
                    Some(code[(f.value + off - 1) as usize])
                } else {
                    None
                };
                let ok = pc
                    && r.addend == -4
                    && match kind {
                        HOTPATCH_X_SDT => matches!(op, Some(0xe8) | Some(0xe9)),
                        _ => op == Some(0xe8),
                    };
                if !ok {
                    return Err(format!("{}+{off:#x}: unexpected use of {}", f.name, s.name));
                }
                return Ok(Entry::new(off, kind, "", 0, 0, 0));
            }

            if s.name.is_empty() {
                return Err(format!(
                    "{}+{off:#x}: undefined symbol without a name",
                    f.name
                ));
            }
            let mut e = Entry::new(off, r.kind, &s.name, 0, 0, r.addend);
            e.flags = HOTPATCH_RF_EXTERN;
            return Ok(e);
        }

        if s.shndx == elf::SHN_ABS {
            return Ok(Entry::new(off, r.kind, "", 0, s.value as i64, r.addend));
        }

        if anchorable(&self.obj, s) {
            return Ok(Entry::new(
                off,
                r.kind,
                &s.name,
                self.anchor_pos(r.sym)?,
                0,
                r.addend,
            ));
        }

        // A section, or a symbol the kernel can't look up by name: measure it
        // from a named symbol in the same segment.
        let (seg, at) = self.sym_addr(r.sym)?;
        let anchor = self.anchor_in(seg, func)?;
        let (_, aat) = self.sym_addr(anchor)?;
        let a = &self.obj.symbols[anchor];
        Ok(Entry::new(
            off,
            r.kind,
            &a.name,
            self.anchor_pos(anchor)?,
            at as i64 - aat as i64,
            r.addend,
        ))
    }

    fn entries(&self, func: usize) -> Result<Vec<Entry>, Error> {
        let f = &self.obj.symbols[func];
        let (lo, hi) = (f.value, f.value + f.size);
        let mut out = Vec::new();
        for r in self
            .obj
            .relocs
            .iter()
            .filter(|r| r.section == f.shndx as usize)
        {
            // Nothing krtld does at a relocation reaches more than one byte
            // before it (a rewritten call opcode) or eight after it.
            if r.offset.saturating_add(8) <= lo || r.offset.saturating_sub(1) >= hi {
                continue;
            }
            let Some(len) = field_len(r.kind) else {
                return Err(format!(
                    "{}: relocation type {} at {:#x} is not supported",
                    f.name, r.kind, r.offset
                ));
            };
            let xform = self.obj.symbols.get(r.sym).is_some_and(|s| {
                s.shndx == elf::SHN_UNDEF
                    && (s.name.starts_with(SDT_PREFIX)
                        || s.name == "smap_enable"
                        || s.name == "smap_disable")
            });
            let (start, end) = if xform {
                (r.offset.saturating_sub(1), r.offset + 4)
            } else {
                (r.offset, r.offset + len)
            };
            if end <= lo || start >= hi {
                continue;
            }
            if start < lo || end > hi {
                return Err(format!("{}: a relocation crosses its edge", f.name));
            }
            out.push(self.entry(func, r.offset - lo, r)?);
        }
        out.sort_by_key(|e| span(e.kind, e.off).0);
        for w in out.windows(2) {
            if span(w[0].kind, w[0].off).1 > span(w[1].kind, w[1].off).0 {
                return Err(format!(
                    "{}+{:#x}: overlapping relocations",
                    f.name, w[1].off
                ));
            }
        }
        Ok(out)
    }

    pub fn generate(&self, funcs: &[(String, u32)]) -> Result<String, Error> {
        let p = &self.prefix;
        let digest = Sha256::digest(self.obj.data);
        let mut s = String::new();
        let _ = write!(
            s,
            "/*\n * Generated by hp-records from {}; do not edit.\n * sha256 {}\n */\n\n\
             #include <sys/types.h>\n#include <sys/null.h>\n#include <sys/hotpatch.h>\n",
            self.module,
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let mut recs = Vec::new();
        for (n, (name, sympos)) in funcs.iter().enumerate() {
            let fi = self.find_func(name, *sympos)?;
            let f = &self.obj.symbols[fi];
            let code = self.obj.section_data(f.shndx as usize)?;
            let bytes = code
                .get(f.value as usize..(f.value + f.size) as usize)
                .ok_or_else(|| format!("{name} is outside its section"))?;
            let entries = self.entries(fi)?;
            let _ = write!(
                s,
                "\nstatic const uint8_t {p}_rb{n}[] = {{{}\n}};\n",
                c_bytes(bytes)
            );
            if !entries.is_empty() {
                let _ = write!(s, "\nstatic const hotpatch_reloc_t {p}_rr{n}[] = {{\n");
                for e in &entries {
                    let _ = writeln!(
                        s,
                        "\t{{ {:#x}, {:#x}, {:#x}, {}, \"{}\", {}, {} }},",
                        e.off, e.kind, e.flags, e.sympos, e.sym, e.delta, e.addend
                    );
                }
                s.push_str("};\n");
            }
            recs.push((name.clone(), *sympos, f.size, n, entries.len()));
        }
        let _ = write!(s, "\nconst hotpatch_record_t {p}_records[] = {{\n");
        for (name, sympos, size, n, nr) in &recs {
            let rr = if *nr == 0 {
                "NULL".to_string()
            } else {
                format!("{p}_rr{n}")
            };
            let _ = writeln!(
                s,
                "\t{{ \"{}\", \"{name}\", {sympos}, {size:#x}, {p}_rb{n}, {rr}, {nr} }},",
                self.module
            );
        }
        let _ = write!(s, "}};\n\nconst uint_t {p}_nrecords = {};\n", recs.len());
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::write::{self, Relocation, StandardSection, SymbolSection};
    use object::{
        Architecture, BinaryFormat, Endianness, RelocationFlags, SymbolFlags, SymbolKind,
        SymbolScope,
    };

    fn sym(
        name: &str,
        kind: SymbolKind,
        scope: SymbolScope,
        section: SymbolSection,
        value: u64,
        size: u64,
    ) -> write::Symbol {
        write::Symbol {
            name: name.as_bytes().to_vec(),
            value,
            size,
            kind,
            scope,
            weak: false,
            section,
            flags: SymbolFlags::None,
        }
    }

    fn func(o: &mut write::Object, name: &str, code: &[u8]) -> (write::SectionId, u64) {
        let text = o.section_id(StandardSection::Text);
        let base = o.append_section_data(text, code, 16);
        o.add_symbol(sym(
            name,
            SymbolKind::Text,
            SymbolScope::Linkage,
            SymbolSection::Section(text),
            base,
            code.len() as u64,
        ));
        (text, base)
    }

    fn undef(o: &mut write::Object, name: &str) -> write::SymbolId {
        o.add_symbol(sym(
            name,
            SymbolKind::Text,
            SymbolScope::Linkage,
            SymbolSection::Undefined,
            0,
            0,
        ))
    }

    fn rel(
        o: &mut write::Object,
        sec: write::SectionId,
        offset: u64,
        symbol: write::SymbolId,
        r_type: u32,
        addend: i64,
    ) {
        o.add_relocation(
            sec,
            Relocation {
                offset,
                symbol,
                addend,
                flags: RelocationFlags::Elf { r_type },
            },
        )
        .unwrap();
    }

    fn new_obj() -> write::Object<'static> {
        write::Object::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little)
    }

    /// Data and rodata ahead of the code; func calls ext, an SDT probe and
    /// smap_enable, and loads a string; two local functions named dup.
    fn module() -> Vec<u8> {
        let mut o = new_obj();
        let data = o.section_id(StandardSection::Data);
        o.append_section_data(data, &[0u8; 24], 8);
        o.add_symbol(sym(
            "counter",
            SymbolKind::Data,
            SymbolScope::Linkage,
            SymbolSection::Section(data),
            8,
            8,
        ));
        let ro = o.section_id(StandardSection::ReadOnlyData);
        o.append_section_data(ro, b"padding\0hello\0", 1);
        let mut code = vec![0x55, 0x48, 0x89, 0xe5];
        code.extend([0xe8, 0, 0, 0, 0]); // +4: call ext
        code.extend([0xe8, 0, 0, 0, 0]); // +9: call __dtrace_probe_x
        code.extend([0xe8, 0, 0, 0, 0]); // +14: call smap_enable
        code.extend([0x48, 0xc7, 0xc7, 0, 0, 0, 0]); // +19: mov $str, %rdi
        code.extend([0x5d, 0xc3]);
        let (text, base) = func(&mut o, "func", &code);
        let ext = undef(&mut o, "ext");
        let sdt = undef(&mut o, "__dtrace_probe_x");
        let smap = undef(&mut o, "smap_enable");
        let ros = o.section_symbol(ro);
        rel(&mut o, text, base + 5, ext, elf::R_X86_64_PLT32, -4);
        rel(&mut o, text, base + 10, sdt, elf::R_X86_64_PC32, -4);
        rel(&mut o, text, base + 15, smap, elf::R_X86_64_PC32, -4);
        rel(&mut o, text, base + 22, ros, elf::R_X86_64_32S, 8);
        for i in 0..2 {
            let s = o.add_section(
                Vec::new(),
                format!(".text.dup{i}").into_bytes(),
                object::SectionKind::Text,
            );
            let at = o.append_section_data(s, &[0x90, 0x90, 0x90, 0x90, 0x90, 0xc3], 16);
            o.add_symbol(sym(
                "dup",
                SymbolKind::Text,
                SymbolScope::Compilation,
                SymbolSection::Section(s),
                at,
                6,
            ));
        }
        o.write().unwrap()
    }

    fn entries_of(data: &[u8], name: &str, pos: u32) -> Result<Vec<Entry>, Error> {
        let g = Generator::new(data, "misc/test", "t")?;
        let f = g.find_func(name, pos)?;
        g.entries(f)
    }

    #[test]
    fn align() {
        assert_eq!(align_up(0, 16), 0);
        assert_eq!(align_up(1, 16), 16);
        assert_eq!(align_up(17, 0), 17);
    }

    #[test]
    fn relocations_and_transforms() {
        let data = module();
        let e = entries_of(&data, "func", 0).unwrap();
        assert_eq!(e.len(), 4);
        let mut ext = Entry::new(5, elf::R_X86_64_PLT32, "ext", 0, 0, -4);
        ext.flags = HOTPATCH_RF_EXTERN;
        assert_eq!(e[0], ext);
        assert_eq!((e[1].off, e[1].kind), (10, HOTPATCH_X_SDT));
        assert_eq!((e[2].off, e[2].kind), (15, HOTPATCH_X_SMAP_ENABLE));
        // The string's entry names func as its symbol. .rodata is first in
        // the text segment, so the delta is minus func's offset in it.
        let g = Generator::new(&data, "misc/test", "t").unwrap();
        let fi = g.find_func("func", 0).unwrap();
        let (_, fat) = g.sym_addr(fi).unwrap();
        assert_eq!(
            (e[3].sym.as_str(), e[3].kind, e[3].addend),
            ("func", elf::R_X86_64_32S, 8)
        );
        assert_eq!(fat as i64 + e[3].delta, 0);
    }

    #[test]
    fn sympos() {
        let data = module();
        assert!(entries_of(&data, "dup", 0)
            .unwrap_err()
            .contains("2 functions named dup"));
        assert!(entries_of(&data, "dup", 1).is_ok());
        assert!(entries_of(&data, "dup", 2).is_ok());
        assert!(entries_of(&data, "dup", 3).is_err());
        assert!(entries_of(&data, "nosuch", 0).is_err());
    }

    /// An absolute symbol sharing the name makes the ordinal uncertain.
    #[test]
    fn special_symbol_sharing_a_name() {
        let mut o = new_obj();
        o.add_symbol(sym(
            "f",
            SymbolKind::Text,
            SymbolScope::Compilation,
            SymbolSection::Absolute,
            0,
            0,
        ));
        for i in 0..2 {
            let s = o.add_section(
                Vec::new(),
                format!(".text.f{i}").into_bytes(),
                object::SectionKind::Text,
            );
            let at = o.append_section_data(s, &[0x90, 0x90, 0x90, 0x90, 0xc3], 16);
            o.add_symbol(sym(
                "f",
                SymbolKind::Text,
                SymbolScope::Compilation,
                SymbolSection::Section(s),
                at,
                5,
            ));
        }
        let data = o.write().unwrap();
        assert!(entries_of(&data, "f", 1)
            .unwrap_err()
            .contains("can't tell"));
    }

    #[test]
    fn unsupported_relocation() {
        let mut o = new_obj();
        let (text, base) = func(&mut o, "f", &[0x48, 0x8b, 0x05, 0, 0, 0, 0, 0xc3]);
        let g = undef(&mut o, "g");
        rel(&mut o, text, base + 3, g, elf::R_X86_64_GOTPCREL, -4);
        let data = o.write().unwrap();
        assert!(entries_of(&data, "f", 0)
            .unwrap_err()
            .contains("not supported"));
    }

    #[test]
    fn overlapping_relocations() {
        let mut o = new_obj();
        let (text, base) = func(&mut o, "f", &[0; 16]);
        let g = undef(&mut o, "g");
        rel(&mut o, text, base + 4, g, elf::R_X86_64_64, 0);
        rel(&mut o, text, base + 4, g, elf::R_X86_64_64, 0);
        let data = o.write().unwrap();
        assert!(entries_of(&data, "f", 0)
            .unwrap_err()
            .contains("overlapping"));
    }

    #[test]
    fn relocation_across_the_start() {
        let mut o = new_obj();
        let (text, _) = func(&mut o, "a", &[0x90; 14]);
        let b = o.append_section_data(text, &[0x90; 8], 1);
        o.add_symbol(sym(
            "b",
            SymbolKind::Text,
            SymbolScope::Linkage,
            SymbolSection::Section(text),
            b,
            8,
        ));
        let g = undef(&mut o, "g");
        rel(&mut o, text, b - 2, g, elf::R_X86_64_32, 0);
        let data = o.write().unwrap();
        assert!(entries_of(&data, "b", 0).unwrap_err().contains("crosses"));
    }

    #[test]
    fn weak_undefined() {
        let mut o = new_obj();
        let (text, base) = func(&mut o, "f", &[0xe8, 0, 0, 0, 0, 0xc3]);
        let mut w = sym(
            "w",
            SymbolKind::Text,
            SymbolScope::Linkage,
            SymbolSection::Undefined,
            0,
            0,
        );
        w.weak = true;
        let w = o.add_symbol(w);
        rel(&mut o, text, base + 1, w, elf::R_X86_64_PC32, -4);
        let data = o.write().unwrap();
        assert!(entries_of(&data, "f", 0).unwrap_err().contains("weak"));
    }

    /// A data reference is anchored to a named object, never an unnamed one.
    #[test]
    fn data_anchor_is_named() {
        let mut o = new_obj();
        let data = o.section_id(StandardSection::Data);
        o.append_section_data(data, &[0u8; 32], 8);
        o.add_symbol(sym(
            "",
            SymbolKind::Data,
            SymbolScope::Compilation,
            SymbolSection::Section(data),
            0,
            8,
        ));
        o.add_symbol(sym(
            "named",
            SymbolKind::Data,
            SymbolScope::Compilation,
            SymbolSection::Section(data),
            16,
            8,
        ));
        let (text, base) = func(&mut o, "f", &[0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xc3]);
        let ds = o.section_symbol(data);
        rel(&mut o, text, base + 2, ds, elf::R_X86_64_64, 8);
        let bytes = o.write().unwrap();
        let e = entries_of(&bytes, "f", 0).unwrap();
        assert_eq!((e[0].sym.as_str(), e[0].delta), ("named", -16));
    }

    #[test]
    fn executables_are_refused() {
        let mut data = module();
        data[16] = elf::ET_EXEC as u8;
        assert!(Generator::new(&data, "unix", "t").is_err());
    }

    #[test]
    fn reproducible() {
        let data = module();
        let g = Generator::new(&data, "misc/test", "t").unwrap();
        let funcs = vec![("func".to_string(), 0), ("dup".to_string(), 2)];
        assert_eq!(g.generate(&funcs).unwrap(), g.generate(&funcs).unwrap());
    }

    /// Whether krtld exports a zero-valued symbol in a section it doesn't
    /// place isn't modeled, so a name it shares can't be given an ordinal.
    #[test]
    fn uncertain_ordinal_is_refused() {
        let mut o = new_obj();
        let note = o.add_section(Vec::new(), b".comment".to_vec(), object::SectionKind::Other);
        o.append_section_data(note, b"x", 1);
        o.add_symbol(sym(
            "f",
            SymbolKind::Text,
            SymbolScope::Compilation,
            SymbolSection::Section(note),
            0,
            0,
        ));
        func(&mut o, "f", &[0x90, 0x90, 0x90, 0x90, 0xc3]);
        let data = o.write().unwrap();
        assert!(entries_of(&data, "f", 0)
            .unwrap_err()
            .contains("can't tell"));
    }

    #[test]
    fn unsupported_relocation_reaching_in() {
        let mut o = new_obj();
        let (text, _) = func(&mut o, "a", &[0x90; 16]);
        let b = o.append_section_data(text, &[0x90; 8], 1);
        o.add_symbol(sym(
            "b",
            SymbolKind::Text,
            SymbolScope::Linkage,
            SymbolSection::Section(text),
            b,
            8,
        ));
        let g = undef(&mut o, "g");
        rel(&mut o, text, b - 1, g, elf::R_X86_64_16, 0);
        let data = o.write().unwrap();
        assert!(entries_of(&data, "b", 0)
            .unwrap_err()
            .contains("not supported"));
    }

    /// An SDT call that ends a function rewrites its last byte.
    #[test]
    fn sdt_at_the_end() {
        let mut o = new_obj();
        let (text, base) = func(&mut o, "f", &[0x90, 0x90, 0x90, 0xe9]);
        o.append_section_data(text, &[0, 0, 0, 0], 1);
        let sdt = undef(&mut o, "__dtrace_probe_x");
        rel(&mut o, text, base + 4, sdt, elf::R_X86_64_PC32, -4);
        let data = o.write().unwrap();
        assert!(entries_of(&data, "f", 0).unwrap_err().contains("crosses"));
    }

    #[test]
    fn weak_sdt() {
        let mut o = new_obj();
        let (text, base) = func(&mut o, "f", &[0xe8, 0, 0, 0, 0, 0xc3]);
        let mut w = sym(
            "__dtrace_probe_x",
            SymbolKind::Text,
            SymbolScope::Linkage,
            SymbolSection::Undefined,
            0,
            0,
        );
        w.weak = true;
        let w = o.add_symbol(w);
        rel(&mut o, text, base + 1, w, elf::R_X86_64_PC32, -4);
        let data = o.write().unwrap();
        assert!(entries_of(&data, "f", 0).unwrap_err().contains("weak"));
    }

    /// Names that aren't plain identifiers never match or reach the output.
    #[test]
    fn odd_names() {
        let mut o = new_obj();
        let (text, base) = func(&mut o, "f", &[0xe8, 0, 0, 0, 0, 0xc3]);
        let odd = undef(&mut o, "a\\141");
        rel(&mut o, text, base + 1, odd, elf::R_X86_64_PC32, -4);
        let data = o.write().unwrap();
        assert!(entries_of(&data, "f", 0)
            .unwrap_err()
            .contains("without a name"));
        assert!(Generator::new(&data, "drv/x\"", "t").is_err());
        assert!(Generator::new(&data, "drv/x", "9t").is_err());
    }
}
