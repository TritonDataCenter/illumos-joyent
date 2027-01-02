//! The parts of an ELF64 relocatable object the generator needs, read once.

use object::elf;
use object::read::elf::{FileHeader, Rela as _, SectionHeader, Sym as _};
use object::Endianness;

pub struct Section {
    pub flags: u64,
    pub kind: u32,
    pub align: u64,
    pub size: u64,
    pub offset: u64,
}

pub struct Symbol {
    /// Empty unless the name is plain identifier text; see odd.
    pub name: String,
    /// The symbol has a name, but not a plain one.
    pub odd: bool,
    pub kind: u8,
    pub bind: u8,
    pub shndx: u16,
    pub value: u64,
    pub size: u64,
}

pub struct Reloc {
    /// The section the relocation applies to.
    pub section: usize,
    pub offset: u64,
    pub kind: u32,
    pub sym: usize,
    pub addend: i64,
}

pub struct Object<'a> {
    pub data: &'a [u8],
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub relocs: Vec<Reloc>,
}

pub type Error = String;

impl<'a> Object<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let hdr = elf::FileHeader64::<Endianness>::parse(data).map_err(|e| e.to_string())?;
        let e = hdr.endian().map_err(|e| e.to_string())?;
        if hdr.e_type(e) != elf::ET_REL {
            return Err("not a relocatable object (ET_REL); unix has no records".into());
        }
        if hdr.e_machine(e) != elf::EM_X86_64 {
            return Err("not an x86-64 object".into());
        }
        let table = hdr.sections(e, data).map_err(|e| e.to_string())?;
        let mut sections = Vec::new();
        let mut relocs = Vec::new();
        for (i, sh) in table.iter().enumerate() {
            sections.push(Section {
                flags: sh.sh_flags(e),
                kind: sh.sh_type(e),
                align: sh.sh_addralign(e),
                size: sh.sh_size(e),
                offset: sh.sh_offset(e),
            });
            if sh.sh_type(e) == elf::SHT_REL {
                return Err(format!("section {i} has SHT_REL relocations"));
            }
            if let Some((relas, _)) = sh.rela(e, data).map_err(|e| e.to_string())? {
                for r in relas {
                    relocs.push(Reloc {
                        section: sh.sh_info(e) as usize,
                        offset: r.r_offset(e),
                        kind: r.r_type(e, false),
                        sym: r.r_sym(e, false) as usize,
                        addend: r.r_addend(e),
                    });
                }
            }
        }
        let symtab = table
            .symbols(e, data, elf::SHT_SYMTAB)
            .map_err(|e| e.to_string())?;
        let mut symbols = Vec::new();
        for sym in symtab.iter() {
            let name = sym.name(e, symtab.strings()).map_err(|e| e.to_string())?;
            // A name that isn't plain identifier text is kept, but marked so
            // it never matches or is emitted.
            let plain = !name.is_empty()
                && name
                    .iter()
                    .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'$'));
            symbols.push(Symbol {
                name: if plain {
                    String::from_utf8_lossy(name).into_owned()
                } else {
                    String::new()
                },
                odd: !plain && !name.is_empty(),
                kind: sym.st_type(),
                bind: sym.st_bind(),
                shndx: sym.st_shndx(e),
                value: sym.st_value(e),
                size: sym.st_size(e),
            });
        }
        Ok(Object {
            data,
            sections,
            symbols,
            relocs,
        })
    }

    pub fn section_data(&self, i: usize) -> Result<&'a [u8], Error> {
        let s = &self.sections[i];
        if s.kind == elf::SHT_NOBITS {
            return Err(format!("section {i} has no data"));
        }
        let start = s.offset as usize;
        let end = start
            .checked_add(s.size as usize)
            .filter(|&end| end <= self.data.len())
            .ok_or_else(|| format!("section {i} is outside the file"))?;
        Ok(&self.data[start..end])
    }
}
