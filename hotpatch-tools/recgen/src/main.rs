//! hp-records: generate the verification records a hot patch carries for the
//! functions it replaces.
//!
//! The input is the platform's own kernel module file, an ET_REL object. For
//! each named function the record holds the function's bytes as they are in
//! the file and one entry per relocation or loader transformation inside it.
//! The kernel recomputes what krtld wrote at each of those places from the
//! running module's symbols and compares the result, and every other byte,
//! with the live text, and refuses the patch if they differ.

use std::fmt::Write as _;
use std::process::ExitCode;

mod elf;
mod record;

use record::Generator;

struct Args {
    file: String,
    module: String,
    funcs: Vec<(String, u32)>,
    out: Option<String>,
    prefix: String,
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: hp-records -f module-file -m module [-p prefix] [-o out.c] \
         func[:sympos]..."
    );
    ExitCode::from(2)
}

fn parse_args() -> Option<Args> {
    let mut a = Args {
        file: String::new(),
        module: String::new(),
        funcs: Vec::new(),
        out: None,
        prefix: "hp".to_string(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-f" => a.file = it.next()?,
            "-m" => a.module = it.next()?,
            "-o" => a.out = Some(it.next()?),
            "-p" => a.prefix = it.next()?,
            s if s.starts_with('-') => return None,
            s => {
                let (name, pos) = match s.split_once(':') {
                    Some((n, p)) => (n.to_string(), p.parse().ok()?),
                    None => (s.to_string(), 0),
                };
                a.funcs.push((name, pos));
            }
        }
    }
    if a.file.is_empty() || a.module.is_empty() || a.funcs.is_empty() {
        return None;
    }
    Some(a)
}

fn main() -> ExitCode {
    let Some(args) = parse_args() else {
        return usage();
    };
    let data = match std::fs::read(&args.file) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("hp-records: {}: {e}", args.file);
            return ExitCode::FAILURE;
        }
    };
    let out = match Generator::new(&data, &args.module, &args.prefix)
        .and_then(|g| g.generate(&args.funcs))
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("hp-records: {}: {e}", args.file);
            return ExitCode::FAILURE;
        }
    };
    let res = match &args.out {
        Some(p) => std::fs::write(p, out),
        None => {
            print!("{out}");
            Ok(())
        }
    };
    if let Err(e) = res {
        eprintln!("hp-records: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Format bytes as a C initializer, twelve to a line.
pub fn c_bytes(bytes: &[u8]) -> String {
    let mut s = String::new();
    for (i, b) in bytes.iter().enumerate() {
        if i % 12 == 0 {
            s.push_str("\n\t");
        } else {
            s.push(' ');
        }
        let _ = write!(s, "0x{b:02x},");
    }
    s
}
