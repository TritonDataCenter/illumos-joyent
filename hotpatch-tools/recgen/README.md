# hp-records

Generates the verification records a hot patch carries for the functions it
replaces, from the target platform image's own kernel module file.

    hp-records -f <module file> -m <module> [-p prefix] [-o out.c] func[:sympos]...

The output is a C file defining `<prefix>_records` and `<prefix>_nrecords`,
compiled into the patch module. The module file must be a relocatable object,
which every kernel module but `unix` is.

Build with `cargo build --release`; test with `cargo test`. The illumos build
of `hotpatch_ktest` runs `target/release/hp-records` and doesn't build it, so
build it first.
