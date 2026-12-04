# grant_contract

[![check](https://github.com/partsfoundry/grant_contract/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/partsfoundry/grant_contract/actions/workflows/ci.yml?query=branch%3Amain)
[![proofs](https://github.com/partsfoundry/grant_contract/actions/workflows/proofs.yml/badge.svg?branch=main)](https://github.com/partsfoundry/grant_contract/actions/workflows/proofs.yml?query=branch%3Amain)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/partsfoundry/grant_contract#license)
[![minimum Rust version](https://img.shields.io/badge/rust-1.88%2B-blue.svg)](https://github.com/partsfoundry/grant_contract/blob/main/Cargo.toml)

> This crate moved to the module `moho_abi::grant` in [nifeos/moho_abi](https://github.com/nifeos/moho_abi).
> This repository is archived, and no change lands here.

What a program declares it can receive, as types, in a capability system where a program holds
only what its spawner hands it. A `Manifest` names each grant a program accepts: an integer
argument, memory, one file, one directory, its words, its output and input streams, and the
services its spawner endows it with rather than the command line.

The capability slot numbers (`DOMAIN_SLOT`, `ENTROPY_SLOT`, `NETWORK_SLOT` and their neighbors) say
where a program finds each of those services. A spawner endows from a manifest, a command-line
planner checks a line against one, and the program reads its slots from the same numbers, so none
of the three keeps a copy that could drift.

`narrow_by_verb` narrows a manifest to what one verb of a program needs, so `list` and `install`
can be one program that holds different authority per line. `no_std`, no allocation, no input or
output. Its one dependency is `program_argument_contract`, the page a program reads its verb from.

## EXAMPLES

A package manager whose `install` verb holds the network and whose `list` verb does not:

```rust
use grant_contract::*;

let package_manager = Manifest {
    program_argument: ProgramArgumentDeclaration::Forbidden,
    memory_grant: MemoryGrantDeclaration::Forbidden,
    file: FileGrantDeclaration::Forbidden,
    directory: DirectoryGrantDeclaration::Forbidden,
    short_options: NO_SHORT_OPTIONS,
    output: OutputDeclaration::Bytes,
    input: InputDeclaration::Forbidden,
    reports: true,
    interruptible: false,
    clock: false,
    domain: false,
    configuration: false,
    entropy: false,
    network: true,
    machine_statistics: false,
    job_budget: false,
    reboot: false,
    sync: false,
    installer: false,
    catalog: true,
    index_store: IndexStoreDeclaration::Forbidden,
    activation_directory: false,
    console_input: false,
    startup: StartupContract::Std,
};
let verbs = [
    VerbGrant { verb: Verb::new(b"list"), authorities: ManifestAuthorities::CATALOG },
    VerbGrant {
        verb: Verb::new(b"install"),
        authorities: ManifestAuthorities::CATALOG.union(ManifestAuthorities::NETWORK),
    },
];
// The manifest agrees with itself, and the table names only what the manifest declares.
assert_eq!(package_manager.check(&verbs), Ok(()));

let list = narrow_by_verb(&package_manager, &verbs, Some(b"list"));
assert!(list.catalog && !list.network);
let install = narrow_by_verb(&package_manager, &verbs, Some(b"install"));
assert!(install.catalog && install.network);

// A word that is no verb in the table keeps none of the verb-chosen fields, and neither does an
// empty table.
let unknown = narrow_by_verb(&package_manager, &verbs, Some(b"remove"));
assert!(!unknown.catalog && !unknown.network);
let no_table = narrow_by_verb(&package_manager, &[], Some(b"install"));
assert!(!no_table.catalog && !no_table.network);

// The program finds its network client at the slot its spawner placed it in.
assert_eq!(NETWORK_SLOT, 10);
```

## What is proven

Kani, a model checker that proves properties for every input up to a stated size, checks the
properties below. Each harness has a falsification patch under `falsifications/`: a small defect
that the harness must catch. Host tests cover the same rules by example.

- An option set holds exactly the letters it receives, at most sixteen ASCII letters or digits
  with none twice. `ShortOptions::try_new` refuses any other input, with the rule its first bad
  letter breaks when the length is in bounds.
- `Manifest::check` refuses a manifest exactly when the option that widens its directory grant is
  one it does not declare, or its memory grant's minimum exceeds its maximum, and names the first.
- `Verb::try_new` accepts exactly one or two words of at most sixteen bytes in all, one space
  between, and an accepted verb spells its input.
- `Manifest::check` refuses a verb table exactly when an entry repeats a verb, writes the index
  store without reading it, or names an authority the manifest does not declare, and names the
  first entry and rule.
- Narrowing a manifest by its verb never widens it. An authority survives only when the manifest
  declares it and the verb's entry grants it, and an empty table keeps none. The index store
  never rises, and nothing a verb cannot choose changes.
- `verb_key` refuses exactly an empty verb, a verb longer than sixteen bytes and a verb holding a
  space. Any key it answers is at most sixteen bytes, spells the verb and the option it was
  given, and leaves the rest of its array as it was.

The proofs need Kani 0.68.0, which `rustup` does not install: run
`cargo install --locked kani-verifier --version 0.68.0`, then `cargo kani setup`, which downloads
a model checker. After that, `cargo kani` runs all 6 harnesses, and `cargo kani --harness <name>`
runs one. A test fails when that count and the source differ.

A full run takes about eight minutes on one core of a recent desktop machine. The option-set
harness takes about six of those. The two verb-table harnesses and the verb-key harness take about
half a minute each, the single-verb harness about ten seconds, and the manifest harness a few
seconds. On a machine busy with other work, expect twice as long or more. The option-set harness
sets the peak memory of about 6.3 gigabytes.

A passing run still prints lines that look like failures. Kani warns about an unstable
`register_tool` feature and about unsupported constructs (`caller_location`, a foreign function)
that no harness reaches. Its per-check report lists many checks as `UNREACHABLE` and describes one
passing check in each harness as `internal error: entered unreachable code`. Its solver log prints
`aborting path on assume(false)`. None of these is a failure. The verdict is the last line,
`Complete - 6 successfully verified harnesses, 0 failures, 6 total.`

Each harness has a falsification patch in `falsifications/`: a deliberate defect that the harness
must catch. To watch one fail, apply the patch, run its harness, then revert it:

```sh
git apply falsifications/verbs.verification.a_verb_never_widens_a_manifest.patch
cargo kani --harness a_verb_never_widens_a_manifest   # expected to fail
git apply -R falsifications/verbs.verification.a_verb_never_widens_a_manifest.patch
```

## Building and testing

```sh
cargo test
rustup target add x86_64-unknown-none aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf
cargo build --lib --target x86_64-unknown-none   # also aarch64-unknown-none-softfloat, riscv64imac-unknown-none-elf
```

## Using it

The project has not published this crate, and publishing is on hold. Depend on it by git, pinned to
a commit of this repository's `main` and never to a branch:

```toml
[dependencies]
grant_contract = { git = "https://github.com/partsfoundry/grant_contract", rev = "<full commit hash>" }
```

A program that builds an argument page for `page_verb` also depends on `program_argument_contract`,
at the revision this crate's `Cargo.toml` pins.

## BUGS

- The slot numbers are one layout, fixed in this crate. A system that places capabilities
  elsewhere needs its own copy, and its programs cannot share a binary with this one's.
- `WordGrant::rights` and `IndexStoreDeclaration::rights` spell the filesystem rights as numbers
  (enumerate 1, read 2, write 4, create 8, descend 32), because this crate does not depend on a
  filesystem contract. A consumer that links both pins the two together in its own tests.
- A `Manifest` has no default, so every declaration spells out every field, as the example
  shows. That is deliberate: a new field is a compile error at each program, never a silent grant.

## Minimum Rust version

Rust 1.88. Check it with `rustup toolchain install 1.88 --profile minimal`, then `cargo +1.88 test`.

## License

Licensed under either of the MIT license (`LICENSE-MIT`) or the Apache License, Version 2.0
(`LICENSE-APACHE`), at your option.
