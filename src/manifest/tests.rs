//! Tests of the manifest types.

use crate::*;

// ---- survivor triage of the 2026-10-03 census ---------------------------------------------

/// An option set is at most sixteen distinct letters or digits, and sixteen is allowed. Each
/// refusal names the rule, and the offset of the letter it is about.
#[test]
fn an_option_set_may_hold_exactly_its_maximum_and_no_repeat() {
    let sixteen = b"abcdefghijklmnop";
    assert_eq!(sixteen.len(), MAXIMUM_DECLARED_SHORT_OPTIONS);
    assert!(ShortOptions::try_new(sixteen).is_ok());
    assert_eq!(
        ShortOptions::try_new(b"abcdefghijklmnopq"),
        Err(ShortOptionsError::TooManyLetters)
    );
    assert_eq!(
        ShortOptions::try_new(b"aa"),
        Err(ShortOptionsError::RepeatedLetter { offset: 1 })
    );
    assert_eq!(
        ShortOptions::try_new(b"aba"),
        Err(ShortOptionsError::RepeatedLetter { offset: 2 })
    );
    assert!(ShortOptions::try_new(b"ab").is_ok());
    assert_eq!(
        ShortOptions::try_new(b"a-"),
        Err(ShortOptionsError::NotALetterOrDigit { offset: 1 })
    );
    // A byte that is no letter is reported before any repeat that follows it.
    assert_eq!(
        ShortOptions::try_new(b"a a"),
        Err(ShortOptionsError::NotALetterOrDigit { offset: 1 })
    );
    assert_eq!(
        ShortOptions::try_from(&b"rf"[..]),
        ShortOptions::try_new(b"rf")
    );
    assert_eq!(
        ShortOptions::try_from(&b"rr"[..]),
        Err(ShortOptionsError::RepeatedLetter { offset: 1 })
    );
}

fn a_manifest_with(directory: DirectoryGrantDeclaration, options: &[u8]) -> Manifest {
    Manifest {
        program_argument: ProgramArgumentDeclaration::Forbidden,
        memory_grant: MemoryGrantDeclaration::Forbidden,
        file: FileGrantDeclaration::Forbidden,
        directory,
        short_options: ShortOptions::new(options),
        output: OutputDeclaration::Silent,
        input: InputDeclaration::Forbidden,
        reports: false,
        interruptible: false,
        clock: false,
        domain: false,
        configuration: false,
        entropy: false,
        network: false,
        machine_statistics: false,
        job_budget: false,
        reboot: false,
        sync: false,
        installer: false,
        catalog: false,
        index_store: IndexStoreDeclaration::Forbidden,
        activation_directory: false,
        console_input: false,
        startup: StartupContract::Native,
    }
}

/// **A manifest is well formed when its widening option is one it declares, wherever in the list
/// that letter sits.** The first, a middle and the last letter are all found; a letter that is
/// not declared, in a list of any length including none, is refused (and never reads past the
/// end of the list).
#[test]
fn a_widening_option_must_be_one_the_manifest_declares() {
    let widening = |letter| DirectoryGrantDeclaration::Required {
        subtree_option: Some(letter),
    };
    for letter in *b"rfi" {
        assert!(a_manifest_with(widening(letter), b"rfi").is_well_formed(&[]));
    }
    assert!(!a_manifest_with(widening(b'x'), b"rfi").is_well_formed(&[]));
    assert_eq!(
        a_manifest_with(widening(b'x'), b"rfi").check(&[]),
        Err(ManifestError::UndeclaredSubtreeOption { letter: b'x' })
    );
    assert!(!a_manifest_with(widening(b'r'), b"").is_well_formed(&[]));
    assert!(a_manifest_with(widening(b'r'), b"r").is_well_formed(&[]));
    let no_widening = DirectoryGrantDeclaration::Required {
        subtree_option: None,
    };
    assert!(a_manifest_with(no_widening, b"").is_well_formed(&[]));
    assert!(a_manifest_with(DirectoryGrantDeclaration::Forbidden, b"").is_well_formed(&[]));
}

/// **A memory grant's range must hold a budget**: equal ends are one budget and allowed, and a
/// minimum above the maximum is refused. A broken widening option is reported first.
#[test]
fn a_memory_range_must_hold_a_budget() {
    let with_memory = |minimum_pages, maximum_pages, directory| Manifest {
        memory_grant: MemoryGrantDeclaration::Required {
            minimum_pages,
            maximum_pages,
        },
        ..a_manifest_with(directory, b"")
    };
    let forbidden = DirectoryGrantDeclaration::Forbidden;
    assert_eq!(with_memory(4, 4, forbidden).check(&[]), Ok(()));
    assert_eq!(with_memory(1, 9, forbidden).check(&[]), Ok(()));
    assert_eq!(
        with_memory(5, 4, forbidden).check(&[]),
        Err(ManifestError::MemoryMinimumAboveMaximum)
    );
    assert!(!with_memory(5, 4, forbidden).is_well_formed(&[]));
    let undeclared = DirectoryGrantDeclaration::Required {
        subtree_option: Some(b'r'),
    };
    assert_eq!(
        with_memory(5, 4, undeclared).check(&[]),
        Err(ManifestError::UndeclaredSubtreeOption { letter: b'r' })
    );
}

/// **A manifest hashes, so a caller can key a table by one**: two equal manifests hash alike,
/// and so do their equal parts.
#[test]
fn equal_manifests_hash_alike() {
    extern crate std;
    use core::hash::BuildHasher;
    let state = std::hash::RandomState::new();
    let rm = a_manifest_with(DirectoryGrantDeclaration::Forbidden, b"rf");
    let copy = rm;
    assert_eq!(state.hash_one(rm), state.hash_one(copy));
    assert_eq!(
        state.hash_one(rm.short_options),
        state.hash_one(ShortOptions::new(b"rf"))
    );
}

/// **Only a stream of bytes has anything for `>` and `|` to substitute, and only a declared second
/// stream has a slot for `2>`.**
#[test]
fn an_output_declaration_answers_for_its_operators() {
    let diagnostics = OutputDeclaration::BytesAndDiagnostics;
    assert!(OutputDeclaration::Bytes.is_byte_stream());
    assert!(diagnostics.is_byte_stream());
    assert!(!OutputDeclaration::Silent.is_byte_stream());
    assert_eq!(diagnostics.diagnostics_slot(), Some(DIAGNOSTICS_SLOT));
    assert_eq!(OutputDeclaration::Bytes.diagnostics_slot(), None);
    assert_eq!(OutputDeclaration::Silent.diagnostics_slot(), None);
}

/// **Only a program that declares `Words` hears the line as its argv.**
#[test]
fn only_a_words_declaration_hears_words() {
    assert!(ProgramArgumentDeclaration::Words(WordGrant::ReadOnly).hears_words());
    assert!(!ProgramArgumentDeclaration::Required.hears_words());
    assert!(!ProgramArgumentDeclaration::Forbidden.hears_words());
}

/// **Each word grant asks for exactly its rights**, as the file service's bits: enumerate (0),
/// read (1), write (2), create (3) and descend (5). Each grant adds to the one before it.
#[test]
fn each_word_grant_asks_for_exactly_its_rights() {
    let read = 1 | 1 << 1 | 1 << 5;
    assert_eq!(WordGrant::ReadOnly.rights(), read);
    assert_eq!(WordGrant::ReadWrite.rights(), read | 1 << 2);
    assert_eq!(WordGrant::Create.rights(), read | 1 << 2 | 1 << 3);
}

/// **The index store opens with a reader's rights to read and a creator's to write**, and a
/// program that declares no store opens nothing.
#[test]
fn the_index_store_opens_with_the_rights_it_declares() {
    assert_eq!(IndexStoreDeclaration::Forbidden.rights(), None);
    assert_eq!(
        IndexStoreDeclaration::ReadOnly.rights(),
        Some(WordGrant::ReadOnly.rights())
    );
    assert_eq!(
        IndexStoreDeclaration::ReadWrite.rights(),
        Some(WordGrant::Create.rights())
    );
}

/// **An option set written in source that repeats a letter is refused**, by a panic at run time
/// and a compile error in a `const`.
#[test]
#[should_panic(expected = "an option set is at most 16 distinct ASCII letters or digits")]
fn a_repeated_letter_in_source_is_refused() {
    let letters: &[u8] = core::hint::black_box(b"aa");
    let _ = ShortOptions::new(letters);
}

/// **A verb table is checked against its manifest**: an entry may name only what the manifest
/// declares, the index store's write only with its read and only for a store declared read and
/// written, and no verb twice. The first entry that breaks a rule is named, with its first rule.
#[test]
fn a_verb_table_names_only_what_its_manifest_declares() {
    let m = Manifest {
        catalog: true,
        network: true,
        index_store: IndexStoreDeclaration::ReadOnly,
        ..a_manifest_with(DirectoryGrantDeclaration::Forbidden, b"")
    };
    let entry = |verb: &[u8], authorities| VerbGrant {
        verb: Verb::new(verb),
        authorities,
    };
    let list = entry(
        b"list",
        ManifestAuthorities::CATALOG | ManifestAuthorities::INDEXES,
    );
    let install = entry(b"install", ManifestAuthorities::NETWORK);
    assert_eq!(m.check(&[list, install]), Ok(()));
    assert!(m.is_well_formed(&[list, install]));
    assert_eq!(
        m.check(&[list, install, list]),
        Err(ManifestError::RepeatedVerb { index: 2 })
    );
    // A verb of the full sixteen bytes compares to its last byte and no further.
    let longest = entry(b"sixteen-byte-ver", ManifestAuthorities::CATALOG);
    assert_eq!(
        m.check(&[longest, longest]),
        Err(ManifestError::RepeatedVerb { index: 1 })
    );
    let update = entry(
        b"update",
        ManifestAuthorities::INDEXES | ManifestAuthorities::INDEXES_WRITE,
    );
    assert_eq!(
        m.check(&[list, update]),
        Err(ManifestError::UndeclaredAuthority {
            index: 1,
            undeclared: ManifestAuthorities::INDEXES_WRITE,
        })
    );
    let read_write = Manifest {
        index_store: IndexStoreDeclaration::ReadWrite,
        ..m
    };
    assert_eq!(read_write.check(&[list, update]), Ok(()));
    let write_alone = entry(b"update", ManifestAuthorities::INDEXES_WRITE);
    assert_eq!(
        read_write.check(&[write_alone]),
        Err(ManifestError::IndexWriteWithoutRead { index: 0 })
    );
    let clock = entry(
        b"time",
        ManifestAuthorities::CLOCK | ManifestAuthorities::NETWORK,
    );
    assert_eq!(
        m.check(&[clock]),
        Err(ManifestError::UndeclaredAuthority {
            index: 0,
            undeclared: ManifestAuthorities::CLOCK,
        })
    );
    assert!(!m.is_well_formed(&[clock]));
    // Two verbs that share a first word are two verbs; the same bytes twice are one.
    let list_upgrades = entry(b"list -u", ManifestAuthorities::CATALOG);
    assert_eq!(m.check(&[list, list_upgrades]), Ok(()));
    let lisp = entry(b"lisp", ManifestAuthorities::CATALOG);
    assert_eq!(m.check(&[list, lisp]), Ok(()));
}
