//! Machine-checked proofs, with Kani, of what makes a manifest well formed: an option set is the
//! letters it was given or the first rule they break, and a manifest is refused for exactly the
//! first rule it breaks.

use super::*;

/// Falsification: replayable `falsifications/manifest.verification.an_option_set_is_its_letters_or_nothing.patch`
/// For any letters up to one more than [`MAXIMUM_DECLARED_SHORT_OPTIONS`], [`ShortOptions::try_new`]
/// answers a set exactly when there are at most that many, each an ASCII letter or digit and none
/// twice, and the set it answers holds those letters in the order given. Otherwise it answers the
/// first rule broken: too many letters, else the first offset that holds a byte that is no letter
/// or a letter an earlier offset holds.
#[kani::proof]
#[kani::unwind(18)]
fn an_option_set_is_its_letters_or_nothing() {
    const MOST: usize = MAXIMUM_DECLARED_SHORT_OPTIONS + 1;
    let bytes: [u8; MOST] = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= MOST);
    let letters = &bytes[..length];
    let mut expected = Ok(());
    if length > MAXIMUM_DECLARED_SHORT_OPTIONS {
        expected = Err(ShortOptionsError::TooManyLetters);
    } else {
        for (i, l) in letters.iter().enumerate().rev() {
            if !l.is_ascii_alphanumeric() {
                expected = Err(ShortOptionsError::NotALetterOrDigit { offset: i });
            } else if letters[..i].contains(l) {
                expected = Err(ShortOptionsError::RepeatedLetter { offset: i });
            }
        }
    }
    let lawful = expected.is_ok();
    match ShortOptions::try_new(letters) {
        Ok(options) => {
            assert!(lawful);
            assert_eq!(options.letters(), letters);
        }
        Err(refused) => assert_eq!(Err(refused), expected),
    }
    kani::cover!(
        lawful && length == MAXIMUM_DECLARED_SHORT_OPTIONS,
        "the longest set"
    );
}

/// Falsification: replayable `falsifications/manifest.verification.a_manifest_is_refused_for_exactly_the_first_rule_it_breaks.patch`
/// For any directory declaration, any memory declaration and any set of up to three option
/// letters, [`Manifest::check`] refuses the manifest exactly when the directory grant names a
/// widening option the manifest does not declare, wherever in the set that letter sits, or the
/// memory grant's minimum exceeds its maximum; it names the first of the two, and
/// [`Manifest::is_well_formed`] answers whether it refused nothing.
#[kani::proof]
#[kani::unwind(5)]
fn a_manifest_is_refused_for_exactly_the_first_rule_it_breaks() {
    let bytes: [u8; 3] = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= 3);
    let Ok(short_options) = ShortOptions::try_new(&bytes[..length]) else {
        return;
    };
    let memory_grant = if kani::any() {
        MemoryGrantDeclaration::Required {
            minimum_pages: kani::any(),
            maximum_pages: kani::any(),
        }
    } else {
        MemoryGrantDeclaration::Forbidden
    };
    let option: Option<u8> = kani::any();
    let directory = if kani::any() {
        DirectoryGrantDeclaration::Required {
            subtree_option: option,
        }
    } else {
        DirectoryGrantDeclaration::Forbidden
    };
    let m = Manifest {
        program_argument: ProgramArgumentDeclaration::Forbidden,
        memory_grant,
        file: FileGrantDeclaration::Forbidden,
        directory,
        short_options,
        output: OutputDeclaration::Bytes,
        input: InputDeclaration::Forbidden,
        reports: true,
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
    };
    let undeclared = match directory {
        DirectoryGrantDeclaration::Required {
            subtree_option: Some(letter),
        } if !short_options.letters().contains(&letter) => Some(letter),
        _ => None,
    };
    let empty_range = matches!(
        memory_grant,
        MemoryGrantDeclaration::Required { minimum_pages, maximum_pages } if minimum_pages > maximum_pages
    );
    let expected = match (undeclared, empty_range) {
        (Some(letter), _) => Err(ManifestError::UndeclaredSubtreeOption { letter }),
        (None, true) => Err(ManifestError::MemoryMinimumAboveMaximum),
        (None, false) => Ok(()),
    };
    assert_eq!(m.check(&[]), expected);
    assert_eq!(m.is_well_formed(&[]), expected.is_ok());
    kani::cover!(
        expected.is_ok() && length == 3 && option == Some(bytes[2]),
        "the widening option is the last letter"
    );
    kani::cover!(
        undeclared.is_some() && empty_range,
        "both rules broken, the widening option reported"
    );
}
