//! Tests of the error types: each message, and each type as a `core::error::Error`.

extern crate std;

use std::string::ToString;

use super::*;

/// **Each refusal says which rule, in lower case with no closing period**, and names the offset
/// or the letter it is about.
#[test]
fn each_refusal_says_which_rule_it_breaks() {
    assert_eq!(
        ShortOptionsError::TooManyLetters.to_string(),
        "an option set holds more than 16 letters"
    );
    assert_eq!(
        ShortOptionsError::NotALetterOrDigit { offset: 2 }.to_string(),
        "the byte at offset 2 is not an ASCII letter or digit"
    );
    assert_eq!(
        ShortOptionsError::RepeatedLetter { offset: 3 }.to_string(),
        "the letter at offset 3 repeats an earlier letter"
    );
    assert_eq!(
        ManifestError::UndeclaredSubtreeOption { letter: b'r' }.to_string(),
        "the directory grant widens on option 'r', which the manifest does not declare"
    );
    assert_eq!(
        ManifestError::MemoryMinimumAboveMaximum.to_string(),
        "the memory grant's minimum exceeds its maximum"
    );
    assert_eq!(
        ManifestError::RepeatedVerb { index: 1 }.to_string(),
        "verb table entry 1 repeats an earlier verb"
    );
    assert_eq!(
        ManifestError::UndeclaredAuthority {
            index: 2,
            undeclared: ManifestAuthorities::NETWORK,
        }
        .to_string(),
        "verb table entry 2 names NETWORK, which the manifest does not declare"
    );
    assert_eq!(
        ManifestError::UndeclaredAuthority {
            index: 0,
            undeclared: ManifestAuthorities::CLOCK | ManifestAuthorities::INDEXES_WRITE,
        }
        .to_string(),
        "verb table entry 0 names CLOCK | INDEXES_WRITE, which the manifest does not declare"
    );
    assert_eq!(
        ManifestError::IndexWriteWithoutRead { index: 3 }.to_string(),
        "verb table entry 3 writes the index store without reading it"
    );
    assert_eq!(VerbError::Empty.to_string(), "a verb is empty");
    assert_eq!(
        VerbError::TooLong.to_string(),
        "a verb is longer than 16 bytes"
    );
    assert_eq!(
        VerbError::MisplacedSpace { offset: 4 }.to_string(),
        "the space at offset 4 does not stand alone between two words"
    );
    assert_eq!(
        UnknownAuthorityBitsError { unknown: 1 << 12 }.to_string(),
        "bits 0x1000 name no authority"
    );
}

/// **Each type is an error a caller can box or chain**, with no source beneath it.
#[test]
fn each_type_is_an_error_with_no_source() {
    let errors: [&dyn core::error::Error; 4] = [
        &ShortOptionsError::TooManyLetters,
        &ManifestError::MemoryMinimumAboveMaximum,
        &VerbError::Empty,
        &UnknownAuthorityBitsError { unknown: 1 << 15 },
    ];
    for error in errors {
        assert!(error.source().is_none());
    }
}
