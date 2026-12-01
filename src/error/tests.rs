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
        UnknownAuthorityBitsError { unknown: 1 << 12 }.to_string(),
        "bits 0x1000 name no authority"
    );
}

/// **Each type is an error a caller can box or chain**, with no source beneath it.
#[test]
fn each_type_is_an_error_with_no_source() {
    let errors: [&dyn core::error::Error; 3] = [
        &ShortOptionsError::TooManyLetters,
        &ManifestError::MemoryMinimumAboveMaximum,
        &UnknownAuthorityBitsError { unknown: 1 << 15 },
    ];
    for error in errors {
        assert!(error.source().is_none());
    }
}
