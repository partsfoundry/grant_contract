//! **Why a declaration is refused**: one error type per check, each variant one rule.
//!
//! The crate root re-exports every public item.

use core::fmt;

use crate::MAXIMUM_DECLARED_SHORT_OPTIONS;

/// **Why [`ShortOptions::try_new`](crate::ShortOptions::try_new) refuses an option set**: one
/// variant for each of its three rules. A variant that points at one letter carries the letter's
/// `offset` in the input.
///
/// **Provisional name**, as are its variants and their fields.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[non_exhaustive]
pub enum ShortOptionsError {
    /// More than [`MAXIMUM_DECLARED_SHORT_OPTIONS`] letters.
    TooManyLetters,
    /// A byte that is not an ASCII letter or digit.
    #[non_exhaustive]
    NotALetterOrDigit {
        /// Where the byte sits in the input, counted from zero.
        offset: usize,
    },
    /// A letter that an earlier position already holds.
    #[non_exhaustive]
    RepeatedLetter {
        /// Where the second copy sits in the input, counted from zero.
        offset: usize,
    },
}

impl fmt::Display for ShortOptionsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShortOptionsError::TooManyLetters => write!(
                f,
                "an option set holds more than {MAXIMUM_DECLARED_SHORT_OPTIONS} letters"
            ),
            ShortOptionsError::NotALetterOrDigit { offset } => {
                write!(
                    f,
                    "the byte at offset {offset} is not an ASCII letter or digit"
                )
            }
            ShortOptionsError::RepeatedLetter { offset } => {
                write!(f, "the letter at offset {offset} repeats an earlier letter")
            }
        }
    }
}

impl core::error::Error for ShortOptionsError {}

/// **Why [`Manifest::check`](crate::Manifest::check) refuses a manifest**: one variant for each
/// rule a manifest must keep with itself.
///
/// **Provisional name**, as are its variants and their fields.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[non_exhaustive]
pub enum ManifestError {
    /// The directory grant names a widening option that the manifest's
    /// [`short_options`](crate::Manifest::short_options) do not hold. A planner would read the
    /// option as no widening and say nothing.
    #[non_exhaustive]
    UndeclaredSubtreeOption {
        /// The option letter the directory grant names.
        letter: u8,
    },
    /// The memory grant's fewest pages exceed its most, so no budget satisfies it.
    MemoryMinimumAboveMaximum,
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::UndeclaredSubtreeOption { letter } => write!(
                f,
                "the directory grant widens on option {:?}, which the manifest does not declare",
                char::from(*letter)
            ),
            ManifestError::MemoryMinimumAboveMaximum => {
                f.write_str("the memory grant's minimum exceeds its maximum")
            }
        }
    }
}

impl core::error::Error for ManifestError {}

/// **Why [`ManifestAuthorities::try_from`](crate::ManifestAuthorities) refuses a `u16`**: a bit
/// that names no authority. [`unknown_bits`](Self::unknown_bits) answers which.
///
/// **Provisional name**, as is its method.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct UnknownAuthorityBitsError {
    pub(crate) unknown: u16,
}

impl UnknownAuthorityBitsError {
    /// The bits of the refused value that name no authority; never zero.
    ///
    /// ```
    /// use grant_contract::ManifestAuthorities;
    /// let refused = ManifestAuthorities::try_from(1u16 << 12 | 1).unwrap_err();
    /// assert_eq!(refused.unknown_bits(), 1 << 12);
    /// ```
    pub const fn unknown_bits(self) -> u16 {
        self.unknown
    }
}

impl fmt::Display for UnknownAuthorityBitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bits {:#06x} name no authority", self.unknown)
    }
}

impl core::error::Error for UnknownAuthorityBitsError {}

#[cfg(test)]
mod tests;
