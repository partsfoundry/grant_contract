//! **Why a declaration is refused**: one error type per check, each variant one rule.
//!
//! The crate root re-exports every public item.

use core::fmt;

use crate::{MAXIMUM_DECLARED_SHORT_OPTIONS, MAXIMUM_VERB_BYTES, ManifestAuthorities};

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
    /// A verb table holds the same verb twice, so the later entry could never be found.
    #[non_exhaustive]
    RepeatedVerb {
        /// The later entry's position in the table, counted from zero.
        index: usize,
    },
    /// A verb names an authority the manifest does not declare, which the verb would never hold.
    /// [`ManifestAuthorities::INDEXES_WRITE`] counts as declared only for an index store held read
    /// and written.
    #[non_exhaustive]
    UndeclaredAuthority {
        /// The entry's position in the table, counted from zero.
        index: usize,
        /// The authorities the entry names and the manifest does not declare; never empty.
        undeclared: ManifestAuthorities,
    },
    /// A verb names [`ManifestAuthorities::INDEXES_WRITE`] without
    /// [`ManifestAuthorities::INDEXES`], and so holds no index store at all.
    #[non_exhaustive]
    IndexWriteWithoutRead {
        /// The entry's position in the table, counted from zero.
        index: usize,
    },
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
            ManifestError::RepeatedVerb { index } => {
                write!(f, "verb table entry {index} repeats an earlier verb")
            }
            ManifestError::UndeclaredAuthority { index, undeclared } => {
                write!(f, "verb table entry {index} names ")?;
                for (i, (name, _)) in undeclared.iter_names().enumerate() {
                    if i > 0 {
                        f.write_str(" | ")?;
                    }
                    f.write_str(name)?;
                }
                f.write_str(", which the manifest does not declare")
            }
            ManifestError::IndexWriteWithoutRead { index } => write!(
                f,
                "verb table entry {index} writes the index store without reading it"
            ),
        }
    }
}

impl core::error::Error for ManifestError {}

/// **Why [`Verb::try_new`](crate::Verb::try_new) refuses a verb**: one variant for each of its
/// three rules.
///
/// **Provisional name**, as are its variants and their fields.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[non_exhaustive]
pub enum VerbError {
    /// No bytes.
    Empty,
    /// More than [`MAXIMUM_VERB_BYTES`] bytes.
    TooLong,
    /// A space that does not stand alone between two words: the first or last byte, or a second
    /// space.
    #[non_exhaustive]
    MisplacedSpace {
        /// Where the space sits in the input, counted from zero.
        offset: usize,
    },
}

impl fmt::Display for VerbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerbError::Empty => f.write_str("a verb is empty"),
            VerbError::TooLong => {
                write!(f, "a verb is longer than {MAXIMUM_VERB_BYTES} bytes")
            }
            VerbError::MisplacedSpace { offset } => write!(
                f,
                "the space at offset {offset} does not stand alone between two words"
            ),
        }
    }
}

impl core::error::Error for VerbError {}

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
